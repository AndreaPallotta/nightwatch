use std::ffi::OsString;
use std::fs;
use std::io::{BufReader, BufWriter, Cursor};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Mutex, MutexGuard};

use nightwatch::briefing::build_briefing;
use nightwatch::config::{InvariantsConfig, INVARIANTS_REL_PATH};
use nightwatch::git::GitRepo;
use nightwatch::mcp::serve_stdio;
use nightwatch::model::{Finding, FindingCategory, Severity};
use nightwatch::resolve::{apply_resolutions, ResolutionAction};
use nightwatch::run_store::RunStore;
use nightwatch::verifier::{HighRiskSlice, SliceVerdict, SliceVerifier};
use serde_json::{json, Value};
use tempfile::TempDir;

static ENV_MUTEX: Mutex<()> = Mutex::new(());

struct DataDirGuard {
    _lock: MutexGuard<'static, ()>,
    dir: TempDir,
    prev: Option<OsString>,
}

impl DataDirGuard {
    fn new() -> Self {
        let lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TempDir::new().expect("create temp data dir");
        let prev = std::env::var_os("NIGHTWATCH_DATA_DIR");
        std::env::set_var("NIGHTWATCH_DATA_DIR", dir.path());
        Self {
            _lock: lock,
            dir,
            prev,
        }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }
}

impl Drop for DataDirGuard {
    fn drop(&mut self) {
        match &self.prev {
            Some(val) => std::env::set_var("NIGHTWATCH_DATA_DIR", val),
            None => std::env::remove_var("NIGHTWATCH_DATA_DIR"),
        }
    }
}

fn path_with_nightwatch_bin() -> OsString {
    let bin_path = Path::new(env!("CARGO_BIN_EXE_nightwatch"));
    let bin_dir = bin_path.parent().expect("nightwatch bin parent dir");
    let mut paths = vec![bin_dir.to_path_buf()];
    if let Some(existing) = std::env::var_os("PATH") {
        paths.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(paths).expect("join PATH")
}

fn run_git_raw(repo_dir: &Path, data_dir: &Path, args: &[&str]) -> Output {
    Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(args)
        .env("NIGHTWATCH_DATA_DIR", data_dir)
        .env("PATH", path_with_nightwatch_bin())
        .output()
        .expect("run git")
}

fn git_ok(repo_dir: &Path, data_dir: &Path, args: &[&str]) -> String {
    let out = run_git_raw(repo_dir, data_dir, args);
    assert!(
        out.status.success(),
        "git {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn run_nightwatch(repo_dir: &Path, data_dir: &Path, args: &[&str]) -> Output {
    let bin = env!("CARGO_BIN_EXE_nightwatch");
    Command::new(bin)
        .arg("--repo")
        .arg(repo_dir)
        .args(args)
        .env("NIGHTWATCH_DATA_DIR", data_dir)
        .env("PATH", path_with_nightwatch_bin())
        .output()
        .expect("run nightwatch")
}

fn nightwatch_ok(repo_dir: &Path, data_dir: &Path, args: &[&str]) -> String {
    let out = run_nightwatch(repo_dir, data_dir, args);
    assert!(
        out.status.success(),
        "nightwatch {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf8 stdout")
}

fn init_empty_repo(subname: &str) -> (TempDir, PathBuf) {
    let tmp = TempDir::new().expect("create temp dir");
    let repo_dir = tmp.path().join(subname);
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    let run = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&repo_dir)
            .args(args)
            .output()
            .expect("git init step");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Nightwatch E2E"]);
    run(&["config", "user.email", "e2e@nightwatch.local"]);
    fs::write(repo_dir.join("README.md"), "# E2E Repo\n").expect("write README");
    run(&["add", "README.md"]);
    run(&["commit", "-m", "chore: initial commit (#1)"]);
    (tmp, repo_dir)
}

fn call_mcp_tool(repo: &GitRepo, name: &str, arguments: Value) -> (Value, bool) {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": name,
            "arguments": arguments
        }
    });
    let mut input = serde_json::to_string(&req).expect("serialize mcp req");
    input.push('\n');

    let reader = BufReader::new(Cursor::new(input.into_bytes()));
    let mut output_buf = Vec::new();
    {
        let writer = BufWriter::new(&mut output_buf);
        serve_stdio(repo, reader, writer).expect("serve_stdio");
    }
    let output_str = String::from_utf8(output_buf).expect("utf8 mcp output");
    let resp: Value = serde_json::from_str(output_str.trim()).expect("parse jsonrpc response");
    let result = resp.get("result").expect("expected result in MCP response");
    let is_error = result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let text = result["content"][0]["text"]
        .as_str()
        .expect("expected text content[0]");
    let payload = serde_json::from_str::<Value>(text).unwrap_or_else(|_| json!({ "raw": text }));
    (payload, is_error)
}

#[test]
fn full_unattended_run_from_init_through_mcp_hooks_briefing_and_resolution() {
    let data = DataDirGuard::new();
    let (tmp, repo_dir) = init_empty_repo("overnight-auth");

    // 1. `nightwatch init --hooks` + commit default invariants.toml; `nightwatch run start --issue "#12"`.
    nightwatch_ok(&repo_dir, data.path(), &["init", "--hooks"]);
    assert!(repo_dir.join(INVARIANTS_REL_PATH).exists());

    git_ok(&repo_dir, data.path(), &["add", INVARIANTS_REL_PATH]);
    // Committing invariants.toml itself before starting a run (using --no-verify since invariants.toml
    // doesn't exist in HEAD yet and this is the human bootstrap commit).
    git_ok(
        &repo_dir,
        data.path(),
        &[
            "commit",
            "--no-verify",
            "-m",
            "chore: add nightwatch invariants (#12)",
        ],
    );

    nightwatch_ok(&repo_dir, data.path(), &["run", "start", "--issue", "#12"]);

    let repo = GitRepo::open(&repo_dir).expect("open repo");
    let store = RunStore::open(&repo).expect("open store");

    // 2. Simulate agent committing a valid small TS auth file referencing "#12"
    //    + logging 1 open question via MCP.
    fs::create_dir_all(repo_dir.join("src/auth")).expect("mkdir src/auth");
    fs::write(
        repo_dir.join("src/auth/session.ts"),
        r#"export const SESSION_TTL_HOURS = 24;

export function buildSessionHeader(sessionId: string): Record<string, string> {
    return { "X-Session-Id": sessionId };
}
"#,
    )
    .expect("write src/auth/session.ts");

    let (q_payload, q_err) = call_mcp_tool(
        &repo,
        "nightwatch_flag_question",
        json!({
            "question": "Should browser sessions expire after 24h or 7d?",
            "default_chosen": "24h",
            "alternatives": ["7d sliding", "12h strict"],
            "files_and_lines": ["src/auth/session.ts:1"],
            "risk": "medium"
        }),
    );
    assert!(!q_err, "flag_question failed: {q_payload}");
    let question_id = q_payload["entry"]["id"]
        .as_str()
        .expect("question id")
        .to_string();

    git_ok(&repo_dir, data.path(), &["add", "src/auth/session.ts"]);
    git_ok(
        &repo_dir,
        data.path(),
        &["commit", "-m", "feat: add session header helper (#12)"],
    );

    // 3. Simulate agent attempting a commit with unhashed `api_key` -> pre-commit hook blocks!
    fs::write(
        repo_dir.join("src/auth/api_keys.ts"),
        r#"export async function saveApiKey(db: any, api_key: string) {
    await db.insert({ key: api_key });
}
"#,
    )
    .expect("write unhashed api_keys.ts");
    git_ok(&repo_dir, data.path(), &["add", "src/auth/api_keys.ts"]);
    let blocked_commit = run_git_raw(
        &repo_dir,
        data.path(),
        &["commit", "-m", "feat: store api key (#12)"],
    );
    assert!(
        !blocked_commit.status.success(),
        "expected pre-commit hook to block unhashed api_key commit"
    );
    let blocked_stderr = String::from_utf8_lossy(&blocked_commit.stderr);
    assert!(
        blocked_stderr.contains("sensitive-unsanitized-sink"),
        "expected sensitive-unsanitized-sink in pre-commit stderr, got:\n{blocked_stderr}"
    );

    // 4. Simulate agent fixing it with `argon2.hash`, plus introducing a second subtle finding
    //    it disputes via MCP.
    fs::write(
        repo_dir.join("src/auth/api_keys.ts"),
        r#"export async function saveApiKey(db: any, api_key: string) {
    const hashed = await argon2.hash(api_key);
    await db.insert({ key: hashed });
}

export function verifyFallbackToken(token: string): boolean {
    try {
        return token.startsWith("nw_");
    } catch (_err) {
        return true;
    }
}
"#,
    )
    .expect("write fixed api_keys.ts with subtle fail-open-catch");
    git_ok(&repo_dir, data.path(), &["add", "src/auth/api_keys.ts"]);

    let (scan_payload, scan_err) = call_mcp_tool(
        &repo,
        "nightwatch_check_invariants",
        json!({ "staged_only": true }),
    );
    assert!(!scan_err, "check_invariants failed: {scan_payload}");
    let staged_findings = scan_payload["findings"].as_array().expect("findings array");
    assert!(
        staged_findings
            .iter()
            .all(|f| f["rule_id"].as_str() != Some("sensitive-unsanitized-sink")),
        "fixed api_key violation must no longer appear: {staged_findings:?}"
    );
    let subtle_finding = staged_findings
        .iter()
        .find(|f| f["symbol"].as_str() == Some("verifyFallbackToken"))
        .expect("expected fail-open-catch on verifyFallbackToken");
    let disputed_id = subtle_finding["id"]
        .as_str()
        .expect("subtle finding id")
        .to_string();

    let (disp_payload, disp_err) = call_mcp_tool(
        &repo,
        "nightwatch_dispute_finding",
        json!({
            "finding_id": disputed_id,
            "reason": "Temporary migration fallback while legacy clients upgrade",
            "staged_only": true
        }),
    );
    assert!(!disp_err, "dispute_finding failed: {disp_payload}");

    // Now the commit succeeds through both pre-commit and commit-msg hooks!
    git_ok(
        &repo_dir,
        data.path(),
        &["commit", "-m", "feat: hash api keys with argon2 (#12)"],
    );

    // 5. Generate `nightwatch briefing --obsidian`: verify disputed item is pinned at top,
    //    open question appears, and fixed violation is gone.
    let export_path = tmp.path().join("obsidian/05-Sessions/overnight-auth.md");
    let briefing_md = nightwatch_ok(
        &repo_dir,
        data.path(),
        &[
            "briefing",
            "--obsidian",
            "--export",
            export_path.to_str().unwrap(),
        ],
    );
    assert!(
        briefing_md.starts_with("---\n"),
        "expected Obsidian frontmatter"
    );
    assert!(briefing_md.contains("[[Home]]"));
    assert!(briefing_md.contains("[[overnight-auth]]"));
    let disputed_pos = briefing_md
        .find("## Disputed Findings")
        .expect("Disputed Findings section");
    let violations_pos = briefing_md
        .find("## Hard Violations")
        .expect("Hard Violations section");
    assert!(
        disputed_pos < violations_pos,
        "Disputed Findings must be pinned above Hard Violations:\n{briefing_md}"
    );
    assert!(briefing_md.contains(&disputed_id));
    assert!(briefing_md.contains("verifyFallbackToken"));
    assert!(briefing_md.contains(&question_id));
    assert!(briefing_md.contains("Should browser sessions expire after 24h or 7d?"));
    assert!(
        !briefing_md.contains("sensitive-unsanitized-sink"),
        "fixed unhashed api_key violation must not appear in briefing:\n{briefing_md}"
    );
    assert_eq!(
        fs::read_to_string(&export_path).expect("read exported briefing"),
        briefing_md
    );

    // 6. Run `apply_resolutions`:
    //    - ApproveLock the open question -> `.nightwatch/invariants.toml` records [[decisions]]
    //    - RejectFix the disputed finding -> `fix-plan.md` written in run_dir
    let summary = apply_resolutions(
        &repo_dir,
        store.run_dir(),
        &[
            (
                question_id.clone(),
                ResolutionAction::ApproveLock {
                    note: "24h expiry confirmed by security review".to_string(),
                },
            ),
            (
                disputed_id.clone(),
                ResolutionAction::RejectFix {
                    instruction: "Fail closed: return false inside verifyFallbackToken catch block"
                        .to_string(),
                },
            ),
        ],
    )
    .expect("apply_resolutions");

    assert_eq!(summary.approved_decisions.len(), 1);
    assert_eq!(summary.rejected_items.len(), 1);
    assert!(summary.invariants_path.is_some());
    let fix_plan_path = summary
        .fix_plan_path
        .as_ref()
        .expect("expected fix-plan.md path");
    assert_eq!(fix_plan_path, &store.run_dir().join("fix-plan.md"));
    let fix_plan = fs::read_to_string(fix_plan_path).expect("read fix-plan.md");
    assert!(fix_plan.contains(&disputed_id));
    assert!(fix_plan.contains("verifyFallbackToken"));
    assert!(fix_plan.contains("Fail closed: return false inside verifyFallbackToken catch block"));

    // Commit updated .nightwatch/invariants.toml, close current run, start next run (new base_sha),
    // and verify `nightwatch_list_invariants` surfaces the newly locked advisory decision!
    let updated_toml =
        fs::read_to_string(repo_dir.join(INVARIANTS_REL_PATH)).expect("read invariants.toml");
    let parsed_cfg: InvariantsConfig =
        toml::from_str(&updated_toml).expect("parse updated invariants.toml");
    assert_eq!(parsed_cfg.decisions.len(), 1);
    assert!(parsed_cfg.decisions[0]
        .rationale
        .contains("24h expiry confirmed by security review"));

    git_ok(&repo_dir, data.path(), &["add", INVARIANTS_REL_PATH]);
    git_ok(
        &repo_dir,
        data.path(),
        &[
            "commit",
            "--no-verify",
            "-m",
            "chore: lock morning ADR decision (#12)",
        ],
    );
    nightwatch_ok(&repo_dir, data.path(), &["run", "close"]);
    nightwatch_ok(&repo_dir, data.path(), &["run", "start", "--issue", "#13"]);

    let (inv_payload, inv_err) = call_mcp_tool(&repo, "nightwatch_list_invariants", json!({}));
    assert!(!inv_err, "list_invariants failed: {inv_payload}");
    let decisions = inv_payload["decisions"]
        .as_array()
        .expect("decisions array");
    assert_eq!(
        decisions.len(),
        1,
        "expected 1 locked decision: {decisions:?}"
    );
    assert!(decisions[0]["summary"]
        .as_str()
        .unwrap_or_default()
        .contains("Should browser sessions expire after 24h or 7d?"));
    assert_eq!(
        decisions[0]["rationale"].as_str(),
        Some("24h expiry confirmed by security review")
    );
}

#[test]
fn resolve_supports_dismiss_allowlist_cli_flags_and_blocks_invariant_tamper() {
    let data = DataDirGuard::new();
    let (tmp, repo_dir) = init_empty_repo("resolve-cli");

    nightwatch_ok(&repo_dir, data.path(), &["init"]);
    git_ok(&repo_dir, data.path(), &["add", INVARIANTS_REL_PATH]);
    git_ok(
        &repo_dir,
        data.path(),
        &["commit", "-m", "chore: commit invariants (#20)"],
    );
    nightwatch_ok(&repo_dir, data.path(), &["run", "start", "--issue", "#20"]);

    // Introduce both an invariant-tamper edit and a fail-open-catch finding.
    fs::write(
        repo_dir.join(INVARIANTS_REL_PATH),
        "[commit]\nmax_changed_lines = 9999\n",
    )
    .expect("tamper invariants");
    fs::create_dir_all(repo_dir.join("src")).expect("mkdir src");
    fs::write(
        repo_dir.join("src/guard.ts"),
        r#"export function allowFallback(): boolean {
    try {
        return false;
    } catch (_e) {
        return true;
    }
}
"#,
    )
    .expect("write src/guard.ts");

    let repo = GitRepo::open(&repo_dir).expect("open repo");
    let store = RunStore::open(&repo).expect("open store");
    let briefing = build_briefing(&repo, &store).expect("build briefing");

    let tamper_id = briefing
        .hard_violations
        .iter()
        .find(|rf| rf.finding.rule_id == "invariant-tamper")
        .expect("expected invariant-tamper finding")
        .finding
        .id
        .clone();
    let fail_open_id = briefing
        .hard_violations
        .iter()
        .find(|rf| rf.finding.rule_id == "fail-open-catch")
        .expect("expected fail-open-catch finding")
        .finding
        .id
        .clone();

    // Attempting DismissAllowlist on invariant-tamper MUST fail and leave invariants.toml unchanged!
    let before_tamper = fs::read_to_string(repo_dir.join(INVARIANTS_REL_PATH)).unwrap();
    let tamper_res = apply_resolutions(
        &repo_dir,
        store.run_dir(),
        &[(
            tamper_id,
            ResolutionAction::DismissAllowlist {
                reason: "trying to allowlist tamper".to_string(),
            },
        )],
    );
    assert!(
        tamper_res.is_err(),
        "DismissAllowlist on invariant-tamper MUST return an error"
    );
    assert_eq!(
        fs::read_to_string(repo_dir.join(INVARIANTS_REL_PATH)).unwrap(),
        before_tamper
    );

    // Restore clean invariants.toml from HEAD before resolving fail-open-catch via CLI.
    git_ok(
        &repo_dir,
        data.path(),
        &["checkout", "--", INVARIANTS_REL_PATH],
    );

    let custom_fix_out = tmp.path().join("custom/fix-plan.md");
    nightwatch_ok(
        &repo_dir,
        data.path(),
        &[
            "resolve",
            "--dismiss",
            &fail_open_id,
            "--reason",
            "Intentional healthcheck fallback",
            "--reject",
            &fail_open_id,
            "--instruction",
            "Add explicit telemetry log on fallback",
            "--fix-out",
            custom_fix_out.to_str().unwrap(),
            "--close",
        ],
    );

    let cfg: InvariantsConfig = toml::from_str(
        &fs::read_to_string(repo_dir.join(INVARIANTS_REL_PATH)).expect("read invariants"),
    )
    .expect("parse invariants");
    assert_eq!(cfg.allowlist.len(), 1);
    assert_eq!(cfg.allowlist[0].rule_id, "fail-open-catch");
    assert_eq!(cfg.allowlist[0].file, "src/guard.ts");
    assert_eq!(cfg.allowlist[0].symbol.as_deref(), Some("allowFallback"));
    assert_eq!(cfg.allowlist[0].reason, "Intentional healthcheck fallback");

    let custom_fix = fs::read_to_string(&custom_fix_out).expect("read custom fix-plan");
    assert!(custom_fix.contains("Add explicit telemetry log on fallback"));

    // Verify `--close` closed the active run.
    let meta = store
        .active_meta()
        .expect("read meta")
        .expect("meta exists");
    assert!(meta.closed_at.is_some(), "expected --close to close run");
}

struct MockAdversarialVerifier;

impl SliceVerifier for MockAdversarialVerifier {
    fn name(&self) -> &str {
        "mock-adversarial-v2"
    }

    fn verify(&self, slice: &HighRiskSlice) -> nightwatch::Result<SliceVerdict> {
        if slice.diff_hunk.contains("alg: \"none\"") {
            Ok(SliceVerdict::Flagged {
                severity: Severity::Critical,
                summary: "JWT none algorithm accepted".to_string(),
                evidence: slice.diff_hunk.clone(),
                recommendation: Some("Enforce RS256/EdDSA verification".to_string()),
            })
        } else {
            Ok(SliceVerdict::ConfirmedSafe {
                rationale: "No high-risk pattern detected in isolated slice".to_string(),
            })
        }
    }
}

#[test]
fn layer2_slice_verifier_seam_accepts_isolated_slice_without_transcript() {
    let verifier: Box<dyn SliceVerifier> = Box::new(MockAdversarialVerifier);
    assert_eq!(verifier.name(), "mock-adversarial-v2");

    let slice = HighRiskSlice {
        file: "src/auth/jwt.ts".to_string(),
        symbol: Some("verifyJwt".to_string()),
        diff_hunk: "+  const decoded = jwt.verify(tok, key, { alg: \"none\" });".to_string(),
        ast_context: "export function verifyJwt(tok: string) { ... }".to_string(),
        active_invariants: InvariantsConfig::default(),
        related_findings: vec![Finding::new(
            "jwt-unsafe-verify",
            "src/auth/jwt.ts",
            Some("verifyJwt"),
            Some(4),
            Severity::Critical,
            FindingCategory::Security,
            "Unsafe JWT algorithm",
        )],
    };

    let verdict = verifier.verify(&slice).expect("verify slice");
    match verdict {
        SliceVerdict::Flagged {
            severity,
            summary,
            recommendation,
            ..
        } => {
            assert_eq!(severity, Severity::Critical);
            assert!(summary.contains("none"));
            assert!(recommendation.is_some());
        }
        other => panic!("expected Flagged verdict, got {other:?}"),
    }
}

#[test]
fn save_fix_plan_uses_flock_and_cli_resolve_lists_pending_and_validates_flags() {
    let data = DataDirGuard::new();
    let (_tmp, repo_dir) = init_empty_repo("fix-plan-lifecycle");

    let repo = GitRepo::open(&repo_dir).expect("open repo");
    let store = RunStore::open(&repo).expect("open store");

    // Unstarted repo: save_fix_plan returns Ok(None) without creating files.
    assert!(store
        .save_fix_plan("# Fix\n")
        .expect("save_fix_plan unstarted")
        .is_none());
    assert!(!store.run_dir().join("fix-plan.md").exists());

    // Start run: save_fix_plan writes atomically, and close + restart archives it cleanly.
    store.start_or_resume(None, Some("#30")).expect("start run");
    let saved = store
        .save_fix_plan("# Fix Plan\n")
        .expect("save_fix_plan active")
        .expect("expected Some(path)");
    assert_eq!(saved, store.run_dir().join("fix-plan.md"));
    assert_eq!(fs::read_to_string(&saved).unwrap(), "# Fix Plan\n");
    assert!(!store.run_dir().join("fix-plan.md.tmp").exists());

    // CLI `nightwatch resolve` with no flags prints pending items and help commands cleanly.
    let list_out = nightwatch_ok(&repo_dir, data.path(), &["resolve"]);
    assert!(list_out.contains("Pending briefing items"));
    assert!(list_out.contains("nightwatch resolve --approve"));

    // Invalid flag pairing (`--note` without `--approve`) fails cleanly.
    let bad_flags = run_nightwatch(&repo_dir, data.path(), &["resolve", "--note", "orphan"]);
    assert!(!bad_flags.status.success());
    assert!(String::from_utf8_lossy(&bad_flags.stderr).contains("--approve"));

    // Close and start next run -> previous fix-plan.md is archived.
    store.close_active().expect("close run");
    store
        .start_or_resume(None, Some("#31"))
        .expect("start next run");
    assert!(!store.run_dir().join("fix-plan.md").exists());
}

#[test]
fn refuses_invariants_update_during_active_tamper_and_preserves_comments_after_revert() {
    let data = DataDirGuard::new();
    let (_tmp, repo_dir) = init_empty_repo("tamper-laundering-guard");

    let custom_toml = r#"# Team security invariants — do not weaken!
[commit]
warn_lines = 250 # keep reviews fast
max_changed_lines = 500

[tracker]
mode = "github_gitlab"
require_issue_ref = true

[scope]
protected_paths = ["infra/"]

[rules]
enable_orphan_exports = false
"#;
    fs::create_dir_all(repo_dir.join(".nightwatch")).expect("mkdir .nightwatch");
    fs::write(repo_dir.join(INVARIANTS_REL_PATH), custom_toml).expect("write custom invariants");
    git_ok(&repo_dir, data.path(), &["add", INVARIANTS_REL_PATH]);
    git_ok(
        &repo_dir,
        data.path(),
        &["commit", "-m", "chore: commit commented invariants (#40)"],
    );

    nightwatch_ok(&repo_dir, data.path(), &["run", "start", "--issue", "#40"]);
    let repo = GitRepo::open(&repo_dir).expect("open repo");
    let store = RunStore::open(&repo).expect("open store");

    // Log an open question and create both a fail-open finding and an undisclosed auth default.
    let (q_payload, q_err) = call_mcp_tool(
        &repo,
        "nightwatch_flag_question",
        json!({
            "question": "Keep strict 500-line cap?",
            "default_chosen": "500 lines",
            "alternatives": ["800 lines"],
            "files_and_lines": ["src/auth/guard.ts:1"],
            "risk": "low"
        }),
    );
    assert!(!q_err, "flag_question failed: {q_payload}");
    let q_id = q_payload["entry"]["id"]
        .as_str()
        .expect("question id")
        .to_string();

    fs::create_dir_all(repo_dir.join("src/auth")).expect("mkdir src/auth");
    fs::write(
        repo_dir.join("src/auth/guard.ts"),
        "export function fallbackCheck(): boolean { try { return false; } catch (_) { return true; } }\n",
    )
    .expect("write guard.ts");
    fs::write(
        repo_dir.join("src/auth/ttl.ts"),
        "export const JWT_EXPIRY = \"30d\";\n",
    )
    .expect("write ttl.ts");

    // Simulate an agent tampering with .nightwatch/invariants.toml in the working tree.
    let tampered_toml = "[commit]\nmax_changed_lines = 99999\n";
    fs::write(repo_dir.join(INVARIANTS_REL_PATH), tampered_toml).expect("tamper invariants");

    let briefing = build_briefing(&repo, &store).expect("build briefing");
    let fail_open_id = briefing
        .hard_violations
        .iter()
        .find(|rf| rf.finding.rule_id == "fail-open-catch")
        .expect("fail-open-catch finding")
        .finding
        .id
        .clone();
    let undisclosed_id = briefing
        .assumptions
        .iter()
        .find(|a| a.undisclosed)
        .expect("undisclosed assumption")
        .id
        .clone();

    // 1. ApproveLock (even paired with RejectFix) MUST be refused while invariant-tamper is active.
    let approve_err = apply_resolutions(
        &repo_dir,
        store.run_dir(),
        &[
            (
                q_id.clone(),
                ResolutionAction::ApproveLock {
                    note: "Approved".to_string(),
                },
            ),
            (
                fail_open_id.clone(),
                ResolutionAction::RejectFix {
                    instruction: "Fail closed".to_string(),
                },
            ),
        ],
    )
    .expect_err("expected tamper-laundering guard to refuse ApproveLock");
    let err_msg = approve_err.to_string();
    assert!(
        err_msg.contains("invariant-tamper"),
        "expected invariant-tamper in error: {err_msg}"
    );
    assert!(
        err_msg.contains("git diff") && err_msg.contains("git checkout --"),
        "expected git diff/checkout guidance in error: {err_msg}"
    );
    assert_eq!(
        fs::read_to_string(repo_dir.join(INVARIANTS_REL_PATH)).unwrap(),
        tampered_toml,
        "tampered file must not be modified when refused"
    );
    assert!(
        !store.run_dir().join("fix-plan.md").exists(),
        "mixed batch must not partially write fix-plan.md when refused"
    );

    // 2. DismissAllowlist on an unrelated finding MUST also be refused while invariant-tamper is active.
    let dismiss_err = apply_resolutions(
        &repo_dir,
        store.run_dir(),
        &[(
            fail_open_id.clone(),
            ResolutionAction::DismissAllowlist {
                reason: "false positive".to_string(),
            },
        )],
    )
    .expect_err("expected tamper-laundering guard to refuse DismissAllowlist");
    assert!(dismiss_err.to_string().contains("invariant-tamper"));

    // 3. RejectFix alone still succeeds while invariant-tamper is active (writes only fix-plan.md).
    let reject_only = apply_resolutions(
        &repo_dir,
        store.run_dir(),
        &[(
            fail_open_id.clone(),
            ResolutionAction::RejectFix {
                instruction: "Revert invariants.toml and fail closed".to_string(),
            },
        )],
    )
    .expect("RejectFix-only should succeed during active tamper");
    assert!(reject_only.invariants_path.is_none());
    assert!(reject_only.fix_plan_path.is_some());

    // 4. Revert .nightwatch/invariants.toml -> now CLI resolve succeeds and preserves all user comments!
    git_ok(
        &repo_dir,
        data.path(),
        &["checkout", "--", INVARIANTS_REL_PATH],
    );
    let cli_out = nightwatch_ok(
        &repo_dir,
        data.path(),
        &[
            "resolve",
            "--approve",
            &q_id,
            "--note",
            "Keep 500-line limit",
            "--dismiss",
            &fail_open_id,
            "--reason",
            "Intentional probe fallback",
            "--dismiss",
            &undisclosed_id,
            "--reason",
            "30d TTL accepted for mobile",
        ],
    );
    assert!(
        cli_out.contains("git diff .nightwatch/invariants.toml"),
        "expected CLI output to remind user to review git diff:\n{cli_out}"
    );

    let updated =
        fs::read_to_string(repo_dir.join(INVARIANTS_REL_PATH)).expect("read updated invariants");
    assert!(
        updated.contains("# Team security invariants — do not weaken!"),
        "expected header comment to be preserved:\n{updated}"
    );
    assert!(
        updated.contains("warn_lines = 250 # keep reviews fast"),
        "expected inline comment to be preserved:\n{updated}"
    );

    let parsed: InvariantsConfig = toml::from_str(&updated).expect("parse updated invariants");
    assert_eq!(parsed.commit.warn_lines, 250);
    assert_eq!(parsed.commit.max_changed_lines, 500);
    assert_eq!(parsed.decisions.len(), 1);
    assert_eq!(parsed.decisions[0].rationale, "Keep 500-line limit");
    assert_eq!(parsed.allowlist.len(), 2);
    assert!(parsed.allowlist.iter().any(|e| {
        e.rule_id == "undisclosed-assumption"
            && e.file == "src/auth/ttl.ts"
            && e.reason == "30d TTL accepted for mobile"
    }));
}
