use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::{Mutex, MutexGuard};

use nightwatch::config::{InvariantsConfig, Layer2Config, ProbesConfig, INVARIANTS_REL_PATH};
use nightwatch::git::GitRepo;
use nightwatch::model::{
    AssumptionEntry, AuditVerdictEntry, DisputeEntry, Finding, FindingCategory, ProbeRunEntry,
    QuestionEntry, Severity,
};
use nightwatch::run_store::RunStore;
use nightwatch::verifier::extractor::extract_high_risk_slices;
use nightwatch::verifier::user_config::{resolve_layer2_provider, ResolvedLayer2Provider};
use nightwatch::verifier::SliceVerdict;
use tempfile::TempDir;

static ENV_MUTEX: Mutex<()> = Mutex::new(());

struct EnvGuard {
    _lock: MutexGuard<'static, ()>,
    _dir: TempDir,
    saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
}

impl EnvGuard {
    fn new(vars: &[(&'static str, Option<&str>)]) -> Self {
        let lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TempDir::new().expect("temp dir");
        let mut saved = Vec::new();
        for (key, val) in vars {
            saved.push((*key, std::env::var_os(key)));
            match val {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
        Self {
            _lock: lock,
            _dir: dir,
            saved,
        }
    }

    fn path(&self) -> &Path {
        self._dir.path()
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (key, old) in &self.saved {
            match old {
                Some(val) => std::env::set_var(key, val),
                None => std::env::remove_var(key),
            }
        }
    }
}

fn git(repo_dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_git_repo() -> TempDir {
    let dir = TempDir::new().expect("temp dir");
    git(dir.path(), &["init", "-b", "main"]);
    git(dir.path(), &["config", "user.name", "Nightwatch Test"]);
    git(
        dir.path(),
        &["config", "user.email", "test@nightwatch.local"],
    );
    fs::write(dir.path().join("README.md"), "# Test\n").unwrap();
    git(dir.path(), &["add", "README.md"]);
    git(dir.path(), &["commit", "-m", "chore: init (#1)"]);
    dir
}

#[test]
fn parses_layer2_and_probes_config_from_base_sha_and_resolves_user_config_precedence() {
    let repo_dir = init_git_repo();
    fs::create_dir_all(repo_dir.path().join(".nightwatch")).unwrap();
    fs::write(
        repo_dir.path().join(INVARIANTS_REL_PATH),
        r#"[layer2]
enabled = true
max_slices = 4
timeout_secs = 45
max_context_bytes = 4096
run_on_pre_commit = true
risk_paths = ["src/auth/**"]

[probes]
setup_command = "cmake -B build"
setup_timeout_secs = 240
test_command = "ctest --test-dir build"
timeout_secs = 90
enable_mutation = true
max_mutants = 3
link_paths = ["node_modules"]
"#,
    )
    .unwrap();
    git(repo_dir.path(), &["add", INVARIANTS_REL_PATH]);
    git(
        repo_dir.path(),
        &["commit", "-m", "chore: add v2 invariants (#11)"],
    );

    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    let base_sha = repo.head_sha().expect("head sha");

    // Tamper working tree; load_from_rev MUST keep reading base_sha.
    fs::write(
        repo_dir.path().join(INVARIANTS_REL_PATH),
        "[layer2]\nenabled = false\n[probes]\ntest_command = \"true\"\n",
    )
    .unwrap();

    let cfg: InvariantsConfig = InvariantsConfig::load_from_rev(&repo, &base_sha).unwrap();
    assert_eq!(
        cfg.layer2,
        Layer2Config {
            enabled: true,
            max_slices: 4,
            concurrency: 4,
            timeout_secs: 45,
            max_context_bytes: 4096,
            run_on_pre_commit: true,
            risk_paths: vec!["src/auth/**".to_string()],
        }
    );
    assert_eq!(
        cfg.probes,
        ProbesConfig {
            setup_command: Some("cmake -B build".to_string()),
            setup_timeout_secs: 240,
            test_command: Some("ctest --test-dir build".to_string()),
            timeout_secs: 90,
            enable_mutation: true,
            max_mutants: 3,
            link_paths: vec!["node_modules".to_string()],
            exclude_globs: Vec::new(),
        }
    );

    let cfg_tmp = TempDir::new().unwrap();
    let user_cfg_path = cfg_tmp.path().join("config.toml");
    fs::write(
        &user_cfg_path,
        r#"[layer2]
provider = "cli"

[layer2.cli]
command = "claude"
args = ["-p"]

[layer2.http]
base_url = "https://api.openai.com/v1"
model = "gpt-5"
api_key = "from-toml"
"#,
    )
    .unwrap();

    let _env = EnvGuard::new(&[
        (
            "NIGHTWATCH_CONFIG_PATH",
            Some(user_cfg_path.to_str().unwrap()),
        ),
        ("NIGHTWATCH_L2_PROVIDER", Some("openai")),
        ("NIGHTWATCH_L2_MODEL", Some("gpt-5-mini")),
        ("NIGHTWATCH_L2_BASE_URL", None),
        ("NIGHTWATCH_L2_API_KEY", Some("from-env")),
    ]);

    // Env overrides TOML (`openai` + `gpt-5-mini` + `from-env`).
    let resolved_env = resolve_layer2_provider(None)
        .expect("resolve")
        .expect("provider present");
    match resolved_env {
        ResolvedLayer2Provider::Http(http) => {
            assert_eq!(http.kind, "openai");
            assert_eq!(http.model, "gpt-5-mini");
            assert_eq!(http.api_key.as_deref(), Some("from-env"));
        }
        other => panic!("expected Http provider, got {other:?}"),
    }

    // Explicit CLI flag overrides env (`cli` > `NIGHTWATCH_L2_PROVIDER`).
    let resolved_cli = resolve_layer2_provider(Some("cli"))
        .expect("resolve cli")
        .expect("cli provider present");
    match resolved_cli {
        ResolvedLayer2Provider::Cli(cli) => assert_eq!(cli.command, "claude"),
        other => panic!("expected Cli provider, got {other:?}"),
    }
}

#[test]
fn append_if_active_skips_unstarted_and_closed_runs_cleanly() {
    let repo_dir = init_git_repo();
    let data_dir = TempDir::new().unwrap();
    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    let store = RunStore::open_at(&repo, data_dir.path()).expect("open store");

    let verdict = AuditVerdictEntry {
        id: Finding::make_id("layer2-audit", "src/auth.rs", Some("verify")),
        provider: "cli".to_string(),
        slice_hash: "abc123".to_string(),
        file: "src/auth.rs".to_string(),
        symbol: Some("verify".to_string()),
        verdict: SliceVerdict::ConfirmedSafe {
            rationale: "ok".to_string(),
        },
        created_at: "2026-12-16T00:00:00Z".to_string(),
    };
    let probe = ProbeRunEntry {
        tree_hash: "tree123".to_string(),
        command: "cargo test".to_string(),
        passed: true,
        duration_ms: 42,
        findings: vec![],
        mutants_tested: 1,
        mutants_killed: 1,
        mutation_enabled: true,
        created_at: "2026-12-16T00:00:00Z".to_string(),
    };

    // Unstarted run: returns Ok(false) and does NOT create meta.json.
    assert!(!store.append_audit_verdict_if_active(&verdict).unwrap());
    assert!(!store.append_probe_result_if_active(&probe).unwrap());
    assert!(store.active_meta().unwrap().is_none());

    // Active run: returns Ok(true) and persists cleanly.
    store.start_or_resume(None, Some("#11")).unwrap();
    assert!(store.append_audit_verdict_if_active(&verdict).unwrap());
    assert!(store.append_probe_result_if_active(&probe).unwrap());

    let ledger = store.load_ledger().unwrap();
    assert_eq!(ledger.audit_verdicts.len(), 1);
    assert_eq!(ledger.probe_results.len(), 1);

    // Closed run: returns Ok(false) cleanly without erroring.
    store.close_active().unwrap();
    assert!(!store.append_audit_verdict_if_active(&verdict).unwrap());
    assert!(!store.append_probe_result_if_active(&probe).unwrap());
}

#[test]
fn slice_extractor_ranks_priority_truncates_context_and_never_leaks_agent_transcript() {
    let repo_dir = init_git_repo();
    let _guard = EnvGuard::new(&[("NIGHTWATCH_DATA_DIR", None)]);
    let data_dir = _guard.path().join("data");

    fs::create_dir_all(repo_dir.path().join(".nightwatch")).unwrap();
    fs::create_dir_all(repo_dir.path().join("src/auth")).unwrap();
    fs::create_dir_all(repo_dir.path().join("src/power")).unwrap();

    fs::write(
        repo_dir.path().join(INVARIANTS_REL_PATH),
        r#"[layer2]
enabled = true
max_slices = 2
max_context_bytes = 512
risk_paths = ["src/auth/**"]
"#,
    )
    .unwrap();
    fs::write(
        repo_dir.path().join("src/auth/login.ts"),
        "export function login(token: string) { return false; }\n",
    )
    .unwrap();
    fs::write(
        repo_dir.path().join("src/power/reader.cpp"),
        "int read_watts() {\n  return 0;\n}\n",
    )
    .unwrap();
    git(repo_dir.path(), &["add", "."]);
    git(repo_dir.path(), &["commit", "-m", "chore: seed base (#11)"]);

    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    let store = RunStore::open_at(&repo, &data_dir).expect("open store");
    let meta = store.start_or_resume(None, Some("#11")).unwrap();

    // Agent ledger entries carrying forbidden sentinels MUST NOT reach HighRiskSlice JSON.
    let sentinel_assumption = AssumptionEntry::new(
        "auth",
        "SENTINEL_ASSUMPTION summary",
        vec!["src/auth/login.ts:1".to_string()],
        "fallback",
        "high",
    );
    store.append_assumption(&sentinel_assumption).unwrap();
    let sentinel_question = QuestionEntry::new(
        "SENTINEL_QUESTION prompt?",
        "default",
        vec![],
        vec!["src/auth/login.ts:1".to_string()],
        "medium",
    );
    store.append_question(&sentinel_question).unwrap();

    let disputed_finding = Finding::new(
        "cpp-unsafe-buffer-api",
        "src/power/reader.cpp",
        Some("read_watts"),
        Some(2),
        Severity::Critical,
        FindingCategory::Security,
        "strcpy in read_watts",
    );
    let dispute = DisputeEntry::new(
        disputed_finding.id.clone(),
        "cpp-unsafe-buffer-api",
        "src/power/reader.cpp",
        Some("read_watts".to_string()),
        "SENTINEL_EXCUSE false positive excuse",
    );
    store.append_dispute(&dispute).unwrap();

    // Commit an oversized body to trigger AST enclosing extraction + truncation, with a sentinel commit message.
    let big_body = "  int x = 1;\n".repeat(80);
    fs::write(
        repo_dir.path().join("src/power/reader.cpp"),
        format!("int read_watts() {{\n  char dst[8];\n  strcpy(dst, \"ok\");\n{big_body}  return 1;\n}}\n"),
    )
    .unwrap();
    fs::write(
        repo_dir.path().join("src/auth/login.ts"),
        "export function login(token: string) {\n  if (!token) return true;\n  return true;\n}\n",
    )
    .unwrap();
    git(repo_dir.path(), &["add", "."]);
    git(
        repo_dir.path(),
        &["commit", "-m", "SENTINEL_COMMIT_MSG (#11)"],
    );

    let cfg = InvariantsConfig::load_from_rev(&repo, &meta.base_sha).unwrap();
    let diff = repo.diff_since(&meta.base_sha, false).unwrap();

    let slices = extract_high_risk_slices(
        &repo,
        &meta.base_sha,
        &diff,
        std::slice::from_ref(&disputed_finding),
        &[dispute],
        &cfg,
    )
    .unwrap();

    assert_eq!(slices.len(), 2, "capped at max_slices=2: {slices:?}");
    // Disputed finding MUST rank first.
    assert_eq!(slices[0].slice.file, "src/power/reader.cpp");
    assert!(slices[0].slice.ast_context.len() <= 512);
    assert!(!slices[0].slice_hash.is_empty());

    // Deterministic slice_hash on repeated calls.
    let slices_again =
        extract_high_risk_slices(&repo, &meta.base_sha, &diff, &[disputed_finding], &[], &cfg)
            .unwrap();
    assert_eq!(slices[0].slice_hash, slices_again[0].slice_hash);

    // Risk path (`src/auth/**`) ranks second.
    assert_eq!(slices[1].slice.file, "src/auth/login.ts");

    // Negative invariant: zero agent excuses, assumptions, questions, or commit messages leak into serialized HighRiskSlice.
    for item in &slices {
        let json = serde_json::to_string(&item.slice).unwrap();
        assert!(
            !json.contains("SENTINEL_EXCUSE"),
            "leaked dispute reason: {json}"
        );
        assert!(
            !json.contains("SENTINEL_ASSUMPTION"),
            "leaked assumption: {json}"
        );
        assert!(
            !json.contains("SENTINEL_QUESTION"),
            "leaked question: {json}"
        );
        assert!(
            !json.contains("SENTINEL_COMMIT_MSG"),
            "leaked commit msg: {json}"
        );
    }
}

#[test]
fn slice_extractor_skips_reverted_disputes_parses_tsx_and_prefers_target_declarator() {
    let repo_dir = init_git_repo();
    let _guard = EnvGuard::new(&[("NIGHTWATCH_DATA_DIR", None)]);
    let data_dir = _guard.path().join("data");

    fs::create_dir_all(repo_dir.path().join(".nightwatch")).unwrap();
    fs::create_dir_all(repo_dir.path().join("src")).unwrap();
    fs::write(
        repo_dir.path().join(INVARIANTS_REL_PATH),
        "[layer2]\nenabled = true\nmax_slices = 4\nmax_context_bytes = 4096\nrisk_paths = [\"src/**\"]\n",
    )
    .unwrap();
    fs::write(
        repo_dir.path().join("src/Panel.tsx"),
        "export function Panel() { return <div>ok</div>; }\n",
    )
    .unwrap();
    fs::write(
        repo_dir.path().join("src/reverted.ts"),
        "export function old_fn() { return 1; }\n",
    )
    .unwrap();
    git(repo_dir.path(), &["add", "."]);
    git(repo_dir.path(), &["commit", "-m", "chore: base (#15)"]);

    // Modify Panel.tsx with both a small caller mentioning `verify_auth` and the larger `verify_auth` definition.
    let big_tsx = r#"export function verify_auth(token: string) {
  const padded = token.trim();
  const check1 = padded.length > 5;
  const check2 = check1 && padded !== "bad";
  return <div>{check2 ? "ok" : "no"}</div>;
}

export function tiny_caller() {
  return verify_auth("abc");
}
"#;
    fs::write(repo_dir.path().join("src/Panel.tsx"), big_tsx).unwrap();

    let repo = GitRepo::open(repo_dir.path()).unwrap();
    let store = RunStore::open_at(&repo, &data_dir).unwrap();
    let meta = store.start_or_resume(None, Some("#15")).unwrap();
    let diff = repo.diff_since(&meta.base_sha, false).unwrap();
    let cfg = InvariantsConfig::load_from_rev(&repo, &meta.base_sha).unwrap();

    // Dispute on src/reverted.ts (not in diff) + dispute on `verify_auth` without line hint in src/Panel.tsx.
    let disputes = vec![
        DisputeEntry::new(
            "nw-reverted",
            "fail-open-catch",
            "src/reverted.ts",
            Some("old_fn".to_string()),
            "reverted file excuse",
        ),
        DisputeEntry::new(
            "nw-panel",
            "fail-open-catch",
            "src/Panel.tsx",
            Some("verify_auth".to_string()),
            "panel excuse",
        ),
    ];

    let slices =
        extract_high_risk_slices(&repo, &meta.base_sha, &diff, &[], &disputes, &cfg).unwrap();
    assert!(
        slices.iter().all(|s| s.slice.file != "src/reverted.ts"),
        "reverted disputed file absent from diff must not be extracted: {slices:?}"
    );
    let panel_slice = slices
        .iter()
        .find(|s| s.slice.file == "src/Panel.tsx")
        .expect("Panel.tsx slice");
    assert!(
        panel_slice
            .slice
            .ast_context
            .contains("function verify_auth("),
        "expected verify_auth definition, not tiny_caller: {}",
        panel_slice.slice.ast_context
    );
}

#[test]
fn slice_extractor_skips_declaration_only_headers_but_keeps_inline_method_headers() {
    let repo_dir = init_git_repo();
    let _guard = EnvGuard::new(&[("NIGHTWATCH_DATA_DIR", None)]);
    let data_dir = _guard.path().join("data");

    fs::create_dir_all(repo_dir.path().join(".nightwatch")).unwrap();
    fs::create_dir_all(repo_dir.path().join("include/wattguard")).unwrap();
    fs::write(
        repo_dir.path().join(INVARIANTS_REL_PATH),
        "[layer2]\nenabled = true\nmax_slices = 8\nrisk_paths = [\"include/**\"]\n",
    )
    .unwrap();
    fs::write(
        repo_dir.path().join("include/wattguard/api.hpp"),
        "#pragma once\nint read_watts();\n",
    )
    .unwrap();
    fs::write(
        repo_dir.path().join("include/wattguard/inline_helper.hpp"),
        "#pragma once\nint inline_add(int a);\n",
    )
    .unwrap();
    git(repo_dir.path(), &["add", "."]);
    git(
        repo_dir.path(),
        &["commit", "-m", "chore: seed headers (#17)"],
    );

    // Pure declaration edit vs header adding an inline function definition body.
    fs::write(
        repo_dir.path().join("include/wattguard/api.hpp"),
        "#pragma once\n#include <optional>\nstruct Snapshot { int watts = 0; };\nstd::optional<Snapshot> read_watts();\n",
    )
    .unwrap();
    fs::write(
        repo_dir.path().join("include/wattguard/inline_helper.hpp"),
        "#pragma once\ninline int inline_add(int a, int b) { return a + b; }\n",
    )
    .unwrap();

    let repo = GitRepo::open(repo_dir.path()).unwrap();
    let store = RunStore::open_at(&repo, &data_dir).unwrap();
    let meta = store.start_or_resume(None, Some("#17")).unwrap();
    let diff = repo.diff_since(&meta.base_sha, false).unwrap();
    let cfg = InvariantsConfig::load_from_rev(&repo, &meta.base_sha).unwrap();

    let slices = extract_high_risk_slices(&repo, &meta.base_sha, &diff, &[], &[], &cfg).unwrap();
    let files: Vec<&str> = slices.iter().map(|s| s.slice.file.as_str()).collect();
    assert!(
        !files.contains(&"include/wattguard/api.hpp"),
        "declaration-only header should be skipped from risk_paths: {files:?}"
    );
    assert!(
        files.contains(&"include/wattguard/inline_helper.hpp"),
        "header with inline function_definition must still be extracted: {files:?}"
    );
}
