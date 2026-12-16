use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::{Mutex, MutexGuard};

use nightwatch::analyzer::run_scan;
use nightwatch::briefing::{build_briefing, render_markdown, AssumptionSource};
use nightwatch::config::INVARIANTS_REL_PATH;
use nightwatch::git::GitRepo;
use nightwatch::model::{AssumptionEntry, DisputeEntry, Finding, QuestionEntry};
use nightwatch::run_store::RunStore;
use tempfile::TempDir;

static ENV_MUTEX: Mutex<()> = Mutex::new(());

struct DataDirGuard {
    _lock: MutexGuard<'static, ()>,
    _dir: TempDir,
    prev: Option<std::ffi::OsString>,
}

impl DataDirGuard {
    fn new() -> Self {
        let lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TempDir::new().expect("create temp data dir");
        let prev = std::env::var_os("NIGHTWATCH_DATA_DIR");
        std::env::set_var("NIGHTWATCH_DATA_DIR", dir.path());
        Self {
            _lock: lock,
            _dir: dir,
            prev,
        }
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

fn git(repo_dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_git_repo(subname: Option<&str>) -> (TempDir, std::path::PathBuf) {
    let tmp = TempDir::new().expect("create temp dir");
    let repo_dir = match subname {
        Some(name) => {
            let p = tmp.path().join(name);
            fs::create_dir_all(&p).expect("create repo subdir");
            p
        }
        None => tmp.path().to_path_buf(),
    };
    git(&repo_dir, &["init", "-b", "main"]);
    git(&repo_dir, &["config", "user.name", "Nightwatch Test"]);
    git(
        &repo_dir,
        &["config", "user.email", "test@nightwatch.local"],
    );
    fs::write(repo_dir.join("README.md"), "# Test Repo\n").expect("write README");
    git(&repo_dir, &["add", "README.md"]);
    git(&repo_dir, &["commit", "-m", "chore: initial commit (#1)"]);
    (tmp, repo_dir)
}

#[test]
fn flags_undisclosed_assumption_when_auth_default_not_in_ledger() {
    let _data = DataDirGuard::new();
    let (_tmp, repo_dir) = init_git_repo(Some("auth-service"));

    let repo = GitRepo::open(&repo_dir).expect("open repo");
    let store = RunStore::open(&repo).expect("open store");
    store.start_or_resume(None, Some("#7")).expect("start run");

    fs::create_dir_all(repo_dir.join("src/auth")).expect("mkdir src/auth");
    fs::write(
        repo_dir.join("src/auth/jwt.ts"),
        "export const JWT_EXPIRY = \"30d\";\n",
    )
    .expect("write src/auth/jwt.ts");
    git(&repo_dir, &["add", "src/auth/jwt.ts"]);
    git(&repo_dir, &["commit", "-m", "feat: add jwt config (#7)"]);

    // Log an assumption for a similar-looking path (`jwt.tsx`) to verify prefix boundary isolation.
    store
        .append_assumption(&AssumptionEntry::new(
            "auth",
            "Unrelated tsx file",
            vec!["src/auth/jwt.tsx:1".to_string()],
            "none",
            "low",
        ))
        .expect("append unrelated assumption");

    let briefing = build_briefing(&repo, &store).expect("build briefing with undisclosed default");
    let undisclosed: Vec<_> = briefing
        .assumptions
        .iter()
        .filter(|a| a.source == AssumptionSource::Undisclosed)
        .collect();
    assert_eq!(
        undisclosed.len(),
        1,
        "expected exactly 1 undisclosed assumption, got: {:?}",
        briefing.assumptions
    );
    assert!(undisclosed[0].undisclosed);
    assert_eq!(undisclosed[0].file.as_deref(), Some("src/auth/jwt.ts"));
    assert_eq!(undisclosed[0].line, Some(1));
    assert!(
        undisclosed[0]
            .files_and_lines
            .iter()
            .any(|p| p == "src/auth/jwt.ts:1"),
        "expected file:line pointer in {:?}",
        undisclosed[0].files_and_lines
    );

    let md_before = render_markdown(&briefing, false);
    assert!(md_before.contains("Post-Run Briefing"));
    assert!(md_before.contains("[undisclosed]"));
    assert!(md_before.contains("src/auth/jwt.ts:1"));

    // Log a matching assumption with normalized path + line suffix -> undisclosed warning disappears.
    store
        .append_assumption(&AssumptionEntry::new(
            "auth",
            "JWT expiry window set to 30 days for mobile sessions",
            vec!["./src/auth/jwt.ts:1".to_string()],
            "30d",
            "Long-lived tokens increase revocation surface",
        ))
        .expect("append matching assumption");

    let briefing_after = build_briefing(&repo, &store).expect("rebuild briefing after disclosure");
    assert!(
        briefing_after
            .assumptions
            .iter()
            .all(|a| a.source == AssumptionSource::Logged),
        "expected undisclosed warning to disappear, got: {:?}",
        briefing_after.assumptions
    );
    let md_after = render_markdown(&briefing_after, false);
    assert!(!md_after.contains("[undisclosed]"));
    assert!(md_after.contains("[logged]"));
}

#[test]
fn pins_disputed_findings_at_top_and_ranks_by_severity_times_blast_radius() {
    let _data = DataDirGuard::new();
    let (_tmp, repo_dir) = init_git_repo(Some("billing-core"));

    let repo = GitRepo::open(&repo_dir).expect("open repo");
    let store = RunStore::open(&repo).expect("open store");
    store.start_or_resume(None, Some("#7")).expect("start run");

    // Commit 2 High findings (`fail-open-catch` on `verifyAlpha` and `verifyBeta`)
    // + 1 Critical finding (`sensitive-unsanitized-sink` on `persistSecret`).
    // Symbol `verifyAlpha` is referenced across 6 separate files; `verifyBeta` only in 1 file.
    fs::create_dir_all(repo_dir.join("src/consumers")).expect("mkdir consumers");
    fs::write(
        repo_dir.join("src/auth.ts"),
        r#"export function verifyAlpha(token: string): boolean {
    try {
        return token.length > 0;
    } catch (_err) {
        return true;
    }
}

export function verifyBeta(token: string): boolean {
    try {
        return token.startsWith("v2_");
    } catch (_err) {
        return true;
    }
}

export async function persistSecret(db: any, apiKey: string) {
    await db.insert({ apiKey });
}
"#,
    )
    .expect("write src/auth.ts");

    for idx in 1..=6 {
        fs::write(
            repo_dir.join(format!("src/consumers/c{idx}.ts")),
            format!(
                "import {{ verifyAlpha }} from '../auth';\nexport const ok{idx} = verifyAlpha('t');\n"
            ),
        )
        .expect("write verifyAlpha consumer");
    }
    fs::write(
        repo_dir.join("src/consumers/beta_user.ts"),
        "import { verifyBeta } from '../auth';\nexport const betaOk = verifyBeta('v2_1');\n",
    )
    .expect("write verifyBeta consumer");

    git(&repo_dir, &["add", "."]);
    git(&repo_dir, &["commit", "-m", "feat: add auth handlers (#7)"]);

    // Dispute the Critical finding on `persistSecret`.
    let pre_scan = run_scan(&repo, &store, false).expect("pre-dispute scan");
    let crit = pre_scan
        .findings
        .iter()
        .find(|f| f.symbol.as_deref() == Some("persistSecret"))
        .expect("expected critical finding on persistSecret");
    store
        .append_dispute(&DisputeEntry::new(
            crit.id.clone(),
            crit.rule_id.clone(),
            crit.file.clone(),
            crit.symbol.clone(),
            "False positive: db is a redacting vault client",
        ))
        .expect("append dispute");

    // Also add 5 High findings for the same rule (`skipped-test`) to verify >3 collapsing.
    fs::create_dir_all(repo_dir.join("tests")).expect("mkdir tests");
    for idx in 1..=5 {
        fs::write(
            repo_dir.join(format!("tests/mod{idx}.test.ts")),
            format!("it.skip('skipped case {idx}', () => {{}});\n"),
        )
        .expect("write skipped test file");
    }

    // Also log an open question to verify it renders in Open Questions.
    store
        .append_question(&QuestionEntry::new(
            "Should failed token verification fail closed instead?",
            "return true on catch",
            vec!["return false".to_string(), "throw AuthError".to_string()],
            vec!["src/auth.ts:5".to_string()],
            "high",
        ))
        .expect("append open question");

    let briefing = build_briefing(&repo, &store).expect("build ranked briefing");

    assert_eq!(briefing.disputed.len(), 1);
    assert_eq!(
        briefing.disputed[0].symbol.as_deref(),
        Some("persistSecret")
    );
    assert!(
        briefing
            .hard_violations
            .iter()
            .all(|rf| rf.finding.symbol.as_deref() != Some("persistSecret")),
        "disputed finding must not also appear in hard_violations"
    );

    let alpha = briefing
        .hard_violations
        .iter()
        .find(|rf| rf.finding.symbol.as_deref() == Some("verifyAlpha"))
        .expect("verifyAlpha finding");
    let beta = briefing
        .hard_violations
        .iter()
        .find(|rf| rf.finding.symbol.as_deref() == Some("verifyBeta"))
        .expect("verifyBeta finding");

    assert!(
        alpha.blast_radius >= 6,
        "expected verifyAlpha blast_radius >= 6, got {}",
        alpha.blast_radius
    );
    assert!(
        alpha.blast_radius > beta.blast_radius,
        "alpha ({}) must exceed beta ({})",
        alpha.blast_radius,
        beta.blast_radius
    );
    assert!(alpha.score > beta.score);

    let alpha_idx = briefing
        .hard_violations
        .iter()
        .position(|rf| rf.finding.symbol.as_deref() == Some("verifyAlpha"))
        .unwrap();
    let beta_idx = briefing
        .hard_violations
        .iter()
        .position(|rf| rf.finding.symbol.as_deref() == Some("verifyBeta"))
        .unwrap();
    assert!(
        alpha_idx < beta_idx,
        "verifyAlpha must rank above verifyBeta"
    );

    // Check >3 skipped-test entries collapsed into 1 grouped representative entry.
    let skipped_entries: Vec<_> = briefing
        .hard_violations
        .iter()
        .filter(|rf| rf.finding.rule_id == "skipped-test")
        .collect();
    assert_eq!(
        skipped_entries.len(),
        1,
        "expected >3 skipped-test entries to collapse into 1 grouped entry: {:?}",
        skipped_entries
    );
    assert_eq!(skipped_entries[0].grouped_count, 5);
    assert_eq!(skipped_entries[0].grouped_files.len(), 5);

    let md = render_markdown(&briefing, false);
    let disputed_pos = md
        .find("## Disputed Findings")
        .expect("Disputed Findings section");
    let violations_pos = md
        .find("## Hard Violations")
        .expect("Hard Violations section");
    assert!(
        disputed_pos < violations_pos,
        "Disputed Findings must appear before Hard Violations:\n{md}"
    );
    let md_alpha_pos = md.find("verifyAlpha").expect("verifyAlpha in md");
    let md_beta_pos = md.find("verifyBeta").expect("verifyBeta in md");
    assert!(md_alpha_pos < md_beta_pos);
    assert_eq!(briefing.stats.commits_count, 1);
}

#[test]
fn detects_duplicate_functions_and_opt_in_orphan_exports() {
    let _data = DataDirGuard::new();
    let (_tmp, repo_dir) = init_git_repo(Some("slop-check"));

    // First verify orphan-export is disabled by default; then enable it in base_sha.
    fs::create_dir_all(repo_dir.join(".nightwatch")).expect("mkdir .nightwatch");
    fs::write(
        repo_dir.join(INVARIANTS_REL_PATH),
        "[rules]\nenable_orphan_exports = true\n",
    )
    .expect("write invariants");
    git(&repo_dir, &["add", INVARIANTS_REL_PATH]);
    git(
        &repo_dir,
        &["commit", "-m", "chore: enable orphan exports (#7)"],
    );

    let repo = GitRepo::open(&repo_dir).expect("open repo");
    let store = RunStore::open(&repo).expect("open store");
    store.start_or_resume(None, Some("#7")).expect("start run");

    let dup_body = r#"
    const step1 = input.trim();
    const step2 = step1.toLowerCase();
    const step3 = step2.replace(/\s+/g, "-");
    const step4 = step3.slice(0, 32);
    const step5 = `prefix_${step4}`;
    const step6 = step5.length;
    const step7 = step6 > 5 ? step5 : "fallback";
    return step7;
"#;

    fs::create_dir_all(repo_dir.join("src")).expect("mkdir src");
    fs::write(
        repo_dir.join("src/a.ts"),
        format!("export function formatSlugAlpha(input: string): string {{{dup_body}}}\n"),
    )
    .expect("write src/a.ts");
    fs::write(
        repo_dir.join("src/b.ts"),
        format!("export function formatSlugBeta(raw: string): string {{{dup_body}}}\n"),
    )
    .expect("write src/b.ts");
    fs::write(
        repo_dir.join("src/caller.ts"),
        "import { formatSlugAlpha } from './a';\nexport const out = formatSlugAlpha('Hello World');\n",
    )
    .expect("write src/caller.ts");

    let report = run_scan(&repo, &store, false).expect("scan with slop checks");
    assert!(
        !report.blocked,
        "structural slop is Low severity and must not hard-block"
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "duplicate-function"),
        "expected duplicate-function finding, got: {:?}",
        report.findings
    );
    let orphan_syms: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "orphan-export")
        .filter_map(|f| f.symbol.as_deref())
        .collect();
    assert!(
        orphan_syms.contains(&"formatSlugBeta"),
        "expected formatSlugBeta in orphan-export findings: {:?}",
        report.findings
    );
    assert!(
        !orphan_syms.contains(&"formatSlugAlpha"),
        "formatSlugAlpha is referenced by src/caller.ts and must not be flagged: {:?}",
        orphan_syms
    );

    // Verify build_briefing surfaces duplicate-function and orphan-export under structural_slop.
    let briefing = build_briefing(&repo, &store).expect("build slop briefing");
    assert!(briefing
        .structural_slop
        .iter()
        .any(|rf| rf.finding.rule_id == "duplicate-function"));
    assert!(briefing
        .structural_slop
        .iter()
        .any(|rf| rf.finding.rule_id == "orphan-export"));

    // Verify dispute filtering suppresses duplicate-function cleanly too.
    let dup_finding = report
        .findings
        .iter()
        .find(|f| f.rule_id == "duplicate-function")
        .expect("duplicate-function finding");
    store
        .append_dispute(&DisputeEntry::new(
            dup_finding.id.clone(),
            dup_finding.rule_id.clone(),
            dup_finding.file.clone(),
            dup_finding.symbol.clone(),
            "Intentional parallel rollout variants",
        ))
        .expect("append duplicate-function dispute");
    let post_dispute = run_scan(&repo, &store, false).expect("scan after dup dispute");
    assert!(post_dispute
        .findings
        .iter()
        .all(|f| f.rule_id != "duplicate-function"));
    assert!(post_dispute
        .disputed_suppressions
        .iter()
        .any(|d| d.rule_id == "duplicate-function"));

    // Confirm default invariants (enable_orphan_exports = false) does NOT emit orphan-export.
    let (_tmp2, repo_dir2) = init_git_repo(Some("slop-default-off"));
    let repo2 = GitRepo::open(&repo_dir2).expect("open repo2");
    let store2 = RunStore::open(&repo2).expect("open store2");
    store2
        .start_or_resume(None, Some("#7"))
        .expect("start run2");
    fs::create_dir_all(repo_dir2.join("src")).expect("mkdir src2");
    fs::write(
        repo_dir2.join("src/unused.ts"),
        "export function unusedHelper() { return 1; }\n",
    )
    .expect("write src/unused.ts");
    let report2 = run_scan(&repo2, &store2, false).expect("scan default config");
    assert!(
        report2
            .findings
            .iter()
            .all(|f| f.rule_id != "orphan-export"),
        "orphan-export must stay disabled by default"
    );

    // Ensure Finding::make_id compatibility.
    assert!(!Finding::make_id("orphan-export", "src/b.ts", Some("formatSlugBeta")).is_empty());
}

#[test]
fn renders_valid_obsidian_frontmatter_and_wikilinks_on_export() {
    let _data = DataDirGuard::new();
    let (tmp, repo_dir) = init_git_repo(Some("nightwatch-demo"));

    let repo = GitRepo::open(&repo_dir).expect("open repo");
    let store = RunStore::open(&repo).expect("open store");
    store.start_or_resume(None, Some("#7")).expect("start run");

    fs::create_dir_all(repo_dir.join("src")).expect("mkdir src");
    fs::write(
        repo_dir.join("src/session.ts"),
        "export const SESSION_TIMEOUT = 1800;\n",
    )
    .expect("write src/session.ts");
    git(&repo_dir, &["add", "src/session.ts"]);
    git(&repo_dir, &["commit", "-m", "feat: session timeout (#7)"]);

    let briefing = build_briefing(&repo, &store).expect("build briefing");
    let md = render_markdown(&briefing, true);

    assert!(md.starts_with("---\n"), "expected YAML frontmatter:\n{md}");
    assert!(md.contains("type: session\n"));
    assert!(md.contains("tags: [nightwatch, briefing, nightwatch-demo]\n"));
    assert!(md.contains("created: "));
    assert!(md.contains("updated: "));
    assert!(md.contains("Back to [[Home]]"));
    assert!(md.contains("[[nightwatch-demo]]"));

    // Close the run and invoke CLI `nightwatch briefing --export <nested> --obsidian` to verify
    // closed-run briefing support, stdout rendering, export file creation, and run_dir copy.
    store.close_active().expect("close run");
    let export_path = tmp.path().join("vault/05-Sessions/post-run.md");
    let bin = env!("CARGO_BIN_EXE_nightwatch");
    let output = Command::new(bin)
        .args([
            "--repo",
            repo_dir.to_str().unwrap(),
            "briefing",
            "--export",
            export_path.to_str().unwrap(),
            "--obsidian",
        ])
        .output()
        .expect("run nightwatch briefing");

    assert!(
        output.status.success(),
        "nightwatch briefing failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(stdout.starts_with("---\n"));
    assert!(stdout.contains("[[Home]]"));
    assert!(stdout.contains("[[nightwatch-demo]]"));
    assert!(stdout.contains("src/session.ts:1"));

    let exported = fs::read_to_string(&export_path).expect("read exported markdown");
    assert_eq!(exported, stdout);

    let run_copy = fs::read_to_string(store.run_dir().join("briefing.md")).expect("read run copy");
    assert_eq!(run_copy, stdout);
}

#[test]
fn handles_staged_orphan_exports_question_disclosure_unborn_base_and_allowlists() {
    let _data = DataDirGuard::new();
    let (_tmp, repo_dir) = init_git_repo(Some("edge-cases"));

    // Configure allowlist + enable_orphan_exports in base_sha.
    fs::create_dir_all(repo_dir.join(".nightwatch")).expect("mkdir .nightwatch");
    fs::write(
        repo_dir.join(INVARIANTS_REL_PATH),
        r#"[rules]
enable_orphan_exports = true

[[allowlist]]
rule_id = "orphan-export"
file = "src/rust_mod.rs"
symbol = "allowlisted_pub_fn"
reason = "Intentional public crate entry point"
"#,
    )
    .expect("write invariants");
    git(&repo_dir, &["add", INVARIANTS_REL_PATH]);
    git(&repo_dir, &["commit", "-m", "chore: invariants (#7)"]);

    let repo = GitRepo::open(&repo_dir).expect("open repo");
    let store = RunStore::open(&repo).expect("open store");
    store.start_or_resume(None, Some("#7")).expect("start run");

    fs::create_dir_all(repo_dir.join("src")).expect("mkdir src");
    fs::write(
        repo_dir.join("src/rust_mod.rs"),
        r#"pub const AUTH_TIMEOUT_MS: u64 = 5000;

pub struct TokenService;
impl TokenService {
    pub fn verify_session(&self) -> bool {
        true
    }
}

pub fn allowlisted_pub_fn() -> i32 {
    1
}

pub fn unreferenced_pub_fn() -> i32 {
    2
}
"#,
    )
    .expect("write src/rust_mod.rs");
    // Stage a caller invoking `verify_session`, while leaving working tree empty/unmodified
    // to prove staged_only scan reads from Git index (`git cat-file --batch`), not disk!
    fs::write(
        repo_dir.join("src/caller.rs"),
        "pub fn use_service(s: &crate::TokenService) -> bool { s.verify_session() }\n",
    )
    .expect("write src/caller.rs");
    git(&repo_dir, &["add", "src/rust_mod.rs", "src/caller.rs"]);
    fs::write(repo_dir.join("src/caller.rs"), "// unstaged overwrite\n")
        .expect("overwrite caller on disk");

    let staged_report = run_scan(&repo, &store, true).expect("staged scan");
    let staged_orphans: Vec<_> = staged_report
        .findings
        .iter()
        .filter(|f| f.rule_id == "orphan-export")
        .filter_map(|f| f.symbol.as_deref())
        .collect();
    assert!(
        staged_orphans.contains(&"unreferenced_pub_fn"),
        "expected unreferenced_pub_fn in staged orphans: {:?}",
        staged_orphans
    );
    assert!(
        !staged_orphans.contains(&"allowlisted_pub_fn"),
        "allowlisted export must be suppressed"
    );
    assert!(
        !staged_orphans.contains(&"TokenService::verify_session"),
        "TokenService::verify_session is called in staged src/caller.rs and must not be flagged: {:?}",
        staged_orphans
    );

    // Flagging an open question mentioning `src/rust_mod.rs:1` discloses `AUTH_TIMEOUT_MS`.
    store
        .append_question(&QuestionEntry::new(
            "Is 5000ms timeout appropriate for auth calls?",
            "5000ms",
            vec!["2000ms".to_string()],
            vec!["src/rust_mod.rs:1".to_string()],
            "medium",
        ))
        .expect("append question");

    let after_q = run_scan(&repo, &store, true).expect("scan after question");
    assert!(
        after_q
            .findings
            .iter()
            .all(|f| f.rule_id != "undisclosed-assumption"),
        "QuestionEntry referencing file must resolve undisclosed-assumption: {:?}",
        after_q.findings
    );

    // Also test unborn repo (`EMPTY_TREE_SHA` base_sha) followed by 1 commit -> commits_count == 1.
    let tmp_unborn = TempDir::new().expect("create unborn dir");
    git(tmp_unborn.path(), &["init", "-b", "main"]);
    git(
        tmp_unborn.path(),
        &["config", "user.name", "Nightwatch Test"],
    );
    git(
        tmp_unborn.path(),
        &["config", "user.email", "test@nightwatch.local"],
    );
    let unborn_repo = GitRepo::open(tmp_unborn.path()).expect("open unborn repo");
    let unborn_store = RunStore::open(&unborn_repo).expect("open unborn store");
    unborn_store
        .start_or_resume(None, Some("#7"))
        .expect("start run on unborn repo");
    fs::write(tmp_unborn.path().join("index.ts"), "export const x = 1;\n").expect("write index.ts");
    git(tmp_unborn.path(), &["add", "index.ts"]);
    git(
        tmp_unborn.path(),
        &["commit", "-m", "feat: initial commit on unborn repo (#7)"],
    );
    let unborn_briefing = build_briefing(&unborn_repo, &unborn_store).expect("unborn briefing");
    assert_eq!(unborn_briefing.stats.commits_count, 1);
    assert_eq!(unborn_briefing.stats.files_changed, 1);
}

#[test]
fn save_briefing_uses_flock_and_skips_unstarted_runs() {
    let _data = DataDirGuard::new();
    let (_tmp, repo_dir) = init_git_repo(Some("unstarted-briefing"));
    let repo = GitRepo::open(&repo_dir).expect("open repo");
    let store = RunStore::open(&repo).expect("open store");
    let bin = env!("CARGO_BIN_EXE_nightwatch");

    // 1. Unstarted repo (no meta.json): save_briefing and CLI `nightwatch briefing` must skip
    // persisting `briefing.md` into `run_dir` so unstarted repos don't leave partial run state.
    assert!(!store.run_dir().join("meta.json").exists());
    let skipped = store
        .save_briefing("# Ad-hoc Briefing\n")
        .expect("save_briefing on unstarted repo");
    assert!(
        skipped.is_none(),
        "expected Ok(None) when meta.json is absent, got: {skipped:?}"
    );
    assert!(!store.run_dir().join("briefing.md").exists());
    assert!(!store.run_dir().join("briefing.md.tmp").exists());

    let unstarted_out = Command::new(bin)
        .args(["--repo", repo_dir.to_str().unwrap(), "briefing"])
        .output()
        .expect("run nightwatch briefing on unstarted repo");
    assert!(unstarted_out.status.success());
    let unstarted_stdout = String::from_utf8(unstarted_out.stdout).expect("utf8 stdout");
    assert!(unstarted_stdout.contains("Post-Run Briefing"));
    assert!(
        !store.run_dir().join("meta.json").exists(),
        "briefing on unstarted repo must not create meta.json"
    );
    assert!(
        !store.run_dir().join("briefing.md").exists(),
        "briefing on unstarted repo must not write briefing.md without meta.json"
    );

    // 2. Active run (meta.json exists): save_briefing and CLI `nightwatch briefing` persist
    // `briefing.md` atomically under flock without leaving `.tmp` artifacts.
    store.start_or_resume(None, Some("#7")).expect("start run");
    assert!(store.run_dir().join("meta.json").exists());

    let saved_path = store
        .save_briefing("# Initial Run Briefing\n")
        .expect("save_briefing on active run")
        .expect("expected Some(path) when active run exists");
    assert_eq!(saved_path, store.run_dir().join("briefing.md"));
    assert_eq!(
        fs::read_to_string(&saved_path).expect("read saved briefing"),
        "# Initial Run Briefing\n"
    );
    assert!(!store.run_dir().join("briefing.md.tmp").exists());

    let active_out = Command::new(bin)
        .args(["--repo", repo_dir.to_str().unwrap(), "briefing"])
        .output()
        .expect("run nightwatch briefing on active run");
    assert!(active_out.status.success());
    let active_stdout = String::from_utf8(active_out.stdout).expect("utf8 stdout");
    assert_eq!(
        fs::read_to_string(store.run_dir().join("briefing.md")).expect("read CLI briefing"),
        active_stdout
    );
    assert!(!store.run_dir().join("briefing.md.tmp").exists());

    // Closing and starting a new run archives the previous briefing.md cleanly.
    store.close_active().expect("close active run");
    store
        .start_or_resume(None, Some("#8"))
        .expect("start next run");
    assert!(!store.run_dir().join("briefing.md").exists());
}

#[test]
fn evaluates_commit_size_per_commit_and_uncommitted_diff_instead_of_cumulatively() {
    let _data = DataDirGuard::new();
    let (_tmp, repo_dir) = init_git_repo(Some("multi-commit-size"));
    let bin = env!("CARGO_BIN_EXE_nightwatch");

    // Configure commit caps + exclude_globs in base_sha:
    // warn_lines = 250, max_changed_lines = 400, warn_files = 12, max_changed_files = 25
    fs::create_dir_all(repo_dir.join(".nightwatch")).expect("mkdir .nightwatch");
    fs::write(
        repo_dir.join(INVARIANTS_REL_PATH),
        "[commit]\nwarn_lines = 250\nmax_changed_lines = 400\nwarn_files = 12\nmax_changed_files = 25\nexclude_globs = [\"generated/**\"]\n",
    )
    .expect("write invariants");
    git(&repo_dir, &["add", INVARIANTS_REL_PATH]);
    git(&repo_dir, &["commit", "-m", "chore: configure caps (#1)"]);

    let repo = GitRepo::open(&repo_dir).expect("open repo");
    let store = RunStore::open(&repo).expect("open store");
    store.start_or_resume(None, Some("#7")).expect("start run");

    // Create 3 valid small commits:
    // Each commit changes 10 small files x 20 lines = 200 lines (<= warn_lines 250, <= warn_files 12).
    // Cumulatively across the run: 30 files (> max_changed_files 25) and 600 lines (> max_changed_lines 400).
    // Also include a large excluded file + binary file in commit 1 to verify per-commit exclusions.
    fs::create_dir_all(repo_dir.join("src")).expect("mkdir src");
    fs::create_dir_all(repo_dir.join("generated")).expect("mkdir generated");
    for commit_idx in 1..=3 {
        for file_idx in 0..10 {
            let body: String = (0..20)
                .map(|ln| format!("pub const V_{commit_idx}_{file_idx}_{ln}: usize = {ln};\n"))
                .collect();
            fs::write(
                repo_dir.join(format!("src/mod_{commit_idx}_{file_idx}.rs")),
                body,
            )
            .expect("write small source file");
        }
        if commit_idx == 1 {
            let gen_body: String = (0..600).map(|i| format!("// gen line {i}\n")).collect();
            fs::write(repo_dir.join("generated/schema.rs"), gen_body)
                .expect("write generated file");
            fs::write(
                repo_dir.join("src/blob.bin"),
                vec![0u8, 1, 2, 3, 0, 255, 254],
            )
            .expect("write binary file");
        }
        git(&repo_dir, &["add", "."]);
        git(
            &repo_dir,
            &[
                "commit",
                "-m",
                &format!("feat: small batch {commit_idx} (#7)"),
            ],
        );
    }

    // 1. Cumulative diff is 600+ lines / 32 files, yet neither scan nor briefing may report commit-too-large / commit-size-warn.
    let scan_ok = run_scan(&repo, &store, false).expect("multi-commit scan");
    assert!(
        !scan_ok.blocked,
        "cumulative diff of valid small commits must not block scan: {:?}",
        scan_ok.findings
    );
    assert!(
        scan_ok
            .findings
            .iter()
            .all(|f| f.rule_id != "commit-too-large" && f.rule_id != "commit-size-warn"),
        "cumulative small commits must not emit commit-size findings: {:?}",
        scan_ok.findings
    );

    let briefing_ok = build_briefing(&repo, &store).expect("multi-commit briefing");
    assert!(
        briefing_ok
            .hard_violations
            .iter()
            .all(|rf| rf.finding.rule_id != "commit-too-large"
                && rf.finding.rule_id != "commit-size-warn"),
        "briefing must not falsely emit commit-size violations for cumulative small commits: {:?}",
        briefing_ok.hard_violations
    );
    assert_eq!(briefing_ok.stats.commits_count, 3);

    let cli_scan_out = Command::new(bin)
        .args(["--repo", repo_dir.to_str().unwrap(), "scan"])
        .output()
        .expect("run CLI nightwatch scan");
    assert!(cli_scan_out.status.success());
    let cli_scan_stdout = String::from_utf8_lossy(&cli_scan_out.stdout);
    assert!(
        !cli_scan_stdout.contains("BLOCKED") && !cli_scan_stdout.contains("commit-too-large"),
        "CLI scan should not report BLOCKED/commit-too-large: {cli_scan_stdout}"
    );

    // 2. Clean merge commit of a sub-branch with 2 small commits (200 + 200 = 400 lines) must NOT trigger commit-too-large,
    //    even though M^1..M would equal 400 lines (and with a 3rd commit = 600 > max_changed_lines 400).
    let pre_branch_sha = git(&repo_dir, &["rev-parse", "HEAD"]);
    git(&repo_dir, &["checkout", "-b", "feat/sub"]);
    for sub_idx in 1..=3 {
        let sub_body: String = (0..180)
            .map(|ln| format!("pub const SUB_{sub_idx}_{ln}: usize = {ln};\n"))
            .collect();
        fs::write(repo_dir.join(format!("src/sub_{sub_idx}.rs")), sub_body)
            .expect("write sub branch file");
        git(&repo_dir, &["add", "."]);
        git(
            &repo_dir,
            &["commit", "-m", &format!("feat: sub commit {sub_idx} (#7)")],
        );
    }
    git(&repo_dir, &["checkout", "main"]);
    git(
        &repo_dir,
        &[
            "merge",
            "--no-ff",
            "feat/sub",
            "-m",
            "merge: integrate small sub-branch (#7)",
        ],
    );

    let after_merge_scan = run_scan(&repo, &store, false).expect("scan after clean merge");
    assert!(
        after_merge_scan
            .findings
            .iter()
            .all(|f| f.rule_id != "commit-too-large"),
        "clean merge of small commits must not falsely trigger commit-too-large: {:?}",
        after_merge_scan.findings
    );

    // 3. Detached HEAD with clean history still passes without commit-too-large.
    git(&repo_dir, &["checkout", "--detach", "HEAD"]);
    let detached_repo = GitRepo::open(&repo_dir).expect("open detached repo");
    let detached_report =
        nightwatch::analyzer::run_scan_since(&detached_repo, &store, Some(&pre_branch_sha), false)
            .expect("detached HEAD scan");
    assert!(
        detached_report
            .findings
            .iter()
            .all(|f| f.rule_id != "commit-too-large"),
        "detached HEAD scan should not trigger commit-too-large: {:?}",
        detached_report.findings
    );
    git(&repo_dir, &["checkout", "main"]);

    // 4. An oversized uncommitted working-tree diff vs HEAD (> 400 lines) IS flagged when staged_only = false.
    let uncommitted_body: String = (0..450)
        .map(|ln| format!("pub const DIRTY_{ln}: usize = {ln};\n"))
        .collect();
    fs::write(repo_dir.join("src/uncommitted_big.rs"), uncommitted_body)
        .expect("write oversized uncommitted file");

    let dirty_scan = run_scan(&repo, &store, false).expect("dirty working-tree scan");
    assert!(dirty_scan.blocked);
    assert!(
        dirty_scan
            .findings
            .iter()
            .any(|f| f.rule_id == "commit-too-large"),
        "expected oversized uncommitted diff vs HEAD to trigger commit-too-large: {:?}",
        dirty_scan.findings
    );

    // Commit the oversized file with `--no-verify` (bypassing pre-commit), leaving working tree clean.
    // The historical oversized commit in base_sha..HEAD MUST still be caught by scan & briefing!
    git(&repo_dir, &["add", "src/uncommitted_big.rs"]);
    git(
        &repo_dir,
        &[
            "commit",
            "--no-verify",
            "-m",
            "feat: oversized bypass commit (#7)",
        ],
    );

    let bypass_scan = run_scan(&repo, &store, false).expect("scan with oversized commit");
    assert!(bypass_scan.blocked);
    assert!(
        bypass_scan
            .findings
            .iter()
            .any(|f| f.rule_id == "commit-too-large"),
        "expected --no-verify oversized commit to be caught by scan: {:?}",
        bypass_scan.findings
    );

    let bypass_briefing = build_briefing(&repo, &store).expect("briefing with oversized commit");
    assert!(
        bypass_briefing
            .hard_violations
            .iter()
            .any(|rf| rf.finding.rule_id == "commit-too-large"),
        "expected --no-verify oversized commit in briefing hard_violations: {:?}",
        bypass_briefing.hard_violations
    );

    // 5. Add a warn-sized commit (300 lines > warn_lines 250, <= max_changed_lines 400),
    //    a second oversized commit (450 lines), AND an oversized uncommitted working tree (420 lines):
    //    findings must deduplicate cleanly per rule_id without duplicate Finding.ids.
    let warn_body: String = (0..300)
        .map(|ln| format!("pub const WARN_{ln}: usize = {ln};\n"))
        .collect();
    fs::write(repo_dir.join("src/warn_commit.rs"), warn_body).expect("write warn_commit.rs");
    git(&repo_dir, &["add", "src/warn_commit.rs"]);
    git(
        &repo_dir,
        &[
            "commit",
            "--no-verify",
            "-m",
            "feat: warn-sized commit (#7)",
        ],
    );

    let extra_big_body: String = (0..420)
        .map(|ln| format!("pub const DIRTY2_{ln}: usize = {ln};\n"))
        .collect();
    fs::write(repo_dir.join("src/dirty_extra.rs"), extra_big_body).expect("write dirty_extra.rs");

    let multi_scan = run_scan(&repo, &store, false).expect("multi offending scan");
    let too_large_findings: Vec<_> = multi_scan
        .findings
        .iter()
        .filter(|f| f.rule_id == "commit-too-large")
        .collect();
    let warn_findings: Vec<_> = multi_scan
        .findings
        .iter()
        .filter(|f| f.rule_id == "commit-size-warn")
        .collect();
    assert_eq!(too_large_findings.len(), 1);
    assert_eq!(warn_findings.len(), 1);
    assert!(too_large_findings[0].message.contains("2 commits/diffs"));
    assert!(too_large_findings[0]
        .message
        .contains("Uncommitted working tree"));

    // Clean working tree and verify an evil merge commit adding 450 brand-new lines IS caught,
    // while excluded/binary files inside the merge commit are still ignored.
    fs::remove_file(repo_dir.join("src/dirty_extra.rs")).expect("remove dirty_extra.rs");
    git(&repo_dir, &["checkout", "-b", "feat/evil-merge"]);
    fs::write(repo_dir.join("src/side.rs"), "pub const SIDE: usize = 1;\n").expect("write side");
    git(&repo_dir, &["add", "src/side.rs"]);
    git(&repo_dir, &["commit", "-m", "feat: side change (#7)"]);
    git(&repo_dir, &["checkout", "main"]);
    fs::write(
        repo_dir.join("src/main_side.rs"),
        "pub const MAIN_S: usize = 2;\n",
    )
    .expect("write main_side");
    git(&repo_dir, &["add", "src/main_side.rs"]);
    git(&repo_dir, &["commit", "-m", "feat: main side (#7)"]);
    git(
        &repo_dir,
        &["merge", "--no-commit", "--no-ff", "feat/evil-merge"],
    );
    let evil_body: String = (0..450)
        .map(|ln| format!("pub const EVIL_{ln}: usize = {ln};\n"))
        .collect();
    fs::write(repo_dir.join("src/evil_merge.rs"), evil_body).expect("write evil_merge.rs");
    git(&repo_dir, &["add", "src/evil_merge.rs"]);
    git(&repo_dir, &["commit", "-m", "merge: evil merge (#7)"]);

    let evil_merge_scan = run_scan(&repo, &store, false).expect("evil merge scan");
    let evil_finding = evil_merge_scan
        .findings
        .iter()
        .find(|f| f.rule_id == "commit-too-large")
        .expect("expected evil merge commit to be flagged");
    assert!(evil_finding.message.contains("2 commits/diffs"));
}

#[test]
fn handles_unborn_and_root_commits_for_per_commit_size_checks() {
    let _data = DataDirGuard::new();
    let tmp = TempDir::new().expect("create temp dir");
    let repo_dir = tmp.path().join("unborn-root-size");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    git(&repo_dir, &["init", "-b", "main"]);
    git(&repo_dir, &["config", "user.name", "Nightwatch Test"]);
    git(
        &repo_dir,
        &["config", "user.email", "test@nightwatch.local"],
    );

    let repo = GitRepo::open(&repo_dir).expect("open unborn repo");
    let store = RunStore::open(&repo).expect("open store");
    store
        .start_or_resume(None, Some("#9"))
        .expect("start run on unborn repo");

    // Before any commit exists (unborn repo), an oversized working tree is flagged, while a small one passes.
    let big_unborn: String = (0..900)
        .map(|ln| format!("pub const UNBORN_BIG_{ln}: usize = {ln};\n"))
        .collect();
    fs::write(repo_dir.join("unborn_big.rs"), big_unborn).expect("write unborn_big.rs");
    let unborn_dirty = run_scan(&repo, &store, false).expect("unborn dirty scan");
    assert!(unborn_dirty
        .findings
        .iter()
        .any(|f| f.rule_id == "commit-too-large"));
    fs::remove_file(repo_dir.join("unborn_big.rs")).expect("remove unborn_big.rs");

    // Create 3 commits starting from unborn root commit (3 x 350 lines = 1050 > default 800 max_changed_lines).
    // Each commit is <= 400 warn_lines so no commit-size-warn or commit-too-large should fire.
    for idx in 1..=3 {
        let content: String = (0..350)
            .map(|ln| format!("pub const ROOT_{idx}_{ln}: usize = {ln};\n"))
            .collect();
        fs::write(repo_dir.join(format!("part_{idx}.rs")), content).expect("write part");
        git(&repo_dir, &["add", "."]);
        git(
            &repo_dir,
            &["commit", "-m", &format!("feat: root part {idx} (#9)")],
        );
    }

    let ok_scan = run_scan(&repo, &store, false).expect("scan from EMPTY_TREE_SHA");
    assert!(
        !ok_scan.blocked,
        "3 x 350-line commits from root must not trigger commit-too-large: {:?}",
        ok_scan.findings
    );

    // Now test an actual oversized root commit (900 lines > 800) in a fresh unborn repo.
    let tmp2 = TempDir::new().expect("create temp dir 2");
    let repo_dir2 = tmp2.path().join("oversized-root");
    fs::create_dir_all(&repo_dir2).expect("mkdir repo2");
    git(&repo_dir2, &["init", "-b", "main"]);
    git(&repo_dir2, &["config", "user.name", "Nightwatch Test"]);
    git(
        &repo_dir2,
        &["config", "user.email", "test@nightwatch.local"],
    );

    let repo2 = GitRepo::open(&repo_dir2).expect("open unborn repo2");
    let store2 = RunStore::open(&repo2).expect("open store2");
    store2
        .start_or_resume(None, Some("#10"))
        .expect("start run on unborn repo2");

    let big_root: String = (0..900)
        .map(|ln| format!("pub const BIG_ROOT_{ln}: usize = {ln};\n"))
        .collect();
    fs::write(repo_dir2.join("big_root.rs"), big_root).expect("write big_root.rs");
    git(&repo_dir2, &["add", "big_root.rs"]);
    git(
        &repo_dir2,
        &["commit", "--no-verify", "-m", "feat: oversized root (#10)"],
    );

    let root_briefing = build_briefing(&repo2, &store2).expect("briefing with oversized root");
    assert!(
        root_briefing
            .hard_violations
            .iter()
            .any(|rf| rf.finding.rule_id == "commit-too-large"),
        "expected oversized root commit to trigger commit-too-large: {:?}",
        root_briefing.hard_violations
    );
}
