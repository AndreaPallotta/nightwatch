use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Barrier, Mutex, MutexGuard};
use std::thread;

use nightwatch::config::InvariantsConfig;
use nightwatch::git::{GitRepo, EMPTY_TREE_SHA};
use nightwatch::model::{
    AssumptionEntry, DisputeEntry, Finding, FindingCategory, NightwatchError, QuestionEntry,
    Severity,
};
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

    fn path(&self) -> &Path {
        self._dir.path()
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

fn init_git_repo() -> TempDir {
    let dir = TempDir::new().expect("create temp repo");
    git(dir.path(), &["init", "-b", "main"]);
    git(dir.path(), &["config", "user.name", "Nightwatch Test"]);
    git(
        dir.path(),
        &["config", "user.email", "test@nightwatch.local"],
    );
    fs::write(dir.path().join("README.md"), "# Test Repo\n").expect("write README");
    git(dir.path(), &["add", "README.md"]);
    git(dir.path(), &["commit", "-m", "chore: initial commit"]);
    dir
}

#[test]
fn loads_invariants_from_base_sha_ignoring_working_tree_edits() {
    let repo_dir = init_git_repo();
    let nw_dir = repo_dir.path().join(".nightwatch");
    fs::create_dir_all(&nw_dir).expect("create .nightwatch");
    fs::write(
        nw_dir.join("invariants.toml"),
        "[commit]\nmax_changed_lines = 400\n",
    )
    .expect("write committed invariants");
    git(repo_dir.path(), &["add", ".nightwatch/invariants.toml"]);
    git(repo_dir.path(), &["commit", "-m", "chore: add invariants"]);

    let repo = GitRepo::open(repo_dir.path()).expect("open git repo");
    let base_sha = repo.head_sha().expect("head sha");

    // Tamper with working tree invariants.toml without committing
    fs::write(
        nw_dir.join("invariants.toml"),
        "[commit]\nmax_changed_lines = 99999\n",
    )
    .expect("modify working tree invariants");

    let cfg = InvariantsConfig::load_from_rev(&repo, &base_sha).expect("load config from base_sha");
    assert_eq!(cfg.commit.max_changed_lines, 400);
    // Defaults are still applied for omitted fields
    assert_eq!(cfg.commit.warn_lines, 400);
    assert_eq!(cfg.commit.max_changed_files, 25);
    assert!(cfg.tracker.require_issue_ref);
    assert!(!cfg.rules.enable_orphan_exports);
}

#[test]
fn handles_detached_head_and_missing_invariants_without_panicking() {
    let _data_guard = DataDirGuard::new();
    let repo_dir = init_git_repo();
    let head = git(repo_dir.path(), &["rev-parse", "HEAD"]);
    git(repo_dir.path(), &["checkout", "--detach", &head]);

    let repo = GitRepo::open(repo_dir.path()).expect("open detached repo");
    assert_eq!(repo.branch_name(), "detached");

    let base_sha = repo.head_sha().expect("head sha");
    let cfg = InvariantsConfig::load_from_rev(&repo, &base_sha).expect("load default config");
    assert_eq!(cfg.commit.warn_lines, 400);
    assert_eq!(cfg.commit.max_changed_lines, 800);
    assert_eq!(cfg.commit.warn_files, 12);
    assert_eq!(cfg.commit.max_changed_files, 25);

    let store = RunStore::open(&repo).expect("open run store");
    let meta = store
        .start_or_resume(None, None)
        .expect("start run in detached HEAD");
    assert_eq!(meta.branch, "detached");
    assert!(
        meta.run_id.contains("detached"),
        "expected run_id '{}' to contain 'detached'",
        meta.run_id
    );
    assert_eq!(meta.base_sha, base_sha);
    assert!(meta.closed_at.is_none());
}

#[test]
fn auto_resumes_per_worktree_branch_and_serializes_concurrent_ledger_writes() {
    let _data_guard = DataDirGuard::new();
    let repo_dir = init_git_repo();
    let repo = GitRepo::open(repo_dir.path()).expect("open git repo");
    let original_sha = repo.head_sha().expect("original sha");

    let store = RunStore::open(&repo).expect("open run store");
    let first_meta = store
        .start_or_resume(None, Some("#1"))
        .expect("start initial run");
    assert_eq!(first_meta.base_sha, original_sha);
    assert_eq!(first_meta.issue.as_deref(), Some("#1"));

    // Make a new commit on the same branch
    fs::write(repo_dir.path().join("lib.rs"), "pub fn a() {}\n").expect("write lib.rs");
    git(repo_dir.path(), &["add", "lib.rs"]);
    git(repo_dir.path(), &["commit", "-m", "feat: add a"]);
    let new_sha = repo.head_sha().expect("new sha");
    assert_ne!(new_sha, original_sha);

    // Reopen store and start_or_resume -> base_sha stays pinned to original commit
    let store2 = RunStore::open(&repo).expect("reopen run store");
    let resumed_meta = store2
        .start_or_resume(None, None)
        .expect("resume active run");
    assert_eq!(resumed_meta.run_id, first_meta.run_id);
    assert_eq!(resumed_meta.base_sha, original_sha);
    assert_eq!(resumed_meta.issue.as_deref(), Some("#1"));

    // Spawn 8 threads concurrently appending AssumptionEntry via RunStore
    let thread_count = 8usize;
    let barrier = Arc::new(Barrier::new(thread_count));
    let repo_path = repo_dir.path().to_path_buf();
    let mut handles = Vec::with_capacity(thread_count);

    for i in 0..thread_count {
        let barrier = Arc::clone(&barrier);
        let path = repo_path.clone();
        handles.push(thread::spawn(move || {
            let thread_repo = GitRepo::open(&path).expect("open repo in thread");
            let thread_store = RunStore::open(&thread_repo).expect("open store in thread");
            barrier.wait();
            let entry = AssumptionEntry::new(
                "auth",
                format!("assumed TTL for worker {i}"),
                vec![format!("src/worker_{i}.rs:10")],
                format!("ttl={i}s"),
                "low",
            );
            thread_store
                .append_assumption(&entry)
                .expect("append assumption");
        }));
    }

    for handle in handles {
        handle.join().expect("thread join");
    }

    let ledger = store2.load_ledger().expect("load ledger");
    assert_eq!(ledger.assumptions.len(), thread_count);
    for i in 0..thread_count {
        let expected = format!("assumed TTL for worker {i}");
        assert!(
            ledger.assumptions.iter().any(|a| a.summary == expected),
            "missing assumption '{expected}'"
        );
    }

    // Ensure no stray .lock files were created inside the git repo
    let mut stack = vec![repo_dir.path().to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("read_dir") {
            let entry = entry.expect("dir entry");
            let p = entry.path();
            if p.file_name().and_then(|n| n.to_str()) == Some(".git") {
                continue;
            }
            if p.is_dir() {
                stack.push(p);
            } else {
                assert_ne!(
                    p.extension().and_then(|e| e.to_str()),
                    Some("lock"),
                    "found stray lock file inside repo: {}",
                    p.display()
                );
            }
        }
    }
}

#[test]
fn writes_default_invariants_and_records_questions_disputes_and_close_lifecycle() {
    let data_guard = DataDirGuard::new();
    let repo_dir = init_git_repo();

    InvariantsConfig::write_default(repo_dir.path()).expect("write default invariants");
    let toml_path = repo_dir.path().join(".nightwatch/invariants.toml");
    assert!(toml_path.exists());
    let raw = fs::read_to_string(&toml_path).expect("read default invariants");
    let parsed: InvariantsConfig = toml::from_str(&raw).expect("parse default invariants");
    assert_eq!(parsed, InvariantsConfig::default());

    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    let store = RunStore::open(&repo).expect("open store");
    assert!(store.run_dir().starts_with(data_guard.path()));

    let meta = store.start_or_resume(None, Some("#7")).expect("start run");
    assert!(meta.closed_at.is_none());

    let q = QuestionEntry::new(
        "Should API tokens expire in 15m or 1h?",
        "15m",
        vec!["15m".into(), "1h".into()],
        vec!["src/auth.rs:42".into()],
        "medium",
    );
    store.append_question(&q).expect("append question");

    let fid = Finding::make_id(
        "sensitive-unsanitized-sink",
        "src/auth.rs",
        Some("save_key"),
    );
    let finding = Finding::new(
        "sensitive-unsanitized-sink",
        "src/auth.rs",
        Some("save_key"),
        Some(12),
        Severity::Critical,
        FindingCategory::Security,
        "unhashed key persisted",
    );
    assert_eq!(finding.id, fid);

    let d = DisputeEntry::new(
        fid.clone(),
        "sensitive-unsanitized-sink",
        "src/auth.rs",
        Some("save_key".into()),
        "hashed upstream before calling helper",
    );
    store.append_dispute(&d).expect("append dispute");

    let ledger = store.load_ledger().expect("load ledger");
    assert_eq!(ledger.questions.len(), 1);
    assert_eq!(ledger.disputes.len(), 1);
    assert_eq!(ledger.disputes[0].finding_id, fid);

    store.close_active().expect("close active run");
    let closed_meta = store
        .active_meta()
        .expect("load meta")
        .expect("meta exists after close");
    assert!(closed_meta.closed_at.is_some());

    // Starting again after close initializes a fresh active run
    fs::write(repo_dir.path().join("next.rs"), "pub fn b() {}\n").expect("write next.rs");
    git(repo_dir.path(), &["add", "next.rs"]);
    git(repo_dir.path(), &["commit", "-m", "feat: add b"]);
    let next_sha = repo.head_sha().expect("next sha");
    let restarted = store
        .start_or_resume(None, Some("#8"))
        .expect("restart after close");
    assert!(restarted.closed_at.is_none());
    assert_eq!(restarted.base_sha, next_sha);
    assert_eq!(restarted.issue.as_deref(), Some("#8"));
    let fresh_ledger = store.load_ledger().expect("fresh ledger");
    assert!(fresh_ledger.questions.is_empty());
    assert!(fresh_ledger.disputes.is_empty());
}

#[test]
fn cli_init_run_start_status_and_close_succeed_end_to_end() {
    let data_guard = DataDirGuard::new();
    let repo_dir = init_git_repo();
    let bin = env!("CARGO_BIN_EXE_nightwatch");

    let run_cli = |args: &[&str]| {
        let out = Command::new(bin)
            .current_dir(repo_dir.path())
            .env("NIGHTWATCH_DATA_DIR", data_guard.path())
            .args(args)
            .output()
            .expect("invoke nightwatch binary");
        assert!(
            out.status.success(),
            "nightwatch {:?} failed:\nstdout: {}\nstderr: {}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    };

    run_cli(&["init"]);
    assert!(repo_dir.path().join(".nightwatch/invariants.toml").exists());

    let start_out = run_cli(&["run", "start", "--issue", "#1"]);
    assert!(start_out.contains("#1"));

    let status_out = run_cli(&["status"]);
    assert!(status_out.contains("active"));
    assert!(status_out.contains("#1"));

    run_cli(&["run", "close"]);
    let closed_status = run_cli(&["status"]);
    assert!(closed_status.contains("closed"));
}

#[test]
fn handles_unborn_repo_linked_worktrees_and_preserves_existing_invariants() {
    let _data_guard = DataDirGuard::new();

    // 1. Unborn repo (0 commits)
    let unborn = TempDir::new().expect("create unborn temp repo");
    git(unborn.path(), &["init", "-b", "main"]);
    let unborn_repo = GitRepo::open(unborn.path()).expect("open unborn repo");
    assert!(unborn_repo.is_unborn());
    let unborn_store = RunStore::open(&unborn_repo).expect("open unborn run store");
    let unborn_meta = unborn_store
        .start_or_resume(None, None)
        .expect("start run on unborn repo");
    assert_eq!(unborn_meta.branch, "main");
    let unborn_cfg = InvariantsConfig::load_from_rev(&unborn_repo, &unborn_meta.base_sha)
        .expect("load default config on unborn repo");
    assert_eq!(unborn_cfg, InvariantsConfig::default());

    // 2. write_default preserves already-customized invariants.toml
    let repo_dir = init_git_repo();
    let nw_dir = repo_dir.path().join(".nightwatch");
    fs::create_dir_all(&nw_dir).expect("create .nightwatch");
    fs::write(
        nw_dir.join("invariants.toml"),
        "[commit]\nmax_changed_lines = 123\n",
    )
    .expect("write custom invariants");
    InvariantsConfig::write_default(repo_dir.path())
        .expect("write_default should be non-destructive");
    let preserved = fs::read_to_string(nw_dir.join("invariants.toml")).expect("read preserved");
    assert!(preserved.contains("max_changed_lines = 123"));

    // 3. Linked worktrees share common repo dir but maintain isolated runs
    let wt_parent = TempDir::new().expect("create wt parent");
    let wt_dir = wt_parent.path().join("feat-wt");
    git(
        repo_dir.path(),
        &[
            "worktree",
            "add",
            "-b",
            "feat/linked",
            wt_dir.to_str().expect("utf8 path"),
        ],
    );

    let main_repo = GitRepo::open(repo_dir.path()).expect("open main worktree");
    let linked_repo = GitRepo::open(&wt_dir).expect("open linked worktree");
    assert_eq!(main_repo.common_git_dir(), linked_repo.common_git_dir());
    assert_ne!(main_repo.worktree_id(), linked_repo.worktree_id());
    assert_eq!(linked_repo.branch_name(), "feat/linked");

    let main_store = RunStore::open(&main_repo).expect("open main store");
    let linked_store = RunStore::open(&linked_repo).expect("open linked store");
    assert_ne!(main_store.run_dir(), linked_store.run_dir());
    // Same repo-hash directory parent (repos/<repo-hash>/runs/...)
    assert_eq!(
        main_store.run_dir().parent(),
        linked_store.run_dir().parent()
    );

    let main_meta = main_store
        .start_or_resume(None, Some("#10"))
        .expect("start main run");
    let linked_meta = linked_store
        .start_or_resume(None, Some("#11"))
        .expect("start linked run");
    assert_ne!(main_meta.run_id, linked_meta.run_id);
    assert_eq!(main_meta.issue.as_deref(), Some("#10"));
    assert_eq!(linked_meta.issue.as_deref(), Some("#11"));
}

#[test]
fn resolves_base_override_refs_to_pinned_sha_and_rejects_invalid_revs() {
    let data_guard = DataDirGuard::new();
    let repo_dir = init_git_repo();
    let c1 = git(repo_dir.path(), &["rev-parse", "HEAD"]);

    fs::write(repo_dir.path().join("second.rs"), "pub fn s() {}\n").expect("write second.rs");
    git(repo_dir.path(), &["add", "second.rs"]);
    git(repo_dir.path(), &["commit", "-m", "feat: second"]);

    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    let store = RunStore::open(&repo).expect("open store");

    // Symbolic relative ref `HEAD~1` resolves to canonical commit SHA c1
    let meta = store
        .start_or_resume(Some("HEAD~1"), Some("#20"))
        .expect("start run with HEAD~1");
    assert_eq!(meta.base_sha, c1);

    // Further commits do not drift the stored base_sha
    fs::write(repo_dir.path().join("third.rs"), "pub fn t() {}\n").expect("write third.rs");
    git(repo_dir.path(), &["add", "third.rs"]);
    git(repo_dir.path(), &["commit", "-m", "feat: third"]);
    let reloaded = store
        .active_meta()
        .expect("load active meta")
        .expect("meta exists");
    assert_eq!(reloaded.base_sha, c1);

    // Close and verify invalid/flag-like base_override fails without creating a new active run
    store.close_active().expect("close run");

    let bogus_err = store
        .start_or_resume(Some("bogus-nonexistent-ref"), None)
        .expect_err("bogus ref must fail");
    assert!(
        matches!(bogus_err, NightwatchError::Git(_)),
        "expected Git error, got {bogus_err:?}"
    );

    let flag_err = store
        .start_or_resume(Some("--verify"), None)
        .expect_err("flag-like ref must fail");
    assert!(
        matches!(flag_err, NightwatchError::Git(_)),
        "expected Git error, got {flag_err:?}"
    );

    // Closed run remains closed (failed start did not create or overwrite active meta)
    let still_closed = store
        .active_meta()
        .expect("read meta")
        .expect("archived meta still closed");
    assert!(still_closed.closed_at.is_some());

    // CLI fails cleanly with non-zero status on invalid --base
    let bin = env!("CARGO_BIN_EXE_nightwatch");
    let out = Command::new(bin)
        .current_dir(repo_dir.path())
        .env("NIGHTWATCH_DATA_DIR", data_guard.path())
        .args(["run", "start", "--base", "bogus"])
        .output()
        .expect("run nightwatch");
    assert!(!out.status.success());

    // Explicit EMPTY_TREE_SHA is accepted as valid base_override
    let empty_meta = store
        .start_or_resume(Some(EMPTY_TREE_SHA), None)
        .expect("EMPTY_TREE_SHA should be accepted");
    assert_eq!(empty_meta.base_sha, EMPTY_TREE_SHA);
}

#[test]
fn rejects_conflicting_base_override_or_issue_when_resuming_active_run() {
    let _data_guard = DataDirGuard::new();
    let repo_dir = init_git_repo();
    let c1 = git(repo_dir.path(), &["rev-parse", "HEAD"]);

    fs::write(repo_dir.path().join("second.rs"), "pub fn s() {}\n").expect("write second.rs");
    git(repo_dir.path(), &["add", "second.rs"]);
    git(repo_dir.path(), &["commit", "-m", "feat: second"]);
    let c2 = git(repo_dir.path(), &["rev-parse", "HEAD"]);

    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    let store = RunStore::open(&repo).expect("open store");

    // Start run at c1 with no issue bound yet
    let initial = store
        .start_or_resume(Some(&c1), None)
        .expect("start initial run");
    assert_eq!(initial.base_sha, c1);
    assert_eq!(initial.issue, None);

    // Conflicting base_override must fail atomically without binding the issue
    let base_conflict = store
        .start_or_resume(Some(&c2), Some("#42"))
        .expect_err("conflicting base_override must fail");
    assert!(
        matches!(base_conflict, NightwatchError::RunStore(_)),
        "expected RunStore error, got {base_conflict:?}"
    );
    let after_failed = store
        .active_meta()
        .expect("read meta")
        .expect("meta exists");
    assert_eq!(after_failed.base_sha, c1);
    assert_eq!(after_failed.issue, None);

    // Resuming with matching short SHA and setting previously unset issue succeeds
    let short_c1 = &c1[..7];
    let bound = store
        .start_or_resume(Some(short_c1), Some("#42"))
        .expect("matching short SHA and unset issue should succeed");
    assert_eq!(bound.base_sha, c1);
    assert_eq!(bound.issue.as_deref(), Some("#42"));

    // Resuming with identical resolved ref ("HEAD~1" == c1) and identical issue succeeds
    let same = store
        .start_or_resume(Some("HEAD~1"), Some("#42"))
        .expect("equivalent base ref and equal issue should succeed");
    assert_eq!(same.base_sha, c1);
    assert_eq!(same.issue.as_deref(), Some("#42"));

    // Resuming with None keeps base_sha and issue pinned
    let plain_resume = store
        .start_or_resume(None, None)
        .expect("plain resume should succeed");
    assert_eq!(plain_resume.base_sha, c1);
    assert_eq!(plain_resume.issue.as_deref(), Some("#42"));

    // Resuming with a different issue must fail
    let issue_conflict = store
        .start_or_resume(None, Some("#99"))
        .expect_err("conflicting issue must fail");
    assert!(
        matches!(issue_conflict, NightwatchError::RunStore(_)),
        "expected RunStore error, got {issue_conflict:?}"
    );

    let final_meta = store
        .active_meta()
        .expect("read meta")
        .expect("meta exists");
    assert_eq!(final_meta.base_sha, c1);
    assert_eq!(final_meta.issue.as_deref(), Some("#42"));
}

#[test]
fn defaults_run_store_to_common_git_dir_when_data_dir_unset() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    struct ResetEnv(Option<std::ffi::OsString>);
    impl Drop for ResetEnv {
        fn drop(&mut self) {
            match &self.0 {
                Some(v) => std::env::set_var("NIGHTWATCH_DATA_DIR", v),
                None => std::env::remove_var("NIGHTWATCH_DATA_DIR"),
            }
        }
    }
    let _reset = ResetEnv(std::env::var_os("NIGHTWATCH_DATA_DIR"));
    std::env::remove_var("NIGHTWATCH_DATA_DIR");

    let repo_dir = init_git_repo();
    let repo = GitRepo::open(repo_dir.path()).expect("open repo");

    let expected_root = repo.common_git_dir().join("nightwatch");
    let resolved = RunStore::resolve_data_root_for(&repo).expect("resolve data root for repo");
    assert_eq!(resolved, expected_root);

    let store = RunStore::open(&repo).expect("open store");
    assert!(
        store.run_dir().starts_with(&expected_root),
        "run_dir {} should live under {}",
        store.run_dir().display(),
        expected_root.display()
    );
    store
        .start_or_resume(None, Some("#17"))
        .expect("start run inside .git/nightwatch");
    assert!(git(repo_dir.path(), &["status", "--porcelain"]).is_empty());
}
