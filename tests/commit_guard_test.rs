use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::{Mutex, MutexGuard};

use nightwatch::commit_guard::{check_commit_message, check_commit_size, install_git_hooks};
use nightwatch::config::{InvariantsConfig, INVARIANTS_REL_PATH};
use nightwatch::git::{DiffFile, DiffStatus, GitRepo};
use nightwatch::model::{FindingCategory, Severity};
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
    git(dir.path(), &["commit", "-m", "chore: initial commit (#1)"]);
    dir
}

fn make_diff_file(path: &str, added: usize, removed: usize, is_binary: bool) -> DiffFile {
    DiffFile {
        path: path.to_string(),
        old_path: None,
        status: DiffStatus::Modified,
        is_binary,
        added_lines: added,
        removed_lines: removed,
        hunks: Vec::new(),
    }
}

#[test]
fn excludes_lockfiles_from_commit_size_and_blocks_oversized_code_commits() {
    let mut config = InvariantsConfig::default();
    config.commit.exclude_globs = vec!["generated/**".to_string(), "*.snap".to_string()];

    let safe_diff = vec![
        make_diff_file("Cargo.lock", 2000, 500, false),
        make_diff_file("frontend/package-lock.json", 1500, 0, false),
        make_diff_file("pnpm-lock.yaml", 1200, 0, false),
        make_diff_file("yarn.lock", 900, 0, false),
        make_diff_file("public/assets/app.min.js", 1000, 0, false),
        make_diff_file("public/assets/styles.min.css", 800, 0, false),
        make_diff_file("assets/logo.png", 0, 0, true),
        make_diff_file("generated/schema.rs", 1500, 0, false),
        make_diff_file("tests/snapshots/ui.snap", 700, 0, false),
        make_diff_file("src/a.rs", 15, 5, false),
    ];
    let findings = check_commit_size(&config, &safe_diff);
    assert!(
        findings.is_empty(),
        "expected lockfiles/minified/binary/excluded files to be ignored, got: {findings:?}"
    );

    // Non-blocking warning above warn_lines (400) and <= max_changed_lines (800)
    let warn_diff = vec![make_diff_file("src/medium.rs", 350, 100, false)];
    let warn_findings = check_commit_size(&config, &warn_diff);
    assert_eq!(warn_findings.len(), 1);
    assert_eq!(warn_findings[0].rule_id, "commit-size-warn");
    assert_eq!(warn_findings[0].severity, Severity::Medium);
    assert_eq!(warn_findings[0].category, FindingCategory::CommitHygiene);
    assert!(!warn_findings[0].severity.is_blocking());

    // Blocking error above max_changed_lines (800)
    let oversized_diff = vec![make_diff_file("src/big.rs", 900, 0, false)];
    let big_findings = check_commit_size(&config, &oversized_diff);
    assert_eq!(big_findings.len(), 1);
    assert_eq!(big_findings[0].rule_id, "commit-too-large");
    assert_eq!(big_findings[0].severity, Severity::High);
    assert_eq!(big_findings[0].category, FindingCategory::CommitHygiene);
    assert!(big_findings[0].severity.is_blocking());

    // File count caps also respect exclusions and trigger warn/high accurately
    let mut many_excluded_only = Vec::new();
    for idx in 0..30 {
        many_excluded_only.push(make_diff_file(&format!("assets/img-{idx}.png"), 0, 0, true));
    }
    many_excluded_only.push(make_diff_file("src/ok.rs", 5, 0, false));
    assert!(check_commit_size(&config, &many_excluded_only).is_empty());

    let many_warn_files: Vec<DiffFile> = (0..13)
        .map(|idx| make_diff_file(&format!("src/f{idx}.rs"), 2, 0, false))
        .collect();
    let warn_file_findings = check_commit_size(&config, &many_warn_files);
    assert_eq!(warn_file_findings.len(), 1);
    assert_eq!(warn_file_findings[0].rule_id, "commit-size-warn");
    assert_eq!(warn_file_findings[0].severity, Severity::Medium);

    let many_max_files: Vec<DiffFile> = (0..26)
        .map(|idx| make_diff_file(&format!("src/f{idx}.rs"), 2, 0, false))
        .collect();
    let max_file_findings = check_commit_size(&config, &many_max_files);
    assert_eq!(max_file_findings.len(), 1);
    assert_eq!(max_file_findings[0].rule_id, "commit-too-large");
    assert_eq!(max_file_findings[0].severity, Severity::High);
}

#[test]
fn validates_github_regex_and_local_markdown_issue_references() {
    let repo_dir = init_git_repo();
    let repo_root = repo_dir.path();

    // 1. github_gitlab mode
    let gh_cfg = InvariantsConfig::default();
    let missing = check_commit_message(repo_root, &gh_cfg, None, "feat: add login");
    assert_eq!(missing.len(), 1);
    assert!(missing[0].severity.is_blocking());
    assert_eq!(missing[0].category, FindingCategory::CommitHygiene);

    // Git comment lines starting with '#' must be ignored even if they mention '#42'
    let only_in_comment = check_commit_message(
        repo_root,
        &gh_cfg,
        None,
        "feat: add login\n# On branch feat/#42\n# Please enter the commit message.\n",
    );
    assert_eq!(
        only_in_comment.len(),
        1,
        "git comment lines must not satisfy issue reference"
    );

    // Inline '#42' on a non-comment line with trailing git comments must pass
    let valid_gh = check_commit_message(
        repo_root,
        &gh_cfg,
        None,
        "feat: add login (#42)\n\n# Please enter the commit message.\n# Changes to be committed:\n",
    );
    assert!(valid_gh.is_empty(), "expected pass, got: {valid_gh:?}");

    // 2. regex mode
    let mut regex_cfg = InvariantsConfig::default();
    regex_cfg.tracker.mode = "regex".to_string();
    regex_cfg.tracker.pattern = Some(r"[A-Z]{2,10}-\d+".to_string());

    let bad_regex = check_commit_message(repo_root, &regex_cfg, None, "feat: add login (#42)");
    assert_eq!(bad_regex.len(), 1);
    assert!(bad_regex[0].severity.is_blocking());

    let ok_regex = check_commit_message(repo_root, &regex_cfg, None, "feat: add login [PROJ-42]");
    assert!(ok_regex.is_empty(), "expected pass, got: {ok_regex:?}");

    // 3. local_markdown mode
    let mut md_cfg = InvariantsConfig::default();
    md_cfg.tracker.mode = "local_markdown".to_string();

    let missing_md =
        check_commit_message(repo_root, &md_cfg, None, "feat: auth [docs/tasks/auth.md]");
    assert_eq!(
        missing_md.len(),
        1,
        "expected failure when docs/tasks/auth.md does not exist"
    );
    assert!(missing_md[0].severity.is_blocking());

    // Create outside .md file and verify path traversal / absolute / symlink escape are rejected
    let outside_dir = TempDir::new().expect("create outside dir");
    let outside_md = outside_dir.path().join("outside.md");
    fs::write(&outside_md, "# Outside\n").expect("write outside md");

    let traversal = check_commit_message(repo_root, &md_cfg, None, "feat: auth [../outside.md]");
    assert_eq!(traversal.len(), 1, "path traversal must be rejected");

    let abs_msg = format!("feat: auth [{}]", outside_md.display());
    let abs_res = check_commit_message(repo_root, &md_cfg, None, &abs_msg);
    assert_eq!(abs_res.len(), 1, "absolute md path must be rejected");

    #[cfg(unix)]
    {
        fs::create_dir_all(repo_root.join("docs/tasks")).expect("mkdir docs/tasks");
        let escape_link = repo_root.join("docs/tasks/escape.md");
        std::os::unix::fs::symlink(&outside_md, &escape_link).expect("symlink outside");
        let sym_res = check_commit_message(
            repo_root,
            &md_cfg,
            None,
            "feat: auth [docs/tasks/escape.md]",
        );
        assert_eq!(
            sym_res.len(),
            1,
            "symlink escaping repo_root must be rejected"
        );
    }

    // Create the valid local markdown file inside repo_root
    fs::create_dir_all(repo_root.join("docs/tasks")).expect("mkdir docs/tasks");
    fs::write(repo_root.join("docs/tasks/auth.md"), "# Auth Task\n").expect("write auth.md");

    let valid_md = check_commit_message(
        repo_root,
        &md_cfg,
        None,
        "feat: auth [docs/tasks/auth.md]\n# Changes to be committed:\n",
    );
    assert!(valid_md.is_empty(), "expected pass, got: {valid_md:?}");

    let md_only_in_comment = check_commit_message(
        repo_root,
        &md_cfg,
        None,
        "feat: auth\n#\tmodified: docs/tasks/auth.md\n",
    );
    assert_eq!(
        md_only_in_comment.len(),
        1,
        "md path in git comment line must be ignored"
    );

    // 4. Branch scope issue binding (run_issue)
    let wrong_issue =
        check_commit_message(repo_root, &gh_cfg, Some("#42"), "feat: add login (#99)");
    assert_eq!(wrong_issue.len(), 1);
    assert!(wrong_issue[0].severity.is_blocking());

    // Must not falsely match #420 as #42
    let prefix_issue =
        check_commit_message(repo_root, &gh_cfg, Some("#42"), "feat: add login (#420)");
    assert_eq!(prefix_issue.len(), 1, "#420 must not satisfy bound #42");

    let right_issue = check_commit_message(
        repo_root,
        &gh_cfg,
        Some("#42"),
        "feat: add login (#42, related #99)",
    );
    assert!(
        right_issue.is_empty(),
        "expected pass, got: {right_issue:?}"
    );

    let wrong_md_issue = check_commit_message(
        repo_root,
        &md_cfg,
        Some("docs/tasks/other.md"),
        "feat: auth [docs/tasks/auth.md]",
    );
    assert_eq!(wrong_md_issue.len(), 1);

    let right_md_issue = check_commit_message(
        repo_root,
        &md_cfg,
        Some("docs/tasks/auth.md"),
        "feat: auth [./docs/tasks/auth.md]",
    );
    assert!(
        right_md_issue.is_empty(),
        "expected pass, got: {right_md_issue:?}"
    );

    // 5. Optional opt-out via require_issue_ref = false when run is unbound
    let mut opt_out = InvariantsConfig::default();
    opt_out.tracker.require_issue_ref = false;
    assert!(check_commit_message(repo_root, &opt_out, None, "chore: quick cleanup").is_empty());
}

#[test]
fn installs_pre_commit_and_commit_msg_hooks_idempotently() {
    let repo_dir = init_git_repo();
    let hooks_dir = repo_dir.path().join(".git/hooks");
    fs::create_dir_all(&hooks_dir).expect("mkdir hooks");

    // Pre-populate pre-commit with an existing user hook
    let pre_commit_path = hooks_dir.join("pre-commit");
    fs::write(&pre_commit_path, "#!/bin/sh\necho \"custom user hook\"\n")
        .expect("write existing pre-commit");

    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    install_git_hooks(&repo).expect("first hook install");
    let first_pre = fs::read_to_string(&pre_commit_path).expect("read pre-commit");
    let commit_msg_path = hooks_dir.join("commit-msg");
    let first_msg = fs::read_to_string(&commit_msg_path).expect("read commit-msg");

    // Second install must be idempotent
    install_git_hooks(&repo).expect("second hook install");
    let second_pre = fs::read_to_string(&pre_commit_path).expect("read pre-commit again");
    let second_msg = fs::read_to_string(&commit_msg_path).expect("read commit-msg again");

    assert_eq!(first_pre, second_pre);
    assert_eq!(first_msg, second_msg);

    assert!(second_pre.contains("echo \"custom user hook\""));
    assert_eq!(second_pre.matches("# >>> nightwatch").count(), 1);
    assert_eq!(second_pre.matches("# <<< nightwatch").count(), 1);
    assert!(second_pre.contains("command -v nightwatch"));
    assert!(second_pre.contains("nightwatch hook pre-commit"));

    assert_eq!(second_msg.matches("# >>> nightwatch").count(), 1);
    assert_eq!(second_msg.matches("# <<< nightwatch").count(), 1);
    assert!(second_msg.contains("command -v nightwatch"));
    assert!(second_msg.contains("nightwatch hook commit-msg \"$1\""));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let pre_mode = fs::metadata(&pre_commit_path)
            .expect("stat pre-commit")
            .permissions()
            .mode();
        let msg_mode = fs::metadata(&commit_msg_path)
            .expect("stat commit-msg")
            .permissions()
            .mode();
        assert_eq!(pre_mode & 0o777, 0o755);
        assert_eq!(msg_mode & 0o777, 0o755);
    }

    // Verify core.hooksPath support
    git(repo_dir.path(), &["config", "core.hooksPath", ".githooks"]);
    let custom_repo = GitRepo::open(repo_dir.path()).expect("reopen repo with hooksPath");
    install_git_hooks(&custom_repo).expect("install to core.hooksPath");
    assert!(repo_dir.path().join(".githooks/pre-commit").exists());
    assert!(repo_dir.path().join(".githooks/commit-msg").exists());

    // Verify linked Git worktree support resolves to shared common hooks dir
    git(repo_dir.path(), &["config", "--unset", "core.hooksPath"]);
    let wt_parent = TempDir::new().expect("wt parent");
    let wt_path = wt_parent.path().join("linked-wt");
    git(
        repo_dir.path(),
        &[
            "worktree",
            "add",
            "-b",
            "feat/wt",
            wt_path.to_str().unwrap(),
        ],
    );
    let wt_repo = GitRepo::open(&wt_path).expect("open linked worktree");
    install_git_hooks(&wt_repo).expect("install hooks from linked worktree");
    assert!(hooks_dir.join("pre-commit").exists());
    assert!(hooks_dir.join("commit-msg").exists());
}

#[test]
fn cli_init_hooks_and_git_hooks_enforce_commit_hygiene_and_run_isolation() {
    let data_guard = DataDirGuard::new();
    let repo_dir = init_git_repo();
    let bin = Path::new(env!("CARGO_BIN_EXE_nightwatch"));
    let bin_dir = bin.parent().expect("bin parent dir");

    // Pre-commit invariants with tight line cap so we can test staged blocking
    fs::create_dir_all(repo_dir.path().join(".nightwatch")).expect("mkdir .nightwatch");
    fs::write(
        repo_dir.path().join(INVARIANTS_REL_PATH),
        "[commit]\nwarn_lines = 5\nmax_changed_lines = 10\n",
    )
    .expect("write invariants");
    git(repo_dir.path(), &["add", INVARIANTS_REL_PATH]);
    git(
        repo_dir.path(),
        &["commit", "-m", "chore: add invariants (#1)"],
    );

    // `nightwatch init --hooks` installs hooks without overwriting existing invariants.toml
    let init_out = Command::new(bin)
        .current_dir(repo_dir.path())
        .env("NIGHTWATCH_DATA_DIR", data_guard.path())
        .args(["init", "--hooks"])
        .output()
        .expect("run init --hooks");
    assert!(
        init_out.status.success(),
        "init --hooks failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    assert!(repo_dir.path().join(".git/hooks/pre-commit").exists());
    assert!(repo_dir.path().join(".git/hooks/commit-msg").exists());
    let inv_content =
        fs::read_to_string(repo_dir.path().join(INVARIANTS_REL_PATH)).expect("read invariants");
    assert!(inv_content.contains("max_changed_lines = 10"));

    // Start run bound to issue "#42"
    let start_out = Command::new(bin)
        .current_dir(repo_dir.path())
        .env("NIGHTWATCH_DATA_DIR", data_guard.path())
        .args(["run", "start", "--issue", "#42"])
        .output()
        .expect("run start");
    assert!(start_out.status.success());

    // Stage an oversized diff (15 lines > max_changed_lines 10) -> hook pre-commit blocks
    let big_src: String = (0..15).map(|i| format!("let x{i} = {i};\n")).collect();
    fs::write(repo_dir.path().join("big.rs"), big_src).expect("write big.rs");
    git(repo_dir.path(), &["add", "big.rs"]);

    let pre_fail = Command::new(bin)
        .current_dir(repo_dir.path())
        .env("NIGHTWATCH_DATA_DIR", data_guard.path())
        .args(["hook", "pre-commit"])
        .output()
        .expect("run hook pre-commit");
    assert!(
        !pre_fail.status.success(),
        "expected oversized staged diff to block pre-commit"
    );

    // Replace with small diff (3 lines <= 10) -> hook pre-commit passes
    fs::write(repo_dir.path().join("big.rs"), "let a = 1;\nlet b = 2;\n").expect("shrink big.rs");
    git(repo_dir.path(), &["add", "big.rs"]);

    let pre_ok = Command::new(bin)
        .current_dir(repo_dir.path())
        .env("NIGHTWATCH_DATA_DIR", data_guard.path())
        .args(["hook", "pre-commit"])
        .output()
        .expect("run hook pre-commit");
    assert!(
        pre_ok.status.success(),
        "expected small staged diff to pass pre-commit, stderr: {}",
        String::from_utf8_lossy(&pre_ok.stderr)
    );

    // Test real `git commit` invoking installed hooks via PATH!
    let orig_path = std::env::var_os("PATH").unwrap_or_default();
    let mut joined_paths = vec![bin_dir.to_path_buf()];
    joined_paths.extend(std::env::split_paths(&orig_path));
    let test_path = std::env::join_paths(joined_paths).expect("join PATH");

    // Wrong issue (#99 instead of bound #42) must block `git commit`
    let bad_commit = Command::new("git")
        .current_dir(repo_dir.path())
        .env("PATH", &test_path)
        .env("NIGHTWATCH_DATA_DIR", data_guard.path())
        .args(["commit", "-m", "feat: add values (#99)"])
        .output()
        .expect("git commit bad issue");
    assert!(
        !bad_commit.status.success(),
        "git commit with wrong bound issue should be blocked by commit-msg hook"
    );

    // Correct issue (#42) succeeds!
    let good_commit = Command::new("git")
        .current_dir(repo_dir.path())
        .env("PATH", &test_path)
        .env("NIGHTWATCH_DATA_DIR", data_guard.path())
        .args(["commit", "-m", "feat: add values (#42)"])
        .output()
        .expect("git commit good issue");
    assert!(
        good_commit.status.success(),
        "git commit with bound issue #42 should pass hooks, stderr: {}",
        String::from_utf8_lossy(&good_commit.stderr)
    );

    // Close run; subsequent commit with #99 must NOT still enforce closed run's #42!
    let close_out = Command::new(bin)
        .current_dir(repo_dir.path())
        .env("NIGHTWATCH_DATA_DIR", data_guard.path())
        .args(["run", "close"])
        .output()
        .expect("run close");
    assert!(close_out.status.success());

    fs::write(repo_dir.path().join("next.rs"), "let c = 3;\n").expect("write next.rs");
    git(repo_dir.path(), &["add", "next.rs"]);
    let after_close_commit = Command::new("git")
        .current_dir(repo_dir.path())
        .env("PATH", &test_path)
        .env("NIGHTWATCH_DATA_DIR", data_guard.path())
        .args(["commit", "-m", "feat: next task (#99)"])
        .output()
        .expect("git commit after run close");
    assert!(
        after_close_commit.status.success(),
        "closed run issue must not block new commits, stderr: {}",
        String::from_utf8_lossy(&after_close_commit.stderr)
    );
}

#[test]
fn handles_staged_baseline_warnings_marker_preservation_and_config_errors() {
    let data_guard = DataDirGuard::new();
    let repo_dir = init_git_repo();
    let bin = Path::new(env!("CARGO_BIN_EXE_nightwatch"));

    // Configure local_markdown mode and tight warn threshold
    fs::create_dir_all(repo_dir.path().join(".nightwatch")).expect("mkdir .nightwatch");
    fs::write(
        repo_dir.path().join(INVARIANTS_REL_PATH),
        "[commit]\nwarn_lines = 4\nmax_changed_lines = 20\n\n[tracker]\nmode = \"local_markdown\"\n",
    )
    .expect("write invariants");
    fs::create_dir_all(repo_dir.path().join("docs/tasks")).expect("mkdir docs/tasks");
    fs::write(repo_dir.path().join("docs/tasks/TASK-01.md"), "# Task 01\n").expect("write md");
    git(repo_dir.path(), &["add", "."]);
    git(repo_dir.path(), &["commit", "-m", "chore: setup (#1)"]);

    // Unstaged secret literal must NOT block `hook pre-commit` (staged_only = true)
    let fake_sk = format!("sk-{}", "abcdefghijklmnopqrstuvwxyz0123456789");
    fs::write(
        repo_dir.path().join("unstaged.rs"),
        format!("const K: &str = \"{fake_sk}\";\n"),
    )
    .expect("write unstaged secret");

    // Stage 6 lines (> warn_lines 4, <= max_changed_lines 20) -> Medium warning, exit 0!
    let warn_src: String = (0..6).map(|i| format!("let v{i} = {i};\n")).collect();
    fs::write(repo_dir.path().join("warn.rs"), warn_src).expect("write warn.rs");
    git(repo_dir.path(), &["add", "warn.rs"]);

    let warn_out = Command::new(bin)
        .current_dir(repo_dir.path())
        .env("NIGHTWATCH_DATA_DIR", data_guard.path())
        .args(["hook", "pre-commit"])
        .output()
        .expect("run hook pre-commit for warning");
    assert!(
        warn_out.status.success(),
        "Medium commit-size-warn must not block commit, stderr: {}",
        String::from_utf8_lossy(&warn_out.stderr)
    );
    let warn_stderr = String::from_utf8_lossy(&warn_out.stderr);
    assert!(
        warn_stderr.contains("commit-size-warn"),
        "expected commit-size-warn diagnostic in stderr, got: {warn_stderr}"
    );

    // Now stage the secret literal -> `hook pre-commit` blocks on baseline `secret-literal`
    git(repo_dir.path(), &["add", "unstaged.rs"]);
    let secret_out = Command::new(bin)
        .current_dir(repo_dir.path())
        .env("NIGHTWATCH_DATA_DIR", data_guard.path())
        .args(["hook", "pre-commit"])
        .output()
        .expect("run hook pre-commit for staged secret");
    assert!(
        !secret_out.status.success(),
        "staged secret literal must block pre-commit"
    );
    let secret_stderr = String::from_utf8_lossy(&secret_out.stderr);
    assert!(
        secret_stderr.contains("secret-literal"),
        "expected secret-literal finding in stderr, got: {secret_stderr}"
    );

    // Test `hook commit-msg` CLI directly in local_markdown mode with git comments
    let msg_file = repo_dir.path().join("MSG_TEST");
    fs::write(
        &msg_file,
        "feat: task 1 [docs/tasks/TASK-01.md#section]\n# On branch feat\n",
    )
    .expect("write MSG_TEST");
    let msg_ok = Command::new(bin)
        .current_dir(repo_dir.path())
        .env("NIGHTWATCH_DATA_DIR", data_guard.path())
        .args(["hook", "commit-msg", msg_file.to_str().unwrap()])
        .output()
        .expect("run hook commit-msg ok");
    assert!(
        msg_ok.status.success(),
        "expected valid local_markdown commit-msg to succeed, stderr: {}",
        String::from_utf8_lossy(&msg_ok.stderr)
    );

    fs::write(
        &msg_file,
        "feat: missing\n# modified: docs/tasks/TASK-01.md\n",
    )
    .expect("write MSG_TEST comment-only");
    let msg_fail = Command::new(bin)
        .current_dir(repo_dir.path())
        .env("NIGHTWATCH_DATA_DIR", data_guard.path())
        .args(["hook", "commit-msg", msg_file.to_str().unwrap()])
        .output()
        .expect("run hook commit-msg fail");
    assert!(
        !msg_fail.status.success(),
        "expected comment-only md path to fail commit-msg"
    );

    // local_markdown with task ID regex pattern resolves docs/tasks/TASK-01.md even when
    // incidental .md paths (like README.md) are also mentioned in the commit message
    let mut task_id_cfg = InvariantsConfig::default();
    task_id_cfg.tracker.mode = "local_markdown".to_string();
    task_id_cfg.tracker.pattern = Some(r"TASK-\d+".to_string());
    assert!(check_commit_message(
        repo_dir.path(),
        &task_id_cfg,
        Some("TASK-01"),
        "feat: finish TASK-01"
    )
    .is_empty());
    assert!(check_commit_message(
        repo_dir.path(),
        &task_id_cfg,
        Some("TASK-01"),
        "feat: finish TASK-01 (updated README.md)"
    )
    .is_empty());

    // Invalid regex and unsupported tracker mode emit blocking findings instead of panicking
    let mut bad_regex_cfg = InvariantsConfig::default();
    bad_regex_cfg.tracker.mode = "regex".to_string();
    bad_regex_cfg.tracker.pattern = Some("[unclosed".to_string());
    let bad_regex_findings =
        check_commit_message(repo_dir.path(), &bad_regex_cfg, None, "feat: PROJ-1");
    assert_eq!(bad_regex_findings.len(), 1);
    assert!(bad_regex_findings[0].severity.is_blocking());

    let mut unknown_mode_cfg = InvariantsConfig::default();
    unknown_mode_cfg.tracker.mode = "unsupported_tracker".to_string();
    let unknown_findings =
        check_commit_message(repo_dir.path(), &unknown_mode_cfg, None, "feat: (#1)");
    assert_eq!(unknown_findings.len(), 1);
    assert!(unknown_findings[0].severity.is_blocking());

    // Hook preservation around both prefix and suffix user blocks, plus malformed marker error
    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    let pre_hook = repo_dir.path().join(".git/hooks/pre-commit");
    fs::create_dir_all(pre_hook.parent().unwrap()).expect("mkdir hooks");
    fs::write(
        &pre_hook,
        "#!/bin/sh\necho before\n# >>> nightwatch\n# stale\n# <<< nightwatch\necho after\n",
    )
    .expect("write pre-commit with prefix and suffix");
    install_git_hooks(&repo).expect("reinstall over existing block");
    let updated = fs::read_to_string(&pre_hook).expect("read updated hook");
    assert!(updated.contains("echo before"));
    assert!(updated.contains("echo after"));
    assert!(!updated.contains("# stale"));
    assert_eq!(updated.matches("# >>> nightwatch").count(), 1);

    fs::write(&pre_hook, "#!/bin/sh\n# >>> nightwatch\necho unclosed\n")
        .expect("write unclosed marker");
    assert!(
        install_git_hooks(&repo).is_err(),
        "unclosed nightwatch marker must return an error instead of corrupting hook"
    );
}
