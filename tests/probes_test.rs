use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::{Mutex, MutexGuard};

use nightwatch::config::INVARIANTS_REL_PATH;
use nightwatch::git::GitRepo;
use nightwatch::model::{FindingCategory, Severity};
use nightwatch::probes::{compute_tree_hash, run_probes, run_probes_with_options};
use nightwatch::run_store::RunStore;
use tempfile::TempDir;

static ENV_MUTEX: Mutex<()> = Mutex::new(());

struct EnvGuard {
    _lock: MutexGuard<'static, ()>,
    _dir: TempDir,
    saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
}

impl EnvGuard {
    fn new_with_data_dir(vars: &[(&'static str, Option<&str>)]) -> Self {
        let lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TempDir::new().expect("temp dir");
        let data_dir = dir.path().join("nw-data");
        let mut saved = vec![(
            "NIGHTWATCH_DATA_DIR",
            std::env::var_os("NIGHTWATCH_DATA_DIR"),
        )];
        std::env::set_var("NIGHTWATCH_DATA_DIR", &data_dir);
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

    fn data_dir(&self) -> std::path::PathBuf {
        self._dir.path().join("nw-data")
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

fn init_rust_probe_repo(
    cargo_toml: &str,
    lib_rs: &str,
    invariants_toml: &str,
    gitignore: Option<&str>,
) -> TempDir {
    let dir = TempDir::new().expect("temp dir");
    git(dir.path(), &["init", "-b", "main"]);
    git(dir.path(), &["config", "user.name", "Nightwatch Test"]);
    git(
        dir.path(),
        &["config", "user.email", "test@nightwatch.local"],
    );

    if let Some(ignore) = gitignore {
        fs::write(dir.path().join(".gitignore"), ignore).expect("write .gitignore");
    }
    fs::write(dir.path().join("Cargo.toml"), cargo_toml).expect("write Cargo.toml");
    fs::create_dir_all(dir.path().join("src")).expect("create src dir");
    fs::write(dir.path().join("src/lib.rs"), lib_rs).expect("write src/lib.rs");

    let inv_path = dir.path().join(INVARIANTS_REL_PATH);
    fs::create_dir_all(inv_path.parent().unwrap()).expect("create .nightwatch");
    fs::write(&inv_path, invariants_toml).expect("write invariants.toml");

    git(dir.path(), &["add", "-A"]);
    git(dir.path(), &["commit", "-m", "chore: initial repo (#14)"]);
    dir
}

#[test]
fn probes_load_commands_from_base_sha_clean_up_raii_worktree_and_set_rust_target_cache() {
    let data_guard = EnvGuard::new_with_data_dir(&[("CARGO_TARGET_DIR", None)]);
    let data_dir = data_guard.data_dir();

    let cargo_toml = r#"[package]
name = "probe_sample"
version = "0.1.0"
edition = "2021"
"#;
    let lib_rs = r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    #[test]
    fn failing_baseline() {
        assert_eq!(1, 2);
    }
}
"#;
    let base_invariants = r#"[probes]
test_command = "cargo test --offline"
timeout_secs = 60
"#;

    let repo_dir = init_rust_probe_repo(cargo_toml, lib_rs, base_invariants, None);
    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    let store = RunStore::open(&repo).expect("open run store");
    store.start_or_resume(None, Some("14")).expect("start run");

    // Tamper with working-tree .nightwatch/invariants.toml to a passing command; probe must ignore it.
    fs::write(
        repo_dir.path().join(INVARIANTS_REL_PATH),
        "[probes]\ntest_command = \"exit 0\"\n",
    )
    .expect("tamper working tree invariants");

    let cwd_before = std::env::current_dir().expect("cwd before");
    let report = run_probes(&repo, &store, false, false)
        .expect("run_probes should succeed cleanly even when baseline test fails")
        .expect("probes configured at base_sha");
    let cwd_after = std::env::current_dir().expect("cwd after");

    assert_eq!(cwd_before, cwd_after, "CWD must remain untouched");
    assert!(!report.passed);
    assert!(!report.cached);
    let failure = report
        .findings
        .iter()
        .find(|f| f.rule_id == "probe-test-failure")
        .expect("probe-test-failure finding expected");
    assert_eq!(failure.severity, Severity::High);
    assert_eq!(failure.category, FindingCategory::Probe);
    assert_eq!(failure.file, "(probe)");

    // Disposable worktree must be removed cleanly.
    let worktrees = git(repo_dir.path(), &["worktree", "list", "--porcelain"]);
    assert_eq!(
        worktrees.matches("worktree ").count(),
        1,
        "expected only main worktree after RAII cleanup, got:\n{worktrees}"
    );

    // Rust CARGO_TARGET_DIR cache must live under $NIGHTWATCH_DATA_DIR/probe-cache/, not inside repo.
    assert!(!repo_dir.path().join("target").exists());
    let probe_cache = data_dir.join("probe-cache");
    assert!(
        probe_cache.exists(),
        "expected Rust probe cache directory at {}",
        probe_cache.display()
    );

    // Re-running on unchanged tree_hash should hit ledger cache.
    let cached_report = run_probes(&repo, &store, false, false)
        .expect("second run_probes")
        .expect("cached report");
    assert!(cached_report.cached);
    assert_eq!(cached_report.tree_hash, report.tree_hash);
}

#[test]
fn probes_validate_link_paths_and_preserve_staged_vs_working_hydration() {
    let env_guard = EnvGuard::new_with_data_dir(&[("CARGO_TARGET_DIR", None)]);

    let cargo_toml = r#"[package]
name = "probe_hydration"
version = "0.1.0"
edition = "2021"
"#;
    let committed_lib = r#"pub fn value() -> i32 {
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_staged_value_and_linked_dep() {
        let token = std::fs::read_to_string("deps/token.txt").expect("linked dep readable");
        assert_eq!(token.trim(), "ok-dep");
        assert_eq!(value(), 2);
    }
}
"#;
    let valid_invariants = r#"[probes]
test_command = "cargo test --offline"
link_paths = ["deps"]
"#;

    let repo_dir =
        init_rust_probe_repo(cargo_toml, committed_lib, valid_invariants, Some("deps/\n"));
    fs::create_dir_all(repo_dir.path().join("deps")).expect("create deps");
    fs::write(repo_dir.path().join("deps/token.txt"), "ok-dep\n").expect("write token");

    // Stage value() -> 2, then modify working tree (unstaged) to value() -> 3.
    let staged_lib = committed_lib.replace("1\n}", "2\n}");
    fs::write(repo_dir.path().join("src/lib.rs"), &staged_lib).expect("write staged lib");
    git(repo_dir.path(), &["add", "src/lib.rs"]);

    let working_lib = committed_lib.replace("1\n}", "3\n}");
    fs::write(repo_dir.path().join("src/lib.rs"), &working_lib).expect("write unstaged lib");

    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    let store = RunStore::open(&repo).expect("open store");
    // Deliberately do NOT start a run: unstarted runs must skip persistence cleanly without error.

    let staged_hash = compute_tree_hash(&repo, true).expect("staged hash");
    let working_hash = compute_tree_hash(&repo, false).expect("working hash");
    assert_ne!(staged_hash, working_hash);

    let staged_report = run_probes(&repo, &store, true, false)
        .expect("staged probe")
        .expect("probe report");
    assert!(
        staged_report.passed,
        "staged hydration should pass (value() == 2 and deps linked): {:?}",
        staged_report.findings
    );

    let working_report = run_probes(&repo, &store, false, false)
        .expect("working probe")
        .expect("probe report");
    assert!(
        !working_report.passed,
        "working hydration should fail (value() == 3)"
    );

    // Now test link_paths validation rejections on committed base_sha configs.
    let outside_dir = env_guard.path().join("outside-target");
    fs::create_dir_all(&outside_dir).expect("create outside dir");
    fs::create_dir_all(repo_dir.path().join("unignored_dir")).expect("create unignored_dir");
    fs::write(repo_dir.path().join("unignored_dir/f.txt"), "hi").expect("write unignored");

    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut invalid_cases = vec![
        "../escape".to_string(),
        outside_dir.to_string_lossy().into_owned(),
        "src/lib.rs".to_string(),    // tracked path
        "unignored_dir".to_string(), // not gitignored
    ];
    #[cfg(unix)]
    {
        let escape_link = repo_dir.path().join("deps_escape");
        std::os::unix::fs::symlink(&outside_dir, &escape_link).expect("create symlink escape");
        fs::write(repo_dir.path().join(".gitignore"), "deps/\ndeps_escape\n")
            .expect("update gitignore");
        git(repo_dir.path(), &["add", ".gitignore"]);
        git(
            repo_dir.path(),
            &["commit", "-m", "chore: ignore link (#14)"],
        );
        invalid_cases.push("deps_escape".to_string());
    }

    for bad_link in invalid_cases {
        let escaped = bad_link.replace('\\', "\\\\").replace('"', "\\\"");
        let cfg = format!("[probes]\ntest_command = \"exit 0\"\nlink_paths = [\"{escaped}\"]\n");
        fs::write(repo_dir.path().join(INVARIANTS_REL_PATH), cfg).expect("write bad link cfg");
        git(repo_dir.path(), &["add", INVARIANTS_REL_PATH]);
        git(
            repo_dir.path(),
            &["commit", "-m", "test: bad link path (#14)"],
        );

        let err = run_probes(&repo, &store, true, false)
            .expect_err(&format!("expected link_path '{bad_link}' to be rejected"));
        let msg = err.to_string().to_lowercase();
        assert!(
            msg.contains("link_path") || msg.contains("link"),
            "unexpected error for '{bad_link}': {err}"
        );
    }
}

#[test]
fn probes_detect_surviving_ast_mutants_on_untested_branches_and_kill_tested_ones() {
    let _env_guard = EnvGuard::new_with_data_dir(&[("CARGO_TARGET_DIR", None)]);

    let cargo_toml = r#"[package]
name = "probe_mutation"
version = "0.1.0"
edition = "2021"
"#;
    let base_lib = r#"pub fn identity(x: i32) -> i32 {
    x
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_test() {
        assert_eq!(identity(4), 4);
    }
}
"#;
    let invariants = r#"[probes]
setup_command = "echo ready > .probe_setup"
setup_timeout_secs = 60
test_command = "cargo test --offline"
timeout_secs = 60
enable_mutation = true
max_mutants = 5
"#;

    let repo_dir = init_rust_probe_repo(cargo_toml, base_lib, invariants, Some(".probe_setup\n"));

    // Add both a tested `==` condition and several untested newly added branches/literals.
    let updated_lib = r#"pub fn identity(x: i32) -> i32 {
    x
}

pub fn checked_equal(a: i32, b: i32) -> bool {
    a == b
}

pub fn untested_branches(x: i32) -> bool {
    if x == 10 {
        return true;
    }
    if x != 20 {
        return false;
    }
    if x < 30 {
        return true;
    }
    if x > 40 {
        return false;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_setup_and_checked_equal() {
        assert!(std::path::Path::new(".probe_setup").exists());
        assert_eq!(identity(4), 4);
        assert!(checked_equal(5, 5));
        assert!(!checked_equal(5, 6));
    }
}
"#;
    fs::write(repo_dir.path().join("src/lib.rs"), updated_lib).expect("update src/lib.rs");

    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    let store = RunStore::open(&repo).expect("open store");
    store.start_or_resume(None, Some("14")).expect("start run");

    let report = run_probes(&repo, &store, false, false)
        .expect("run_probes")
        .expect("probe report");
    assert!(
        report.passed,
        "baseline probe should pass: {:?}",
        report.findings
    );
    assert!(report.mutants_tested <= 5);
    assert!(report.mutants_tested >= 2);
    assert!(
        report.mutants_killed >= 1,
        "expected tested checked_equal mutant to be killed"
    );

    // `checked_equal`'s `==` -> `!=` mutation MUST be killed and NOT emitted.
    let checked_survivor = report.findings.iter().find(|f| {
        f.rule_id == "probe-surviving-mutant"
            && f.symbol.as_deref().unwrap_or("").contains("checked_equal")
    });
    assert!(
        checked_survivor.is_none(),
        "killed mutant in checked_equal should not emit probe-surviving-mutant"
    );

    // At least one untested branch mutant MUST survive.
    let survivors: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "probe-surviving-mutant")
        .collect();
    assert!(
        !survivors.is_empty(),
        "expected at least one probe-surviving-mutant for untested_branches"
    );
    for finding in survivors {
        assert_eq!(finding.severity, Severity::Medium);
        assert_eq!(finding.category, FindingCategory::Probe);
        assert_eq!(finding.file, "src/lib.rs");
    }

    // Active run ledger must record the probe run entry.
    let ledger = store.load_ledger().expect("load ledger");
    assert_eq!(ledger.probe_results.len(), 1);
    assert_eq!(ledger.probe_results[0].tree_hash, report.tree_hash);

    // Passing `no_mutation = true` on the same tree_hash must NOT return stale mutation findings from cache.
    let no_mut_report = run_probes(&repo, &store, false, true)
        .expect("run_probes --no-mutation")
        .expect("no-mutation report");
    assert!(!no_mut_report.cached);
    assert_eq!(no_mut_report.mutants_tested, 0);
    assert!(
        no_mut_report.findings.is_empty(),
        "no_mutation must suppress mutation findings: {:?}",
        no_mut_report.findings
    );
}

#[test]
fn probes_mutate_bool_in_binary_expr_strip_trailing_link_slash_and_preserve_staged_exec_bit() {
    let _env_guard = EnvGuard::new_with_data_dir(&[("CARGO_TARGET_DIR", None)]);
    let invariants = r#"[probes]
test_command = "exit 0"
enable_mutation = true
max_mutants = 5
link_paths = ["deps/"]
"#;

    let repo_dir = init_rust_probe_repo(
        "[package]\nname = \"probe_bool_exec\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        "pub fn check(ok: bool) -> bool { ok }\n",
        invariants,
        Some("deps/\n"),
    );
    fs::create_dir_all(repo_dir.path().join("deps")).unwrap();
    fs::write(repo_dir.path().join("deps/ok.txt"), "1").unwrap();

    // Stage an executable script (+x) on Unix while always staging `src/lib.rs` across platforms.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut exec_cfg = fs::read_to_string(repo_dir.path().join(INVARIANTS_REL_PATH)).unwrap();
        exec_cfg = exec_cfg.replace(
            "test_command = \"exit 0\"",
            "test_command = \"./run_exec.sh\"",
        );
        fs::write(repo_dir.path().join(INVARIANTS_REL_PATH), exec_cfg).unwrap();
        git(repo_dir.path(), &["add", INVARIANTS_REL_PATH]);
        git(
            repo_dir.path(),
            &[
                "commit",
                "-m",
                "chore: point test_command at exec script (#15)",
            ],
        );

        let script = repo_dir.path().join("run_exec.sh");
        fs::write(&script, "#!/usr/bin/env sh\nexit 0\n").unwrap();
        let mut perms = fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).unwrap();
        git(repo_dir.path(), &["add", "run_exec.sh"]);
    }

    fs::write(
        repo_dir.path().join("src/lib.rs"),
        "pub fn check(ok: bool) -> bool {\n    ok == true\n}\n",
    )
    .unwrap();
    git(repo_dir.path(), &["add", "src/lib.rs"]);

    let repo = GitRepo::open(repo_dir.path()).unwrap();
    let store = RunStore::open(&repo).unwrap();
    let report = run_probes(&repo, &store, true, false)
        .expect("run_probes with deps/ and executable script")
        .expect("probe report");
    assert!(
        report.passed,
        "expected staged exec + deps/ link to pass: {:?}",
        report.findings
    );
    // Must mutate BOTH `==` and `true` (so 2 mutants tested & surviving).
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.message.contains("`true` -> `false`")),
        "expected boolean literal inside binary expression (`ok == true`) to be mutated: {:?}",
        report.findings
    );

    // Ensure `.` is rejected in link_paths.
    fs::write(
        repo_dir.path().join(INVARIANTS_REL_PATH),
        "[probes]\ntest_command = \"exit 0\"\nlink_paths = [\".\"]\n",
    )
    .unwrap();
    git(repo_dir.path(), &["add", INVARIANTS_REL_PATH]);
    git(
        repo_dir.path(),
        &["commit", "-m", "test: reject dot link (#15)"],
    );
    let err = run_probes(&repo, &store, false, false).expect_err("`.` link_path must be rejected");
    assert!(err.to_string().contains("link_paths"));
}

#[test]
fn probes_exclude_globs_and_export_cmake_parallel_and_ccache_env() {
    let fake_bin = TempDir::new().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let p = fake_bin.path().join("ccache");
        fs::write(&p, "#!/usr/bin/env sh\nexit 0\n").unwrap();
        let mut perms = fs::metadata(&p).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&p, perms).unwrap();
    }
    #[cfg(windows)]
    {
        let p = fake_bin.path().join("ccache.cmd");
        fs::write(&p, "@echo off\r\nexit /b 0\r\n").unwrap();
    }
    let joined_path = std::env::join_paths(std::iter::once(fake_bin.path().to_path_buf()).chain(
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
    ))
    .unwrap();
    let path_str = joined_path.to_string_lossy().into_owned();

    let env_guard = EnvGuard::new_with_data_dir(&[
        ("CARGO_TARGET_DIR", None),
        ("CMAKE_BUILD_PARALLEL_LEVEL", None),
        ("CTEST_PARALLEL_LEVEL", None),
        ("CCACHE_DIR", None),
        ("CMAKE_C_COMPILER_LAUNCHER", None),
        ("CMAKE_CXX_COMPILER_LAUNCHER", None),
        ("PATH", Some(&path_str)),
    ]);

    let cargo_toml =
        "[package]\nname = \"probe_cmake_env\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
    let base_lib = r#"pub fn kept(x: i32) -> i32 { x }

#[cfg(test)]
mod tests {
    #[test]
    fn verifies_cmake_and_ccache_env() {
        assert!(!std::env::var("CMAKE_BUILD_PARALLEL_LEVEL").unwrap().is_empty());
        assert!(!std::env::var("CTEST_PARALLEL_LEVEL").unwrap().is_empty());
        let ccache_dir = std::env::var("CCACHE_DIR").unwrap();
        assert!(ccache_dir.contains("probe-cache"), "CCACHE_DIR={ccache_dir}");
        assert!(std::path::Path::new(&ccache_dir).exists());
        assert_eq!(std::env::var("CMAKE_C_COMPILER_LAUNCHER").unwrap(), "ccache");
        assert_eq!(std::env::var("CMAKE_CXX_COMPILER_LAUNCHER").unwrap(), "ccache");
    }
}
"#;
    let invariants = r#"[probes]
test_command = "cargo test --offline"
enable_mutation = true
max_mutants = 5
exclude_globs = ["kmod/**"]
"#;
    let repo_dir = init_rust_probe_repo(cargo_toml, base_lib, invariants, None);
    fs::write(
        repo_dir.path().join("CMakeLists.txt"),
        "project(sample CXX)\n",
    )
    .unwrap();
    fs::create_dir_all(repo_dir.path().join("kmod")).unwrap();
    fs::write(
        repo_dir.path().join("kmod/driver.c"),
        "int drv(int a) { return a == 1; }\n",
    )
    .unwrap();
    git(repo_dir.path(), &["add", "."]);
    git(
        repo_dir.path(),
        &["commit", "-m", "chore: add cmake & kmod (#17)"],
    );

    // Modify both `kmod/driver.c` (excluded) and `src/lib.rs` (included).
    fs::write(
        repo_dir.path().join("kmod/driver.c"),
        "int drv(int a) {\n  if (a == 42) {\n    return 1;\n  }\n  return 0;\n}\n",
    )
    .unwrap();
    fs::write(
        repo_dir.path().join("src/lib.rs"),
        format!(
            "pub fn kept_branch(x: i32) -> bool {{\n    x == 7\n}}\n{}",
            base_lib
        ),
    )
    .unwrap();

    let repo = GitRepo::open(repo_dir.path()).unwrap();
    let store = RunStore::open(&repo).unwrap();
    let report = run_probes(&repo, &store, false, false)
        .expect("run_probes with exclude_globs & CMake")
        .expect("probe report");

    assert!(
        report.passed,
        "env checks should pass: {:?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.file == "src/lib.rs" && f.rule_id == "probe-surviving-mutant"),
        "expected surviving mutant on src/lib.rs: {:?}",
        report.findings
    );
    assert!(
        report.findings.iter().all(|f| f.file != "kmod/driver.c"),
        "excluded kmod/driver.c must not be mutated: {:?}",
        report.findings
    );
    drop(env_guard);
}

#[test]
fn probes_flaky_flag_detects_intermittent_test_failure() {
    let _env_guard = EnvGuard::new_with_data_dir(&[("CARGO_TARGET_DIR", None)]);
    let counter_dir = TempDir::new().unwrap();

    #[cfg(unix)]
    let test_cmd = {
        let counter_file = counter_dir.path().join("flaky_count.txt");
        let script = counter_dir.path().join("flaky_test.sh");
        fs::write(
            &script,
            format!(
                "#!/usr/bin/env sh\nprintf 'x' >> '{}'\ncnt=$(wc -c < '{}')\nif [ \"$cnt\" -eq 2 ]; then\n  echo 'intermittent race!'\n  exit 1\nfi\nexit 0\n",
                counter_file.display(),
                counter_file.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).unwrap();
        script.to_string_lossy().into_owned()
    };
    #[cfg(windows)]
    let test_cmd = {
        let step1 = counter_dir.path().join("step1.flag");
        let step2 = counter_dir.path().join("step2.flag");
        let script = counter_dir.path().join("flaky_test.cmd");
        fs::write(
            &script,
            format!(
                "@echo off\r\nif exist \"{}\" exit /b 0\r\nif exist \"{}\" (\r\n  type nul > \"{}\"\r\n  echo intermittent race!\r\n  exit /b 1\r\n)\r\ntype nul > \"{}\"\r\nexit /b 0\r\n",
                step2.display(),
                step1.display(),
                step2.display(),
                step1.display(),
            ),
        )
        .unwrap();
        format!("call \"{}\"", script.display())
    };

    let invariants = format!(
        "[probes]\ntest_command = \"{}\"\ntimeout_secs = 30\n",
        test_cmd.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let repo_dir = init_rust_probe_repo(
        "[package]\nname = \"flaky_sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        "pub fn ok() -> bool { true }\n",
        &invariants,
        None,
    );
    let repo = GitRepo::open(repo_dir.path()).unwrap();
    let store = RunStore::open(&repo).unwrap();

    let report = run_probes_with_options(&repo, &store, false, true, 3)
        .expect("run_probes_with_options")
        .expect("probe report");
    assert!(!report.passed);
    let flaky = report
        .findings
        .iter()
        .find(|f| f.rule_id == "probe-flaky-test")
        .unwrap_or_else(|| {
            panic!(
                "expected probe-flaky-test finding, got: {:?}",
                report.findings
            )
        });
    assert_eq!(flaky.severity, Severity::High);
    assert!(flaky.message.contains("2/3"));
}
