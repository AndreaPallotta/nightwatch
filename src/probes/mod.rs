use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use crate::config::InvariantsConfig;
use crate::git::{DiffStatus, GitRepo};
use crate::model::{
    short_sha256_hex, Finding, FindingCategory, NightwatchError, ProbeRunEntry, Result, Severity,
};
use crate::run_store::RunStore;

const OUTPUT_TAIL_MAX_CHARS: usize = 1500;
const LINK_REJECT_PREFIX: &str = "invalid [probes].link_paths entry";

/// Summary report returned by [`run_probes`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeReport {
    pub tree_hash: String,
    pub passed: bool,
    pub duration_ms: u64,
    pub mutants_tested: usize,
    pub mutants_killed: usize,
    pub findings: Vec<Finding>,
    pub cached: bool,
}

mod mutation;

use mutation::{collect_mutant_candidates, select_evenly_spaced};

struct TempWorktree {
    repo_root: PathBuf,
    wt_path: PathBuf,
    _temp_dir: TempDir,
}

impl TempWorktree {
    fn create(repo: &GitRepo) -> Result<Self> {
        let temp_dir = TempDir::new()?;
        let wt_path = temp_dir.path().join("wt");
        let wt_str = wt_path.to_string_lossy().into_owned();

        let out = repo.run_git(&["worktree", "add", "--detach", &wt_str, "HEAD"])?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(NightwatchError::Git(format!(
                "git worktree add --detach failed: {}",
                stderr.trim()
            )));
        }

        Ok(Self {
            repo_root: repo.repo_root().to_path_buf(),
            wt_path,
            _temp_dir: temp_dir,
        })
    }

    fn path(&self) -> &Path {
        &self.wt_path
    }
}

impl Drop for TempWorktree {
    fn drop(&mut self) {
        let wt_str = self.wt_path.to_string_lossy().into_owned();
        let _ = Command::new("git")
            .arg("-C")
            .arg(&self.repo_root)
            .args(["worktree", "remove", "--force", &wt_str])
            .output();
        let _ = Command::new("git")
            .arg("-C")
            .arg(&self.repo_root)
            .args(["worktree", "prune"])
            .output();
    }
}

struct FileRestoreGuard {
    path: PathBuf,
    original_bytes: Vec<u8>,
}

impl Drop for FileRestoreGuard {
    fn drop(&mut self) {
        let _ = fs::write(&self.path, &self.original_bytes);
    }
}

/// Computes a deterministic SHA-256 fingerprint of the target workspace snapshot (`HEAD` + delta).
pub fn compute_tree_hash(repo: &GitRepo, staged: bool) -> Result<String> {
    let head_sha = repo.head_or_empty_tree_sha()?;
    let mut hasher = Sha256::new();
    hasher.update(b"head:");
    hasher.update(head_sha.as_bytes());
    hasher.update(if staged {
        b"\0staged:1\0"
    } else {
        b"\0staged:0\0"
    });

    let mut entries: BTreeMap<String, Option<Vec<u8>>> = BTreeMap::new();
    if staged {
        let staged_entries = collect_staged_entries(repo)?;
        for entry in staged_entries {
            if entry.deleted {
                entries.insert(entry.path, None);
            } else {
                let bytes = git_index_blob(repo, &entry.path)?;
                entries.insert(entry.path, Some(bytes));
            }
        }
    } else {
        let diffs = repo.diff_since(&head_sha, false)?;
        for diff in diffs {
            if diff.status == DiffStatus::Renamed {
                if let Some(old_path) = diff.old_path {
                    entries.insert(old_path, None);
                }
            }
            if diff.status == DiffStatus::Deleted {
                entries.insert(diff.path, None);
            } else {
                let abs = repo.repo_root().join(&diff.path);
                if abs.is_file() {
                    entries.insert(diff.path, Some(fs::read(&abs)?));
                } else {
                    entries.insert(diff.path, None);
                }
            }
        }
    }

    for (path, maybe_bytes) in entries {
        hasher.update(path.as_bytes());
        hasher.update(b"\0");
        match maybe_bytes {
            Some(bytes) => {
                hasher.update(b"blob:");
                hasher.update((bytes.len() as u64).to_le_bytes());
                hasher.update(&bytes);
            }
            None => hasher.update(b"deleted"),
        }
        hasher.update(b"\0");
    }

    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

/// Runs runtime test and optional AST mutation probes inside a disposable detached Git worktree.
///
/// Returns `Ok(None)` when `[probes].test_command` is unset or empty at `base_sha`.
pub fn run_probes(
    repo: &GitRepo,
    store: &RunStore,
    staged: bool,
    no_mutation: bool,
) -> Result<Option<ProbeReport>> {
    run_probes_with_options(repo, store, staged, no_mutation, 1)
}

/// Runs runtime test (`flaky_runs` times when `> 1` to catch intermittent failures) and optional
/// AST mutation probes inside a disposable detached Git worktree.
///
/// Returns `Ok(None)` when `[probes].test_command` is unset or empty at `base_sha`.
pub fn run_probes_with_options(
    repo: &GitRepo,
    store: &RunStore,
    staged: bool,
    no_mutation: bool,
    flaky_runs: usize,
) -> Result<Option<ProbeReport>> {
    let active_meta = store.active_meta()?.filter(|m| m.closed_at.is_none());
    let base_sha = match active_meta.as_ref() {
        Some(meta) => meta.base_sha.clone(),
        None => repo.head_or_empty_tree_sha()?,
    };

    let config = InvariantsConfig::load_from_rev(repo, &base_sha)?;
    let probes = &config.probes;
    let Some(test_command) = probes
        .test_command
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };

    let validated_links = validate_link_paths(repo, &probes.link_paths)?;
    let tree_hash = compute_tree_hash(repo, staged)?;
    let run_mutation = probes.enable_mutation && !no_mutation;
    let runs = flaky_runs.max(1);

    if active_meta.is_some() && runs == 1 {
        let ledger = store.load_ledger()?;
        if let Some(cached) = ledger.probe_results.iter().rev().find(|entry| {
            entry.tree_hash == tree_hash
                && entry.command == test_command
                && entry.mutation_enabled == run_mutation
        }) {
            return Ok(Some(ProbeReport {
                tree_hash: cached.tree_hash.clone(),
                passed: cached.passed,
                duration_ms: cached.duration_ms,
                mutants_tested: cached.mutants_tested,
                mutants_killed: cached.mutants_killed,
                findings: cached.findings.clone(),
                cached: true,
            }));
        }
    }

    let total_start = Instant::now();
    let wt = TempWorktree::create(repo)?;
    hydrate_worktree(repo, wt.path(), staged)?;
    link_validated_paths(wt.path(), &validated_links)?;

    let probe_envs = resolve_probe_env(repo, wt.path())?;

    if let Some(setup_cmd) = probes
        .setup_command
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let setup_out = run_shell_command(
            wt.path(),
            setup_cmd,
            Duration::from_secs(probes.setup_timeout_secs.max(1)),
            &probe_envs,
        )?;
        if !setup_out.passed {
            let duration_ms = total_start.elapsed().as_millis() as u64;
            let finding = build_test_failure_finding("setup_command", setup_cmd, &setup_out);
            return finish_probe_run(
                store,
                tree_hash,
                test_command.to_string(),
                false,
                duration_ms,
                0,
                0,
                run_mutation,
                vec![finding],
            );
        }
    }

    let test_timeout = Duration::from_secs(probes.timeout_secs.max(1));
    let mut passes = 0usize;
    let mut last_failure: Option<ShellOutcome> = None;
    for _ in 0..runs {
        let out = run_shell_command(wt.path(), test_command, test_timeout, &probe_envs)?;
        if out.passed {
            passes += 1;
        } else {
            last_failure = Some(out);
        }
    }
    if passes < runs {
        let duration_ms = total_start.elapsed().as_millis() as u64;
        let finding = if passes == 0 {
            let fail_out = last_failure
                .as_ref()
                .expect("passes == 0 implies at least one failed test run");
            build_test_failure_finding("test_command", test_command, fail_out)
        } else {
            build_flaky_test_finding(test_command, passes, runs, last_failure.as_ref())
        };
        return finish_probe_run(
            store,
            tree_hash,
            test_command.to_string(),
            false,
            duration_ms,
            0,
            0,
            run_mutation,
            vec![finding],
        );
    }

    let mut findings = Vec::new();
    let mut mutants_tested = 0usize;
    let mut mutants_killed = 0usize;

    if run_mutation {
        let diffs = repo.diff_since(&base_sha, staged)?;
        let all_candidates = collect_mutant_candidates(wt.path(), &diffs, &probes.exclude_globs)?;
        let selected = select_evenly_spaced(&all_candidates, probes.max_mutants);

        for cand in selected {
            mutants_tested += 1;
            let abs_file = wt.path().join(&cand.file);
            let original_bytes = fs::read(&abs_file)?;
            let mut mutated_bytes = Vec::with_capacity(original_bytes.len() + 4);
            mutated_bytes.extend_from_slice(&original_bytes[..cand.start_byte]);
            mutated_bytes.extend_from_slice(cand.mutated.as_bytes());
            mutated_bytes.extend_from_slice(&original_bytes[cand.end_byte..]);

            let survived = {
                let _restore = FileRestoreGuard {
                    path: abs_file.clone(),
                    original_bytes,
                };
                fs::write(&abs_file, &mutated_bytes)?;
                let run = run_shell_command(wt.path(), test_command, test_timeout, &probe_envs)?;
                run.passed
            };

            if survived {
                findings.push(Finding::new(
                    "probe-surviving-mutant",
                    &cand.file,
                    cand.symbol.as_deref(),
                    Some(cand.line),
                    Severity::Medium,
                    FindingCategory::Probe,
                    format!(
                        "Surviving AST mutant at line {}: `{}` -> `{}` did not fail `{}`",
                        cand.line, cand.original, cand.mutated, test_command
                    ),
                ));
            } else {
                mutants_killed += 1;
            }
        }
    }

    let duration_ms = total_start.elapsed().as_millis() as u64;
    finish_probe_run(
        store,
        tree_hash,
        test_command.to_string(),
        true,
        duration_ms,
        mutants_tested,
        mutants_killed,
        run_mutation,
        findings,
    )
}

#[allow(clippy::too_many_arguments)]
fn finish_probe_run(
    store: &RunStore,
    tree_hash: String,
    command: String,
    passed: bool,
    duration_ms: u64,
    mutants_tested: usize,
    mutants_killed: usize,
    mutation_enabled: bool,
    findings: Vec<Finding>,
) -> Result<Option<ProbeReport>> {
    let entry = ProbeRunEntry {
        tree_hash: tree_hash.clone(),
        command,
        passed,
        duration_ms,
        findings: findings.clone(),
        mutants_tested,
        mutants_killed,
        mutation_enabled,
        created_at: Utc::now().to_rfc3339(),
    };
    let _ = store.append_probe_result_if_active(&entry)?;
    Ok(Some(ProbeReport {
        tree_hash,
        passed,
        duration_ms,
        mutants_tested,
        mutants_killed,
        findings,
        cached: false,
    }))
}

#[derive(Debug)]
struct StagedEntry {
    path: String,
    deleted: bool,
}

fn collect_staged_entries(repo: &GitRepo) -> Result<Vec<StagedEntry>> {
    let out = if repo.is_unborn() {
        repo.run_git(&[
            "-c",
            "core.quotePath=false",
            "diff",
            "--cached",
            "--name-status",
            "-z",
            "--",
        ])?
    } else {
        repo.run_git(&[
            "-c",
            "core.quotePath=false",
            "diff",
            "--cached",
            "--name-status",
            "-z",
            "HEAD",
            "--",
        ])?
    };
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(NightwatchError::Git(format!(
            "git diff --cached --name-status failed: {}",
            stderr.trim()
        )));
    }
    parse_name_status_z(&out.stdout)
}

fn parse_name_status_z(raw: &[u8]) -> Result<Vec<StagedEntry>> {
    let tokens: Vec<String> = raw
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    let mut entries = Vec::new();
    let mut idx = 0;
    while idx < tokens.len() {
        let status = &tokens[idx];
        idx += 1;
        if idx >= tokens.len() {
            break;
        }
        if status.starts_with('R') || status.starts_with('C') {
            let old_path = tokens[idx].clone();
            idx += 1;
            if idx >= tokens.len() {
                break;
            }
            let new_path = tokens[idx].clone();
            idx += 1;
            if status.starts_with('R') {
                entries.push(StagedEntry {
                    path: old_path,
                    deleted: true,
                });
            }
            entries.push(StagedEntry {
                path: new_path,
                deleted: false,
            });
        } else {
            let path = tokens[idx].clone();
            idx += 1;
            entries.push(StagedEntry {
                path,
                deleted: status == "D",
            });
        }
    }
    Ok(entries)
}

fn git_index_blob(repo: &GitRepo, rel_path: &str) -> Result<Vec<u8>> {
    let spec = format!(":{rel_path}");
    let out = repo.run_git(&["cat-file", "blob", &spec])?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(NightwatchError::Git(format!(
            "git cat-file blob {spec} failed: {}",
            stderr.trim()
        )));
    }
    Ok(out.stdout)
}

fn hydrate_worktree(repo: &GitRepo, wt_path: &Path, staged: bool) -> Result<()> {
    if staged {
        let entries = collect_staged_entries(repo)?;
        for entry in entries.iter().filter(|e| e.deleted) {
            remove_worktree_target(&wt_path.join(&entry.path));
        }
        #[cfg(unix)]
        let exec_paths = collect_staged_executable_paths(repo)?;
        for entry in entries.iter().filter(|e| !e.deleted) {
            let target = wt_path.join(&entry.path);
            let bytes = git_index_blob(repo, &entry.path)?;
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            if target.is_dir() {
                let _ = fs::remove_dir_all(&target);
            }
            fs::write(&target, bytes)?;
            #[cfg(unix)]
            if exec_paths.contains(&entry.path) {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&target, fs::Permissions::from_mode(0o755))?;
            }
        }
        return Ok(());
    }

    let head_sha = repo.head_or_empty_tree_sha()?;
    let diffs = repo.diff_since(&head_sha, false)?;
    for diff in &diffs {
        if diff.status == DiffStatus::Renamed {
            if let Some(old_path) = &diff.old_path {
                remove_worktree_target(&wt_path.join(old_path));
            }
        } else if diff.status == DiffStatus::Deleted {
            remove_worktree_target(&wt_path.join(&diff.path));
        }
    }
    for diff in &diffs {
        if diff.status == DiffStatus::Deleted {
            continue;
        }
        let target = wt_path.join(&diff.path);
        let src = repo.repo_root().join(&diff.path);
        if src.is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            if target.is_dir() {
                let _ = fs::remove_dir_all(&target);
            }
            let bytes = fs::read(&src)?;
            fs::write(&target, bytes)?;
            #[cfg(unix)]
            {
                let perms = fs::metadata(&src)?.permissions();
                fs::set_permissions(&target, perms)?;
            }
        }
    }
    Ok(())
}

fn remove_worktree_target(target: &Path) {
    if let Ok(meta) = fs::symlink_metadata(target) {
        if meta.is_dir() && !meta.file_type().is_symlink() {
            let _ = fs::remove_dir_all(target);
        } else {
            let _ = fs::remove_file(target);
        }
    }
}

#[cfg(unix)]
fn collect_staged_executable_paths(repo: &GitRepo) -> Result<std::collections::HashSet<String>> {
    let mut exec = std::collections::HashSet::new();
    let out = repo.run_git(&[
        "-c",
        "core.quotePath=false",
        "ls-files",
        "--stage",
        "-z",
        "--",
    ])?;
    if !out.status.success() {
        return Ok(exec);
    }
    for record in out.stdout.split(|b| *b == 0) {
        if record.is_empty() {
            continue;
        }
        let line = String::from_utf8_lossy(record);
        if let Some((meta, path)) = line.split_once('\t') {
            if meta.starts_with("100755 ") {
                exec.insert(path.to_string());
            }
        }
    }
    Ok(exec)
}

struct ValidatedLink {
    rel: PathBuf,
    canon_target: PathBuf,
}

fn validate_link_paths(repo: &GitRepo, link_paths: &[String]) -> Result<Vec<ValidatedLink>> {
    if link_paths.is_empty() {
        return Ok(Vec::new());
    }
    let canon_root = fs::canonicalize(repo.repo_root())?;
    let mut validated = Vec::with_capacity(link_paths.len());

    for raw in link_paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(NightwatchError::Config(format!(
                "{LINK_REJECT_PREFIX} '': path must not be empty"
            )));
        }
        let rel = Path::new(trimmed);
        if rel.is_absolute() {
            return Err(NightwatchError::Config(format!(
                "{LINK_REJECT_PREFIX} '{trimmed}': must be a relative path within repository without '..'"
            )));
        }
        let mut norm_rel = PathBuf::new();
        for comp in rel.components() {
            match comp {
                Component::Normal(seg) => norm_rel.push(seg),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(NightwatchError::Config(format!(
                        "{LINK_REJECT_PREFIX} '{trimmed}': must be a relative path within repository without '..'"
                    )));
                }
            }
        }
        if norm_rel.as_os_str().is_empty() {
            return Err(NightwatchError::Config(format!(
                "{LINK_REJECT_PREFIX} '{trimmed}': path must reference a repository subdirectory or file"
            )));
        }

        let posix_rel = norm_rel.to_string_lossy().replace('\\', "/");
        let tracked = repo.run_git(&["ls-files", "--error-unmatch", "--", &posix_rel])?;
        if tracked.status.success() {
            return Err(NightwatchError::Config(format!(
                "{LINK_REJECT_PREFIX} '{trimmed}': tracked paths cannot be linked"
            )));
        }

        let ignored = repo.run_git(&["check-ignore", "-q", "--", &posix_rel])?;
        if !ignored.status.success() {
            return Err(NightwatchError::Config(format!(
                "{LINK_REJECT_PREFIX} '{trimmed}': path must be gitignored"
            )));
        }

        let candidate = repo.repo_root().join(&norm_rel);
        if fs::symlink_metadata(&candidate).is_err() || !candidate.exists() {
            return Err(NightwatchError::Config(format!(
                "{LINK_REJECT_PREFIX} '{trimmed}': target does not exist in workspace"
            )));
        }
        let canon_target = fs::canonicalize(&candidate)?;
        if !canon_target.starts_with(&canon_root) {
            return Err(NightwatchError::Config(format!(
                "{LINK_REJECT_PREFIX} '{trimmed}': symlink escapes repository root"
            )));
        }

        validated.push(ValidatedLink {
            rel: norm_rel,
            canon_target,
        });
    }

    Ok(validated)
}

fn link_validated_paths(wt_path: &Path, links: &[ValidatedLink]) -> Result<()> {
    for link in links {
        let dest = wt_path.join(&link.rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        if let Ok(meta) = fs::symlink_metadata(&dest) {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                fs::remove_dir_all(&dest)?;
            } else {
                fs::remove_file(&dest)?;
            }
        }
        create_path_link(&link.canon_target, &dest)?;
    }
    Ok(())
}

#[cfg(unix)]
fn create_path_link(target: &Path, dest: &Path) -> Result<()> {
    std::os::unix::fs::symlink(target, dest)?;
    Ok(())
}

#[cfg(windows)]
fn create_path_link(target: &Path, dest: &Path) -> Result<()> {
    if target.is_dir() {
        if std::os::windows::fs::symlink_dir(target, dest).is_ok() {
            return Ok(());
        }
        let status = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &dest.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .status()?;
        if !status.success() {
            return Err(NightwatchError::Other(format!(
                "failed to create directory junction from {} to {}",
                dest.display(),
                target.display()
            )));
        }
    } else {
        std::os::windows::fs::symlink_file(target, dest)?;
    }
    Ok(())
}

fn env_is_unset(name: &str) -> bool {
    std::env::var_os(name).map(|v| v.is_empty()).unwrap_or(true)
}

fn find_in_path(binary: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        if dir.join(binary).is_file() {
            return true;
        }
        #[cfg(windows)]
        {
            for ext in ["exe", "cmd", "bat"] {
                if dir.join(format!("{binary}.{ext}")).is_file() {
                    return true;
                }
            }
        }
    }
    false
}

fn resolve_probe_env(repo: &GitRepo, wt_path: &Path) -> Result<Vec<(String, OsString)>> {
    let mut envs = Vec::new();
    let repo_hash = short_sha256_hex(&[repo.common_git_dir().to_string_lossy().as_bytes()], 12);
    let mut cache_base: Option<PathBuf> = None;
    let mut get_cache_base = || -> Result<PathBuf> {
        if let Some(p) = &cache_base {
            return Ok(p.clone());
        }
        let root = RunStore::resolve_data_root_for(repo)?
            .join("probe-cache")
            .join(&repo_hash);
        cache_base = Some(root.clone());
        Ok(root)
    };

    if wt_path.join("Cargo.toml").is_file() && env_is_unset("CARGO_TARGET_DIR") {
        let target_dir = get_cache_base()?.join("cargo-target");
        fs::create_dir_all(&target_dir)?;
        envs.push(("CARGO_TARGET_DIR".to_string(), target_dir.into_os_string()));
    }

    if wt_path.join("CMakeLists.txt").is_file() || wt_path.join("Makefile").is_file() {
        let jobs = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .to_string();
        if env_is_unset("CMAKE_BUILD_PARALLEL_LEVEL") {
            envs.push((
                "CMAKE_BUILD_PARALLEL_LEVEL".to_string(),
                OsString::from(&jobs),
            ));
        }
        if env_is_unset("CTEST_PARALLEL_LEVEL") {
            envs.push(("CTEST_PARALLEL_LEVEL".to_string(), OsString::from(&jobs)));
        }
        if find_in_path("ccache") {
            if env_is_unset("CCACHE_DIR") {
                let ccache_dir = get_cache_base()?.join("ccache");
                fs::create_dir_all(&ccache_dir)?;
                envs.push(("CCACHE_DIR".to_string(), ccache_dir.into_os_string()));
            }
            if env_is_unset("CMAKE_C_COMPILER_LAUNCHER") {
                envs.push((
                    "CMAKE_C_COMPILER_LAUNCHER".to_string(),
                    OsString::from("ccache"),
                ));
            }
            if env_is_unset("CMAKE_CXX_COMPILER_LAUNCHER") {
                envs.push((
                    "CMAKE_CXX_COMPILER_LAUNCHER".to_string(),
                    OsString::from("ccache"),
                ));
            }
        }
    }

    Ok(envs)
}

struct ShellOutcome {
    passed: bool,
    timed_out: bool,
    exit_code: Option<i32>,
    output: String,
}

fn run_shell_command(
    cwd: &Path,
    command: &str,
    timeout: Duration,
    extra_envs: &[(String, OsString)],
) -> Result<ShellOutcome> {
    #[cfg(unix)]
    let mut cmd = {
        let mut c = Command::new("sh");
        c.args(["-c", command]);
        c
    };
    #[cfg(windows)]
    let mut cmd = {
        use std::os::windows::process::CommandExt;
        let mut c = Command::new("cmd");
        c.arg("/S").arg("/C").raw_arg(format!("\"{command}\""));
        c
    };

    cmd.current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, val) in extra_envs {
        cmd.env(key, val);
    }

    let mut child = cmd.spawn()?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            timed_out = true;
            let _ = child.kill();
            break child.wait()?;
        }
        std::thread::sleep(Duration::from_millis(20));
    };

    let stdout_bytes = stdout_thread.join().unwrap_or_default();
    let stderr_bytes = stderr_thread.join().unwrap_or_default();
    let mut combined = String::new();
    let out_str = String::from_utf8_lossy(&stdout_bytes);
    let err_str = String::from_utf8_lossy(&stderr_bytes);
    if !out_str.trim().is_empty() {
        combined.push_str(out_str.trim());
    }
    if !err_str.trim().is_empty() {
        if !combined.is_empty() {
            combined.push('\n');
        }
        combined.push_str(err_str.trim());
    }

    Ok(ShellOutcome {
        passed: !timed_out && status.success(),
        timed_out,
        exit_code: status.code(),
        output: combined,
    })
}

fn build_test_failure_finding(phase: &str, command: &str, outcome: &ShellOutcome) -> Finding {
    let tail = truncate_tail(&outcome.output, OUTPUT_TAIL_MAX_CHARS);
    let detail = if outcome.timed_out {
        format!("Probe {phase} `{command}` timed out")
    } else {
        format!(
            "Probe {phase} `{command}` exited with {}",
            outcome
                .exit_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".to_string())
        )
    };
    let message = if tail.is_empty() {
        detail
    } else {
        format!("{detail}\nOutput tail:\n{tail}")
    };
    Finding::new(
        "probe-test-failure",
        "(probe)",
        Some("(probe)"),
        None,
        Severity::High,
        FindingCategory::Probe,
        message,
    )
}

fn build_flaky_test_finding(
    command: &str,
    passes: usize,
    runs: usize,
    last_failure: Option<&ShellOutcome>,
) -> Finding {
    let tail = last_failure
        .map(|o| truncate_tail(&o.output, OUTPUT_TAIL_MAX_CHARS))
        .unwrap_or_default();
    let detail = format!("Probe test_command `{command}` is flaky: passed {passes}/{runs} runs");
    let message = if tail.is_empty() {
        detail
    } else {
        format!("{detail}\nLast failure output tail:\n{tail}")
    };
    Finding::new(
        "probe-flaky-test",
        "(probe)",
        Some("(probe)"),
        None,
        Severity::High,
        FindingCategory::Probe,
        message,
    )
}

fn truncate_tail(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_string();
    }
    let skip = count.saturating_sub(max_chars);
    let byte_idx = text
        .char_indices()
        .nth(skip)
        .map(|(i, _)| i)
        .unwrap_or(text.len());
    format!("...{}", &text[byte_idx..])
}
