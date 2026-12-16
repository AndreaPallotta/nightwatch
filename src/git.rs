use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output};

use serde::{Deserialize, Serialize};

use crate::model::{short_sha256_hex, NightwatchError, Result};

/// Git's universal empty-tree SHA-1 object ID, used when a repository has no commits yet.
pub const EMPTY_TREE_SHA: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

/// File-level change status reported by a Git diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffStatus {
    Added,
    Modified,
    Deleted,
    Renamed,
    Copied,
    TypeChanged,
}

/// A parsed unified diff hunk for a single changed file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffHunk {
    pub old_start: usize,
    pub old_count: usize,
    pub new_start: usize,
    pub new_count: usize,
    /// Added lines as `(1-based post-image line number, line text without leading '+')`.
    pub added_lines: Vec<(usize, String)>,
    /// Removed lines as `(1-based pre-image line number, line text without leading '-')`.
    pub removed_lines: Vec<(usize, String)>,
}

/// Metadata and parsed hunks for one file changed in a Git diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffFile {
    pub path: String,
    pub old_path: Option<String>,
    pub status: DiffStatus,
    pub is_binary: bool,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub hunks: Vec<DiffHunk>,
}

/// Commit SHA and parent SHAs returned by [`GitRepo::commits_since`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitInfo {
    pub sha: String,
    pub parents: Vec<String>,
}

/// Lightweight handle to a Git repository and its current worktree/branch identity.
#[derive(Debug, Clone)]
pub struct GitRepo {
    repo_root: PathBuf,
    git_dir: PathBuf,
    common_git_dir: PathBuf,
    worktree_id: String,
    branch: String,
}

impl GitRepo {
    /// Opens the Git repository containing `path` (which may be the repo root, a subdirectory, or a file).
    pub fn open(path: &Path) -> Result<Self> {
        let probe = if path.is_file() {
            path.parent().unwrap_or(path)
        } else {
            path
        };
        if !probe.exists() {
            return Err(NightwatchError::Git(format!(
                "path does not exist: {}",
                path.display()
            )));
        }

        let raw_root = git_stdout(probe, &["rev-parse", "--show-toplevel"])?;
        let repo_root = fs::canonicalize(raw_root.trim())?;

        let raw_git_dir = git_stdout(&repo_root, &["rev-parse", "--git-dir"])?;
        let git_dir = resolve_git_path(&repo_root, raw_git_dir.trim())?;

        let common_git_dir = match git_stdout(&repo_root, &["rev-parse", "--git-common-dir"]) {
            Ok(raw_common) => resolve_git_path(&repo_root, raw_common.trim())?,
            Err(_) => git_dir.clone(),
        };

        let worktree_id = short_sha256_hex(
            &[
                repo_root.to_string_lossy().as_bytes(),
                b"\0",
                git_dir.to_string_lossy().as_bytes(),
            ],
            16,
        );

        let branch = detect_branch_name(&repo_root)?;

        Ok(Self {
            repo_root,
            git_dir,
            common_git_dir,
            worktree_id,
            branch,
        })
    }

    /// Canonical top-level path of the active worktree.
    pub fn repo_root(&self) -> &Path {
        &self.repo_root
    }

    /// Canonical `.git` directory (or linked worktree gitdir) for this worktree.
    pub fn git_dir(&self) -> &Path {
        &self.git_dir
    }

    /// Canonical common `.git` directory shared across worktrees of the same repository.
    pub fn common_git_dir(&self) -> &Path {
        &self.common_git_dir
    }

    /// Deterministic hash identifying this worktree.
    pub fn worktree_id(&self) -> &str {
        &self.worktree_id
    }

    /// Active branch name, or `"detached"` when HEAD is detached.
    pub fn branch_name(&self) -> &str {
        &self.branch
    }

    /// Resolves the current `HEAD` commit SHA dynamically.
    pub fn head_sha(&self) -> Result<String> {
        git_stdout(&self.repo_root, &["rev-parse", "--verify", "HEAD"])
            .map(|s| s.trim().to_string())
    }

    /// Resolves `HEAD` commit SHA, falling back to [`EMPTY_TREE_SHA`] on an unborn repository.
    pub fn head_or_empty_tree_sha(&self) -> Result<String> {
        match self.head_sha() {
            Ok(sha) => Ok(sha),
            Err(_) if self.is_unborn() => Ok(EMPTY_TREE_SHA.to_string()),
            Err(err) => Err(err),
        }
    }

    /// Validates and resolves a base revision (`rev`) to a canonical commit SHA, or accepts [`EMPTY_TREE_SHA`].
    pub fn resolve_base_rev(&self, rev: &str) -> Result<String> {
        let rev = rev.trim();
        if rev.is_empty() || rev.starts_with('-') {
            return Err(NightwatchError::Git(format!(
                "invalid git revision '{rev}'"
            )));
        }
        if rev == EMPTY_TREE_SHA {
            let tree_spec = format!("{EMPTY_TREE_SHA}^{{tree}}");
            return git_stdout(
                &self.repo_root,
                &["rev-parse", "--verify", "--end-of-options", &tree_spec],
            )
            .map(|s| s.trim().to_string());
        }
        let commit_spec = format!("{rev}^{{commit}}");
        git_stdout(
            &self.repo_root,
            &["rev-parse", "--verify", "--end-of-options", &commit_spec],
        )
        .map(|s| s.trim().to_string())
        .map_err(|_| NightwatchError::Git(format!("invalid git revision '{rev}'")))
    }

    /// Returns `true` when `HEAD` does not yet point to any commit (unborn repository).
    pub fn is_unborn(&self) -> bool {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.repo_root)
            .args(["rev-parse", "--verify", "--quiet", "HEAD"])
            .output();
        matches!(out, Ok(o) if !o.status.success())
    }

    /// Reads the contents of `rel_path` at git revision `rev`.
    ///
    /// Returns `Ok(None)` when the revision is empty or when `rel_path` does not exist at `rev`.
    pub fn show_file_at_rev(&self, rev: &str, rel_path: &Path) -> Result<Option<String>> {
        let rev = rev.trim();
        if rev.is_empty() {
            return Ok(None);
        }
        if rev.starts_with('-') {
            return Err(NightwatchError::Git(format!(
                "invalid git revision '{rev}'"
            )));
        }

        let posix_path = to_git_rel_path(rel_path)?;

        // Verify the revision resolves to a valid tree object before probing the path.
        let tree_spec = format!("{rev}^{{tree}}");
        let rev_check = run_git(
            &self.repo_root,
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                "--end-of-options",
                &tree_spec,
            ],
        )?;
        if !rev_check.status.success() {
            if rev == "HEAD" && self.is_unborn() {
                return Ok(None);
            }
            return Err(NightwatchError::Git(format!(
                "invalid git revision '{rev}'"
            )));
        }

        let obj_spec = format!("{rev}:{posix_path}");
        let type_out = run_git(&self.repo_root, &["cat-file", "-t", &obj_spec])?;
        if !type_out.status.success() {
            return Ok(None);
        }
        let obj_type = String::from_utf8_lossy(&type_out.stdout);
        if obj_type.trim() != "blob" {
            return Ok(None);
        }

        let blob_out = run_git(&self.repo_root, &["cat-file", "blob", &obj_spec])?;
        if !blob_out.status.success() {
            let stderr = String::from_utf8_lossy(&blob_out.stderr);
            return Err(NightwatchError::Git(format!(
                "git cat-file blob {obj_spec} failed: {}",
                stderr.trim()
            )));
        }

        Ok(Some(String::from_utf8_lossy(&blob_out.stdout).into_owned()))
    }

    /// Executes a git subcommand inside `repo_root` and returns its raw output.
    pub fn run_git(&self, args: &[&str]) -> Result<Output> {
        run_git(&self.repo_root, args)
    }

    /// Computes structured diff metadata and parsed hunks since `base_sha`.
    ///
    /// When `staged_only` is `true`, inspects only staged changes (`git diff --cached`) while still
    /// validating `base_sha`. When `staged_only` is `false`, diffs `base_sha` against the current
    /// working tree and also includes untracked, non-ignored files.
    pub fn diff_since(&self, base_sha: &str, staged_only: bool) -> Result<Vec<DiffFile>> {
        let resolved_base = self.resolve_base_rev(base_sha)?;

        let meta_out = if staged_only {
            self.run_git(&[
                "-c",
                "core.quotePath=false",
                "diff",
                "--cached",
                "--raw",
                "--numstat",
                "-z",
                "--",
            ])?
        } else {
            self.run_git(&[
                "-c",
                "core.quotePath=false",
                "diff",
                "--raw",
                "--numstat",
                "-z",
                "--end-of-options",
                &resolved_base,
                "--",
            ])?
        };
        if !meta_out.status.success() {
            let stderr = String::from_utf8_lossy(&meta_out.stderr);
            return Err(NightwatchError::Git(format!(
                "git diff --raw --numstat failed: {}",
                stderr.trim()
            )));
        }

        let mut files = parse_raw_and_numstat_z(&meta_out.stdout)?;

        if files.iter().any(|f| !f.is_binary) {
            let patch_out = if staged_only {
                self.run_git(&[
                    "-c",
                    "core.quotePath=false",
                    "-c",
                    "diff.mnemonicPrefix=false",
                    "-c",
                    "diff.noprefix=false",
                    "diff",
                    "--cached",
                    "--no-ext-diff",
                    "--no-color",
                    "-U3",
                    "-p",
                    "--",
                ])?
            } else {
                self.run_git(&[
                    "-c",
                    "core.quotePath=false",
                    "-c",
                    "diff.mnemonicPrefix=false",
                    "-c",
                    "diff.noprefix=false",
                    "diff",
                    "--no-ext-diff",
                    "--no-color",
                    "-U3",
                    "-p",
                    "--end-of-options",
                    &resolved_base,
                    "--",
                ])?
            };
            if !patch_out.status.success() {
                let stderr = String::from_utf8_lossy(&patch_out.stderr);
                return Err(NightwatchError::Git(format!(
                    "git diff -U3 failed: {}",
                    stderr.trim()
                )));
            }
            let patch_text = String::from_utf8_lossy(&patch_out.stdout);
            attach_patch_hunks(&mut files, &patch_text);
        }

        if !staged_only {
            let mut seen_paths: HashSet<String> = files.iter().map(|f| f.path.clone()).collect();
            let untracked = self.collect_untracked_files(&mut seen_paths)?;
            files.extend(untracked);
        }

        files.sort_by(|a, b| {
            a.path
                .cmp(&b.path)
                .then_with(|| a.old_path.cmp(&b.old_path))
        });
        Ok(files)
    }

    /// Lists commits reachable from `HEAD` after `base_sha` in chronological (`--reverse`) order.
    ///
    /// Returns an empty vector when the repository is unborn or when `base_sha == HEAD`.
    pub fn commits_since(&self, base_sha: &str) -> Result<Vec<CommitInfo>> {
        if self.is_unborn() {
            return Ok(Vec::new());
        }
        let resolved_base = self.resolve_base_rev(base_sha)?;
        let head_sha = self.head_sha()?;
        if resolved_base == head_sha {
            return Ok(Vec::new());
        }

        let out = if resolved_base == EMPTY_TREE_SHA {
            self.run_git(&["rev-list", "--reverse", "--parents", "HEAD"])?
        } else {
            let range = format!("{resolved_base}..HEAD");
            self.run_git(&[
                "rev-list",
                "--reverse",
                "--parents",
                "--end-of-options",
                &range,
            ])?
        };
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(NightwatchError::Git(format!(
                "git rev-list --parents failed: {}",
                stderr.trim()
            )));
        }

        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut commits = Vec::new();
        for line in stdout.lines() {
            let mut parts = line.split_whitespace();
            let Some(sha) = parts.next() else {
                continue;
            };
            let parents = parts.map(str::to_string).collect();
            commits.push(CommitInfo {
                sha: sha.to_string(),
                parents,
            });
        }
        Ok(commits)
    }

    /// Computes per-file change metadata and line counts for a single commit.
    ///
    /// Handles root commits (`parents.is_empty()`), regular single-parent commits, and merge
    /// commits (`parents.len() >= 2`, using combined diff `--cc` so pre-existing branch commits
    /// are not summed into the merge commit).
    pub fn diff_commit_stats(&self, commit_sha: &str, parents: &[String]) -> Result<Vec<DiffFile>> {
        let resolved_commit = self.resolve_base_rev(commit_sha)?;
        let mut files = match parents {
            [] => self.diff_tree_pair_stats(EMPTY_TREE_SHA, &resolved_commit)?,
            [parent] => {
                let resolved_parent = self.resolve_base_rev(parent)?;
                self.diff_tree_pair_stats(&resolved_parent, &resolved_commit)?
            }
            _ => {
                let out = self.run_git(&[
                    "-c",
                    "core.quotePath=false",
                    "-c",
                    "diff.mnemonicPrefix=false",
                    "-c",
                    "diff.noprefix=false",
                    "diff-tree",
                    "--cc",
                    "-p",
                    "--no-commit-id",
                    "--no-ext-diff",
                    "--no-color",
                    "-U0",
                    "--end-of-options",
                    &resolved_commit,
                    "--",
                ])?;
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    return Err(NightwatchError::Git(format!(
                        "git diff-tree --cc failed: {}",
                        stderr.trim()
                    )));
                }
                parse_combined_diff_files(&out.stdout, parents.len())
            }
        };

        files.sort_by(|a, b| {
            a.path
                .cmp(&b.path)
                .then_with(|| a.old_path.cmp(&b.old_path))
        });
        Ok(files)
    }

    fn diff_tree_pair_stats(&self, old_rev: &str, new_rev: &str) -> Result<Vec<DiffFile>> {
        let out = self.run_git(&[
            "-c",
            "core.quotePath=false",
            "diff",
            "--raw",
            "--numstat",
            "-z",
            "--end-of-options",
            old_rev,
            new_rev,
            "--",
        ])?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(NightwatchError::Git(format!(
                "git diff --raw --numstat failed: {}",
                stderr.trim()
            )));
        }
        parse_raw_and_numstat_z(&out.stdout)
    }

    fn collect_untracked_files(&self, seen_paths: &mut HashSet<String>) -> Result<Vec<DiffFile>> {
        let out = self.run_git(&[
            "-c",
            "core.quotePath=false",
            "ls-files",
            "--others",
            "--exclude-standard",
            "-z",
        ])?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(NightwatchError::Git(format!(
                "git ls-files --others failed: {}",
                stderr.trim()
            )));
        }

        let mut added = Vec::new();
        for raw_path in out.stdout.split(|&b| b == 0) {
            if raw_path.is_empty() {
                continue;
            }
            let rel_path = String::from_utf8_lossy(raw_path).into_owned();
            if !seen_paths.insert(rel_path.clone()) {
                continue;
            }
            if let Some(diff_file) = read_untracked_diff_file(&self.repo_root, raw_path, rel_path)?
            {
                added.push(diff_file);
            }
        }
        Ok(added)
    }
}

fn run_git(repo_dir: &Path, args: &[&str]) -> Result<Output> {
    Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(args)
        .output()
        .map_err(|err| NightwatchError::Git(format!("failed to invoke git: {err}")))
}

fn git_stdout(repo_dir: &Path, args: &[&str]) -> Result<String> {
    let out = run_git(repo_dir, args)?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(NightwatchError::Git(format!(
            "git {} failed: {}",
            args.join(" "),
            stderr.trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn resolve_git_path(repo_root: &Path, raw_path: &str) -> Result<PathBuf> {
    let candidate = Path::new(raw_path);
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        repo_root.join(candidate)
    };
    Ok(fs::canonicalize(&joined).unwrap_or(joined))
}

fn detect_branch_name(repo_root: &Path) -> Result<String> {
    let out = run_git(repo_root, &["symbolic-ref", "--short", "-q", "HEAD"])?;
    if out.status.success() {
        let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !name.is_empty() {
            return Ok(name);
        }
    }
    Ok("detached".to_string())
}

fn to_git_rel_path(rel_path: &Path) -> Result<String> {
    let mut segments = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => segments.push(part.to_string_lossy().into_owned()),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(NightwatchError::Git(format!(
                    "expected repository-relative path, got: {}",
                    rel_path.display()
                )));
            }
        }
    }
    if segments.is_empty() {
        return Err(NightwatchError::Git("empty relative path".into()));
    }
    Ok(segments.join("/"))
}

fn parse_raw_and_numstat_z(bytes: &[u8]) -> Result<Vec<DiffFile>> {
    let tokens: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
    let mut files = Vec::new();
    let mut by_key: HashMap<(Option<String>, String), usize> = HashMap::new();
    let mut by_path: HashMap<String, usize> = HashMap::new();

    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok.is_empty() {
            i += 1;
            continue;
        }

        if tok.starts_with(b":") {
            let header = String::from_utf8_lossy(tok);
            let status_str = header.split_whitespace().last().unwrap_or("M");
            let status = parse_diff_status(status_str);
            let is_rename_or_copy = matches!(status, DiffStatus::Renamed | DiffStatus::Copied);

            if is_rename_or_copy {
                let old_bytes = tokens.get(i + 1).ok_or_else(|| {
                    NightwatchError::Git("malformed git diff --raw -z rename record".into())
                })?;
                let new_bytes = tokens.get(i + 2).ok_or_else(|| {
                    NightwatchError::Git("malformed git diff --raw -z rename record".into())
                })?;
                let old_path = String::from_utf8_lossy(old_bytes).into_owned();
                let new_path = String::from_utf8_lossy(new_bytes).into_owned();
                let idx = files.len();
                by_key.insert((Some(old_path.clone()), new_path.clone()), idx);
                by_path.insert(new_path.clone(), idx);
                files.push(DiffFile {
                    path: new_path,
                    old_path: Some(old_path),
                    status,
                    is_binary: false,
                    added_lines: 0,
                    removed_lines: 0,
                    hunks: Vec::new(),
                });
                i += 3;
            } else {
                let path_bytes = tokens.get(i + 1).ok_or_else(|| {
                    NightwatchError::Git("malformed git diff --raw -z record".into())
                })?;
                let path = String::from_utf8_lossy(path_bytes).into_owned();
                let idx = files.len();
                by_key.insert((None, path.clone()), idx);
                by_path.insert(path.clone(), idx);
                files.push(DiffFile {
                    path,
                    old_path: None,
                    status,
                    is_binary: false,
                    added_lines: 0,
                    removed_lines: 0,
                    hunks: Vec::new(),
                });
                i += 2;
            }
        } else {
            let mut parts = tok.splitn(3, |&b| b == b'\t');
            let added_b = parts.next().unwrap_or_default();
            let deleted_b = parts.next().unwrap_or_default();
            let rest_path = parts.next().unwrap_or_default();

            let is_binary = added_b == b"-" && deleted_b == b"-";
            let added = if is_binary {
                0
            } else {
                parse_numstat_count(added_b)
            };
            let removed = if is_binary {
                0
            } else {
                parse_numstat_count(deleted_b)
            };

            let target_idx = if rest_path.is_empty() {
                let old_bytes = tokens.get(i + 1).copied().unwrap_or_default();
                let new_bytes = tokens.get(i + 2).copied().unwrap_or_default();
                let old_path = String::from_utf8_lossy(old_bytes).into_owned();
                let new_path = String::from_utf8_lossy(new_bytes).into_owned();
                i += 3;
                by_key
                    .get(&(Some(old_path), new_path.clone()))
                    .copied()
                    .or_else(|| by_path.get(&new_path).copied())
            } else {
                let path = String::from_utf8_lossy(rest_path).into_owned();
                i += 1;
                by_key
                    .get(&(None, path.clone()))
                    .copied()
                    .or_else(|| by_path.get(&path).copied())
            };

            if let Some(idx) = target_idx {
                files[idx].is_binary = is_binary;
                files[idx].added_lines = added;
                files[idx].removed_lines = removed;
            }
        }
    }

    Ok(files)
}

fn parse_diff_status(raw: &str) -> DiffStatus {
    match raw.chars().next() {
        Some('A') => DiffStatus::Added,
        Some('D') => DiffStatus::Deleted,
        Some('R') => DiffStatus::Renamed,
        Some('C') => DiffStatus::Copied,
        Some('T') => DiffStatus::TypeChanged,
        _ => DiffStatus::Modified,
    }
}

fn parse_numstat_count(bytes: &[u8]) -> usize {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(0)
}

fn parse_combined_diff_files(bytes: &[u8], n_parents: usize) -> Vec<DiffFile> {
    if n_parents < 2 || bytes.is_empty() {
        return Vec::new();
    }

    let text = String::from_utf8_lossy(bytes);
    let hunk_marker = "@".repeat(n_parents + 1);
    let hunk_start_prefix = format!("{hunk_marker} -");
    let hunk_end_marker = format!(" {hunk_marker}");

    struct PendingCombinedFile {
        path: String,
        status: DiffStatus,
        is_binary: bool,
        added_lines: usize,
        removed_lines: usize,
        saw_lifecycle_change: bool,
    }

    let flush_file = |pending: Option<PendingCombinedFile>, out: &mut Vec<DiffFile>| {
        let Some(file) = pending else {
            return;
        };
        if file.is_binary
            || file.added_lines > 0
            || file.removed_lines > 0
            || file.saw_lifecycle_change
        {
            out.push(DiffFile {
                path: file.path,
                old_path: None,
                status: file.status,
                is_binary: file.is_binary,
                added_lines: file.added_lines,
                removed_lines: file.removed_lines,
                hunks: Vec::new(),
            });
        }
    };

    let mut files = Vec::new();
    let mut current: Option<PendingCombinedFile> = None;
    let mut in_hunk = false;

    for line in text.lines() {
        if let Some(raw_path) = line
            .strip_prefix("diff --cc ")
            .or_else(|| line.strip_prefix("diff --combined "))
        {
            flush_file(current.take(), &mut files);
            in_hunk = false;
            current = Some(PendingCombinedFile {
                path: unescape_git_path(raw_path),
                status: DiffStatus::Modified,
                is_binary: false,
                added_lines: 0,
                removed_lines: 0,
                saw_lifecycle_change: false,
            });
            continue;
        }

        let Some(file) = current.as_mut() else {
            continue;
        };

        if line.starts_with(&hunk_start_prefix) && line.contains(&hunk_end_marker) {
            in_hunk = true;
            continue;
        }

        if !in_hunk {
            if line.starts_with("new file mode ") {
                file.status = DiffStatus::Added;
                file.saw_lifecycle_change = true;
            } else if line.starts_with("deleted file mode ") {
                file.status = DiffStatus::Deleted;
                file.saw_lifecycle_change = true;
            } else if line.starts_with("Binary files ") || line == "GIT binary patch" {
                file.is_binary = true;
            }
            continue;
        }

        if file.is_binary {
            continue;
        }

        if let Some(prefix) = line.as_bytes().get(..n_parents) {
            if prefix.iter().all(|&b| b == b'+') {
                file.added_lines += 1;
            } else if prefix.iter().all(|&b| b == b'-') {
                file.removed_lines += 1;
            }
        }
    }

    flush_file(current, &mut files);
    files
}

fn attach_patch_hunks(files: &mut [DiffFile], patch_text: &str) {
    let mut header_map: HashMap<String, usize> = HashMap::with_capacity(files.len());
    let mut path_map: HashMap<String, usize> = HashMap::with_capacity(files.len());
    for (idx, file) in files.iter().enumerate() {
        let a_path = file.old_path.as_deref().unwrap_or(&file.path);
        header_map.insert(format!("diff --git a/{a_path} b/{}", file.path), idx);
        path_map.insert(file.path.clone(), idx);
    }

    let mut current_idx: Option<usize> = None;
    let mut active_hunk: Option<(DiffHunk, usize, usize, usize, usize)> = None;

    for line in patch_text.lines() {
        if let Some((hunk, old_line, new_line, rem_old, rem_new)) = active_hunk.as_mut() {
            if *rem_old == 0 && *rem_new == 0 && !line.starts_with('\\') {
                if let Some(idx) = current_idx {
                    files[idx].hunks.push(active_hunk.take().unwrap().0);
                } else {
                    active_hunk = None;
                }
            } else {
                match line.as_bytes().first().copied() {
                    Some(b'+') => {
                        hunk.added_lines.push((*new_line, line[1..].to_string()));
                        *new_line += 1;
                        *rem_new = rem_new.saturating_sub(1);
                    }
                    Some(b'-') => {
                        hunk.removed_lines.push((*old_line, line[1..].to_string()));
                        *old_line += 1;
                        *rem_old = rem_old.saturating_sub(1);
                    }
                    Some(b' ') => {
                        *old_line += 1;
                        *new_line += 1;
                        *rem_old = rem_old.saturating_sub(1);
                        *rem_new = rem_new.saturating_sub(1);
                    }
                    None if *rem_old > 0 && *rem_new > 0 => {
                        *old_line += 1;
                        *new_line += 1;
                        *rem_old -= 1;
                        *rem_new -= 1;
                    }
                    Some(b'\\') => {}
                    _ => {
                        if let Some(idx) = current_idx {
                            files[idx].hunks.push(active_hunk.take().unwrap().0);
                        } else {
                            active_hunk = None;
                        }
                    }
                }
                if active_hunk.is_some() {
                    continue;
                }
            }
        }

        if line.starts_with("diff --git ") {
            current_idx = header_map.get(line).copied();
            continue;
        }

        if current_idx.is_none() {
            if let Some(rest) = line
                .strip_prefix("rename to ")
                .or_else(|| line.strip_prefix("copy to "))
            {
                let unquoted = unescape_git_path(rest);
                current_idx = path_map.get(&unquoted).copied();
                continue;
            }
            if let Some(rest) = line.strip_prefix("+++ b/") {
                let trimmed = rest.strip_suffix('\t').unwrap_or(rest);
                let unquoted = unescape_git_path(trimmed);
                current_idx = path_map.get(&unquoted).copied();
                continue;
            }
            if let Some(rest) = line.strip_prefix("--- a/") {
                let trimmed = rest.strip_suffix('\t').unwrap_or(rest);
                let unquoted = unescape_git_path(trimmed);
                current_idx = path_map.get(&unquoted).copied();
                continue;
            }
        }

        if let Some(idx) = current_idx {
            if files[idx].is_binary {
                continue;
            }
            if line.starts_with("@@ ") {
                if let Some((old_start, old_count, new_start, new_count)) = parse_hunk_header(line)
                {
                    let hunk = DiffHunk {
                        old_start,
                        old_count,
                        new_start,
                        new_count,
                        added_lines: Vec::new(),
                        removed_lines: Vec::new(),
                    };
                    active_hunk = Some((hunk, old_start, new_start, old_count, new_count));
                }
            }
        }
    }

    if let (Some(idx), Some((hunk, _, _, _, _))) = (current_idx, active_hunk) {
        files[idx].hunks.push(hunk);
    }
}

fn parse_hunk_header(line: &str) -> Option<(usize, usize, usize, usize)> {
    let rest = line.strip_prefix("@@ -")?;
    let (range_part, _) = rest.split_once(" @@")?;
    let (old_spec, new_spec) = range_part.split_once(" +")?;
    let (old_start, old_count) = parse_hunk_range(old_spec)?;
    let (new_start, new_count) = parse_hunk_range(new_spec)?;
    Some((old_start, old_count, new_start, new_count))
}

fn parse_hunk_range(spec: &str) -> Option<(usize, usize)> {
    match spec.split_once(',') {
        Some((start_s, count_s)) => Some((
            start_s.parse::<usize>().ok()?,
            count_s.parse::<usize>().ok()?,
        )),
        None => Some((spec.parse::<usize>().ok()?, 1)),
    }
}

fn unescape_git_path(raw: &str) -> String {
    if !(raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2) {
        return raw.to_string();
    }
    let inner = &raw[1..raw.len() - 1];
    let bytes = inner.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'n' => {
                    out.push(b'\n');
                    i += 2;
                }
                b't' => {
                    out.push(b'\t');
                    i += 2;
                }
                b'r' => {
                    out.push(b'\r');
                    i += 2;
                }
                b'\\' => {
                    out.push(b'\\');
                    i += 2;
                }
                b'"' => {
                    out.push(b'"');
                    i += 2;
                }
                c if (b'0'..=b'7').contains(&c) && i + 3 < bytes.len() => {
                    if let Ok(oct_str) = std::str::from_utf8(&bytes[i + 1..i + 4]) {
                        if let Ok(val) = u8::from_str_radix(oct_str, 8) {
                            out.push(val);
                            i += 4;
                            continue;
                        }
                    }
                    out.push(bytes[i]);
                    i += 1;
                }
                other => {
                    out.push(other);
                    i += 2;
                }
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(unix)]
fn bytes_to_rel_path(raw: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    PathBuf::from(std::ffi::OsStr::from_bytes(raw))
}

#[cfg(not(unix))]
fn bytes_to_rel_path(raw: &[u8]) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(raw).into_owned())
}

fn read_untracked_diff_file(
    repo_root: &Path,
    raw_rel_path: &[u8],
    rel_path: String,
) -> Result<Option<DiffFile>> {
    let full_path = repo_root.join(bytes_to_rel_path(raw_rel_path));
    let meta = match fs::symlink_metadata(&full_path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };

    if meta.is_dir() {
        return Ok(None);
    }

    if meta.file_type().is_symlink() {
        let target = fs::read_link(&full_path)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let hunks = if target.is_empty() {
            Vec::new()
        } else {
            vec![DiffHunk {
                old_start: 0,
                old_count: 0,
                new_start: 1,
                new_count: 1,
                added_lines: vec![(1, target)],
                removed_lines: Vec::new(),
            }]
        };
        let added_lines = usize::from(!hunks.is_empty());
        return Ok(Some(DiffFile {
            path: rel_path,
            old_path: None,
            status: DiffStatus::Added,
            is_binary: false,
            added_lines,
            removed_lines: 0,
            hunks,
        }));
    }

    let bytes = fs::read(&full_path)?;
    if bytes.iter().take(8000).any(|&b| b == 0) {
        return Ok(Some(DiffFile {
            path: rel_path,
            old_path: None,
            status: DiffStatus::Added,
            is_binary: true,
            added_lines: 0,
            removed_lines: 0,
            hunks: Vec::new(),
        }));
    }

    let text = String::from_utf8_lossy(&bytes);
    let added: Vec<(usize, String)> = text
        .lines()
        .enumerate()
        .map(|(idx, line)| (idx + 1, line.to_string()))
        .collect();
    let count = added.len();
    let hunks = if count == 0 {
        Vec::new()
    } else {
        vec![DiffHunk {
            old_start: 0,
            old_count: 0,
            new_start: 1,
            new_count: count,
            added_lines: added,
            removed_lines: Vec::new(),
        }]
    };

    Ok(Some(DiffFile {
        path: rel_path,
        old_path: None,
        status: DiffStatus::Added,
        is_binary: false,
        added_lines: count,
        removed_lines: 0,
        hunks,
    }))
}
