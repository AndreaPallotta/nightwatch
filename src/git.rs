use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output};

use crate::model::{short_sha256_hex, NightwatchError, Result};

/// Git's universal empty-tree SHA-1 object ID, used when a repository has no commits yet.
pub const EMPTY_TREE_SHA: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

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
