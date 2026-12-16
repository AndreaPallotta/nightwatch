use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use globset::{Glob, GlobMatcher};
use regex::Regex;

use crate::config::InvariantsConfig;
use crate::git::{DiffFile, GitRepo};
use crate::model::{Finding, FindingCategory, NightwatchError, Result, Severity};

const LOCKFILE_NAMES: &[&str] = &[
    "Cargo.lock",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
];

const HOOK_START_MARKER: &str = "# >>> nightwatch";
const HOOK_END_MARKER: &str = "# <<< nightwatch";

fn min_file_matcher() -> &'static GlobMatcher {
    static MATCHER: OnceLock<GlobMatcher> = OnceLock::new();
    MATCHER.get_or_init(|| {
        Glob::new("*.min.*")
            .expect("valid *.min.* glob")
            .compile_matcher()
    })
}

fn github_issue_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"#\d+\b").expect("valid github/gitlab issue regex"))
}

fn compile_exclude_glob(raw: &str) -> Option<GlobMatcher> {
    let trimmed = raw.trim().trim_start_matches("./");
    if trimmed.is_empty() {
        return None;
    }
    let normalized = if trimmed.ends_with('/') {
        format!("{trimmed}**")
    } else {
        trimmed.to_string()
    };
    Glob::new(&normalized).ok().map(|g| g.compile_matcher())
}

fn is_size_excluded(file: &DiffFile, user_globs: &[GlobMatcher]) -> bool {
    if file.is_binary {
        return true;
    }
    let basename = Path::new(&file.path)
        .file_name()
        .and_then(|name| name.to_str());
    if let Some(name) = basename {
        if LOCKFILE_NAMES.contains(&name) || min_file_matcher().is_match(name) {
            return true;
        }
    }
    user_globs
        .iter()
        .any(|matcher| matcher.is_match(&file.path))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CommitSizeMetrics {
    changed_files: usize,
    changed_lines: usize,
}

fn measure_diff_size(diff: &[DiffFile], user_globs: &[GlobMatcher]) -> CommitSizeMetrics {
    let mut changed_files = 0usize;
    let mut changed_lines = 0usize;
    for file in diff {
        if is_size_excluded(file, user_globs) {
            continue;
        }
        changed_files += 1;
        changed_lines = changed_lines
            .saturating_add(file.added_lines)
            .saturating_add(file.removed_lines);
    }
    CommitSizeMetrics {
        changed_files,
        changed_lines,
    }
}

fn format_scoped_size_finding(
    rule_id: &str,
    severity: Severity,
    threshold_desc: &str,
    cap_lines: usize,
    cap_files: usize,
    action_suffix: &str,
    hits: &[(&str, CommitSizeMetrics)],
) -> Finding {
    let message = if hits.len() == 1 {
        let (label, m) = hits[0];
        format!(
            "{label} changes {} lines across {} non-excluded files, exceeding {threshold_desc} ({cap_lines} lines / {cap_files} files){action_suffix}",
            m.changed_lines, m.changed_files
        )
    } else {
        let details: Vec<String> = hits
            .iter()
            .map(|(label, m)| {
                format!(
                    "{label} ({} lines / {} files)",
                    m.changed_lines, m.changed_files
                )
            })
            .collect();
        format!(
            "{} commits/diffs exceed {threshold_desc} ({cap_lines} lines / {cap_files} files): {}{action_suffix}",
            hits.len(),
            details.join(", ")
        )
    };

    Finding::new(
        rule_id,
        "(commit)",
        None,
        None,
        severity,
        FindingCategory::CommitHygiene,
        message,
    )
}

fn evaluate_commit_size_scopes(
    config: &InvariantsConfig,
    scopes: &[(&str, CommitSizeMetrics)],
) -> Vec<Finding> {
    let mut too_large = Vec::new();
    let mut warns = Vec::new();

    for &(label, metrics) in scopes {
        let exceeds_max = metrics.changed_lines > config.commit.max_changed_lines
            || metrics.changed_files > config.commit.max_changed_files;
        if exceeds_max {
            too_large.push((label, metrics));
            continue;
        }
        let exceeds_warn = metrics.changed_lines > config.commit.warn_lines
            || metrics.changed_files > config.commit.warn_files;
        if exceeds_warn {
            warns.push((label, metrics));
        }
    }

    let mut findings = Vec::new();
    if !too_large.is_empty() {
        findings.push(format_scoped_size_finding(
            "commit-too-large",
            Severity::High,
            "maximum cap",
            config.commit.max_changed_lines,
            config.commit.max_changed_files,
            "; split into smaller commits",
            &too_large,
        ));
    }
    if !warns.is_empty() {
        findings.push(format_scoped_size_finding(
            "commit-size-warn",
            Severity::Medium,
            "warning threshold",
            config.commit.warn_lines,
            config.commit.warn_files,
            "",
            &warns,
        ));
    }
    findings
}

/// Checks non-excluded changed files and lines against `[commit]` warning and hard-block caps.
///
/// Excludes binary files, standard lockfiles (`Cargo.lock`, `package-lock.json`,
/// `pnpm-lock.yaml`, `yarn.lock`), `*.min.*` assets, and `config.commit.exclude_globs`.
pub fn check_commit_size(config: &InvariantsConfig, diff: &[DiffFile]) -> Vec<Finding> {
    let user_globs: Vec<GlobMatcher> = config
        .commit
        .exclude_globs
        .iter()
        .filter_map(|pat| compile_exclude_glob(pat))
        .collect();

    let metrics = measure_diff_size(diff, &user_globs);
    evaluate_commit_size_scopes(config, &[("Commit", metrics)])
}

/// Evaluates commit-size caps independently for each `(label, diff)` scope without summing them.
pub(crate) fn check_scoped_commit_sizes(
    config: &InvariantsConfig,
    scopes: &[(&str, &[DiffFile])],
) -> Vec<Finding> {
    if scopes.is_empty() {
        return Vec::new();
    }

    let user_globs: Vec<GlobMatcher> = config
        .commit
        .exclude_globs
        .iter()
        .filter_map(|pat| compile_exclude_glob(pat))
        .collect();

    let measured: Vec<(&str, CommitSizeMetrics)> = scopes
        .iter()
        .map(|&(label, diff)| (label, measure_diff_size(diff, &user_globs)))
        .collect();
    evaluate_commit_size_scopes(config, &measured)
}

/// Validates a commit message against `[tracker]` rules and optional run-scoped `run_issue`.
///
/// Standard Git comment lines starting with `#` (and everything after the Git verbose scissor line)
/// are stripped before scanning, while inline references such as `#42` on non-comment lines are
/// preserved.
pub fn check_commit_message(
    repo_root: &Path,
    config: &InvariantsConfig,
    run_issue: Option<&str>,
    msg: &str,
) -> Vec<Finding> {
    let bound_issue = run_issue.map(str::trim).filter(|s| !s.is_empty());
    if !config.tracker.require_issue_ref && bound_issue.is_none() {
        return Vec::new();
    }

    let cleaned = strip_git_commit_comments(msg);
    match config.tracker.mode.as_str() {
        "github_gitlab" => check_github_gitlab_message(&cleaned, bound_issue),
        "regex" => check_regex_message(&cleaned, config.tracker.pattern.as_deref(), bound_issue),
        "local_markdown" => check_local_markdown_message(
            repo_root,
            &cleaned,
            config.tracker.pattern.as_deref(),
            bound_issue,
        ),
        other => vec![commit_msg_finding(
            "commit-missing-issue",
            format!(
                "Unsupported tracker.mode '{other}' in invariants.toml; expected 'github_gitlab', 'regex', or 'local_markdown'"
            ),
        )],
    }
}

fn commit_msg_finding(rule_id: &str, message: impl Into<String>) -> Finding {
    Finding::new(
        rule_id,
        "COMMIT_EDITMSG",
        None,
        None,
        Severity::High,
        FindingCategory::CommitHygiene,
        message,
    )
}

fn strip_git_commit_comments(msg: &str) -> String {
    let mut kept = Vec::new();
    for line in msg.lines() {
        if line == "# ------------------------ >8 ------------------------" {
            break;
        }
        if line.starts_with('#') {
            continue;
        }
        kept.push(line);
    }
    kept.join("\n")
}

fn has_token_boundary_match(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let mut start = 0;
    while let Some(offset) = haystack[start..].find(needle) {
        let match_start = start + offset;
        let match_end = match_start + needle.len();
        let left_ok = haystack[..match_start]
            .chars()
            .next_back()
            .is_none_or(|ch| !ch.is_ascii_alphanumeric() && ch != '_');
        let right_ok = haystack[match_end..]
            .chars()
            .next()
            .is_none_or(|ch| !ch.is_ascii_alphanumeric() && ch != '_');
        if left_ok && right_ok {
            return true;
        }
        start = match_end;
    }
    false
}

fn check_github_gitlab_message(cleaned: &str, bound_issue: Option<&str>) -> Vec<Finding> {
    let matches: Vec<&str> = github_issue_re()
        .find_iter(cleaned)
        .map(|m| m.as_str())
        .collect();

    if matches.is_empty() {
        return vec![commit_msg_finding(
            "commit-missing-issue",
            "Commit message must include a GitHub/GitLab issue reference matching '#<number>' (e.g. '(#42)')",
        )];
    }

    if let Some(bound) = bound_issue {
        let normalized = if bound.chars().all(|c| c.is_ascii_digit()) {
            format!("#{bound}")
        } else {
            bound.to_string()
        };
        let matched_bound = matches.contains(&normalized.as_str())
            || (!normalized.starts_with('#') && has_token_boundary_match(cleaned, &normalized));
        if !matched_bound {
            return vec![commit_msg_finding(
                "commit-issue-mismatch",
                format!(
                    "Active run is bound to issue '{bound}', but commit message references only {}",
                    matches.join(", ")
                ),
            )];
        }
    }

    Vec::new()
}

fn check_regex_message(
    cleaned: &str,
    pattern: Option<&str>,
    bound_issue: Option<&str>,
) -> Vec<Finding> {
    let Some(raw_pat) = pattern.map(str::trim).filter(|s| !s.is_empty()) else {
        return vec![commit_msg_finding(
            "commit-missing-issue",
            "Tracker mode 'regex' requires a non-empty [tracker].pattern in invariants.toml",
        )];
    };

    let re = match Regex::new(raw_pat) {
        Ok(re) => re,
        Err(err) => {
            return vec![commit_msg_finding(
                "commit-missing-issue",
                format!("Invalid [tracker].pattern regex '{raw_pat}': {err}"),
            )];
        }
    };

    let matches: Vec<&str> = re.find_iter(cleaned).map(|m| m.as_str()).collect();
    if matches.is_empty() {
        return vec![commit_msg_finding(
            "commit-missing-issue",
            format!("Commit message must include an issue reference matching regex '{raw_pat}'"),
        )];
    }

    if let Some(bound) = bound_issue {
        let matched_bound = matches.contains(&bound) || has_token_boundary_match(cleaned, bound);
        if !matched_bound {
            return vec![commit_msg_finding(
                "commit-issue-mismatch",
                format!(
                    "Active run is bound to issue '{bound}', but commit message references only {}",
                    matches.join(", ")
                ),
            )];
        }
    }

    Vec::new()
}

#[derive(Debug)]
enum MarkdownPathCheck {
    Valid(String),
    Missing,
    Traversal,
}

fn check_local_markdown_message(
    repo_root: &Path,
    cleaned: &str,
    pattern: Option<&str>,
    bound_issue: Option<&str>,
) -> Vec<Finding> {
    let candidates = extract_markdown_candidates(cleaned);
    let mut verified_paths = Vec::new();
    let mut saw_traversal = false;
    let mut missing_candidates = Vec::new();

    for candidate in &candidates {
        match verify_repo_markdown_path(repo_root, candidate) {
            MarkdownPathCheck::Valid(norm) => {
                if !verified_paths.contains(&norm) {
                    verified_paths.push(norm);
                }
            }
            MarkdownPathCheck::Traversal => {
                saw_traversal = true;
            }
            MarkdownPathCheck::Missing => {
                missing_candidates.push(candidate.as_str());
            }
        }
    }

    if saw_traversal {
        return vec![commit_msg_finding(
            "commit-missing-issue",
            "Commit message references a Markdown task path outside the repository root (path traversal is not allowed)",
        )];
    }

    // Also resolve configured task-ID regex matches to repository `.md` files even when
    // incidental `.md` paths (e.g. `README.md`) appear in the commit message.
    if let Some(raw_pat) = pattern.map(str::trim).filter(|s| !s.is_empty()) {
        let re = match Regex::new(raw_pat) {
            Ok(re) => re,
            Err(err) => {
                return vec![commit_msg_finding(
                    "commit-missing-issue",
                    format!("Invalid [tracker].pattern regex '{raw_pat}': {err}"),
                )];
            }
        };
        for m in re.find_iter(cleaned) {
            let task_id = m.as_str();
            for rel in [
                format!("{task_id}.md"),
                format!("docs/tasks/{task_id}.md"),
                format!("tasks/{task_id}.md"),
                format!("docs/{task_id}.md"),
            ] {
                if let MarkdownPathCheck::Valid(norm) = verify_repo_markdown_path(repo_root, &rel) {
                    if !verified_paths.contains(&norm) {
                        verified_paths.push(norm);
                    }
                    break;
                }
            }
        }
    }

    if verified_paths.is_empty() {
        let detail = if missing_candidates.is_empty() {
            "Commit message must reference an existing repository '.md' task file (e.g. 'docs/tasks/auth.md')".to_string()
        } else {
            format!(
                "Referenced local Markdown task file(s) do not exist in repository: {}",
                missing_candidates.join(", ")
            )
        };
        return vec![commit_msg_finding("commit-missing-issue", detail)];
    }

    if let Some(bound) = bound_issue {
        let bound_no_frag = bound.split_once('#').map_or(bound, |(p, _)| p);
        let matched_bound = if bound_no_frag.ends_with(".md") {
            normalize_rel_path(bound_no_frag)
                .is_some_and(|norm_bound| verified_paths.iter().any(|p| p == &norm_bound))
        } else {
            let norm_no_ext = normalize_rel_path(bound_no_frag);
            verified_paths.iter().any(|p| {
                norm_no_ext
                    .as_deref()
                    .is_some_and(|nb| p.strip_suffix(".md") == Some(nb))
                    || Path::new(p)
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .is_some_and(|stem| stem == bound_no_frag)
            })
        };

        if !matched_bound {
            return vec![commit_msg_finding(
                "commit-issue-mismatch",
                format!(
                    "Active run is bound to '{bound}', but commit message references only {}",
                    verified_paths.join(", ")
                ),
            )];
        }
    }

    Vec::new()
}

fn extract_markdown_candidates(cleaned: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for word in cleaned.split_whitespace() {
        for raw_piece in word.split(['[', ']', '(', ')', '<', '>', '"', '\'', '`', ',', ';']) {
            let trimmed = raw_piece.trim_end_matches(['.', ':', '!', '?']);
            let path_part = trimmed.split_once('#').map_or(trimmed, |(p, _)| p);
            if path_part.len() > 3 && path_part.ends_with(".md") && seen.insert(path_part) {
                out.push(path_part.to_string());
            }
        }
    }
    out
}

fn normalize_rel_path(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.starts_with('/') || raw.starts_with('\\') {
        return None;
    }
    let path = Path::new(raw);
    if path.is_absolute() {
        return None;
    }
    let mut segments = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => segments.push(part.to_string_lossy().into_owned()),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if segments.is_empty() {
        None
    } else {
        Some(segments.join("/"))
    }
}

fn verify_repo_markdown_path(repo_root: &Path, raw_candidate: &str) -> MarkdownPathCheck {
    let Some(norm_rel) = normalize_rel_path(raw_candidate) else {
        return MarkdownPathCheck::Traversal;
    };
    let Ok(canon_root) = fs::canonicalize(repo_root) else {
        return MarkdownPathCheck::Missing;
    };

    let joined = norm_rel
        .split('/')
        .fold(repo_root.to_path_buf(), |acc, seg| acc.join(seg));
    let Ok(canon_target) = fs::canonicalize(&joined) else {
        return MarkdownPathCheck::Missing;
    };

    if !canon_target.starts_with(&canon_root) {
        return MarkdownPathCheck::Traversal;
    }
    if !canon_target.is_file() {
        return MarkdownPathCheck::Missing;
    }
    MarkdownPathCheck::Valid(norm_rel)
}

/// Installs idempotent `pre-commit` and `commit-msg` Git hooks for `repo`.
///
/// Resolves the hooks directory via `git rev-parse --git-path hooks` so linked Git worktrees
/// and custom `core.hooksPath` configurations are handled properly. Existing user hook content
/// outside the `# >>> nightwatch` / `# <<< nightwatch` block is preserved verbatim.
pub fn install_git_hooks(repo: &GitRepo) -> Result<()> {
    let hooks_dir = resolve_hooks_dir(repo)?;
    fs::create_dir_all(&hooks_dir)?;

    install_single_hook(
        &hooks_dir.join("pre-commit"),
        &format_hook_block("nightwatch hook pre-commit"),
    )?;
    install_single_hook(
        &hooks_dir.join("commit-msg"),
        &format_hook_block("nightwatch hook commit-msg \"$1\""),
    )?;
    Ok(())
}

fn resolve_hooks_dir(repo: &GitRepo) -> Result<PathBuf> {
    let out = repo.run_git(&["rev-parse", "--git-path", "hooks"])?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(NightwatchError::Git(format!(
            "git rev-parse --git-path hooks failed: {}",
            stderr.trim()
        )));
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if raw.is_empty() {
        return Err(NightwatchError::Git(
            "git rev-parse --git-path hooks returned an empty path".into(),
        ));
    }
    let candidate = PathBuf::from(&raw);
    if candidate.is_absolute() {
        Ok(candidate)
    } else {
        Ok(repo.repo_root().join(candidate))
    }
}

fn format_hook_block(command: &str) -> String {
    format!(
        "{HOOK_START_MARKER}\nif command -v nightwatch >/dev/null 2>&1; then\n  {command} || exit $?\nfi\n{HOOK_END_MARKER}"
    )
}

fn install_single_hook(hook_path: &Path, block: &str) -> Result<()> {
    let existing = match fs::read_to_string(hook_path) {
        Ok(contents) => contents,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(err) => return Err(err.into()),
    };

    let updated = upsert_managed_block(&existing, block, hook_path)?;
    fs::write(hook_path, updated)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(hook_path)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(hook_path, perms)?;
    }

    Ok(())
}

fn upsert_managed_block(existing: &str, block: &str, hook_path: &Path) -> Result<String> {
    if existing.trim().is_empty() {
        return Ok(format!("#!/bin/sh\n\n{block}\n"));
    }

    let lines: Vec<&str> = existing.lines().collect();
    let start_idx = lines
        .iter()
        .position(|line| line.trim_end_matches('\r') == HOOK_START_MARKER);
    let end_idx = lines
        .iter()
        .position(|line| line.trim_end_matches('\r') == HOOK_END_MARKER);

    match (start_idx, end_idx) {
        (Some(start), Some(end)) if end > start => {
            let mut out = String::new();
            if start > 0 {
                out.push_str(&lines[..start].join("\n"));
                out.push('\n');
            }
            out.push_str(block);
            out.push('\n');
            if end + 1 < lines.len() {
                out.push_str(&lines[end + 1..].join("\n"));
                out.push('\n');
            }
            Ok(out)
        }
        (None, None) => {
            let mut out = existing.to_string();
            if !out.ends_with('\n') {
                out.push('\n');
            }
            if !out.ends_with("\n\n") {
                out.push('\n');
            }
            out.push_str(block);
            out.push('\n');
            Ok(out)
        }
        _ => Err(NightwatchError::Config(format!(
            "Hook file '{}' has malformed nightwatch marker block; expected both '{HOOK_START_MARKER}' and '{HOOK_END_MARKER}' in order",
            hook_path.display()
        ))),
    }
}
