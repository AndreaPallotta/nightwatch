use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Component, Path};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

use crate::adapter::{
    AdapterRegistry, DetectedDefault, ExportSymbol, FileAnalysisContext, FunctionFingerprint,
};
use crate::baseline::run_baseline_guards;
use crate::commit_guard::{check_commit_size, check_scoped_commit_sizes};
use crate::config::{InvariantsConfig, INVARIANTS_REL_PATH};
use crate::git::{DiffFile, DiffStatus, GitRepo};
use crate::model::{DisputeEntry, Finding, FindingCategory, NightwatchError, Result, Severity};
use crate::run_store::{RunLedger, RunStore};

/// Aggregated deterministic verification report produced by [`run_scan`] and [`run_scan_since`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReport {
    pub base_sha: String,
    pub findings: Vec<Finding>,
    pub blocked: bool,
    pub disputed_suppressions: Vec<DisputeEntry>,
    pub detected_defaults: Vec<DetectedDefault>,
    pub fingerprints: Vec<FunctionFingerprint>,
    pub exports: Vec<ExportSymbol>,
    pub diff_files: Vec<DiffFile>,
}

/// Runs baseline guards, commit-size checks, and language adapters against the current repository diff.
///
/// Uses the active unclosed run's pinned `base_sha` (or `HEAD` / empty-tree when no active run exists),
/// loads `.nightwatch/invariants.toml` strictly from `base_sha`, and applies exact `(rule_id, file, symbol)`
/// allowlist and active run dispute suppressions.
pub fn run_scan(repo: &GitRepo, store: &RunStore, staged_only: bool) -> Result<ScanReport> {
    run_scan_since(repo, store, None, staged_only)
}

/// Runs verification against `since_ref` (or the active run's pinned `base_sha` when `None`).
pub fn run_scan_since(
    repo: &GitRepo,
    store: &RunStore,
    since_ref: Option<&str>,
    staged_only: bool,
) -> Result<ScanReport> {
    let active_run = store.active_meta()?.filter(|m| m.closed_at.is_none());
    let base_sha = match since_ref.map(str::trim).filter(|s| !s.is_empty()) {
        Some(rev) => repo.resolve_base_rev(rev)?,
        None => match &active_run {
            Some(meta) => meta.base_sha.clone(),
            None => repo.head_or_empty_tree_sha()?,
        },
    };

    let ledger = if active_run.is_some() {
        store.load_ledger()?
    } else {
        RunLedger::default()
    };

    run_scan_with_ledger(repo, base_sha, &ledger, staged_only)
}

pub(crate) fn run_scan_with_ledger(
    repo: &GitRepo,
    base_sha: String,
    ledger: &RunLedger,
    staged_only: bool,
) -> Result<ScanReport> {
    let disputes = &ledger.disputes;
    let config = InvariantsConfig::load_from_rev(repo, &base_sha)?;
    let diff_files = repo.diff_since(&base_sha, staged_only)?;

    let mut raw_findings = run_baseline_guards(repo, &config, &diff_files);
    raw_findings.extend(evaluate_commit_size_findings(
        repo,
        &config,
        &base_sha,
        &diff_files,
        staged_only,
    )?);

    let registry = AdapterRegistry::default_v3();
    let mut detected_defaults = Vec::new();
    let mut fingerprints = Vec::new();
    let mut exports = Vec::new();
    let old_rev = if staged_only {
        "HEAD"
    } else {
        base_sha.as_str()
    };

    for file in &diff_files {
        if file.is_binary {
            continue;
        }
        let path = Path::new(&file.path);
        if registry.for_path(path).is_none() {
            continue;
        }
        if file.status == DiffStatus::Deleted {
            if !is_test_source_path(&file.path) {
                let old_rel = file.old_path.as_deref().unwrap_or(&file.path);
                if let Some(old_src) = repo.show_file_at_rev(old_rev, Path::new(old_rel))? {
                    let old_exports =
                        collect_exports_for_source(&registry, &file.path, &old_src, &config);
                    raw_findings.extend(collect_breaking_api_findings(
                        &file.path,
                        &old_exports,
                        &[],
                        true,
                    ));
                }
            }
            continue;
        }
        let Some(new_source) = load_new_source(repo, &file.path, staged_only)? else {
            continue;
        };
        let adapters = registry.all_for_path(path, &new_source);
        if adapters.is_empty() {
            continue;
        }
        let old_source = if file.status == DiffStatus::Added {
            None
        } else {
            let old_rel = file.old_path.as_deref().unwrap_or(&file.path);
            repo.show_file_at_rev(old_rev, Path::new(old_rel))?
        };

        let mut added_lines: Vec<usize> = file
            .hunks
            .iter()
            .flat_map(|h| h.added_lines.iter().map(|(ln, _)| *ln))
            .collect();
        if added_lines.is_empty() && file.status != DiffStatus::Added {
            // Avoid falling into adapter unscoped full-file mode on deletion-only or pure-rename diffs
            // while still allowing assertion-count-drop analysis against `old_source`.
            added_lines.push(0);
        }

        let ctx = FileAnalysisContext {
            file_path: &file.path,
            new_source: &new_source,
            old_source: old_source.as_deref(),
            added_lines: &added_lines,
            config: &config,
        };
        let mut file_exports = Vec::new();
        for adapter in adapters {
            let signals = adapter.analyze_file(&ctx);
            raw_findings.extend(signals.findings);
            detected_defaults.extend(signals.detected_defaults);
            fingerprints.extend(signals.fingerprints);
            file_exports.extend(signals.exports);
        }
        if !is_test_source_path(&file.path) {
            if let Some(old_src) = old_source.as_deref() {
                let old_exports =
                    collect_exports_for_source(&registry, &file.path, old_src, &config);
                raw_findings.extend(collect_breaking_api_findings(
                    &file.path,
                    &old_exports,
                    &file_exports,
                    false,
                ));
            }
        }
        exports.extend(file_exports);
    }

    check_undisclosed_assumptions(&detected_defaults, ledger, &mut raw_findings);
    check_duplicate_functions(&fingerprints, &mut raw_findings);
    if config.rules.enable_orphan_exports {
        check_orphan_exports(repo, staged_only, &exports, &mut raw_findings)?;
    }

    let mut findings = Vec::new();
    let mut disputed_suppressions = Vec::new();
    let mut seen_disputes: HashSet<(String, String, Option<String>)> = HashSet::new();

    for finding in raw_findings {
        if finding.rule_id != "invariant-tamper" {
            if is_finding_allowlisted(&finding, &config) {
                continue;
            }
            if let Some(dispute) = disputes.iter().rev().find(|d| d.matches_finding(&finding)) {
                let key = (
                    dispute.rule_id.clone(),
                    dispute.file.clone(),
                    dispute.symbol.clone(),
                );
                if seen_disputes.insert(key) {
                    disputed_suppressions.push(dispute.clone());
                }
                continue;
            }
        }
        findings.push(finding);
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.symbol.cmp(&b.symbol))
    });

    let blocked = findings.iter().any(|f| f.severity.is_blocking());

    Ok(ScanReport {
        base_sha,
        findings,
        blocked,
        disputed_suppressions,
        detected_defaults,
        fingerprints,
        exports,
        diff_files,
    })
}

fn evaluate_commit_size_findings(
    repo: &GitRepo,
    config: &InvariantsConfig,
    base_sha: &str,
    diff_files: &[DiffFile],
    staged_only: bool,
) -> Result<Vec<Finding>> {
    if staged_only || repo.is_unborn() {
        return Ok(check_commit_size(config, diff_files));
    }

    let head_sha = repo.head_sha()?;
    if base_sha == head_sha {
        return Ok(check_commit_size(config, diff_files));
    }

    let commits = repo.commits_since(base_sha)?;
    let mut scoped_diffs: Vec<(String, Vec<DiffFile>)> = Vec::with_capacity(commits.len() + 1);
    for commit in commits {
        let per_commit_diff = repo.diff_commit_stats(&commit.sha, &commit.parents)?;
        if !per_commit_diff.is_empty() {
            let short_sha: String = commit.sha.chars().take(7).collect();
            scoped_diffs.push((format!("Commit {short_sha}"), per_commit_diff));
        }
    }

    let uncommitted_diff = repo.diff_since(&head_sha, false)?;
    if !uncommitted_diff.is_empty() {
        scoped_diffs.push(("Uncommitted working tree".to_string(), uncommitted_diff));
    }

    let scope_refs: Vec<(&str, &[DiffFile])> = scoped_diffs
        .iter()
        .map(|(label, files)| (label.as_str(), files.as_slice()))
        .collect();
    Ok(check_scoped_commit_sizes(config, &scope_refs))
}

/// Returns `true` when `finding` matches an exact `(rule_id, file, symbol)` entry in `config.allowlist`.
///
/// `invariant-tamper` findings are never allowlistable.
pub fn is_finding_allowlisted(finding: &Finding, config: &InvariantsConfig) -> bool {
    if finding.rule_id == "invariant-tamper" {
        return false;
    }
    config.allowlist.iter().any(|entry| {
        entry.rule_id == finding.rule_id
            && entry.file == finding.file
            && entry.symbol == finding.symbol
    })
}

/// Returns `true` when `finding` is suppressed by either `config.allowlist` or an exact-triple `DisputeEntry`.
///
/// `invariant-tamper` findings are never suppressible.
pub fn is_finding_suppressed(
    finding: &Finding,
    config: &InvariantsConfig,
    disputes: &[DisputeEntry],
) -> bool {
    if finding.rule_id == "invariant-tamper" {
        return false;
    }
    is_finding_allowlisted(finding, config) || disputes.iter().any(|d| d.matches_finding(finding))
}

pub(crate) fn load_new_source(
    repo: &GitRepo,
    rel_path: &str,
    staged_only: bool,
) -> Result<Option<String>> {
    let clean_rel = validate_rel_path(rel_path)?;
    let bytes = if staged_only {
        let obj_spec = format!(":{clean_rel}");
        let type_out = repo.run_git(&["cat-file", "-t", &obj_spec])?;
        if !type_out.status.success() {
            return Ok(None);
        }
        if String::from_utf8_lossy(&type_out.stdout).trim() != "blob" {
            return Ok(None);
        }
        let show_out = repo.run_git(&["show", &obj_spec])?;
        if !show_out.status.success() {
            return Ok(None);
        }
        show_out.stdout
    } else {
        let full_path = repo.repo_root().join(clean_rel);
        let meta = match fs::symlink_metadata(&full_path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Ok(None);
        }
        fs::read(&full_path)?
    };

    Ok(decode_text_bytes(bytes))
}

fn decode_text_bytes(bytes: Vec<u8>) -> Option<String> {
    if bytes.iter().take(8000).any(|&b| b == 0) {
        return None;
    }

    match String::from_utf8(bytes) {
        Ok(text) if !text.contains('\0') => Some(text),
        Ok(_) | Err(_) => None,
    }
}

fn check_undisclosed_assumptions(
    detected_defaults: &[DetectedDefault],
    ledger: &RunLedger,
    raw_findings: &mut Vec<Finding>,
) {
    for default in detected_defaults {
        let disclosed_in_assumptions = ledger
            .assumptions
            .iter()
            .any(|a| ledger_refs_match_file(&a.files_and_lines, &default.file));
        let disclosed_in_questions = ledger
            .questions
            .iter()
            .any(|q| ledger_refs_match_file(&q.files_and_lines, &default.file));

        if disclosed_in_assumptions || disclosed_in_questions {
            continue;
        }

        raw_findings.push(Finding::new(
            "undisclosed-assumption",
            &default.file,
            default.symbol.as_deref(),
            Some(default.line),
            Severity::Medium,
            FindingCategory::UndisclosedAssumption,
            format!(
                "Undisclosed {} default: {} (log via nightwatch_log_assumption or nightwatch_flag_question)",
                default.category, default.summary
            ),
        ));
    }
}

fn ledger_refs_match_file(refs: &[String], target_file: &str) -> bool {
    let target = normalize_rel_for_match(target_file);
    if target.is_empty() {
        return false;
    }
    refs.iter().any(|entry| {
        let norm = normalize_rel_for_match(entry);
        if norm == target {
            return true;
        }
        norm.strip_prefix(&target).is_some_and(|rest| {
            rest.starts_with(':')
                || rest.starts_with('#')
                || rest.starts_with(',')
                || rest.starts_with(char::is_whitespace)
        })
    })
}

pub(crate) fn normalize_rel_for_match(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
    if replaced.starts_with('/') {
        return replaced;
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                let _ = parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

fn check_duplicate_functions(
    fingerprints: &[FunctionFingerprint],
    raw_findings: &mut Vec<Finding>,
) {
    let mut by_hash: BTreeMap<&str, Vec<&FunctionFingerprint>> = BTreeMap::new();
    for fp in fingerprints {
        if fp.statement_count >= 8 {
            by_hash.entry(fp.ast_hash.as_str()).or_default().push(fp);
        }
    }

    for (_, mut members) in by_hash {
        members.sort_by(|a, b| {
            a.file
                .cmp(&b.file)
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.symbol.cmp(&b.symbol))
        });

        let mut seen_pairs: HashSet<(&str, &str)> = HashSet::new();
        let mut unique: Vec<&FunctionFingerprint> = Vec::with_capacity(members.len());
        for fp in members {
            if seen_pairs.insert((fp.file.as_str(), fp.symbol.as_str())) {
                unique.push(fp);
            }
        }

        if unique.len() < 2 {
            continue;
        }

        let canonical = unique[0];
        for dup in &unique[1..] {
            raw_findings.push(Finding::new(
                "duplicate-function",
                &dup.file,
                Some(&dup.symbol),
                Some(dup.line),
                Severity::Low,
                FindingCategory::StructuralSlop,
                format!(
                    "Near-duplicate function ({} statements) matches `{}` in {}:{}",
                    dup.statement_count, canonical.symbol, canonical.file, canonical.line
                ),
            ));
        }
    }
}

fn check_orphan_exports(
    repo: &GitRepo,
    staged_only: bool,
    exports: &[ExportSymbol],
    raw_findings: &mut Vec<Finding>,
) -> Result<()> {
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut unique_exports: Vec<(&ExportSymbol, String, String)> = Vec::new();
    for exp in exports {
        let norm_file = normalize_rel_for_match(&exp.file);
        let needle = symbol_search_ident(&exp.symbol).to_string();
        if needle.is_empty() {
            continue;
        }
        if seen.insert((norm_file.clone(), exp.symbol.clone())) {
            unique_exports.push((exp, norm_file, needle));
        }
    }

    if unique_exports.is_empty() {
        return Ok(());
    }

    let queries: Vec<RepoTokenQuery<'_>> = unique_exports
        .iter()
        .map(|(_, norm_file, needle)| RepoTokenQuery {
            needle: needle.as_str(),
            kind: TokenMatchKind::Identifier,
            exclude_file: Some(norm_file.as_str()),
        })
        .collect();

    let counts = count_repo_token_matches(repo, staged_only, &queries)?;
    for ((exp, _, _), count) in unique_exports.into_iter().zip(counts) {
        if count == 0 {
            raw_findings.push(Finding::new(
                "orphan-export",
                &exp.file,
                Some(&exp.symbol),
                Some(exp.line),
                Severity::Low,
                FindingCategory::StructuralSlop,
                format!(
                    "Exported symbol `{}` has no external references in tracked repository files",
                    exp.symbol
                ),
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenMatchKind {
    Identifier,
    FileBasename,
}

pub(crate) struct RepoTokenQuery<'a> {
    pub needle: &'a str,
    pub kind: TokenMatchKind,
    pub exclude_file: Option<&'a str>,
}

pub(crate) fn symbol_search_ident(symbol: &str) -> &str {
    let trimmed = symbol.trim();
    if !trimmed.chars().any(char::is_whitespace) {
        if let Some((_, leaf)) = trimmed.rsplit_once("::") {
            if !leaf.is_empty() {
                return leaf;
            }
        }
        if let Some((_, leaf)) = trimmed.rsplit_once('.') {
            if !leaf.is_empty() {
                return leaf;
            }
        }
    }
    trimmed
}

pub(crate) fn count_repo_token_matches(
    repo: &GitRepo,
    staged_only: bool,
    queries: &[RepoTokenQuery<'_>],
) -> Result<Vec<usize>> {
    let mut counts = vec![0usize; queries.len()];
    if queries.is_empty() || queries.iter().all(|q| q.needle.is_empty()) {
        return Ok(counts);
    }

    if staged_only {
        count_staged_token_matches(repo, queries, &mut counts)?;
    } else {
        count_worktree_token_matches(repo, queries, &mut counts)?;
    }
    Ok(counts)
}

fn count_worktree_token_matches(
    repo: &GitRepo,
    queries: &[RepoTokenQuery<'_>],
    counts: &mut [usize],
) -> Result<()> {
    let mut paths = Vec::new();
    let mut seen = HashSet::new();

    for args in [
        ["-c", "core.quotePath=false", "ls-files", "-z"].as_slice(),
        [
            "-c",
            "core.quotePath=false",
            "ls-files",
            "--others",
            "--exclude-standard",
            "-z",
        ]
        .as_slice(),
    ] {
        let out = repo.run_git(args)?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(NightwatchError::Git(format!(
                "git {} failed: {}",
                args.join(" "),
                stderr.trim()
            )));
        }
        for raw in out.stdout.split(|&b| b == 0) {
            if raw.is_empty() {
                continue;
            }
            let rel = normalize_rel_for_match(&String::from_utf8_lossy(raw));
            if rel.is_empty() || rel == INVARIANTS_REL_PATH || !seen.insert(rel.clone()) {
                continue;
            }
            paths.push(rel);
        }
    }

    for rel_path in paths {
        if !queries
            .iter()
            .any(|q| !q.needle.is_empty() && q.exclude_file != Some(rel_path.as_str()))
        {
            continue;
        }
        let full_path = repo.repo_root().join(&rel_path);
        let meta = match fs::symlink_metadata(&full_path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        };
        if !meta.is_file() || meta.file_type().is_symlink() {
            continue;
        }
        let bytes = fs::read(&full_path)?;
        let Some(text) = decode_text_bytes(bytes) else {
            continue;
        };
        accumulate_token_matches(&rel_path, &text, queries, counts);
    }

    Ok(())
}

fn count_staged_token_matches(
    repo: &GitRepo,
    queries: &[RepoTokenQuery<'_>],
    counts: &mut [usize],
) -> Result<()> {
    let out = repo.run_git(&["-c", "core.quotePath=false", "ls-files", "--stage", "-z"])?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(NightwatchError::Git(format!(
            "git ls-files --stage failed: {}",
            stderr.trim()
        )));
    }

    let mut entries: Vec<(String, String)> = Vec::new();
    let mut seen_paths = HashSet::new();
    for record in out.stdout.split(|&b| b == 0) {
        if record.is_empty() {
            continue;
        }
        let Some(tab_pos) = record.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let meta = String::from_utf8_lossy(&record[..tab_pos]);
        let mut parts = meta.split(' ');
        let Some(mode) = parts.next() else { continue };
        let Some(oid) = parts.next() else { continue };
        if !matches!(mode, "100644" | "100755") {
            continue;
        }
        let rel = normalize_rel_for_match(&String::from_utf8_lossy(&record[tab_pos + 1..]));
        if rel.is_empty() || rel == INVARIANTS_REL_PATH || !seen_paths.insert(rel.clone()) {
            continue;
        }
        if queries
            .iter()
            .any(|q| !q.needle.is_empty() && q.exclude_file != Some(rel.as_str()))
        {
            entries.push((rel, oid.to_string()));
        }
    }

    if entries.is_empty() {
        return Ok(());
    }

    let mut child = Command::new("git")
        .arg("-C")
        .arg(repo.repo_root())
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| NightwatchError::Git(format!("failed to invoke git cat-file: {err}")))?;

    let child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| NightwatchError::Git("failed to capture git cat-file stdin".into()))?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| NightwatchError::Git("failed to capture git cat-file stdout".into()))?;

    let read_result: Result<()> = std::thread::scope(|scope| {
        let writer = scope.spawn(|| -> std::io::Result<()> {
            let mut stdin = child_stdin;
            for (_, oid) in &entries {
                writeln!(stdin, "{oid}")?;
            }
            stdin.flush()?;
            Ok(())
        });

        let mut reader = BufReader::new(child_stdout);
        let mut header = String::new();
        for (rel_path, _) in &entries {
            header.clear();
            let n = reader.read_line(&mut header)?;
            if n == 0 {
                return Err(NightwatchError::Git(
                    "unexpected EOF from git cat-file --batch".into(),
                ));
            }
            let trimmed = header.trim_end_matches(['\r', '\n']);
            let mut parts = trimmed.split(' ');
            let _oid = parts.next();
            let obj_type = parts.next();
            let size_opt = parts.next().and_then(|s| s.parse::<usize>().ok());
            let (Some("blob"), Some(size)) = (obj_type, size_opt) else {
                if let Some(skip_len) = size_opt {
                    let mut discard = vec![0u8; skip_len + 1];
                    reader.read_exact(&mut discard)?;
                }
                continue;
            };

            let mut buf = vec![0u8; size];
            reader.read_exact(&mut buf)?;
            let mut lf = [0u8; 1];
            reader.read_exact(&mut lf)?;

            if let Some(text) = decode_text_bytes(buf) {
                accumulate_token_matches(rel_path, &text, queries, counts);
            }
        }

        writer
            .join()
            .map_err(|_| NightwatchError::Git("git cat-file writer thread panicked".into()))??;
        Ok(())
    });

    let status = child
        .wait()
        .map_err(|err| NightwatchError::Git(format!("failed waiting on git cat-file: {err}")))?;
    read_result?;
    if !status.success() {
        return Err(NightwatchError::Git(format!(
            "git cat-file --batch exited with status {status}"
        )));
    }

    Ok(())
}

fn accumulate_token_matches(
    rel_path: &str,
    text: &str,
    queries: &[RepoTokenQuery<'_>],
    counts: &mut [usize],
) {
    for (idx, query) in queries.iter().enumerate() {
        if query.needle.is_empty() || query.exclude_file == Some(rel_path) {
            continue;
        }
        if contains_whole_token(text, query.needle, query.kind) {
            counts[idx] += 1;
        }
    }
}

fn is_test_source_path(file_path: &str) -> bool {
    let lower = file_path.replace('\\', "/").to_ascii_lowercase();
    if lower
        .split('/')
        .any(|seg| matches!(seg, "test" | "tests" | "__tests__" | "spec"))
    {
        return true;
    }
    let name = lower.rsplit('/').next().unwrap_or(lower.as_str());
    name.contains("_test.")
        || name.starts_with("test_")
        || name.contains(".test.")
        || name.contains(".spec.")
        || name.contains("_spec.")
}

fn collect_exports_for_source(
    registry: &AdapterRegistry,
    file_path: &str,
    source: &str,
    config: &InvariantsConfig,
) -> Vec<ExportSymbol> {
    let path = Path::new(file_path);
    let ctx = FileAnalysisContext {
        file_path,
        new_source: source,
        old_source: None,
        added_lines: &[],
        config,
    };
    let mut out = Vec::new();
    for adapter in registry.all_for_path(path, source) {
        out.extend(adapter.analyze_file(&ctx).exports);
    }
    out
}

fn collect_breaking_api_findings(
    file_path: &str,
    old_exports: &[ExportSymbol],
    new_exports: &[ExportSymbol],
    deleted_file: bool,
) -> Vec<Finding> {
    let present: HashSet<&str> = new_exports.iter().map(|e| e.symbol.as_str()).collect();
    let mut seen_removed = HashSet::new();
    let mut findings = Vec::new();
    for exp in old_exports {
        if !present.contains(exp.symbol.as_str()) && seen_removed.insert(exp.symbol.as_str()) {
            let reason = if deleted_file {
                "removed with deleted file"
            } else {
                "removed or unexported"
            };
            findings.push(Finding::new(
                "breaking-api-change",
                file_path,
                Some(&exp.symbol),
                Some(exp.line),
                Severity::Medium,
                FindingCategory::Scope,
                format!(
                    "Public symbol `{}` was {reason} compared to base_sha",
                    exp.symbol
                ),
            ));
        }
    }
    findings
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn is_boundary_byte(b: u8, kind: TokenMatchKind) -> bool {
    match kind {
        TokenMatchKind::Identifier => !is_ident_byte(b),
        TokenMatchKind::FileBasename => !is_ident_byte(b) && b != b'-',
    }
}

pub(crate) fn contains_whole_token(haystack: &str, needle: &str, kind: TokenMatchKind) -> bool {
    if needle.is_empty() {
        return false;
    }
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(offset) = haystack[start..].find(needle) {
        let match_start = start + offset;
        let match_end = match_start + needle.len();
        let left_ok = match_start == 0 || is_boundary_byte(bytes[match_start - 1], kind);
        let right_ok = match_end >= bytes.len() || is_boundary_byte(bytes[match_end], kind);
        if left_ok && right_ok {
            return true;
        }
        let step = haystack[match_start..]
            .chars()
            .next()
            .map_or(1, char::len_utf8);
        start = match_start + step;
    }
    false
}

fn validate_rel_path(rel_path: &str) -> Result<String> {
    let mut segments = Vec::new();
    for comp in Path::new(rel_path).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => segments.push(part.to_string_lossy().into_owned()),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(NightwatchError::Git(format!(
                    "expected repository-relative path, got: {rel_path}"
                )));
            }
        }
    }
    if segments.is_empty() {
        return Err(NightwatchError::Git("empty relative path".into()));
    }
    Ok(segments.join("/"))
}
