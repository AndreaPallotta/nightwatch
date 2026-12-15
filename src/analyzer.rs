use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};

use crate::adapter::{
    AdapterRegistry, DetectedDefault, ExportSymbol, FileAnalysisContext, FunctionFingerprint,
};
use crate::baseline::run_baseline_guards;
use crate::commit_guard::check_commit_size;
use crate::config::InvariantsConfig;
use crate::git::{DiffFile, DiffStatus, GitRepo};
use crate::model::{DisputeEntry, Finding, NightwatchError, Result};
use crate::run_store::RunStore;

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

    let disputes = if active_run.is_some() {
        store.load_ledger()?.disputes
    } else {
        Vec::new()
    };

    let config = InvariantsConfig::load_from_rev(repo, &base_sha)?;
    let diff_files = repo.diff_since(&base_sha, staged_only)?;

    let mut raw_findings = run_baseline_guards(repo, &config, &diff_files);
    raw_findings.extend(check_commit_size(&config, &diff_files));

    let registry = AdapterRegistry::default_v1();
    let mut detected_defaults = Vec::new();
    let mut fingerprints = Vec::new();
    let mut exports = Vec::new();
    let old_rev = if staged_only {
        "HEAD"
    } else {
        base_sha.as_str()
    };

    for file in &diff_files {
        if file.is_binary || file.status == DiffStatus::Deleted {
            continue;
        }
        let Some(adapter) = registry.for_path(Path::new(&file.path)) else {
            continue;
        };
        let Some(new_source) = load_new_source(repo, &file.path, staged_only)? else {
            continue;
        };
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
        let signals = adapter.analyze_file(&ctx);
        raw_findings.extend(signals.findings);
        detected_defaults.extend(signals.detected_defaults);
        fingerprints.extend(signals.fingerprints);
        exports.extend(signals.exports);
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

fn load_new_source(repo: &GitRepo, rel_path: &str, staged_only: bool) -> Result<Option<String>> {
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

    if bytes.iter().take(8000).any(|&b| b == 0) {
        return Ok(None);
    }

    match String::from_utf8(bytes) {
        Ok(text) if !text.contains('\0') => Ok(Some(text)),
        Ok(_) | Err(_) => Ok(None),
    }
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
