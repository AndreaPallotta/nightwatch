use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::analyzer::{
    count_repo_token_matches, run_scan_with_ledger, symbol_search_ident, RepoTokenQuery,
    TokenMatchKind,
};
use crate::config::InvariantsConfig;
use crate::git::{GitRepo, EMPTY_TREE_SHA};
use crate::model::{
    AuditVerdictEntry, DisputeEntry, Finding, FindingCategory, NightwatchError, ProbeRunEntry,
    QuestionEntry, Result,
};
use crate::probes::{compute_tree_hash, ProbeReport};
use crate::run_store::{RunLedger, RunStore};
use crate::verifier::extractor::extract_high_risk_slices;
use crate::verifier::{verdict_to_finding, AuditReport, SliceVerdict};

/// Diff and commit-volume statistics for a Nightwatch run briefing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BriefingStats {
    pub files_changed: usize,
    pub lines_added: usize,
    pub lines_removed: usize,
    pub commits_count: usize,
}

/// A finding enriched with blast-radius score and optional `>3`-entry rule grouping metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RankedFinding {
    pub finding: Finding,
    pub blast_radius: usize,
    pub score: u32,
    pub grouped_count: usize,
    pub grouped_files: Vec<String>,
}

/// Provenance tag distinguishing agent-logged vs. statically inferred undisclosed assumptions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssumptionSource {
    Logged,
    Undisclosed,
}

impl AssumptionSource {
    /// Returns the human-readable tag (`"logged"` or `"undisclosed"`).
    pub fn tag(self) -> &'static str {
        match self {
            Self::Logged => "logged",
            Self::Undisclosed => "undisclosed",
        }
    }
}

/// Unified assumption item combining agent-logged assumptions and undisclosed detected defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BriefingAssumption {
    pub id: String,
    pub source: AssumptionSource,
    pub undisclosed: bool,
    pub category: String,
    pub summary: String,
    pub files_and_lines: Vec<String>,
    pub file: Option<String>,
    pub line: Option<usize>,
    pub symbol: Option<String>,
    pub default_chosen: Option<String>,
    pub risk: Option<String>,
}

/// Structured Post-Run Briefing consumed by [`render_markdown`] and the Task 8 resolution engine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Briefing {
    pub run_id: String,
    pub repo_name: String,
    pub base_sha: String,
    pub stats: BriefingStats,
    pub disputed: Vec<DisputeEntry>,
    pub hard_violations: Vec<RankedFinding>,
    #[serde(default)]
    pub layer2_verdicts: Vec<AuditVerdictEntry>,
    #[serde(default)]
    pub probe_summary: Option<ProbeRunEntry>,
    pub open_questions: Vec<QuestionEntry>,
    pub assumptions: Vec<BriefingAssumption>,
    pub structural_slop: Vec<RankedFinding>,
}

/// Scans the repository against the run's pinned `base_sha`, cross-checks the ledger,
/// deduplicates findings by `(rule_id, file, symbol)`, ranks by `severity * blast_radius`,
/// collapses `>3` entries sharing the same `rule_id`, and pins all disputes at the top.
pub fn build_briefing(repo: &GitRepo, store: &RunStore) -> Result<Briefing> {
    build_briefing_with_deep(repo, store, None, None)
}

/// Builds a [`Briefing`], optionally projecting in-memory `--deep` audit/probe results when no
/// active unclosed run ledger is available (e.g., unstarted or already-closed runs).
pub fn build_briefing_with_deep(
    repo: &GitRepo,
    store: &RunStore,
    deep_audit: Option<&AuditReport>,
    deep_probe: Option<&ProbeReport>,
) -> Result<Briefing> {
    let is_deep = deep_audit.is_some() || deep_probe.is_some();
    let meta = if is_deep {
        store.active_meta()?.filter(|m| m.closed_at.is_none())
    } else {
        store.active_meta()?
    };
    let run_id = meta
        .as_ref()
        .map(|m| m.run_id.clone())
        .unwrap_or_else(|| store.run_id().to_string());
    let base_sha = match &meta {
        Some(m) => m.base_sha.clone(),
        None => repo.head_or_empty_tree_sha()?,
    };
    let ledger = if meta.is_some() {
        store.load_ledger()?
    } else {
        RunLedger::default()
    };

    let report = run_scan_with_ledger(repo, base_sha.clone(), &ledger, false)?;
    let config = InvariantsConfig::load_from_rev(repo, &base_sha)?;
    let current_slices = extract_high_risk_slices(
        repo,
        &base_sha,
        &report.diff_files,
        &report.findings,
        &ledger.disputes,
        &config,
    )?;
    let current_hashes: HashSet<String> =
        current_slices.into_iter().map(|s| s.slice_hash).collect();
    let verdict_source = if meta.is_some() {
        ledger.audit_verdicts.as_slice()
    } else {
        deep_audit.map(|a| a.verdicts.as_slice()).unwrap_or(&[])
    };
    let layer2_verdicts = project_active_verdicts(verdict_source, &current_hashes);
    let probe_summary = if !ledger.probe_results.is_empty() {
        let current_tree_hash = compute_tree_hash(repo, false)?;
        ledger
            .probe_results
            .iter()
            .rev()
            .find(|entry| entry.tree_hash == current_tree_hash)
            .cloned()
    } else if let Some(probe) = deep_probe {
        let current_tree_hash = compute_tree_hash(repo, false)?;
        if probe.tree_hash == current_tree_hash {
            Some(ProbeRunEntry {
                tree_hash: probe.tree_hash.clone(),
                command: config.probes.test_command.clone().unwrap_or_default(),
                passed: probe.passed,
                duration_ms: probe.duration_ms,
                findings: probe.findings.clone(),
                mutants_tested: probe.mutants_tested,
                mutants_killed: probe.mutants_killed,
                mutation_enabled: config.probes.enable_mutation && probe.mutants_tested > 0,
                created_at: Utc::now().to_rfc3339(),
            })
        } else {
            None
        }
    } else {
        None
    };

    let repo_name = detect_repo_name(repo);
    let stats = BriefingStats {
        files_changed: report.diff_files.len(),
        lines_added: report.diff_files.iter().map(|f| f.added_lines).sum(),
        lines_removed: report.diff_files.iter().map(|f| f.removed_lines).sum(),
        commits_count: count_commits_since(repo, &base_sha)?,
    };

    let disputed = deduplicate_disputes(&ledger.disputes);
    let mut all_raw_findings = report.findings;
    for entry in &layer2_verdicts {
        if let Some(finding) = verdict_to_finding(entry) {
            let allowlisted = config.allowlist.iter().any(|a| {
                a.rule_id == finding.rule_id && a.file == finding.file && a.symbol == finding.symbol
            });
            let disputed_hit = ledger.disputes.iter().any(|d| d.matches_finding(&finding));
            if !allowlisted && !disputed_hit {
                all_raw_findings.push(finding);
            }
        }
    }
    if let Some(probe) = &probe_summary {
        for finding in &probe.findings {
            let allowlisted = finding.rule_id != "probe-test-failure"
                && config.allowlist.iter().any(|a| {
                    a.rule_id == finding.rule_id
                        && a.file == finding.file
                        && a.symbol == finding.symbol
                });
            let disputed_hit = ledger.disputes.iter().any(|d| d.matches_finding(finding));
            if !allowlisted && !disputed_hit {
                all_raw_findings.push(finding.clone());
            }
        }
    }
    let deduped = deduplicate_findings(all_raw_findings);

    let mut undisclosed_findings = Vec::new();
    let mut violation_findings = Vec::new();
    let mut slop_findings = Vec::new();

    for finding in deduped {
        match finding.category {
            FindingCategory::UndisclosedAssumption => undisclosed_findings.push(finding),
            FindingCategory::StructuralSlop => slop_findings.push(finding),
            _ => violation_findings.push(finding),
        }
    }

    let assumptions = build_assumptions(undisclosed_findings, &ledger);

    let mut all_rankable = Vec::with_capacity(violation_findings.len() + slop_findings.len());
    let split_idx = violation_findings.len();
    all_rankable.extend(violation_findings);
    all_rankable.extend(slop_findings);

    let blast_radii = compute_blast_radii(repo, &all_rankable)?;
    let mut ranked_all: Vec<RankedFinding> = all_rankable
        .into_iter()
        .zip(blast_radii)
        .map(|(finding, blast_radius)| {
            let br = blast_radius.max(1);
            let score = finding.severity.weight().saturating_mul(br as u32);
            let file_clone = finding.file.clone();
            RankedFinding {
                finding,
                blast_radius: br,
                score,
                grouped_count: 1,
                grouped_files: vec![file_clone],
            }
        })
        .collect();

    let slop_ranked = ranked_all.split_off(split_idx);
    let hard_violations = sort_and_collapse_ranked(ranked_all);
    let structural_slop = sort_and_collapse_ranked(slop_ranked);

    Ok(Briefing {
        run_id,
        repo_name,
        base_sha,
        stats,
        disputed,
        hard_violations,
        layer2_verdicts,
        probe_summary,
        open_questions: ledger.questions,
        assumptions,
        structural_slop,
    })
}

fn project_active_verdicts(
    recorded: &[AuditVerdictEntry],
    active_hashes: &HashSet<String>,
) -> Vec<AuditVerdictEntry> {
    let mut latest_by_key: HashMap<(String, String, Option<String>), AuditVerdictEntry> =
        HashMap::new();
    for entry in recorded {
        if active_hashes.contains(&entry.slice_hash) {
            let key = (
                entry.slice_hash.clone(),
                entry.file.clone(),
                entry.symbol.clone(),
            );
            latest_by_key.insert(key, entry.clone());
        }
    }
    let mut projected: Vec<AuditVerdictEntry> = latest_by_key.into_values().collect();
    projected.sort_by(|a, b| a.file.cmp(&b.file).then_with(|| a.symbol.cmp(&b.symbol)));
    projected
}

/// Renders a [`Briefing`] to concise Markdown, optionally prepending Obsidian YAML frontmatter and wikilinks.
pub fn render_markdown(briefing: &Briefing, obsidian_frontmatter: bool) -> String {
    let mut out = String::new();

    if obsidian_frontmatter {
        let today = Utc::now().format("%Y-%m-%d").to_string();
        let repo_tag = sanitize_yaml_tag(&briefing.repo_name);
        let _ = writeln!(out, "---");
        let _ = writeln!(out, "type: session");
        let _ = writeln!(out, "tags: [nightwatch, briefing, {repo_tag}]");
        let _ = writeln!(out, "created: {today}");
        let _ = writeln!(out, "updated: {today}");
        let _ = writeln!(out, "---\n");
        let _ = writeln!(
            out,
            "Back to [[Home]] · Project: [[{}]]\n",
            briefing.repo_name
        );
    }

    let _ = writeln!(out, "# Nightwatch Post-Run Briefing\n");
    let _ = writeln!(out, "- **Run ID:** `{}`", briefing.run_id);
    let _ = writeln!(out, "- **Repository:** `{}`", briefing.repo_name);
    let _ = writeln!(out, "- **Base SHA:** `{}`", briefing.base_sha);
    let _ = writeln!(
        out,
        "- **Changes:** {} file(s), +{}/-{} line(s), {} commit(s)\n",
        briefing.stats.files_changed,
        briefing.stats.lines_added,
        briefing.stats.lines_removed,
        briefing.stats.commits_count
    );

    if !briefing.disputed.is_empty() {
        let _ = writeln!(out, "## Disputed Findings\n");
        for d in &briefing.disputed {
            let sym = d
                .symbol
                .as_deref()
                .map(|s| format!(" `{s}`"))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "- `{}` **{}**{} (`{}`) — {}",
                d.finding_id, d.rule_id, sym, d.file, d.reason
            );
        }
        out.push('\n');
    }

    let _ = writeln!(out, "## Hard Violations\n");
    render_ranked_section(&mut out, &briefing.hard_violations);

    if !briefing.layer2_verdicts.is_empty() {
        let _ = writeln!(out, "## Layer 2 Adversarial Verdicts\n");
        for v in &briefing.layer2_verdicts {
            let sym = v
                .symbol
                .as_deref()
                .map(|s| format!(" `{s}`"))
                .unwrap_or_default();
            match &v.verdict {
                SliceVerdict::Flagged {
                    severity,
                    summary,
                    evidence,
                    ..
                } => {
                    let _ = writeln!(
                        out,
                        "- [{}] `{}` **flagged** (`{}`{}): {summary} — {evidence}",
                        severity, v.id, v.file, sym
                    );
                }
                SliceVerdict::ConfirmedSafe { rationale } => {
                    let _ = writeln!(
                        out,
                        "- [safe] `{}` (`{}`{}): {rationale}",
                        v.id, v.file, sym
                    );
                }
                SliceVerdict::Inconclusive { reason } => {
                    let _ = writeln!(
                        out,
                        "- [inconclusive] `{}` (`{}`{}): {reason}",
                        v.id, v.file, sym
                    );
                }
            }
        }
        out.push('\n');
    }

    if let Some(probe) = &briefing.probe_summary {
        let _ = writeln!(out, "### Runtime & Mutation Probes\n");
        let status_label = if probe.passed { "PASS" } else { "FAIL" };
        let _ = writeln!(
            out,
            "- **Status:** {} (`{}` in {} ms) | **Mutants:** {}/{} killed",
            status_label,
            probe.command,
            probe.duration_ms,
            probe.mutants_killed,
            probe.mutants_tested
        );
        for f in &probe.findings {
            let sym = f
                .symbol
                .as_deref()
                .map(|s| format!(" `{s}`"))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "- [{}] `{}` **{}**{} (`{}`): {}",
                f.severity, f.id, f.rule_id, sym, f.file, f.message
            );
        }
        out.push('\n');
    }

    let _ = writeln!(out, "## Open Questions\n");
    if briefing.open_questions.is_empty() {
        let _ = writeln!(out, "- None.\n");
    } else {
        for q in &briefing.open_questions {
            let files = if q.files_and_lines.is_empty() {
                "unspecified".to_string()
            } else {
                q.files_and_lines.join(", ")
            };
            let alts = if q.alternatives.is_empty() {
                String::new()
            } else {
                format!(" | alternatives: {}", q.alternatives.join(", "))
            };
            let _ = writeln!(
                out,
                "- `{}` (`{files}`, risk: {}) **{}** — default: `{}`{alts}",
                q.id, q.risk, q.question, q.default_chosen
            );
        }
        out.push('\n');
    }

    let _ = writeln!(out, "## Assumptions\n");
    if briefing.assumptions.is_empty() {
        let _ = writeln!(out, "- None.\n");
    } else {
        for a in &briefing.assumptions {
            let files = if a.files_and_lines.is_empty() {
                "unspecified".to_string()
            } else {
                a.files_and_lines.join(", ")
            };
            match a.source {
                AssumptionSource::Undisclosed => {
                    let sym = a
                        .symbol
                        .as_deref()
                        .map(|s| format!(" `{s}`"))
                        .unwrap_or_default();
                    let _ = writeln!(
                        out,
                        "- **[{}]** `{}` (`{files}`{sym}): {}",
                        a.source.tag(),
                        a.id,
                        a.summary
                    );
                }
                AssumptionSource::Logged => {
                    let default = a.default_chosen.as_deref().unwrap_or("n/a");
                    let risk = a.risk.as_deref().unwrap_or("n/a");
                    let _ = writeln!(
                        out,
                        "- **[{}]** `{}` [{}] (`{files}`): {} — default: `{default}` (risk: {risk})",
                        a.source.tag(),
                        a.id,
                        a.category,
                        a.summary
                    );
                }
            }
        }
        out.push('\n');
    }

    let _ = writeln!(out, "## Structural Slop\n");
    render_ranked_section(&mut out, &briefing.structural_slop);

    out
}

fn render_ranked_section(out: &mut String, items: &[RankedFinding]) {
    if items.is_empty() {
        let _ = writeln!(out, "- None.\n");
        return;
    }
    for rf in items {
        let f = &rf.finding;
        let sym = f
            .symbol
            .as_deref()
            .map(|s| format!(" `{s}`"))
            .unwrap_or_default();
        let loc = match f.line {
            Some(line) => format!("{}:{line}", f.file),
            None => f.file.clone(),
        };
        let grouped_note = if rf.grouped_count > 1 {
            format!(
                " *(grouped {} occurrences across {})*",
                rf.grouped_count,
                format_grouped_files(&rf.grouped_files)
            )
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "- [{}] (score {}, blast {}) `{}` **{}**{} (`{loc}`): {}{}",
            f.severity, rf.score, rf.blast_radius, f.id, f.rule_id, sym, f.message, grouped_note
        );
    }
    out.push('\n');
}

fn format_grouped_files(files: &[String]) -> String {
    const MAX_FILES_SHOWN: usize = 5;
    if files.len() <= MAX_FILES_SHOWN {
        files.join(", ")
    } else {
        let shown = files[..MAX_FILES_SHOWN].join(", ");
        format!("{shown}, ... (+{} more)", files.len() - MAX_FILES_SHOWN)
    }
}

fn detect_repo_name(repo: &GitRepo) -> String {
    let from_common = repo
        .common_git_dir()
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|&n| n == ".git")
        .and_then(|_| repo.common_git_dir().parent())
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str());

    from_common
        .or_else(|| repo.repo_root().file_name().and_then(|n| n.to_str()))
        .filter(|s| !s.is_empty())
        .unwrap_or("repo")
        .to_string()
}

fn sanitize_yaml_tag(raw: &str) -> String {
    let sanitized: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches('-');
    if trimmed.is_empty() {
        "repo".to_string()
    } else {
        trimmed.to_string()
    }
}

fn count_commits_since(repo: &GitRepo, base_sha: &str) -> Result<usize> {
    if repo.is_unborn() {
        return Ok(0);
    }
    let out = if base_sha == EMPTY_TREE_SHA {
        repo.run_git(&["rev-list", "--count", "HEAD"])?
    } else {
        let range = format!("{base_sha}..HEAD");
        repo.run_git(&["rev-list", "--count", "--end-of-options", &range])?
    };
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(NightwatchError::Git(format!(
            "git rev-list --count failed: {}",
            stderr.trim()
        )));
    }
    let count = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<usize>()
        .map_err(|err| {
            NightwatchError::Git(format!(
                "failed to parse git rev-list --count output: {err}"
            ))
        })?;
    Ok(count)
}

fn deduplicate_disputes(disputes: &[DisputeEntry]) -> Vec<DisputeEntry> {
    let mut seen = HashSet::new();
    let mut kept = Vec::new();
    for dispute in disputes.iter().rev() {
        let key = (
            dispute.rule_id.clone(),
            dispute.file.clone(),
            dispute.symbol.clone(),
        );
        if seen.insert(key) {
            kept.push(dispute.clone());
        }
    }
    kept.reverse();
    kept
}

fn deduplicate_findings(findings: Vec<Finding>) -> Vec<Finding> {
    let mut by_key: HashMap<(String, String, Option<String>), usize> = HashMap::new();
    let mut deduped: Vec<Finding> = Vec::new();

    for finding in findings {
        let key = (
            finding.rule_id.clone(),
            finding.file.clone(),
            finding.symbol.clone(),
        );
        if let Some(&idx) = by_key.get(&key) {
            let existing = &deduped[idx];
            let replace = finding.severity > existing.severity
                || (finding.severity == existing.severity
                    && finding.line.unwrap_or(usize::MAX) < existing.line.unwrap_or(usize::MAX));
            if replace {
                deduped[idx] = finding;
            }
        } else {
            by_key.insert(key, deduped.len());
            deduped.push(finding);
        }
    }

    deduped
}

fn build_assumptions(
    mut undisclosed_findings: Vec<Finding>,
    ledger: &RunLedger,
) -> Vec<BriefingAssumption> {
    undisclosed_findings.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.symbol.cmp(&b.symbol))
    });

    let mut out = Vec::with_capacity(undisclosed_findings.len() + ledger.assumptions.len());
    for f in undisclosed_findings {
        let file_loc = match f.line {
            Some(line) => format!("{}:{line}", f.file),
            None => f.file.clone(),
        };
        out.push(BriefingAssumption {
            id: f.id,
            source: AssumptionSource::Undisclosed,
            undisclosed: true,
            category: "undisclosed".to_string(),
            summary: f.message,
            files_and_lines: vec![file_loc],
            file: Some(f.file),
            line: f.line,
            symbol: f.symbol,
            default_chosen: None,
            risk: None,
        });
    }

    for entry in &ledger.assumptions {
        let (file, line) = entry
            .files_and_lines
            .first()
            .map(|r| parse_file_and_line(r))
            .unwrap_or((None, None));
        out.push(BriefingAssumption {
            id: entry.id.clone(),
            source: AssumptionSource::Logged,
            undisclosed: false,
            category: entry.category.clone(),
            summary: entry.summary.clone(),
            files_and_lines: entry.files_and_lines.clone(),
            file,
            line,
            symbol: None,
            default_chosen: Some(entry.default_chosen.clone()),
            risk: Some(entry.risk.clone()),
        });
    }

    out
}

fn parse_file_and_line(raw: &str) -> (Option<String>, Option<usize>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (None, None);
    }
    if let Some((path_part, rest)) = trimmed.split_once(':') {
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        let line = digits.parse::<usize>().ok();
        let file = if path_part.trim().is_empty() {
            None
        } else {
            Some(path_part.trim().to_string())
        };
        (file, line)
    } else {
        (Some(trimmed.to_string()), None)
    }
}

fn compute_blast_radii(repo: &GitRepo, findings: &[Finding]) -> Result<Vec<usize>> {
    let mut query_specs: Vec<(String, TokenMatchKind)> = Vec::new();
    let mut query_indices: Vec<Option<usize>> = Vec::with_capacity(findings.len());

    for finding in findings {
        let spec = if let Some(sym) = finding.symbol.as_deref() {
            let ident = symbol_search_ident(sym);
            if ident.is_empty() {
                None
            } else {
                Some((ident.to_string(), TokenMatchKind::Identifier))
            }
        } else if matches!(finding.file.as_str(), "(commit)" | "COMMIT_EDITMSG") {
            None
        } else {
            Path::new(&finding.file)
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|s| !s.is_empty())
                .map(|base| (base.to_string(), TokenMatchKind::FileBasename))
        };

        if let Some(sp) = spec {
            let idx = query_specs.len();
            query_specs.push(sp);
            query_indices.push(Some(idx));
        } else {
            query_indices.push(None);
        }
    }

    let queries: Vec<RepoTokenQuery<'_>> = query_specs
        .iter()
        .map(|(needle, kind)| RepoTokenQuery {
            needle: needle.as_str(),
            kind: *kind,
            exclude_file: None,
        })
        .collect();

    let counts = count_repo_token_matches(repo, false, &queries)?;
    Ok(query_indices
        .into_iter()
        .map(|opt_idx| opt_idx.map_or(1, |idx| counts[idx].max(1)))
        .collect())
}

fn sort_and_collapse_ranked(mut items: Vec<RankedFinding>) -> Vec<RankedFinding> {
    items.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| b.finding.severity.cmp(&a.finding.severity))
            .then_with(|| a.finding.file.cmp(&b.finding.file))
            .then_with(|| a.finding.line.cmp(&b.finding.line))
            .then_with(|| a.finding.rule_id.cmp(&b.finding.rule_id))
            .then_with(|| a.finding.symbol.cmp(&b.finding.symbol))
    });

    let mut counts_by_rule: HashMap<String, usize> = HashMap::new();
    let mut files_by_rule: HashMap<String, Vec<String>> = HashMap::new();
    for item in &items {
        *counts_by_rule
            .entry(item.finding.rule_id.clone())
            .or_insert(0) += 1;
        let files = files_by_rule
            .entry(item.finding.rule_id.clone())
            .or_default();
        if !files.contains(&item.finding.file) {
            files.push(item.finding.file.clone());
        }
    }

    let mut collapsed = Vec::with_capacity(items.len());
    let mut emitted_grouped: HashSet<String> = HashSet::new();

    for mut item in items {
        let count = counts_by_rule
            .get(&item.finding.rule_id)
            .copied()
            .unwrap_or(1);
        if count > 3 {
            if emitted_grouped.insert(item.finding.rule_id.clone()) {
                item.grouped_count = count;
                item.grouped_files = files_by_rule
                    .remove(&item.finding.rule_id)
                    .unwrap_or_else(|| vec![item.finding.file.clone()]);
                collapsed.push(item);
            }
        } else {
            collapsed.push(item);
        }
    }

    collapsed
}
