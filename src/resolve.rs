use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::analyzer::run_scan_with_ledger;
use crate::briefing::{build_briefing, AssumptionSource, Briefing, BriefingAssumption};
use crate::config::{AllowlistEntry, DecisionRecord, InvariantsConfig, INVARIANTS_REL_PATH};
use crate::git::GitRepo;
use crate::model::{DisputeEntry, Finding, NightwatchError, QuestionEntry, Result};
use crate::run_store::{RunLedger, RunStore};
use crate::verifier::verdict_to_finding;

/// Human resolution action applied to an item surfaced in a Post-Run Briefing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ResolutionAction {
    /// Appends a structured advisory decision record to `.nightwatch/invariants.toml` (`[[decisions]]`).
    ApproveLock { note: String },
    /// Marks the item rejected and adds an actionable task to `fix-plan.md`.
    RejectFix { instruction: String },
    /// Appends a scoped `(rule_id, file, symbol, reason)` suppression to `.nightwatch/invariants.toml` (`[[allowlist]]`).
    DismissAllowlist { reason: String },
}

/// Summary of a rejected briefing item written to `fix-plan.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedItem {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub location: Option<String>,
    pub context: String,
    pub instruction: String,
}

/// Aggregated result returned by [`apply_resolutions`] and [`apply_resolutions_with_fix_out`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolutionSummary {
    pub approved_decisions: Vec<DecisionRecord>,
    pub allowlisted_entries: Vec<AllowlistEntry>,
    pub rejected_items: Vec<RejectedItem>,
    pub invariants_path: Option<PathBuf>,
    pub fix_plan_path: Option<PathBuf>,
}

#[derive(Debug, Clone)]
enum ResolvedItem {
    Dispute(DisputeEntry),
    Question(QuestionEntry),
    Assumption(BriefingAssumption),
    Finding(Finding),
}

impl ResolvedItem {
    fn id(&self) -> &str {
        match self {
            Self::Dispute(d) => &d.finding_id,
            Self::Question(q) => &q.id,
            Self::Assumption(a) => &a.id,
            Self::Finding(f) => &f.id,
        }
    }

    fn rule_id(&self) -> Option<&str> {
        match self {
            Self::Dispute(d) => Some(d.rule_id.as_str()),
            Self::Finding(f) => Some(f.rule_id.as_str()),
            Self::Assumption(a) if a.source == AssumptionSource::Undisclosed => {
                Some("undisclosed-assumption")
            }
            Self::Question(_) | Self::Assumption(_) => None,
        }
    }

    fn allowlist_triple(&self) -> Option<(String, String, Option<String>)> {
        match self {
            Self::Dispute(d) => Some((d.rule_id.clone(), d.file.clone(), d.symbol.clone())),
            Self::Finding(f) => Some((f.rule_id.clone(), f.file.clone(), f.symbol.clone())),
            Self::Assumption(a) if a.source == AssumptionSource::Undisclosed => {
                let file = a.file.clone().or_else(|| {
                    a.files_and_lines
                        .first()
                        .map(|entry| strip_trailing_line_suffix(entry))
                        .filter(|path| !path.is_empty())
                })?;
                Some(("undisclosed-assumption".to_string(), file, a.symbol.clone()))
            }
            Self::Question(_) | Self::Assumption(_) => None,
        }
    }

    fn to_decision_record(&self, note: &str) -> DecisionRecord {
        let trimmed_note = note.trim();
        let (summary, rationale) = match self {
            Self::Question(q) => {
                let summary = format!("{} (default: {})", q.question, q.default_chosen);
                let rationale = if trimmed_note.is_empty() {
                    format!("Approved interim default `{}`", q.default_chosen)
                } else {
                    trimmed_note.to_string()
                };
                (summary, rationale)
            }
            Self::Assumption(a) => {
                let summary = match a.default_chosen.as_deref() {
                    Some(default_val) => format!("{} (default: {default_val})", a.summary),
                    None => a.summary.clone(),
                };
                let rationale = if trimmed_note.is_empty() {
                    "Approved during post-run briefing resolution".to_string()
                } else {
                    trimmed_note.to_string()
                };
                (summary, rationale)
            }
            Self::Dispute(d) => {
                let sym = d
                    .symbol
                    .as_deref()
                    .map(|s| format!(" [{s}]"))
                    .unwrap_or_default();
                let summary = format!("Approved disputed {} in {}{}", d.rule_id, d.file, sym);
                let rationale = if trimmed_note.is_empty() {
                    d.reason.clone()
                } else {
                    format!("{trimmed_note} (agent dispute: {})", d.reason)
                };
                (summary, rationale)
            }
            Self::Finding(f) => {
                let sym = f
                    .symbol
                    .as_deref()
                    .map(|s| format!(" [{s}]"))
                    .unwrap_or_default();
                let summary = format!("Approved {} in {}{}: {}", f.rule_id, f.file, sym, f.message);
                let rationale = if trimmed_note.is_empty() {
                    "Approved during post-run briefing resolution".to_string()
                } else {
                    trimmed_note.to_string()
                };
                (summary, rationale)
            }
        };

        DecisionRecord {
            id: format!("ADR-{}", self.id()),
            summary,
            rationale,
            recorded_at: Utc::now().to_rfc3339(),
        }
    }

    fn to_rejected_item(&self, instruction: &str) -> RejectedItem {
        match self {
            Self::Dispute(d) => {
                let sym = d
                    .symbol
                    .as_deref()
                    .map(|s| format!(" `{s}`"))
                    .unwrap_or_default();
                RejectedItem {
                    id: d.finding_id.clone(),
                    kind: "disputed_finding".to_string(),
                    title: format!("{}{sym}", d.rule_id),
                    location: Some(d.file.clone()),
                    context: format!("Agent disputed finding with reason: {}", d.reason),
                    instruction: instruction.to_string(),
                }
            }
            Self::Question(q) => RejectedItem {
                id: q.id.clone(),
                kind: "open_question".to_string(),
                title: q.question.clone(),
                location: if q.files_and_lines.is_empty() {
                    None
                } else {
                    Some(q.files_and_lines.join(", "))
                },
                context: format!("Interim default `{}` (risk: {})", q.default_chosen, q.risk),
                instruction: instruction.to_string(),
            },
            Self::Assumption(a) => RejectedItem {
                id: a.id.clone(),
                kind: format!("{}_assumption", a.source.tag()),
                title: a.summary.clone(),
                location: if a.files_and_lines.is_empty() {
                    a.file.clone()
                } else {
                    Some(a.files_and_lines.join(", "))
                },
                context: match (a.default_chosen.as_deref(), a.risk.as_deref()) {
                    (Some(def), Some(risk)) => format!("Default `{def}` (risk: {risk})"),
                    _ => format!("Category: {}", a.category),
                },
                instruction: instruction.to_string(),
            },
            Self::Finding(f) => {
                let sym = f
                    .symbol
                    .as_deref()
                    .map(|s| format!(" `{s}`"))
                    .unwrap_or_default();
                let loc = match f.line {
                    Some(line) => format!("{}:{line}", f.file),
                    None => f.file.clone(),
                };
                RejectedItem {
                    id: f.id.clone(),
                    kind: format!("{}_finding", f.severity),
                    title: format!("{}{sym}", f.rule_id),
                    location: Some(loc),
                    context: f.message.clone(),
                    instruction: instruction.to_string(),
                }
            }
        }
    }
}

/// Applies human resolution actions against the current Post-Run Briefing for `repo_root` and `run_dir`.
///
/// - [`ResolutionAction::ApproveLock`] appends a deduplicated advisory ADR to `.nightwatch/invariants.toml` (`[[decisions]]`).
/// - [`ResolutionAction::DismissAllowlist`] appends a scoped `(rule_id, file, symbol, reason)` entry to `.nightwatch/invariants.toml` (`[[allowlist]]`).
/// - [`ResolutionAction::RejectFix`] writes a concise, actionable `fix-plan.md` inside `run_dir` under `flock`.
pub fn apply_resolutions(
    repo_root: &Path,
    run_dir: &Path,
    items: &[(String, ResolutionAction)],
) -> Result<ResolutionSummary> {
    apply_resolutions_with_fix_out(repo_root, run_dir, items, None)
}

/// Variant of [`apply_resolutions`] allowing callers (such as CLI `--fix-out <path>`) to override
/// the output path of the generated `fix-plan.md`.
pub fn apply_resolutions_with_fix_out(
    repo_root: &Path,
    run_dir: &Path,
    items: &[(String, ResolutionAction)],
    fix_out: Option<&Path>,
) -> Result<ResolutionSummary> {
    if items.is_empty() {
        return Ok(ResolutionSummary::default());
    }

    let repo = GitRepo::open(repo_root)?;
    let store = RunStore::open_dir(&repo, run_dir)?;
    let briefing = build_briefing(&repo, &store)?;

    let mut fallback_findings: Option<Vec<Finding>> = None;
    let mut approved_decisions = Vec::new();
    let mut allowlisted_entries = Vec::new();
    let mut rejected_items = Vec::new();

    // Validate and materialize all requested actions before writing anything to disk.
    for (raw_id, action) in items {
        let item_id = raw_id.trim();
        if item_id.is_empty() {
            return Err(NightwatchError::Config(
                "Resolution item ID must be non-empty".into(),
            ));
        }

        let resolved =
            resolve_item_by_id(&repo, &store, &briefing, item_id, &mut fallback_findings)?
                .ok_or_else(|| {
                    NightwatchError::Config(format!(
                        "Briefing item '{item_id}' was not found; run `nightwatch briefing` to inspect active IDs"
                    ))
                })?;

        match action {
            ResolutionAction::ApproveLock { note } => {
                if matches!(
                    resolved.rule_id(),
                    Some("invariant-tamper" | "probe-test-failure")
                ) {
                    return Err(NightwatchError::Config(format!(
                        "Cannot approve/lock '{}': fix the underlying issue and re-verify directly",
                        resolved.rule_id().unwrap_or_default()
                    )));
                }
                approved_decisions.push(resolved.to_decision_record(note));
            }
            ResolutionAction::DismissAllowlist { reason } => {
                let trimmed_reason = reason.trim();
                if trimmed_reason.is_empty() {
                    return Err(NightwatchError::Config(format!(
                        "DismissAllowlist for '{item_id}' requires a non-empty reason"
                    )));
                }
                let Some((rule_id, file, symbol)) = resolved.allowlist_triple() else {
                    return Err(NightwatchError::Config(format!(
                        "Item '{item_id}' is not a rule finding and cannot be added to [[allowlist]] (use ApproveLock or RejectFix instead)"
                    )));
                };
                if rule_id == "invariant-tamper" || rule_id == "probe-test-failure" {
                    return Err(NightwatchError::Config(format!(
                        "Cannot allowlist '{rule_id}': this rule is never allowlistable"
                    )));
                }
                allowlisted_entries.push(AllowlistEntry {
                    rule_id,
                    file,
                    symbol,
                    reason: trimmed_reason.to_string(),
                });
            }
            ResolutionAction::RejectFix { instruction } => {
                let trimmed_instr = instruction.trim();
                if trimmed_instr.is_empty() {
                    return Err(NightwatchError::Config(format!(
                        "RejectFix for '{item_id}' requires a non-empty instruction"
                    )));
                }
                rejected_items.push(resolved.to_rejected_item(trimmed_instr));
            }
        }
    }

    let wants_invariants_update = !approved_decisions.is_empty() || !allowlisted_entries.is_empty();
    if wants_invariants_update
        && briefing
            .hard_violations
            .iter()
            .any(|rf| rf.finding.rule_id == "invariant-tamper")
    {
        return Err(NightwatchError::Config(format!(
            "Refusing to update '{INVARIANTS_REL_PATH}' while an active 'invariant-tamper' finding exists; inspect with `git diff {INVARIANTS_REL_PATH}` and revert unauthorized edits (`git checkout -- {INVARIANTS_REL_PATH}`) before locking decisions or allowlists"
        )));
    }

    let invariants_path = if wants_invariants_update {
        Some(update_invariants_file(
            repo.repo_root(),
            &approved_decisions,
            &allowlisted_entries,
        )?)
    } else {
        None
    };

    let fix_plan_path = if !rejected_items.is_empty() {
        let markdown = render_fix_plan(&briefing, &rejected_items);
        let written = match fix_out {
            Some(explicit_path) => {
                write_atomic_file(explicit_path, markdown.as_bytes())?;
                explicit_path.to_path_buf()
            }
            None => match store.save_fix_plan(&markdown)? {
                Some(path) => path,
                None => store.save_fix_plan_unconditional(&markdown)?,
            },
        };
        Some(written)
    } else {
        None
    };

    Ok(ResolutionSummary {
        approved_decisions,
        allowlisted_entries,
        rejected_items,
        invariants_path,
        fix_plan_path,
    })
}

fn resolve_item_by_id(
    repo: &GitRepo,
    store: &RunStore,
    briefing: &Briefing,
    item_id: &str,
    fallback_findings: &mut Option<Vec<Finding>>,
) -> Result<Option<ResolvedItem>> {
    if let Some(d) = briefing.disputed.iter().find(|d| d.finding_id == item_id) {
        return Ok(Some(ResolvedItem::Dispute(d.clone())));
    }
    if let Some(q) = briefing.open_questions.iter().find(|q| q.id == item_id) {
        return Ok(Some(ResolvedItem::Question(q.clone())));
    }
    if let Some(a) = briefing.assumptions.iter().find(|a| a.id == item_id) {
        return Ok(Some(ResolvedItem::Assumption(a.clone())));
    }
    if let Some(rf) = briefing
        .hard_violations
        .iter()
        .find(|rf| rf.finding.id == item_id)
    {
        return Ok(Some(ResolvedItem::Finding(rf.finding.clone())));
    }
    if let Some(rf) = briefing
        .structural_slop
        .iter()
        .find(|rf| rf.finding.id == item_id)
    {
        return Ok(Some(ResolvedItem::Finding(rf.finding.clone())));
    }

    // Fallback to uncollapsed findings in case >3 occurrences of the same rule were grouped in Briefing.
    if fallback_findings.is_none() {
        let ledger = if store.active_meta()?.is_some() {
            store.load_ledger()?
        } else {
            RunLedger::default()
        };
        let report = run_scan_with_ledger(repo, briefing.base_sha.clone(), &ledger, false)?;
        let mut combined = report.findings;
        for v in &briefing.layer2_verdicts {
            if let Some(f) = verdict_to_finding(v) {
                combined.push(f);
            }
        }
        if let Some(probe) = &briefing.probe_summary {
            combined.extend(probe.findings.iter().cloned());
        }
        *fallback_findings = Some(combined);
    }
    if let Some(findings) = fallback_findings.as_ref() {
        if let Some(f) = findings.iter().find(|f| f.id == item_id) {
            return Ok(Some(ResolvedItem::Finding(f.clone())));
        }
    }

    Ok(None)
}

fn strip_trailing_line_suffix(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some((path_part, suffix)) = trimmed.rsplit_once(':') {
        if !path_part.is_empty() && !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit())
        {
            return path_part.to_string();
        }
    }
    trimmed.to_string()
}

#[derive(Serialize)]
struct DecisionsAppend<'a> {
    decisions: &'a [DecisionRecord],
}

#[derive(Serialize)]
struct AllowlistAppend<'a> {
    allowlist: &'a [AllowlistEntry],
}

fn update_invariants_file(
    repo_root: &Path,
    new_decisions: &[DecisionRecord],
    new_allowlist: &[AllowlistEntry],
) -> Result<PathBuf> {
    let target = repo_root.join(INVARIANTS_REL_PATH);
    let existed = target.exists();
    let raw = if existed {
        fs::read_to_string(&target)?
    } else {
        InvariantsConfig::default_toml_template().to_string()
    };

    let existing_config: InvariantsConfig = toml::from_str(&raw)?;

    let mut decisions_to_append: Vec<DecisionRecord> = Vec::new();
    for decision in new_decisions {
        if existing_config
            .decisions
            .iter()
            .any(|d| d.id == decision.id)
        {
            continue;
        }
        if let Some(pending) = decisions_to_append.iter_mut().find(|d| d.id == decision.id) {
            *pending = decision.clone();
        } else {
            decisions_to_append.push(decision.clone());
        }
    }

    let mut allowlist_to_append: Vec<AllowlistEntry> = Vec::new();
    for entry in new_allowlist {
        let already_present = existing_config.allowlist.iter().any(|e| {
            e.rule_id == entry.rule_id && e.file == entry.file && e.symbol == entry.symbol
        });
        if already_present {
            continue;
        }
        if let Some(pending) = allowlist_to_append.iter_mut().find(|e| {
            e.rule_id == entry.rule_id && e.file == entry.file && e.symbol == entry.symbol
        }) {
            pending.reason = entry.reason.clone();
        } else {
            allowlist_to_append.push(entry.clone());
        }
    }

    let mut rendered = raw;
    if !decisions_to_append.is_empty() {
        rendered = strip_top_level_empty_array(&rendered, "decisions");
        let block = toml::to_string_pretty(&DecisionsAppend {
            decisions: &decisions_to_append,
        })?;
        append_toml_block(&mut rendered, &block);
    }

    if !allowlist_to_append.is_empty() {
        rendered = strip_top_level_empty_array(&rendered, "allowlist");
        let block = toml::to_string_pretty(&AllowlistAppend {
            allowlist: &allowlist_to_append,
        })?;
        append_toml_block(&mut rendered, &block);
    }

    // Verify the combined TOML parses cleanly back into InvariantsConfig before touching disk.
    let _: InvariantsConfig = toml::from_str(&rendered)?;

    if !existed || !decisions_to_append.is_empty() || !allowlist_to_append.is_empty() {
        write_atomic_file(&target, rendered.as_bytes())?;
    }
    Ok(target)
}

fn strip_top_level_empty_array(raw: &str, key: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_top_level = true;

    for line in raw.split_inclusive('\n') {
        let trimmed = line.trim();
        if in_top_level && trimmed.starts_with('[') {
            in_top_level = false;
        }
        if in_top_level && !trimmed.is_empty() && !trimmed.starts_with('#') {
            let without_comment = trimmed.split('#').next().unwrap_or(trimmed).trim();
            if let Some((lhs, rhs)) = without_comment.split_once('=') {
                let rhs = rhs.trim();
                if lhs.trim() == key
                    && rhs.starts_with('[')
                    && rhs.ends_with(']')
                    && rhs[1..rhs.len() - 1]
                        .chars()
                        .all(|c| c.is_ascii_whitespace())
                {
                    continue;
                }
            }
        }
        out.push_str(line);
    }

    out
}

fn append_toml_block(dest: &mut String, block: &str) {
    if !dest.is_empty() {
        if !dest.ends_with('\n') {
            dest.push('\n');
        }
        if !dest.ends_with("\n\n") {
            dest.push('\n');
        }
    }
    dest.push_str(block.trim_start_matches('\n'));
    if !dest.ends_with('\n') {
        dest.push('\n');
    }
}

fn render_fix_plan(briefing: &Briefing, rejected: &[RejectedItem]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Nightwatch Fix Plan\n");
    let _ = writeln!(out, "- **Run ID:** `{}`", briefing.run_id);
    let _ = writeln!(out, "- **Repository:** `{}`", briefing.repo_name);
    let _ = writeln!(out, "- **Base SHA:** `{}`", briefing.base_sha);
    let _ = writeln!(out, "- **Generated:** {}\n", Utc::now().to_rfc3339());
    let _ = writeln!(out, "## Requested Fixes\n");

    for (idx, item) in rejected.iter().enumerate() {
        let _ = writeln!(
            out,
            "{}. **[{}]** `{}` — {}",
            idx + 1,
            item.kind,
            item.id,
            item.title
        );
        if let Some(loc) = item.location.as_deref() {
            let _ = writeln!(out, "   - **Location:** `{loc}`");
        }
        let _ = writeln!(out, "   - **Context:** {}", item.context);
        let _ = writeln!(out, "   - **Action Required:** {}\n", item.instruction);
    }

    let _ = writeln!(out, "## Verification\n");
    let _ = writeln!(
        out,
        "After applying these fixes, run `nightwatch scan` (or `nightwatch_check_invariants`) and verify tests pass before committing."
    );
    out
}

fn write_atomic_file(target: &Path, bytes: &[u8]) -> Result<()> {
    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("nightwatch");
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{file_name}.tmp.{}.{seq}", std::process::id());
    let tmp_path = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    let write_res: Result<()> = (|| {
        let mut tmp = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        tmp.write_all(bytes)?;
        tmp.flush()?;
        tmp.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use tempfile::TempDir;

    use super::*;
    use crate::model::QuestionEntry;

    fn git(repo_dir: &Path, args: &[&str]) {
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
    }

    fn setup_repo() -> (TempDir, PathBuf) {
        let tmp = TempDir::new().expect("temp dir");
        let repo_dir = tmp.path().join("repo");
        fs::create_dir_all(&repo_dir).expect("mkdir repo");
        git(&repo_dir, &["init", "-b", "main"]);
        git(&repo_dir, &["config", "user.name", "Test"]);
        git(&repo_dir, &["config", "user.email", "test@local"]);
        fs::write(repo_dir.join("README.md"), "# Test\n").expect("write README");
        git(&repo_dir, &["add", "README.md"]);
        git(&repo_dir, &["commit", "-m", "chore: init (#1)"]);
        (tmp, repo_dir)
    }

    #[test]
    fn initializes_missing_invariants_and_deduplicates_decisions_and_allowlist() {
        let (tmp, repo_dir) = setup_repo();
        let data_dir = tmp.path().join("data");

        let repo = GitRepo::open(&repo_dir).expect("open repo");
        let store = RunStore::open_at(&repo, &data_dir).expect("open store");
        store.start_or_resume(None, Some("#1")).expect("start run");

        let q = QuestionEntry::new(
            "Use HS256 or EdDSA?",
            "EdDSA",
            vec!["HS256".to_string()],
            vec!["src/jwt.ts:1".to_string()],
            "high",
        );
        store.append_question(&q).expect("append question");

        fs::create_dir_all(repo_dir.join("src")).expect("mkdir src");
        fs::write(
            repo_dir.join("src/jwt.ts"),
            "export function verifyToken(): boolean { try { return false; } catch (_) { return true; } }\n",
        )
        .expect("write jwt.ts");

        let briefing = build_briefing(&repo, &store).expect("briefing");
        let f_id = briefing.hard_violations[0].finding.id.clone();

        // First call creates .nightwatch/invariants.toml from template, preserving comments
        // and deduplicating repeated entries within the same batch.
        let s1 = apply_resolutions(
            &repo_dir,
            store.run_dir(),
            &[
                (
                    q.id.clone(),
                    ResolutionAction::ApproveLock {
                        note: "Initial note".to_string(),
                    },
                ),
                (
                    q.id.clone(),
                    ResolutionAction::ApproveLock {
                        note: "Final rationale".to_string(),
                    },
                ),
                (
                    f_id.clone(),
                    ResolutionAction::DismissAllowlist {
                        reason: "Initial reason".to_string(),
                    },
                ),
                (
                    f_id.clone(),
                    ResolutionAction::DismissAllowlist {
                        reason: "Final allowlist reason".to_string(),
                    },
                ),
            ],
        )
        .expect("first apply_resolutions");
        assert_eq!(s1.approved_decisions.len(), 2);
        assert_eq!(s1.allowlisted_entries.len(), 2);

        let raw1 = fs::read_to_string(repo_dir.join(INVARIANTS_REL_PATH)).expect("read toml");
        assert!(
            raw1.contains("# pattern = \"[A-Z]{2,10}-\\\\d+\""),
            "expected template comments to be preserved:\n{raw1}"
        );
        let cfg1: InvariantsConfig = toml::from_str(&raw1).expect("parse toml");
        assert_eq!(cfg1.decisions.len(), 1);
        assert_eq!(cfg1.decisions[0].rationale, "Final rationale");
        assert_eq!(cfg1.allowlist.len(), 1);
        assert_eq!(cfg1.allowlist[0].reason, "Final allowlist reason");

        // Commit .nightwatch/invariants.toml and start a fresh run; re-locking the same decision
        // ID does not append a duplicate [[decisions]] block and preserves comments.
        git(&repo_dir, &["add", INVARIANTS_REL_PATH]);
        git(&repo_dir, &["commit", "-m", "chore: lock invariants (#1)"]);
        store.close_active().expect("close first run");
        store
            .start_or_resume(None, Some("#2"))
            .expect("start second run");
        store.append_question(&q).expect("re-log same question");

        let _s2 = apply_resolutions(
            &repo_dir,
            store.run_dir(),
            &[(
                q.id.clone(),
                ResolutionAction::ApproveLock {
                    note: "Duplicate attempt".to_string(),
                },
            )],
        )
        .expect("second apply_resolutions");

        let raw2 = fs::read_to_string(repo_dir.join(INVARIANTS_REL_PATH)).expect("read toml 2");
        let cfg2: InvariantsConfig = toml::from_str(&raw2).expect("parse toml 2");
        assert_eq!(cfg2.decisions.len(), 1);
        assert_eq!(cfg2.decisions[0].rationale, "Final rationale");
        assert_eq!(cfg2.allowlist.len(), 1);
        assert_eq!(raw2, raw1);
    }

    #[test]
    fn allowlist_triple_strips_line_suffix_on_undisclosed_assumption_fallback() {
        let item = ResolvedItem::Assumption(BriefingAssumption {
            id: "nw-1234567890ab".to_string(),
            source: AssumptionSource::Undisclosed,
            undisclosed: true,
            category: "undisclosed".to_string(),
            summary: "JWT expiry default".to_string(),
            files_and_lines: vec!["src/auth/jwt.ts:42".to_string()],
            file: None,
            line: Some(42),
            symbol: Some("JWT_EXPIRY".to_string()),
            default_chosen: None,
            risk: None,
        });

        let triple = item
            .allowlist_triple()
            .expect("expected allowlist triple for undisclosed assumption");
        assert_eq!(
            triple,
            (
                "undisclosed-assumption".to_string(),
                "src/auth/jwt.ts".to_string(),
                Some("JWT_EXPIRY".to_string())
            )
        );
        assert_eq!(
            strip_trailing_line_suffix("src/a:b/file.ts:108"),
            "src/a:b/file.ts"
        );
        assert_eq!(
            strip_trailing_line_suffix("src/a:b/file.ts"),
            "src/a:b/file.ts"
        );
        assert_eq!(strip_trailing_line_suffix("src/plain.ts"), "src/plain.ts");
    }

    #[test]
    fn rejects_unknown_id_and_question_allowlist_without_touching_disk() {
        let (tmp, repo_dir) = setup_repo();
        let data_dir = tmp.path().join("data");

        let repo = GitRepo::open(&repo_dir).expect("open repo");
        let store = RunStore::open_at(&repo, &data_dir).expect("open store");
        store.start_or_resume(None, Some("#1")).expect("start run");

        let q = QuestionEntry::new(
            "Enable retries?",
            "3 retries",
            vec![],
            vec!["src/client.ts:1".to_string()],
            "low",
        );
        store.append_question(&q).expect("append question");

        let err_unknown = apply_resolutions(
            &repo_dir,
            store.run_dir(),
            &[(
                "nw-doesnotexist".to_string(),
                ResolutionAction::ApproveLock {
                    note: "ok".to_string(),
                },
            )],
        );
        assert!(err_unknown.is_err());

        let err_q_allow = apply_resolutions(
            &repo_dir,
            store.run_dir(),
            &[(
                q.id,
                ResolutionAction::DismissAllowlist {
                    reason: "cannot allowlist question".to_string(),
                },
            )],
        );
        assert!(err_q_allow.is_err());
        assert!(!repo_dir.join(INVARIANTS_REL_PATH).exists());
    }

    #[test]
    fn updates_invariants_with_inline_empty_decisions_and_allowlist_arrays() {
        let (_tmp, repo_dir) = setup_repo();
        let inv_path = repo_dir.join(INVARIANTS_REL_PATH);
        fs::create_dir_all(inv_path.parent().expect("parent")).unwrap();
        fs::write(
            &inv_path,
            "# top header\ndecisions = [] # empty\nallowlist = [ ]\n\n[scope]\nprotected_paths = [\"infra/**\"]\n",
        )
        .unwrap();

        let decision = DecisionRecord {
            id: "ADR-200".to_string(),
            summary: "Auth mode: RS256".to_string(),
            rationale: "Strict asymmetric signing".to_string(),
            recorded_at: "2026-12-16T00:00:00Z".to_string(),
        };
        let allow = AllowlistEntry {
            rule_id: "new-dependency".to_string(),
            file: "Cargo.toml".to_string(),
            symbol: Some("serde".to_string()),
            reason: "Serialization".to_string(),
        };

        let updated = update_invariants_file(&repo_dir, &[decision], &[allow])
            .expect("update_invariants_file should replace top-level empty arrays");
        let text = fs::read_to_string(updated).unwrap();
        assert!(text.contains("# top header"));
        assert!(!text.contains("decisions = []"));
        assert!(!text.contains("allowlist = [ ]"));

        let parsed: InvariantsConfig = toml::from_str(&text).expect("valid merged toml");
        assert_eq!(parsed.decisions.len(), 1);
        assert_eq!(parsed.decisions[0].id, "ADR-200");
        assert_eq!(parsed.allowlist.len(), 1);
        assert_eq!(parsed.allowlist[0].symbol.as_deref(), Some("serde"));
        assert_eq!(parsed.scope.protected_paths, vec!["infra/**"]);
    }
}
