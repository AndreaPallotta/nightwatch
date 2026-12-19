pub mod cli_provider;
pub mod extractor;
pub mod http_provider;
pub mod user_config;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::analyzer::run_scan_with_ledger;
use crate::config::InvariantsConfig;
use crate::git::GitRepo;
use crate::model::{AuditVerdictEntry, Finding, FindingCategory, Result, Severity};
use crate::run_store::{RunLedger, RunStore};

use cli_provider::CliSliceVerifier;
use extractor::extract_high_risk_slices_scoped;
use http_provider::HttpSliceVerifier;
use user_config::{resolve_layer2_provider, ResolvedLayer2Provider};

/// Isolated high-risk code slice passed to a Layer 2 (v2) [`SliceVerifier`].
///
/// By design, [`HighRiskSlice`] contains **only** the diff hunk, enclosing AST source context,
/// active invariants loaded from `base_sha`, and any Layer 1 deterministic findings—**never**
/// the coding agent's conversation transcript or chat rationale—so v2 adversarial verifiers
/// cannot be sweet-talked by agent excuses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HighRiskSlice {
    /// Repository-relative file path containing the change.
    pub file: String,
    /// Enclosing symbol (function, method, struct, impl, etc.), if resolved by a `LanguageAdapter`.
    pub symbol: Option<String>,
    /// Unified diff hunk covering the high-risk modification.
    pub diff_hunk: String,
    /// Enclosing AST function/struct/module context surrounding the hunk.
    pub ast_context: String,
    /// Active repository invariants loaded strictly from `base_sha`.
    pub active_invariants: InvariantsConfig,
    /// Related Layer 1 findings (or triggers) associated with this slice.
    #[serde(default)]
    pub related_findings: Vec<Finding>,
}

/// Independent verification verdict emitted by a Layer 2 [`SliceVerifier`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum SliceVerdict {
    /// The isolated verifier confirmed no security or invariant violation in this slice.
    ConfirmedSafe { rationale: String },
    /// The isolated verifier flagged a concrete issue with evidence and optional fix guidance.
    Flagged {
        severity: Severity,
        summary: String,
        evidence: String,
        recommendation: Option<String>,
    },
    /// The verifier could not determine safety from the slice alone (e.g. missing runtime context).
    Inconclusive { reason: String },
}

/// Layer 2 (v2) extension seam for isolated adversarial LLM auditors and sandboxed runtime/mutation probes.
///
/// Implementations receive a [`HighRiskSlice`] (diff hunk + AST context + active invariants,
/// zero coding-agent transcript) and return a [`SliceVerdict`].
pub trait SliceVerifier: Send + Sync {
    /// Stable identifier for this verifier backend (e.g. `"adversarial-llm"` or `"mutation-probe"`).
    fn name(&self) -> &str;

    /// Evaluates a single isolated [`HighRiskSlice`] against its active invariants.
    fn verify(&self, slice: &HighRiskSlice) -> Result<SliceVerdict>;
}

/// Builds the adversarial audit prompt containing strictly the compact [`HighRiskSlice`] JSON.
pub fn build_adversarial_prompt(slice: &HighRiskSlice) -> Result<String> {
    let slice_json = serde_json::to_string(slice)?;
    Ok(format!(
        "You are an independent adversarial security and invariant auditor.\n\
IMPORTANT: Do NOT call any tools, read files, inspect the repository, or run shell commands—everything you need is in the JSON below.\n\
Audit ONLY the isolated HighRiskSlice JSON against `active_invariants` without assuming unseen safeguards.\n\
Reply in a single turn with ONLY one raw JSON object (no markdown fences, no prose):\n\
1. {{\"verdict\":\"confirmed_safe\",\"rationale\":\"...\"}}\n\
2. {{\"verdict\":\"flagged\",\"severity\":\"critical|high|medium|low\",\"summary\":\"...\",\"evidence\":\"...\",\"recommendation\":\"...\"}}\n\
3. {{\"verdict\":\"inconclusive\",\"reason\":\"...\"}}\n\n\
HighRiskSlice:\n{slice_json}\n"
    ))
}

/// Parses a provider text response (plain or fenced JSON) into a [`SliceVerdict`].
///
/// Unparseable or malformed outputs safely fall back to [`SliceVerdict::Inconclusive`].
pub fn parse_verdict_json(raw: &str) -> SliceVerdict {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return SliceVerdict::Inconclusive {
            reason: "Provider returned empty response".to_string(),
        };
    }

    if let Ok(verdict) = serde_json::from_str::<SliceVerdict>(trimmed) {
        return verdict;
    }

    let stripped = unwrap_json_fence(trimmed);
    if let Ok(verdict) = serde_json::from_str::<SliceVerdict>(stripped) {
        return verdict;
    }

    for (idx, ch) in stripped.char_indices() {
        if ch == '{' {
            if let Some(Ok(verdict)) = serde_json::Deserializer::from_str(&stripped[idx..])
                .into_iter::<SliceVerdict>()
                .next()
            {
                return verdict;
            }
        }
    }

    let preview: String = trimmed.chars().take(160).collect();
    SliceVerdict::Inconclusive {
        reason: format!("Could not parse provider verdict JSON: {preview}"),
    }
}

fn unwrap_json_fence(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("```") {
        let after_lang = rest
            .strip_prefix("json")
            .or_else(|| rest.strip_prefix("JSON"))
            .unwrap_or(rest);
        let after_header = after_lang.trim_start_matches(['\r', '\n']);
        if let Some(idx) = after_header.rfind("```") {
            return after_header[..idx].trim();
        }
    }
    trimmed
}

/// Instantiates the concrete [`SliceVerifier`] for a resolved provider configuration.
pub fn build_provider(
    resolved: &ResolvedLayer2Provider,
    timeout_secs: u64,
) -> Result<Box<dyn SliceVerifier>> {
    match resolved {
        ResolvedLayer2Provider::Cli(cli) => {
            Ok(Box::new(CliSliceVerifier::new(cli.clone(), timeout_secs)))
        }
        ResolvedLayer2Provider::Http(http) => {
            Ok(Box::new(HttpSliceVerifier::new(http.clone(), timeout_secs)))
        }
    }
}

/// Canonical finding rule ID emitted for Layer 2 adversarial flags.
pub const LAYER2_AUDIT_RULE_ID: &str = "layer2-audit";

/// Aggregated report produced by [`run_layer2_audit`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReport {
    pub base_sha: String,
    pub provider: String,
    pub provider_configured: bool,
    pub slices_evaluated: usize,
    pub cache_hits: usize,
    pub verdicts: Vec<AuditVerdictEntry>,
    pub findings: Vec<Finding>,
    pub blocked: bool,
}

/// Converts a `Flagged` [`AuditVerdictEntry`] into a standard [`Finding`] for hook, briefing, and resolution flows.
pub fn verdict_to_finding(entry: &AuditVerdictEntry) -> Option<Finding> {
    let SliceVerdict::Flagged {
        severity,
        summary,
        evidence,
        recommendation,
    } = &entry.verdict
    else {
        return None;
    };
    let mut msg = format!("{summary} — {evidence}");
    if let Some(rec) = recommendation.as_deref().filter(|s| !s.trim().is_empty()) {
        msg.push_str(&format!(" (fix: {rec})"));
    }
    Some(Finding::new(
        LAYER2_AUDIT_RULE_ID,
        &entry.file,
        entry.symbol.as_deref(),
        None,
        *severity,
        FindingCategory::Layer2Audit,
        msg,
    ))
}

fn provider_cache_key(resolved: &ResolvedLayer2Provider) -> String {
    match resolved {
        ResolvedLayer2Provider::Cli(cli) => format!("cli:{}", cli.command.trim()),
        ResolvedLayer2Provider::Http(http) => format!("{}:{}", http.kind, http.model),
    }
}

/// Executes isolated Layer 2 verification over extracted high-risk slices, caching verdicts in `RunLedger`
/// when an active, unclosed run exists.
pub fn run_layer2_audit(
    repo: &GitRepo,
    store: &RunStore,
    staged: bool,
    provider_override: Option<&str>,
    max_slices_override: Option<usize>,
) -> Result<AuditReport> {
    let active_run = store.active_meta()?.filter(|m| m.closed_at.is_none());
    let base_sha = match &active_run {
        Some(meta) => meta.base_sha.clone(),
        None => repo.head_or_empty_tree_sha()?,
    };
    let ledger = if active_run.is_some() {
        store.load_ledger()?
    } else {
        RunLedger::default()
    };

    let mut config = InvariantsConfig::load_from_rev(repo, &base_sha)?;
    if let Some(cap) = max_slices_override {
        config.layer2.max_slices = cap;
    }

    let Some(resolved) = resolve_layer2_provider(provider_override)? else {
        return Ok(AuditReport {
            base_sha,
            provider: "none".to_string(),
            provider_configured: false,
            ..AuditReport::default()
        });
    };

    let scan_report = run_scan_with_ledger(repo, base_sha.clone(), &ledger, staged)?;
    let slices = extract_high_risk_slices_scoped(
        repo,
        &scan_report.diff_files,
        &scan_report.findings,
        &ledger.disputes,
        &config,
        staged,
    )?;

    let provider_key = provider_cache_key(&resolved);
    let verifier = build_provider(&resolved, config.layer2.timeout_secs)?;

    let mut cache_hits = 0usize;
    let mut ordered_slots: Vec<Option<(AuditVerdictEntry, bool)>> = vec![None; slices.len()];
    let mut uncached_indices = Vec::new();

    for (idx, extracted) in slices.iter().enumerate() {
        let cached = ledger
            .audit_verdicts
            .iter()
            .rev()
            .find(|v| {
                v.provider == provider_key
                    && v.slice_hash == extracted.slice_hash
                    && !matches!(v.verdict, SliceVerdict::Inconclusive { .. })
            })
            .cloned();

        if let Some(hit) = cached {
            cache_hits += 1;
            ordered_slots[idx] = Some((hit, true));
        } else {
            uncached_indices.push(idx);
        }
    }

    if !uncached_indices.is_empty() {
        let worker_count = config.layer2.concurrency.max(1).min(uncached_indices.len());
        let cursor = AtomicUsize::new(0);
        let evaluated = Mutex::new(Vec::<(usize, AuditVerdictEntry)>::with_capacity(
            uncached_indices.len(),
        ));
        let slices_ref = &slices;
        let verifier_ref = verifier.as_ref();
        let uncached_ref = &uncached_indices;
        let provider_key_ref = &provider_key;

        std::thread::scope(|scope| {
            for _ in 0..worker_count {
                scope.spawn(|| loop {
                    let pos = cursor.fetch_add(1, Ordering::Relaxed);
                    if pos >= uncached_ref.len() {
                        break;
                    }
                    let slice_idx = uncached_ref[pos];
                    let extracted = &slices_ref[slice_idx];
                    let verdict = match verifier_ref.verify(&extracted.slice) {
                        Ok(v) => v,
                        Err(err) => SliceVerdict::Inconclusive {
                            reason: format!("Layer 2 verifier error: {err}"),
                        },
                    };
                    let entry = AuditVerdictEntry {
                        id: Finding::make_id(
                            LAYER2_AUDIT_RULE_ID,
                            &extracted.slice.file,
                            extracted.slice.symbol.as_deref(),
                        ),
                        provider: provider_key_ref.clone(),
                        slice_hash: extracted.slice_hash.clone(),
                        file: extracted.slice.file.clone(),
                        symbol: extracted.slice.symbol.clone(),
                        verdict,
                        created_at: Utc::now().to_rfc3339(),
                    };
                    evaluated.lock().unwrap().push((slice_idx, entry));
                });
            }
        });

        for (slice_idx, entry) in evaluated.into_inner().unwrap() {
            ordered_slots[slice_idx] = Some((entry, false));
        }
    }

    let mut verdicts = Vec::with_capacity(slices.len());
    let mut findings = Vec::new();
    for slot in ordered_slots {
        let Some((entry, from_cache)) = slot else {
            continue;
        };
        if !from_cache {
            let _ = store.append_audit_verdict_if_active(&entry)?;
        }
        if let Some(finding) = verdict_to_finding(&entry) {
            let allowlisted = config.allowlist.iter().any(|a| {
                a.rule_id == finding.rule_id && a.file == finding.file && a.symbol == finding.symbol
            });
            let disputed = ledger.disputes.iter().any(|d| d.matches_finding(&finding));
            if !allowlisted && !disputed {
                findings.push(finding);
            }
        }
        verdicts.push(entry);
    }

    let blocked = findings.iter().any(|f| f.severity.is_blocking());

    Ok(AuditReport {
        base_sha,
        provider: provider_key,
        provider_configured: true,
        slices_evaluated: slices.len(),
        cache_hits,
        verdicts,
        findings,
        blocked,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::FindingCategory;

    struct StaticStubVerifier;

    impl SliceVerifier for StaticStubVerifier {
        fn name(&self) -> &str {
            "static-stub"
        }

        fn verify(&self, slice: &HighRiskSlice) -> Result<SliceVerdict> {
            if slice.diff_hunk.is_empty() {
                Ok(SliceVerdict::Inconclusive {
                    reason: "empty diff hunk".to_string(),
                })
            } else {
                Ok(SliceVerdict::ConfirmedSafe {
                    rationale: format!("audited {}", slice.file),
                })
            }
        }
    }

    #[test]
    fn high_risk_slice_and_verdicts_roundtrip_json_cleanly() {
        let slice = HighRiskSlice {
            file: "src/crypto.rs".to_string(),
            symbol: Some("derive_key".to_string()),
            diff_hunk: "+ let key = argon2_hash(secret)?;".to_string(),
            ast_context: "pub fn derive_key(secret: &str) -> Result<String> { ... }".to_string(),
            active_invariants: InvariantsConfig::default(),
            related_findings: vec![Finding::new(
                "sensitive-unsanitized-sink",
                "src/crypto.rs",
                Some("derive_key"),
                Some(12),
                Severity::Critical,
                FindingCategory::Security,
                "verify sanitization",
            )],
        };

        let serialized = serde_json::to_string(&slice).expect("serialize slice");
        let parsed: HighRiskSlice = serde_json::from_str(&serialized).expect("deserialize slice");
        assert_eq!(parsed, slice);

        let verifier: &dyn SliceVerifier = &StaticStubVerifier;
        assert_eq!(verifier.name(), "static-stub");
        let verdict = verifier.verify(&parsed).expect("verify");
        let v_json = serde_json::to_string(&verdict).expect("serialize verdict");
        let v_back: SliceVerdict = serde_json::from_str(&v_json).expect("deserialize verdict");
        assert_eq!(v_back, verdict);
    }
}
