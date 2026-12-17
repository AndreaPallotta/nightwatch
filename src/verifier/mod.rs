pub mod cli_provider;
pub mod extractor;
pub mod http_provider;
pub mod user_config;

use serde::{Deserialize, Serialize};

use crate::config::InvariantsConfig;
use crate::model::{Finding, Result, Severity};

use cli_provider::CliSliceVerifier;
use http_provider::HttpSliceVerifier;
use user_config::ResolvedLayer2Provider;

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

/// Builds the adversarial audit prompt containing strictly the [`HighRiskSlice`] JSON.
pub fn build_adversarial_prompt(slice: &HighRiskSlice) -> Result<String> {
    let slice_json = serde_json::to_string_pretty(slice)?;
    Ok(format!(
        "You are an independent adversarial security and invariant auditor.\n\
Audit ONLY the following isolated HighRiskSlice JSON against its `active_invariants`.\n\
Do not assume unseen safeguards exist. Reply with ONLY a single raw JSON object (no prose) matching one of:\n\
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

    if let (Some(start), Some(end)) = (stripped.find('{'), stripped.rfind('}')) {
        if start < end {
            if let Ok(verdict) = serde_json::from_str::<SliceVerdict>(&stripped[start..=end]) {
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
