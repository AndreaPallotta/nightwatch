pub mod extractor;
pub mod user_config;

use serde::{Deserialize, Serialize};

use crate::config::InvariantsConfig;
use crate::model::{Finding, Result, Severity};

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
