use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::verifier::SliceVerdict;

/// Crate-wide error type for Nightwatch operations.
#[derive(Debug, thiserror::Error)]
pub enum NightwatchError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("TOML parse error: {0}")]
    TomlDe(#[from] toml::de::Error),
    #[error("TOML serialize error: {0}")]
    TomlSer(#[from] toml::ser::Error),
    #[error("git command failed: {0}")]
    Git(String),
    #[error("config error: {0}")]
    Config(String),
    #[error("run store error: {0}")]
    RunStore(String),
    #[error("{0}")]
    Other(String),
}

/// Crate-wide result alias using [`NightwatchError`].
pub type Result<T> = std::result::Result<T, NightwatchError>;

/// Computes a deterministic lowercase hex prefix of SHA-256 over the given byte slices.
pub(crate) fn short_sha256_hex(parts: &[&[u8]], hex_len: usize) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(hex_len);
    for byte in digest.iter() {
        if out.len() >= hex_len {
            break;
        }
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out.truncate(hex_len);
    out
}

/// Severity level assigned to a deterministic finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Returns the lowercase canonical string representation of this severity.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Returns `true` when this severity hard-blocks pre-commit/commit-msg hooks unless disputed.
    pub fn is_blocking(self) -> bool {
        matches!(self, Self::High | Self::Critical)
    }

    /// Numeric weight used for severity × blast-radius ranking.
    pub fn weight(self) -> u32 {
        match self {
            Self::Info => 0,
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 4,
            Self::Critical => 8,
        }
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Domain category of a finding produced by Nightwatch analyzers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingCategory {
    InvariantTamper,
    Scope,
    Dependency,
    CommitHygiene,
    Security,
    TestIntegrity,
    UndisclosedAssumption,
    StructuralSlop,
    Layer2Audit,
    Probe,
}

impl FindingCategory {
    /// Returns the canonical snake_case identifier for this category.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvariantTamper => "invariant_tamper",
            Self::Scope => "scope",
            Self::Dependency => "dependency",
            Self::CommitHygiene => "commit_hygiene",
            Self::Security => "security",
            Self::TestIntegrity => "test_integrity",
            Self::UndisclosedAssumption => "undisclosed_assumption",
            Self::StructuralSlop => "structural_slop",
            Self::Layer2Audit => "layer2_audit",
            Self::Probe => "probe",
        }
    }
}

impl std::fmt::Display for FindingCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A deterministic rule violation or advisory finding emitted by Nightwatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub rule_id: String,
    pub file: String,
    pub symbol: Option<String>,
    pub line: Option<usize>,
    pub severity: Severity,
    pub category: FindingCategory,
    pub message: String,
}

impl Finding {
    /// Derives a deterministic finding ID from `(rule_id, file, symbol)`.
    pub fn make_id(rule_id: &str, file: &str, symbol: Option<&str>) -> String {
        let (sym_tag, sym_bytes): (&[u8], &[u8]) = match symbol {
            Some(sym) => (b"1:", sym.as_bytes()),
            None => (b"0:", b""),
        };
        let digest = short_sha256_hex(
            &[
                rule_id.as_bytes(),
                b"\0",
                file.as_bytes(),
                b"\0",
                sym_tag,
                sym_bytes,
            ],
            12,
        );
        format!("nw-{digest}")
    }

    /// Constructs a [`Finding`] and automatically populates its deterministic `id`.
    pub fn new(
        rule_id: impl Into<String>,
        file: impl Into<String>,
        symbol: Option<&str>,
        line: Option<usize>,
        severity: Severity,
        category: FindingCategory,
        message: impl Into<String>,
    ) -> Self {
        let rule_id = rule_id.into();
        let file = file.into();
        let id = Self::make_id(&rule_id, &file, symbol);
        Self {
            id,
            rule_id,
            file,
            symbol: symbol.map(str::to_owned),
            line,
            severity,
            category,
            message: message.into(),
        }
    }
}

/// An agent-logged assumption recorded in the external run ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssumptionEntry {
    #[serde(default)]
    pub id: String,
    pub category: String,
    pub summary: String,
    #[serde(default)]
    pub files_and_lines: Vec<String>,
    pub default_chosen: String,
    pub risk: String,
    #[serde(default)]
    pub timestamp: String,
}

impl AssumptionEntry {
    /// Creates a timestamped [`AssumptionEntry`] with a deterministic hash ID.
    pub fn new(
        category: impl Into<String>,
        summary: impl Into<String>,
        files_and_lines: Vec<String>,
        default_chosen: impl Into<String>,
        risk: impl Into<String>,
    ) -> Self {
        let category = category.into();
        let summary = summary.into();
        let default_chosen = default_chosen.into();
        let risk = risk.into();
        let timestamp = Utc::now().to_rfc3339();
        let files_joined = files_and_lines.join(",");
        let hash = short_sha256_hex(
            &[
                category.as_bytes(),
                b"\0",
                summary.as_bytes(),
                b"\0",
                files_joined.as_bytes(),
                b"\0",
                default_chosen.as_bytes(),
            ],
            12,
        );
        Self {
            id: format!("asm-{hash}"),
            category,
            summary,
            files_and_lines,
            default_chosen,
            risk,
            timestamp,
        }
    }
}

/// An explicit open question flagged by an agent for post-run human review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuestionEntry {
    #[serde(default)]
    pub id: String,
    pub question: String,
    pub default_chosen: String,
    #[serde(default)]
    pub alternatives: Vec<String>,
    #[serde(default)]
    pub files_and_lines: Vec<String>,
    pub risk: String,
    #[serde(default)]
    pub timestamp: String,
}

impl QuestionEntry {
    /// Creates a timestamped [`QuestionEntry`] with a deterministic hash ID.
    pub fn new(
        question: impl Into<String>,
        default_chosen: impl Into<String>,
        alternatives: Vec<String>,
        files_and_lines: Vec<String>,
        risk: impl Into<String>,
    ) -> Self {
        let question = question.into();
        let default_chosen = default_chosen.into();
        let risk = risk.into();
        let timestamp = Utc::now().to_rfc3339();
        let files_joined = files_and_lines.join(",");
        let hash = short_sha256_hex(
            &[
                question.as_bytes(),
                b"\0",
                default_chosen.as_bytes(),
                b"\0",
                files_joined.as_bytes(),
            ],
            12,
        );
        Self {
            id: format!("qst-{hash}"),
            question,
            default_chosen,
            alternatives,
            files_and_lines,
            risk,
            timestamp,
        }
    }
}

/// A finding dispute logged by an agent to unblock a specific `(rule_id, file, symbol)` triple.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisputeEntry {
    pub finding_id: String,
    pub rule_id: String,
    pub file: String,
    #[serde(default)]
    pub symbol: Option<String>,
    pub reason: String,
    #[serde(default)]
    pub timestamp: String,
}

impl DisputeEntry {
    /// Creates a timestamped [`DisputeEntry`] scoped to `(rule_id, file, symbol)`.
    pub fn new(
        finding_id: impl Into<String>,
        rule_id: impl Into<String>,
        file: impl Into<String>,
        symbol: Option<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            finding_id: finding_id.into(),
            rule_id: rule_id.into(),
            file: file.into(),
            symbol,
            reason: reason.into(),
            timestamp: Utc::now().to_rfc3339(),
        }
    }

    /// Returns `true` if this dispute matches the exact `(rule_id, file, symbol)` triple of `finding`.
    pub fn matches_finding(&self, finding: &Finding) -> bool {
        self.rule_id == finding.rule_id
            && self.file == finding.file
            && self.symbol == finding.symbol
    }
}

/// Metadata for a per-worktree/branch run persisted outside the repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunMeta {
    pub run_id: String,
    pub repo_root: String,
    pub worktree_id: String,
    pub branch: String,
    pub base_sha: String,
    pub issue: Option<String>,
    pub started_at: String,
    pub closed_at: Option<String>,
}

/// Persisted Layer 2 isolated verification verdict cached in `RunLedger`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerdictEntry {
    pub id: String,
    pub provider: String,
    pub slice_hash: String,
    pub file: String,
    #[serde(default)]
    pub symbol: Option<String>,
    pub verdict: SliceVerdict,
    #[serde(default)]
    pub created_at: String,
}

/// Persisted runtime and optional mutation probe result cached in `RunLedger`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeRunEntry {
    pub tree_hash: String,
    pub command: String,
    pub passed: bool,
    pub duration_ms: u64,
    #[serde(default)]
    pub findings: Vec<Finding>,
    pub mutants_tested: usize,
    pub mutants_killed: usize,
    #[serde(default)]
    pub mutation_enabled: bool,
    #[serde(default)]
    pub created_at: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finding_make_id_is_deterministic_and_distinguishes_none_vs_empty_symbol() {
        let a = Finding::make_id("rule-x", "src/a.rs", Some("foo"));
        let b = Finding::make_id("rule-x", "src/a.rs", Some("foo"));
        let none_id = Finding::make_id("rule-x", "src/a.rs", None);
        let empty_id = Finding::make_id("rule-x", "src/a.rs", Some(""));

        assert_eq!(a, b);
        assert!(a.starts_with("nw-"));
        assert_ne!(a, none_id);
        assert_ne!(none_id, empty_id);
    }

    #[test]
    fn severity_ordering_and_blocking_threshold() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Low);
        assert!(Severity::Low > Severity::Info);

        assert!(Severity::Critical.is_blocking());
        assert!(Severity::High.is_blocking());
        assert!(!Severity::Medium.is_blocking());
        assert!(!Severity::Low.is_blocking());
        assert!(!Severity::Info.is_blocking());
    }

    #[test]
    fn dispute_matches_only_exact_rule_file_symbol_triple() {
        let f_a = Finding::new(
            "sensitive-unsanitized-sink",
            "src/a.ts",
            Some("saveKey"),
            Some(10),
            Severity::Critical,
            FindingCategory::Security,
            "unhashed key",
        );
        let f_b = Finding::new(
            "sensitive-unsanitized-sink",
            "src/a.ts",
            Some("saveToken"),
            Some(20),
            Severity::Critical,
            FindingCategory::Security,
            "unhashed token",
        );
        let f_other_rule = Finding::new(
            "other-rule",
            "src/a.ts",
            Some("saveKey"),
            Some(10),
            Severity::High,
            FindingCategory::Security,
            "other",
        );

        let dispute = DisputeEntry::new(
            f_a.id.clone(),
            "sensitive-unsanitized-sink",
            "src/a.ts",
            Some("saveKey".into()),
            "hashed by caller",
        );

        assert!(dispute.matches_finding(&f_a));
        assert!(!dispute.matches_finding(&f_b));
        assert!(!dispute.matches_finding(&f_other_rule));
    }
}
