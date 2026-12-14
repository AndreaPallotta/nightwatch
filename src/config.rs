use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::git::GitRepo;
use crate::model::Result;

/// Relative repository path to the committed invariants configuration file.
pub const INVARIANTS_REL_PATH: &str = ".nightwatch/invariants.toml";

/// Commit size thresholds and file exclusion patterns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CommitConfig {
    pub warn_lines: usize,
    pub max_changed_lines: usize,
    pub warn_files: usize,
    pub max_changed_files: usize,
    pub exclude_globs: Vec<String>,
}

impl Default for CommitConfig {
    fn default() -> Self {
        Self {
            warn_lines: 400,
            max_changed_lines: 800,
            warn_files: 12,
            max_changed_files: 25,
            exclude_globs: Vec::new(),
        }
    }
}

/// Issue/task tracker linkage rules for commit messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TrackerConfig {
    pub mode: String,
    pub pattern: Option<String>,
    pub require_issue_ref: bool,
}

impl Default for TrackerConfig {
    fn default() -> Self {
        Self {
            mode: "github_gitlab".to_string(),
            pattern: None,
            require_issue_ref: true,
        }
    }
}

/// Scope protection settings (e.g. paths requiring elevated review).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ScopeConfig {
    pub protected_paths: Vec<String>,
}

/// Optional or language-adapter rule toggles.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RulesConfig {
    pub enable_orphan_exports: bool,
}

/// A human-approved advisory architectural decision record stored in `invariants.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DecisionRecord {
    pub id: String,
    pub summary: String,
    pub rationale: String,
    pub recorded_at: String,
}

/// A scoped suppression entry for `(rule_id, file, symbol)`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AllowlistEntry {
    pub rule_id: String,
    pub file: String,
    pub symbol: Option<String>,
    pub reason: String,
}

/// Committed repository invariants parsed from `.nightwatch/invariants.toml` at `base_sha`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct InvariantsConfig {
    pub commit: CommitConfig,
    pub tracker: TrackerConfig,
    pub scope: ScopeConfig,
    pub rules: RulesConfig,
    pub decisions: Vec<DecisionRecord>,
    pub allowlist: Vec<AllowlistEntry>,
}

impl InvariantsConfig {
    /// Loads invariants from `base_sha` via Git history, ignoring working-tree modifications.
    ///
    /// Falls back to [`InvariantsConfig::default`] when `.nightwatch/invariants.toml` does not
    /// exist at `base_sha`.
    pub fn load_from_rev(repo: &GitRepo, base_sha: &str) -> Result<Self> {
        let Some(contents) = repo.show_file_at_rev(base_sha, Path::new(INVARIANTS_REL_PATH))?
        else {
            return Ok(Self::default());
        };
        let parsed: Self = toml::from_str(&contents)?;
        Ok(parsed)
    }

    /// Writes the default `.nightwatch/invariants.toml` into `repo_root` if not already present.
    pub fn write_default(repo_root: &Path) -> Result<()> {
        let target = repo_root.join(INVARIANTS_REL_PATH);
        if target.exists() {
            return Ok(());
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&target, Self::default_toml_template())?;
        Ok(())
    }

    /// Canonical commented default TOML template matching [`InvariantsConfig::default`].
    pub fn default_toml_template() -> &'static str {
        r#"# Nightwatch Invariants Configuration
# Commit this file to Git. Analyzers always load it from base_sha.

[commit]
warn_lines = 400
max_changed_lines = 800
warn_files = 12
max_changed_files = 25
exclude_globs = []

[tracker]
mode = "github_gitlab"
# pattern = "[A-Z]{2,10}-\\d+"
require_issue_ref = true

[scope]
protected_paths = []

[rules]
enable_orphan_exports = false

# [[decisions]]
# id = "ADR-001"
# summary = "Short decision summary"
# rationale = "Why this architectural choice is approved"
# recorded_at = "2026-12-14T00:00:00Z"

# [[allowlist]]
# rule_id = "rule-id"
# file = "src/example.rs"
# symbol = "optional_symbol"
# reason = "Why this specific triple is allowlisted"
"#
    }
}
