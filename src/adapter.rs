use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::adapters::cpp::CppAdapter;
use crate::adapters::frameworks::{AngularAdapter, ReactAdapter, VueAdapter};
use crate::adapters::go_lang::GoAdapter;
use crate::adapters::python::PythonAdapter;
use crate::adapters::rust_lang::RustAdapter;
use crate::adapters::typescript::TypeScriptAdapter;
use crate::config::InvariantsConfig;
use crate::model::Finding;

/// Input passed to a [`LanguageAdapter`] for analyzing a single source file.
#[derive(Debug, Clone, Copy)]
pub struct FileAnalysisContext<'a> {
    pub file_path: &'a str,
    pub new_source: &'a str,
    pub old_source: Option<&'a str>,
    pub added_lines: &'a [usize],
    pub config: &'a InvariantsConfig,
}

/// Normalized AST fingerprint of a function with at least 8 statements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionFingerprint {
    pub file: String,
    pub symbol: String,
    pub line: usize,
    pub statement_count: usize,
    pub ast_hash: String,
}

/// Exported symbol candidate extracted from a source file for conservative orphan checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportSymbol {
    pub file: String,
    pub symbol: String,
    pub line: usize,
}

/// Hardcoded security/config default or fallback candidate for cross-checking against the ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedDefault {
    pub file: String,
    pub line: usize,
    pub symbol: Option<String>,
    pub category: String,
    pub summary: String,
}

/// Structured analysis output returned by [`LanguageAdapter::analyze_file`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileSignals {
    pub findings: Vec<Finding>,
    pub fingerprints: Vec<FunctionFingerprint>,
    pub exports: Vec<ExportSymbol>,
    pub detected_defaults: Vec<DetectedDefault>,
}

/// Pluggable language-specific static analyzer backed by a parser such as Tree-sitter.
pub trait LanguageAdapter: Send + Sync {
    /// Human-readable canonical adapter identifier (e.g. `"typescript"`).
    fn name(&self) -> &'static str;

    /// File extensions handled by this adapter (e.g. `[".ts", ".tsx", ".js"]`).
    fn extensions(&self) -> &'static [&'static str];

    /// Optional content filter allowing framework packs to opt in only when relevant.
    fn applies_to(&self, _path: &Path, _source: &str) -> bool {
        true
    }

    /// Analyzes a single source file and returns findings plus structural/default signals.
    fn analyze_file(&self, ctx: &FileAnalysisContext<'_>) -> FileSignals;
}

/// Extensible registry mapping file extensions to registered [`LanguageAdapter`]s.
#[derive(Default)]
pub struct AdapterRegistry {
    adapters: Vec<Box<dyn LanguageAdapter>>,
    by_ext: HashMap<String, Vec<usize>>,
}

impl AdapterRegistry {
    /// Creates an empty [`AdapterRegistry`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an adapter for every extension returned by [`LanguageAdapter::extensions`].
    pub fn register(&mut self, adapter: Box<dyn LanguageAdapter>) {
        let idx = self.adapters.len();
        for ext in adapter.extensions() {
            let normalized = ext.trim_start_matches('.').to_ascii_lowercase();
            if !normalized.is_empty() {
                let entry = self.by_ext.entry(normalized).or_default();
                if !entry.contains(&idx) {
                    entry.push(idx);
                }
            }
        }
        self.adapters.push(adapter);
    }

    /// Looks up the primary adapter registered for `path`'s extension, if any.
    pub fn for_path(&self, path: &Path) -> Option<&dyn LanguageAdapter> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        let idx = *self.by_ext.get(&ext)?.first()?;
        Some(self.adapters[idx].as_ref())
    }

    /// Returns all adapters registered for `path`'s extension whose [`LanguageAdapter::applies_to`]
    /// predicate returns `true` for `(path, source)`.
    pub fn all_for_path(&self, path: &Path, source: &str) -> Vec<&dyn LanguageAdapter> {
        let Some(ext) = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
        else {
            return Vec::new();
        };
        let Some(indices) = self.by_ext.get(&ext) else {
            return Vec::new();
        };
        indices
            .iter()
            .filter_map(|&idx| {
                let adapter = self.adapters[idx].as_ref();
                adapter.applies_to(path, source).then_some(adapter)
            })
            .collect()
    }

    /// Builds the default v1 adapter registry.
    pub fn default_v1() -> Self {
        let mut registry = Self::new();
        registry.register(Box::new(TypeScriptAdapter));
        registry.register(Box::new(RustAdapter));
        registry
    }

    /// Builds the default v2 adapter registry (TS/JS, Rust, C/C++).
    pub fn default_v2() -> Self {
        let mut registry = Self::default_v1();
        registry.register(Box::new(CppAdapter));
        registry
    }

    /// Builds the default v3 adapter registry (v2 + Python + Go + React/Vue/Angular packs).
    pub fn default_v3() -> Self {
        let mut registry = Self::default_v2();
        registry.register(Box::new(PythonAdapter));
        registry.register(Box::new(GoAdapter));
        registry.register(Box::new(ReactAdapter));
        registry.register(Box::new(VueAdapter));
        registry.register(Box::new(AngularAdapter));
        registry
    }
}
