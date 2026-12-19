use std::collections::HashSet;
use std::fs;
use std::path::Path;

use globset::{Glob, GlobSet, GlobSetBuilder};
use tree_sitter::{Language, Node, Parser};

use crate::git::{DiffFile, DiffStatus};
use crate::model::Result;

#[derive(Debug, Clone)]
pub(super) struct MutantCandidate {
    pub(super) file: String,
    pub(super) line: usize,
    pub(super) symbol: Option<String>,
    pub(super) start_byte: usize,
    pub(super) end_byte: usize,
    pub(super) original: &'static str,
    pub(super) mutated: &'static str,
}

#[derive(Debug, Clone, Copy)]
enum Tier1Lang {
    Rust,
    TypeScript,
    Tsx,
    JavaScript,
    C,
    Cpp,
    Python,
    Go,
}

impl Tier1Lang {
    fn from_path(path: &str) -> Option<Self> {
        let ext = Path::new(path)
            .extension()
            .and_then(|s| s.to_str())?
            .to_ascii_lowercase();
        match ext.as_str() {
            "rs" => Some(Self::Rust),
            "ts" => Some(Self::TypeScript),
            "tsx" => Some(Self::Tsx),
            "js" | "jsx" => Some(Self::JavaScript),
            "c" => Some(Self::C),
            "cpp" | "cc" | "cxx" | "h" | "hpp" => Some(Self::Cpp),
            "py" => Some(Self::Python),
            "go" => Some(Self::Go),
            _ => None,
        }
    }

    fn language(self) -> Language {
        match self {
            Self::Rust => tree_sitter_rust::LANGUAGE.into(),
            Self::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Self::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            Self::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
            Self::C => tree_sitter_c::LANGUAGE.into(),
            Self::Cpp => tree_sitter_cpp::LANGUAGE.into(),
            Self::Python => tree_sitter_python::LANGUAGE.into(),
            Self::Go => tree_sitter_go::LANGUAGE.into(),
        }
    }
}

fn is_test_file_path(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    if lower.starts_with("tests/")
        || lower.starts_with("test/")
        || lower.contains("/tests/")
        || lower.contains("/test/")
        || lower.contains("/__tests__/")
    {
        return true;
    }
    let name = Path::new(&lower)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    name.contains(".test.")
        || name.contains(".spec.")
        || name.ends_with("_test.rs")
        || name.ends_with("_test.c")
        || name.ends_with("_test.cpp")
        || name.ends_with("_test.cc")
        || name.ends_with("_tests.cpp")
        || name.ends_with("_test.py")
        || name.ends_with("_test.go")
        || (name.starts_with("test_") && name.ends_with(".py"))
}

fn build_exclude_matcher(globs: &[String]) -> GlobSet {
    let mut builder = GlobSetBuilder::new();
    for raw in globs {
        let pat = raw.trim();
        if !pat.is_empty() {
            if let Ok(g) = Glob::new(pat) {
                builder.add(g);
            }
        }
    }
    builder.build().unwrap_or_else(|_| GlobSet::empty())
}

pub(super) fn collect_mutant_candidates(
    wt_path: &Path,
    diffs: &[DiffFile],
    exclude_globs: &[String],
) -> Result<Vec<MutantCandidate>> {
    let exclude_matcher = build_exclude_matcher(exclude_globs);
    let mut candidates = Vec::new();
    for diff in diffs {
        if diff.status == DiffStatus::Deleted
            || diff.is_binary
            || is_test_file_path(&diff.path)
            || exclude_matcher.is_match(&diff.path)
        {
            continue;
        }
        let Some(lang) = Tier1Lang::from_path(&diff.path) else {
            continue;
        };
        let added_lines: HashSet<usize> = diff
            .hunks
            .iter()
            .flat_map(|h| h.added_lines.iter().map(|(line, _)| *line))
            .collect();
        if added_lines.is_empty() {
            continue;
        }

        let abs = wt_path.join(&diff.path);
        let Ok(source) = fs::read_to_string(&abs) else {
            continue;
        };
        let mut parser = Parser::new();
        if parser.set_language(&lang.language()).is_err() {
            continue;
        }
        let Some(tree) = parser.parse(&source, None) else {
            continue;
        };

        collect_tree_mutants(
            tree.root_node(),
            &source,
            &diff.path,
            lang,
            &added_lines,
            &mut candidates,
        );
    }
    Ok(candidates)
}

fn collect_tree_mutants(
    root: Node<'_>,
    source: &str,
    rel_path: &str,
    lang: Tier1Lang,
    added_lines: &HashSet<usize>,
    out: &mut Vec<MutantCandidate>,
) {
    let mut cursor = root.walk();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let mut pushed = Vec::new();
        for child in node.children(&mut cursor) {
            pushed.push(child);
        }
        for child in pushed.into_iter().rev() {
            stack.push(child);
        }

        let line = node.start_position().row + 1;
        if !added_lines.contains(&line) || inside_test_context(node, source, lang) {
            continue;
        }

        let slice = &source[node.start_byte()..node.end_byte()];
        let op_replacement = match node.parent() {
            Some(parent)
                if matches!(parent.kind(), "binary_expression" | "comparison_operator") =>
            {
                let is_op = parent
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.id() == node.id())
                    || parent
                        .child_by_field_name("operators")
                        .is_some_and(|op| op.id() == node.id())
                    || (!node.is_named() && node.child_count() == 0);
                if is_op {
                    mutate_binary_operator(slice)
                } else {
                    None
                }
            }
            _ => None,
        };
        let replacement = op_replacement.or_else(|| match node.kind() {
            "boolean_literal" | "true" | "false" => mutate_boolean(slice),
            _ => None,
        });

        if let Some((original, mutated)) = replacement {
            let symbol = enclosing_symbol(node, source).map(|sym| format!("{sym}:L{line}"));
            let fallback_symbol = symbol.unwrap_or_else(|| format!("line:{line}"));
            out.push(MutantCandidate {
                file: rel_path.to_string(),
                line,
                symbol: Some(fallback_symbol),
                start_byte: node.start_byte(),
                end_byte: node.end_byte(),
                original,
                mutated,
            });
        }
    }
}

fn mutate_binary_operator(op: &str) -> Option<(&'static str, &'static str)> {
    match op {
        "==" => Some(("==", "!=")),
        "!=" => Some(("!=", "==")),
        "===" => Some(("===", "!==")),
        "!==" => Some(("!==", "===")),
        "<" => Some(("<", ">=")),
        ">=" => Some((">=", "<")),
        ">" => Some((">", "<=")),
        "<=" => Some(("<=", ">")),
        _ => None,
    }
}

fn mutate_boolean(lit: &str) -> Option<(&'static str, &'static str)> {
    match lit {
        "true" => Some(("true", "false")),
        "false" => Some(("false", "true")),
        "True" => Some(("True", "False")),
        "False" => Some(("False", "True")),
        _ => None,
    }
}

fn inside_test_context(node: Node<'_>, source: &str, lang: Tier1Lang) -> bool {
    if !matches!(lang, Tier1Lang::Rust) {
        return false;
    }
    let mut cur = node.parent();
    while let Some(ancestor) = cur {
        if ancestor.kind() == "mod_item" || ancestor.kind() == "function_item" {
            let mut prev = ancestor.prev_sibling();
            while let Some(sib) = prev {
                if sib.kind() == "attribute_item" {
                    let attr = &source[sib.start_byte()..sib.end_byte()];
                    if attr.contains("cfg(test)") || attr.contains("test") {
                        return true;
                    }
                    prev = sib.prev_sibling();
                } else {
                    break;
                }
            }
        }
        cur = ancestor.parent();
    }
    false
}

fn enclosing_symbol(node: Node<'_>, source: &str) -> Option<String> {
    let mut cur = node.parent();
    while let Some(ancestor) = cur {
        match ancestor.kind() {
            "function_item"
            | "function_definition"
            | "function_declaration"
            | "method_definition"
            | "method_declaration" => {
                if let Some(name_node) = ancestor
                    .child_by_field_name("name")
                    .or_else(|| ancestor.child_by_field_name("declarator"))
                {
                    let text = source[name_node.start_byte()..name_node.end_byte()].trim();
                    let head = text.split('(').next().unwrap_or(text).trim();
                    if !head.is_empty() {
                        return Some(head.to_string());
                    }
                }
            }
            _ => {}
        }
        cur = ancestor.parent();
    }
    None
}

pub(super) fn select_evenly_spaced(
    candidates: &[MutantCandidate],
    max_mutants: usize,
) -> Vec<&MutantCandidate> {
    if max_mutants == 0 || candidates.is_empty() {
        return Vec::new();
    }
    if candidates.len() <= max_mutants {
        return candidates.iter().collect();
    }
    if max_mutants == 1 {
        return vec![&candidates[0]];
    }
    let mut selected = Vec::with_capacity(max_mutants);
    let mut seen = HashSet::new();
    let last = candidates.len() - 1;
    for i in 0..max_mutants {
        let idx = (i * last) / (max_mutants - 1);
        if seen.insert(idx) {
            selected.push(&candidates[idx]);
        }
    }
    selected
}
