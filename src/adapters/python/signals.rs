use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use tree_sitter::{Language, Node, Parser};

use crate::adapter::{DetectedDefault, ExportSymbol, FunctionFingerprint};
use crate::model::{short_sha256_hex, Finding, FindingCategory, Severity};

use super::{
    call_args, callee_segments, node_text, split_identifier_tokens, walk_cursor, AnalysisCollector,
    PyFunc,
};

pub(super) fn is_python_test_file(file_path: &str, source: &str) -> bool {
    let lower = file_path.replace('\\', "/").to_ascii_lowercase();
    if lower
        .split('/')
        .any(|seg| matches!(seg, "test" | "tests" | "__tests__"))
    {
        return true;
    }
    let name = lower.rsplit('/').next().unwrap_or(lower.as_str());
    if name.starts_with("test_") || name.ends_with("_test.py") || name.ends_with("_test.pyi") {
        return true;
    }
    source.contains("import pytest")
        || source.contains("import unittest")
        || source.contains("@pytest.")
}

pub(super) fn collect_python_exports(
    root: Node<'_>,
    file_path: &str,
    source: &str,
) -> Vec<ExportSymbol> {
    let mut top_defs: HashMap<String, usize> = HashMap::new();
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        let def_node = match child.kind() {
            "function_definition" | "class_definition" => Some(child),
            "decorated_definition" => child.child_by_field_name("definition"),
            _ => None,
        };
        if let Some(def) = def_node {
            if matches!(def.kind(), "function_definition" | "class_definition") {
                if let Some(name_node) = def.child_by_field_name("name") {
                    let name = node_text(name_node, source).trim();
                    if !name.is_empty() {
                        top_defs
                            .entry(name.to_string())
                            .or_insert_with(|| def.start_position().row + 1);
                    }
                }
            }
        }
    }

    if let Some((all_syms, all_line)) = extract_dunder_all(root, source) {
        return all_syms
            .into_iter()
            .map(|sym| {
                let line = top_defs.get(&sym).copied().unwrap_or(all_line);
                ExportSymbol {
                    file: file_path.to_string(),
                    symbol: sym,
                    line,
                }
            })
            .collect();
    }

    let mut out: Vec<ExportSymbol> = top_defs
        .into_iter()
        .filter(|(sym, _)| !sym.starts_with('_') && sym != "main")
        .map(|(symbol, line)| ExportSymbol {
            file: file_path.to_string(),
            symbol,
            line,
        })
        .collect();
    out.sort_by(|a, b| a.line.cmp(&b.line).then_with(|| a.symbol.cmp(&b.symbol)));
    out
}

fn extract_dunder_all(root: Node<'_>, source: &str) -> Option<(Vec<String>, usize)> {
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        let assign = match child.kind() {
            "expression_statement" => child.named_child(0).filter(|n| n.kind() == "assignment"),
            "assignment" => Some(child),
            _ => None,
        };
        let Some(assign_node) = assign else {
            continue;
        };
        let Some(left) = assign_node.child_by_field_name("left") else {
            continue;
        };
        if node_text(left, source).trim() != "__all__" {
            continue;
        }
        let Some(right) = assign_node.child_by_field_name("right") else {
            continue;
        };
        if matches!(right.kind(), "list" | "tuple") {
            let mut items = Vec::new();
            let mut rc = right.walk();
            for elem in right.named_children(&mut rc) {
                if elem.kind() == "string" {
                    let s = node_text(elem, source)
                        .trim()
                        .trim_matches(|c| c == '"' || c == '\'')
                        .to_string();
                    if !s.is_empty() {
                        items.push(s);
                    }
                }
            }
            return Some((items, assign_node.start_position().row + 1));
        }
    }
    None
}

pub(super) fn analyze_test_skips(
    root: Node<'_>,
    source: &str,
    is_test: bool,
    collector: &mut AnalysisCollector<'_>,
) {
    if !is_test {
        return;
    }
    walk_cursor(root, |node| {
        if node.kind() == "decorated_definition" {
            let def_name = node
                .child_by_field_name("definition")
                .and_then(|d| d.child_by_field_name("name"))
                .map(|n| node_text(n, source).trim().to_string());
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                if ch.kind() == "decorator" {
                    let txt = node_text(ch, source);
                    if txt.contains("pytest.mark.skip")
                        || txt.contains("pytest.mark.skipif")
                        || txt.contains("pytest.mark.xfail")
                        || txt.contains("unittest.skip")
                    {
                        collector.push_finding(
                            "skipped-test",
                            def_name.as_deref(),
                            ch.start_position().row + 1,
                            Severity::High,
                            FindingCategory::TestIntegrity,
                            "Test skipped via Python decorator (`skip` / `xfail`)",
                        );
                    }
                }
            }
        } else if node.kind() == "call" {
            let segs = callee_segments(node, source);
            let full = segs.join(".");
            if matches!(full.as_str(), "pytest.skip" | "unittest.skipTest") {
                collector.push_finding(
                    "skipped-test",
                    None,
                    node.start_position().row + 1,
                    Severity::High,
                    FindingCategory::TestIntegrity,
                    format!("Test skipped at runtime via `{full}(...)`"),
                );
            }
        }
        true
    });
}

fn count_assertions(source: &str, lang: &Language) -> usize {
    let mut parser = Parser::new();
    if parser.set_language(lang).is_err() {
        return 0;
    }
    let Some(tree) = parser.parse(source, None) else {
        return 0;
    };
    let mut count = 0usize;
    walk_cursor(tree.root_node(), |node| {
        match node.kind() {
            "assert_statement" => count += 1,
            "call" => {
                let segs = callee_segments(node, source);
                if let Some(last) = segs.last().map(String::as_str) {
                    if last.starts_with("assert") || (segs.join(".") == "pytest.raises") {
                        count += 1;
                    }
                }
            }
            _ => {}
        }
        true
    });
    count
}

pub(super) fn check_assertion_drop(
    file_path: &str,
    old_source: &str,
    new_source: &str,
    lang: Language,
    findings: &mut Vec<Finding>,
) {
    let old_cnt = count_assertions(old_source, &lang);
    let new_cnt = count_assertions(new_source, &lang);
    if new_cnt < old_cnt {
        findings.push(Finding::new(
            "assertion-count-drop",
            file_path,
            None,
            Some(1),
            Severity::High,
            FindingCategory::TestIntegrity,
            format!("Test assertion count dropped from {old_cnt} to {new_cnt} in `{file_path}`"),
        ));
    }
}

pub(super) fn compute_fingerprint(
    file_path: &str,
    func: &PyFunc<'_>,
    source: &str,
) -> Option<FunctionFingerprint> {
    let mut statements = 0usize;
    let mut shape = String::new();
    walk_cursor(func.body, |node| {
        let kind = node.kind();
        if kind.ends_with("_statement") {
            statements += 1;
        }
        if !matches!(
            kind,
            "identifier" | "string" | "integer" | "float" | "comment"
        ) {
            let _ = write!(&mut shape, "{kind};");
        } else if matches!(kind, "integer" | "float" | "string") {
            let _ = write!(&mut shape, "LIT:{};", kind);
        } else if kind == "identifier" {
            let _ = write!(&mut shape, "ID:{};", node_text(node, source).len().min(1));
        }
        true
    });
    if statements < 8 {
        return None;
    }
    Some(FunctionFingerprint {
        file: file_path.to_string(),
        symbol: func.name.clone(),
        line: func.line,
        statement_count: statements,
        ast_hash: short_sha256_hex(&[shape.as_bytes()], 16),
    })
}

pub(super) fn collect_detected_defaults(
    root: Node<'_>,
    source: &str,
    added_lines: &HashSet<usize>,
    all_lines_active: bool,
    file_path: &str,
    out: &mut Vec<DetectedDefault>,
) {
    let mut seen = HashSet::new();
    walk_cursor(root, |node| {
        let line = node.start_position().row + 1;
        if !all_lines_active && !added_lines.contains(&line) {
            return true;
        }
        if node.kind() == "call" {
            let segs = callee_segments(node, source);
            let full = segs.join(".");
            let is_env_get = matches!(full.as_str(), "os.getenv" | "os.environ.get");
            if is_env_get {
                let args = call_args(node);
                if args.len() >= 2 {
                    let key = node_text(args[0], source)
                        .trim()
                        .trim_matches(|c| c == '"' || c == '\'');
                    if let Some(cat) = classify_default_key(key) {
                        if seen.insert((line, key.to_string())) {
                            out.push(DetectedDefault {
                                file: file_path.to_string(),
                                line,
                                symbol: None,
                                category: cat.to_string(),
                                summary: format!("Fallback default in `{full}` for `{key}`"),
                            });
                        }
                    }
                }
            }
        } else if node.kind() == "boolean_operator" {
            let op = node
                .child_by_field_name("operator")
                .map(|n| node_text(n, source))
                .unwrap_or("");
            if op == "or" {
                if let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) {
                    let key = node_text(left, source).trim();
                    let val = node_text(right, source).trim();
                    if matches!(
                        right.kind(),
                        "string" | "integer" | "float" | "true" | "false"
                    ) {
                        if let Some(cat) = classify_default_key(key) {
                            if seen.insert((line, val.to_string())) {
                                out.push(DetectedDefault {
                                    file: file_path.to_string(),
                                    line,
                                    symbol: None,
                                    category: cat.to_string(),
                                    summary: format!(
                                        "Inline `or` fallback default `{val}` for `{key}`"
                                    ),
                                });
                            }
                        }
                    }
                }
            }
        }
        true
    });
}

fn classify_default_key(key: &str) -> Option<&'static str> {
    let tokens = split_identifier_tokens(key);
    for t in tokens {
        match t.as_str() {
            "secret" | "token" | "password" | "auth" | "key" | "jwt" | "session" => {
                return Some("auth");
            }
            "timeout" | "retries" | "retry" | "ttl" | "limit" | "buffer" | "port" | "host"
            | "url" | "endpoint" => return Some("config"),
            _ => {}
        }
    }
    None
}
