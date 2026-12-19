use std::collections::HashSet;
use std::fmt::Write as _;

use tree_sitter::{Language, Node, Parser};

use crate::adapter::{DetectedDefault, FunctionFingerprint};
use crate::model::{short_sha256_hex, Finding, FindingCategory, Severity};

use super::{
    callee_segments, node_text, split_identifier_tokens, walk_cursor, AnalysisCollector, GoFunc,
};

pub(super) fn is_go_test_file(file_path: &str) -> bool {
    let lower = file_path.replace('\\', "/").to_ascii_lowercase();
    lower.ends_with("_test.go")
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
        if node.kind() == "call_expression" {
            let full = callee_segments(node, source).join(".");
            if matches!(
                full.as_str(),
                "t.Skip" | "t.SkipNow" | "t.Skipf" | "b.Skip" | "b.SkipNow" | "b.Skipf"
            ) {
                collector.push_finding(
                    "skipped-test",
                    None,
                    node.start_position().row + 1,
                    Severity::High,
                    FindingCategory::TestIntegrity,
                    format!("Go test skipped via `{full}`"),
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
        if node.kind() == "call_expression" {
            let segs = callee_segments(node, source);
            let pkg = segs.first().map(String::as_str);
            let method = segs.last().map(String::as_str);
            let is_t_fail = matches!(
                method,
                Some("Fatal" | "Fatalf" | "Error" | "Errorf" | "Fail" | "FailNow")
            );
            let is_testify = matches!(pkg, Some("assert" | "require"));
            if is_t_fail || is_testify {
                count += 1;
            }
        }
        true
    });
    count
}

pub(super) fn check_assertion_drop(
    file_path: &str,
    old_source: &str,
    new_source: &str,
    lang: &Language,
    findings: &mut Vec<Finding>,
) {
    let old_cnt = count_assertions(old_source, lang);
    let new_cnt = count_assertions(new_source, lang);
    if new_cnt < old_cnt {
        findings.push(Finding::new(
            "assertion-count-drop",
            file_path,
            None,
            Some(1),
            Severity::High,
            FindingCategory::TestIntegrity,
            format!("Go test assertion count dropped from {old_cnt} to {new_cnt} in `{file_path}`"),
        ));
    }
}

pub(super) fn compute_fingerprint(
    file_path: &str,
    func: &GoFunc<'_>,
    source: &str,
) -> Option<FunctionFingerprint> {
    let mut statements = 0usize;
    let mut shape = String::new();
    walk_cursor(func.body, |node| {
        let kind = node.kind();
        if kind.ends_with("_statement")
            || matches!(
                kind,
                "short_var_declaration" | "return_statement" | "if_statement" | "for_statement"
            )
        {
            statements += 1;
        }
        if !matches!(
            kind,
            "identifier" | "field_identifier" | "interpreted_string_literal" | "int_literal"
        ) {
            let _ = write!(&mut shape, "{kind};");
        } else if matches!(kind, "interpreted_string_literal" | "int_literal") {
            let _ = write!(&mut shape, "LIT:{kind};");
        } else {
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
        if matches!(
            node.kind(),
            "short_var_declaration" | "assignment_statement" | "var_spec"
        ) {
            let (left, right) = if node.kind() == "var_spec" {
                (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("value"),
                )
            } else {
                (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                )
            };
            if let (Some(l), Some(r)) = (left, right) {
                let name = node_text(l, source).trim();
                let val = node_text(r, source).trim();
                let is_lit = r.named_child(0).is_some_and(|ch| {
                    matches!(
                        ch.kind(),
                        "interpreted_string_literal" | "raw_string_literal" | "int_literal"
                    )
                }) || matches!(
                    r.kind(),
                    "interpreted_string_literal" | "raw_string_literal" | "int_literal"
                );
                if is_lit {
                    if let Some(cat) = classify_default_key(name) {
                        if seen.insert((line, name.to_string())) {
                            out.push(DetectedDefault {
                                file: file_path.to_string(),
                                line,
                                symbol: None,
                                category: cat.to_string(),
                                summary: format!("Hardcoded {cat} default `{val}` for `{name}`"),
                            });
                        }
                    }
                }
            }
        }
        true
    });
}

fn classify_default_key(key: &str) -> Option<&'static str> {
    for t in split_identifier_tokens(key) {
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
