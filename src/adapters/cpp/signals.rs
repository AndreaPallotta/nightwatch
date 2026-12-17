use std::collections::HashSet;

use sha2::{Digest, Sha256};
use tree_sitter::{Language, Node, Parser};

use crate::adapter::{DetectedDefault, FunctionFingerprint};
use crate::model::{Finding, FindingCategory, Severity};

use super::{
    call_args, callee_segments, extract_declarator_ident, node_text, split_identifier_tokens,
    unwrap_function_declarator, walk_cursor, AnalysisCollector, CppFunc,
};

pub(super) fn is_cpp_test_file(path: &str, source: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let path_match = path
        .split('/')
        .any(|s| matches!(s.to_ascii_lowercase().as_str(), "tests" | "test"))
        || lower.contains("_test.")
        || lower.contains(".test.")
        || lower.starts_with("test_");
    path_match
        || source.contains("TEST(")
        || source.contains("TEST_F(")
        || source.contains("TEST_P(")
        || source.contains("TYPED_TEST(")
        || source.contains("TEST_CASE(")
        || source.contains("SCENARIO(")
}

pub(super) fn analyze_test_skips(
    root: Node<'_>,
    source: &str,
    is_test: bool,
    collector: &mut AnalysisCollector<'_>,
) {
    walk_cursor(root, |n| {
        if n.kind() == "function_definition" {
            if let Some(decl) = n.child_by_field_name("declarator") {
                if let Some(fdecl) = unwrap_function_declarator(decl) {
                    if let Some(macro_name) = fdecl
                        .child_by_field_name("declarator")
                        .and_then(|d| extract_declarator_ident(d, source))
                    {
                        if matches!(
                            macro_name.as_str(),
                            "TEST" | "TEST_F" | "TEST_P" | "TYPED_TEST" | "TYPED_TEST_P"
                        ) {
                            if let Some(params) = fdecl.child_by_field_name("parameters") {
                                let mut cursor = params.walk();
                                let items: Vec<_> = params.named_children(&mut cursor).collect();
                                if let Some(case_node) = items.get(1) {
                                    let case_txt = node_text(*case_node, source).trim();
                                    if case_txt.starts_with("DISABLED_") {
                                        collector.push_finding(
                                            "skipped-test",
                                            Some(case_txt),
                                            n.start_position().row + 1,
                                            Severity::High,
                                            FindingCategory::TestIntegrity,
                                            "Skipped GoogleTest case (`DISABLED_`)",
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
            return true;
        }
        if n.kind() != "call_expression" {
            return true;
        }
        let segs = callee_segments(n, source);
        let Some(last) = segs.last().map(String::as_str) else {
            return true;
        };
        let line = n.start_position().row + 1;
        let args = call_args(n);

        if matches!(
            last,
            "TEST" | "TEST_F" | "TEST_P" | "TYPED_TEST" | "TYPED_TEST_P"
        ) {
            if args
                .get(1)
                .is_some_and(|a| node_text(*a, source).trim().starts_with("DISABLED_"))
            {
                collector.push_finding(
                    "skipped-test",
                    Some(node_text(args[1], source).trim()),
                    line,
                    Severity::High,
                    FindingCategory::TestIntegrity,
                    "Skipped GoogleTest case (`DISABLED_`)",
                );
            }
        } else if last == "GTEST_SKIP" {
            collector.push_finding(
                "skipped-test",
                None,
                line,
                Severity::High,
                FindingCategory::TestIntegrity,
                "Skipped test via `GTEST_SKIP()`",
            );
        } else if is_test && last == "SKIP" {
            collector.push_finding(
                "skipped-test",
                None,
                line,
                Severity::High,
                FindingCategory::TestIntegrity,
                "Skipped Catch2 test via `SKIP(...)`",
            );
        } else if matches!(last, "TEST_CASE" | "SCENARIO") {
            if let Some(tags) = args.get(1).map(|a| node_text(*a, source)) {
                if tags.contains("[.]") || tags.contains("[.hide]") {
                    collector.push_finding(
                        "skipped-test",
                        args.first()
                            .map(|a| node_text(*a, source).trim_matches('"')),
                        line,
                        Severity::High,
                        FindingCategory::TestIntegrity,
                        "Hidden Catch2 test via `[.]`/`[.hide]` tag",
                    );
                }
            }
        }
        true
    });
}

fn count_cpp_assertions(source: &str, lang: Language) -> usize {
    let mut parser = Parser::new();
    if parser.set_language(&lang).is_err() {
        return 0;
    }
    let Some(tree) = parser.parse(source, None) else {
        return 0;
    };
    let mut count = 0usize;
    walk_cursor(tree.root_node(), |n| {
        if n.kind() == "call_expression" {
            if let Some(last) = callee_segments(n, source).last() {
                if last.starts_with("EXPECT_")
                    || last.starts_with("ASSERT_")
                    || last.starts_with("REQUIRE")
                    || last.starts_with("CHECK")
                    || last == "assert"
                    || last == "static_assert"
                {
                    count += 1;
                }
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
    lang: Language,
    findings: &mut Vec<Finding>,
) {
    let old_count = count_cpp_assertions(old_source, lang.clone());
    let new_count = count_cpp_assertions(new_source, lang);
    if new_count < old_count {
        findings.push(Finding::new(
            "assertion-count-drop",
            file_path,
            None,
            None,
            Severity::High,
            FindingCategory::TestIntegrity,
            format!("Test assertions dropped from {old_count} to {new_count} in `{file_path}`"),
        ));
    }
}

fn is_config_default_ident(ident: &str) -> bool {
    split_identifier_tokens(ident).iter().any(|t| {
        matches!(
            t.as_str(),
            "timeout"
                | "interval"
                | "retry"
                | "retries"
                | "delay"
                | "backoff"
                | "port"
                | "host"
                | "url"
                | "endpoint"
                | "path"
                | "dir"
                | "buffer"
                | "buf"
                | "limit"
                | "max"
                | "min"
                | "threshold"
                | "poll"
                | "rate"
                | "ttl"
                | "expires"
                | "expiry"
                | "size"
                | "cap"
                | "capacity"
                | "mode"
                | "default"
                | "fallback"
        )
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
    walk_cursor(root, |n| {
        let line = n.start_position().row + 1;
        if !(all_lines_active || added_lines.contains(&line)) {
            return true;
        }
        if n.kind() == "string_literal" {
            let unquoted = node_text(n, source).trim().trim_matches('"');
            if (unquoted.starts_with("/sys/")
                || unquoted.starts_with("/dev/")
                || unquoted.starts_with("/etc/")
                || unquoted.starts_with("/proc/"))
                && seen.insert((line, unquoted.to_string()))
            {
                out.push(DetectedDefault {
                    file: file_path.to_string(),
                    line,
                    symbol: None,
                    category: "config".to_string(),
                    summary: format!("Hardcoded system path `{unquoted}`"),
                });
            }
        } else if n.kind() == "init_declarator" {
            if let (Some(decl), Some(val)) = (
                n.child_by_field_name("declarator"),
                n.child_by_field_name("value"),
            ) {
                if matches!(
                    val.kind(),
                    "number_literal" | "string_literal" | "true" | "false"
                ) {
                    if let Some(ident) = extract_declarator_ident(decl, source) {
                        if is_config_default_ident(&ident) && seen.insert((line, ident.clone())) {
                            out.push(DetectedDefault {
                                file: file_path.to_string(),
                                line,
                                symbol: Some(ident.clone()),
                                category: "config".to_string(),
                                summary: format!(
                                    "Hardcoded config default `{ident} = {}`",
                                    node_text(val, source).trim()
                                ),
                            });
                        }
                    }
                }
            }
        } else if n.kind() == "optional_parameter_declaration" {
            if let (Some(decl), Some(val)) = (
                n.child_by_field_name("declarator"),
                n.child_by_field_name("default_value"),
            ) {
                if let Some(ident) = extract_declarator_ident(decl, source) {
                    if is_config_default_ident(&ident) && seen.insert((line, ident.clone())) {
                        out.push(DetectedDefault {
                            file: file_path.to_string(),
                            line,
                            symbol: Some(ident.clone()),
                            category: "config".to_string(),
                            summary: format!(
                                "Function default parameter `{ident} = {}`",
                                node_text(val, source).trim()
                            ),
                        });
                    }
                }
            }
        }
        true
    });
}

pub(super) fn compute_fingerprint(
    file_path: &str,
    func: &CppFunc<'_>,
    source: &str,
) -> Option<FunctionFingerprint> {
    let mut stmt_count = 0usize;
    let mut cursor = func.body.walk();
    for child in func.body.named_children(&mut cursor) {
        if child.kind() != "comment" {
            stmt_count += 1;
        }
    }
    if stmt_count < 8 {
        return None;
    }
    let mut canonical = String::new();
    walk_cursor(func.body, |n| {
        if n.kind() == "comment" {
            return false;
        }
        canonical.push_str(n.kind());
        canonical.push(';');
        if n.child_count() == 0
            && !matches!(
                n.kind(),
                "identifier" | "field_identifier" | "number_literal" | "string_literal"
            )
        {
            canonical.push_str(node_text(n, source));
            canonical.push(';');
        }
        true
    });
    let hash = format!("{:x}", Sha256::digest(canonical.as_bytes()));
    Some(FunctionFingerprint {
        file: file_path.to_string(),
        symbol: func.name.clone(),
        line: func.line,
        statement_count: stmt_count,
        ast_hash: hash[..16].to_string(),
    })
}
