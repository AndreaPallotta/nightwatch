use std::collections::HashSet;
use std::path::Path;

use crate::adapter::{FileAnalysisContext, FileSignals, LanguageAdapter};
use crate::model::{FindingCategory, Severity};

use super::{
    check_public_secret_env, has_html_sanitizer, node_text, parse_ts_or_js, push_scoped_finding,
    walk_cursor,
};

/// Stacked framework pack for React and Next.js applications.
pub struct ReactAdapter;

impl LanguageAdapter for ReactAdapter {
    fn name(&self) -> &'static str {
        "react"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &[".tsx", ".jsx", ".ts", ".js"]
    }

    fn applies_to(&self, path: &Path, source: &str) -> bool {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        if matches!(ext.as_deref(), Some("tsx" | "jsx")) {
            return true;
        }
        source.contains("from 'react'")
            || source.contains("from \"react\"")
            || source.contains("from 'react/")
            || source.contains("from \"react/")
            || source.contains("from 'next/")
            || source.contains("from \"next/")
            || source.contains("require('react')")
            || source.contains("require(\"react\")")
            || source.contains("dangerouslySetInnerHTML")
            || source.contains("NEXT_PUBLIC_")
            || source.contains("REACT_APP_")
    }

    fn analyze_file(&self, ctx: &FileAnalysisContext<'_>) -> FileSignals {
        if ctx.new_source.contains('\0') {
            return FileSignals::default();
        }
        let added_lines: HashSet<usize> = ctx.added_lines.iter().copied().collect();
        let all_lines_active = ctx.added_lines.is_empty();
        let mut signals = FileSignals::default();
        let mut seen = HashSet::new();

        check_public_secret_env(
            ctx.file_path,
            ctx.new_source,
            &added_lines,
            all_lines_active,
            &mut seen,
            &mut signals.findings,
        );

        let Some(tree) = parse_ts_or_js(ctx.file_path, ctx.new_source) else {
            return signals;
        };
        let is_test = is_frontend_test_path(ctx.file_path);

        walk_cursor(tree.root_node(), |node| {
            let line = node.start_position().row + 1;
            match node.kind() {
                "jsx_attribute" => {
                    let mut cursor = node.walk();
                    let children: Vec<_> = node.named_children(&mut cursor).collect();
                    let Some(attr_name) = children
                        .first()
                        .map(|n| node_text(*n, ctx.new_source).trim())
                    else {
                        return true;
                    };
                    let val_text = children
                        .get(1)
                        .map(|n| node_text(*n, ctx.new_source))
                        .unwrap_or("");
                    if attr_name == "dangerouslySetInnerHTML" && !has_html_sanitizer(val_text) {
                        push_scoped_finding(
                            &mut signals.findings,
                            &mut seen,
                            &added_lines,
                            all_lines_active,
                            ctx.file_path,
                            "react-dangerously-set-inner-html",
                            Some("dangerouslySetInnerHTML"),
                            line,
                            Severity::Critical,
                            FindingCategory::Security,
                            "Unsanitized `dangerouslySetInnerHTML` prop (wrap with `DOMPurify.sanitize(...)`)",
                        );
                    } else if attr_name == "href"
                        && val_text.to_ascii_lowercase().contains("javascript:")
                    {
                        push_scoped_finding(
                            &mut signals.findings,
                            &mut seen,
                            &added_lines,
                            all_lines_active,
                            ctx.file_path,
                            "react-unsafe-href",
                            Some("href"),
                            line,
                            Severity::High,
                            FindingCategory::Security,
                            "Dangerous `javascript:` URL used in JSX `href` attribute",
                        );
                    }
                }
                "pair" => {
                    if let (Some(k), Some(v)) = (
                        node.child_by_field_name("key"),
                        node.child_by_field_name("value"),
                    ) {
                        let key_name = node_text(k, ctx.new_source)
                            .trim()
                            .trim_matches(|c| c == '"' || c == '\'');
                        let val_text = node_text(v, ctx.new_source);
                        if key_name == "dangerouslySetInnerHTML" && !has_html_sanitizer(val_text) {
                            push_scoped_finding(
                                &mut signals.findings,
                                &mut seen,
                                &added_lines,
                                all_lines_active,
                                ctx.file_path,
                                "react-dangerously-set-inner-html",
                                Some("dangerouslySetInnerHTML"),
                                line,
                                Severity::Critical,
                                FindingCategory::Security,
                                "Unsanitized `dangerouslySetInnerHTML` passed to React element",
                            );
                        }
                    }
                }
                "call_expression" if !is_test => {
                    let callee = node
                        .child_by_field_name("function")
                        .map(|n| node_text(n, ctx.new_source).trim())
                        .unwrap_or("");
                    if callee == "useEffect" || callee == "React.useEffect" {
                        if let Some(arg_list) = node.child_by_field_name("arguments") {
                            let mut cursor = arg_list.walk();
                            let args: Vec<_> = arg_list.named_children(&mut cursor).collect();
                            if args.len() == 1 {
                                let body_txt = node_text(args[0], ctx.new_source);
                                if body_txt.contains("fetch(")
                                    || body_txt.contains("axios")
                                    || has_state_setter_call(body_txt)
                                {
                                    push_scoped_finding(
                                        &mut signals.findings,
                                        &mut seen,
                                        &added_lines,
                                        all_lines_active,
                                        ctx.file_path,
                                        "react-unbounded-effect-fetch",
                                        Some("useEffect"),
                                        line,
                                        Severity::Medium,
                                        FindingCategory::StructuralSlop,
                                        "`useEffect` performs network/state work without a dependency array (runs on every render)",
                                    );
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            true
        });

        signals
    }
}

fn has_state_setter_call(body: &str) -> bool {
    let mut rest = body;
    while let Some(idx) = rest.find("set") {
        let after = &rest[idx + 3..];
        if after.chars().next().is_some_and(|c| c.is_ascii_uppercase()) && after.contains('(') {
            return true;
        }
        rest = after;
    }
    false
}

fn is_frontend_test_path(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    lower.contains("/tests/")
        || lower.contains("/test/")
        || lower.contains("__tests__")
        || lower.contains(".test.")
        || lower.contains(".spec.")
}
