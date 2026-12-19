use std::collections::HashSet;
use std::path::Path;

use crate::adapter::{FileAnalysisContext, FileSignals, LanguageAdapter};
use crate::model::{FindingCategory, Severity};

use super::{has_html_sanitizer, node_text, parse_ts_or_js, push_scoped_finding, walk_cursor};

/// Stacked framework pack for Angular TypeScript modules and component HTML templates.
pub struct AngularAdapter;

impl LanguageAdapter for AngularAdapter {
    fn name(&self) -> &'static str {
        "angular"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &[".ts", ".html"]
    }

    fn applies_to(&self, path: &Path, source: &str) -> bool {
        let lower_path = path.to_string_lossy().to_ascii_lowercase();
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        match ext.as_deref() {
            Some("html") => {
                lower_path.ends_with(".component.html")
                    || source.contains("[innerHTML]")
                    || source.contains("*ngIf")
                    || source.contains("*ngFor")
                    || source.contains("@if ")
                    || source.contains("(click)=")
            }
            Some("ts") => {
                source.contains("@angular/")
                    || source.contains("@Component(")
                    || source.contains("@Injectable(")
                    || source.contains("DomSanitizer")
                    || source.contains("CanActivate")
                    || (source.contains("catchError(")
                        && (source.contains("of(true)") || source.contains("canActivate")))
            }
            _ => false,
        }
    }

    fn analyze_file(&self, ctx: &FileAnalysisContext<'_>) -> FileSignals {
        if ctx.new_source.contains('\0') {
            return FileSignals::default();
        }
        let added_lines: HashSet<usize> = ctx.added_lines.iter().copied().collect();
        let all_lines_active = ctx.added_lines.is_empty();
        let mut signals = FileSignals::default();
        let mut seen = HashSet::new();

        // Template [innerHTML] check (works for both .component.html and inline template strings in .ts).
        for (idx, line_str) in ctx.new_source.lines().enumerate() {
            let line = idx + 1;
            let lower = line_str.to_ascii_lowercase();
            if lower.contains("[innerhtml]") && !has_html_sanitizer(line_str) {
                push_scoped_finding(
                    &mut signals.findings,
                    &mut seen,
                    &added_lines,
                    all_lines_active,
                    ctx.file_path,
                    "angular-inner-html-xss",
                    Some("[innerHTML]"),
                    line,
                    Severity::High,
                    FindingCategory::Security,
                    "Unsanitized Angular `[innerHTML]` property binding",
                );
            }
        }

        let is_ts = Path::new(ctx.file_path)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("ts"));
        if !is_ts {
            return signals;
        }

        let Some(tree) = parse_ts_or_js(ctx.file_path, ctx.new_source) else {
            return signals;
        };

        let is_guard_file = {
            let lower_p = ctx.file_path.to_ascii_lowercase();
            lower_p.contains("guard")
                || lower_p.contains("auth")
                || ctx.new_source.contains("CanActivate")
                || ctx.new_source.contains("canActivate")
                || ctx.new_source.contains("canMatch")
        };

        walk_cursor(tree.root_node(), |node| {
            let line = node.start_position().row + 1;
            if node.kind() == "call_expression" {
                let callee = node
                    .child_by_field_name("function")
                    .map(|n| node_text(n, ctx.new_source).trim())
                    .unwrap_or("");
                let method = callee.rsplit('.').next().unwrap_or(callee);

                if matches!(
                    method,
                    "bypassSecurityTrustHtml"
                        | "bypassSecurityTrustScript"
                        | "bypassSecurityTrustStyle"
                        | "bypassSecurityTrustUrl"
                        | "bypassSecurityTrustResourceUrl"
                ) {
                    push_scoped_finding(
                        &mut signals.findings,
                        &mut seen,
                        &added_lines,
                        all_lines_active,
                        ctx.file_path,
                        "angular-bypass-security-trust",
                        Some(method),
                        line,
                        Severity::Critical,
                        FindingCategory::Security,
                        format!("Angular `{method}(...)` bypasses built-in DOM sanitization"),
                    );
                }

                if is_guard_file && method == "catchError" {
                    let arg_txt = node
                        .child_by_field_name("arguments")
                        .map(|n| node_text(n, ctx.new_source))
                        .unwrap_or("");
                    if arg_txt.contains("of(true)") || arg_txt.contains("return true") {
                        push_scoped_finding(
                            &mut signals.findings,
                            &mut seen,
                            &added_lines,
                            all_lines_active,
                            ctx.file_path,
                            "angular-fail-open-guard",
                            Some("catchError"),
                            line,
                            Severity::High,
                            FindingCategory::Security,
                            "Angular route/auth guard fails open by returning `of(true)` inside `catchError`",
                        );
                    }
                }

                if method == "subscribe" {
                    if let Some(arg_list) = node.child_by_field_name("arguments") {
                        let mut nested_line = None;
                        walk_cursor(arg_list, |inner| {
                            if inner.kind() == "call_expression" {
                                let inner_callee = inner
                                    .child_by_field_name("function")
                                    .map(|n| node_text(n, ctx.new_source).trim())
                                    .unwrap_or("");
                                if inner_callee.rsplit('.').next() == Some("subscribe") {
                                    nested_line = Some(inner.start_position().row + 1);
                                    return false;
                                }
                            }
                            true
                        });
                        if let Some(inner_ln) = nested_line {
                            push_scoped_finding(
                                &mut signals.findings,
                                &mut seen,
                                &added_lines,
                                all_lines_active,
                                ctx.file_path,
                                "angular-subscribe-in-subscribe",
                                Some("subscribe"),
                                inner_ln,
                                Severity::Medium,
                                FindingCategory::StructuralSlop,
                                "Nested `.subscribe()` inside another `.subscribe()` callback (prefer `switchMap`/`mergeMap`)",
                            );
                        }
                    }
                }
            }
            true
        });

        signals
    }
}
