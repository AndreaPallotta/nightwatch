pub mod angular;
pub mod react;
pub mod vue;

use std::collections::HashSet;
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;
use tree_sitter::{Node, Parser, Tree};

use crate::model::{Finding, FindingCategory, Severity};

pub use angular::AngularAdapter;
pub use react::ReactAdapter;
pub use vue::{extract_vue_scripts, extract_vue_templates, VueAdapter, VueScriptBlock};

fn public_env_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b((?:NEXT_PUBLIC_|VITE_|REACT_APP_|NUXT_PUBLIC_)[A-Z0-9_]+)\b")
            .expect("valid public env regex")
    })
}

fn is_sensitive_env_name(var_name: &str) -> bool {
    let upper = var_name.to_ascii_uppercase();
    [
        "SECRET",
        "PRIVATE",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "API_KEY",
        "APIKEY",
        "SERVICE_ROLE",
        "ACCESS_KEY",
        "SIGNING_KEY",
        "AUTH_KEY",
        "ENCRYPTION_KEY",
    ]
    .iter()
    .any(|kw| upper.contains(kw))
}

pub(super) fn check_public_secret_env(
    file_path: &str,
    source: &str,
    added_lines: &HashSet<usize>,
    all_lines_active: bool,
    seen: &mut HashSet<(String, Option<String>, usize)>,
    out: &mut Vec<Finding>,
) {
    let re = public_env_regex();
    for (idx, line_str) in source.lines().enumerate() {
        let line = idx + 1;
        if !all_lines_active && !added_lines.contains(&line) {
            continue;
        }
        for cap in re.captures_iter(line_str) {
            if let Some(m) = cap.get(1) {
                let var = m.as_str();
                if is_sensitive_env_name(var) {
                    push_scoped_finding(
                        out,
                        seen,
                        added_lines,
                        all_lines_active,
                        file_path,
                        "frontend-public-secret-env",
                        Some(var),
                        line,
                        Severity::Critical,
                        FindingCategory::Security,
                        format!(
                            "Public frontend env variable `{var}` exposes sensitive credential material to client bundles"
                        ),
                    );
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn push_scoped_finding(
    out: &mut Vec<Finding>,
    seen: &mut HashSet<(String, Option<String>, usize)>,
    added_lines: &HashSet<usize>,
    all_lines_active: bool,
    file_path: &str,
    rule_id: &str,
    symbol: Option<&str>,
    line: usize,
    severity: Severity,
    category: FindingCategory,
    message: impl Into<String>,
) {
    if !all_lines_active && !added_lines.contains(&line) {
        return;
    }
    let sym_owned = symbol.map(str::to_string);
    if !seen.insert((rule_id.to_string(), sym_owned.clone(), line)) {
        return;
    }
    out.push(Finding::new(
        rule_id,
        file_path,
        sym_owned.as_deref(),
        Some(line),
        severity,
        category,
        message,
    ));
}

pub(super) fn parse_ts_or_js(file_path: &str, source: &str) -> Option<Tree> {
    let ext = Path::new(file_path)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let lang = match ext.as_deref() {
        Some("tsx") => tree_sitter_typescript::LANGUAGE_TSX.into(),
        Some("js" | "jsx" | "mjs" | "cjs") => tree_sitter_javascript::LANGUAGE.into(),
        _ => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
    };
    let mut parser = Parser::new();
    parser.set_language(&lang).ok()?;
    parser.parse(source, None)
}

pub(super) fn node_text<'a>(node: Node<'a>, source: &'a str) -> &'a str {
    node.utf8_text(source.as_bytes()).unwrap_or("")
}

pub(super) fn walk_cursor<'a>(root: Node<'a>, mut visit: impl FnMut(Node<'a>) -> bool) {
    let mut cursor = root.walk();
    let mut reached_root = false;
    while !reached_root {
        let node = cursor.node();
        let descend = visit(node);
        if descend && cursor.goto_first_child() {
            continue;
        }
        if cursor.goto_next_sibling() {
            continue;
        }
        loop {
            if !cursor.goto_parent() {
                reached_root = true;
                break;
            }
            if cursor.goto_next_sibling() {
                break;
            }
        }
    }
}

pub(super) fn has_html_sanitizer(expr: &str) -> bool {
    let lower = expr.to_ascii_lowercase();
    lower.contains("dompurify.sanitize")
        || lower.contains("sanitizehtml")
        || lower.contains("sanitize(")
}
