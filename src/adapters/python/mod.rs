mod security;
mod signals;

use std::collections::HashSet;

use tree_sitter::{Language, Node, Parser};

use crate::adapter::{FileAnalysisContext, FileSignals, LanguageAdapter};
use crate::model::{Finding, FindingCategory, Severity};

use security::{analyze_function_fail_open, analyze_function_security};
use signals::{
    analyze_test_skips, check_assertion_drop, collect_detected_defaults, collect_python_exports,
    compute_fingerprint, is_python_test_file,
};

/// Tier-1 Tree-sitter analyzer for Python source and stub files (`.py`, `.pyi`).
pub struct PythonAdapter;

impl LanguageAdapter for PythonAdapter {
    fn name(&self) -> &'static str {
        "python"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &[".py", ".pyi"]
    }

    fn analyze_file(&self, ctx: &FileAnalysisContext<'_>) -> FileSignals {
        if ctx.new_source.contains('\0') {
            return FileSignals::default();
        }
        let lang: Language = tree_sitter_python::LANGUAGE.into();
        let mut parser = Parser::new();
        if parser.set_language(&lang).is_err() {
            return FileSignals::default();
        }
        let Some(tree) = parser.parse(ctx.new_source, None) else {
            return FileSignals::default();
        };

        let root = tree.root_node();
        let added_set: HashSet<usize> = ctx.added_lines.iter().copied().collect();
        let all_lines_active = ctx.added_lines.is_empty();
        let is_test = is_python_test_file(ctx.file_path, ctx.new_source);

        let mut collector = AnalysisCollector::new(ctx.file_path, &added_set, all_lines_active);
        let fns = collect_functions(root, ctx.new_source);

        for func in &fns {
            analyze_function_security(func, ctx.new_source, &mut collector);
            analyze_function_fail_open(func, ctx.new_source, &mut collector);
            if let Some(fp) = compute_fingerprint(ctx.file_path, func, ctx.new_source) {
                collector.signals.fingerprints.push(fp);
            }
        }

        // Catch module-level security sinks as well (outside functions).
        analyze_module_level_calls(root, ctx.new_source, &mut collector);

        if !is_test {
            collector.signals.exports = collect_python_exports(root, ctx.file_path, ctx.new_source);
            collect_detected_defaults(
                root,
                ctx.new_source,
                &added_set,
                all_lines_active,
                ctx.file_path,
                &mut collector.signals.detected_defaults,
            );
        }

        analyze_test_skips(root, ctx.new_source, is_test, &mut collector);
        if is_test {
            if let Some(old_src) = ctx.old_source {
                if !old_src.contains('\0') {
                    check_assertion_drop(
                        ctx.file_path,
                        old_src,
                        ctx.new_source,
                        lang,
                        &mut collector.signals.findings,
                    );
                }
            }
        }

        collector.signals.fingerprints.sort_by(|a, b| {
            a.line
                .cmp(&b.line)
                .then_with(|| a.symbol.cmp(&b.symbol))
                .then_with(|| a.ast_hash.cmp(&b.ast_hash))
        });
        collector
            .signals
            .exports
            .sort_by(|a, b| a.line.cmp(&b.line).then_with(|| a.symbol.cmp(&b.symbol)));
        collector
            .signals
            .detected_defaults
            .sort_by(|a, b| a.line.cmp(&b.line).then_with(|| a.summary.cmp(&b.summary)));

        collector.signals
    }
}

pub(super) struct AnalysisCollector<'a> {
    file_path: &'a str,
    added_lines: &'a HashSet<usize>,
    all_lines_active: bool,
    seen: HashSet<(String, Option<String>, usize)>,
    signals: FileSignals,
}

impl<'a> AnalysisCollector<'a> {
    fn new(file_path: &'a str, added_lines: &'a HashSet<usize>, all_lines_active: bool) -> Self {
        Self {
            file_path,
            added_lines,
            all_lines_active,
            seen: HashSet::new(),
            signals: FileSignals::default(),
        }
    }

    pub(super) fn line_active(&self, line: usize) -> bool {
        self.all_lines_active || self.added_lines.contains(&line)
    }

    pub(super) fn push_finding(
        &mut self,
        rule_id: &str,
        symbol: Option<&str>,
        line: usize,
        severity: Severity,
        category: FindingCategory,
        message: impl Into<String>,
    ) {
        if !self.line_active(line) {
            return;
        }
        let sym_owned = symbol.map(str::to_string);
        if !self
            .seen
            .insert((rule_id.to_string(), sym_owned.clone(), line))
        {
            return;
        }
        self.signals.findings.push(Finding::new(
            rule_id,
            self.file_path,
            sym_owned.as_deref(),
            Some(line),
            severity,
            category,
            message,
        ));
    }
}

pub(super) struct PyFunc<'a> {
    pub(super) name: String,
    pub(super) line: usize,
    pub(super) params: Vec<String>,
    pub(super) body: Node<'a>,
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

fn collect_functions<'a>(root: Node<'a>, source: &'a str) -> Vec<PyFunc<'a>> {
    let mut out = Vec::new();
    walk_cursor(root, |node| {
        if node.kind() == "function_definition" {
            if let (Some(name_node), Some(body)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("body"),
            ) {
                let name = node_text(name_node, source).trim().to_string();
                if !name.is_empty() {
                    out.push(PyFunc {
                        name,
                        line: node.start_position().row + 1,
                        params: extract_func_params(node, source),
                        body,
                    });
                }
            }
        }
        true
    });
    out
}

fn extract_func_params(func_node: Node<'_>, source: &str) -> Vec<String> {
    let mut params = Vec::new();
    let Some(param_list) = func_node.child_by_field_name("parameters") else {
        return params;
    };
    let mut cursor = param_list.walk();
    for child in param_list.named_children(&mut cursor) {
        let name = match child.kind() {
            "identifier" => Some(node_text(child, source)),
            "typed_parameter" => child
                .named_child(0)
                .filter(|n| n.kind() == "identifier")
                .map(|n| node_text(n, source)),
            "default_parameter" | "typed_default_parameter" => child
                .child_by_field_name("name")
                .map(|n| node_text(n, source)),
            _ => None,
        };
        if let Some(ident) = name
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "self" && *s != "cls")
        {
            params.push(ident.to_string());
        }
    }
    params
}

fn analyze_module_level_calls(root: Node<'_>, source: &str, collector: &mut AnalysisCollector<'_>) {
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        if matches!(
            child.kind(),
            "function_definition" | "class_definition" | "decorated_definition"
        ) {
            continue;
        }
        let fake_func = PyFunc {
            name: "<module>".to_string(),
            line: child.start_position().row + 1,
            params: Vec::new(),
            body: child,
        };
        analyze_function_security(&fake_func, source, collector);
    }
}

pub(super) fn callee_segments(call: Node<'_>, source: &str) -> Vec<String> {
    let Some(func_node) = call.child_by_field_name("function") else {
        return Vec::new();
    };
    expr_segments(func_node, source)
}

fn expr_segments(node: Node<'_>, source: &str) -> Vec<String> {
    match node.kind() {
        "identifier" => vec![node_text(node, source).to_string()],
        "attribute" => {
            let mut segs = node
                .child_by_field_name("object")
                .map_or_else(Vec::new, |o| expr_segments(o, source));
            if let Some(attr) = node.child_by_field_name("attribute") {
                segs.push(node_text(attr, source).to_string());
            }
            segs
        }
        _ => {
            let raw = node_text(node, source).trim();
            if raw.is_empty() {
                Vec::new()
            } else {
                vec![raw.to_string()]
            }
        }
    }
}

pub(super) fn call_args<'a>(call: Node<'a>) -> Vec<Node<'a>> {
    let Some(arg_list) = call.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut cursor = arg_list.walk();
    arg_list.named_children(&mut cursor).collect()
}

pub(super) fn split_identifier_tokens(ident: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = ident.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if !ch.is_ascii_alphanumeric() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            continue;
        }
        if ch.is_ascii_uppercase() && !current.is_empty() {
            let prev = chars[idx - 1];
            let next_is_lower = chars.get(idx + 1).is_some_and(|c| c.is_ascii_lowercase());
            if prev.is_ascii_lowercase() || (prev.is_ascii_uppercase() && next_is_lower) {
                tokens.push(std::mem::take(&mut current));
            }
        }
        current.push(ch.to_ascii_lowercase());
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}
