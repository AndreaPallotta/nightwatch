mod security;
mod signals;

use std::collections::HashSet;

use tree_sitter::{Language, Node, Parser};

use crate::adapter::{ExportSymbol, FileAnalysisContext, FileSignals, LanguageAdapter};
use crate::model::{Finding, FindingCategory, Severity};

use security::{analyze_function_fail_open, analyze_function_security};
use signals::{
    analyze_test_skips, check_assertion_drop, collect_detected_defaults, compute_fingerprint,
    is_go_test_file,
};

/// Tier-1 Tree-sitter analyzer for Go source and test files (`.go`).
pub struct GoAdapter;

impl LanguageAdapter for GoAdapter {
    fn name(&self) -> &'static str {
        "go"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &[".go"]
    }

    fn analyze_file(&self, ctx: &FileAnalysisContext<'_>) -> FileSignals {
        if ctx.new_source.contains('\0') {
            return FileSignals::default();
        }
        let lang: Language = tree_sitter_go::LANGUAGE.into();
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
        let is_test = is_go_test_file(ctx.file_path);

        let mut collector = AnalysisCollector::new(ctx.file_path, &added_set, all_lines_active);
        let fns = collect_functions(root, ctx.new_source);

        for func in &fns {
            analyze_function_security(func, ctx.new_source, &mut collector);
            analyze_function_fail_open(func, ctx.new_source, &mut collector);
            if let Some(fp) = compute_fingerprint(ctx.file_path, func, ctx.new_source) {
                collector.signals.fingerprints.push(fp);
            }
            if !is_test && func.is_exported {
                collector.signals.exports.push(ExportSymbol {
                    file: ctx.file_path.to_string(),
                    symbol: func.name.clone(),
                    line: func.line,
                });
            }
        }

        if !is_test {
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
                        &lang,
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

pub(super) struct GoFunc<'a> {
    pub(super) name: String,
    pub(super) line: usize,
    pub(super) params: Vec<String>,
    pub(super) body: Node<'a>,
    pub(super) is_exported: bool,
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

fn collect_functions<'a>(root: Node<'a>, source: &'a str) -> Vec<GoFunc<'a>> {
    let mut out = Vec::new();
    let mut cursor = root.walk();
    for node in root.named_children(&mut cursor) {
        if matches!(node.kind(), "function_declaration" | "method_declaration") {
            if let (Some(name_node), Some(body)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("body"),
            ) {
                let name = node_text(name_node, source).trim().to_string();
                if !name.is_empty() {
                    let is_exported = name.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                        && name != "main"
                        && name != "init";
                    out.push(GoFunc {
                        name,
                        line: node.start_position().row + 1,
                        params: extract_func_params(node, source),
                        body,
                        is_exported,
                    });
                }
            }
        }
    }
    out
}

fn extract_func_params(func_node: Node<'_>, source: &str) -> Vec<String> {
    let mut params = Vec::new();
    let Some(param_list) = func_node.child_by_field_name("parameters") else {
        return params;
    };
    let mut cursor = param_list.walk();
    for child in param_list.named_children(&mut cursor) {
        if child.kind() == "parameter_declaration" {
            let mut pc = child.walk();
            for item in child.named_children(&mut pc) {
                if item.kind() == "identifier" {
                    let ident = node_text(item, source).trim();
                    if !ident.is_empty() && ident != "_" {
                        params.push(ident.to_string());
                    }
                }
            }
        }
    }
    params
}

pub(super) fn callee_segments(call: Node<'_>, source: &str) -> Vec<String> {
    let Some(func_node) = call.child_by_field_name("function") else {
        return Vec::new();
    };
    expr_segments(func_node, source)
}

fn expr_segments(node: Node<'_>, source: &str) -> Vec<String> {
    match node.kind() {
        "identifier" | "field_identifier" => vec![node_text(node, source).to_string()],
        "selector_expression" => {
            let mut segs = node
                .child_by_field_name("operand")
                .map_or_else(Vec::new, |o| expr_segments(o, source));
            if let Some(field) = node.child_by_field_name("field") {
                segs.push(node_text(field, source).to_string());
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
