mod security;
mod signals;

use std::collections::HashSet;
use std::path::Path;

use tree_sitter::{Language, Node, Parser};

use crate::adapter::{ExportSymbol, FileAnalysisContext, FileSignals, LanguageAdapter};
use crate::model::{Finding, FindingCategory, Severity};

use security::{
    analyze_function_fail_open, analyze_function_security, compute_local_helper_summary,
};
use signals::{
    analyze_test_skips, check_assertion_drop, collect_detected_defaults, compute_fingerprint,
    is_cpp_test_file,
};

/// Tier-1 Tree-sitter analyzer for C and C++ source and header files.
pub struct CppAdapter;

impl LanguageAdapter for CppAdapter {
    fn name(&self) -> &'static str {
        "cpp"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &[".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx"]
    }

    fn analyze_file(&self, ctx: &FileAnalysisContext<'_>) -> FileSignals {
        if ctx.new_source.contains('\0') {
            return FileSignals::default();
        }
        let is_c = Path::new(ctx.file_path)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("c"));
        let lang = if is_c {
            Language::from(tree_sitter_c::LANGUAGE)
        } else {
            Language::from(tree_sitter_cpp::LANGUAGE)
        };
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
        let is_test = is_cpp_test_file(ctx.file_path, ctx.new_source);

        let mut collector = AnalysisCollector::new(ctx.file_path, &added_set, all_lines_active);
        let fns = collect_functions(root, ctx.new_source);
        let summary = compute_local_helper_summary(&fns, ctx.new_source);

        for func in &fns {
            analyze_function_security(func, ctx.new_source, &summary, &mut collector);
            analyze_function_fail_open(func, ctx.new_source, &mut collector);
            if let Some(fp) = compute_fingerprint(ctx.file_path, func, ctx.new_source) {
                collector.signals.fingerprints.push(fp);
            }
            if !is_test && func.is_exportable {
                collector.signals.exports.push(ExportSymbol {
                    file: ctx.file_path.to_string(),
                    symbol: func.name.clone(),
                    line: func.line,
                });
            }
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
        } else {
            collect_detected_defaults(
                root,
                ctx.new_source,
                &added_set,
                all_lines_active,
                ctx.file_path,
                &mut collector.signals.detected_defaults,
            );
        }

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

    fn line_active(&self, line: usize) -> bool {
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

pub(super) struct CppFunc<'a> {
    pub(super) name: String,
    pub(super) line: usize,
    pub(super) params: Vec<String>,
    pub(super) body: Node<'a>,
    pub(super) is_exportable: bool,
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

pub(super) fn extract_declarator_ident<'a>(mut node: Node<'a>, source: &'a str) -> Option<String> {
    loop {
        match node.kind() {
            "identifier" | "field_identifier" | "type_identifier" => {
                return Some(node_text(node, source).to_string());
            }
            "qualified_identifier" | "scoped_identifier" => {
                return node
                    .child_by_field_name("name")
                    .map(|n| node_text(n, source).to_string());
            }
            "destructor_name" | "operator_name" => {
                return Some(node_text(node, source).to_string());
            }
            _ => {
                node = node.child_by_field_name("declarator")?;
            }
        }
    }
}

fn extract_func_params(func_decl: Node<'_>, source: &str) -> Vec<String> {
    let mut params = Vec::new();
    let Some(param_list) = func_decl.child_by_field_name("parameters") else {
        return params;
    };
    let mut cursor = param_list.walk();
    for child in param_list.named_children(&mut cursor) {
        if matches!(
            child.kind(),
            "parameter_declaration" | "optional_parameter_declaration"
        ) {
            if let Some(decl) = child.child_by_field_name("declarator") {
                if let Some(name) = extract_declarator_ident(decl, source) {
                    params.push(name);
                }
            }
        }
    }
    params
}

pub(super) fn unwrap_function_declarator(mut node: Node<'_>) -> Option<Node<'_>> {
    loop {
        if node.kind() == "function_declarator" {
            return Some(node);
        }
        node = node.child_by_field_name("declarator")?;
    }
}

fn collect_functions<'a>(root: Node<'a>, source: &'a str) -> Vec<CppFunc<'a>> {
    let mut out = Vec::new();
    let mut stack: Vec<(Node<'a>, bool, bool)> = vec![(root, true, false)];
    while let Some((node, top_level, suppressed_scope)) = stack.pop() {
        if node.kind() == "function_definition" {
            if let (Some(decl), Some(body)) = (
                node.child_by_field_name("declarator"),
                node.child_by_field_name("body"),
            ) {
                if let Some(fdecl) = unwrap_function_declarator(decl) {
                    if let Some(name) = fdecl
                        .child_by_field_name("declarator")
                        .and_then(|n| extract_declarator_ident(n, source))
                    {
                        let has_static =
                            (0..node.child_count())
                                .filter_map(|i| node.child(i))
                                .any(|c| {
                                    c.kind() == "storage_class_specifier"
                                        && node_text(c, source) == "static"
                                });
                        let is_ctor_or_dtor = name.starts_with('~');
                        let plain_free = fdecl
                            .child_by_field_name("declarator")
                            .is_some_and(|n| n.kind() == "identifier");
                        let is_exportable = top_level
                            && !suppressed_scope
                            && !has_static
                            && plain_free
                            && !is_ctor_or_dtor
                            && name != "main";
                        out.push(CppFunc {
                            name,
                            line: node.start_position().row + 1,
                            params: extract_func_params(fdecl, source),
                            body,
                            is_exportable,
                        });
                    }
                }
            }
            continue;
        }
        let next_suppressed = suppressed_scope
            || (node.kind() == "namespace_definition"
                && node.child_by_field_name("name").is_none())
            || node.kind() == "linkage_specification";
        let next_top = top_level
            && matches!(
                node.kind(),
                "translation_unit"
                    | "namespace_definition"
                    | "declaration_list"
                    | "linkage_specification"
            );
        let mut cursor = node.walk();
        let children: Vec<_> = node.named_children(&mut cursor).collect();
        for child in children.into_iter().rev() {
            stack.push((child, next_top, next_suppressed));
        }
    }
    out
}

pub(super) fn callee_segments(call: Node<'_>, source: &str) -> Vec<String> {
    let Some(func_node) = call.child_by_field_name("function") else {
        return Vec::new();
    };
    expr_segments(func_node, source)
}

fn expr_segments(node: Node<'_>, source: &str) -> Vec<String> {
    match node.kind() {
        "identifier" | "field_identifier" | "namespace_identifier" => {
            vec![node_text(node, source).to_string()]
        }
        "qualified_identifier" | "scoped_identifier" => {
            let mut segs = node
                .child_by_field_name("scope")
                .map_or_else(Vec::new, |s| expr_segments(s, source));
            if let Some(n) = node.child_by_field_name("name") {
                segs.push(node_text(n, source).to_string());
            }
            segs
        }
        "field_expression" => {
            let mut segs = node
                .child_by_field_name("argument")
                .map_or_else(Vec::new, |a| expr_segments(a, source));
            if let Some(f) = node.child_by_field_name("field") {
                segs.push(node_text(f, source).to_string());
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
