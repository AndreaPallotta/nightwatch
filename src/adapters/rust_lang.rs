use std::collections::{HashMap, HashSet};

use sha2::{Digest, Sha256};
use tree_sitter::{Language, Node, Parser, Tree};

use crate::adapter::{
    DetectedDefault, ExportSymbol, FileAnalysisContext, FileSignals, FunctionFingerprint,
    LanguageAdapter,
};
use crate::model::{Finding, FindingCategory, Severity};

/// Tree-sitter backed Tier-1 adapter for Rust (`.rs`) source files.
#[derive(Debug, Default, Clone, Copy)]
pub struct RustAdapter;

impl LanguageAdapter for RustAdapter {
    fn name(&self) -> &'static str {
        "rust"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &[".rs"]
    }

    fn analyze_file(&self, ctx: &FileAnalysisContext<'_>) -> FileSignals {
        if ctx.new_source.contains('\0') {
            return FileSignals::default();
        }

        let language: Language = tree_sitter_rust::LANGUAGE.into();
        let Some(tree) = parse_source(language.clone(), ctx.new_source) else {
            return FileSignals::default();
        };

        let root = tree.root_node();
        let functions = collect_functions(root, ctx.new_source);
        let helper_summary = summarize_local_helpers(&functions, ctx.new_source);

        let old_parsed = ctx
            .old_source
            .filter(|old| !old.contains('\0'))
            .and_then(|old| parse_source(language, old).map(|t| (t, old)));

        let old_ignored_tests = old_parsed
            .as_ref()
            .map(|(old_tree, old_src)| collect_ignored_test_symbols(old_tree.root_node(), old_src))
            .unwrap_or_default();

        let mut collector = AnalysisCollector {
            file_path: ctx.file_path,
            source: ctx.new_source,
            functions: &functions,
            line_filter: AddedLineFilter::new(ctx.added_lines),
            signals: FileSignals::default(),
            seen: HashSet::new(),
        };

        // 1. Sensitive-sink intraprocedural + same-file helper dataflow.
        analyze_sensitive_sinks(root, &helper_summary, &mut collector);

        // 2. Safety/crypto/fail-open red flags, skipped tests, defaults, and exports.
        analyze_red_flags_tests_defaults_and_exports(root, &old_ignored_tests, &mut collector);

        let mut signals = collector.signals;

        // 3. Test assertion count drop (old_source vs new_source).
        if let Some((old_tree, old_source)) = &old_parsed {
            check_assertion_count_drop(
                ctx.file_path,
                old_tree.root_node(),
                old_source,
                root,
                ctx.new_source,
                &mut signals.findings,
            );
        }

        // 4. Normalized AST fingerprints for functions >= 8 statements.
        for func in &functions {
            if !func.is_named {
                continue;
            }
            let Some(symbol) = func.symbol.as_deref() else {
                continue;
            };
            let Some(body) = func.body else {
                continue;
            };
            let statement_count = count_statements(body);
            if statement_count >= 8 {
                let ast_hash =
                    compute_normalized_ast_hash(func.node, func.name_node, ctx.new_source);
                signals.fingerprints.push(FunctionFingerprint {
                    file: ctx.file_path.to_string(),
                    symbol: symbol.to_string(),
                    line: func.line,
                    statement_count,
                    ast_hash,
                });
            }
        }

        signals.findings.sort_by(|a, b| {
            a.line
                .cmp(&b.line)
                .then_with(|| a.rule_id.cmp(&b.rule_id))
                .then_with(|| a.symbol.cmp(&b.symbol))
        });
        signals
            .fingerprints
            .sort_by(|a, b| a.line.cmp(&b.line).then_with(|| a.symbol.cmp(&b.symbol)));
        signals
            .exports
            .sort_by(|a, b| a.line.cmp(&b.line).then_with(|| a.symbol.cmp(&b.symbol)));
        signals
            .detected_defaults
            .sort_by(|a, b| a.line.cmp(&b.line).then_with(|| a.summary.cmp(&b.summary)));

        signals
    }
}

fn parse_source(language: Language, source: &str) -> Option<Tree> {
    let mut parser = Parser::new();
    parser.set_language(&language).ok()?;
    parser.parse(source, None)
}

#[derive(Debug, Clone)]
struct AddedLineFilter {
    lines: HashSet<usize>,
}

impl AddedLineFilter {
    fn new(added_lines: &[usize]) -> Self {
        Self {
            lines: added_lines.iter().copied().collect(),
        }
    }

    fn is_unscoped(&self) -> bool {
        self.lines.is_empty()
    }

    fn overlaps(&self, node: Node<'_>) -> bool {
        if self.is_unscoped() {
            return true;
        }
        let start = node.start_position().row + 1;
        let end = node.end_position().row + 1;
        (start..=end).any(|ln| self.lines.contains(&ln))
    }

    fn contains_line(&self, line: usize) -> bool {
        self.is_unscoped() || self.lines.contains(&line)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CursorPhase {
    Enter,
    Exit,
}

fn walk_cursor_phases<'a>(root: Node<'a>, mut on_event: impl FnMut(CursorPhase, Node<'a>) -> bool) {
    let mut cursor = root.walk();
    loop {
        let enter_children = on_event(CursorPhase::Enter, cursor.node());
        if enter_children && cursor.goto_first_child() {
            continue;
        }
        on_event(CursorPhase::Exit, cursor.node());
        if cursor.goto_next_sibling() {
            continue;
        }
        loop {
            if !cursor.goto_parent() {
                return;
            }
            on_event(CursorPhase::Exit, cursor.node());
            if cursor.goto_next_sibling() {
                break;
            }
        }
    }
}

fn walk_cursor<'a>(root: Node<'a>, mut on_enter: impl FnMut(Node<'a>) -> bool) {
    walk_cursor_phases(root, |phase, node| match phase {
        CursorPhase::Enter => on_enter(node),
        CursorPhase::Exit => true,
    });
}

fn node_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    node.utf8_text(source.as_bytes()).unwrap_or("")
}

fn unquote_string_literal(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(after_r) = trimmed.strip_prefix('r') {
        let hashes = after_r.bytes().take_while(|&b| b == b'#').count();
        let after_hashes = &after_r[hashes..];
        if let Some(inner) = after_hashes.strip_prefix('"') {
            let suffix = format!("\"{}", "#".repeat(hashes));
            if let Some(body) = inner.strip_suffix(&suffix) {
                return body;
            }
        }
    }
    if trimmed.len() >= 2 {
        let bytes = trimmed.as_bytes();
        if (bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\'')
        {
            return &trimmed[1..trimmed.len() - 1];
        }
    }
    trimmed
}

/// Splits camelCase, PascalCase, and snake_case identifiers into lowercase tokens.
fn split_identifier_tokens(ident: &str) -> Vec<String> {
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

#[derive(Debug, Clone, Default)]
struct ItemAttributes<'a> {
    is_test: bool,
    ignore_node: Option<Node<'a>>,
    has_no_mangle: bool,
    has_cfg_test: bool,
}

fn parse_attribute_text<'a>(attr_item: Node<'a>, source: &str, out: &mut ItemAttributes<'a>) {
    let raw = node_text(attr_item, source).trim();
    let inner = raw
        .strip_prefix("#![")
        .or_else(|| raw.strip_prefix("#["))
        .and_then(|s| s.strip_suffix(']'))
        .map(str::trim)
        .unwrap_or("");
    if inner.is_empty() {
        return;
    }

    let head = inner.split(['(', '=', ' ']).next().unwrap_or("").trim();

    if head == "test" || head.ends_with("::test") || matches!(head, "rstest" | "test_case") {
        out.is_test = true;
    }
    if head == "ignore" {
        out.ignore_node = Some(attr_item);
    }
    if head == "no_mangle"
        || (head == "unsafe" && inner.contains("no_mangle"))
        || head == "export_name"
    {
        out.has_no_mangle = true;
    }
    if head == "cfg" {
        if let Some(args) = inner
            .strip_prefix("cfg")
            .map(str::trim)
            .and_then(|s| s.strip_prefix('('))
            .and_then(|s| s.strip_suffix(')'))
        {
            if args
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .any(|tok| tok == "test")
            {
                out.has_cfg_test = true;
            }
        }
    }
}

fn collect_item_attributes<'a>(item: Node<'a>, source: &str) -> ItemAttributes<'a> {
    let mut attrs = ItemAttributes::default();
    let mut cur = item.prev_named_sibling();
    while let Some(prev) = cur {
        match prev.kind() {
            "line_comment" | "block_comment" => {
                cur = prev.prev_named_sibling();
            }
            "attribute_item" => {
                parse_attribute_text(prev, source, &mut attrs);
                cur = prev.prev_named_sibling();
            }
            _ => break,
        }
    }
    attrs
}

fn container_has_inner_cfg_test(node: Node<'_>, source: &str) -> bool {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "inner_attribute_item" {
            let mut attrs = ItemAttributes::default();
            parse_attribute_text(child, source, &mut attrs);
            if attrs.has_cfg_test {
                return true;
            }
        }
    }
    false
}

#[derive(Debug, Clone)]
struct ImplContext {
    type_name: Option<String>,
    is_trait_impl: bool,
}

fn extract_impl_type_name(impl_node: Node<'_>, source: &str) -> Option<String> {
    let ty = impl_node.child_by_field_name("type")?;
    let raw = match ty.kind() {
        "generic_type" => ty.child_by_field_name("type").map(|t| node_text(t, source)),
        _ => Some(node_text(ty, source)),
    }?;
    let base = raw
        .split('<')
        .next()
        .unwrap_or("")
        .rsplit("::")
        .next()
        .unwrap_or("")
        .trim();
    if base.is_empty() {
        None
    } else {
        Some(base.to_string())
    }
}

fn has_plain_pub_visibility(fn_node: Node<'_>, source: &str) -> bool {
    let mut cursor = fn_node.walk();
    let is_pub = fn_node.named_children(&mut cursor).any(|child| {
        child.kind() == "visibility_modifier" && node_text(child, source).trim() == "pub"
    });
    is_pub
}

#[derive(Debug, Clone)]
struct FunctionInfo<'a> {
    node: Node<'a>,
    name_node: Option<Node<'a>>,
    raw_name: Option<String>,
    symbol: Option<String>,
    is_named: bool,
    is_top_level: bool,
    in_impl: bool,
    in_trait_impl: bool,
    is_plain_pub: bool,
    is_test: bool,
    in_cfg_test: bool,
    has_no_mangle: bool,
    ignore_node: Option<Node<'a>>,
    line: usize,
    start_byte: usize,
    end_byte: usize,
    params: Vec<String>,
    collection_params: Vec<String>,
    body: Option<Node<'a>>,
}

fn is_function_kind(kind: &str) -> bool {
    matches!(kind, "function_item" | "closure_expression")
}

fn collect_pattern_bindings(node: Node<'_>, source: &str, out: &mut Vec<(String, bool)>) {
    walk_cursor(node, |n| match n.kind() {
        "type_identifier"
        | "primitive_type"
        | "scoped_type_identifier"
        | "generic_type"
        | "reference_type"
        | "lifetime" => false,
        "tuple_struct_pattern" => {
            let type_id = n.child_by_field_name("type").map(|t| t.id());
            let mut cursor = n.walk();
            for child in n.named_children(&mut cursor) {
                if Some(child.id()) != type_id {
                    collect_pattern_bindings(child, source, out);
                }
            }
            false
        }
        "field_pattern" => {
            let key_sensitive = n
                .child_by_field_name("name")
                .is_some_and(|k| is_sensitive_name(node_text(k, source)));
            if let Some(pat) = n.child_by_field_name("pattern") {
                let before = out.len();
                collect_pattern_bindings(pat, source, out);
                if key_sensitive {
                    for (_, sens) in &mut out[before..] {
                        *sens = true;
                    }
                }
            } else if let Some(name) = n.child_by_field_name("name") {
                let text = node_text(name, source);
                if !text.is_empty() {
                    out.push((text.to_string(), is_sensitive_name(text)));
                }
            }
            false
        }
        "identifier" | "shorthand_field_identifier" => {
            let text = node_text(n, source);
            if !text.is_empty() && text != "_" {
                out.push((text.to_string(), is_sensitive_name(text)));
            }
            false
        }
        _ => true,
    });
}

fn collect_pattern_identifiers(node: Node<'_>, source: &str, out: &mut Vec<String>) {
    let mut bindings = Vec::new();
    collect_pattern_bindings(node, source, &mut bindings);
    out.extend(bindings.into_iter().map(|(name, _)| name));
}

fn is_collection_type_name(name: &str) -> bool {
    matches!(
        name,
        "HashMap"
            | "BTreeMap"
            | "HashSet"
            | "BTreeSet"
            | "HeaderMap"
            | "IndexMap"
            | "IndexSet"
            | "DashMap"
            | "DashSet"
            | "Vec"
            | "VecDeque"
            | "Extensions"
            | "Map"
    )
}

fn type_node_is_collection(mut ty: Node<'_>, source: &str) -> bool {
    loop {
        match ty.kind() {
            "reference_type" | "generic_type" => match ty.child_by_field_name("type") {
                Some(inner) => ty = inner,
                None => return false,
            },
            "scoped_type_identifier" => match ty.child_by_field_name("name") {
                Some(inner) => ty = inner,
                None => return false,
            },
            "type_identifier" => {
                return is_collection_type_name(node_text(ty, source));
            }
            _ => return false,
        }
    }
}

fn extract_param_info(fn_node: Node<'_>, source: &str) -> (Vec<String>, Vec<String>) {
    let mut params = Vec::new();
    let mut collection_params = Vec::new();
    let Some(params_node) = fn_node.child_by_field_name("parameters") else {
        return (params, collection_params);
    };
    let mut cursor = params_node.walk();
    for child in params_node.named_children(&mut cursor) {
        match child.kind() {
            "self_parameter" => {}
            "parameter" => {
                let is_coll = child
                    .child_by_field_name("type")
                    .is_some_and(|ty| type_node_is_collection(ty, source));
                if let Some(pat) = child.child_by_field_name("pattern") {
                    let before = params.len();
                    collect_pattern_identifiers(pat, source, &mut params);
                    if is_coll {
                        collection_params.extend(params[before..].iter().cloned());
                    }
                }
            }
            _ => collect_pattern_identifiers(child, source, &mut params),
        }
    }
    (params, collection_params)
}

fn collect_functions<'a>(root: Node<'a>, source: &'a str) -> Vec<FunctionInfo<'a>> {
    let mut functions = Vec::new();
    let mut impl_stack: Vec<ImplContext> = Vec::new();
    let mut cfg_test_stack: Vec<bool> = Vec::new();
    let mut fn_depth = 0usize;

    let root_cfg_test = container_has_inner_cfg_test(root, source);

    walk_cursor_phases(root, |phase, n| {
        match phase {
            CursorPhase::Enter => match n.kind() {
                "impl_item" => {
                    impl_stack.push(ImplContext {
                        type_name: extract_impl_type_name(n, source),
                        is_trait_impl: n.child_by_field_name("trait").is_some(),
                    });
                }
                "mod_item" => {
                    let attrs = collect_item_attributes(n, source);
                    let inner_cfg = n
                        .child_by_field_name("body")
                        .is_some_and(|b| container_has_inner_cfg_test(b, source));
                    cfg_test_stack.push(attrs.has_cfg_test || inner_cfg);
                }
                "function_item" => {
                    let attrs = collect_item_attributes(n, source);
                    let name_node = n.child_by_field_name("name");
                    let raw_name = name_node
                        .map(|id| node_text(id, source).to_string())
                        .filter(|s| !s.is_empty());
                    let in_impl = !impl_stack.is_empty();
                    let in_trait_impl = impl_stack.last().is_some_and(|i| i.is_trait_impl);
                    let symbol = raw_name.as_ref().map(|rn| {
                        if let Some(Some(ty)) = impl_stack.last().map(|i| &i.type_name) {
                            format!("{ty}::{rn}")
                        } else {
                            rn.clone()
                        }
                    });
                    let in_cfg_test =
                        root_cfg_test || attrs.has_cfg_test || cfg_test_stack.iter().any(|&v| v);
                    let (params, collection_params) = extract_param_info(n, source);
                    let body = n.child_by_field_name("body");
                    functions.push(FunctionInfo {
                        node: n,
                        name_node,
                        raw_name,
                        symbol,
                        is_named: true,
                        is_top_level: fn_depth == 0,
                        in_impl,
                        in_trait_impl,
                        is_plain_pub: has_plain_pub_visibility(n, source),
                        is_test: attrs.is_test,
                        in_cfg_test,
                        has_no_mangle: attrs.has_no_mangle,
                        ignore_node: attrs.ignore_node,
                        line: n.start_position().row + 1,
                        start_byte: n.start_byte(),
                        end_byte: n.end_byte(),
                        params,
                        collection_params,
                        body,
                    });
                    fn_depth += 1;
                }
                "closure_expression" => {
                    let in_cfg_test = root_cfg_test || cfg_test_stack.iter().any(|&v| v);
                    let (params, collection_params) = extract_param_info(n, source);
                    let body = n.child_by_field_name("body");
                    functions.push(FunctionInfo {
                        node: n,
                        name_node: None,
                        raw_name: None,
                        symbol: None,
                        is_named: false,
                        is_top_level: false,
                        in_impl: !impl_stack.is_empty(),
                        in_trait_impl: impl_stack.last().is_some_and(|i| i.is_trait_impl),
                        is_plain_pub: false,
                        is_test: false,
                        in_cfg_test,
                        has_no_mangle: false,
                        ignore_node: None,
                        line: n.start_position().row + 1,
                        start_byte: n.start_byte(),
                        end_byte: n.end_byte(),
                        params,
                        collection_params,
                        body,
                    });
                    fn_depth += 1;
                }
                _ => {}
            },
            CursorPhase::Exit => match n.kind() {
                "function_item" | "closure_expression" => {
                    fn_depth = fn_depth.saturating_sub(1);
                }
                "mod_item" => {
                    cfg_test_stack.pop();
                }
                "impl_item" => {
                    impl_stack.pop();
                }
                _ => {}
            },
        }
        true
    });

    functions
}

fn collect_ignored_test_symbols(root: Node<'_>, source: &str) -> HashSet<String> {
    collect_functions(root, source)
        .into_iter()
        .filter(|f| f.is_test && f.ignore_node.is_some())
        .filter_map(|f| f.symbol)
        .collect()
}

fn enclosing_symbol_for_node<'a>(
    functions: &'a [FunctionInfo<'_>],
    node: Node<'_>,
) -> Option<&'a str> {
    let start = node.start_byte();
    let end = node.end_byte();
    functions
        .iter()
        .filter(|f| f.start_byte <= start && end <= f.end_byte && f.symbol.is_some())
        .max_by_key(|f| f.start_byte)
        .and_then(|f| f.symbol.as_deref())
}

#[derive(Debug, Default)]
struct LocalHelperSummary {
    all_local_names: HashSet<String>,
    sanitizers: HashSet<String>,
    sink_param_indices: HashMap<String, Vec<usize>>,
}

fn summarize_local_helpers(functions: &[FunctionInfo<'_>], source: &str) -> LocalHelperSummary {
    let mut summary = LocalHelperSummary::default();
    let top_free: Vec<&FunctionInfo<'_>> = functions
        .iter()
        .filter(|f| {
            f.is_top_level && f.is_named && !f.in_impl && f.raw_name.is_some() && f.body.is_some()
        })
        .collect();

    for func in &top_free {
        if let Some(name) = func.raw_name.as_deref() {
            summary.all_local_names.insert(name.to_string());
        }
    }

    // Fixed-point propagation for same-file local sanitizer helpers.
    for _ in 0..4 {
        let mut changed = false;
        for func in &top_free {
            let Some(name) = func.raw_name.as_deref() else {
                continue;
            };
            if summary.sanitizers.contains(name) {
                continue;
            }
            let Some(body) = func.body else {
                continue;
            };
            if function_body_is_sanitizer(body, source, &summary) {
                summary.sanitizers.insert(name.to_string());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // Identify same-file local sink-forwarding helpers (excluding sanitizer helpers).
    for func in &top_free {
        let Some(name) = func.raw_name.as_deref() else {
            continue;
        };
        if summary.sanitizers.contains(name) || func.params.is_empty() {
            continue;
        }
        let Some(body) = func.body else {
            continue;
        };
        let mut forwarded_indices = Vec::new();
        for (idx, param) in func.params.iter().enumerate() {
            let mut tainted = HashSet::new();
            tainted.insert(param.clone());
            if body_forwards_var_to_sink(body, source, &tainted, &summary) {
                forwarded_indices.push(idx);
            }
        }
        if !forwarded_indices.is_empty() {
            summary
                .sink_param_indices
                .insert(name.to_string(), forwarded_indices);
        }
    }

    summary
}

fn update_builder_vars(
    target_vars: &[String],
    rhs: Node<'_>,
    explicit_collection_type: bool,
    source: &str,
    state: &mut FlowState,
) {
    let is_crypto = is_crypto_builder_expr(rhs, source, &state.crypto_builders);
    let is_query = is_query_builder_expr(rhs, source, &state.query_builders);
    let is_coll =
        explicit_collection_type || is_collection_expr(rhs, source, &state.collection_vars);
    for var in target_vars {
        if is_crypto {
            state.crypto_builders.insert(var.clone());
        } else {
            state.crypto_builders.remove(var);
        }
        if is_query {
            state.query_builders.insert(var.clone());
        } else {
            state.query_builders.remove(var);
        }
        if is_coll {
            state.collection_vars.insert(var.clone());
        } else {
            state.collection_vars.remove(var);
        }
    }
}

fn function_body_is_sanitizer(body: Node<'_>, source: &str, summary: &LocalHelperSummary) -> bool {
    let mut has_sanitizer_call = false;
    let mut has_direct_sink = false;
    let mut local_state = FlowState::default();

    walk_cursor(body, |n| {
        if is_function_kind(n.kind()) {
            return false;
        }
        match n.kind() {
            "let_declaration" => {
                if let (Some(pat), Some(val)) = (
                    n.child_by_field_name("pattern"),
                    n.child_by_field_name("value"),
                ) {
                    let explicit_coll = n
                        .child_by_field_name("type")
                        .is_some_and(|ty| type_node_is_collection(ty, source));
                    let mut target_vars = Vec::new();
                    collect_pattern_identifiers(pat, source, &mut target_vars);
                    update_builder_vars(&target_vars, val, explicit_coll, source, &mut local_state);
                }
            }
            "assignment_expression" => {
                if let (Some(left), Some(right)) = (
                    n.child_by_field_name("left"),
                    n.child_by_field_name("right"),
                ) {
                    let mut target_vars = Vec::new();
                    collect_pattern_identifiers(left, source, &mut target_vars);
                    update_builder_vars(&target_vars, right, false, source, &mut local_state);
                }
            }
            "call_expression" => {
                if is_sanitizer_call(
                    n,
                    source,
                    &local_state.crypto_builders,
                    &summary.sanitizers,
                    &summary.all_local_names,
                ) {
                    has_sanitizer_call = true;
                } else if direct_sink_kind(
                    n,
                    source,
                    &local_state.crypto_builders,
                    &local_state.query_builders,
                    &local_state.collection_vars,
                )
                .is_some()
                {
                    has_direct_sink = true;
                }
            }
            "macro_invocation" => {
                if macro_sink_kind(n, source).is_some() {
                    has_direct_sink = true;
                } else if is_formatting_macro(n, source)
                    && macro_token_tree_child(n).is_some_and(|tt| {
                        macro_token_tree_contains_sanitizer(tt, source, &local_state, summary)
                    })
                {
                    has_sanitizer_call = true;
                }
            }
            _ => {}
        }
        true
    });
    has_sanitizer_call && !has_direct_sink
}

fn body_forwards_var_to_sink(
    body: Node<'_>,
    source: &str,
    initial_tainted: &HashSet<String>,
    summary: &LocalHelperSummary,
) -> bool {
    let mut hit = false;
    let mut state = FlowState {
        tainted: initial_tainted.clone(),
        ..FlowState::default()
    };
    let mut nested = Vec::new();
    walk_statements_for_sinks(
        body,
        source,
        &mut state,
        summary,
        &mut nested,
        &mut |_, _| {
            hit = true;
        },
    );
    hit
}

fn is_sensitive_name(ident: &str) -> bool {
    let tokens = split_identifier_tokens(ident);
    if tokens.is_empty() {
        return false;
    }

    if matches!(
        tokens.first().map(String::as_str),
        Some(
            "is" | "has"
                | "check"
                | "verify"
                | "validate"
                | "hashed"
                | "encrypted"
                | "redacted"
                | "masked"
                | "sanitized"
        )
    ) {
        return false;
    }
    if matches!(
        tokens.last().map(String::as_str),
        Some(
            "hash"
                | "hashed"
                | "digest"
                | "encrypted"
                | "redacted"
                | "masked"
                | "length"
                | "len"
                | "count"
                | "expiry"
                | "expires"
                | "expiration"
                | "ttl"
                | "age"
                | "type"
                | "kind"
                | "prefix"
                | "header"
                | "id"
                | "name"
                | "required"
                | "valid"
                | "missing"
        )
    ) {
        return false;
    }

    if tokens.iter().any(|t| {
        matches!(
            t.as_str(),
            "password" | "passwd" | "secret" | "token" | "apikey"
        )
    }) {
        return true;
    }

    tokens.windows(2).any(|w| {
        matches!(
            (w[0].as_str(), w[1].as_str()),
            ("api", "key")
                | ("client", "secret")
                | ("private", "key")
                | ("secret", "key")
                | ("signing", "key")
                | ("encryption", "key")
        )
    })
}

fn unwrap_transparent_expr(mut expr: Node<'_>) -> Node<'_> {
    while matches!(
        expr.kind(),
        "await_expression" | "try_expression" | "parenthesized_expression" | "reference_expression"
    ) {
        let child = expr.child_by_field_name("value").or_else(|| {
            let mut cursor = expr.walk();
            let first = expr.named_children(&mut cursor).next();
            first
        });
        match child {
            Some(n) => expr = n,
            None => break,
        }
    }
    expr
}

fn callee_segments(call: Node<'_>, source: &str) -> Vec<String> {
    let Some(func_node) = call.child_by_field_name("function") else {
        return Vec::new();
    };
    expr_member_segments(func_node, source)
}

fn expr_member_segments(node: Node<'_>, source: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut current = node;
    loop {
        match current.kind() {
            "identifier" | "field_identifier" | "type_identifier" | "self" | "super" | "crate" => {
                let text = node_text(current, source);
                if !text.is_empty() {
                    segments.push(text.to_string());
                }
                break;
            }
            "generic_type" => match current.child_by_field_name("type") {
                Some(ty) => current = ty,
                None => break,
            },
            "generic_function" => match current.child_by_field_name("function") {
                Some(inner_fn) => current = inner_fn,
                None => break,
            },
            "scoped_identifier" | "scoped_type_identifier" => {
                if let Some(name) = current.child_by_field_name("name") {
                    let text = node_text(name, source);
                    if !text.is_empty() {
                        segments.push(text.to_string());
                    }
                }
                match current.child_by_field_name("path") {
                    Some(path) => current = path,
                    None => break,
                }
            }
            "field_expression" => {
                if let Some(field) = current.child_by_field_name("field") {
                    let text = node_text(field, source);
                    if !text.is_empty() {
                        segments.push(text.to_string());
                    }
                }
                match current.child_by_field_name("value") {
                    Some(val) => current = val,
                    None => break,
                }
            }
            "await_expression"
            | "try_expression"
            | "parenthesized_expression"
            | "reference_expression" => {
                let next = unwrap_transparent_expr(current);
                if next.id() == current.id() {
                    break;
                }
                current = next;
            }
            "call_expression" => {
                if let Some(inner_fn) = current.child_by_field_name("function") {
                    let mut inner = expr_member_segments(inner_fn, source);
                    inner.reverse();
                    segments.extend(inner);
                }
                break;
            }
            _ => break,
        }
    }
    segments.reverse();
    segments
}

fn has_sanitizer_keyword(ident: &str) -> bool {
    let tokens = split_identifier_tokens(ident);
    tokens.iter().any(|t| {
        matches!(
            t.as_str(),
            "hash"
                | "hashed"
                | "hashing"
                | "bcrypt"
                | "argon2"
                | "scrypt"
                | "pbkdf2"
                | "sha2"
                | "sha256"
                | "sha512"
                | "sha384"
                | "sha1"
                | "blake2"
                | "blake3"
                | "hmac"
                | "encrypt"
                | "encrypted"
                | "redact"
                | "redacted"
                | "mask"
                | "masked"
                | "digest"
                | "cipher"
        )
    })
}

fn has_crypto_builder_type_segment(seg: &str) -> bool {
    let lower = seg.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "sha256"
            | "sha512"
            | "sha384"
            | "sha1"
            | "sha2"
            | "hmac"
            | "hmacsha256"
            | "hmacsha512"
            | "blake2b512"
            | "blake2s256"
            | "blake3"
            | "hasher"
            | "defaulthasher"
            | "siphasher"
            | "cipher"
            | "aes256gcm"
            | "chacha20poly1305"
    )
}

fn resolve_local_callee_name(call: Node<'_>, source: &str) -> Option<String> {
    let mut func_node = call.child_by_field_name("function")?;
    if func_node.kind() == "generic_function" {
        func_node = func_node.child_by_field_name("function")?;
    }
    match func_node.kind() {
        "identifier" => {
            let text = node_text(func_node, source);
            (!text.is_empty()).then(|| text.to_string())
        }
        "scoped_identifier" => {
            let segs = expr_member_segments(func_node, source);
            match segs.as_slice() {
                [prefix, name] if matches!(prefix.as_str(), "self" | "super") => Some(name.clone()),
                _ => None,
            }
        }
        _ => None,
    }
}

fn is_benign_chain_wrapper(method: &str) -> bool {
    matches!(
        method,
        "unwrap"
            | "expect"
            | "ok"
            | "to_string"
            | "to_owned"
            | "into"
            | "clone"
            | "as_str"
            | "as_bytes"
            | "into_bytes"
            | "to_vec"
            | "as_slice"
    )
}

fn is_sanitizer_call(
    call: Node<'_>,
    source: &str,
    crypto_builders: &HashSet<String>,
    local_sanitizers: &HashSet<String>,
    all_local_names: &HashSet<String>,
) -> bool {
    if is_crypto_builder_expr(call, source, crypto_builders) {
        return false;
    }

    // Unwrap benign trailing result/conversion wrappers (`.unwrap()`, `.to_string()`, `.into_bytes()`)
    // when applied to an inner call expression.
    let mut cur_call = call;
    while let Some(func_node) = cur_call.child_by_field_name("function") {
        if func_node.kind() == "field_expression" {
            let method = func_node
                .child_by_field_name("field")
                .map_or("", |f| node_text(f, source));
            if is_benign_chain_wrapper(method) {
                if let Some(recv) = func_node.child_by_field_name("value") {
                    let inner = unwrap_transparent_expr(recv);
                    if inner.kind() == "call_expression" {
                        cur_call = inner;
                        continue;
                    }
                }
            }
        }
        break;
    }

    if let Some(local_name) = resolve_local_callee_name(cur_call, source) {
        if local_sanitizers.contains(&local_name) {
            return true;
        }
        // Do not trust a same-file free function (bare or `self::`/`super::`) solely by name.
        if all_local_names.contains(&local_name) {
            return false;
        }
    }

    let Some(mut func_node) = cur_call.child_by_field_name("function") else {
        return false;
    };
    if func_node.kind() == "generic_function" {
        if let Some(inner) = func_node.child_by_field_name("function") {
            func_node = inner;
        }
    }

    if func_node.kind() == "field_expression" {
        let method = func_node
            .child_by_field_name("field")
            .map_or("", |f| node_text(f, source));
        if matches!(
            method,
            "finalize" | "finalize_reset" | "finalize_into" | "finish" | "sign"
        ) {
            if let Some(recv) = func_node.child_by_field_name("value") {
                let recv_segments = expr_member_segments(recv, source);
                if recv_segments.iter().any(|seg| {
                    crypto_builders.contains(seg)
                        || has_crypto_builder_type_segment(seg)
                        || seg == "Context"
                }) {
                    return true;
                }
            }
        }
        return has_sanitizer_keyword(method);
    }

    let segments = callee_segments(cur_call, source);
    segments.iter().any(|seg| {
        let lower = seg.to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "argon2" | "bcrypt" | "scrypt" | "pbkdf2" | "sha2" | "blake3"
        ) || has_sanitizer_keyword(seg)
    })
}

fn is_crypto_builder_expr(expr: Node<'_>, source: &str, crypto_builders: &HashSet<String>) -> bool {
    let cur = unwrap_transparent_expr(expr);
    if cur.kind() != "call_expression" {
        return false;
    }
    let segments = callee_segments(cur, source);
    if segments.is_empty() {
        return false;
    }
    let mut trimmed = segments.as_slice();
    while let Some(last) = trimmed.last() {
        if matches!(last.as_str(), "unwrap" | "expect" | "ok") {
            trimmed = &trimmed[..trimmed.len() - 1];
        } else {
            break;
        }
    }
    let is_ctor_or_chain = trimmed.last().is_some_and(|m| {
        matches!(
            m.as_str(),
            "new" | "new_from_slice" | "new_with_prefix" | "default" | "with_key" | "chain_update"
        )
    });
    if !is_ctor_or_chain {
        return false;
    }
    if trimmed
        .iter()
        .any(|seg| crypto_builders.contains(seg) || has_crypto_builder_type_segment(seg))
    {
        return true;
    }
    // Check `ring::digest::Context::new(...)` or `ring::hmac::Context::with_key(...)`.
    trimmed.windows(2).any(|w| {
        matches!(
            w[0].as_str(),
            "digest" | "hmac" | "aead" | "sha2" | "blake3"
        ) && matches!(w[1].as_str(), "Context" | "Hasher" | "Key")
    })
}

fn is_query_builder_expr(expr: Node<'_>, source: &str, query_builders: &HashSet<String>) -> bool {
    let cur = unwrap_transparent_expr(expr);
    if cur.kind() != "call_expression" {
        return false;
    }
    let segments = callee_segments(cur, source);
    segments.iter().any(|s| {
        query_builders.contains(s)
            || matches!(
                s.as_str(),
                "query"
                    | "query_as"
                    | "query_scalar"
                    | "query_with"
                    | "query_as_with"
                    | "query_scalar_with"
                    | "insert_into"
                    | "sqlx"
                    | "diesel"
            )
    })
}

fn is_collection_expr(expr: Node<'_>, source: &str, collection_vars: &HashSet<String>) -> bool {
    let cur = unwrap_transparent_expr(expr);
    if cur.kind() == "macro_invocation" {
        let segs = macro_path_segments(cur, source);
        return segs.last().is_some_and(|s| s == "vec");
    }
    if cur.kind() != "call_expression" {
        return false;
    }
    let segments = callee_segments(cur, source);
    segments.iter().any(|seg| {
        collection_vars.contains(seg)
            || is_collection_type_name(seg)
            || matches!(
                seg.as_str(),
                "headers" | "headers_mut" | "extensions" | "extensions_mut" | "query_pairs_mut"
            )
    })
}

fn is_non_persistence_collection_receiver(seg: &str, collection_vars: &HashSet<String>) -> bool {
    if collection_vars.contains(seg) {
        return true;
    }
    let lower = seg.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "hashmap"
            | "btreemap"
            | "hashset"
            | "btreeset"
            | "indexmap"
            | "indexset"
            | "dashmap"
            | "dashset"
            | "headermap"
            | "header_map"
            | "headers"
            | "headers_mut"
            | "extensions"
            | "extensions_mut"
            | "query_params"
            | "params"
            | "form"
            | "claims"
            | "cache"
            | "map"
            | "set"
            | "vec"
    ) {
        return true;
    }
    let tokens = split_identifier_tokens(seg);
    tokens.last().is_some_and(|tok| {
        matches!(
            tok.as_str(),
            "map"
                | "hashmap"
                | "btreemap"
                | "indexmap"
                | "dashmap"
                | "set"
                | "hashset"
                | "btreeset"
                | "indexset"
                | "vec"
                | "headers"
                | "params"
                | "form"
                | "claims"
                | "cache"
                | "extensions"
        )
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SinkKind {
    Persistence,
    Logging,
}

fn is_crypto_receiver_chain(
    segments: &[String],
    method: &str,
    crypto_builders: &HashSet<String>,
) -> bool {
    let is_builder_method = matches!(
        method,
        "update"
            | "chain_update"
            | "input"
            | "finalize"
            | "finalize_reset"
            | "finalize_into"
            | "finish"
            | "sign"
    );
    segments.iter().any(|s| {
        crypto_builders.contains(s)
            || has_crypto_builder_type_segment(s)
            || (is_builder_method && matches!(s.as_str(), "hasher" | "cipher" | "hmac" | "digest"))
    })
}

fn direct_sink_kind(
    call: Node<'_>,
    source: &str,
    crypto_builders: &HashSet<String>,
    query_builders: &HashSet<String>,
    collection_vars: &HashSet<String>,
) -> Option<(SinkKind, String)> {
    let func_node = call.child_by_field_name("function")?;
    let segments = callee_segments(call, source);
    let last = segments.last()?.as_str();

    if is_crypto_receiver_chain(&segments, last, crypto_builders) {
        return None;
    }

    // Logging function calls like `logger.info(...)` or `tracing::info(...)`
    if segments.len() >= 2 {
        let parent = segments[segments.len() - 2].as_str();
        if matches!(parent, "logger" | "log" | "tracing" | "slog")
            && matches!(last, "trace" | "debug" | "info" | "warn" | "error" | "log")
        {
            return Some((SinkKind::Logging, format!("{parent}::{last}")));
        }
    }

    // SQL query builder functions / macros / diesel calls (`sqlx::query`, `diesel::insert_into`).
    if matches!(func_node.kind(), "scoped_identifier" | "generic_function")
        && matches!(
            last,
            "query"
                | "query_as"
                | "query_scalar"
                | "query_with"
                | "query_as_with"
                | "query_scalar_with"
                | "insert_into"
        )
    {
        return Some((SinkKind::Persistence, segments.join("::")));
    }

    if func_node.kind() != "field_expression" {
        return None;
    }

    let recv_segments = &segments[..segments.len() - 1];

    // `.bind(secret)` or `.values(secret)` on a query/DB builder chain.
    if matches!(last, "bind" | "values")
        && recv_segments.iter().any(|s| {
            query_builders.contains(s)
                || matches!(
                    s.as_str(),
                    "sqlx"
                        | "diesel"
                        | "query"
                        | "query_as"
                        | "query_scalar"
                        | "query_with"
                        | "insert_into"
                        | "update"
                        | "stmt"
                        | "statement"
                )
        })
    {
        return Some((SinkKind::Persistence, segments.join(".")));
    }

    // Skip stdlib/HTTP collection `.insert(...)` / `.update(...)` / `.create(...)` / `.save(...)`.
    if matches!(last, "insert" | "update" | "create" | "save" | "upsert")
        && recv_segments
            .iter()
            .any(|seg| is_non_persistence_collection_receiver(seg, collection_vars))
    {
        return None;
    }

    if matches!(
        last,
        "insert"
            | "insert_one"
            | "insert_many"
            | "save"
            | "create"
            | "create_many"
            | "update"
            | "update_one"
            | "update_many"
            | "upsert"
            | "execute"
            | "execute_batch"
            | "query"
            | "query_one"
            | "query_opt"
            | "query_row"
    ) {
        return Some((SinkKind::Persistence, segments.join(".")));
    }

    None
}

fn macro_path_segments(macro_inv: Node<'_>, source: &str) -> Vec<String> {
    let Some(macro_node) = macro_inv.child_by_field_name("macro") else {
        return Vec::new();
    };
    expr_member_segments(macro_node, source)
}

fn macro_sink_kind(macro_inv: Node<'_>, source: &str) -> Option<(SinkKind, String)> {
    let segs = macro_path_segments(macro_inv, source);
    let last = segs.last()?.as_str();
    if matches!(last, "println" | "eprintln" | "print" | "eprint" | "dbg") {
        return Some((SinkKind::Logging, format!("{last}!")));
    }
    if matches!(last, "trace" | "debug" | "info" | "warn" | "error") {
        let prefix_ok = segs.len() == 1
            || matches!(
                segs.first().map(String::as_str),
                Some("tracing" | "log" | "slog")
            );
        if prefix_ok {
            return Some((SinkKind::Logging, format!("{}!", segs.join("::"))));
        }
    }
    if matches!(
        last,
        "query" | "query_as" | "query_scalar" | "query_unchecked" | "query_as_unchecked"
    ) && segs.first().is_some_and(|s| s == "sqlx")
    {
        return Some((SinkKind::Persistence, format!("{}!", segs.join("::"))));
    }
    None
}

fn is_formatting_macro(macro_inv: Node<'_>, source: &str) -> bool {
    let segs = macro_path_segments(macro_inv, source);
    segs.last()
        .is_some_and(|last| matches!(last.as_str(), "format" | "format_args"))
}

fn extract_format_captured_idents(raw_literal: &str) -> Vec<String> {
    let inner = unquote_string_literal(raw_literal);
    let bytes = inner.as_bytes();
    let mut idents = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                i += 2;
                continue;
            }
            if let Some(rel_end) = inner[i + 1..].find('}') {
                let placeholder = &inner[i + 1..i + 1 + rel_end];
                let name_part = placeholder.split(':').next().unwrap_or("").trim();
                if !name_part.is_empty()
                    && !name_part.chars().all(|c| c.is_ascii_digit())
                    && name_part
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    idents.push(name_part.to_string());
                }
                i += rel_end + 2;
                continue;
            }
        } else if bytes[i] == b'}' && i + 1 < bytes.len() && bytes[i + 1] == b'}' {
            i += 2;
            continue;
        }
        i += 1;
    }
    idents
}

fn token_tree_is_sanitizer_call(
    nodes: &[Node<'_>],
    idx: usize,
    source: &str,
    state: &FlowState,
    summary: &LocalHelperSummary,
) -> bool {
    let Some(next) = nodes.get(idx + 1) else {
        return false;
    };
    if next.kind() != "token_tree" {
        return false;
    }
    let name = node_text(nodes[idx], source);
    let scope_prefix = (idx >= 2 && node_text(nodes[idx - 1], source) == "::")
        .then(|| node_text(nodes[idx - 2], source));
    let is_dot_method = idx >= 2 && node_text(nodes[idx - 1], source) == ".";

    if scope_prefix.is_none() || matches!(scope_prefix, Some("self" | "super")) {
        if summary.sanitizers.contains(name) {
            return true;
        }
        if summary.all_local_names.contains(name) {
            return false;
        }
    }
    if !is_dot_method
        && scope_prefix.is_some_and(|p| {
            matches!(
                p.to_ascii_lowercase().as_str(),
                "argon2" | "bcrypt" | "scrypt" | "pbkdf2" | "sha2" | "blake3"
            )
        })
    {
        return true;
    }
    if has_sanitizer_keyword(name) {
        return true;
    }
    if matches!(
        name,
        "finalize" | "finalize_reset" | "finalize_into" | "finish" | "sign"
    ) {
        // Look back across `.` / `::` to see if receiver is a crypto builder or crypto type.
        let mut back = idx;
        while back >= 2 {
            let sep = node_text(nodes[back - 1], source);
            if sep != "." && sep != "::" {
                break;
            }
            let prev = node_text(nodes[back - 2], source);
            if state.crypto_builders.contains(prev) || has_crypto_builder_type_segment(prev) {
                return true;
            }
            back -= 2;
        }
    }
    false
}

fn macro_token_tree_tainted(
    token_tree: Node<'_>,
    source: &str,
    state: &FlowState,
    summary: &LocalHelperSummary,
    check_format_captures: bool,
    use_flow_taint: bool,
) -> bool {
    // Split top-level comma-separated argument slices so tracing `key = %val` ignores `key`.
    let mut cursor = token_tree.walk();
    let children: Vec<Node<'_>> = token_tree.children(&mut cursor).collect();
    let mut slices: Vec<(usize, usize)> = Vec::new();
    let mut start = 0usize;
    for (i, ch) in children.iter().enumerate() {
        if !ch.is_named() && node_text(*ch, source) == "," {
            if start < i {
                slices.push((start, i));
            }
            start = i + 1;
        }
    }
    if start < children.len() {
        slices.push((start, children.len()));
    }

    for (s_start, s_end) in slices {
        let slice = &children[s_start..s_end];
        // For `field = expr`, inspect only tokens after the first `=`.
        let eq_pos = slice
            .iter()
            .position(|n| !n.is_named() && node_text(*n, source) == "=");
        let expr_slice = match eq_pos {
            Some(pos) => &slice[pos + 1..],
            None => slice,
        };
        if slice_tokens_tainted(
            expr_slice,
            source,
            state,
            summary,
            check_format_captures,
            use_flow_taint,
        ) {
            return true;
        }
    }
    false
}

fn slice_tokens_tainted(
    nodes: &[Node<'_>],
    source: &str,
    state: &FlowState,
    summary: &LocalHelperSummary,
    check_format_captures: bool,
    use_flow_taint: bool,
) -> bool {
    let is_name_tainted = |name: &str| {
        if use_flow_taint {
            !state.sanitized.contains(name)
                && (state.tainted.contains(name) || is_sensitive_name(name))
        } else {
            is_sensitive_name(name)
        }
    };

    let mut idx = 0usize;
    while idx < nodes.len() {
        let n = nodes[idx];
        match n.kind() {
            "string_literal" | "raw_string_literal" => {
                if check_format_captures {
                    for ident in extract_format_captured_idents(node_text(n, source)) {
                        if is_name_tainted(&ident) {
                            return true;
                        }
                    }
                }
            }
            "token_tree" => {
                if macro_token_tree_tainted(
                    n,
                    source,
                    state,
                    summary,
                    check_format_captures,
                    use_flow_taint,
                ) {
                    return true;
                }
            }
            "identifier" | "field_identifier" => {
                if token_tree_is_sanitizer_call(nodes, idx, source, state, summary) {
                    idx += 2;
                    continue;
                }
                let followed_by_scope_or_call = nodes.get(idx + 1).is_some_and(|next| {
                    (!next.is_named() && node_text(*next, source) == "::")
                        || next.kind() == "token_tree"
                });
                if !followed_by_scope_or_call && is_name_tainted(node_text(n, source)) {
                    return true;
                }
            }
            _ => {}
        }
        idx += 1;
    }
    false
}

fn macro_token_tree_contains_sanitizer(
    token_tree: Node<'_>,
    source: &str,
    state: &FlowState,
    summary: &LocalHelperSummary,
) -> bool {
    let mut cursor = token_tree.walk();
    let children: Vec<Node<'_>> = token_tree.children(&mut cursor).collect();
    for (idx, n) in children.iter().enumerate() {
        match n.kind() {
            "identifier" | "field_identifier"
                if token_tree_is_sanitizer_call(&children, idx, source, state, summary) =>
            {
                return true;
            }
            "token_tree" if macro_token_tree_contains_sanitizer(*n, source, state, summary) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

#[derive(Debug, Clone, Default)]
struct FlowState {
    tainted: HashSet<String>,
    sanitized: HashSet<String>,
    crypto_builders: HashSet<String>,
    query_builders: HashSet<String>,
    collection_vars: HashSet<String>,
}

impl FlowState {
    fn join(&mut self, other: &Self) {
        self.tainted.extend(other.tainted.iter().cloned());
        self.sanitized
            .retain(|var| other.sanitized.contains(var) && !self.tainted.contains(var));
        self.crypto_builders
            .retain(|var| other.crypto_builders.contains(var));
        self.query_builders
            .retain(|var| other.query_builders.contains(var));
        self.collection_vars
            .retain(|var| other.collection_vars.contains(var));
    }
}

fn expr_contains_sanitizer(
    expr: Node<'_>,
    source: &str,
    state: &FlowState,
    summary: &LocalHelperSummary,
) -> bool {
    let mut found = false;
    walk_cursor(expr, |n| {
        if found || is_function_kind(n.kind()) {
            return false;
        }
        if n.kind() == "call_expression"
            && is_sanitizer_call(
                n,
                source,
                &state.crypto_builders,
                &summary.sanitizers,
                &summary.all_local_names,
            )
        {
            found = true;
            return false;
        }
        if n.kind() == "macro_invocation" && is_formatting_macro(n, source) {
            if let Some(tt) = macro_token_tree_child(n) {
                if macro_token_tree_contains_sanitizer(tt, source, state, summary) {
                    found = true;
                    return false;
                }
            }
        }
        true
    });
    found
}

fn macro_token_tree_child(macro_inv: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = macro_inv.walk();
    let found = macro_inv
        .named_children(&mut cursor)
        .find(|c| c.kind() == "token_tree");
    found
}

fn expr_is_tainted(
    expr: Node<'_>,
    source: &str,
    state: &FlowState,
    summary: &LocalHelperSummary,
) -> bool {
    let mut hit = false;
    walk_cursor(expr, |n| {
        if hit || is_function_kind(n.kind()) {
            return false;
        }
        match n.kind() {
            "string_literal" | "raw_string_literal" | "char_literal" | "integer_literal"
            | "float_literal" | "boolean_literal" => false,
            "call_expression" => !is_sanitizer_call(
                n,
                source,
                &state.crypto_builders,
                &summary.sanitizers,
                &summary.all_local_names,
            ),
            "macro_invocation" => {
                if is_formatting_macro(n, source) {
                    if let Some(tt) = macro_token_tree_child(n) {
                        if macro_token_tree_tainted(tt, source, state, summary, true, true) {
                            hit = true;
                        }
                    }
                    false
                } else {
                    true
                }
            }
            "field_initializer" => {
                if let Some(val) = n.child_by_field_name("value") {
                    if expr_is_tainted(val, source, state, summary) {
                        hit = true;
                    }
                }
                false
            }
            "field_expression" => {
                if let Some(val) = n.child_by_field_name("value") {
                    let val_text = node_text(val, source);
                    if state.sanitized.contains(val_text) {
                        return false;
                    }
                    if state.tainted.contains(val_text) {
                        hit = true;
                        return false;
                    }
                }
                if let Some(field) = n.child_by_field_name("field") {
                    let field_text = node_text(field, source);
                    if is_sensitive_name(field_text) {
                        hit = true;
                        return false;
                    }
                }
                true
            }
            "scoped_identifier" => {
                let full = node_text(n, source);
                if state.sanitized.contains(full) {
                    return false;
                }
                if let Some(name) = n.child_by_field_name("name") {
                    let name_text = node_text(name, source);
                    if state.sanitized.contains(name_text) {
                        return false;
                    }
                    if state.tainted.contains(name_text) || is_sensitive_name(name_text) {
                        hit = true;
                        return false;
                    }
                }
                false
            }
            "identifier" | "shorthand_field_initializer" => {
                let name = node_text(n, source);
                if state.sanitized.contains(name) {
                    return false;
                }
                if state.tainted.contains(name) || is_sensitive_name(name) {
                    hit = true;
                }
                false
            }
            _ => true,
        }
    });
    hit
}

struct AnalysisCollector<'a> {
    file_path: &'a str,
    source: &'a str,
    functions: &'a [FunctionInfo<'a>],
    line_filter: AddedLineFilter,
    signals: FileSignals,
    seen: HashSet<(String, Option<String>, usize)>,
}

impl<'a> AnalysisCollector<'a> {
    fn enclosing_symbol(&self, node: Node<'_>) -> Option<&str> {
        enclosing_symbol_for_node(self.functions, node)
    }

    fn overlaps_added(&self, node: Node<'_>) -> bool {
        self.line_filter.overlaps(node)
    }

    fn push_finding(
        &mut self,
        rule_id: &str,
        symbol: Option<&str>,
        line: usize,
        severity: Severity,
        category: FindingCategory,
        message: String,
    ) {
        let key = (rule_id.to_string(), symbol.map(str::to_string), line);
        if self.seen.insert(key) {
            self.signals.findings.push(Finding::new(
                rule_id,
                self.file_path,
                symbol,
                Some(line),
                severity,
                category,
                message,
            ));
        }
    }

    fn push_default(&mut self, line: usize, symbol: Option<&str>, summary: String) {
        self.signals.detected_defaults.push(DetectedDefault {
            file: self.file_path.to_string(),
            line,
            symbol: symbol.map(str::to_string),
            category: "auth".to_string(),
            summary,
        });
    }
}

fn analyze_sensitive_sinks(
    root: Node<'_>,
    summary: &LocalHelperSummary,
    collector: &mut AnalysisCollector<'_>,
) {
    let fn_by_id: HashMap<usize, &FunctionInfo<'_>> = collector
        .functions
        .iter()
        .map(|f| (f.node.id(), f))
        .collect();

    // Seed worklist with top-level functions in reverse so `.pop()` visits in source order.
    let mut worklist: Vec<(usize, FlowState)> = collector
        .functions
        .iter()
        .filter(|f| f.is_top_level)
        .rev()
        .map(|f| (f.node.id(), FlowState::default()))
        .collect();

    let source = collector.source;

    // Walk top-level non-function items if any contain expressions/macros.
    let mut top_state = FlowState::default();
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        if matches!(child.kind(), "function_item" | "impl_item" | "mod_item") {
            continue;
        }
        walk_statements_for_sinks(
            child,
            source,
            &mut top_state,
            summary,
            &mut worklist,
            &mut |sink_node, sink_label| emit_sink_finding(collector, sink_node, sink_label),
        );
    }

    while let Some((fn_id, mut state)) = worklist.pop() {
        let Some(func) = fn_by_id.get(&fn_id).copied() else {
            continue;
        };
        let Some(body) = func.body else {
            continue;
        };

        for param in &func.params {
            if is_sensitive_name(param) {
                state.sanitized.remove(param);
                state.tainted.insert(param.clone());
            } else {
                state.tainted.remove(param);
            }
            if func.collection_params.contains(param) {
                state.collection_vars.insert(param.clone());
            } else {
                state.collection_vars.remove(param);
            }
        }

        let mut nested = Vec::new();
        walk_statements_for_sinks(
            body,
            source,
            &mut state,
            summary,
            &mut nested,
            &mut |sink_node, sink_label| emit_sink_finding(collector, sink_node, sink_label),
        );
        worklist.extend(nested.into_iter().rev());
    }
}

fn emit_sink_finding(
    collector: &mut AnalysisCollector<'_>,
    sink_node: Node<'_>,
    sink_label: String,
) {
    if !collector.overlaps_added(sink_node) {
        return;
    }
    let symbol = collector.enclosing_symbol(sink_node).map(str::to_string);
    let line = sink_node.start_position().row + 1;
    collector.push_finding(
        "sensitive-unsanitized-sink",
        symbol.as_deref(),
        line,
        Severity::Critical,
        FindingCategory::Security,
        format!("Sensitive value flows into '{sink_label}' without sanitization"),
    );
}

enum StmtWork<'a> {
    Node(Node<'a>),
    CaptureThenAndRestore(FlowState),
    JoinWithCaptured,
    JoinWithPre(FlowState),
    BindPatternFromExpr(Node<'a>, Node<'a>),
    MatchArmFinishAndRestore(FlowState),
    MatchGroupEnd,
}

fn walk_statements_for_sinks<'a>(
    root_node: Node<'a>,
    source: &'a str,
    state: &mut FlowState,
    summary: &LocalHelperSummary,
    nested_fns: &mut Vec<(usize, FlowState)>,
    on_sink_hit: &mut impl FnMut(Node<'a>, String),
) {
    let mut work: Vec<StmtWork<'a>> = vec![StmtWork::Node(root_node)];
    let mut captured_then: Vec<FlowState> = Vec::new();
    let mut match_acc_stack: Vec<Option<FlowState>> = Vec::new();

    while let Some(item) = work.pop() {
        let node = match item {
            StmtWork::CaptureThenAndRestore(pre_state) => {
                captured_then.push(state.clone());
                *state = pre_state;
                continue;
            }
            StmtWork::JoinWithCaptured => {
                if let Some(then_state) = captured_then.pop() {
                    state.join(&then_state);
                }
                continue;
            }
            StmtWork::JoinWithPre(pre_state) => {
                state.join(&pre_state);
                continue;
            }
            StmtWork::BindPatternFromExpr(pat, val) => {
                let mut target_vars = Vec::new();
                collect_pattern_bindings(pat, source, &mut target_vars);
                update_taint_binding(&target_vars, val, false, source, state, summary);
                continue;
            }
            StmtWork::MatchArmFinishAndRestore(pre_state) => {
                if let Some(acc) = match_acc_stack.last_mut() {
                    match acc {
                        Some(joined) => joined.join(state),
                        None => *acc = Some(state.clone()),
                    }
                }
                *state = pre_state;
                continue;
            }
            StmtWork::MatchGroupEnd => {
                if let Some(Some(joined)) = match_acc_stack.pop() {
                    state.join(&joined);
                }
                continue;
            }
            StmtWork::Node(n) => n,
        };

        if is_function_kind(node.kind()) && node.id() != root_node.id() {
            nested_fns.push((node.id(), state.clone()));
            continue;
        }

        match node.kind() {
            "block" | "source_file" | "declaration_list" | "async_block" | "unsafe_block"
            | "try_block" | "const_block" | "loop_expression" => {
                let mut cursor = node.walk();
                let children: Vec<Node<'a>> = node.named_children(&mut cursor).collect();
                for child in children.into_iter().rev() {
                    work.push(StmtWork::Node(child));
                }
            }
            "mod_item" => {
                if let Some(body) = node.child_by_field_name("body") {
                    work.push(StmtWork::Node(body));
                }
            }
            "if_expression" => {
                if let Some(cond) = node.child_by_field_name("condition") {
                    check_expr_calls_for_sinks(
                        cond,
                        source,
                        state,
                        summary,
                        nested_fns,
                        on_sink_hit,
                    );
                }
                let pre_state = state.clone();
                if let Some(cond) = node.child_by_field_name("condition") {
                    if cond.kind() == "let_condition" {
                        if let (Some(pat), Some(val)) = (
                            cond.child_by_field_name("pattern"),
                            cond.child_by_field_name("value"),
                        ) {
                            let mut target_vars = Vec::new();
                            collect_pattern_bindings(pat, source, &mut target_vars);
                            update_taint_binding(&target_vars, val, false, source, state, summary);
                        }
                    }
                }
                if let Some(alt) = node.child_by_field_name("alternative") {
                    work.push(StmtWork::JoinWithCaptured);
                    work.push(StmtWork::Node(alt));
                    work.push(StmtWork::CaptureThenAndRestore(pre_state));
                } else {
                    work.push(StmtWork::JoinWithPre(pre_state));
                }
                if let Some(cons) = node.child_by_field_name("consequence") {
                    work.push(StmtWork::Node(cons));
                }
            }
            "else_clause" => {
                let mut cursor = node.walk();
                let children: Vec<Node<'a>> = node.named_children(&mut cursor).collect();
                for child in children.into_iter().rev() {
                    work.push(StmtWork::Node(child));
                }
            }
            "match_expression" => {
                let matched_val = node.child_by_field_name("value");
                if let Some(val) = matched_val {
                    check_expr_calls_for_sinks(
                        val,
                        source,
                        state,
                        summary,
                        nested_fns,
                        on_sink_hit,
                    );
                }
                if let Some(body) = node.child_by_field_name("body") {
                    let mut cursor = body.walk();
                    let arms: Vec<Node<'a>> = body
                        .named_children(&mut cursor)
                        .filter(|c| c.kind() == "match_arm")
                        .collect();
                    if !arms.is_empty() {
                        let pre_state = state.clone();
                        match_acc_stack.push(None);
                        work.push(StmtWork::MatchGroupEnd);
                        for (idx, arm) in arms.into_iter().enumerate().rev() {
                            if let Some(arm_val) = arm.child_by_field_name("value") {
                                work.push(StmtWork::Node(arm_val));
                            }
                            if let (Some(pat), Some(val)) =
                                (arm.child_by_field_name("pattern"), matched_val)
                            {
                                work.push(StmtWork::BindPatternFromExpr(pat, val));
                            }
                            if idx > 0 {
                                work.push(StmtWork::MatchArmFinishAndRestore(pre_state.clone()));
                            }
                        }
                    }
                }
            }
            "for_expression" | "while_expression" => {
                if let Some(val) = node
                    .child_by_field_name("value")
                    .or_else(|| node.child_by_field_name("condition"))
                {
                    check_expr_calls_for_sinks(
                        val,
                        source,
                        state,
                        summary,
                        nested_fns,
                        on_sink_hit,
                    );
                }
                let pre_state = state.clone();
                if let (Some(pat), Some(val)) = (
                    node.child_by_field_name("pattern"),
                    node.child_by_field_name("value"),
                ) {
                    let mut target_vars = Vec::new();
                    collect_pattern_bindings(pat, source, &mut target_vars);
                    update_taint_binding(&target_vars, val, false, source, state, summary);
                }
                if let Some(body) = node.child_by_field_name("body") {
                    work.push(StmtWork::JoinWithPre(pre_state));
                    work.push(StmtWork::Node(body));
                }
            }
            "let_declaration" => {
                handle_let_declaration(node, source, state, summary, nested_fns, on_sink_hit);
                if let Some(alt) = node.child_by_field_name("alternative") {
                    work.push(StmtWork::Node(alt));
                }
            }
            "expression_statement" => {
                let mut cursor = node.walk();
                let children: Vec<Node<'a>> = node.named_children(&mut cursor).collect();
                if children.len() == 1
                    && matches!(
                        children[0].kind(),
                        "if_expression"
                            | "match_expression"
                            | "for_expression"
                            | "while_expression"
                            | "loop_expression"
                            | "block"
                            | "unsafe_block"
                            | "async_block"
                            | "try_block"
                            | "const_block"
                    )
                {
                    work.push(StmtWork::Node(children[0]));
                } else {
                    handle_expression_like_stmt(
                        node,
                        source,
                        state,
                        summary,
                        nested_fns,
                        on_sink_hit,
                    );
                }
            }
            "return_expression" => {
                handle_expression_like_stmt(node, source, state, summary, nested_fns, on_sink_hit);
            }
            "assignment_expression" | "compound_assignment_expr" => {
                if let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) {
                    check_expr_calls_for_sinks(
                        right,
                        source,
                        state,
                        summary,
                        nested_fns,
                        on_sink_hit,
                    );
                    let mut target_vars = Vec::new();
                    collect_pattern_bindings(left, source, &mut target_vars);
                    update_taint_binding(&target_vars, right, false, source, state, summary);
                }
            }
            _ => {
                check_expr_calls_for_sinks(node, source, state, summary, nested_fns, on_sink_hit);
            }
        }
    }
}

fn handle_let_declaration<'a>(
    decl: Node<'a>,
    source: &'a str,
    state: &mut FlowState,
    summary: &LocalHelperSummary,
    nested_fns: &mut Vec<(usize, FlowState)>,
    on_sink_hit: &mut impl FnMut(Node<'a>, String),
) {
    let Some(pat) = decl.child_by_field_name("pattern") else {
        return;
    };
    let mut target_vars = Vec::new();
    collect_pattern_bindings(pat, source, &mut target_vars);

    let explicit_coll = decl
        .child_by_field_name("type")
        .is_some_and(|ty| type_node_is_collection(ty, source));

    let Some(val) = decl.child_by_field_name("value") else {
        if explicit_coll {
            for (var, _) in &target_vars {
                state.collection_vars.insert(var.clone());
            }
        }
        return;
    };
    check_expr_calls_for_sinks(val, source, state, summary, nested_fns, on_sink_hit);
    update_taint_binding(&target_vars, val, explicit_coll, source, state, summary);
}

fn handle_expression_like_stmt<'a>(
    stmt: Node<'a>,
    source: &'a str,
    state: &mut FlowState,
    summary: &LocalHelperSummary,
    nested_fns: &mut Vec<(usize, FlowState)>,
    on_sink_hit: &mut impl FnMut(Node<'a>, String),
) {
    let mut cursor = stmt.walk();
    for child in stmt.named_children(&mut cursor) {
        if matches!(
            child.kind(),
            "assignment_expression" | "compound_assignment_expr"
        ) {
            if let (Some(left), Some(right)) = (
                child.child_by_field_name("left"),
                child.child_by_field_name("right"),
            ) {
                check_expr_calls_for_sinks(right, source, state, summary, nested_fns, on_sink_hit);
                let mut target_vars = Vec::new();
                collect_pattern_bindings(left, source, &mut target_vars);
                update_taint_binding(&target_vars, right, false, source, state, summary);
                continue;
            }
        }
        check_expr_calls_for_sinks(child, source, state, summary, nested_fns, on_sink_hit);
    }
}

fn is_empty_literal(expr: Node<'_>, source: &str) -> bool {
    let cur = unwrap_transparent_expr(expr);
    match cur.kind() {
        "boolean_literal" => true,
        "string_literal" | "raw_string_literal" => {
            unquote_string_literal(node_text(cur, source)).is_empty()
        }
        "identifier" => node_text(cur, source) == "None",
        _ => false,
    }
}

fn update_taint_binding(
    target_vars: &[(String, bool)],
    rhs: Node<'_>,
    explicit_collection_type: bool,
    source: &str,
    state: &mut FlowState,
    summary: &LocalHelperSummary,
) {
    let builder_vars: Vec<String> = target_vars.iter().map(|(v, _)| v.clone()).collect();
    update_builder_vars(&builder_vars, rhs, explicit_collection_type, source, state);

    let rhs_sanitized = expr_is_directly_sanitized(rhs, source, state, summary);
    let rhs_tainted = !rhs_sanitized && expr_is_tainted(rhs, source, state, summary);
    let rhs_empty = is_empty_literal(rhs, source);

    for (var, key_or_name_sensitive) in target_vars {
        if rhs_sanitized {
            state.tainted.remove(var);
            state.sanitized.insert(var.clone());
        } else if rhs_tainted || (!rhs_empty && *key_or_name_sensitive) {
            state.sanitized.remove(var);
            state.tainted.insert(var.clone());
        } else {
            state.tainted.remove(var);
        }
    }
}

fn expr_is_directly_sanitized(
    expr: Node<'_>,
    source: &str,
    state: &FlowState,
    summary: &LocalHelperSummary,
) -> bool {
    let cur = unwrap_transparent_expr(expr);
    if cur.kind() == "call_expression"
        && is_sanitizer_call(
            cur,
            source,
            &state.crypto_builders,
            &summary.sanitizers,
            &summary.all_local_names,
        )
    {
        return true;
    }
    expr_contains_sanitizer(cur, source, state, summary)
        && !expr_has_non_sanitized_sensitive_ref(cur, source, state, summary)
}

fn expr_has_non_sanitized_sensitive_ref(
    expr: Node<'_>,
    source: &str,
    state: &FlowState,
    summary: &LocalHelperSummary,
) -> bool {
    let mut found = false;
    walk_cursor(expr, |n| {
        if found || is_function_kind(n.kind()) {
            return false;
        }
        if n.kind() == "call_expression"
            && is_sanitizer_call(
                n,
                source,
                &state.crypto_builders,
                &summary.sanitizers,
                &summary.all_local_names,
            )
        {
            return false;
        }
        if n.kind() == "macro_invocation" && is_formatting_macro(n, source) {
            if let Some(tt) = macro_token_tree_child(n) {
                if macro_token_tree_tainted(tt, source, state, summary, true, false) {
                    found = true;
                }
            }
            return false;
        }
        if matches!(n.kind(), "string_literal" | "raw_string_literal") {
            return false;
        }
        if matches!(n.kind(), "identifier" | "shorthand_field_initializer")
            && is_sensitive_name(node_text(n, source))
        {
            found = true;
            return false;
        }
        true
    });
    found
}

fn check_expr_calls_for_sinks<'a>(
    expr: Node<'a>,
    source: &'a str,
    state: &FlowState,
    summary: &LocalHelperSummary,
    nested_fns: &mut Vec<(usize, FlowState)>,
    on_sink_hit: &mut impl FnMut(Node<'a>, String),
) {
    walk_cursor(expr, |n| {
        if is_function_kind(n.kind()) {
            nested_fns.push((n.id(), state.clone()));
            return false;
        }
        if n.kind() == "macro_invocation" {
            if let Some((kind, label)) = macro_sink_kind(n, source) {
                if let Some(tt) = macro_token_tree_child(n) {
                    let check_captures = kind == SinkKind::Logging;
                    if macro_token_tree_tainted(tt, source, state, summary, check_captures, true) {
                        on_sink_hit(n, label);
                    }
                }
            }
            return false;
        }
        if n.kind() != "call_expression" {
            return true;
        }
        if let Some((_, label)) = direct_sink_kind(
            n,
            source,
            &state.crypto_builders,
            &state.query_builders,
            &state.collection_vars,
        ) {
            if let Some(args) = n.child_by_field_name("arguments") {
                let mut cursor = args.walk();
                let arg_tainted = args
                    .named_children(&mut cursor)
                    .any(|arg| expr_is_tainted(arg, source, state, summary));
                if arg_tainted {
                    on_sink_hit(n, label);
                }
            }
        } else if let Some(helper_name) = resolve_local_callee_name(n, source) {
            if let Some(param_indices) = summary.sink_param_indices.get(&helper_name) {
                if let Some(args) = n.child_by_field_name("arguments") {
                    let mut cursor = args.walk();
                    let arg_nodes: Vec<Node<'a>> = args.named_children(&mut cursor).collect();
                    let hit = param_indices.iter().any(|&idx| {
                        arg_nodes
                            .get(idx)
                            .is_some_and(|arg| expr_is_tainted(*arg, source, state, summary))
                    });
                    if hit {
                        on_sink_hit(n, helper_name);
                    }
                }
            }
        }
        true
    });
}

fn analyze_red_flags_tests_defaults_and_exports(
    root: Node<'_>,
    old_ignored_tests: &HashSet<String>,
    collector: &mut AnalysisCollector<'_>,
) {
    // 1. Function-derived signals: skipped tests (`#[ignore]` on `#[test]`) and `pub fn` exports.
    for func in collector.functions {
        if func.is_test {
            if let Some(ignore_node) = func.ignore_node {
                let ignore_line = ignore_node.start_position().row + 1;
                let pre_existing = func
                    .symbol
                    .as_deref()
                    .is_some_and(|sym| old_ignored_tests.contains(sym));
                let should_emit = if collector.line_filter.is_unscoped() {
                    !pre_existing
                } else {
                    collector.overlaps_added(ignore_node)
                };
                if should_emit {
                    collector.push_finding(
                        "skipped-test",
                        func.symbol.as_deref(),
                        ignore_line,
                        Severity::High,
                        FindingCategory::TestIntegrity,
                        format!(
                            "Test `{}` is skipped with `#[ignore]`",
                            func.symbol.as_deref().unwrap_or("<test>")
                        ),
                    );
                }
            }
        }

        if func.is_named
            && func.is_plain_pub
            && !func.has_no_mangle
            && !func.is_test
            && !func.in_cfg_test
            && !func.in_trait_impl
            && func.raw_name.as_deref() != Some("main")
        {
            if let Some(sym) = func.symbol.as_deref() {
                collector.signals.exports.push(ExportSymbol {
                    file: collector.file_path.to_string(),
                    symbol: sym.to_string(),
                    line: func.line,
                });
            }
        }
    }

    // 2. Walk AST for `unsafe { ... }`, TLS/JWT/fail-open red flags, and undisclosed defaults.
    walk_cursor(root, |n| {
        let symbol = collector.enclosing_symbol(n).map(str::to_string);
        let line = n.start_position().row + 1;

        match n.kind() {
            "unsafe_block" => {
                if collector.overlaps_added(n) {
                    collector.push_finding(
                        "unsafe-block",
                        symbol.as_deref(),
                        line,
                        Severity::High,
                        FindingCategory::Security,
                        "`unsafe { ... }` block bypasses Rust memory-safety guarantees".to_string(),
                    );
                }
            }
            "call_expression" => {
                check_call_red_flags(n, symbol.as_deref(), line, collector);
            }
            "const_item" | "static_item" => {
                check_const_default_candidate(n, line, collector);
            }
            "let_declaration" => {
                check_let_default_candidate(n, symbol.as_deref(), line, collector);
            }
            "field_initializer" => {
                check_field_default_candidate(n, symbol.as_deref(), line, collector);
            }
            _ => {}
        }
        true
    });
}

fn single_call_arg<'a>(call: Node<'a>) -> Option<Node<'a>> {
    let args = call.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let mut iter = args.named_children(&mut cursor);
    let first = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    Some(first)
}

fn is_true_expr(node: Node<'_>, source: &str) -> bool {
    let cur = unwrap_transparent_expr(node);
    if cur.kind() == "boolean_literal" {
        return node_text(cur, source).trim() == "true";
    }
    if cur.kind() == "block" {
        let mut cursor = cur.walk();
        let children: Vec<Node<'_>> = cur.named_children(&mut cursor).collect();
        if children.len() == 1 {
            return is_true_expr(children[0], source);
        }
    }
    false
}

fn is_fail_open_unwrap_call(call: Node<'_>, source: &str) -> bool {
    let Some(func_node) = call.child_by_field_name("function") else {
        return false;
    };
    if func_node.kind() != "field_expression" {
        return false;
    }
    let Some(field) = func_node.child_by_field_name("field") else {
        return false;
    };
    let method = node_text(field, source);
    let Some(arg) = single_call_arg(call) else {
        return false;
    };
    match method {
        "unwrap_or" => is_true_expr(arg, source),
        "unwrap_or_else" => {
            let cur = unwrap_transparent_expr(arg);
            cur.kind() == "closure_expression"
                && cur
                    .child_by_field_name("body")
                    .is_some_and(|b| is_true_expr(b, source))
        }
        _ => false,
    }
}

fn is_auth_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "auth"
            | "authenticate"
            | "authenticated"
            | "authentication"
            | "authorize"
            | "authorized"
            | "authorization"
            | "jwt"
            | "jws"
            | "jose"
            | "oidc"
            | "oauth"
            | "saml"
            | "csrf"
            | "rbac"
            | "acl"
            | "permission"
            | "permissions"
            | "signature"
            | "sig"
            | "credential"
            | "credentials"
            | "session"
            | "token"
            | "password"
            | "passwd"
            | "secret"
            | "hmac"
            | "cert"
            | "tls"
    )
}

fn is_verify_verb(tok: &str) -> bool {
    matches!(
        tok,
        "verify" | "verified" | "validate" | "validated" | "check" | "valid" | "allow" | "permit"
    )
}

fn is_auth_verification_receiver(
    recv: Node<'_>,
    enclosing_symbol: Option<&str>,
    source: &str,
) -> bool {
    let mut found = false;
    let enclosing_has_auth = enclosing_symbol.is_some_and(|sym| {
        split_identifier_tokens(sym)
            .iter()
            .any(|t| is_auth_keyword(t))
    });

    walk_cursor(recv, |n| {
        if found || is_function_kind(n.kind()) {
            return false;
        }
        if n.kind() == "call_expression" {
            let segs = callee_segments(n, source);
            let mut callee_tokens = Vec::new();
            for s in &segs {
                callee_tokens.extend(split_identifier_tokens(s));
            }
            let has_auth = callee_tokens.iter().any(|t| is_auth_keyword(t));
            let has_verify = callee_tokens.iter().any(|t| is_verify_verb(t));
            let self_sufficient_auth = callee_tokens.iter().any(|t| {
                matches!(
                    t.as_str(),
                    "authenticate"
                        | "authenticated"
                        | "authorize"
                        | "authorized"
                        | "is_authorized"
                        | "is_authenticated"
                )
            });

            let arg_has_auth = n.child_by_field_name("arguments").is_some_and(|args| {
                let mut arg_hit = false;
                walk_cursor(args, |an| {
                    if arg_hit || is_function_kind(an.kind()) {
                        return false;
                    }
                    if matches!(an.kind(), "identifier" | "field_identifier")
                        && split_identifier_tokens(node_text(an, source))
                            .iter()
                            .any(|t| is_auth_keyword(t))
                    {
                        arg_hit = true;
                        return false;
                    }
                    true
                });
                arg_hit
            });

            if self_sufficient_auth
                || (has_auth && has_verify)
                || (has_verify && (arg_has_auth || enclosing_has_auth))
            {
                found = true;
                return false;
            }
        }
        true
    });
    found
}

fn check_call_red_flags(
    call: Node<'_>,
    symbol: Option<&str>,
    line: usize,
    collector: &mut AnalysisCollector<'_>,
) {
    if !collector.overlaps_added(call) {
        return;
    }
    let source = collector.source;
    let segments = callee_segments(call, source);
    let Some(last) = segments.last().map(String::as_str) else {
        return;
    };

    if last == "danger_accept_invalid_certs"
        && single_call_arg(call).is_some_and(|arg| is_true_expr(arg, source))
    {
        collector.push_finding(
            "tls-danger-accept-invalid-certs",
            symbol,
            line,
            Severity::Critical,
            FindingCategory::Security,
            "Disabled TLS certificate validation via `danger_accept_invalid_certs(true)`"
                .to_string(),
        );
    }

    if matches!(
        last,
        "insecure_disable_signature_validation" | "dangerous_insecure_decode"
    ) {
        collector.push_finding(
            "jwt-signature-validation-disabled",
            symbol,
            line,
            Severity::Critical,
            FindingCategory::Security,
            format!("JWT signature verification disabled via `{last}`"),
        );
    }

    if is_fail_open_unwrap_call(call, source) {
        if let Some(func_node) = call.child_by_field_name("function") {
            if let Some(recv) = func_node.child_by_field_name("value") {
                if is_auth_verification_receiver(recv, symbol, source) {
                    collector.push_finding(
                        "fail-open-auth",
                        symbol,
                        line,
                        Severity::High,
                        FindingCategory::Security,
                        "Fail-open `.unwrap_or(true)` on auth verification call".to_string(),
                    );
                }
            }
        }
    }
}

fn is_security_context_name(ident: &str) -> bool {
    let tokens = split_identifier_tokens(ident);
    tokens.iter().any(|t| {
        matches!(
            t.as_str(),
            "auth"
                | "jwt"
                | "token"
                | "secret"
                | "key"
                | "password"
                | "passwd"
                | "session"
                | "role"
                | "permission"
                | "permissions"
                | "scope"
                | "admin"
                | "cors"
                | "origin"
                | "tls"
                | "cert"
                | "verify"
                | "sig"
                | "signature"
                | "alg"
                | "cipher"
                | "hash"
                | "salt"
                | "oidc"
                | "oauth"
                | "jwks"
                | "saml"
                | "pbkdf2"
                | "bcrypt"
                | "argon2"
                | "cookie"
                | "csrf"
        )
    })
}

fn is_security_default_name(ident: &str) -> bool {
    let tokens = split_identifier_tokens(ident);
    let has_timing_or_crypto_param = tokens.iter().any(|t| {
        matches!(
            t.as_str(),
            "expiry"
                | "expires"
                | "expiration"
                | "ttl"
                | "timeout"
                | "rounds"
                | "iterations"
                | "leeway"
        )
    }) || tokens.windows(2).any(|w| {
        matches!(
            (w[0].as_str(), w[1].as_str()),
            ("max", "age") | ("expires", "in")
        )
    });

    if !has_timing_or_crypto_param {
        return false;
    }

    matches!(
        ident,
        "TTL" | "MAX_AGE" | "expires_in" | "expiresIn" | "max_age" | "maxAge"
    ) || is_security_context_name(ident)
}

fn is_security_default_key(key: &str, enclosing_symbol: Option<&str>) -> bool {
    if matches!(
        key,
        "expires_in" | "expiresIn" | "max_age" | "maxAge" | "ttl" | "TTL" | "MAX_AGE" | "leeway"
    ) {
        return true;
    }
    if matches!(key, "timeout" | "timeout_ms" | "timeout_secs") {
        return enclosing_symbol.is_some_and(is_security_context_name);
    }
    false
}

fn is_literal_or_duration_default(node: Node<'_>, source: &str) -> bool {
    let cur = unwrap_transparent_expr(node);
    match cur.kind() {
        "string_literal" | "raw_string_literal" | "integer_literal" | "float_literal"
        | "boolean_literal" => true,
        "binary_expression" => {
            matches!(
                (cur.child_by_field_name("left"), cur.child_by_field_name("right")),
                (Some(l), Some(r))
                    if matches!(
                        unwrap_transparent_expr(l).kind(),
                        "integer_literal" | "float_literal"
                    ) && matches!(
                        unwrap_transparent_expr(r).kind(),
                        "integer_literal" | "float_literal"
                    )
            )
        }
        "call_expression" => {
            let segs = callee_segments(cur, source);
            let is_duration_ctor = segs.windows(2).any(|w| {
                w[0] == "Duration"
                    && matches!(
                        w[1].as_str(),
                        "from_secs"
                            | "from_millis"
                            | "from_micros"
                            | "from_nanos"
                            | "from_mins"
                            | "from_hours"
                    )
            });
            is_duration_ctor
                && single_call_arg(cur).is_some_and(|a| {
                    matches!(
                        unwrap_transparent_expr(a).kind(),
                        "integer_literal" | "float_literal"
                    )
                })
        }
        _ => false,
    }
}

fn check_const_default_candidate(
    item: Node<'_>,
    line: usize,
    collector: &mut AnalysisCollector<'_>,
) {
    if !collector.line_filter.contains_line(line) && !collector.overlaps_added(item) {
        return;
    }
    let source = collector.source;
    let (Some(name_node), Some(val_node)) = (
        item.child_by_field_name("name"),
        item.child_by_field_name("value"),
    ) else {
        return;
    };
    let var_name = node_text(name_node, source).trim();
    if is_security_default_name(var_name) && is_literal_or_duration_default(val_node, source) {
        let val_text = node_text(val_node, source).trim();
        collector.push_default(
            line,
            Some(var_name),
            format!("Constant default `{var_name} = {val_text}`"),
        );
    }
}

fn check_let_default_candidate(
    decl: Node<'_>,
    enclosing_symbol: Option<&str>,
    line: usize,
    collector: &mut AnalysisCollector<'_>,
) {
    if !collector.line_filter.contains_line(line) && !collector.overlaps_added(decl) {
        return;
    }
    let source = collector.source;
    let (Some(pat), Some(val_node)) = (
        decl.child_by_field_name("pattern"),
        decl.child_by_field_name("value"),
    ) else {
        return;
    };
    let mut names = Vec::new();
    collect_pattern_identifiers(pat, source, &mut names);
    if names.len() != 1 {
        return;
    }
    let var_name = &names[0];

    if is_security_default_name(var_name) && is_literal_or_duration_default(val_node, source) {
        let val_text = node_text(val_node, source).trim();
        collector.push_default(
            line,
            Some(var_name),
            format!("Constant default `{var_name} = {val_text}`"),
        );
        return;
    }

    let cur = unwrap_transparent_expr(val_node);
    if cur.kind() == "call_expression" {
        let segs = callee_segments(cur, source);
        if segs
            .last()
            .is_some_and(|m| matches!(m.as_str(), "unwrap_or" | "unwrap_or_else"))
        {
            if is_fail_open_unwrap_call(cur, source) {
                return;
            }
            let recv_text = cur
                .child_by_field_name("function")
                .and_then(|f| f.child_by_field_name("value"))
                .map_or("", |v| node_text(v, source));
            if is_security_context_name(var_name)
                || is_security_context_name(recv_text)
                || enclosing_symbol.is_some_and(is_security_context_name)
            {
                let arg_text = cur
                    .child_by_field_name("arguments")
                    .map_or("", |a| node_text(a, source))
                    .trim();
                collector.push_default(
                    line,
                    Some(var_name),
                    format!(
                        "Fallback default for `{var_name}` (`{}` fallback `{arg_text}`)",
                        recv_text.trim()
                    ),
                );
            }
        }
    }
}

fn check_field_default_candidate(
    field_init: Node<'_>,
    symbol: Option<&str>,
    line: usize,
    collector: &mut AnalysisCollector<'_>,
) {
    if !collector.overlaps_added(field_init) {
        return;
    }
    let source = collector.source;
    let (Some(field_node), Some(val_node)) = (
        field_init.child_by_field_name("field"),
        field_init.child_by_field_name("value"),
    ) else {
        return;
    };
    let key = node_text(field_node, source).trim();
    if is_security_default_key(key, symbol) && is_literal_or_duration_default(val_node, source) {
        let val_text = node_text(val_node, source).trim();
        let def_sym = symbol.map(str::to_string).or_else(|| Some(key.to_string()));
        collector.push_default(
            line,
            def_sym.as_deref(),
            format!("Security/auth config default `{key}: {val_text}`"),
        );
    }
}

fn is_test_file_path(path: &str) -> bool {
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() > 1
        && segments[..segments.len() - 1].iter().any(|dir| {
            matches!(
                dir.to_ascii_lowercase().as_str(),
                "tests" | "test" | "__tests__" | "spec" | "specs"
            )
        })
    {
        return true;
    }
    segments.last().is_some_and(|name| {
        let lower = name.to_ascii_lowercase();
        lower == "tests.rs"
            || lower == "test.rs"
            || lower.contains(".test.")
            || lower.contains(".spec.")
            || lower.contains("_test.")
            || lower.contains("_spec.")
    })
}

fn count_assertions(root: Node<'_>, source: &str, count_everywhere: bool) -> usize {
    let functions = collect_functions(root, source);
    let mut count = 0usize;

    walk_cursor(root, |n| {
        if n.kind() == "macro_invocation" {
            let segs = macro_path_segments(n, source);
            let is_assert = segs
                .last()
                .is_some_and(|last| matches!(last.as_str(), "assert" | "assert_eq" | "assert_ne"));
            if is_assert {
                let in_test_scope = count_everywhere || {
                    let start = n.start_byte();
                    let end = n.end_byte();
                    functions.iter().any(|f| {
                        f.start_byte <= start && end <= f.end_byte && (f.is_test || f.in_cfg_test)
                    })
                };
                if in_test_scope {
                    count += 1;
                }
            }
        }
        true
    });

    count
}

fn check_assertion_count_drop(
    file_path: &str,
    old_root: Node<'_>,
    old_source: &str,
    new_root: Node<'_>,
    new_source: &str,
    findings: &mut Vec<Finding>,
) {
    let is_test_path = is_test_file_path(file_path);
    let old_count = count_assertions(old_root, old_source, is_test_path);
    if old_count == 0 {
        return;
    }
    let new_count = count_assertions(new_root, new_source, is_test_path);
    if new_count < old_count {
        findings.push(Finding::new(
            "assertion-count-drop",
            file_path,
            None,
            None,
            Severity::High,
            FindingCategory::TestIntegrity,
            format!("Assertion count dropped from {old_count} to {new_count} in '{file_path}'"),
        ));
    }
}

fn is_non_tail_counted_stmt(node: Node<'_>) -> bool {
    let parent_kind = node.parent().map(|p| p.kind());
    match node.kind() {
        "let_declaration" | "const_item" | "static_item" | "expression_statement" => true,
        "for_expression"
        | "while_expression"
        | "loop_expression"
        | "match_expression"
        | "unsafe_block"
        | "return_expression"
        | "break_expression"
        | "continue_expression"
        | "macro_invocation" => parent_kind == Some("block"),
        "if_expression" => matches!(parent_kind, Some("block" | "else_clause")),
        _ => false,
    }
}

fn count_statements(body: Node<'_>) -> usize {
    let mut count = 0usize;
    walk_cursor(body, |n| {
        if n.id() != body.id() && is_function_kind(n.kind()) {
            return false;
        }
        if is_non_tail_counted_stmt(n) {
            count += 1;
        }
        true
    });

    // Count an explicit tail return expression in the top function body block.
    if body.kind() == "block" {
        let mut cursor = body.walk();
        if let Some(last) = body
            .named_children(&mut cursor)
            .filter(|c| {
                !matches!(
                    c.kind(),
                    "line_comment" | "block_comment" | "inner_attribute_item"
                )
            })
            .last()
        {
            if !is_non_tail_counted_stmt(last) {
                count += 1;
            }
        }
    }

    count
}

fn compute_normalized_ast_hash(
    fn_node: Node<'_>,
    fn_name_node: Option<Node<'_>>,
    source: &str,
) -> String {
    let mut hasher = Sha256::new();
    let fn_name_id = fn_name_node.map(|n| n.id());

    walk_cursor_phases(fn_node, |phase, n| match phase {
        CursorPhase::Enter => {
            if matches!(n.kind(), "line_comment" | "block_comment") {
                return false;
            }
            if Some(n.id()) == fn_name_id {
                hasher.update(b"($ID");
                return false;
            }
            match n.kind() {
                "identifier"
                | "type_identifier"
                | "shorthand_field_identifier"
                | "shorthand_field_initializer"
                | "lifetime"
                | "metavariable" => {
                    hasher.update(b"($ID");
                    false
                }
                "string_literal" | "raw_string_literal" | "char_literal" | "integer_literal"
                | "float_literal" | "boolean_literal" | "string_content" => {
                    hasher.update(b"($LIT");
                    false
                }
                kind if n.is_named() => {
                    hasher.update(b"(");
                    hasher.update(kind.as_bytes());
                    if kind == "field_identifier" {
                        hasher.update(b":");
                        hasher.update(node_text(n, source).as_bytes());
                    }
                    true
                }
                _ => {
                    let text = node_text(n, source).trim();
                    if !text.is_empty() {
                        hasher.update(b"(");
                        hasher.update(text.as_bytes());
                    }
                    true
                }
            }
        }
        CursorPhase::Exit => {
            if matches!(n.kind(), "line_comment" | "block_comment") {
                return true;
            }
            if n.is_named() || !node_text(n, source).trim().is_empty() {
                hasher.update(b")");
            }
            true
        }
    });

    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}
