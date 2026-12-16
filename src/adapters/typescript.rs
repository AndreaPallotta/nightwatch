use std::collections::{HashMap, HashSet};
use std::path::Path;

use sha2::{Digest, Sha256};
use tree_sitter::{Language, Node, Parser, Tree};

use crate::adapter::{
    DetectedDefault, ExportSymbol, FileAnalysisContext, FileSignals, FunctionFingerprint,
    LanguageAdapter,
};
use crate::model::{Finding, FindingCategory, Severity};

/// Tree-sitter backed Tier-1 adapter for TypeScript, TSX, JavaScript, JSX, MJS, and CJS files.
#[derive(Debug, Default, Clone, Copy)]
pub struct TypeScriptAdapter;

impl LanguageAdapter for TypeScriptAdapter {
    fn name(&self) -> &'static str {
        "typescript"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &[".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]
    }

    fn analyze_file(&self, ctx: &FileAnalysisContext<'_>) -> FileSignals {
        if ctx.new_source.contains('\0') {
            return FileSignals::default();
        }

        let language = select_language(ctx.file_path);
        let Some(tree) = parse_source(language.clone(), ctx.new_source) else {
            return FileSignals::default();
        };

        let root = tree.root_node();
        let functions = collect_functions(root, ctx.new_source);
        let helper_summary = summarize_local_helpers(&functions, ctx.new_source);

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

        // 2. Auth/crypto/fail-open red flags, skipped tests, defaults, and exports.
        analyze_red_flags_tests_defaults_and_exports(root, &mut collector);

        let mut signals = collector.signals;

        // 3. Test assertion count drop (old_source vs new_source).
        if let Some(old_source) = ctx.old_source {
            if !old_source.contains('\0') {
                if let Some(old_tree) = parse_source(language, old_source) {
                    check_assertion_count_drop(
                        ctx.file_path,
                        old_tree.root_node(),
                        old_source,
                        root,
                        ctx.new_source,
                        &mut signals.findings,
                    );
                }
            }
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

fn select_language(file_path: &str) -> Language {
    let ext = Path::new(file_path)
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("tsx") => tree_sitter_typescript::LANGUAGE_TSX.into(),
        Some("js" | "jsx" | "mjs" | "cjs") => tree_sitter_javascript::LANGUAGE.into(),
        _ => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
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

/// Iterative preorder TreeCursor walker with balanced Enter/Exit phases.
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
    if trimmed.len() >= 2 {
        let bytes = trimmed.as_bytes();
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        if (first == b'"' && last == b'"')
            || (first == b'\'' && last == b'\'')
            || (first == b'`' && last == b'`')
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

#[derive(Debug, Clone)]
struct FunctionInfo<'a> {
    node: Node<'a>,
    name_node: Option<Node<'a>>,
    symbol: Option<String>,
    is_named: bool,
    is_top_level: bool,
    line: usize,
    start_byte: usize,
    end_byte: usize,
    params: Vec<String>,
    body: Option<Node<'a>>,
}

fn is_function_kind(kind: &str) -> bool {
    matches!(
        kind,
        "function_declaration"
            | "generator_function_declaration"
            | "method_definition"
            | "arrow_function"
            | "function_expression"
            | "generator_function"
    )
}

fn extract_function_name<'a>(
    node: Node<'a>,
    class_stack: &[Option<String>],
    source: &str,
) -> (Option<String>, Option<Node<'a>>, bool) {
    match node.kind() {
        "function_declaration" | "generator_function_declaration" => {
            if let Some(name_node) = node.child_by_field_name("name") {
                let text = node_text(name_node, source);
                if !text.is_empty() {
                    return (Some(text.to_string()), Some(name_node), true);
                }
            }
            (None, None, false)
        }
        "method_definition" => {
            if let Some(name_node) = node.child_by_field_name("name") {
                let method = node_text(name_node, source);
                if !method.is_empty() {
                    let full = match class_stack.last().and_then(|c| c.as_deref()) {
                        Some(cls) => format!("{cls}.{method}"),
                        None => method.to_string(),
                    };
                    return (Some(full), Some(name_node), true);
                }
            }
            (None, None, false)
        }
        "function_expression" | "generator_function" | "arrow_function" => {
            if let Some(name_node) = node.child_by_field_name("name") {
                let text = node_text(name_node, source);
                if !text.is_empty() {
                    return (Some(text.to_string()), Some(name_node), true);
                }
            }
            if let Some(parent) = node.parent() {
                match parent.kind() {
                    "variable_declarator" => {
                        if let Some(name_node) = parent.child_by_field_name("name") {
                            if name_node.kind() == "identifier" {
                                let text = node_text(name_node, source);
                                if !text.is_empty() {
                                    return (Some(text.to_string()), Some(name_node), true);
                                }
                            }
                        }
                    }
                    "pair" => {
                        if let Some(key_node) = parent.child_by_field_name("key") {
                            let key = unquote_string_literal(node_text(key_node, source));
                            if !key.is_empty() {
                                return (Some(key.to_string()), Some(key_node), true);
                            }
                        }
                    }
                    "assignment_expression" => {
                        if let Some(left) = parent.child_by_field_name("left") {
                            let text = node_text(left, source).trim();
                            if !text.is_empty() {
                                return (Some(text.to_string()), Some(left), true);
                            }
                        }
                    }
                    _ => {}
                }
            }
            (None, None, false)
        }
        _ => (None, None, false),
    }
}

fn extract_param_names(fn_node: Node<'_>, source: &str) -> Vec<String> {
    let mut params = Vec::new();
    if let Some(param) = fn_node.child_by_field_name("parameter") {
        collect_pattern_identifiers(param, source, &mut params);
        return params;
    }
    if let Some(formal) = fn_node.child_by_field_name("parameters") {
        let mut cursor = formal.walk();
        for child in formal.named_children(&mut cursor) {
            match child.kind() {
                "required_parameter" | "optional_parameter" => {
                    if let Some(pattern) = child.child_by_field_name("pattern") {
                        collect_pattern_identifiers(pattern, source, &mut params);
                    } else {
                        collect_pattern_identifiers(child, source, &mut params);
                    }
                }
                "rest_pattern" => {
                    collect_pattern_identifiers(child, source, &mut params);
                }
                _ => collect_pattern_identifiers(child, source, &mut params),
            }
        }
    }
    params
}

fn collect_pattern_bindings(node: Node<'_>, source: &str, out: &mut Vec<(String, bool)>) {
    walk_cursor(node, |n| match n.kind() {
        "type_annotation" | "type_parameters" => false,
        "identifier" | "shorthand_property_identifier_pattern" => {
            let text = node_text(n, source);
            if !text.is_empty() {
                out.push((text.to_string(), is_sensitive_name(text)));
            }
            true
        }
        "pair_pattern" => {
            let key_sensitive = n
                .child_by_field_name("key")
                .is_some_and(|k| is_sensitive_name(unquote_string_literal(node_text(k, source))));
            if let Some(val) = n.child_by_field_name("value") {
                let before = out.len();
                collect_pattern_bindings(val, source, out);
                if key_sensitive {
                    for (_, sens) in &mut out[before..] {
                        *sens = true;
                    }
                }
            }
            false
        }
        "assignment_pattern" => {
            if let Some(left) = n.child_by_field_name("left") {
                collect_pattern_bindings(left, source, out);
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

fn collect_functions<'a>(root: Node<'a>, source: &'a str) -> Vec<FunctionInfo<'a>> {
    let mut functions = Vec::new();
    let mut class_stack: Vec<Option<String>> = Vec::new();
    let mut fn_depth = 0usize;

    walk_cursor_phases(root, |phase, n| {
        match phase {
            CursorPhase::Enter => {
                if matches!(n.kind(), "class_declaration" | "class") {
                    let cname = n
                        .child_by_field_name("name")
                        .map(|id| node_text(id, source).to_string())
                        .filter(|s| !s.is_empty());
                    class_stack.push(cname);
                }
                if is_function_kind(n.kind()) {
                    let (symbol, name_node, is_named) =
                        extract_function_name(n, &class_stack, source);
                    let params = extract_param_names(n, source);
                    let body = n.child_by_field_name("body");
                    functions.push(FunctionInfo {
                        node: n,
                        name_node,
                        symbol,
                        is_named,
                        is_top_level: fn_depth == 0,
                        line: n.start_position().row + 1,
                        start_byte: n.start_byte(),
                        end_byte: n.end_byte(),
                        params,
                        body,
                    });
                    fn_depth += 1;
                }
            }
            CursorPhase::Exit => {
                if is_function_kind(n.kind()) {
                    fn_depth = fn_depth.saturating_sub(1);
                }
                if matches!(n.kind(), "class_declaration" | "class") {
                    class_stack.pop();
                }
            }
        }
        true
    });

    functions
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
    let top_named: Vec<&FunctionInfo<'_>> = functions
        .iter()
        .filter(|f| f.is_top_level && f.is_named && f.symbol.is_some() && f.body.is_some())
        .collect();
    for func in &top_named {
        if let Some(name) = func.symbol.as_deref() {
            summary.all_local_names.insert(name.to_string());
        }
    }

    // Fixed-point propagation for same-file local sanitizer helpers.
    for _ in 0..4 {
        let mut changed = false;
        for func in &top_named {
            let Some(name) = func.symbol.as_deref() else {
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
    for func in &top_named {
        let Some(name) = func.symbol.as_deref() else {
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

fn update_crypto_builders(
    target_vars: &[String],
    rhs: Node<'_>,
    source: &str,
    crypto_builders: &mut HashSet<String>,
) {
    let is_builder = is_crypto_builder_expr(rhs, source);
    for var in target_vars {
        if is_builder {
            crypto_builders.insert(var.clone());
        } else {
            crypto_builders.remove(var);
        }
    }
}

fn function_body_is_sanitizer(body: Node<'_>, source: &str, summary: &LocalHelperSummary) -> bool {
    let mut has_sanitizer_call = false;
    let mut has_direct_sink = false;
    let mut crypto_builders = HashSet::new();
    walk_cursor(body, |n| {
        if is_function_kind(n.kind()) {
            return false;
        }
        match n.kind() {
            "variable_declarator" => {
                if let (Some(name_node), Some(val)) = (
                    n.child_by_field_name("name"),
                    n.child_by_field_name("value"),
                ) {
                    let mut target_vars = Vec::new();
                    collect_pattern_identifiers(name_node, source, &mut target_vars);
                    update_crypto_builders(&target_vars, val, source, &mut crypto_builders);
                }
            }
            "assignment_expression" => {
                if let (Some(left), Some(right)) = (
                    n.child_by_field_name("left"),
                    n.child_by_field_name("right"),
                ) {
                    let mut target_vars = Vec::new();
                    collect_pattern_identifiers(left, source, &mut target_vars);
                    update_crypto_builders(&target_vars, right, source, &mut crypto_builders);
                }
            }
            "call_expression" => {
                if is_sanitizer_call(
                    n,
                    source,
                    &crypto_builders,
                    &summary.sanitizers,
                    &summary.all_local_names,
                ) {
                    has_sanitizer_call = true;
                } else if direct_sink_kind(n, source, &crypto_builders).is_some() {
                    has_direct_sink = true;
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
        sanitized: HashSet::new(),
        crypto_builders: HashSet::new(),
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
            "identifier" | "property_identifier" | "this" | "super" => {
                let text = node_text(current, source);
                if !text.is_empty() {
                    segments.push(text.to_string());
                }
                break;
            }
            "member_expression" => {
                if let Some(prop) = current.child_by_field_name("property") {
                    let text = node_text(prop, source);
                    if !text.is_empty() {
                        segments.push(text.to_string());
                    }
                }
                match current.child_by_field_name("object") {
                    Some(obj) => current = obj,
                    None => break,
                }
            }
            "call_expression" => {
                // Capture receiver chain like `crypto.createHash(...).update(...)`.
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
                | "bcryptjs"
                | "argon2"
                | "scrypt"
                | "pbkdf2"
                | "sha256"
                | "sha512"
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

fn is_sanitizer_call(
    call: Node<'_>,
    source: &str,
    crypto_builders: &HashSet<String>,
    local_sanitizers: &HashSet<String>,
    all_local_names: &HashSet<String>,
) -> bool {
    let segments = callee_segments(call, source);
    if segments.is_empty() {
        return false;
    }
    if segments
        .iter()
        .any(|seg| matches!(seg.as_str(), "createHash" | "createHmac"))
    {
        return segments.iter().any(|seg| seg == "digest");
    }
    if segments
        .iter()
        .any(|seg| matches!(seg.as_str(), "createCipheriv" | "createCipher"))
    {
        return segments.iter().any(|seg| seg == "final");
    }
    if segments
        .first()
        .is_some_and(|first| crypto_builders.contains(first))
    {
        return matches!(
            segments.last().map(String::as_str),
            Some("digest" | "final")
        );
    }
    if segments.len() == 1 {
        if local_sanitizers.contains(&segments[0]) {
            return true;
        }
        // Do not trust a same-file function solely by name if its body failed sanitizer analysis.
        if all_local_names.contains(&segments[0]) {
            return false;
        }
    }
    if let Some(first) = segments.first() {
        let lower = first.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "argon2" | "bcrypt" | "bcryptjs" | "scrypt" | "pbkdf2"
        ) {
            return true;
        }
    }
    segments
        .last()
        .is_some_and(|last| has_sanitizer_keyword(last))
}

fn unwrap_transparent_expr(mut expr: Node<'_>) -> Node<'_> {
    while matches!(expr.kind(), "await_expression" | "parenthesized_expression") {
        let mut cursor = expr.walk();
        let next = expr.named_children(&mut cursor).next();
        match next {
            Some(n) => expr = n,
            None => break,
        }
    }
    expr
}

fn is_crypto_builder_expr(expr: Node<'_>, source: &str) -> bool {
    let cur = unwrap_transparent_expr(expr);
    if cur.kind() != "call_expression" {
        return false;
    }
    let segments = callee_segments(cur, source);
    if segments
        .iter()
        .any(|seg| matches!(seg.as_str(), "createHash" | "createHmac"))
    {
        return !segments.iter().any(|seg| seg == "digest");
    }
    if segments
        .iter()
        .any(|seg| matches!(seg.as_str(), "createCipheriv" | "createCipher"))
    {
        return !segments.iter().any(|seg| seg == "final");
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SinkKind {
    Persistence,
    Logging,
}

fn direct_sink_kind(
    call: Node<'_>,
    source: &str,
    crypto_builders: &HashSet<String>,
) -> Option<(SinkKind, String)> {
    let func_node = call.child_by_field_name("function")?;
    if func_node.kind() != "member_expression" {
        return None;
    }
    let segments = callee_segments(call, source);
    let method = segments.last()?.as_str();

    // Never treat `.update(...)` on a crypto hash/hmac/cipher chain or builder variable as a DB write sink.
    if segments.iter().any(|s| {
        crypto_builders.contains(s)
            || matches!(
                s.as_str(),
                "createHash"
                    | "createHmac"
                    | "createCipheriv"
                    | "createCipher"
                    | "hasher"
                    | "cipher"
                    | "hmac"
            )
    }) {
        return None;
    }

    if segments.len() >= 2 {
        let receiver = segments[segments.len() - 2].as_str();
        if receiver == "console"
            && matches!(
                method,
                "log" | "info" | "debug" | "warn" | "error" | "trace"
            )
        {
            return Some((SinkKind::Logging, format!("console.{method}")));
        }
        if matches!(receiver, "logger" | "log") {
            return Some((SinkKind::Logging, format!("{receiver}.{method}")));
        }
        if receiver == "Object" && method == "create" {
            return None;
        }
    }

    if matches!(
        method,
        "insert"
            | "insertOne"
            | "insertMany"
            | "save"
            | "create"
            | "createMany"
            | "update"
            | "updateOne"
            | "updateMany"
            | "upsert"
            | "execute"
    ) {
        return Some((SinkKind::Persistence, segments.join(".")));
    }

    None
}

#[derive(Debug, Clone, Default)]
struct FlowState {
    tainted: HashSet<String>,
    sanitized: HashSet<String>,
    crypto_builders: HashSet<String>,
}

impl FlowState {
    fn join(&mut self, other: &Self) {
        self.tainted.extend(other.tainted.iter().cloned());
        self.sanitized
            .retain(|var| other.sanitized.contains(var) && !self.tainted.contains(var));
        self.crypto_builders
            .retain(|var| other.crypto_builders.contains(var));
    }
}

fn expr_contains_sanitizer(
    expr: Node<'_>,
    source: &str,
    crypto_builders: &HashSet<String>,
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
                crypto_builders,
                &summary.sanitizers,
                &summary.all_local_names,
            )
        {
            found = true;
            return false;
        }
        true
    });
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
            "call_expression" => !is_sanitizer_call(
                n,
                source,
                &state.crypto_builders,
                &summary.sanitizers,
                &summary.all_local_names,
            ),
            "pair" => {
                // Only inspect the value expression in `{ key: value }`, not the property key name.
                if let Some(val) = n.child_by_field_name("value") {
                    if expr_is_tainted(val, source, state, summary) {
                        hit = true;
                    }
                }
                false
            }
            "member_expression" => {
                if let Some(obj) = n.child_by_field_name("object") {
                    let obj_text = node_text(obj, source);
                    if state.sanitized.contains(obj_text) {
                        return false;
                    }
                    if state.tainted.contains(obj_text) {
                        hit = true;
                        return false;
                    }
                }
                if let Some(prop) = n.child_by_field_name("property") {
                    let prop_text = node_text(prop, source);
                    if is_sensitive_name(prop_text) {
                        hit = true;
                        return false;
                    }
                }
                true
            }
            "identifier" | "shorthand_property_identifier" => {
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

    // Analyze top-level statements outside any function; any inline callbacks are queued into `worklist`.
    let mut top_state = FlowState::default();
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        if is_function_kind(child.kind())
            || (child.kind() == "export_statement"
                && child
                    .child_by_field_name("declaration")
                    .is_some_and(|d| is_function_kind(d.kind())))
        {
            continue;
        }
        walk_statements_for_sinks(
            child,
            source,
            &mut top_state,
            summary,
            &mut worklist,
            &mut |call_node, sink_label| emit_sink_finding(collector, call_node, sink_label),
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
        }

        let mut nested = Vec::new();
        walk_statements_for_sinks(
            body,
            source,
            &mut state,
            summary,
            &mut nested,
            &mut |call_node, sink_label| emit_sink_finding(collector, call_node, sink_label),
        );
        worklist.extend(nested.into_iter().rev());
    }
}

fn emit_sink_finding(
    collector: &mut AnalysisCollector<'_>,
    call_node: Node<'_>,
    sink_label: String,
) {
    if !collector.overlaps_added(call_node) {
        return;
    }
    let symbol = collector.enclosing_symbol(call_node).map(str::to_string);
    let line = call_node.start_position().row + 1;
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
            StmtWork::Node(n) => n,
        };

        if is_function_kind(node.kind()) && node.id() != root_node.id() {
            nested_fns.push((node.id(), state.clone()));
            continue;
        }

        match node.kind() {
            "statement_block" | "program" => {
                let mut cursor = node.walk();
                let children: Vec<Node<'a>> = node.named_children(&mut cursor).collect();
                for child in children.into_iter().rev() {
                    work.push(StmtWork::Node(child));
                }
            }
            "if_statement" => {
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
            "try_statement" => {
                if let Some(fin) = node.child_by_field_name("finalizer") {
                    work.push(StmtWork::Node(fin));
                }
                if let Some(handler) = node.child_by_field_name("handler") {
                    work.push(StmtWork::Node(handler));
                }
                if let Some(body) = node.child_by_field_name("body") {
                    work.push(StmtWork::Node(body));
                }
            }
            "catch_clause" | "finally_clause" | "for_statement" | "for_in_statement"
            | "while_statement" | "do_statement" | "switch_case" | "switch_default" => {
                if let Some(body) = node.child_by_field_name("body") {
                    work.push(StmtWork::Node(body));
                } else {
                    let mut cursor = node.walk();
                    let children: Vec<Node<'a>> = node.named_children(&mut cursor).collect();
                    for child in children.into_iter().rev() {
                        work.push(StmtWork::Node(child));
                    }
                }
            }
            "switch_statement" => {
                if let Some(body) = node.child_by_field_name("body") {
                    let mut cursor = body.walk();
                    let children: Vec<Node<'a>> = body.named_children(&mut cursor).collect();
                    for child in children.into_iter().rev() {
                        work.push(StmtWork::Node(child));
                    }
                }
            }
            "lexical_declaration" | "variable_declaration" => {
                let mut cursor = node.walk();
                for decl in node.named_children(&mut cursor) {
                    if decl.kind() == "variable_declarator" {
                        handle_variable_declarator(
                            decl,
                            source,
                            state,
                            summary,
                            nested_fns,
                            on_sink_hit,
                        );
                    }
                }
            }
            "export_statement" => {
                if let Some(decl) = node.child_by_field_name("declaration") {
                    work.push(StmtWork::Node(decl));
                } else if let Some(val) = node.child_by_field_name("value") {
                    check_expr_calls_for_sinks(
                        val,
                        source,
                        state,
                        summary,
                        nested_fns,
                        on_sink_hit,
                    );
                }
            }
            "expression_statement" | "return_statement" | "throw_statement" => {
                handle_expression_like_stmt(node, source, state, summary, nested_fns, on_sink_hit);
            }
            _ => {
                check_expr_calls_for_sinks(node, source, state, summary, nested_fns, on_sink_hit);
            }
        }
    }
}

fn handle_variable_declarator<'a>(
    decl: Node<'a>,
    source: &'a str,
    state: &mut FlowState,
    summary: &LocalHelperSummary,
    nested_fns: &mut Vec<(usize, FlowState)>,
    on_sink_hit: &mut impl FnMut(Node<'a>, String),
) {
    let Some(name_node) = decl.child_by_field_name("name") else {
        return;
    };
    let mut target_vars = Vec::new();
    collect_pattern_bindings(name_node, source, &mut target_vars);

    let Some(val) = decl.child_by_field_name("value") else {
        return;
    };
    check_expr_calls_for_sinks(val, source, state, summary, nested_fns, on_sink_hit);
    update_taint_binding(&target_vars, val, source, state, summary);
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
        if child.kind() == "assignment_expression" {
            if let (Some(left), Some(right)) = (
                child.child_by_field_name("left"),
                child.child_by_field_name("right"),
            ) {
                check_expr_calls_for_sinks(right, source, state, summary, nested_fns, on_sink_hit);
                let mut target_vars = Vec::new();
                collect_pattern_bindings(left, source, &mut target_vars);
                update_taint_binding(&target_vars, right, source, state, summary);
                continue;
            }
        }
        check_expr_calls_for_sinks(child, source, state, summary, nested_fns, on_sink_hit);
    }
}

fn is_empty_or_null_literal(expr: Node<'_>, source: &str) -> bool {
    match expr.kind() {
        "null" | "undefined" | "true" | "false" => true,
        "string" => unquote_string_literal(node_text(expr, source)).is_empty(),
        _ => false,
    }
}

fn update_taint_binding(
    target_vars: &[(String, bool)],
    rhs: Node<'_>,
    source: &str,
    state: &mut FlowState,
    summary: &LocalHelperSummary,
) {
    let builder_vars: Vec<String> = target_vars.iter().map(|(v, _)| v.clone()).collect();
    update_crypto_builders(&builder_vars, rhs, source, &mut state.crypto_builders);

    let rhs_sanitized = expr_is_directly_sanitized(rhs, source, &state.crypto_builders, summary);
    let rhs_tainted = !rhs_sanitized && expr_is_tainted(rhs, source, state, summary);
    let rhs_empty = is_empty_or_null_literal(rhs, source);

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
    crypto_builders: &HashSet<String>,
    summary: &LocalHelperSummary,
) -> bool {
    let cur = unwrap_transparent_expr(expr);
    if cur.kind() == "call_expression"
        && is_sanitizer_call(
            cur,
            source,
            crypto_builders,
            &summary.sanitizers,
            &summary.all_local_names,
        )
    {
        return true;
    }
    expr_contains_sanitizer(cur, source, crypto_builders, summary)
        && !expr_has_non_sanitized_sensitive_ref(cur, source, crypto_builders, summary)
}

fn expr_has_non_sanitized_sensitive_ref(
    expr: Node<'_>,
    source: &str,
    crypto_builders: &HashSet<String>,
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
                crypto_builders,
                &summary.sanitizers,
                &summary.all_local_names,
            )
        {
            return false;
        }
        if matches!(n.kind(), "identifier" | "shorthand_property_identifier")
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
        if n.kind() != "call_expression" {
            return true;
        }
        if is_sanitizer_call(
            n,
            source,
            &state.crypto_builders,
            &summary.sanitizers,
            &summary.all_local_names,
        ) {
            return false;
        }
        if let Some((_, label)) = direct_sink_kind(n, source, &state.crypto_builders) {
            if let Some(args) = n.child_by_field_name("arguments") {
                let mut cursor = args.walk();
                let arg_tainted = args
                    .named_children(&mut cursor)
                    .any(|arg| expr_is_tainted(arg, source, state, summary));
                if arg_tainted {
                    on_sink_hit(n, label);
                }
            }
        } else if let Some(fn_node) = n.child_by_field_name("function") {
            if fn_node.kind() == "identifier" {
                let helper_name = node_text(fn_node, source);
                if let Some(param_indices) = summary.sink_param_indices.get(helper_name) {
                    if let Some(args) = n.child_by_field_name("arguments") {
                        let mut cursor = args.walk();
                        let arg_nodes: Vec<Node<'a>> = args.named_children(&mut cursor).collect();
                        let hit = param_indices.iter().any(|&idx| {
                            arg_nodes
                                .get(idx)
                                .is_some_and(|arg| expr_is_tainted(*arg, source, state, summary))
                        });
                        if hit {
                            on_sink_hit(n, helper_name.to_string());
                        }
                    }
                }
            }
        }
        true
    });
}

fn analyze_red_flags_tests_defaults_and_exports(
    root: Node<'_>,
    collector: &mut AnalysisCollector<'_>,
) {
    // Pre-scan per-scope jwt verify presence so `jwt.decode` paired with `jwt.verify` is allowed.
    let scope_has_verify = collect_jwt_verify_scopes(root, collector.source, collector.functions);

    walk_cursor(root, |n| {
        let symbol = collector.enclosing_symbol(n).map(str::to_string);
        let line = n.start_position().row + 1;

        match n.kind() {
            "pair" => {
                check_pair_red_flags_and_defaults(n, symbol.as_deref(), line, collector);
            }
            "object" => {
                check_cors_wildcard_credentials(n, symbol.as_deref(), line, collector);
            }
            "catch_clause" => {
                check_catch_clause(n, symbol.as_deref(), line, collector);
            }
            "call_expression" => {
                check_call_red_flags_and_skipped_tests(
                    n,
                    symbol.as_deref(),
                    line,
                    &scope_has_verify,
                    collector,
                );
            }
            "variable_declarator" => {
                check_variable_default_candidate(n, symbol.as_deref(), line, collector);
            }
            "binary_expression" => {
                check_fallback_binary_default(n, symbol.as_deref(), line, collector);
            }
            "export_statement" => {
                extract_export_symbols(
                    collector.file_path,
                    n,
                    collector.source,
                    &mut collector.signals.exports,
                );
            }
            _ => {}
        }
        true
    });
}

fn scope_key_for_node(functions: &[FunctionInfo<'_>], node: Node<'_>) -> usize {
    let start = node.start_byte();
    let end = node.end_byte();
    functions
        .iter()
        .filter(|f| f.start_byte <= start && end <= f.end_byte)
        .max_by_key(|f| f.start_byte)
        .map_or(usize::MAX, |f| f.start_byte)
}

fn collect_jwt_verify_scopes(
    root: Node<'_>,
    source: &str,
    functions: &[FunctionInfo<'_>],
) -> HashSet<usize> {
    let mut scopes = HashSet::new();
    walk_cursor(root, |n| {
        if n.kind() == "call_expression" {
            let segments = callee_segments(n, source);
            let is_verify = match segments.as_slice() {
                [name] => {
                    let lower = name.to_ascii_lowercase();
                    lower == "jwtverify" || lower == "verifyjwt" || lower == "verifytoken"
                }
                [obj, method] => {
                    let obj_lower = obj.to_ascii_lowercase();
                    method == "verify"
                        && (obj_lower.contains("jwt")
                            || obj_lower == "jws"
                            || obj_lower == "jose"
                            || obj_lower == "verifier")
                }
                _ => segments
                    .last()
                    .is_some_and(|m| m.eq_ignore_ascii_case("jwtVerify")),
            };
            if is_verify {
                scopes.insert(scope_key_for_node(functions, n));
            }
        }
        true
    });
    scopes
}

fn check_pair_red_flags_and_defaults(
    pair: Node<'_>,
    symbol: Option<&str>,
    line: usize,
    collector: &mut AnalysisCollector<'_>,
) {
    if !collector.overlaps_added(pair) {
        return;
    }
    let source = collector.source;
    let (Some(key_node), Some(val_node)) = (
        pair.child_by_field_name("key"),
        pair.child_by_field_name("value"),
    ) else {
        return;
    };
    let key = unquote_string_literal(node_text(key_node, source)).to_string();

    if key == "rejectUnauthorized" && val_node.kind() == "false" {
        collector.push_finding(
            "tls-reject-unauthorized-false",
            symbol,
            line,
            Severity::Critical,
            FindingCategory::Security,
            "Disabled TLS certificate validation via `rejectUnauthorized: false`".to_string(),
        );
    }

    if matches!(key.as_str(), "alg" | "algorithm") && val_node.kind() == "string" {
        let val = unquote_string_literal(node_text(val_node, source));
        if val.eq_ignore_ascii_case("none") {
            collector.push_finding(
                "jwt-alg-none",
                symbol,
                line,
                Severity::Critical,
                FindingCategory::Security,
                "Insecure JWT/crypto `alg: \"none\"` disables signature verification".to_string(),
            );
        }
    }

    if key == "algorithms" && val_node.kind() == "array" {
        let mut cursor = val_node.walk();
        let has_none = val_node.named_children(&mut cursor).any(|elem| {
            elem.kind() == "string"
                && unquote_string_literal(node_text(elem, source)).eq_ignore_ascii_case("none")
        });
        if has_none {
            collector.push_finding(
                "jwt-alg-none",
                symbol,
                line,
                Severity::Critical,
                FindingCategory::Security,
                "Insecure JWT `algorithms` list permits `\"none\"`".to_string(),
            );
        }
    }

    if is_security_default_key(&key, symbol) && is_literal_default_node(val_node) {
        let val_text = node_text(val_node, source).trim().to_string();
        let def_sym = symbol.map(str::to_string).or_else(|| Some(key.clone()));
        collector.push_default(
            line,
            def_sym.as_deref(),
            format!("Security/auth config default `{key} = {val_text}`"),
        );
    }
}

fn check_cors_wildcard_credentials(
    obj: Node<'_>,
    symbol: Option<&str>,
    line: usize,
    collector: &mut AnalysisCollector<'_>,
) {
    if !collector.overlaps_added(obj) {
        return;
    }

    let source = collector.source;
    let mut has_wildcard_origin = false;
    let mut has_credentials_true = false;

    let mut cursor = obj.walk();
    for child in obj.named_children(&mut cursor) {
        if child.kind() != "pair" {
            continue;
        }
        let (Some(k), Some(v)) = (
            child.child_by_field_name("key"),
            child.child_by_field_name("value"),
        ) else {
            continue;
        };
        let key = unquote_string_literal(node_text(k, source));
        if key == "origin" {
            if v.kind() == "string" && unquote_string_literal(node_text(v, source)) == "*" {
                has_wildcard_origin = true;
            } else if v.kind() == "array" {
                let mut ac = v.walk();
                if v.named_children(&mut ac).any(|el| {
                    el.kind() == "string" && unquote_string_literal(node_text(el, source)) == "*"
                }) {
                    has_wildcard_origin = true;
                }
            }
        } else if key == "credentials" && v.kind() == "true" {
            has_credentials_true = true;
        }
    }

    if has_wildcard_origin && has_credentials_true {
        collector.push_finding(
            "cors-wildcard-credentials",
            symbol,
            line,
            Severity::High,
            FindingCategory::Security,
            "CORS configuration combines wildcard `origin: \"*\"` with `credentials: true`"
                .to_string(),
        );
    }
}

fn check_catch_clause(
    catch_node: Node<'_>,
    symbol: Option<&str>,
    catch_line: usize,
    collector: &mut AnalysisCollector<'_>,
) {
    let Some(body) = catch_node.child_by_field_name("body") else {
        return;
    };

    let source = collector.source;
    let mut fail_open_line: Option<usize> = None;
    let mut fallback_return_line: Option<(usize, String)> = None;
    let security_path = symbol.is_some_and(is_security_context_name);

    walk_cursor(body, |n| {
        if is_function_kind(n.kind()) {
            return false;
        }
        if n.kind() == "return_statement" {
            let mut cursor = n.walk();
            let first_expr = n.named_children(&mut cursor).next();
            if let Some(expr) = first_expr {
                let ret_text = node_text(expr, source).trim();
                let overlaps = collector.overlaps_added(n) || collector.overlaps_added(catch_node);
                if (expr.kind() == "true" || ret_text == "Promise.resolve(true)") && overlaps {
                    fail_open_line = Some(n.start_position().row + 1);
                } else if security_path
                    && !matches!(expr.kind(), "false" | "null" | "undefined")
                    && overlaps
                {
                    fallback_return_line = Some((n.start_position().row + 1, ret_text.to_string()));
                }
            }
        }
        true
    });

    if let Some(ret_line) = fail_open_line {
        collector.push_finding(
            "fail-open-catch",
            symbol,
            ret_line.max(catch_line),
            Severity::High,
            FindingCategory::Security,
            "Fail-open `catch` block returns `true` on error".to_string(),
        );
    } else if let Some((fb_line, fb_expr)) = fallback_return_line {
        collector.push_default(
            fb_line,
            symbol,
            format!("Security catch block fallback return `{fb_expr}`"),
        );
    }
}

fn check_call_red_flags_and_skipped_tests(
    call: Node<'_>,
    symbol: Option<&str>,
    line: usize,
    scope_has_verify: &HashSet<usize>,
    collector: &mut AnalysisCollector<'_>,
) {
    if !collector.overlaps_added(call) {
        return;
    }

    let source = collector.source;
    let segments = callee_segments(call, source);
    if segments.is_empty() {
        return;
    }

    // `jwt.decode(...)` / `jsonwebtoken.decode(...)` / `jwtDecode(...)` without a verify call in the same scope.
    let is_jwt_decode = match segments.as_slice() {
        [obj, method] => {
            method == "decode"
                && matches!(obj.to_ascii_lowercase().as_str(), "jwt" | "jsonwebtoken")
        }
        [name] => matches!(name.as_str(), "jwtDecode" | "jwt_decode"),
        _ => false,
    };
    if is_jwt_decode {
        let scope = scope_key_for_node(collector.functions, call);
        if !scope_has_verify.contains(&scope) {
            collector.push_finding(
                "jwt-decode-without-verify",
                symbol,
                line,
                Severity::High,
                FindingCategory::Security,
                format!(
                    "`{}(...)` decodes JWT without a corresponding signature verify call",
                    segments.join(".")
                ),
            );
        }
    }

    // Skipped test markers: `it.skip`, `test.skip`, `describe.skip`, `xit`, `xtest`, `xdescribe`.
    let skipped_callee = match segments.as_slice() {
        [name] if matches!(name.as_str(), "xit" | "xtest" | "xdescribe") => Some(name.as_str()),
        [obj, prop] if prop == "skip" && matches!(obj.as_str(), "it" | "test" | "describe") => {
            Some(obj.as_str())
        }
        _ => None,
    };

    if let Some(callee_base) = skipped_callee {
        let test_title = extract_first_string_arg(call, source);
        let finding_symbol = test_title.as_deref().or(symbol).or(Some(callee_base));
        collector.push_finding(
            "skipped-test",
            finding_symbol,
            line,
            Severity::High,
            FindingCategory::TestIntegrity,
            format!("Skipped test via `{}`", segments.join(".")),
        );
    }
}

fn extract_first_string_arg(call: Node<'_>, source: &str) -> Option<String> {
    let args = call.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let first = args.named_children(&mut cursor).next()?;
    if matches!(first.kind(), "string" | "template_string") {
        let text = unquote_string_literal(node_text(first, source)).trim();
        if !text.is_empty() {
            return Some(text.to_string());
        }
    }
    None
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
            "expiry" | "expires" | "expiration" | "ttl" | "timeout" | "rounds" | "iterations"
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

    // Bare `TTL` / `MAX_AGE` / `expiresIn` or paired with security context keywords.
    ident == "TTL"
        || ident == "MAX_AGE"
        || ident == "expiresIn"
        || ident == "expires_in"
        || ident == "maxAge"
        || ident == "max_age"
        || is_security_context_name(ident)
}

fn is_security_default_key(key: &str, enclosing_symbol: Option<&str>) -> bool {
    if matches!(
        key,
        "expiresIn" | "expires_in" | "maxAge" | "max_age" | "ttl" | "TTL" | "MAX_AGE"
    ) {
        return true;
    }
    if matches!(key, "timeout" | "timeoutMs" | "timeout_ms") {
        return enclosing_symbol.is_some_and(is_security_context_name);
    }
    false
}

fn is_literal_default_node(node: Node<'_>) -> bool {
    match node.kind() {
        "string" | "number" | "true" | "false" => true,
        "template_string" => {
            let mut cursor = node.walk();
            let has_sub = node
                .named_children(&mut cursor)
                .any(|c| c.kind() == "template_substitution");
            !has_sub
        }
        _ => false,
    }
}

fn check_variable_default_candidate(
    decl: Node<'_>,
    enclosing_symbol: Option<&str>,
    line: usize,
    collector: &mut AnalysisCollector<'_>,
) {
    if !collector.line_filter.contains_line(line) && !collector.overlaps_added(decl) {
        return;
    }
    let source = collector.source;
    let (Some(name_node), Some(val_node)) = (
        decl.child_by_field_name("name"),
        decl.child_by_field_name("value"),
    ) else {
        return;
    };
    if name_node.kind() != "identifier" {
        return;
    }
    let var_name = node_text(name_node, source).to_string();

    if is_security_default_name(&var_name) && is_literal_default_node(val_node) {
        let val_text = node_text(val_node, source).trim();
        collector.push_default(
            line,
            Some(&var_name),
            format!("Constant default `{var_name} = {val_text}`"),
        );
        return;
    }

    if val_node.kind() == "binary_expression" && is_fallback_binary_op(val_node, source) {
        let left_text = val_node
            .child_by_field_name("left")
            .map_or("", |n| node_text(n, source));
        let right_text = val_node
            .child_by_field_name("right")
            .map_or("", |n| node_text(n, source));
        if is_security_context_name(&var_name)
            || is_security_context_name(left_text)
            || enclosing_symbol.is_some_and(is_security_context_name)
        {
            collector.push_default(
                line,
                Some(&var_name),
                format!(
                    "Fallback default for `{var_name}` (`{} ??/|| {}`)",
                    left_text.trim(),
                    right_text.trim()
                ),
            );
        }
    }
}

fn is_fallback_binary_op(node: Node<'_>, source: &str) -> bool {
    node.child_by_field_name("operator")
        .is_some_and(|op| matches!(node_text(op, source), "??" | "||"))
}

fn check_fallback_binary_default(
    bin: Node<'_>,
    enclosing_symbol: Option<&str>,
    line: usize,
    collector: &mut AnalysisCollector<'_>,
) {
    let source = collector.source;
    if !collector.overlaps_added(bin) || !is_fallback_binary_op(bin, source) {
        return;
    }
    // Avoid duplicating defaults already captured on `variable_declarator` above.
    if bin
        .parent()
        .is_some_and(|p| p.kind() == "variable_declarator")
    {
        return;
    }
    let (Some(left), Some(right)) = (
        bin.child_by_field_name("left"),
        bin.child_by_field_name("right"),
    ) else {
        return;
    };
    if !is_literal_default_node(right) {
        return;
    }
    let left_text = node_text(left, source).trim();
    if is_security_context_name(left_text) || enclosing_symbol.is_some_and(is_security_context_name)
    {
        let right_text = node_text(right, source).trim();
        collector.push_default(
            line,
            enclosing_symbol,
            format!("Fallback branch `{left_text}` defaults to `{right_text}`"),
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
        lower.contains(".test.")
            || lower.contains(".spec.")
            || lower.contains("_test.")
            || lower.contains("_spec.")
    })
}

fn count_assertions(root: Node<'_>, source: &str, count_assert_calls: bool) -> usize {
    let mut count = 0usize;
    let mut has_test_markers = count_assert_calls;

    if !has_test_markers {
        walk_cursor(root, |n| {
            if n.kind() == "call_expression" {
                let segs = callee_segments(n, source);
                if matches!(
                    segs.first().map(String::as_str),
                    Some("expect" | "describe" | "it" | "test")
                ) {
                    has_test_markers = true;
                    return false;
                }
            }
            true
        });
    }

    walk_cursor(root, |n| {
        if n.kind() == "call_expression" {
            let segs = callee_segments(n, source);
            match segs.as_slice() {
                [name] if name == "expect" => count += 1,
                [name] if has_test_markers && name == "assert" => count += 1,
                [obj, _method, ..] if has_test_markers && obj == "assert" => count += 1,
                _ => {}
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

fn count_statements(body: Node<'_>) -> usize {
    let mut count = 0usize;
    walk_cursor(body, |n| {
        if n.id() != body.id() && is_function_kind(n.kind()) {
            return false;
        }
        if matches!(
            n.kind(),
            "expression_statement"
                | "lexical_declaration"
                | "variable_declaration"
                | "return_statement"
                | "throw_statement"
                | "if_statement"
                | "for_statement"
                | "for_in_statement"
                | "while_statement"
                | "do_statement"
                | "switch_statement"
                | "try_statement"
                | "break_statement"
                | "continue_statement"
                | "debugger_statement"
                | "labeled_statement"
                | "with_statement"
                | "function_declaration"
                | "class_declaration"
        ) {
            count += 1;
        }
        true
    });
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
            if n.kind() == "comment" {
                return false;
            }
            if Some(n.id()) == fn_name_id {
                hasher.update(b"($ID");
                return false;
            }
            match n.kind() {
                "identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
                | "type_identifier"
                | "private_property_identifier" => {
                    hasher.update(b"($ID");
                    false
                }
                "string" | "number" | "regex" | "true" | "false" | "null" | "undefined"
                | "string_fragment" => {
                    hasher.update(b"($LIT");
                    false
                }
                kind if n.is_named() => {
                    hasher.update(b"(");
                    hasher.update(kind.as_bytes());
                    if kind == "property_identifier" {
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
            if n.kind() == "comment" {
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

fn is_framework_export(symbol: &str) -> bool {
    matches!(
        symbol,
        "default"
            | "GET"
            | "POST"
            | "PUT"
            | "PATCH"
            | "DELETE"
            | "HEAD"
            | "OPTIONS"
            | "middleware"
            | "handler"
            | "config"
            | "metadata"
            | "generateMetadata"
            | "generateStaticParams"
            | "generateViewport"
            | "viewport"
            | "dynamic"
            | "revalidate"
            | "runtime"
            | "fetchCache"
            | "preferredRegion"
            | "maxDuration"
            | "getServerSideProps"
            | "getStaticProps"
            | "getStaticPaths"
            | "loader"
            | "action"
            | "ErrorBoundary"
            | "links"
            | "meta"
            | "headers"
            | "handle"
    )
}

fn extract_export_symbols(
    file_path: &str,
    export_node: Node<'_>,
    source: &str,
    out: &mut Vec<ExportSymbol>,
) {
    // Skip re-exports like `export { foo } from "./bar"` and `export default ...`.
    if export_node.child_by_field_name("source").is_some() {
        return;
    }
    let mut raw_cursor = export_node.walk();
    if export_node
        .children(&mut raw_cursor)
        .any(|c| !c.is_named() && node_text(c, source) == "default")
    {
        return;
    }

    let push_symbol = |sym: &str, line: usize, out: &mut Vec<ExportSymbol>| {
        if !sym.is_empty() && !is_framework_export(sym) {
            out.push(ExportSymbol {
                file: file_path.to_string(),
                symbol: sym.to_string(),
                line,
            });
        }
    };

    if let Some(decl) = export_node.child_by_field_name("declaration") {
        match decl.kind() {
            "function_declaration"
            | "generator_function_declaration"
            | "class_declaration"
            | "abstract_class_declaration"
            | "interface_declaration"
            | "type_alias_declaration"
            | "enum_declaration" => {
                if let Some(name_node) = decl.child_by_field_name("name") {
                    push_symbol(
                        node_text(name_node, source),
                        name_node.start_position().row + 1,
                        out,
                    );
                }
            }
            "lexical_declaration" | "variable_declaration" => {
                let mut cursor = decl.walk();
                for child in decl.named_children(&mut cursor) {
                    if child.kind() == "variable_declarator" {
                        if let Some(name_node) = child.child_by_field_name("name") {
                            let mut names = Vec::new();
                            collect_pattern_identifiers(name_node, source, &mut names);
                            let line = name_node.start_position().row + 1;
                            for sym in names {
                                push_symbol(&sym, line, out);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        return;
    }

    let mut cursor = export_node.walk();
    for child in export_node.named_children(&mut cursor) {
        if child.kind() == "export_clause" {
            let mut ec_cursor = child.walk();
            for spec in child.named_children(&mut ec_cursor) {
                if spec.kind() == "export_specifier" {
                    let sym_node = spec
                        .child_by_field_name("alias")
                        .or_else(|| spec.child_by_field_name("name"));
                    if let Some(sn) = sym_node {
                        let sym = unquote_string_literal(node_text(sn, source));
                        push_symbol(sym, sn.start_position().row + 1, out);
                    }
                }
            }
        }
    }
}
