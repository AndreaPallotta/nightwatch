use std::collections::{HashMap, HashSet};

use tree_sitter::Node;

use crate::model::{FindingCategory, Severity};

use super::{
    call_args, callee_segments, extract_declarator_ident, node_text, split_identifier_tokens,
    walk_cursor, AnalysisCollector, CppFunc,
};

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
    ) || matches!(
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
            "password" | "passwd" | "secret" | "token" | "apikey" | "credential" | "credentials"
        )
    }) {
        return true;
    }
    tokens.windows(2).any(|w| {
        matches!(
            (w[0].as_str(), w[1].as_str()),
            ("api", "key")
                | ("auth", "key")
                | ("access", "key")
                | ("client", "secret")
                | ("private", "key")
                | ("secret", "key")
                | ("signing", "key")
                | ("encryption", "key")
        )
    })
}

fn has_sanitizer_keyword(ident: &str) -> bool {
    split_identifier_tokens(ident).iter().any(|t| {
        matches!(
            t.as_str(),
            "hash"
                | "hashed"
                | "sha256"
                | "sha512"
                | "argon2"
                | "bcrypt"
                | "pbkdf2"
                | "hmac"
                | "encrypt"
                | "encrypted"
                | "redact"
                | "redacted"
                | "mask"
                | "masked"
                | "digest"
                | "evp"
        )
    })
}

#[derive(Default)]
pub(super) struct LocalHelperSummary {
    all_local_names: HashSet<String>,
    sanitizers: HashSet<String>,
    sink_params: HashMap<String, Vec<usize>>,
}

pub(super) fn compute_local_helper_summary(
    funcs: &[CppFunc<'_>],
    source: &str,
) -> LocalHelperSummary {
    let mut summary = LocalHelperSummary::default();
    for f in funcs {
        summary.all_local_names.insert(f.name.clone());
    }
    for _ in 0..3 {
        let mut changed = false;
        for f in funcs {
            if !summary.sanitizers.contains(&f.name) && body_is_sanitizer(f.body, source, &summary)
            {
                summary.sanitizers.insert(f.name.clone());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    for f in funcs {
        let mut indices = Vec::new();
        for (idx, param) in f.params.iter().enumerate() {
            let mut state = FlowState::default();
            state.tainted.insert(param.clone());
            let mut hit = false;
            scan_stmt_for_sinks(f.body, source, &mut state, &summary, &mut |_, _| hit = true);
            if hit {
                indices.push(idx);
            }
        }
        if !indices.is_empty() {
            summary.sink_params.insert(f.name.clone(), indices);
        }
    }
    summary
}

fn body_is_sanitizer(body: Node<'_>, source: &str, summary: &LocalHelperSummary) -> bool {
    let mut has_san = false;
    let mut has_sink = false;
    walk_cursor(body, |n| {
        if n.kind() != "call_expression" {
            return true;
        }
        if is_evp_finalizer(n, source) || is_sanitizer_call(n, source, summary) {
            has_san = true;
        } else if direct_sink_kind(n, source).is_some() {
            has_sink = true;
        }
        true
    });
    has_san && !has_sink
}

fn is_evp_finalizer(call: Node<'_>, source: &str) -> bool {
    callee_segments(call, source).last().is_some_and(|s| {
        matches!(
            s.as_str(),
            "EVP_DigestFinal" | "EVP_DigestFinal_ex" | "EVP_Digest"
        )
    })
}

fn is_sanitizer_call(call: Node<'_>, source: &str, summary: &LocalHelperSummary) -> bool {
    let segs = callee_segments(call, source);
    let Some(last) = segs.last() else {
        return false;
    };
    if segs.len() == 1 {
        if summary.sanitizers.contains(last) {
            return true;
        }
        if summary.all_local_names.contains(last) {
            return false;
        }
    }
    if matches!(
        last.as_str(),
        "SHA256"
            | "SHA512"
            | "EVP_Digest"
            | "EVP_DigestFinal"
            | "EVP_DigestFinal_ex"
            | "PKCS5_PBKDF2_HMAC"
    ) || last.starts_with("argon2")
        || last.starts_with("bcrypt")
        || last.starts_with("PBKDF2")
    {
        return true;
    }
    has_sanitizer_keyword(last)
}

fn direct_sink_kind(call: Node<'_>, source: &str) -> Option<String> {
    let segs = callee_segments(call, source);
    let last = segs.last()?.as_str();
    if matches!(last, "printf" | "vprintf" | "syslog") {
        return Some(last.to_string());
    }
    if last == "fprintf" {
        if let Some(first) = call_args(call).first() {
            let txt = node_text(*first, source).trim();
            if txt == "stderr" || txt == "stdout" {
                return Some(format!("fprintf({txt})"));
            }
        }
    }
    if segs.iter().any(|s| s == "spdlog") {
        return Some(segs.join("::"));
    }
    if matches!(
        last,
        "sqlite3_exec" | "sqlite3_prepare" | "sqlite3_prepare_v2" | "sqlite3_prepare16_v2"
    ) {
        return Some(last.to_string());
    }
    if segs.len() >= 2 {
        let recv = segs[segs.len() - 2].to_ascii_lowercase();
        if (recv.contains("log") || recv == "logger")
            && matches!(last, "info" | "debug" | "warn" | "error" | "trace" | "log")
        {
            return Some(format!("{recv}.{last}"));
        }
        if (recv.contains("db") || recv.contains("repo") || recv.contains("store"))
            && matches!(
                last,
                "insert" | "save" | "write" | "update" | "execute" | "exec"
            )
        {
            return Some(format!("{recv}.{last}"));
        }
    }
    None
}

fn is_unbounded_scanf_fmt(fmt: &str) -> bool {
    let bytes = fmt.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'%' {
                i += 2;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b's' {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn is_string_literal_arg(node: Node<'_>) -> bool {
    let mut cur = node;
    while cur.kind() == "parenthesized_expression" {
        if let Some(inner) = cur.named_child(0) {
            cur = inner;
        } else {
            break;
        }
    }
    matches!(cur.kind(), "string_literal" | "concatenated_string")
}

#[derive(Default, Clone)]
struct FlowState {
    tainted: HashSet<String>,
    sanitized: HashSet<String>,
}

impl FlowState {
    fn join(&mut self, other: &Self) {
        self.tainted.extend(other.tainted.iter().cloned());
        self.sanitized
            .retain(|v| other.sanitized.contains(v) && !self.tainted.contains(v));
    }
}

pub(super) fn analyze_function_security(
    func: &CppFunc<'_>,
    source: &str,
    summary: &LocalHelperSummary,
    collector: &mut AnalysisCollector<'_>,
) {
    walk_cursor(func.body, |n| {
        if n.kind() != "call_expression" {
            return true;
        }
        let segs = callee_segments(n, source);
        let Some(last) = segs.last().map(String::as_str) else {
            return true;
        };
        let line = n.start_position().row + 1;
        let args = call_args(n);

        if matches!(last, "gets" | "strcpy" | "strcat" | "sprintf" | "vsprintf") {
            collector.push_finding(
                "cpp-unsafe-buffer-api",
                Some(&func.name),
                line,
                Severity::Critical,
                FindingCategory::Security,
                format!("Unsafe unbounded C buffer API `{last}()`"),
            );
        } else if matches!(last, "scanf" | "sscanf" | "fscanf") {
            let fmt_idx = if last == "scanf" { 0 } else { 1 };
            if let Some(fmt_node) = args.get(fmt_idx) {
                let txt = node_text(*fmt_node, source);
                if fmt_node.kind() == "string_literal" && is_unbounded_scanf_fmt(txt) {
                    collector.push_finding(
                        "cpp-unsafe-buffer-api",
                        Some(&func.name),
                        line,
                        Severity::Critical,
                        FindingCategory::Security,
                        format!("Unbounded `%s` format specifier in `{last}()`"),
                    );
                }
            }
        } else if matches!(last, "system" | "popen" | "_popen") {
            if let Some(cmd_arg) = args.first() {
                if !is_string_literal_arg(*cmd_arg) {
                    collector.push_finding(
                        "cpp-command-injection",
                        Some(&func.name),
                        line,
                        Severity::Critical,
                        FindingCategory::Security,
                        format!("Non-literal command passed to `{last}()`"),
                    );
                }
            }
        } else if matches!(last, "SSL_CTX_set_verify" | "SSL_set_verify") {
            if args
                .iter()
                .any(|a| node_text(*a, source).trim() == "SSL_VERIFY_NONE")
            {
                collector.push_finding(
                    "cpp-tls-verify-disabled",
                    Some(&func.name),
                    line,
                    Severity::Critical,
                    FindingCategory::Security,
                    format!("TLS peer verification disabled via `SSL_VERIFY_NONE` in `{last}()`"),
                );
            }
        } else if last == "curl_easy_setopt" && args.len() >= 3 {
            let opt = node_text(args[1], source).trim();
            let val = node_text(args[2], source).trim();
            if matches!(opt, "CURLOPT_SSL_VERIFYPEER" | "CURLOPT_SSL_VERIFYHOST")
                && matches!(val, "0" | "0L" | "0l" | "false")
            {
                collector.push_finding(
                    "cpp-tls-verify-disabled",
                    Some(&func.name),
                    line,
                    Severity::Critical,
                    FindingCategory::Security,
                    format!("libcurl TLS verification disabled (`{opt} = {val}`)"),
                );
            }
        }
        true
    });

    let mut state = FlowState::default();
    for p in &func.params {
        if is_sensitive_name(p) {
            state.tainted.insert(p.clone());
        }
    }
    scan_stmt_for_sinks(
        func.body,
        source,
        &mut state,
        summary,
        &mut |node, sink_label| {
            let line = node.start_position().row + 1;
            collector.push_finding(
                "sensitive-unsanitized-sink",
                Some(&func.name),
                line,
                Severity::Critical,
                FindingCategory::Security,
                format!("Sensitive value flows to `{sink_label}` without sanitization"),
            );
        },
    );
}

fn expr_is_tainted(
    expr: Node<'_>,
    source: &str,
    state: &FlowState,
    summary: &LocalHelperSummary,
) -> bool {
    let mut hit = false;
    walk_cursor(expr, |n| {
        if hit {
            return false;
        }
        if n.kind() == "call_expression" {
            return !is_sanitizer_call(n, source, summary);
        }
        if n.kind() == "identifier" {
            let txt = node_text(n, source);
            if !state.sanitized.contains(txt)
                && (state.tainted.contains(txt) || is_sensitive_name(txt))
            {
                hit = true;
                return false;
            }
        }
        true
    });
    hit
}

fn expr_is_sanitized(expr: Node<'_>, source: &str, summary: &LocalHelperSummary) -> bool {
    let mut found = false;
    walk_cursor(expr, |n| {
        if n.kind() == "call_expression" && is_sanitizer_call(n, source, summary) {
            found = true;
            return false;
        }
        true
    });
    found
}

fn scan_stmt_for_sinks<'a>(
    stmt: Node<'a>,
    source: &'a str,
    state: &mut FlowState,
    summary: &LocalHelperSummary,
    on_hit: &mut impl FnMut(Node<'a>, String),
) {
    match stmt.kind() {
        "compound_statement" => {
            let mut cursor = stmt.walk();
            for child in stmt.named_children(&mut cursor) {
                scan_stmt_for_sinks(child, source, state, summary, on_hit);
            }
        }
        "if_statement" => {
            if let Some(cond) = stmt.child_by_field_name("condition") {
                check_expr_sinks(cond, source, state, summary, on_hit);
            }
            let pre = state.clone();
            let mut cons_state = pre.clone();
            if let Some(cons) = stmt.child_by_field_name("consequence") {
                scan_stmt_for_sinks(cons, source, &mut cons_state, summary, on_hit);
            }
            let mut alt_state = pre;
            if let Some(alt) = stmt.child_by_field_name("alternative") {
                let alt_inner = alt
                    .child_by_field_name("statement")
                    .or_else(|| alt.named_child(0))
                    .unwrap_or(alt);
                scan_stmt_for_sinks(alt_inner, source, &mut alt_state, summary, on_hit);
            }
            cons_state.join(&alt_state);
            *state = cons_state;
        }
        "declaration" => {
            let mut cursor = stmt.walk();
            for child in stmt.named_children(&mut cursor) {
                if child.kind() == "init_declarator" {
                    if let Some(val) = child.child_by_field_name("value") {
                        check_expr_sinks(val, source, state, summary, on_hit);
                        if let Some(decl) = child.child_by_field_name("declarator") {
                            if let Some(var) = extract_declarator_ident(decl, source) {
                                update_binding(&var, val, source, state, summary);
                            }
                        }
                    }
                }
            }
        }
        "expression_statement" => {
            if let Some(expr) = stmt.named_child(0) {
                if expr.kind() == "assignment_expression" {
                    if let (Some(left), Some(right)) = (
                        expr.child_by_field_name("left"),
                        expr.child_by_field_name("right"),
                    ) {
                        check_expr_sinks(right, source, state, summary, on_hit);
                        if let Some(var) = extract_declarator_ident(left, source) {
                            update_binding(&var, right, source, state, summary);
                        }
                    }
                } else {
                    check_expr_sinks(expr, source, state, summary, on_hit);
                }
            }
        }
        _ => {
            let mut cursor = stmt.walk();
            for child in stmt.named_children(&mut cursor) {
                scan_stmt_for_sinks(child, source, state, summary, on_hit);
            }
        }
    }
}

fn update_binding(
    var: &str,
    rhs: Node<'_>,
    source: &str,
    state: &mut FlowState,
    summary: &LocalHelperSummary,
) {
    if expr_is_sanitized(rhs, source, summary) {
        state.tainted.remove(var);
        state.sanitized.insert(var.to_string());
    } else if expr_is_tainted(rhs, source, state, summary) {
        state.sanitized.remove(var);
        state.tainted.insert(var.to_string());
    } else {
        state.tainted.remove(var);
    }
}

fn check_expr_sinks<'a>(
    expr: Node<'a>,
    source: &'a str,
    state: &FlowState,
    summary: &LocalHelperSummary,
    on_hit: &mut impl FnMut(Node<'a>, String),
) {
    walk_cursor(expr, |n| {
        if n.kind() == "binary_expression" {
            let txt = node_text(n, source);
            if (txt.contains("cout") || txt.contains("cerr"))
                && n.child_by_field_name("operator")
                    .is_some_and(|op| node_text(op, source) == "<<")
            {
                if let Some(right) = n.child_by_field_name("right") {
                    if expr_is_tainted(right, source, state, summary) {
                        on_hit(n, "std::cout".to_string());
                        return false;
                    }
                }
            }
        }
        if n.kind() != "call_expression" {
            return true;
        }
        if is_sanitizer_call(n, source, summary) {
            return false;
        }
        if let Some(label) = direct_sink_kind(n, source) {
            if call_args(n)
                .into_iter()
                .any(|a| expr_is_tainted(a, source, state, summary))
            {
                on_hit(n, label);
            }
        } else if let Some(last) = callee_segments(n, source).last() {
            if let Some(indices) = summary.sink_params.get(last) {
                let args = call_args(n);
                if indices.iter().any(|&i| {
                    args.get(i)
                        .is_some_and(|a| expr_is_tainted(*a, source, state, summary))
                }) {
                    on_hit(n, last.clone());
                }
            }
        }
        true
    });
}

pub(super) fn analyze_function_fail_open(
    func: &CppFunc<'_>,
    source: &str,
    collector: &mut AnalysisCollector<'_>,
) {
    let is_auth_fn = split_identifier_tokens(&func.name).iter().any(|t| {
        matches!(
            t.as_str(),
            "auth" | "verify" | "validate" | "check" | "login" | "allow" | "permit"
        )
    });

    walk_cursor(func.body, |n| {
        if n.kind() == "catch_clause" {
            walk_cursor(n, |inner| {
                if inner.kind() == "return_statement"
                    && inner
                        .named_child(0)
                        .is_some_and(|v| node_text(v, source).trim() == "true")
                {
                    collector.push_finding(
                        "fail-open-auth",
                        Some(&func.name),
                        inner.start_position().row + 1,
                        Severity::High,
                        FindingCategory::Security,
                        "Catch block fails open by returning `true`",
                    );
                }
                true
            });
            return false;
        }
        if is_auth_fn && n.kind() == "if_statement" {
            let cond_txt = n
                .child_by_field_name("condition")
                .map_or("", |c| node_text(c, source));
            if cond_txt.contains("err")
                || cond_txt.contains("nullptr")
                || cond_txt.contains("NULL")
                || cond_txt.contains("!")
                || cond_txt.contains("< 0")
            {
                if let Some(cons) = n.child_by_field_name("consequence") {
                    walk_cursor(cons, |inner| {
                        if inner.kind() == "return_statement"
                            && inner
                                .named_child(0)
                                .is_some_and(|v| node_text(v, source).trim() == "true")
                        {
                            collector.push_finding(
                                "fail-open-auth",
                                Some(&func.name),
                                inner.start_position().row + 1,
                                Severity::High,
                                FindingCategory::Security,
                                "Auth/verify error branch fails open by returning `true`",
                            );
                        }
                        true
                    });
                }
            }
        }
        true
    });
}
