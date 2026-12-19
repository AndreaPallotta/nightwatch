use std::collections::HashSet;

use tree_sitter::Node;

use crate::model::{FindingCategory, Severity};

use super::{
    call_args, callee_segments, node_text, split_identifier_tokens, walk_cursor, AnalysisCollector,
    GoFunc,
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
                | ("refresh", "token")
                | ("access", "token")
                | ("client", "secret")
                | ("private", "key")
                | ("secret", "key")
                | ("signing", "key")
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
                | "scrypt"
                | "subtle"
                | "encrypt"
                | "encrypted"
                | "redact"
                | "redacted"
                | "mask"
                | "masked"
        )
    })
}

fn expr_contains_sanitizer(node: Node<'_>, source: &str, sanitized_vars: &HashSet<String>) -> bool {
    let mut found = false;
    walk_cursor(node, |n| {
        if found {
            return false;
        }
        match n.kind() {
            "identifier" | "field_identifier" => {
                let name = node_text(n, source);
                if sanitized_vars.contains(name) || has_sanitizer_keyword(name) {
                    found = true;
                    return false;
                }
            }
            "selector_expression" => {
                if has_sanitizer_keyword(node_text(n, source)) {
                    found = true;
                    return false;
                }
            }
            "call_expression" => {
                for seg in callee_segments(n, source) {
                    if has_sanitizer_keyword(&seg) {
                        found = true;
                        return false;
                    }
                }
            }
            _ => {}
        }
        true
    });
    found
}

fn collect_identifiers(node: Node<'_>, source: &str) -> Vec<String> {
    let mut idents = Vec::new();
    walk_cursor(node, |n| {
        if matches!(n.kind(), "identifier" | "field_identifier") {
            let name = node_text(n, source).trim();
            if !name.is_empty() && name != "_" {
                idents.push(name.to_string());
            }
        }
        true
    });
    idents
}

fn is_string_literal(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "interpreted_string_literal" | "raw_string_literal"
    )
}

fn literal_text<'a>(node: Node<'a>, source: &'a str) -> Option<&'a str> {
    if !is_string_literal(node) {
        return None;
    }
    Some(
        node_text(node, source)
            .trim()
            .trim_matches(|c| c == '"' || c == '`'),
    )
}

fn is_dynamic_sql_arg(node: Node<'_>, source: &str) -> bool {
    match node.kind() {
        "binary_expression" => node
            .child_by_field_name("operator")
            .is_some_and(|op| node_text(op, source) == "+"),
        "call_expression" => {
            let full = callee_segments(node, source).join(".");
            matches!(full.as_str(), "fmt.Sprintf" | "strings.Join")
        }
        _ => false,
    }
}

pub(super) fn analyze_function_security(
    func: &GoFunc<'_>,
    source: &str,
    collector: &mut AnalysisCollector<'_>,
) {
    let mut sensitive_vars: HashSet<String> = func
        .params
        .iter()
        .filter(|p| is_sensitive_name(p))
        .cloned()
        .collect();
    let mut sanitized_vars: HashSet<String> = HashSet::new();

    walk_cursor(func.body, |node| {
        match node.kind() {
            "short_var_declaration" | "assignment_statement" => {
                if let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) {
                    track_assignment(
                        left,
                        right,
                        source,
                        &mut sensitive_vars,
                        &mut sanitized_vars,
                    );
                }
            }
            "var_spec" => {
                if let (Some(left), Some(right)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("value"),
                ) {
                    track_assignment(
                        left,
                        right,
                        source,
                        &mut sensitive_vars,
                        &mut sanitized_vars,
                    );
                }
            }
            "keyed_element" => {
                if let (Some(k), Some(v)) = (node.named_child(0), node.named_child(1)) {
                    let key_txt = node_text(k, source).trim();
                    let val_txt = node_text(v, source).trim();
                    if key_txt == "InsecureSkipVerify" && val_txt == "true" {
                        collector.push_finding(
                            "go-tls-verify-disabled",
                            Some(&func.name),
                            node.start_position().row + 1,
                            Severity::Critical,
                            FindingCategory::Security,
                            "TLS verification disabled via `InsecureSkipVerify: true`",
                        );
                    }
                }
            }
            "call_expression" => {
                check_go_call(
                    node,
                    source,
                    &func.name,
                    &sensitive_vars,
                    &sanitized_vars,
                    collector,
                );
            }
            _ => {}
        }
        true
    });
}

fn track_assignment(
    left: Node<'_>,
    right: Node<'_>,
    source: &str,
    sensitive_vars: &mut HashSet<String>,
    sanitized_vars: &mut HashSet<String>,
) {
    let lhs_idents = collect_identifiers(left, source);
    let rhs_sanitized = expr_contains_sanitizer(right, source, sanitized_vars);
    let rhs_sensitive = collect_identifiers(right, source)
        .iter()
        .any(|id| sensitive_vars.contains(id) || is_sensitive_name(id));
    for lhs in lhs_idents {
        if rhs_sanitized {
            sanitized_vars.insert(lhs.clone());
            sensitive_vars.remove(&lhs);
        } else if is_sensitive_name(&lhs) || rhs_sensitive {
            sensitive_vars.insert(lhs);
        }
    }
}

fn check_go_call(
    call: Node<'_>,
    source: &str,
    func_name: &str,
    sensitive_vars: &HashSet<String>,
    sanitized_vars: &HashSet<String>,
    collector: &mut AnalysisCollector<'_>,
) {
    let segs = callee_segments(call, source);
    let Some(last) = segs.last().map(String::as_str) else {
        return;
    };
    let full = segs.join(".");
    let line = call.start_position().row + 1;
    let args = call_args(call);

    // 1. Command injection via exec.Command / exec.CommandContext
    if matches!(full.as_str(), "exec.Command" | "exec.CommandContext") {
        let cmd_args: &[Node<'_>] = if full == "exec.CommandContext" && args.len() > 1 {
            &args[1..]
        } else {
            &args
        };
        if let Some(first) = cmd_args.first() {
            if let Some(bin) = literal_text(*first, source) {
                let is_shell = matches!(bin, "sh" | "bash" | "cmd" | "cmd.exe" | "powershell");
                if is_shell
                    && cmd_args.len() >= 3
                    && literal_text(cmd_args[1], source).is_some_and(|f| matches!(f, "-c" | "/C"))
                    && !is_string_literal(cmd_args[2])
                {
                    collector.push_finding(
                        "go-command-injection",
                        Some(func_name),
                        line,
                        Severity::Critical,
                        FindingCategory::Security,
                        format!("`{full}` invokes shell with dynamic command argument"),
                    );
                }
            } else {
                collector.push_finding(
                    "go-command-injection",
                    Some(func_name),
                    line,
                    Severity::Critical,
                    FindingCategory::Security,
                    format!("`{full}` called with dynamic non-literal executable"),
                );
            }
        }
    }

    // 2. SQL injection in Query / Exec family
    if matches!(
        last,
        "Query" | "QueryRow" | "Exec" | "QueryContext" | "QueryRowContext" | "ExecContext"
    ) {
        let sql_idx = if last.ends_with("Context") { 1 } else { 0 };
        if let Some(sql_arg) = args.get(sql_idx) {
            if is_dynamic_sql_arg(*sql_arg, source) {
                collector.push_finding(
                    "go-sql-injection",
                    Some(func_name),
                    line,
                    Severity::Critical,
                    FindingCategory::Security,
                    format!("Dynamic SQL constructed for `{full}` instead of placeholders"),
                );
            }
        }
    }

    // 3. Sensitive unsanitized sink
    let is_sink = matches!(
        last,
        "Exec"
            | "ExecContext"
            | "Query"
            | "QueryContext"
            | "Create"
            | "Save"
            | "Insert"
            | "Println"
            | "Printf"
            | "Print"
            | "Info"
            | "Infof"
            | "Error"
            | "Errorf"
            | "Debug"
            | "Debugf"
    );
    if is_sink {
        for arg in args {
            if expr_contains_sanitizer(arg, source, sanitized_vars) {
                continue;
            }
            for ident in collect_identifiers(arg, source) {
                if sanitized_vars.contains(&ident) || has_sanitizer_keyword(&ident) {
                    continue;
                }
                if sensitive_vars.contains(&ident) || is_sensitive_name(&ident) {
                    collector.push_finding(
                        "sensitive-unsanitized-sink",
                        Some(func_name),
                        line,
                        Severity::Critical,
                        FindingCategory::Security,
                        format!(
                            "Sensitive identifier `{ident}` flows to `{full}` without hashing/sanitization"
                        ),
                    );
                    break;
                }
            }
        }
    }
}

pub(super) fn analyze_function_fail_open(
    func: &GoFunc<'_>,
    source: &str,
    collector: &mut AnalysisCollector<'_>,
) {
    let lower_name = func.name.to_ascii_lowercase();
    let is_auth_fn = ["auth", "verify", "check", "valid", "allow", "perm", "token"]
        .iter()
        .any(|kw| lower_name.contains(kw));

    walk_cursor(func.body, |node| {
        if is_auth_fn && node.kind() == "if_statement" {
            let cond_txt = node
                .child_by_field_name("condition")
                .map(|c| node_text(c, source))
                .unwrap_or("");
            if cond_txt.contains("err != nil") {
                if let Some(conseq) = node.child_by_field_name("consequence") {
                    let mut bad_line = None;
                    walk_cursor(conseq, |inner| {
                        if inner.kind() == "return_statement" {
                            let ret_txt = node_text(inner, source);
                            if ret_txt.contains("true")
                                || ret_txt.trim() == "return nil"
                                || ret_txt.trim() == "return"
                            {
                                bad_line = Some(inner.start_position().row + 1);
                                return false;
                            }
                        }
                        true
                    });
                    if let Some(line) = bad_line {
                        collector.push_finding(
                            "fail-open-auth",
                            Some(&func.name),
                            line,
                            Severity::High,
                            FindingCategory::Security,
                            format!(
                                "Auth/check function `{}` fails open inside `if err != nil`",
                                func.name
                            ),
                        );
                    }
                }
            }
        } else if matches!(
            node.kind(),
            "short_var_declaration" | "assignment_statement"
        ) {
            if let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                let lhs = collect_identifiers(left, source);
                let has_blank = node_text(left, source).split(',').any(|s| s.trim() == "_");
                let rhs_lower = node_text(right, source).to_ascii_lowercase();
                let security_call = ["verify", "auth", "parse", "hmac", "decrypt", "signature"]
                    .iter()
                    .any(|kw| rhs_lower.contains(kw));
                if has_blank && security_call && (is_auth_fn || lhs.is_empty() || !lhs.is_empty()) {
                    let line = node.start_position().row + 1;
                    collector.push_finding(
                        "fail-open-auth",
                        Some(&func.name),
                        line,
                        Severity::High,
                        FindingCategory::Security,
                        "Security/verification error return value discarded with `_`",
                    );
                }
            }
        }
        true
    });
}
