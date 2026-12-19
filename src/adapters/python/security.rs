use std::collections::HashSet;

use tree_sitter::Node;

use crate::model::{FindingCategory, Severity};

use super::{
    call_args, callee_segments, node_text, split_identifier_tokens, walk_cursor, AnalysisCollector,
    PyFunc,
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
    let lower = ident.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "generate_password_hash" | "make_password" | "pbkdf2_hmac" | "scrypt" | "compare_digest"
    ) {
        return true;
    }
    split_identifier_tokens(ident).iter().any(|t| {
        matches!(
            t.as_str(),
            "hash"
                | "hashed"
                | "hashlib"
                | "sha256"
                | "sha512"
                | "argon2"
                | "bcrypt"
                | "pbkdf2"
                | "hmac"
                | "scrypt"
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
            "identifier" => {
                let name = node_text(n, source);
                if sanitized_vars.contains(name) || has_sanitizer_keyword(name) {
                    found = true;
                    return false;
                }
            }
            "attribute" => {
                if has_sanitizer_keyword(node_text(n, source)) {
                    found = true;
                    return false;
                }
            }
            "call" => {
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
        if n.kind() == "identifier" {
            let name = node_text(n, source).trim();
            if !name.is_empty() {
                idents.push(name.to_string());
            }
        }
        true
    });
    idents
}

fn has_interpolation(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    let has = node
        .named_children(&mut cursor)
        .any(|c| c.kind() == "interpolation");
    has
}

fn is_plain_string_literal(node: Node<'_>) -> bool {
    node.kind() == "string" && !has_interpolation(node)
}

fn is_dynamic_sql_arg(node: Node<'_>, source: &str) -> bool {
    match node.kind() {
        "string" => has_interpolation(node),
        "binary_operator" => {
            let op = node
                .child_by_field_name("operator")
                .map(|n| node_text(n, source))
                .unwrap_or("");
            matches!(op, "+" | "%")
        }
        "call" => {
            let segs = callee_segments(node, source);
            segs.last().is_some_and(|s| s == "format")
        }
        _ => false,
    }
}

pub(super) fn analyze_function_security(
    func: &PyFunc<'_>,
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
            "assignment" => {
                if let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) {
                    if let Some(lhs) = left
                        .kind()
                        .eq("identifier")
                        .then(|| node_text(left, source).trim())
                        .filter(|s| !s.is_empty())
                    {
                        if expr_contains_sanitizer(right, source, &sanitized_vars) {
                            sanitized_vars.insert(lhs.to_string());
                            sensitive_vars.remove(lhs);
                        } else if is_sensitive_name(lhs)
                            || collect_identifiers(right, source)
                                .iter()
                                .any(|id| sensitive_vars.contains(id) || is_sensitive_name(id))
                        {
                            sensitive_vars.insert(lhs.to_string());
                        }
                    }
                }
            }
            "call" => {
                check_python_call(
                    node,
                    source,
                    &func.name,
                    &sensitive_vars,
                    &sanitized_vars,
                    collector,
                );
            }
            "attribute" => {
                let raw = node_text(node, source);
                if raw == "ssl._create_unverified_context" {
                    let line = node.start_position().row + 1;
                    collector.push_finding(
                        "py-tls-verify-disabled",
                        Some(&func.name),
                        line,
                        Severity::Critical,
                        FindingCategory::Security,
                        "TLS verification disabled via `ssl._create_unverified_context`",
                    );
                }
            }
            _ => {}
        }
        true
    });
}

fn check_python_call(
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
    let line = call.start_position().row + 1;
    let args = call_args(call);
    let full = segs.join(".");

    // 1. Command injection / dynamic code execution
    if segs.first().is_some_and(|s| s == "subprocess")
        && matches!(
            last,
            "run" | "Popen" | "call" | "check_call" | "check_output"
        )
    {
        let shell_true = args.iter().any(|arg| {
            arg.kind() == "keyword_argument"
                && arg
                    .child_by_field_name("name")
                    .is_some_and(|n| node_text(n, source) == "shell")
                && arg
                    .child_by_field_name("value")
                    .is_some_and(|v| node_text(v, source) == "True")
        });
        let first_positional = args
            .iter()
            .find(|a| a.kind() != "keyword_argument")
            .copied();
        if shell_true && first_positional.is_none_or(|a| !is_plain_string_literal(a)) {
            collector.push_finding(
                "py-command-injection",
                Some(func_name),
                line,
                Severity::Critical,
                FindingCategory::Security,
                format!("`{full}(..., shell=True)` executes a dynamic shell command"),
            );
        }
    } else if matches!(full.as_str(), "os.system" | "os.popen") {
        if let Some(first) = args.first() {
            if !is_plain_string_literal(*first) {
                collector.push_finding(
                    "py-command-injection",
                    Some(func_name),
                    line,
                    Severity::Critical,
                    FindingCategory::Security,
                    format!("`{full}(...)` called with a non-literal command string"),
                );
            }
        }
    } else if segs.len() == 1 && matches!(last, "eval" | "exec") {
        collector.push_finding(
            "py-command-injection",
            Some(func_name),
            line,
            Severity::Critical,
            FindingCategory::Security,
            format!("Dynamic Python execution via `{last}(...)`"),
        );
    }

    // 2. Unsafe deserialization
    if matches!(
        full.as_str(),
        "pickle.load" | "pickle.loads" | "marshal.load" | "marshal.loads"
    ) {
        collector.push_finding(
            "py-unsafe-deserialization",
            Some(func_name),
            line,
            Severity::Critical,
            FindingCategory::Security,
            format!("Unsafe binary deserialization via `{full}(...)`"),
        );
    } else if full == "yaml.load" {
        let uses_safe_loader = args.iter().any(|arg| {
            let txt = node_text(*arg, source);
            txt.contains("SafeLoader") || txt.contains("CSafeLoader")
        });
        if !uses_safe_loader {
            collector.push_finding(
                "py-unsafe-deserialization",
                Some(func_name),
                line,
                Severity::Critical,
                FindingCategory::Security,
                "`yaml.load(...)` called without `SafeLoader` (use `yaml.safe_load`)",
            );
        }
    }

    // 3. TLS verification disabled
    if args.iter().any(|arg| {
        arg.kind() == "keyword_argument"
            && arg
                .child_by_field_name("name")
                .is_some_and(|n| node_text(n, source) == "verify")
            && arg
                .child_by_field_name("value")
                .is_some_and(|v| node_text(v, source) == "False")
    }) {
        collector.push_finding(
            "py-tls-verify-disabled",
            Some(func_name),
            line,
            Severity::Critical,
            FindingCategory::Security,
            format!("TLS certificate verification disabled via `verify=False` in `{full}(...)`"),
        );
    }

    // 4. SQL injection
    if matches!(last, "execute" | "executemany" | "raw") {
        if let Some(first) = args.iter().find(|a| a.kind() != "keyword_argument") {
            if is_dynamic_sql_arg(*first, source) {
                collector.push_finding(
                    "py-sql-injection",
                    Some(func_name),
                    line,
                    Severity::Critical,
                    FindingCategory::Security,
                    format!(
                        "Dynamic SQL string built for `{full}(...)` instead of parameterized query"
                    ),
                );
            }
        }
    }

    // 5. Sensitive unsanitized sink
    let is_sink = matches!(
        last,
        "execute"
            | "executemany"
            | "insert"
            | "create"
            | "save"
            | "add"
            | "update"
            | "commit"
            | "print"
            | "info"
            | "debug"
            | "warning"
            | "error"
            | "log"
            | "write"
    );
    if is_sink {
        for arg in args {
            let value_node = if arg.kind() == "keyword_argument" {
                arg.child_by_field_name("value").unwrap_or(arg)
            } else {
                arg
            };
            if expr_contains_sanitizer(value_node, source, sanitized_vars) {
                continue;
            }
            for ident in collect_identifiers(value_node, source) {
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
                            "Sensitive identifier `{ident}` flows to `{full}(...)` without hashing/sanitization"
                        ),
                    );
                    break;
                }
            }
        }
    }
}

pub(super) fn analyze_function_fail_open(
    func: &PyFunc<'_>,
    source: &str,
    collector: &mut AnalysisCollector<'_>,
) {
    let lower_name = func.name.to_ascii_lowercase();
    let is_auth_fn = ["auth", "verify", "check", "valid", "perm", "allow", "token"]
        .iter()
        .any(|kw| lower_name.contains(kw));
    if !is_auth_fn {
        return;
    }

    walk_cursor(func.body, |node| {
        if node.kind() == "except_clause" {
            let mut returns_true_line = None;
            walk_cursor(node, |inner| {
                if inner.kind() == "return_statement" {
                    let mut cursor = inner.walk();
                    for ch in inner.named_children(&mut cursor) {
                        if ch.kind() == "true" || node_text(ch, source).trim() == "True" {
                            returns_true_line = Some(inner.start_position().row + 1);
                            return false;
                        }
                    }
                }
                true
            });
            if let Some(line) = returns_true_line {
                collector.push_finding(
                    "fail-open-auth",
                    Some(&func.name),
                    line,
                    Severity::High,
                    FindingCategory::Security,
                    format!(
                        "Auth/check function `{}` returns `True` inside `except` block (fail-open)",
                        func.name
                    ),
                );
            }
        }
        true
    });
}
