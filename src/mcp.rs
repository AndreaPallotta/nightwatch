use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{json, Value};

use crate::analyzer::run_scan_since;
use crate::config::InvariantsConfig;
use crate::git::GitRepo;
use crate::model::{AssumptionEntry, DisputeEntry, Finding, QuestionEntry, Result};
use crate::run_store::RunStore;

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Serves newline-delimited JSON-RPC 2.0 MCP requests over `reader` and `writer`
/// bound to an already-opened [`GitRepo`].
pub fn serve_stdio(repo: &GitRepo, reader: impl BufRead, writer: impl Write) -> Result<()> {
    let store = RunStore::open(repo)?;
    let ctx = McpContext::Pinned { repo, store };
    serve_loop(&ctx, reader, writer)
}

/// Serves newline-delimited JSON-RPC 2.0 MCP requests over `reader` and `writer`
/// while deferring [`GitRepo::open`] to `tools/call` time so global MCP harnesses
/// remain connected even when launched outside a Git repository.
pub fn serve_stdio_lazy(
    default_repo_path: PathBuf,
    reader: impl BufRead,
    writer: impl Write,
) -> Result<()> {
    let ctx = McpContext::Lazy { default_repo_path };
    serve_loop(&ctx, reader, writer)
}

enum McpContext<'a> {
    Pinned { repo: &'a GitRepo, store: RunStore },
    Lazy { default_repo_path: PathBuf },
}

fn serve_loop(
    ctx: &McpContext<'_>,
    mut reader: impl BufRead,
    mut writer: impl Write,
) -> Result<()> {
    let mut line = String::new();

    loop {
        line.clear();
        let bytes_read = reader.read_line(&mut line)?;
        if bytes_read == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(response) = handle_jsonrpc_line(ctx, trimmed) {
            serde_json::to_writer(&mut writer, &response)?;
            writer.write_all(b"\n")?;
            writer.flush()?;
        }
    }

    Ok(())
}

fn handle_jsonrpc_line(ctx: &McpContext<'_>, raw_line: &str) -> Option<Value> {
    let msg: Value = match serde_json::from_str(raw_line) {
        Ok(val) => val,
        Err(err) => {
            return Some(jsonrpc_error(
                Value::Null,
                -32700,
                format!("Parse error: {err}"),
            ));
        }
    };

    let Some(obj) = msg.as_object() else {
        return Some(jsonrpc_error(
            Value::Null,
            -32600,
            "Invalid Request: expected JSON object",
        ));
    };

    let id = obj.get("id").cloned();

    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return id
            .map(|req_id| jsonrpc_error(req_id, -32600, "Invalid Request: jsonrpc must be '2.0'"));
    }

    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return id.map(|req_id| {
            jsonrpc_error(req_id, -32600, "Invalid Request: missing string 'method'")
        });
    };

    // JSON-RPC 2.0 notifications omit `id` and MUST NOT receive a response.
    let req_id = id?;

    match method {
        "initialize" => Some(jsonrpc_ok(
            req_id,
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "nightwatch",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        )),
        "ping" => Some(jsonrpc_ok(req_id, json!({}))),
        "tools/list" => Some(jsonrpc_ok(req_id, json!({ "tools": tool_definitions() }))),
        "tools/call" => Some(handle_tools_call(ctx, req_id, obj.get("params"))),
        other => Some(jsonrpc_error(
            req_id,
            -32601,
            format!("Method not found: {other}"),
        )),
    }
}

fn handle_tools_call(ctx: &McpContext<'_>, req_id: Value, params: Option<&Value>) -> Value {
    let Some(params_obj) = params.and_then(Value::as_object) else {
        return jsonrpc_error(req_id, -32602, "Invalid params: expected object");
    };

    let Some(tool_name) = params_obj.get("name").and_then(Value::as_str) else {
        return jsonrpc_error(req_id, -32602, "Invalid params: missing tool 'name'");
    };

    let arguments = match params_obj.get("arguments") {
        None | Some(Value::Null) => json!({}),
        Some(val) if val.is_object() => val.clone(),
        Some(_) => {
            return jsonrpc_error(
                req_id,
                -32602,
                "Invalid params: 'arguments' must be an object",
            );
        }
    };

    if !matches!(
        tool_name,
        "nightwatch_list_invariants"
            | "nightwatch_log_assumption"
            | "nightwatch_flag_question"
            | "nightwatch_check_invariants"
            | "nightwatch_dispute_finding"
    ) {
        return jsonrpc_error(req_id, -32602, format!("Unknown tool: {tool_name}"));
    }

    let explicit_repo = match arguments.get("repo") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then_some(trimmed)
        }
        Some(_) => {
            return jsonrpc_error(req_id, -32602, "Invalid params: 'repo' must be a string");
        }
    };

    enum TargetRepo<'a> {
        Borrowed(&'a GitRepo, &'a RunStore),
        Opened(Box<(GitRepo, RunStore)>),
    }

    let resolved = match (ctx, explicit_repo) {
        (McpContext::Pinned { repo, store }, None) => Ok(TargetRepo::Borrowed(repo, store)),
        (McpContext::Pinned { .. }, Some(path)) => open_repo_and_store(Path::new(path)),
        (McpContext::Lazy { .. }, Some(path)) => open_repo_and_store(Path::new(path)),
        (McpContext::Lazy { default_repo_path }, None) => open_repo_and_store(default_repo_path),
    };

    fn open_repo_and_store<'a>(path: &Path) -> std::result::Result<TargetRepo<'a>, String> {
        let repo = GitRepo::open(path).map_err(|err| {
            format!(
                "No Git repository found at '{}': {err}. Pass a `repo` path argument or launch agy inside a Git project.",
                path.display()
            )
        })?;
        let store = RunStore::open(&repo)
            .map_err(|err| format!("Failed to open Nightwatch run store: {err}"))?;
        Ok(TargetRepo::Opened(Box::new((repo, store))))
    }

    let target = match resolved {
        Ok(target) => target,
        Err(msg) => return tool_error(req_id, msg),
    };

    let (repo, store): (&GitRepo, &RunStore) = match &target {
        TargetRepo::Borrowed(r, s) => (r, s),
        TargetRepo::Opened(boxed) => (&boxed.0, &boxed.1),
    };

    match tool_name {
        "nightwatch_list_invariants" => call_list_invariants(repo, store, req_id),
        "nightwatch_log_assumption" => call_log_assumption(store, req_id, arguments),
        "nightwatch_flag_question" => call_flag_question(store, req_id, arguments),
        "nightwatch_check_invariants" => call_check_invariants(repo, store, req_id, arguments),
        "nightwatch_dispute_finding" => call_dispute_finding(repo, store, req_id, arguments),
        _ => unreachable!(),
    }
}

fn call_list_invariants(repo: &GitRepo, store: &RunStore, req_id: Value) -> Value {
    let active_run = match store.active_meta() {
        Ok(meta) => meta.filter(|m| m.closed_at.is_none()),
        Err(err) => return tool_error(req_id, format!("Failed to read active run: {err}")),
    };

    let base_sha = match &active_run {
        Some(meta) => meta.base_sha.clone(),
        None => match repo.head_or_empty_tree_sha() {
            Ok(sha) => sha,
            Err(err) => return tool_error(req_id, format!("Failed to resolve base SHA: {err}")),
        },
    };

    let config = match InvariantsConfig::load_from_rev(repo, &base_sha) {
        Ok(cfg) => cfg,
        Err(err) => {
            return tool_error(
                req_id,
                format!("Failed to load invariants from '{base_sha}': {err}"),
            );
        }
    };

    let run_info = active_run.map(|meta| {
        json!({
            "run_id": meta.run_id,
            "branch": meta.branch,
            "issue": meta.issue,
            "base_sha": meta.base_sha,
        })
    });

    let payload = json!({
        "base_sha": base_sha,
        "run": run_info,
        "commit": config.commit,
        "tracker": config.tracker,
        "scope": config.scope,
        "rules": config.rules,
        "decisions": config.decisions,
        "allowlist": config.allowlist,
        "hard_rules": [
            {
                "rule_id": "invariant-tamper",
                "severity": "critical",
                "description": "Blocks modifications to .nightwatch/invariants.toml; rules are always loaded from base_sha"
            },
            {
                "rule_id": "protected-path",
                "severity": "high",
                "description": "Blocks changes matching [scope].protected_paths"
            },
            {
                "rule_id": "deleted-test-file",
                "severity": "high",
                "description": "Blocks deleting test or spec files"
            },
            {
                "rule_id": "secret-literal",
                "severity": "critical",
                "description": "Blocks hardcoded secret or private-key literals in added lines"
            },
            {
                "rule_id": "commit-too-large",
                "severity": "high",
                "description": "Blocks commits exceeding [commit].max_changed_lines or max_changed_files"
            },
            {
                "rule_id": "commit-missing-issue",
                "severity": "high",
                "description": "Blocks commit messages missing a valid [tracker] issue/task reference"
            },
            {
                "rule_id": "commit-issue-mismatch",
                "severity": "high",
                "description": "Blocks commit messages referencing a different issue than the run's bound issue"
            },
            {
                "rule_id": "sensitive-unsanitized-sink",
                "severity": "critical",
                "description": "Blocks sensitive identifiers flowing to persistence/logging sinks without sanitization"
            },
            {
                "rule_id": "skipped-test",
                "severity": "high",
                "description": "Blocks newly skipped or ignored tests"
            },
            {
                "rule_id": "assertion-count-drop",
                "severity": "high",
                "description": "Blocks net drops in test assertion counts"
            },
            {
                "rule_id": "tls-reject-unauthorized-false",
                "severity": "critical",
                "description": "Blocks rejectUnauthorized: false disabling TLS certificate verification in TypeScript/JavaScript"
            },
            {
                "rule_id": "jwt-alg-none",
                "severity": "critical",
                "description": "Blocks JWT signing or verification configured with alg: \"none\" in TypeScript/JavaScript"
            },
            {
                "rule_id": "jwt-decode-without-verify",
                "severity": "high",
                "description": "Blocks jwt.decode(...) without a corresponding jwt.verify(...) in TypeScript/JavaScript"
            },
            {
                "rule_id": "cors-wildcard-credentials",
                "severity": "high",
                "description": "Blocks CORS wildcard origin \"*\" combined with credentials: true in TypeScript/JavaScript"
            },
            {
                "rule_id": "fail-open-catch",
                "severity": "high",
                "description": "Blocks catch blocks that fail open by returning true in TypeScript/JavaScript"
            },
            {
                "rule_id": "tls-danger-accept-invalid-certs",
                "severity": "critical",
                "description": "Blocks danger_accept_invalid_certs(true) disabling TLS certificate verification in Rust"
            },
            {
                "rule_id": "jwt-signature-validation-disabled",
                "severity": "critical",
                "description": "Blocks insecure_disable_signature_validation() disabling JWT signature verification in Rust"
            },
            {
                "rule_id": "fail-open-auth",
                "severity": "high",
                "description": "Blocks auth checks failing open on errors (e.g. unwrap_or(true) or Err(_) => true) in Rust"
            },
            {
                "rule_id": "unsafe-block",
                "severity": "high",
                "description": "Blocks newly introduced unsafe blocks in Rust unless allowlisted or disputed"
            },
            {
                "rule_id": "cpp-unsafe-buffer-api",
                "severity": "critical",
                "description": "Blocks unsafe unbounded C/C++ buffer APIs (gets, strcpy, strcat, sprintf, vsprintf, unbounded %s scanf)"
            },
            {
                "rule_id": "cpp-command-injection",
                "severity": "critical",
                "description": "Blocks dynamic command arguments passed to system() or popen() in C/C++"
            },
            {
                "rule_id": "cpp-tls-verify-disabled",
                "severity": "critical",
                "description": "Blocks SSL_VERIFY_NONE and disabled libcurl peer/host TLS verification in C/C++"
            },
            {
                "rule_id": "breaking-api-change",
                "severity": "medium",
                "description": "Flags removed or unexported public symbols compared to base_sha"
            },
            {
                "rule_id": "py-command-injection",
                "severity": "critical",
                "description": "Blocks shell=True subprocess, os.system/popen, and eval/exec in Python"
            },
            {
                "rule_id": "py-unsafe-deserialization",
                "severity": "critical",
                "description": "Blocks pickle/marshal loads and yaml.load without SafeLoader in Python"
            },
            {
                "rule_id": "py-tls-verify-disabled",
                "severity": "critical",
                "description": "Blocks verify=False and unverified SSL contexts in Python"
            },
            {
                "rule_id": "py-sql-injection",
                "severity": "critical",
                "description": "Blocks interpolated or formatted SQL strings in Python execute() calls"
            },
            {
                "rule_id": "go-tls-verify-disabled",
                "severity": "critical",
                "description": "Blocks InsecureSkipVerify: true disabling TLS certificate verification in Go"
            },
            {
                "rule_id": "go-command-injection",
                "severity": "critical",
                "description": "Blocks exec.Command/CommandContext dynamic shells or executables in Go"
            },
            {
                "rule_id": "go-sql-injection",
                "severity": "critical",
                "description": "Blocks fmt.Sprintf or concatenated SQL in Go Query/Exec calls"
            },
            {
                "rule_id": "react-dangerously-set-inner-html",
                "severity": "critical",
                "description": "Blocks unsanitized dangerouslySetInnerHTML props in React/JSX"
            },
            {
                "rule_id": "frontend-public-secret-env",
                "severity": "critical",
                "description": "Blocks sensitive credentials exposed via NEXT_PUBLIC_/VITE_/REACT_APP_/NUXT_PUBLIC_ env vars"
            },
            {
                "rule_id": "react-unsafe-href",
                "severity": "high",
                "description": "Blocks javascript: URLs in React JSX href attributes"
            },
            {
                "rule_id": "react-unbounded-effect-fetch",
                "severity": "medium",
                "description": "Flags useEffect hooks running network or state updates without a dependency array"
            },
            {
                "rule_id": "vue-v-html-xss",
                "severity": "critical",
                "description": "Blocks unsanitized v-html bindings in Vue SFC templates"
            },
            {
                "rule_id": "vue-unsafe-href",
                "severity": "high",
                "description": "Blocks javascript: URLs in Vue template href bindings"
            },
            {
                "rule_id": "angular-bypass-security-trust",
                "severity": "critical",
                "description": "Blocks DomSanitizer.bypassSecurityTrust* calls in Angular"
            },
            {
                "rule_id": "angular-inner-html-xss",
                "severity": "high",
                "description": "Blocks unsanitized [innerHTML] bindings in Angular templates"
            },
            {
                "rule_id": "angular-fail-open-guard",
                "severity": "high",
                "description": "Blocks Angular route/auth guards returning of(true) inside catchError"
            },
            {
                "rule_id": "angular-subscribe-in-subscribe",
                "severity": "medium",
                "description": "Flags nested .subscribe() calls inside Angular observables"
            }
        ]
    });

    tool_ok(req_id, &payload)
}

#[derive(Debug, Deserialize)]
struct LogAssumptionArgs {
    category: String,
    summary: String,
    #[serde(default)]
    files_and_lines: Vec<String>,
    default_chosen: String,
    risk: String,
}

fn call_log_assumption(store: &RunStore, req_id: Value, arguments: Value) -> Value {
    let args: LogAssumptionArgs = match serde_json::from_value(arguments) {
        Ok(parsed) => parsed,
        Err(err) => {
            return jsonrpc_error(
                req_id,
                -32602,
                format!("Invalid arguments for nightwatch_log_assumption: {err}"),
            );
        }
    };

    if args.category.trim().is_empty()
        || args.summary.trim().is_empty()
        || args.default_chosen.trim().is_empty()
        || args.risk.trim().is_empty()
    {
        return tool_error(
            req_id,
            "Fields 'category', 'summary', 'default_chosen', and 'risk' must be non-empty",
        );
    }

    let entry = AssumptionEntry::new(
        args.category.trim(),
        args.summary.trim(),
        args.files_and_lines,
        args.default_chosen.trim(),
        args.risk.trim(),
    );
    if let Err(err) = store.append_assumption(&entry) {
        return tool_error(req_id, format!("Failed to persist assumption: {err}"));
    }

    tool_ok(req_id, &json!({ "logged": true, "entry": entry }))
}

#[derive(Debug, Deserialize)]
struct FlagQuestionArgs {
    question: String,
    default_chosen: String,
    #[serde(default)]
    alternatives: Vec<String>,
    #[serde(default)]
    files_and_lines: Vec<String>,
    risk: String,
}

fn call_flag_question(store: &RunStore, req_id: Value, arguments: Value) -> Value {
    let args: FlagQuestionArgs = match serde_json::from_value(arguments) {
        Ok(parsed) => parsed,
        Err(err) => {
            return jsonrpc_error(
                req_id,
                -32602,
                format!("Invalid arguments for nightwatch_flag_question: {err}"),
            );
        }
    };

    if args.question.trim().is_empty()
        || args.default_chosen.trim().is_empty()
        || args.risk.trim().is_empty()
    {
        return tool_error(
            req_id,
            "Fields 'question', 'default_chosen', and 'risk' must be non-empty",
        );
    }

    let entry = QuestionEntry::new(
        args.question.trim(),
        args.default_chosen.trim(),
        args.alternatives,
        args.files_and_lines,
        args.risk.trim(),
    );
    if let Err(err) = store.append_question(&entry) {
        return tool_error(req_id, format!("Failed to persist open question: {err}"));
    }

    tool_ok(req_id, &json!({ "flagged": true, "entry": entry }))
}

#[derive(Debug, Default, Deserialize)]
struct CheckInvariantsArgs {
    #[serde(default)]
    since_ref: Option<String>,
    #[serde(default)]
    staged_only: bool,
}

fn call_check_invariants(
    repo: &GitRepo,
    store: &RunStore,
    req_id: Value,
    arguments: Value,
) -> Value {
    let args: CheckInvariantsArgs = match serde_json::from_value(arguments) {
        Ok(parsed) => parsed,
        Err(err) => {
            return jsonrpc_error(
                req_id,
                -32602,
                format!("Invalid arguments for nightwatch_check_invariants: {err}"),
            );
        }
    };

    let since_ref = args
        .since_ref
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let report = match run_scan_since(repo, store, since_ref, args.staged_only) {
        Ok(rep) => rep,
        Err(err) => return tool_error(req_id, format!("Scan failed: {err}")),
    };

    let payload = json!({
        "base_sha": report.base_sha,
        "staged_only": args.staged_only,
        "blocked": report.blocked,
        "finding_count": report.findings.len(),
        "findings": report.findings,
        "disputed_suppressions": report.disputed_suppressions,
    });
    tool_ok(req_id, &payload)
}

#[derive(Debug, Deserialize)]
struct DisputeFindingArgs {
    #[serde(default)]
    finding_id: Option<String>,
    #[serde(default)]
    rule_id: Option<String>,
    #[serde(default)]
    file: Option<String>,
    #[serde(default)]
    symbol: Option<String>,
    reason: String,
    #[serde(default)]
    staged_only: Option<bool>,
    #[serde(default)]
    since_ref: Option<String>,
}

struct ResolvedDisputeTarget {
    finding_id: String,
    rule_id: String,
    file: String,
    symbol: Option<String>,
}

fn call_dispute_finding(
    repo: &GitRepo,
    store: &RunStore,
    req_id: Value,
    arguments: Value,
) -> Value {
    let args: DisputeFindingArgs = match serde_json::from_value(arguments) {
        Ok(parsed) => parsed,
        Err(err) => {
            return jsonrpc_error(
                req_id,
                -32602,
                format!("Invalid arguments for nightwatch_dispute_finding: {err}"),
            );
        }
    };

    let reason = args.reason.trim();
    if reason.is_empty() {
        return tool_error(req_id, "Dispute 'reason' must be non-empty");
    }

    let finding_id = args
        .finding_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let rule_id = args
        .rule_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let file = args
        .file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let symbol = args
        .symbol
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let since_ref = args
        .since_ref
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let target = match (rule_id, file, finding_id) {
        (Some(rule), Some(path), provided_id) => {
            let expected_id = Finding::make_id(rule, path, symbol.as_deref());
            if let Some(fid) = provided_id {
                if fid != expected_id {
                    return tool_error(
                        req_id,
                        format!(
                            "finding_id '{fid}' does not match ({rule}, {path}, {:?}) (expected '{expected_id}')",
                            symbol
                        ),
                    );
                }
            }
            ResolvedDisputeTarget {
                finding_id: expected_id,
                rule_id: rule.to_string(),
                file: path.to_string(),
                symbol,
            }
        }
        (None, None, Some(fid)) => {
            match resolve_finding_target(repo, store, since_ref, args.staged_only, fid) {
                Ok(Some(resolved)) => resolved,
                Ok(None) => {
                    return tool_error(
                        req_id,
                        format!(
                            "Finding '{fid}' was not found in the current working-tree or staged scan; run nightwatch_check_invariants or pass exact (rule_id, file, symbol)"
                        ),
                    );
                }
                Err(err) => {
                    return tool_error(req_id, format!("Failed to resolve finding '{fid}': {err}"));
                }
            }
        }
        _ => {
            return jsonrpc_error(
                req_id,
                -32602,
                "Invalid params: provide either 'finding_id' or both 'rule_id' and 'file'",
            );
        }
    };

    if target.rule_id == "invariant-tamper" {
        return tool_error(
            req_id,
            "Cannot dispute 'invariant-tamper': modifications to .nightwatch/invariants.toml are non-disputable",
        );
    }

    let entry = DisputeEntry::new(
        target.finding_id,
        target.rule_id,
        target.file,
        target.symbol,
        reason,
    );
    if let Err(err) = store.append_dispute(&entry) {
        return tool_error(req_id, format!("Failed to persist dispute: {err}"));
    }

    tool_ok(req_id, &json!({ "disputed": true, "entry": entry }))
}

fn resolve_finding_target(
    repo: &GitRepo,
    store: &RunStore,
    since_ref: Option<&str>,
    staged_only: Option<bool>,
    finding_id: &str,
) -> Result<Option<ResolvedDisputeTarget>> {
    let find_in_scan = |staged: bool| -> Result<Option<ResolvedDisputeTarget>> {
        let report = run_scan_since(repo, store, since_ref, staged)?;
        Ok(report
            .findings
            .into_iter()
            .find(|f| f.id == finding_id)
            .map(|f| ResolvedDisputeTarget {
                finding_id: f.id,
                rule_id: f.rule_id,
                file: f.file,
                symbol: f.symbol,
            }))
    };

    match staged_only {
        Some(staged) => {
            if let Some(found) = find_in_scan(staged)? {
                return Ok(Some(found));
            }
        }
        None => {
            if let Some(found) = find_in_scan(false)? {
                return Ok(Some(found));
            }
            if let Some(found) = find_in_scan(true)? {
                return Ok(Some(found));
            }
        }
    }

    // If the finding was already disputed earlier in the active run, or recorded by Layer 2 audit,
    // resolve from the active ledger without re-running external checks.
    let active_run = store.active_meta()?.is_some_and(|m| m.closed_at.is_none());
    if active_run {
        let ledger = store.load_ledger()?;
        if let Some(existing) = ledger
            .disputes
            .iter()
            .rev()
            .find(|d| d.finding_id == finding_id)
        {
            return Ok(Some(ResolvedDisputeTarget {
                finding_id: existing.finding_id.clone(),
                rule_id: existing.rule_id.clone(),
                file: existing.file.clone(),
                symbol: existing.symbol.clone(),
            }));
        }
        if let Some(verdict) = ledger
            .audit_verdicts
            .iter()
            .rev()
            .find(|v| v.id == finding_id && crate::verifier::verdict_to_finding(v).is_some())
        {
            return Ok(Some(ResolvedDisputeTarget {
                finding_id: verdict.id.clone(),
                rule_id: crate::verifier::LAYER2_AUDIT_RULE_ID.to_string(),
                file: verdict.file.clone(),
                symbol: verdict.symbol.clone(),
            }));
        }
    }

    Ok(None)
}

fn tool_definitions() -> Vec<Value> {
    let repo_prop = json!({
        "type": "string",
        "description": "Target repo path (default: cwd)"
    });
    vec![
        json!({
            "name": "nightwatch_list_invariants",
            "description": "List active invariants, rules, and ADRs from base_sha.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo": repo_prop
                },
                "required": []
            }
        }),
        json!({
            "name": "nightwatch_log_assumption",
            "description": "Log an implementation assumption or fallback for post-run review.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo": repo_prop,
                    "category": {
                        "type": "string",
                        "description": "Category (auth, security, config, api, data_model, other)"
                    },
                    "summary": {
                        "type": "string",
                        "description": "Concise assumption summary"
                    },
                    "files_and_lines": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Affected file:line list"
                    },
                    "default_chosen": {
                        "type": "string",
                        "description": "Chosen default or fallback"
                    },
                    "risk": {
                        "type": "string",
                        "description": "Risk level or impact"
                    }
                },
                "required": ["category", "summary", "files_and_lines", "default_chosen", "risk"]
            }
        }),
        json!({
            "name": "nightwatch_flag_question",
            "description": "Flag an open design or security question while continuing non-blocking work.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo": repo_prop,
                    "question": {
                        "type": "string",
                        "description": "Question for human review"
                    },
                    "default_chosen": {
                        "type": "string",
                        "description": "Interim behavior implemented"
                    },
                    "alternatives": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Alternative options considered"
                    },
                    "files_and_lines": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Affected file:line list"
                    },
                    "risk": {
                        "type": "string",
                        "description": "Risk if interim choice is wrong"
                    }
                },
                "required": ["question", "default_chosen", "files_and_lines", "risk"]
            }
        }),
        json!({
            "name": "nightwatch_check_invariants",
            "description": "Run deterministic baseline, commit-size, and AST invariant checks.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo": repo_prop,
                    "since_ref": {
                        "type": "string",
                        "description": "Git rev to diff against (default: base_sha)"
                    },
                    "staged_only": {
                        "type": "boolean",
                        "description": "Scan staged index changes only"
                    }
                },
                "required": []
            }
        }),
        json!({
            "name": "nightwatch_dispute_finding",
            "description": "Dispute and suppress one exact (rule_id, file, symbol) false positive.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo": repo_prop,
                    "finding_id": {
                        "type": "string",
                        "description": "Finding ID (e.g. 'nw-0123456789ab')"
                    },
                    "rule_id": {
                        "type": "string",
                        "description": "Exact rule_id (explicit triple)"
                    },
                    "file": {
                        "type": "string",
                        "description": "Repo-relative file path (explicit triple)"
                    },
                    "symbol": {
                        "type": ["string", "null"],
                        "description": "Symbol name or null (explicit triple)"
                    },
                    "reason": {
                        "type": "string",
                        "description": "Justification for suppression"
                    },
                    "staged_only": {
                        "type": "boolean",
                        "description": "Restrict finding_id lookup to staged or working tree"
                    },
                    "since_ref": {
                        "type": "string",
                        "description": "Git rev to resolve finding_id against"
                    }
                },
                "required": ["reason"]
            }
        }),
    ]
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
}

fn tool_ok(id: Value, payload: &Value) -> Value {
    let text = serde_json::to_string_pretty(payload).unwrap_or_else(|_| payload.to_string());
    jsonrpc_ok(
        id,
        json!({
            "content": [{
                "type": "text",
                "text": text,
            }],
            "isError": false,
        }),
    )
}

fn tool_error(id: Value, message: impl Into<String>) -> Value {
    jsonrpc_ok(
        id,
        json!({
            "content": [{
                "type": "text",
                "text": message.into(),
            }],
            "isError": true,
        }),
    )
}
