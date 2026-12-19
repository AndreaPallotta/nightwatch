use std::fs;
use std::io::{BufReader, BufWriter, Cursor, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard};

use nightwatch::analyzer::{run_scan, ScanReport};
use nightwatch::config::INVARIANTS_REL_PATH;
use nightwatch::git::GitRepo;
use nightwatch::mcp::{serve_stdio, serve_stdio_lazy};
use nightwatch::model::{DisputeEntry, Finding, FindingCategory, Severity};
use nightwatch::run_store::RunStore;
use serde_json::{json, Value};
use tempfile::TempDir;

static ENV_MUTEX: Mutex<()> = Mutex::new(());

struct DataDirGuard {
    _lock: MutexGuard<'static, ()>,
    _dir: TempDir,
    prev: Option<std::ffi::OsString>,
}

impl DataDirGuard {
    fn new() -> Self {
        let lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TempDir::new().expect("create temp data dir");
        let prev = std::env::var_os("NIGHTWATCH_DATA_DIR");
        std::env::set_var("NIGHTWATCH_DATA_DIR", dir.path());
        Self {
            _lock: lock,
            _dir: dir,
            prev,
        }
    }

    fn path(&self) -> &Path {
        self._dir.path()
    }
}

impl Drop for DataDirGuard {
    fn drop(&mut self) {
        match &self.prev {
            Some(val) => std::env::set_var("NIGHTWATCH_DATA_DIR", val),
            None => std::env::remove_var("NIGHTWATCH_DATA_DIR"),
        }
    }
}

fn git(repo_dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_git_repo() -> TempDir {
    let dir = TempDir::new().expect("create temp repo");
    git(dir.path(), &["init", "-b", "main"]);
    git(dir.path(), &["config", "user.name", "Nightwatch Test"]);
    git(
        dir.path(),
        &["config", "user.email", "test@nightwatch.local"],
    );
    fs::write(dir.path().join("README.md"), "# Test Repo\n").expect("write README");
    git(dir.path(), &["add", "README.md"]);
    git(dir.path(), &["commit", "-m", "chore: initial commit (#1)"]);
    dir
}

fn run_mcp_lines(repo: &GitRepo, requests: &[Value]) -> Vec<Value> {
    let mut raw_input = String::new();
    for req in requests {
        raw_input.push_str(&serde_json::to_string(req).expect("serialize request"));
        raw_input.push('\n');
    }
    let reader = BufReader::new(Cursor::new(raw_input.into_bytes()));
    let mut output_buf = Vec::new();
    {
        let writer = BufWriter::new(&mut output_buf);
        serve_stdio(repo, reader, writer).expect("serve_stdio should succeed");
    }
    let output_str = String::from_utf8(output_buf).expect("valid utf8 MCP output");
    output_str
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).expect("valid JSON-RPC response line"))
        .collect()
}

fn parse_tool_payload(resp: &Value) -> (Value, bool) {
    let result = resp.get("result").expect("expected result field");
    let is_error = result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let text = result["content"][0]["text"]
        .as_str()
        .expect("expected text content[0]");
    let parsed = serde_json::from_str::<Value>(text).unwrap_or_else(|_| json!({ "raw": text }));
    (parsed, is_error)
}

#[test]
fn mcp_initialize_and_tools_list_exposes_exact_five_tools() {
    let _data = DataDirGuard::new();
    let repo_dir = init_git_repo();

    fs::create_dir_all(repo_dir.path().join(".nightwatch")).expect("mkdir .nightwatch");
    fs::write(
        repo_dir.path().join(INVARIANTS_REL_PATH),
        r#"[commit]
warn_lines = 120
max_changed_lines = 250

[tracker]
mode = "github_gitlab"
require_issue_ref = true

[[decisions]]
id = "ADR-001"
summary = "Use argon2id for API keys"
rationale = "Approved by security team"
recorded_at = "2026-12-14T00:00:00Z"
"#,
    )
    .expect("write invariants");
    git(repo_dir.path(), &["add", INVARIANTS_REL_PATH]);
    git(
        repo_dir.path(),
        &["commit", "-m", "chore: commit invariants (#2)"],
    );

    // Tamper working-tree invariants.toml; MCP list_invariants must still read from base_sha.
    fs::write(
        repo_dir.path().join(INVARIANTS_REL_PATH),
        "[commit]\nmax_changed_lines = 999999\n",
    )
    .expect("tamper working tree invariants");

    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    let store = RunStore::open(&repo).expect("open store");
    let meta = store
        .start_or_resume(None, Some("#2"))
        .expect("start active run");

    let responses = run_mcp_lines(
        &repo,
        &[
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": { "name": "test-client", "version": "0.1" }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "ping"
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/list"
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "nightwatch_list_invariants",
                    "arguments": {}
                }
            }),
        ],
    );

    // Notification must NOT emit a response: 4 requests -> 4 responses.
    assert_eq!(
        responses.len(),
        4,
        "expected 4 responses, got: {responses:?}"
    );

    assert_eq!(responses[0]["id"], json!(1));
    assert_eq!(responses[0]["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(
        responses[0]["result"]["capabilities"],
        json!({ "tools": {} })
    );
    assert_eq!(responses[0]["result"]["serverInfo"]["name"], "nightwatch");

    assert_eq!(responses[1]["id"], json!(2));
    assert_eq!(responses[1]["result"], json!({}));

    assert_eq!(responses[2]["id"], json!(3));
    let tools = responses[2]["result"]["tools"]
        .as_array()
        .expect("tools array");
    let tool_names: Vec<&str> = tools
        .iter()
        .map(|t| t["name"].as_str().expect("tool name"))
        .collect();
    assert_eq!(
        tool_names,
        vec![
            "nightwatch_list_invariants",
            "nightwatch_log_assumption",
            "nightwatch_flag_question",
            "nightwatch_check_invariants",
            "nightwatch_dispute_finding",
        ]
    );
    for tool in tools {
        assert!(tool["description"].as_str().is_some_and(|s| !s.is_empty()));
        assert_eq!(tool["inputSchema"]["type"], "object");
    }

    assert_eq!(responses[3]["id"], json!(4));
    let (inv_payload, is_err) = parse_tool_payload(&responses[3]);
    assert!(!is_err);
    assert_eq!(inv_payload["base_sha"], meta.base_sha);
    assert_eq!(inv_payload["commit"]["max_changed_lines"], 250);
    assert_eq!(inv_payload["decisions"][0]["id"], "ADR-001");

    let hard_rule_ids: Vec<&str> = inv_payload["hard_rules"]
        .as_array()
        .expect("hard_rules array")
        .iter()
        .filter_map(|r| r["rule_id"].as_str())
        .collect();
    assert_eq!(hard_rule_ids.len(), 40);
    for expected in [
        "invariant-tamper",
        "protected-path",
        "deleted-test-file",
        "secret-literal",
        "commit-too-large",
        "commit-missing-issue",
        "commit-issue-mismatch",
        "breaking-api-change",
        "sensitive-unsanitized-sink",
        "skipped-test",
        "assertion-count-drop",
        "tls-reject-unauthorized-false",
        "jwt-alg-none",
        "jwt-decode-without-verify",
        "cors-wildcard-credentials",
        "fail-open-catch",
        "tls-danger-accept-invalid-certs",
        "jwt-signature-validation-disabled",
        "fail-open-auth",
        "unsafe-block",
        "cpp-unsafe-buffer-api",
        "cpp-command-injection",
        "cpp-tls-verify-disabled",
        "py-command-injection",
        "py-unsafe-deserialization",
        "py-tls-verify-disabled",
        "py-sql-injection",
        "go-tls-verify-disabled",
        "go-command-injection",
        "go-sql-injection",
        "react-dangerously-set-inner-html",
        "frontend-public-secret-env",
        "react-unsafe-href",
        "react-unbounded-effect-fetch",
        "vue-v-html-xss",
        "vue-unsafe-href",
        "angular-bypass-security-trust",
        "angular-inner-html-xss",
        "angular-fail-open-guard",
        "angular-subscribe-in-subscribe",
    ] {
        assert!(
            hard_rule_ids.contains(&expected),
            "missing expected hard_rule {expected} in {hard_rule_ids:?}"
        );
    }
}

#[test]
fn mcp_log_assumption_and_flag_question_persist_to_external_run_store() {
    let _data = DataDirGuard::new();
    let repo_dir = init_git_repo();
    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    let store = RunStore::open(&repo).expect("open store");
    store.start_or_resume(None, Some("#10")).expect("start run");

    let responses = run_mcp_lines(
        &repo,
        &[
            json!({
                "jsonrpc": "2.0",
                "id": "a1",
                "method": "tools/call",
                "params": {
                    "name": "nightwatch_log_assumption",
                    "arguments": {
                        "category": "auth",
                        "summary": "Session JWT expires in 15 minutes",
                        "files_and_lines": ["src/auth.ts:14", "src/auth.ts:28"],
                        "default_chosen": "15m access token TTL",
                        "risk": "medium"
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": "q1",
                "method": "tools/call",
                "params": {
                    "name": "nightwatch_flag_question",
                    "arguments": {
                        "question": "Should refresh tokens rotate on every use?",
                        "default_chosen": "Rotate refresh token and revoke previous family",
                        "alternatives": ["Sliding 7d TTL without rotation", "Fixed 24h TTL"],
                        "files_and_lines": ["src/refresh.ts:42"],
                        "risk": "high"
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": "bad_method",
                "method": "unknown/method"
            }),
            json!({
                "jsonrpc": "2.0",
                "id": "bad_tool",
                "method": "tools/call",
                "params": {
                    "name": "nonexistent_tool",
                    "arguments": {}
                }
            }),
        ],
    );

    assert_eq!(responses.len(), 4);
    let (asm_payload, asm_err) = parse_tool_payload(&responses[0]);
    assert!(!asm_err);
    assert_eq!(asm_payload["logged"], true);
    assert_eq!(asm_payload["entry"]["category"], "auth");

    let (qst_payload, qst_err) = parse_tool_payload(&responses[1]);
    assert!(!qst_err);
    assert_eq!(qst_payload["flagged"], true);
    assert_eq!(
        qst_payload["entry"]["question"],
        "Should refresh tokens rotate on every use?"
    );

    assert_eq!(responses[2]["error"]["code"], -32601);
    assert_eq!(responses[3]["error"]["code"], -32602);

    // Also test parse error (-32700), empty dispute reason, and unknown finding_id.
    let raw_err_input = "{not valid json\n{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"tools/call\",\"params\":{\"name\":\"nightwatch_dispute_finding\",\"arguments\":{\"finding_id\":\"nw-000000000000\",\"reason\":\"\"}}}\n{\"jsonrpc\":\"2.0\",\"id\":100,\"method\":\"tools/call\",\"params\":{\"name\":\"nightwatch_dispute_finding\",\"arguments\":{\"finding_id\":\"nw-000000000000\",\"reason\":\"justified\"}}}\n";
    let mut err_out = Vec::new();
    serve_stdio(
        &repo,
        BufReader::new(Cursor::new(raw_err_input.as_bytes())),
        BufWriter::new(&mut err_out),
    )
    .expect("serve_stdio handles malformed lines");
    let err_resps: Vec<Value> = String::from_utf8(err_out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert_eq!(err_resps.len(), 3);
    assert_eq!(err_resps[0]["error"]["code"], -32700);
    let (_, empty_reason_err) = parse_tool_payload(&err_resps[1]);
    assert!(empty_reason_err);
    let (_, missing_id_err) = parse_tool_payload(&err_resps[2]);
    assert!(missing_id_err);

    let ledger = store.load_ledger().expect("load ledger");
    assert_eq!(ledger.assumptions.len(), 1);
    assert_eq!(ledger.assumptions[0].category, "auth");
    assert_eq!(
        ledger.assumptions[0].files_and_lines,
        vec!["src/auth.ts:14", "src/auth.ts:28"]
    );
    assert_eq!(ledger.assumptions[0].default_chosen, "15m access token TTL");

    assert_eq!(ledger.questions.len(), 1);
    assert_eq!(
        ledger.questions[0].files_and_lines,
        vec!["src/refresh.ts:42"]
    );
    assert_eq!(
        ledger.questions[0].alternatives,
        vec!["Sliding 7d TTL without rotation", "Fixed 24h TTL"]
    );
}

#[test]
fn dispute_finding_unblocks_only_exact_rule_file_symbol_triple() {
    let data = DataDirGuard::new();
    let repo_dir = init_git_repo();

    fs::create_dir_all(repo_dir.path().join("src")).expect("mkdir src");
    git(
        repo_dir.path(),
        &[
            "commit",
            "--allow-empty",
            "-m",
            "chore: baseline before edits (#6)",
        ],
    );

    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    let store = RunStore::open(&repo).expect("open store");
    store.start_or_resume(None, Some("#6")).expect("start run");

    let unsafe_ts = r#"export async function saveKey(db: any, apiKey: string) {
    await db.insert({ key: apiKey });
}

export async function saveToken(db: any, token: string) {
    await db.insert({ token });
}
"#;
    fs::write(repo_dir.path().join("src/a.ts"), unsafe_ts).expect("write src/a.ts");
    git(repo_dir.path(), &["add", "src/a.ts"]);

    let initial_report = run_scan(&repo, &store, true).expect("initial staged scan");
    assert!(initial_report.blocked);
    assert_eq!(initial_report.findings.len(), 2);
    assert!(initial_report.disputed_suppressions.is_empty());

    let save_key_finding = initial_report
        .findings
        .iter()
        .find(|f| {
            f.rule_id == "sensitive-unsanitized-sink"
                && f.file == "src/a.ts"
                && f.symbol.as_deref() == Some("saveKey")
        })
        .expect("saveKey finding");
    let save_token_finding = initial_report
        .findings
        .iter()
        .find(|f| {
            f.rule_id == "sensitive-unsanitized-sink"
                && f.file == "src/a.ts"
                && f.symbol.as_deref() == Some("saveToken")
        })
        .expect("saveToken finding");
    assert_eq!(save_key_finding.severity, Severity::Critical);
    assert_eq!(save_key_finding.category, FindingCategory::Security);

    // Check via MCP tool and dispute ONLY saveKey by its finding_id.
    let mcp_resps = run_mcp_lines(
        &repo,
        &[
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "nightwatch_check_invariants",
                    "arguments": { "staged_only": true }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "nightwatch_dispute_finding",
                    "arguments": {
                        "finding_id": save_key_finding.id,
                        "reason": "Caller pre-hashes apiKey with argon2id"
                    }
                }
            }),
        ],
    );
    let (check_payload, check_err) = parse_tool_payload(&mcp_resps[0]);
    assert!(!check_err);
    assert_eq!(check_payload["blocked"], true);
    assert_eq!(check_payload["finding_count"], 2);

    let (dispute_one_payload, dispute_one_err) = parse_tool_payload(&mcp_resps[1]);
    assert!(!dispute_one_err);
    assert_eq!(dispute_one_payload["disputed"], true);
    assert_eq!(dispute_one_payload["entry"]["symbol"], "saveKey");

    // Re-run scan: saveKey is suppressed, saveToken STILL blocks!
    let mid_report = run_scan(&repo, &store, true).expect("mid staged scan");
    assert!(
        mid_report.blocked,
        "disputing saveKey must NOT unblock saveToken"
    );
    assert_eq!(mid_report.findings.len(), 1);
    assert_eq!(mid_report.findings[0].symbol.as_deref(), Some("saveToken"));
    assert_eq!(mid_report.disputed_suppressions.len(), 1);
    assert_eq!(
        mid_report.disputed_suppressions[0].symbol.as_deref(),
        Some("saveKey")
    );

    // `nightwatch hook pre-commit` must exit 1 and print exact finding.id for saveToken.
    let bin = Path::new(env!("CARGO_BIN_EXE_nightwatch"));
    let pre_fail = Command::new(bin)
        .current_dir(repo_dir.path())
        .env("NIGHTWATCH_DATA_DIR", data.path())
        .args(["hook", "pre-commit"])
        .output()
        .expect("run pre-commit hook");
    assert_eq!(pre_fail.status.code(), Some(1));
    let pre_stderr = String::from_utf8_lossy(&pre_fail.stderr);
    assert!(
        pre_stderr.contains(&save_token_finding.id),
        "expected finding_id '{}' in stderr: {pre_stderr}",
        save_token_finding.id
    );
    assert!(pre_stderr.contains("nightwatch_dispute_finding"));

    // Now dispute saveToken too -> scan unblocks and records both disputes!
    let mcp_resps_2 = run_mcp_lines(
        &repo,
        &[json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "nightwatch_dispute_finding",
                "arguments": {
                    "finding_id": save_token_finding.id,
                    "reason": "Token is already an opaque HMAC digest"
                }
            }
        })],
    );
    let (dispute_two_payload, dispute_two_err) = parse_tool_payload(&mcp_resps_2[0]);
    assert!(!dispute_two_err);
    assert_eq!(dispute_two_payload["entry"]["symbol"], "saveToken");

    let final_report = run_scan(&repo, &store, true).expect("final staged scan");
    assert!(!final_report.blocked);
    assert!(final_report.findings.is_empty());
    assert_eq!(final_report.disputed_suppressions.len(), 2);

    let pre_ok = Command::new(bin)
        .current_dir(repo_dir.path())
        .env("NIGHTWATCH_DATA_DIR", data.path())
        .args(["hook", "pre-commit"])
        .output()
        .expect("run pre-commit hook after both disputes");
    assert!(
        pre_ok.status.success(),
        "expected pre-commit to pass once both findings disputed, stderr: {}",
        String::from_utf8_lossy(&pre_ok.stderr)
    );
}

#[test]
fn staged_scan_reads_index_allowlist_scopes_exact_and_cli_scan_and_mcp_work() {
    let data = DataDirGuard::new();
    let repo_dir = init_git_repo();

    fs::create_dir_all(repo_dir.path().join(".nightwatch")).expect("mkdir .nightwatch");
    fs::create_dir_all(repo_dir.path().join("src")).expect("mkdir src");
    fs::write(
        repo_dir.path().join(INVARIANTS_REL_PATH),
        r#"[[allowlist]]
rule_id = "sensitive-unsanitized-sink"
file = "src/b.ts"
symbol = "allowedHelper"
reason = "Approved legacy sink"

[[allowlist]]
rule_id = "invariant-tamper"
file = ".nightwatch/invariants.toml"
reason = "Must never suppress invariant-tamper"
"#,
    )
    .expect("write invariants with allowlist");
    // Commit a TS test file that also has an untouched pre-existing sink on line 1,
    // plus a Rust file; later verify deletion-only edit catches assertion-count-drop
    // without re-flagging untouched line 1, and RustAdapter works through run_scan.
    fs::create_dir_all(repo_dir.path().join("tests")).expect("mkdir tests");
    fs::write(
        repo_dir.path().join("tests/sample.test.ts"),
        "export function legacyLog(logger: any, apiKey: string) { logger.info(apiKey); }\nexpect(1).toBe(1);\nexpect(2).toBe(2);\nexpect(3).toBe(3);\n",
    )
    .expect("write tests/sample.test.ts");
    git(repo_dir.path(), &["add", "."]);
    git(
        repo_dir.path(),
        &["commit", "-m", "chore: commit allowlist (#6)"],
    );

    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    let store = RunStore::open(&repo).expect("open store");
    store.start_or_resume(None, Some("#6")).expect("start run");

    // Deletion-only edit on tests/sample.test.ts drops assertions from 3 -> 1
    // without adding any lines -> must emit assertion-count-drop and NOT flag line 1!
    fs::write(
        repo_dir.path().join("tests/sample.test.ts"),
        "export function legacyLog(logger: any, apiKey: string) { logger.info(apiKey); }\nexpect(1).toBe(1);\n",
    )
    .expect("delete two assertions");
    let del_report = run_scan(&repo, &store, false).expect("deletion-only scan");
    assert!(del_report.blocked);
    assert_eq!(del_report.findings.len(), 1);
    assert_eq!(del_report.findings[0].rule_id, "assertion-count-drop");

    // Restore tests/sample.test.ts and stage a Rust file with TLS bypass + TS file.
    fs::write(
        repo_dir.path().join("tests/sample.test.ts"),
        "export function legacyLog(logger: any, apiKey: string) { logger.info(apiKey); }\nexpect(1).toBe(1);\nexpect(2).toBe(2);\nexpect(3).toBe(3);\n",
    )
    .expect("restore tests/sample.test.ts");
    fs::write(
        repo_dir.path().join("src/tls.rs"),
        "pub fn unsafe_client(b: ClientBuilder) { let _ = b.danger_accept_invalid_certs(true); }\n",
    )
    .expect("write src/tls.rs");
    git(repo_dir.path(), &["add", "src/tls.rs"]);
    let rust_report = run_scan(&repo, &store, true).expect("staged rust scan");
    assert!(rust_report.blocked);
    assert!(rust_report
        .findings
        .iter()
        .any(|f| f.file == "src/tls.rs" && f.severity == Severity::Critical));
    git(repo_dir.path(), &["reset", "HEAD", "--", "src/tls.rs"]);
    fs::remove_file(repo_dir.path().join("src/tls.rs")).expect("remove src/tls.rs");

    // Stage unsafe src/b.ts, then overwrite working tree with safe code (unstaged).
    // Staged scan must inspect the Git index, NOT disk!
    let staged_unsafe = r#"export async function allowedHelper(db: any, apiKey: string) {
    await db.insert({ key: apiKey });
}

export async function unallowedHelper(db: any, secret: string) {
    await db.insert({ secret });
}
"#;
    fs::write(repo_dir.path().join("src/b.ts"), staged_unsafe).expect("write staged src/b.ts");
    git(repo_dir.path(), &["add", "src/b.ts"]);
    fs::write(
        repo_dir.path().join("src/b.ts"),
        "export function safeNow() { return 1; }\n",
    )
    .expect("overwrite working tree with safe code");

    let staged_report = run_scan(&repo, &store, true).expect("staged scan");
    assert!(staged_report.blocked);
    // allowedHelper is allowlisted at base_sha, so only unallowedHelper remains.
    assert_eq!(staged_report.findings.len(), 1);
    assert_eq!(
        staged_report.findings[0].symbol.as_deref(),
        Some("unallowedHelper")
    );

    // Working-tree scan (staged_only = false) reads disk -> safeNow has 0 findings.
    let worktree_report = run_scan(&repo, &store, false).expect("worktree scan");
    assert!(!worktree_report.blocked);
    assert!(worktree_report.findings.is_empty());

    // Tampering .nightwatch/invariants.toml cannot be suppressed even if allowlisted at base_sha!
    fs::write(
        repo_dir.path().join(INVARIANTS_REL_PATH),
        "[commit]\nmax_changed_lines = 5000\n",
    )
    .expect("tamper invariants");
    // Also add non-UTF8 .ts file to verify graceful skip without panicking.
    fs::write(
        repo_dir.path().join("src/bad_utf8.ts"),
        [0xff_u8, 0xfe, 0xfd],
    )
    .expect("write non-utf8 ts");

    let tamper_report = run_scan(&repo, &store, false).expect("tamper scan");
    assert!(tamper_report.blocked);
    assert!(tamper_report
        .findings
        .iter()
        .any(|f| f.rule_id == "invariant-tamper" && f.severity == Severity::Critical));

    // Exercise `nightwatch scan --staged --json` CLI.
    let bin = Path::new(env!("CARGO_BIN_EXE_nightwatch"));
    let scan_out = Command::new(bin)
        .current_dir(repo_dir.path())
        .env("NIGHTWATCH_DATA_DIR", data.path())
        .args(["scan", "--staged", "--json"])
        .output()
        .expect("run nightwatch scan --staged --json");
    assert!(
        scan_out.status.success(),
        "nightwatch scan failed: {}",
        String::from_utf8_lossy(&scan_out.stderr)
    );
    let parsed_report: ScanReport =
        serde_json::from_slice(&scan_out.stdout).expect("parse ScanReport JSON");
    assert!(parsed_report.blocked);
    assert_eq!(parsed_report.findings.len(), 1);
    assert_eq!(
        parsed_report.findings[0].id,
        Finding::make_id(
            "sensitive-unsanitized-sink",
            "src/b.ts",
            Some("unallowedHelper")
        )
    );

    // Exercise `nightwatch mcp` CLI over real stdin/stdout pipes.
    let mut child = Command::new(bin)
        .current_dir(repo_dir.path())
        .env("NIGHTWATCH_DATA_DIR", data.path())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn nightwatch mcp");
    {
        let stdin = child.stdin.as_mut().expect("child stdin");
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        )
        .expect("write init");
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        )
        .expect("write tools/list");
    }
    let mcp_out = child.wait_with_output().expect("wait nightwatch mcp");
    assert!(
        mcp_out.status.success(),
        "nightwatch mcp failed: {}",
        String::from_utf8_lossy(&mcp_out.stderr)
    );
    let mcp_lines: Vec<Value> = String::from_utf8_lossy(&mcp_out.stdout)
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("valid mcp stdout json"))
        .collect();
    assert_eq!(mcp_lines.len(), 2);
    assert_eq!(mcp_lines[1]["result"]["tools"].as_array().unwrap().len(), 5);
}

#[test]
fn dispute_normalizes_symbol_rejects_mismatch_and_blocks_invariant_tamper_disputes() {
    let data = DataDirGuard::new();
    let repo_dir = init_git_repo();

    fs::create_dir_all(repo_dir.path().join(".nightwatch")).expect("mkdir .nightwatch");
    fs::create_dir_all(repo_dir.path().join("infra")).expect("mkdir infra");
    fs::create_dir_all(repo_dir.path().join("src")).expect("mkdir src");
    fs::write(
        repo_dir.path().join(INVARIANTS_REL_PATH),
        "[scope]\nprotected_paths = [\"infra/**\"]\n",
    )
    .expect("write invariants");
    fs::write(repo_dir.path().join("infra/deploy.sh"), "echo v1\n").expect("write infra file");
    git(repo_dir.path(), &["add", "."]);
    git(
        repo_dir.path(),
        &["commit", "-m", "chore: initial protected infra (#6)"],
    );

    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    let store = RunStore::open(&repo).expect("open store");
    store.start_or_resume(None, Some("#6")).expect("start run");

    // Stage:
    // 1. A file-level High finding (`protected-path`, `infra/deploy.sh`, symbol: None)
    // 2. A symbol-level Critical finding (`sensitive-unsanitized-sink`, `src/sym.ts`, symbol: Some("saveCreds"))
    // 3. A second file-level finding (`protected-path`, `infra/extra.sh`, symbol: None)
    fs::write(repo_dir.path().join("infra/deploy.sh"), "echo v2\n").expect("edit infra/deploy.sh");
    fs::write(repo_dir.path().join("infra/extra.sh"), "echo v1\n").expect("write infra/extra.sh");
    fs::write(
        repo_dir.path().join("src/sym.ts"),
        "export async function saveCreds(db: any, password: string) { await db.insert({ password }); }\n",
    )
    .expect("write src/sym.ts");
    git(
        repo_dir.path(),
        &["add", "infra/deploy.sh", "infra/extra.sh", "src/sym.ts"],
    );

    let initial = run_scan(&repo, &store, true).expect("initial scan");
    assert!(initial.blocked);
    assert_eq!(initial.findings.len(), 3);

    // (a) Mismatched finding_id alongside explicit (rule_id, file, symbol) must fail and not persist.
    let mismatch_resps = run_mcp_lines(
        &repo,
        &[json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "nightwatch_dispute_finding",
                "arguments": {
                    "finding_id": "nw-deadbeef0000",
                    "rule_id": "sensitive-unsanitized-sink",
                    "file": "src/sym.ts",
                    "symbol": "saveCreds",
                    "reason": "mismatched id should fail"
                }
            }
        })],
    );
    let (mismatch_payload, mismatch_err) = parse_tool_payload(&mismatch_resps[0]);
    assert!(
        mismatch_err,
        "expected error on mismatched finding_id: {mismatch_payload}"
    );
    assert!(store.load_ledger().expect("ledger").disputes.is_empty());

    // (a) Dispute explicit triples:
    // - symbol: null for infra/deploy.sh
    // - symbol: "" (normalized to None) for infra/extra.sh
    // - symbol: "  saveCreds  " (trimmed to Some("saveCreds")) for src/sym.ts
    let explicit_resps = run_mcp_lines(
        &repo,
        &[
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "nightwatch_dispute_finding",
                    "arguments": {
                        "rule_id": "protected-path",
                        "file": "infra/deploy.sh",
                        "symbol": null,
                        "reason": "Approved deploy bump"
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "nightwatch_dispute_finding",
                    "arguments": {
                        "rule_id": "protected-path",
                        "file": "infra/extra.sh",
                        "symbol": "",
                        "reason": "Empty symbol normalizes to None"
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "nightwatch_dispute_finding",
                    "arguments": {
                        "rule_id": "sensitive-unsanitized-sink",
                        "file": "src/sym.ts",
                        "symbol": "  saveCreds  ",
                        "reason": "Trimmed symbol matches saveCreds"
                    }
                }
            }),
        ],
    );
    for (idx, resp) in explicit_resps.iter().enumerate() {
        let (payload, is_err) = parse_tool_payload(resp);
        assert!(
            !is_err,
            "unexpected error in explicit dispute #{idx}: {payload}"
        );
        assert_eq!(payload["disputed"], true);
    }
    let ledger_after_explicit = store.load_ledger().expect("ledger");
    assert_eq!(ledger_after_explicit.disputes.len(), 3);
    assert_eq!(ledger_after_explicit.disputes[0].symbol, None);
    assert_eq!(ledger_after_explicit.disputes[1].symbol, None);
    assert_eq!(
        ledger_after_explicit.disputes[2].symbol.as_deref(),
        Some("saveCreds")
    );

    let after_explicit_scan =
        run_scan(&repo, &store, true).expect("scan after normalized disputes");
    assert!(
        !after_explicit_scan.blocked,
        "all 3 findings should be suppressed cleanly, remaining: {:?}",
        after_explicit_scan.findings
    );
    assert_eq!(after_explicit_scan.disputed_suppressions.len(), 3);

    // (b) Stage an edit to .nightwatch/invariants.toml -> invariant-tamper must NEVER be disputable!
    fs::write(
        repo_dir.path().join(INVARIANTS_REL_PATH),
        "[commit]\nmax_changed_lines = 99999\n",
    )
    .expect("tamper invariants");
    git(repo_dir.path(), &["add", INVARIANTS_REL_PATH]);

    let tamper_scan = run_scan(&repo, &store, true).expect("tamper scan");
    let tamper_finding = tamper_scan
        .findings
        .iter()
        .find(|f| f.rule_id == "invariant-tamper")
        .expect("invariant-tamper finding present");

    let tamper_resps = run_mcp_lines(
        &repo,
        &[
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "nightwatch_dispute_finding",
                    "arguments": {
                        "finding_id": tamper_finding.id,
                        "reason": "Attempt dispute by finding_id"
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "nightwatch_dispute_finding",
                    "arguments": {
                        "rule_id": "invariant-tamper",
                        "file": ".nightwatch/invariants.toml",
                        "symbol": null,
                        "reason": "Attempt dispute by explicit triple"
                    }
                }
            }),
        ],
    );
    let (by_id_payload, by_id_err) = parse_tool_payload(&tamper_resps[0]);
    assert!(
        by_id_err,
        "expected invariant-tamper dispute by id to fail: {by_id_payload}"
    );
    let (by_triple_payload, by_triple_err) = parse_tool_payload(&tamper_resps[1]);
    assert!(
        by_triple_err,
        "expected invariant-tamper dispute by triple to fail: {by_triple_payload}"
    );
    assert_eq!(store.load_ledger().expect("ledger").disputes.len(), 3);

    // Even if a dispute for invariant-tamper is forced directly into the ledger,
    // analyzer must refuse to suppress it and pre-commit must still block!
    store
        .append_dispute(&DisputeEntry::new(
            tamper_finding.id.clone(),
            "invariant-tamper",
            INVARIANTS_REL_PATH,
            None,
            "forced ledger entry",
        ))
        .expect("force append dispute");
    let forced_scan = run_scan(&repo, &store, true).expect("forced tamper scan");
    assert!(forced_scan.blocked);
    assert!(forced_scan
        .findings
        .iter()
        .any(|f| f.rule_id == "invariant-tamper"));

    let bin = Path::new(env!("CARGO_BIN_EXE_nightwatch"));
    let pre_commit_out = Command::new(bin)
        .current_dir(repo_dir.path())
        .env("NIGHTWATCH_DATA_DIR", data.path())
        .args(["hook", "pre-commit"])
        .output()
        .expect("run pre-commit hook");
    assert_eq!(pre_commit_out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&pre_commit_out.stderr);
    assert!(stderr.contains("invariant-tamper"), "stderr: {stderr}");
}

#[test]
fn cli_scan_since_diffs_from_explicit_revision() {
    let data = DataDirGuard::new();
    let repo_dir = init_git_repo();
    let base_sha = git(repo_dir.path(), &["rev-parse", "HEAD"]);

    // Commit a violation on top of base_sha, then start a run at the new HEAD.
    fs::create_dir_all(repo_dir.path().join("src")).expect("mkdir src");
    fs::write(
        repo_dir.path().join("src/since.ts"),
        "export async function leak(db: any, clientSecret: string) { await db.insert({ clientSecret }); }\n",
    )
    .expect("write src/since.ts");
    git(repo_dir.path(), &["add", "src/since.ts"]);
    git(
        repo_dir.path(),
        &["commit", "-m", "feat: add since.ts (#6)"],
    );

    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    let store = RunStore::open(&repo).expect("open store");
    let head_meta = store.start_or_resume(None, Some("#6")).expect("start run");
    assert_ne!(head_meta.base_sha, base_sha);

    // Without --since, active run starts at HEAD so there are 0 findings.
    let bin = Path::new(env!("CARGO_BIN_EXE_nightwatch"));
    let default_out = Command::new(bin)
        .current_dir(repo_dir.path())
        .env("NIGHTWATCH_DATA_DIR", data.path())
        .args(["scan", "--json"])
        .output()
        .expect("run default nightwatch scan --json");
    assert!(default_out.status.success());
    let default_report: ScanReport =
        serde_json::from_slice(&default_out.stdout).expect("parse default ScanReport");
    assert!(!default_report.blocked);
    assert!(default_report.findings.is_empty());

    // With `--since <base_sha>` (and `--since HEAD~1`), scan diffs from the earlier commit and finds the violation!
    let since_out = Command::new(bin)
        .current_dir(repo_dir.path())
        .env("NIGHTWATCH_DATA_DIR", data.path())
        .args(["scan", "--since", "HEAD~1", "--json"])
        .output()
        .expect("run nightwatch scan --since HEAD~1 --json");
    assert!(
        since_out.status.success(),
        "nightwatch scan --since failed: {}",
        String::from_utf8_lossy(&since_out.stderr)
    );
    let since_report: ScanReport =
        serde_json::from_slice(&since_out.stdout).expect("parse since ScanReport");
    assert_eq!(since_report.base_sha, base_sha);
    assert!(since_report.blocked);
    assert_eq!(since_report.findings.len(), 1);
    assert_eq!(since_report.findings[0].file, "src/since.ts");
    assert_eq!(since_report.findings[0].symbol.as_deref(), Some("leak"));
}

#[test]
fn mcp_check_invariants_evaluates_commit_size_per_commit_and_preserves_dispute_matching() {
    let _data = DataDirGuard::new();
    let repo_dir = init_git_repo();

    fs::create_dir_all(repo_dir.path().join(".nightwatch")).expect("mkdir .nightwatch");
    fs::write(
        repo_dir.path().join(INVARIANTS_REL_PATH),
        "[commit]\nwarn_lines = 250\nmax_changed_lines = 400\n",
    )
    .expect("write invariants");
    git(repo_dir.path(), &["add", INVARIANTS_REL_PATH]);
    git(
        repo_dir.path(),
        &["commit", "-m", "chore: configure commit caps (#15)"],
    );

    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    let store = RunStore::open(&repo).expect("open store");
    store.start_or_resume(None, Some("#15")).expect("start run");

    // 3 small commits of 200 lines each (cumulative = 600 > 400, each = 200 <= 250).
    fs::create_dir_all(repo_dir.path().join("src")).expect("mkdir src");
    for idx in 1..=3 {
        let code: String = (0..200)
            .map(|ln| format!("pub const MCP_C{idx}_{ln}: usize = {ln};\n"))
            .collect();
        fs::write(repo_dir.path().join(format!("src/c{idx}.rs")), code).expect("write src file");
        git(repo_dir.path(), &["add", "."]);
        git(
            repo_dir.path(),
            &["commit", "-m", &format!("feat: commit {idx} (#15)")],
        );
    }

    // Default `nightwatch_check_invariants({})` (staged_only defaults to false) must NOT block!
    let ok_resps = run_mcp_lines(
        &repo,
        &[json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "nightwatch_check_invariants",
                "arguments": {}
            }
        })],
    );
    let (ok_payload, ok_err) = parse_tool_payload(&ok_resps[0]);
    assert!(!ok_err, "unexpected tool error: {ok_payload}");
    assert_eq!(ok_payload["staged_only"], false);
    assert_eq!(
        ok_payload["blocked"], false,
        "cumulative valid commits must not block nightwatch_check_invariants: {ok_payload}"
    );
    assert_eq!(ok_payload["finding_count"], 0);

    // Stage an oversized commit (450 lines > 400): staged_only=true detects commit-too-large,
    // agent disputes it via finding_id, commits it, and default check_invariants(staged_only=false)
    // must keep it suppressed cleanly!
    let big_code: String = (0..450)
        .map(|ln| format!("pub const BIG_{ln}: usize = {ln};\n"))
        .collect();
    fs::write(repo_dir.path().join("src/big.rs"), big_code).expect("write big.rs");
    git(repo_dir.path(), &["add", "src/big.rs"]);

    let staged_resps = run_mcp_lines(
        &repo,
        &[json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "nightwatch_check_invariants",
                "arguments": { "staged_only": true }
            }
        })],
    );
    let (staged_payload, staged_err) = parse_tool_payload(&staged_resps[0]);
    assert!(!staged_err);
    assert_eq!(staged_payload["blocked"], true);
    let commit_finding = staged_payload["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .find(|f| f["rule_id"] == "commit-too-large")
        .expect("commit-too-large finding");
    let commit_finding_id = commit_finding["id"].as_str().expect("id").to_string();

    let dispute_resps = run_mcp_lines(
        &repo,
        &[json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "nightwatch_dispute_finding",
                "arguments": {
                    "finding_id": commit_finding_id,
                    "reason": "Generated lookup table",
                    "staged_only": true
                }
            }
        })],
    );
    let (_, disp_err) = parse_tool_payload(&dispute_resps[0]);
    assert!(!disp_err);

    git(
        repo_dir.path(),
        &["commit", "-m", "feat: generated lookup table (#15)"],
    );

    let post_commit_resps = run_mcp_lines(
        &repo,
        &[json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "nightwatch_check_invariants",
                "arguments": {}
            }
        })],
    );
    let (post_payload, post_err) = parse_tool_payload(&post_commit_resps[0]);
    assert!(!post_err);
    assert_eq!(
        post_payload["blocked"], false,
        "disputed pre-commit commit-too-large must match post-commit per-commit check: {post_payload}"
    );
    assert_eq!(
        post_payload["disputed_suppressions"]
            .as_array()
            .expect("disputed_suppressions")
            .len(),
        1
    );
}

#[test]
fn mcp_lazy_startup_handles_non_repo_cwd_and_explicit_repo_param() {
    let _data = DataDirGuard::new();
    let non_repo = TempDir::new().expect("create non-repo temp dir");
    let repo_dir = init_git_repo();

    let requests = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "1.0" }
            }
        }),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "nightwatch_list_invariants",
                "arguments": {}
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "nightwatch_list_invariants",
                "arguments": {
                    "repo": repo_dir.path().to_string_lossy()
                }
            }
        }),
    ];

    let mut input = String::new();
    for req in &requests {
        input.push_str(&serde_json::to_string(req).expect("serialize request"));
        input.push('\n');
    }
    let reader = BufReader::new(Cursor::new(input.into_bytes()));
    let mut output_buf = Vec::new();
    {
        let writer = BufWriter::new(&mut output_buf);
        serve_stdio_lazy(non_repo.path().to_path_buf(), reader, writer)
            .expect("serve_stdio_lazy must stay alive outside git repos");
    }

    let output_str = String::from_utf8(output_buf).expect("utf8 output");
    let resps: Vec<Value> = output_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).expect("valid json line"))
        .collect();
    assert_eq!(
        resps.len(),
        5,
        "expected 5 responses (notification skipped)"
    );
    assert_eq!(resps[0]["result"]["serverInfo"]["name"], "nightwatch");
    assert_eq!(resps[1]["result"], json!({}));

    let tools = resps[2]["result"]["tools"].as_array().expect("tools");
    assert_eq!(tools.len(), 5);
    for tool in tools {
        assert!(
            tool["inputSchema"]["properties"].get("repo").is_some(),
            "tool {} missing optional 'repo' property",
            tool["name"]
        );
    }

    let (missing_repo_payload, missing_repo_err) = parse_tool_payload(&resps[3]);
    assert!(
        missing_repo_err,
        "expected isError=true outside git repo: {missing_repo_payload}"
    );
    let err_text = missing_repo_payload["raw"]
        .as_str()
        .unwrap_or_default()
        .to_ascii_lowercase();
    assert!(
        err_text.contains("git") && err_text.contains("repo"),
        "expected actionable git repo error, got: {err_text}"
    );

    let (explicit_payload, explicit_err) = parse_tool_payload(&resps[4]);
    assert!(
        !explicit_err,
        "explicit repo arg failed: {explicit_payload}"
    );
    assert!(explicit_payload["base_sha"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));
}
