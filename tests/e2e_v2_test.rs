use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use nightwatch::config::INVARIANTS_REL_PATH;
use serde_json::{json, Value};
use tempfile::TempDir;

const NIGHTWATCH_BIN: &str = env!("CARGO_BIN_EXE_nightwatch");

fn git(repo_dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn run_nw(cwd: &Path, data_dir: &Path, config_path: Option<&Path>, args: &[&str]) -> Output {
    let mut cmd = Command::new(NIGHTWATCH_BIN);
    cmd.current_dir(cwd)
        .args(args)
        .env("NIGHTWATCH_DATA_DIR", data_dir)
        .env_remove("NIGHTWATCH_L2_PROVIDER")
        .env_remove("NIGHTWATCH_L2_CLI_COMMAND")
        .env_remove("NIGHTWATCH_L2_CLI_ARGS")
        .env_remove("NIGHTWATCH_L2_API_KEY")
        .env_remove("NIGHTWATCH_L2_BASE_URL")
        .env_remove("NIGHTWATCH_L2_MODEL")
        .env_remove("CARGO_TARGET_DIR");
    match config_path {
        Some(path) => {
            cmd.env("NIGHTWATCH_CONFIG_PATH", path);
        }
        None => {
            cmd.env("NIGHTWATCH_CONFIG_PATH", data_dir.join("missing-cfg.toml"));
        }
    }
    cmd.output().expect("execute nightwatch")
}

fn write_stub_cli_config(dir: &Path) -> std::path::PathBuf {
    let cfg_path = dir.join("nightwatch-user.toml");
    #[cfg(unix)]
    let (cmd, args_toml) = {
        let script_path = dir.join("stub_l2_e2e.sh");
        let body = "#!/usr/bin/env sh\ncat >/dev/null\nprintf '{\"verdict\":\"flagged\",\"severity\":\"high\",\"summary\":\"Unchecked auth path in C++ handler\",\"evidence\":\"returns true on untrusted input\",\"recommendation\":\"verify token signature\"}\\n'\n";
        fs::write(&script_path, body).expect("write stub script");
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&script_path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms).unwrap();
        (script_path.to_string_lossy().into_owned(), "[]".to_string())
    };
    #[cfg(windows)]
    let (cmd, args_toml) = {
        let ps_path = dir.join("stub_l2_e2e.ps1");
        let body = "$null = [Console]::In.ReadToEnd()\nWrite-Output '{\"verdict\":\"flagged\",\"severity\":\"high\",\"summary\":\"Unchecked auth path in C++ handler\",\"evidence\":\"returns true on untrusted input\",\"recommendation\":\"verify token signature\"}'\n";
        fs::write(&ps_path, body).expect("write stub ps1");
        (
            "powershell".to_string(),
            format!(
                "[\"-NoProfile\", \"-File\", \"{}\"]",
                ps_path.display().to_string().replace('\\', "\\\\")
            ),
        )
    };

    fs::write(
        &cfg_path,
        format!("[layer2]\nprovider = \"cli\"\n\n[layer2.cli]\ncommand = \"{cmd}\"\nargs = {args_toml}\n"),
    )
    .expect("write user config");
    cfg_path
}

fn call_mcp_stdio(cwd: &Path, data_dir: &Path, requests: &[Value]) -> Vec<Value> {
    let mut input = String::new();
    for req in requests {
        input.push_str(&serde_json::to_string(req).unwrap());
        input.push('\n');
    }

    let mut child = Command::new(NIGHTWATCH_BIN)
        .current_dir(cwd)
        .arg("mcp")
        .env("NIGHTWATCH_DATA_DIR", data_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn nightwatch mcp");

    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input.as_bytes())
        .expect("write mcp requests");
    drop(child.stdin.take());

    let out = child.wait_with_output().expect("wait mcp output");
    assert!(
        out.status.success(),
        "nightwatch mcp exited {:?}: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );

    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).expect("valid mcp json line"))
        .collect()
}

#[test]
fn probe_cli_exit_codes_and_resolve_tamper_rules() {
    let sandbox = TempDir::new().expect("temp sandbox");
    let data_dir = sandbox.path().join("nw-data");
    let repo_dir = sandbox.path().join("repo");
    fs::create_dir_all(repo_dir.join("src")).unwrap();

    git(&repo_dir, &["init", "-b", "main"]);
    git(&repo_dir, &["config", "user.name", "Nightwatch Test"]);
    git(
        &repo_dir,
        &["config", "user.email", "test@nightwatch.local"],
    );

    // 1. Initialize without [probes].test_command: `nightwatch probe` must exit 2.
    let init_out = run_nw(&repo_dir, &data_dir, None, &["init"]);
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    fs::write(
        repo_dir.join("src/auth.cpp"),
        "bool ok(int x) { return x == 1; }\n",
    )
    .unwrap();
    git(&repo_dir, &["add", "."]);
    git(&repo_dir, &["commit", "-m", "chore: baseline (#15)"]);

    let unconfigured = run_nw(&repo_dir, &data_dir, None, &["probe"]);
    assert_eq!(
        unconfigured.status.code(),
        Some(2),
        "unconfigured probes must exit 2; stderr={}",
        String::from_utf8_lossy(&unconfigured.stderr)
    );

    // 2. Commit failing probe command -> default exits 0, --fail-on-findings exits 1.
    let inv_path = repo_dir.join(INVARIANTS_REL_PATH);
    let mut inv_text = fs::read_to_string(&inv_path).unwrap();
    inv_text.push_str("\n[probes]\ntest_command = \"exit 1\"\n");
    fs::write(&inv_path, &inv_text).unwrap();
    git(&repo_dir, &["add", INVARIANTS_REL_PATH]);
    git(&repo_dir, &["commit", "-m", "chore: failing probe (#15)"]);

    let start_out = run_nw(
        &repo_dir,
        &data_dir,
        None,
        &["run", "start", "--issue", "15"],
    );
    assert!(start_out.status.success());

    let default_probe = run_nw(&repo_dir, &data_dir, None, &["probe", "--json"]);
    assert_eq!(default_probe.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&default_probe.stdout).expect("probe json");
    assert_eq!(report["passed"], false);
    let failure_id = report["findings"][0]["id"]
        .as_str()
        .expect("probe-test-failure id")
        .to_string();
    assert_eq!(report["findings"][0]["rule_id"], "probe-test-failure");

    let fail_probe = run_nw(&repo_dir, &data_dir, None, &["probe", "--fail-on-findings"]);
    assert_eq!(fail_probe.status.code(), Some(1));

    // Resolve refuses --dismiss and --approve on `probe-test-failure` without modifying invariants.toml.
    let inv_before = fs::read_to_string(&inv_path).unwrap();
    let dismiss_fail = run_nw(
        &repo_dir,
        &data_dir,
        None,
        &["resolve", "--dismiss", &failure_id, "--reason", "ignore"],
    );
    assert!(
        !dismiss_fail.status.success(),
        "--dismiss on probe-test-failure must fail"
    );
    let approve_fail = run_nw(
        &repo_dir,
        &data_dir,
        None,
        &["resolve", "--approve", &failure_id, "--note", "keep"],
    );
    assert!(
        !approve_fail.status.success(),
        "--approve on probe-test-failure must fail"
    );
    assert_eq!(fs::read_to_string(&inv_path).unwrap(), inv_before);

    // Rejecting `probe-test-failure` into fix-plan.md succeeds.
    let fix_plan = sandbox.path().join("fix-plan.md");
    let reject_ok = run_nw(
        &repo_dir,
        &data_dir,
        None,
        &[
            "resolve",
            "--reject",
            &failure_id,
            "--instruction",
            "Fix failing unit test",
            "--fix-out",
            &fix_plan.to_string_lossy(),
        ],
    );
    assert!(
        reject_ok.status.success(),
        "--reject on probe-test-failure failed: {}",
        String::from_utf8_lossy(&reject_ok.stderr)
    );
    assert!(fs::read_to_string(&fix_plan)
        .unwrap()
        .contains("Fix failing unit test"));

    // 3. Configure passing command + AST mutation, introduce untested branch -> surviving mutant.
    let pass_inv = inv_before.replace(
        "test_command = \"exit 1\"",
        "test_command = \"exit 0\"\nenable_mutation = true\nmax_mutants = 5",
    );
    fs::write(&inv_path, &pass_inv).unwrap();
    git(&repo_dir, &["add", INVARIANTS_REL_PATH]);
    git(
        &repo_dir,
        &["commit", "-m", "chore: enable mutation probe (#15)"],
    );
    // Close old run and start fresh from new base_sha
    let _ = run_nw(&repo_dir, &data_dir, None, &["resolve", "--close"]);
    assert!(run_nw(
        &repo_dir,
        &data_dir,
        None,
        &["run", "start", "--issue", "15"]
    )
    .status
    .success());

    fs::write(
        repo_dir.join("src/auth.cpp"),
        "bool ok(int x) {\n  if (x == 99) {\n    return true;\n  }\n  return false;\n}\n",
    )
    .unwrap();

    let mutant_default = run_nw(&repo_dir, &data_dir, None, &["probe", "--json"]);
    assert_eq!(mutant_default.status.code(), Some(0));
    let mutant_json: Value = serde_json::from_slice(&mutant_default.stdout).unwrap();
    assert_eq!(mutant_json["passed"], true);
    let mutant_id = mutant_json["findings"][0]["id"]
        .as_str()
        .expect("probe-surviving-mutant id")
        .to_string();
    assert_eq!(
        mutant_json["findings"][0]["rule_id"],
        "probe-surviving-mutant"
    );

    // Medium surviving mutant does not fail `--fail-on-findings`, but DOES fail `--strict`.
    let fail_on_findings_medium =
        run_nw(&repo_dir, &data_dir, None, &["probe", "--fail-on-findings"]);
    assert_eq!(fail_on_findings_medium.status.code(), Some(0));
    let strict_medium = run_nw(&repo_dir, &data_dir, None, &["probe", "--strict"]);
    assert_eq!(strict_medium.status.code(), Some(1));

    // `--dismiss` IS allowed on `probe-surviving-mutant`.
    let dismiss_ok = run_nw(
        &repo_dir,
        &data_dir,
        None,
        &[
            "resolve",
            "--dismiss",
            &mutant_id,
            "--reason",
            "Covered by hardware smoke suite",
        ],
    );
    assert!(
        dismiss_ok.status.success(),
        "--dismiss on probe-surviving-mutant failed: {}",
        String::from_utf8_lossy(&dismiss_ok.stderr)
    );
    let updated_inv = fs::read_to_string(&inv_path).unwrap();
    assert!(updated_inv.contains("probe-surviving-mutant"));
}

#[test]
fn full_v2_cpp_overnight_workflow_end_to_end() {
    let sandbox = TempDir::new().expect("temp sandbox");
    let data_dir = sandbox.path().join("nw-data");
    let outside_dir = sandbox.path().join("outside-non-repo");
    fs::create_dir_all(&outside_dir).unwrap();
    let cfg_path = write_stub_cli_config(sandbox.path());

    let repo_dir = sandbox.path().join("wattguard_cpp");
    fs::create_dir_all(repo_dir.join("src")).unwrap();
    fs::create_dir_all(repo_dir.join("tests")).unwrap();
    git(&repo_dir, &["init", "-b", "main"]);
    git(&repo_dir, &["config", "user.name", "Nightwatch Test"]);
    git(
        &repo_dir,
        &["config", "user.email", "test@nightwatch.local"],
    );

    fs::write(
        repo_dir.join("CMakeLists.txt"),
        "cmake_minimum_required(VERSION 3.20)\nproject(wattguard CXX)\n",
    )
    .unwrap();
    fs::write(
        repo_dir.join("src/auth.cpp"),
        "bool verify(const char* tok) {\n  return tok != nullptr;\n}\n",
    )
    .unwrap();
    fs::write(
        repo_dir.join("tests/auth_test.cpp"),
        "int main() { return 0; }\n",
    )
    .unwrap();

    fs::create_dir_all(repo_dir.join(".nightwatch")).unwrap();
    fs::write(
        repo_dir.join(INVARIANTS_REL_PATH),
        r#"[tracker]
mode = "github_gitlab"
require_issue_ref = true

[layer2]
enabled = true
max_slices = 4
timeout_secs = 15
risk_paths = ["src/**"]

[probes]
test_command = "exit 0"
timeout_secs = 15
enable_mutation = true
max_mutants = 3
"#,
    )
    .unwrap();
    git(&repo_dir, &["add", "."]);
    git(
        &repo_dir,
        &["commit", "-m", "chore: initial C++ project (#15)"],
    );

    assert!(run_nw(
        &repo_dir,
        &data_dir,
        None,
        &["run", "start", "--issue", "15"]
    )
    .status
    .success());

    // Introduce C++ unsafe strcpy, undisclosed hardware sysfs assumption, and untested auth branch.
    fs::write(
        repo_dir.join("src/auth.cpp"),
        r#"#include <cstring>

const char* POWER_PATH = "/sys/class/power_supply/BAT0/capacity";

bool verify_device(const char* token, char* out, int mode) {
  std::strcpy(out, token);
  if (mode == 7) {
    return true;
  }
  return false;
}
"#,
    )
    .unwrap();

    // Call global MCP from non-Git `outside_dir` passing explicit `repo` path.
    let mcp_replies = call_mcp_stdio(
        &outside_dir,
        &data_dir,
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "nightwatch_check_invariants",
                    "arguments": {
                        "repo": repo_dir.to_string_lossy(),
                        "staged_only": false
                    }
                }
            }),
        ],
    );
    assert_eq!(mcp_replies.len(), 2);
    let check_text = mcp_replies[1]["result"]["content"][0]["text"]
        .as_str()
        .expect("mcp check text");
    assert!(check_text.contains("cpp-unsafe-buffer"));

    // Run Layer 2 adversarial audit + runtime/mutation probes.
    let audit_out = run_nw(&repo_dir, &data_dir, Some(&cfg_path), &["audit", "--json"]);
    assert!(
        audit_out.status.success(),
        "audit failed: {}",
        String::from_utf8_lossy(&audit_out.stderr)
    );
    let audit_json: Value = serde_json::from_slice(&audit_out.stdout).expect("audit json");
    assert!(!audit_json["verdicts"].as_array().unwrap().is_empty());

    let probe_out = run_nw(&repo_dir, &data_dir, Some(&cfg_path), &["probe", "--json"]);
    assert!(probe_out.status.success());
    let probe_json: Value = serde_json::from_slice(&probe_out.stdout).expect("probe json");
    assert!(probe_json["mutants_tested"].as_u64().unwrap() >= 1);

    // Render `nightwatch briefing --deep --obsidian`.
    let briefing_path = sandbox.path().join("briefing.md");
    let briefing_out = run_nw(
        &repo_dir,
        &data_dir,
        Some(&cfg_path),
        &[
            "briefing",
            "--deep",
            "--obsidian",
            "--export",
            &briefing_path.to_string_lossy(),
        ],
    );
    assert!(
        briefing_out.status.success(),
        "briefing --deep failed: {}",
        String::from_utf8_lossy(&briefing_out.stderr)
    );
    let md = fs::read_to_string(&briefing_path).expect("read exported briefing");
    assert!(md.starts_with("---\ntype: session"));
    assert!(md.contains("cpp-unsafe-buffer"));
    assert!(md.contains("/sys/class/power_supply/BAT0/capacity"));
    assert!(md.contains("## Layer 2 Adversarial Verdicts"));
    assert!(
        md.contains("## Runtime & Mutation Probes") || md.contains("### Runtime & Mutation Probes")
    );
    assert!(md.contains("probe-surviving-mutant"));

    // Resolve an active finding via `nightwatch resolve` -> fix-plan.md.
    let resolve_list = run_nw(&repo_dir, &data_dir, Some(&cfg_path), &["resolve"]);
    let list_text = String::from_utf8_lossy(&resolve_list.stdout);
    assert!(list_text.contains("cpp-unsafe-buffer"));

    // Fix src/auth.cpp cleanly (removing strcpy, sysfs literal, and high-risk auth branch).
    fs::write(
        repo_dir.join("src/auth.cpp"),
        "int helper_add(int a, int b) { return a + b; }\n",
    )
    .unwrap();

    // Plain `nightwatch briefing` must drop stale Layer 2 verdicts and stale probe summaries.
    let plain_briefing = run_nw(&repo_dir, &data_dir, Some(&cfg_path), &["briefing"]);
    assert!(plain_briefing.status.success());
    let plain_md = String::from_utf8_lossy(&plain_briefing.stdout);
    assert!(
        !plain_md.contains("## Layer 2 Adversarial Verdicts"),
        "stale Layer 2 verdict should vanish after fix:\n{plain_md}"
    );
    assert!(
        !plain_md.contains("probe-surviving-mutant"),
        "stale probe finding should vanish after fix:\n{plain_md}"
    );
}

#[test]
fn briefing_deep_projects_in_memory_verdicts_and_probes_on_unstarted_and_closed_runs() {
    let sandbox = TempDir::new().expect("temp sandbox");
    let data_dir = sandbox.path().join("nw-data");
    let cfg_path = write_stub_cli_config(sandbox.path());

    let repo_dir = sandbox.path().join("repo_unstarted_closed");
    fs::create_dir_all(repo_dir.join("src")).unwrap();
    git(&repo_dir, &["init", "-b", "main"]);
    git(&repo_dir, &["config", "user.name", "Nightwatch Test"]);
    git(
        &repo_dir,
        &["config", "user.email", "test@nightwatch.local"],
    );
    fs::create_dir_all(repo_dir.join(".nightwatch")).unwrap();
    fs::write(
        repo_dir.join(INVARIANTS_REL_PATH),
        r#"[layer2]
enabled = true
max_slices = 4
timeout_secs = 15
risk_paths = ["src/**"]

[probes]
test_command = "exit 0"
enable_mutation = true
max_mutants = 2
"#,
    )
    .unwrap();
    fs::write(
        repo_dir.join("src/auth.cpp"),
        "bool verify(int x) { return x == 1; }\n",
    )
    .unwrap();
    git(&repo_dir, &["add", "."]);
    git(&repo_dir, &["commit", "-m", "chore: seed (#15)"]);

    // Modify working tree without starting a run (`meta.json` absent).
    fs::write(
        repo_dir.join("src/auth.cpp"),
        "bool verify(int x) {\n  if (x == 9) {\n    return true;\n  }\n  return false;\n}\n",
    )
    .unwrap();

    let unstarted_out = run_nw(
        &repo_dir,
        &data_dir,
        Some(&cfg_path),
        &["briefing", "--deep"],
    );
    assert!(
        unstarted_out.status.success(),
        "briefing --deep failed on unstarted run: {}",
        String::from_utf8_lossy(&unstarted_out.stderr)
    );
    let unstarted_md = String::from_utf8_lossy(&unstarted_out.stdout);
    assert!(
        unstarted_md.contains("## Layer 2 Adversarial Verdicts"),
        "expected Layer 2 verdicts in unstarted `briefing --deep`:\n{unstarted_md}"
    );
    assert!(
        unstarted_md.contains("### Runtime & Mutation Probes")
            && unstarted_md.contains("probe-surviving-mutant"),
        "expected Probe summary & surviving mutant in unstarted `briefing --deep`:\n{unstarted_md}"
    );

    // Ensure unstarted run did not create `meta.json` anywhere under `data_dir`.
    let has_meta = walk_files(&data_dir).any(|p| p.file_name().is_some_and(|n| n == "meta.json"));
    assert!(
        !has_meta,
        "`briefing --deep` on unstarted run must not create meta.json"
    );

    // Now start and immediately close a run, leaving closed artifacts untouched.
    assert!(run_nw(
        &repo_dir,
        &data_dir,
        None,
        &["run", "start", "--issue", "15"]
    )
    .status
    .success());
    let plain_active = run_nw(&repo_dir, &data_dir, None, &["briefing"]);
    assert!(plain_active.status.success());
    assert!(run_nw(&repo_dir, &data_dir, None, &["resolve", "--close"])
        .status
        .success());

    let meta_path = walk_files(&data_dir)
        .find(|p| p.file_name().is_some_and(|n| n == "meta.json"))
        .expect("closed meta.json");
    let run_dir = meta_path.parent().unwrap().to_path_buf();
    let closed_briefing_before = fs::read_to_string(run_dir.join("briefing.md")).unwrap();
    let ledger_before = fs::read_to_string(run_dir.join("ledger.jsonl")).unwrap_or_default();

    let closed_out = run_nw(
        &repo_dir,
        &data_dir,
        Some(&cfg_path),
        &["briefing", "--deep"],
    );
    assert!(closed_out.status.success());
    let closed_md = String::from_utf8_lossy(&closed_out.stdout);
    assert!(
        closed_md.contains("## Layer 2 Adversarial Verdicts"),
        "expected in-memory Layer 2 verdicts on closed run `briefing --deep`:\n{closed_md}"
    );
    assert!(
        closed_md.contains("### Runtime & Mutation Probes"),
        "expected in-memory Probe summary on closed run `briefing --deep`:\n{closed_md}"
    );
    assert_eq!(
        fs::read_to_string(run_dir.join("briefing.md")).unwrap(),
        closed_briefing_before,
        "closed run briefing.md must not be overwritten"
    );
    assert_eq!(
        fs::read_to_string(run_dir.join("ledger.jsonl")).unwrap_or_default(),
        ledger_before,
        "closed run ledger must not be appended"
    );
}

fn walk_files(dir: &Path) -> Box<dyn Iterator<Item = std::path::PathBuf>> {
    if !dir.exists() {
        return Box::new(std::iter::empty());
    }
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        if let Ok(rd) = fs::read_dir(&cur) {
            for entry in rd.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else {
                    out.push(path);
                }
            }
        }
    }
    Box::new(out.into_iter())
}
