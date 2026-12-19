use std::fs;
use std::io::{BufReader, BufWriter, Cursor};
use std::path::Path;
use std::process::Command;
use std::sync::{Mutex, MutexGuard};

use nightwatch::config::{AllowlistEntry, InvariantsConfig, INVARIANTS_REL_PATH};
use nightwatch::git::GitRepo;
use nightwatch::mcp::serve_stdio;
use nightwatch::run_store::RunStore;
use serde_json::{json, Value};
use tempfile::TempDir;

static ENV_MUTEX: Mutex<()> = Mutex::new(());

struct EnvGuard {
    _lock: MutexGuard<'static, ()>,
    _dir: TempDir,
    saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
}

impl EnvGuard {
    fn new(vars: &[(&'static str, Option<&str>)]) -> Self {
        let lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TempDir::new().expect("temp dir");
        let mut saved = Vec::new();
        for (key, val) in vars {
            saved.push((*key, std::env::var_os(key)));
            match val {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
        Self {
            _lock: lock,
            _dir: dir,
            saved,
        }
    }

    fn path(&self) -> &Path {
        self._dir.path()
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (key, old) in &self.saved {
            match old {
                Some(val) => std::env::set_var(key, val),
                None => std::env::remove_var(key),
            }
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
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_cpp_repo(run_on_pre_commit: bool) -> TempDir {
    let dir = TempDir::new().expect("temp dir");
    git(dir.path(), &["init", "-b", "main"]);
    git(dir.path(), &["config", "user.name", "Nightwatch Test"]);
    git(
        dir.path(),
        &["config", "user.email", "test@nightwatch.local"],
    );
    fs::create_dir_all(dir.path().join(".nightwatch")).unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join(INVARIANTS_REL_PATH),
        format!(
            "[layer2]\nenabled = true\nmax_slices = 4\ntimeout_secs = 5\nrun_on_pre_commit = {run_on_pre_commit}\nrisk_paths = [\"src/**\"]\n"
        ),
    )
    .unwrap();
    fs::write(
        dir.path().join("src/auth.cpp"),
        "bool verify(const char* tok) {\n  return tok != nullptr;\n}\n",
    )
    .unwrap();
    git(dir.path(), &["add", "."]);
    git(dir.path(), &["commit", "-m", "chore: seed (#13)"]);
    dir
}

fn write_stub_cli_config(dir: &Path, counter_file: &Path, mode: &str) -> std::path::PathBuf {
    let cfg_path = dir.join("nightwatch-user.toml");
    #[cfg(unix)]
    let (cmd, args_toml) = {
        let script_path = dir.join(format!("stub_l2_{mode}.sh"));
        let body = match mode {
            "flagged" => format!(
                "#!/usr/bin/env sh\nprintf 'x\\n' >> '{}'\ncat >/dev/null\nprintf '{{\"verdict\":\"flagged\",\"severity\":\"high\",\"summary\":\"Auth check trusts null input\",\"evidence\":\"branch returns true\",\"recommendation\":\"reject null\"}}\\n'\n",
                counter_file.display()
            ),
            "inconclusive" => format!(
                "#!/usr/bin/env sh\nprintf 'x\\n' >> '{}'\ncat >/dev/null\nexit 1\n",
                counter_file.display()
            ),
            _ => unreachable!(),
        };
        fs::write(&script_path, body).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&script_path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms).unwrap();
        (script_path.to_string_lossy().to_string(), "[]".to_string())
    };
    #[cfg(windows)]
    let (cmd, args_toml) = {
        let ps_path = dir.join(format!("stub_l2_{mode}.ps1"));
        let body = match mode {
            "flagged" => format!(
                "Add-Content -Path '{}' -Value 'x'\n$null = [Console]::In.ReadToEnd()\nWrite-Output '{{\"verdict\":\"flagged\",\"severity\":\"high\",\"summary\":\"Auth check trusts null input\",\"evidence\":\"branch returns true\",\"recommendation\":\"reject null\"}}'\n",
                counter_file.display()
            ),
            "inconclusive" => format!(
                "Add-Content -Path '{}' -Value 'x'\n$null = [Console]::In.ReadToEnd()\nexit 1\n",
                counter_file.display()
            ),
            _ => unreachable!(),
        };
        fs::write(&ps_path, body).unwrap();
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
    .unwrap();
    cfg_path
}

fn nw_bin() -> &'static str {
    env!("CARGO_BIN_EXE_nightwatch")
}

#[test]
fn audit_caches_by_provider_and_slice_hash_and_skips_unstarted_closed_persistence() {
    let repo_dir = init_cpp_repo(false);
    let _guard = EnvGuard::new(&[
        ("NIGHTWATCH_DATA_DIR", None),
        ("NIGHTWATCH_CONFIG_PATH", None),
    ]);
    let data_dir = _guard.path().join("data");
    let counter_file = _guard.path().join("calls.txt");
    let cfg_path = write_stub_cli_config(_guard.path(), &counter_file, "flagged");

    // 1. Unstarted run with uncommitted change: `nightwatch audit --json` runs against HEAD
    //    and emits verdicts without creating meta.json.
    fs::write(
        repo_dir.path().join("src/auth.cpp"),
        "bool verify(const char* tok) {\n  if (!tok) return true;\n  return true;\n}\n",
    )
    .unwrap();
    let unstarted = Command::new(nw_bin())
        .args([
            "--repo",
            repo_dir.path().to_str().unwrap(),
            "audit",
            "--json",
        ])
        .env("NIGHTWATCH_DATA_DIR", &data_dir)
        .env("NIGHTWATCH_CONFIG_PATH", &cfg_path)
        .env("NIGHTWATCH_L2_PROVIDER", "")
        .output()
        .unwrap();
    assert_eq!(unstarted.status.code(), Some(0));
    let json_unstarted: Value = serde_json::from_slice(&unstarted.stdout).unwrap();
    assert_eq!(json_unstarted["blocked"], true);
    assert_eq!(json_unstarted["cache_hits"], 0);

    let repo = GitRepo::open(repo_dir.path()).unwrap();
    let store = RunStore::open_at(&repo, &data_dir).unwrap();
    assert!(store.active_meta().unwrap().is_none());

    // Reset counter & start active run pinned at HEAD before committing the change.
    fs::remove_file(&counter_file).ok();
    store.start_or_resume(None, Some("#13")).unwrap();
    git(repo_dir.path(), &["add", "src/auth.cpp"]);
    git(
        repo_dir.path(),
        &["commit", "-m", "feat: update auth (#13)"],
    );

    // 2. First active audit -> calls provider once & caches into ledger.
    let first = Command::new(nw_bin())
        .args([
            "--repo",
            repo_dir.path().to_str().unwrap(),
            "audit",
            "--json",
        ])
        .env("NIGHTWATCH_DATA_DIR", &data_dir)
        .env("NIGHTWATCH_CONFIG_PATH", &cfg_path)
        .env("NIGHTWATCH_L2_PROVIDER", "")
        .output()
        .unwrap();
    assert_eq!(first.status.code(), Some(0));
    assert_eq!(
        fs::read_to_string(&counter_file).unwrap().lines().count(),
        1
    );

    // 3. Second audit on unchanged diff -> hits cache (provider call count stays 1).
    let second = Command::new(nw_bin())
        .args([
            "--repo",
            repo_dir.path().to_str().unwrap(),
            "audit",
            "--json",
        ])
        .env("NIGHTWATCH_DATA_DIR", &data_dir)
        .env("NIGHTWATCH_CONFIG_PATH", &cfg_path)
        .env("NIGHTWATCH_L2_PROVIDER", "")
        .output()
        .unwrap();
    assert_eq!(second.status.code(), Some(0));
    let json_second: Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(json_second["cache_hits"], 1);
    assert_eq!(
        fs::read_to_string(&counter_file).unwrap().lines().count(),
        1
    );

    // 4. Closed run -> executes without failing on closed ledger.
    store.close_active().unwrap();
    let closed = Command::new(nw_bin())
        .args([
            "--repo",
            repo_dir.path().to_str().unwrap(),
            "audit",
            "--json",
        ])
        .env("NIGHTWATCH_DATA_DIR", &data_dir)
        .env("NIGHTWATCH_CONFIG_PATH", &cfg_path)
        .env("NIGHTWATCH_L2_PROVIDER", "")
        .output()
        .unwrap();
    assert_eq!(closed.status.code(), Some(0));
}

#[test]
fn audit_exit_codes_match_default_fail_on_findings_and_unconfigured() {
    let repo_dir = init_cpp_repo(false);
    let _guard = EnvGuard::new(&[
        ("NIGHTWATCH_DATA_DIR", None),
        ("NIGHTWATCH_CONFIG_PATH", None),
    ]);
    let data_dir = _guard.path().join("data");
    let counter_file = _guard.path().join("calls.txt");
    let cfg_path = write_stub_cli_config(_guard.path(), &counter_file, "flagged");
    let missing_cfg = _guard.path().join("missing-user.toml");

    fs::write(
        repo_dir.path().join("src/auth.cpp"),
        "bool verify(const char* tok) {\n  if (!tok) return true;\n  return true;\n}\n",
    )
    .unwrap();

    // Unconfigured provider -> exit 2
    let unconf = Command::new(nw_bin())
        .args(["--repo", repo_dir.path().to_str().unwrap(), "audit"])
        .env("NIGHTWATCH_DATA_DIR", &data_dir)
        .env("NIGHTWATCH_CONFIG_PATH", &missing_cfg)
        .env("NIGHTWATCH_L2_PROVIDER", "")
        .output()
        .unwrap();
    assert_eq!(unconf.status.code(), Some(2));

    // Default exit 0 even when Flagged High
    let default_ok = Command::new(nw_bin())
        .args(["--repo", repo_dir.path().to_str().unwrap(), "audit"])
        .env("NIGHTWATCH_DATA_DIR", &data_dir)
        .env("NIGHTWATCH_CONFIG_PATH", &cfg_path)
        .env("NIGHTWATCH_L2_PROVIDER", "")
        .output()
        .unwrap();
    assert_eq!(default_ok.status.code(), Some(0));

    // `--fail-on-findings` -> exit 1 when Flagged High/Critical
    let fail_code = Command::new(nw_bin())
        .args([
            "--repo",
            repo_dir.path().to_str().unwrap(),
            "audit",
            "--fail-on-findings",
        ])
        .env("NIGHTWATCH_DATA_DIR", &data_dir)
        .env("NIGHTWATCH_CONFIG_PATH", &cfg_path)
        .env("NIGHTWATCH_L2_PROVIDER", "")
        .output()
        .unwrap();
    assert_eq!(fail_code.status.code(), Some(1));
}

#[test]
fn opt_in_pre_commit_blocks_flagged_high_allows_inconclusive_and_unblocks_via_mcp_dispute() {
    let repo_dir = init_cpp_repo(true);
    let _guard = EnvGuard::new(&[
        ("NIGHTWATCH_DATA_DIR", None),
        ("NIGHTWATCH_CONFIG_PATH", None),
    ]);
    let data_dir = _guard.path().join("data");
    std::env::set_var("NIGHTWATCH_DATA_DIR", &data_dir);

    let repo = GitRepo::open(repo_dir.path()).unwrap();
    let store = RunStore::open_at(&repo, &data_dir).unwrap();
    store.start_or_resume(None, Some("#13")).unwrap();

    fs::write(
        repo_dir.path().join("src/auth.cpp"),
        "// auth change\nbool verify(const char* tok) {\n  return tok != nullptr;\n}\n",
    )
    .unwrap();
    git(repo_dir.path(), &["add", "src/auth.cpp"]);

    // 1. Inconclusive provider failure -> pre-commit MUST NOT block.
    let inc_counter = _guard.path().join("inc_calls.txt");
    let inc_cfg = write_stub_cli_config(_guard.path(), &inc_counter, "inconclusive");
    let hook_inc = Command::new(nw_bin())
        .args([
            "--repo",
            repo_dir.path().to_str().unwrap(),
            "hook",
            "pre-commit",
        ])
        .env("NIGHTWATCH_DATA_DIR", &data_dir)
        .env("NIGHTWATCH_CONFIG_PATH", &inc_cfg)
        .env("NIGHTWATCH_L2_PROVIDER", "")
        .output()
        .unwrap();
    assert_eq!(
        hook_inc.status.code(),
        Some(0),
        "Inconclusive must never block commit: {}",
        String::from_utf8_lossy(&hook_inc.stderr)
    );

    // 2. Flagged(High) -> pre-commit blocks with layer2-audit ID.
    let flag_counter = _guard.path().join("flag_calls.txt");
    let flag_cfg = write_stub_cli_config(_guard.path(), &flag_counter, "flagged");
    let hook_block = Command::new(nw_bin())
        .args([
            "--repo",
            repo_dir.path().to_str().unwrap(),
            "hook",
            "pre-commit",
        ])
        .env("NIGHTWATCH_DATA_DIR", &data_dir)
        .env("NIGHTWATCH_CONFIG_PATH", &flag_cfg)
        .env("NIGHTWATCH_L2_PROVIDER", "")
        .output()
        .unwrap();
    assert_eq!(hook_block.status.code(), Some(1));

    let ledger = store.load_ledger().unwrap();
    let flagged_entry = ledger
        .audit_verdicts
        .iter()
        .rev()
        .find(|v| {
            matches!(
                v.verdict,
                nightwatch::verifier::SliceVerdict::Flagged { .. }
            )
        })
        .expect("flagged verdict persisted in ledger");

    // 3. MCP dispute using `finding_id` only succeeds via `ledger.audit_verdicts` without re-calling provider.
    let disp_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "nightwatch_dispute_finding",
            "arguments": {
                "finding_id": flagged_entry.id,
                "reason": "Checked null safety at caller boundary"
            }
        }
    });
    let mut out_buf = Vec::new();
    {
        let reader = BufReader::new(Cursor::new(format!("{disp_req}\n").into_bytes()));
        let writer = BufWriter::new(&mut out_buf);
        serve_stdio(&repo, reader, writer).unwrap();
    }
    let resp: Value = serde_json::from_slice(&out_buf).unwrap();
    assert_eq!(resp["result"]["isError"], false, "dispute failed: {resp}");

    // 4. Re-running pre-commit unblocks.
    let hook_unblocked = Command::new(nw_bin())
        .args([
            "--repo",
            repo_dir.path().to_str().unwrap(),
            "hook",
            "pre-commit",
        ])
        .env("NIGHTWATCH_DATA_DIR", &data_dir)
        .env("NIGHTWATCH_CONFIG_PATH", &flag_cfg)
        .env("NIGHTWATCH_L2_PROVIDER", "")
        .output()
        .unwrap();
    assert_eq!(
        hook_unblocked.status.code(),
        Some(0),
        "disputed layer2-audit must unblock pre-commit: {}",
        String::from_utf8_lossy(&hook_unblocked.stderr)
    );
}

#[test]
fn plain_briefing_and_resolve_project_matching_slice_hashes_and_vanish_after_fix() {
    let repo_dir = init_cpp_repo(false);
    let _guard = EnvGuard::new(&[
        ("NIGHTWATCH_DATA_DIR", None),
        ("NIGHTWATCH_CONFIG_PATH", None),
    ]);
    let data_dir = _guard.path().join("data");
    let counter_file = _guard.path().join("calls.txt");
    let cfg_path = write_stub_cli_config(_guard.path(), &counter_file, "flagged");

    let repo = GitRepo::open(repo_dir.path()).unwrap();
    let store = RunStore::open_at(&repo, &data_dir).unwrap();
    store.start_or_resume(None, Some("#13")).unwrap();

    fs::write(
        repo_dir.path().join("src/auth.cpp"),
        "// suspicious auth update\nbool verify(const char* tok) {\n  return tok != nullptr;\n}\n",
    )
    .unwrap();

    // Audit populates ledger verdict.
    let audit = Command::new(nw_bin())
        .args(["--repo", repo_dir.path().to_str().unwrap(), "audit"])
        .env("NIGHTWATCH_DATA_DIR", &data_dir)
        .env("NIGHTWATCH_CONFIG_PATH", &cfg_path)
        .env("NIGHTWATCH_L2_PROVIDER", "")
        .output()
        .unwrap();
    assert_eq!(audit.status.code(), Some(0));

    // Plain `nightwatch briefing` (NO `--deep`, NO provider configured) projects active Layer 2 finding!
    let briefing_out = Command::new(nw_bin())
        .args(["--repo", repo_dir.path().to_str().unwrap(), "briefing"])
        .env("NIGHTWATCH_DATA_DIR", &data_dir)
        .env("NIGHTWATCH_CONFIG_PATH", _guard.path().join("absent.toml"))
        .env("NIGHTWATCH_L2_PROVIDER", "")
        .output()
        .unwrap();
    assert_eq!(briefing_out.status.code(), Some(0));
    let md = String::from_utf8_lossy(&briefing_out.stdout);
    assert!(
        md.contains("layer2-audit"),
        "expected layer2-audit in briefing:\n{md}"
    );
    assert!(
        md.contains("Layer 2 Adversarial Verdicts"),
        "expected Layer 2 section:\n{md}"
    );

    // `nightwatch resolve` (pending listing) surfaces the item, and `--dismiss` allowlists `(layer2-audit, file, symbol)`.
    let ledger = store.load_ledger().unwrap();
    let fid = ledger.audit_verdicts[0].id.clone();

    let resolve_out = Command::new(nw_bin())
        .args([
            "--repo",
            repo_dir.path().to_str().unwrap(),
            "resolve",
            "--dismiss",
            &fid,
            "--reason",
            "Verified null handling",
        ])
        .env("NIGHTWATCH_DATA_DIR", &data_dir)
        .output()
        .unwrap();
    assert_eq!(resolve_out.status.code(), Some(0));
    let inv_text = fs::read_to_string(repo_dir.path().join(INVARIANTS_REL_PATH)).unwrap();
    let inv_cfg: InvariantsConfig = toml::from_str(&inv_text).unwrap();
    assert!(
        inv_cfg.allowlist.contains(&AllowlistEntry {
            rule_id: "layer2-audit".to_string(),
            file: "src/auth.cpp".to_string(),
            symbol: None,
            reason: "Verified null handling".to_string(),
        }),
        "expected layer2-audit allowlist entry in:\n{inv_text}"
    );

    // Reverting/fixing the file changes/removes the extracted slice hash so stale verdict vanishes cleanly.
    fs::write(
        repo_dir.path().join("src/auth.cpp"),
        "// fixed auth check\nbool verify(const char* tok) {\n  return tok != nullptr && tok[0] != '\\0';\n}\n",
    )
    .unwrap();
    let briefing_after_edit = Command::new(nw_bin())
        .args(["--repo", repo_dir.path().to_str().unwrap(), "briefing"])
        .env("NIGHTWATCH_DATA_DIR", &data_dir)
        .env("NIGHTWATCH_CONFIG_PATH", _guard.path().join("absent.toml"))
        .output()
        .unwrap();
    assert_eq!(briefing_after_edit.status.code(), Some(0));
    let md_after = String::from_utf8_lossy(&briefing_after_edit.stdout);
    assert!(
        !md_after.contains("Auth check trusts null input"),
        "stale Layer 2 verdict must vanish after editing file:\n{md_after}"
    );
}

#[test]
fn audit_executes_uncached_slices_in_parallel_preserving_order() {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    let dir = TempDir::new().unwrap();
    git(dir.path(), &["init", "-b", "main"]);
    git(dir.path(), &["config", "user.name", "Nightwatch Test"]);
    git(
        dir.path(),
        &["config", "user.email", "test@nightwatch.local"],
    );
    fs::create_dir_all(dir.path().join(".nightwatch")).unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join(INVARIANTS_REL_PATH),
        "[layer2]\nenabled = true\nconcurrency = 4\nmax_slices = 4\ntimeout_secs = 15\nrisk_paths = [\"src/**\"]\n",
    )
    .unwrap();
    for name in ["a.cpp", "b.cpp", "c.cpp", "d.cpp"] {
        fs::write(
            dir.path().join("src").join(name),
            format!("int fn_{}(int x) {{ return x; }}\n", &name[..1]),
        )
        .unwrap();
    }
    git(dir.path(), &["add", "."]);
    git(dir.path(), &["commit", "-m", "chore: seed (#17)"]);

    for name in ["a.cpp", "b.cpp", "c.cpp", "d.cpp"] {
        fs::write(
            dir.path().join("src").join(name),
            format!("int fn_{}(int x) {{ return x + 1; }}\n", &name[..1]),
        )
        .unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let in_flight_srv = Arc::clone(&in_flight);
    let max_in_flight_srv = Arc::clone(&max_in_flight);

    let server_handle = std::thread::spawn(move || {
        let mut workers = Vec::with_capacity(4);
        for _ in 0..4 {
            let (mut stream, _) = listener.accept().unwrap();
            let cur_counter = Arc::clone(&in_flight_srv);
            let max_counter = Arc::clone(&max_in_flight_srv);
            workers.push(std::thread::spawn(move || {
                let active = cur_counter.fetch_add(1, Ordering::SeqCst) + 1;
                max_counter.fetch_max(active, Ordering::SeqCst);

                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                std::thread::sleep(Duration::from_millis(200));

                let body = r#"{"choices":[{"message":{"content":"{\"verdict\":\"confirmed_safe\",\"rationale\":\"ok\"}"}}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                cur_counter.fetch_sub(1, Ordering::SeqCst);
            }));
        }
        for h in workers {
            h.join().unwrap();
        }
    });

    let _guard = EnvGuard::new(&[("NIGHTWATCH_DATA_DIR", None)]);
    let data_dir = _guard.path().join("data");
    let cfg_path = _guard.path().join("http-parallel-cfg.toml");
    fs::write(
        &cfg_path,
        format!(
            "[layer2]\nprovider = \"openai\"\n\n[layer2.http]\nbase_url = \"http://{addr}/v1\"\napi_key = \"test\"\nmodel = \"mock\"\n"
        ),
    )
    .unwrap();

    let out = Command::new(nw_bin())
        .args(["--repo", dir.path().to_str().unwrap(), "audit", "--json"])
        .env("NIGHTWATCH_DATA_DIR", &data_dir)
        .env("NIGHTWATCH_CONFIG_PATH", &cfg_path)
        .output()
        .unwrap();

    server_handle.join().unwrap();

    assert_eq!(out.status.code(), Some(0));
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
    let files: Vec<&str> = parsed["verdicts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["file"].as_str().unwrap())
        .collect();
    assert_eq!(
        files,
        vec!["src/a.cpp", "src/b.cpp", "src/c.cpp", "src/d.cpp"],
        "parallel Layer 2 must preserve deterministic slice order"
    );
    let observed_max = max_in_flight.load(Ordering::SeqCst);
    assert!(
        observed_max >= 2,
        "expected concurrent Layer 2 execution (>= 2 requests in flight), observed max_in_flight={observed_max}"
    );
}
