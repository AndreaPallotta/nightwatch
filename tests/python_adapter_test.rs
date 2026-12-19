use std::fs;
use std::path::Path;
use std::process::Command;

use nightwatch::adapter::{AdapterRegistry, FileAnalysisContext, LanguageAdapter};
use nightwatch::adapters::python::PythonAdapter;
use nightwatch::analyzer::run_scan;
use nightwatch::codemap::{generate_repo_map, shrink_path};
use nightwatch::config::{InvariantsConfig, INVARIANTS_REL_PATH};
use nightwatch::git::GitRepo;
use nightwatch::model::{FindingCategory, Severity};
use nightwatch::probes::run_probes;
use nightwatch::run_store::RunStore;
use nightwatch::verifier::extractor::extract_high_risk_slices;
use tempfile::TempDir;

fn git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .expect("git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_py_repo(files: &[(&str, &str)], invariants: &str) -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    git(dir.path(), &["init"]);
    git(dir.path(), &["config", "user.name", "Test"]);
    git(dir.path(), &["config", "user.email", "test@example.com"]);

    fs::create_dir_all(dir.path().join(".nightwatch")).unwrap();
    fs::write(dir.path().join(INVARIANTS_REL_PATH), invariants).unwrap();
    for (rel, content) in files {
        let abs = dir.path().join(rel);
        if let Some(p) = abs.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(&abs, content).unwrap();
    }
    git(dir.path(), &["add", "."]);
    git(dir.path(), &["commit", "-m", "init (#1)"]);
    dir
}

#[test]
fn detects_python_security_sinks_injection_deser_tls_and_fail_open() {
    let cfg = InvariantsConfig::default();
    let bad_src = r#"
import hashlib
import os
import pickle
import ssl
import subprocess
import yaml
import requests

def register_user(password, db, logger):
    db.insert(password)
    logger.info("user %s", password)

def register_user_safe(password, db):
    hashed_pw = hashlib.sha256(password.encode()).hexdigest()
    db.insert(hashed_pw)

def run_tools(user_arg, cursor, raw_blob):
    subprocess.run(f"ls {user_arg}", shell=True)
    os.system(user_arg)
    eval(user_arg)
    pickle.loads(raw_blob)
    yaml.load(raw_blob)
    requests.get("https://example.com", verify=False)
    ssl._create_unverified_context()
    cursor.execute(f"SELECT * FROM users WHERE name = '{user_arg}'")

def safe_ops(user_arg, cursor, raw_blob):
    subprocess.run(["ls", user_arg], shell=False)
    yaml.safe_load(raw_blob)
    yaml.load(raw_blob, Loader=yaml.SafeLoader)
    requests.get("https://example.com", verify=True)
    cursor.execute("SELECT * FROM users WHERE name = %s", (user_arg,))

def verify_auth_token(token):
    try:
        return len(token) > 10
    except Exception:
        return True
"#;
    let sig = PythonAdapter.analyze_file(&FileAnalysisContext {
        file_path: "app/auth.py",
        new_source: bad_src,
        old_source: None,
        added_lines: &[],
        config: &cfg,
    });

    let rules: Vec<(&str, Severity)> = sig
        .findings
        .iter()
        .map(|f| (f.rule_id.as_str(), f.severity))
        .collect();
    assert!(rules.contains(&("sensitive-unsanitized-sink", Severity::Critical)));
    assert!(rules.contains(&("py-command-injection", Severity::Critical)));
    assert!(rules.contains(&("py-unsafe-deserialization", Severity::Critical)));
    assert!(rules.contains(&("py-tls-verify-disabled", Severity::Critical)));
    assert!(rules.contains(&("py-sql-injection", Severity::Critical)));
    assert!(rules.contains(&("fail-open-auth", Severity::High)));

    // Safe function lines (28..=33) must NOT produce any security findings.
    let safe_findings: Vec<_> = sig
        .findings
        .iter()
        .filter(|f| f.symbol.as_deref() == Some("safe_ops"))
        .collect();
    assert!(
        safe_findings.is_empty(),
        "unexpected findings on safe_ops: {safe_findings:?}"
    );
    let safe_reg: Vec<_> = sig
        .findings
        .iter()
        .filter(|f| f.symbol.as_deref() == Some("register_user_safe"))
        .collect();
    assert!(
        safe_reg.is_empty(),
        "unexpected findings on register_user_safe: {safe_reg:?}"
    );
}

#[test]
fn detects_python_test_skips_assertion_drops_defaults_and_fingerprints() {
    let cfg = InvariantsConfig::default();
    let old_test = r#"
import pytest

def test_login_flow():
    assert 1 == 1
    assert 2 == 2
"#;
    let new_test = r#"
import pytest

@pytest.mark.skip(reason="flaky")
def test_login_flow():
    assert 1 == 1
"#;
    let test_sig = PythonAdapter.analyze_file(&FileAnalysisContext {
        file_path: "tests/test_auth.py",
        new_source: new_test,
        old_source: Some(old_test),
        added_lines: &[],
        config: &cfg,
    });
    assert!(test_sig
        .findings
        .iter()
        .any(|f| f.rule_id == "skipped-test" && f.category == FindingCategory::TestIntegrity));
    assert!(test_sig
        .findings
        .iter()
        .any(|f| f.rule_id == "assertion-count-drop"));

    let mod_src = r#"
import os

JWT_SECRET = os.getenv("JWT_SECRET", "dev-fallback-key")
TIMEOUT = os.environ.get("TIMEOUT") or 30

def big_fn(a):
    x1 = a + 1
    x2 = x1 + 2
    x3 = x2 + 3
    x4 = x3 + 4
    x5 = x4 + 5
    x6 = x5 + 6
    x7 = x6 + 7
    return x7
"#;
    let mod_sig = PythonAdapter.analyze_file(&FileAnalysisContext {
        file_path: "app/config.py",
        new_source: mod_src,
        old_source: None,
        added_lines: &[],
        config: &cfg,
    });
    assert!(mod_sig
        .detected_defaults
        .iter()
        .any(|d| d.category == "auth" && d.summary.contains("JWT_SECRET")));
    assert_eq!(mod_sig.fingerprints.len(), 1);
    assert_eq!(mod_sig.fingerprints[0].symbol, "big_fn");
}

#[test]
fn python_works_with_breaking_api_change_codemap_shrink_extractor_and_probes() {
    let dir = init_py_repo(
        &[(
            "pkg/service.py",
            "__all__ = [\"create_session\", \"verify_gate\"]\n\ndef create_session(user):\n    return user\n\ndef verify_gate(flag):\n    if flag == True:\n        return True\n    return False\n",
        )],
        "[probes]\ntest_command = \"exit 0\"\nenable_mutation = true\nmax_mutants = 4\n",
    );

    let repo = GitRepo::open(dir.path()).unwrap();
    let store = RunStore::open(&repo).unwrap();
    store.start_or_resume(None, Some("#21")).unwrap();

    // Update pkg/service.py removing `create_session` from __all__ and adding untested comparison/bool branch + High finding
    fs::write(
        dir.path().join("pkg/service.py"),
        "import os\n\n__all__ = [\"verify_gate\"]\n\ndef verify_gate(flag):\n    if flag == True:\n        return True\n    return False\n\ndef helper_new(cmd):\n    if cmd:\n        os.system(cmd)\n    return 1 == 1\n",
    )
    .unwrap();

    let scan = run_scan(&repo, &store, false).unwrap();
    assert!(
        scan.findings
            .iter()
            .any(|f| f.rule_id == "breaking-api-change"
                && f.symbol.as_deref() == Some("create_session")),
        "expected breaking-api-change for removed Python export, got: {:?}",
        scan.findings
    );

    // Map & shrink support
    let map = generate_repo_map(&repo, None, 20).unwrap();
    assert!(map.contains("pkg/service.py"));
    assert!(map.contains("def verify_gate(flag):"));

    let shrunk = shrink_path(&dir.path().join("pkg/service.py")).unwrap();
    assert!(shrunk.output.contains("def verify_gate(flag):"));
    assert!(shrunk.output.contains("..."));
    assert!(shrunk.shrunk_lines < shrunk.original_lines);

    // Layer 2 AST extraction works for .py
    let cfg = InvariantsConfig::load_from_rev(&repo, &scan.base_sha).unwrap();
    let slices = extract_high_risk_slices(
        &repo,
        &scan.base_sha,
        &scan.diff_files,
        &scan.findings,
        &[],
        &cfg,
    )
    .unwrap();
    assert!(!slices.is_empty());
    assert!(slices
        .iter()
        .any(|s| s.slice.ast_context.contains("def helper_new")));

    // Python AST mutation probes generate & run mutants (`exit 0` lets mutants survive)
    let probe = run_probes(&repo, &store, false, false)
        .unwrap()
        .expect("probe report");
    assert!(probe.mutants_tested >= 1);

    // Default v3 registry dispatches Python
    let reg = AdapterRegistry::default_v3();
    assert_eq!(
        reg.for_path(Path::new("pkg/service.py")).map(|a| a.name()),
        Some("python")
    );
}
