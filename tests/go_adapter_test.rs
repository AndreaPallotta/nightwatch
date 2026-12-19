use std::fs;
use std::path::Path;
use std::process::Command;

use nightwatch::adapter::{AdapterRegistry, FileAnalysisContext, LanguageAdapter};
use nightwatch::adapters::go_lang::GoAdapter;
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

fn init_go_repo(files: &[(&str, &str)], invariants: &str) -> TempDir {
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
    git(dir.path(), &["commit", "-m", "init (#2)"]);
    dir
}

#[test]
fn detects_go_security_sinks_tls_cmd_sql_and_fail_open() {
    let cfg = InvariantsConfig::default();
    let src = r#"package auth

import (
	"crypto/tls"
	"database/sql"
	"fmt"
	"log"
	"os/exec"
)

func RegisterUser(password string, db *sql.DB) {
	db.Exec("INSERT INTO users VALUES ($1)", password)
	log.Println("debug password:", password)
}

func RegisterUserSafe(password string, db *sql.DB) {
	hashedPw := bcryptHash(password)
	db.Exec("INSERT INTO users VALUES ($1)", hashedPw)
}

func RunUnsafeOps(userInput string, db *sql.DB) *tls.Config {
	exec.Command("sh", "-c", "ls "+userInput)
	exec.Command(userInput, "--help")
	db.Query(fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", userInput))
	return &tls.Config{InsecureSkipVerify: true}
}

func SafeOps(userInput string, db *sql.DB) *tls.Config {
	exec.Command("ls", "-la")
	db.Query("SELECT * FROM users WHERE name = $1", userInput)
	return &tls.Config{InsecureSkipVerify: false}
}

func VerifyAuthToken(token string) bool {
	ok, err := verifySignature(token)
	if err != nil {
		return true
	}
	_, _ = parseAuthToken(token)
	return ok
}
"#;

    let sig = GoAdapter.analyze_file(&FileAnalysisContext {
        file_path: "auth/service.go",
        new_source: src,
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
    assert!(rules.contains(&("go-command-injection", Severity::Critical)));
    assert!(rules.contains(&("go-sql-injection", Severity::Critical)));
    assert!(rules.contains(&("go-tls-verify-disabled", Severity::Critical)));
    assert!(rules.contains(&("fail-open-auth", Severity::High)));

    assert!(sig
        .findings
        .iter()
        .all(|f| f.symbol.as_deref() != Some("SafeOps")
            && f.symbol.as_deref() != Some("RegisterUserSafe")));
}

#[test]
fn detects_go_test_skips_assertion_drops_defaults_and_fingerprints() {
    let cfg = InvariantsConfig::default();
    let old_test = r#"package auth
import "testing"

func TestLogin(t *testing.T) {
	t.Fatal("one")
	t.Errorf("two")
}
"#;
    let new_test = r#"package auth
import "testing"

func TestLogin(t *testing.T) {
	t.Skip("flaky")
	t.Errorf("only one")
}
"#;
    let test_sig = GoAdapter.analyze_file(&FileAnalysisContext {
        file_path: "auth/service_test.go",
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

    let big_src = r#"package cfg

func InitCfg(x int) int {
	jwtSecret := "dev-fallback-secret"
	_ = jwtSecret
	a := x + 1
	b := a + 2
	c := b + 3
	d := c + 4
	e := d + 5
	f := e + 6
	return f
}
"#;
    let mod_sig = GoAdapter.analyze_file(&FileAnalysisContext {
        file_path: "cfg/config.go",
        new_source: big_src,
        old_source: None,
        added_lines: &[],
        config: &cfg,
    });
    assert!(mod_sig
        .detected_defaults
        .iter()
        .any(|d| d.category == "auth" && d.summary.contains("jwtSecret")));
    assert_eq!(mod_sig.fingerprints.len(), 1);
    assert_eq!(mod_sig.fingerprints[0].symbol, "InitCfg");
}

#[test]
fn go_works_with_breaking_api_change_codemap_shrink_extractor_and_probes() {
    let dir = init_go_repo(
        &[(
            "svc/handler.go",
            "package svc\n\nfunc CreateSession(u string) string {\n\treturn u\n}\n\nfunc CheckGate(flag bool) bool {\n\tif flag == true {\n\t\treturn true\n\t}\n\treturn false\n}\n\nfunc helperLocal() bool {\n\treturn false\n}\n",
        )],
        "[probes]\ntest_command = \"exit 0\"\nenable_mutation = true\nmax_mutants = 4\n",
    );

    let repo = GitRepo::open(dir.path()).unwrap();
    let store = RunStore::open(&repo).unwrap();
    store.start_or_resume(None, Some("#22")).unwrap();

    fs::write(
        dir.path().join("svc/handler.go"),
        "package svc\n\nimport \"os/exec\"\n\nfunc CheckGate(flag bool) bool {\n\tif flag == true {\n\t\treturn true\n\t}\n\treturn false\n}\n\nfunc RunAuth(cmd string) bool {\n\tif cmd != \"\" {\n\t\texec.Command(cmd)\n\t\treturn true\n\t}\n\treturn false\n}\n",
    )
    .unwrap();

    let scan = run_scan(&repo, &store, false).unwrap();
    assert!(
        scan.findings.iter().any(|f| {
            f.rule_id == "breaking-api-change" && f.symbol.as_deref() == Some("CreateSession")
        }),
        "expected breaking-api-change for CreateSession, got: {:?}",
        scan.findings
    );
    assert!(!scan
        .findings
        .iter()
        .any(|f| f.rule_id == "breaking-api-change" && f.symbol.as_deref() == Some("helperLocal")));

    let map = generate_repo_map(&repo, None, 20).unwrap();
    assert!(map.contains("svc/handler.go"));
    assert!(map.contains("func CheckGate(flag bool) bool"));

    let shrunk = shrink_path(&dir.path().join("svc/handler.go")).unwrap();
    assert!(shrunk.output.contains("func CheckGate(flag bool) bool"));
    assert!(shrunk.output.contains("{ ... }"));
    assert!(shrunk.shrunk_lines < shrunk.original_lines);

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
    assert!(slices
        .iter()
        .any(|s| s.slice.ast_context.contains("func RunAuth")));

    let probe = run_probes(&repo, &store, false, false)
        .unwrap()
        .expect("probe report");
    assert!(probe.mutants_tested >= 1);

    let reg = AdapterRegistry::default_v3();
    assert_eq!(
        reg.for_path(Path::new("svc/handler.go")).map(|a| a.name()),
        Some("go")
    );
}
