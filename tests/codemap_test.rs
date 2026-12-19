use std::fs;
use std::path::Path;
use std::process::Command;

use nightwatch::analyzer::run_scan;
use nightwatch::codemap::{build_handoff, generate_repo_map, shrink_path};
use nightwatch::config::INVARIANTS_REL_PATH;
use nightwatch::git::GitRepo;
use nightwatch::model::{AssumptionEntry, QuestionEntry, Severity};
use nightwatch::run_store::RunStore;
use tempfile::TempDir;

const NW_BIN: &str = env!("CARGO_BIN_EXE_nightwatch");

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

#[test]
fn codemap_and_shrink_extract_ast_signatures_and_compress_bodies() {
    let dir = TempDir::new().unwrap();
    git(dir.path(), &["init", "-b", "main"]);
    git(dir.path(), &["config", "user.name", "Nightwatch Test"]);
    git(
        dir.path(),
        &["config", "user.email", "test@nightwatch.local"],
    );
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::create_dir_all(dir.path().join("include")).unwrap();

    fs::write(
        dir.path().join("include/power.hpp"),
        "#pragma once\n\nstruct PowerReading {\n  int watts;\n};\n\nint read_power();\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("src/power.cpp"),
        r#"#include "power.hpp"

int read_power() {
  int raw = 10;
  int scaled = raw * 2;
  int filtered = scaled + 1;
  return filtered;
}
"#,
    )
    .unwrap();
    fs::write(
        dir.path().join("src/lib.rs"),
        r#"pub struct Config {
    pub limit: usize,
}

pub fn compute_limit(base: usize) -> usize {
    let step1 = base + 1;
    let step2 = step1 * 2;
    step2
}
"#,
    )
    .unwrap();
    git(dir.path(), &["add", "."]);
    git(dir.path(), &["commit", "-m", "chore: seed sources (#19)"]);

    let repo = GitRepo::open(dir.path()).unwrap();
    let map_md = generate_repo_map(&repo, None, 50).unwrap();
    assert!(map_md.contains("include/power.hpp"));
    assert!(map_md.contains("src/power.cpp"));
    assert!(map_md.contains("src/lib.rs"));
    assert!(map_md.contains("PowerReading"));
    assert!(map_md.contains("read_power"));
    assert!(map_md.contains("compute_limit"));

    let shrunk = shrink_path(&dir.path().join("src")).unwrap();
    assert!(shrunk.shrunk_lines < shrunk.original_lines);
    assert!(shrunk.output.contains("int read_power()"));
    assert!(shrunk.output.contains("{ ... }"));
    assert!(!shrunk.output.contains("int filtered = scaled + 1;"));
    assert!(shrunk
        .output
        .contains("pub fn compute_limit(base: usize) -> usize"));
    assert!(!shrunk.output.contains("let step2 = step1 * 2;"));

    // CLI subcommands `nightwatch map` and `nightwatch shrink`.
    let cli_map = Command::new(NW_BIN)
        .args(["--repo", dir.path().to_str().unwrap(), "map"])
        .output()
        .unwrap();
    assert!(cli_map.status.success());
    assert!(String::from_utf8_lossy(&cli_map.stdout).contains("compute_limit"));

    let cli_shrink = Command::new(NW_BIN)
        .args([
            "--repo",
            dir.path().to_str().unwrap(),
            "shrink",
            dir.path().join("src/lib.rs").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(cli_shrink.status.success());
    let shrink_out = String::from_utf8_lossy(&cli_shrink.stdout);
    assert!(shrink_out.contains("pub fn compute_limit"));
    assert!(!shrink_out.contains("let step2 = step1 * 2;"));
}

#[test]
fn detects_breaking_api_change_and_generates_compact_handoff() {
    let dir = TempDir::new().unwrap();
    let data_dir = TempDir::new().unwrap();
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
        "[rules]\nenable_orphan_exports = false\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("src/api.ts"),
        "export function stablePublicApi(x: number): number { return x + 1; }\nexport function keptApi(): number { return 2; }\n",
    )
    .unwrap();
    git(dir.path(), &["add", "."]);
    git(
        dir.path(),
        &["commit", "-m", "chore: seed public api (#19)"],
    );

    let repo = GitRepo::open(dir.path()).unwrap();
    let store = RunStore::open_at(&repo, data_dir.path()).unwrap();
    store.start_or_resume(None, Some("#19")).unwrap();
    store
        .append_assumption(&AssumptionEntry::new(
            "api",
            "Keep keptApi synchronous",
            vec!["src/api.ts:2".to_string()],
            "sync return",
            "low",
        ))
        .unwrap();
    store
        .append_question(&QuestionEntry::new(
            "Should stablePublicApi be deprecated instead of removed?",
            "removed",
            vec!["deprecate wrapper".to_string()],
            vec!["src/api.ts:1".to_string()],
            "medium",
        ))
        .unwrap();

    // Remove `stablePublicApi` export without leaving orphans enabled.
    fs::write(
        dir.path().join("src/api.ts"),
        "export function keptApi(): number { return 2; }\n",
    )
    .unwrap();

    let scan = run_scan(&repo, &store, false).unwrap();
    let breaking: Vec<_> = scan
        .findings
        .iter()
        .filter(|f| f.rule_id == "breaking-api-change")
        .collect();
    assert_eq!(
        breaking.len(),
        1,
        "expected 1 breaking-api-change: {breaking:?}"
    );
    assert_eq!(breaking[0].severity, Severity::Medium);
    assert_eq!(breaking[0].symbol.as_deref(), Some("stablePublicApi"));

    let handoff = build_handoff(&repo, &store, Some("Implement #20 next")).unwrap();
    assert!(handoff.contains("# Nightwatch Session Handoff"));
    assert!(handoff.contains("#19"));
    assert!(handoff.contains("breaking-api-change"));
    assert!(handoff.contains("Should stablePublicApi be deprecated"));
    assert!(handoff.contains("Implement #20 next"));

    let out_file = dir.path().join(".git/nightwatch/HANDOFF.md");
    let cli_handoff = Command::new(NW_BIN)
        .args([
            "--repo",
            dir.path().to_str().unwrap(),
            "handoff",
            "--next",
            "Resume task",
            "--out",
            out_file.to_str().unwrap(),
        ])
        .env("NIGHTWATCH_DATA_DIR", data_dir.path())
        .output()
        .unwrap();
    assert!(cli_handoff.status.success());
    assert!(fs::read_to_string(&out_file)
        .unwrap()
        .contains("Resume task"));
}
