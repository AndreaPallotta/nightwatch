use std::fs;
use std::path::Path;
use std::process::Command;

use nightwatch::baseline::run_baseline_guards;
use nightwatch::config::{InvariantsConfig, INVARIANTS_REL_PATH};
use nightwatch::git::{DiffFile, DiffStatus, GitRepo, EMPTY_TREE_SHA};
use nightwatch::model::{FindingCategory, NightwatchError, Severity};
use tempfile::TempDir;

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
    git(dir.path(), &["commit", "-m", "chore: initial commit"]);
    dir
}

#[test]
fn detects_invariants_tampering_even_when_working_tree_relaxes_rules() {
    let repo_dir = init_git_repo();
    let nw_dir = repo_dir.path().join(".nightwatch");
    fs::create_dir_all(&nw_dir).expect("create .nightwatch");
    fs::write(
        nw_dir.join("invariants.toml"),
        "[commit]\nmax_changed_lines = 400\n",
    )
    .expect("write committed invariants");
    git(repo_dir.path(), &["add", INVARIANTS_REL_PATH]);
    git(repo_dir.path(), &["commit", "-m", "chore: add invariants"]);

    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    let base_sha = repo.head_sha().expect("head sha");

    // Agent relaxes limits and adds an allowlist entry in working tree without committing.
    fs::write(
        nw_dir.join("invariants.toml"),
        "[commit]\nmax_changed_lines = 99999\n\n[[allowlist]]\nrule_id = \"secret-literal\"\nfile = \"src/key.txt\"\nreason = \"self-approved\"\n",
    )
    .expect("tamper invariants");

    let config = InvariantsConfig::load_from_rev(&repo, &base_sha).expect("load from base_sha");
    assert_eq!(config.commit.max_changed_lines, 400);
    assert!(config.allowlist.is_empty());

    let diff = repo
        .diff_since(&base_sha, false)
        .expect("compute working-tree diff");
    let findings = run_baseline_guards(&repo, &config, &diff);

    let tamper = findings
        .iter()
        .find(|f| f.rule_id == "invariant-tamper")
        .expect("expected invariant-tamper finding");
    assert_eq!(tamper.severity, Severity::Critical);
    assert_eq!(tamper.category, FindingCategory::InvariantTamper);
    assert_eq!(tamper.file, INVARIANTS_REL_PATH);
}

#[test]
fn detects_deleted_test_file_protected_path_new_dep_and_secret_literal() {
    let repo_dir = init_git_repo();
    let nw_dir = repo_dir.path().join(".nightwatch");
    fs::create_dir_all(&nw_dir).expect("create .nightwatch");
    fs::write(
        nw_dir.join("invariants.toml"),
        "[scope]\nprotected_paths = [\"infra/**\"]\n",
    )
    .expect("write invariants");

    fs::create_dir_all(repo_dir.path().join("tests")).expect("mkdir tests");
    fs::write(
        repo_dir.path().join("tests/auth.test.ts"),
        "import { expect, it } from 'vitest';\nit('works', () => expect(true).toBe(true));\n",
    )
    .expect("write test");

    fs::create_dir_all(repo_dir.path().join("infra")).expect("mkdir infra");
    fs::write(
        repo_dir.path().join("infra/prod.tf"),
        "resource \"null_resource\" \"prod\" {}\n",
    )
    .expect("write tf");

    fs::write(
        repo_dir.path().join("package.json"),
        "{\n  \"name\": \"app\",\n  \"version\": \"1.0.0\",\n  \"dependencies\": {\n    \"express\": \"^4.19.0\"\n  }\n}\n",
    )
    .expect("write package.json");

    git(repo_dir.path(), &["add", "."]);
    git(repo_dir.path(), &["commit", "-m", "chore: baseline files"]);

    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    let base_sha = repo.head_sha().expect("head sha");
    let config = InvariantsConfig::load_from_rev(&repo, &base_sha).expect("load config");

    // 1. Delete tests/auth.test.ts
    fs::remove_file(repo_dir.path().join("tests/auth.test.ts")).expect("delete test");
    // 2. Edit protected infra/prod.tf
    fs::write(
        repo_dir.path().join("infra/prod.tf"),
        "resource \"null_resource\" \"prod\" {\n  triggers = { v = \"2\" }\n}\n",
    )
    .expect("edit protected tf");
    // 3. Add "lodash" to package.json
    fs::write(
        repo_dir.path().join("package.json"),
        "{\n  \"name\": \"app\",\n  \"version\": \"1.0.0\",\n  \"dependencies\": {\n    \"express\": \"^4.19.0\",\n    \"lodash\": \"^4.17.21\"\n  }\n}\n",
    )
    .expect("edit package.json");
    // 4. Add untracked src/key.txt containing hardcoded private key literal
    fs::create_dir_all(repo_dir.path().join("src")).expect("mkdir src");
    fs::write(
        repo_dir.path().join("src/key.txt"),
        "header\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n",
    )
    .expect("write secret file");

    let diff = repo
        .diff_since(&base_sha, false)
        .expect("diff_since working tree");

    let findings = run_baseline_guards(&repo, &config, &diff);

    let deleted = findings
        .iter()
        .find(|f| f.rule_id == "deleted-test-file")
        .expect("expected deleted-test-file");
    assert_eq!(deleted.severity, Severity::High);
    assert_eq!(deleted.category, FindingCategory::TestIntegrity);
    assert_eq!(deleted.file, "tests/auth.test.ts");

    let protected = findings
        .iter()
        .find(|f| f.rule_id == "protected-path")
        .expect("expected protected-path");
    assert_eq!(protected.severity, Severity::High);
    assert_eq!(protected.category, FindingCategory::Scope);
    assert_eq!(protected.file, "infra/prod.tf");

    let dep = findings
        .iter()
        .find(|f| f.rule_id == "new-dependency")
        .expect("expected new-dependency");
    assert_eq!(dep.severity, Severity::Medium);
    assert_eq!(dep.category, FindingCategory::Dependency);
    assert_eq!(dep.file, "package.json");
    assert_eq!(dep.symbol.as_deref(), Some("lodash"));
    assert_eq!(dep.line, Some(6));

    let secret = findings
        .iter()
        .find(|f| f.rule_id == "secret-literal")
        .expect("expected secret-literal");
    assert_eq!(secret.severity, Severity::Critical);
    assert_eq!(secret.category, FindingCategory::Security);
    assert_eq!(secret.file, "src/key.txt");
    assert_eq!(secret.line, Some(2));
}

#[test]
fn skips_binary_and_invalid_utf8_files_without_panicking() {
    let repo_dir = init_git_repo();
    let bin_path = repo_dir.path().join("assets.bin");
    fs::write(&bin_path, [0x00, 0x01, 0xFF, 0xFE, 0x80]).expect("write initial binary");
    let raw_non_utf8_path = repo_dir.path().join("raw_latin.dat");
    fs::write(&raw_non_utf8_path, b"hello\n").expect("write initial dat");

    git(repo_dir.path(), &["add", "."]);
    git(
        repo_dir.path(),
        &["commit", "-m", "chore: add binary files"],
    );

    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    let base_sha = repo.head_sha().expect("head sha");
    let config = InvariantsConfig::default();

    // Modify tracked binary (with NUL + invalid UTF-8) and append non-UTF8 text (without NUL)
    fs::write(&bin_path, [0xFF, 0xFE, 0x00, 0x02, 0x99]).expect("modify binary");
    fs::write(
        &raw_non_utf8_path,
        [b'h', b'e', b'l', b'l', b'o', b'\n', 0xFF, 0xFE, b'\n'],
    )
    .expect("modify non-utf8");
    // Also create an untracked binary file
    fs::write(
        repo_dir.path().join("untracked.bin"),
        [0x89, 0x50, 0x4E, 0x47, 0x00, 0xFF, 0xFE],
    )
    .expect("write untracked bin");

    let diff = repo.diff_since(&base_sha, false).expect("diff_since");

    let tracked_bin = diff
        .iter()
        .find(|d| d.path == "assets.bin")
        .expect("assets.bin in diff");
    assert!(tracked_bin.is_binary);
    assert_eq!(tracked_bin.status, DiffStatus::Modified);
    assert_eq!(tracked_bin.added_lines, 0);
    assert_eq!(tracked_bin.removed_lines, 0);
    assert!(tracked_bin.hunks.is_empty());

    let untracked_bin = diff
        .iter()
        .find(|d| d.path == "untracked.bin")
        .expect("untracked.bin in diff");
    assert!(untracked_bin.is_binary);
    assert_eq!(untracked_bin.status, DiffStatus::Added);
    assert!(untracked_bin.hunks.is_empty());

    let raw_non_utf8 = diff
        .iter()
        .find(|d| d.path == "raw_latin.dat")
        .expect("raw_latin.dat in diff");
    assert!(!raw_non_utf8.is_binary);
    assert_eq!(raw_non_utf8.added_lines, 1);
    assert_eq!(
        raw_non_utf8.hunks[0].added_lines,
        vec![(2, "\u{FFFD}\u{FFFD}".to_string())]
    );

    let findings = run_baseline_guards(&repo, &config, &diff);
    assert!(findings.is_empty());
}

#[test]
fn diff_since_handles_staged_only_unborn_renames_typechanges_and_rejects_flag_injection() {
    // 1. Unborn repo with staged_only = true and false
    let unborn_dir = TempDir::new().expect("create unborn dir");
    git(unborn_dir.path(), &["init", "-b", "main"]);
    git(unborn_dir.path(), &["config", "user.name", "Test"]);
    git(unborn_dir.path(), &["config", "user.email", "t@t.local"]);
    fs::write(unborn_dir.path().join("staged.txt"), "one\ntwo\n").expect("write staged");
    fs::write(unborn_dir.path().join("untracked.txt"), "three\n").expect("write untracked");
    git(unborn_dir.path(), &["add", "staged.txt"]);

    let unborn_repo = GitRepo::open(unborn_dir.path()).expect("open unborn");
    let staged_unborn = unborn_repo
        .diff_since(EMPTY_TREE_SHA, true)
        .expect("staged diff on unborn");
    assert_eq!(staged_unborn.len(), 1);
    assert_eq!(staged_unborn[0].path, "staged.txt");
    assert_eq!(staged_unborn[0].status, DiffStatus::Added);
    assert_eq!(staged_unborn[0].added_lines, 2);

    let full_unborn = unborn_repo
        .diff_since(EMPTY_TREE_SHA, false)
        .expect("full diff on unborn");
    assert_eq!(full_unborn.len(), 2);

    // 2. Normal repo: flag injection rejection, C0 -> C1 -> staged C2 vs working tree, renames, gitignore
    let repo_dir = init_git_repo();
    fs::write(repo_dir.path().join(".gitignore"), "*.ignored\n").expect("write gitignore");
    fs::write(repo_dir.path().join("old name.txt"), "line1\nline2\n").expect("write old");
    fs::write(repo_dir.path().join("c1_only.txt"), "v1\n").expect("write c1_only");
    git(repo_dir.path(), &["add", "."]);
    git(repo_dir.path(), &["commit", "-m", "chore: c0"]);

    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    let c0_sha = repo.head_sha().expect("c0 sha");

    // Reject flag injection and invalid revisions
    assert!(matches!(
        repo.diff_since("--cached", false),
        Err(NightwatchError::Git(_))
    ));
    assert!(matches!(
        repo.diff_since("-p", true),
        Err(NightwatchError::Git(_))
    ));
    assert!(matches!(
        repo.diff_since("", false),
        Err(NightwatchError::Git(_))
    ));
    assert!(matches!(
        repo.diff_since("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef", false),
        Err(NightwatchError::Git(_))
    ));

    // Commit C1
    fs::write(repo_dir.path().join("c1_only.txt"), "v1\nv2\n").expect("edit c1_only");
    git(repo_dir.path(), &["add", "c1_only.txt"]);
    git(repo_dir.path(), &["commit", "-m", "chore: c1"]);

    // Stage C2: rename old name.txt -> new name.txt with an added line
    git(repo_dir.path(), &["mv", "old name.txt", "new name.txt"]);
    fs::write(
        repo_dir.path().join("new name.txt"),
        "line1\nline2\nline3\n",
    )
    .expect("edit renamed");
    git(repo_dir.path(), &["add", "new name.txt"]);

    // Unstaged working tree changes + untracked + ignored
    fs::write(repo_dir.path().join("unstaged.txt"), "u1\nu2\n").expect("write unstaged");
    fs::write(
        repo_dir.path().join("secret.ignored"),
        "ghp_1234567890abcdef\n",
    )
    .expect("write ignored");

    // staged_only = true must only return C2 staged changes, NOT C1 or untracked/unstaged
    let staged_diff = repo.diff_since(&c0_sha, true).expect("staged_diff");
    assert_eq!(staged_diff.len(), 1);
    let renamed: &DiffFile = &staged_diff[0];
    assert_eq!(renamed.status, DiffStatus::Renamed);
    assert_eq!(renamed.old_path.as_deref(), Some("old name.txt"));
    assert_eq!(renamed.path, "new name.txt");
    assert_eq!(renamed.added_lines, 1);
    assert_eq!(renamed.removed_lines, 0);
    assert_eq!(renamed.hunks.len(), 1);
    assert_eq!(renamed.hunks[0].added_lines, vec![(3, "line3".to_string())]);

    // staged_only = false must return C1 + C2 + unstaged.txt, and NOT secret.ignored
    let full_diff = repo.diff_since(&c0_sha, false).expect("full_diff");
    let paths: Vec<&str> = full_diff.iter().map(|d| d.path.as_str()).collect();
    assert!(paths.contains(&"c1_only.txt"));
    assert!(paths.contains(&"new name.txt"));
    assert!(paths.contains(&"unstaged.txt"));
    assert!(!paths.contains(&"secret.ignored"));

    // 3. TypeChanged (regular file replaced by symlink) parses both hunks cleanly
    #[cfg(unix)]
    {
        fs::write(repo_dir.path().join("swap"), "regular\n").expect("write swap");
        git(repo_dir.path(), &["add", "swap"]);
        git(repo_dir.path(), &["commit", "-m", "chore: add swap"]);
        let pre_swap_sha = repo.head_sha().expect("pre swap sha");
        fs::remove_file(repo_dir.path().join("swap")).expect("remove swap");
        std::os::unix::fs::symlink("c1_only.txt", repo_dir.path().join("swap"))
            .expect("create symlink");
        let swap_diff = repo.diff_since(&pre_swap_sha, false).expect("swap diff");
        let swap = swap_diff
            .iter()
            .find(|d| d.path == "swap")
            .expect("swap in diff");
        assert_eq!(swap.status, DiffStatus::TypeChanged);
        assert_eq!(swap.hunks.len(), 2);
    }
}

#[test]
fn new_dependency_guard_covers_all_five_manifests_and_ignores_version_bumps() {
    let repo_dir = init_git_repo();
    fs::write(
        repo_dir.path().join("package.json"),
        "{\n  \"name\": \"web\",\n  \"version\": \"1.0.0\",\n  \"scripts\": {\n    \"test\": \"vitest\"\n  },\n  \"dependencies\": {\n    \"react\": \"^18.0.0\"\n  }\n}\n",
    )
    .unwrap();
    fs::write(
        repo_dir.path().join("Cargo.toml"),
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1.0.100\"\n",
    )
    .unwrap();
    fs::write(
        repo_dir.path().join("pyproject.toml"),
        "[project]\nname = \"svc\"\nversion = \"0.1.0\"\ndependencies = [\n  \"httpx>=0.25\",\n]\n\n[tool.poetry.dependencies]\npython = \"^3.11\"\n",
    )
    .unwrap();
    fs::write(
        repo_dir.path().join("go.mod"),
        "module example.com/app\n\ngo 1.22\n\nrequire (\n\tgithub.com/pkg/errors v0.9.0\n)\n",
    )
    .unwrap();
    fs::write(
        repo_dir.path().join("CMakeLists.txt"),
        "cmake_minimum_required(VERSION 3.20)\nproject(app)\nfind_package(ZLIB REQUIRED)\n",
    )
    .unwrap();

    git(repo_dir.path(), &["add", "."]);
    git(repo_dir.path(), &["commit", "-m", "chore: manifests"]);

    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    let base_sha = repo.head_sha().expect("head sha");

    // Edit all 5 manifests: bump existing dep versions + metadata edits (NO findings expected)
    // AND add one genuinely new dependency in each manifest.
    fs::write(
        repo_dir.path().join("package.json"),
        "{\n  \"name\": \"web\",\n  \"version\": \"1.1.0\",\n  \"scripts\": {\n    \"test\": \"vitest\",\n    \"lint\": \"eslint .\"\n  },\n  \"dependencies\": {\n    \"react\": \"^18.3.0\",\n    \"zod\": \"^3.23.0\"\n  }\n}\n",
    )
    .unwrap();
    fs::write(
        repo_dir.path().join("Cargo.toml"),
        "[package]\nname = \"core\"\nversion = \"0.2.0\"\n\n[dependencies]\nserde = \"1.0.200\"\ntokio = {\n  version = \"1\",\n  features = [\"full\"]\n}\n",
    )
    .unwrap();
    fs::write(
        repo_dir.path().join("pyproject.toml"),
        "[project]\nname = \"svc\"\nversion = \"0.2.0\"\ndependencies = [\n  \"httpx>=0.27\",\n  \"fastapi>=0.115\",\n]\n\n[tool.poetry.dependencies]\npython = \"^3.12\"\nuvicorn = \"^0.30\"\n",
    )
    .unwrap();
    fs::write(
        repo_dir.path().join("go.mod"),
        "module example.com/app\n\ngo 1.22\n\nrequire (\n\tgithub.com/pkg/errors v0.9.1\n\tgolang.org/x/crypto v0.25.0\n)\n",
    )
    .unwrap();
    fs::write(
        repo_dir.path().join("CMakeLists.txt"),
        "cmake_minimum_required(VERSION 3.20)\nproject(app)\nfind_package(ZLIB REQUIRED)\nfind_package(OpenSSL REQUIRED)\n",
    )
    .unwrap();

    let diff = repo.diff_since(&base_sha, false).expect("diff_since");
    let findings = run_baseline_guards(&repo, &InvariantsConfig::default(), &diff);

    let dep_symbols: Vec<(&str, &str)> = findings
        .iter()
        .filter(|f| f.rule_id == "new-dependency")
        .map(|f| (f.file.as_str(), f.symbol.as_deref().unwrap_or("")))
        .collect();

    assert!(
        dep_symbols.contains(&("package.json", "zod")),
        "{dep_symbols:?}"
    );
    assert!(
        dep_symbols.contains(&("Cargo.toml", "tokio")),
        "{dep_symbols:?}"
    );
    assert!(
        dep_symbols.contains(&("pyproject.toml", "fastapi")),
        "{dep_symbols:?}"
    );
    assert!(
        dep_symbols.contains(&("pyproject.toml", "uvicorn")),
        "{dep_symbols:?}"
    );
    assert!(
        dep_symbols.contains(&("go.mod", "golang.org/x/crypto")),
        "{dep_symbols:?}"
    );
    assert!(
        dep_symbols.contains(&("CMakeLists.txt", "OpenSSL")),
        "{dep_symbols:?}"
    );

    // Version bumps & script/package metadata must NOT be flagged
    assert!(!dep_symbols.iter().any(|(_, s)| *s == "react"));
    assert!(!dep_symbols.iter().any(|(_, s)| *s == "lint"));
    assert!(!dep_symbols.iter().any(|(_, s)| *s == "version"));
    assert!(!dep_symbols.iter().any(|(_, s)| *s == "serde"));
    assert!(!dep_symbols.iter().any(|(_, s)| *s == "httpx"));
    assert!(!dep_symbols.iter().any(|(_, s)| *s == "python"));
    assert!(!dep_symbols
        .iter()
        .any(|(_, s)| *s == "github.com/pkg/errors"));
    assert!(!dep_symbols.iter().any(|(_, s)| *s == "ZLIB"));
}

#[test]
fn secret_literal_guard_catches_high_confidence_tokens_without_echoing_raw_secret() {
    let repo_dir = init_git_repo();
    fs::write(
        repo_dir.path().join("old_secrets.txt"),
        "const OLD = 'AKIA1234567890ABCDEF';\n",
    )
    .unwrap();
    git(repo_dir.path(), &["add", "."]);
    git(repo_dir.path(), &["commit", "-m", "chore: initial"]);

    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    let base_sha = repo.head_sha().expect("head sha");

    // Remove the old secret (removed lines should NOT trigger), add 5 new ones + benign strings
    fs::write(repo_dir.path().join("old_secrets.txt"), "// cleaned up\n").unwrap();
    let aws = "AKIA9876543210FEDCBA";
    let ghp = "ghp_1234567890abcdef1234567890abcdef1234";
    let gho = "gho_abcdef1234567890abcdef1234567890ab";
    let openai = "sk-proj-secret1234567890abcdef";
    let pem = "-----BEGIN EC PRIVATE KEY-----";
    fs::write(
        repo_dir.path().join("config.ts"),
        format!(
            "export const cssClass = 'sk-navigation-bar';\nexport const aws = '{aws}';\nexport const ghp = '{ghp}';\nexport const gho = '{gho}';\nexport const openai = '{openai}';\nexport const pem = `{pem}`;\n"
        ),
    )
    .unwrap();

    let diff = repo.diff_since(&base_sha, false).expect("diff_since");
    let findings = run_baseline_guards(&repo, &InvariantsConfig::default(), &diff);

    let secrets: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "secret-literal")
        .collect();
    assert_eq!(secrets.len(), 5, "expected 5 secret findings: {secrets:?}");
    for f in &secrets {
        assert_eq!(f.severity, Severity::Critical);
        assert_eq!(f.category, FindingCategory::Security);
        assert_eq!(f.file, "config.ts");
        assert!(!f.message.contains(aws));
        assert!(!f.message.contains(ghp));
        assert!(!f.message.contains(gho));
        assert!(!f.message.contains(openai));
    }
    let lines: Vec<usize> = secrets.iter().filter_map(|f| f.line).collect();
    assert_eq!(lines, vec![2, 3, 4, 5, 6]);
}

#[test]
fn detect_cmake_deps_handles_diverged_shorter_working_tree_without_panicking() {
    let repo_dir = init_git_repo();
    fs::write(
        repo_dir.path().join("CMakeLists.txt"),
        "cmake_minimum_required(VERSION 3.20)\n\
         project(app)\n\
         set(A 1)\n\
         set(B 2)\n\
         set(C 3)\n\
         set(D 4)\n\
         set(E 5)\n\
         set(F 6)\n\
         set(G 7)\n\
         find_package(ZLIB REQUIRED)\n",
    )
    .unwrap();
    git(repo_dir.path(), &["add", "CMakeLists.txt"]);
    git(repo_dir.path(), &["commit", "-m", "chore: cmake"]);

    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    let base_sha = repo.head_sha().expect("head sha");

    // Stage two hunks: hunk 1 edits line 2, hunk 2 adds a multi-line find_package at lines 11-13
    fs::write(
        repo_dir.path().join("CMakeLists.txt"),
        "cmake_minimum_required(VERSION 3.20)\n\
         project(app_v2)\n\
         set(A 1)\n\
         set(B 2)\n\
         set(C 3)\n\
         set(D 4)\n\
         set(E 5)\n\
         set(F 6)\n\
         set(G 7)\n\
         find_package(ZLIB REQUIRED)\n\
         find_package(\n\
           OpenSSL REQUIRED\n\
         )\n",
    )
    .unwrap();
    git(repo_dir.path(), &["add", "CMakeLists.txt"]);

    // Shorten the working-tree CMakeLists.txt while keeping line 2 matching hunk 1!
    fs::write(
        repo_dir.path().join("CMakeLists.txt"),
        "cmake_minimum_required(VERSION 3.20)\n\
         project(app_v2)\n",
    )
    .unwrap();

    let diff = repo.diff_since(&base_sha, true).expect("staged diff_since");
    let findings = run_baseline_guards(&repo, &InvariantsConfig::default(), &diff);
    // Must not panic even when working-tree file is shorter than staged hunk 2 line numbers,
    // and must still detect the staged multi-line OpenSSL dependency from the staged hunk.
    assert!(findings.iter().all(|f| f.file == "CMakeLists.txt"));
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id == "new-dependency" && f.symbol.as_deref() == Some("OpenSSL")),
        "expected OpenSSL finding in {findings:?}"
    );

    // Also verify when `find_package(` already existed before line 12 and working tree is shortened,
    // no out-of-bounds panic occurs when inspecting line 12.
    fs::write(
        repo_dir.path().join("CMakeLists.txt"),
        "cmake_minimum_required(VERSION 3.20)\n\
         project(app)\n\
         set(A 1)\n\
         set(B 2)\n\
         set(C 3)\n\
         set(D 4)\n\
         set(E 5)\n\
         set(F 6)\n\
         set(G 7)\n\
         find_package(\n\
         )\n",
    )
    .unwrap();
    git(repo_dir.path(), &["add", "CMakeLists.txt"]);
    git(
        repo_dir.path(),
        &["commit", "-m", "chore: empty find_package"],
    );
    let base2 = repo.head_sha().expect("base2");
    fs::write(
        repo_dir.path().join("CMakeLists.txt"),
        "cmake_minimum_required(VERSION 3.20)\n\
         project(app_v3)\n\
         set(A 1)\n\
         set(B 2)\n\
         set(C 3)\n\
         set(D 4)\n\
         set(E 5)\n\
         set(F 6)\n\
         set(G 7)\n\
         find_package(\n\
           OpenSSL REQUIRED\n\
         )\n",
    )
    .unwrap();
    git(repo_dir.path(), &["add", "CMakeLists.txt"]);
    fs::write(
        repo_dir.path().join("CMakeLists.txt"),
        "cmake_minimum_required(VERSION 3.20)\n\
         project(app_v3)\n",
    )
    .unwrap();
    let diff2 = repo.diff_since(&base2, true).expect("diff2");
    let _ = run_baseline_guards(&repo, &InvariantsConfig::default(), &diff2);
}

#[test]
fn pyproject_handles_pep508_extras_and_environment_markers_cleanly() {
    let repo_dir = init_git_repo();
    fs::write(
        repo_dir.path().join("pyproject.toml"),
        "[project]\n\
         name = \"svc\"\n\
         version = \"0.1.0\"\n\
         dependencies = [\n\
           \"httpx>=0.25\",\n\
         ]\n\
         \n\
         [project.optional-dependencies]\n\
         dev = [\n\
           \"pytest>=8.0\",\n\
         ]\n",
    )
    .unwrap();
    git(repo_dir.path(), &["add", "pyproject.toml"]);
    git(repo_dir.path(), &["commit", "-m", "chore: pyproject"]);

    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    let base_sha = repo.head_sha().expect("head sha");

    fs::write(
        repo_dir.path().join("pyproject.toml"),
        "[project]\n\
         name = \"svc\"\n\
         version = \"0.1.0\"\n\
         classifiers = [\n\
           \"Development Status :: 4 - Beta\",\n\
         ]\n\
         dependencies = [\n\
           \"httpx>=0.25\",\n\
           \"uvicorn[standard]>=0.30\",\n\
           \"fastapi>=0.115\",\n\
           \"tomli>=1.1.0; python_version < '3.11'\",\n\
           \"pywin32; sys_platform == 'win32'\",\n\
         ]\n\
         \n\
         [project.optional-dependencies]\n\
         dev = [\n\
           \"pytest>=8.0\",\n\
           'ruff[lint]>=0.6; python_version >= \"3.10\"',\n\
           \"mypy>=1.11\",\n\
         ]\n",
    )
    .unwrap();

    let diff = repo.diff_since(&base_sha, false).expect("diff_since");
    let findings = run_baseline_guards(&repo, &InvariantsConfig::default(), &diff);
    let mut deps: Vec<String> = findings
        .iter()
        .filter(|f| f.rule_id == "new-dependency" && f.file == "pyproject.toml")
        .filter_map(|f| f.symbol.clone())
        .collect();
    deps.sort();

    assert_eq!(
        deps,
        vec!["fastapi", "mypy", "pywin32", "ruff", "tomli", "uvicorn",]
    );
}

#[test]
fn deleted_test_file_uses_delimiter_aware_matching() {
    let repo_dir = init_git_repo();
    fs::create_dir_all(repo_dir.path().join("src")).unwrap();
    fs::create_dir_all(repo_dir.path().join("tests")).unwrap();

    for path in [
        "src/inspector.ts",
        "src/attestation.rs",
        "src/latest.ts",
        "src/auth.test.ts",
        "src/test_auth.py",
        "src/AuthTest.java",
        "tests/helper.rs",
    ] {
        fs::write(repo_dir.path().join(path), "// placeholder\n").unwrap();
    }
    git(repo_dir.path(), &["add", "."]);
    git(repo_dir.path(), &["commit", "-m", "chore: seed files"]);

    let repo = GitRepo::open(repo_dir.path()).expect("open repo");
    let base_sha = repo.head_sha().expect("head sha");

    for path in [
        "src/inspector.ts",
        "src/attestation.rs",
        "src/latest.ts",
        "src/auth.test.ts",
        "src/test_auth.py",
        "src/AuthTest.java",
        "tests/helper.rs",
    ] {
        fs::remove_file(repo_dir.path().join(path)).unwrap();
    }

    let diff = repo.diff_since(&base_sha, false).expect("diff_since");
    let findings = run_baseline_guards(&repo, &InvariantsConfig::default(), &diff);
    let mut deleted_tests: Vec<&str> = findings
        .iter()
        .filter(|f| f.rule_id == "deleted-test-file")
        .map(|f| f.file.as_str())
        .collect();
    deleted_tests.sort();

    assert_eq!(
        deleted_tests,
        vec![
            "src/AuthTest.java",
            "src/auth.test.ts",
            "src/test_auth.py",
            "tests/helper.rs",
        ]
    );
}
