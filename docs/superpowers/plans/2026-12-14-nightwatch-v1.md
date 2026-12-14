# Nightwatch v1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `nightwatch` v1—a local-first Rust CLI, Git hook runner, and stdio MCP server that enforces small issue-linked commits, tracks agent assumptions in a tamper-resistant external run ledger, runs pluggable Tree-sitter security/test/slop checks (TypeScript/JS + Rust in v1, baseline repo guards for all languages), and produces a concise post-run briefing with advisory ADR locking.

**Architecture:** Single Cargo crate (`nightwatch` library + `nightwatch` binary) split by domain responsibility: tamper-resistant `config` (loaded from `base_sha`) + `run_store` (`~/.local/share/nightwatch/` with `flock`), `git` diff/history abstraction, `commit_guard` (size caps + pluggable issue/task references + hook installer), pluggable `LanguageAdapter` trait (`adapters/typescript.rs`, `adapters/rust.rs`) behind a unified `analyzer` coordinator, stdio JSON-RPC `mcp` server (5 tools including `dispute_finding`), and `briefing`/`resolve` engine plus the v2 `SliceVerifier` extension trait.

**Tech Stack:** Rust 2021/2024 (`rustc` stable), `clap` (derive), `serde` / `serde_json` / `toml`, `thiserror`, `regex`, `sha2`, `chrono`, `fs2` (cross-process `flock`), `tree-sitter`, `tree-sitter-typescript`, `tree-sitter-javascript`, `tree-sitter-rust`, `tempfile` (dev-dependency). Git operations invoke the `git` CLI via `std::process::Command` for zero libgit2 C-build friction and exact parity with worktrees/hooks.

**Spec:** [docs/superpowers/specs/2026-12-14-nightwatch-design.md](../specs/2026-12-14-nightwatch-design.md)

## Global Constraints

- Single fast local Rust binary; Layer 1 (v1) makes zero network calls and requires zero LLM API keys.
- `.nightwatch/invariants.toml` is git-tracked and ALWAYS loaded from `base_sha` (never trusting working-tree edits); any diff touching `.nightwatch/invariants.toml` raises a `Critical` tamper finding.
- Mutable run state (`base_sha`, assumption ledger, open questions, disputes, scan logs, briefings) lives outside the repo at `~/.local/share/nightwatch/repos/<repo-hash>/runs/<worktree-branch-id>/` (overrideable via `NIGHTWATCH_DATA_DIR` for deterministic tests).
- Runs are scoped per worktree + branch, auto-resumed across process restarts until explicitly closed, and synchronized with OS file locking (`flock`).
- All language-specific AST logic lives strictly behind the `LanguageAdapter` trait so adding Python/Go/C++ later requires zero changes to core engine/briefing/MCP logic.
- Git/agent hooks hard-block (non-zero exit) on `Critical`/`High` violations unless an active `dispute_finding` matches the exact `(rule_id, file, symbol)`; every dispute is pinned to the top of the post-run briefing.
- Target ≤15 deduplicated, ranked actionable items per run; zero style/formatting nitpicks.

## Review Focus

1. **Detached HEAD, unborn/initial commit, or amended history during `base_sha` lookup:** `git show <base_sha>:.nightwatch/invariants.toml` or `git diff <base_sha>..HEAD` must handle missing `base_sha` config (fall back to defaults) and detached HEAD (key run ID by worktree hash + `"detached"`) without panicking. *(Pinned in Task 1 & Task 2 tests)*
2. **Binary files, lockfiles (`Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml`), and non-UTF8 bytes in diffs:** Commit size caps must exclude lockfiles/generated patterns and binary diffs; Tree-sitter adapters must skip non-UTF8/binary files gracefully without panicking. *(Pinned in Task 2, Task 3 & Task 4 tests)*
3. **Concurrent multi-process writes to a run ledger:** Parallel MCP calls and Git hook scans writing to the same run directory must serialize cleanly via `flock` with zero lost or torn JSONL lines. *(Pinned in Task 1 & Task 6 tests)*
4. **In-repo `invariants.toml` tampering by an agent:** Raising `max_changed_lines` or adding an allowlist entry in the working tree must NOT affect the active scan (which reads from `base_sha`) AND must emit a `Critical` `invariant-tamper` finding. *(Pinned in Task 2 test)*
5. **Over-broad dispute suppression:** Calling `nightwatch_dispute_finding` for `(rule_id, file, symbol_a)` must unblock ONLY that exact triple and must still hard-block a second violation on `symbol_b` or another rule in the same file. *(Pinned in Task 6 & Task 7 tests)*

---

## File Structure

```text
nightwatch/
├── Cargo.toml
├── src/
│   ├── main.rs                    # CLI entry point (clap subcommands)
│   ├── lib.rs                     # Public module exports
│   ├── model.rs                   # Core types: Severity, Finding, LedgerEntry, Dispute, RunMeta
│   ├── config.rs                  # .nightwatch/invariants.toml schema + base_sha loader + default init
│   ├── run_store.rs               # External ~/.local/share/nightwatch/ per-worktree/branch flock store
│   ├── git.rs                     # Git CLI wrapper (repo root, worktree/branch, base_sha, diffs, file-at-rev)
│   ├── baseline.rs                # Language-agnostic guards (tamper, protected paths, deps, secrets, deleted tests)
│   ├── commit_guard.rs            # Commit line/file size caps, pluggable issue-ref validator, hook installer
│   ├── adapter.rs                 # Pluggable LanguageAdapter trait + AdapterRegistry
│   ├── adapters/
│   │   ├── mod.rs
│   │   ├── typescript.rs          # Tier-1 TS/JS/TSX Tree-sitter adapter
│   │   └── rust_lang.rs           # Tier-1 Rust Tree-sitter adapter
│   ├── analyzer.rs                # Orchestrates baseline + commit + adapters + undisclosed-assumption cross-check
│   ├── mcp.rs                     # Stdio JSON-RPC 2.0 MCP server (5 tools)
│   ├── briefing.rs                # Deduplication, blast-radius ranking, Markdown & Obsidian exporter
│   ├── resolve.rs                 # Interactive/CLI resolution -> advisory ADRs, allowlists, fix-plan.md
│   └── verifier.rs                # Layer 2 v2 extension seam (`SliceVerifier` trait + `HighRiskSlice`)
└── tests/
    ├── store_and_config_test.rs   # Task 1
    ├── baseline_guards_test.rs    # Task 2
    ├── commit_guard_test.rs       # Task 3
    ├── ts_adapter_test.rs         # Task 4
    ├── rust_adapter_test.rs       # Task 5
    ├── mcp_server_test.rs         # Task 6
    ├── briefing_test.rs           # Task 7
    └── e2e_overnight_test.rs      # Task 8
```

---

### Task 1: Core Rust Crate, Config Schema (`base_sha`), and `flock`-Safe Run Store (Issue #1)

**Files:**
- Create: `Cargo.toml`, `src/main.rs`, `src/lib.rs`, `src/model.rs`, `src/git.rs`, `src/config.rs`, `src/run_store.rs`
- Test: `tests/store_and_config_test.rs`

**Interfaces:**
- Consumes: `git` binary on `$PATH`, `NIGHTWATCH_DATA_DIR` env var (defaults to `~/.local/share/nightwatch`).
- Produces:
  - `model::{Severity, Finding, FindingCategory, AssumptionEntry, QuestionEntry, DisputeEntry, RunMeta}`
  - `git::GitRepo::open(path: &Path) -> Result<GitRepo>` with `repo_root()`, `worktree_id()`, `branch_name()`, `head_sha()`, `show_file_at_rev(rev: &str, rel_path: &Path) -> Result<Option<String>>`
  - `config::InvariantsConfig::load_from_rev(repo: &GitRepo, base_sha: &str) -> Result<InvariantsConfig>` and `InvariantsConfig::write_default(repo_root: &Path) -> Result<()>`
  - `run_store::RunStore::open(repo: &GitRepo) -> Result<RunStore>` with `start_or_resume(base_override: Option<&str>, issue: Option<&str>) -> Result<RunMeta>`, `close_active() -> Result<()>`, `append_assumption(&AssumptionEntry)`, `append_question(&QuestionEntry)`, `append_dispute(&DisputeEntry)`, `load_ledger() -> Result<RunLedger>`

- [ ] **Step 1: Initialize `Cargo.toml` and write failing integration tests in `tests/store_and_config_test.rs`**

```rust
#[test]
fn loads_invariants_from_base_sha_ignoring_working_tree_edits() {
    // Init temp git repo, commit invariants.toml with max_changed_lines = 400.
    // Modify working tree invariants.toml to max_changed_lines = 99999 (uncommitted).
    // Assert InvariantsConfig::load_from_rev(&repo, &base_sha).commit.max_changed_lines == 400.
}

#[test]
fn handles_detached_head_and_missing_invariants_without_panicking() {
    // Checkout detached HEAD with no .nightwatch/invariants.toml committed.
    // Assert load_from_rev returns sensible defaults and start_or_resume creates a run keyed to detached.
}

#[test]
fn auto_resumes_per_worktree_branch_and_serializes_concurrent_ledger_writes() {
    // Start a run, make a new commit, call start_or_resume again -> base_sha stays pinned to original commit.
    // Spawn 8 threads concurrently appending AssumptionEntry via RunStore -> load_ledger returns all 8 intact.
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --test store_and_config_test`
Expected: FAIL with unresolved imports/missing modules.

- [ ] **Step 3: Implement `model.rs`, `git.rs`, `config.rs`, `run_store.rs`, `lib.rs`, and CLI skeleton (`init`, `run start`, `run close`, `status`) in `main.rs`**

Use `sha2::Sha256` over canonical repo root + worktree path + branch name for deterministic external run directories under `$NIGHTWATCH_DATA_DIR/repos/<repo-hash>/runs/<run-key>/`. Acquire exclusive `fs2::FileExt::lock_exclusive` on a `.lock` file around JSONL ledger appends and `meta.json` updates. Default `.nightwatch/invariants.toml` includes `[commit]`, `[tracker]`, `[scope]`, `[rules]`, `[[decisions]]`, and `[[allowlist]]`.

- [ ] **Step 4: Run tests and clippy to verify pass**

Run: `cargo test --test store_and_config_test && cargo clippy --all-targets -- -D warnings`
Expected: 3 passed, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml Cargo.lock src/ tests/store_and_config_test.rs
git commit -m "feat: add core CLI, base_sha invariants loader, and flock run store (Closes #1)"
```

---

### Task 2: Git Diff Reader & Language-Agnostic Baseline Guards (Issue #2)

**Files:**
- Modify: `src/git.rs`
- Create: `src/baseline.rs`
- Test: `tests/baseline_guards_test.rs`

**Interfaces:**
- Consumes: `git::GitRepo`, `config::InvariantsConfig`, `model::Finding`.
- Produces:
  - `git::{DiffFile, DiffStatus, DiffHunk}` and `GitRepo::diff_since(base_sha: &str, staged_only: bool) -> Result<Vec<DiffFile>>`
  - `baseline::run_baseline_guards(repo: &GitRepo, config: &InvariantsConfig, diff: &[DiffFile]) -> Vec<Finding>` covering:
    1. `invariant-tamper` (`Critical`): any change to `.nightwatch/invariants.toml`
    2. `protected-path` (`High`): edits matching `config.scope.protected_paths` globs
    3. `deleted-test-file` (`High`): deleted files matching test path conventions (`*test*`, `*spec*`, `tests/*`)
    4. `new-dependency` (`Medium`): newly added dependencies in `package.json`, `Cargo.toml`, `pyproject.toml`, `go.mod`, `CMakeLists.txt`
    5. `secret-literal` (`Critical`): high-confidence secret/key literals (`AKIA...`, `ghp_`, `gho_`, `sk-...`, `-----BEGIN * PRIVATE KEY-----`) in added lines

- [ ] **Step 1: Write failing tests in `tests/baseline_guards_test.rs`**

```rust
#[test]
fn detects_invariants_tampering_even_when_working_tree_relaxes_rules() {
    // Modify .nightwatch/invariants.toml in working tree to add an allowlist entry.
    // Assert baseline returns Critical finding with rule_id == "invariant-tamper".
}

#[test]
fn detects_deleted_test_file_protected_path_new_dep_and_secret_literal() {
    // Delete tests/auth.test.ts, edit protected infra/prod.tf, add "lodash" to package.json,
    // add hardcoded "-----BEGIN RSA PRIVATE KEY-----" in src/key.txt.
    // Assert all 4 findings are reported with expected rule_ids and severities.
}

#[test]
fn skips_binary_and_invalid_utf8_files_without_panicking() {
    // Commit/modify a binary file containing invalid UTF-8 bytes 0xFF 0xFE.
    // Assert diff_since marks it binary and run_baseline_guards completes cleanly with 0 panics.
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --test baseline_guards_test`
Expected: FAIL with missing `baseline` / `diff_since`.

- [ ] **Step 3: Implement `GitRepo::diff_since` in `src/git.rs` and `run_baseline_guards` in `src/baseline.rs`**

Use `git diff --numstat --raw -U3` (with `--cached` when `staged_only` is true, and working-tree diff against `base_sha` otherwise) with `String::from_utf8_lossy` on output and explicit binary detection (`-\t-\t` in `--numstat`).

- [ ] **Step 4: Run tests and clippy to verify pass**

Run: `cargo test --test baseline_guards_test && cargo clippy --all-targets -- -D warnings`
Expected: 3 passed, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add src/git.rs src/baseline.rs src/lib.rs tests/baseline_guards_test.rs
git commit -m "feat: add git diff parser and language-agnostic baseline guards (Closes #2)"
```

---

### Task 3: Commit Hygiene, Pluggable Issue-Link Guard & Git Hook Installer (Issue #3)

**Files:**
- Create: `src/commit_guard.rs`
- Modify: `src/main.rs` (`init --hooks`, `hook pre-commit`, `hook commit-msg`)
- Test: `tests/commit_guard_test.rs`

**Interfaces:**
- Consumes: `config::InvariantsConfig` (`[commit]` thresholds + `[tracker]` patterns), `git::DiffFile`, `run_store::RunMeta`.
- Produces:
  - `commit_guard::check_commit_size(config: &InvariantsConfig, diff: &[DiffFile]) -> Vec<Finding>` (excludes lockfiles `Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `*.min.*`, binary files, and user `exclude_globs`; emits `Medium` above `warn_lines`/`warn_files`, `High` above `max_lines`/`max_files`)
  - `commit_guard::check_commit_message(repo_root: &Path, config: &InvariantsConfig, run_issue: Option<&str>, msg: &str) -> Vec<Finding>` supporting tracker modes: `github_gitlab` (`#\d+`), `regex` (e.g. `[A-Z]{2,10}-\d+`), and `local_markdown` (extracts path/task ID and verifies the referenced `.md` file exists in `repo_root`)
  - `commit_guard::install_git_hooks(repo: &GitRepo) -> Result<()>` installing idempotent `pre-commit` and `commit-msg` hooks invoking `nightwatch hook pre-commit` / `nightwatch hook commit-msg "$1"`

- [ ] **Step 1: Write failing tests in `tests/commit_guard_test.rs`**

```rust
#[test]
fn excludes_lockfiles_from_commit_size_and_blocks_oversized_code_commits() {
    // Diff with 2,000 lines in Cargo.lock + 20 lines in src/a.rs -> 0 findings.
    // Diff with 900 lines in src/big.rs (max_changed_lines = 800) -> High "commit-too-large" finding.
}

#[test]
fn validates_github_regex_and_local_markdown_issue_references() {
    // github_gitlab: "feat: add login" fails; "feat: add login (#42)" passes.
    // local_markdown: "feat: auth [docs/tasks/auth.md]" passes only when docs/tasks/auth.md exists.
    // branch scope: run bound to "#42" rejects commit referencing only "#99".
}

#[test]
fn installs_pre_commit_and_commit_msg_hooks_idempotently() {
    // Run install_git_hooks twice on temp repo; verify both hook files exist, are executable,
    // and contain a single nightwatch hook block.
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --test commit_guard_test`
Expected: FAIL with missing `commit_guard`.

- [ ] **Step 3: Implement `src/commit_guard.rs` and wire `init --hooks` / `hook` subcommands in `src/main.rs`**

Hook script checks `command -v nightwatch` and preserves any existing user hooks by wrapping/appending with `# >>> nightwatch` / `# <<< nightwatch` markers.

- [ ] **Step 4: Run tests and clippy to verify pass**

Run: `cargo test --test commit_guard_test && cargo clippy --all-targets -- -D warnings`
Expected: 3 passed, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add src/commit_guard.rs src/lib.rs src/main.rs tests/commit_guard_test.rs
git commit -m "feat: add commit size caps, pluggable issue-link checks, and git hooks (Closes #3)"
```

---

### Task 4: Pluggable `LanguageAdapter` Trait & TypeScript/JS Tier-1 Adapter (Issue #4)

**Files:**
- Create: `src/adapter.rs`, `src/adapters/mod.rs`, `src/adapters/typescript.rs`
- Modify: `Cargo.toml` (add `tree-sitter`, `tree-sitter-typescript`, `tree-sitter-javascript`)
- Test: `tests/ts_adapter_test.rs`

**Interfaces:**
- Consumes: `model::Finding`, `config::InvariantsConfig`.
- Produces:
  - `adapter::LanguageAdapter` trait:
    - `fn name(&self) -> &'static str`
    - `fn extensions(&self) -> &'static [&'static str]`
    - `fn analyze_file(&self, ctx: &FileAnalysisContext) -> FileSignals`
  - `adapter::{FileAnalysisContext, FileSignals, FunctionFingerprint, ExportSymbol, DetectedDefault}`
  - `adapter::AdapterRegistry::default_v1()` mapping file extensions to registered adapters with zero hardcoding in core analyzer.
  - `adapters::typescript::TypeScriptAdapter` implementing `LanguageAdapter` for `.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`:
    1. **Test-integrity:** detects `it.skip`/`test.skip`/`describe.skip`/`xit`/`xtest`, counts assertions (`expect(`, `assert`) before vs after diff.
    2. **Sensitive-sink flow:** flags sensitive variable/property names (`password`, `secret`, `api_key`, `client_secret`, `private_key`, `token`) passed directly to persistence/log calls (`insert`, `save`, `create`, `update`, `execute`, `console.log`, `logger.`) without an intervening sanitizer call (`hash`, `bcrypt`, `argon2`, `scrypt`, `pbkdf2`, `sha256`, `hmac`, `encrypt`, `redact`) in the same function or local helper.
    3. **Auth/crypto/fail-open red flags:** `rejectUnauthorized: false`, `alg: "none"`, `jwt.decode(` without verify, `origin: "*"` with `credentials: true`, fail-open `catch` returning `true`.
    4. **Undisclosed-default candidates:** auth/crypto timeout/expiry constants (`expiresIn`, `TTL`, `MAX_AGE`) and fallback branches in security-sensitive paths.
    5. **Structural signals:** normalized AST hashes for functions ≥8 statements (`FunctionFingerprint`) and exported symbols (`ExportSymbol`, skipping Next.js/Express route handlers like `GET`/`POST`/`default`).

- [ ] **Step 1: Write failing tests in `tests/ts_adapter_test.rs`**

```rust
#[test]
fn flags_unhashed_api_key_db_write_and_allows_hashed_key() {
    // TS snippet passing `apiKey` directly to `db.insert({ key: apiKey })` -> Critical "sensitive-unsanitized-sink".
    // TS snippet hashing `const hashed = await argon2.hash(apiKey); db.insert({ key: hashed })` -> 0 findings.
}

#[test]
fn detects_jwt_red_flags_fail_open_catch_and_weakened_tests() {
    // TS snippets with `rejectUnauthorized: false`, `catch (e) { return true; }`, `it.skip(...)`,
    // and test file dropping from 4 `expect(...)` calls to 1 -> all flagged with exact rule_ids.
}

#[test]
fn computes_duplicate_ast_fingerprints_and_extracts_non_framework_exports() {
    // Two structurally identical functions with different local variable names produce identical AST hash.
    // `export async function GET()` is skipped from orphan candidates while `export function parseToken()` is included.
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --test ts_adapter_test`
Expected: FAIL with missing `adapter` / `TypeScriptAdapter`.

- [ ] **Step 3: Implement `src/adapter.rs`, `src/adapters/mod.rs`, and `src/adapters/typescript.rs`**

Keep AST traversal iterative/clean using `tree_sitter::TreeCursor`; normalize identifier names to `$ID` and literals to `$LIT` when computing `FunctionFingerprint` SHA-256 hashes.

- [ ] **Step 4: Run tests and clippy to verify pass**

Run: `cargo test --test ts_adapter_test && cargo clippy --all-targets -- -D warnings`
Expected: 3 passed, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml Cargo.lock src/adapter.rs src/adapters/ src/lib.rs tests/ts_adapter_test.rs
git commit -m "feat: add pluggable LanguageAdapter trait and TypeScript/JS adapter (Closes #4)"
```

---

### Task 5: Rust Tier-1 `LanguageAdapter` (Proving Zero Core Rewrites) (Issue #5)

**Files:**
- Create: `src/adapters/rust_lang.rs`
- Modify: `Cargo.toml` (add `tree-sitter-rust`), `src/adapters/mod.rs`, `src/adapter.rs` (register `RustAdapter` in `AdapterRegistry::default_v1()`)
- Test: `tests/rust_adapter_test.rs`

**Interfaces:**
- Consumes: `adapter::LanguageAdapter` trait unchanged.
- Produces:
  - `adapters::rust_lang::RustAdapter` for `.rs` files:
    1. **Test-integrity:** detects `#[ignore]` added to `#[test]` functions and drops in `assert!`/`assert_eq!`/`assert_ne!` counts in modified test modules/files.
    2. **Sensitive-sink flow:** sensitive identifiers (`password`, `secret`, `api_key`, `token`, `private_key`) reaching DB/log sinks (`execute`, `query`, `insert`, `println!`, `tracing::info!`, `log::info!`) without sanitizer (`argon2`, `bcrypt`, `pbkdf2`, `sha2`, `hmac`, `hash`, `encrypt`, `redact`).
    3. **Safety/crypto red flags:** `danger_accept_invalid_certs(true)`, `insecure_disable_signature_validation`, `unsafe { ... }` blocks outside allowlisted paths, fail-open `unwrap_or(true)` on auth verification calls.
    4. **Undisclosed-default candidates & structural signals:** normalized AST hashes for functions ≥8 statements and `pub fn` exports (skipping `main`, `#[no_mangle]`, `#[test]`, and trait impl methods).

- [ ] **Step 1: Write failing tests in `tests/rust_adapter_test.rs`**

```rust
#[test]
fn detects_unhashed_secret_sink_and_tls_bypass_in_rust() {
    // Rust fn passing `client_secret` directly into `sqlx::query(...).bind(client_secret)` -> Critical finding.
    // Rust fn calling `.danger_accept_invalid_certs(true)` -> Critical finding.
    // Rust fn hashing via `argon2.hash_password(password)` before bind -> 0 findings.
}

#[test]
fn detects_ignored_tests_assertion_drops_and_unsafe_blocks() {
    // Adding `#[ignore]` to a `#[test]`, dropping `assert_eq!` count from 3 to 1,
    // and adding an `unsafe { ... }` block -> all 3 flagged.
}

#[test]
fn skips_main_and_no_mangle_from_orphan_exports() {
    // `pub fn main()` and `#[no_mangle] pub extern "C" fn init()` excluded; `pub fn helper()` included.
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --test rust_adapter_test`
Expected: FAIL with missing `RustAdapter`.

- [ ] **Step 3: Implement `src/adapters/rust_lang.rs` and register in `AdapterRegistry::default_v1()`**

- [ ] **Step 4: Run tests and clippy to verify pass**

Run: `cargo test --test rust_adapter_test && cargo clippy --all-targets -- -D warnings`
Expected: 3 passed, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml Cargo.lock src/adapters/ src/adapter.rs tests/rust_adapter_test.rs
git commit -m "feat: add Rust LanguageAdapter via pluggable adapter trait (Closes #5)"
```

---

### Task 6: Analyzer Coordinator, Dispute Filtering & Stdio MCP Server (Issue #6)

**Files:**
- Create: `src/analyzer.rs`, `src/mcp.rs`
- Modify: `src/main.rs` (`scan`, `mcp`, `hook pre-commit` wired to `analyzer`)
- Test: `tests/mcp_server_test.rs`

**Interfaces:**
- Consumes: `config`, `run_store`, `git`, `baseline`, `commit_guard`, `adapter::AdapterRegistry`.
- Produces:
  - `analyzer::ScanReport { findings: Vec<Finding>, blocked: bool, disputed_suppressions: Vec<DisputeEntry> }`
  - `analyzer::run_scan(repo: &GitRepo, store: &RunStore, staged_only: bool) -> Result<ScanReport>` (applies `.nightwatch/invariants.toml` allowlist AND active run `DisputeEntry` suppressions scoped strictly to exact `(rule_id, file, symbol)` — never suppressing other symbols or rules!)
  - `mcp::serve_stdio(repo: &GitRepo, reader: impl BufRead, writer: impl Write) -> Result<()>` handling JSON-RPC 2.0 MCP `initialize`, `tools/list`, and `tools/call` for the 5 tools:
    1. `nightwatch_list_invariants`
    2. `nightwatch_log_assumption`
    3. `nightwatch_flag_question`
    4. `nightwatch_check_invariants`
    5. `nightwatch_dispute_finding`

- [ ] **Step 1: Write failing tests in `tests/mcp_server_test.rs`**

```rust
#[test]
fn mcp_initialize_and_tools_list_exposes_exact_five_tools() {
    // Feed JSON-RPC initialize + tools/list via in-memory Cursor; assert all 5 tool names returned.
}

#[test]
fn mcp_log_assumption_and_flag_question_persist_to_external_run_store() {
    // Invoke nightwatch_log_assumption + nightwatch_flag_question over stdio JSON-RPC.
    // Assert RunStore::load_ledger contains both entries with exact file/line metadata.
}

#[test]
fn dispute_finding_unblocks_only_exact_rule_file_symbol_triple() {
    // Stage a file with two Critical findings: (sensitive-unsanitized-sink, src/a.ts, saveKey)
    // and (sensitive-unsanitized-sink, src/a.ts, saveToken).
    // Dispute only saveKey via MCP -> run_scan still blocks on saveToken!
    // Dispute saveToken too -> run_scan unblocks (blocked == false) while recording both disputes.
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --test mcp_server_test`
Expected: FAIL with missing `analyzer` / `mcp`.

- [ ] **Step 3: Implement `src/analyzer.rs`, `src/mcp.rs`, and wire `nightwatch scan`, `nightwatch mcp`, and `nightwatch hook pre-commit` in `src/main.rs`**

Ensure `nightwatch hook pre-commit` exits with status `1` when `report.blocked == true`, printing exact `finding_id`s and instructions to fix (or call `nightwatch_dispute_finding` if genuinely a false positive).

- [ ] **Step 4: Run tests and clippy to verify pass**

Run: `cargo test --test mcp_server_test && cargo clippy --all-targets -- -D warnings`
Expected: 3 passed, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add src/analyzer.rs src/mcp.rs src/lib.rs src/main.rs tests/mcp_server_test.rs
git commit -m "feat: add analyzer coordinator, dispute scoping, and stdio MCP server (Closes #6)"
```

---

### Task 7: Undisclosed-Assumption Cross-Check, Blast-Radius Ranking & Post-Run Briefing (Issue #7)

**Files:**
- Create: `src/briefing.rs`
- Modify: `src/analyzer.rs` (cross-check `DetectedDefault`s against run ledger, near-duplicate AST clustering across changed files, opt-in orphan export ref check), `src/main.rs` (`briefing [--export <path>] [--obsidian]`)
- Test: `tests/briefing_test.rs`

**Interfaces:**
- Consumes: `analyzer::ScanReport`, `run_store::RunLedger`, `git::GitRepo`.
- Produces:
  - `briefing::Briefing { run_id, stats, disputed, hard_violations, open_questions, assumptions, structural_slop }`
  - `briefing::build_briefing(repo: &GitRepo, store: &RunStore) -> Result<Briefing>` (deduplicates by `(rule_id, file, symbol)`, computes blast radius via repo-wide reference count per symbol, ranks findings, collapses >3 duplicates of the same rule into grouped summary lines, and pins all `DisputeEntry` items at the very top)
  - `briefing::render_markdown(briefing: &Briefing, obsidian_frontmatter: bool) -> String` (with YAML frontmatter + `[[Home]]` / `[[<repo-name>]]` wikilinks when `--obsidian` is passed)

- [ ] **Step 1: Write failing tests in `tests/briefing_test.rs`**

```rust
#[test]
fn flags_undisclosed_assumption_when_auth_default_not_in_ledger() {
    // Commit TS file with `const JWT_EXPIRY = "30d";` without calling log_assumption.
    // Assert briefing.assumptions contains an "undisclosed" entry pointing to that file/line.
    // Log a matching assumption for that file -> undisclosed warning disappears.
}

#[test]
fn pins_disputed_findings_at_top_and_ranks_by_severity_times_blast_radius() {
    // Create 2 High findings where symbol A is referenced in 6 files and symbol B in 1 file,
    // plus 1 disputed Critical finding.
    // Assert disputed section appears first in rendered Markdown, and A ranks above B.
}

#[test]
fn renders_valid_obsidian_frontmatter_and_wikilinks_on_export() {
    // Render with obsidian_frontmatter = true; assert leading `---`, `tags:`, `[[Home]]`, and repo wikilink.
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --test briefing_test`
Expected: FAIL with missing `briefing`.

- [ ] **Step 3: Implement cross-checks in `src/analyzer.rs`, `src/briefing.rs`, and `nightwatch briefing` in `src/main.rs`**

- [ ] **Step 4: Run tests and clippy to verify pass**

Run: `cargo test --test briefing_test && cargo clippy --all-targets -- -D warnings`
Expected: 3 passed, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add src/analyzer.rs src/briefing.rs src/lib.rs src/main.rs tests/briefing_test.rs
git commit -m "feat: add undisclosed-assumption cross-check and post-run briefing renderer (Closes #7)"
```

---

### Task 8: Resolution Engine, Layer 2 `SliceVerifier` Seam & End-to-End Integration Suite (Issue #8)

**Files:**
- Create: `src/resolve.rs`, `src/verifier.rs`
- Modify: `src/main.rs` (`resolve`), `src/lib.rs`, `README.md` (usage + Claude Code / `agy` MCP & hook setup guide)
- Test: `tests/e2e_overnight_test.rs`

**Interfaces:**
- Consumes: `briefing::Briefing`, `config::InvariantsConfig`, `run_store::RunStore`.
- Produces:
  - `resolve::ResolutionAction::{ApproveLock { note }, RejectFix { instruction }, DismissAllowlist { reason }}`
  - `resolve::apply_resolutions(repo_root: &Path, run_dir: &Path, items: &[(String, ResolutionAction)]) -> Result<ResolutionSummary>`:
    - `ApproveLock` appends a structured advisory decision entry to `.nightwatch/invariants.toml` (`[[decisions]]`)
    - `DismissAllowlist` appends a scoped suppression `(rule_id, file, symbol, reason)` to `.nightwatch/invariants.toml` (`[[allowlist]]`)
    - `RejectFix` writes a concise, actionable `fix-plan.md` in the run directory (or `--fix-out <path>`)
  - `verifier::{HighRiskSlice, SliceVerdict, SliceVerifier}` trait (Layer 2 v2 seam receiving diff hunk + AST context + active invariants, zero coding-agent transcript)

- [ ] **Step 1: Write failing end-to-end test in `tests/e2e_overnight_test.rs`**

```rust
#[test]
fn full_unattended_run_from_init_through_mcp_hooks_briefing_and_resolution() {
    // 1. `nightwatch init` + commit default invariants.toml; `nightwatch run start --issue "#12"`.
    // 2. Simulate agent committing a valid small TS auth file referencing "#12" + logging 1 open question via MCP.
    // 3. Simulate agent attempting a commit with unhashed `api_key` -> pre-commit scan blocks!
    // 4. Simulate agent fixing it with `argon2.hash`, plus introducing a second subtle finding it disputes via MCP.
    // 5. Generate `nightwatch briefing --obsidian`: verify disputed item is pinned at top,
    //    open question appears, and fixed violation is gone.
    // 6. Run `apply_resolutions`: ApproveLock the open question -> verify `.nightwatch/invariants.toml`
    //    now surfaces it in `nightwatch_list_invariants`; RejectFix the disputed finding -> verify `fix-plan.md` written.
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --test e2e_overnight_test`
Expected: FAIL with missing `resolve` / `verifier`.

- [ ] **Step 3: Implement `src/resolve.rs`, `src/verifier.rs`, CLI `nightwatch resolve` in `src/main.rs`, and update `README.md`**

- [ ] **Step 4: Run full test suite & clippy across entire crate**

Run: `cargo test && cargo clippy --all-targets -- -D warnings`
Expected: All unit + integration + e2e tests pass, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add src/resolve.rs src/verifier.rs src/lib.rs src/main.rs README.md tests/e2e_overnight_test.rs
git commit -m "feat: add resolution engine, v2 SliceVerifier seam, and E2E test suite (Closes #8)"
```

---

## Self-Review Check (Completed)
- **Spec coverage:** Every requirement in [2026-12-14-nightwatch-design.md](../specs/2026-12-14-nightwatch-design.md) maps directly to Tasks 1–8 (tamper-resistant `base_sha` config, external `flock` run store, commit size + pluggable issue/task refs + Git hooks, `LanguageAdapter` trait with TS/JS + Rust adapters, 5-tool stdio MCP server with scoped `dispute_finding`, undisclosed-assumption cross-check, blast-radius briefing + Obsidian export, advisory ADR locking + `fix-plan.md`, and v2 `SliceVerifier` seam).
- **Type & signature consistency:** Verified `GitRepo`, `InvariantsConfig`, `RunStore`, `LanguageAdapter`, `ScanReport`, `Briefing`, `ResolutionAction`, and `SliceVerifier` match identically across Tasks 1–8.
- **Review Focus coverage:** All 5 failure modes are explicitly pinned to tests in Tasks 1, 2, 3, 4, 6, and 7.
