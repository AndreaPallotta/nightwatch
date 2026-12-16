# Nightwatch v0.2.0 (Full v2) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver `nightwatch v0.2.0` with multi-adapter dispatch, a Tier-1 C/C++ Tree-sitter adapter, global non-repo MCP ergonomics, Layer 2 isolated `SliceVerifier` (CLI subprocess + `ureq`/`rustls` HTTP providers), and disposable-worktree runtime + lightweight AST mutation probes.

**Architecture:** Extend `AdapterRegistry` with `applies_to` and `all_for_path` so language and future framework adapters compose cleanly, drop in `CppAdapter` (`tree-sitter-c` + `tree-sitter-cpp`), split `src/verifier.rs` into `src/verifier/{mod,user_config,extractor,cli_provider,http_provider}.rs` enforcing strict zero-transcript `HighRiskSlice` isolation, and add `src/probes.rs` running `base_sha`-pinned test commands and bounded AST mutations in an RAII detached `git worktree`.

**Tech Stack:** Rust (2021 edition), `tree-sitter` 0.25, `tree-sitter-c` 0.24, `tree-sitter-cpp` 0.23, `ureq` 3 (`default-features = false`, `features = ["rustls", "json"]`), `clap` 4, `serde`/`serde_json`/`toml`, `fs2`, `tempfile`.

**Spec:** [docs/superpowers/specs/2026-12-15-nightwatch-v2-design.md](../specs/2026-12-15-nightwatch-v2-design.md)

## Global Constraints

- Single self-contained cross-platform binary (Linux `x86_64`, macOS `arm64`/`x86_64`, Windows `x86_64`); synchronous HTTP via `ureq` + `rustls` (no `tokio`, no native OpenSSL dependency).
- Tamper-resistance: `.nightwatch/invariants.toml` (`[layer2]`, `[probes]`, `[scope]`, etc.) ALWAYS loads from `base_sha`; provider credentials and endpoints live strictly in user-local `~/.config/nightwatch/config.toml` (`$NIGHTWATCH_CONFIG_PATH`) + `NIGHTWATCH_L2_*` env vars.
- Strict Layer 2 isolation: `HighRiskSlice` NEVER embeds `AssumptionEntry`, `QuestionEntry`, `DisputeEntry.reason`, or git commit messages.
- Default limits: `layer2.max_slices = 8`, `layer2.max_context_bytes = 12288`, `layer2.timeout_secs = 60`, `probes.setup_timeout_secs = 300`, `probes.timeout_secs = 120`, `probes.max_mutants = 5`.
- Outage/failure fallback: CLI/HTTP timeouts, non-zero provider exits, HTTP errors, and malformed JSON return `SliceVerdict::Inconclusive` (warn-only; never block commits even when `[layer2].run_on_pre_commit = true`).
- Ledger persistence: Append `AuditVerdict` / `ProbeResult` ONLY when an active, unclosed run exists (`meta.is_some() && closed_at.is_none()`). Plain `nightwatch briefing` / `resolve` project persisted entries strictly matching current `slice_hash` / `tree_hash` without re-running models or tests.
- CLI exit codes: `audit` and `probe` exit `0` by default on completed execution, `1` when `--fail-on-findings` is passed with `High`/`Critical` hits (`--strict` on `probe` also fails on `Medium` surviving mutants), and `2` when invoked explicitly without a configured provider / `[probes].test_command`. `briefing --deep` skips unconfigured Layer 2 or probes gracefully and exits `0`.
- Verification gate on every task: `cargo test`, `cargo clippy --all-targets -- -D warnings`, and `cargo fmt --check` all pass cleanly.

## Review Focus

1. Unstarted or already-closed run during `nightwatch audit`, `nightwatch probe`, or `nightwatch briefing --deep` -> computes & outputs cleanly without creating `meta.json` or failing on closed runs (pinned in Task 3, Task 5, Task 7).
2. Stale persisted `AuditVerdict` or `ProbeRunEntry` after code is modified/fixed -> plain `briefing` and `resolve` filter strictly by current `slice_hash` / `tree_hash` so resolved issues disappear (pinned in Task 5, Task 7).
3. Tampered `[probes].test_command` in working tree or unsafe `[probes].link_paths` (`..`, absolute path, tracked path, symlink escape) -> working-tree tamper ignored and unsafe `link_paths` rejected; RAII temp worktree always removed cleanly even on failure (pinned in Task 6).
4. C++ false-positive traps (bare `key`, `strncpy`/`snprintf`, literal `system("echo ok")`, routine default parameters `bool verbose = false`, NUL bytes) -> zero false positives and no panics (pinned in Task 2).
5. Layer 2 provider timeout/outage/malformed JSON (including under `run_on_pre_commit = true`) and transcript isolation -> degrades to `Inconclusive` without blocking commits, and `HighRiskSlice` JSON never leaks `DisputeEntry.reason`, `AssumptionEntry`, `QuestionEntry`, or commit messages (pinned in Task 3, Task 4, Task 5).

## File Map

| File | Responsibility |
| :--- | :--- |
| `Cargo.toml` | Add `tree-sitter-c`, `tree-sitter-cpp`, `ureq` (`rustls`, `json`); bump version to `0.2.0` in Task 7 |
| `src/adapter.rs` | `LanguageAdapter::applies_to`, multi-adapter `AdapterRegistry::all_for_path` + `default_v2()` |
| `src/adapters/mod.rs`, `src/adapters/cpp.rs` | Export and implement Tier-1 `CppAdapter` (`.c`, `.h`, `.cc`, `.cpp`, `.cxx`, `.hpp`, `.hh`, `.hxx`) |
| `src/analyzer.rs` | Dispatch all matching adapters (`default_v2()` + `all_for_path`) per file and merge signals |
| `src/config.rs` | Add `Layer2Config` and `ProbesConfig` to `InvariantsConfig` + commented sections in default TOML |
| `src/model.rs`, `src/run_store.rs` | Add `AuditVerdictEntry`, `ProbeRunEntry`, `RunLedger` fields, and `append_*_if_active` under `flock` |
| `src/verifier/{mod,user_config,extractor,cli_provider,http_provider}.rs` | Layer 2 user config, zero-transcript `SliceExtractor`, CLI & `ureq` HTTP providers, `run_layer2_audit` |
| `src/probes.rs`, `src/lib.rs` | Disposable RAII worktree runner, `[probes].link_paths`/Rust cache, baseline + AST mutant probes |
| `src/mcp.rs` | Lazy `serve_stdio_lazy`, optional `"repo"` arg on all 5 tools, 22-rule `hard_rules`, `ledger.audit_verdicts` dispute lookup |
| `src/briefing.rs`, `src/resolve.rs` | Project cached `AuditVerdict`/`ProbeResult`, `--deep` support, allowlist/reject rules for `layer2-audit` & probes |
| `src/main.rs`, `README.md` | Lazy MCP startup, `audit` / `probe` / `briefing --deep` CLI flags and exit codes, v0.2.0 docs |
| `tests/*.rs` | Targeted unit, integration, and `e2e_v2_test.rs` suites verifying Milestones M5–M7 |

---

### Task 1: Multi-Adapter Registry & Global Non-Repo MCP Ergonomics (M5)

**Files:**
- Modify: `src/adapter.rs`
- Modify: `src/analyzer.rs`
- Modify: `src/mcp.rs`
- Modify: `src/main.rs`
- Test: `tests/ts_adapter_test.rs`, `tests/mcp_server_test.rs`

**Interfaces:**
- Consumes: `GitRepo::open`, `RunStore::open`, `LanguageAdapter` trait.
- Produces:
  - `LanguageAdapter::applies_to(&self, _path: &Path, _source: &str) -> bool`
  - `AdapterRegistry::all_for_path(&self, path: &Path, source: &str) -> Vec<&dyn LanguageAdapter>`
  - `AdapterRegistry::default_v2() -> Self` (initially registering v1 adapters until Task 2 adds `CppAdapter`)
  - `mcp::serve_stdio_lazy(default_repo_path: std::path::PathBuf, reader: impl BufRead, writer: impl Write) -> Result<()>` (keeping `serve_stdio(&GitRepo, ...)` intact)
  - Optional `"repo": { "type": "string", ... }` property in all 5 MCP tool `inputSchema.properties`.

- [ ] **Step 1: Write failing tests for multi-adapter dispatch and lazy non-repo MCP calls**
  - In `tests/ts_adapter_test.rs`, add `multi_adapter_registry_runs_all_matching_adapters_and_respects_applies_to`: register two custom adapters on `.tsx` (one always true, one gated via `applies_to` checking for `"useState"`), verify `all_for_path("App.tsx", "const x = 1")` returns 1 adapter while `all_for_path("App.tsx", "useState(0)")` returns both, and verify `for_path` keeps returning the first registered adapter.
  - In `tests/mcp_server_test.rs`, add `mcp_lazy_startup_handles_non_repo_cwd_and_explicit_repo_param`: run `serve_stdio_lazy` rooted at a `TempDir` that is **not** a Git repository:
    - assert `initialize`, `notifications/initialized`, `ping`, and `tools/list` succeed and every tool's `inputSchema.properties` includes `"repo"`,
    - assert `nightwatch_list_invariants` without `"repo"` returns `isError: true` with an actionable message mentioning no Git repository found and does not terminate the server loop,
    - assert a subsequent `nightwatch_list_invariants` with `"repo": repo_dir` on the same stream succeeds cleanly with `base_sha`.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test --test ts_adapter_test multi_adapter_registry` and `cargo test --test mcp_server_test mcp_lazy_startup`
  - Expected: FAIL to compile (`applies_to`, `all_for_path`, `serve_stdio_lazy` undefined).

- [ ] **Step 3: Implement multi-adapter registry & lazy non-repo MCP dispatch**
  - Update `src/adapter.rs`: change `by_ext: HashMap<String, Vec<usize>>`, add `applies_to`, `all_for_path`, `default_v2()`, and keep `for_path` + `default_v1()`.
  - Update `src/analyzer.rs`: replace single-adapter `registry.for_path(...)` with `AdapterRegistry::default_v2()` and `registry.all_for_path(Path::new(&file.path), &new_source)`, accumulating signals from every matching adapter.
  - Update `src/mcp.rs` & `src/main.rs`: defer `GitRepo::open` in `Commands::Mcp` by calling `serve_stdio_lazy(target_path, stdin.lock(), stdout.lock())`; add optional `"repo"` argument resolution on all 5 tools cleanly returning `tool_error` if `GitRepo::open` fails.

- [ ] **Step 4: Run tests, clippy, and fmt**
  - Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
  - Expected: PASS (all existing + 2 new tests).

- [ ] **Step 5: Commit**
  - `git add src/adapter.rs src/analyzer.rs src/mcp.rs src/main.rs tests/ts_adapter_test.rs tests/mcp_server_test.rs`
  - `git commit -m "feat: add multi-adapter registry dispatch and non-repo MCP ergonomics (Closes #9)"`

---

### Task 2: Tier-1 C/C++ `LanguageAdapter` & 22-Rule MCP Parity (M5)

**Files:**
- Modify: `Cargo.toml`
- Modify: `src/adapters/mod.rs`
- Modify: `src/adapter.rs`
- Modify: `src/mcp.rs`
- Create: `src/adapters/cpp.rs`
- Create: `tests/cpp_adapter_test.rs`
- Modify: `tests/mcp_server_test.rs`

**Interfaces:**
- Consumes: `adapter::{LanguageAdapter, FileAnalysisContext, FileSignals, FunctionFingerprint, ExportSymbol, DetectedDefault}`.
- Produces:
  - `pub struct CppAdapter;` in `src/adapters/cpp.rs` implementing `LanguageAdapter` (`name() -> "cpp"`, `extensions() -> &[".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx"]`)
  - Registered in `AdapterRegistry::default_v2()` (`src/adapter.rs`)
  - `mcp.rs` `hard_rules` updated to 22 entries (adding `cpp-unsafe-buffer-api`, `cpp-command-injection`, `cpp-tls-verify-disabled`).

- [ ] **Step 1: Add Tree-sitter C/C++ dependencies and write failing C/C++ & MCP parity tests**
  - Add `tree-sitter-c = "0.24"` and `tree-sitter-cpp = "0.23"` to `[dependencies]` in `Cargo.toml`.
  - Create `tests/cpp_adapter_test.rs` with targeted tests:
    - `detects_cpp_unsafe_buffer_command_injection_and_tls_bypass`: flags `strcpy`, `sprintf`, unbounded `scanf("%s", buf)`, non-literal `system(cmd)` / `popen(cmd, "r")`, `SSL_CTX_set_verify(..., SSL_VERIFY_NONE, ...)`, `curl_easy_setopt(..., CURLOPT_SSL_VERIFYPEER, 0L)`; allows `strncpy`, `snprintf`, bounded `sscanf("%63s", buf)`, and constant `system("echo ok")`.
    - `detects_unsanitized_sensitive_sinks_and_allows_bare_key_or_evp_sanitizer`: flags raw `api_key`/`password`/`secret` flowing to `std::cout`, `printf`, `spdlog::info`, `sqlite3_exec`, and branch-joined `if/else` partial sanitizers; allows `SHA256`, `EVP_DigestUpdate`->`EVP_DigestFinal_ex`, and **deliberately allows bare `key`** (`std::string key = "power_now"; std::cout << key;`).
    - `detects_fail_open_auth_skipped_gtest_catch2_and_assertion_drops`: flags `catch (...) { return true; }` / error branch returning `true`, `TEST(PowerSuite, DISABLED_ReadSysfs)`, `GTEST_SKIP()`, Catch2 `SKIP("wip")` & `[.]`, and `EXPECT_*`/`ASSERT_*`/`REQUIRE`/`assert` net drops; ignores non-test NUL-byte files without panicking.
    - `extracts_cpp_defaults_fingerprints_and_orphan_exports`: emits `DetectedDefault` for `"/sys/class/power_supply"` and `int poll_interval_ms = 500;` / config default args while ignoring `void log(bool verbose = false)`; computes normalized AST `FunctionFingerprint` (`>= 8` statements) and non-`static` `ExportSymbol` (skipping `main`, constructors, anonymous namespaces, `extern "C"`).
  - Update `tests/mcp_server_test.rs` to assert all **22** blocking `hard_rules` IDs (the 19 from v0.1.0 + `cpp-unsafe-buffer-api`, `cpp-command-injection`, `cpp-tls-verify-disabled`).

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test --test cpp_adapter_test`
  - Expected: FAIL (`CppAdapter` not defined).

- [ ] **Step 3: Implement `CppAdapter` (`src/adapters/cpp.rs`) and wire registry + MCP parity**
  - Export `pub mod cpp;` in `src/adapters/mod.rs`; register `CppAdapter` in `AdapterRegistry::default_v2()`.
  - Implement iterative `TreeCursor` C/C++ traversal in `src/adapters/cpp.rs` mirroring `typescript.rs`/`rust_lang.rs` patterns (NUL guard, `added_lines` scoping, `split_identifier_tokens` + compound sensitive names excluding bare `key`, branch joins, EVP multi-step builder tracking, delimiter-aware C/C++ test file detection, AST normalization & export extraction).
  - Add the 3 C/C++ rules to `hard_rules` in `src/mcp.rs`.

- [ ] **Step 4: Run tests, clippy, and fmt**
  - Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git add Cargo.toml Cargo.lock src/adapters/mod.rs src/adapters/cpp.rs src/adapter.rs src/mcp.rs tests/cpp_adapter_test.rs tests/mcp_server_test.rs`
  - `git commit -m "feat: add Tier-1 C/C++ LanguageAdapter and 22-rule MCP parity (Closes #10)"`

---

### Task 3: Layer 2 & Probe Config Schemas, RunLedger Extensions & `SliceExtractor` (M6)

**Files:**
- Modify: `src/config.rs`
- Modify: `src/model.rs`
- Modify: `src/run_store.rs`
- Remove: `src/verifier.rs` (replaced by `src/verifier/mod.rs`)
- Create: `src/verifier/mod.rs`
- Create: `src/verifier/user_config.rs`
- Create: `src/verifier/extractor.rs`
- Create: `tests/verifier_extractor_test.rs`

**Interfaces:**
- Consumes: `GitRepo`, `DiffFile`, `Finding`, `DisputeEntry`, `InvariantsConfig`, `AdapterRegistry`.
- Produces:
  - `config::{Layer2Config, ProbesConfig}` added as `#[serde(default)]` fields `layer2` and `probes` on `InvariantsConfig` (+ commented sections in `InvariantsConfig::default_toml_template()`)
  - `model::{AuditVerdictEntry, ProbeRunEntry}`
  - `RunLedger` fields `audit_verdicts: Vec<AuditVerdictEntry>`, `probe_results: Vec<ProbeRunEntry>` (deserialized via `#[serde(tag = "kind")]` variants `AuditVerdict` / `ProbeResult`)
  - `RunStore::append_audit_verdict_if_active(&self, entry: &AuditVerdictEntry) -> Result<bool>` and `RunStore::append_probe_result_if_active(&self, entry: &ProbeRunEntry) -> Result<bool>` (returning `Ok(false)` cleanly when unstarted or closed, `Ok(true)` when appended under `flock`)
  - `verifier::user_config::{UserConfig, UserLayer2Config, CliProviderConfig, HttpProviderConfig, ResolvedLayer2Provider, resolve_layer2_provider(cli_override: Option<&str>) -> Result<Option<ResolvedLayer2Provider>>}`
  - `verifier::extractor::{ExtractedSlice, extract_high_risk_slices(repo: &GitRepo, base_sha: &str, diff_files: &[DiffFile], findings: &[Finding], disputes: &[DisputeEntry], config: &InvariantsConfig) -> Result<Vec<ExtractedSlice>>}` (where `ExtractedSlice` holds `slice: HighRiskSlice` and `slice_hash: String`).

- [ ] **Step 1: Write failing tests for config split, conditional ledger persistence, and isolated `SliceExtractor`**
  - Create `tests/verifier_extractor_test.rs`:
    - `parses_layer2_and_probes_config_from_base_sha_and_resolves_user_config_precedence`: verifies `[layer2]`/`[probes]` load from `base_sha` (ignoring working-tree edits), and `resolve_layer2_provider` applies CLI flag > `NIGHTWATCH_L2_*` env vars > `$NIGHTWATCH_CONFIG_PATH` TOML file.
    - `append_if_active_skips_unstarted_and_closed_runs_cleanly`: asserts `append_audit_verdict_if_active` and `append_probe_result_if_active` return `Ok(false)` without creating `meta.json` on unstarted runs and `Ok(false)` without erroring on closed runs, while returning `Ok(true)` and persisting on active runs.
    - `slice_extractor_ranks_priority_truncates_context_and_never_leaks_agent_transcript`: builds a repo with disputed findings, Layer 1 `Critical`/`High` hits, `risk_paths`, committed `DisputeEntry.reason` / `AssumptionEntry` / `QuestionEntry` containing sentinel strings (`"SENTINEL_EXCUSE"`, `"SENTINEL_ASSUMPTION"`), and a distinct commit message (`"SENTINEL_COMMIT_MSG"`); verifies ranking, `max_slices` cap, `max_context_bytes` truncation, enclosing AST extraction for Rust/TS/C++, deterministic `slice_hash`, and `assert!(!slice_json.contains("SENTINEL_"))`.

- [ ] **Step 2: Run test to verify failure**
  - Run: `cargo test --test verifier_extractor_test`
  - Expected: FAIL to compile (`Layer2Config`, `ProbesConfig`, `extract_high_risk_slices` undefined).

- [ ] **Step 3: Implement config schemas, ledger conditional append, user config, and `SliceExtractor`**
  - Add `Layer2Config` and `ProbesConfig` in `src/config.rs` with spec defaults (`max_slices = 8`, `max_context_bytes = 12288`, `timeout_secs = 60`, `setup_timeout_secs = 300`, `probes.timeout_secs = 120`, `max_mutants = 5`).
  - Add `AuditVerdictEntry` and `ProbeRunEntry` in `src/model.rs` (moving `SliceVerdict`/`HighRiskSlice` serde visibility cleanly cleanly via `verifier::mod`).
  - Extend `RunLedger` / `RunStore` in `src/run_store.rs` with `append_audit_verdict_if_active` and `append_probe_result_if_active`.
  - Split `src/verifier.rs` into `src/verifier/mod.rs` (retaining existing v1 test), `user_config.rs`, and `extractor.rs`.

- [ ] **Step 4: Run tests, clippy, and fmt**
  - Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git add src/config.rs src/model.rs src/run_store.rs src/verifier/ src/verifier.rs tests/verifier_extractor_test.rs` (or `git add -A` scoped to these paths)
  - `git commit -m "feat: add Layer 2/probe configs, conditional ledger records, and SliceExtractor (Closes #11)"`

---

### Task 4: Layer 2 CLI Subprocess & Native HTTP (`ureq` + `rustls`) Providers (M6)

**Files:**
- Modify: `Cargo.toml`
- Modify: `src/verifier/mod.rs`
- Create: `src/verifier/cli_provider.rs`
- Create: `src/verifier/http_provider.rs`
- Create: `tests/verifier_providers_test.rs`

**Interfaces:**
- Consumes: `verifier::{HighRiskSlice, SliceVerdict, SliceVerifier}`, `verifier::user_config::ResolvedLayer2Provider`.
- Produces:
  - `verifier::parse_verdict_json(raw: &str) -> SliceVerdict` (unwraps fenced `json` blocks, maps invalid JSON -> `Inconclusive`)
  - `verifier::cli_provider::CliSliceVerifier` (`timeout_secs`, child kill on timeout)
  - `verifier::http_provider::HttpSliceVerifier` (`ureq` + `rustls`, OpenAI `/chat/completions`, Anthropic `/v1/messages`, Gemini `/v1beta/models/<model>:generateContent`)
  - `verifier::build_provider(resolved: &ResolvedLayer2Provider, timeout_secs: u64) -> Result<Box<dyn SliceVerifier>>`.

- [ ] **Step 1: Add `ureq` to `Cargo.toml` and write failing CLI + HTTP provider tests**
  - Add `ureq = { version = "3", default-features = false, features = ["rustls", "json"] }` in `Cargo.toml`.
  - Create `tests/verifier_providers_test.rs`:
    - `cli_provider_parses_verdicts_and_turns_errors_or_timeouts_into_inconclusive`: invokes a cross-platform test helper command (or compiled/scripted binary via `std::env::current_exe()` / small test child mode) returning raw JSON `Flagged`, Markdown-fenced `ConfirmedSafe`, non-zero exit -> `Inconclusive`, malformed output -> `Inconclusive`, and sleeping past short `timeout_secs` -> killed cleanly + `Inconclusive`.
    - `http_provider_handles_openai_anthropic_gemini_and_error_fallbacks`: spins up an ephemeral local `std::net::TcpListener` server asserting exact paths and auth headers (`Authorization: Bearer`, `x-api-key` + `anthropic-version`, `x-goog-api-key`), returning `Flagged`/`ConfirmedSafe` responses and HTTP `500` / malformed JSON -> `SliceVerdict::Inconclusive`.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test --test verifier_providers_test`
  - Expected: FAIL to compile (`CliSliceVerifier`, `HttpSliceVerifier`, `parse_verdict_json` undefined).

- [ ] **Step 3: Implement `parse_verdict_json`, `CliSliceVerifier`, `HttpSliceVerifier`, and `build_provider`**
  - Implement strict adversarial prompt builder (passing `HighRiskSlice` JSON only) and `parse_verdict_json`.
  - Implement `CliSliceVerifier` using `Command::new`, piped stdin/stdout/stderr, background reader threads + deadline wait killing the child on timeout.
  - Implement `HttpSliceVerifier` using `ureq::Agent` configured with `timeout_secs` for OpenAI, Anthropic, and Gemini wire payloads, converting network/HTTP/parse errors into `SliceVerdict::Inconclusive`.

- [ ] **Step 4: Run tests, clippy, and fmt**
  - Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git add Cargo.toml Cargo.lock src/verifier/mod.rs src/verifier/cli_provider.rs src/verifier/http_provider.rs tests/verifier_providers_test.rs`
  - `git commit -m "feat: add Layer 2 CLI subprocess and ureq HTTP SliceVerifier providers (Closes #12)"`

---

### Task 5: `nightwatch audit` CLI, Opt-In Pre-Commit Gate, Briefing/Resolve Projection & Dispute Lookup (M6)

**Files:**
- Modify: `src/verifier/mod.rs`
- Modify: `src/briefing.rs`
- Modify: `src/resolve.rs`
- Modify: `src/mcp.rs`
- Modify: `src/main.rs`
- Create: `tests/layer2_audit_test.rs`

**Interfaces:**
- Consumes: `verifier::{build_provider, extract_high_risk_slices}`, `RunStore::append_audit_verdict_if_active`.
- Produces:
  - `verifier::{AuditReport, run_layer2_audit(repo: &GitRepo, store: &RunStore, staged: bool, provider_override: Option<&str>, max_slices_override: Option<usize>) -> Result<AuditReport>}`
  - `Briefing.layer2_verdicts: Vec<AuditVerdictEntry>` (`#[serde(default)]`)
  - `Commands::Audit { staged: bool, provider: Option<String>, max_slices: Option<usize>, fail_on_findings: bool, json: bool }`
  - `Commands::Briefing { ..., deep: bool }`
  - `hook pre-commit` opt-in `[layer2].enabled && [layer2].run_on_pre_commit` execution (blocking on `Flagged` `High`/`Critical` as `rule_id = "layer2-audit"` unless exact-triple disputed; `Inconclusive` warns only)
  - `mcp::resolve_finding_target` consulting `ledger.audit_verdicts` in addition to Layer 1 scan findings.

- [ ] **Step 1: Write failing tests for audit caching, exit codes, pre-commit dispute unblock, and briefing/resolve projection**
  - Create `tests/layer2_audit_test.rs`:
    - `audit_caches_by_provider_and_slice_hash_and_skips_unstarted_closed_persistence`: verifies second `nightwatch audit` on unchanged diff reuses cached verdict without calling provider again, and unstarted/closed runs compute without writing `meta.json` or erroring.
    - `audit_exit_codes_match_default_fail_on_findings_and_unconfigured`: verifies CLI exit `0` default with `Flagged`, `1` with `--fail-on-findings` when `Flagged` `High`/`Critical`, and `2` when invoked with unconfigured/`none` provider.
    - `opt_in_pre_commit_blocks_flagged_high_allows_inconclusive_and_unblocks_via_mcp_dispute`: configures `[layer2] enabled = true, run_on_pre_commit = true`: asserts `Inconclusive` provider timeout does NOT block commit; asserts `Flagged(High)` blocks commit with `layer2-audit`, `nightwatch_dispute_finding(finding_id)` succeeds via `ledger.audit_verdicts` without re-calling provider, and re-running `pre-commit` unblocks.
    - `plain_briefing_and_resolve_project_matching_slice_hashes_and_vanish_after_fix`: verifies `briefing` (without `--deep`) surfaces active `Flagged` `layer2-audit` items, `resolve --dismiss` writes `(layer2-audit, file, symbol)` to `[[allowlist]]`, and editing/fixing the slice removes the stale verdict from plain `briefing` & `resolve`.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test --test layer2_audit_test`
  - Expected: FAIL (`run_layer2_audit`, `Commands::Audit` undefined).

- [ ] **Step 3: Implement `run_layer2_audit`, CLI commands, opt-in hook gate, projection, and dispute lookup**
  - Implement `run_layer2_audit` in `src/verifier/mod.rs` with `(provider, slice_hash)` cache lookup against active `RunLedger` and `append_audit_verdict_if_active`.
  - Wire `Briefing.layer2_verdicts` projection (strictly matching current extracted `slice_hash` set) and `render_markdown` section (`### Layer 2 Adversarial Verdicts`) + `resolve.rs` support for `layer2-audit`.
  - Update `mcp::resolve_finding_target` in `src/mcp.rs` to inspect `ledger.audit_verdicts` when converting a `Flagged` `layer2-audit` `finding_id` into a `ResolvedDisputeTarget`.
  - Add `Commands::Audit` and `--deep` on `Commands::Briefing` + opt-in `pre-commit` check in `src/main.rs`.

- [ ] **Step 4: Run tests, clippy, and fmt**
  - Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git add src/verifier/mod.rs src/briefing.rs src/resolve.rs src/mcp.rs src/main.rs tests/layer2_audit_test.rs`
  - `git commit -m "feat: integrate nightwatch audit CLI, opt-in pre-commit, briefing projection, and MCP disputes (Closes #13)"`

---

### Task 6: Disposable-Worktree Runtime & AST Mutation Probes (M7)

**Files:**
- Modify: `src/lib.rs`
- Create: `src/probes.rs`
- Create: `tests/probes_test.rs`

**Interfaces:**
- Consumes: `config::{InvariantsConfig, ProbesConfig}`, `git::GitRepo`, `model::{Finding, ProbeRunEntry}`, `RunStore::append_probe_result_if_active`.
- Produces:
  - `pub mod probes;` in `src/lib.rs`
  - `probes::ProbeReport` (`tree_hash: String`, `passed: bool`, `duration_ms: u64`, `mutants_tested: usize`, `mutants_killed: usize`, `findings: Vec<Finding>`, `cached: bool`)
  - `probes::compute_tree_hash(repo: &GitRepo, staged: bool) -> Result<String>`
  - `probes::run_probes(repo: &GitRepo, store: &RunStore, staged: bool, no_mutation: bool) -> Result<Option<ProbeReport>>` (returns `Ok(None)` when `[probes].test_command` is unset).

- [ ] **Step 1: Write failing tests for disposable worktree, tamper immunity, caches, and AST mutation probes**
  - Create `tests/probes_test.rs`:
    - `probes_load_commands_from_base_sha_clean_up_raii_worktree_and_set_rust_target_cache`: creates repo with committed failing test command, tampers working-tree `.nightwatch/invariants.toml` to `test_command = "true"`, verifies probe still runs `base_sha`'s command -> emits `probe-test-failure` (`High`, `file = "(probe)"`), removes temp worktree cleanly (`git worktree list` has only main repo), leaves CWD untouched, and points Rust `CARGO_TARGET_DIR` outside repo under `$NIGHTWATCH_DATA_DIR/probe-cache/`.
    - `probes_validate_link_paths_and_preserve_staged_vs_working_hydration`: accepts gitignored directory in `link_paths`, rejects `..`/absolute/tracked paths/symlink escapes, and verifies `--staged` hydrates only index changes.
    - `probes_detect_surviving_ast_mutants_on_untested_branches_and_kill_tested_ones`: sets `setup_command`, `test_command`, `enable_mutation = true`, `max_mutants = 5`: asserts a killed `==` -> `!=` mutation does not emit `probe-surviving-mutant`, while an untested newly added `if` condition / boolean literal triggers `probe-surviving-mutant` (`Medium`) and caps mutants at `max_mutants`.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test --test probes_test`
  - Expected: FAIL (`probes` module not defined).

- [ ] **Step 3: Implement `src/probes.rs` and export in `src/lib.rs`**
  - Implement RAII `TempWorktree` (`git worktree add --detach <tmp> HEAD` + `Drop` running `git worktree remove --force` + `git worktree prune`), `--staged` index vs working-tree hydration, `link_paths` validation + symlinking/junctioning, cross-platform `setup_command`/`test_command` execution with deadline kill watchdog, and Tree-sitter added-line mutant generator (`==`<->`!=`, `===`<->`!==`, `<`<->`>=`, `>`<->`<=`, `true`<->`false`) across `.rs`, `.ts`/`.tsx`/`.js`/`.jsx`, `.c`/`.cpp`/`.cc`/`.cxx`/`.h`/`.hpp` non-test files.
  - Cache unchanged `tree_hash` runs in active `RunLedger` via `append_probe_result_if_active` (skipping persistence cleanly on unstarted/closed runs).

- [ ] **Step 4: Run tests, clippy, and fmt**
  - Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git add src/lib.rs src/probes.rs tests/probes_test.rs`
  - `git commit -m "feat: add disposable-worktree runtime and AST mutation probes (Closes #14)"`

---

### Task 7: `nightwatch probe` CLI, `briefing --deep` Integration, Probe Resolution & `v0.2.0` Release Prep (M7)

**Files:**
- Modify: `src/briefing.rs`
- Modify: `src/resolve.rs`
- Modify: `src/main.rs`
- Modify: `Cargo.toml`
- Modify: `README.md`
- Create: `tests/e2e_v2_test.rs`

**Interfaces:**
- Consumes: `probes::{run_probes, compute_tree_hash, ProbeReport}`, `verifier::run_layer2_audit`.
- Produces:
  - `Commands::Probe { staged: bool, no_mutation: bool, fail_on_findings: bool, strict: bool, json: bool }`
  - `Briefing.probe_summary: Option<ProbeRunEntry>` (`#[serde(default)]`) rendered in `render_markdown`
  - `briefing --deep` orchestrating `run_layer2_audit` + `run_probes` (gracefully skipping whichever is unconfigured)
  - `resolve` handling `probe-surviving-mutant` (`--dismiss` & `--reject`) and blocking `--dismiss`/`--approve` on `probe-test-failure` (only `--reject` allowed)
  - `Cargo.toml` package version bumped to `"0.2.0"` and `README.md` documenting C/C++, Layer 2 providers/config, `audit`, `probe`, `briefing --deep`, and global MCP.

- [ ] **Step 1: Write failing v2 E2E test and probe CLI/resolution tests**
  - Create `tests/e2e_v2_test.rs`:
    - `probe_cli_exit_codes_and_resolve_tamper_rules`: tests exit `2` when `[probes].test_command` unset, exit `0` default with findings, exit `1` on `--fail-on-findings` with `probe-test-failure` (`High`), exit `1` on `--strict` with `probe-surviving-mutant` (`Medium`); tests `resolve --dismiss` succeeds on `probe-surviving-mutant` while refusing `--dismiss` on `probe-test-failure` without modifying `.nightwatch/invariants.toml`.
    - `full_v2_cpp_overnight_workflow_end_to_end`: initializes a synthetic C++ repo (`CMakeLists.txt`, `src/` + `tests/`), starts an issue-bound run, calls `nightwatch mcp` from outside the repo using `"repo"`, introduces a C++ unsafe `strcpy`, an undisclosed `/sys/class/power_supply` path, and an untested `if` branch, runs `nightwatch audit` (stub CLI verifier returning `Flagged`), runs `nightwatch probe` (passing test command + surviving mutant), renders `nightwatch briefing --deep --obsidian` (verifying C++ findings, Layer 2 section, Probe section, Obsidian frontmatter), and resolves via `nightwatch resolve` + verifies stale Layer 2/probe findings vanish from plain `briefing` after fixing the file.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test --test e2e_v2_test`
  - Expected: FAIL (`Commands::Probe`, `Briefing.probe_summary` undefined).

- [ ] **Step 3: Implement probe CLI, briefing integration, resolve rules, version bump & README**
  - Update `src/briefing.rs` to project current `tree_hash`-matching `ProbeRunEntry` into `Briefing.probe_summary` + findings, render `### Runtime & Mutation Probes` in Markdown, and keep `briefing --deep` running audit + probes gracefully when unconfigured.
  - Update `src/resolve.rs` so `probe-test-failure` rejects `--approve` and `--dismiss` (same rule pattern as `invariant-tamper`).
  - Update `src/main.rs` with `Commands::Probe` and `--deep` on `Commands::Briefing`.
  - Bump `Cargo.toml` version to `"0.2.0"` and document v0.2.0 features in `README.md`.

- [ ] **Step 4: Run full verification suite**
  - Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
  - Expected: PASS across all unit, integration, and E2E v2 tests, 0 clippy warnings, fmt clean.

- [ ] **Step 5: Commit**
  - `git add src/briefing.rs src/resolve.rs src/main.rs Cargo.toml Cargo.lock README.md tests/e2e_v2_test.rs`
  - `git commit -m "feat: add nightwatch probe CLI, deep briefing, v0.2.0 prep, and v2 E2E tests (Closes #15)"`

---

## Plan Self-Review Checklist
- [x] **Spec coverage:** Multi-adapter (`applies_to`, `all_for_path`, `default_v2`) -> Task 1; Non-repo MCP + `"repo"` arg -> Task 1; `CppAdapter` rules/defaults/slop + 22-rule MCP parity -> Task 2; Layer 2/probe configs + `RunLedger` + `SliceExtractor` -> Task 3; CLI + HTTP (`ureq`/`rustls`) providers -> Task 4; `audit` CLI + opt-in pre-commit + projection + MCP dispute lookup -> Task 5; Disposable worktree probes + caches + AST mutation -> Task 6; `probe` CLI + `briefing --deep` + resolution + `v0.2.0` + E2E -> Task 7.
- [x] **Step scan:** Every step specifies concrete test assertions, exact public signatures, files, and verification commands without transcripts or vague TBDs.
- [x] **Type consistency:** Every cross-task symbol matches (`AdapterRegistry::default_v2`, `all_for_path`, `serve_stdio_lazy`, `CppAdapter`, `Layer2Config`, `ProbesConfig`, `AuditVerdictEntry`, `ProbeRunEntry`, `append_audit_verdict_if_active`, `append_probe_result_if_active`, `extract_high_risk_slices`, `parse_verdict_json`, `CliSliceVerifier`, `HttpSliceVerifier`, `run_layer2_audit`, `run_probes`, `compute_tree_hash`).
- [x] **Review Focus:** All 5 edge-case/failure modes pinned to explicit tests across Tasks 2–7.
