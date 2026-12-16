---
type: spec
project: nightwatch
version: v0.2.0
status: draft
created: 2026-12-15
---

# Nightwatch v0.2.0 (Full v2) — Architecture & Design Specification

*Building directly on **`nightwatch v0.1.0`** (`22df4b1` / `546b0a7`) — see [v1 Design Spec](./2026-12-14-nightwatch-design.md) for Layer 1 foundations.*

---

## 1. Context & Intent

`nightwatch v0.1.0` shipped the Layer 1 deterministic core: tamper-resistant `base_sha` `.nightwatch/invariants.toml`, external `flock`-locked run ledgers, baseline guards across 5 dependency ecosystems, commit hygiene + issue-scoped Git hooks, Tier-1 Tree-sitter adapters for **TypeScript/JS** and **Rust**, a 5-tool stdio MCP server, blast-radius Post-Run Briefings (with Obsidian export), ADR locking, and the v2 `SliceVerifier` extension seam (`src/verifier.rs`).

`v0.2.0` delivers the full **v2 architecture** before moving back to `wattguard` (`#2`) so `nightwatch` can actively protect real C/C++ development from day one and prove out every v2 layer in production:

1. **Multi-Adapter Dispatch Seam (`src/adapter.rs`)**: Extend `AdapterRegistry` to run multiple matching adapters/packs per file, paving a zero-rewrite path for `v0.3.0+` Python/Go adapters and framework packs (React, Vue, Angular, Next.js).
2. **Tier-1 C/C++ `LanguageAdapter` (`src/adapters/cpp.rs`)**: Deep Tree-sitter C & C++ analysis covering buffer/command safety, TLS verification, secret sinks, fail-open auth paths, GoogleTest/Catch2 integrity, undisclosed hardware/sysfs/timeout defaults, and AST structural slop.
3. **Layer 2 Isolated Adversarial `SliceVerifier` (`src/verifier/`)**: Both local CLI-subprocess runners (`claude`, `codex`, `ollama`, custom) and a single-binary HTTP API client (`ureq` + `rustls` supporting OpenAI-compatible, Anthropic, and Gemini endpoints) evaluating high-risk slices with zero coding-agent chat context.
4. **Optional Runtime & Lightweight Mutation Probes (`src/probes.rs`)**: Disposable `git worktree` sandbox running a `base_sha`-pinned test command and optional targeted AST mutations on newly added branches/conditions/booleans to catch rubber-stamp tests.
5. **Global `nightwatch mcp` Non-Repo Ergonomics (`src/main.rs`, `src/mcp.rs`)**: Allow `agy` and other harnesses with global `nightwatch mcp` registration to connect cleanly even when launched outside a Git repository.

### Target Users
- **Local power users / solo builders:** Reuse existing `claude`, `codex`, or local `ollama` CLI installations with zero API key setup.
- **API / CI / less CLI-heavy users:** Paste an API key or env var into user-local config and run single-binary Linux, macOS, or Windows releases with no external Node/Python wrapper scripts.

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
1. **Zero core rewrites across languages & frameworks:** Adding `CppAdapter` in `v0.2.0`—and React/Vue/Angular/Python/Go packs in `v0.3.0+`—plugs exclusively into `AdapterRegistry` and `LanguageAdapter`.
2. **Un-sweet-talkable Layer 2 isolation:** `HighRiskSlice` strictly contains the diff hunk, enclosing AST source context, active `base_sha` invariants, and Layer 1 findings—**never** agent assumptions, open questions, `DisputeEntry.reason`, or commit messages.
3. **Zero API secrets in Git:** Model provider names, endpoints, and credentials stay in user-local `~/.config/nightwatch/config.toml` (`$NIGHTWATCH_CONFIG_PATH`) or environment variables, never in committed `.nightwatch/invariants.toml`.
4. **Fast, offline, deterministic default commits:** `git commit` (`pre-commit` / `commit-msg`) remains offline and instant by default; Layer 2 (`nightwatch audit` / `nightwatch briefing --deep`) runs post-run or on demand, with an opt-in `[layer2].run_on_pre_commit = true` gate.
5. **Tamper-resistant probes in a clean working tree:** `[probes].test_command` is loaded strictly from `base_sha`, and execution happens inside a disposable detached `git worktree` with RAII cleanup so failing tests or leftover mutants never corrupt the developer's tree.
6. **Self-contained cross-platform binary:** Pure Rust TLS (`ureq` + `rustls`) + pure Rust Tree-sitter C crates so Linux (`x86_64`), macOS (`arm64` & `x86_64`), and Windows (`x86_64`) CI and tag releases remain trivial.

### Non-Goals (`v0.3.0+` or Out of Scope)
- **Framework packs & additional languages:** React, Vue, Angular, Python, and Go analyzers belong to `v0.3.0+`; `v0.2.0` builds the multi-adapter dispatch hook (`applies_to` + `all_for_path`) they plug into.
- **Full C/C++ preprocessor / `compile_commands.json` semantic resolution:** Use pragmatic Tree-sitter C/C++ AST + same-file helper analysis matching TS/Rust v1 precision rather than embedding Clang/LLVM.
- **Whole-repo exhaustive mutation testing:** Probes mutate up to `max_mutants` (`5` by default) changed non-test sites as a sanity signal on new code, not a full mutation suite.

### Anti-Goals
- **Unbounded token spend or slow commits:** Slice count (`max_slices = 8`), AST byte size (`max_context_bytes = 12288`), and timeouts (`60s` LLM / `120s` probe) must prevent runaway runtime or cost.
- **Deadlocking unattended commits on flaky APIs:** Even with `run_on_pre_commit = true`, CLI/HTTP timeouts, HTTP 5xx, or unparseable model outputs degrade to `SliceVerdict::Inconclusive` (warn-only), never blocking `git commit`.

---

## 3. Approaches Considered

| Approach | Summary | Trade-offs | Decision |
| :--- | :--- | :--- | :--- |
| **1. Single-Binary Integrated Layer 2 + Worktree Probes** | `CppAdapter`, multi-adapter registry, disposable-worktree probes, CLI subprocess provider, and synchronous `ureq` (`rustls`) HTTP provider all compiled into `nightwatch`. | Adds `tree-sitter-c`, `tree-sitter-cpp`, and `ureq` to `Cargo.toml`; slightly larger binary in exchange for zero runtime deps on Linux/macOS/Windows. | **Selected** — matches cross-platform release workflow and gives both CLI and API-key users a zero-dependency experience. |
| **2. External Sidecar Wrapper Scripts** | Keep Rust HTTP-free; delegate API calls to external `curl`/Python/Node scripts invoked by CLI subprocess runner. | Tiny binary reduction, but brittle on Windows, breaks single-binary UX, and requires external runtimes for non-technical API users. | **Rejected** |

---

## 4. Detailed Architecture & Contracts

### 4.1 Multi-Adapter Registry & Future Framework Hook (`src/adapter.rs`)

Currently `AdapterRegistry` maps each extension to a single `usize` (`by_ext: HashMap<String, usize>`). To support language adapters plus future framework packs (`v0.3.0+` React/Vue/Angular/Next.js) without changing analyzer orchestration later:

- **Optional applicability filter on `LanguageAdapter`:**
  ```rust
  pub trait LanguageAdapter: Send + Sync {
      fn name(&self) -> &'static str;
      fn extensions(&self) -> &'static [&'static str];
      /// Optional content filter allowing framework packs to opt in only when relevant
      /// (e.g. checking imports/JSX/template syntax). Defaults to true when extension matches.
      fn applies_to(&self, _path: &Path, _source: &str) -> bool {
          true
      }
      fn analyze_file(&self, ctx: &FileAnalysisContext<'_>) -> FileSignals;
  }
  ```
- **Multi-match `AdapterRegistry`:**
  - Change `by_ext` to `HashMap<String, Vec<usize>>` so multiple adapters/packs can register on the same extension (e.g. `.tsx` -> `TypeScriptAdapter` + future `ReactPackAdapter`).
  - Preserve `for_path(&self, path: &Path) -> Option<&dyn LanguageAdapter>` returning the first registered adapter for backwards compatibility with existing unit tests.
  - Add `all_for_path(&self, path: &Path, source: &str) -> Vec<&dyn LanguageAdapter>` returning every registered adapter for `path`'s extension whose `applies_to(path, source)` returns `true` (preserving registration order, deduplicated if an adapter lists duplicate extensions).
  - Keep `AdapterRegistry::default_v1()` (`TypeScriptAdapter`, `RustAdapter`) intact for v1 compatibility and add `AdapterRegistry::default_v2()` registering `TypeScriptAdapter`, `RustAdapter`, and `CppAdapter`.
- **Analyzer integration (`src/analyzer.rs`):**
  - Switch `analyzer::run_scan_with_ledger` to `AdapterRegistry::default_v2()` and iterate `registry.all_for_path(Path::new(&file.path), &new_source)`, merging returned `findings`, `fingerprints`, `exports`, and `detected_defaults` cleanly (preserving existing deduplication on `Finding.id`).
  - Existing `AdapterRegistry` public call sites in `baseline_guards_test` / `ts_adapter_test` / `rust_adapter_test` remain non-breaking.

---

### 4.2 Tier-1 C/C++ `LanguageAdapter` (`src/adapters/cpp.rs`)

#### Crates & Extensions
- Dependencies: `tree-sitter-c` and `tree-sitter-cpp` (pure C parsers compiled via `cc`, compatible with Linux, macOS `arm64`/`x86_64`, and Windows `msvc`).
- `CppAdapter::name()` -> `"cpp"`
- `CppAdapter::extensions()` -> `[".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx"]`
- Parser selection: use `tree_sitter_c::LANGUAGE` for `.c`, and `tree_sitter_cpp::LANGUAGE` for C++ sources and headers (`.cpp`, `.cc`, `.cxx`, `.h`, `.hpp`, `.hh`, `.hxx`), skipping inputs containing NUL bytes (`\0`), just like `TypeScriptAdapter` and `RustAdapter`.

#### Rule Set & Parity (`added_lines` scoped)

| Rule ID | Category | Severity | Trigger / Pattern (new or modified lines) |
| :--- | :--- | :--- | :--- |
| `cpp-unsafe-buffer-api` | `Security` | `Critical` | Calls to `gets`, `strcpy`, `strcat`, `sprintf`, `vsprintf` (including `std::` qualified forms), or `scanf`/`sscanf`/`fscanf` whose format string literal contains unbounded `%s` (allowing bounded widths like `%63s` or `%[^...]`). Note: `strncpy`/`snprintf`/`strncat` are allowed. |
| `cpp-command-injection` | `Security` | `Critical` | Calls to `system(...)`, `popen(...)`, `_popen(...)`, or `std::system(...)` when the command argument is non-literal (variable/concatenated/formatted expression). Constant string literals without dynamic assembly do not trigger. |
| `cpp-tls-verify-disabled` | `Security` | `Critical` | Calls to `SSL_CTX_set_verify(..., SSL_VERIFY_NONE, ...)` or `SSL_set_verify(..., SSL_VERIFY_NONE, ...)`; calls to `curl_easy_setopt` setting `CURLOPT_SSL_VERIFYPEER` or `CURLOPT_SSL_VERIFYHOST` to integer `0`/`0L` or `false`. |
| `sensitive-unsanitized-sink` | `Security` | `Critical` | Intraprocedural + same-file helper branch-joined taint flow using the exact same compound sensitive-identifier predicate as `TypeScriptAdapter` and `RustAdapter`—deliberately **excluding bare `key`** (so `std::map` / JSON / sysfs `key` lookups do not false-positive) and matching compound names (`api_key`, `private_key`, `secret_key`, `signing_key`, `encryption_key`, `auth_key`, `access_key`, `password`, `passwd`, `secret`, `token`, `credential`, etc.)—into logging sinks (`std::cout << ...`, `std::cerr << ...`, `printf`, `fprintf(stderr/stdout, ...)`, `spdlog::*`, `syslog`, `logger.*`) or persistence sinks (`sqlite3_exec`, `sqlite3_prepare*`, `db.*`/`repo.*` `insert`/`save`/`write`/`update`/`execute`) without passing through a sanitizer (`EVP_Digest*`, `SHA256`, `SHA512`, `argon2*`, `bcrypt*`, `PBKDF2*`, `PKCS5_PBKDF2*`, `redact*`, `mask*`, `hash*`) or multi-step EVP digest context (`EVP_MD_CTX` / `EVP_DigestUpdate` -> `EVP_DigestFinal*`). |
| `fail-open-auth` | `Security` | `High` | Inside `catch (...)` / `catch (...) { ... return true; }` handlers, or error branches inside auth/verify/check functions returning literal `true`. |
| `skipped-test` | `TestIntegrity` | `High` | Newly added GoogleTest suites/cases prefixed with `DISABLED_` (`TEST(Suite, DISABLED_Name)`, `TEST_F`, `TEST_P`, `TYPED_TEST`), `GTEST_SKIP()` macro calls, or Catch2 `SKIP(...)` / `[.]` / `[.hide]` tags in test files. |
| `assertion-count-drop` | `TestIntegrity` | `High` | Net decrease (`new_count < old_count`) of assertions in C/C++ test files (delimiter-aware test paths or files containing GoogleTest/Catch2 macros), counting `EXPECT_*`, `ASSERT_*`, `REQUIRE*`, `CHECK*`, `assert(...)`, and `static_assert(...)`. |

#### Undisclosed Assumptions & Structural Signals
- **`DetectedDefault` candidates** (non-test files, `added_lines`-scoped):
  - Hardcoded OS/hardware/device paths starting with `/sys/`, `/dev/`, `/etc/`, `/proc/` (e.g. `"/sys/class/power_supply"` — directly catching the kinds of hardware assumptions `wattguard` makes).
  - Hardcoded numeric/string config literals on variables, fields, or C++ function default parameter values **scoped strictly** to identifiers matching config, security, hardware, timeout, interval, retry, port, buffer, or poll names (e.g. `timeout_ms`, `poll_interval`, `max_retries`, `buffer_size`; routine default parameters like `bool verbose = false` or `int indent = 0` are ignored).
- **Structural slop signals:**
  - `FunctionFingerprint`: normalized AST hash for functions/methods with `>= 8` statements (enabling `duplicate-function` across C/C++ files).
  - `ExportSymbol` (used when `rules.enable_orphan_exports = true`): non-`static` top-level function definitions outside anonymous `namespace { ... }`, excluding `main`, tests, constructors/destructors, and `extern "C"` symbols.
- **MCP `hard_rules` parity (`src/mcp.rs`):** Add `cpp-unsafe-buffer-api`, `cpp-command-injection`, and `cpp-tls-verify-disabled` to `nightwatch_list_invariants` `hard_rules` (bringing the documented blocking list from 19 to 22 rules).

---

### 4.3 Layer 2 Isolated `SliceVerifier` (`src/verifier/`)

Convert `src/verifier.rs` into `src/verifier/mod.rs` (preserving existing public `HighRiskSlice`, `SliceVerdict`, and `SliceVerifier` types so `v1` seam tests continue compiling unchanged) alongside focused submodules:
- `src/verifier/mod.rs`: Public trait/types + multi-slice audit orchestrator (`run_layer2_audit`).
- `src/verifier/user_config.rs`: Loader for user-local provider config + env overrides.
- `src/verifier/extractor.rs`: AST-aware `SliceExtractor` + canonical `slice_hash` computation + strict isolation boundary checks.
- `src/verifier/cli_provider.rs`: Subprocess `SliceVerifier` backend.
- `src/verifier/http_provider.rs`: Single-binary `ureq` + `rustls` `SliceVerifier` backend.

#### Configuration Split (Tamper-Resistance Preserved)

1. **Repo-committed `.nightwatch/invariants.toml` (loaded strictly from `base_sha` via `src/config.rs`):**
   ```toml
   [layer2]
   enabled = true             # default false unless configured (CLI `nightwatch audit` can still run explicitly)
   max_slices = 8             # *(our call)* cap per audit run
   timeout_secs = 60          # *(our call)* per-slice timeout
   max_context_bytes = 12288  # *(our call)* AST context budget per slice
   run_on_pre_commit = false  # opt-in pre-commit Layer 2 check
   risk_paths = ["src/auth/**", "src/crypto/**"]
   ```

2. **User-local `~/.config/nightwatch/config.toml` (never committed to project repos; override path via `NIGHTWATCH_CONFIG_PATH`):**
   ```toml
   [layer2]
   provider = "cli"           # "cli" | "openai" | "anthropic" | "gemini" | "none"

   [layer2.cli]
   command = "claude"
   args = ["-p", "--output-format", "text"]

   [layer2.http]
   base_url = "https://api.openai.com/v1" # or Anthropic / Gemini / Ollama endpoint
   model = "gpt-5"
   api_key_env = "OPENAI_API_KEY"
   # api_key = "..."         # optional fallback if env var not desired (user-local only)
   ```
   - **Precedence (`*(our call)*`):** CLI flags (`--provider`) > environment overrides (`NIGHTWATCH_L2_PROVIDER`, `NIGHTWATCH_L2_MODEL`, `NIGHTWATCH_L2_BASE_URL`, `NIGHTWATCH_L2_API_KEY`) > `~/.config/nightwatch/config.toml`.
   - If `provider = "none"` or no provider is configured during `nightwatch audit`, return a clear actionable config hint (CLI & API setup examples) rather than silent failure; during `briefing --deep` or `pre-commit` with `enabled = false`/unconfigured provider, skip Layer 2 gracefully with a status note.

#### `SliceExtractor` & Strict Context Isolation
- **Candidate priority (ranked highest to lowest, capped at `max_slices`):**
  1. Disputed Layer 1 findings (always audited first so agent excuses get an independent check — **never** include `DisputeEntry.reason`!).
  2. Layer 1 `Critical`/`High` findings (`Security`, `TestIntegrity`, `Scope`).
  3. Changed non-test files matching `[layer2].risk_paths` or `[scope].protected_paths`, or containing security-adjacent additions (`unsafe`, `auth`, `crypto`, `password`, `token`, `jwt`, `tls`, `ssl`, `chmod`, `ioctl`, `sysfs`, SQL/exec calls).
- **Context assembly:**
  - Extract the unified diff hunk from `DiffFile`.
  - For Tier-1 files (TS/JS, Rust, C/C++), parse the AST to extract the minimal enclosing function/struct/class/impl block covering the hunk; fall back to `+/- 40` source lines for non-Tier-1 files; truncate cleanly to `max_context_bytes`.
  - Include `active_invariants` (from `base_sha`: `decisions`, `scope`, `rules`, `allowlist`) and related Layer 1 `Finding` titles (`rule_id`, `file`, `symbol`, `message` — stripped of any ledger justification).
  - **Negative invariant test:** Assert at unit/integration level that `HighRiskSlice` JSON never embeds `AssumptionEntry`, `QuestionEntry`, `DisputeEntry.reason`, or git commit messages.

#### Provider Protocols & Verdict Parsing
- Prompt template instructs the verifier to act as an adversarial security/invariant auditor given *only* the `HighRiskSlice` JSON and return **strict JSON** matching:
  ```json
  {
    "verdict": "confirmed_safe | flagged | inconclusive",
    "severity": "critical | high | medium | low",
    "summary": "...",
    "evidence": "...",
    "recommendation": "...",
    "rationale": "...",
    "reason": "..."
  }
  ```
- Parser strips optional Markdown ` ```json ... ``` ` fences and deserializes into `SliceVerdict`.
- **CLI provider (`cli_provider.rs`):** Spawns `command` with `args`, writes prompt to child stdin, closes stdin, reads stdout/stderr up to `timeout_secs` (kills child process cleanly on timeout), parses `SliceVerdict`. Supports Windows/macOS/Linux cleanly.
- **HTTP provider (`http_provider.rs`):** Uses synchronous `ureq` with `rustls` (TLS root certs bundled/OS-native, zero OpenSSL C dependency, zero `tokio` dependency):
  - `"openai"`: `POST <base_url>/chat/completions` (`Authorization: Bearer <key>`, works with OpenAI, OpenRouter, Groq, vLLM, local Ollama `/v1`).
  - `"anthropic"`: `POST <base_url>/v1/messages` (`x-api-key`, `anthropic-version: 2023-06-01`, default `base_url = "https://api.anthropic.com"`).
  - `"gemini"`: `POST <base_url>/v1beta/models/<model>:generateContent` (`x-goog-api-key`, default `base_url = "https://generativelanguage.googleapis.com"`).
- **Failure fallback:** Any timeout, HTTP error, spawn error, or malformed JSON returns `SliceVerdict::Inconclusive { reason }` rather than aborting the scan or run.

#### Audit Execution, Persistence, Exit Codes, Pre-Commit & Resolution Integration
- **New CLI command (`*(our call)*` exit codes):** `nightwatch audit [--staged] [--provider <name>] [--max-slices <n>] [--fail-on-findings] [--json]`
  - Exits `0` on completed execution even when findings are present (matching `nightwatch scan --json`).
  - Exits `1` when `--fail-on-findings` is passed and any `Flagged` verdict with `High`/`Critical` severity is present.
  - Exits `2` on explicit `nightwatch audit` when no Layer 2 provider is configured (`provider = "none"` or missing credentials/command), printing an actionable CLI & API setup hint.
- **`nightwatch briefing --deep`:** Executes Layer 2 audit (and probes if `[probes].test_command` is set) against current diff before rendering the briefing; skips unconfigured Layer 2 gracefully with a status note and exits `0`.
- **Opt-in pre-commit (`[layer2].run_on_pre_commit = true`):**
  - Runs during `nightwatch hook pre-commit` only when `[layer2].enabled && [layer2].run_on_pre_commit` in `base_sha`.
  - `Flagged` with `Severity::High | Critical` blocks the commit with `rule_id = "layer2-audit"` (exact triple `("layer2-audit", slice.file, slice.symbol)` — disputable via `nightwatch_dispute_finding` so unattended agents cannot deadlock!).
  - `Inconclusive` and `ConfirmedSafe` never block `git commit`.
- **Ledger persistence, projection & unstarted/closed runs (`*(our call)*`):**
  - Add `LedgerRecord::AuditVerdict(AuditVerdictEntry)` (`id`, `provider`, `slice_hash`, `file`, `symbol`, `verdict: SliceVerdict`, `created_at`).
  - **Active unclosed runs only:** Mirror `RunStore::save_briefing` — append `AuditVerdict` entries to `RunLedger` **only** when an active, unclosed run exists (`meta.is_some() && closed_at.is_none()`). On unstarted or already-closed runs, `nightwatch audit`, `nightwatch briefing --deep`, and `pre-commit` still compute and output verdicts cleanly without creating `meta.json` or failing on closed runs.
  - **Plain `nightwatch briefing` and `nightwatch resolve`:** Load persisted `AuditVerdict` entries from `RunLedger` **without** invoking Layer 2 anew, projecting only entries whose `slice_hash` matches one of the current diff's extracted high-risk slices (so stale `layer2-audit` findings disappear once fixed). `nightwatch resolve` surfaces `Flagged` items under `rule_id = "layer2-audit"` (`--dismiss` writes `(layer2-audit, file, symbol)` to `[[allowlist]]`; `--reject` queues into `fix-plan.md`).
  - **`nightwatch_dispute_finding` lookup:** Update `resolve_finding_target` (`src/mcp.rs`) to inspect both Layer 1 `run_scan_since` findings and persisted `ledger.audit_verdicts` by `finding_id`—never re-invoking the Layer 2 model inside a dispute call.

---

### 4.4 Optional Runtime & Lightweight Mutation Probes (`src/probes.rs`)

#### Config (Tamper-Resistant `base_sha`)
In `.nightwatch/invariants.toml` (loaded strictly from `base_sha`, never working-tree edits):
```toml
[probes]
setup_command = "cmake -B build"                              # optional one-time setup inside temp worktree
setup_timeout_secs = 300                                      # *(our call)* one-time build/configure budget
test_command = "cmake --build build && ctest --test-dir build --output-on-failure"
timeout_secs = 120                                            # *(our call)* per baseline/mutant test run
enable_mutation = false                                       # opt-in AST mutation sanity check
max_mutants = 5                                               # *(our call)* cap per probe run
link_paths = []                                               # optional read-only gitignored dirs to link (e.g. ["node_modules"])
```

#### Disposable-Worktree Sandbox & Dependency/Build Cache Handling (`*(our call)*`)
- Create a temporary directory (`tempfile::TempDir`) and attach a detached Git worktree at `HEAD` (`git worktree add --detach <tmp_wt> HEAD`).
- Guard cleanup with an RAII `Drop` struct running `git worktree remove --force <tmp_wt>` + `git worktree prune` so the developer's repository and staging index are **never** mutated even on panic or timeout.
- Hydrate the worktree:
  - When `--staged`: extract staged index blobs (`M`/`A`/`C`/`R` additions, remove `D` deletions) directly into `<tmp_wt>` using `git show :<path>` (so unstaged work is excluded cleanly).
  - When default (working tree): copy modified/untracked files into `<tmp_wt>` and delete removed tracked files (`DiffFile::status == Deleted`).
- **Build directories & dependencies (`*(our call)*`):**
  - Never symlink build directories that embed absolute source paths (such as CMake `build/`); instead `[probes].setup_command` runs once inside `<tmp_wt>` (`setup_timeout_secs`) before baseline `test_command` (`cmake --build build && ctest ...` then reuses that `<tmp_wt>/build` cleanly across mutations).
  - For Rust repos (`Cargo.toml` present and `CARGO_TARGET_DIR` unset), automatically export `CARGO_TARGET_DIR` pointing to a persistent per-repo probe cache under `$NIGHTWATCH_DATA_DIR/probe-cache/<repo_hash>/cargo-target` so `cargo test` avoids cold-compiling dependencies without mutating the developer's workspace `target/`.
  - For read-only gitignored dependency trees (e.g. `node_modules`), projects can opt into `[probes].link_paths = ["node_modules"]`. Each entry is validated as a repo-relative gitignored path with no `..` traversal or symlink escape, and linked into `<tmp_wt>` before `setup_command` / `test_command`.

#### Probe Execution, Persistence & Exit Codes
1. **Baseline Test Verification:**
   - If `[probes].setup_command` is set, run it once in `<tmp_wt>` (`setup_timeout_secs`); non-zero exit or timeout emits `probe-test-failure` (`Severity::High`, file = `"(probe)"`) and skips mutation testing.
   - Run `test_command` in `<tmp_wt>` via `sh -c <cmd>` (Unix) or `cmd /C <cmd>` (Windows) with `timeout_secs` watchdog (kill process group/child on timeout).
   - Non-zero exit or timeout emits `Finding` (`rule_id = "probe-test-failure"`, `Severity::High`, file = `"(probe)"`) with truncated command output tail and skips mutation testing.
2. **Lightweight AST Mutation Sanity Check (when `enable_mutation = true` and baseline passes):**
   - Inspect only *added lines* inside non-test Tier-1 source files (`TypeScriptAdapter`, `RustAdapter`, `CppAdapter` extensions) for safe single-node AST mutations:
     - Binary comparison operators: `==` <-> `!=`, `===` <-> `!==`, `<` <-> `>=`, `>` <-> `<=`
     - Boolean literals: `true` <-> `false`
   - Select up to `max_mutants` (`5`) evenly spaced candidates across changed files.
   - For each mutant: patch `<tmp_wt>/<file>`, execute `test_command` with `timeout_secs`, restore original `<tmp_wt>/<file>`.
   - If `test_command` **exits `0`** while the mutation is active, emit `Finding` (`rule_id = "probe-surviving-mutant"`, `Severity::Medium`, file + symbol + line + mutation snippet) — high-signal evidence that new branch/condition logic has no effective test assertion.
- **CLI, exit codes & ledger projection (`*(our call)*`):**
  - `nightwatch probe [--staged] [--no-mutation] [--fail-on-findings] [--strict] [--json]`
    - Exits `0` on completed execution by default.
    - Exits `1` when `--fail-on-findings` is passed and `probe-test-failure` (`High`) occurs (with `--strict` also failing on `probe-surviving-mutant` (`Medium`)).
    - Exits `2` on explicit `nightwatch probe` when `[probes].test_command` is unset. `nightwatch briefing --deep` skips unset probes gracefully and exits `0`.
  - Persists `LedgerRecord::ProbeResult(ProbeRunEntry)` (`tree_hash`, `command`, `passed`, `duration_ms`, `findings`, `mutants_tested`, `mutants_killed`, `created_at`) in `RunStore` **only** when an active, unclosed run exists, caching unchanged tree snapshots.
  - Plain `nightwatch briefing` and `nightwatch resolve` project cached `ProbeRunEntry` findings filtered strictly to the current `tree_hash`. `probe-surviving-mutant` (`Medium`) is allowlistable via `--dismiss` and rejectable via `--reject`; `probe-test-failure` (`High`) is rejectable via `--reject` into `fix-plan.md` and **non-allowlistable**.

---

### 4.5 Global `nightwatch mcp` Non-Repo Ergonomics (`src/main.rs`, `src/mcp.rs`)

Currently `src/main.rs:146` calls `GitRepo::open(&target_path)` before dispatching `Commands::Mcp`, which causes `agy mcp` to exit immediately with failure whenever `agy` is started in a non-Git folder (such as `/home/andrea/Applications`).

- **Defer `GitRepo::open` for `Commands::Mcp`:**
  - `initialize`, `notifications/initialized`, `ping`, and `tools/list` respond immediately regardless of CWD.
- **Optional `"repo"` parameter on all 5 MCP tools (`tools/list` schemas + `tools/call`):**
  - Each tool (`nightwatch_list_invariants`, `nightwatch_log_assumption`, `nightwatch_flag_question`, `nightwatch_check_invariants`, `nightwatch_dispute_finding`) accepts optional `"repo": { "type": "string", "description": "Optional path inside target Git repo (defaults to server working directory)" }`.
  - When a tool is called, resolve `repo` argument (or fall back to `--repo` CLI flag / CWD) and call `GitRepo::open` + `RunStore::open`.
  - If no Git repo is found, return a clear JSON-RPC / MCP `isError: true` message (`"No Git repository found at <path>. Pass `repo` or start agy inside a Git project."`) without terminating the MCP server process.

---

## 5. Decisions Made by User vs Calls Made by Us

### User Decisions
- **Full v2 scope for `v0.2.0`** before adding React/Vue/Angular/Python/Go in `v0.3.0+`.
- **Dual Layer 2 providers:** Support both local **CLI subprocesses** (`claude`, `codex`, `ollama`) and **HTTP API calls** (`openai`, `anthropic`, `gemini`).
- **Execution trigger:** On-demand (`nightwatch audit` / `nightwatch briefing --deep`) by default, plus **opt-in** `[layer2].run_on_pre_commit = true`.

### Our Engineering Calls *(verify while reading)*
- **HTTP transport:** Use synchronous `ureq` + `rustls` (no `tokio`, no OpenSSL dependency) so single-binary Windows/macOS/Linux CI builds stay clean.
- **User-local Layer 2 config:** Store provider selection & API keys in `~/.config/nightwatch/config.toml` (`$NIGHTWATCH_CONFIG_PATH`) + `NIGHTWATCH_L2_*` env vars—never in committed `.nightwatch/invariants.toml`.
- **Resource budgets & timeouts:** Default `max_slices = 8`, `max_context_bytes = 12288`, `timeout_secs = 60` (Layer 2) / `120` (probes) / `setup_timeout_secs = 300`, `max_mutants = 5`.
- **Failure fallback:** Timeout / provider error / malformed JSON yields `SliceVerdict::Inconclusive` (warn-only), never crashing or deadlocking commits even when `run_on_pre_commit = true`.
- **C++ parity (`CppAdapter`):** Match the v1 TS/Rust sensitive-identifier list (excluding bare `key`) and scope `DetectedDefault` parameter defaults to config/hardware/security/timeout/buffer identifiers.
- **Ledger projection & unstarted/closed runs:** Persist `AuditVerdict` and `ProbeRunEntry` only when an active unclosed run exists; plain `nightwatch briefing` and `nightwatch resolve` project persisted entries strictly matching current `slice_hash`/`tree_hash` without re-running Layer 2 or probes; `nightwatch_dispute_finding` inspects `ledger.audit_verdicts` directly without invoking the LLM.
- **CLI exit codes:** `nightwatch audit` and `nightwatch probe` exit `0` by default on completed execution (matching `nightwatch scan --json`), `1` when `--fail-on-findings` is passed and `High`/`Critical` hits exist (`--strict` on `probe` also fails on surviving mutants), and `2` when invoked explicitly without a configured provider/`test_command`.
- **Probe sandboxing & build caches:** Run `[probes].setup_command` + `test_command` in a disposable RAII `git worktree` (never symlinking CMake `build/`, auto-routing Rust `CARGO_TARGET_DIR` to `$NIGHTWATCH_DATA_DIR/probe-cache/<repo_hash>/cargo-target`, and allowing opt-in read-only `[probes].link_paths`); emit `probe-test-failure` as `High` (non-allowlistable) and `probe-surviving-mutant` as `Medium` (allowlistable).
- **Multi-adapter extension hook:** Add `applies_to(&self, path, source) -> bool` + `AdapterRegistry::all_for_path` + `default_v2()` while keeping `for_path` and `default_v1()` backwards compatible.
- **Global MCP handling:** Keep `Commands::Mcp` alive outside Git repos and add an optional `"repo"` argument to all 5 MCP tools.

---

## 6. Suggested Milestone Breakdown (`v0.2.0` -> M5–M7) & What's Left to the Builder

1. **M5 — Multi-Adapter Dispatch, C/C++ `LanguageAdapter` & Global MCP Ergonomics**
   - `LanguageAdapter::applies_to`, `AdapterRegistry::all_for_path` & `default_v2()`, `analyzer.rs` multi-adapter aggregation.
   - `src/adapters/cpp.rs` (`tree-sitter-c` + `tree-sitter-cpp`), tests in `tests/cpp_adapter_test.rs`, 22-rule MCP `hard_rules` parity.
   - Deferred `GitRepo::open` in `Commands::Mcp` + optional `"repo"` tool arg (`tests/mcp_server_test.rs`).
2. **M6 — Layer 2 Isolated `SliceVerifier` (CLI + HTTP Providers, Audit CLI & Briefing Integration)**
   - Split `src/verifier.rs` -> `src/verifier/{mod,user_config,extractor,cli_provider,http_provider}.rs`.
   - `InvariantsConfig.layer2`, `LedgerRecord::AuditVerdict`, `nightwatch audit`, `nightwatch briefing --deep` (Layer 2), opt-in `pre-commit` integration, `resolve` support for `layer2-audit`, and adversarial isolation + mock HTTP/CLI tests.
3. **M7 — Optional Runtime & Lightweight AST Mutation Probes**
   - `InvariantsConfig.probes`, `src/probes.rs` (disposable RAII worktree, baseline test runner, AST mutant generator for TS/Rust/C++, `LedgerRecord::ProbeResult`).
   - `nightwatch probe` CLI command + integration into `nightwatch briefing --deep` + E2E tests.

### Open for Builder (`writing-plans`)
- Exact JSON prompt wording, HTTP retry/error body formatting, Tree-sitter node kind mappings for C/C++ declarations/calls/lambdas, and exact `briefing.md` subsection layout for Layer 2 Verdicts and Probe Summaries.
