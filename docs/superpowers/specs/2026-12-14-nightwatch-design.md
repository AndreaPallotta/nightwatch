---
type: design-spec
status: approved
project: nightwatch
tags: [design, spec, rust, mcp, tree-sitter, ai-agents]
created: 2026-12-14
updated: 2026-12-14
---

# Nightwatch — Autonomous Agent Verification & Assumption Governance (Design Spec)

*Working name: **`nightwatch`** (proposal—rename freely before creating the repo).*

Back to [[Home]].

---

## 1. Intent & The Why

When an AI coding agent (Claude Code, Antigravity CLI `agy`, Codex) runs autonomously for 8–9 hours, it can easily produce 5,000–15,000 lines of code in massive, unfocused commits. Humans no longer read that volume of code line-by-line, and traditional readability/style linters miss the real failure mode.

What actually compromises an overnight run are **silent, catastrophic assumptions, broken guarantees, and unreviewable mega-commits**—code that compiles and passes its own unit tests while:
- storing OIDC client secrets, API keys, or passwords unhashed in a database,
- skipping JWT signature/audience verification or failing open on JWKS timeouts,
- weakening or deleting existing test assertions to make CI green,
- dumping 4,000-line commits untied to any tracked issue or branch scope,
- introducing unapproved architectural forks, duplicate implementations, or surprise dependencies.

**`nightwatch`** is an **agent-facing verification, commit-hygiene, and assumption-governance tool** that works *alongside* existing coding agents (not replacing them). During any autonomous run (whether 20 minutes or 8+ hours overnight), the agent keeps making non-blocking progress in small, issue-linked commits while logging assumptions and getting deterministic invariant checks. Whenever the human checks back in, they review a concise, high-signal **Post-Run Briefing** (~2 minutes instead of 10,000 lines of diff) and lock decisions into `.nightwatch/invariants.toml` for future runs.

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
1. **Agent-native workflow:** Plugs directly into Claude Code, `agy`, and Codex via **MCP (stdio)**, **CLI**, and **Git/agent hooks**.
2. **Hard safety without unattended deadlocks:** Git/agent hooks **hard-block** commits on critical security/integrity/commit-hygiene violations, with an explicit `dispute_finding(reason)` escape hatch so a false positive never traps an unattended agent in an infinite retry loop—and every disputed finding is pinned to the top of the Post-Run Briefing.
3. **Small, traceable commits:** Enforces configurable commit size limits (lines/files) and requires every commit to link to an active work item across pluggable trackers (GitHub/GitLab `#123`, Linear/Jira `PROJ-42`, or local Markdown task/issue files).
4. **Independent, tamper-resistant checks:** Cannot be sweet-talked or bypassed by the coding agent editing in-repo configs or rewriting run state.
5. **High-signal 9:00 AM Briefing + Decision Locking:** Surfaces ranked security/flow violations, disputed commits, open questions/assumptions (both agent-logged and *undisclosed*), and structural slop signals—and records morning decisions cleanly in `.nightwatch/invariants.toml` (and optionally exports briefings directly to Obsidian `~/Notes/05-Sessions/`).
6. **Seamless language extensibility:** Built around a clean `LanguageAdapter` trait so adding new languages later requires dropping in a new adapter module with **zero rewrites** to core analysis, ledger, or briefing logic.
7. **Clean seam for Layer 2 (v2):** Architected so an isolated adversarial LLM auditor (zero access to the coding agent's chat excuses) and optional runtime/mutation probes plug in cleanly later.

### Non-Goals
- **Not a coding agent or IDE:** Does not write application code or replace Claude Code / `agy` / Zed.
- **Not a style/formatting linter:** Does not nitpick naming, indentation, or "clean code" aesthetics.
- **Not a full compiler-frontend / formal verifier in v1:** Uses high-precision, practical AST/dataflow/integrity signals rather than multi-month CFG/SSA compiler frontends.

### Anti-Goals (Failure Modes to Actively Prevent)
- **Alert fatigue:** A 200-warning morning dump is useless. Findings must be ruthlessly high-signal, deduplicated, and ranked by blast radius (target: ≤15 actionable items per 8-hour run).
- **Agent self-grading or config tampering:** Never trust the agent's self-reported safety claims or allow working-tree edits to `.nightwatch/invariants.toml` to silence checks.
- **Blocking unattended compute forever:** Never wait interactively for a sleeping human or trap an agent in an unrecoverable hook failure loop.

---

## 3. Constraints & Architecture Calls

- **Implementation language *(my call)*:** **Rust** — single fast local binary, native Tree-sitter bindings, clean stdio MCP server, low RAM footprint on a 13 GiB Linux laptop.
- **Local-first (v1):** Layer 1 requires **zero network calls and zero LLM API keys**.
- **Tiered v1 language rollout *(confirmed by Andrea; exact Tier-1 pair is my call)*:**
  - **Tier 1 (deep Tree-sitter security-flow, test-integrity, & structural adapters in v1):** **TypeScript/JavaScript** and **Rust** (covering web/mobile + Rust systems work).
  - **Baseline (works on *every* language/repo in v1):** Commit hygiene & issue-link checks, protected paths, test-file deletion, dependency manifest diffs (`package.json`, `Cargo.toml`, `pyproject.toml`, `go.mod`, `CMakeLists.txt`), secret-literal scanning, and MCP assumption ledger.
  - Adding Python, Go, C/C++, etc. to Tier 1 later only implements the `LanguageAdapter` trait—no core rewrite.
- **Tamper-resistant storage split *(my call)*:**
  - `.nightwatch/invariants.toml` (**committed to Git**): Human-owned rules, commit-hygiene thresholds, tracker config, locked advisory ADRs, protected paths, and allowlists.
    - **Tamper rule:** Analyzers always load `invariants.toml` from **`base_sha`** (ignoring working-tree edits), and any diff modifying `.nightwatch/invariants.toml` is automatically raised as a **Critical** finding!
  - `~/.local/share/nightwatch/repos/<repo-hash>/runs/<worktree-branch-id>/` (**outside the working repo**): Append-only run state (`base_sha`, assumption ledger, disputed findings, per-scan logs, generated `briefing.md`). Storing mutable run state outside the repo prevents an agent from deleting/editing its own ledger or shifting `base_sha`.
- **Run scoping & concurrency *(my call)*:**
  - Runs are scoped **per worktree + branch** and **auto-resumed** across agent restarts, context compactions, and Git hook invocations until explicitly closed (`nightwatch run close` / resolved).
  - All writes to a run's ledger use OS file locking (`flock`) so parallel subagents, MCP servers, and Git hooks safely share a run without corruption.

---

## 4. Approaches Considered

1. **Pure Deterministic Static Analysis + MCP Ledger:** Fast, local, language-agnostic via Tree-sitter, impossible to sweet-talk—but cannot catch runtime-only bugs (e.g. actual DB row contents or misconfigured live middleware).
2. **Pure Dynamic Runtime & Adversarial Sandbox Probing:** Boots the built app in a sandbox and attacks routes / inspects DB rows / runs mutation tests—catches real runtime failures, but hard to generalize across arbitrary repos and too heavy for every commit in an overnight loop.
3. **Layered Hybrid *(Selected)*:**
   - **v1 (Layer 1):** Deterministic Rust binary + MCP Assumption Ledger + Commit-Hygiene & Issue-Link Guard + pluggable `LanguageAdapter` Tree-sitter analyzers + Hard-blocking hooks with `dispute_finding` escape hatch + 9:00 AM Briefing & Advisory Decision Locking.
   - **v2 (Layer 2):** Isolated, independent adversarial auditor (fresh context, scoped strictly to high-risk slices like auth/crypto/persistence) + optional runtime/mutation probes for repos declaring a test command.
   - **Why selected:** Delivers an immediately useful, tamper-resistant daily tool for Claude Code / `agy` in v1 with zero cloud dependency, while preserving a clean seam for deeper semantic and runtime verification in v2.

---

## 5. System Architecture (v1 Core + v2 Seam)

```text
  Coding Agent (Claude Code / agy / Codex)
        │                          │
        │ MCP (stdio)              │ Git pre-commit / commit-msg / agent hooks
        ▼                          ▼
┌────────────────────────────────────────────────────────────────────┐
│                     nightwatch (Rust binary)                       │
│                                                                    │
│  1. Run & Ledger Store (~/.local/share/nightwatch/, flock-safe)    │
│     - per-worktree/branch auto-resume, base_sha pinned             │
│     - log_assumption, flag_question, dispute_finding               │
│                                                                    │
│  2. Core Language-Agnostic Guards                                  │
│     - Commit Hygiene (max lines/files + pluggable issue/task ref)  │
│     - Invariant Tamper Guard (loads invariants.toml from base_sha) │
│     - Scope, Dependency Manifest & Secret-Literal Checks           │
│                                                                    │
│  3. Pluggable `LanguageAdapter` Suite (v1 Tier 1: TS/JS + Rust)    │
│     - Test-Integrity Guard (skipped tests, assertion count drops)  │
│     - Conservative Intraprocedural Sensitive-Sink & Auth/Crypto    │
│     - Undisclosed-Assumption Cross-Check against Ledger            │
│     - Structural Slop (near-duplicate ASTs, opt-in orphan exports) │
│                                                                    │
│  4. 9:00 AM Briefing & Resolution Engine                           │
│     - Deduplicate, rank by severity × blast radius (target ≤15)    │
│     - Export Markdown / Terminal / Obsidian (`~/Notes`)            │
│     - `resolve` -> lock Advisory ADRs / allowlists / fix-plan.md   │
│                                                                    │
│  5. Layer 2 Extension Seam (v2 trait: `SliceVerifier`)             │
│     - Isolated adversarial auditor (no coding-agent transcript)    │
│     - Optional runtime / mutation probes                           │
└────────────────────────────────────────────────────────────────────┘
```

### 5.1 Agent-Facing MCP Server (`nightwatch mcp`)
Stdio MCP server exposing 5 focused tools (minimal schema footprint):
- `nightwatch_list_invariants()` — returns locked human advisory decisions, commit-hygiene limits, issue-reference rules, and hard rules from `base_sha`'s `.nightwatch/invariants.toml`.
- `nightwatch_log_assumption(category, summary, files_and_lines, default_chosen, risk)` — logs an assumption/placeholder in the active run ledger (non-blocking).
- `nightwatch_flag_question(question, default_chosen, alternatives, files_and_lines, risk)` — flags an explicit open question for the 9:00 AM briefing while allowing the agent to keep moving.
- `nightwatch_check_invariants(since_ref?)` — runs deterministic checks against staged/working changes and returns concrete violations so the agent can fix them before committing.
- `nightwatch_dispute_finding(finding_id, reason)` — overnight escape hatch for suspected false positives: unblocks the hard-blocking hook for that specific `(rule_id, file, symbol)` while pinning the dispute + rationale to the **top of the 9:00 AM briefing** for mandatory human review.

### 5.2 Commit Hygiene & Issue-Linked Scope Guard
Prevents agents from dumping unreviewable mega-commits:
- **Commit size caps:** Configurable soft-warn and hard-block thresholds in `invariants.toml` (e.g., default warn at 400 changed lines / 12 files, hard-block at 800 changed lines / 25 files, excluding lockfiles and generated files).
- **Issue/Task linkage (`commit-msg` hook):** Configurable tracker pattern(s) in `invariants.toml`:
  - **GitHub/GitLab:** `#<num>`, `Closes #<num>`, `Refs #<num>`
  - **External tracker:** regex such as `[A-Z]{2,10}-\d+`
  - **Local Markdown files:** path/heading reference (e.g. `docs/tasks/auth.md` or `TASK-01`) verified to exist in the repo!
- **Branch-scope grouping:** Optional per-branch expected issue/scope binding (e.g., `nightwatch run start --issue "#42"` or inferred from branch name) so commits on a branch stay focused on one scoped unit of work.

### 5.3 Pluggable `LanguageAdapter` & Deterministic Analyzers
To guarantee adding new languages never requires rewriting core logic, all language-specific AST work sits behind a single `LanguageAdapter` trait (`extract_functions`, `extract_security_flows`, `count_test_assertions`, `detect_skipped_tests`, `extract_exports_and_refs`, `detect_undisclosed_defaults`).

Core analyzers (v1 Tier 1: **TypeScript/JavaScript + Rust**; baseline repo checks for **all languages**):
1. **Invariant Tamper & Scope Guard:** Loads `.nightwatch/invariants.toml` from `base_sha`; flags any edit to `.nightwatch/invariants.toml`, edits to protected paths, deleted test files, and newly added third-party dependencies.
2. **Test-Integrity Guard:** Detects newly skipped/ignored tests (`it.skip`, `xit`, `test.skip`, `#[ignore]`) and net drops in assertion counts inside modified test files.
3. **Conservative Security & Dataflow Checks *(my precision call)*:** Lightweight, high-precision intraprocedural + same-file helper AST walks (not a full multi-month CFG compiler IR) catching:
   - Sensitive identifiers (`password`, `secret`, `api_key`, `client_secret`, `private_key`, `token`) flowing into DB/ORM persistence or logging sinks without passing through a recognized hash/KDF/encrypt/redact call.
   - Auth/crypto/fail-open red flags (`rejectUnauthorized: false`, `alg: "none"`, JWT decode without verify, wildcard CORS with credentials, hardcoded secret literals, fail-open `catch` blocks returning `true`/allowing auth, suspicious `unsafe` blocks in Rust outside allowlisted modules).
4. **Undisclosed-Assumption Detector:** Flags new security/config-sensitive constants, auth/crypto timeouts, fallback branches, or DB migrations that have no matching entry in the run's MCP ledger.
5. **Structural Slop Signals:** Normalized AST-hash near-duplicate function detection within the run; conservative, **opt-in** orphan-export detection (skipping framework-decorated/macro/route entry points to avoid noisy false positives).

### 5.4 9:00 AM Briefing & Resolution (`nightwatch briefing` & `nightwatch resolve`)
- **Morning Briefing (`nightwatch briefing [--export <path>]`):**
  - Scans `base_sha..HEAD` + uncommitted changes, merges with the run's ledger and any **disputed findings** (pinned at top!), deduplicates by `(rule_id, file, symbol)`, and ranks by severity × blast radius (lexical/AST reference count across files).
  - Outputs concise Markdown (and can export directly into Obsidian `~/Notes/05-Sessions/` with YAML frontmatter and `[[Wikilinks]]`).
- **Resolution (`nightwatch resolve`):**
  - **Approve & Lock** → appends an **advisory decision record** to `.nightwatch/invariants.toml` (surfaced to future agents via `nightwatch_list_invariants()`), plus optional quick-add of a protected path or allowlist rule.
  - **Reject & Queue Fix** → marks item rejected and writes a concise `fix-plan.md` prompt ready to hand back to Claude Code / `agy`.
  - **Dismiss / Allowlist** → records a scoped suppression `(rule_id, file, symbol, reason)` in `.nightwatch/invariants.toml`.
  - Closing/resolving the run marks it complete (`nightwatch run close`).

### 5.5 Layer 2 Extension Seam (v2 — Out of Scope for v1 Implementation)
Internal `SliceVerifier` trait accepting a `HighRiskSlice` (diff hunk + enclosing AST function/struct + active invariants, **never** the coding agent's chat transcript), allowing v2 to plug in an isolated adversarial LLM verifier and/or sandboxed runtime/mutation probes without refactoring v1.

---

## 6. Summary of Calls Made vs. Left to the Builder

### Calls Made by Me (Check & Override Freely)
1. **Working name:** `nightwatch`
2. **Language:** Rust
3. **v1 Tier-1 languages:** **TypeScript/JavaScript + Rust** (baseline diff/commit/dep/secret checks for all languages; `LanguageAdapter` trait makes adding Python, Go, C/C++ plug-and-play)
4. **Tamper-resistant state:** Load `.nightwatch/invariants.toml` from `base_sha` + flag any edits to it; store mutable run state outside the repo in `~/.local/share/nightwatch/`
5. **Run lifecycle:** Per-worktree/branch auto-resumed runs with `flock` multi-process safety
6. **v1 static analysis precision:** Lightweight conservative intraprocedural + same-file helper AST walks (plus opt-in conservative orphan-export checks) to maximize signal and keep briefings ≤15 items

### Left to the Builder (Planning & Implementation Phase)
- Specific Rust crate selections (`clap`, stdio MCP/JSON-RPC crate, `git2` vs `git` CLI, `tree-sitter-*`, `toml`, `serde`, `fs2`/`rustix` for `flock`).
- Exact `.nightwatch/invariants.toml` schema syntax and hook installation templates (`nightwatch init --hooks`).
- Internal Rust workspace/module layout and unit/integration fixture test suites.
- Distribution (`cargo install`, Arch `PKGBUILD`, Claude Code / `agy` MCP registration commands).
