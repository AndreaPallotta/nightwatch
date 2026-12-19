# nightwatch

Autonomous AI coding-agent verification, commit-hygiene, and assumption-governance CLI & MCP server written in Rust.

`nightwatch` runs *alongside* Claude Code, Antigravity CLI (`agy`), and Codex during long unattended runs—enforcing small, issue-linked commits, catching silent catastrophic assumptions and weakened tests deterministically via Tree-sitter, and producing a concise Post-Run Briefing whose decisions lock into `.nightwatch/invariants.toml`.

## Features (v0.3.0)

- **Tier-1 `LanguageAdapter` analyzers (TS/JS, Rust, C/C++, Python, Go) + Framework Packs (React, Vue, Angular):** Multi-adapter `AdapterRegistry::default_v3()` runs Tree-sitter security-flow, injection/deserialization/TLS-bypass, fail-open, test-integrity (`pytest`/`unittest`/`t.Skip`/GoogleTest/Catch2), undisclosed-assumption, and structural-slop checks across **TypeScript/JavaScript**, **Rust**, **C/C++**, **Python** (`.py`, `.pyi`), and **Go** (`.go`), plus stacked **React/Next.js**, **Vue** (`.vue` SFC `<script>` delegation + templates), and **Angular** (`.ts` + `.component.html`) packs (40 hard rules total).
- **Token-efficient AST Repo Map, Shrink & Handoff (`map`, `shrink`, `handoff`):** Built-in Tree-sitter structural repository mapper (`nightwatch map [path]`), body-eliding file compressor (`nightwatch shrink <path>`), and compact session handoff generator (`nightwatch handoff --next "..."`) across Rust, TypeScript/JavaScript, C/C++, Python, Go, and Vue SFCs so agents load structure cleanly without reading huge files or bloated tool schemas.
- **Public API Breakage Detection (`breaking-api-change`):** Flags removed, unexported, or deleted-file public symbols compared against `base_sha` across all Tier-1 languages and Vue `<script>` exports (`Medium`, `scope`, disputable).
- **Tamper-resistant invariant loading:** Analyzers always read `.nightwatch/invariants.toml` from the run's pinned `base_sha` (never the working tree) and flag any modification to `.nightwatch/invariants.toml` as a non-disputable `Critical` (`invariant-tamper`) finding.
- **Sandbox-safe `flock` run store:** Mutable run metadata, JSONL assumption/question/dispute ledgers, Layer 2 verdicts, probe summaries, `briefing.md`, and `fix-plan.md` live inside `.git/nightwatch/` (or `$NIGHTWATCH_DATA_DIR` when explicitly overridden)—untracked and writable inside agent sandboxes, auto-resumed per worktree + branch.
- **Commit hygiene & pluggable trackers:** Enforces configurable line/file caps and issue/task linkage across GitHub/GitLab (`#123`), regex trackers (`PROJ-42`), and local Markdown task files via `pre-commit` and `commit-msg` hooks.
- **Isolated Layer 2 Adversarial Auditor (`nightwatch audit`):** Extracts bounded `HighRiskSlice` diffs + AST context + active invariants (skipping declaration-only C/C++ headers from `risk_paths`, compact JSON, single-turn no-tool prompt, zero coding-agent transcripts) and verifies slices concurrently (`[layer2].concurrency = 4`) via **CLI subprocesses** (`claude`, `codex`, `ollama`, `agy`) or synchronous **HTTP APIs** (`openai`, `anthropic`, `gemini` via `ureq` + `rustls`), with opt-in `[layer2].run_on_pre_commit = true` gating and dispute support.
- **Disposable-Worktree Runtime, Flaky & AST Mutation Probes (`nightwatch probe`):** Runs tamper-resistant `base_sha` `setup_command` + `test_command` inside an isolated RAII `git worktree` (preserving CWD, auto-enabling `ccache` + parallel `CMAKE_BUILD_PARALLEL_LEVEL`/`CTEST_PARALLEL_LEVEL` for CMake/Make and routing Rust `CARGO_TARGET_DIR` to probe cache), supports `--flaky <N>` multi-run intermittent failure detection (`probe-flaky-test`, `High`), and runs bounded added-line Tree-sitter AST mutations (`probe-surviving-mutant`, with `[probes].exclude_globs`).
- **Global 5-tool stdio MCP server (`nightwatch mcp`):** Works seamlessly even when spawned from a non-Git folder—every tool (`nightwatch_list_invariants`, `nightwatch_log_assumption`, `nightwatch_flag_question`, `nightwatch_check_invariants`, `nightwatch_dispute_finding`) accepts an optional `"repo"` path argument, exposes tightened schema descriptions, and supports disputing both Layer 1 findings and active Layer 2 `layer2-audit` verdicts.
- **Post-Run Briefing & Resolution Engine (`nightwatch briefing --deep`):** Optionally executes Layer 2 audit and runtime/mutation probes, ranks deduplicated findings by `severity × blast_radius`, exports Markdown (with Obsidian frontmatter & `[[Wikilinks]]`), locks approved ADRs / allowlists into `.nightwatch/invariants.toml`, and blocks allowlisting `invariant-tamper` or `probe-test-failure`.

## Installation

```bash
cargo install --path .
```

Or build a release binary directly:

```bash
cargo build --release
# Binary is at target/release/nightwatch
```

Verify installation:

```bash
nightwatch --version
```

## MCP Setup

Register `nightwatch` as a stdio MCP server with your coding agent:

### Antigravity CLI (`agy`)

```bash
agy mcp add nightwatch -- nightwatch mcp
```

### Claude Code

```bash
claude mcp add nightwatch -- nightwatch mcp
```

## Daily / Overnight Workflow

### 1. Initialize invariants & Git hooks (once per repo)

```bash
nightwatch init --hooks
git add .nightwatch/invariants.toml
git commit --no-verify -m "chore: initialize nightwatch invariants (#12)"
```

> **Note:** Committing `.nightwatch/invariants.toml` before starting a run ensures `base_sha` contains your rules.

### 2. Start a scoped run before launching an autonomous agent

```bash
nightwatch run start --issue "#12"
```

During the run, `nightwatch` auto-resumes on the same worktree + branch across agent restarts, context compactions, and Git hook invocations. Inspect progress anytime with:

```bash
nightwatch status
nightwatch scan --staged
```

### 3. Review the Post-Run Briefing (and optional Layer 2 / Probe deep checks)

```bash
# Run isolated Layer 2 adversarial audit explicitly
nightwatch audit --fail-on-findings

# Run disposable-worktree tests and AST mutation probes (or check flakiness with --flaky)
nightwatch probe --fail-on-findings
nightwatch probe --flaky 5 --fail-on-findings

# Generate token-efficient AST repo map, body-elided file shrink, or compact session handoff
nightwatch map --max-files 200 --write .git/nightwatch/repo-map.md
nightwatch shrink src/main.rs
nightwatch handoff --next "Finish integration tests"

# Terminal / Markdown briefing (add --deep to run audit + probes when configured)
nightwatch briefing --deep

# Export directly to an Obsidian vault with YAML frontmatter and [[Wikilinks]]
nightwatch briefing --deep --obsidian --export ~/Notes/05-Sessions/nightwatch-briefing.md
```

Disputed findings are pinned at the top under `## Disputed Findings`, followed by blast-radius-ranked `## Hard Violations`, `## Layer 2 Adversarial Verdicts`, `### Runtime & Mutation Probes`, `## Open Questions`, `## Assumptions` (`[undisclosed]` + `[logged]`), and `## Structural Slop`.

### 4. Resolve items, lock ADRs, and queue fixes

List pending briefing item IDs:

```bash
nightwatch resolve
```

Apply resolutions non-interactively (combine any flags in a single command):

```bash
nightwatch resolve \
  --approve qst-0123456789ab --note "Keep 24h session expiry" \
  --dismiss nw-fedcba987654 --reason "Vault client encrypts before write" \
  --reject nw-112233445566 --instruction "Fail closed in catch block" \
  --fix-out ./fix-plan.md \
  --close
```

- `--approve <ID> --note "..."` appends an advisory ADR (`[[decisions]]`) to `.nightwatch/invariants.toml`.
- `--dismiss <ID> --reason "..."` appends a scoped `(rule_id, file, symbol)` suppression (`[[allowlist]]`) to `.nightwatch/invariants.toml` (`invariant-tamper` is never allowlistable).
- `--reject <ID> --instruction "..."` writes a concise, actionable `fix-plan.md` inside the run directory (or `--fix-out <PATH>`) ready to hand back to Claude Code or `agy`.
- `--close` closes the active run cleanly.

Review `git diff .nightwatch/invariants.toml` to verify only intended decisions/allowlists changed, then commit `.nightwatch/invariants.toml` so future runs automatically surface them from `base_sha`:

```bash
git diff .nightwatch/invariants.toml
git add .nightwatch/invariants.toml
git commit --no-verify -m "chore: lock post-run nightwatch decisions (#12)"
```

## Configuration (`.nightwatch/invariants.toml`)

```toml
[commit]
warn_lines = 400
max_changed_lines = 800
warn_files = 12
max_changed_files = 25
exclude_globs = []

[tracker]
mode = "github_gitlab" # "github_gitlab" | "regex" | "local_markdown"
# pattern = "[A-Z]{2,10}-\\d+"
require_issue_ref = true

[scope]
protected_paths = []

[rules]
enable_orphan_exports = false

[layer2]
enabled = false
max_slices = 8
concurrency = 4
timeout_secs = 60
max_context_bytes = 12288
run_on_pre_commit = false
risk_paths = []

[probes]
# setup_command = "cmake -B build"
setup_timeout_secs = 300
# test_command = "cmake --build build && ctest --test-dir build --output-on-failure"
timeout_secs = 120
enable_mutation = false
max_mutants = 5
link_paths = []
exclude_globs = []
```

### User-Local Layer 2 Config (`~/.config/nightwatch/config.toml` or `$NIGHTWATCH_CONFIG_PATH`)

Keep provider choices and API keys outside repositories (`NIGHTWATCH_L2_*` env vars override file values):

```toml
[layer2]
provider = "cli" # "none" | "cli" | "openai" | "anthropic" | "gemini"

[layer2.cli]
command = "claude"
args = ["-p", "--output-format", "text"]

[layer2.http]
# api_key = "..." # or use NIGHTWATCH_L2_API_KEY
model = "gpt-4o-mini"
```

## Architecture & Docs

- **v2 Design Spec:** [docs/superpowers/specs/2026-12-15-nightwatch-v2-design.md](./docs/superpowers/specs/2026-12-15-nightwatch-v2-design.md)
- **v2 Implementation Plan:** [docs/superpowers/plans/2026-12-15-nightwatch-v2.md](./docs/superpowers/plans/2026-12-15-nightwatch-v2.md)
- **Layer 1 Language Extensibility:** Implement `adapter::LanguageAdapter` in `src/adapters/`.
- **Layer 2 Verification:** `verifier::{CliSliceVerifier, HttpSliceVerifier, SliceVerifier}` consuming `verifier::HighRiskSlice`.
