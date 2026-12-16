# nightwatch

Autonomous AI coding-agent verification, commit-hygiene, and assumption-governance CLI & MCP server written in Rust.

`nightwatch` runs *alongside* Claude Code, Antigravity CLI (`agy`), and Codex during long unattended runs—enforcing small, issue-linked commits, catching silent catastrophic assumptions and weakened tests deterministically via Tree-sitter, and producing a concise Post-Run Briefing whose decisions lock into `.nightwatch/invariants.toml`.

## Features (v1)

- **Tamper-resistant invariant loading:** Analyzers always read `.nightwatch/invariants.toml` from the run's pinned `base_sha` (never the working tree) and flag any modification to `.nightwatch/invariants.toml` as a non-disputable `Critical` (`invariant-tamper`) finding.
- **External `flock`-safe run store:** Mutable run metadata, JSONL assumption/question/dispute ledgers, `briefing.md`, and `fix-plan.md` live outside the repo under `~/.local/share/nightwatch/` (or `$NIGHTWATCH_DATA_DIR`), auto-resumed per worktree + branch.
- **Commit hygiene & pluggable trackers:** Enforces configurable line/file caps and issue/task linkage across GitHub/GitLab (`#123`), regex trackers (`PROJ-42`), and local Markdown task files via `pre-commit` and `commit-msg` hooks.
- **Pluggable `LanguageAdapter` analyzers:** Tree-sitter security-flow, test-integrity, undisclosed-assumption, and structural-slop checks for **TypeScript/JavaScript** and **Rust**, plus language-agnostic baseline guards (protected paths, deleted test files, dependency diffs, secret literals).
- **5-tool stdio MCP server (`nightwatch mcp`):**
  - `nightwatch_list_invariants` — returns locked advisory ADRs, commit caps, tracker rules, allowlists, and hard rules from `base_sha`.
  - `nightwatch_log_assumption` — records non-blocking implementation assumptions in the external run ledger.
  - `nightwatch_flag_question` — flags open design/security questions for post-run review.
  - `nightwatch_check_invariants` — runs deterministic verification against staged or working-tree changes.
  - `nightwatch_dispute_finding` — overnight escape hatch that unblocks only the exact `(rule_id, file, symbol)` triple and pins the dispute to the top of the Post-Run Briefing.
- **Post-Run Briefing & Resolution Engine:** Ranks deduplicated findings by `severity × blast_radius`, exports Markdown (with optional Obsidian frontmatter & `[[Wikilinks]]`), locks approved ADRs / scoped allowlists into `.nightwatch/invariants.toml`, and emits concise `fix-plan.md` prompts.
- **Layer 2 (v2) Extension Seam:** `verifier::SliceVerifier` trait accepting an isolated `HighRiskSlice` (diff hunk + AST context + active invariants, **zero** coding-agent conversation transcript) for future adversarial LLM auditors and runtime/mutation probes.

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

### 3. Review the Post-Run Briefing

```bash
# Terminal / Markdown briefing
nightwatch briefing

# Export directly to an Obsidian vault with YAML frontmatter and [[Wikilinks]]
nightwatch briefing --obsidian --export ~/Notes/05-Sessions/nightwatch-briefing.md
```

Disputed findings are pinned at the top under `## Disputed Findings`, followed by blast-radius-ranked `## Hard Violations`, `## Open Questions`, `## Assumptions` (`[undisclosed]` + `[logged]`), and `## Structural Slop`.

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
```

## Architecture & Docs

- **Design Spec:** [docs/superpowers/specs/2026-12-14-nightwatch-design.md](./docs/superpowers/specs/2026-12-14-nightwatch-design.md)
- **v1 Implementation Plan:** [docs/superpowers/plans/2026-12-14-nightwatch-v1.md](./docs/superpowers/plans/2026-12-14-nightwatch-v1.md)
- **Layer 1 Language Extensibility:** Implement `adapter::LanguageAdapter` in `src/adapters/`.
- **Layer 2 Verification Seam (v2):** Implement `verifier::SliceVerifier` consuming `verifier::HighRiskSlice`.
