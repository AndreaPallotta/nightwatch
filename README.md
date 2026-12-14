# nightwatch

Autonomous AI coding-agent verification, commit-hygiene, and assumption-governance CLI & MCP server written in Rust.

`nightwatch` runs *alongside* Claude Code, Antigravity CLI (`agy`), and Codex during long unattended runs—enforcing small, issue-linked commits, catching silent catastrophic assumptions and weakened tests deterministically via Tree-sitter, and producing a concise post-run briefing whose decisions lock into `.nightwatch/invariants.toml`.

## Docs
- **Design Spec:** [docs/superpowers/specs/2026-12-14-nightwatch-design.md](./docs/superpowers/specs/2026-12-14-nightwatch-design.md)
- **v1 Implementation Plan:** [docs/superpowers/plans/2026-12-14-nightwatch-v1.md](./docs/superpowers/plans/2026-12-14-nightwatch-v1.md)
- **Milestones & Issues:** `gh issue list`
