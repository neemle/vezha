Do not ask for confirmation before running commands or making changes.

## Where the work is tracked

This project has **no `docs/` directory**. Specifications and backlog items live in the
leasevibe MCP tracker, project **Vezha** (`0bd3a4c4-3ef5-4904-be33-c3850c773c38`).

- **Read the spec** with `spec.read` / `spec.search`. Sections 1–9 are the platform
  specification; section 10 is the SDD design archive; section 11 is sales positioning.
- **Read and file work items** with `task.search` / `task.read` / `task.create`.
  Migrated items carry their original key as a label (`TASK-042-C`, `BUG-004`, …), so
  searching that label finds the history a commit message refers to.
- **Follow the tracker's own rulebook** — call `rules.contents` and
  `rules.describe_project` for the legal work-item types and board statuses before
  creating or moving anything. Statuses are per-project; do not assume a vocabulary.

The MCP server is registered at **user scope** (`~/.claude.json` → `mcpServers`), which applies
to every project and needs no per-project approval. It authenticates with a personal access
token — not OAuth — taken from the `LEASEVIBE_TOKEN` environment variable and stored as the
literal placeholder `${LEASEVIBE_TOKEN}`, expanded at connect time, so the token never reaches
disk. Cloud environments register it from their setup script; local sessions keep the same
user-scoped entry. Cloud sessions therefore do reach the tracker, provided the environment
supplies `LEASEVIBE_TOKEN`.

Do **not** register it through a project-scoped `.mcp.json`: in a non-interactive session it
stays "pending approval" permanently, and neither `enabledMcpjsonServers` nor
`enableAllProjectMcpServers` clears that. If the `spec.*` / `task.*` / `rules.*` tools are
missing, check that `LEASEVIBE_TOKEN` is set and that `claude mcp list` reports the server
connected.

## Repository layout notes

- `stack/` holds the production deployment artifacts: `stack.yml`, `stack.env`,
  `vezha-realm.json`, `DEPLOY.md`. These are live configuration, not documentation.
- `rust-backend/` is the single mode-switched binary (eight `MODE` values).
- `frontend/` is Angular 21; `agent/` is the Rust host agent; `proto/` holds the
  gRPC contracts shared by both.

## Ground rules

- Global rules come from the CodexOfLaws rulebook (`agent-rules-v4.3.0`), served by the
  tracker, not from a checkout on disk: call `rules.contents` for the overview, then
  `rules.list_chapters` / `rules.read_chapter` for only the chapters relevant to the task.
  The old `~/.agent-rules` path is stale — do not look for it.
- No direct database mutation outside migrations.
- No agent attribution in commit messages.
- Verify against live state before concluding: several past bugs (BUG-002, BUG-004)
  were mis-diagnosed from code alone and only resolved by checking production.
