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

The MCP server is configured in the project-scoped `.mcp.json` (token from the
`LEASEVIBE_PAT` environment variable); a session that does not have that variable has no
tracker access.

## Repository layout notes

- `stack/` holds the production deployment artifacts: `stack.yml`, `stack.env`,
  `vezha-realm.json`, `DEPLOY.md`. These are live configuration, not documentation.
- `rust-backend/` is the single mode-switched binary (eight `MODE` values).
- `frontend/` is Angular 21; `agent/` is the Rust host agent; `proto/` holds the
  gRPC contracts shared by both.

## Ground rules

- Global rules come from the LeaseVibe rulebook served by the MCP (see the managed block
  below): call `rules.contents`, then read only the chapters relevant to the task.
- No direct database mutation outside migrations.
- No agent attribution in commit messages.
- Verify against live state before concluding: several past bugs (BUG-002, BUG-004)
  were mis-diagnosed from code alone and only resolved by checking production.

<!-- agent-rules:begin -->
## Claude Rules Reference

<!-- adoption-authorization: governed=false->true ref=user-authorization -->
<!-- adoption-authorization: rules_backend_mode=file->mcp ref=user-authorization -->

```yaml
adoption-pin:
  governed: true
  default_user_mode: GUIDED
  default_target: PRODUCT
  project_class: standalone
  rules_backend_mode: mcp
```

Governed by the LeaseVibe rulebook, served by the MCP (project-scoped `.mcp.json`; the token comes from the `LEASEVIBE_PAT` environment variable and is never committed). Tracker project: **Vezha** `0bd3a4c4-3ef5-4904-be33-c3850c773c38`. This replaces the retired `~/.agent-rules` clone: ignore any older line that points there. `default_method` is deliberately absent (the METHOD axis belongs to the user, 0.20).

Read order (`rules_backend_mode: mcp`): `rules.contents` -> `rules.list_chapters` / `rules.read_chapter` -> `rules.search` -> `rules.list_skills` / `rules.get_skill`.

Operating rules: consume the lawbook through the MCP (the active version, 6.2); if it is unreachable, fall back to a committed copy as a temporary floor or FAIL CLOSED (6.3). Collaboration mode precedence: explicit instruction -> backlog item -> `default_user_mode` above -> GUIDED. Keep this block short and reference-based - never copy the lawbook. Repo-specific instructions stay OUTSIDE this block. Durable working knowledge goes to the MCP `memory.*` tools and is read back before it is relied on; no memory goes to a local file, and that store is a carrier, never an authority (0.14). The hooks under `.claude/hooks` are built on this machine from the MCP-served contracts (rulebook 10005.1), wired in `.claude/settings.json`, and are not committed.
<!-- agent-rules:end -->

## Governance notes (outside the managed block)

- **Hooks are machine-local.** The hook scripts under `.claude/hooks/` are gitignored and are built on each host from the MCP-served contracts (rulebook 10005.1); no executable is committed. `.claude/settings.json` (the hook wiring) IS committed. `.claude/settings.local.json` (a per-machine allow-list) is gitignored and not committed. A fresh clone, a worktree-rooted session or a cloud session therefore has the wiring but not the scripts, and the CRR-3 guard is silently absent there until the hooks are rebuilt (steps in `rust-backend/TESTING.md`, section "VEZHA-28 / VEZHA-195 hygiene and runbook").
- **Pin reading on this host.** The pin above says `rules_backend_mode: mcp`, but this host has no real YAML parser (a hand-rolled reader is forbidden), so a conforming reader here resolves `rules_backend_mode` to FILE and 803 to ENABLED (the fail-safe readings): the pin is declared and authorized, not resolver-verified. Installing a parser is a host action and has not been done.
- **Destructive-action guard: accepted residuals of rulebook 4.8.** The CRR-3 guard does not catch a bare `git checkout` of the working tree (checkout of a dot path) or `git switch --discard-changes`, `git worktree remove --force`, `find` with `-delete`, interpreter deletes (Python `shutil.rmtree`, Node `fs.rmSync`), `Get-ChildItem | Remove-Item` without `-Recurse`, `docker rm` (forced or plain, and `docker container rm`), `git switch -f` / `--force` (the synonym of `--discard-changes`), `git reset --keep` / `--merge`, `git push --mirror` (it can delete remote refs), `Remove-Item` / `del` of a named file, `rm` of named files, and `git restore --staged --worktree` (the `--staged` lookahead of the guard lets it through although it discards the working-tree copy). They are accepted for a limited time under a waiver (rulebook 5.3.3; expiry 2027-02-23; the record is in `rust-backend/TESTING.md`, section "VEZHA-28 / VEZHA-195 hygiene and runbook", and is to be posted on VEZHA-28 by the orchestrator): they are compensated by the agent brief (it forbids them by name; the brief is not in this repository, so the repository cannot verify that) and by review of the diff, `git status` and `git worktree list` at hand-back, NOT by the hook.
- **Rollback (6.6.3.2).** De-adoption is the USER's change (6.6.3.2 makes every pin field the user's to set; an agent changing it on its own initiative is a forbidden action, 0.15): the user sets `governed: false` in the pin through a NEW commit, or tells the agent to do exactly that; never delete the managed block (a governed history without a pin fails bootstrap closed) and never rewrite pushed history (CRR-3): revert by new commits. Removing the PreToolUse entries from `.claude/settings.json` unwires the CRR-3 guard; that is a user decision.
- **MCP configuration.** The project `.mcp.json` is the source (the token is `${LEASEVIBE_PAT}` from the environment). A user-level leasevibe entry in `~/.claude.json` duplicates it and may be removed by the user; no agent edits that file.
