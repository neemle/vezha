Do not ask for confirmation before running commands or making changes.

See `CLAUDE.md` for where this project's specification and backlog live — they are in
the leasevibe MCP tracker (project **Vezha**, `0bd3a4c4-3ef5-4904-be33-c3850c773c38`),
not in the repository. There is no `docs/` directory.

Global rules come from the CodexOfLaws rulebook at `~/.agent-rules`.

<!-- agent-rules:begin -->
## Agent Rules Reference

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
