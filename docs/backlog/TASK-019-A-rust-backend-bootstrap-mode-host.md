# TASK-019-A — Rust backend bootstrap and mode host

**Status:** `DONE`  
**Created:** 2026-02-24  
**Updated:** 2026-02-25

## Raw Request

> ok, rewrite backend in rust

## Refined Description

**Scope:**
- Create a Rust backend workspace with a single executable.
- Implement `MODE` based startup dispatch compatible with current mode names.
- Implement `business-api` HTTP host that:
  - exposes health endpoint
  - serves static files from `wwwroot`
  - falls back to `index.html` for non-api routes
  - Start non-business modes on a shared auxiliary HTTP host with `GET /healthz`.

**Non-goals:**
- No endpoint-by-endpoint business parity in this subtask.
- No compose cutover yet.

**Impacted UCs:** Code-derived startup/runtime boot flow and frontend delivery flow.
**Impacted BR/WF:** Startup mode selection via `MODE`, static delivery fallback behavior.
**Dependencies:** TASK-019 parent
**Risks / Open Questions:** Full worker parity remains no-op in this slice and is validated by mode startup + smoke tests.

## Estimation

**Level:** `LOW`  
**Justification:** Isolated bootstrap layer with no business logic migration.

## Speck Reference

`docs/specks/SDD-019-rust-backend-bootstrap-mode-host.md`
