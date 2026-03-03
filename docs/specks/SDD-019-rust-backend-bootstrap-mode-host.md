# SDD-019 — Rust backend bootstrap with MODE host and static serving

**Impacted UCs:** Code-derived mode startup and frontend static delivery flow  
**Impacted BR/WF:** `MODE` startup routing and SPA fallback behavior

## Scope / Non-goals

**Scope:**
- Add Rust backend workspace and executable entrypoint.
- Add `MODE` selector with explicit support list and auxiliary mode host for non-business modes.
- Implement `MODE=business-api` HTTP host with:
  - `GET /healthz`
  - static serving from `wwwroot`
  - SPA fallback to `index.html` for non-`/api`, non-internal routes.

**Non-goals:**
- No full API business logic migration.
- No production compose replacement in this slice.

## Acceptance Criteria

- AC-1: Repository includes buildable Rust backend workspace.
- AC-2: `MODE` dispatch works for all configured mode names; unknown values fail fast.
- AC-3: `MODE=business-api` starts an HTTP server and returns `200` on `/healthz`.
- AC-4: Static files are served from `wwwroot` and fallback serves `index.html`.

## Security Acceptance Criteria (mandatory)

- SEC-1: Fallback does not intercept `/api` or internal endpoints.
- SEC-2: Unknown `MODE` values do not silently default; startup exits with explicit error.

## Failure Modes / Error Mapping

| Condition | Outcome |
|---|---|
| Unknown MODE | Startup error with supported modes listed |
| Missing `wwwroot/index.html` | Static fallback disabled, no crash |

## Test Matrix (mandatory)

| AC/SEC | Build | Unit | Integration | Curl Dev | Curl Prod |
|---|---|---|---|---|---|
| AC-1 | ✅ | ⬜ | ⬜ | ⬜ | ⬜ |
| AC-2 | ✅ | ✅ | ⬜ | ⬜ | ⬜ |
| AC-3 | ✅ | ⬜ | ✅ | ⬜ | ⬜ |
| AC-4 | ✅ | ⬜ | ✅ | ⬜ | ⬜ |
| SEC-1 | ⬜ | ✅ | ✅ | ⬜ | ⬜ |
| SEC-2 | ✅ | ✅ | ⬜ | ⬜ | ⬜ |
