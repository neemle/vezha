# SDD-023 — Rust platform-admin route parity (backend-only)

**Impacted UCs:** UC-004, UC-005, UC-006  
**Impacted BR/WF:** BR-001, BR-002, BR-005 / WF-004

## Scope / Non-goals

**Scope:**
- Add missing Rust endpoints used by current frontend admin pages:
  - `GET /api/platform-admin/users`
  - `GET /api/platform-admin/clusters`
  - websocket `GET /api/platform-admin/dashboard`
- Accept JWT from websocket query parameter (`?token=`) for dashboard route, while preserving bearer-header support for existing HTTP endpoints.
- Keep response field names aligned with frontend models (`licenseLevel`, `ownerEmail`, `serversByLicense`, etc.).

**Non-goals:**
- No frontend changes.
- No broad API redesign or migration of unrelated endpoints.

## Acceptance Criteria

- AC-1: Admin users can call `GET /api/platform-admin/users` and receive `200` with expected shape.
- AC-2: Admin users can call `GET /api/platform-admin/clusters` and receive `200` with expected shape.
- AC-3: Admin dashboard websocket upgrades successfully for admin token and emits valid snapshot payloads.
- AC-4: Playwright admin-flow audit no longer reports deterministic console errors caused by `404` on these routes.

## Security Acceptance Criteria (mandatory)

- SEC-1: Non-admin access to added platform-admin endpoints returns `403`.
- SEC-2: Missing/invalid/expired tokens are rejected (`401`) for HTTP and WS paths.
- SEC-3: WS auth parsing does not widen trust boundaries (token must pass existing JWT validation and subject/user lookup).

## Failure Modes / Error Mapping

| Condition | Outcome |
|---|---|
| Missing bearer token (HTTP) | `401` |
| Missing token query for WS | `401` |
| Invalid/expired token | `401` |
| Non-admin user | `403` |
| Non-WS request to dashboard route | `400` |
| Backend DB/storage failure | `500` with API error body |

## Test Matrix (mandatory)

| AC/SEC | Build | Unit | Curl Dev | UI Audit |
|---|---|---|---|---|
| AC-1 | ✅ | ✅ | ✅ | ✅ |
| AC-2 | ✅ | ✅ | ✅ | ✅ |
| AC-3 | ✅ | ✅ | ✅ | ✅ |
| AC-4 | ✅ | ⬜ | ⬜ | ✅ |
| SEC-1 | ✅ | ✅ | ✅ | ✅ |
| SEC-2 | ✅ | ✅ | ✅ | ✅ |
| SEC-3 | ✅ | ✅ | ✅ | ✅ |
