# TASK-023 — Rust platform-admin route parity (backend-only)

**Status:** `DONE`  
**Created:** 2026-02-25  
**Updated:** 2026-02-25

## Raw Request

> many errors in js console. check with playwrite
>
> well, since you replaced the backend, i think you should not touch the frontend

## Refined Description

**Scope:**
- Keep frontend untouched.
- Fix backend parity gaps causing admin-page runtime console errors after Rust migration.
- Implement missing platform-admin endpoints required by existing frontend contracts:
  - `GET /api/platform-admin/users`
  - `GET /api/platform-admin/clusters`
  - websocket `GET /api/platform-admin/dashboard` with token-based auth support for browser WS query token.
- Preserve existing auth/authorization invariants and response contracts currently consumed by frontend.

**Non-goals:**
- No frontend code changes.
- No broad redesign of admin APIs outside immediate compatibility surface.

**Impacted UCs:** UC-004, UC-005, UC-006  
**Impacted BR/WF:** BR-001, BR-002, BR-005 / WF-004  
**Dependencies:** TASK-020, TASK-022  
**Risks / Open Questions:** Some legacy license-management endpoints used by optional UI actions may still be incomplete; this task prioritizes routes causing deterministic page-load/runtime errors.

## Estimation

**Level:** `LOW`  
**Justification:** Focused backend route additions and websocket auth/stream handling within a single Rust service file, plus targeted verification.

## Speck Reference

`docs/specks/SDD-023-rust-platform-admin-route-parity-no-frontend-changes.md`

## Completion Notes

- Implemented backend-only Rust parity routes and handlers:
  - `GET /api/platform-admin/users`
  - `GET /api/platform-admin/clusters`
  - `GET /api/platform-admin/customers/{customerId}/licenses`
  - websocket `GET /api/platform-admin/dashboard`
- Added websocket token query auth support (`?token=...`) while preserving bearer-token auth behavior and admin guard checks.
- Extended JWT access-token claims to include frontend-expected fields (`email`, `is_platform_admin`, `token_type`, `iat`) without frontend code changes.
- Validation run:
  - `cargo test --manifest-path rust-backend/Cargo.toml` passed.
  - `docker compose --profile test up --build --force-recreate --abort-on-container-exit --exit-code-from curl-tests curl-tests` passed (`159/159`).
  - Playwright admin audit against `http://localhost:5100`:
    - platform-admin HTTP errors: `0` (no more backend 404s in audited admin flow).
    - remaining page errors are frontend icon runtime errors (`<svg> tag not found`), outside backend scope under this task.
