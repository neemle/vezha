# SDD-026 — Keycloak-only auth enforcement

**Impacted UCs:** UC-001, UC-002, UC-003, UC-004, UC-005, UC-006  
**Impacted BR/WF:** BR-001, BR-002, BR-003, BR-005, BR-006 / WF-001, WF-002, WF-003, WF-004

## Scope / Non-goals

**Scope:**
- Make OIDC mandatory for Rust `business-api` startup.
- Remove local password/JWT auth branches from `/api/auth/login`, `/api/auth/refresh`, and protected API bearer validation.
- Keep `/api/auth/register` endpoint non-operational (provider-managed registration).
- Gate Swagger UI endpoint exposure by `PRODUCTION`/`PRODUNCTION` env (`false` => enabled, `true` => disabled).
- Add Keycloak service + realm import for local/dev/prod compose stacks.
- Keep cluster/admin authorization semantics unchanged after user resolution by OIDC email mapping.
- Update curl auth flow to Keycloak-only credentials and ID resolution.

**Non-goals:**
- Frontend OIDC redirect redesign.
- Keycloak HA/production hardening beyond existing compose scope.

## Acceptance Criteria

- AC-1: `business-api` fails startup if required OIDC configuration is missing.
- AC-2: `/api/auth/login` and `/api/auth/refresh` only use OIDC token endpoints; no local password verification occurs.
- AC-3: `/api/auth/register` does not create local users and returns deterministic provider-managed error.
- AC-4: Protected APIs accept valid Keycloak tokens and preserve existing `401/403` authorization boundaries.
- AC-5: Dev and prod compose files can run curl tests against a Keycloak-backed stack without local auth fallback.
- AC-6: `/swagger` and `/swagger/v1/swagger.json` are served only when `PRODUCTION=false`.

## Security Acceptance Criteria (mandatory)

- SEC-1: Invalid/expired/malformed bearer tokens are rejected with `401`.
- SEC-2: Backend does not authenticate users via locally stored password data.
- SEC-3: Admin-only endpoints remain inaccessible to non-admin users (`403`).

## Failure Modes / Error Mapping

| Condition | Outcome |
|---|---|
| Missing required OIDC env | startup failure with explicit error |
| Invalid Keycloak credentials on login | `401` |
| Invalid refresh token on refresh | `401` |
| Register request in Keycloak-only mode | `400` |
| Access token missing required email claim | `401` |

## Test Matrix (mandatory)

| AC/SEC | Build | Unit | Curl Dev | Curl Prod | Manual |
|---|---|---|---|---|---|
| AC-1 | ✅ | ✅ | ✅ | ✅ | ✅ |
| AC-2 | ✅ | ✅ | ✅ | ✅ | ✅ |
| AC-3 | ✅ | ✅ | ✅ | ✅ | ✅ |
| AC-4 | ✅ | ✅ | ✅ | ✅ | ✅ |
| AC-5 | ✅ | ⬜ | ✅ | ✅ | ✅ |
| SEC-1 | ✅ | ✅ | ✅ | ✅ | ✅ |
| SEC-2 | ✅ | ✅ | ✅ | ✅ | ✅ |
| SEC-3 | ✅ | ✅ | ✅ | ✅ | ✅ |
