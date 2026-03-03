# TASK-025 — Keycloak OIDC auth delegation (no local password security)

**Status:** `DONE`  
**Created:** 2026-02-25  
**Updated:** 2026-02-25

## Raw Request

> well, for all that hashes... just move to keycloak oidc. no need to handle the password security on our side at all

## Refined Description

**Scope:**
- Add OIDC mode for Rust `business-api` authentication using Keycloak-compatible endpoints.
- Delegate login/refresh token issuance to OIDC provider.
- Validate bearer tokens via OIDC `userinfo` endpoint and map identity to `app_users` by email.
- Keep cluster/user authorization behavior intact by syncing/creating `app_users` records for OIDC users.

**Non-goals:**
- No frontend rewrite.
- No Keycloak realm provisioning automation in this task.
- No removal of legacy local auth mode fallback when OIDC env is absent.

**Impacted UCs:** UC-001, UC-002  
**Impacted BR/WF:** BR-001, BR-003, BR-006 / WF-001, WF-002  
**Dependencies:** TASK-024  
**Risks / Open Questions:** OIDC mode requires provider email claim for user mapping and cluster ownership parity.

## Estimation

**Level:** `LOW`  
**Justification:** Focused backend auth/provider integration with compatibility fallback and regression validation.

## Speck Reference

`docs/specks/SDD-025-keycloak-oidc-auth-delegation.md`

## Completion Notes

- Added OIDC mode toggle via `OIDC_ISSUER_URL` + `OIDC_CLIENT_ID` (with optional endpoint overrides).
- Delegated `/api/auth/login` and `/api/auth/refresh` token exchange to OIDC provider in OIDC mode.
- Added bearer token validation through OIDC `userinfo` endpoint and mapped identities to `app_users` by email.
- Added automatic legacy-user hydration by email from `users/customers` when OIDC-authenticated user is missing in `app_users`.
- Kept local auth flow as fallback when OIDC env is absent to preserve existing tests/dev flow.
- Added compose/env passthrough for OIDC variables in dev and prod compose files.
- Verified non-OIDC regression suite: Rust unit tests green and curl suite `159/159` green.
