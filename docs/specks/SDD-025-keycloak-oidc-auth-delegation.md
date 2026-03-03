# SDD-025 — Keycloak OIDC auth delegation

**Impacted UCs:** UC-001, UC-002  
**Impacted BR/WF:** BR-001, BR-003, BR-006 / WF-001, WF-002

## Scope / Non-goals

**Scope:**
- Implement env-driven OIDC mode in Rust backend (`OIDC_ISSUER_URL`, `OIDC_CLIENT_ID`, optional overrides).
- Delegate `/api/auth/login` and `/api/auth/refresh` token issuance to OIDC provider.
- Resolve authenticated API user via OIDC `userinfo` and map by email to `app_users`.
- Auto-provision `app_users` records from legacy `users/customers` by email when available.
- Keep local auth flow available only as fallback when OIDC is not configured.

**Non-goals:**
- Frontend OIDC redirect flow migration.
- Keycloak deployment/bootstrap automation.
- Removal of existing local-auth tests.

## Acceptance Criteria

- AC-1: With OIDC configured, backend login/refresh endpoints return provider tokens without local password verification.
- AC-2: With OIDC configured, protected API access validates bearer token through provider and resolves user by email.
- AC-3: OIDC-authenticated user can access legacy clusters under existing ownership/membership rules.
- AC-4: Without OIDC configuration, existing local auth behavior remains unchanged.

## Security Acceptance Criteria (mandatory)

- SEC-1: Backend rejects invalid/expired provider tokens with `401`.
- SEC-2: Backend does not store/verify plaintext passwords in OIDC mode.
- SEC-3: Authorization boundaries (`401/403`) for cluster and admin endpoints remain unchanged.

## Failure Modes / Error Mapping

| Condition | Outcome |
|---|---|
| OIDC enabled but missing `OIDC_CLIENT_ID` | startup fails with explicit error |
| OIDC token exchange bad credentials | `401` |
| OIDC userinfo invalid token | `401` |
| OIDC token missing email claim | `401` |
| Local register while OIDC enabled | `400` |

## Test Matrix (mandatory)

| AC/SEC | Build | Unit | Curl Dev | Manual |
|---|---|---|---|---|
| AC-1 | ✅ | ✅ | ✅ | ✅ |
| AC-2 | ✅ | ✅ | ✅ | ✅ |
| AC-3 | ✅ | ✅ | ✅ | ✅ |
| AC-4 | ✅ | ✅ | ✅ | ✅ |
| SEC-1 | ✅ | ✅ | ✅ | ✅ |
| SEC-2 | ✅ | ✅ | ✅ | ✅ |
| SEC-3 | ✅ | ✅ | ✅ | ✅ |
