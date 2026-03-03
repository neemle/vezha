# SDD-028-A — Keycloak-only customer auth zone contract

**Impacted UCs:** UC-001  
**Impacted BR/WF:** BR-001, BR-006, WF-001

## Scope / Non-goals

**Scope:**
- Validate and preserve OIDC-only login/refresh delegation.
- Preserve disabled local registration behavior (`/api/auth/register` returns provider-managed error).

**Non-goals:**
- No Keycloak provisioning automation.
- No frontend auth UX redesign.

## Acceptance Criteria

- AC-1: Login flow remains OIDC delegated (no local password hash verification path for primary auth).
- AC-2: Refresh flow remains OIDC delegated.
- AC-3: Register endpoint does not enable local password registration.

## Security Acceptance Criteria (mandatory)

- SEC-1: No endpoint change introduces local password-auth bypass.
- SEC-2: Protected endpoints still require bearer token validation.
- SEC-3: Admin-route authorization gate remains intact.

## Failure Modes / Error Mapping

| Condition | Outcome |
|---|---|
| Client attempts local register | `400` with provider-managed registration message |
| Missing/invalid bearer token | `401` |
| Non-admin caller on admin route | `403` |

## Test Matrix (mandatory)

| AC/SEC | Unit | Integration | Curl Dev | Curl Prod API | Manual |
|---|---|---|---|---|---|
| AC-1 | ✅ | ✅ | ✅ | ✅ | ✅ |
| AC-2 | ✅ | ✅ | ✅ | ✅ | ✅ |
| AC-3 | ✅ | ✅ | ✅ | ✅ | ✅ |
| SEC-1 | ✅ | ✅ | ✅ | ✅ | ✅ |
| SEC-2 | ✅ | ✅ | ✅ | ✅ | ✅ |
| SEC-3 | ✅ | ✅ | ✅ | ✅ | ✅ |
