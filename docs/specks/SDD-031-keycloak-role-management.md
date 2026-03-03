# SDD-031 — Keycloak-Based Role Management (Remove Bootstrap Admin)

**Impacted UCs:** UC-001, UC-003
**Impacted BR/WF:** BR-001, BR-002

## Scope / Non-goals

**Scope:**
- Keycloak realm role `platform-admin` added to realm JSON with token mapper
- JWT payload inspection for role detection on first login (new user only)
- Admin endpoint to promote/demote users with self-demotion prevention
- Response DTOs extended with `isPlatformAdmin` field
- Admin customers table shows Role column with toggle
- Bootstrap admin seed removed

**Non-goals:**
- No changes to OIDC auth flow itself
- No Keycloak admin console UI changes
- No test suite updates in this task

## Acceptance Criteria

- AC-1: New OIDC users with `platform-admin` Keycloak realm role get `is_admin = true` on first login
- AC-2: New OIDC users without the role get `is_admin = false` on first login
- AC-3: Existing users keep their current `is_admin` value regardless of Keycloak roles
- AC-4: `PUT /api/platform-admin/users/{user_id}/role` toggles `is_admin` (admin-only)
- AC-5: Admin cannot demote themselves (400 error)
- AC-6: `CustomerRowResponse` includes `isPlatformAdmin` field
- AC-7: Admin customers table shows Role column with Admin/Customer tags
- AC-8: Bootstrap admin seed functions are removed
- AC-9: `ADMIN_EMAIL`/`ADMIN_PASSWORD` env vars removed from `.env`

## Security Acceptance Criteria (mandatory)

- SEC-1: Role update endpoint requires admin authentication (401/403 for non-admins)
- SEC-2: JWT payload decoding does not bypass Keycloak token validation (userinfo still called)
- SEC-3: Self-demotion prevented to avoid lockout scenarios

## Failure Modes / Error Mapping

| Scenario | API Status | Message |
|---|---|---|
| Non-admin calls role update | 403 | "platform admin role is required" |
| Admin demotes self | 400 | "cannot demote yourself" |
| User not found | 404 | "user not found" |
| Invalid user ID | 400 | "invalid UUID" |

## Test Matrix (mandatory)

| AC | Unit | Integration | Curl Dev | Base UI | UI | Curl Prod API | Prod Fullstack |
|---|---|---|---|---|---|---|---|
| AC-1 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| AC-2 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| AC-3 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| AC-4 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| AC-5 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| AC-6 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| AC-7 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| SEC-1 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| SEC-2 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |
| SEC-3 | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ |

Notes:
- Tests are deferred to a follow-up task; all cells marked ⬜ (not yet covered)
