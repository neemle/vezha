# TASK-031 — Keycloak-Based Role Management (Remove Bootstrap Admin)

**Status:** `IN PROGRESS`
**Created:** 2026-02-25
**Updated:** 2026-02-25

## Raw Request

> Implement keycloak-based role management: new users default to "customer" role (already true), platform admins can promote/demote users via app UI, the first platform admin is created from the Keycloak admin page (app detects the platform-admin Keycloak realm role on first login), and remove the bootstrap admin seed entirely.

## Refined Description

**Scope:**
- Add `platform-admin` realm role to Keycloak realm JSON
- Add protocol mapper so `realm_access.roles` appears in access tokens
- Assign `platform-admin` role to seeded admin user in Keycloak
- Add `has_keycloak_admin_role()` helper to decode JWT payload and check for `platform-admin` realm role
- On first login (new user creation), set `is_admin` from Keycloak role; existing users keep their DB value
- Remove `seed_platform_admin()` and `seed_platform_admin_db()` functions and their callers
- Add `PUT /api/platform-admin/users/{user_id}/role` endpoint for admin role toggle
- Add `is_platform_admin` field to `AdminUserResponse`, `UserLicenseResponse`, and `CustomerRowResponse`
- Add Role column to admin-customers UI component with toggle action
- Remove `ADMIN_EMAIL`/`ADMIN_PASSWORD` env vars

**Non-goals:**
- No Keycloak admin console changes beyond realm JSON
- No changes to authentication flow itself
- No unit/integration/curl/UI test changes (separate follow-up task)

**Impacted UCs:** UC-001, UC-003
**Impacted BR/WF:** BR-001, BR-002
**Dependencies:** TASK-026
**Risks / Open Questions:** None — straightforward extension of existing OIDC integration.

## Estimation

**Level:** `LOW`
**Justification:** Well-scoped change across a few files with clear patterns to follow. Touches backend auth path, one new endpoint, and minor frontend additions.

## Speck Reference

`docs/specks/SDD-031-keycloak-role-management.md`
