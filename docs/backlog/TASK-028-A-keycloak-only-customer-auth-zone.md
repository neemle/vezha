# TASK-028-A — Keycloak-only customer auth zone contract

**Status:** `DONE`  
**Created:** 2026-02-25  
**Updated:** 2026-02-25

## Raw Request

> no local auth needed, move all to keycloak

## Refined Description

**Scope:**
- Keep Business API authentication strictly OIDC/Keycloak delegated for customer zone.
- Ensure local password registration is not enabled in customer API behavior.
- Preserve existing admin-zone authorization gates.

**Non-goals:**
- No new local auth flows.
- No identity-provider provisioning automation in this task.

**Impacted UCs:** UC-001  
**Impacted BR/WF:** BR-001, BR-006, WF-001  
**Dependencies:** TASK-026  
**Risks / Open Questions:** Frontend still includes register UI route, but backend correctly rejects local registration.

## Estimation

**Level:** `LOW`  
**Justification:** Audit-only task with existing runtime behavior already aligned to Keycloak-only auth.

## Speck Reference

`docs/specks/SDD-028-A-keycloak-only-customer-auth-zone.md`

## Completion Notes

- Verified Rust auth flow delegates login/refresh to OIDC provider.
- Verified `/api/auth/register` remains disabled with provider-managed message (no local password registration path).
