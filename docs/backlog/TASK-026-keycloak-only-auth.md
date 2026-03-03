# TASK-026 — Remove local auth and enforce Keycloak-only authentication

**Status:** `DONE`  
**Created:** 2026-02-25  
**Updated:** 2026-02-25

## Raw Request

> throw away local auth. move completely to keycloak

## Refined Description

**Scope:**
- Remove local auth fallback from Rust `business-api` and require OIDC configuration at startup.
- Keep `/api/auth/login` and `/api/auth/refresh` as Keycloak token delegation only.
- Disable local registration path (`/api/auth/register`) permanently.
- Validate protected API bearer tokens through OIDC userinfo only.
- Expose Swagger UI routes only when production flag is false (`PRODUCTION=false`, legacy `PRODUNCTION=false`, and lowercase `produnction=false`).
- Add Keycloak runtime bootstrap to `docker-compose.yml` and `docker-compose.prod.yml` with seeded realm/users for test parity.
- Refactor curl tests to run against Keycloak-only auth behavior.

**Non-goals:**
- No frontend route/component redesign.
- No custom password hashing/verification implementation for local auth.

**Impacted UCs:** UC-001, UC-002, UC-003, UC-004, UC-005, UC-006  
**Impacted BR/WF:** BR-001, BR-002, BR-003, BR-005, BR-006 / WF-001, WF-002, WF-003, WF-004  
**Dependencies:** TASK-025  
**Risks / Open Questions:** Keycloak seed data must contain at least one admin user and standard users to preserve existing curl flow coverage.

## Estimation

**Level:** `MEDIUM`  
**Justification:** Requires coordinated backend auth refactor, runtime infrastructure updates (Keycloak bootstrap), and broad curl test updates while preserving authorization behavior.

## Speck Reference

`docs/specks/SDD-026-keycloak-only-auth.md`

## Completion Notes

- Local auth fallback removed from Rust business API (`register` disabled, login/refresh delegated to OIDC).
- Protected bearer validation uses OIDC userinfo only.
- Swagger UI exposure is gated by non-production env and supports `PRODUCTION`, `PRODUNCTION`, and `produnction` forms.
- Compose dev/prod stacks include Keycloak bootstrap and pass curl test suites in dev and production image modes.
