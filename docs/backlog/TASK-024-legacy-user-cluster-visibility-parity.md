# TASK-024 — Restore legacy user/cluster visibility parity after Rust migration

**Status:** `DONE`  
**Created:** 2026-02-25  
**Updated:** 2026-02-25

## Raw Request

> i don't see clusters that were before migration to rust

## Refined Description

**Scope:**
- Investigate and fix post-migration data visibility regression where pre-existing clusters are not visible through Rust-authenticated users.
- Ensure legacy `.NET` users/customers are represented in Rust auth store (`app_users`) so old owners can authenticate and access pre-existing clusters.
- Preserve compatibility for legacy password hashes stored in `users.password_hash`.

**Non-goals:**
- No frontend changes.
- No redesign of cluster authorization model.

**Impacted UCs:** UC-001, UC-002  
**Impacted BR/WF:** BR-001, BR-003 / WF-001, WF-002  
**Dependencies:** TASK-020, TASK-023  
**Risks / Open Questions:** Need careful migration to avoid overwriting newer `app_users` records while importing missing legacy users.

## Estimation

**Level:** `LOW`  
**Justification:** Focused backend migration/parity fix in Rust backend with targeted auth/DB compatibility logic and regression validation.

## Speck Reference

`docs/specks/SDD-024-legacy-user-cluster-visibility-parity.md`

## Completion Notes

- Added startup parity sync to import missing legacy `users/customers` into `app_users`.
- Added collision reconciliation for legacy/app user ID mismatches by email to restore ownership-based cluster visibility.
- Added legacy PBKDF2 password compatibility (`users.password_hash` format) and safe verification fallback.
- Added legacy `cluster_access_grants` support in DB authorization checks.
- Verified with backend unit tests and full curl suite (`159` passed, `0` failed).
