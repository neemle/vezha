# TASK-020-A — Rust db-migrator and seed parity

**Status:** `DONE`  
**Created:** 2026-02-25  
**Updated:** 2026-02-25

## Raw Request

> create a task (if not done) to finish migration and follow it

## Refined Description

**Scope:**
- Replace Rust no-op implementations of `migrate` / `seed` commands and `MODE=db-migrator` runtime path.
- Add minimal real Postgres migration bootstrap for business + metrics databases.
- Seed platform admin user into business database using existing environment configuration.

**Non-goals:**
- No complete persistence migration of API request handling in this slice.
- No worker business logic parity for non-business modes in this slice.

**Impacted UCs:** Code-derived startup and operational lifecycle for migrator/seed.  
**Impacted BR/WF:** Database readiness workflow, admin bootstrap invariants.  
**Dependencies:** TASK-020 parent  
**Risks / Open Questions:** Existing API handlers still use in-memory store and are not switched to DB in this sub-task.

## Completion Notes

- Rust `migrate` now applies idempotent SQL bootstrap to business DB and optionally metrics DB.
- Rust `seed` now upserts platform admin user in business DB.
- `MODE=db-migrator` now executes migration flow instead of no-op.
- Production optimized image rebuilt and curl suite remains green against that image (`159/159`).

## Estimation

**Level:** `LOW`  
**Justification:** Localized changes in Rust command-path and migration/seed utility behavior.

## Speck Reference

`docs/specks/SDD-020-A-rust-db-migrator-and-seed-parity.md`
