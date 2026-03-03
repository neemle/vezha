# TASK-020-D — Rust worker mode parity

**Status:** `DONE`  
**Created:** 2026-02-25  
**Updated:** 2026-02-25

## Raw Request

> create a task (if not done) to finish migration and follow it

## Refined Description

**Scope:**
- Replace auxiliary placeholder mode host behavior with functional parity for non-business modes (`enrollment`, `ingress`, `live-view`, `alert-evaluator`, `notifications`, `audit-export`).
- Ensure mode-specific startup behavior is operationally meaningful and not no-op.

**Non-goals:**
- No new product features beyond parity.

**Impacted UCs:** Code-derived operational/service-mode workflows.  
**Impacted BR/WF:** Mode-selection and background processing invariants.  
**Dependencies:** TASK-020-C

## Estimation

**Level:** `LOW`  
**Justification:** Isolated mode-by-mode replacement once persistence parity exists.

## Speck Reference

`docs/specks/SDD-020-D-rust-worker-mode-parity.md`

## Completion Notes

- Replaced placeholder auxiliary mode root response with mode-specific structured runtime metadata.
- Added mode startup preflight checks for required env vars and required DB connectivity/migration bootstrap by mode.
- Added `/readyz` endpoint for non-business modes and improved startup logging with mode check results.
- Implemented mode alias parity for `MODE` and fallback to `SERVICE_NAME` aliases (`businessapi`, `liveview`, `vezha.<mode>`, etc.).
- Added Rust unit tests for mode alias parsing and worker-mode profile dependency mapping.
