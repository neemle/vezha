# TASK-020-F — Final migration gates and documentation sync

**Status:** `DONE`  
**Created:** 2026-02-25  
**Updated:** 2026-02-25

## Raw Request

> create a task (if not done) to finish migration and follow it

## Refined Description

**Scope:**
- Run final build/test/image gates for migrated Rust backend path.
- Update backlog/speck statuses and migration notes to DONE where applicable.

**Non-goals:**
- No feature work.

**Impacted UCs:** Code-derived all backend/runtime flows as validation targets.  
**Impacted BR/WF:** Release readiness and verification workflow.
**Dependencies:** TASK-020-E

## Estimation

**Level:** `LOW`  
**Justification:** Verification + documentation pass only.

## Speck Reference

`docs/specks/SDD-020-F-final-gates-and-doc-sync.md`

## Completion Notes

- Validation completed:
  - `cargo test --manifest-path rust-backend/Cargo.toml` passed.
  - `docker compose --profile test run --build --rm test-runner` passed.
  - `docker compose --profile test up --build --force-recreate --abort-on-container-exit --exit-code-from curl-tests curl-tests` passed (`159/159`).
  - `./scripts/build-prod-image.sh vezha-prod-rust:latest` passed.
  - `VEZHA_PROD_IMAGE=vezha-prod-rust:latest docker compose -f docker-compose.prod.yml --profile test up --force-recreate --abort-on-container-exit --exit-code-from curl-tests curl-tests` passed (`159/159`).
- Optimized production image size (`vezha-prod-rust:latest`) measured at `2,787,154` bytes.
