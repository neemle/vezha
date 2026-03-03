# TASK-020-C — Rust persistence for rules, incidents, notifications, admin, and audit

**Status:** `DONE`  
**Created:** 2026-02-25  
**Updated:** 2026-02-25

## Raw Request

> create a task (if not done) to finish migration and follow it

## Refined Description

**Scope:**
- Replace in-memory storage for alert-rules, incidents/events, notification channels/telegram links, geo blocks, and admin user settings.
- Persist audit list source and prometheus ownership checks through DB-backed data.

**Non-goals:**
- No worker mode parity in this slice.

**Impacted UCs:** Code-derived alerting, incidents, notifications, audit, platform-admin, prometheus flows.  
**Impacted BR/WF:** Admin authorization invariants and notification/audit persistence expectations.  
**Dependencies:** TASK-020-B

## Estimation

**Level:** `LOW`  
**Justification:** Limited to remaining API domains after TASK-020-B persistence foundation.

## Speck Reference

`docs/specks/SDD-020-C-rust-persistence-rules-incidents-notifications-admin.md`

## Completion Notes

- Alert-rules CRUD/list endpoints now use Postgres in DB mode, with compatibility for legacy `FLOAT8` thresholds and existing status/body contracts.
- Incidents, incident events access checks, and cluster audit listing now read from Postgres in DB mode (including legacy-schema-safe projections).
- Notification channels CRUD/list now persist through Postgres in DB mode with legacy schema compatibility (`config` jsonb, `verified` required, missing `created_at`).
- Platform-admin geo blocks and user license/pause/IP-policy updates now persist in Postgres; legacy `users/customers` sync remains enforced where needed.
- Validation run:
  - `cargo test --manifest-path rust-backend/Cargo.toml` passed.
  - `docker compose --profile test up --build --force-recreate --abort-on-container-exit --exit-code-from curl-tests curl-tests` passed (`159/159`).
  - `./scripts/build-prod-image.sh vezha-prod-rust:latest` passed.
  - `VEZHA_PROD_IMAGE=vezha-prod-rust:latest docker compose -f docker-compose.prod.yml --profile test up --force-recreate --abort-on-container-exit --exit-code-from curl-tests curl-tests` passed (`159/159`).
