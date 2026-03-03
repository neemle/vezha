# TASK-020-B — Rust persistence for auth, clusters, and servers

**Status:** `DONE`  
**Created:** 2026-02-25  
**Updated:** 2026-02-25

## Raw Request

> create a task (if not done) to finish migration and follow it

## Refined Description

**Scope:**
- Replace in-memory storage for auth, token sessions, clusters, memberships, servers, and OTP data with persistent storage.
- Preserve current API contracts and status-code behavior.

**Non-goals:**
- No migration of alert-rules/incidents/notifications/audit/admin in this slice.

**Impacted UCs:** Code-derived auth + cluster/server flows.  
**Impacted BR/WF:** Ownership/membership authorization, token lifecycle, OTP generation flow.  
**Dependencies:** TASK-020-A

## Estimation

**Level:** `LOW`  
**Justification:** Focused domain migration limited to auth and cluster/server aggregates.

## Speck Reference

`docs/specks/SDD-020-B-rust-persistence-auth-clusters-servers.md`

## Completion Notes

- Auth, clusters, servers, and OTP endpoints now use Postgres when business DB connection is configured.
- Refresh-token lifecycle moved to DB-backed storage with token rotation preserved.
- Compatibility sync added for legacy schema paths (`users/customers`) to keep cluster ownership FK behavior working.
- In-memory store is hydrated/synchronized for still-unmigrated domains to keep current contracts green.
- Validation run:
  - `cargo test --manifest-path rust-backend/Cargo.toml` passed.
  - `docker compose --profile test up --build --abort-on-container-exit --exit-code-from curl-tests curl-tests` passed (`159/159`).
  - `./scripts/build-prod-image.sh vezha-prod-rust:latest` succeeded.
  - `VEZHA_PROD_IMAGE=vezha-prod-rust:latest docker compose -f docker-compose.prod.yml --profile test up --abort-on-container-exit --exit-code-from curl-tests curl-tests` passed (`159/159`).
