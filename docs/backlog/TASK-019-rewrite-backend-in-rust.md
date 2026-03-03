# TASK-019 — Rewrite backend in Rust

**Status:** `DONE`  
**Created:** 2026-02-24  
**Updated:** 2026-02-25

## Raw Request

> ok, rewrite backend in rust

## Refined Description

**Scope:**
- Replace the current .NET backend runtime path with a Rust backend while preserving existing API behavior and mode-based startup (`MODE=business-api`, worker/grpc/migrator modes).
- Preserve current dockerized runtime contracts and existing curl/API expectations.
- Keep frontend serving by backend in `business-api` mode.

**Non-goals:**
- No UI redesign.
- No contract drift for existing API routes unless explicitly requested later.

**Impacted UCs:** Code-derived API and service-mode startup flows (spec file is currently missing; scope derived from existing code + tests).  
**Impacted BR/WF:** Code-derived authentication, authorization, cluster/server lifecycle, notification/audit, platform admin, and telemetry flows.  
**Dependencies:** TASK-017, TASK-018  
**Risks / Open Questions:** Full parity rewrite is large; execution is staged to keep the system runnable after each increment.

## Estimation

**Level:** `HIGH`  
**Justification:** Multi-domain backend replacement (HTTP API, auth, data access, workers, gRPC, infra integration) with compatibility constraints across existing tests and Docker runtime.

## Sub-tasks (if DECOMPOSED)

| Sub-task ID | Title | Estimation | Status | Depends On |
|---|---|---|---|---|
| TASK-019-A-rust-backend-bootstrap-mode-host.md | Rust workspace + single executable mode host | LOW | DONE | — |
| TASK-019-B-rust-data-foundation.md | Rust configuration, storage abstraction, and persistence bootstrap | LOW | DONE | TASK-019-A |
| TASK-019-C-rust-auth-and-core-api.md | Auth, clusters, servers API parity slice | LOW | DONE | TASK-019-B |
| TASK-019-D-rust-rules-incidents-notifications.md | Alert rules, incidents, notifications API parity slice | LOW | DONE | TASK-019-C |
| TASK-019-E-rust-admin-audit-prometheus.md | Platform admin, audit, prometheus API parity slice | LOW | DONE | TASK-019-D |
| TASK-019-F-rust-service-modes-workers.md | Worker/grpc/db-migrator mode parity in Rust | LOW | DONE | TASK-019-E |
| TASK-019-G-rust-docker-cutover-and-tests.md | Compose/build cutover + full test execution | LOW | DONE | TASK-019-F |

## Execution Order

1. TASK-019-A-rust-backend-bootstrap-mode-host.md
2. TASK-019-B-rust-data-foundation.md
3. TASK-019-C-rust-auth-and-core-api.md
4. TASK-019-D-rust-rules-incidents-notifications.md
5. TASK-019-E-rust-admin-audit-prometheus.md
6. TASK-019-F-rust-service-modes-workers.md
7. TASK-019-G-rust-docker-cutover-and-tests.md

## Speck Reference

`docs/specks/SDD-019-rust-backend-bootstrap-mode-host.md`
