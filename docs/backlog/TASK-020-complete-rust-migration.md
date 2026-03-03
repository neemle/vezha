# TASK-020 — Complete Rust backend migration parity

**Status:** `DONE`  
**Created:** 2026-02-25  
**Updated:** 2026-02-25

## Raw Request

> create a task (if not done) to finish migration and follow it

## Refined Description

**Scope:**
- Finish migration from .NET backend runtime behavior to Rust across API runtime, db-migrator/seed flow, and service-mode behavior.
- Remove placeholder/no-op backend behavior that currently masks unfinished migration areas.
- Keep existing API contract compatibility validated by curl tests and production image checks.

**Non-goals:**
- No new business features beyond parity with current behavior.
- No UI redesign.

**Impacted UCs:** Code-derived auth, clusters, servers, alert-rules, incidents, notifications, audit, platform-admin, prometheus, and mode startup flows (spec file is currently missing).  
**Impacted BR/WF:** Startup mode routing by `MODE`, auth/authorization invariants, operational migrator/seed workflow.  
**Dependencies:** TASK-019  
**Risks / Open Questions:** Full parity requires replacing in-memory behavior and no-op modes with infrastructure-backed behavior.

## Estimation

**Level:** `HIGH`  
**Justification:** Migration completion spans multiple layers (runtime, persistence, workers, infra, decommissioning old backend) and requires broad verification.

## Sub-tasks (if DECOMPOSED)

| Sub-task ID | Title | Estimation | Status | Depends On |
|---|---|---|---|---|
| TASK-020-A-rust-db-migrator-and-seed-parity.md | Replace Rust db-migrator/seed no-op with real Postgres migrations + seeding | LOW | DONE | — |
| TASK-020-B-rust-persistence-auth-clusters-servers.md | Move auth/clusters/servers from in-memory store to persistent storage | LOW | DONE | TASK-020-A |
| TASK-020-C-rust-persistence-rules-incidents-notifications-admin.md | Move remaining business domains from in-memory to persistent storage | LOW | DONE | TASK-020-B |
| TASK-020-D-rust-worker-mode-parity.md | Implement non-business service mode runtime parity beyond placeholder host | LOW | DONE | TASK-020-C |
| TASK-020-E-remove-dotnet-backend-path.md | Remove obsolete .NET backend runtime/build path | LOW | DONE | TASK-020-D |
| TASK-020-F-final-gates-and-doc-sync.md | Run full gates and sync backlog/speck status for migration completion | LOW | DONE | TASK-020-E |

## Execution Order

1. TASK-020-A-rust-db-migrator-and-seed-parity.md
2. TASK-020-B-rust-persistence-auth-clusters-servers.md
3. TASK-020-C-rust-persistence-rules-incidents-notifications-admin.md
4. TASK-020-D-rust-worker-mode-parity.md
5. TASK-020-E-remove-dotnet-backend-path.md
6. TASK-020-F-final-gates-and-doc-sync.md

## Speck Reference

`docs/specks/SDD-020-A-rust-db-migrator-and-seed-parity.md`  
`docs/specks/SDD-020-B-rust-persistence-auth-clusters-servers.md`  
`docs/specks/SDD-020-C-rust-persistence-rules-incidents-notifications-admin.md`  
`docs/specks/SDD-020-D-rust-worker-mode-parity.md`  
`docs/specks/SDD-020-E-remove-dotnet-backend-path.md`  
`docs/specks/SDD-020-F-final-gates-and-doc-sync.md`

## Completion Notes

- Rust worker-mode host parity is implemented with mode-specific startup preflight and alias-compatible mode resolution.
- Active .NET backend build/runtime documentation path was removed from primary build/test flow (`Dockerfile.tests`, `README`).
- Final gates passed for migration closure:
  - Rust unit tests
  - Containerized test-runner gate
  - Dev compose curl suite (`159/159`)
  - Optimized production image build
  - Production compose curl suite (`159/159`)
