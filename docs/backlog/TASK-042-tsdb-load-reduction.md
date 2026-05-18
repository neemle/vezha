# TASK-042 - Reduce TimescaleDB + alert-evaluator footprint on 8 GB host

**Type:** TASK
**Entry Mode:** CODE_FIRST
**User Mode:** EXPERT
**Guided Flow Stage:** PLAN_READY
**Status:** DECOMPOSED
**Complexity:** MEDIUM
**Audit Type:** N/A
**Scan Depth:** N/A
**Audit Scope:** N/A
**Business Rule Conflict Check:** NO_CONFLICT
**Conflict Resolution Reference:** N/A
**Created:** 2026-05-15  **Updated:** 2026-05-15

## Raw Request
> Production vezha.io (4c/8GB): TimescaleDB eats 2 GB RAM (27%) + 43% CPU, alert-evaluator 31% CPU. Tune Postgres + alert_eval + add index + continuous aggregate + fix retention bug — without migrating to Parquet/DuckDB yet.

## Refined Description

Five independent fixes addressing the load profile confirmed live on 2026-05-15. None change agent contract, schema-breaking surfaces, or migrate data. All can ship in any order; A is lowest-risk first.

**Scope:**
- A: Postgres / TimescaleDB tuning (shared_buffers, workers, maintenance_work_mem).
- B: Compound index `(server_id, metric_key, recorded_at DESC)` on `metric_samples`.
- C: Continuous aggregate `metric_samples_1m` + switch `get_historical_metrics` and streaming variant to it.
- D: Batched INSERT in `alert_eval::write_metrics` (multi-row VALUES per telemetry message).
- E: Remove broken `retention cleanup` DELETE in `alert_eval` (TSDB native retention policy already does this).

**Non-goals:** Parquet+DuckDB migration (TASK-043 if needed after measuring); deadpool-postgres pool refactor (separate TASK); alert_eval ring buffer (TASK-041).

**Impacted UCs:** UC-016 (Historical Metrics View), UC-008 (Alert rules).
**Impacted BR/WF:** None changed.
**Architecture Decision:** No topology change.
**Dependencies:** None.
**Expected combined outcome:** ~1.6 GB RAM freed, TSDB CPU ~43% → ~15%, alert-evaluator CPU ~31% → ~10%.

## Sub-tasks

| Sub-task ID | Title | Complexity | Status | Depends On |
|---|---|---|---|---|
| TASK-042-A-postgres-tuning | Lower shared_buffers + workers in compose / postgres conf | EASY | READY | — |
| TASK-042-B-metric-samples-index | Add `(server_id, metric_key, recorded_at DESC)` index | EASY | READY | — |
| TASK-042-C-continuous-aggregate | `metric_samples_1m` CAGG + read-path switch | ABOVE_EASY | READY | B (recommended) |
| TASK-042-D-batched-insert | Multi-row INSERT in `alert_eval::write_metrics` | ABOVE_EASY | READY | — |
| TASK-042-E-remove-broken-retention-delete | Drop the `INTERVAL` cleanup path | EASY | READY | — |

## Execution Order

Recommended single-step-at-a-time with measurement after each (the whole point is to attribute the gain):

1. **A** — config-only, instant effect, no rebuild. Measure RAM/CPU before/after.
2. **E** — one-line code change, removes hourly warning noise and a useless query.
3. **B** — single SQL migration, immediate read-latency benefit.
4. **D** — small Rust change, biggest expected alert-evaluator CPU drop.
5. **C** — adds CAGG infra + read path switch. Biggest UX win on historical charts.

Each sub-task ships as its own commit + push so production can be measured between steps.

## Lifecycle Coverage Map

| Stage | Status | Notes |
|---|---|---|
| CLARIFICATION | DONE | Confirmed via live SSH + code trace on 2026-05-15 |
| ESTIMATION | DONE | MEDIUM parent, all leaves EASY / ABOVE_EASY |
| DECOMPOSITION | DONE | Five sibling sub-tasks |
| DESIGN | DONE | Specs land per sub-task |
| FRONTEND | N/A | Backend + infra only |
| BACKEND | PENDING | Per sub-task |
| TESTING | PENDING | Per sub-task |
| POST_AUDIT | PENDING | Single audit after all five merge |

## Guided Flow Machine

**Current Guided Stage:** PLAN_READY
**Next Guided Stage:** BUILD (per sub-task)
**Current Blockers:** None

## Estimation
**Complexity:** MEDIUM (parent — must decompose)
**Justification:** Five distinct surfaces (docker-compose, SQL migration, CAGG + read path, Rust write path, Rust cleanup removal). Each leaf is individually trivial; combined they cross schema, infra, and code so a parent grouping is warranted for sequencing and measurement.

## Speck Reference
Each sub-task gets its own speck on `READY`.

## Git Flow
**Branch:** one branch per sub-task; merged independently.
**Commits:** (planned)
**Merged:** NO

## Audit
**Audit Summary:** N/A — pending sub-task completion
**Notes:** Measurement after each step is the deliverable evidence. Recording RAM/CPU before/after each cutover in the sub-task's Audit section.
