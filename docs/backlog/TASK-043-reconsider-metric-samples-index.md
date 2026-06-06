# TASK-043 - Reconsider / narrow the metric_samples composite index

**Type:** TASK
**Entry Mode:** CODE_FIRST
**User Mode:** EXPERT
**Guided Flow Stage:** CLARIFICATION
**Status:** REFINED
**Complexity:** ABOVE_EASY
**Audit Type:** N/A
**Scan Depth:** N/A
**Audit Scope:** N/A
**Business Rule Conflict Check:** NO_CONFLICT
**Created:** 2026-06-07  **Updated:** 2026-06-07

## Raw Request
> (From the BUG-004 adversarial audit) The TASK-042-B index `idx_metric_samples_server_metric_time (server_id, metric_key, recorded_at DESC)` is ~940MB per uncompressed chunk (~20% of chunk size) with near-zero query coverage now that historical reads go through the metric_samples_1m CAGG.

## Refined Description

**Findings from the BUG-004 audit (adversarially verified):**
- TASK-042-B's original premise — "per-server queries scan whole uncompressed chunks" — was largely invalidated by TASK-042-C, which moved historical reads onto the `metric_samples_1m` continuous aggregate. The raw `metric_samples` table is now read mainly by the incident-snapshot query (`alert_eval.rs` ~755, <10/day) and a few prometheus/range queries that don't use the full `(server_id, metric_key, recorded_at)` composite.
- On **compressed** chunks the btree is redundant with `compress_segmentby = (server_id, metric_key)`.
- On **uncompressed** chunks it costs ~940MB each (bounded to the 1–2 chunks inside the `compress_after=1day` window, ~1.9GB total) and competes with the compression job.

**This was a SECONDARY amplifier of the disk-full incident, not the root cause** (root cause = worker starvation, fixed in BUG-004). No urgency.

**Scope:** Evaluate via `EXPLAIN` which raw-table queries actually benefit from the index, then either:
- (a) replace with narrower `(server_id, recorded_at DESC)` — keeps incident-snapshot performance, drops the metric_key column and ~part of the size; or
- (b) drop entirely from `METRICS_SCHEMA_SQL` if no raw query meaningfully benefits; or
- (c) keep but document why.

**Non-goals:** Touching prod live (index rebuild on a live hypertable risks the multi-minute CREATE INDEX hang we already hit; do it as a planned migration). CAGG changes.

**Impacted UCs:** UC-016 (Historical Metrics). **Impacted BR/WF:** none.
**Dependencies:** Builds on BUG-004 (worker fix) being deployed first.
**Risks:** Index DDL on a large hypertable; schedule during low traffic, and TimescaleDB does not support CONCURRENTLY on hypertables — use a per-chunk approach or accept the brief lock.
**Expected Code Change:** YES (METRICS_SCHEMA_SQL) **Documentation Recovery Required:** NO

## Lifecycle Coverage Map

| Stage | Status | Notes |
|---|---|---|
| CLARIFICATION | DONE | Audit-sourced; query coverage analysis pending EXPLAIN |
| ESTIMATION | DONE | ABOVE_EASY |
| DECOMPOSITION | N/A | |
| DESIGN | PENDING | Pick (a)/(b)/(c) after EXPLAIN on prod raw-table queries |
| BACKEND | PENDING | |
| TESTING | PENDING | EXPLAIN before/after on incident-snapshot + prometheus queries |
| POST_AUDIT | PENDING | |

## Estimation
**Complexity:** ABOVE_EASY
**Justification:** One schema change + EXPLAIN validation + a careful prod migration of a large-hypertable index.

## Git Flow
**Branch:** task/TASK-043-metric-samples-index (planned)
**Merged:** NO

## Audit
**Notes:** Sourced from BUG-004 audit workflow (8 confirmed findings). Severity MINOR — deferred, not an incident driver.
