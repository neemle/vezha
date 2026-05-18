# TASK-042-B - Add compound index on metric_samples (server_id, metric_key, recorded_at DESC)

**Type:** TASK
**Entry Mode:** CODE_FIRST
**User Mode:** EXPERT
**Guided Flow Stage:** VERIFY
**Status:** IN PROGRESS
**Complexity:** EASY
**Parent:** TASK-042
**Created:** 2026-05-15  **Updated:** 2026-05-15

## Raw Request
> (Sub-task of TASK-042) Add a compound index so per-server, per-metric reads stop scanning full hypertable chunks.

## Refined Description

Currently `metric_samples` has only the hypertable's implicit time partitioning on `recorded_at`. Readers (`get_historical_metrics`, `prometheus scrape`, `incident snapshot`) all filter by `server_id = $1` (+ often `metric_key = $2`) and rely on chunk pruning by time, then scan the chunk for the matching server. On 3-day chunks this is ~25 M rows scanned per chunk.

**Change:**
```sql
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ms_server_metric_time
  ON metric_samples (server_id, metric_key, recorded_at DESC);
```

Add the same statement to `init_metrics_schema` in `rust-backend/.../main.rs:2260+` so fresh installs get it. For existing prod, run the CONCURRENTLY variant manually (or let migrator rerun the IF NOT EXISTS path).

**Compression interaction:** TimescaleDB indexes don't exist on compressed chunks — they live on the uncompressed hypertable and on uncompressed chunks. Compressed chunks are still scanned with the `segmentby (server_id, metric_key)` clause already configured (main.rs:2276), which gives the same effect. So this index primarily helps the **recent (uncompressed)** chunks, which is where alert_eval and live UI both spend their time.

**Acceptance:**
- AC-1: `EXPLAIN ANALYZE` on `SELECT … FROM metric_samples WHERE server_id = '<uuid>' AND metric_key = 'cpu.total_pct' AND recorded_at > NOW() - INTERVAL '5 minutes'` uses the new index on uncompressed chunks (look for `Index Scan using idx_ms_server_metric_time`).
- AC-2: Same query latency p50 < 50 ms on prod with the index (down from currently TBD).
- AC-3: Disk size growth ≤ 200 MB (index on 193 M rows ≈ 5–10 GB raw; with TimescaleDB chunk-level indexes on uncompressed only — much smaller).

**Non-goals:** Other indexes; rebuilding compressed chunks; changing segmentby clause.

## Lifecycle
| Stage | Status |
|---|---|
| CLARIFICATION | DONE |
| ESTIMATION | DONE — EASY |
| DESIGN | DONE |
| BACKEND | PENDING |
| TESTING | PENDING — EXPLAIN check before/after |
| POST_AUDIT | PENDING |

## Speck
Inline.

## Git Flow
**Branch:** task/TASK-042-B-metric-samples-index (planned)
