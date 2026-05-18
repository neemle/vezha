# TASK-042-C - Add metric_samples_1m continuous aggregate; switch historical view to it

**Type:** TASK
**Entry Mode:** CODE_FIRST
**User Mode:** EXPERT
**Guided Flow Stage:** VERIFY
**Status:** IN PROGRESS
**Complexity:** ABOVE_EASY
**Parent:** TASK-042
**Created:** 2026-05-15  **Updated:** 2026-05-15

## Raw Request
> (Sub-task of TASK-042) Pre-aggregate metric_samples into 1-minute buckets so historical chart queries don't do a raw GROUP BY over millions of rows per request.

## Refined Description

Currently `get_historical_metrics` (`rust-backend/.../main.rs:11220`) and `stream_historical_metrics` (same file ~11376) build buckets at query time:

```sql
SELECT date_trunc('hour', recorded_at) + EXTRACT(MINUTE FROM recorded_at)::int / $4 * INTERVAL ...,
       metric_key, AVG(metric_value), MIN, MAX
FROM metric_samples
WHERE server_id = $1 AND recorded_at >= $2 AND recorded_at <= $3
GROUP BY bucket, metric_key
```

On 3-day chunks of ~25 M rows each, a 7-day chart range scans and aggregates ~175 M rows per request. After compression that's chunk decompression on read.

**Change:**

1. Migration adding CAGG:
   ```sql
   CREATE MATERIALIZED VIEW metric_samples_1m
     WITH (timescaledb.continuous) AS
     SELECT time_bucket('1 minute', recorded_at) AS bucket,
            server_id, metric_key, labels_json,
            AVG(metric_value) AS avg_val,
            MIN(metric_value) AS min_val,
            MAX(metric_value) AS max_val,
            COUNT(*) AS sample_count
       FROM metric_samples
      GROUP BY bucket, server_id, metric_key, labels_json
     WITH NO DATA;

   SELECT add_continuous_aggregate_policy('metric_samples_1m',
     start_offset => INTERVAL '7 days',
     end_offset   => INTERVAL '1 minute',
     schedule_interval => INTERVAL '5 minutes');
   ```

2. Rewrite the bucket SQL in `get_historical_metrics` to read from `metric_samples_1m` when requested bucket interval ≥ 1 minute. For sub-minute requests (rare — live view uses Redis, not historical endpoint), fall back to raw `metric_samples`.

3. Real-time data: TimescaleDB CAGG's real-time aggregation feature unions materialised data with recent raw rows automatically. Verify it's on (`timescaledb.materialized_only = false`, default).

**Acceptance:**
- AC-1: `metric_samples_1m` exists with policy refreshing every 5 minutes.
- AC-2: Historical chart for 24 h range responds in p95 < 200 ms (down from currently TBD).
- AC-3: For 7 d range, p95 < 1 s.
- AC-4: Values returned match (within FP epsilon) the raw GROUP BY query for any range — diff-test against a sample (cluster, server, metric).
- AC-5: Sub-minute requested bucket size still works via raw fallback.

**Non-goals:** Hourly / daily rollups (can be added later if needed); replacing Prometheus scrape endpoints (those want raw data); CAGG over labels_json variants (labels are part of GROUP BY key, so already covered).

**Risks:**
- Storage: CAGG materialisation table itself. At 1-minute granularity × 3 servers × 30 metrics × ~25 days = ~3.2 M rows — small.
- First materialisation on prod will scan all existing chunks (one-time cost, watch CPU).
- Real-time aggregation behaviour with compressed chunks: CAGG can read from compressed chunks but slower. Verify after deploy.

## Lifecycle
| Stage | Status |
|---|---|
| CLARIFICATION | DONE |
| ESTIMATION | DONE — ABOVE_EASY |
| DESIGN | DONE |
| BACKEND | PENDING |
| TESTING | PENDING — diff vs raw + latency measurement |
| POST_AUDIT | PENDING |

## Speck
SDD-TASK-042-C-continuous-aggregate.md (to be written before BUILD)

## Git Flow
**Branch:** task/TASK-042-C-continuous-aggregate (planned)
