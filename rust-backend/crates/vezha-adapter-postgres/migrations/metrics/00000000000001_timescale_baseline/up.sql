
CREATE TABLE IF NOT EXISTS metric_samples (
    server_id TEXT NOT NULL,
    metric_key TEXT NOT NULL,
    metric_value DOUBLE PRECISION NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    labels_json TEXT NOT NULL DEFAULT ''
);
-- Convert to hypertable if not already (idempotent).
-- Requires no PRIMARY KEY on id column — partitioning uses recorded_at.
SELECT create_hypertable('metric_samples', 'recorded_at',
    chunk_time_interval => INTERVAL '6 hours',
    if_not_exists => TRUE);
-- create_hypertable only sets the interval at creation time, so existing
-- deployments need this too. 6h chunks (was 1 day) shrink the always-hot
-- uncompressed window: at ~3.7 GB/day of ingest, day-sized chunks kept up
-- to 2 days (~6 GB) raw at all times.
SELECT set_chunk_time_interval('metric_samples', INTERVAL '6 hours');

-- Compound index (server_id, metric_key, recorded_at DESC), added in
-- TASK-042-B. It is exact for only two queries on the raw table: the
-- incident snapshot (alert_eval.rs, copy_metric_snapshots: server and
-- key equal, recorded_at inside the cooldown, ORDER BY recorded_at) and
-- the incident detail (server and key equal, recorded_at BETWEEN). It is
-- NOT the dominant access pattern: every historical chart reads the
-- metric_samples_1m aggregate, not this table. The per-server Prometheus
-- reads can use its server_id prefix, but on PostgreSQL 18 the planner
-- prefers the time-only index for short windows (a btree skip scan could
-- also serve them from this index alone); the DELETE by server uses only
-- the server_id prefix. The MIN/MAX(recorded_at) probe of the range
-- query is not an end-point probe on this index: for a server with rows
-- the time-only index is used, for a server without rows the planner may
-- pick this one, and dropping it is safe only after VEZHA-31 D8(a)
-- bounds the raw leg (see the TESTING.md section). The default
-- recorded_at index that create_hypertable adds serves the time-only
-- predicates. Compressed
-- chunks are served by compress_segmentby = (server_id, metric_key)
-- below, so the index costs space only on the uncompressed chunks.
-- Its size and use have not been measured: see the section
-- "VEZHA-14 index decision and measurement recipe" in
-- rust-backend/TESTING.md.
-- End state: decided by VEZHA-31 (decision D9: after TimescaleDB is
-- dropped the raw table keeps a BRIN index on recorded_at only, and
-- VEZHA-14 closes as the drop of this index). Until the VEZHA-31
-- production cutover this index stays.
-- Do NOT add or change an index in this script. It is applied by one
-- batch_execute with no BEGIN and no lock, only by migrate and by the
-- alert-evaluator start, and CREATE INDEX CONCURRENTLY cannot run inside
-- it. A change needs an explicit migrate step or an owner-run
-- CONCURRENTLY runbook, decided together with VEZHA-31.
CREATE INDEX IF NOT EXISTS idx_metric_samples_server_metric_time
    ON metric_samples (server_id, metric_key, recorded_at DESC);

-- TimescaleDB native compression (segments by server+metric, ordered by time)
ALTER TABLE metric_samples SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'server_id,metric_key',
    timescaledb.compress_orderby = 'recorded_at'
);
SELECT add_compression_policy('metric_samples', INTERVAL '1 day', if_not_exists => TRUE);

-- 7-day retention policy (automatic chunk drop)
SELECT add_retention_policy('metric_samples', INTERVAL '7 days', if_not_exists => TRUE);

-- Continuous aggregate: pre-bucketed 1-minute samples for fast
-- historical chart rendering (TASK-042-C). Refreshes every 5 minutes.
-- This view is MATERIALIZED-ONLY: it does NOT union the recent raw rows
-- (real-time aggregation is OFF). The statement below sets no
-- `timescaledb.materialized_only`, so the version's default applies, and
-- since TimescaleDB 2.13 that default is `true` (before it was `false`,
-- which is where an older version of this comment came from; BUG-005
-- records the live value). A chart therefore lags the raw table by up to
-- the 5-minute schedule plus the 1-minute end_offset below; the readers
-- that need the freshest edge add the raw table themselves
-- (METRICS_RANGE_SQL). Decision (VEZHA-2): stay materialized-only,
-- it is the cheaper mode (no raw scan on every read) and the lag is
-- acceptable for historical charts. To check what a deployment runs:
--   SELECT view_name, materialized_only
--     FROM timescaledb_information.continuous_aggregates
-- (this comment changes no SQL: the statement is exactly as it was)
CREATE MATERIALIZED VIEW IF NOT EXISTS metric_samples_1m
    WITH (timescaledb.continuous) AS
    SELECT time_bucket('1 minute', recorded_at) AS bucket,
           server_id,
           metric_key,
           labels_json,
           AVG(metric_value) AS avg_val,
           MIN(metric_value) AS min_val,
           MAX(metric_value) AS max_val,
           COUNT(*) AS sample_count
      FROM metric_samples
     GROUP BY bucket, server_id, metric_key, labels_json
    WITH NO DATA;

-- start_offset is the window re-materialised on every run. 7 days meant
-- re-aggregating a week every 5 minutes (wasted CPU) AND it forced
-- compress_after >= 7 days, since compressing inside the refresh window
-- makes the refresh decompress/recompress chunks. 12 hours is ample for
-- real-time telemetry and tolerates a 12h job outage; longer gaps are
-- recoverable via refresh_continuous_aggregate() while the raw data is
-- still inside its 7-day retention.
SELECT add_continuous_aggregate_policy('metric_samples_1m',
    start_offset      => INTERVAL '12 hours',
    end_offset        => INTERVAL '1 minute',
    schedule_interval => INTERVAL '5 minutes',
    if_not_exists     => TRUE);

-- The CAGG needs its OWN compression + retention policies (BUG-005).
-- The raw hypertable drops at 7 days, but a continuous aggregate is a
-- separate hypertable: without these it accumulates 1-minute buckets
-- forever, uncompressed. On prod it reached 12 GB — larger than the
-- 8.9 GB raw table it summarises — and filled the disk.
-- Keeping 90 days of compressed 1-minute history is the whole point of
-- the aggregate (raw data only survives 7 days) and costs ~1 GB.
ALTER MATERIALIZED VIEW metric_samples_1m SET (timescaledb.compress = true);
-- Must stay > the refresh start_offset above (12h), otherwise the refresh
-- job fights the compression job over the same chunks.
SELECT add_compression_policy('metric_samples_1m',
    compress_after => INTERVAL '1 day',
    if_not_exists  => TRUE);
SELECT add_retention_policy('metric_samples_1m',
    drop_after    => INTERVAL '90 days',
    if_not_exists => TRUE);
