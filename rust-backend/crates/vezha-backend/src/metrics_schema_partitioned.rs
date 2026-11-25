//! The schema of the plain-PostgreSQL metrics database (VEZHA-31, handoff D1, D2, D9), as a NEW
//! constant that runs side by side with `METRICS_SCHEMA_SQL` (the TimescaleDB one in `main.rs`,
//! untouched): nothing applies this constant to a database yet, the migrator will once the owner
//! steps of the handoff (section 3, O3) are reached.
//!
//! * `metric_samples`: the same five columns as the hypertable, RANGE partitioned on
//!   `recorded_at`; no default partition, no btree index. The only index is a BRIN on
//!   `recorded_at` (append-only data, correlation about 1, a few KB per partition): every raw
//!   read of the backend carries a time bound, and a btree on a 36 character `server_id` costs
//!   half the heap (the lesson of VEZHA-14). Partitions are created by
//!   `metrics_partition::ensure_between`, not here.
//! * `metric_samples_1m`: the rollup, a real partitioned table with the name and the columns of
//!   the continuous aggregate it replaces, so the read sites do not change. Its primary key
//!   `(server_id, bucket, metric_key, labels_json)` leads with `server_id` (per-server range reads
//!   and `MIN/MAX(bucket)`), is the upsert key of the rollup worker, and includes the partition
//!   key as PostgreSQL requires.
//! * `metric_maintenance_state`: one row per worker with its watermark.
//!
//! Every statement is `IF NOT EXISTS`: applying it twice changes nothing.

#![allow(dead_code)] // applied by a later slice (the migrator); see rust-backend/TESTING.md

pub(crate) const PARTITIONED_METRICS_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS metric_samples (
    server_id TEXT NOT NULL,
    metric_key TEXT NOT NULL,
    metric_value DOUBLE PRECISION NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    labels_json TEXT NOT NULL DEFAULT ''
) PARTITION BY RANGE (recorded_at);

CREATE INDEX IF NOT EXISTS idx_metric_samples_recorded_at_brin
    ON metric_samples USING BRIN (recorded_at);

CREATE TABLE IF NOT EXISTS metric_samples_1m (
    bucket TIMESTAMPTZ NOT NULL,
    server_id TEXT NOT NULL,
    metric_key TEXT NOT NULL,
    labels_json TEXT NOT NULL DEFAULT '',
    avg_val DOUBLE PRECISION NOT NULL,
    min_val DOUBLE PRECISION NOT NULL,
    max_val DOUBLE PRECISION NOT NULL,
    sample_count BIGINT NOT NULL,
    PRIMARY KEY (server_id, bucket, metric_key, labels_json)
) PARTITION BY RANGE (bucket);

CREATE TABLE IF NOT EXISTS metric_maintenance_state (
    name TEXT PRIMARY KEY,
    watermark TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
"#;
