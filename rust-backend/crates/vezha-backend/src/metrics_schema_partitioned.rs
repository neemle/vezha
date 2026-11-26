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
//!   the continuous aggregate it replaces, so the read sites do not change (its eight columns come
//!   first, in the order of the aggregate). Its primary key `(server_id, bucket, metric_key,
//!   labels_key)` leads with `server_id` (per-server range reads and `MIN/MAX(bucket)`), is the
//!   upsert key of the rollup worker, and includes the partition key as PostgreSQL requires.
//!   `labels_key` is a GENERATED column, the SHA-256 of `labels_json` as lower-case hex (64
//!   characters; not md5: an attacker who controls the labels could craft two label sets with one
//!   md5 and make the two series collide in one upsert): the btree key is a fixed size whatever the
//!   labels are. A generated column must be IMMUTABLE and neither `convert_to` nor `textsend` is,
//!   so the bytes come from the `text` to `bytea` cast with the backslashes doubled (the escape
//!   input would read them), which is exactly the UTF-8 text. The raw `labels_json` stays a plain column (TOAST
//!   keeps a large value out of the row), because a btree entry over `labels_json` itself fails
//!   above about 2.7 KB that does not compress (SQLSTATE 54000), and ingest allows 4096 bytes per
//!   label value and 32 labels: ONE such label set from one agent would have stopped the rollup of
//!   every server. Grouping is unchanged: two label sets are the same series iff their text is the
//!   same (the rollup still groups by `labels_json`; the key follows). A generated column cannot be
//!   written, so no writer can leave the key and the text disagreeing. The raw table has no btree
//!   at all (the BRIN index only), so it needs no key.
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
    labels_key TEXT GENERATED ALWAYS AS (encode(sha256(replace(labels_json, chr(92), chr(92) || chr(92))::bytea), 'hex')) STORED NOT NULL,
    PRIMARY KEY (server_id, bucket, metric_key, labels_key)
) PARTITION BY RANGE (bucket);

CREATE TABLE IF NOT EXISTS metric_maintenance_state (
    name TEXT PRIMARY KEY,
    watermark TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
"#;
