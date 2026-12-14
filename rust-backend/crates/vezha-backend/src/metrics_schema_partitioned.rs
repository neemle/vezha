//! The schema of the plain-PostgreSQL metrics database (VEZHA-31, handoff D1, D2, D9). Since VEZHA-29 S-RAW-1 it is the baseline migration
//! of the SET `migrations/metrics_partitioned` of the Postgres adapter (`vezha-adapter-postgres/migrations/metrics_partitioned/
//! 00000000000001_partitioned_baseline/up.sql`), byte for byte what the constant of this file was, and nothing applies it to a database
//! yet: the code that starts a service names only the TimescaleDB set (`vezha_adapter_postgres::MigrationSet::MetricsTimescale`), and the
//! VEZHA-31 cut-over release changes that one line after the owner steps of the handoff (section 3, O3). What stays here is the text of
//! the baseline for the tests of the partition workers, one `include_str!`, test builds only.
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

/// The plain-PostgreSQL metrics schema: the baseline of `migrations/metrics_partitioned`, byte for byte.
#[cfg(test)]
pub(crate) const PARTITIONED_METRICS_SCHEMA_SQL: &str = include_str!(
    "../../vezha-adapter-postgres/migrations/metrics_partitioned/00000000000001_partitioned_baseline/up.sql"
);
