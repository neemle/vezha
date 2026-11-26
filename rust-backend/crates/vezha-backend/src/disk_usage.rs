//! The constant behind `GET /api/platform-admin/servers/disk-usage` (VEZHA-2, slice S3).
//!
//! # S3: the retention shown is the real one
//!
//! The handler used to read `VEZHA_TIMESCALE_RETENTION_DAYS` (default 7) and show it as `retentionDays`
//! and as the multiplier of `estimatedBytes`. The variable never reached the database: the real
//! retention is the policy `add_retention_policy('metric_samples', INTERVAL '7 days')` in
//! `METRICS_SCHEMA_SQL`, so setting the variable to 30 made the display say 30 while the database still
//! dropped chunks at 7. A retention policy on a live hypertable is a production-affecting change, so the
//! policy was NOT touched; the display now shows the value the schema really applies,
//! [`RAW_RETENTION_DAYS`], and the variable is not read any more (`stack.yml` and `stack.env` still pass
//! it: it is harmless there and is the owner's to remove). A test pins this constant to the number in the
//! schema SQL, so changing one without the other fails.
//!
//! # S4 was withdrawn
//!
//! A per-server count from the 1-minute aggregate plus the raw tail was tried (`PER_SERVER_USAGE_SQL`).
//! Measured on a real TimescaleDB 2.32.1 it was 2 to 5 times SLOWER than the statement it replaced
//! (711 ms to 1.48 s against 147 to 307 ms): the edge and the lower bound are join filters, so every
//! raw chunk is decompressed and the whole 90-day aggregate is read. The handler runs the original
//! statement again, byte for byte (`SELECT server_id, COUNT(*), MIN(recorded_at), MAX(recorded_at)
//! FROM metric_samples GROUP BY server_id`); a test of `disk_usage_tests` pins that the handler has
//! it and does not read the aggregate. The storage-footprint goal is carried by VEZHA-31 (without
//! TimescaleDB the question is moot) and by the VEZHA-14 index work. See `TESTING.md`.

/// The retention the schema applies to `metric_samples` (the policy in `METRICS_SCHEMA_SQL`). Shown as
/// `retentionDays` and the multiplier of `estimatedBytes`.
pub(crate) const RAW_RETENTION_DAYS: i64 = 7;
