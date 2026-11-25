//! The two constants behind `GET /api/platform-admin/servers/disk-usage` (VEZHA-2, slices S3 and S4).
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
//! # S4: the per-server counts come from the 1-minute aggregate
//!
//! The query was `SELECT server_id, COUNT(*), MIN(recorded_at), MAX(recorded_at) FROM metric_samples
//! GROUP BY server_id`: it decompresses the whole 7 days of the raw hypertable (tens of millions of
//! rows) on every call. [`PER_SERVER_USAGE_SQL`] gets the same numbers from `metric_samples_1m`
//! (about 50 times fewer rows) plus the raw rows the aggregate has not materialised yet, which is what
//! real-time aggregation would do (the aggregate is materialized-only, see `METRICS_SCHEMA_SQL`):
//!
//! * `edge` = the end of the newest materialised bucket. Raw rows at or after it are not in the
//!   aggregate (a row inside a materialised bucket makes that bucket exist, so it is before the edge):
//!   they are counted from the raw table, so nothing is counted twice and the freshest minutes are not
//!   missing. Without any bucket the edge is `-infinity` and the whole raw table is counted (the old
//!   query). A stalled refresh (BUG-004) makes the raw tail long, never the answer wrong.
//! * `since` = the minute of the oldest raw row. The aggregate is kept 90 days and the raw table 7, so
//!   without this bound the aggregate would count 83 days the raw table no longer has.
//! * The check below is a LATERAL probe with `LIMIT 1` per server, not an `EXISTS` (the planner turned
//!   `EXISTS` into a hash over the whole raw table, which is the scan this statement exists to avoid;
//!   found by the plan test of `disk_usage_tests`). With the index on `(server_id, metric_key,
//!   recorded_at)` each probe is an index lookup, and on a compressed chunk it opens one batch.
//! * A server whose raw rows are all gone (`POST .../servers/{id}/clear-metrics` deletes raw rows only)
//!   is left out, as it was: the aggregate keeps its buckets, which are not "on disk" any more.
//!
//! What is NOT exactly the old answer, on purpose: `oldest` and `newest` of a server whose rows are in
//! the aggregate are bucket starts (minute resolution; `newest` is exact when the raw tail has the
//! server), and a server that was cleared and has reported again since still has its older buckets
//! counted until they age out of the 7 days. Both are documented in `TESTING.md`.

/// The retention the schema applies to `metric_samples` (the policy in `METRICS_SCHEMA_SQL`). Shown as
/// `retentionDays` and the multiplier of `estimatedBytes`.
pub(crate) const RAW_RETENTION_DAYS: i64 = 7;

/// Per-server `row_count`, `oldest`, `newest` of the raw samples, computed from the 1-minute aggregate
/// and the raw tail (see the module comment). One row per server that still has raw rows.
pub(crate) const PER_SERVER_USAGE_SQL: &str = "\
WITH edge AS ( \
    SELECT COALESCE(MAX(bucket) + INTERVAL '1 minute', '-infinity'::timestamptz) AS at \
      FROM metric_samples_1m \
), since AS ( \
    SELECT date_trunc('minute', MIN(recorded_at)) AS at FROM metric_samples \
), agg AS ( \
    SELECT a.server_id, SUM(a.sample_count)::BIGINT AS n, \
           MIN(a.bucket) AS oldest, MAX(a.bucket) AS newest \
      FROM metric_samples_1m a, since \
     WHERE a.bucket >= since.at \
     GROUP BY a.server_id \
), tail AS ( \
    SELECT r.server_id, COUNT(*)::BIGINT AS n, \
           MIN(r.recorded_at) AS oldest, MAX(r.recorded_at) AS newest \
      FROM metric_samples r, edge \
     WHERE r.recorded_at >= edge.at \
     GROUP BY r.server_id \
) \
SELECT s.server_id, \
       (COALESCE(agg.n, 0) + COALESCE(tail.n, 0))::BIGINT AS row_count, \
       LEAST(agg.oldest, tail.oldest) AS oldest, \
       GREATEST(agg.newest, tail.newest) AS newest \
  FROM (SELECT server_id FROM agg UNION SELECT server_id FROM tail) s \
  CROSS JOIN LATERAL (SELECT 1 FROM metric_samples c WHERE c.server_id = s.server_id LIMIT 1) probe \
  LEFT JOIN agg ON agg.server_id = s.server_id \
  LEFT JOIN tail ON tail.server_id = s.server_id";
