//! The rollup worker of the plain-PostgreSQL metrics storage (VEZHA-31, handoff D3): what replaces
//! the TimescaleDB continuous aggregate `metric_samples_1m`. Library code, NOT wired into the
//! service yet (see `metrics_partition`).
//!
//! The rollup is RECOMPUTED, never incremented: one statement (`ROLLUP_STEP_SQL`) aggregates the
//! raw rows of a window into 1 minute buckets and upserts them with `ON CONFLICT .. DO UPDATE SET
//! col = EXCLUDED.col`, so running it twice over the same window, or over overlapping windows, gives
//! the same rows (an increment, `count = count + EXCLUDED.count`, would count a window twice). A
//! bucket whose numbers did not change is not rewritten (`IS DISTINCT FROM`): the open minutes are
//! recomputed every cycle and an unconditional update would put a dead tuple per series on every
//! pass.
//!
//! Window arithmetic (all pure, all UTC, `window_for_cycle` and `split_windows`):
//!
//! * a window is always whole minutes: `from` is floored and `to` is the start of the minute after
//!   now. A window that started inside a minute would overwrite that bucket with a part of its
//!   rows;
//! * `from = floor_minute(min(watermark, now)) - 3 min`: the lookback recomputes the open minute and
//!   absorbs a late row and the skew between the `now()` of the writer's transaction and the
//!   worker's clock; `min(.., now)` keeps a database clock that went BACK from dragging the window
//!   into the future;
//! * `to` includes the open minute, so a chart sees the freshest minute (the real-time behaviour of
//!   the continuous aggregate) without a UNION in the read queries;
//! * after downtime the catch-up runs in windows of 60 minutes, at most 24 per cycle (a day);
//!   what is left goes on in the next cycle;
//! * the watermark (`metric_maintenance_state`, row `rollup`) is `to - 1 minute` of the last window
//!   done, advanced in the SAME statement as the upsert, `GREATEST(old, new)`: it never moves back.
//!
//! One worker at a time: the worker holds `pg_try_advisory_lock` for the life of its connection
//! (`try_become_leader`). Two replicas are harmless, and a dead connection releases the lock.
//! Nothing here depends on the lock for correctness of the NUMBERS (a recompute is idempotent): the
//! lock only stops two replicas from doing the same work.
//!
//! A bucket is recomputed only when its raw rows are still all there. Raw partitions are 6 hour
//! aligned, so a bucket is either wholly present or wholly dropped; a dropped one simply has no
//! group in the aggregate and its rollup row stays as it was. The retention worker refuses to drop
//! a raw partition the rollup has not covered (`metrics_retention`).

#![allow(dead_code)] // the first slices are library code: the wiring is a later slice (TESTING.md)

use std::sync::OnceLock;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use prometheus_client::metrics::counter::Counter;
use tracing::{info, warn};

use crate::datetime::{self, Timestamp};

pub(crate) const WATERMARK_NAME: &str = "rollup";
pub(crate) const LEADER_LOCK_NAME: &str = "vezha.metrics.rollup";
pub(crate) const BUCKET_SECS: i64 = 60;
/// The lookback of every cycle.
pub(crate) const LOOKBACK_MINUTES: i64 = 3;
/// The window of one statement.
pub(crate) const WINDOW_MINUTES: i64 = 60;
/// Windows per cycle (24 x 60 minutes = a day).
pub(crate) const MAX_WINDOWS_PER_CYCLE: usize = 24;
/// Where a database that never rolled up starts: a day back. (Raw is kept at least a day.)
pub(crate) const INITIAL_LOOKBACK_MINUTES: i64 = 24 * 60;
/// How often a cycle starts, and how soon the next one after a capped or failed cycle.
pub(crate) const CYCLE_INTERVAL: Duration = Duration::from_secs(15);
pub(crate) const CYCLE_INTERVAL_AFTER_CAP: Duration = Duration::from_secs(1);
pub(crate) const CYCLE_INTERVAL_AFTER_FAILURE: Duration = Duration::from_secs(60);

pub(crate) fn rollup_failures() -> &'static Counter<u64, AtomicU64> {
    static FAILURES: OnceLock<Counter<u64, AtomicU64>> = OnceLock::new();
    FAILURES.get_or_init(Counter::default)
}

/// One window to aggregate: whole minutes, `from` inclusive, `to` exclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Window {
    pub from: Timestamp,
    pub to: Timestamp,
}

fn at_secs(secs: i64) -> Timestamp {
    datetime::from_unix(secs, 0).expect("a UTC instant inside the supported range")
}

/// The start of the minute that holds `t` (`date_bin('1 minute', t, origin)` of the SQL: the origin
/// is a whole minute, so it is the floor).
pub(crate) fn floor_minute(t: Timestamp) -> Timestamp {
    at_secs(datetime::unix_secs(t).div_euclid(BUCKET_SECS) * BUCKET_SECS)
}

/// The span one cycle has to cover (it is never empty: the open minute is always in it).
/// `watermark` is `None` for a database that never rolled up.
pub(crate) fn window_for_cycle(watermark: Option<Timestamp>, now: Timestamp) -> Window {
    let now_minute = floor_minute(now);
    let from = match watermark {
        Some(w) => {
            let w = if w < now { w } else { now };
            floor_minute(datetime::plus_seconds(w, -LOOKBACK_MINUTES * BUCKET_SECS))
        }
        None => datetime::plus_seconds(now_minute, -INITIAL_LOOKBACK_MINUTES * BUCKET_SECS),
    };
    Window {
        from,
        // the open minute is included
        to: datetime::plus_seconds(now_minute, BUCKET_SECS),
    }
}

/// `[from, to)` cut into windows of at most `WINDOW_MINUTES`, the first `max` of them; the second
/// answer is whether windows were left over (the cycle was capped).
pub(crate) fn split_windows(span: Window, max: usize) -> (Vec<Window>, bool) {
    let step = WINDOW_MINUTES * BUCKET_SECS;
    let mut out = Vec::new();
    let mut from = span.from;
    while from < span.to {
        if out.len() >= max {
            return (out, true);
        }
        let to = datetime::plus_seconds(from, step);
        let to = if to < span.to { to } else { span.to };
        out.push(Window { from, to });
        from = to;
    }
    (out, false)
}

/// Whether a window starts and ends on a minute and is not empty (the only windows `rollup_step`
/// takes).
pub(crate) fn window_is_whole_minutes(window: Window) -> bool {
    window.from < window.to
        && datetime::unix_secs(window.from).rem_euclid(BUCKET_SECS) == 0
        && datetime::unix_secs(window.to).rem_euclid(BUCKET_SECS) == 0
        && datetime::subsec_nanos(window.from) == 0
        && datetime::subsec_nanos(window.to) == 0
}

/// The watermark a finished window leaves: the start of its last minute.
pub(crate) fn watermark_after(window: Window) -> Timestamp {
    datetime::plus_seconds(window.to, -BUCKET_SECS)
}

/// The upsert of one window and the advance of the watermark, in ONE statement (a data-modifying
/// CTE and the main statement are one snapshot and one atomic write: a crash between them cannot
/// leave a watermark ahead of its rows). `$1` from, `$2` to (whole minutes), `$3` the new
/// watermark. Returns the number of buckets the upsert wrote (inserted or changed).
pub(crate) const ROLLUP_STEP_SQL: &str = "\
WITH up AS ( \
  INSERT INTO metric_samples_1m \
         (bucket, server_id, metric_key, labels_json, avg_val, min_val, max_val, sample_count) \
  SELECT date_bin('1 minute', recorded_at, TIMESTAMPTZ '2000-01-01 00:00:00+00'), \
         server_id, metric_key, labels_json, \
         avg(metric_value), min(metric_value), max(metric_value), count(*) \
  FROM metric_samples \
  WHERE recorded_at >= $1 AND recorded_at < $2 \
  GROUP BY 1, 2, 3, 4 \
  ON CONFLICT (server_id, bucket, metric_key, labels_json) DO UPDATE SET \
         avg_val = EXCLUDED.avg_val, min_val = EXCLUDED.min_val, \
         max_val = EXCLUDED.max_val, sample_count = EXCLUDED.sample_count \
  WHERE (metric_samples_1m.avg_val, metric_samples_1m.min_val, \
         metric_samples_1m.max_val, metric_samples_1m.sample_count) \
        IS DISTINCT FROM \
        (EXCLUDED.avg_val, EXCLUDED.min_val, EXCLUDED.max_val, EXCLUDED.sample_count) \
  RETURNING 1 \
) \
INSERT INTO metric_maintenance_state (name, watermark, updated_at) \
VALUES ('rollup', $3, now()) \
ON CONFLICT (name) DO UPDATE SET \
  watermark = GREATEST(metric_maintenance_state.watermark, EXCLUDED.watermark), \
  updated_at = now() \
RETURNING (SELECT count(*) FROM up)::BIGINT";

pub(crate) const READ_WATERMARK_SQL: &str =
    "SELECT watermark FROM metric_maintenance_state WHERE name = 'rollup'";

pub(crate) async fn read_watermark(
    client: &tokio_postgres::Client,
) -> Result<Option<Timestamp>, String> {
    let row = client
        .query_opt(READ_WATERMARK_SQL, &[])
        .await
        .map_err(|e| crate::vacuum_error_text(&e))?;
    Ok(row.and_then(|r| r.get::<_, Option<Timestamp>>(0)))
}

/// Aggregates one window and advances the watermark; returns the buckets written.
pub(crate) async fn rollup_step(
    client: &tokio_postgres::Client,
    window: Window,
) -> Result<u64, String> {
    if !window_is_whole_minutes(window) {
        // a window that cuts a minute would overwrite that bucket with a part of its rows
        return Err("a rollup window is whole minutes and not empty".to_string());
    }
    let wm = watermark_after(window);
    let row = client
        .query_one(ROLLUP_STEP_SQL, &[&window.from, &window.to, &wm])
        .await
        .map_err(|e| crate::vacuum_error_text(&e))?;
    Ok(u64::try_from(row.get::<_, i64>(0)).unwrap_or(0))
}

/// Takes the session advisory lock of the rollup worker; `true` = this connection is the leader.
/// The lock lives as long as the connection.
pub(crate) async fn try_become_leader(client: &tokio_postgres::Client) -> Result<bool, String> {
    client
        .query_one(
            "SELECT pg_try_advisory_lock(hashtext($1))",
            &[&LEADER_LOCK_NAME],
        )
        .await
        .map(|row| row.get::<_, bool>(0))
        .map_err(|e| crate::vacuum_error_text(&e))
}

/// The bounds of one cycle.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CycleLimits {
    pub max_windows: usize,
    /// pause between two windows of a cycle
    pub pause: Duration,
}

impl Default for CycleLimits {
    fn default() -> Self {
        Self {
            max_windows: MAX_WINDOWS_PER_CYCLE,
            pause: Duration::from_millis(200),
        }
    }
}

/// What one cycle did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CycleOutcome {
    pub windows: usize,
    pub buckets_written: u64,
    /// windows were left for the next cycle
    pub capped: bool,
    pub watermark: Option<Timestamp>,
}

/// One cycle at the clock `now`: reads the watermark, rolls up its windows. Stops at the first
/// failing window (the windows done stay done: each one moved the watermark by itself).
pub(crate) async fn rollup_cycle(
    client: &tokio_postgres::Client,
    now: Timestamp,
    limits: &CycleLimits,
) -> Result<CycleOutcome, String> {
    let watermark = read_watermark(client).await?;
    let span = window_for_cycle(watermark, now);
    let (windows, capped) = split_windows(span, limits.max_windows);
    let mut outcome = CycleOutcome {
        windows: 0,
        buckets_written: 0,
        capped,
        watermark,
    };
    for (n, window) in windows.iter().enumerate() {
        if n > 0 && !limits.pause.is_zero() {
            tokio::time::sleep(limits.pause).await;
        }
        outcome.buckets_written += rollup_step(client, *window).await?;
        outcome.windows += 1;
    }
    outcome.watermark = read_watermark(client).await?;
    Ok(outcome)
}

/// How long to wait after a cycle.
pub(crate) fn wait_after(result: &Result<CycleOutcome, String>) -> Duration {
    match result {
        Err(_) => CYCLE_INTERVAL_AFTER_FAILURE,
        Ok(o) if o.capped => CYCLE_INTERVAL_AFTER_CAP,
        Ok(_) => CYCLE_INTERVAL,
    }
}

/// One cycle of the worker on its own connection: leader or nothing, the database's clock, the
/// rollup; the failure is counted and logged. `leader` is the answer of `try_become_leader` the
/// caller got when the connection was made (and asks again while it was `false`).
pub(crate) async fn run_cycle_logged(
    client: &tokio_postgres::Client,
    limits: &CycleLimits,
) -> Result<CycleOutcome, String> {
    let result = async {
        let now = crate::metrics_partition::db_now(client).await?;
        rollup_cycle(client, now, limits).await
    }
    .await;
    match &result {
        Ok(o) if o.buckets_written > 0 || o.capped => info!(
            windows = o.windows,
            buckets_written = o.buckets_written,
            capped = o.capped,
            "metrics rollup cycle"
        ),
        Ok(_) => {}
        Err(cause) => {
            let failures = rollup_failures().inc() + 1;
            warn!(failures_total = failures, %cause, "metrics rollup cycle failed");
        }
    }
    result
}
