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
//! Before every window's upsert the ROLLUP partitions the window needs are ensured (`rollup_step`),
//! so a catch-up after any downtime creates its own partitions. A window that keeps failing for a
//! reason of its data is isolated, never skipped silently (`rollup_cycle_isolating`, the policy
//! `METRICS_ROLLUP_SKIP_AFTER_FAILURES`, default: retry for ever); the rollup records its floor (the
//! first instant it covered without a gap) for the retention guard.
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
use tracing::{error, info, warn};

use crate::datetime::{self, Timestamp};
use crate::metrics_partition::{EnsurePolicy, PartitionSpec, ensure_retrying};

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

/// Rollup cycles that failed (once per cycle, however many windows it had).
pub(crate) fn rollup_failures() -> &'static Counter<u64, AtomicU64> {
    static FAILURES: OnceLock<Counter<u64, AtomicU64>> = OnceLock::new();
    FAILURES.get_or_init(Counter::default)
}

/// Minutes whose rollup was SKIPPED after `METRICS_ROLLUP_SKIP_AFTER_FAILURES` failing cycles: data
/// that is in the raw table and NOT in the rollup. Any increase is an incident.
pub(crate) fn rollup_skipped_minutes() -> &'static Counter<u64, AtomicU64> {
    static SKIPPED: OnceLock<Counter<u64, AtomicU64>> = OnceLock::new();
    SKIPPED.get_or_init(Counter::default)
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
///
/// The average cannot overflow (`avg(float8)` raises 22003 when the SUM leaves the double range,
/// and two finite values near 1e308 are enough; one such window used to stop the rollup for every
/// server). The sum of a group is taken in two parts: the values below 1e290 in absolute value
/// (`small_sum`; it cannot overflow below 1.8e18 rows) and everything else (`big_n` rows: huge,
/// infinite or NaN values) multiplied by 2^-64 first (`big_scaled`; a power of two, so the product
/// is exact, and 2^-64 times a double is far from the limit). A group with no big row is
/// `small_sum / n`, which is what `avg(float8)` computes (`Sx / N`), to the last bit. A group with
/// big rows is averaged in the scaled domain, CLAMPED there to `[min, max]` (the mean of finite
/// doubles is inside their range; rounding must not leave it, a result outside the double range is
/// clamped to the range of its inputs), and scaled back by 2^64, which is exact and cannot
/// overflow. NaN and +-Infinity are not clamped: they come out as `avg(float8)` gives them (NaN
/// if any NaN or both infinities, else the infinity).
pub(crate) const ROLLUP_STEP_SQL: &str = "\
WITH agg AS ( \
  SELECT date_bin('1 minute', recorded_at, TIMESTAMPTZ '2000-01-01 00:00:00+00') AS bucket, \
         server_id, metric_key, labels_json, \
         min(metric_value) AS mn, max(metric_value) AS mx, count(*) AS n, \
         sum(metric_value) FILTER (WHERE abs(metric_value) < 1e290::float8) AS small_sum, \
         count(*) FILTER (WHERE NOT abs(metric_value) < 1e290::float8) AS big_n, \
         sum(metric_value * 5.421010862427522e-20::float8) \
             FILTER (WHERE NOT abs(metric_value) < 1e290::float8) AS big_scaled \
  FROM metric_samples \
  WHERE recorded_at >= $1 AND recorded_at < $2 \
  GROUP BY 1, 2, 3, 4 \
), mean AS ( \
  SELECT agg.*, \
         (COALESCE(small_sum, 0) * 5.421010862427522e-20::float8 + COALESCE(big_scaled, 0)) / n \
           AS scaled_mean \
  FROM agg \
), up AS ( \
  INSERT INTO metric_samples_1m \
         (bucket, server_id, metric_key, labels_json, avg_val, min_val, max_val, sample_count) \
  SELECT bucket, server_id, metric_key, labels_json, \
         CASE WHEN big_n = 0 THEN small_sum / n \
              WHEN scaled_mean = 'NaN'::float8 OR scaled_mean = 'Infinity'::float8 \
                   OR scaled_mean = '-Infinity'::float8 THEN scaled_mean * 18446744073709551616::float8 \
              ELSE LEAST(GREATEST(scaled_mean, mn * 5.421010862427522e-20::float8), \
                         mx * 5.421010862427522e-20::float8) * 18446744073709551616::float8 \
         END, \
         mn, mx, n \
  FROM mean \
  ON CONFLICT (server_id, bucket, metric_key, labels_key) DO UPDATE SET \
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

/// Why a window failed, and whether the same window will fail again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StepFailure {
    pub text: String,
    /// The data of the window decides (SQLSTATE class 21, 22, 23 or 54: a value out of range, a
    /// constraint, a row too big): trying again changes nothing. A lock timeout, a cancelled
    /// statement, a lost connection are NOT: they say nothing about the window, and never count
    /// toward skipping it.
    pub deterministic: bool,
}

fn data_error(err: &tokio_postgres::Error) -> bool {
    err.code().is_some_and(|code| {
        let code = code.code();
        ["21", "22", "23", "54"]
            .iter()
            .any(|class| code.starts_with(class))
    })
}

pub(crate) const READ_FLOOR_SQL: &str =
    "SELECT watermark FROM metric_maintenance_state WHERE name = 'rollup_floor'";

/// The earliest instant the rollup covers without a gap: the start of the first window of a run that
/// began with no watermark (`None` = never recorded: a database that has a watermark from before the
/// floor existed, or a test that set one). Raw partitions that start BEFORE it were never rolled up.
pub(crate) async fn read_floor(
    client: &tokio_postgres::Client,
) -> Result<Option<Timestamp>, String> {
    let row = client
        .query_opt(READ_FLOOR_SQL, &[])
        .await
        .map_err(|e| crate::vacuum_error_text(&e))?;
    Ok(row.and_then(|r| r.get::<_, Option<Timestamp>>(0)))
}

async fn record_floor(client: &tokio_postgres::Client, from: Timestamp) -> Result<(), String> {
    client
        .execute(
            "INSERT INTO metric_maintenance_state (name, watermark, updated_at) \
             VALUES ('rollup_floor', $1, now()) \
             ON CONFLICT (name) DO UPDATE SET watermark = EXCLUDED.watermark, updated_at = now()",
            &[&from],
        )
        .await
        .map(|_| ())
        .map_err(|e| crate::vacuum_error_text(&e))
}

/// Aggregates one window and advances the watermark; returns the buckets written.
///
/// The ROLLUP partitions the window's buckets land in are ensured FIRST (idempotent, under the
/// advisory lock of the partition DDL, bounded by its `lock_timeout`): a worker that was off or a
/// database that was down for more than the day the loop's own ensure covers would otherwise hit
/// "no partition of relation" on the first bucket older than that, forever (the watermark would
/// stop and hold every later raw partition back).
pub(crate) async fn rollup_step(
    client: &tokio_postgres::Client,
    window: Window,
) -> Result<u64, String> {
    rollup_step_typed(client, window)
        .await
        .map_err(|failure| failure.text)
}

pub(crate) async fn rollup_step_typed(
    client: &tokio_postgres::Client,
    window: Window,
) -> Result<u64, StepFailure> {
    if !window_is_whole_minutes(window) {
        // a window that cuts a minute would overwrite that bucket with a part of its rows
        return Err(StepFailure {
            text: "a rollup window is whole minutes and not empty".to_string(),
            deterministic: false,
        });
    }
    let wm = watermark_after(window);
    // the last bucket of the window is `wm`; the partition of `window.to` itself is not needed
    ensure_retrying(
        client,
        &PartitionSpec::rollup(),
        window.from,
        wm,
        &EnsurePolicy::default(),
    )
    .await
    .map_err(|e| StepFailure {
        text: format!("rollup partitions: {e}"),
        deterministic: false,
    })?;
    let row = client
        .query_one(ROLLUP_STEP_SQL, &[&window.from, &window.to, &wm])
        .await
        .map_err(|e| StepFailure {
            text: crate::vacuum_error_text(&e),
            deterministic: data_error(&e),
        })?;
    Ok(u64::try_from(row.get::<_, i64>(0)).unwrap_or(0))
}

/// Moves the watermark to `to` (never back) without rolling anything up: the end of a window whose
/// failing minutes were skipped.
pub(crate) async fn advance_watermark(
    client: &tokio_postgres::Client,
    to: Timestamp,
) -> Result<(), String> {
    client
        .execute(
            "INSERT INTO metric_maintenance_state (name, watermark, updated_at) \
             VALUES ('rollup', $1, now()) \
             ON CONFLICT (name) DO UPDATE SET \
               watermark = GREATEST(metric_maintenance_state.watermark, EXCLUDED.watermark), \
               updated_at = now()",
            &[&to],
        )
        .await
        .map(|_| ())
        .map_err(|e| crate::vacuum_error_text(&e))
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

/// The setting of the failure policy (`METRICS_ROLLUP_SKIP_AFTER_FAILURES`).
pub(crate) const ENV_SKIP_AFTER: &str = "METRICS_ROLLUP_SKIP_AFTER_FAILURES";
/// The largest value of the setting (a bound for the arithmetic).
pub(crate) const MAX_SKIP_AFTER: u32 = 100_000;

/// `METRICS_ROLLUP_SKIP_AFTER_FAILURES`: unset, blank or `0` = never skip (keep retrying; the
/// default); a whole number from 1 to `MAX_SKIP_AFTER` = skip the failing minute after that many
/// consecutive failing cycles. `Err` carries the text for the log; the caller treats it as "never
/// skip" (data is never dropped on a value nobody meant).
pub(crate) fn skip_after_from_value(raw: Option<&str>) -> Result<Option<u32>, String> {
    let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "{ENV_SKIP_AFTER} is not a whole number (unset or 0 keeps retrying a failing window for ever)"
        ));
    }
    match value.parse::<u32>() {
        Ok(0) => Ok(None),
        Ok(n) if n <= MAX_SKIP_AFTER => Ok(Some(n)),
        _ => Err(format!("{ENV_SKIP_AFTER} is over {MAX_SKIP_AFTER}")),
    }
}

/// What the rollup carries from one cycle to the next: which window keeps failing, and the policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RollupState {
    /// the window that failed in the last cycle (the next cycle starts a little earlier, by the
    /// lookback: "the same window" means one that OVERLAPS it), and in how many cycles in a row it
    /// failed for a reason of its data
    pub stuck: Option<Window>,
    pub streak: u32,
    /// `None` = never skip, whatever the streak
    pub skip_after: Option<u32>,
    /// after a skip: the lookback of the next cycles must not reach back to a minute that was
    /// skipped (it would fail again, count again and hold the watermark for the length of the
    /// lookback); the first minute after the last skipped one
    pub no_lookback_before: Option<Timestamp>,
}

impl RollupState {
    pub(crate) fn with_skip_after(skip_after: Option<u32>) -> Self {
        Self {
            skip_after,
            ..Self::default()
        }
    }

    /// Whether `window` overlaps the window that failed last.
    fn is_stuck_at(&self, window: Window) -> bool {
        self.stuck
            .is_some_and(|s| window.from < s.to && s.from < window.to)
    }

    fn clear(&mut self) {
        self.stuck = None;
        self.streak = 0;
    }
}

/// One cycle at the clock `now` with no memory (never skips a window): see `rollup_cycle_isolating`.
pub(crate) async fn rollup_cycle(
    client: &tokio_postgres::Client,
    now: Timestamp,
    limits: &CycleLimits,
) -> Result<CycleOutcome, String> {
    rollup_cycle_isolating(client, now, limits, &mut RollupState::default()).await
}

/// One cycle at the clock `now`: reads the watermark, rolls up its windows. Stops at the first
/// failing window (the windows done stay done: each one moved the watermark by itself) and returns
/// the cause, which names the window and how many cycles in a row it has failed.
///
/// A window that keeps failing for a reason of its DATA is isolated, never skipped silently:
/// the watermark stays before it (so the raw retention keeps its partitions) and the cycle is
/// retried, until `state.skip_after` (default: never) consecutive failing cycles; then the window
/// is rolled up MINUTE BY MINUTE, the minutes that still fail are skipped (the watermark moves past
/// them) and each one is logged at ERROR and counted (`rollup_skipped_minutes`): the other series
/// and the other minutes of that hour keep their rollup.
pub(crate) async fn rollup_cycle_isolating(
    client: &tokio_postgres::Client,
    now: Timestamp,
    limits: &CycleLimits,
    state: &mut RollupState,
) -> Result<CycleOutcome, String> {
    let watermark = read_watermark(client).await?;
    let mut span = window_for_cycle(watermark, now);
    if let Some(floor) = state.no_lookback_before
        && span.from < floor
        && floor < span.to
    {
        span.from = floor;
    }
    if watermark.is_none() {
        // a first run (or a restart from scratch): everything BEFORE this instant is not covered
        record_floor(client, span.from).await?;
    }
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
        match rollup_step_typed(client, *window).await {
            Ok(written) => {
                outcome.buckets_written += written;
                outcome.windows += 1;
                if state.is_stuck_at(*window) {
                    state.clear();
                }
            }
            Err(failure) => {
                if failure.deterministic {
                    state.streak = if state.is_stuck_at(*window) {
                        state.streak + 1
                    } else {
                        1
                    };
                    state.stuck = Some(*window);
                }
                let skip = failure.deterministic
                    && state.skip_after.is_some_and(|after| state.streak >= after);
                if !skip {
                    return Err(format!(
                        "window {}..{} failed ({} in a row for its data): {}",
                        datetime::to_rfc3339(window.from),
                        datetime::to_rfc3339(window.to),
                        state.streak,
                        failure.text
                    ));
                }
                let skipped = skip_failing_minutes(client, *window).await?;
                let failures = state.streak;
                if let Some(last) = skipped.iter().max() {
                    state.no_lookback_before = Some(datetime::plus_seconds(*last, BUCKET_SECS));
                }
                state.clear();
                for minute in &skipped {
                    let total = rollup_skipped_minutes().inc() + 1;
                    error!(
                        minute = %datetime::to_rfc3339(*minute),
                        consecutive_failures = failures,
                        skipped_minutes_total = total,
                        cause = %failure.text,
                        "metrics rollup SKIPPED a minute that failed every cycle: its buckets are NOT in the rollup (the raw rows stay until the raw retention)"
                    );
                }
                outcome.windows += 1;
            }
        }
    }
    outcome.watermark = read_watermark(client).await?;
    Ok(outcome)
}

/// Rolls a failing window up one minute at a time and returns the minutes that failed again for a
/// reason of their data; the watermark ends past the whole window. A failure that says nothing about
/// the data (a lock, a lost connection) ends it with `Err` and the window is tried again next cycle.
async fn skip_failing_minutes(
    client: &tokio_postgres::Client,
    window: Window,
) -> Result<Vec<Timestamp>, String> {
    let mut skipped = Vec::new();
    let mut minute = window.from;
    while minute < window.to {
        let one = Window {
            from: minute,
            to: datetime::plus_seconds(minute, BUCKET_SECS),
        };
        match rollup_step_typed(client, one).await {
            Ok(_) => {}
            Err(failure) if failure.deterministic => skipped.push(minute),
            Err(failure) => return Err(failure.text),
        }
        minute = one.to;
    }
    advance_watermark(client, watermark_after(window)).await?;
    Ok(skipped)
}

/// How long to wait after a cycle.
pub(crate) fn wait_after(result: &Result<CycleOutcome, String>) -> Duration {
    match result {
        Err(_) => CYCLE_INTERVAL_AFTER_FAILURE,
        Ok(o) if o.capped => CYCLE_INTERVAL_AFTER_CAP,
        Ok(_) => CYCLE_INTERVAL,
    }
}

/// One cycle of the worker at the clock `now` (`metrics_maintenance::maintenance_cycle` calls this
/// one): `rollup_cycle_isolating`, and a FAILED cycle is counted (`rollup_failures`, once per cycle)
/// and logged once, with the number of cycles the window has failed in a row. The caller has taken
/// the leader lock (`try_become_leader`).
pub(crate) async fn cycle_logged(
    client: &tokio_postgres::Client,
    now: Timestamp,
    limits: &CycleLimits,
    state: &mut RollupState,
) -> Result<CycleOutcome, String> {
    let result = rollup_cycle_isolating(client, now, limits, state).await;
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
            warn!(
                failures_total = failures,
                consecutive_cycles = state.streak,
                skip_after = ?state.skip_after,
                %cause,
                "metrics rollup cycle failed"
            );
        }
    }
    result
}

/// `cycle_logged` at the database's clock, for a caller that has none.
pub(crate) async fn run_cycle_logged(
    client: &tokio_postgres::Client,
    limits: &CycleLimits,
    state: &mut RollupState,
) -> Result<CycleOutcome, String> {
    let now = crate::metrics_partition::db_now(client).await?;
    cycle_logged(client, now, limits, state).await
}
