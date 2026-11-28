//! The retention of `audit_log` rows (VEZHA-206): an application-owned worker deletes the rows
//! older than `AUDIT_DB_RETENTION_DAYS` days (the stack default is 30).
//!
//! The setting (`retention_from_value`):
//! * UNSET: the default, 30 days (a setting the owner never wrote);
//! * `0`: retention is OFF, nothing is ever deleted;
//! * a whole number from 1 to 36500: that many days;
//! * anything else, a BLANK value included (negative, not a number, a fraction, a number over
//!   36500): INVALID. The worker then does NOT run (retention is off) and says so in the log at
//!   ERROR once at start: the rows are evidence, an empty or mistyped value must never turn into a
//!   delete. Never "delete everything": no value of the setting makes the cutoff later than "now
//!   minus one day".
//!
//! `AUDIT_DB_RETENTION_DRY_RUN` (`dry_run_from_value`): `true` or `1` (also `yes`, `on`) = the
//! worker only LOGS how many rows are due and the oldest `created_at`, every run, and deletes
//! nothing. Unset, blank, `false`, `0`, `no`, `off` = deletes. Anything else is unclear and is
//! treated as a dry run, with an ERROR line: a delete is the direction that cannot be undone.
//!
//! The first run of every start also logs the rows due and the oldest `created_at` before it
//! deletes (the first run of a table that never was pruned may delete a lot: the line is the
//! record of what was about to go). The count is bounded (`DUE_SQL` looks at the oldest 1,000,001
//! due rows: "over 1000000" beyond), and the line says that up to `max_rows_per_run` rows go per
//! run and the rest in the runs that follow. A first cycle that could not connect or count
//! deletes nothing and is asked for again: the report is not lost. `run_once` and `count_due`
//! REFUSE 0 days themselves (an ERROR line, a failed outcome, no statement sent), whoever calls.
//!
//! The run (`run_once`) is bounded in every way: at most `RunLimits::batch_rows` rows per
//! statement, at most `RunLimits::max_rows_per_run` rows per run (so at most
//! `max_rows_per_run / batch_rows` statements; the backlog of a first run goes on in the next
//! one, which starts soon after a capped run), a pause between statements, a limit on the time a
//! statement may take (enforced by the database, `statement_timeout`, with `lock_timeout`; the
//! client-side timeout is only the backstop), and ONE log line per run. The cutoff is the
//! database's clock, so replicas agree.
//!
//! The run has a connection of ITS OWN (`connect_for_run`), opened for the run and dropped at its
//! end, the way the `VACUUM FULL` of the metrics database does it (VEZHA-83): the business
//! database's pool is ONE shared connection and a server runs one statement at a time per
//! connection, so a delete batch on it would queue every request of business-api behind it. A
//! connection of its own cannot be a stalled shared one, so `PgPool::mark_stalled` (VEZHA-218)
//! does not apply; the run's connection is simply not reused.
//!
//! Two replicas running the same worker are harmless: a batch selects its rows `FOR UPDATE SKIP
//! LOCKED`, so the second replica takes other rows or none, a row is deleted once, and a delete
//! of a row that is already gone changes nothing. A cluster deletion cascades into `audit_log`
//! by its foreign key and is not touched by the worker; a row the cascade holds is skipped.
//!
//! TWO classes of rows, TWO statements (VEZHA-25, TL-V25-01): the ordinary rows (action not starting with
//! `Mcp`) go after the global days, the `Mcp` rows after the longer of the global days and 180. A run sends
//! the ordinary statement until a short batch, then the `Mcp` one until a short batch (so a run is two
//! statements at the least, `RunOutcome::batches` counts both), and the cap of the run is shared. One
//! statement with the exception as an `OR` cost 2.5 to 3.7 seconds a batch with 1.5 million retained `Mcp`
//! rows and could not use any partial index; the split can (the owner's optional
//! `CREATE INDEX CONCURRENTLY ... WHERE left(action, 3) <> 'Mcp'`, TESTING.md) and is no slower without it.
//!
//! The rows go by `created_at` and the statement is served by `idx_audit_log_created_at`
//! (before VEZHA-206 the table had only `(cluster_id, created_at DESC)`, which does not serve a
//! cutoff over all clusters).
//!
//! The worker runs under a supervisor (`supervise`): a panic is logged, counted and the worker
//! restarts after a delay. Counters (`metrics::audit_retention_*`, process-wide, not in the
//! scrape registry: the pattern of `audit_write_failures`): rows deleted, failed runs, panics.

use std::future::Future;
use std::time::Duration;

use tracing::{error, info, warn};

use crate::PgPool;

pub(crate) const ENV_RETENTION_DAYS: &str = "AUDIT_DB_RETENTION_DAYS";
pub(crate) const ENV_DRY_RUN: &str = "AUDIT_DB_RETENTION_DRY_RUN";
pub(crate) const DEFAULT_RETENTION_DAYS: u32 = 30;
/// 100 years: the largest value the setting takes (a bound for the interval arithmetic).
pub(crate) const MAX_RETENTION_DAYS: u32 = 36_500;
/// The retention of the rows whose action starts with `Mcp` (VEZHA-25 A3, decision Q8): 180 days, apart
/// from the global setting. The evidence of what an AI client read or did on a customer's host must
/// outlive the 30 days of the other rows. A global setting LONGER than this keeps them as long as
/// everything else (a row is deleted only when it is older than BOTH cutoffs); `AUDIT_DB_RETENTION_DAYS=0`
/// (retention off) keeps everything. The number is also written in the two statements below (a constant
/// cannot be spliced into a `const &str`); `the_mcp_retention_in_the_statements_is_the_constant` pins them
/// together.
pub(crate) const MCP_RETENTION_DAYS: u32 = 180;

/// `days` as the statements take it: at most `MAX_RETENTION_DAYS`. `None` for 0: `retention_from_
/// value` never yields 0 days (0 is OFF), and `run_once` / `count_due` refuse it themselves, send
/// no statement and report a failure, so that no caller can turn "0 days" into "delete everything
/// older than now" (VEZHA-206 integration, QA F3).
fn cutoff_days(days: u32) -> Option<i32> {
    if days == 0 {
        return None;
    }
    Some(i32::try_from(days.min(MAX_RETENTION_DAYS)).unwrap_or(i32::MAX))
}

/// The message of a refused 0.
const ZERO_DAYS_REFUSED: &str = "a retention of 0 days is refused (0 means retention OFF and the \
worker never runs then); nothing was sent to the database";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Retention {
    /// Nothing is ever deleted.
    Disabled,
    /// Rows older than this many days are deleted (1..=`MAX_RETENTION_DAYS`).
    Days(u32),
}

/// The value of `AUDIT_DB_RETENTION_DAYS`, see the module comment: `None` is UNSET (30 days), a
/// blank value is an error. `Err` carries the message for the log; the caller treats it as
/// [`Retention::Disabled`].
pub(crate) fn retention_from_value(raw: Option<&str>) -> Result<Retention, String> {
    let Some(raw) = raw else {
        return Ok(Retention::Days(DEFAULT_RETENTION_DAYS));
    };
    let value = raw.trim();
    if value.is_empty() {
        return Err(format!(
            "{ENV_RETENTION_DAYS} is set but empty (leave it unset for the default of \
             {DEFAULT_RETENTION_DAYS} days, 0 turns the retention off)"
        ));
    }
    // digits only: "-1", "+5", "1.5", "30d", "1e2" are all invalid
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "{ENV_RETENTION_DAYS} is not a whole number of days (0 turns the retention off)"
        ));
    }
    match value.parse::<u32>() {
        Ok(0) => Ok(Retention::Disabled),
        Ok(days) if days <= MAX_RETENTION_DAYS => Ok(Retention::Days(days)),
        _ => Err(format!(
            "{ENV_RETENTION_DAYS} is over {MAX_RETENTION_DAYS} days (0 turns the retention off)"
        )),
    }
}

/// The value of `AUDIT_DB_RETENTION_DRY_RUN`: `Ok(true)` a dry run, `Ok(false)` a normal run.
/// `Err` carries the message for the log; the caller treats it as a dry run (nothing deleted).
pub(crate) fn dry_run_from_value(raw: Option<&str>) -> Result<bool, String> {
    let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(false);
    };
    match value.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(format!(
            "{ENV_DRY_RUN} is not true or false: treated as true, nothing is deleted"
        )),
    }
}

/// The bounds of one run.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RunLimits {
    /// Rows per DELETE statement.
    pub batch_rows: i64,
    /// Rows per run; a run that reaches it stops and the next one goes on.
    pub max_rows_per_run: i64,
    /// Pause between two statements of a run.
    pub pause: Duration,
    /// How long one statement may take: sent to the server as `statement_timeout`
    /// (`connect_for_run`), and the client-side backstop adds `BACKSTOP` to it.
    pub statement_timeout: Duration,
}

impl Default for RunLimits {
    fn default() -> Self {
        Self {
            batch_rows: 500,
            max_rows_per_run: 100_000,
            pause: Duration::from_millis(200),
            statement_timeout: Duration::from_secs(60),
        }
    }
}

/// How long a statement may wait for a lock, sent to the server as `lock_timeout` (the batch
/// itself skips locked rows; this bounds any other lock wait).
const LOCK_TIMEOUT: Duration = Duration::from_secs(5);
/// The bound of the connect of a run.
const CONNECT_LIMIT: Duration = Duration::from_secs(10);
/// The client side waits this much longer than the server's `statement_timeout` before it gives
/// a statement up itself (a connection that no longer answers at all).
const BACKSTOP: Duration = Duration::from_secs(15);

/// How often a run starts, and how soon the next one starts after a capped run (more rows are
/// due) or a failed one.
const RUN_INTERVAL: Duration = Duration::from_secs(60 * 60);
const RUN_INTERVAL_AFTER_CAP: Duration = Duration::from_secs(60);
const RUN_INTERVAL_AFTER_FAILURE: Duration = Duration::from_secs(5 * 60);
/// The first run waits for the service to settle.
const FIRST_RUN_DELAY: Duration = Duration::from_secs(120);
/// A worker that panicked is started again after this long.
const RESTART_DELAY: Duration = Duration::from_secs(5 * 60);

/// What one run did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RunOutcome {
    pub deleted: u64,
    pub batches: u32,
    /// The run stopped at `max_rows_per_run` with rows still due.
    pub capped: bool,
    /// A statement failed or timed out; what was deleted before it stays deleted.
    pub failed: bool,
}

/// How long the worker waits after a run: a failed run is tried again in 5 minutes (even if it
/// had also reached its cap), a capped run goes on in 60 seconds, any other run is followed by
/// the regular hour.
pub(crate) fn wait_after(outcome: &RunOutcome) -> Duration {
    if outcome.failed {
        RUN_INTERVAL_AFTER_FAILURE
    } else if outcome.capped {
        RUN_INTERVAL_AFTER_CAP
    } else {
        RUN_INTERVAL
    }
}

/// One batch of ORDINARY rows (every action that does not start with `Mcp`): the oldest due rows, taken
/// `FOR UPDATE SKIP LOCKED`, deleted by id. `$1` the retention in days, `$2` the batch size.
///
/// The `Mcp` rows have their own statement ([`DELETE_MCP_BATCH_SQL`], TL-V25-01): the first version put
/// the exception into this one `WHERE` as an `OR`, which no partial index can serve (measured with 1.5
/// million retained `Mcp` rows: 4.7 s and 1.5 million heap rows read per batch, with or without the
/// partial index). The predicate `left(action, 3) <> 'Mcp'` is the one the owner's OPTIONAL partial index
/// carries (`CREATE INDEX CONCURRENTLY ... ON audit_log (created_at) WHERE left(action, 3) <> 'Mcp'`,
/// TESTING.md, "VEZHA-25 wave A hardening batch"): it implies the index predicate, so the planner can use
/// the index and skip the retained `Mcp` rows altogether. Without the index the statement is the plan of
/// the old one (an index scan on `idx_audit_log_created_at` with a filter), no worse than before.
pub(crate) const DELETE_BATCH_SQL: &str = "\
WITH doomed AS ( \
  SELECT id FROM audit_log \
  WHERE created_at < NOW() - make_interval(days => $1::INT) \
    AND left(action, 3) <> 'Mcp' \
  ORDER BY created_at \
  LIMIT $2 \
  FOR UPDATE SKIP LOCKED \
) \
DELETE FROM audit_log a USING doomed d WHERE a.id = d.id";

/// One batch of `Mcp` rows (decision Q8): the same shape, the cutoff the LONGER of the global setting and
/// [`MCP_RETENTION_DAYS`] (`GREATEST`), so a global setting longer than 180 days keeps them as long as
/// everything else. `$1` the global retention in days (the same parameter as above), `$2` the batch size.
/// The scan of `idx_audit_log_created_at` stops at the first batch's worth of due rows: nothing older than
/// 180 days is left in the table except `Mcp` rows that are due now, so no further index is needed.
pub(crate) const DELETE_MCP_BATCH_SQL: &str = "\
WITH doomed AS ( \
  SELECT id FROM audit_log \
  WHERE created_at < NOW() - make_interval(days => GREATEST($1::INT, 180)) \
    AND left(action, 3) = 'Mcp' \
  ORDER BY created_at \
  LIMIT $2 \
  FOR UPDATE SKIP LOCKED \
) \
DELETE FROM audit_log a USING doomed d WHERE a.id = d.id";

/// The rows a cutoff makes due, and the oldest of them. `$1` the retention in days. Two bounded
/// halves, the ordinary rows and the `Mcp` rows, each with the predicate of its delete statement.
/// The count is BOUNDED: each half looks at the oldest `DUE_COUNT_LIMIT + 1` due rows only (an index
/// scan that stops there, whatever the backlog), so the report of a table that never was pruned is
/// cheap; `min` of the oldest rows is the oldest row. The sum of the halves can be twice the limit;
/// anything over the limit is reported as "over".
pub(crate) const DUE_SQL: &str = "\
SELECT count(*)::BIGINT, min(created_at)::TEXT FROM ( \
  (SELECT created_at FROM audit_log \
   WHERE created_at < NOW() - make_interval(days => $1::INT) \
     AND left(action, 3) <> 'Mcp' \
   ORDER BY created_at \
   LIMIT 1000001) \
  UNION ALL \
  (SELECT created_at FROM audit_log \
   WHERE created_at < NOW() - make_interval(days => GREATEST($1::INT, 180)) \
     AND left(action, 3) = 'Mcp' \
   ORDER BY created_at \
   LIMIT 1000001) \
) due";

/// How many due rows the report counts exactly; more is reported as "over" this.
pub(crate) const DUE_COUNT_LIMIT: i64 = 1_000_000;

/// The connection of a run (see the module comment): a new one, with the bounds the DATABASE
/// enforces, `statement_timeout` and `lock_timeout`, set before anything else is sent. `Err`
/// carries the cause for the log. A timeout of 0 would mean "none" to the server: never sent.
pub(crate) async fn connect_for_run(
    conn_str: &str,
    limits: &RunLimits,
) -> Result<tokio_postgres::Client, String> {
    let client = crate::connect_postgres_within(conn_str, "audit-retention", CONNECT_LIMIT)
        .await
        .map_err(|e| format!("{e:#}"))?;
    let ms = |d: Duration| d.as_millis().max(1);
    client
        .batch_execute(&format!(
            "SET statement_timeout = {}; SET lock_timeout = {}",
            ms(limits.statement_timeout),
            ms(LOCK_TIMEOUT)
        ))
        .await
        .map_err(|e| {
            format!(
                "could not set the run bounds: {}",
                crate::vacuum_error_text(&e)
            )
        })?;
    Ok(client)
}

/// The rows a retention of `days` makes due: how many, and the oldest `created_at`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Due {
    pub rows: i64,
    pub oldest: Option<String>,
}

impl Due {
    /// The count as the log says it: the number, or `over 1000000` when the bound was reached.
    pub(crate) fn rows_text(&self) -> String {
        if self.rows > DUE_COUNT_LIMIT {
            format!("over {DUE_COUNT_LIMIT}")
        } else {
            self.rows.to_string()
        }
    }
}

pub(crate) async fn count_due(client: &tokio_postgres::Client, days: u32) -> Result<Due, String> {
    let Some(days_param) = cutoff_days(days) else {
        error!(days, "{ZERO_DAYS_REFUSED}");
        return Err(ZERO_DAYS_REFUSED.to_string());
    };
    let row = client
        .query_one(DUE_SQL, &[&days_param])
        .await
        .map_err(|e| crate::vacuum_error_text(&e))?;
    Ok(Due {
        rows: row.get(0),
        oldest: row.get(1),
    })
}

/// One run: batches until none is full or the cap is reached. Writes the ONE log line of the run
/// and counts the deleted rows (and the failure, if there was one).
pub(crate) async fn run_once(
    client: &tokio_postgres::Client,
    days: u32,
    limits: &RunLimits,
) -> RunOutcome {
    let mut outcome = RunOutcome {
        deleted: 0,
        batches: 0,
        capped: false,
        failed: false,
    };
    let Some(days_param) = cutoff_days(days) else {
        error!(days, "audit retention run refused: {ZERO_DAYS_REFUSED}");
        crate::metrics::audit_retention_failures().inc();
        outcome.failed = true;
        return outcome;
    };
    let mut failure: Option<String> = None;
    // two statements in a fixed order, the ordinary rows and then the `Mcp` rows (TL-V25-01), each
    // until a short batch; the cap and a failure end the whole run
    'classes: for (index, sql) in [DELETE_BATCH_SQL, DELETE_MCP_BATCH_SQL]
        .into_iter()
        .enumerate()
    {
        let mcp = index == 1;
        let class_started = std::time::Instant::now();
        let deleted_before = outcome.deleted;
        let mut stop = false;
        loop {
            let room = limits
                .max_rows_per_run
                .saturating_sub(i64::try_from(outcome.deleted).unwrap_or(i64::MAX));
            if room <= 0 {
                // the cap is reached: more rows are due only if the last batch was full, which is
                // how the loop got here
                outcome.capped = true;
                stop = true;
                break;
            }
            let size = limits.batch_rows.min(room).max(1);
            let attempt = tokio::time::timeout(
                limits.statement_timeout.saturating_add(BACKSTOP),
                client.execute(sql, &[&days_param, &size]),
            )
            .await;
            match attempt {
                Ok(Ok(rows)) => {
                    outcome.batches += 1;
                    outcome.deleted += rows;
                    if i64::try_from(rows).unwrap_or(i64::MAX) < size {
                        break; // a short batch: nothing (more) of this class is due
                    }
                }
                Ok(Err(err)) => {
                    outcome.failed = true;
                    failure = Some(crate::error_chain(&err));
                    stop = true;
                    break;
                }
                Err(_) => {
                    outcome.failed = true;
                    failure = Some("the statement did not finish in time".to_string());
                    stop = true;
                    break;
                }
            }
            if !limits.pause.is_zero() {
                tokio::time::sleep(limits.pause).await;
            }
        }
        if mcp {
            crate::metrics::record_mcp_retention_run(
                class_started.elapsed(),
                outcome.deleted - deleted_before,
            );
        }
        if stop {
            break 'classes;
        }
        // (no pause between the classes: the statement that ended the first one was a short batch, the
        // pause is for the full ones that follow each other)
    }
    if outcome.deleted > 0 {
        crate::metrics::audit_retention_deleted().inc_by(outcome.deleted);
    }
    match failure {
        None => info!(
            retention_days = days,
            deleted = outcome.deleted,
            batches = outcome.batches,
            capped = outcome.capped,
            "audit retention run"
        ),
        Some(cause) => {
            let failures = crate::metrics::audit_retention_failures().inc() + 1;
            warn!(
                retention_days = days,
                deleted = outcome.deleted,
                batches = outcome.batches,
                failures_total = failures,
                %cause,
                "audit retention run failed"
            );
        }
    }
    outcome
}

/// What the worker does, from the two settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Settings {
    pub days: u32,
    pub dry_run: bool,
}

/// One cycle of the worker: a connection of its own, the report of what is due (the first cycle
/// of a start, and every cycle of a dry run), the run (not in a dry run). Returns how long to wait
/// before the next cycle.
#[cfg(test)]
pub(crate) async fn run_cycle(
    conn_str: &str,
    settings: Settings,
    limits: &RunLimits,
    first: bool,
) -> Duration {
    run_cycle_reporting(conn_str, settings, limits, first)
        .await
        .0
}

/// [`run_cycle`], and whether the cycle did what the FIRST cycle of a start owes: `true` when
/// `first` was not asked for or the report of the rows due was written. A cycle that could not
/// connect, or could not count, returns `false`, deletes NOTHING when `first` was asked for (the
/// report is the record of what was about to go: no report, no delete), and the worker asks for
/// the first cycle again (`run_loop`).
pub(crate) async fn run_cycle_reporting(
    conn_str: &str,
    settings: Settings,
    limits: &RunLimits,
    first: bool,
) -> (Duration, bool) {
    let client = match connect_for_run(conn_str, limits).await {
        Ok(client) => client,
        Err(cause) => {
            let failures = crate::metrics::audit_retention_failures().inc() + 1;
            warn!(
                failures_total = failures,
                %cause,
                "audit retention run skipped: no database connection of its own"
            );
            return (RUN_INTERVAL_AFTER_FAILURE, !first);
        }
    };
    if first || settings.dry_run {
        match count_due(&client, settings.days).await {
            Ok(due) if settings.dry_run => info!(
                retention_days = settings.days,
                rows_due = %due.rows_text(),
                oldest_created_at = due.oldest.as_deref().unwrap_or("none"),
                "audit retention DRY RUN: these rows would be deleted, nothing is deleted"
            ),
            Ok(due) => info!(
                retention_days = settings.days,
                rows_due = %due.rows_text(),
                oldest_created_at = due.oldest.as_deref().unwrap_or("none"),
                max_rows_per_run = limits.max_rows_per_run,
                "audit retention first run: these rows are due; up to max_rows_per_run are \
                 deleted per run, the rest in the runs that follow"
            ),
            Err(cause) => {
                let failures = crate::metrics::audit_retention_failures().inc() + 1;
                warn!(
                    failures_total = failures,
                    %cause,
                    "audit retention could not count the rows that are due"
                );
                // a dry run has nothing else to do; a first run does not delete without its
                // report, and is asked for again
                return (RUN_INTERVAL_AFTER_FAILURE, !first);
            }
        }
    }
    if settings.dry_run {
        return (RUN_INTERVAL, true);
    }
    (
        wait_after(&run_once(&client, settings.days, limits).await),
        true,
    )
}

/// Whether the next cycle is still "the first": yes until a cycle reported (`run_cycle_reporting`).
pub(crate) fn first_after(first: bool, reported: bool) -> bool {
    first && !reported
}

/// The worker: a cycle, a wait, a cycle. Never returns; a failed cycle is logged and tried again.
pub(crate) async fn run_loop(
    conn_str: String,
    settings: Settings,
    limits: RunLimits,
    first_delay: Duration,
) {
    tokio::time::sleep(first_delay).await;
    let mut first = true;
    loop {
        let (wait, reported) = run_cycle_reporting(&conn_str, settings, &limits, first).await;
        // `first` stays until the report of the rows due was written (a failed connect or count
        // does not use it up)
        first = first_after(first, reported);
        tokio::time::sleep(wait).await;
    }
}

/// A spawned task that is aborted when the guard is dropped, so a supervisor that is itself
/// aborted does not leave the task it supervises running.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The text of a panic, for the log.
fn panic_text(err: tokio::task::JoinError) -> String {
    match err.try_into_panic() {
        Ok(payload) => payload
            .downcast_ref::<&str>()
            .map(|s| (*s).to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "a panic with no text".to_string()),
        Err(other) => other.to_string(),
    }
}

/// Runs `make()` as a task and starts it again after `restart_delay` when it panics (the panic is
/// logged at ERROR and counted, `metrics::audit_retention_panics`) or ends. A task that is
/// cancelled (the runtime is shutting down) ends the supervisor. The worker is a background loop
/// nobody awaits: without this a panic in it would end the retention silently, for good.
pub(crate) async fn supervise<F, Fut>(make: F, restart_delay: Duration)
where
    F: Fn() -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    loop {
        let mut task = AbortOnDrop(tokio::spawn(make()));
        match (&mut task.0).await {
            Ok(()) => warn!(
                ?restart_delay,
                "audit retention worker ended (it never should); starting it again"
            ),
            Err(err) if err.is_panic() => {
                let panics = crate::metrics::audit_retention_panics().inc() + 1;
                error!(
                    panics_total = panics,
                    ?restart_delay,
                    panic = %panic_text(err),
                    "audit retention worker panicked; starting it again"
                );
            }
            Err(_cancelled) => return,
        }
        tokio::time::sleep(restart_delay).await;
    }
}

/// Reads the settings and starts the worker of business-api (the mode that runs the other
/// background database worker and has `AUDIT_DB_RETENTION_DAYS` in the stack file). Logs what it
/// decided, once. (VEZHA-33 F2: a process always has a business database, so there is no
/// "no pool" answer.)
pub(crate) fn spawn_from_lookup(
    pool: PgPool,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Option<tokio::task::JoinHandle<()>> {
    start(pool, lookup, RunLimits::default(), FIRST_RUN_DELAY)
}

/// [`spawn_from_lookup`] with the bounds and the first delay as parameters (the tests use short
/// ones). `None`: no worker was started (retention off, or the setting is invalid).
pub(crate) fn start(
    pool: PgPool,
    lookup: &dyn Fn(&str) -> Option<String>,
    limits: RunLimits,
    first_delay: Duration,
) -> Option<tokio::task::JoinHandle<()>> {
    let dry_run = match dry_run_from_value(lookup(ENV_DRY_RUN).as_deref()) {
        Ok(dry_run) => dry_run,
        Err(message) => {
            error!(%message, "audit retention DRY RUN is on: the setting is unclear");
            true
        }
    };
    match retention_from_value(lookup(ENV_RETENTION_DAYS).as_deref()) {
        Ok(Retention::Days(days)) => {
            if dry_run {
                info!(
                    retention_days = days,
                    "audit retention worker started in DRY RUN (it logs the rows older than this and deletes nothing)"
                );
            } else {
                info!(
                    retention_days = days,
                    mcp_retention_days = MCP_RETENTION_DAYS.max(days),
                    "audit retention worker started (rows older than this are deleted; `Mcp` rows are kept for the second number)"
                );
            }
            let settings = Settings { days, dry_run };
            let conn_str = pool.conn_str.clone();
            Some(tokio::spawn(supervise(
                move || run_loop(conn_str.clone(), settings, limits, first_delay),
                RESTART_DELAY,
            )))
        }
        Ok(Retention::Disabled) => {
            info!("audit retention is off ({ENV_RETENTION_DAYS}=0): no audit row is deleted");
            None
        }
        Err(message) => {
            error!(%message, "audit retention is OFF: the setting is invalid, no audit row is deleted");
            None
        }
    }
}
