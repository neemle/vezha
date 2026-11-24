//! The retention of `audit_log` rows (VEZHA-206): an application-owned worker deletes the rows
//! older than `AUDIT_DB_RETENTION_DAYS` days (the stack default is 30).
//!
//! The setting (`retention_from_value`):
//! * unset or blank: the default, 30 days (the stack file passes an empty value when the
//!   owner's env file has none);
//! * `0`: retention is OFF, nothing is ever deleted;
//! * a whole number from 1 to 36500: that many days;
//! * anything else (negative, not a number, a fraction, a number over 36500): INVALID. The
//!   worker then does NOT run (retention is off) and says so in the log at ERROR once at start:
//!   the rows are evidence, a typo must never turn into a delete. Never "delete everything":
//!   no value of the setting makes the cutoff later than "now minus one day".
//!
//! The run (`run_once`) is bounded in every way: at most `RunLimits::batch_rows` rows per
//! statement, at most `RunLimits::max_rows_per_run` rows per run (so at most
//! `max_rows_per_run / batch_rows` statements; the backlog of a first run goes on in the next
//! one, which starts soon after a capped run), a pause between statements, a time limit per
//! statement, and ONE log line per run. The cutoff is the database's clock, so replicas agree.
//!
//! Two replicas running the same worker are harmless: a batch selects its rows `FOR UPDATE SKIP
//! LOCKED`, so the second replica takes other rows or none, a row is deleted once, and a delete
//! of a row that is already gone changes nothing. A cluster deletion cascades into `audit_log`
//! by its foreign key and is not touched by the worker; a row the cascade holds is skipped.
//!
//! The rows go by `created_at` and the statement is served by `idx_audit_log_created_at`
//! (before VEZHA-206 the table had only `(cluster_id, created_at DESC)`, which does not serve a
//! cutoff over all clusters).
//!
//! Metric: `metrics::audit_retention_deleted()`, a process-wide counter that is not in the
//! scrape registry (the pattern of `audit_write_failures`).

use std::time::Duration;

use tracing::{error, info, warn};

use crate::PgPool;

pub(crate) const ENV_RETENTION_DAYS: &str = "AUDIT_DB_RETENTION_DAYS";
pub(crate) const DEFAULT_RETENTION_DAYS: u32 = 30;
/// 100 years: the largest value the setting takes (a bound for the interval arithmetic).
pub(crate) const MAX_RETENTION_DAYS: u32 = 36_500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Retention {
    /// Nothing is ever deleted.
    Disabled,
    /// Rows older than this many days are deleted (1..=`MAX_RETENTION_DAYS`).
    Days(u32),
}

/// The value of `AUDIT_DB_RETENTION_DAYS`, see the module comment. `Err` carries the message
/// for the log; the caller treats it as [`Retention::Disabled`].
pub(crate) fn retention_from_value(raw: Option<&str>) -> Result<Retention, String> {
    let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(Retention::Days(DEFAULT_RETENTION_DAYS));
    };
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

/// The bounds of one run.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RunLimits {
    /// Rows per DELETE statement.
    pub batch_rows: i64,
    /// Rows per run; a run that reaches it stops and the next one goes on.
    pub max_rows_per_run: i64,
    /// Pause between two statements of a run.
    pub pause: Duration,
    /// How long one statement may take.
    pub statement_timeout: Duration,
}

impl Default for RunLimits {
    fn default() -> Self {
        Self {
            batch_rows: 1_000,
            max_rows_per_run: 100_000,
            pause: Duration::from_millis(200),
            statement_timeout: Duration::from_secs(60),
        }
    }
}

/// How often a run starts, and how soon the next one starts after a capped run (more rows are
/// due) or a failed one.
const RUN_INTERVAL: Duration = Duration::from_secs(60 * 60);
const RUN_INTERVAL_AFTER_CAP: Duration = Duration::from_secs(60);
const RUN_INTERVAL_AFTER_FAILURE: Duration = Duration::from_secs(5 * 60);
/// The first run waits for the service to settle.
const FIRST_RUN_DELAY: Duration = Duration::from_secs(120);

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

/// One batch: the oldest due rows, taken `FOR UPDATE SKIP LOCKED`, deleted by id. `$1` the
/// retention in days, `$2` the batch size.
pub(crate) const DELETE_BATCH_SQL: &str = "\
WITH doomed AS ( \
  SELECT id FROM audit_log \
  WHERE created_at < NOW() - make_interval(days => $1::INT) \
  ORDER BY created_at \
  LIMIT $2 \
  FOR UPDATE SKIP LOCKED \
) \
DELETE FROM audit_log a USING doomed d WHERE a.id = d.id";

/// One run: batches until none is full or the cap is reached. Writes the ONE log line of the run
/// and counts the deleted rows.
pub(crate) async fn run_once(
    client: &tokio_postgres::Client,
    days: u32,
    limits: &RunLimits,
) -> RunOutcome {
    let days_param = i32::try_from(days.min(MAX_RETENTION_DAYS)).unwrap_or(i32::MAX);
    let mut outcome = RunOutcome {
        deleted: 0,
        batches: 0,
        capped: false,
        failed: false,
    };
    let mut failure: Option<String> = None;
    loop {
        let room = limits
            .max_rows_per_run
            .saturating_sub(i64::try_from(outcome.deleted).unwrap_or(i64::MAX));
        if room <= 0 {
            // the cap is reached: more rows are due only if the last batch was full, which is
            // how the loop got here
            outcome.capped = true;
            break;
        }
        let size = limits.batch_rows.min(room).max(1);
        let attempt = tokio::time::timeout(
            limits.statement_timeout,
            client.execute(DELETE_BATCH_SQL, &[&days_param, &size]),
        )
        .await;
        match attempt {
            Ok(Ok(rows)) => {
                outcome.batches += 1;
                outcome.deleted += rows;
                if i64::try_from(rows).unwrap_or(i64::MAX) < size {
                    break; // a short batch: nothing (more) is due
                }
            }
            Ok(Err(err)) => {
                outcome.failed = true;
                failure = Some(crate::error_chain(&err));
                break;
            }
            Err(_) => {
                outcome.failed = true;
                failure = Some("the statement did not finish in time".to_string());
                break;
            }
        }
        if !limits.pause.is_zero() {
            tokio::time::sleep(limits.pause).await;
        }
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
        Some(cause) => warn!(
            retention_days = days,
            deleted = outcome.deleted,
            batches = outcome.batches,
            %cause,
            "audit retention run failed"
        ),
    }
    outcome
}

/// The worker: a run, a wait, a run. Never returns; a failed run is logged and tried again.
pub(crate) async fn run_loop(pool: PgPool, days: u32, limits: RunLimits, first_delay: Duration) {
    tokio::time::sleep(first_delay).await;
    loop {
        let wait = match pool.get().await {
            Ok(conn) => {
                let outcome = run_once(&conn, days, &limits).await;
                if outcome.failed {
                    RUN_INTERVAL_AFTER_FAILURE
                } else if outcome.capped {
                    RUN_INTERVAL_AFTER_CAP
                } else {
                    RUN_INTERVAL
                }
            }
            Err(err) => {
                warn!(?err, "audit retention run skipped: no database connection");
                RUN_INTERVAL_AFTER_FAILURE
            }
        };
        tokio::time::sleep(wait).await;
    }
}

/// Reads the setting and starts the worker on `pool` (business-api, which runs the other
/// background database worker and has `AUDIT_DB_RETENTION_DAYS` in the stack file). Logs what
/// it decided, once.
pub(crate) fn spawn_from_lookup(pool: PgPool, lookup: &dyn Fn(&str) -> Option<String>) {
    start(pool, lookup, RunLimits::default(), FIRST_RUN_DELAY);
}

/// [`spawn_from_lookup`] with the bounds and the first delay as parameters (the tests use short
/// ones). `None`: no worker was started (retention off, or the setting is invalid).
pub(crate) fn start(
    pool: PgPool,
    lookup: &dyn Fn(&str) -> Option<String>,
    limits: RunLimits,
    first_delay: Duration,
) -> Option<tokio::task::JoinHandle<()>> {
    match retention_from_value(lookup(ENV_RETENTION_DAYS).as_deref()) {
        Ok(Retention::Days(days)) => {
            info!(
                retention_days = days,
                "audit retention worker started (rows older than this are deleted)"
            );
            Some(tokio::spawn(run_loop(pool, days, limits, first_delay)))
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
