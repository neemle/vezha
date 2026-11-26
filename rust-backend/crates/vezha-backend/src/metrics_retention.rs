//! The retention and vacuum steps of the plain-PostgreSQL metrics storage (VEZHA-31, handoff D4,
//! D5): old data goes by DROPPING whole partitions (O(1), no bloat, no WAL storm), never by a
//! row delete. Library code, NOT wired into the service yet (see `metrics_partition`).
//!
//! The settings follow the pattern of the audit worker (`audit_retention`, VEZHA-206):
//!
//! * `METRICS_RAW_RETENTION_DAYS` (raw `metric_samples`; the legacy names
//!   `VEZHA_TIMESCALE_RETENTION_DAYS` and `TIMESCALE_RETENTION_DAYS` are read when it is unset),
//!   default 7 (today's raw retention); `METRICS_ROLLUP_RETENTION_DAYS` (`metric_samples_1m`), default 90;
//! * UNSET: the default; `0`: retention OFF for that table; a whole number from 1 to 36500: that
//!   many days; anything else, a BLANK value included: INVALID, retention is OFF for that table and
//!   the log says so at ERROR (data is never deleted on a value nobody meant). No value makes the
//!   cutoff later than "now minus one day" (the floor is enforced in `cutoff` as well, whoever
//!   calls);
//! * `METRICS_RETENTION_DRY_RUN`: `true`/`1`/`yes`/`on` = log what is due, drop nothing; unset,
//!   blank, `false`/`0`/`no`/`off` = drop; anything else is unclear and means a dry run, with an
//!   ERROR line.
//!
//! What a cycle drops (`retention_cycle`):
//!
//! * the partitions whose UPPER bound is at or before `now - retention`, oldest first, at most
//!   `RunLimits::max_partitions` (8) per cycle; the partition that holds now is never due (the
//!   retention is at least a day, and it is checked again explicitly);
//! * only partitions named by the scheme of `metrics_partition` (`parse_name`) and whose name agrees
//!   with their bound: a foreign table is never touched;
//! * the RAW table additionally only what the rollup has covered (`RollupGuard`): a raw partition
//!   the rollup has not seen yet is the only copy of that history, so a stalled rollup holds the
//!   drop back instead of losing data. Two conditions, both needed: the partition ENDS at or before
//!   the watermark minus the lookback (a partition that still holds a row newer than the watermark,
//!   or inside the lookback, is never dropped), and it STARTS at or after the rollup's floor (the
//!   first instant the rollup covered without a gap: a database whose rollup started a day back
//!   keeps the raw partitions older than that, which the rollup never saw);
//! * `ALTER TABLE parent DETACH PARTITION p CONCURRENTLY`, then `DROP TABLE p`, on a connection of
//!   its own with `lock_timeout` and `statement_timeout`; a lock or a timeout is a SKIP, tried again
//!   next cycle. An interrupted detach leaves the partition pending: the next cycle runs `DETACH ..
//!   FINALIZE` first (PostgreSQL allows ONE pending detach per table, so a pending partition that
//!   cannot be finalized ends the cycle). A partition detached but not dropped (the DROP failed)
//!   is found again by name and dropped;
//! * one advisory lock per table (`try_lock`): two workers at once do not drop twice, the second
//!   one reports `locked_out`.
//!
//! The first cycle of a start logs a report of what is due (partitions, bytes, estimated rows, the
//! oldest) BEFORE it drops (`due_report`): a table that was never pruned may lose a lot.
//!
//! The vacuum step (`vacuum_closed`) runs `VACUUM (ANALYZE)` ONCE per closed partition (so the
//! visibility map and the planner statistics of data that will not change again are final); the
//! fact is a row of `metric_maintenance_state` named `vacuumed:<partition>`.

#![allow(dead_code)] // the first slices are library code: the wiring is a later slice (TESTING.md)

use std::collections::BTreeSet;
use std::sync::OnceLock;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use prometheus_client::metrics::counter::Counter;
use tokio_postgres::error::SqlState;
use tracing::{error, info, warn};

pub(crate) use crate::audit_retention::Retention;
use crate::datetime::{self, Timestamp};
use crate::metrics_partition::{PartitionInfo, PartitionSpec, list_partitions};

pub(crate) const ENV_RAW_DAYS: &str = "METRICS_RAW_RETENTION_DAYS";
pub(crate) const ENV_RAW_DAYS_LEGACY: [&str; 2] =
    ["VEZHA_TIMESCALE_RETENTION_DAYS", "TIMESCALE_RETENTION_DAYS"];
pub(crate) const ENV_ROLLUP_DAYS: &str = "METRICS_ROLLUP_RETENTION_DAYS";
pub(crate) const ENV_DRY_RUN: &str = "METRICS_RETENTION_DRY_RUN";
/// 7 days: what the TimescaleDB schema keeps today (`RAW_RETENTION_DAYS` in `disk_usage.rs`, which
/// KEEP THE TWO EQUAL until the Timescale code is gone: pinned by a test in `disk_usage_tests`). A shorter
/// default would silently shorten the raw history of every database that switches storage.
pub(crate) const DEFAULT_RAW_DAYS: u32 = 7;
pub(crate) const DEFAULT_ROLLUP_DAYS: u32 = 90;
/// 100 years: the largest value (a bound for the arithmetic).
pub(crate) const MAX_RETENTION_DAYS: u32 = 36_500;
/// The floor: no setting makes a cutoff later than now minus this.
pub(crate) const MIN_CUTOFF_DAYS: i64 = 1;

const LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_LIMIT: Duration = Duration::from_secs(10);
pub(crate) const RUN_INTERVAL: Duration = Duration::from_secs(60 * 60);
pub(crate) const RUN_INTERVAL_AFTER_CAP: Duration = Duration::from_secs(60);
pub(crate) const RUN_INTERVAL_AFTER_FAILURE: Duration = Duration::from_secs(5 * 60);

pub(crate) fn partitions_dropped() -> &'static Counter<u64, AtomicU64> {
    static DROPPED: OnceLock<Counter<u64, AtomicU64>> = OnceLock::new();
    DROPPED.get_or_init(Counter::default)
}

pub(crate) fn retention_failures() -> &'static Counter<u64, AtomicU64> {
    static FAILURES: OnceLock<Counter<u64, AtomicU64>> = OnceLock::new();
    FAILURES.get_or_init(Counter::default)
}

pub(crate) fn retention_skips() -> &'static Counter<u64, AtomicU64> {
    static SKIPS: OnceLock<Counter<u64, AtomicU64>> = OnceLock::new();
    SKIPS.get_or_init(Counter::default)
}

// ---------------------------------------------------------------------------------------------
// the settings
// ---------------------------------------------------------------------------------------------

/// A retention setting: `None` = UNSET (the default), a blank value is an error. `Err` carries the
/// text for the log; the caller treats it as `Retention::Disabled`.
pub(crate) fn retention_from_value(
    name: &str,
    default_days: u32,
    raw: Option<&str>,
) -> Result<Retention, String> {
    let Some(raw) = raw else {
        return Ok(Retention::Days(default_days));
    };
    let value = raw.trim();
    if value.is_empty() {
        return Err(format!(
            "{name} is set but empty (leave it unset for the default of {default_days} days, 0 turns the retention off)"
        ));
    }
    // digits only: "-1", "+5", "1.5", "30d", "1e2" are all invalid
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "{name} is not a whole number of days (0 turns the retention off)"
        ));
    }
    match value.parse::<u32>() {
        Ok(0) => Ok(Retention::Disabled),
        Ok(days) if days <= MAX_RETENTION_DAYS => Ok(Retention::Days(days)),
        _ => Err(format!(
            "{name} is over {MAX_RETENTION_DAYS} days (0 turns the retention off)"
        )),
    }
}

/// `METRICS_RETENTION_DRY_RUN`: `Ok(true)` a dry run. `Err` carries the text for the log; the
/// caller treats it as a dry run (a drop cannot be undone).
pub(crate) fn dry_run_from_value(raw: Option<&str>) -> Result<bool, String> {
    let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(false);
    };
    match value.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(format!(
            "{ENV_DRY_RUN} is not true or false: treated as true, nothing is dropped"
        )),
    }
}

/// What the worker does, from the settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Settings {
    pub raw: Retention,
    pub rollup: Retention,
    pub dry_run: bool,
}

/// The settings and the problems found reading them (each one is logged at ERROR by the caller).
pub(crate) fn settings_from_lookup(
    lookup: &dyn Fn(&str) -> Option<String>,
) -> (Settings, Vec<String>) {
    let mut problems = Vec::new();
    // the new name wins; a legacy one is read only when the new one is not set at all
    let (raw_name, raw_value) = std::iter::once(ENV_RAW_DAYS)
        .chain(ENV_RAW_DAYS_LEGACY)
        .find_map(|name| lookup(name).map(|value| (name, value)))
        .map_or((ENV_RAW_DAYS, None), |(name, value)| (name, Some(value)));
    let raw = retention_from_value(raw_name, DEFAULT_RAW_DAYS, raw_value.as_deref())
        .unwrap_or_else(|problem| {
            problems.push(problem);
            Retention::Disabled
        });
    let rollup = retention_from_value(
        ENV_ROLLUP_DAYS,
        DEFAULT_ROLLUP_DAYS,
        lookup(ENV_ROLLUP_DAYS).as_deref(),
    )
    .unwrap_or_else(|problem| {
        problems.push(problem);
        Retention::Disabled
    });
    let dry_run = dry_run_from_value(lookup(ENV_DRY_RUN).as_deref()).unwrap_or_else(|problem| {
        problems.push(problem);
        true
    });
    (
        Settings {
            raw,
            rollup,
            dry_run,
        },
        problems,
    )
}

// ---------------------------------------------------------------------------------------------
// what is due
// ---------------------------------------------------------------------------------------------

/// The bounds of one run.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RunLimits {
    /// Partitions per cycle and table.
    pub max_partitions: usize,
    /// How long one statement may take (the database enforces it, `statement_timeout`).
    pub statement_timeout: Duration,
}

impl Default for RunLimits {
    fn default() -> Self {
        Self {
            max_partitions: 8,
            statement_timeout: Duration::from_secs(30),
        }
    }
}

/// The instant a partition must end at or before to be due: `now - max(days, 1 day)`.
pub(crate) fn cutoff(now: Timestamp, days: u32) -> Timestamp {
    let days = i64::from(days.min(MAX_RETENTION_DAYS)).max(MIN_CUTOFF_DAYS);
    datetime::plus_seconds(now, -days * 86_400)
}

/// Whether the rollup has covered what a raw partition holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RollupGuard {
    /// no condition (the rollup table itself)
    NotRequired,
    /// a partition is due only if it ends at or before this instant; `None` = the rollup has never
    /// run, so nothing is due
    CoveredUpTo(Option<Timestamp>),
    /// as `CoveredUpTo`, and a partition must also START at or after `floor` (the rollup's first
    /// covered instant): older raw history was never rolled up
    CoveredRange {
        floor: Timestamp,
        up_to: Option<Timestamp>,
    },
}

/// The partitions to drop now, oldest first, at most `max`: upper bound at or before the cutoff,
/// never the partition that holds `now`, the guard satisfied. The second answer is how many more
/// were due but held back by the guard.
pub(crate) fn due_partitions(
    parts: &[PartitionInfo],
    now: Timestamp,
    days: u32,
    guard: RollupGuard,
    max: usize,
) -> (Vec<&PartitionInfo>, usize, usize) {
    let cut = cutoff(now, days);
    let mut expired: Vec<&PartitionInfo> = parts
        .iter()
        .filter(|p| p.bounds.to <= cut)
        .filter(|p| !(p.bounds.from <= now && now < p.bounds.to))
        .collect();
    expired.sort_by_key(|p| p.bounds.from);
    let (covered, held): (Vec<_>, Vec<_>) = expired.into_iter().partition(|p| match guard {
        RollupGuard::NotRequired => true,
        RollupGuard::CoveredUpTo(None) => false,
        RollupGuard::CoveredUpTo(Some(up_to)) => p.bounds.to <= up_to,
        RollupGuard::CoveredRange { floor, up_to } => {
            p.bounds.from >= floor && up_to.is_some_and(|up_to| p.bounds.to <= up_to)
        }
    });
    let total = covered.len();
    let batch = covered.into_iter().take(max).collect();
    (batch, total, held.len())
}

/// How long to wait after a cycle.
pub(crate) fn wait_after(outcome: &Result<DropOutcome, String>) -> Duration {
    match outcome {
        Err(_) => RUN_INTERVAL_AFTER_FAILURE,
        Ok(o) if o.failed.is_some() => RUN_INTERVAL_AFTER_FAILURE,
        Ok(o) if o.capped => RUN_INTERVAL_AFTER_CAP,
        Ok(_) => RUN_INTERVAL,
    }
}

// ---------------------------------------------------------------------------------------------
// the database side
// ---------------------------------------------------------------------------------------------

/// The connection of a run: a new one with `statement_timeout` and `lock_timeout` set first. A
/// timeout of 0 would mean "none" to the server: never sent.
pub(crate) async fn connect_for_run(
    conn_str: &str,
    limits: &RunLimits,
) -> Result<tokio_postgres::Client, String> {
    let client = crate::connect_postgres_within(conn_str, "metrics-maintenance", CONNECT_LIMIT)
        .await
        .map_err(|e| format!("{e:#}"))?;
    apply_bounds(&client, limits).await?;
    Ok(client)
}

/// `statement_timeout` and `lock_timeout` of a connection of a run.
pub(crate) async fn apply_bounds(
    client: &tokio_postgres::Client,
    limits: &RunLimits,
) -> Result<(), String> {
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
        })
}

pub(crate) fn lock_name(spec: &PartitionSpec) -> String {
    format!("vezha.metrics.retention.{}", spec.parent())
}

/// Takes the session advisory lock of the retention of `spec`'s table: `true` = taken.
pub(crate) async fn try_lock(
    client: &tokio_postgres::Client,
    spec: &PartitionSpec,
) -> Result<bool, String> {
    client
        .query_one(
            "SELECT pg_try_advisory_lock(hashtext($1))",
            &[&lock_name(spec)],
        )
        .await
        .map(|row| row.get::<_, bool>(0))
        .map_err(|e| crate::vacuum_error_text(&e))
}

async fn unlock(client: &tokio_postgres::Client, spec: &PartitionSpec) {
    let _ = client
        .query_one(
            "SELECT pg_advisory_unlock(hashtext($1))",
            &[&lock_name(spec)],
        )
        .await;
}

/// The read side of the rollup the raw retention asks: the instant up to which raw partitions may
/// go (watermark minus the lookback), `None` when the rollup never ran.
pub(crate) async fn rollup_covered_up_to(
    client: &tokio_postgres::Client,
) -> Result<RollupGuard, String> {
    let watermark = crate::metrics_rollup::read_watermark(client).await?;
    let up_to = watermark.map(|w| {
        datetime::plus_seconds(
            w,
            -crate::metrics_rollup::LOOKBACK_MINUTES * crate::metrics_rollup::BUCKET_SECS,
        )
    });
    Ok(match crate::metrics_rollup::read_floor(client).await? {
        Some(floor) => RollupGuard::CoveredRange { floor, up_to },
        // no floor recorded (a watermark that predates it): only the watermark is known
        None => RollupGuard::CoveredUpTo(up_to),
    })
}

/// Tables named by the scheme of `spec` that are NOT partitions any more (a detach whose drop
/// failed): the leftovers of an interrupted run. Listed with the bound their name encodes.
pub(crate) async fn list_detached_orphans(
    client: &tokio_postgres::Client,
    spec: &PartitionSpec,
) -> Result<Vec<PartitionInfo>, String> {
    let rows = client
        .query(
            "SELECT c.relname::TEXT, pg_total_relation_size(c.oid)::BIGINT, c.reltuples::BIGINT \
             FROM pg_class c \
             WHERE c.relnamespace = (SELECT relnamespace FROM pg_class WHERE oid = to_regclass($1)) \
               AND c.relkind = 'r' AND NOT c.relispartition AND c.relname LIKE $2 ESCAPE '\\'",
            &[&spec.parent(), &format!("{}\\_%", spec.parent().replace('_', "\\_"))],
        )
        .await
        .map_err(|e| crate::vacuum_error_text(&e))?;
    let mut out = Vec::new();
    for row in rows {
        let name: String = row.get(0);
        let Some(from) = spec.parse_name(&name) else {
            continue;
        };
        out.push(PartitionInfo {
            name,
            bounds: spec.bounds_of(from),
            detach_pending: false,
            bytes: row.get(1),
            est_rows: row.get(2),
        });
    }
    out.sort_by_key(|p| p.bounds.from);
    Ok(out)
}

/// What is due, as the first cycle of a start reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DueReport {
    pub partitions: usize,
    pub bytes: i64,
    /// the planner's estimate; -1 = unknown (never analyzed)
    pub est_rows: i64,
    pub oldest_from: Option<Timestamp>,
}

pub(crate) fn due_report(due: &[&PartitionInfo]) -> DueReport {
    DueReport {
        partitions: due.len(),
        bytes: due.iter().map(|p| p.bytes).sum(),
        est_rows: if due.iter().any(|p| p.est_rows < 0) {
            -1
        } else {
            due.iter().map(|p| p.est_rows).sum()
        },
        oldest_from: due.iter().map(|p| p.bounds.from).min(),
    }
}

/// What one cycle for one table did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct DropOutcome {
    /// partitions due (before the per-cycle cap)
    pub due: usize,
    /// due but held back because the rollup has not covered them
    pub held_back_by_rollup: usize,
    /// chosen, then held back at the last look because the table still has a row at or after the
    /// covered instant
    pub held_back_by_rows: Vec<String>,
    pub dropped: Vec<String>,
    /// a lock or a timeout: tried again next cycle
    pub skipped: Vec<(String, String)>,
    /// the cause of a failure that ended the cycle
    pub failed: Option<String>,
    /// more partitions were due than the per-cycle cap
    pub capped: bool,
    pub dry_run: bool,
    /// the due names of a dry run (also what a real run chose)
    pub chosen: Vec<String>,
    /// another worker holds the lock of this table: nothing was done
    pub locked_out: bool,
    pub report: Option<DueReport>,
}

fn lock_or_timeout(err: &tokio_postgres::Error) -> bool {
    matches!(
        err.code(),
        Some(c) if *c == SqlState::LOCK_NOT_AVAILABLE || *c == SqlState::QUERY_CANCELED
    )
}

fn quoted(name: &str) -> String {
    format!("\"{name}\"")
}

/// The inputs of one retention cycle of one table.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Cycle {
    pub retention: Retention,
    pub guard: RollupGuard,
    /// the database's clock
    pub now: Timestamp,
    pub dry_run: bool,
    /// log (and return) the report of what is due: the first cycle of a start
    pub report_first: bool,
}

/// One cycle of the retention of ONE table: the partitions of `spec` older than the retention are
/// detached and dropped (or, in a dry run, only named). See the module comment.
pub(crate) async fn retention_cycle(
    client: &tokio_postgres::Client,
    spec: &PartitionSpec,
    cycle: &Cycle,
    limits: &RunLimits,
) -> Result<DropOutcome, String> {
    let mut outcome = DropOutcome {
        dry_run: cycle.dry_run,
        ..DropOutcome::default()
    };
    let Retention::Days(days) = cycle.retention else {
        return Ok(outcome); // retention off: nothing is looked at, nothing is dropped
    };
    if !try_lock(client, spec).await? {
        outcome.locked_out = true;
        return Ok(outcome);
    }
    let result = cycle_locked(client, spec, days, cycle, limits, &mut outcome).await;
    unlock(client, spec).await;
    result.map(|()| outcome)
}

async fn cycle_locked(
    client: &tokio_postgres::Client,
    spec: &PartitionSpec,
    days: u32,
    cycle: &Cycle,
    limits: &RunLimits,
    outcome: &mut DropOutcome,
) -> Result<(), String> {
    let (now, guard) = (cycle.now, cycle.guard);
    let mut parts: Vec<PartitionInfo> = list_partitions(client, spec.parent())
        .await?
        .into_iter()
        // a foreign table, or a partition whose name does not agree with its bound, is not ours
        .filter(|p| spec.parse_name(&p.name) == Some(p.bounds.from))
        .collect();
    let orphans = list_detached_orphans(client, spec).await?;
    let attached: BTreeSet<String> = parts.iter().map(|p| p.name.clone()).collect();
    parts.extend(orphans.into_iter().filter(|o| !attached.contains(&o.name)));
    // an interrupted detach is finished before anything else: PostgreSQL allows one at a time
    parts.sort_by_key(|p| (!p.detach_pending, p.bounds.from));
    let pending: Vec<&PartitionInfo> = parts.iter().filter(|p| p.detach_pending).collect();
    let (mut batch, total, held) = due_partitions(&parts, now, days, guard, limits.max_partitions);
    // a pending detach first: PostgreSQL allows one at a time
    batch.sort_by_key(|p| (!p.detach_pending, p.bounds.from));
    outcome.due = total;
    outcome.held_back_by_rollup = held;
    outcome.capped = total > batch.len();
    outcome.chosen = batch.iter().map(|p| p.name.clone()).collect();
    if cycle.report_first || outcome.dry_run {
        let report = due_report(&batch);
        info!(
            table = spec.parent(),
            retention_days = days,
            partitions_due = total,
            held_back_by_rollup = held,
            bytes_in_this_batch = report.bytes,
            est_rows_in_this_batch = report.est_rows,
            oldest_partition_from = report
                .oldest_from
                .map_or_else(|| "none".to_string(), datetime::to_rfc3339),
            dry_run = outcome.dry_run,
            "metrics retention: partitions due"
        );
        outcome.report = Some(report);
    }
    if held > 0 {
        warn!(
            table = spec.parent(),
            held_back_by_rollup = held,
            "metrics retention holds back raw partitions the rollup has not covered yet"
        );
    }
    if outcome.dry_run {
        return Ok(());
    }
    // a pending detach that is not itself due still has to be finished (it is attached and waits)
    for p in pending {
        if !outcome.chosen.contains(&p.name)
            && let Err(err) = finalize(client, spec, p).await
        {
            if lock_or_timeout(&err) {
                outcome
                    .skipped
                    .push((p.name.clone(), crate::vacuum_error_text(&err)));
                retention_skips().inc();
                return Ok(()); // one pending detach at a time: nothing else can start
            }
            fail(outcome, &p.name, &err);
            return Ok(());
        }
    }
    for p in &batch {
        // the last look before a drop, on the DATA: a raw table that still holds a row at or after
        // the covered instant is never dropped, whatever its name or bounds say (a detached
        // leftover is judged by its name only)
        if let Some(up_to) = guard_up_to(guard) {
            match has_rows_at_or_after(client, &p.name, up_to).await {
                Ok(false) => {}
                Ok(true) => {
                    outcome.held_back_by_rows.push(p.name.clone());
                    warn!(
                        table = spec.parent(),
                        partition = %p.name,
                        "metrics retention holds back a raw partition that still has rows the rollup has not covered"
                    );
                    continue;
                }
                Err(err) if lock_or_timeout(&err) => {
                    retention_skips().inc();
                    outcome
                        .skipped
                        .push((p.name.clone(), crate::vacuum_error_text(&err)));
                    break;
                }
                Err(err) => {
                    fail(outcome, &p.name, &err);
                    return Ok(());
                }
            }
        }
        let step = if p.detach_pending {
            finalize(client, spec, p).await
        } else if is_attached(client, spec, p).await {
            detach(client, spec, p).await
        } else {
            Ok(()) // a leftover table: only the drop is missing
        };
        let step = match step {
            Ok(()) => {
                client
                    .batch_execute(&format!("DROP TABLE IF EXISTS {}", quoted(&p.name)))
                    .await
            }
            Err(err) => Err(err),
        };
        match step {
            Ok(()) => {
                partitions_dropped().inc();
                outcome.dropped.push(p.name.clone());
            }
            Err(err) if lock_or_timeout(&err) => {
                retention_skips().inc();
                outcome
                    .skipped
                    .push((p.name.clone(), crate::vacuum_error_text(&err)));
                break; // a pending detach blocks the next one anyway; try again next cycle
            }
            Err(err) => {
                fail(outcome, &p.name, &err);
                return Ok(());
            }
        }
    }
    info!(
        table = spec.parent(),
        dropped = outcome.dropped.len(),
        skipped = outcome.skipped.len(),
        capped = outcome.capped,
        "metrics retention run"
    );
    Ok(())
}

/// The instant a raw partition must hold no row at or after, when the guard has one.
fn guard_up_to(guard: RollupGuard) -> Option<Timestamp> {
    match guard {
        RollupGuard::NotRequired | RollupGuard::CoveredUpTo(None) => None,
        RollupGuard::CoveredUpTo(Some(up_to)) => Some(up_to),
        RollupGuard::CoveredRange { up_to, .. } => up_to,
    }
}

/// Whether the raw table `name` has a row with `recorded_at >= from` (an index probe on a real
/// partition: the BRIN index of the parent).
async fn has_rows_at_or_after(
    client: &tokio_postgres::Client,
    name: &str,
    from: Timestamp,
) -> Result<bool, tokio_postgres::Error> {
    client
        .query_one(
            &format!(
                "SELECT EXISTS (SELECT 1 FROM {} WHERE recorded_at >= $1)",
                quoted(name)
            ),
            &[&from],
        )
        .await
        .map(|row| row.get::<_, bool>(0))
}

fn fail(outcome: &mut DropOutcome, name: &str, err: &tokio_postgres::Error) {
    let cause = format!("{name}: {}", crate::vacuum_error_text(err));
    let failures = retention_failures().inc() + 1;
    error!(failures_total = failures, %cause, "metrics retention failed");
    outcome.failed = Some(cause);
}

async fn is_attached(
    client: &tokio_postgres::Client,
    spec: &PartitionSpec,
    p: &PartitionInfo,
) -> bool {
    client
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM pg_inherits WHERE inhparent = to_regclass($1) \
                            AND inhrelid = to_regclass($2))",
            &[&spec.parent(), &p.name],
        )
        .await
        .map(|row| row.get::<_, bool>(0))
        .unwrap_or(false)
}

async fn detach(
    client: &tokio_postgres::Client,
    spec: &PartitionSpec,
    p: &PartitionInfo,
) -> Result<(), tokio_postgres::Error> {
    client
        .batch_execute(&format!(
            "ALTER TABLE {} DETACH PARTITION {} CONCURRENTLY",
            spec.parent(),
            quoted(&p.name)
        ))
        .await
}

async fn finalize(
    client: &tokio_postgres::Client,
    spec: &PartitionSpec,
    p: &PartitionInfo,
) -> Result<(), tokio_postgres::Error> {
    client
        .batch_execute(&format!(
            "ALTER TABLE {} DETACH PARTITION {} FINALIZE",
            spec.parent(),
            quoted(&p.name)
        ))
        .await
}

// ---------------------------------------------------------------------------------------------
// vacuum of closed partitions
// ---------------------------------------------------------------------------------------------

/// A partition is closed when it ended this long ago (late rows and the rollup lookback are done).
pub(crate) const CLOSED_AFTER_SECS: i64 = 10 * 60;
/// Partitions vacuumed per cycle.
pub(crate) const MAX_VACUUMS_PER_CYCLE: usize = 2;

/// The bound of ONE `VACUUM (ANALYZE)` of a closed partition. The connection's own
/// `statement_timeout` (30 s, `RunLimits`) is meant for DDL and catalog reads: a closed 6 hour
/// partition of a busy fleet takes minutes to vacuum and was cancelled every hour, never recorded as
/// vacuumed. Not an environment setting: a vacuum that needs more than this is not a vacuum of one
/// partition and should be looked at.
pub(crate) const VACUUM_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// `VACUUM (ANALYZE)` of one table under `timeout` instead of the connection's `statement_timeout`,
/// which is put back on every path. (A VACUUM cannot run in a multi-statement batch or a
/// transaction, so the setting is its own round trip.)
pub(crate) async fn vacuum_with_own_timeout(
    client: &tokio_postgres::Client,
    table: &str,
    timeout: Duration,
) -> Result<(), String> {
    let text = |e: tokio_postgres::Error| crate::vacuum_error_text(&e);
    let previous: String = client
        .query_one("SELECT current_setting('statement_timeout')", &[])
        .await
        .map_err(text)?
        .get(0);
    client
        .batch_execute(&format!(
            "SET statement_timeout = {}",
            timeout.as_millis().max(1)
        ))
        .await
        .map_err(text)?;
    let vacuum = client
        .batch_execute(&format!("VACUUM (ANALYZE) {}", quoted(table)))
        .await;
    // `previous` is the server's own rendering of a value it accepted ('30s', '0')
    let restore = client
        .batch_execute(&format!(
            "SET statement_timeout = '{}'",
            previous.replace('\'', "")
        ))
        .await;
    vacuum.map_err(text)?;
    restore.map_err(text)
}

fn vacuumed_key(partition: &str) -> String {
    format!("vacuumed:{partition}")
}

/// `VACUUM (ANALYZE)` of the closed partitions of `spec` that never had one, at most
/// `MAX_VACUUMS_PER_CYCLE`, oldest first; returns their names. The open partitions are left to
/// autovacuum. The fact is recorded after each vacuum; records of partitions that no longer exist
/// are removed.
pub(crate) async fn vacuum_closed(
    client: &tokio_postgres::Client,
    spec: &PartitionSpec,
    now: Timestamp,
) -> Result<Vec<String>, String> {
    let parts: Vec<PartitionInfo> = list_partitions(client, spec.parent())
        .await?
        .into_iter()
        .filter(|p| spec.parse_name(&p.name) == Some(p.bounds.from) && !p.detach_pending)
        .collect();
    let recorded: Vec<String> = client
        .query(
            "SELECT name FROM metric_maintenance_state WHERE name LIKE 'vacuumed:%'",
            &[],
        )
        .await
        .map_err(|e| crate::vacuum_error_text(&e))?
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect();
    let closed_before = datetime::plus_seconds(now, -CLOSED_AFTER_SECS);
    let mut done = Vec::new();
    for p in parts
        .iter()
        .filter(|p| p.bounds.to <= closed_before)
        .filter(|p| !recorded.contains(&vacuumed_key(&p.name)))
        .take(MAX_VACUUMS_PER_CYCLE)
    {
        vacuum_with_own_timeout(client, &p.name, VACUUM_TIMEOUT).await?;
        client
            .execute(
                "INSERT INTO metric_maintenance_state (name, watermark, updated_at) \
                 VALUES ($1, $2, now()) ON CONFLICT (name) DO NOTHING",
                &[&vacuumed_key(&p.name), &p.bounds.to],
            )
            .await
            .map_err(|e| crate::vacuum_error_text(&e))?;
        done.push(p.name.clone());
    }
    // records of this table's partitions that are gone
    let stale: Vec<String> = recorded
        .iter()
        .filter(|key| {
            key.strip_prefix("vacuumed:")
                .is_some_and(|name| spec.parse_name(name).is_some())
        })
        .filter(|key| !parts.iter().any(|p| vacuumed_key(&p.name) == **key))
        .cloned()
        .collect();
    if !stale.is_empty() {
        client
            .execute(
                "DELETE FROM metric_maintenance_state WHERE name = ANY($1::TEXT[])",
                &[&stale],
            )
            .await
            .map_err(|e| crate::vacuum_error_text(&e))?;
    }
    Ok(done)
}
