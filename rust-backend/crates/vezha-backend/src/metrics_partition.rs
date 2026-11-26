//! The partition manager of the plain-PostgreSQL metrics storage (VEZHA-31, first slices): the pure
//! boundary / naming / DDL math, and the few statements that create and list partitions.
//!
//! This module is NOT wired into the running service yet (`#![allow(dead_code)]` below says so):
//! the production metrics database is still the TimescaleDB one and nothing here runs against it.
//! `metrics_maintenance` (the switch, default OFF) is the one entry point a later slice starts.
//!
//! The design is the one of the architect handoff on VEZHA-31 (D1, D2):
//!
//! * the raw table `metric_samples` is RANGE partitioned on `recorded_at` into 6 hour partitions
//!   named `metric_samples_YYYYMMDDHH`, the rollup table `metric_samples_1m` on `bucket` into daily
//!   partitions named `metric_samples_1m_YYYYMMDD`; every boundary is UTC and is written with an
//!   explicit `+00:00`, so the session `TimeZone` of the connection that creates a partition never
//!   moves a boundary;
//! * `FROM` is inclusive and `TO` exclusive: a row exactly on a boundary belongs to the LATER
//!   partition;
//! * there is NO default partition (it would block `ATTACH` and hide a missing partition);
//! * `ensure_between` is idempotent (`CREATE TABLE IF NOT EXISTS .. PARTITION OF`) and takes
//!   `pg_advisory_xact_lock` first, so two callers at once (two replicas, the writer's retry and
//!   the loop) never race on the catalog (without it the second caller fails with a duplicate-key
//!   error from `pg_type`);
//! * the writer's safety net (`execute_with_partition_retry`): a row with no partition is SQLSTATE
//!   23514 without a constraint name ("no partition of relation .. found for row"; the language of
//!   the message is never looked at); the writer ensures the partitions around the DATABASE's now
//!   and retries ONCE; a second failure is counted, logged at ERROR and returned (the sample is
//!   lost, as it is today on any other write error);
//! * a partition-creating DDL takes ACCESS EXCLUSIVE on the parent and queues behind any reader, so
//!   every ensure batch starts with `SET LOCAL lock_timeout` (`EnsurePolicy`, 2 s) and a lock
//!   timeout (SQLSTATE 55P03) is RETRYABLE, never permanent: the ensure is tried again with a
//!   growing pause (`ensure_retrying`, 3 attempts) and every timeout is counted
//!   (`ensure_lock_timeouts`).
//!
//! All time here is `datetime::Timestamp` (UTC); nothing reads the host's time zone.

#![allow(dead_code)] // the first slices are library code: the wiring is a later slice (TESTING.md)

use std::sync::OnceLock;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use prometheus_client::metrics::counter::Counter;
use tokio_postgres::error::SqlState;
use tokio_postgres::types::ToSql;
use tracing::{error, warn};

use crate::datetime::{self, Timestamp};

pub(crate) const RAW_TABLE: &str = "metric_samples";
pub(crate) const ROLLUP_TABLE: &str = "metric_samples_1m";

/// Partitions created ahead of now: two days (handoff D1).
pub(crate) const ENSURE_AHEAD_HOURS: i64 = 48;
/// A bound on one `ensure_between` call: a mistyped range must not create a million tables.
pub(crate) const MAX_PARTITIONS_PER_CALL: usize = 2_000;
/// The advisory lock key (hashed by the database) every partition DDL takes.
pub(crate) const PARTITION_LOCK_NAME: &str = "vezha.metrics.partitions";

const SECS_PER_HOUR: i64 = 3_600;

/// Rows that found no partition twice (after the retry): lost samples. Process-wide, like the
/// other counters of the workers; never asserted on by a test that shares a process.
pub(crate) fn lost_samples() -> &'static Counter<u64, AtomicU64> {
    static LOST: OnceLock<Counter<u64, AtomicU64>> = OnceLock::new();
    LOST.get_or_init(Counter::default)
}

/// Writes that hit a missing partition and were saved by the ensure-and-retry.
pub(crate) fn partition_retries() -> &'static Counter<u64, AtomicU64> {
    static RETRIES: OnceLock<Counter<u64, AtomicU64>> = OnceLock::new();
    RETRIES.get_or_init(Counter::default)
}

/// Partition DDL that gave up waiting for a lock (a reader of the parent held it): every timeout,
/// each attempt of a retry loop counted once. Process-wide, like the other counters.
pub(crate) fn ensure_lock_timeouts() -> &'static Counter<u64, AtomicU64> {
    static TIMEOUTS: OnceLock<Counter<u64, AtomicU64>> = OnceLock::new();
    TIMEOUTS.get_or_init(Counter::default)
}

/// How long the partition DDL of one batch may wait for a lock (`SET LOCAL lock_timeout`).
pub(crate) const ENSURE_LOCK_TIMEOUT: Duration = Duration::from_secs(2);
/// How many times a lock timeout is tried again (the first try included).
pub(crate) const ENSURE_ATTEMPTS: u32 = 3;
/// The pause after the first lock timeout; it doubles after each one.
pub(crate) const ENSURE_BACKOFF: Duration = Duration::from_millis(250);

/// The bounds of the partition DDL: the lock timeout of one batch and the retry loop of
/// `ensure_retrying`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EnsurePolicy {
    pub lock_timeout: Duration,
    /// tries, the first included (at least 1)
    pub attempts: u32,
    /// the pause after the first lock timeout; doubled after each one
    pub backoff: Duration,
}

impl Default for EnsurePolicy {
    fn default() -> Self {
        Self {
            lock_timeout: ENSURE_LOCK_TIMEOUT,
            attempts: ENSURE_ATTEMPTS,
            backoff: ENSURE_BACKOFF,
        }
    }
}

/// Why an ensure failed. A lock timeout is its own kind because it is RETRYABLE: the parent is busy
/// (a reader, another DDL), the partitions are not wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EnsureError {
    LockTimeout(String),
    Failed(String),
}

impl EnsureError {
    pub(crate) fn is_lock_timeout(&self) -> bool {
        matches!(self, EnsureError::LockTimeout(_))
    }
}

impl std::fmt::Display for EnsureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EnsureError::LockTimeout(text) | EnsureError::Failed(text) => f.write_str(text),
        }
    }
}

impl From<EnsureError> for String {
    fn from(err: EnsureError) -> String {
        err.to_string()
    }
}

/// Whether a database error is a lock timeout (SQLSTATE 55P03, by code: the message is translated).
fn is_lock_timeout(err: &tokio_postgres::Error) -> bool {
    err.code() == Some(&SqlState::LOCK_NOT_AVAILABLE)
}

/// One partition's bounds: `from` inclusive, `to` exclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Bounds {
    pub from: Timestamp,
    pub to: Timestamp,
}

/// A partitioned table and the width of its partitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PartitionSpec {
    parent: String,
    hours: i64,
}

/// A table name is a plain lower-case identifier: the DDL cannot take it as a parameter, so it is
/// checked instead of quoted.
pub(crate) fn valid_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase() || c == '_')
        && name.len() <= 40
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

impl PartitionSpec {
    /// `hours` must divide a day (1, 2, 3, 4, 6, 8, 12 or 24): the boundaries of a day are then the
    /// same every day, DST and month ends included, because everything is UTC.
    pub(crate) fn new(parent: &str, hours: i64) -> Result<PartitionSpec, String> {
        if !valid_identifier(parent) {
            return Err(format!("{parent:?} is not a plain lower-case table name"));
        }
        if hours <= 0 || 24 % hours != 0 {
            return Err(format!(
                "a partition of {hours} hours does not divide a day"
            ));
        }
        Ok(PartitionSpec {
            parent: parent.to_string(),
            hours,
        })
    }

    /// `metric_samples`: 6 hour partitions.
    pub(crate) fn raw() -> PartitionSpec {
        PartitionSpec {
            parent: RAW_TABLE.to_string(),
            hours: 6,
        }
    }

    /// `metric_samples_1m`: daily partitions.
    pub(crate) fn rollup() -> PartitionSpec {
        PartitionSpec {
            parent: ROLLUP_TABLE.to_string(),
            hours: 24,
        }
    }

    pub(crate) fn parent(&self) -> &str {
        &self.parent
    }

    pub(crate) fn hours(&self) -> i64 {
        self.hours
    }

    fn width_secs(&self) -> i64 {
        self.hours * SECS_PER_HOUR
    }

    /// The start of the partition that holds `t` (UTC, floor).
    pub(crate) fn lower_of(&self, t: Timestamp) -> Timestamp {
        let w = self.width_secs();
        at_secs(datetime::unix_secs(t).div_euclid(w) * w)
    }

    /// The bounds of the partition that holds `t`.
    pub(crate) fn bounds_of(&self, t: Timestamp) -> Bounds {
        let from = self.lower_of(t);
        Bounds {
            from,
            to: datetime::plus_seconds(from, self.width_secs()),
        }
    }

    /// `metric_samples_2026112518` for the 6 hour partition that starts at 18:00 UTC on
    /// 2026-11-25; a daily partition drops the hour: `metric_samples_1m_20261125`.
    pub(crate) fn name_of(&self, from: Timestamp) -> String {
        let (y, m, d, h) = civil(from);
        if self.hours >= 24 {
            format!("{}_{y:04}{m:02}{d:02}", self.parent)
        } else {
            format!("{}_{y:04}{m:02}{d:02}{h:02}", self.parent)
        }
    }

    /// The start an own partition name encodes; `None` for any other name (a foreign table is
    /// never touched by the workers). Round trip of `name_of`.
    pub(crate) fn parse_name(&self, name: &str) -> Option<Timestamp> {
        let digits = name.strip_prefix(self.parent.as_str())?.strip_prefix('_')?;
        let want = if self.hours >= 24 { 8 } else { 10 };
        if digits.len() != want || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let num = |a: usize, b: usize| digits[a..b].parse::<i64>().ok();
        let (y, m, d) = (num(0, 4)?, num(4, 6)?, num(6, 8)?);
        let h = if want == 10 { num(8, 10)? } else { 0 };
        if !(1..=12).contains(&m) || !(1..=31).contains(&d) || h > 23 {
            return None;
        }
        let from = at_secs(days_from_civil(y, m, d) * 86_400 + h * SECS_PER_HOUR);
        // a name that is not canonical (a 31st of February that wrapped to March) is not ours
        (self.name_of(from) == name && self.lower_of(from) == from).then_some(from)
    }

    /// Every partition that holds an instant of `[from, to]`, oldest first.
    pub(crate) fn plan(&self, from: Timestamp, to: Timestamp) -> Vec<Bounds> {
        let mut out = Vec::new();
        if to < from {
            return out;
        }
        let mut b = self.bounds_of(from);
        while b.from <= to && out.len() < MAX_PARTITIONS_PER_CALL {
            out.push(b);
            b = self.bounds_of(b.to);
        }
        out
    }

    /// The range `ensure_around` keeps covered: one partition width behind now (a row a little
    /// late, a rollup lookback across a boundary) and two days ahead.
    pub(crate) fn ensure_window(&self, now: Timestamp) -> (Timestamp, Timestamp) {
        (
            datetime::plus_seconds(now, -self.width_secs()),
            datetime::plus_seconds(now, ENSURE_AHEAD_HOURS * SECS_PER_HOUR),
        )
    }

    /// The idempotent DDL of one partition. The bounds carry their own `+00:00`.
    pub(crate) fn create_sql(&self, b: Bounds) -> String {
        format!(
            "CREATE TABLE IF NOT EXISTS {} PARTITION OF {} FOR VALUES FROM ('{}') TO ('{}')",
            self.name_of(b.from),
            self.parent,
            datetime::to_rfc3339(b.from),
            datetime::to_rfc3339(b.to)
        )
    }

    /// The one batch `ensure_between` sends: `SET LOCAL lock_timeout`, the advisory lock, then the
    /// DDL of every partition. A simple-query batch without BEGIN is ONE implicit transaction, so
    /// the lock is held to the end of the whole batch, an error rolls every statement back, and the
    /// timeout of `SET LOCAL` ends with the batch (the connection's own setting is untouched). The
    /// timeout comes FIRST: it bounds the wait for the advisory lock as well.
    pub(crate) fn ensure_sql(&self, plan: &[Bounds]) -> String {
        self.ensure_sql_with(plan, ENSURE_LOCK_TIMEOUT)
    }

    /// `ensure_sql` with the lock timeout as a parameter (whole milliseconds, at least 1: a 0 would
    /// mean "no timeout" to the server).
    pub(crate) fn ensure_sql_with(&self, plan: &[Bounds], lock_timeout: Duration) -> String {
        let ms = lock_timeout.as_millis().max(1);
        let mut sql = format!(
            "SET LOCAL lock_timeout = {ms}; SELECT pg_advisory_xact_lock(hashtext('{PARTITION_LOCK_NAME}'));"
        );
        for b in plan {
            sql.push(' ');
            sql.push_str(&self.create_sql(*b));
            sql.push(';');
        }
        sql
    }
}

fn at_secs(secs: i64) -> Timestamp {
    datetime::from_unix(secs, 0).expect("a UTC instant inside the supported range")
}

/// The UTC calendar fields of an instant: year, month, day, hour.
pub(crate) fn civil(t: Timestamp) -> (i64, u32, u32, u32) {
    let secs = datetime::unix_secs(t);
    let days = secs.div_euclid(86_400);
    let hour = u32::try_from(secs.rem_euclid(86_400) / SECS_PER_HOUR).unwrap_or(0);
    let (y, m, d) = civil_from_days(days);
    (y, m, d, hour)
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian (H. Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (
        if m <= 2 { y + 1 } else { y },
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

// ---------------------------------------------------------------------------------------------
// storage detection
// ---------------------------------------------------------------------------------------------

/// What the metrics database holds (handoff D10): the workers run only on `Partitioned`; on every
/// other kind they log once and idle, so a release with the workers can run before the data moves
/// and can be rolled back by a connection string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Storage {
    /// the TimescaleDB extension is installed (a hypertable is a plain `r` relation to the catalog)
    Legacy,
    /// `metric_samples` is a partitioned table
    Partitioned,
    /// `metric_samples` is an ordinary table (the test stand-ins)
    Unpartitioned,
    /// no `metric_samples` at all
    Absent,
}

/// The verdict from its two facts: whether the extension is installed, and the `relkind` of the
/// table (`None` = no such table).
pub(crate) fn classify(has_timescale: bool, relkind: Option<char>) -> Storage {
    if has_timescale {
        return Storage::Legacy;
    }
    match relkind {
        Some('p') => Storage::Partitioned,
        Some(_) => Storage::Unpartitioned,
        None => Storage::Absent,
    }
}

pub(crate) async fn detect_storage(
    client: &tokio_postgres::Client,
    table: &str,
) -> Result<Storage, String> {
    if !valid_identifier(table) {
        return Err(format!("{table:?} is not a plain lower-case table name"));
    }
    let row = client
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'timescaledb'), \
                    (SELECT relkind::TEXT FROM pg_class WHERE oid = to_regclass($1))",
            &[&table],
        )
        .await
        .map_err(|e| crate::vacuum_error_text(&e))?;
    let has_timescale: bool = row.get(0);
    let relkind: Option<String> = row.get(1);
    Ok(classify(
        has_timescale,
        relkind.and_then(|k| k.chars().next()),
    ))
}

// ---------------------------------------------------------------------------------------------
// the database side
// ---------------------------------------------------------------------------------------------

/// The database's clock (`now()` of an autocommit statement).
pub(crate) async fn db_now(client: &tokio_postgres::Client) -> Result<Timestamp, String> {
    client
        .query_one("SELECT now()", &[])
        .await
        .map(|row| row.get::<_, Timestamp>(0))
        .map_err(|e| crate::vacuum_error_text(&e))
}

/// What one `ensure_between` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EnsureReport {
    /// partitions the range needs
    pub wanted: usize,
    /// of them, the ones that did not exist before the call
    pub created: usize,
}

/// Creates every partition that holds an instant of `[from, to]` and does not exist yet.
/// Idempotent and safe to call from any number of connections at once (advisory lock). The DDL waits
/// for a lock at most `ENSURE_LOCK_TIMEOUT` (`EnsureError::LockTimeout`, retryable); a range whose
/// partitions all exist sends no DDL at all, so it takes no lock on the parent.
pub(crate) async fn ensure_between(
    client: &tokio_postgres::Client,
    spec: &PartitionSpec,
    from: Timestamp,
    to: Timestamp,
) -> Result<EnsureReport, EnsureError> {
    ensure_between_with(client, spec, from, to, ENSURE_LOCK_TIMEOUT).await
}

/// `ensure_between` with the lock timeout as a parameter.
pub(crate) async fn ensure_between_with(
    client: &tokio_postgres::Client,
    spec: &PartitionSpec,
    from: Timestamp,
    to: Timestamp,
    lock_timeout: Duration,
) -> Result<EnsureReport, EnsureError> {
    let plan = spec.plan(from, to);
    if plan.is_empty() {
        return Ok(EnsureReport {
            wanted: 0,
            created: 0,
        });
    }
    let names: Vec<String> = plan.iter().map(|b| spec.name_of(b.from)).collect();
    let existing: i64 = client
        .query_one(
            "SELECT count(*) FROM unnest($1::TEXT[]) AS n WHERE to_regclass(n) IS NOT NULL",
            &[&names],
        )
        .await
        .map_err(|e| EnsureError::Failed(crate::vacuum_error_text(&e)))?
        .get(0);
    let existing = usize::try_from(existing).unwrap_or(0).min(plan.len());
    if existing < plan.len() {
        client
            .batch_execute(&spec.ensure_sql_with(&plan, lock_timeout))
            .await
            .map_err(|e| {
                let text = crate::vacuum_error_text(&e);
                if is_lock_timeout(&e) {
                    EnsureError::LockTimeout(text)
                } else {
                    EnsureError::Failed(text)
                }
            })?;
    }
    Ok(EnsureReport {
        wanted: plan.len(),
        created: plan.len() - existing,
    })
}

/// `ensure_between` that tries again after a lock timeout, with a growing pause, up to
/// `policy.attempts` times; every timeout is counted (`ensure_lock_timeouts`). Any other error ends
/// it at once. The last timeout is returned as `EnsureError::LockTimeout`: the CALLER tries again (a
/// worker on its next cycle); it is never a permanent failure.
pub(crate) async fn ensure_retrying(
    client: &tokio_postgres::Client,
    spec: &PartitionSpec,
    from: Timestamp,
    to: Timestamp,
    policy: &EnsurePolicy,
) -> Result<EnsureReport, EnsureError> {
    let attempts = policy.attempts.max(1);
    let mut pause = policy.backoff;
    let mut attempt = 1;
    loop {
        match ensure_between_with(client, spec, from, to, policy.lock_timeout).await {
            Err(EnsureError::LockTimeout(cause)) => {
                let timeouts = ensure_lock_timeouts().inc() + 1;
                warn!(
                    timeouts_total = timeouts,
                    attempt,
                    attempts,
                    table = spec.parent(),
                    "partition DDL waited too long for a lock (a reader of the table?)"
                );
                if attempt >= attempts {
                    return Err(EnsureError::LockTimeout(cause));
                }
                tokio::time::sleep(pause).await;
                pause = pause.saturating_mul(2);
                attempt += 1;
            }
            other => return other,
        }
    }
}

/// `ensure_at` over the database's own `now`.
pub(crate) async fn ensure_around_now(
    client: &tokio_postgres::Client,
    spec: &PartitionSpec,
) -> Result<EnsureReport, EnsureError> {
    ensure_around_now_with(client, spec, &EnsurePolicy::default()).await
}

/// `ensure_around_now` with the policy as a parameter.
pub(crate) async fn ensure_around_now_with(
    client: &tokio_postgres::Client,
    spec: &PartitionSpec,
    policy: &EnsurePolicy,
) -> Result<EnsureReport, EnsureError> {
    let now = db_now(client).await.map_err(EnsureError::Failed)?;
    let (from, to) = spec.ensure_window(now);
    ensure_retrying(client, spec, from, to, policy).await
}

/// `ensure_around_now` with the clock as a parameter (the tests and the loop, which has read it):
/// the retrying form with the default policy.
pub(crate) async fn ensure_at(
    client: &tokio_postgres::Client,
    spec: &PartitionSpec,
    now: Timestamp,
) -> Result<EnsureReport, EnsureError> {
    let (from, to) = spec.ensure_window(now);
    ensure_retrying(client, spec, from, to, &EnsurePolicy::default()).await
}

/// One partition as the catalog has it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PartitionInfo {
    pub name: String,
    pub bounds: Bounds,
    /// `DETACH PARTITION .. CONCURRENTLY` was interrupted: the partition is still attached but
    /// waits for `DETACH PARTITION .. FINALIZE`
    pub detach_pending: bool,
    /// `pg_total_relation_size`
    pub bytes: i64,
    /// the planner's estimate (`reltuples`), -1 when the table was never analyzed
    pub est_rows: i64,
}

/// The partitions of `parent` with a range bound, oldest first. A partition with another kind of
/// bound (a DEFAULT one) is not listed: the workers never touch it.
///
/// The bound is deparsed by the server in the SESSION time zone and `DateStyle`, so the statement
/// sets both (`SET LOCAL`) and casts the text back in the same place: the answer does not depend on
/// the connection's settings. It is ONE simple-query batch WITHOUT `BEGIN` (one implicit
/// transaction, like `ensure_sql`): the server ends it on every path, an error rolls it back and a
/// future dropped in the middle leaves no transaction open on the connection (an explicit `BEGIN`
/// followed by a failed `SET LOCAL`, or by a cancelled caller, left a transaction open on a pooled
/// connection). The bounds come back as epoch microseconds (integers: nothing to parse in a zone).
pub(crate) async fn list_partitions(
    client: &tokio_postgres::Client,
    parent: &str,
) -> Result<Vec<PartitionInfo>, String> {
    if !valid_identifier(parent) {
        return Err(format!("{parent:?} is not a plain lower-case table name"));
    }
    // `parent` is a validated plain identifier: the literal needs no quoting
    let batch = format!(
        "SET LOCAL TimeZone = 'UTC'; SET LOCAL DateStyle = 'ISO, MDY'; \
SELECT name, from_us::TEXT, to_us::TEXT, pending::TEXT, bytes::TEXT, rows::TEXT FROM ( \
  SELECT c.relname::TEXT AS name, \
         (extract(epoch FROM b[1]::TIMESTAMPTZ) * 1000000)::BIGINT AS from_us, \
         (extract(epoch FROM b[2]::TIMESTAMPTZ) * 1000000)::BIGINT AS to_us, \
         i.inhdetachpending AS pending, \
         pg_total_relation_size(c.oid)::BIGINT AS bytes, \
         c.reltuples::BIGINT AS rows \
  FROM pg_inherits i \
  JOIN pg_class c ON c.oid = i.inhrelid \
  CROSS JOIN LATERAL regexp_match(pg_get_expr(c.relpartbound, c.oid), \
        'FOR VALUES FROM \\(''([^'']+)''\\) TO \\(''([^'']+)''\\)') AS b \
  WHERE i.inhparent = to_regclass('{parent}') AND b IS NOT NULL \
) p ORDER BY from_us"
    );
    let messages = client
        .simple_query(&batch)
        .await
        .map_err(|e| crate::vacuum_error_text(&e))?;
    let mut out = Vec::new();
    for message in &messages {
        let tokio_postgres::SimpleQueryMessage::Row(row) = message else {
            continue;
        };
        out.push(partition_from_row(row).ok_or_else(|| {
            format!("the catalog answered a partition row of an unexpected shape for {parent}")
        })?);
    }
    Ok(out)
}

fn partition_from_row(row: &tokio_postgres::SimpleQueryRow) -> Option<PartitionInfo> {
    let micros = |i: usize| -> Option<Timestamp> {
        let us: i64 = row.get(i)?.parse().ok()?;
        datetime::from_unix(
            us.div_euclid(1_000_000),
            u32::try_from(us.rem_euclid(1_000_000) * 1_000).ok()?,
        )
    };
    Some(PartitionInfo {
        name: row.get(0)?.to_string(),
        bounds: Bounds {
            from: micros(1)?,
            to: micros(2)?,
        },
        detach_pending: row.get(3)? == "true",
        bytes: row.get(4)?.parse().ok()?,
        est_rows: row.get(5)?.parse().ok()?,
    })
}

/// Whether `err` is "no partition of relation .. found for row": SQLSTATE 23514 (CHECK_VIOLATION)
/// WITHOUT a constraint name. A real CHECK constraint violation has the same code and names its
/// constraint; the no-partition error names none. The message text is never looked at: it is
/// translated when the server runs with another `lc_messages`, and matching it silently turned the
/// writer's safety net off.
pub(crate) fn is_no_partition_error(err: &tokio_postgres::Error) -> bool {
    err.code() == Some(&SqlState::CHECK_VIOLATION)
        && err
            .as_db_error()
            .is_some_and(|db| db.constraint().is_none())
}

/// How a write that went through `execute_with_partition_retry` ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WriteOutcome {
    pub rows: u64,
    /// the first attempt found no partition, the partitions were ensured and the retry stored the rows
    pub retried: bool,
}

/// The writer's safety net: runs `sql`; on a missing partition ensures the partitions around the
/// database's now and runs it ONCE more. Any other error, and a second missing partition (rows
/// older than the ensured window, or a timestamp far in the future), is returned as it is; the
/// second one is also counted (`lost_samples`) and logged at ERROR. An ensure that itself fails
/// returns the ORIGINAL error: the writer's behaviour on a failure is what it is today. The ensure
/// waits for a lock at most `ENSURE_LOCK_TIMEOUT` per try and is tried again after a lock timeout
/// (`EnsurePolicy`, counted in `ensure_lock_timeouts`): a reader of the table delays the write, it
/// does not stop it for good.
pub(crate) async fn execute_with_partition_retry(
    client: &tokio_postgres::Client,
    spec: &PartitionSpec,
    sql: &str,
    params: &[&(dyn ToSql + Sync)],
) -> Result<WriteOutcome, tokio_postgres::Error> {
    execute_with_partition_retry_policy(client, spec, sql, params, &EnsurePolicy::default()).await
}

/// `execute_with_partition_retry` with the ensure's policy as a parameter (the tests use short
/// timeouts).
pub(crate) async fn execute_with_partition_retry_policy(
    client: &tokio_postgres::Client,
    spec: &PartitionSpec,
    sql: &str,
    params: &[&(dyn ToSql + Sync)],
    policy: &EnsurePolicy,
) -> Result<WriteOutcome, tokio_postgres::Error> {
    let first = match client.execute(sql, params).await {
        Ok(rows) => {
            return Ok(WriteOutcome {
                rows,
                retried: false,
            });
        }
        Err(err) => err,
    };
    if !is_no_partition_error(&first) {
        return Err(first);
    }
    if let Err(cause) = ensure_around_now_with(client, spec, policy).await {
        error!(%cause, table = spec.parent(), "a sample found no partition and the partitions could not be created");
        lost_samples().inc();
        return Err(first);
    }
    match client.execute(sql, params).await {
        Ok(rows) => {
            partition_retries().inc();
            Ok(WriteOutcome {
                rows,
                retried: true,
            })
        }
        Err(second) => {
            if is_no_partition_error(&second) {
                let lost = lost_samples().inc() + 1;
                error!(
                    lost_total = lost,
                    table = spec.parent(),
                    "samples found no partition even after the partitions were ensured: they are lost"
                );
            }
            Err(second)
        }
    }
}
