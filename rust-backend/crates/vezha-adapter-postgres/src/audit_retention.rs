//! The Postgres implementation of the audit retention port (VEZHA-29 S-RAW-13): the four statements of the backend's
//! `audit_retention.rs` (the two batched `DELETE .. SKIP LOCKED`, the bounded count of the rows that are due, the `SET` of the run's
//! bounds), moved here with the same semantics and written in the typed diesel DSL: no SQL string, no `sql_query`, no `diesel::dsl::sql`.
//!
//! | method | before (`audit_retention.rs`) | here |
//! |---|---|---|
//! | `open_run` | `connect_postgres_within(conn_str, "audit-retention", 10 s)`, then `SET statement_timeout = <ms>; SET lock_timeout = <ms>` | one connection of its own (NOT a pool's: a delete batch on a shared connection queues every request behind it), opened within the bound, then `SELECT set_config('statement_timeout', <ms>, false), set_config('lock_timeout', <ms>, false)` (declared `set_config`; `is_local = false` is `SET`, for the session) before anything else is sent |
//! | `delete_batch` | `WITH doomed AS (SELECT id FROM audit_log WHERE created_at < NOW() - make_interval(days => $1::INT) AND left(action, 3) <> 'Mcp' ORDER BY created_at LIMIT $2 FOR UPDATE SKIP LOCKED) DELETE FROM audit_log a USING doomed d WHERE a.id = d.id` (and the `= 'Mcp'` twin with `GREATEST($1::INT, 180)`) | ONE transaction of two statements: the same select (`for_update().skip_locked()`, the interval a bound `PgInterval` of days, `left` declared, `GREATEST` is `max` in Rust) and `DELETE FROM audit_log WHERE id = ANY($1)` of the ids it returned |
//! | `count_due` | `SELECT count(*)::BIGINT, min(created_at)::TEXT FROM ((SELECT created_at .. ORDER BY created_at LIMIT 1000001) UNION ALL (the Mcp half)) due` | per class: the old half WITHOUT its outer aggregate, `SELECT created_at IS NOT NULL .. ORDER BY created_at LIMIT 1000001` (one `bool` a row: the number of rows is the count, at most the limit plus one, and the plan is the old half's index scan), and, when there is a row, `SELECT created_at .. ORDER BY created_at LIMIT 1` for the oldest; the classes are added in Rust, the oldest of the two read as the wire value (`PgTimestamp`) and printed here by [`timestamptz_text`] (the text the server prints for `min(created_at)::TEXT` in a UTC session; S-RAW-13b dropped the declared `format` function). (An `OFFSET 1000000` probe with an aggregate under the limit was built first and measured: on a table smaller than the offset the planner chose a sequential scan and a sort of the whole class.) |
//!
//! **What the single statement guaranteed, and what the sequence guarantees.** The CTE took the rows `FOR UPDATE SKIP LOCKED` and deleted
//! them in one statement, so the locks and the delete could not be separated. The two statements run in one TRANSACTION (READ COMMITTED):
//! the rows the select returned are locked by this transaction until it ends, so no other session can delete, update or select them for
//! update in between (another replica's batch SKIPS them, a cluster cascade WAITS for them, as with the CTE), and the delete by id removes
//! exactly the rows the select locked: never more than `limit` rows, never a row that was not due when the select read it. A row that was
//! already gone when the select ran is simply not returned. The unit commits or rolls back whole, and a connection that is dropped in the
//! middle (the caller's client-side bound) rolls back on the server. The one thing the sequence adds is a round trip.
//!
//! (A single `DELETE .. WHERE id IN (SELECT .. FOR UPDATE SKIP LOCKED)` was NOT used: with a `LIMIT` and a lock in a sub-select the planner
//! may run the sub-select more than once and lock, and delete, more rows than the limit; a retention delete must be bounded by
//! construction.)

use std::time::Duration;

use async_trait::async_trait;
use diesel::dsl::now;
use diesel::pg::data_types::{PgInterval, PgTimestamp};
use diesel::prelude::*;
use diesel::sql_types::Timestamptz;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use uuid::Uuid;
use vezha_application::RepoError as PortError;
use vezha_application::audit_retention::{
    AuditRetention, DUE_COUNT_LIMIT, Due, RetentionRun, RowClass, RunBounds,
};

use crate::config::PgConfig;
use crate::error::RepoError;
use crate::functions::{current_setting, left};
use crate::pool::Conn;
use crate::schema::audit_log;
use crate::tx::set_config;

/// The retention store on Postgres: the way to dial a connection of its own, nothing else (no pool).
#[derive(Clone)]
pub struct PgAuditRetention {
    url: String,
}

impl PgAuditRetention {
    /// The store that dials with `config` (its string, its socket guard; the pool size and the pool bounds do not apply: a run has ONE
    /// connection of its own). A string the adapter refuses is an error here, at construction, naming the key and no value.
    pub fn new(config: &PgConfig) -> Result<Self, RepoError> {
        let url = config
            .dial_url()
            .map_err(|e| RepoError::Internal(e.to_string()))?;
        Ok(Self { url })
    }
}

/// The `plan_cache_mode` every run pins on its session (VEZHA-29 S-RAW-13b, QF-4 of the S-RAW-13 QA): `force_custom_plan`, the one value
/// under which the ordinary batch keeps the owner's partial index for a whole run. The pool classes send the same value in their startup
/// `options` (S-RAW-2c); a run dials by its own string, so it asks for it itself and reads it back (`RetentionRun::plan_cache_mode`).
pub const PINNED_PLAN_CACHE_MODE: &str = "force_custom_plan";

/// `limit` as the server's setting text: milliseconds, never 0 (0 means "no bound" to the server).
fn millis(limit: Duration) -> String {
    limit.as_millis().max(1).to_string()
}

/// The cause of a failed statement as the worker's log line says it. A statement the server cancelled keeps the words an operator searches
/// for (`statement timeout`, `lock timeout`): the port's error says only "gave up (timeout)", and the retention's WARN is read by people.
fn cause_of(error: PortError) -> String {
    match error {
        PortError::Timeout => "the database cancelled the statement: statement timeout".to_string(),
        PortError::LockNotAvailable => {
            "the database cancelled the statement: lock timeout".to_string()
        }
        other => other.to_string(),
    }
}

fn cause(error: diesel::result::Error) -> String {
    cause_of(PortError::from(RepoError::from(error)))
}

#[async_trait]
impl AuditRetention for PgAuditRetention {
    async fn open_run(&self, bounds: RunBounds) -> Result<Box<dyn RetentionRun>, String> {
        let mut conn =
            match tokio::time::timeout(bounds.connect_limit, Conn::establish(&self.url)).await {
                Ok(Ok(conn)) => conn,
                Ok(Err(e)) => return Err(format!("could not connect: {e}")),
                Err(_) => return Err("the connect did not finish in time".to_string()),
            };
        diesel::select((
            set_config("statement_timeout", millis(bounds.statement_timeout), false),
            set_config("lock_timeout", millis(bounds.lock_timeout), false),
            // (S-RAW-13b, QF-4) the batches are planned with their values, whatever the connection string says: the ordinary batch
            // uses the owner's partial index only when the planner can PROVE its predicate, which needs the values as constants
            // (a cached generic plan of the same statement scans the table's created_at index past every retained `Mcp` row)
            set_config("plan_cache_mode", PINNED_PLAN_CACHE_MODE.to_string(), false),
            // (S-RAW-13b, QF-1) the text of the oldest instant is made here and not by the server: the session prints UTC, as it does on
            // every deployment that has no zone of its own
            set_config("TimeZone", "UTC".to_string(), false),
        ))
        .execute(&mut conn)
        .await
        .map_err(|e| format!("could not set the run bounds: {}", cause(e)))?;
        Ok(Box::new(PgRetentionRun {
            conn,
            in_flight: false,
        }))
    }
}

/// `days` calendar days: `make_interval(days => n)`.
fn days_interval(days: i32) -> PgInterval {
    PgInterval::from_days(days)
}

/// The text of a `timestamptz` as the server prints it in a session whose time zone is UTC with the ISO `DateStyle` (what
/// `min(created_at)::TEXT` gave the old report): `2026-12-13 10:00:00.123456+00`, the fraction without its trailing zeros and absent when
/// it is zero, `infinity` / `-infinity` for the two instants the type holds beyond its range, a year before 1 written as `0044-03-15
/// 12:00:00+00 BC`. `micros` is what the wire of `timestamptz` carries (diesel's [`PgTimestamp`]): microseconds since 2000-01-01
/// 00:00:00 UTC, `i64::MAX` for infinity and `i64::MIN` for -infinity.
///
/// VEZHA-29 S-RAW-13b (QF-1 of the S-RAW-13 QA): this used to be asked of the server through a `define_sql_function!` of the slice
/// (`format('%s', ..)`), a declaration outside the typed library; the one log line that carries the text does not need the server, and the
/// text is the same ([`audit_retention_contract`](../tests/audit_retention_contract.rs) compares it with the server's own over a corpus,
/// a non-UTC session included: the run's session is asked to print UTC, see `open_run`).
#[doc(hidden)]
pub fn timestamptz_text(micros: i64) -> String {
    const MICROS_PER_DAY: i64 = 86_400_000_000;
    // days from 1970-01-01 to 2000-01-01
    const UNIX_TO_PG_EPOCH_DAYS: i64 = 10_957;
    match micros {
        i64::MAX => return "infinity".to_string(),
        i64::MIN => return "-infinity".to_string(),
        _ => {}
    }
    let days = micros.div_euclid(MICROS_PER_DAY);
    let of_day = micros.rem_euclid(MICROS_PER_DAY);
    // the proleptic Gregorian calendar the server uses (H. Hinnant's `civil_from_days`)
    let z = days + UNIX_TO_PG_EPOCH_DAYS + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    // the server counts no year 0: 1 BC is year 0 of the calendar above
    let (shown_year, era_suffix) = if year <= 0 {
        (1 - year, " BC")
    } else {
        (year, "")
    };
    let seconds = of_day / 1_000_000;
    let fraction = of_day % 1_000_000;
    let fraction = if fraction == 0 {
        String::new()
    } else {
        format!(".{fraction:06}").trim_end_matches('0').to_string()
    };
    format!(
        "{shown_year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}{fraction}+00{era_suffix}",
        seconds / 3_600,
        seconds % 3_600 / 60,
        seconds % 60
    )
}

macro_rules! cutoff {
    ($days:expr) => {
        now.into_sql::<Timestamptz>() - days_interval($days)
    };
}

/// The rows of one class that are due, oldest first, locked (the statement of a batch). A macro because a locking clause is not available on
/// a boxed query and the two classes differ in the predicate's type.
macro_rules! doomed {
    (ordinary, $days:expr, $limit:expr) => {
        audit_log::table
            .filter(audit_log::created_at.lt(cutoff!($days)))
            .filter(left(audit_log::action, 3).ne("Mcp"))
            .order(audit_log::created_at.asc())
            .limit($limit)
            .select(audit_log::id)
            .for_update()
            .skip_locked()
    };
    (mcp, $days:expr, $limit:expr) => {
        audit_log::table
            .filter(audit_log::created_at.lt(cutoff!($days)))
            .filter(left(audit_log::action, 3).eq("Mcp"))
            .order(audit_log::created_at.asc())
            .limit($limit)
            .select(audit_log::id)
            .for_update()
            .skip_locked()
    };
}

/// The selection statement of a batch of `class` as text with its bound values (the plan test reads it).
#[doc(hidden)]
pub fn doomed_statement(class: RowClass, days: i32, limit: i64) -> String {
    let days = class.keep_days(days);
    match class {
        RowClass::Ordinary => {
            diesel::debug_query::<diesel::pg::Pg, _>(&doomed!(ordinary, days, limit)).to_string()
        }
        RowClass::Mcp => {
            diesel::debug_query::<diesel::pg::Pg, _>(&doomed!(mcp, days, limit)).to_string()
        }
    }
}

/// The delete statement of a batch as text (the ids are bound as one array).
#[doc(hidden)]
pub fn delete_statement(ids: &[Uuid]) -> String {
    diesel::debug_query::<diesel::pg::Pg, _>(&diesel::delete(
        audit_log::table.filter(audit_log::id.eq_any(ids)),
    ))
    .to_string()
}

/// The LISTING of a class that is due, oldest first, at most one past the limit: one `bool` per row (a row is a few bytes on the wire),
/// the number of rows is the count. It is the old report's half with its outer aggregate left to the caller, so the plan is the old half's:
/// an index scan of `created_at` that stops at the limit (a derived table with `count(*)` over it has no form in the DSL, and an
/// `OFFSET` probe plus an aggregate was measured to plan a sort of the whole class on a table smaller than the limit).
macro_rules! listing {
    (ordinary, $days:expr) => {
        audit_log::table
            .filter(audit_log::created_at.lt(cutoff!($days)))
            .filter(left(audit_log::action, 3).ne("Mcp"))
            .order(audit_log::created_at.asc())
            .select(audit_log::created_at.is_not_null())
            .limit(DUE_COUNT_LIMIT + 1)
    };
    (mcp, $days:expr) => {
        audit_log::table
            .filter(audit_log::created_at.lt(cutoff!($days)))
            .filter(left(audit_log::action, 3).eq("Mcp"))
            .order(audit_log::created_at.asc())
            .select(audit_log::created_at.is_not_null())
            .limit(DUE_COUNT_LIMIT + 1)
    };
}

/// The oldest due row of a class.
macro_rules! oldest {
    (ordinary, $days:expr) => {
        audit_log::table
            .filter(audit_log::created_at.lt(cutoff!($days)))
            .filter(left(audit_log::action, 3).ne("Mcp"))
            .order(audit_log::created_at.asc())
            .select(audit_log::created_at)
            .limit(1)
    };
    (mcp, $days:expr) => {
        audit_log::table
            .filter(audit_log::created_at.lt(cutoff!($days)))
            .filter(left(audit_log::action, 3).eq("Mcp"))
            .order(audit_log::created_at.asc())
            .select(audit_log::created_at)
            .limit(1)
    };
}

/// The listing statement of the count as text (the plan test reads it): the listing of `class`.
#[doc(hidden)]
pub fn listing_statement(class: RowClass, days: i32) -> String {
    let days = class.keep_days(days);
    match class {
        RowClass::Ordinary => {
            diesel::debug_query::<diesel::pg::Pg, _>(&listing!(ordinary, days)).to_string()
        }
        RowClass::Mcp => diesel::debug_query::<diesel::pg::Pg, _>(&listing!(mcp, days)).to_string(),
    }
}

/// The statement that names the oldest due row of a class, as text.
#[doc(hidden)]
pub fn oldest_statement(class: RowClass, days: i32) -> String {
    let days = class.keep_days(days);
    match class {
        RowClass::Ordinary => {
            diesel::debug_query::<diesel::pg::Pg, _>(&oldest!(ordinary, days)).to_string()
        }
        RowClass::Mcp => diesel::debug_query::<diesel::pg::Pg, _>(&oldest!(mcp, days)).to_string(),
    }
}

/// One class of the count: how many (at most the limit plus one) and the oldest, as the wire carries it (see [`timestamptz_text`]).
async fn class_due(
    conn: &mut Conn,
    class: RowClass,
    days: i32,
) -> Result<(i64, Option<i64>), diesel::result::Error> {
    let days = class.keep_days(days);
    let listed = match class {
        RowClass::Ordinary => listing!(ordinary, days).load::<bool>(conn).await?,
        RowClass::Mcp => listing!(mcp, days).load::<bool>(conn).await?,
    };
    if listed.is_empty() {
        return Ok((0, None));
    }
    // (`PgTimestamp`, not `OffsetDateTime`: the wire value of an `infinity` row decodes, as the old `min(created_at)::TEXT` printed it)
    let oldest = match class {
        RowClass::Ordinary => oldest!(ordinary, days).first::<PgTimestamp>(conn).await,
        RowClass::Mcp => oldest!(mcp, days).first::<PgTimestamp>(conn).await,
    }
    .optional()?;
    Ok((
        i64::try_from(listed.len()).unwrap_or(i64::MAX),
        oldest.map(|at| at.0),
    ))
}

/// What the cause of an unusable run says (see [`PgRetentionRun::in_flight`]).
const ABANDONED_RUN: &str = "the run is unusable: an earlier call on it was dropped before it finished (its transaction is still open \
     on the session), open a new run";

/// One run's session.
struct PgRetentionRun {
    conn: AsyncPgConnection,
    /// True while a call is running on the connection. A call that finishes (with a value or an error) clears it; a call whose FUTURE WAS
    /// DROPPED half way never does, and the session is left in the middle of a transaction the next call would take for its own (a
    /// savepoint inside the abandoned transaction answers `Ok` for a batch that deleted nothing: the QF-5 of the S-RAW-13 QA). So the
    /// session refuses every later call: a run is not reused after a drop, it ends (the server rolls the open transaction back when the
    /// connection goes).
    in_flight: bool,
}

impl PgRetentionRun {
    fn enter(&mut self) -> Result<(), String> {
        if self.in_flight {
            return Err(ABANDONED_RUN.to_string());
        }
        self.in_flight = true;
        Ok(())
    }

    async fn count_due_inner(&mut self, days: i32) -> Result<Due, String> {
        let (ordinary, mcp) = (
            class_due(&mut self.conn, RowClass::Ordinary, days)
                .await
                .map_err(cause)?,
            class_due(&mut self.conn, RowClass::Mcp, days)
                .await
                .map_err(cause)?,
        );
        // the older of the two (infinity and -infinity are the two ends of the integer, so the comparison is the server's)
        let oldest = match (ordinary.1, mcp.1) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        Ok(Due {
            rows: ordinary.0 + mcp.0,
            oldest: oldest.map(timestamptz_text),
        })
    }

    async fn delete_batch_inner(
        &mut self,
        class: RowClass,
        days: i32,
        limit: i64,
    ) -> Result<u64, String> {
        let days = class.keep_days(days);
        let unit = self
            .conn
            .transaction::<u64, RepoError, _>(async |tx: &mut AsyncPgConnection| {
                let ids: Vec<Uuid> = match class {
                    RowClass::Ordinary => doomed!(ordinary, days, limit).load(tx).await?,
                    RowClass::Mcp => doomed!(mcp, days, limit).load(tx).await?,
                };
                if ids.is_empty() {
                    return Ok(0);
                }
                let deleted = diesel::delete(audit_log::table.filter(audit_log::id.eq_any(&ids)))
                    .execute(tx)
                    .await?;
                Ok(u64::try_from(deleted).unwrap_or(0))
            })
            .await;
        unit.map_err(|e| cause_of(PortError::from(e)))
    }
}

#[async_trait]
impl RetentionRun for PgRetentionRun {
    async fn count_due(&mut self, days: i32) -> Result<Due, String> {
        self.enter()?;
        let due = self.count_due_inner(days).await;
        self.in_flight = false;
        due
    }

    async fn delete_batch(
        &mut self,
        class: RowClass,
        days: i32,
        limit: i64,
    ) -> Result<u64, String> {
        self.enter()?;
        let deleted = self.delete_batch_inner(class, days, limit).await;
        self.in_flight = false;
        deleted
    }

    async fn bounds(&mut self) -> Result<(String, String), String> {
        self.enter()?;
        let bounds = diesel::select((
            current_setting("statement_timeout"),
            current_setting("lock_timeout"),
        ))
        .get_result::<(String, String)>(&mut self.conn)
        .await
        .map_err(cause);
        self.in_flight = false;
        bounds
    }

    async fn plan_cache_mode(&mut self) -> Result<String, String> {
        self.enter()?;
        let mode = diesel::select(current_setting("plan_cache_mode"))
            .get_result::<String>(&mut self.conn)
            .await
            .map_err(cause);
        self.in_flight = false;
        mode
    }
}

#[cfg(test)]
mod timestamptz_text_tests {
    use super::timestamptz_text;

    const DAY: i64 = 86_400_000_000;

    #[test]
    fn the_epoch_and_the_fraction() {
        assert_eq!(timestamptz_text(0), "2000-01-01 00:00:00+00");
        assert_eq!(timestamptz_text(1), "2000-01-01 00:00:00.000001+00");
        assert_eq!(timestamptz_text(500_000), "2000-01-01 00:00:00.5+00");
        assert_eq!(timestamptz_text(120_000), "2000-01-01 00:00:00.12+00");
        assert_eq!(timestamptz_text(1_000_000), "2000-01-01 00:00:01+00");
        assert_eq!(timestamptz_text(DAY - 1), "2000-01-01 23:59:59.999999+00");
        assert_eq!(timestamptz_text(DAY), "2000-01-02 00:00:00+00");
    }

    #[test]
    fn before_the_epoch_the_clock_runs_backwards_from_midnight() {
        assert_eq!(timestamptz_text(-1), "1999-12-31 23:59:59.999999+00");
        assert_eq!(timestamptz_text(-DAY), "1999-12-31 00:00:00+00");
        assert_eq!(timestamptz_text(-DAY - 1), "1999-12-30 23:59:59.999999+00");
    }

    #[test]
    fn leap_days_and_century_rules() {
        // 2000-02-29 exists (a multiple of 400), 2100-02-29 does not, 1900-02-29 does not
        assert_eq!(timestamptz_text(59 * DAY), "2000-02-29 00:00:00+00");
        assert_eq!(timestamptz_text(60 * DAY), "2000-03-01 00:00:00+00");
        // 2100-03-01 is 36,584 days after 2000-01-01 (100 years, 25 leap days of 1..=2100 minus 2100's own rule)
        assert_eq!(timestamptz_text(36_584 * DAY), "2100-03-01 00:00:00+00");
        assert_eq!(timestamptz_text(-36_524 * DAY), "1900-01-01 00:00:00+00");
        assert_eq!(
            timestamptz_text(-(36_524 - 59) * DAY),
            "1900-03-01 00:00:00+00"
        );
    }

    #[test]
    fn a_year_before_one_is_written_as_the_server_writes_it() {
        // the year 1 AD starts 730,119 days before 2000-01-01; one day earlier is 31 December of 1 BC
        assert_eq!(timestamptz_text(-730_119 * DAY), "0001-01-01 00:00:00+00");
        assert_eq!(
            timestamptz_text(-730_120 * DAY),
            "0001-12-31 00:00:00+00 BC"
        );
    }

    #[test]
    fn the_two_infinities_are_the_ends_of_the_integer() {
        assert_eq!(timestamptz_text(i64::MAX), "infinity");
        assert_eq!(timestamptz_text(i64::MIN), "-infinity");
        // the largest instant the type holds below infinity still prints as a date
        assert!(timestamptz_text(i64::MAX - 1).starts_with("294"));
    }
}
