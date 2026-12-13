//! The Postgres implementation of the audit retention port (VEZHA-29 S-RAW-13): the four statements of the backend's
//! `audit_retention.rs` (the two batched `DELETE .. SKIP LOCKED`, the bounded count of the rows that are due, the `SET` of the run's
//! bounds), moved here with the same semantics and written in the typed diesel DSL: no SQL string, no `sql_query`, no `diesel::dsl::sql`.
//!
//! | method | before (`audit_retention.rs`) | here |
//! |---|---|---|
//! | `open_run` | `connect_postgres_within(conn_str, "audit-retention", 10 s)`, then `SET statement_timeout = <ms>; SET lock_timeout = <ms>` | one connection of its own (NOT a pool's: a delete batch on a shared connection queues every request behind it), opened within the bound, then `SELECT set_config('statement_timeout', <ms>, false), set_config('lock_timeout', <ms>, false)` (declared `set_config`; `is_local = false` is `SET`, for the session) before anything else is sent |
//! | `delete_batch` | `WITH doomed AS (SELECT id FROM audit_log WHERE created_at < NOW() - make_interval(days => $1::INT) AND left(action, 3) <> 'Mcp' ORDER BY created_at LIMIT $2 FOR UPDATE SKIP LOCKED) DELETE FROM audit_log a USING doomed d WHERE a.id = d.id` (and the `= 'Mcp'` twin with `GREATEST($1::INT, 180)`) | ONE transaction of two statements: the same select (`for_update().skip_locked()`, the interval a bound `PgInterval` of days, `left` declared, `GREATEST` is `max` in Rust) and `DELETE FROM audit_log WHERE id = ANY($1)` of the ids it returned |
//! | `count_due` | `SELECT count(*)::BIGINT, min(created_at)::TEXT FROM ((SELECT created_at .. ORDER BY created_at LIMIT 1000001) UNION ALL (the Mcp half)) due` | per class: the old half WITHOUT its outer aggregate, `SELECT created_at IS NOT NULL .. ORDER BY created_at LIMIT 1000001` (one `bool` a row: the number of rows is the count, at most the limit plus one, and the plan is the old half's index scan), and, when there is a row, `SELECT created_at .. ORDER BY created_at LIMIT 1` for the oldest; the classes are added in Rust, the oldest of the two printed by the server (`format('%s', ..)`, the type's own output function: the text `min(created_at)::TEXT` gave). (An `OFFSET 1000000` probe with an aggregate under the limit was built first and measured: on a table smaller than the offset the planner chose a sequential scan and a sort of the whole class.) |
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
use diesel::pg::data_types::PgInterval;
use diesel::prelude::*;
use diesel::sql_types::{Text, Timestamptz};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use time::OffsetDateTime;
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
        ))
        .execute(&mut conn)
        .await
        .map_err(|e| format!("could not set the run bounds: {}", cause(e)))?;
        Ok(Box::new(PgRetentionRun { conn }))
    }
}

/// `days` calendar days: `make_interval(days => n)`.
fn days_interval(days: i32) -> PgInterval {
    PgInterval::from_days(days)
}

diesel::define_sql_function! {
    /// `format(template, instant)`: the instant as the server prints a `timestamptz` of this session (`format('%s', x)` is the text of
    /// `x::TEXT`: the type's own output function, in the session's time zone). diesel has no cast from `timestamptz` to `text`; this is
    /// the declared function that gives the same text.
    #[sql_name = "format"]
    fn format_instant(template: Text, instant: Timestamptz) -> Text;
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

/// One class of the count: how many (at most the limit plus one) and the oldest.
async fn class_due(
    conn: &mut Conn,
    class: RowClass,
    days: i32,
) -> Result<(i64, Option<OffsetDateTime>), diesel::result::Error> {
    let days = class.keep_days(days);
    let listed = match class {
        RowClass::Ordinary => listing!(ordinary, days).load::<bool>(conn).await?,
        RowClass::Mcp => listing!(mcp, days).load::<bool>(conn).await?,
    };
    if listed.is_empty() {
        return Ok((0, None));
    }
    let oldest = match class {
        RowClass::Ordinary => oldest!(ordinary, days).first::<OffsetDateTime>(conn).await,
        RowClass::Mcp => oldest!(mcp, days).first::<OffsetDateTime>(conn).await,
    }
    .optional()?;
    Ok((i64::try_from(listed.len()).unwrap_or(i64::MAX), oldest))
}

/// One run's session.
struct PgRetentionRun {
    conn: AsyncPgConnection,
}

#[async_trait]
impl RetentionRun for PgRetentionRun {
    async fn count_due(&mut self, days: i32) -> Result<Due, String> {
        let (ordinary, mcp) = (
            class_due(&mut self.conn, RowClass::Ordinary, days)
                .await
                .map_err(cause)?,
            class_due(&mut self.conn, RowClass::Mcp, days)
                .await
                .map_err(cause)?,
        );
        let oldest = match (ordinary.1, mcp.1) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        // the text of the oldest instant as the SERVER prints a timestamptz in this session (what `min(created_at)::TEXT` gave)
        let oldest = match oldest {
            None => None,
            Some(at) => Some(
                diesel::select(format_instant("%s", at.into_sql::<Timestamptz>()))
                    .get_result::<String>(&mut self.conn)
                    .await
                    .map_err(cause)?,
            ),
        };
        Ok(Due {
            rows: ordinary.0 + mcp.0,
            oldest,
        })
    }

    async fn delete_batch(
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

    async fn bounds(&mut self) -> Result<(String, String), String> {
        diesel::select((
            current_setting("statement_timeout"),
            current_setting("lock_timeout"),
        ))
        .get_result::<(String, String)>(&mut self.conn)
        .await
        .map_err(cause)
    }
}
