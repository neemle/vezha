//! The Postgres implementation of the audit log port (VEZHA-29 S-RAW-13): the three statements of the backend's `http/audit.rs` (the
//! audit INSERT that every remote action, every OTP mint and every terminal row passes, the count and the page of the cluster audit
//! read), moved here with the same semantics and written in the typed diesel DSL: no SQL string, no `sql_query`, no `diesel::dsl::sql`.
//!
//! | method | before (`http/audit.rs`) | here |
//! |---|---|---|
//! | `append` | `INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, CASE WHEN $6::TEXT IS NOT NULL THEN $6::TEXT::JSONB ELSE NULL END, $7)` | the same columns, the id and `actor_type` the columns' defaults (`gen_random_uuid()`, `'User'`), `created_at` the default (`now()`), the metadata is the bound TEXT parsed by the server, `$6::jsonb` (`parse_as_jsonb`, the declared form of `text::jsonb`), NULL for none: what is stored is what `$6::TEXT::JSONB` stored for any text, and a text that is not JSON is refused by the server (22P02) with nothing stored |
//! | `page`, existence | `SELECT to_regclass('public.audit_log') IS NOT NULL` (the helper `table_exists`) | the same, `to_regclass` declared |
//! | `page`, count | `SELECT COUNT(*)::BIGINT FROM audit_log WHERE cluster_id = $1 AND ($2::TIMESTAMPTZ IS NULL OR created_at >= $2) AND ($3::TIMESTAMPTZ IS NULL OR created_at <= $3)` | the same filters, a bound only when it is given (a boxed query: four shapes) |
//! | `page`, rows | `SELECT a.id::TEXT, a.actor_type, a.actor_id::TEXT, a.action, a.resource_type, a.resource_id::TEXT, COALESCE(a.metadata::TEXT, '{}'), a.ip, a.created_at, EXTRACT(EPOCH FROM (now() - a.created_at))::BIGINT, u.email FROM audit_log a LEFT JOIN app_users u ON u.id = a.actor_id WHERE a.cluster_id = $1 AND (window) ORDER BY a.created_at DESC LIMIT $4 OFFSET $5` | the same join, filters, order, limit and offset; the ids are read as uuids (their text form is the same), the metadata is cast to text and coalesced by the server as before, the age is the store's `now()` read beside `created_at` and subtracted here ([`vezha_application::audit_log::age_secs_between`]: the same rounding as `numeric` to `bigint`) |
//!
//! One connection per call, taken from the pool this repository is built on (since S-RAW-13b the AUDIT pool, a class of its own, see
//! [`crate::PgAuditRepositories`]: the audit write is the hottest write of the platform, and a table lock on `audit_log` must not hold a
//! connection of the directory pool every cluster route reads through, nor queue the MCP store's writes on the favourites pool). The statements run in
//! no transaction, as before (the count and the page are two snapshots, as they always were). A failed statement is the port's error;
//! the write is never retried here (a retry after a lost answer would be a second row: the caller decides).
//!
//! VEZHA-29 S-RAW-13c, two bounds the S-RAW-13b QA asked for. (1) The wait for the ANSWER of the insert is bounded by the CLIENT
//! ([`crate::PgPool::statement_bound`]: the pool's statement bound plus a grace): a write that meets a network black hole is cut there, its
//! connection thrown away, and the caller counts the row as lost like any other fail-open loss, where it used to wait for the kernel's 30 s
//! with a user's session behind it. (2) The pages of the cluster read pass a gate of [`DEFAULT_PAGE_CONCURRENCY`] places before they take a
//! connection, so slow pages cannot hold the connections the audit writes need.

use async_trait::async_trait;
use diesel::dsl::{count_star, now};
use diesel::prelude::*;
use diesel::sql_types::{Nullable, Text, Timestamptz};
use diesel_async::RunQueryDsl;
use time::OffsetDateTime;
use uuid::Uuid;
use vezha_application::RepoError as PortError;
use vezha_application::audit_log::{
    AuditEntry, AuditLog, AuditPage, AuditRecord, AuditWindow, PageError, PageStep,
    age_secs_between,
};
use vezha_domain::datetime::{self, Timestamp};

use crate::call::{FirstRow, checkout, finish, within_statement_bound};
use crate::error::RepoError;
use crate::favorites::to_timestamp;
use crate::functions::{TextToJsonbMethods, coalesce, to_regclass};
use crate::pool::{Conn, PgPool};
use crate::schema::{app_users, audit_log};

/// How many pages of the cluster audit READ may run at once on a repository's pool unless the composition root says otherwise (VEZHA-29
/// S-RAW-13c, QF-5 of the S-RAW-13b QA): **1**. The write of an audit row and the read of a page used to share the audit pool's eight
/// connections, and eight concurrent slow pages (a count and a deep `OFFSET` over a table that grows) held all of them, so that every
/// audit write, which a mutating request awaits inline, waited for one: on a cluster of 1.2 million rows the write p95 went from 8.7 ms to
/// 1,824 ms and the inserts of the window from 5,190 to 108 (the QA's `qab_slow_audit_reads_beside_the_audit_writes`). The pages are
/// admitted through a gate of this many places, so at most this many of the pool's connections are ever held by a page and the rest are
/// the writes'. **One, not two, because the pool is not the only shared resource**: a slow page also costs the DATABASE SERVER's CPU, and
/// on the lab's 4-CPU server two slow pages at the QA's 1.2 million row cell took the write p95 from 5.75 ms to 12.71 ms (+121 %) while
/// one place held it at 5.77 ms (+0.3 %); a second reader waits for the first (at most the pool's acquire bound) and is then refused as a
/// 503 to retry (measured in `rust-backend/TESTING.md`, `## VEZHA-29 S-RAW-13c`, section 3).
pub const DEFAULT_PAGE_CONCURRENCY: usize = 1;

/// The gate of the pages: a place for each page that may run at once, waited for no longer than the pool's own acquire bound (a page
/// that cannot be admitted in that time is refused like a pool that gave no connection: a 503 the reader retries).
#[derive(Clone)]
struct PageGate {
    places: std::sync::Arc<tokio::sync::Semaphore>,
    size: usize,
}

impl PageGate {
    fn new(size: usize) -> Self {
        let size = size.max(1);
        Self {
            places: std::sync::Arc::new(tokio::sync::Semaphore::new(size)),
            size,
        }
    }

    /// A place for one page, or the refusal after `wait`.
    async fn admit(
        &self,
        wait: std::time::Duration,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, PortError> {
        let refused = || {
            PortError::Unavailable(format!(
                "all {} places of the audit read are taken",
                self.size
            ))
        };
        match tokio::time::timeout(wait, self.places.clone().acquire_owned()).await {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) | Err(_) => Err(refused()),
        }
    }
}

/// The audit log on Postgres.
#[derive(Clone)]
pub struct PgAuditLog {
    /// The pool of the WRITES, and of the pages unless [`PgAuditLog::with_read_pool`] says otherwise.
    pool: PgPool,
    read_pool: Option<PgPool>,
    pages: PageGate,
}

impl PgAuditLog {
    /// The repository over `pool` (shared with whatever else uses it: a process builds its pools once, see [`crate::PgRepositories`]).
    /// Its pages run [`DEFAULT_PAGE_CONCURRENCY`] at a time.
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            read_pool: None,
            pages: PageGate::new(DEFAULT_PAGE_CONCURRENCY),
        }
    }

    /// At most `places` pages of the cluster audit read at once (at least one): the composition root's policy
    /// ([`DEFAULT_PAGE_CONCURRENCY`] unless it says otherwise).
    #[must_use]
    pub fn with_page_concurrency(mut self, places: usize) -> Self {
        self.pages = PageGate::new(places);
        self
    }

    /// The pages read on `read_pool` and not on the pool of the writes (the measured alternative of S-RAW-13c: the directory pool; see
    /// `rust-backend/TESTING.md`, `## VEZHA-29 S-RAW-13c`). The writes stay on the pool this repository was built on.
    #[must_use]
    pub fn with_read_pool(mut self, read_pool: PgPool) -> Self {
        self.read_pool = Some(read_pool);
        self
    }

    fn read_pool(&self) -> &PgPool {
        self.read_pool.as_ref().unwrap_or(&self.pool)
    }
}

/// The database's instant for the domain's (microseconds survive; the domain's range is inside `timestamptz`'s).
fn instant(at: Timestamp) -> Result<OffsetDateTime, PortError> {
    OffsetDateTime::from_unix_timestamp(datetime::unix_secs(at))
        .ok()
        .and_then(|t| t.replace_nanosecond(datetime::subsec_nanos(at)).ok())
        .ok_or_else(|| PortError::Internal("a timestamp outside the supported range".into()))
}

fn micros(at: OffsetDateTime) -> i128 {
    at.unix_timestamp_nanos() / 1_000
}

/// The insert of one row (a macro: the text of the statement and its run are the same expression). The seven columns the old statement
/// named; the metadata is the bound TEXT parsed by the server (`parse_as_jsonb`, `$6::jsonb`, NULL for none), so what is stored is what
/// the old `$6::TEXT::JSONB` stored for ANY text, numbers written as they were (`1.50` stays `1.50`) included, and a text that is not
/// JSON is refused by the server (22P02) with nothing stored.
macro_rules! insert_row {
    ($entry:expr) => {
        diesel::insert_into(audit_log::table).values((
            audit_log::cluster_id.eq($entry.cluster_id),
            audit_log::actor_id.eq($entry.actor_id),
            audit_log::action.eq(&$entry.action),
            audit_log::resource_type.eq(&$entry.resource_type),
            audit_log::resource_id.eq($entry.resource_id),
            audit_log::metadata.eq($entry
                .metadata_json
                .as_deref()
                .into_sql::<Nullable<Text>>()
                .parse_as_jsonb()),
            audit_log::ip.eq($entry.ip.as_deref()),
        ))
    };
}

/// The statement of [`AuditLog::append`] as text (the plan test reads it).
#[doc(hidden)]
pub fn append_statement(entry: &AuditEntry) -> String {
    diesel::debug_query::<diesel::pg::Pg, _>(&insert_row!(entry)).to_string()
}

/// The windowed filter of the count and the page, a bound only when given.
macro_rules! windowed {
    ($query:expr, $from:expr, $to:expr) => {{
        let mut query = $query;
        if let Some(from) = $from {
            query = query.filter(audit_log::created_at.ge(from));
        }
        if let Some(to) = $to {
            query = query.filter(audit_log::created_at.le(to));
        }
        query
    }};
}

/// The count statement of [`AuditLog::page`] as text with its bound values.
#[doc(hidden)]
pub fn count_statement(
    cluster_id: Uuid,
    from: Option<OffsetDateTime>,
    to: Option<OffsetDateTime>,
) -> String {
    let query = windowed!(
        audit_log::table
            .filter(audit_log::cluster_id.eq(cluster_id))
            .select(count_star())
            .into_boxed(),
        from,
        to
    );
    diesel::debug_query::<diesel::pg::Pg, _>(&query).to_string()
}

/// The page query (a macro: the text of the statement and its run are the same expression).
macro_rules! rows_query {
    ($cluster_id:expr, $from:expr, $to:expr, $limit:expr, $offset:expr) => {{
        let query = windowed!(
            audit_log::table
                .left_join(app_users::table.on(app_users::id.eq(audit_log::actor_id)))
                .filter(audit_log::cluster_id.eq($cluster_id))
                .select((
                    audit_log::id,
                    audit_log::actor_type,
                    audit_log::actor_id,
                    audit_log::action,
                    audit_log::resource_type,
                    audit_log::resource_id,
                    coalesce(audit_log::metadata.cast::<Nullable<Text>>(), "{}"),
                    audit_log::ip,
                    audit_log::created_at,
                    now.into_sql::<Timestamptz>(),
                    app_users::email.nullable(),
                ))
                .into_boxed(),
            $from,
            $to
        );
        query
            .order(audit_log::created_at.desc())
            .limit($limit)
            .offset($offset)
    }};
}

/// The rows statement of [`AuditLog::page`] as text with its bound values.
#[doc(hidden)]
pub fn rows_statement(
    cluster_id: Uuid,
    from: Option<OffsetDateTime>,
    to: Option<OffsetDateTime>,
    limit: i64,
    offset: i64,
) -> String {
    let query = rows_query!(cluster_id, from, to, limit, offset);
    diesel::debug_query::<diesel::pg::Pg, _>(&query).to_string()
}

type RowTuple = (
    Uuid,
    String,
    Uuid,
    String,
    String,
    Option<Uuid>,
    String,
    Option<String>,
    OffsetDateTime,
    OffsetDateTime,
    Option<String>,
);

fn into_record(row: RowTuple) -> Result<AuditRecord, PortError> {
    let (
        id,
        actor_type,
        actor_id,
        action,
        resource_type,
        resource_id,
        metadata_text,
        ip,
        created_at,
        now_at,
        actor_email,
    ) = row;
    Ok(AuditRecord {
        id,
        actor_type,
        actor_id,
        action,
        resource_type,
        resource_id,
        metadata_text,
        ip,
        age_secs: age_secs_between(micros(now_at), micros(created_at)),
        created_at: to_timestamp(created_at).map_err(PortError::from)?,
        actor_email,
    })
}

async fn page_on(
    conn: &mut Conn,
    cluster_id: Uuid,
    from: Option<OffsetDateTime>,
    to: Option<OffsetDateTime>,
    limit: i64,
    offset: i64,
) -> Result<AuditPage, (PageStep, RepoError)> {
    // a database that has no audit table answers an empty page, as the route always did
    let exists = diesel::select(to_regclass("public.audit_log").is_not_null())
        .first_row::<bool>(conn)
        .await
        .map_err(|e| (PageStep::Exists, RepoError::from(e)))?;
    if !exists {
        return Ok(AuditPage::default());
    }
    let count = windowed!(
        audit_log::table
            .filter(audit_log::cluster_id.eq(cluster_id))
            .select(count_star())
            .into_boxed(),
        from,
        to
    );
    let total = count
        .first_row::<i64>(conn)
        .await
        .map_err(|e| (PageStep::Count, RepoError::from(e)))?;
    let rows = rows_query!(cluster_id, from, to, limit, offset)
        .load::<RowTuple>(conn)
        .await
        .map_err(|e| (PageStep::Rows, RepoError::from(e)))?;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        items.push(
            into_record(row).map_err(|e| (PageStep::Rows, RepoError::Internal(e.to_string())))?,
        );
    }
    Ok(AuditPage { total, items })
}

#[async_trait]
impl AuditLog for PgAuditLog {
    async fn append(&self, entry: &AuditEntry) -> Result<(), PortError> {
        let mut conn = checkout(&self.pool).await?;
        // VEZHA-29 S-RAW-13c (QF-2 of the S-RAW-13b QA): the wait for the ANSWER has a bound of the client's own. A write issued into a
        // network black hole within the verify window of its connection is never answered, the server's `statement_timeout` cannot fire
        // and the kernel's guard is 30 s away, and the session paths write the `TerminalClose` row BEFORE they release the socket: an
        // unbounded wait held a user's session. Cut at the pool's statement bound (plus its grace) the call ends as `Unanswered`, which
        // `finish` answers by throwing the connection away (it may still hold the statement in flight), and the caller counts the row as
        // lost like every other fail-open loss. NEVER retried here: the answer may be what was lost, and a second attempt would be a second
        // row (the S-RAW-13b QA measured a duplicate at 27 of 27 answer-lost cuts).
        let result = within_statement_bound(&self.pool, async {
            insert_row!(entry)
                .execute(&mut *conn)
                .await
                .map(|_| ())
                .map_err(RepoError::from)
        })
        .await;
        finish(conn, result)
    }

    async fn page(
        &self,
        cluster_id: Uuid,
        window: &AuditWindow,
        limit: i64,
        offset: i64,
    ) -> Result<AuditPage, PageError> {
        let at_connect = |error: PortError| PageError {
            step: PageStep::Connect,
            error,
        };
        let from = window.from.map(instant).transpose().map_err(at_connect)?;
        let to = window.to.map(instant).transpose().map_err(at_connect)?;
        // VEZHA-29 S-RAW-13c (QF-5 of the S-RAW-13b QA): a place of the page gate BEFORE a connection, held to the end of the page (a page
        // that is dropped gives its place back), so a crowd of slow pages holds at most the gate's places of the pool and never the whole
        // class the audit writes need. A page that finds no place within the acquire bound is refused as a pool that gave no connection.
        let read_pool = self.read_pool();
        let _place = self
            .pages
            .admit(read_pool.acquire_bound())
            .await
            .map_err(at_connect)?;
        let mut conn = checkout(read_pool).await.map_err(at_connect)?;
        match page_on(&mut conn, cluster_id, from, to, limit, offset).await {
            Ok(page) => finish(conn, Ok(page)).map_err(at_connect),
            Err((step, error)) => Err(PageError {
                step,
                error: finish::<AuditPage>(conn, Err(error))
                    .err()
                    .unwrap_or(PortError::Internal("unreachable".into())),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::Instant;

    /// VEZHA-29 S-RAW-13c (QF-5 of the S-RAW-13b QA), plain tier, paused clock: the gate admits as many pages as it has places, makes the
    /// next one wait for a place for exactly the wait it was given and then refuses it as a pool that gave no connection (a 503 to retry,
    /// never a hang), gives a place back the moment a page ends (or is dropped), and is never smaller than one place.
    #[tokio::test(start_paused = true)]
    async fn the_page_gate_admits_its_places_refuses_the_rest_at_the_wait_and_gives_places_back() {
        let gate = PageGate::new(2);
        let wait = Duration::from_secs(5);
        let first = gate.admit(wait).await.expect("a place");
        let second = gate.admit(wait).await.expect("a place");
        let asked = Instant::now();
        let refused = gate.admit(wait).await.expect_err("no third place");
        assert_eq!(asked.elapsed(), wait, "refused at the wait, not before");
        assert!(
            refused.is_unavailable() && refused.to_string().contains("all 2 places"),
            "the pool's own kind of refusal, with the number: {refused}"
        );
        // a page that ends gives its place back at once
        drop(first);
        let asked = Instant::now();
        let third = gate.admit(wait).await.expect("the freed place");
        assert_eq!(asked.elapsed(), Duration::ZERO);
        // a page whose future is dropped half way gives it back too (the permit is the guard)
        let waiting = tokio::spawn({
            let gate = gate.clone();
            async move { gate.admit(Duration::from_secs(3600)).await.is_ok() }
        });
        tokio::task::yield_now().await;
        drop(second);
        assert!(
            waiting.await.expect("the waiter"),
            "served by the place just freed"
        );
        drop(third);
        // never fewer than one place
        let gate = PageGate::new(0);
        let only = gate.admit(wait).await.expect("the one place");
        assert!(gate.admit(Duration::from_millis(1)).await.is_err());
        drop(only);
    }
}

#[cfg(test)]
#[path = "qa_sraw13c_unit_tests.rs"]
mod qa_sraw13c_unit_tests;
