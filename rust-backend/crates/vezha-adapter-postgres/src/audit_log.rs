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
//! ([`crate::PgPool::statement_bound`]: the pool's statement bound plus a grace): a write that meets a network black hole is cut there and
//! the caller counts the row as lost like any other fail-open loss, where it used to wait for the kernel's 30 s with a user's session
//! behind it (since S-RAW-13e the caller is released at the bound and the connection is thrown away when the task's own bound ends it,
//! see below). (2) The pages of the cluster read pass a gate of [`DEFAULT_PAGE_CONCURRENCY`] places before they take a
//! connection, so slow pages cannot hold the connections the audit writes need.
//!
//! VEZHA-29 S-RAW-13d, the findings of the S-RAW-13c QA. (QC-F1) The place of the gate is owned by the TASK that runs the page
//! (`call::owned_by_a_task`), not by the caller's future: a reader that goes away leaves the statement it started running on the
//! SERVER, and a place given back at the drop let the next page start beside it (eight abandoned pages behind a gate of one were eight page
//! statements at once). Now the place is released when the statement has ended, so the server never runs more page statements than the
//! gate has places, and a page whose reader has gone does not start its next statement. (QC-F2) Each statement of a page is held to the
//! pool's client bound ([`crate::PgPool::statement_bound`]) like the write: a page in a network black hole ends at the bound, its
//! connection thrown away, the place released, the statement counted ([`PgAuditLog::unanswered_page_statements`]). (QC-F5) A page that
//! finds no place within the acquire bound is [`PageStep::Busy`], not a refusal of the pool.
//!
//! VEZHA-29 S-RAW-13e, the findings of the S-RAW-13d QA. (QD-F1) The write bound releases the CALLER and not the statement: the insert
//! runs in a task that owns its connection (`call::answered_within`) until the server answers or the pool's statement bound ends it, so a
//! lock on `audit_log` of 10 to 20 s no longer makes the pool throw its connections away every 3 s (27 to 43 sessions on the server
//! against 11, 16 to 74 % more rows missing than with the 15.1 s bound). A write cut at its bound is counted
//! ([`PgAuditLog::cut_writes`]) and its row may still be stored later: an over-count, never a duplicate. (QD-F2) A page is held to ONE
//! deadline, one statement bound from the start of its task, not to one bound per statement.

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

use crate::call::{
    Answered, Caller, FirstRow, TaskEnded, answered_within, checkout, finish, owned_by_a_task,
    within_deadline, within_statement_bound,
};
use crate::error::{RepoError, Unavailable};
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
    /// The composition root's bound on the wait for the answer of an audit INSERT, if it set one ([`PgAuditLog::with_write_bound`]).
    write_bound: Option<std::time::Duration>,
    /// Statements of a page that were not answered within the client's bound (S-RAW-13d, QC-F2): counted once each, see
    /// [`PgAuditLog::unanswered_page_statements`].
    unanswered_page_statements: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// Writes whose caller was released at the write bound while the statement was still running (S-RAW-13e, QD-F1): counted once each,
    /// see [`PgAuditLog::cut_writes`].
    cut_writes: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl PgAuditLog {
    /// The repository over `pool` (shared with whatever else uses it: a process builds its pools once, see [`crate::PgRepositories`]).
    /// Its pages run [`DEFAULT_PAGE_CONCURRENCY`] at a time.
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            read_pool: None,
            pages: PageGate::new(DEFAULT_PAGE_CONCURRENCY),
            write_bound: None,
            unanswered_page_statements: std::sync::Arc::default(),
            cut_writes: std::sync::Arc::default(),
        }
    }

    /// The write waits for the answer of its insert for at most `bound` (VEZHA-29 S-RAW-13d, QC-F3 of the S-RAW-13c QA), or for the
    /// pool's statement bound if that is shorter: the pool's bound is the server's own `statement_timeout` plus a grace and is what the
    /// PAGES are held to, so a write bound can only tighten it. Without this the write waits for the pool's statement bound (15.1 s on
    /// the audit class), which held a session end 15 s in a network black hole, and 20 s with typed lines queued behind it.
    #[must_use]
    pub fn with_write_bound(mut self, bound: std::time::Duration) -> Self {
        self.write_bound = Some(bound);
        self
    }

    /// How long [`AuditLog::append`] waits for the answer of its insert: the bound the composition root gave it, never more than the
    /// pool's statement bound ([`PgPool::statement_bound`]), which is also the bound without one.
    pub fn write_bound(&self) -> std::time::Duration {
        self.write_bound
            .map_or(self.pool.statement_bound(), |bound| {
                bound.min(self.pool.statement_bound())
            })
    }

    /// How many statements of a page this repository gave up on because no answer came within the client's statement bound (VEZHA-29
    /// S-RAW-13d, QC-F2 of the S-RAW-13c QA): each is a connection thrown away and a reader answered `ConnectionLost` (a 503 to retry), and
    /// is counted once. It only grows. The audit WRITE has its own count, made by its caller (`write_audit_log`).
    pub fn unanswered_page_statements(&self) -> u64 {
        self.unanswered_page_statements
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// How many writes were handed back to their caller at the write bound while their statement was still running (VEZHA-29 S-RAW-13e,
    /// QD-F1 of the S-RAW-13d QA): each is a row the caller counts as lost and the SERVER may still store (an over-count, never a
    /// duplicate: nothing is retried), the statement and its connection stay with the task of the write until the server answers or the
    /// pool's statement bound ends it. It only grows. A caller that is refused a connection is not counted here (nothing was sent).
    pub fn cut_writes(&self) -> u64 {
        self.cut_writes.load(std::sync::atomic::Ordering::Relaxed)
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

    /// What the call of [`AuditLog::append`] ends as, from what [`answered_within`] saw of the task of its insert (VEZHA-29 S-RAW-13f,
    /// QE-F7 of the S-RAW-13e QA: the mapping was inline in `append`, where no test could reach a task that ends without an answer on a
    /// real server, so the plants "a task that ended without an answer is told STORED" and "a failed write is told stored" survived the
    /// tests that were written for it; it is the same code, a method, and `tests` below runs every arm): the task's own outcome is the
    /// call's (a failed write is the port's error, never `Ok`), a write cut at the caller's bound is counted once and is
    /// `Unanswered`, and a task that ended without an answer is an ERROR, never a stored row.
    fn appended(&self, answered: Answered<Result<(), PortError>>) -> Result<(), PortError> {
        match answered {
            Answered::In(outcome) => outcome,
            Answered::Cut => {
                self.cut_writes
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Err(RepoError::Unavailable(Unavailable::Unanswered).into())
            }
            Answered::TaskEnded => Err(PortError::Internal(
                "the task of the audit write ended without an answer".into(),
            )),
        }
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

/// What one page asks for (the parts of [`AuditLog::page`]'s arguments the task that runs it owns).
#[derive(Clone, Copy)]
struct PageQuery {
    cluster_id: Uuid,
    from: Option<OffsetDateTime>,
    to: Option<OffsetDateTime>,
    limit: i64,
    offset: i64,
}

/// What a statement of a page ends with when it is not answered: the call was cut at the client bound ([`within_statement_bound`]), the
/// connection is thrown away by `finish` (the statement may still be in flight on its socket) and the call is counted once, on the
/// repository's [`PgAuditLog::unanswered_page_statements`].
fn counted(unanswered: &std::sync::atomic::AtomicU64, error: &RepoError) {
    if matches!(error, RepoError::Unavailable(Unavailable::Unanswered)) {
        unanswered.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// The three statements of a page, on a connection the caller of this function owns, held to the CLIENT's statement bound of the pool
/// the page reads on (VEZHA-29 S-RAW-13d, QC-F2 of the S-RAW-13c QA: the bound the audit write got in S-RAW-13c; a page in a network
/// black hole held the only place of the gate for the kernel's 30 s) **as ONE deadline for the whole page** (S-RAW-13e, QD-F2 of the
/// S-RAW-13d QA: three bounds in a row held the place for their sum, 26.0 s measured with two slow statements and up to 45 s): all three
/// are awaited up to `deadline`, one statement bound after the task began, and a deadline that has passed before a statement starts ends
/// the page without sending it. `Ok(None)` is a page whose reader went away before a statement that was still to be started: the
/// statement that was running was waited for, the next one is not started, nothing is answered.
async fn page_on(
    conn: &mut Conn,
    deadline: tokio::time::Instant,
    caller: &Caller,
    unanswered: &std::sync::atomic::AtomicU64,
    query: PageQuery,
) -> Result<Option<AuditPage>, (PageStep, RepoError)> {
    let PageQuery {
        cluster_id,
        from,
        to,
        limit,
        offset,
    } = query;
    // a database that has no audit table answers an empty page, as the route always did
    let exists = within_deadline(deadline, async {
        diesel::select(to_regclass("public.audit_log").is_not_null())
            .first_row::<bool>(&mut *conn)
            .await
            .map_err(RepoError::from)
    })
    .await
    .inspect_err(|e| counted(unanswered, e))
    .map_err(|e| (PageStep::Exists, e))?;
    if !exists {
        return Ok(Some(AuditPage::default()));
    }
    let count = windowed!(
        audit_log::table
            .filter(audit_log::cluster_id.eq(cluster_id))
            .select(count_star())
            .into_boxed(),
        from,
        to
    );
    let total = within_deadline(deadline, async {
        count
            .first_row::<i64>(&mut *conn)
            .await
            .map_err(RepoError::from)
    })
    .await
    .inspect_err(|e| counted(unanswered, e))
    .map_err(|e| (PageStep::Count, e))?;
    if caller.is_gone() {
        return Ok(None);
    }
    let rows = within_deadline(deadline, async {
        rows_query!(cluster_id, from, to, limit, offset)
            .load::<RowTuple>(&mut *conn)
            .await
            .map_err(RepoError::from)
    })
    .await
    .inspect_err(|e| counted(unanswered, e))
    .map_err(|e| (PageStep::Rows, e))?;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        items.push(
            into_record(row).map_err(|e| (PageStep::Rows, RepoError::Internal(e.to_string())))?,
        );
    }
    Ok(Some(AuditPage { total, items }))
}

/// The page, in the task that owns its place ([`owned_by_a_task`]): take the connection (given up, with nothing started, if the reader
/// goes away while it waits for one), run the statements ([`page_on`]), end the call like every call of this crate ([`finish`]: a
/// connection the error condemns, including a statement cut at the bound, is closed), and answer. The place is released when this function
/// returns, after the connection is back in the pool or closed.
async fn run_page(
    pool: PgPool,
    mut caller: Caller,
    unanswered: std::sync::Arc<std::sync::atomic::AtomicU64>,
    query: PageQuery,
) -> Result<AuditPage, PageError> {
    // the page's ONE deadline (S-RAW-13e, QD-F2): one statement bound from the start of the task, so the place is never owned for longer,
    // whatever the number of slow statements (the wait for the connection is inside it, and is itself bounded by the acquire bound)
    let deadline = tokio::time::Instant::now() + pool.statement_bound();
    let at_connect = |error: PortError| PageError {
        step: PageStep::Connect,
        error,
    };
    let abandoned = || {
        // never read: nobody waits for it (the caller's future was dropped)
        PageError {
            step: PageStep::Connect,
            error: PortError::Internal("the reader of the page went away".into()),
        }
    };
    let mut conn = tokio::select! {
        taken = checkout(&pool) => taken.map_err(at_connect)?,
        () = caller.gone() => return Err(abandoned()),
    };
    match page_on(&mut conn, deadline, &caller, &unanswered, query).await {
        Ok(Some(page)) => finish(conn, Ok(page)).map_err(at_connect),
        Ok(None) => {
            let _ = finish(conn, Ok(()));
            Err(abandoned())
        }
        Err((step, error)) => Err(PageError {
            step,
            error: finish::<AuditPage>(conn, Err(error))
                .err()
                .unwrap_or(PortError::Internal("unreachable".into())),
        }),
    }
}

#[async_trait]
impl AuditLog for PgAuditLog {
    async fn append(&self, entry: &AuditEntry) -> Result<(), PortError> {
        let conn = checkout(&self.pool).await?;
        // VEZHA-29 S-RAW-13c (QF-2 of the S-RAW-13b QA): the wait for the ANSWER has a bound of the client's own. A write issued into a
        // network black hole within the verify window of its connection is never answered, the server's `statement_timeout` cannot fire
        // and the kernel's guard is 30 s away, and the session paths write the `TerminalClose` row BEFORE they release the socket: an
        // unbounded wait held a user's session. The caller is released at the bound and counts the row as lost like every other fail-open
        // loss. NEVER retried here: the answer may be what was lost, and a second attempt would be a second row (the S-RAW-13b QA
        // measured a duplicate at 27 of 27 answer-lost cuts).
        //
        // VEZHA-29 S-RAW-13d (QC-F3 of the S-RAW-13c QA): the bound is [`PgAuditLog::write_bound`], the composition root's
        // `AUDIT_WRITE_BOUND` (3 s, measured: the worst healthy whole call of the 32-writer lab was 0.92 s, the worst p99.9 0.2 s) and never
        // more than the pool's statement bound, which it replaces only downwards: a session end that waits for this row in a black hole was
        // held 15 s, and 20 s with typed lines queued behind it.
        //
        // VEZHA-29 S-RAW-13e (QD-F1 of the S-RAW-13d QA): **the bound releases the CALLER, not the statement.** The insert runs in a task
        // that owns the connection ([`answered_within`]) and ends its own call with the pool's statement bound. Where the cut also threw
        // the connection away (the tree of S-RAW-13d) a LOCK on `audit_log` of 10 s or more (a non-concurrent `CREATE INDEX`, a `VACUUM
        // FULL`, an `ACCESS EXCLUSIVE` queued behind a long reader) made the pool throw its connections away every 3 s, and the
        // replacements blocked in the prepare of the INSERT behind the same lock and were cut in turn: 27 to 43 sessions on the server
        // against 11, and 16 to 74 % more rows missing than with the 15.1 s bound, because only the first eight cut statements were ever
        // stored. Now the pool keeps its connections, the server its sessions, and the row of a cut write is stored when the lock ends.
        let pool = self.pool.clone();
        let entry = entry.clone();
        let insert = async move {
            let mut conn = conn;
            let result = within_statement_bound(&pool, async {
                insert_row!(entry)
                    .execute(&mut *conn)
                    .await
                    .map(|_| ())
                    .map_err(RepoError::from)
            })
            .await;
            finish(conn, result)
        };
        self.appended(answered_within(self.write_bound(), insert).await)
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
        // VEZHA-29 S-RAW-13c (QF-5 of the S-RAW-13b QA): a place of the page gate BEFORE a connection, so a crowd of slow pages holds at
        // most the gate's places of the pool and never the whole class the audit writes need. A page that finds no place within the
        // acquire bound is refused (`PageStep::Busy`, a 503 to retry: S-RAW-13d, QC-F5 of the S-RAW-13c QA).
        let read_pool = self.read_pool().clone();
        let place = self
            .pages
            .admit(read_pool.acquire_bound())
            .await
            .map_err(|error| PageError {
                step: PageStep::Busy,
                error,
            })?;
        // VEZHA-29 S-RAW-13d (QC-F1 of the S-RAW-13c QA): the place is owned by the TASK that runs the page, not by this future. A reader
        // that goes away (the HTTP client disconnects) drops this future; the statement it had started goes on running on the SERVER
        // (`client_connection_check_interval` is off, a lock wait does not notice either), so a place given back at the drop let the next
        // page start beside it: eight abandoned pages behind a gate of one were eight page statements at once and the audit write p95
        // of the 1.2 million row lab went from 3.5 to 5.9 ms to 60 to 80 ms. Now the place is released when the statement has ended
        // (answered, failed, or cut at its client bound, see `page_on`), so the server never runs more page statements than the gate has
        // places, whatever the readers do.
        let query = PageQuery {
            cluster_id,
            from,
            to,
            limit,
            offset,
        };
        let unanswered = self.unanswered_page_statements.clone();
        owned_by_a_task(place, move |caller| {
            run_page(read_pool, caller, unanswered, query)
        })
        .await
        .unwrap_or_else(|TaskEnded| {
            Err(PageError {
                step: PageStep::Connect,
                error: PortError::Internal("the task of the page ended without an answer".into()),
            })
        })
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

    /// VEZHA-29 S-RAW-13d (QC-F3 of the S-RAW-13c QA), plain tier: the write bound of the port is the pool's statement bound until the
    /// composition root gives it one, a given one is used as it is, and one above the pool's statement bound is the pool's (the pages are
    /// held to that: a write bound only tightens it, so it can never be what lets a statement outlive the server's own cancellation).
    #[tokio::test]
    async fn the_write_bound_is_the_pools_until_given_one_and_never_above_it() {
        let mut config = crate::config::PgConfig::new("postgres://u@127.0.0.1:1/db", 1)
            .expect("a usable connection string");
        config.statement_timeout = Some(Duration::from_secs(15));
        let pool = PgPool::build(&config).expect("a lazy pool dials nothing");
        assert_eq!(pool.statement_bound(), Duration::from_millis(15_100));
        let log = PgAuditLog::new(pool);
        assert_eq!(
            log.write_bound(),
            Duration::from_millis(15_100),
            "none given: the pool's"
        );
        let log = log.with_write_bound(Duration::from_secs(3));
        assert_eq!(log.write_bound(), Duration::from_secs(3));
        let log = log.with_write_bound(Duration::from_secs(60));
        assert_eq!(
            log.write_bound(),
            Duration::from_millis(15_100),
            "never above the pool's statement bound"
        );
    }

    fn a_log_that_dials_nothing() -> PgAuditLog {
        let config = crate::config::PgConfig::new("postgres://u@127.0.0.1:1/db", 1)
            .expect("a usable connection string");
        PgAuditLog::new(PgPool::build(&config).expect("a lazy pool dials nothing"))
    }

    /// VEZHA-29 S-RAW-13f (QE-F7 of the S-RAW-13e QA), plain tier, no clock, no server: every way the task of a write can end is the call's
    /// answer. The plants that survived the whole tier of S-RAW-13e die here: **a task that ended without an answer told STORED** (the
    /// arm `TaskEnded => Ok(())`: a silent loss no row can show) and **a FAILED write told stored** (`In(_) => Ok(())`, which only the
    /// adapter's older contract binary caught), and a cut write that is not counted, or counted twice, or counted for a task that ended.
    #[tokio::test]
    async fn the_task_of_a_write_ends_the_call_as_what_it_answered_never_as_stored_unless_it_stored()
     {
        let log = a_log_that_dials_nothing();
        assert_eq!(log.appended(Answered::In(Ok(()))), Ok(()));
        let refused = PortError::Internal("the server refused the row".into());
        assert_eq!(
            log.appended(Answered::In(Err(refused.clone()))),
            Err(refused),
            "a write the server refused is the port's error, not a stored row"
        );
        let lost = PortError::ConnectionLost;
        assert_eq!(
            log.appended(Answered::In(Err(lost.clone()))),
            Err(lost),
            "and so is a connection lost under it"
        );
        assert_eq!(log.cut_writes(), 0, "nothing was cut yet");
        // a task that ended without an answer (it panicked, or its runtime stopped): an error that says so, not a stored row, not a cut
        let ended = log.appended(Answered::TaskEnded);
        assert!(
            matches!(&ended, Err(PortError::Internal(text)) if text.contains("ended without an answer")),
            "a task that ended without an answer is an error: {ended:?}"
        );
        assert_eq!(log.cut_writes(), 0, "a task that ended is not a cut write");
        // a write cut at the caller's bound: unanswered, which the port reads as a connection lost (what the caller counts as
        // `insert failed`: the row may still be stored later, an over-count), and counted ONCE
        assert_eq!(
            log.appended(Answered::Cut),
            Err(PortError::ConnectionLost),
            "a cut write is a connection lost to its caller"
        );
        assert_eq!(log.cut_writes(), 1, "counted once");
        let _ = log.appended(Answered::Cut);
        assert_eq!(log.cut_writes(), 2, "once for each");
        // the answers that are not cuts left the count where it was
        let _ = log.appended(Answered::In(Ok(())));
        assert_eq!(log.cut_writes(), 2);
    }

    /// VEZHA-29 S-RAW-13d (QC-F5 of the S-RAW-13c QA), plain tier, paused clock: a page that finds every place taken is refused as BUSY
    /// (`PageStep::Busy`), after exactly the pool's acquire bound, and it never reaches the pool (no connection was dialled, none taken).
    /// A refusal of the POOL stays `Connect` (the pool is a lazy one that dials nothing: its connect attempts are 0 throughout).
    #[tokio::test(start_paused = true)]
    async fn a_page_that_finds_no_place_is_busy_after_the_acquire_bound_and_never_touches_the_pool()
    {
        let config = crate::config::PgConfig::new("postgres://u@127.0.0.1:1/db", 1)
            .expect("a usable connection string");
        let pool = PgPool::build(&config).expect("a lazy pool dials nothing");
        let log = PgAuditLog::new(pool.clone());
        let held = log
            .pages
            .admit(Duration::from_secs(1))
            .await
            .expect("the only place");
        let window = AuditWindow {
            from: None,
            to: None,
        };
        let asked = Instant::now();
        let refused = log
            .page(Uuid::nil(), &window, 50, 0)
            .await
            .expect_err("no place is free");
        assert_eq!(refused.step, PageStep::Busy);
        assert!(refused.error.is_unavailable(), "{:?}", refused.error);
        assert_eq!(
            asked.elapsed(),
            pool.acquire_bound(),
            "refused at the wait, not before"
        );
        assert_eq!(pool.connect_attempts(), 0, "the pool was never asked");
        assert_eq!(pool.stats().size, 0);
        assert_eq!(log.unanswered_page_statements(), 0);
        drop(held);
    }
}

#[cfg(test)]
#[path = "qa_sraw13c_unit_tests.rs"]
mod qa_sraw13c_unit_tests;

#[cfg(test)]
#[path = "qa_sraw13d_unit_tests.rs"]
mod qa_sraw13d_unit_tests;
