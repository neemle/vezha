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

use crate::call::{checkout, finish};
use crate::error::RepoError;
use crate::favorites::to_timestamp;
use crate::functions::{TextToJsonbMethods, coalesce, to_regclass};
use crate::pool::{Conn, PgPool};
use crate::schema::{app_users, audit_log};

/// The audit log on Postgres.
#[derive(Clone)]
pub struct PgAuditLog {
    pool: PgPool,
}

impl PgAuditLog {
    /// The repository over `pool` (shared with whatever else uses it: a process builds its pools once, see [`crate::PgRepositories`]).
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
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
        .get_result::<bool>(conn)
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
        .get_result::<i64>(conn)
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
        let result = insert_row!(entry)
            .execute(&mut *conn)
            .await
            .map(|_| ())
            .map_err(RepoError::from);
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
        let mut conn = checkout(&self.pool).await.map_err(at_connect)?;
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
