//! The Postgres implementation of the process favourites port (VEZHA-35 PG1): the first repository of the adapter, moved out of
//! `http/favorites.rs` of the backend with the same SQL semantics, on diesel's DSL.
//!
//! What each port method runs (the statements the routes ran before the move, in the same order and with the same predicates):
//!
//! | method | before (backend, tokio-postgres) | here (diesel DSL) |
//! |---|---|---|
//! | `cluster_owner` | `SELECT owner_id FROM clusters WHERE id = $1` | `clusters.find(id).select(owner_id)`, `optional` |
//! | `list` | `SELECT id, user_id, cluster_id, cmdline_pattern, display_name, created_at FROM process_favorites WHERE cluster_id = $1 ORDER BY created_at ASC` | the same, one filter, one `order(created_at.asc())` |
//! | `create` | the duplicate `SELECT id .. WHERE cluster_id = $1 AND cmdline_pattern = $2 LIMIT 1`, then ONE statement: `WITH ins AS (INSERT .. ON CONFLICT DO NOTHING RETURNING ..), audit AS (INSERT INTO audit_log .. SELECT .. FROM ins) SELECT count(*) FROM ins`, then `SELECT .. FROM process_favorites WHERE id = $1` | ONE transaction: the same duplicate select, the insert (`on_conflict_do_nothing()`, no conflict target: it works with or without the unique index, VEZHA-135) with `RETURNING` of the whole row (the third statement is no longer needed), and, only when the insert wrote a row, the audit insert |
//! | `ownership` | `SELECT pf.user_id, pf.cluster_id FROM process_favorites pf WHERE pf.id = $1` | `find(id).select((user_id, cluster_id))`, `optional` |
//! | `delete` | `WITH del AS (DELETE .. WHERE id = $1 RETURNING ..), audit AS (INSERT INTO audit_log .. SELECT .. FROM del) SELECT count(*) FROM audit` | ONE transaction: the delete with `RETURNING`, and, only when it deleted a row, the audit insert |
//!
//! The data-modifying CTE of the old statement is the one thing diesel's DSL has no form for (the SP spike: "25 DSL as
//! multi-statement transactions"): a write and its audit row are now two statements of ONE transaction instead of one
//! statement, which keeps what VEZHA-106 asked for (both or neither: an audit insert that fails rolls the write back, a write
//! that finds nothing writes no audit row) and starts every transaction with [`set_local_timeouts`] (the in-tree rule: 5 s / 15 s
//! / 30 s, PG0b section 13). The audit detail is `{"name": <first 64 characters of the display name>}` (`left(.., 64)` counted
//! characters, so does `chars().take(64)`); the audit id, the actor type and the time are the table's defaults.
//!
//! One connection per port call (`get_as(Standard)`, verified when handed out: PG1 decision F3, see TESTING.md), and no raw
//! `diesel::result::Error` outlives a method: every statement's error becomes [`RepoError`] at the boundary and from there the
//! port's error (QA F6).

use async_trait::async_trait;
use diesel::prelude::*;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use time::OffsetDateTime;
use uuid::Uuid;
use vezha_application::favorites::{
    AUDIT_CREATE_PROCESS_FAVORITE, AUDIT_DELETE_PROCESS_FAVORITE, AUDIT_NAME_CHARACTERS,
    AUDIT_RESOURCE_PROCESS_FAVORITE,
};
use vezha_application::{
    CreateOutcome, FavoriteOwnership, NewProcessFavorite, ProcessFavorite, ProcessFavorites,
    RepoError as PortError,
};
use vezha_domain::datetime::{self, Timestamp};

use crate::config::PgConfig;
use crate::error::RepoError;
use crate::gate::CallerClass;
use crate::pool::{Conn, PgPool, PooledConn};
use crate::schema::{audit_log, clusters, process_favorites};
use crate::tx::{TxOptions, set_local_timeouts};

/// A stored favourite as the database returns it.
#[derive(Queryable, Selectable)]
#[diesel(table_name = process_favorites)]
#[diesel(check_for_backend(diesel::pg::Pg))]
struct FavoriteRow {
    id: Uuid,
    user_id: Uuid,
    cluster_id: Uuid,
    cmdline_pattern: String,
    display_name: String,
    created_at: OffsetDateTime,
}

/// A favourite to insert (`created_at` is the table's default).
#[derive(Insertable)]
#[diesel(table_name = process_favorites)]
struct NewFavoriteRow<'a> {
    id: Uuid,
    user_id: Uuid,
    cluster_id: Uuid,
    cmdline_pattern: &'a str,
    display_name: &'a str,
}

/// An audit row to insert: `id` (`gen_random_uuid()`), `actor_type` (`'User'`) and `created_at` are the table's defaults.
#[derive(Insertable)]
#[diesel(table_name = audit_log)]
struct NewAuditRow<'a> {
    cluster_id: Uuid,
    actor_id: Uuid,
    action: &'a str,
    resource_type: &'a str,
    resource_id: Option<Uuid>,
    metadata: Option<serde_json::Value>,
    ip: Option<&'a str>,
}

impl FavoriteRow {
    fn into_port(self) -> Result<ProcessFavorite, RepoError> {
        let created_at = to_timestamp(self.created_at)?;
        Ok(ProcessFavorite {
            id: self.id,
            user_id: self.user_id,
            cluster_id: self.cluster_id,
            cmdline_pattern: self.cmdline_pattern,
            display_name: self.display_name,
            created_at,
        })
    }
}

/// The domain's instant for a `timestamptz` the driver decoded (microseconds, UTC). A value outside the domain's range
/// (year beyond 262142) cannot be a favourite's `created_at`: it is reported, not clamped.
fn to_timestamp(at: OffsetDateTime) -> Result<Timestamp, RepoError> {
    datetime::from_unix(at.unix_timestamp(), at.nanosecond())
        .ok_or_else(|| RepoError::Internal("a timestamp outside the supported range".into()))
}

/// The audit detail of a favourite: its display name cut to [`AUDIT_NAME_CHARACTERS`] CHARACTERS.
fn audit_detail(display_name: &str) -> serde_json::Value {
    serde_json::json!({
        "name": display_name.chars().take(AUDIT_NAME_CHARACTERS).collect::<String>()
    })
}

/// The process favourites on Postgres.
#[derive(Clone)]
pub struct PgProcessFavorites {
    pool: PgPool,
}

impl PgProcessFavorites {
    /// The repository over `pool` (the pool is cheap to clone and shared with whatever else uses it).
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The repository on a NEW pool built from `config`, with its first connection open: the start of a process that cannot
    /// reach its database through it fails, with the reason (QA F5). The composition root holds the result as the port and never
    /// names the pool.
    pub async fn connect(config: &PgConfig) -> Result<Self, RepoError> {
        Ok(Self::new(PgPool::connect(config).await?))
    }

    /// The repository on a new pool built from `config` WITHOUT dialling: the first call connects (the tests that put a pool of
    /// their own under the state, a fault endpoint or one that never connects, go to the same place).
    pub fn lazy(config: &PgConfig) -> Result<Self, RepoError> {
        Ok(Self::new(PgPool::build(config)?))
    }

    /// A connection for a standard caller, refused as the port's error.
    async fn connection(&self) -> Result<PooledConn, PortError> {
        self.pool
            .get_as(CallerClass::Standard)
            .await
            .map_err(PortError::from)
    }
}

/// Ends a call: a connection that the error says is unusable (closed, an aborted transaction) is thrown away, not given back
/// to the pool; the error leaves as the port's.
fn finish<T>(mut conn: PooledConn, result: Result<T, RepoError>) -> Result<T, PortError> {
    match result {
        Ok(value) => Ok(value),
        Err(error) => {
            if error.condemns_the_connection() {
                conn.condemn();
            }
            Err(error.into())
        }
    }
}

#[async_trait]
impl ProcessFavorites for PgProcessFavorites {
    async fn cluster_owner(&self, cluster: Uuid) -> Result<Option<Uuid>, PortError> {
        let mut conn = self.connection().await?;
        let result = owner_of(&mut conn, cluster).await;
        finish(conn, result)
    }

    async fn list(&self, cluster: Uuid) -> Result<Vec<ProcessFavorite>, PortError> {
        let mut conn = self.connection().await?;
        let result = favorites_of(&mut conn, cluster).await;
        finish(conn, result)
    }

    async fn create(
        &self,
        new: NewProcessFavorite,
        client_ip: Option<&str>,
    ) -> Result<CreateOutcome, PortError> {
        let mut conn = self.connection().await?;
        let result = create_favorite(&mut conn, &new, client_ip).await;
        finish(conn, result)
    }

    async fn ownership(&self, favorite: Uuid) -> Result<Option<FavoriteOwnership>, PortError> {
        let mut conn = self.connection().await?;
        let result = ownership_of(&mut conn, favorite).await;
        finish(conn, result)
    }

    async fn delete(
        &self,
        favorite: Uuid,
        actor: Uuid,
        client_ip: Option<&str>,
    ) -> Result<bool, PortError> {
        let mut conn = self.connection().await?;
        let result = delete_favorite(&mut conn, favorite, actor, client_ip).await;
        finish(conn, result)
    }
}

async fn owner_of(conn: &mut Conn, cluster: Uuid) -> Result<Option<Uuid>, RepoError> {
    Ok(clusters::table
        .find(cluster)
        .select(clusters::owner_id)
        .first::<Uuid>(conn)
        .await
        .optional()?)
}

async fn favorites_of(conn: &mut Conn, cluster: Uuid) -> Result<Vec<ProcessFavorite>, RepoError> {
    let rows = process_favorites::table
        .filter(process_favorites::cluster_id.eq(cluster))
        .order(process_favorites::created_at.asc())
        .select(FavoriteRow::as_select())
        .load(conn)
        .await?;
    rows.into_iter().map(FavoriteRow::into_port).collect()
}

async fn ownership_of(
    conn: &mut Conn,
    favorite: Uuid,
) -> Result<Option<FavoriteOwnership>, RepoError> {
    Ok(process_favorites::table
        .find(favorite)
        .select((process_favorites::user_id, process_favorites::cluster_id))
        .first::<(Uuid, Uuid)>(conn)
        .await
        .optional()?
        .map(|(user_id, cluster_id)| FavoriteOwnership {
            user_id,
            cluster_id,
        }))
}

/// The duplicate check, the insert and its audit row, in one transaction.
async fn create_favorite(
    conn: &mut Conn,
    new: &NewProcessFavorite,
    client_ip: Option<&str>,
) -> Result<CreateOutcome, RepoError> {
    conn.transaction::<CreateOutcome, RepoError, _>(async |tx: &mut AsyncPgConnection| {
        set_local_timeouts(tx, TxOptions::default()).await?;

        // the sequential duplicate (and the one a database without the unique index still gets: `LIMIT 1`, because such a
        // database may hold the pair several times and a plain select of the pair would then return several rows)
        let existing = process_favorites::table
            .filter(process_favorites::cluster_id.eq(new.cluster_id))
            .filter(process_favorites::cmdline_pattern.eq(&new.cmdline_pattern))
            .select(process_favorites::id)
            .first::<Uuid>(tx)
            .await
            .optional()?;
        if existing.is_some() {
            return Ok(CreateOutcome::Duplicate);
        }

        // the insert is the check for the concurrent duplicate (VEZHA-135): a request that lost the race inserts nothing
        // (`ON CONFLICT DO NOTHING`, no conflict target) and is a duplicate too
        let row = NewFavoriteRow {
            id: new.id,
            user_id: new.user_id,
            cluster_id: new.cluster_id,
            cmdline_pattern: &new.cmdline_pattern,
            display_name: &new.display_name,
        };
        let inserted = diesel::insert_into(process_favorites::table)
            .values(&row)
            .on_conflict_do_nothing()
            .returning(FavoriteRow::as_returning())
            .get_result(tx)
            .await
            .optional()?;
        let Some(stored) = inserted else {
            return Ok(CreateOutcome::Duplicate);
        };

        // VEZHA-106: the audit row is part of the write: the same transaction
        diesel::insert_into(audit_log::table)
            .values(&NewAuditRow {
                cluster_id: stored.cluster_id,
                actor_id: stored.user_id,
                action: AUDIT_CREATE_PROCESS_FAVORITE,
                resource_type: AUDIT_RESOURCE_PROCESS_FAVORITE,
                resource_id: Some(stored.id),
                metadata: Some(audit_detail(&stored.display_name)),
                ip: client_ip,
            })
            .execute(tx)
            .await?;
        Ok(CreateOutcome::Created(stored.into_port()?))
    })
    .await
}

/// The delete and its audit row, in one transaction.
async fn delete_favorite(
    conn: &mut Conn,
    favorite: Uuid,
    actor: Uuid,
    client_ip: Option<&str>,
) -> Result<bool, RepoError> {
    conn.transaction::<bool, RepoError, _>(async |tx: &mut AsyncPgConnection| {
        set_local_timeouts(tx, TxOptions::default()).await?;
        let deleted =
            diesel::delete(process_favorites::table.filter(process_favorites::id.eq(favorite)))
                .returning((
                    process_favorites::cluster_id,
                    process_favorites::display_name,
                ))
                .get_result::<(Uuid, String)>(tx)
                .await
                .optional()?;
        // a delete that finds nothing (the second of a pair, an id that was never there) writes nothing
        let Some((cluster_id, display_name)) = deleted else {
            return Ok(false);
        };
        diesel::insert_into(audit_log::table)
            .values(&NewAuditRow {
                cluster_id,
                actor_id: actor,
                action: AUDIT_DELETE_PROCESS_FAVORITE,
                resource_type: AUDIT_RESOURCE_PROCESS_FAVORITE,
                resource_id: Some(favorite),
                metadata: Some(audit_detail(&display_name)),
                ip: client_ip,
            })
            .execute(tx)
            .await?;
        Ok(true)
    })
    .await
}
