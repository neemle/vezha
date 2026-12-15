//! The Postgres implementation of the server registry port (VEZHA-29 S-RAW-7): the eight statements of the backend's
//! `http/servers.rs` and `http/server_ops.rs`, moved here with the same semantics and written in the typed diesel DSL: no SQL string,
//! no `sql_query`, no `diesel::dsl::sql`.
//!
//! | method | before | here |
//! |---|---|---|
//! | `list_by_cluster` | `SELECT * FROM servers WHERE cluster_id = $1 ORDER BY created_at ASC` | the sixteen columns the domain's `Server` holds (the secrets are not among them), the same filter and order |
//! | `get` | `SELECT * FROM servers WHERE id = $1` | the same, by the primary key |
//! | `update` | `UPDATE servers SET name = COALESCE($2, name), ingest_mode = COALESCE($3, ingest_mode), alias = COALESCE($4, alias) \| alias = NULL WHERE id = $1 RETURNING ..` | `update(..).set((name.eq(coalesce(..)), ingest_mode.eq(coalesce(..)), alias.eq(coalesce_nullable(..))))`, or with `alias.eq(None)`, `.returning(the sixteen columns)` |
//! | `set_platform_paused` | `UPDATE servers SET platform_paused = $2 WHERE id = $1 RETURNING ..` | the same |
//! | `delete` | `SELECT to_regclass('enrollment_otps') IS NOT NULL`, `DELETE FROM enrollment_otps WHERE server_id = $1` (best effort, a savepoint), `SELECT 1 FROM servers WHERE id = $1 FOR UPDATE`, `WITH dead_events AS (DELETE FROM incident_events WHERE incident_id IN (SELECT id FROM incidents WHERE server_id = $1)), dead_incidents AS (DELETE FROM incidents WHERE server_id = $1), dead_otps AS (DELETE FROM otps WHERE otp_type = 'server_reconnect' AND subject_id = $1) DELETE FROM servers WHERE id = $1` | ONE transaction: the same probe and savepoint, `for_update()`, then FOUR typed deletes in the order the dependents need (see the port's module comment for what the one statement guaranteed and what the sequence guarantees) |
//!
//! The reads are on the DIRECTORY pool (the access reads every cluster route makes, a pool no writer can hold) and the writes on the
//! FAVOURITES pool (the delete takes a row lock that a reconnect mint's `FOR KEY SHARE` waits on, an update waits for any lock on the
//! row): the bulkhead rule of `PgRepositories`.
//!
//! The legacy table `enrollment_otps` belongs to the retired `.NET` schema (a deployment that has it has it from the old application):
//! it is declared PRIVATELY here with the two columns the delete reads, and probed with `to_regclass` before it is named.

use async_trait::async_trait;
use diesel::prelude::*;
use diesel::result::Error as DieselError;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use time::OffsetDateTime;
use uuid::Uuid;
use vezha_application::RepoError as PortError;
use vezha_application::server_registry::{AliasChange, ServerRegistry, ServerUpdate};
use vezha_domain::entities::Server;

use crate::call::{FirstRow, checkout, finish};
use crate::error::RepoError;
use crate::favorites::to_timestamp;
use crate::functions::{coalesce, coalesce_nullable, to_regclass};
use crate::pool::{Conn, PgPool};
use crate::schema::{incident_events, incidents, otps, servers};
use crate::tx::{TxOptions, set_local_timeouts};

mod legacy {
    diesel::table! {
        /// The legacy `enrollment_otps` table of the retired .NET schema, with the one column the server delete names (not in the baseline).
        enrollment_otps (id) {
            id -> Uuid,
            server_id -> Nullable<Uuid>,
        }
    }
}

/// The sixteen columns the domain's `Server` holds, in its order (`RETURNING id, cluster_id, name, hostname, os, pinned_ip,
/// platform_paused, ingest_mode, alias, ip_stick_mode, created_at, agent_version, arch, last_ip, last_seen_at, has_gui`).
macro_rules! server_columns {
    () => {
        (
            servers::id,
            servers::cluster_id,
            servers::name,
            servers::hostname,
            servers::os,
            servers::pinned_ip,
            servers::platform_paused,
            servers::ingest_mode,
            servers::alias,
            servers::ip_stick_mode,
            servers::created_at,
            servers::agent_version,
            servers::arch,
            servers::last_ip,
            servers::last_seen_at,
            servers::has_gui,
        )
    };
}

#[derive(Queryable)]
struct ServerRow {
    id: Uuid,
    cluster_id: Uuid,
    name: String,
    hostname: Option<String>,
    os: Option<String>,
    pinned_ip: Option<String>,
    platform_paused: bool,
    ingest_mode: String,
    alias: Option<String>,
    ip_stick_mode: bool,
    created_at: OffsetDateTime,
    agent_version: Option<String>,
    arch: Option<String>,
    last_ip: Option<String>,
    last_seen_at: Option<OffsetDateTime>,
    has_gui: Option<bool>,
}

impl ServerRow {
    fn into_domain(self) -> Result<Server, RepoError> {
        Ok(Server {
            id: self.id,
            cluster_id: self.cluster_id,
            name: self.name,
            hostname: self.hostname,
            os: self.os,
            pinned_ip: self.pinned_ip,
            platform_paused: self.platform_paused,
            ingest_mode: self.ingest_mode,
            alias: self.alias,
            ip_stick_mode: self.ip_stick_mode,
            created_at: to_timestamp(self.created_at)?,
            agent_version: self.agent_version,
            arch: self.arch,
            last_ip: self.last_ip,
            last_seen_at: self.last_seen_at.map(to_timestamp).transpose()?,
            has_gui: self.has_gui,
        })
    }
}

/// The server registry on Postgres: the reads on `reads` (the directory pool), the writes on `writes` (the favourites pool).
#[derive(Clone)]
pub struct PgServerRegistry {
    reads: PgPool,
    writes: PgPool,
}

impl PgServerRegistry {
    /// The registry over the two pools (a process builds its pools once, see [`crate::PgRepositories`]; there is no constructor here that
    /// builds a pool of its own).
    pub fn new(reads: PgPool, writes: PgPool) -> Self {
        Self { reads, writes }
    }
}

async fn list(conn: &mut Conn, cluster: Uuid) -> Result<Vec<Server>, RepoError> {
    servers::table
        .filter(servers::cluster_id.eq(cluster))
        .order(servers::created_at.asc())
        .select(server_columns!())
        .load::<ServerRow>(conn)
        .await?
        .into_iter()
        .map(ServerRow::into_domain)
        .collect()
}

async fn one(conn: &mut Conn, server: Uuid) -> Result<Option<Server>, RepoError> {
    servers::table
        .find(server)
        .select(server_columns!())
        .first::<ServerRow>(conn)
        .await
        .optional()?
        .map(ServerRow::into_domain)
        .transpose()
}

async fn change(
    conn: &mut Conn,
    server: Uuid,
    update: ServerUpdate,
) -> Result<Option<Server>, RepoError> {
    let ServerUpdate {
        name,
        ingest_mode,
        alias,
    } = update;
    let row = match alias {
        AliasChange::Clear => {
            // the statement that clears the alias has three parameters (VEZHA-169): the alias is NULL, never a fourth bind
            diesel::update(servers::table.find(server))
                .set((
                    servers::name.eq(coalesce(
                        name.into_sql::<diesel::sql_types::Nullable<diesel::sql_types::Text>>(),
                        servers::name,
                    )),
                    servers::ingest_mode.eq(coalesce(
                        ingest_mode
                            .into_sql::<diesel::sql_types::Nullable<diesel::sql_types::Text>>(),
                        servers::ingest_mode,
                    )),
                    servers::alias.eq(None::<String>),
                ))
                .returning(server_columns!())
                // the WHOLE stream (S-RAW-7b, the S-RAW-12 QA): an autocommit write must see its COMMIT's error
                .get_results::<ServerRow>(conn)
                .await?
                .into_iter()
                .next()
        }
        keep_or_set => {
            let alias = match keep_or_set {
                AliasChange::Set(text) => Some(text),
                _ => None,
            };
            diesel::update(servers::table.find(server))
                .set((
                    servers::name.eq(coalesce(
                        name.into_sql::<diesel::sql_types::Nullable<diesel::sql_types::Text>>(),
                        servers::name,
                    )),
                    servers::ingest_mode.eq(coalesce(
                        ingest_mode
                            .into_sql::<diesel::sql_types::Nullable<diesel::sql_types::Text>>(),
                        servers::ingest_mode,
                    )),
                    servers::alias.eq(coalesce_nullable(
                        alias.into_sql::<diesel::sql_types::Nullable<diesel::sql_types::Text>>(),
                        servers::alias,
                    )),
                ))
                .returning(server_columns!())
                .get_results::<ServerRow>(conn)
                .await?
                .into_iter()
                .next()
        }
    };
    row.map(ServerRow::into_domain).transpose()
}

async fn pause(conn: &mut Conn, server: Uuid, paused: bool) -> Result<Option<Server>, RepoError> {
    diesel::update(servers::table.find(server))
        .set(servers::platform_paused.eq(paused))
        .returning(server_columns!())
        .get_results::<ServerRow>(conn)
        .await?
        .into_iter()
        .next()
        .map(ServerRow::into_domain)
        .transpose()
}

/// The legacy `enrollment_otps` rows that name the server, removed first when the table exists. Best effort (as the handler's ignored
/// deletes always were): the probe failing skips the cleanup, the delete runs in a savepoint so its failure does not end the transaction.
async fn clear_legacy_rows(tx: &mut AsyncPgConnection, server: Uuid) {
    let present = match diesel::select(to_regclass("enrollment_otps").is_not_null())
        .first_row::<bool>(tx)
        .await
    {
        Ok(present) => present,
        Err(error) => {
            tracing::warn!(%error, "legacy enrollment_otps probe failed; skipping its cleanup");
            return;
        }
    };
    if !present {
        return;
    }
    let removed = tx
        .transaction::<usize, DieselError, _>(async |savepoint: &mut AsyncPgConnection| {
            diesel::delete(
                legacy::enrollment_otps::table
                    .filter(legacy::enrollment_otps::server_id.eq(Some(server))),
            )
            .execute(savepoint)
            .await
        })
        .await;
    if let Err(error) = removed {
        tracing::warn!(%error, %server, "legacy enrollment_otps cleanup failed");
    }
}

async fn remove(conn: &mut Conn, server: Uuid) -> Result<(), RepoError> {
    conn.transaction::<(), RepoError, _>(async |tx: &mut AsyncPgConnection| {
        set_local_timeouts(tx, TxOptions::default()).await?;
        // a database built by the retired .NET migrations may still hold the legacy table that blocks the server's row (inside the
        // transaction, so a failing step below gives the row back)
        clear_legacy_rows(tx, server).await;
        // the row lock FIRST: a reconnect mint's `FOR KEY SHARE` that holds the row finishes before the first delete below, so the
        // unified `otps` row it wrote is swept with the server; a mint that comes after finds no row. A missing row (a concurrent
        // delete won) is not an error: the deletes below remove nothing
        servers::table
            .filter(servers::id.eq(server))
            .select(servers::id)
            .for_update()
            .load::<Uuid>(tx)
            .await?;
        diesel::delete(
            incident_events::table.filter(
                incident_events::incident_id.eq_any(
                    incidents::table
                        .filter(incidents::server_id.eq(Some(server)))
                        .select(incidents::id),
                ),
            ),
        )
        .execute(tx)
        .await?;
        diesel::delete(incidents::table.filter(incidents::server_id.eq(Some(server))))
            .execute(tx)
            .await?;
        diesel::delete(
            otps::table
                .filter(otps::otp_type.eq("server_reconnect"))
                .filter(otps::subject_id.eq(server)),
        )
        .execute(tx)
        .await?;
        diesel::delete(servers::table.filter(servers::id.eq(server)))
            .execute(tx)
            .await?;
        Ok(())
    })
    .await
}

#[async_trait]
impl ServerRegistry for PgServerRegistry {
    async fn list_by_cluster(&self, cluster: Uuid) -> Result<Vec<Server>, PortError> {
        let mut conn = checkout(&self.reads).await?;
        let result = list(&mut conn, cluster).await;
        finish(conn, result)
    }

    async fn get(&self, server: Uuid) -> Result<Option<Server>, PortError> {
        let mut conn = checkout(&self.reads).await?;
        let result = one(&mut conn, server).await;
        finish(conn, result)
    }

    async fn update(
        &self,
        server: Uuid,
        update: ServerUpdate,
    ) -> Result<Option<Server>, PortError> {
        let mut conn = checkout(&self.writes).await?;
        let result = change(&mut conn, server, update).await;
        finish(conn, result)
    }

    async fn set_platform_paused(
        &self,
        server: Uuid,
        paused: bool,
    ) -> Result<Option<Server>, PortError> {
        let mut conn = checkout(&self.writes).await?;
        let result = pause(&mut conn, server, paused).await;
        finish(conn, result)
    }

    async fn delete(&self, server: Uuid) -> Result<(), PortError> {
        let mut conn = checkout(&self.writes).await?;
        let result = remove(&mut conn, server).await;
        finish(conn, result)
    }
}
