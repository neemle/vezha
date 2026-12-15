//! The Postgres implementation of the agent runtime port (VEZHA-29 S-RAW-7): the 18 statements of the backend's agent side
//! (`grpc_modes/{agent_frames, agent_stream, policy, runtime_state}.rs`, `ip_stick.rs`, `client_cert_header.rs`, `ca.rs`), moved here with
//! the same semantics and written in the typed diesel DSL: no SQL string, no `sql_query`, no `diesel::dsl::sql`.
//!
//! | method | before | here |
//! |---|---|---|
//! | `policy_row` | `SELECT s.cluster_id, s.platform_paused, COALESCE(s.pinned_ip, '') AS pinned_ip, s.ip_stick_mode, s.ingest_mode, c.owner_id, c.enabled_collectors_json, <owner columns> FROM servers s JOIN clusters c ON c.id = s.cluster_id LEFT JOIN app_users u ON u.id = c.owner_id WHERE s.id = $1` (spliced the owner-standing column list) | the same join, `coalesce(pinned_ip, "")`, the owner's marks `.nullable()` and classified by the domain's `OwnerState::classify` |
//! | `licence_facts` | the statement of `load_licence_facts` | the access repository's typed statement (`access::licences_of_server`), the SAME function: one text for both pools |
//! | `geo_rules` | `SELECT level, code FROM geo_blocks WHERE customer_id = $1`, then `SELECT level, code FROM global_geo_blocks WHERE block_type IN ('Ingress', 'Total')` | the same two reads on one connection; a failure of either is an error |
//! | `PolicyRow::ip_mismatch_policy` | `SELECT ip_mismatch_policy FROM app_users WHERE id = $1` (S-RAW-7: a statement of its own) | the same column of the policy row's LEFT JOIN (S-RAW-7b, QF-5 of the S-RAW-7 QA: one statement and one checkout less on every hello and every 30 s refresh, the agent is told the policy in every Welcome); an account whose policy is NULL is an error, no account is `None` |
//! | `pin_address` | `UPDATE servers SET pinned_ip = $2::text WHERE id = $1 AND ((ip_stick_mode AND pinned_ip IS DISTINCT FROM $2::text) OR (NOT ip_stick_mode AND (pinned_ip IS NULL OR pinned_ip = ''))) RETURNING COALESCE(pinned_ip, ''), ip_stick_mode`, then, when no row came back, `SELECT COALESCE(pinned_ip, ''), ip_stick_mode FROM servers WHERE id = $1` | the same two statements on one connection |
//! | `record_hello` | `UPDATE servers SET agent_version = $1, arch = COALESCE($2, arch), last_ip = COALESCE($3, last_ip), has_gui = $4, last_seen_at = NOW() WHERE id = $5` | the same, `coalesce_nullable`, `now` |
//! | `touch_last_seen` | `UPDATE servers SET last_seen_at = NOW() WHERE id = $1` | the same (HOT: one keyed statement, the plan of the old text) |
//! | `issue_bootstrap_token` | `WITH cleanup AS (DELETE FROM bootstrap_tokens WHERE server_id = $2 AND expires_at <= now() RETURNING 1) INSERT INTO bootstrap_tokens (token_hash, server_id, expires_at) VALUES ($1, $2, now() + make_interval(mins => $3))` | ONE transaction: the cleanup, then the insert (`clock + PgInterval`) |
//! | `take_bootstrap_token` | `DELETE FROM bootstrap_tokens WHERE token_hash = $1 AND server_id = $2 AND expires_at > now() RETURNING server_id, expires_at` | the same ONE statement |
//! | `restore_bootstrap_token` | `INSERT INTO bootstrap_tokens (..) SELECT $1, $2, $3::timestamptz WHERE $3::timestamptz > now() ON CONFLICT (token_hash) DO NOTHING` | a read of `now() < $3` and `INSERT .. ON CONFLICT DO NOTHING` (no `INSERT .. SELECT` without a table in the DSL): a token that expires between the two statements is put back a moment late, and a taker still refuses an expired row |
//! | `load_ca`, `insert_ca` | `SELECT cert_pem, key_pem FROM ca_credentials WHERE id = 1`, `INSERT INTO ca_credentials (id, cert_pem, key_pem) VALUES (1, $1, $2) ON CONFLICT (id) DO NOTHING` | the same |
//! | `cert_revoked`, `revoke_cert` | `SELECT 1 FROM revoked_agent_certs WHERE serial_hex = $1`, `INSERT INTO revoked_agent_certs (serial_hex, server_id, reason) VALUES ($1, $2, $3) ON CONFLICT (serial_hex) DO NOTHING` | the same |
//!
//! **Fail closed.** No statement result is turned into a fact by `unwrap_or`: a failed statement is an `Err` (`finish`: the connection is
//! thrown away when the error says it is unusable). The callers read an error as "no answer": a hello is refused with the fixed database
//! failure, a forwarded certificate is refused in `enforce`, a stream keeps going until its next refresh.
//!
//! **The pool.** One small pool of the agent side's own (`PgAgentRepositories`): the hello, the policy refresh of every stream (every
//! 30 s) and the bounded `last_seen_at` refresh are the busiest reads and writes of the platform, and they must neither queue behind a
//! cluster route's access reads (the directory pool) nor hold the favourites pool that waits for locks. See
//! `rust-backend/TESTING.md` `## VEZHA-29 S-RAW-7` for the measurements the size rests on.

use async_trait::async_trait;
use diesel::dsl::not;
use diesel::pg::data_types::PgInterval;
use diesel::prelude::*;
use diesel::sql_types::{Nullable, Text, Timestamptz};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use time::OffsetDateTime;
use uuid::Uuid;
use vezha_application::RepoError as PortError;
use vezha_application::agent_runtime::{
    AgentRuntime, BootstrapGrant, CaRow, HelloRecord, PolicyRow,
};
use vezha_domain::access::{OwnerStanding, OwnerState};
use vezha_domain::datetime::{self, Timestamp};
use vezha_domain::ip_stick::PinState;
use vezha_domain::policy::{GeoRule, LicenceFacts};

use crate::access::licences_of_server;
use crate::call::{FirstRow, checkout, finish};
use crate::error::RepoError;
use crate::favorites::to_timestamp;
use crate::functions::{coalesce, coalesce_nullable};
use crate::pool::{Conn, PgPool};
use crate::schema::{
    app_users, bootstrap_tokens, ca_credentials, clusters, geo_blocks, global_geo_blocks,
    revoked_agent_certs, servers,
};
use crate::tx::{TxOptions, set_local_timeouts};

/// The database's clock as a `timestamptz` (see `mcp_store.rs`: diesel's own `now` is a `timestamp`).
macro_rules! clock {
    () => {
        diesel::dsl::now.into_sql::<Timestamptz>()
    };
}

/// The agent runtime on Postgres.
#[derive(Clone)]
pub struct PgAgentRuntime {
    pool: PgPool,
}

impl PgAgentRuntime {
    /// The runtime over `pool` (the agent pool: see [`crate::PgAgentRepositories`]; there is no constructor here that builds a pool).
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The pool this runtime rides on.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

/// What the policy join reads: the server's marks, the cluster's owner and collectors, and the owner's account (NULL when the join found none).
type PolicyReadRow = (
    bool,
    String,
    bool,
    String,
    Uuid,
    Option<String>,
    Option<Uuid>,
    Option<OffsetDateTime>,
    Option<OffsetDateTime>,
    Option<bool>,
    Option<bool>,
    Option<String>,
);

/// The statement of [`AgentRuntime::policy_row`] (a macro: the builder's type has no name; the text function below renders the SAME builder).
macro_rules! policy_query {
    ($server:expr) => {
        servers::table
            .inner_join(clusters::table.on(clusters::id.eq(servers::cluster_id)))
            .left_join(app_users::table.on(app_users::id.eq(clusters::owner_id)))
            .filter(servers::id.eq($server))
            .select((
                servers::platform_paused,
                coalesce(servers::pinned_ip, ""),
                servers::ip_stick_mode,
                servers::ingest_mode,
                clusters::owner_id,
                clusters::enabled_collectors_json,
                app_users::id.nullable(),
                app_users::blocked_at.nullable(),
                app_users::deleted_at.nullable(),
                app_users::platform_paused.nullable(),
                app_users::is_admin.nullable(),
                // (S-RAW-7b: the owner's mismatch policy rides on the row the standing is read from; a left join gives NULL for no account)
                app_users::ip_mismatch_policy.nullable(),
            ))
    };
}

/// The statement of [`AgentRuntime::touch_last_seen`] (HOT).
macro_rules! touch_query {
    ($server:expr) => {
        diesel::update(servers::table.find($server))
            .set(servers::last_seen_at.eq(clock!().nullable()))
    };
}

/// The statement of [`AgentRuntime::take_bootstrap_token`].
macro_rules! take_query {
    ($hash:expr, $server:expr) => {
        diesel::delete(
            bootstrap_tokens::table
                .filter(bootstrap_tokens::token_hash.eq($hash))
                .filter(bootstrap_tokens::server_id.eq($server))
                .filter(bootstrap_tokens::expires_at.gt(clock!())),
        )
        .returning((bootstrap_tokens::server_id, bootstrap_tokens::expires_at))
    };
}

/// The text of the statements the plans test compares with the old ones: as text with the bound values.
#[doc(hidden)]
pub fn policy_row_statement(server: Uuid) -> String {
    diesel::debug_query::<diesel::pg::Pg, _>(&policy_query!(server)).to_string()
}

/// See [`policy_row_statement`].
#[doc(hidden)]
pub fn touch_statement(server: Uuid) -> String {
    diesel::debug_query::<diesel::pg::Pg, _>(&touch_query!(server)).to_string()
}

/// See [`policy_row_statement`].
#[doc(hidden)]
pub fn take_statement(hash: &[u8], server: Uuid) -> String {
    diesel::debug_query::<diesel::pg::Pg, _>(&take_query!(hash, server)).to_string()
}

async fn policy_of(conn: &mut Conn, server: Uuid) -> Result<Option<PolicyRow>, RepoError> {
    let row: Option<PolicyReadRow> = policy_query!(server).first(conn).await.optional()?;
    let Some((
        platform_paused,
        pinned_ip,
        ip_stick_mode,
        ingest_mode,
        owner_id,
        enabled_collectors_json,
        account,
        blocked_at,
        deleted_at,
        owner_paused,
        is_admin,
        ip_mismatch_policy,
    )) = row
    else {
        return Ok(None);
    };
    // FAIL CLOSED (as the standalone read of S-RAW-7 was): an account row whose policy is NULL is a read that FAILED, not "no policy" (the
    // column is NOT NULL in the schema; a legacy database could differ), and a missing account row is the one that reads `None`
    if account.is_some() && ip_mismatch_policy.is_none() {
        return Err(RepoError::Internal(
            "the owner's ip_mismatch_policy is NULL".into(),
        ));
    }
    let blocked_at = blocked_at.map(to_timestamp).transpose()?;
    let deleted_at = deleted_at.map(to_timestamp).transpose()?;
    Ok(Some(PolicyRow {
        platform_paused,
        pinned_ip,
        ip_stick_mode,
        ingest_mode,
        owner_id,
        enabled_collectors_json,
        owner: OwnerStanding {
            state: OwnerState::classify(
                account.is_some(),
                deleted_at,
                blocked_at,
                owner_paused.unwrap_or(false),
            ),
            is_admin: is_admin.unwrap_or(false),
        },
        ip_mismatch_policy,
    }))
}

async fn geo_of(conn: &mut Conn, owner: Uuid) -> Result<Vec<GeoRule>, RepoError> {
    let owned: Vec<(String, String)> = geo_blocks::table
        .filter(geo_blocks::customer_id.eq(owner))
        .select((geo_blocks::level, geo_blocks::code))
        .load(conn)
        .await?;
    let global: Vec<(String, String)> = global_geo_blocks::table
        .filter(global_geo_blocks::block_type.eq_any(["Ingress", "Total"]))
        .select((global_geo_blocks::level, global_geo_blocks::code))
        .load(conn)
        .await?;
    Ok(owned
        .into_iter()
        .chain(global)
        .map(|(level, code)| GeoRule { level, code })
        .collect())
}

async fn pin(conn: &mut Conn, server: Uuid, address: &str) -> Result<Option<PinState>, RepoError> {
    let wrote: Option<(String, bool)> = diesel::update(
        servers::table.filter(servers::id.eq(server)).filter(
            servers::ip_stick_mode
                .and(servers::pinned_ip.is_distinct_from(address))
                .or(not(servers::ip_stick_mode)
                    .and(servers::pinned_ip.is_null().or(servers::pinned_ip.eq("")))),
        ),
    )
    .set(servers::pinned_ip.eq(address))
    .returning((coalesce(servers::pinned_ip, ""), servers::ip_stick_mode))
    // the WHOLE stream (S-RAW-7b, the S-RAW-12 QA): `get_result` takes the first row and drops the stream, so on an autocommit write it
    // answers Ok for a row the server rolled back at COMMIT (a deferred constraint trigger that raises)
    .get_results::<(String, bool)>(conn)
    .await?
    .into_iter()
    .next();
    // nothing written: another hello got there first or the mode changed since the policy was read; a statement of its own, so its
    // snapshot is taken after the winner's commit (the update that lost waited for it)
    let stands = match wrote {
        Some(row) => Some(row),
        None => servers::table
            .find(server)
            .select((coalesce(servers::pinned_ip, ""), servers::ip_stick_mode))
            .first::<(String, bool)>(conn)
            .await
            .optional()?,
    };
    Ok(stands.map(|(pinned_ip, ip_stick_mode)| PinState {
        pinned_ip,
        ip_stick_mode,
    }))
}

async fn hello(conn: &mut Conn, server: Uuid, record: HelloRecord) -> Result<(), RepoError> {
    diesel::update(servers::table.find(server))
        .set((
            servers::agent_version.eq(record.agent_version),
            servers::arch.eq(coalesce_nullable(
                record.arch.into_sql::<Nullable<Text>>(),
                servers::arch,
            )),
            servers::last_ip.eq(coalesce_nullable(
                record.last_ip.into_sql::<Nullable<Text>>(),
                servers::last_ip,
            )),
            servers::has_gui.eq(Some(record.has_gui)),
            servers::last_seen_at.eq(clock!().nullable()),
        ))
        .execute(conn)
        .await?;
    Ok(())
}

async fn touch(conn: &mut Conn, server: Uuid) -> Result<(), RepoError> {
    touch_query!(server).execute(conn).await?;
    Ok(())
}

/// `minutes` as an interval to the microsecond (a bound parameter instead of `make_interval(mins => ..)`).
fn minutes(minutes: i32) -> PgInterval {
    PgInterval::from_microseconds(i64::from(minutes).saturating_mul(60 * 1_000_000))
}

async fn issue(conn: &mut Conn, hash: Vec<u8>, server: Uuid, ttl: i32) -> Result<(), RepoError> {
    conn.transaction::<(), RepoError, _>(async |tx: &mut AsyncPgConnection| {
        set_local_timeouts(tx, TxOptions::default()).await?;
        // the cleanup and the insert are ONE unit (the old statement was one): a failing insert gives the cleanup back
        diesel::delete(
            bootstrap_tokens::table
                .filter(bootstrap_tokens::server_id.eq(server))
                .filter(bootstrap_tokens::expires_at.le(clock!())),
        )
        .execute(tx)
        .await?;
        diesel::insert_into(bootstrap_tokens::table)
            .values((
                bootstrap_tokens::token_hash.eq(hash),
                bootstrap_tokens::server_id.eq(server),
                bootstrap_tokens::expires_at.eq(clock!() + minutes(ttl)),
            ))
            .execute(tx)
            .await?;
        Ok(())
    })
    .await
}

async fn take(
    conn: &mut Conn,
    hash: Vec<u8>,
    server: Uuid,
) -> Result<Option<BootstrapGrant>, RepoError> {
    // the whole stream: a token the server rolled back at COMMIT is NOT taken (see `pin`)
    let taken: Option<(Uuid, OffsetDateTime)> = take_query!(hash, server)
        .get_results::<(Uuid, OffsetDateTime)>(conn)
        .await?
        .into_iter()
        .next();
    taken
        .map(|(server_id, expires_at)| {
            Ok(BootstrapGrant {
                server_id,
                expires_at: to_timestamp(expires_at)?,
            })
        })
        .transpose()
}

fn instant(at: Timestamp) -> Result<OffsetDateTime, RepoError> {
    OffsetDateTime::from_unix_timestamp(datetime::unix_secs(at))
        .ok()
        .and_then(|t| t.replace_nanosecond(datetime::subsec_nanos(at)).ok())
        .ok_or_else(|| RepoError::Internal("a timestamp outside the supported range".into()))
}

async fn restore(
    conn: &mut Conn,
    hash: Vec<u8>,
    server: Uuid,
    expires_at: Timestamp,
) -> Result<bool, RepoError> {
    let at = instant(expires_at)?;
    let still_good: bool = diesel::select(clock!().lt(at)).first_row(conn).await?;
    if !still_good {
        return Ok(false);
    }
    let written = diesel::insert_into(bootstrap_tokens::table)
        .values((
            bootstrap_tokens::token_hash.eq(hash),
            bootstrap_tokens::server_id.eq(server),
            bootstrap_tokens::expires_at.eq(at),
        ))
        .on_conflict(bootstrap_tokens::token_hash)
        .do_nothing()
        .execute(conn)
        .await?;
    Ok(written == 1)
}

#[async_trait]
impl AgentRuntime for PgAgentRuntime {
    async fn policy_row(&self, server: Uuid) -> Result<Option<PolicyRow>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = policy_of(&mut conn, server).await;
        finish(conn, result)
    }

    async fn licence_facts(&self, server: Uuid) -> Result<Option<LicenceFacts>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = licences_of_server(&mut conn, server).await;
        finish(conn, result)
    }

    async fn geo_rules(&self, owner: Uuid) -> Result<Vec<GeoRule>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = geo_of(&mut conn, owner).await;
        finish(conn, result)
    }

    async fn pin_address(
        &self,
        server: Uuid,
        address: &str,
    ) -> Result<Option<PinState>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = pin(&mut conn, server, address).await;
        finish(conn, result)
    }

    async fn record_hello(&self, server: Uuid, record: HelloRecord) -> Result<(), PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = hello(&mut conn, server, record).await;
        finish(conn, result)
    }

    async fn touch_last_seen(&self, server: Uuid) -> Result<(), PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = touch(&mut conn, server).await;
        finish(conn, result)
    }

    fn backing_off(&self) -> bool {
        self.pool.cooling_down()
    }

    async fn issue_bootstrap_token(
        &self,
        hash: Vec<u8>,
        server: Uuid,
        ttl_minutes: i32,
    ) -> Result<(), PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = issue(&mut conn, hash, server, ttl_minutes).await;
        finish(conn, result)
    }

    async fn take_bootstrap_token(
        &self,
        hash: Vec<u8>,
        server: Uuid,
    ) -> Result<Option<BootstrapGrant>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = take(&mut conn, hash, server).await;
        finish(conn, result)
    }

    async fn restore_bootstrap_token(
        &self,
        hash: Vec<u8>,
        server: Uuid,
        expires_at: Timestamp,
    ) -> Result<bool, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = restore(&mut conn, hash, server, expires_at).await;
        finish(conn, result)
    }

    async fn load_ca(&self) -> Result<Option<CaRow>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = async {
            Ok(ca_credentials::table
                .find(1)
                .select((ca_credentials::cert_pem, ca_credentials::key_pem))
                .first::<(String, String)>(&mut conn)
                .await
                .optional()?
                .map(|(cert_pem, key_pem)| CaRow { cert_pem, key_pem }))
        }
        .await;
        finish(conn, result)
    }

    async fn insert_ca(&self, cert_pem: &str, key_pem: &str) -> Result<bool, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = async {
            let written = diesel::insert_into(ca_credentials::table)
                .values((
                    ca_credentials::id.eq(1),
                    ca_credentials::cert_pem.eq(cert_pem),
                    ca_credentials::key_pem.eq(key_pem),
                ))
                .on_conflict(ca_credentials::id)
                .do_nothing()
                .execute(&mut conn)
                .await?;
            Ok::<bool, RepoError>(written == 1)
        }
        .await;
        finish(conn, result)
    }

    async fn cert_revoked(&self, serial_hex: &str) -> Result<bool, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = async {
            Ok::<bool, RepoError>(
                revoked_agent_certs::table
                    .find(serial_hex)
                    .select(revoked_agent_certs::serial_hex)
                    .first::<String>(&mut conn)
                    .await
                    .optional()?
                    .is_some(),
            )
        }
        .await;
        finish(conn, result)
    }

    async fn revoke_cert(
        &self,
        serial_hex: &str,
        server: Option<Uuid>,
        reason: &str,
    ) -> Result<bool, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = async {
            let written = diesel::insert_into(revoked_agent_certs::table)
                .values((
                    revoked_agent_certs::serial_hex.eq(serial_hex),
                    revoked_agent_certs::server_id.eq(server),
                    revoked_agent_certs::reason.eq(reason),
                ))
                .on_conflict(revoked_agent_certs::serial_hex)
                .do_nothing()
                .execute(&mut conn)
                .await?;
            Ok::<bool, RepoError>(written == 1)
        }
        .await;
        finish(conn, result)
    }
}
