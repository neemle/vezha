//! The Postgres implementation of the MCP store port (VEZHA-29 S-RAW-3, the pilot of the repository-port pattern of the raw-SQL removal):
//! the 26 statements of the backend's `mcp/repo.rs` (tokens, grants, settings, the audit rows of the calls and of the administration),
//! moved here with the same semantics and written in the typed diesel DSL: no SQL string, no `sql_query`, no `diesel::dsl::sql`.
//!
//! | method | before (`mcp/repo.rs`, one literal each unless noted) | here |
//! |---|---|---|
//! | `find_token_by_hash` | `SELECT id, cluster_id, created_by, name, expires_at <= now() AS expired, revoked_at IS NOT NULL AS revoked FROM mcp_tokens WHERE token_hash = $1` | the same, `expires_at.le(clock!())` |
//! | `load_call_facts` | one `SELECT` of 17 columns over `mcp_tokens JOIN clusters LEFT JOIN app_users, cluster_members, servers, mcp_token_grants, server_mcp_settings`, with a `CASE` for the role, `NOT <visible-to-members macro>` for `cluster_hidden`, `COALESCE(length(identity_secret) > 0, FALSE)`, `ms.roots::TEXT` (the one literal that spliced the owner-standing macro) | the SAME join in the DSL, ONE statement: the `CASE` is two columns read and compared in Rust, the hidden mark is `EXISTS` of the deleted owner row, `length(x) > 0` is `x <> ''::bytea` (the secret's bytes are never read), `roots::TEXT` is `.cast::<Text>()` |
//! | `touch_token` | `UPDATE mcp_tokens SET last_used_at = now(), last_used_ip = $2 WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < now() - interval '60 seconds' OR last_used_ip IS DISTINCT FROM $2)` | the same, the interval a bound `PgInterval`, `is_distinct_from` |
//! | `list_grant_rows` | `SELECT .. FROM mcp_token_grants g JOIN mcp_tokens t JOIN servers s ON s.id = g.server_id AND s.cluster_id = t.cluster_id LEFT JOIN server_mcp_settings ms WHERE g.token_id = $1 ORDER BY s.name, s.id LIMIT $2` | the same joins |
//! | `is_explicit_owner` | `SELECT 1 FROM clusters c WHERE c.id = $1 AND <visible macro> AND EXISTS (app_users u ..) AND (c.owner_id = $2 OR EXISTS (cluster_members m .. role = 'Owner'))` (spliced the macro) | the same, three `EXISTS` subselects |
//! | `explicit_role` | `SELECT CASE WHEN c.owner_id = $2 THEN 'Owner' ELSE m.role END FROM clusters c LEFT JOIN cluster_members m .. WHERE c.id = $1 AND <visible macro>` (spliced the macro) | the owner and the role read, the `CASE` in Rust |
//! | `set_agent_capabilities` | `UPDATE servers SET agent_capabilities = $2 WHERE id = $1 AND agent_capabilities IS DISTINCT FROM $2` | the same |
//! | `insert_audit_row` | `INSERT INTO audit_log (id, cluster_id, actor_type, .., metadata, ip) VALUES (gen_random_uuid(), .., 'McpToken', .., $6::TEXT::JSONB, ..) RETURNING id` | the same; the id is the column's default, the metadata is parsed in Rust and bound as `jsonb` |
//! | `finish_audit_row` | `UPDATE audit_log SET metadata = metadata \|\| $2::TEXT::JSONB WHERE id = $1 AND actor_type = 'McpToken' AND action = 'McpCall' AND metadata->>'status' = 'started'` | `concat` and `retrieve_as_text`, the patch bound as `jsonb` |
//! | `count_unfinished_calls_within` | a transaction of its own: `SELECT set_config('statement_timeout', $1::TEXT, true)`, then `SELECT count(*)::BIGINT FROM audit_log WHERE created_at >= NOW() - make_interval(secs => $2) AND created_at < NOW() - make_interval(secs => $1) AND action = 'McpCall' AND actor_type = 'McpToken' AND metadata->>'status' = 'started'` | the same two statements, `set_config` declared, the intervals bound |
//! | `list_tokens`, `list_grants`, `server_mcp` | three `SELECT`s (`server_mcp` with `agent_capabilities @> ARRAY[$3]`, `COALESCE(ms.roots, '[]')::TEXT`, `COALESCE(ms.mode, 'off')`) | the same; `server_mcp`'s defaults in Rust |
//! | `mint_token` | `pg_advisory_xact_lock(hashtextextended('mcp_tokens:' \|\| $1::UUID::TEXT, 0))`, `SELECT count(*) .. active`, `SELECT count(*) .. servers WHERE cluster_id = $1 AND id = ANY($2)`, the audit `INSERT`, `INSERT INTO mcp_tokens .. now() + make_interval(secs => $7) RETURNING expires_at`, one `INSERT INTO mcp_token_grants .. SELECT t.id, s.id, .. FROM mcp_tokens t JOIN servers s ON s.cluster_id = t.cluster_id WHERE t.id = $1 AND s.id = $2 ON CONFLICT (token_id, server_id) DO UPDATE` per server, in the handler's transaction | ONE transaction of this method, the same statements in the same order (the lock key is the same text, so a replica still on the old code and one on this one exclude each other) |
//! | `revoke_token`, `revoke_all_tokens` | the lock, `SELECT name, revoked_at IS NOT NULL FROM mcp_tokens WHERE id = $1 AND cluster_id = $2` / `SELECT id .. revoked_at IS NULL ORDER BY created_at, id`, the audit `INSERT`, `UPDATE mcp_tokens SET revoked_at = now(), revoked_by, revoked_reason WHERE ..` | ONE transaction each |
//! | `change_server_settings` | the lock of `mcp_server:<id>`, `server_mcp` again, the audit rows, `INSERT INTO server_mcp_settings .. CASE WHEN $3 IS NULL THEN NULL ELSE now() + make_interval(secs => $3) END, COALESCE($4::TEXT::JSONB, '[]') .. ON CONFLICT (server_id) DO UPDATE SET .. roots = CASE WHEN $4::TEXT IS NULL THEN server_mcp_settings.roots ELSE EXCLUDED.roots END`, `server_mcp` read back | ONE transaction; the two `CASE`s are `case_when` with the same branches |
//!
//! **The three spliced column lists** were the `cluster_visible_to_members_sql!("FALSE")` macro of `owner_standing` in `load_call_facts`,
//! `is_explicit_owner` and `explicit_role`: with the exemption parameter fixed to `FALSE` it is `NOT EXISTS (SELECT 1 FROM app_users od
//! WHERE od.id = c.owner_id AND od.deleted_at IS NOT NULL)`. The macro itself stays in the backend (other modules splice it elsewhere); here
//! the rule is written once as a typed filter (`owner_is_deleted`), so the typed form cannot drift from the old text without a test going red.
//!
//! The transactions are the adapter's: every unit starts with [`set_local_timeouts`] (5 s / 15 s / 30 s, the in-tree rule) and a unit
//! that is refused rolls back and answers the refusal as a value, not as an error. A failed statement is a [`StepError`] naming the step, so
//! the handler keeps the text it always had for that step. One connection per call, taken from the pool this repository is built on.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use diesel::dsl::{exists, not};
use diesel::pg::data_types::PgInterval;
use diesel::prelude::*;
use diesel::result::Error as DieselError;
use diesel::sql_types::{Bool, Nullable, Text, Timestamptz};
use diesel::upsert::excluded;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use time::OffsetDateTime;
use uuid::Uuid;
use vezha_application::RepoError as PortError;
use vezha_application::mcp_store::{
    AdminAuditRow, AuditRow, CallFacts, Grant, GrantRow, McpStore, MintOutcome, MintToken,
    NewToken, RevokeAllAudit, RevokeAudit, RevokeOutcome, ServerMcp, SettingsDecide,
    SettingsOutcome, SettingsVerdict, Step, StepError, TokenBrief, TokenListItem, TokenRow,
};

use crate::call::{FirstRow, checkout, finish};
use crate::error::RepoError;
use crate::favorites::to_timestamp;
use crate::functions::{hashtextextended, pg_advisory_xact_lock};
use crate::pool::{Conn, PgPool, PooledConn};
use crate::schema::{
    app_users, audit_log, cluster_members, clusters, mcp_token_grants, mcp_tokens,
    server_mcp_settings, servers,
};
use crate::tx::{TxOptions, set_config, set_local_timeouts};

/// The database's clock as a `timestamptz` (`now()`: diesel's own `now` is a `timestamp`, which has no interval arithmetic against a
/// `timestamptz` column; `into_sql::<Timestamptz>()` is the typed coercion diesel offers for exactly this pair of types).
macro_rules! clock {
    () => {
        diesel::dsl::now.into_sql::<Timestamptz>()
    };
}

/// A token that was last used longer ago than this is written again by [`McpStore::touch_token`].
const TOUCH_EVERY: PgInterval = PgInterval::from_microseconds(60 * 1_000_000);

/// `secs` seconds as an interval, to the microsecond (a bound parameter instead of `make_interval(secs => ..)`).
fn seconds(secs: i64) -> PgInterval {
    PgInterval::from_microseconds(secs.saturating_mul(1_000_000))
}

/// The MCP store on Postgres.
#[derive(Clone)]
pub struct PgMcpStore {
    pool: PgPool,
}

impl PgMcpStore {
    /// The repository over `pool` (shared with whatever else uses it: a process builds its pools once, see [`crate::PgRepositories`]; there
    /// is no constructor here that builds a pool of its own).
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// what a statement reads
// ---------------------------------------------------------------------------------------------------------------------

/// The rule of VEZHA-81 in the typed DSL: the owner of the cluster `clusters` is a DELETED account (a missing owner row is not "deleted").
/// The text it replaces is `NOT <cluster_visible_to_members_sql!("FALSE")>`.
macro_rules! owner_is_deleted {
    () => {
        exists(
            owner_account
                .filter(owner_account.field(app_users::id).eq(clusters::owner_id))
                .filter(owner_account.field(app_users::deleted_at).is_not_null()),
        )
    };
}

// the owner's account is read in a subselect of a statement that may read the minting user's account too (`load_call_facts` joins
// `app_users` as the minting user): the subselect names it by an alias, as `deliveries.rs` does for its inner read
diesel::alias!(app_users as owner_account: OwnerAccount);

#[derive(Queryable)]
struct FactsRow {
    token_expired: bool,
    token_revoked: bool,
    user_present: bool,
    user_deleted: bool,
    user_blocked: bool,
    user_paused: Option<bool>,
    owner_id: Uuid,
    created_by: Uuid,
    member_role: Option<String>,
    cluster_hidden: bool,
    server_cluster: Option<Uuid>,
    server_paused: Option<bool>,
    server_has_identity: Option<bool>,
    server_capabilities: Option<Vec<String>>,
    grant_level: Option<String>,
    grant_requires_approval: Option<bool>,
    mode: Option<String>,
    full_active: Option<bool>,
    roots_json: Option<String>,
}

impl FactsRow {
    fn into_port(self) -> CallFacts {
        CallFacts {
            token_expired: self.token_expired,
            token_revoked: self.token_revoked,
            user_present: self.user_present,
            user_deleted: self.user_deleted,
            user_blocked: self.user_blocked,
            user_paused: self.user_paused.unwrap_or(false),
            // `CASE WHEN c.owner_id = t.created_by THEN 'Owner' ELSE m.role END`
            explicit_role: if self.owner_id == self.created_by {
                Some("Owner".to_string())
            } else {
                self.member_role
            },
            cluster_hidden: self.cluster_hidden,
            server_cluster: self.server_cluster,
            server_paused: self.server_paused.unwrap_or(false),
            server_has_identity: self.server_has_identity.unwrap_or(false),
            server_capabilities: self.server_capabilities.unwrap_or_default(),
            grant_level: self.grant_level,
            grant_requires_approval: self.grant_requires_approval.unwrap_or(false),
            mode: self.mode,
            full_active: self.full_active.unwrap_or(false),
            roots_json: self.roots_json,
        }
    }
}

/// The statement of [`token_by_hash`] (a macro, for the plan tests: see [`facts_query`]).
macro_rules! by_hash_query {
    ($hash:expr) => {{
        let hash: &[u8] = $hash;
        mcp_tokens::table
            .filter(mcp_tokens::token_hash.eq(hash))
            .select((
                mcp_tokens::id,
                mcp_tokens::cluster_id,
                mcp_tokens::created_by,
                mcp_tokens::name,
                mcp_tokens::expires_at.le(clock!()),
                mcp_tokens::revoked_at.is_not_null(),
            ))
    }};
}

/// The statement of [`McpStore::find_token_by_hash`] as text with its bound values.
#[doc(hidden)]
pub fn token_by_hash_statement(hash: &[u8]) -> String {
    diesel::debug_query::<diesel::pg::Pg, _>(&by_hash_query!(hash)).to_string()
}

async fn token_by_hash(conn: &mut Conn, hash: &[u8]) -> Result<Option<TokenRow>, RepoError> {
    let row = by_hash_query!(hash)
        .first::<(Uuid, Uuid, Uuid, String, bool, bool)>(conn)
        .await
        .optional()?;
    Ok(row.map(
        |(id, cluster_id, created_by, name, expired, revoked)| TokenRow {
            id,
            cluster_id,
            created_by,
            name,
            expired,
            revoked,
        },
    ))
}

/// The statement of [`call_facts`] (a macro: its type, with the joins and the subselect, cannot be named, and the statement text for the plan
/// tests must come from the very same builder as the repository's call).
macro_rules! facts_query {
    ($token:expr, $server:expr) => {{
        let (token, server): (Uuid, Uuid) = ($token, $server);
        mcp_tokens::table
            .inner_join(clusters::table.on(clusters::id.eq(mcp_tokens::cluster_id)))
            .left_join(app_users::table.on(app_users::id.eq(mcp_tokens::created_by)))
            .left_join(
                cluster_members::table.on(cluster_members::cluster_id
                    .eq(mcp_tokens::cluster_id)
                    .and(cluster_members::user_id.eq(mcp_tokens::created_by))),
            )
            .left_join(servers::table.on(servers::id.eq(server)))
            .left_join(
                mcp_token_grants::table.on(mcp_token_grants::token_id
                    .eq(mcp_tokens::id)
                    .and(mcp_token_grants::server_id.eq(servers::id))),
            )
            .left_join(
                server_mcp_settings::table.on(server_mcp_settings::server_id.eq(servers::id)),
            )
            .filter(mcp_tokens::id.eq(token))
            .select((
                mcp_tokens::expires_at.le(clock!()),
                mcp_tokens::revoked_at.is_not_null(),
                app_users::id.nullable().is_not_null(),
                app_users::deleted_at.nullable().is_not_null(),
                app_users::blocked_at.nullable().is_not_null(),
                app_users::platform_paused.nullable(),
                clusters::owner_id,
                mcp_tokens::created_by,
                cluster_members::role.nullable(),
                owner_is_deleted!(),
                servers::cluster_id.nullable(),
                servers::platform_paused.nullable(),
                // `COALESCE(length(s.identity_secret) > 0, FALSE)`: a secret of zero bytes is no secret; the bytes are never read
                servers::identity_secret
                    .nullable()
                    .ne(Vec::<u8>::new())
                    .nullable(),
                servers::agent_capabilities.nullable(),
                mcp_token_grants::level.nullable(),
                mcp_token_grants::requires_approval.nullable(),
                server_mcp_settings::mode.nullable(),
                server_mcp_settings::full_until
                    .nullable()
                    .gt(clock!().nullable()),
                server_mcp_settings::roots.nullable().cast::<Nullable<Text>>(),
            ))
    }};
}

/// The statement of [`McpStore::load_call_facts`] as text with its bound values (the plan tests run `EXPLAIN` on exactly this).
#[doc(hidden)]
pub fn call_facts_statement(token: Uuid, server: Uuid) -> String {
    diesel::debug_query::<diesel::pg::Pg, _>(&facts_query!(token, server)).to_string()
}

async fn call_facts(
    conn: &mut Conn,
    token: Uuid,
    server: Uuid,
) -> Result<Option<CallFacts>, RepoError> {
    let row = facts_query!(token, server)
        .first::<FactsRow>(conn)
        .await
        .optional()?;
    Ok(row.map(FactsRow::into_port))
}

async fn touch(conn: &mut Conn, token: Uuid, ip: Option<&str>) -> Result<u64, RepoError> {
    let rows = diesel::update(
        mcp_tokens::table.filter(mcp_tokens::id.eq(token)).filter(
            mcp_tokens::last_used_at
                .is_null()
                .or(mcp_tokens::last_used_at.lt((clock!() - TOUCH_EVERY).nullable()))
                .or(mcp_tokens::last_used_ip.is_distinct_from(ip)),
        ),
    )
    .set((
        mcp_tokens::last_used_at.eq(clock!().nullable()),
        mcp_tokens::last_used_ip.eq(ip),
    ))
    .execute(conn)
    .await?;
    Ok(rows as u64)
}

async fn grant_rows(conn: &mut Conn, token: Uuid, limit: i64) -> Result<Vec<GrantRow>, RepoError> {
    let rows = mcp_token_grants::table
        .inner_join(mcp_tokens::table.on(mcp_tokens::id.eq(mcp_token_grants::token_id)))
        .inner_join(
            servers::table.on(servers::id
                .eq(mcp_token_grants::server_id)
                .and(servers::cluster_id.eq(mcp_tokens::cluster_id))),
        )
        .left_join(server_mcp_settings::table.on(server_mcp_settings::server_id.eq(servers::id)))
        .filter(mcp_token_grants::token_id.eq(token))
        .order((servers::name.asc(), servers::id.asc()))
        .limit(limit)
        .select((
            servers::id,
            servers::name,
            servers::hostname,
            servers::os,
            mcp_token_grants::level,
            mcp_token_grants::requires_approval,
            server_mcp_settings::mode.nullable(),
            server_mcp_settings::full_until
                .nullable()
                .gt(clock!().nullable()),
        ))
        .load::<(
            Uuid,
            String,
            Option<String>,
            Option<String>,
            String,
            bool,
            Option<String>,
            Option<bool>,
        )>(conn)
        .await?;
    Ok(rows
        .into_iter()
        .map(
            |(server_id, name, hostname, os, grant_level, requires_approval, mode, active)| {
                GrantRow {
                    server_id,
                    name,
                    hostname,
                    os,
                    grant_level,
                    requires_approval,
                    mode,
                    full_active: active.unwrap_or(false),
                }
            },
        )
        .collect())
}

async fn explicit_owner(conn: &mut Conn, cluster: Uuid, user: Uuid) -> Result<bool, RepoError> {
    let found = clusters::table
        .filter(clusters::id.eq(cluster))
        .filter(not(owner_is_deleted!()))
        .filter(exists(
            app_users::table
                .filter(app_users::id.eq(user))
                .filter(app_users::deleted_at.is_null())
                .filter(app_users::blocked_at.is_null())
                .filter(not(app_users::platform_paused)),
        ))
        .filter(
            clusters::owner_id.eq(user).or(exists(
                cluster_members::table
                    .filter(cluster_members::cluster_id.eq(clusters::id))
                    .filter(cluster_members::user_id.eq(user))
                    .filter(cluster_members::role.eq("Owner")),
            )),
        )
        .select(clusters::id)
        .first::<Uuid>(conn)
        .await
        .optional()?;
    Ok(found.is_some())
}

async fn role_of(conn: &mut Conn, cluster: Uuid, user: Uuid) -> Result<Option<String>, RepoError> {
    let row = clusters::table
        .left_join(
            cluster_members::table.on(cluster_members::cluster_id
                .eq(clusters::id)
                .and(cluster_members::user_id.eq(user))),
        )
        .filter(clusters::id.eq(cluster))
        .filter(not(owner_is_deleted!()))
        .select((clusters::owner_id, cluster_members::role.nullable()))
        .first::<(Uuid, Option<String>)>(conn)
        .await
        .optional()?;
    Ok(row.and_then(|(owner, role)| {
        // `CASE WHEN c.owner_id = $2 THEN 'Owner' ELSE m.role END`
        if owner == user {
            Some("Owner".to_string())
        } else {
            role
        }
    }))
}

async fn store_capabilities(
    conn: &mut Conn,
    server: Uuid,
    capabilities: &[String],
) -> Result<u64, RepoError> {
    let rows = diesel::update(
        servers::table
            .filter(servers::id.eq(server))
            .filter(servers::agent_capabilities.is_distinct_from(capabilities)),
    )
    .set(servers::agent_capabilities.eq(capabilities))
    .execute(conn)
    .await?;
    Ok(rows as u64)
}

/// An audit row: the actor type is the column's default (`User`) unless the row is a call's.
#[derive(Insertable)]
#[diesel(table_name = audit_log)]
struct NewAudit<'a> {
    cluster_id: Uuid,
    actor_type: Option<&'a str>,
    actor_id: Uuid,
    action: &'a str,
    resource_type: &'a str,
    resource_id: Option<Uuid>,
    metadata: Option<serde_json::Value>,
    ip: Option<&'a str>,
}

/// The metadata as the `jsonb` it is stored as. A text that is not JSON never reaches the table (the statement it used to ride on,
/// `$6::TEXT::JSONB`, failed in the server for it).
fn metadata_value(text: &str) -> Result<serde_json::Value, RepoError> {
    serde_json::from_str(text)
        .map_err(|_| RepoError::Internal("the audit metadata is not a JSON text".into()))
}

/// The write-ahead row of a call, on an AUTOCOMMIT connection. Read with `get_results` (the WHOLE answer), never `get_result`: `get_result`
/// takes the first row and drops the stream, so a COMMIT the server refuses AFTER that row (a deferred constraint trigger that raises) was
/// answered `Ok(id)` for a row that was never stored, and the call ran with no audit row (S-RAW-12 QA, F-1; fixed in S-RAW-12b, pinned by
/// `mcp_store_contract` and by the source scan `tests/get_result_on_writes.rs`).
async fn insert_call_row(conn: &mut Conn, row: &AuditRow<'_>) -> Result<Uuid, RepoError> {
    let metadata = metadata_value(row.metadata_json)?;
    let ids = diesel::insert_into(audit_log::table)
        .values(&NewAudit {
            cluster_id: row.cluster_id,
            actor_type: Some("McpToken"),
            actor_id: row.actor_id,
            action: row.action,
            resource_type: row.resource_type,
            resource_id: row.resource_id,
            metadata: Some(metadata),
            ip: row.ip,
        })
        .returning(audit_log::id)
        .get_results::<Uuid>(conn)
        .await?;
    ids.into_iter().next().ok_or_else(|| {
        RepoError::Internal("the audit row of a call was inserted and no id came back".into())
    })
}

async fn finish_call_row(conn: &mut Conn, id: Uuid, patch_json: &str) -> Result<u64, RepoError> {
    let patch = metadata_value(patch_json)?;
    let rows = diesel::update(
        audit_log::table
            .filter(audit_log::id.eq(id))
            .filter(audit_log::actor_type.eq("McpToken"))
            .filter(audit_log::action.eq("McpCall"))
            .filter(audit_log::metadata.retrieve_as_text("status").eq("started")),
    )
    .set(audit_log::metadata.eq(audit_log::metadata.concat(patch)))
    .execute(conn)
    .await?;
    Ok(rows as u64)
}

/// The statement of the gauge (a macro, for the plan tests: see [`facts_query`]).
macro_rules! unfinished_query {
    ($older:expr, $window:expr) => {{
        let (older_than_secs, window_secs): (i64, i64) = ($older, $window);
        audit_log::table
            .filter(audit_log::created_at.ge(clock!() - seconds(window_secs)))
            .filter(audit_log::created_at.lt(clock!() - seconds(older_than_secs)))
            .filter(audit_log::action.eq("McpCall"))
            .filter(audit_log::actor_type.eq("McpToken"))
            .filter(audit_log::metadata.retrieve_as_text("status").eq("started"))
            .count()
    }};
}

/// The statement of [`McpStore::count_unfinished_calls_within`] as text with its bound values.
#[doc(hidden)]
pub fn unfinished_statement(older_than_secs: i64, window_secs: i64) -> String {
    diesel::debug_query::<diesel::pg::Pg, _>(&unfinished_query!(older_than_secs, window_secs))
        .to_string()
}

/// The unfinished calls, under a `statement_timeout` of this transaction only (`set_config(.., true)` ends with it).
async fn unfinished_within(
    conn: &mut Conn,
    older_than_secs: i64,
    window_secs: i64,
    limit: Duration,
) -> Result<i64, RepoError> {
    conn.transaction::<i64, RepoError, _>(async |tx: &mut AsyncPgConnection| {
        diesel::select(set_config(
            "statement_timeout",
            limit.as_millis().max(1).to_string(),
            true,
        ))
        .execute(tx)
        .await?;
        Ok(unfinished_query!(older_than_secs, window_secs)
            .first_row::<i64>(tx)
            .await?)
    })
    .await
}

async fn tokens_of(conn: &mut Conn, cluster: Uuid) -> Result<Vec<TokenListItem>, RepoError> {
    let rows = mcp_tokens::table
        .filter(mcp_tokens::cluster_id.eq(cluster))
        .order((mcp_tokens::created_at.desc(), mcp_tokens::id.asc()))
        .select((
            mcp_tokens::id,
            mcp_tokens::name,
            mcp_tokens::token_prefix,
            mcp_tokens::created_by,
            mcp_tokens::created_at,
            mcp_tokens::expires_at,
            mcp_tokens::revoked_at,
            mcp_tokens::last_used_at,
            mcp_tokens::last_used_ip,
        ))
        .load::<(
            Uuid,
            String,
            String,
            Uuid,
            OffsetDateTime,
            OffsetDateTime,
            Option<OffsetDateTime>,
            Option<OffsetDateTime>,
            Option<String>,
        )>(conn)
        .await?;
    rows.into_iter()
        .map(
            |(
                id,
                name,
                prefix,
                created_by,
                created_at,
                expires_at,
                revoked_at,
                used_at,
                used_ip,
            )| {
                Ok(TokenListItem {
                    id,
                    name,
                    prefix,
                    created_by,
                    created_at: to_timestamp(created_at)?,
                    expires_at: to_timestamp(expires_at)?,
                    revoked_at: revoked_at.map(to_timestamp).transpose()?,
                    last_used_at: used_at.map(to_timestamp).transpose()?,
                    last_used_ip: used_ip,
                })
            },
        )
        .collect()
}

async fn grants_of(conn: &mut Conn, cluster: Uuid) -> Result<Vec<Grant>, RepoError> {
    let rows = mcp_token_grants::table
        .inner_join(mcp_tokens::table.on(mcp_tokens::id.eq(mcp_token_grants::token_id)))
        .filter(mcp_tokens::cluster_id.eq(cluster))
        .order((
            mcp_token_grants::token_id.asc(),
            mcp_token_grants::server_id.asc(),
        ))
        .select((
            mcp_token_grants::token_id,
            mcp_token_grants::server_id,
            mcp_token_grants::level,
        ))
        .load::<(Uuid, Uuid, String)>(conn)
        .await?;
    Ok(rows
        .into_iter()
        .map(|(token_id, server_id, level)| Grant {
            token_id,
            server_id,
            level,
        })
        .collect())
}

type ServerMcpRow = (
    Uuid,
    String,
    bool,
    bool,
    bool,
    Option<String>,
    Option<OffsetDateTime>,
    Option<bool>,
    Option<String>,
    Option<OffsetDateTime>,
    Option<Uuid>,
);

async fn server_settings(
    conn: &mut Conn,
    cluster: Uuid,
    server: Uuid,
    capability: &str,
) -> Result<Option<ServerMcp>, RepoError> {
    let row = servers::table
        .left_join(server_mcp_settings::table.on(server_mcp_settings::server_id.eq(servers::id)))
        .filter(servers::id.eq(server))
        .filter(servers::cluster_id.eq(cluster))
        .select((
            servers::id,
            servers::name,
            // `COALESCE(s.agent_capabilities, '{}') @> ARRAY[$3]` (the column is NOT NULL)
            servers::agent_capabilities.contains(vec![capability.to_string()]),
            servers::identity_secret.is_not_null(),
            servers::platform_paused,
            server_mcp_settings::mode.nullable(),
            server_mcp_settings::full_until.nullable(),
            server_mcp_settings::full_until
                .nullable()
                .gt(clock!().nullable()),
            server_mcp_settings::roots
                .nullable()
                .cast::<Nullable<Text>>(),
            server_mcp_settings::updated_at.nullable(),
            server_mcp_settings::updated_by.nullable(),
        ))
        .first::<ServerMcpRow>(conn)
        .await
        .optional()?;
    row.map(
        |(
            server_id,
            name,
            agent_capable,
            has_identity,
            platform_paused,
            mode,
            full_until,
            active,
            roots,
            updated_at,
            updated_by,
        )| {
            Ok(ServerMcp {
                server_id,
                name,
                agent_capable,
                has_identity,
                platform_paused,
                // `COALESCE(ms.mode, 'off')`, `COALESCE(ms.full_until > now(), FALSE)`, `COALESCE(ms.roots, '[]'::JSONB)::TEXT`
                mode: mode.unwrap_or_else(|| "off".to_string()),
                full_until: full_until.map(to_timestamp).transpose()?,
                full_active: active.unwrap_or(false),
                roots_json: roots.unwrap_or_else(|| "[]".to_string()),
                updated_at: updated_at.map(to_timestamp).transpose()?,
                updated_by,
            })
        },
    )
    .transpose()
}

// ---------------------------------------------------------------------------------------------------------------------
// the units of work
// ---------------------------------------------------------------------------------------------------------------------

/// A step of a unit that failed.
struct Failure {
    step: Step,
    error: RepoError,
}

/// Why a transaction closure ended without a value.
enum Abort<R> {
    /// A statement failed at a step.
    Failed(Failure),
    /// The unit was refused: roll back and answer the refusal.
    Refused(R),
    /// The transaction manager failed (`BEGIN` or `COMMIT`; told apart by whether the closure had started).
    Manager(RepoError),
}

impl<R> From<DieselError> for Abort<R> {
    fn from(error: DieselError) -> Self {
        Abort::Manager(RepoError::from(error))
    }
}

impl<R> From<Failure> for Abort<R> {
    fn from(failure: Failure) -> Self {
        Abort::Failed(failure)
    }
}

/// `.map_err(at(Step::X))?` on a statement of a unit.
fn at(step: Step) -> impl Fn(DieselError) -> Failure {
    move |error| Failure {
        step,
        error: RepoError::from(error),
    }
}

fn failed(step: Step, error: RepoError) -> Failure {
    Failure { step, error }
}

/// The unit's end: a connection the error says is unusable is thrown away, any other is given back; the refusal is a value.
fn end_unit<R>(
    mut conn: PooledConn,
    started: &AtomicBool,
    result: Result<R, Abort<R>>,
) -> Result<R, StepError> {
    let outcome = match result {
        Ok(value) | Err(Abort::Refused(value)) => Ok(value),
        Err(Abort::Failed(Failure { step, error })) => Err((step, error)),
        Err(Abort::Manager(error)) => Err((
            if started.load(Ordering::SeqCst) {
                Step::Commit
            } else {
                Step::Begin
            },
            error,
        )),
    };
    match outcome {
        Ok(value) => {
            conn.absolve();
            Ok(value)
        }
        Err((step, error)) => {
            if !error.condemns_the_connection() {
                conn.absolve();
            }
            Err(StepError {
                step,
                error: error.into(),
            })
        }
    }
}

async fn unit_connection(pool: &PgPool) -> Result<PooledConn, StepError> {
    checkout(pool).await.map_err(|error| StepError {
        step: Step::Begin,
        error,
    })
}

/// The advisory lock of the unit, the same key the statement text computed (`hashtextextended('<what>:' || $1::UUID::TEXT, 0)`), so a
/// replica on the old code and one on this code exclude each other.
async fn lock_unit(tx: &mut AsyncPgConnection, what: &str, id: Uuid) -> Result<(), Failure> {
    diesel::select(pg_advisory_xact_lock(hashtextextended(
        format!("{what}:{id}"),
        0_i64,
    )))
    .execute(tx)
    .await
    .map(|_| ())
    .map_err(at(Step::Lock))
}

async fn audit_admin(tx: &mut AsyncPgConnection, row: &AdminAuditRow) -> Result<(), Failure> {
    let metadata = metadata_value(&row.metadata_json).map_err(|e| failed(Step::Audit, e))?;
    diesel::insert_into(audit_log::table)
        .values(&NewAudit {
            cluster_id: row.cluster_id,
            actor_type: None,
            actor_id: row.actor_id,
            action: &row.action,
            resource_type: &row.resource_type,
            resource_id: row.resource_id,
            metadata: Some(metadata),
            ip: row.ip.as_deref(),
        })
        .execute(tx)
        .await
        .map(|_| ())
        .map_err(at(Step::Audit))
}

async fn timeouts(tx: &mut AsyncPgConnection) -> Result<(), Failure> {
    set_local_timeouts(tx, TxOptions::default())
        .await
        .map_err(|e| failed(Step::Begin, e))
}

async fn mint(
    conn: &mut Conn,
    mint: &MintToken<'_>,
    started: &AtomicBool,
) -> Result<MintOutcome, Abort<MintOutcome>> {
    let MintToken {
        token,
        servers: granted,
        max_active,
        audit,
    } = *mint;
    conn.transaction::<MintOutcome, Abort<MintOutcome>, _>(async |tx: &mut AsyncPgConnection| {
        started.store(true, Ordering::SeqCst);
        timeouts(tx).await?;
        lock_unit(tx, "mcp_tokens", token.cluster_id).await?;
        let active = mcp_tokens::table
            .filter(mcp_tokens::cluster_id.eq(token.cluster_id))
            .filter(mcp_tokens::revoked_at.is_null())
            .filter(mcp_tokens::expires_at.gt(clock!()))
            .count()
            .first_row::<i64>(tx)
            .await
            .map_err(at(Step::CountActive))?;
        if active >= max_active {
            return Err(Abort::Refused(MintOutcome::LimitReached));
        }
        let known = servers::table
            .filter(servers::cluster_id.eq(token.cluster_id))
            .filter(servers::id.eq_any(granted))
            .count()
            .first_row::<i64>(tx)
            .await
            .map_err(at(Step::CountServers))?;
        if known != granted.len() as i64 {
            return Err(Abort::Refused(MintOutcome::ServerNotFound));
        }
        // the row first: no row, no change
        audit_admin(tx, audit).await?;
        let expires_at = insert_token(tx, token)
            .await
            .map_err(at(Step::InsertToken))?;
        for server in granted {
            let stored = insert_grant(tx, token.id, *server)
                .await
                .map_err(at(Step::InsertGrant))?;
            if stored != 1 {
                return Err(Abort::Refused(MintOutcome::ServerNotFound));
            }
        }
        Ok(MintOutcome::Minted(
            to_timestamp(expires_at).map_err(|e| failed(Step::InsertToken, e))?,
        ))
    })
    .await
}

async fn insert_token(
    tx: &mut AsyncPgConnection,
    token: &NewToken,
) -> Result<OffsetDateTime, DieselError> {
    diesel::insert_into(mcp_tokens::table)
        .values((
            mcp_tokens::id.eq(token.id),
            mcp_tokens::cluster_id.eq(token.cluster_id),
            mcp_tokens::created_by.eq(token.created_by),
            mcp_tokens::name.eq(&token.name),
            mcp_tokens::token_prefix.eq(&token.prefix),
            mcp_tokens::token_hash.eq(token.hash.as_slice()),
            mcp_tokens::expires_at.eq(clock!() + seconds(token.ttl_secs)),
        ))
        .returning(mcp_tokens::expires_at)
        .first_row::<OffsetDateTime>(tx)
        .await
}

/// The grant at level `read` with no approval. The statement reads the token's cluster and the server's cluster and inserts nothing for a
/// server of ANOTHER cluster (0 rows): a token never holds a grant outside its own cluster, whoever calls. An existing grant is replaced.
async fn insert_grant(
    tx: &mut AsyncPgConnection,
    token: Uuid,
    server: Uuid,
) -> Result<usize, DieselError> {
    diesel::insert_into(mcp_token_grants::table)
        .values(
            mcp_tokens::table
                .inner_join(servers::table.on(servers::cluster_id.eq(mcp_tokens::cluster_id)))
                .filter(mcp_tokens::id.eq(token))
                .filter(servers::id.eq(server))
                .select((
                    mcp_tokens::id,
                    servers::id,
                    "read".into_sql::<Text>(),
                    false.into_sql::<Bool>(),
                )),
        )
        .into_columns((
            mcp_token_grants::token_id,
            mcp_token_grants::server_id,
            mcp_token_grants::level,
            mcp_token_grants::requires_approval,
        ))
        .on_conflict((mcp_token_grants::token_id, mcp_token_grants::server_id))
        .do_update()
        .set((
            mcp_token_grants::level.eq(excluded(mcp_token_grants::level)),
            mcp_token_grants::requires_approval.eq(excluded(mcp_token_grants::requires_approval)),
        ))
        .execute(tx)
        .await
}

async fn revoke_one(
    conn: &mut Conn,
    started: &AtomicBool,
    cluster: Uuid,
    token: Uuid,
    revoked_by: Uuid,
    reason: &str,
    audit: RevokeAudit<'_>,
) -> Result<RevokeOutcome, Abort<RevokeOutcome>> {
    conn.transaction::<RevokeOutcome, Abort<RevokeOutcome>, _>(
        async |tx: &mut AsyncPgConnection| {
            started.store(true, Ordering::SeqCst);
            timeouts(tx).await?;
            lock_unit(tx, "mcp_tokens", cluster).await?;
            let brief = mcp_tokens::table
                .filter(mcp_tokens::id.eq(token))
                .filter(mcp_tokens::cluster_id.eq(cluster))
                .select((mcp_tokens::name, mcp_tokens::revoked_at.is_not_null()))
                .first::<(String, bool)>(tx)
                .await
                .optional()
                .map_err(at(Step::LoadToken))?;
            let Some((name, revoked)) = brief else {
                return Err(Abort::Refused(RevokeOutcome::NotFound));
            };
            if revoked {
                return Ok(RevokeOutcome::AlreadyRevoked);
            }
            audit_admin(tx, &audit(&TokenBrief { name, revoked })).await?;
            diesel::update(
                mcp_tokens::table
                    .filter(mcp_tokens::id.eq(token))
                    .filter(mcp_tokens::cluster_id.eq(cluster))
                    .filter(mcp_tokens::revoked_at.is_null()),
            )
            .set((
                mcp_tokens::revoked_at.eq(clock!().nullable()),
                mcp_tokens::revoked_by.eq(revoked_by),
                mcp_tokens::revoked_reason.eq(reason),
            ))
            .execute(tx)
            .await
            .map_err(at(Step::Revoke))?;
            Ok(RevokeOutcome::Revoked)
        },
    )
    .await
}

async fn revoke_all(
    conn: &mut Conn,
    started: &AtomicBool,
    cluster: Uuid,
    revoked_by: Uuid,
    reason: &str,
    audit: RevokeAllAudit<'_>,
) -> Result<Vec<Uuid>, Abort<Vec<Uuid>>> {
    conn.transaction::<Vec<Uuid>, Abort<Vec<Uuid>>, _>(async |tx: &mut AsyncPgConnection| {
        started.store(true, Ordering::SeqCst);
        timeouts(tx).await?;
        lock_unit(tx, "mcp_tokens", cluster).await?;
        let ids = mcp_tokens::table
            .filter(mcp_tokens::cluster_id.eq(cluster))
            .filter(mcp_tokens::revoked_at.is_null())
            .order((mcp_tokens::created_at.asc(), mcp_tokens::id.asc()))
            .select(mcp_tokens::id)
            .load::<Uuid>(tx)
            .await
            .map_err(at(Step::ListUnrevoked))?;
        audit_admin(tx, &audit(&ids)).await?;
        diesel::update(
            mcp_tokens::table
                .filter(mcp_tokens::cluster_id.eq(cluster))
                .filter(mcp_tokens::revoked_at.is_null()),
        )
        .set((
            mcp_tokens::revoked_at.eq(clock!().nullable()),
            mcp_tokens::revoked_by.eq(revoked_by),
            mcp_tokens::revoked_reason.eq(reason),
        ))
        .execute(tx)
        .await
        .map_err(at(Step::RevokeAll))?;
        Ok(ids)
    })
    .await
}

async fn change_settings(
    conn: &mut Conn,
    started: &AtomicBool,
    cluster: Uuid,
    server: Uuid,
    capability: &str,
    decide: SettingsDecide<'_>,
) -> Result<SettingsOutcome, Abort<SettingsOutcome>> {
    conn.transaction::<SettingsOutcome, Abort<SettingsOutcome>, _>(
        async |tx: &mut AsyncPgConnection| {
            started.store(true, Ordering::SeqCst);
            timeouts(tx).await?;
            lock_unit(tx, "mcp_server", server).await?;
            // read again under the lock: what the verdict compares with is what the write replaces
            let current = server_settings(tx, cluster, server, capability)
                .await
                .map_err(|e| failed(Step::LoadServer, e))?;
            let Some(current) = current else {
                return Err(Abort::Refused(SettingsOutcome::NotFound));
            };
            let SettingsVerdict::Apply {
                audits,
                mode,
                full_for_secs,
                roots_json,
                updated_by,
            } = decide(&current)
            else {
                return Err(Abort::Refused(SettingsOutcome::Refused));
            };
            // the rows first (the mode, then the roots when they change): no row, no change
            for row in &audits {
                audit_admin(tx, row).await?;
            }
            let roots_given = roots_json.is_some();
            let roots = match roots_json {
                Some(text) => metadata_value(&text).map_err(|e| failed(Step::WriteSettings, e))?,
                None => serde_json::json!([]),
            };
            let full_until = |secs: Option<i64>| {
                diesel::dsl::case_when(
                    secs.is_some().into_sql::<Bool>(),
                    (clock!() + seconds(secs.unwrap_or(0))).nullable(),
                )
                .otherwise(None::<OffsetDateTime>.into_sql::<Nullable<Timestamptz>>())
            };
            diesel::insert_into(server_mcp_settings::table)
                .values((
                    server_mcp_settings::server_id.eq(server),
                    server_mcp_settings::mode.eq(&mode),
                    server_mcp_settings::full_until.eq(full_until(full_for_secs)),
                    server_mcp_settings::roots.eq(roots),
                    server_mcp_settings::updated_by.eq(Some(updated_by)),
                    server_mcp_settings::updated_at.eq(clock!()),
                ))
                .on_conflict(server_mcp_settings::server_id)
                .do_update()
                .set((
                    server_mcp_settings::mode.eq(excluded(server_mcp_settings::mode)),
                    server_mcp_settings::full_until.eq(excluded(server_mcp_settings::full_until)),
                    server_mcp_settings::roots.eq(diesel::dsl::case_when(
                        roots_given.into_sql::<Bool>(),
                        excluded(server_mcp_settings::roots),
                    )
                    .otherwise(server_mcp_settings::roots)),
                    server_mcp_settings::updated_by.eq(excluded(server_mcp_settings::updated_by)),
                    server_mcp_settings::updated_at.eq(clock!()),
                ))
                .execute(tx)
                .await
                .map_err(at(Step::WriteSettings))?;
            let read_back = server_settings(tx, cluster, server, capability)
                .await
                .map_err(|e| failed(Step::ReadBack, e))?;
            match read_back {
                Some(server) => Ok(SettingsOutcome::Changed(server)),
                None => Err(Abort::Refused(SettingsOutcome::NotFound)),
            }
        },
    )
    .await
}

#[async_trait]
impl McpStore for PgMcpStore {
    async fn find_token_by_hash(&self, hash: &[u8]) -> Result<Option<TokenRow>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = token_by_hash(&mut conn, hash).await;
        finish(conn, result)
    }

    async fn load_call_facts(
        &self,
        token: Uuid,
        server: Uuid,
    ) -> Result<Option<CallFacts>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = call_facts(&mut conn, token, server).await;
        finish(conn, result)
    }

    async fn touch_token(&self, token: Uuid, ip: Option<&str>) -> Result<u64, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = touch(&mut conn, token, ip).await;
        finish(conn, result)
    }

    async fn list_grant_rows(&self, token: Uuid, limit: i64) -> Result<Vec<GrantRow>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = grant_rows(&mut conn, token, limit).await;
        finish(conn, result)
    }

    async fn is_explicit_owner(&self, cluster: Uuid, user: Uuid) -> Result<bool, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = explicit_owner(&mut conn, cluster, user).await;
        finish(conn, result)
    }

    async fn explicit_role(&self, cluster: Uuid, user: Uuid) -> Result<Option<String>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = role_of(&mut conn, cluster, user).await;
        finish(conn, result)
    }

    async fn set_agent_capabilities(
        &self,
        server: Uuid,
        capabilities: &[String],
    ) -> Result<u64, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = store_capabilities(&mut conn, server, capabilities).await;
        finish(conn, result)
    }

    async fn insert_audit_row(&self, row: &AuditRow<'_>) -> Result<Uuid, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = insert_call_row(&mut conn, row).await;
        finish(conn, result)
    }

    async fn finish_audit_row(
        &self,
        id: Uuid,
        _status: &str,
        patch_json: &str,
    ) -> Result<u64, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = finish_call_row(&mut conn, id, patch_json).await;
        finish(conn, result)
    }

    async fn count_unfinished_calls_within(
        &self,
        older_than_secs: i64,
        window_secs: i64,
        limit: Duration,
    ) -> Result<i64, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = unfinished_within(&mut conn, older_than_secs, window_secs, limit).await;
        finish(conn, result)
    }

    async fn list_tokens(&self, cluster: Uuid) -> Result<Vec<TokenListItem>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = tokens_of(&mut conn, cluster).await;
        finish(conn, result)
    }

    async fn list_grants(&self, cluster: Uuid) -> Result<Vec<Grant>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = grants_of(&mut conn, cluster).await;
        finish(conn, result)
    }

    async fn server_mcp(
        &self,
        cluster: Uuid,
        server: Uuid,
        capability: &str,
    ) -> Result<Option<ServerMcp>, PortError> {
        let mut conn = checkout(&self.pool).await?;
        let result = server_settings(&mut conn, cluster, server, capability).await;
        finish(conn, result)
    }

    async fn mint_token(&self, request: MintToken<'_>) -> Result<MintOutcome, StepError> {
        let mut conn = unit_connection(&self.pool).await?;
        let started = AtomicBool::new(false);
        let result = mint(&mut conn, &request, &started).await;
        end_unit(conn, &started, result)
    }

    async fn revoke_token(
        &self,
        cluster: Uuid,
        token: Uuid,
        revoked_by: Uuid,
        reason: &str,
        audit: RevokeAudit<'_>,
    ) -> Result<RevokeOutcome, StepError> {
        let mut conn = unit_connection(&self.pool).await?;
        let started = AtomicBool::new(false);
        let result = revoke_one(
            &mut conn, &started, cluster, token, revoked_by, reason, audit,
        )
        .await;
        end_unit(conn, &started, result)
    }

    async fn revoke_all_tokens(
        &self,
        cluster: Uuid,
        revoked_by: Uuid,
        reason: &str,
        audit: RevokeAllAudit<'_>,
    ) -> Result<Vec<Uuid>, StepError> {
        let mut conn = unit_connection(&self.pool).await?;
        let started = AtomicBool::new(false);
        let result = revoke_all(&mut conn, &started, cluster, revoked_by, reason, audit).await;
        end_unit(conn, &started, result)
    }

    async fn change_server_settings(
        &self,
        cluster: Uuid,
        server: Uuid,
        capability: &str,
        decide: SettingsDecide<'_>,
    ) -> Result<SettingsOutcome, StepError> {
        let mut conn = unit_connection(&self.pool).await?;
        let started = AtomicBool::new(false);
        let result =
            change_settings(&mut conn, &started, cluster, server, capability, decide).await;
        end_unit(conn, &started, result)
    }
}
