//! The SQL of the MCP module (VEZHA-25 A3), and nothing else: every statement that touches
//! `mcp_tokens`, `mcp_token_grants`, `server_mcp_settings`, `servers.agent_capabilities` or writes an
//! MCP audit row lives here (decision Q13: this file is the one the architecture map calls an
//! adapter; the rest of `mcp/` holds no SQL). The functions are thin: what a row MEANS is decided by
//! `authz` from the facts read here, so the rules stay testable without a database.
//!
//! Time is the DATABASE clock everywhere (`now()`), never the application's, so two replicas agree and
//! a token expires at the same instant for both. Nothing is cached: every call reads the current rows.

use tokio_postgres::{Client, Error};
use uuid::Uuid;

use crate::datetime::Timestamp;

/// The token to insert. `hash` is the SHA-256 of the plain token; the plain token never gets here.
pub(crate) struct NewToken<'a> {
    pub(crate) id: Uuid,
    pub(crate) cluster_id: Uuid,
    pub(crate) created_by: Uuid,
    pub(crate) name: &'a str,
    pub(crate) prefix: &'a str,
    pub(crate) hash: &'a [u8],
    pub(crate) ttl_secs: i64,
}

/// Inserts a token; returns its expiry (the database's `now()` plus the lifetime).
pub(crate) async fn insert_token(
    client: &Client,
    token: &NewToken<'_>,
) -> Result<Timestamp, Error> {
    let row = client
        .query_one(
            "INSERT INTO mcp_tokens (id, cluster_id, created_by, name, token_prefix, token_hash, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, now() + make_interval(secs => $7::DOUBLE PRECISION)) \
             RETURNING expires_at",
            &[
                &token.id,
                &token.cluster_id,
                &token.created_by,
                &token.name,
                &token.prefix,
                &token.hash,
                &(token.ttl_secs as f64),
            ],
        )
        .await?;
    Ok(row.get("expires_at"))
}

/// Grants `token_id` the server `server_id` at `level` (`read` or `full`). The insert reads the token's
/// cluster and the server's cluster and refuses a server of ANOTHER cluster (0 rows): a token never
/// holds a grant outside its own cluster, whoever calls. An existing grant is replaced.
pub(crate) async fn insert_grant(
    client: &Client,
    token_id: Uuid,
    server_id: Uuid,
    level: &str,
    requires_approval: bool,
) -> Result<u64, Error> {
    client
        .execute(
            "INSERT INTO mcp_token_grants (token_id, server_id, level, requires_approval) \
             SELECT t.id, s.id, $3, $4 \
               FROM mcp_tokens t JOIN servers s ON s.cluster_id = t.cluster_id \
              WHERE t.id = $1 AND s.id = $2 \
             ON CONFLICT (token_id, server_id) DO UPDATE \
               SET level = EXCLUDED.level, requires_approval = EXCLUDED.requires_approval",
            &[&token_id, &server_id, &level, &requires_approval],
        )
        .await
}

/// A token row found by the hash of what the client sent. `expired` and `revoked` are decided by
/// the database in the same statement (its clock).
#[derive(Debug, Clone)]
pub(crate) struct TokenRow {
    pub(crate) id: Uuid,
    pub(crate) cluster_id: Uuid,
    pub(crate) created_by: Uuid,
    pub(crate) name: String,
    pub(crate) expired: bool,
    pub(crate) revoked: bool,
}

pub(crate) async fn find_token_by_hash(
    client: &Client,
    hash: &[u8],
) -> Result<Option<TokenRow>, Error> {
    let row = client
        .query_opt(
            "SELECT id, cluster_id, created_by, name, expires_at <= now() AS expired, \
                    revoked_at IS NOT NULL AS revoked \
               FROM mcp_tokens WHERE token_hash = $1",
            &[&hash],
        )
        .await?;
    Ok(row.map(|row| TokenRow {
        id: row.get("id"),
        cluster_id: row.get("cluster_id"),
        created_by: row.get("created_by"),
        name: row.get("name"),
        expired: row.get("expired"),
        revoked: row.get("revoked"),
    }))
}

/// Everything the decision of ONE call reads, in one statement (one snapshot), so the answer never
/// mixes a role of one moment with a mode of another. Absent facts are `None` / `false`.
#[derive(Debug, Clone, Default)]
pub(crate) struct CallFacts {
    /// The token itself, again, in the SAME snapshot as everything below (the lookup by hash that
    /// found it was a statement earlier): expired by the database's clock, or revoked.
    pub(crate) token_expired: bool,
    pub(crate) token_revoked: bool,
    /// The minting user's row: present, and the three marks of `owner_standing`.
    pub(crate) user_present: bool,
    pub(crate) user_deleted: bool,
    pub(crate) user_blocked: bool,
    pub(crate) user_paused: bool,
    /// The minting user's EXPLICIT role in the token's cluster: `Owner` when `clusters.owner_id` names
    /// him, else his `cluster_members` row. Never derived: a platform admin without a row and a holder
    /// of a legacy `cluster_access_grants` row have `None` here (decision Q3).
    pub(crate) explicit_role: Option<String>,
    /// The cluster's owner is deleted: the cluster is hidden from its members (VEZHA-81).
    pub(crate) cluster_hidden: bool,
    /// The server exists, and the cluster it belongs to.
    pub(crate) server_cluster: Option<Uuid>,
    pub(crate) server_paused: bool,
    /// `servers.identity_secret IS NOT NULL` (decision Q5).
    pub(crate) server_has_identity: bool,
    pub(crate) server_capabilities: Vec<String>,
    /// The token's grant on the server: its level and the reserved approval flag.
    pub(crate) grant_level: Option<String>,
    pub(crate) grant_requires_approval: bool,
    /// The server's MCP mode (no row means `off`), whether `full_until` is still in the future
    /// (database clock), and the cloud roots (a JSON text) the call sends to the agent.
    pub(crate) mode: Option<String>,
    pub(crate) full_active: bool,
    pub(crate) roots_json: Option<String>,
}

/// `None`: the token row is gone (deleted between its lookup and this read).
pub(crate) async fn load_call_facts(
    client: &Client,
    token_id: Uuid,
    server_id: Uuid,
) -> Result<Option<CallFacts>, Error> {
    let row = client
        .query_opt(
            // `cluster_hidden` is the ONE rule of VEZHA-81 (the owner of the cluster is deleted), in its SQL
            // form from `owner_standing`: no platform-admin exemption is asked for here (`FALSE`)
            concat!(
                "SELECT \
               t.expires_at <= now() AS token_expired, \
               t.revoked_at IS NOT NULL AS token_revoked, \
               u.id IS NOT NULL AS user_present, \
               u.deleted_at IS NOT NULL AS user_deleted, \
               u.blocked_at IS NOT NULL AS user_blocked, \
               COALESCE(u.platform_paused, FALSE) AS user_paused, \
               CASE WHEN c.owner_id = t.created_by THEN 'Owner' ELSE m.role END AS explicit_role, \
               NOT ",
                crate::owner_standing::cluster_visible_to_members_sql!("FALSE"),
                " AS cluster_hidden, \
               s.cluster_id AS server_cluster, \
               COALESCE(s.platform_paused, FALSE) AS server_paused, \
               COALESCE(s.identity_secret IS NOT NULL, FALSE) AS server_has_identity, \
               COALESCE(s.agent_capabilities, '{}'::TEXT[]) AS server_capabilities, \
               g.level AS grant_level, \
               COALESCE(g.requires_approval, FALSE) AS grant_requires_approval, \
               ms.mode AS mode, \
               COALESCE(ms.full_until > now(), FALSE) AS full_active, \
               ms.roots::TEXT AS roots_json \
             FROM mcp_tokens t \
             JOIN clusters c ON c.id = t.cluster_id \
             LEFT JOIN app_users u ON u.id = t.created_by \
             LEFT JOIN cluster_members m ON m.cluster_id = t.cluster_id AND m.user_id = t.created_by \
             LEFT JOIN servers s ON s.id = $2 \
             LEFT JOIN mcp_token_grants g ON g.token_id = t.id AND g.server_id = s.id \
             LEFT JOIN server_mcp_settings ms ON ms.server_id = s.id \
             WHERE t.id = $1"
            ),
            &[&token_id, &server_id],
        )
        .await?;
    Ok(row.map(|row| CallFacts {
        token_expired: row.get("token_expired"),
        token_revoked: row.get("token_revoked"),
        user_present: row.get("user_present"),
        user_deleted: row.get("user_deleted"),
        user_blocked: row.get("user_blocked"),
        user_paused: row.get("user_paused"),
        explicit_role: row.get("explicit_role"),
        cluster_hidden: row.get("cluster_hidden"),
        server_cluster: row.get("server_cluster"),
        server_paused: row.get("server_paused"),
        server_has_identity: row.get("server_has_identity"),
        server_capabilities: row.get("server_capabilities"),
        grant_level: row.get("grant_level"),
        grant_requires_approval: row.get("grant_requires_approval"),
        mode: row.get("mode"),
        full_active: row.get("full_active"),
        roots_json: row.get("roots_json"),
    }))
}

/// Records that the token was used: `last_used_at` and `last_used_ip`. Written at most once a minute
/// per token unless the address changed, so a busy client does not turn every call into a row update.
/// Best effort by design (a failure is the caller's to log, never a refusal).
pub(crate) async fn touch_token(
    client: &Client,
    token_id: Uuid,
    ip: Option<&str>,
) -> Result<u64, Error> {
    client
        .execute(
            "UPDATE mcp_tokens SET last_used_at = now(), last_used_ip = $2 \
              WHERE id = $1 AND (last_used_at IS NULL \
                                 OR last_used_at < now() - interval '60 seconds' \
                                 OR last_used_ip IS DISTINCT FROM $2)",
            &[&token_id, &ip],
        )
        .await
}

/// Revokes one token of a cluster (the cluster in the statement: a token id of another cluster
/// changes nothing). Returns the rows changed (0: unknown, another cluster's, or already revoked).
pub(crate) async fn revoke_token(
    client: &Client,
    cluster_id: Uuid,
    token_id: Uuid,
    revoked_by: Option<Uuid>,
    reason: &str,
) -> Result<u64, Error> {
    client
        .execute(
            "UPDATE mcp_tokens SET revoked_at = now(), revoked_by = $3, revoked_reason = $4 \
              WHERE id = $1 AND cluster_id = $2 AND revoked_at IS NULL",
            &[&token_id, &cluster_id, &revoked_by, &reason],
        )
        .await
}

/// Revokes every live token of a cluster; returns how many.
pub(crate) async fn revoke_all_tokens(
    client: &Client,
    cluster_id: Uuid,
    revoked_by: Option<Uuid>,
    reason: &str,
) -> Result<u64, Error> {
    client
        .execute(
            "UPDATE mcp_tokens SET revoked_at = now(), revoked_by = $2, revoked_reason = $3 \
              WHERE cluster_id = $1 AND revoked_at IS NULL",
            &[&cluster_id, &revoked_by, &reason],
        )
        .await
}

/// One line of the token list. Never the token and never its hash: the prefix only.
#[derive(Debug, Clone)]
pub(crate) struct TokenListItem {
    pub(crate) id: Uuid,
    pub(crate) name: String,
    pub(crate) prefix: String,
    pub(crate) created_by: Uuid,
    pub(crate) created_at: Timestamp,
    pub(crate) expires_at: Timestamp,
    pub(crate) revoked_at: Option<Timestamp>,
    pub(crate) last_used_at: Option<Timestamp>,
    pub(crate) last_used_ip: Option<String>,
}

pub(crate) async fn list_tokens(
    client: &Client,
    cluster_id: Uuid,
) -> Result<Vec<TokenListItem>, Error> {
    let rows = client
        .query(
            "SELECT id, name, token_prefix, created_by, created_at, expires_at, revoked_at, \
                    last_used_at, last_used_ip \
               FROM mcp_tokens WHERE cluster_id = $1 ORDER BY created_at DESC, id",
            &[&cluster_id],
        )
        .await?;
    Ok(rows
        .iter()
        .map(|row| TokenListItem {
            id: row.get("id"),
            name: row.get("name"),
            prefix: row.get("token_prefix"),
            created_by: row.get("created_by"),
            created_at: row.get("created_at"),
            expires_at: row.get("expires_at"),
            revoked_at: row.get("revoked_at"),
            last_used_at: row.get("last_used_at"),
            last_used_ip: row.get("last_used_ip"),
        })
        .collect())
}

/// Sets the MCP mode of a server (`off`, `read` or `full`; the CHECK of the table refuses another).
/// `full_for_secs` is the time box of `full` (the database's clock); `None` clears it.
pub(crate) async fn set_server_mode(
    client: &Client,
    server_id: Uuid,
    mode: &str,
    full_for_secs: Option<i64>,
    updated_by: Option<Uuid>,
) -> Result<u64, Error> {
    let seconds = full_for_secs.map(|s| s as f64);
    client
        .execute(
            "INSERT INTO server_mcp_settings (server_id, mode, full_until, updated_by, updated_at) \
             VALUES ($1, $2, CASE WHEN $3::DOUBLE PRECISION IS NULL THEN NULL \
                                  ELSE now() + make_interval(secs => $3::DOUBLE PRECISION) END, \
                     $4, now()) \
             ON CONFLICT (server_id) DO UPDATE \
               SET mode = EXCLUDED.mode, full_until = EXCLUDED.full_until, \
                   updated_by = EXCLUDED.updated_by, updated_at = now()",
            &[&server_id, &mode, &seconds, &updated_by],
        )
        .await
}

/// Is `user_id` an EXPLICIT owner of the cluster: `clusters.owner_id`, or a `cluster_members` row
/// whose role is `Owner`? The rule behind "who may create a grant" (decision Q3): a platform admin
/// and a holder of a legacy `cluster_access_grants` row rank as Owner on every other gate and are
/// deliberately NOT asked here. A cluster whose owner is deleted is hidden from everybody.
pub(crate) async fn is_explicit_owner(
    client: &Client,
    cluster_id: Uuid,
    user_id: Uuid,
) -> Result<bool, Error> {
    let row = client
        .query_opt(
            concat!(
                "SELECT 1 FROM clusters c \
              WHERE c.id = $1 \
                AND ",
                crate::owner_standing::cluster_visible_to_members_sql!("FALSE"),
                " \
                AND (c.owner_id = $2 \
                     OR EXISTS (SELECT 1 FROM cluster_members m \
                                 WHERE m.cluster_id = c.id AND m.user_id = $2 AND m.role = 'Owner'))"
            ),
            &[&cluster_id, &user_id],
        )
        .await?;
    Ok(row.is_some())
}

/// Stores the BOUNDED capability set of an admitted Hello on the server row.
pub(crate) async fn set_agent_capabilities(
    client: &Client,
    server_id: Uuid,
    capabilities: &[String],
) -> Result<u64, Error> {
    client
        .execute(
            "UPDATE servers SET agent_capabilities = $2 WHERE id = $1",
            &[&server_id, &capabilities],
        )
        .await
}

/// One audit row of an MCP call: `actor_type` is `McpToken` and `actor_id` the minting user. The
/// caller decides what a failure means (the MCP audit is FAIL CLOSED, see `audit`); the metadata is a
/// JSON text built by `audit::metadata_json`, which has no field for content.
pub(crate) async fn insert_audit_row(client: &Client, row: &AuditRow<'_>) -> Result<u64, Error> {
    client
        .execute(
            "INSERT INTO audit_log \
                 (id, cluster_id, actor_type, actor_id, action, resource_type, resource_id, metadata, ip) \
             VALUES (gen_random_uuid(), $1, 'McpToken', $2, $3, $4, $5, $6::TEXT::JSONB, $7)",
            &[
                &row.cluster_id,
                &row.actor_id,
                &row.action,
                &row.resource_type,
                &row.resource_id,
                &row.metadata_json,
                &row.ip,
            ],
        )
        .await
}

/// The columns of an MCP audit row (see [`insert_audit_row`]).
pub(crate) struct AuditRow<'a> {
    pub(crate) cluster_id: Uuid,
    pub(crate) actor_id: Uuid,
    pub(crate) action: &'a str,
    pub(crate) resource_type: &'a str,
    pub(crate) resource_id: Option<Uuid>,
    pub(crate) metadata_json: &'a str,
    pub(crate) ip: Option<&'a str>,
}

// ---------------------------------------------------------------------------------------------
// VEZHA-25 A5 (the `/mcp` protocol and the read tools): two more statements of the audit row and
// the list of a token's grants. Additive; nothing above changed.
// ---------------------------------------------------------------------------------------------

/// [`insert_audit_row`] that gives back the id of the row, for the two-step row of a call that is
/// performed (written `started` BEFORE the call, finished with its outcome AFTER it: see
/// `audit::write_started` and `audit::finish`).
pub(crate) async fn insert_audit_row_returning_id(
    client: &Client,
    row: &AuditRow<'_>,
) -> Result<Uuid, Error> {
    let found = client
        .query_one(
            "INSERT INTO audit_log \
                 (id, cluster_id, actor_type, actor_id, action, resource_type, resource_id, metadata, ip) \
             VALUES (gen_random_uuid(), $1, 'McpToken', $2, $3, $4, $5, $6::TEXT::JSONB, $7) \
             RETURNING id",
            &[
                &row.cluster_id,
                &row.actor_id,
                &row.action,
                &row.resource_type,
                &row.resource_id,
                &row.metadata_json,
                &row.ip,
            ],
        )
        .await?;
    Ok(found.get("id"))
}

/// Replaces the metadata of the MCP call row `id` (only a row of an MCP call can be touched). 0 rows
/// mean there was no such row, which the caller treats as a failed write.
pub(crate) async fn update_audit_metadata(
    client: &Client,
    id: Uuid,
    metadata_json: &str,
) -> Result<u64, Error> {
    client
        .execute(
            "UPDATE audit_log SET metadata = $2::TEXT::JSONB \
              WHERE id = $1 AND actor_type = 'McpToken' AND action = 'McpCall'",
            &[&id, &metadata_json],
        )
        .await
}

/// One server a token holds a grant on, with what the listing needs to decide and to show. Only
/// servers of the TOKEN's cluster are returned (the join compares the clusters).
#[derive(Debug, Clone)]
pub(crate) struct GrantRow {
    pub(crate) server_id: Uuid,
    pub(crate) name: String,
    pub(crate) hostname: Option<String>,
    pub(crate) os: Option<String>,
    pub(crate) grant_level: String,
    pub(crate) requires_approval: bool,
    pub(crate) mode: Option<String>,
    pub(crate) full_active: bool,
}

/// The grants of a token on servers of its own cluster, by server name then id, at most `limit`.
pub(crate) async fn list_grants(
    client: &Client,
    token_id: Uuid,
    limit: i64,
) -> Result<Vec<GrantRow>, Error> {
    let rows = client
        .query(
            "SELECT s.id AS server_id, s.name AS name, s.hostname AS hostname, s.os AS os, \
                    g.level AS grant_level, g.requires_approval AS requires_approval, \
                    ms.mode AS mode, COALESCE(ms.full_until > now(), FALSE) AS full_active \
               FROM mcp_token_grants g \
               JOIN mcp_tokens t ON t.id = g.token_id \
               JOIN servers s ON s.id = g.server_id AND s.cluster_id = t.cluster_id \
               LEFT JOIN server_mcp_settings ms ON ms.server_id = s.id \
              WHERE g.token_id = $1 \
              ORDER BY s.name, s.id \
              LIMIT $2",
            &[&token_id, &limit],
        )
        .await?;
    Ok(rows
        .iter()
        .map(|row| GrantRow {
            server_id: row.get("server_id"),
            name: row.get("name"),
            hostname: row.get("hostname"),
            os: row.get("os"),
            grant_level: row.get("grant_level"),
            requires_approval: row.get("requires_approval"),
            mode: row.get("mode"),
            full_active: row.get("full_active"),
        })
        .collect())
}
