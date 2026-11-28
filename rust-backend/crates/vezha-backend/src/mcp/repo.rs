//! The SQL of the MCP module (VEZHA-25 A3), and nothing else: every statement that touches
//! `mcp_tokens`, `mcp_token_grants`, `server_mcp_settings`, `servers.agent_capabilities` or writes an
//! MCP audit row lives here (decision Q13: this file is the one the architecture map calls an
//! adapter; the rest of `mcp/` holds no SQL). The functions are thin: what a row MEANS is decided by
//! `authz` from the facts read here, so the rules stay testable without a database.
//!
//! Time is the DATABASE clock everywhere (`now()`), never the application's, so two replicas agree and
//! a token expires at the same instant for both. Nothing is cached: every call reads the current rows.

use tokio_postgres::{Client, Error, GenericClient};
use uuid::Uuid;

use crate::datetime::Timestamp;

/// The database handle (TL-A3-07; the TL called it `Store`, a name the guard `auth_f1_tests` keeps out of
/// production code since VEZHA-33 F2 deleted the in-memory `Store`): the connection of one unit of work
/// behind the ONE name the rest of `mcp/` knows for it. `authz`, `audit` and `capabilities` take a `Db`
/// and name no driver type, so the day the adapter crate exists (VEZHA-35) `Db` becomes the port and this
/// file moves as it is. A `Db` is a borrowed handle (`Copy`): it owns nothing and starts no transaction.
///
/// The methods are the statements those three files need; the statements of the administration
/// (`admin.rs`, which runs them inside a transaction of its own) stay free functions on a
/// `GenericClient`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Db<'a>(&'a Client);

/// A caller that holds a plain connection (the Hello admission of `grpc_modes`) passes it as it is.
impl<'a> From<&'a Client> for Db<'a> {
    fn from(client: &'a Client) -> Self {
        Self(client)
    }
}

impl<'a> Db<'a> {
    pub(crate) fn new(client: &'a Client) -> Self {
        Self(client)
    }

    /// The connection itself, for the one lookup that lives outside this module (the effective licence of
    /// a server, `crate::try_effective_license_level`, which `authz` asks as a rule of its own). Nothing
    /// else may use it: a statement of `mcp/` is written in this file.
    pub(crate) fn client(&self) -> &'a Client {
        self.0
    }

    pub(crate) async fn find_token_by_hash(self, hash: &[u8]) -> Result<Option<TokenRow>, Error> {
        find_token_by_hash(self.0, hash).await
    }

    pub(crate) async fn load_call_facts(
        self,
        token_id: Uuid,
        server_id: Uuid,
    ) -> Result<Option<CallFacts>, Error> {
        load_call_facts(self.0, token_id, server_id).await
    }

    pub(crate) async fn touch_token(self, token_id: Uuid, ip: Option<&str>) -> Result<u64, Error> {
        touch_token(self.0, token_id, ip).await
    }

    pub(crate) async fn is_explicit_owner(
        self,
        cluster_id: Uuid,
        user_id: Uuid,
    ) -> Result<bool, Error> {
        is_explicit_owner(self.0, cluster_id, user_id).await
    }

    pub(crate) async fn set_agent_capabilities(
        self,
        server_id: Uuid,
        capabilities: &[String],
    ) -> Result<u64, Error> {
        set_agent_capabilities(self.0, server_id, capabilities).await
    }

    pub(crate) async fn insert_audit_row(self, row: &AuditRow<'_>) -> Result<Uuid, Error> {
        insert_audit_row(self.0, row).await
    }

    pub(crate) async fn finish_audit_row(self, id: Uuid, patch_json: &str) -> Result<u64, Error> {
        finish_audit_row(self.0, id, patch_json).await
    }
}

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
    client: &impl GenericClient,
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
    client: &impl GenericClient,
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
    /// `servers.identity_secret` is present AND not empty (decision Q5; QA-A3-09: a secret of zero
    /// bytes is no secret, it is read like NULL).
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
               COALESCE(length(s.identity_secret) > 0, FALSE) AS server_has_identity, \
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
    client: &impl GenericClient,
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
    client: &impl GenericClient,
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

/// Is `user_id` an EXPLICIT owner of the cluster: `clusters.owner_id`, or a `cluster_members` row
/// whose role is `Owner`? The rule behind "who may create a grant" (decision Q3): a platform admin
/// and a holder of a legacy `cluster_access_grants` row rank as Owner on every other gate and are
/// deliberately NOT asked here. A cluster whose owner is deleted is hidden from everybody, and the user
/// himself must be in good standing (present, not deleted, not blocked, not platform-paused: the three
/// marks of `owner_standing`, QA-A3-13), so the rule does not depend on the caller having asked first.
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
                AND EXISTS (SELECT 1 FROM app_users u WHERE u.id = $2 \
                              AND u.deleted_at IS NULL AND u.blocked_at IS NULL \
                              AND NOT COALESCE(u.platform_paused, FALSE)) \
                AND (c.owner_id = $2 \
                     OR EXISTS (SELECT 1 FROM cluster_members m \
                                 WHERE m.cluster_id = c.id AND m.user_id = $2 AND m.role = 'Owner'))"
            ),
            &[&cluster_id, &user_id],
        )
        .await?;
    Ok(row.is_some())
}

/// Stores the BOUNDED capability set of an admitted Hello on the server row, only when it CHANGED (TL-A3-04:
/// a reconnect of an agent that says what it said before writes no tuple; 0 rows then).
pub(crate) async fn set_agent_capabilities(
    client: &Client,
    server_id: Uuid,
    capabilities: &[String],
) -> Result<u64, Error> {
    client
        .execute(
            "UPDATE servers SET agent_capabilities = $2 \
              WHERE id = $1 AND agent_capabilities IS DISTINCT FROM $2",
            &[&server_id, &capabilities],
        )
        .await
}

/// One audit row of an MCP call: `actor_type` is `McpToken` and `actor_id` the minting user; returns the
/// id of the row (the intent row of a performed call is finished by it). The caller decides what a
/// failure means (the MCP audit is FAIL CLOSED, see `audit`); the metadata is a JSON text built by
/// `audit`, which has no field for content.
pub(crate) async fn insert_audit_row(client: &Client, row: &AuditRow<'_>) -> Result<Uuid, Error> {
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

/// Records the outcome of a performed call on its intent row: merges `patch_json` (the status, the
/// reason word, the bytes, the digest, the duration) into the metadata, once. Only an MCP call row that
/// is still `started` changes (a row that was finished, or is not one, is 0 rows), so a second finish
/// can never rewrite the first and no other row can be reached by an id.
pub(crate) async fn finish_audit_row(
    client: &Client,
    id: Uuid,
    patch_json: &str,
) -> Result<u64, Error> {
    client
        .execute(
            "UPDATE audit_log SET metadata = metadata || $2::TEXT::JSONB \
              WHERE id = $1 AND actor_type = 'McpToken' AND action = 'McpCall' \
                AND metadata->>'status' = 'started'",
            &[&id, &patch_json],
        )
        .await
}

/// The calls whose end was never recorded (TL-V25-04): `McpCall` rows still `started` that are older than
/// `older_than_secs` seconds (the audit read shows them as `unknown` from there) and no older than
/// `window_secs`. The window keeps the statement cheap on a big table: it is a range of
/// `idx_audit_log_created_at` (a day of calls at most, 20 000 a cluster by default) and not a scan of the
/// retained history; a call whose outcome was lost more than a day ago is not counted (the owner's SQL in
/// TESTING.md reads them all).
pub(crate) async fn count_unfinished_calls(
    client: &impl GenericClient,
    older_than_secs: i64,
    window_secs: i64,
) -> Result<i64, Error> {
    let row = client
        .query_one(
            "SELECT count(*)::BIGINT FROM audit_log \
              WHERE created_at >= NOW() - make_interval(secs => $2::DOUBLE PRECISION) \
                AND created_at < NOW() - make_interval(secs => $1::DOUBLE PRECISION) \
                AND action = 'McpCall' AND actor_type = 'McpToken' \
                AND metadata->>'status' = 'started'",
            &[&(older_than_secs as f64), &(window_secs as f64)],
        )
        .await?;
    Ok(row.get(0))
}

/// [`count_unfinished_calls`] with a ceiling on the time the DATABASE may spend on it (QA-V25H-01): the statement runs
/// on the one shared business connection, so a slow reading (a day of audit rows is read and filtered after the heap
/// fetch: 997 ms at 4.5 million rows) must not hold every other request that waits for that connection. The ceiling
/// is `SET LOCAL statement_timeout` inside a transaction of its own: it ends with the transaction (commit or
/// rollback), so it never reaches the next user of the connection, as a session `SET` would. A statement that
/// runs out of time is cancelled by the server (`query_canceled`, 57014) and the transaction is rolled back when it is
/// dropped; the caller sees an `Err`. A `limit` below a millisecond is one millisecond (0 would switch the timeout off).
pub(crate) async fn count_unfinished_calls_within(
    client: &mut Client,
    older_than_secs: i64,
    window_secs: i64,
    limit: std::time::Duration,
) -> Result<i64, Error> {
    let tx = client.transaction().await?;
    // `set_config(.., true)` is `SET LOCAL` with the value as a parameter: nothing is interpolated into the SQL text
    tx.execute(
        "SELECT set_config('statement_timeout', $1::TEXT, true)",
        &[&limit.as_millis().max(1).to_string()],
    )
    .await?;
    let rows = count_unfinished_calls(&tx, older_than_secs, window_secs).await?;
    tx.commit().await?;
    Ok(rows)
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
// Administration (VEZHA-25 A4). Everything below serves `admin.rs`; the statements above are the
// foundation (A3) and are used as they are (four of them take a `GenericClient` since A4, so that
// they run inside the transaction of an administrative action: the audit row and the change commit
// together or not at all).
// ---------------------------------------------------------------------------------------------

/// Serialises the administration of the tokens of ONE cluster for the rest of the transaction (mint,
/// revoke, revoke-all), so that the cap of active tokens cannot be raced past. The lock goes with the
/// transaction.
pub(crate) async fn lock_cluster_tokens(
    db: &impl GenericClient,
    cluster_id: Uuid,
) -> Result<(), Error> {
    db.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended('mcp_tokens:' || $1::UUID::TEXT, 0))",
        &[&cluster_id],
    )
    .await
    .map(|_| ())
}

/// The same for the settings of ONE server (the read of the old roots and the write that follows it
/// must not interleave with another change).
pub(crate) async fn lock_server_settings(
    db: &impl GenericClient,
    server_id: Uuid,
) -> Result<(), Error> {
    db.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended('mcp_server:' || $1::UUID::TEXT, 0))",
        &[&server_id],
    )
    .await
    .map(|_| ())
}

/// Tokens of the cluster that can still be used: not revoked and not expired (the database's clock).
pub(crate) async fn count_active_tokens(
    db: &impl GenericClient,
    cluster_id: Uuid,
) -> Result<i64, Error> {
    let row = db
        .query_one(
            "SELECT count(*) AS n FROM mcp_tokens \
              WHERE cluster_id = $1 AND revoked_at IS NULL AND expires_at > now()",
            &[&cluster_id],
        )
        .await?;
    Ok(row.get("n"))
}

/// Of `server_ids`, how many are servers of `cluster_id`. A server of another cluster and an unknown
/// one are the same here: not counted.
pub(crate) async fn count_servers_in_cluster(
    db: &impl GenericClient,
    cluster_id: Uuid,
    server_ids: &[Uuid],
) -> Result<i64, Error> {
    let row = db
        .query_one(
            "SELECT count(*) AS n FROM servers WHERE cluster_id = $1 AND id = ANY($2)",
            &[&cluster_id, &server_ids],
        )
        .await?;
    Ok(row.get("n"))
}

/// The token a route names, found only inside the cluster of the route: another cluster's token id
/// and an unknown one are both `None`.
#[derive(Debug, Clone)]
pub(crate) struct TokenBrief {
    pub(crate) name: String,
    pub(crate) revoked: bool,
}

pub(crate) async fn token_in_cluster(
    db: &impl GenericClient,
    cluster_id: Uuid,
    token_id: Uuid,
) -> Result<Option<TokenBrief>, Error> {
    let row = db
        .query_opt(
            "SELECT name, revoked_at IS NOT NULL AS revoked FROM mcp_tokens \
              WHERE id = $1 AND cluster_id = $2",
            &[&token_id, &cluster_id],
        )
        .await?;
    Ok(row.map(|row| TokenBrief {
        name: row.get("name"),
        revoked: row.get("revoked"),
    }))
}

/// The ids of the tokens of a cluster that are not revoked (an expired one is among them: it is
/// revoked too, so it can never be revived by a later change of a row).
pub(crate) async fn unrevoked_token_ids(
    db: &impl GenericClient,
    cluster_id: Uuid,
) -> Result<Vec<Uuid>, Error> {
    let rows = db
        .query(
            "SELECT id FROM mcp_tokens WHERE cluster_id = $1 AND revoked_at IS NULL ORDER BY created_at, id",
            &[&cluster_id],
        )
        .await?;
    Ok(rows.iter().map(|row| row.get("id")).collect())
}

/// The grants of every token of a cluster: `(token id, server id, level)`.
pub(crate) async fn list_grants(
    db: &impl GenericClient,
    cluster_id: Uuid,
) -> Result<Vec<(Uuid, Uuid, String)>, Error> {
    let rows = db
        .query(
            "SELECT g.token_id, g.server_id, g.level \
               FROM mcp_token_grants g JOIN mcp_tokens t ON t.id = g.token_id \
              WHERE t.cluster_id = $1 ORDER BY g.token_id, g.server_id",
            &[&cluster_id],
        )
        .await?;
    Ok(rows
        .iter()
        .map(|row| (row.get("token_id"), row.get("server_id"), row.get("level")))
        .collect())
}

/// The EXPLICIT role of `user_id` in the cluster: `Owner` when `clusters.owner_id` names him, else
/// his `cluster_members` row; `None` for everybody else, a platform admin and a legacy grant holder
/// included (decision Q3), and for everybody when the cluster's owner is deleted (VEZHA-81).
pub(crate) async fn explicit_role(
    db: &impl GenericClient,
    cluster_id: Uuid,
    user_id: Uuid,
) -> Result<Option<String>, Error> {
    let row = db
        .query_opt(
            concat!(
                "SELECT CASE WHEN c.owner_id = $2 THEN 'Owner' ELSE m.role END AS role \
                   FROM clusters c \
                   LEFT JOIN cluster_members m ON m.cluster_id = c.id AND m.user_id = $2 \
                  WHERE c.id = $1 AND ",
                crate::owner_standing::cluster_visible_to_members_sql!("FALSE")
            ),
            &[&cluster_id, &user_id],
        )
        .await?;
    Ok(row.and_then(|row| row.get("role")))
}

/// One server of a cluster with its MCP settings (no row of settings means mode `off`, no roots).
#[derive(Debug, Clone)]
pub(crate) struct ServerMcp {
    pub(crate) server_id: Uuid,
    pub(crate) name: String,
    pub(crate) agent_capable: bool,
    pub(crate) has_identity: bool,
    pub(crate) platform_paused: bool,
    pub(crate) mode: String,
    pub(crate) full_until: Option<Timestamp>,
    pub(crate) full_active: bool,
    /// The cloud roots as the JSON text of an array of strings.
    pub(crate) roots_json: String,
    pub(crate) updated_at: Option<Timestamp>,
    pub(crate) updated_by: Option<Uuid>,
}

/// The server `server_id` of `cluster_id` and its settings; `None` when there is no such server IN
/// THAT CLUSTER (another cluster's server and an unknown one are the same).
pub(crate) async fn server_mcp(
    db: &impl GenericClient,
    cluster_id: Uuid,
    server_id: Uuid,
    capability: &str,
) -> Result<Option<ServerMcp>, Error> {
    let row = db
        .query_opt(
            "SELECT s.id, s.name, \
                    COALESCE(s.agent_capabilities, '{}'::TEXT[]) @> ARRAY[$3]::TEXT[] AS agent_capable, \
                    s.identity_secret IS NOT NULL AS has_identity, \
                    COALESCE(s.platform_paused, FALSE) AS paused, \
                    COALESCE(ms.mode, 'off') AS mode, \
                    ms.full_until AS full_until, \
                    COALESCE(ms.full_until > now(), FALSE) AS full_active, \
                    COALESCE(ms.roots, '[]'::JSONB)::TEXT AS roots_json, \
                    ms.updated_at AS updated_at, ms.updated_by AS updated_by \
               FROM servers s LEFT JOIN server_mcp_settings ms ON ms.server_id = s.id \
              WHERE s.id = $2 AND s.cluster_id = $1",
            &[&cluster_id, &server_id, &capability],
        )
        .await?;
    Ok(row.map(|row| ServerMcp {
        server_id: row.get("id"),
        name: row.get("name"),
        agent_capable: row.get("agent_capable"),
        has_identity: row.get("has_identity"),
        platform_paused: row.get("paused"),
        mode: row.get("mode"),
        full_until: row.get("full_until"),
        full_active: row.get("full_active"),
        roots_json: row.get("roots_json"),
        updated_at: row.get("updated_at"),
        updated_by: row.get("updated_by"),
    }))
}

/// Writes the settings of a server: the mode, the time box of `full` (`None` clears it; the database's
/// clock) and, when `roots_json` is given, the cloud roots (`None` leaves them as they are).
pub(crate) async fn set_server_settings(
    db: &impl GenericClient,
    server_id: Uuid,
    mode: &str,
    full_for_secs: Option<i64>,
    roots_json: Option<&str>,
    updated_by: Uuid,
) -> Result<u64, Error> {
    let seconds = full_for_secs.map(|s| s as f64);
    db.execute(
        "INSERT INTO server_mcp_settings (server_id, mode, full_until, roots, updated_by, updated_at) \
         VALUES ($1, $2, \
                 CASE WHEN $3::DOUBLE PRECISION IS NULL THEN NULL \
                      ELSE now() + make_interval(secs => $3::DOUBLE PRECISION) END, \
                 COALESCE($4::TEXT::JSONB, '[]'::JSONB), $5, now()) \
         ON CONFLICT (server_id) DO UPDATE \
           SET mode = EXCLUDED.mode, full_until = EXCLUDED.full_until, \
               roots = CASE WHEN $4::TEXT IS NULL THEN server_mcp_settings.roots ELSE EXCLUDED.roots END, \
               updated_by = EXCLUDED.updated_by, updated_at = now()",
        &[&server_id, &mode, &seconds, &roots_json, &updated_by],
    )
    .await
}

/// The row of an ADMINISTRATIVE action: a normal `User` row (the actor is the signed-in person), with an
/// `Mcp*` action, which the retention keeps 180 days. Never carries a token.
pub(crate) struct AdminAuditRow<'a> {
    pub(crate) cluster_id: Uuid,
    pub(crate) actor_id: Uuid,
    pub(crate) action: &'a str,
    pub(crate) resource_type: &'a str,
    pub(crate) resource_id: Option<Uuid>,
    pub(crate) metadata_json: &'a str,
    pub(crate) ip: Option<&'a str>,
}

pub(crate) async fn insert_admin_audit_row(
    db: &impl GenericClient,
    row: &AdminAuditRow<'_>,
) -> Result<u64, Error> {
    db.execute(
        "INSERT INTO audit_log \
             (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
         VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, $6::TEXT::JSONB, $7)",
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

// VEZHA-25 A5: the list of the grants of a token (the listing of `/mcp`).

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
pub(crate) async fn list_grant_rows(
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
