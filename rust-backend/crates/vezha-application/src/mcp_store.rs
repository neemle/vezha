//! The MCP store port (VEZHA-29 S-RAW-3, the PILOT of the repository-port pattern of the raw-SQL removal): everything the MCP module
//! (`mcp/` of the backend: the access tokens of a cluster, what a token may reach, the per-server MCP settings, the audit rows of the
//! calls and of the administration) reads and writes, behind ONE port. Before this slice the module held its own statements in
//! `mcp/repo.rs` (26 literals, three of them with a spliced column list) on a `tokio_postgres::Client`; the adapter is
//! `vezha-adapter-postgres` (`PgMcpStore`, on the typed diesel DSL), the in-memory double is [`crate::testing::InMemoryMcpStore`], and
//! the contract suite [`crate::testing::port_contract_mcp_store`] runs against both.
//!
//! Classification (rulebook 201.1): Persistence, authoritative, and the gate of an access decision: a failed call is an error the caller
//! answers (the decision of a call is `Unavailable`, never "allowed"; the audit of a call is FAIL CLOSED: a call whose intent row cannot
//! be written is not performed). No method here reads a failure as a fact.
//!
//! Time is the DATABASE clock everywhere (`now()` in the adapter, the injected clock in the double): two replicas agree and a token
//! expires at the same instant for both. Nothing is cached: every call reads the current rows.
//!
//! | method | the fact or the change | before (a function of `mcp/repo.rs`) |
//! |---|---|---|
//! | [`McpStore::find_token_by_hash`] | the token a presented credential names, with `expired` and `revoked` decided by the database's clock | `find_token_by_hash` |
//! | [`McpStore::load_call_facts`] | everything the decision of ONE call reads, in ONE statement (one snapshot) | `load_call_facts` (a 17-column join of seven tables) |
//! | [`McpStore::touch_token`] | the use of a token (`last_used_at`, `last_used_ip`), at most once a minute unless the address changed | `touch_token` |
//! | [`McpStore::list_grant_rows`] | the servers a token holds a grant on, of the token's own cluster | `list_grant_rows` |
//! | [`McpStore::is_explicit_owner`], [`McpStore::explicit_role`] | the EXPLICIT owner / role of a user in a cluster (decision Q3) | `is_explicit_owner`, `explicit_role` |
//! | [`McpStore::set_agent_capabilities`] | the bounded capability set of an admitted Hello, only when it changed | `set_agent_capabilities` |
//! | [`McpStore::insert_audit_row`], [`McpStore::finish_audit_row`] | the intent row of a call and its outcome | `insert_audit_row`, `finish_audit_row` |
//! | [`McpStore::count_unfinished_calls_within`] | the gauge of calls whose end was never recorded, under a statement bound | `count_unfinished_calls_within` (a `SET LOCAL` transaction) |
//! | [`McpStore::list_tokens`], [`McpStore::list_grants`], [`McpStore::server_mcp`] | the administration's reads | `list_tokens`, `list_grants`, `server_mcp` |
//! | [`McpStore::mint_token`] | the mint, ONE unit: lock, cap, the servers, the audit row, the token, the grants | `lock_cluster_tokens` .. `insert_grant` inside the handler's transaction |
//! | [`McpStore::revoke_token`], [`McpStore::revoke_all_tokens`] | the revoke(s), ONE unit each, with the audit row | the same, in the handler |
//! | [`McpStore::change_server_settings`] | the settings of a server, ONE unit: lock, the current row, the decision, the audit rows, the write, the read back | the same, in the handler |
//!
//! The atomic operations are NAMED methods and the transaction is the adapter's (diesel-async's `transaction` takes an `AsyncFnOnce`,
//! so a generic unit of work cannot sit behind a trait object). What the handler DECIDES inside such a unit (the audit record built from
//! what the unit read, the verdict on the current settings) is a pure closure the port calls with what it read: the unit stays in the
//! adapter, the rules and the texts stay in the backend. A failed step is a [`StepError`] naming the step, so the handler can answer with
//! the text it always had for that step; the AUDIT step is told apart because the audit is fail closed (503, not 500).
//!
//! Rules every implementation keeps (the contract suite pins them against the double and the real adapter):
//!
//! * a token is stored with its hash and its prefix only; `expires_at` is the store's now plus the lifetime; [`McpStore::find_token_by_hash`]
//!   decides `expired` (`expires_at <= now`) and `revoked` by the store's clock, in the statement that finds it;
//! * [`McpStore::mint_token`] holds the per-cluster lock for the unit, refuses at the cap of ACTIVE tokens (not revoked, not expired) with
//!   [`MintOutcome::LimitReached`], refuses a server that is not one of the cluster's (or not there) with [`MintOutcome::ServerNotFound`],
//!   and in every refusal writes NOTHING (no token, no grant, no audit row); on success the audit row, the token and the grants are one unit;
//! * a grant is never stored for a server of ANOTHER cluster than the token's, whoever calls (the grant is an `INSERT .. SELECT` over the
//!   token's and the server's cluster: a mismatch is no row, and the mint answers `ServerNotFound` and rolls back);
//! * [`McpStore::revoke_token`] finds the token ONLY inside the cluster (another cluster's token and an unknown one are both
//!   [`RevokeOutcome::NotFound`]), a token that is already revoked is [`RevokeOutcome::AlreadyRevoked`] and writes no audit row (nothing
//!   changed), a revoke writes ONE audit row and sets `revoked_at`, `revoked_by` and the reason;
//! * [`McpStore::revoke_all_tokens`] revokes every token of the cluster that is not revoked (an expired one is among them), returns their
//!   ids in creation order and writes ONE audit row built from them;
//! * [`McpStore::load_call_facts`] answers `None` when the token row is gone (or its cluster is), and otherwise reads the token's flags, the
//!   minting user's standing marks, the explicit role (`Owner` when the cluster's owner is the minting user, else the member row), whether
//!   the cluster is hidden (its owner's account is deleted: a missing owner row is not "deleted"), the server and its marks, the token's grant
//!   on it, the server's MCP mode, whether `full_until` is still in the future, and the roots as the store prints them, all from one snapshot;
//!   absent facts are `None` / `false`;
//! * [`McpStore::touch_token`] writes only when the token was never used, was last used more than 60 seconds ago, or was last used from
//!   another address (`IS DISTINCT FROM`: a null address differs from a given one), and says how many rows it changed;
//! * [`McpStore::is_explicit_owner`] is true only for an owner or an `Owner` member of a cluster that is not hidden, whose account is present,
//!   not deleted, not blocked and not platform-paused; [`McpStore::explicit_role`] is `None` for a hidden cluster and, for everybody else, the
//!   owner's `Owner` or the member row's role as stored;
//! * [`McpStore::finish_audit_row`] changes ONLY an `McpCall` row of an MCP token that is still `started` (a second finish, a row that is not
//!   one, an unknown id are 0 rows), merging the patch into the metadata and recording the new status;
//! * [`McpStore::change_server_settings`] locks the server's settings for the unit, reads the server INSIDE the cluster (another cluster's
//!   server is [`SettingsOutcome::NotFound`]), hands it to the verdict, and on [`SettingsVerdict::Apply`] writes the audit rows first (no row,
//!   no change), then the settings (`full_until` is the store's now plus the seconds, `None` clears it; absent roots leave the stored ones) and
//!   reads the server back.

use std::time::Duration;

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::Timestamp;

use crate::repo::RepoError;

/// A token row found by the hash of what the client sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenRow {
    /// The token.
    pub id: Uuid,
    /// The cluster it belongs to.
    pub cluster_id: Uuid,
    /// The user who minted it (the user the token acts as).
    pub created_by: Uuid,
    /// Its name.
    pub name: String,
    /// `expires_at <= now`, by the store's clock, in the statement that found the row.
    pub expired: bool,
    /// `revoked_at IS NOT NULL`.
    pub revoked: bool,
}

/// Everything the decision of ONE call reads, from one snapshot (see [`McpStore::load_call_facts`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallFacts {
    /// The token itself, again, in the SAME snapshot as everything below: expired by the store's clock.
    pub token_expired: bool,
    /// The token is revoked.
    pub token_revoked: bool,
    /// The minting user's row is present.
    pub user_present: bool,
    /// The minting user's account is deleted.
    pub user_deleted: bool,
    /// The minting user's account is blocked.
    pub user_blocked: bool,
    /// The minting user's account is platform-paused.
    pub user_paused: bool,
    /// The minting user's EXPLICIT role in the token's cluster: `Owner` when `clusters.owner_id` names them, else their member row. Never
    /// derived: a platform admin without a row and a legacy grant holder have `None` (decision Q3).
    pub explicit_role: Option<String>,
    /// The cluster's owner is deleted: the cluster is hidden from its members (VEZHA-81).
    pub cluster_hidden: bool,
    /// The server exists, and the cluster it belongs to.
    pub server_cluster: Option<Uuid>,
    /// The server is paused by the platform.
    pub server_paused: bool,
    /// `servers.identity_secret` is present AND not empty (QA-A3-09: a secret of zero bytes is no secret).
    pub server_has_identity: bool,
    /// The capabilities the server's agent reported.
    pub server_capabilities: Vec<String>,
    /// The token's grant on the server: its level.
    pub grant_level: Option<String>,
    /// The reserved approval flag of that grant.
    pub grant_requires_approval: bool,
    /// The server's MCP mode (no row means `None`, which the caller reads as `off`).
    pub mode: Option<String>,
    /// `full_until` is still in the future (the store's clock).
    pub full_active: bool,
    /// The cloud roots as the JSON text of an array of strings.
    pub roots_json: Option<String>,
}

/// The token to insert. `hash` is the SHA-256 of the plain token; the plain token never gets here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewToken {
    /// The new token's id.
    pub id: Uuid,
    /// Its cluster.
    pub cluster_id: Uuid,
    /// The minting user.
    pub created_by: Uuid,
    /// Its name.
    pub name: String,
    /// The first characters of the plain token (shown in the list).
    pub prefix: String,
    /// The hash of the plain token.
    pub hash: Vec<u8>,
    /// The lifetime in seconds: `expires_at` is the store's now plus this.
    pub ttl_secs: i64,
}

/// One line of the token list. Never the token and never its hash: the prefix only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenListItem {
    /// The token.
    pub id: Uuid,
    /// Its name.
    pub name: String,
    /// The prefix of the plain token.
    pub prefix: String,
    /// The minting user.
    pub created_by: Uuid,
    /// When it was minted.
    pub created_at: Timestamp,
    /// When it expires.
    pub expires_at: Timestamp,
    /// When it was revoked.
    pub revoked_at: Option<Timestamp>,
    /// When it was last used.
    pub last_used_at: Option<Timestamp>,
    /// From where it was last used.
    pub last_used_ip: Option<String>,
}

/// The token a route names, found only inside the cluster of the route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenBrief {
    /// Its name.
    pub name: String,
    /// It is revoked.
    pub revoked: bool,
}

/// One grant: `(token, server, level)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    /// The token.
    pub token_id: Uuid,
    /// The server.
    pub server_id: Uuid,
    /// The level (`read` or `full`).
    pub level: String,
}

/// One server a token holds a grant on, with what the listing needs to decide and to show.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantRow {
    /// The server.
    pub server_id: Uuid,
    /// Its name.
    pub name: String,
    /// Its host name.
    pub hostname: Option<String>,
    /// Its operating system.
    pub os: Option<String>,
    /// The grant's level.
    pub grant_level: String,
    /// The reserved approval flag.
    pub requires_approval: bool,
    /// The server's MCP mode, when it has a settings row.
    pub mode: Option<String>,
    /// `full_until` is still in the future.
    pub full_active: bool,
}

/// One server of a cluster with its MCP settings (no row of settings means mode `off`, no roots).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerMcp {
    /// The server.
    pub server_id: Uuid,
    /// Its name.
    pub name: String,
    /// The agent reported the capability the caller asked about.
    pub agent_capable: bool,
    /// `identity_secret IS NOT NULL` (the administration's reading: an empty secret counts, unlike the decision's).
    pub has_identity: bool,
    /// Paused by the platform.
    pub platform_paused: bool,
    /// The mode (`off` when there is no row).
    pub mode: String,
    /// The end of the time box of `full`.
    pub full_until: Option<Timestamp>,
    /// `full_until` is still in the future.
    pub full_active: bool,
    /// The cloud roots as the JSON text of an array of strings (`[]` when there is no row).
    pub roots_json: String,
    /// When the settings were last written.
    pub updated_at: Option<Timestamp>,
    /// By whom.
    pub updated_by: Option<Uuid>,
}

/// The audit row of an MCP CALL: `actor_type` is `McpToken` and `actor_id` the minting user.
#[derive(Clone, Copy, Debug)]
pub struct AuditRow<'a> {
    /// The cluster.
    pub cluster_id: Uuid,
    /// The minting user.
    pub actor_id: Uuid,
    /// The action (`McpCall`).
    pub action: &'a str,
    /// `Server` or `Cluster`.
    pub resource_type: &'a str,
    /// The server (or the cluster).
    pub resource_id: Option<Uuid>,
    /// The status the metadata carries (`started`, `ok`, `denied`, ..): the store reads it back as `metadata->>'status'`, so the caller
    /// says it ONCE here and the metadata must say the same (the contract suite pins that the unfinished-call gauge sees it).
    pub status: &'a str,
    /// The metadata as a JSON object text, built by the caller (it has no field for content).
    pub metadata_json: &'a str,
    /// The cleaned client address.
    pub ip: Option<&'a str>,
}

/// The audit row of an ADMINISTRATIVE action: a normal `User` row (the actor is the signed-in person) with an `Mcp*` action. Owned,
/// because a unit builds it from what it read (see [`McpStore::revoke_token`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminAuditRow {
    /// The cluster.
    pub cluster_id: Uuid,
    /// The signed-in person.
    pub actor_id: Uuid,
    /// The action (`McpTokenCreate`, ..).
    pub action: String,
    /// `McpToken`, `Cluster` or `Server`.
    pub resource_type: String,
    /// The target.
    pub resource_id: Option<Uuid>,
    /// The metadata as a JSON object text (ids, names and counts, never a token).
    pub metadata_json: String,
    /// The client address.
    pub ip: Option<String>,
}

/// The step of a unit of work that failed, so the handler can answer with the text it has always had for that step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The unit could not be started (no connection, `BEGIN` failed).
    Begin,
    /// The advisory lock of the cluster's tokens or of the server's settings.
    Lock,
    /// The count of the cluster's active tokens.
    CountActive,
    /// The count of the servers of the grant.
    CountServers,
    /// The read of the token a route names.
    LoadToken,
    /// The read of the cluster's unrevoked tokens.
    ListUnrevoked,
    /// The read of the server's current settings.
    LoadServer,
    /// The AUDIT row (fail closed: the handler answers 503, not 500).
    Audit,
    /// The insert of the token.
    InsertToken,
    /// The insert of a grant.
    InsertGrant,
    /// The revoke of one token.
    Revoke,
    /// The revoke of every token of the cluster.
    RevokeAll,
    /// The write of the settings.
    WriteSettings,
    /// The read of the settings after the write.
    ReadBack,
    /// The commit.
    Commit,
}

/// A unit of work that failed at a step, with the store's error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepError {
    /// Where it failed.
    pub step: Step,
    /// Why.
    pub error: RepoError,
}

impl std::fmt::Display for StepError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.step, self.error)
    }
}

impl std::error::Error for StepError {}

/// The mint of a token: the token, the servers of its grants (level `read`, no approval), the cap, the audit row.
#[derive(Clone, Copy, Debug)]
pub struct MintToken<'a> {
    /// The token to store.
    pub token: &'a NewToken,
    /// The servers to grant it (distinct, validated by the caller).
    pub servers: &'a [Uuid],
    /// At most this many ACTIVE tokens may exist in the cluster after the mint (the mint is refused when there are already this many).
    pub max_active: i64,
    /// The audit row of the mint.
    pub audit: &'a AdminAuditRow,
}

/// The answer of [`McpStore::mint_token`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MintOutcome {
    /// Stored (with its audit row and its grants); the token expires then.
    Minted(Timestamp),
    /// The cluster already holds `max_active` active tokens: nothing was written.
    LimitReached,
    /// A server of the grant is not one of the cluster's (or is not there): nothing was written.
    ServerNotFound,
}

/// The answer of [`McpStore::revoke_token`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevokeOutcome {
    /// Revoked, with one audit row.
    Revoked,
    /// It was revoked already: nothing was written.
    AlreadyRevoked,
    /// No such token in this cluster.
    NotFound,
}

/// What the handler decides about a change of the settings once it has seen the current ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingsVerdict {
    /// Refuse: nothing is written (the handler knows why: it built the verdict from the same input).
    Refuse,
    /// Write: the audit rows (in this order), then the settings.
    Apply {
        /// The audit rows to write first.
        audits: Vec<AdminAuditRow>,
        /// The new mode.
        mode: String,
        /// The time box of `full` in seconds (`None` clears `full_until`).
        full_for_secs: Option<i64>,
        /// The new roots as a JSON array text; `None` leaves the stored ones.
        roots_json: Option<String>,
        /// The signed-in person (`updated_by`).
        updated_by: Uuid,
    },
}

/// The answer of [`McpStore::change_server_settings`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingsOutcome {
    /// No such server IN THIS CLUSTER.
    NotFound,
    /// The verdict was [`SettingsVerdict::Refuse`]: nothing was written.
    Refused,
    /// Written; the server as read back.
    Changed(ServerMcp),
}

/// The pure decision of a unit that revokes one token: the audit row, from the token as the unit read it.
pub type RevokeAudit<'a> = &'a (dyn Fn(&TokenBrief) -> AdminAuditRow + Send + Sync);
/// The pure decision of a unit that revokes every token: the audit row, from the ids the unit found.
pub type RevokeAllAudit<'a> = &'a (dyn Fn(&[Uuid]) -> AdminAuditRow + Send + Sync);
/// The pure decision of a unit that changes the settings: the verdict, from the settings as the unit read them (under the lock).
pub type SettingsDecide<'a> = &'a (dyn Fn(&ServerMcp) -> SettingsVerdict + Send + Sync);

/// The MCP module's store.
#[async_trait]
pub trait McpStore: Send + Sync {
    /// The token whose hash is `hash`; `None` when there is none.
    async fn find_token_by_hash(&self, hash: &[u8]) -> Result<Option<TokenRow>, RepoError>;

    /// The facts the decision of a call reads; `None` when the token row (or its cluster) is gone.
    async fn load_call_facts(
        &self,
        token: Uuid,
        server: Uuid,
    ) -> Result<Option<CallFacts>, RepoError>;

    /// Records the use of the token; returns the rows changed (0: used within the minute from the same address).
    async fn touch_token(&self, token: Uuid, ip: Option<&str>) -> Result<u64, RepoError>;

    /// The grants of `token` on servers of its own cluster, by server name then id, at most `limit`.
    async fn list_grant_rows(&self, token: Uuid, limit: i64) -> Result<Vec<GrantRow>, RepoError>;

    /// Is `user` an EXPLICIT owner of `cluster` (and in good standing)?
    async fn is_explicit_owner(&self, cluster: Uuid, user: Uuid) -> Result<bool, RepoError>;

    /// The EXPLICIT role of `user` in `cluster`; `None` for everybody else and for everybody when the cluster is hidden.
    async fn explicit_role(&self, cluster: Uuid, user: Uuid) -> Result<Option<String>, RepoError>;

    /// Stores the bounded capability set of `server`, only when it CHANGED; returns the rows changed.
    async fn set_agent_capabilities(
        &self,
        server: Uuid,
        capabilities: &[String],
    ) -> Result<u64, RepoError>;

    /// Writes the audit row of a call; returns its id.
    async fn insert_audit_row(&self, row: &AuditRow<'_>) -> Result<Uuid, RepoError>;

    /// Records the outcome of a call on its intent row: `status` is the new status and `patch_json` the JSON object merged into the
    /// metadata; only an `McpCall` row of an MCP token that is still `started` changes. Returns the rows changed.
    async fn finish_audit_row(
        &self,
        id: Uuid,
        status: &str,
        patch_json: &str,
    ) -> Result<u64, RepoError>;

    /// How many `McpCall` rows are still `started`, older than `older_than_secs` and no older than `window_secs`, with the statement
    /// bounded to `limit` by the SERVER (a `SET LOCAL statement_timeout` of its own transaction: it ends with it). A statement that runs out of time is
    /// [`RepoError::Timeout`]. A `limit` below a millisecond is one millisecond.
    async fn count_unfinished_calls_within(
        &self,
        older_than_secs: i64,
        window_secs: i64,
        limit: Duration,
    ) -> Result<i64, RepoError>;

    /// The tokens of `cluster`, newest first (then by id).
    async fn list_tokens(&self, cluster: Uuid) -> Result<Vec<TokenListItem>, RepoError>;

    /// The grants of every token of `cluster`, by token then server.
    async fn list_grants(&self, cluster: Uuid) -> Result<Vec<Grant>, RepoError>;

    /// The server `server` of `cluster` and its settings; `None` when there is no such server IN THAT CLUSTER. `capability` is the
    /// capability `agent_capable` is asked about.
    async fn server_mcp(
        &self,
        cluster: Uuid,
        server: Uuid,
        capability: &str,
    ) -> Result<Option<ServerMcp>, RepoError>;

    /// Mints a token: ONE unit (see the module comment).
    async fn mint_token(&self, mint: MintToken<'_>) -> Result<MintOutcome, StepError>;

    /// Revokes one token of `cluster`: ONE unit. `audit` builds the audit row from the token the unit found.
    async fn revoke_token(
        &self,
        cluster: Uuid,
        token: Uuid,
        revoked_by: Uuid,
        reason: &str,
        audit: RevokeAudit<'_>,
    ) -> Result<RevokeOutcome, StepError>;

    /// Revokes every unrevoked token of `cluster`: ONE unit; returns their ids in creation order. `audit` builds the audit row from them.
    async fn revoke_all_tokens(
        &self,
        cluster: Uuid,
        revoked_by: Uuid,
        reason: &str,
        audit: RevokeAllAudit<'_>,
    ) -> Result<Vec<Uuid>, StepError>;

    /// Changes the MCP settings of `server` of `cluster`: ONE unit. `decide` sees the settings as read under the lock.
    async fn change_server_settings(
        &self,
        cluster: Uuid,
        server: Uuid,
        capability: &str,
        decide: SettingsDecide<'_>,
    ) -> Result<SettingsOutcome, StepError>;
}
