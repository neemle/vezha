//! The agent runtime port (VEZHA-29 S-RAW-7): what the agent side of the backend (`grpc_modes`: the hello, the policy of a stream, the
//! frames; the enrolment's bootstrap tokens and certificate authority; the forwarded client certificate) reads and writes in the
//! business database, behind ONE port. Before this slice those were 18 statements in `grpc_modes/{agent_frames, agent_stream, policy,
//! runtime_state}.rs`, `ip_stick.rs`, `client_cert_header.rs` and `ca.rs` on a `tokio_postgres::Client` of the in-tree pool; the adapter
//! is `vezha-adapter-postgres` (`PgAgentRuntime`, typed DSL, a pool of its own), the in-memory double is
//! [`crate::testing::InMemoryAgentRuntime`] and the contract suite [`crate::testing::port_contract_agent_runtime`] runs against both.
//!
//! Classification (rulebook 201.1): Persistence, authoritative, and the GATE of an agent's access: the identity of a hello, the policy of a
//! stream, the bootstrap token of an enrolment and the revocation of a certificate are all decisions on what these methods read. **No
//! method here turns a failure into a fact**: a failed read is an `Err`, never `None`, `false` or an empty list. The callers decide what
//! an error means (a hello is refused with the fixed database failure, a stream keeps going until its next refresh, a forwarded
//! certificate in `enforce` is refused), and not one of them reads an error as "allowed".
//!
//! | method | before |
//! |---|---|
//! | [`AgentRuntime::policy_row`] | `policy.rs:152` the server row joined with its cluster and the owner's account (the per-hello and per-refresh read) |
//! | [`AgentRuntime::licence_facts`] | `policy.rs:261` ALL the licence assignments of the server with the database's `CURRENT_DATE` |
//! | [`AgentRuntime::geo_rules`] | `policy.rs:365, 373` the owner's geo blocks, then the global blocks the ingress enforces |
//! | `PolicyRow::ip_mismatch_policy` | `policy.rs:466` `app_users.ip_mismatch_policy` of the owner: a statement of its own in S-RAW-7, a column of the policy row since S-RAW-7b |
//! | [`AgentRuntime::pin_address`] | `ip_stick.rs:73, 83` the pin statement and, when it wrote nothing, the read of what stands |
//! | [`AgentRuntime::record_hello`] | `agent_stream.rs:199` the hello's facts and `last_seen_at` |
//! | [`AgentRuntime::touch_last_seen`] | `agent_frames.rs:410` HOT: `last_seen_at` of a stream that proved it is alive (bounded rate, per stream) |
//! | [`AgentRuntime::issue_bootstrap_token`], [`take_bootstrap_token`](AgentRuntime::take_bootstrap_token), [`restore_bootstrap_token`](AgentRuntime::restore_bootstrap_token) | `runtime_state.rs:312, 361, 391` the bootstrap tokens |
//! | [`AgentRuntime::load_ca`], [`insert_ca`](AgentRuntime::insert_ca) | `ca.rs:63, 81` the certificate authority |
//! | [`AgentRuntime::cert_revoked`], [`revoke_cert`](AgentRuntime::revoke_cert) | `client_cert_header.rs:741, 760` the revoked agent certificates |
//!
//! Time is the DATABASE clock everywhere (`now()` in the adapter, the injected clock in the double): two replicas agree on when a bootstrap
//! token expires and a licence's day.
//!
//! **What the single statement of [`AgentRuntime::issue_bootstrap_token`] guaranteed.** The old statement was
//! `WITH cleanup AS (DELETE .. WHERE server_id = $2 AND expires_at <= now() RETURNING 1) INSERT INTO bootstrap_tokens ..`: the server's
//! expired rows go and the new one comes, all or nothing in one statement. The adapter runs the two as ONE transaction, the cleanup first:
//! a failing insert (a hash that exists, a server that is gone) rolls the cleanup back, as the single statement did; the difference is that
//! a concurrent issue for the same server may see the cleanup's snapshot at a different instant, which can only change WHICH of several
//! expired rows each deleted, never what stands afterwards (the live rows, the new one).
//!
//! Rules every implementation keeps (the contract suite pins them):
//!
//! * [`AgentRuntime::take_bootstrap_token`] is the ONE statement that takes a token: of any number of concurrent callers that present the
//!   same (hash, server) at once exactly ONE gets the session; an unknown, other-server's or expired token (`expires_at <= now`) is `None`
//!   and an expired row stays where it is;
//! * [`AgentRuntime::restore_bootstrap_token`] puts a taken token back with its ORIGINAL expiry, only while that is still in the future by
//!   the store's clock, never over a row that is present, and answers whether it wrote;
//! * [`AgentRuntime::pin_address`] writes only when the row has to change (stick mode on and another address stored, or stick mode off
//!   and no address stored) and answers what STANDS afterwards: the row it wrote, or a fresh read of the row when it wrote nothing; an
//!   unknown server is `None`;
//! * [`AgentRuntime::record_hello`] keeps `arch` and `last_ip` when the hello gave none, writes the version and `has_gui` as given and
//!   stamps `last_seen_at` with the store's now; an unknown server changes nothing and is not an error;
//! * [`AgentRuntime::licence_facts`] is `None` only for a server with no assignment at all;
//! * [`AgentRuntime::geo_rules`] is the owner's blocks followed by the global blocks of the types `Ingress` and `Total` (never
//!   `Business`), and is an error when either table cannot be read: the caller must not read that as "no rules";
//! * [`AgentRuntime::cert_revoked`] compares the serial as given (the caller normalises it); [`AgentRuntime::revoke_cert`] is idempotent
//!   and keeps the FIRST reason (`true` only when it wrote the row).

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::access::OwnerStanding;
use vezha_domain::datetime::Timestamp;
use vezha_domain::ip_stick::PinState;
use vezha_domain::policy::{GeoRule, LicenceFacts};

use crate::repo::RepoError;

/// What the policy of a stream reads of its server, its cluster and the owner's account in one statement (one snapshot).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyRow {
    /// `servers.platform_paused`.
    pub platform_paused: bool,
    /// `servers.pinned_ip` (the empty text for none).
    pub pinned_ip: String,
    /// `servers.ip_stick_mode`.
    pub ip_stick_mode: bool,
    /// `servers.ingest_mode` as stored.
    pub ingest_mode: String,
    /// The owner of the cluster.
    pub owner_id: Uuid,
    /// `clusters.enabled_collectors_json` as stored.
    pub enabled_collectors_json: Option<String>,
    /// The owner's standing (a missing account row is `Missing`).
    pub owner: OwnerStanding,
    /// The owner's `app_users.ip_mismatch_policy` as stored, read by the SAME statement as the standing (VEZHA-29 S-RAW-7b, QF-5 of the
    /// S-RAW-7 QA: a statement and a pool checkout less on every hello and every 30 s refresh; the agent is told the policy in every
    /// Welcome and PolicyUpdate, so it is read every time). `None` only when the owner has no account row. A row whose stored value is
    /// NULL is NOT `None`: the read is an error (the old statement's read as a text failed on it, and the hello fails closed).
    pub ip_mismatch_policy: Option<String>,
}

/// What a hello records of its agent (the caller has bounded and cleaned the texts).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelloRecord {
    /// `servers.agent_version` (written as given, NULL for none).
    pub agent_version: Option<String>,
    /// `servers.arch`; `None` keeps the stored value.
    pub arch: Option<String>,
    /// `servers.last_ip`; `None` keeps the stored value.
    pub last_ip: Option<String>,
    /// `servers.has_gui`.
    pub has_gui: bool,
}

/// A bootstrap token that was taken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootstrapGrant {
    /// The server the token was issued for.
    pub server_id: Uuid,
    /// When the token would have expired (the original instant, given back by a restore).
    pub expires_at: Timestamp,
}

/// The certificate authority as stored (PEM).
#[derive(Clone, PartialEq, Eq)]
pub struct CaRow {
    /// The certificate.
    pub cert_pem: String,
    /// The private key.
    pub key_pem: String,
}

impl std::fmt::Debug for CaRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // the key is never printed
        f.debug_struct("CaRow").finish_non_exhaustive()
    }
}

/// The agent runtime of the business database.
#[async_trait]
pub trait AgentRuntime: Send + Sync {
    /// The policy row of a server (with the owner's standing and mismatch policy); `None` when there is no such server (or its cluster).
    async fn policy_row(&self, server: Uuid) -> Result<Option<PolicyRow>, RepoError>;

    /// All the licence assignments of a server with the database's today; `None` for a server with none.
    async fn licence_facts(&self, server: Uuid) -> Result<Option<LicenceFacts>, RepoError>;

    /// The geo rules that apply to an owner's hello (see the module rules); an error when a table cannot be read.
    async fn geo_rules(&self, owner: Uuid) -> Result<Vec<GeoRule>, RepoError>;

    /// Pins `address` (the text of an effective client address) when the row has to change; answers what stands afterwards.
    async fn pin_address(&self, server: Uuid, address: &str)
    -> Result<Option<PinState>, RepoError>;

    /// Records what a hello says of its agent and stamps `last_seen_at`.
    async fn record_hello(&self, server: Uuid, record: HelloRecord) -> Result<(), RepoError>;

    /// HOT: stamps `last_seen_at` of a server with the store's now. Bounded by the CALLER (a dropped call gives up its connection).
    async fn touch_last_seen(&self, server: Uuid) -> Result<(), RepoError>;

    /// Is the store holding off after a failed connect? A caller that does not need an answer asks this first and does not call.
    fn backing_off(&self) -> bool;

    /// Stores the hash of a new bootstrap token valid for `ttl_minutes` of the store's clock and drops the server's expired ones.
    async fn issue_bootstrap_token(
        &self,
        hash: Vec<u8>,
        server: Uuid,
        ttl_minutes: i32,
    ) -> Result<(), RepoError>;

    /// Takes a bootstrap token: of concurrent callers exactly one gets `Some`.
    async fn take_bootstrap_token(
        &self,
        hash: Vec<u8>,
        server: Uuid,
    ) -> Result<Option<BootstrapGrant>, RepoError>;

    /// Gives a taken token back with its original expiry; `true` when it wrote the row.
    async fn restore_bootstrap_token(
        &self,
        hash: Vec<u8>,
        server: Uuid,
        expires_at: Timestamp,
    ) -> Result<bool, RepoError>;

    /// The stored certificate authority, `None` before the first start seeded it.
    async fn load_ca(&self) -> Result<Option<CaRow>, RepoError>;

    /// Stores the certificate authority unless one is stored; `true` when this call stored it.
    async fn insert_ca(&self, cert_pem: &str, key_pem: &str) -> Result<bool, RepoError>;

    /// Is the serial of an agent certificate revoked?
    async fn cert_revoked(&self, serial_hex: &str) -> Result<bool, RepoError>;

    /// Revokes a serial (idempotent, the first reason stays); `true` when this call wrote the row.
    async fn revoke_cert(
        &self,
        serial_hex: &str,
        server: Option<Uuid>,
        reason: &str,
    ) -> Result<bool, RepoError>;
}
