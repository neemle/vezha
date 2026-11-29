//! The authorisation of an MCP call (VEZHA-25 A3): who is calling, and whether this call may run NOW.
//!
//! Everything is derived LIVE at EVERY call and nothing is cached: a token that was revoked, expired,
//! whose minting user was blocked, paused, deleted, removed from the cluster or demoted, whose server
//! moved to another cluster, whose server mode went to `off`, or whose licence ran out, is refused at
//! the NEXT call with a stable code ([`Denial`]). The facts are read in ONE statement
//! (`repo::load_call_facts`, one snapshot), then [`decide`], a pure function of those facts, applies
//! the rules in a fixed order; a plain-tier test can drive every clause without a database.
//!
//! The rules, in order (the first that fails is the answer):
//!
//! 1. the token is not revoked and not expired (the database's clock);
//! 2. the minting user is in good standing: present, not deleted, not blocked, not platform-paused;
//! 3. the minting user's EXPLICIT role in the token's cluster is at least what the tool needs (`Admin`
//!    for `read`, `Owner` for `full`). "Explicit" is decision Q3: the owner of the cluster, or a
//!    `cluster_members` row. A platform admin who is not a member and a holder of a legacy
//!    `cluster_access_grants` row rank as Owner on every other gate and have NO role here;
//! 4. the server exists AND belongs to the token's cluster (another cluster's server answers as an
//!    unknown one: no oracle);
//! 5. the token has a grant on the server at least at the tool's level, not marked `requires_approval`
//!    (reserved for the exec wave: refused until the approval flow exists);
//! 6. the server's mode is at least the tool's level (`full` only while `full_until` is in the future);
//! 7. the platform has not paused the server;
//! 8. the server has an identity secret (decision Q5: a server admitted on its id alone is refused);
//! 9. the agent advertised the capability the tool needs (`mcp_fs_v1` for the file tools);
//! 10. the server's effective licence is 720 or Total (decision Q4: the tier BR-004 documents for
//!     remote control; read per call with `try_effective_license_level`, fail closed when it cannot be
//!     read, its own refusal text; the terminal gate `require_remote_session_allowed` is NOT changed:
//!     it still admits any level, recorded as a residual in TESTING.md).
//!
//! The entry point of the endpoint is [`authorize_call`]: it also applies the switch (`MCP_ENABLED`),
//! the global brake on credentials that are not tokens and the per-token rate limit, and records the
//! use of the token.

use std::time::Instant;

use axum::http::StatusCode;
use uuid::Uuid;

use super::capabilities::{self, CAP_MCP_FS_V1};
use super::limits::Retry;
use super::repo::{CallFacts, Db, TokenRow};
use super::token;
use crate::{ApiError, AppState, error_chain};
use vezha_domain::access::cluster_role_rank;

/// What a tool does to a host. An enum with an explicit value per level, never a wildcard: a new
/// tool family needs a new variant and new grants. Ordered: `Read` < `Full`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Level {
    Read,
    Full,
}

impl Level {
    #[cfg_attr(not(test), allow(dead_code))] // the tests pin the spelling; the database stores it through `Level::parse`
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Level::Read => "read",
            Level::Full => "full",
        }
    }

    /// The level a stored text names; an unknown text is NO level (never a default).
    pub(crate) fn parse(text: &str) -> Option<Level> {
        match text {
            "read" => Some(Level::Read),
            "full" => Some(Level::Full),
            _ => None,
        }
    }

    /// The lowest cluster role whose holder may use a tool of this level: `Admin` for reading (the
    /// rule of the container logs, VEZHA-141: the data is as sensitive), `Owner` for `full`.
    pub(crate) const fn min_role(self) -> &'static str {
        match self {
            Level::Read => "Admin",
            Level::Full => "Owner",
        }
    }
}

/// The per-server switch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    Off,
    Read,
    Full,
}

impl Mode {
    /// A stored text; an unknown one (the CHECK of the table forbids it) reads as `Off`.
    pub(crate) fn parse(text: Option<&str>) -> Mode {
        match text {
            Some("read") => Mode::Read,
            Some("full") => Mode::Full,
            _ => Mode::Off,
        }
    }
}

/// What a tool needs: its level and, when it has one, the capability of the agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Requirement {
    pub(crate) level: Level,
    pub(crate) capability: Option<&'static str>,
}

/// `list_dir`, `stat` and `read_file`: read level, and an agent that answers the file commands.
pub(crate) const FS_READ: Requirement = Requirement {
    level: Level::Read,
    capability: Some(CAP_MCP_FS_V1),
};

/// Why a call was refused. The variants are stable: each has a code (`codes.rs`, family `0x0010`), a
/// reason word and a status; the JSON-RPC layer of A5 carries the reason word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Denial {
    Disabled,
    InvalidToken,
    TokenExpired,
    TokenRevoked,
    UserInactive,
    NotAMember,
    RoleTooLow,
    ServerNotFound,
    NotGranted,
    ApprovalRequired,
    ModeOff,
    ModeTooLow,
    FullExpired,
    ServerPaused,
    IdentityMissing,
    AgentIncapable,
    LicenceInsufficient,
    LicenceUnavailable,
    RateLimited(Retry),
    Unavailable,
}

impl Denial {
    pub(crate) const fn code(self) -> u64 {
        use crate::codes::*;
        match self {
            Denial::Disabled => ERR_MCP_DISABLED,
            Denial::InvalidToken => ERR_MCP_INVALID_TOKEN,
            Denial::TokenExpired => ERR_MCP_TOKEN_EXPIRED,
            Denial::TokenRevoked => ERR_MCP_TOKEN_REVOKED,
            Denial::UserInactive => ERR_MCP_USER_INACTIVE,
            Denial::NotAMember => ERR_MCP_NOT_A_MEMBER,
            Denial::RoleTooLow => ERR_MCP_ROLE_TOO_LOW,
            Denial::ServerNotFound => ERR_MCP_SERVER_NOT_FOUND,
            Denial::NotGranted => ERR_MCP_NOT_GRANTED,
            Denial::ApprovalRequired => ERR_MCP_APPROVAL_REQUIRED,
            Denial::ModeOff => ERR_MCP_MODE_OFF,
            Denial::ModeTooLow => ERR_MCP_MODE_TOO_LOW,
            Denial::FullExpired => ERR_MCP_FULL_EXPIRED,
            Denial::ServerPaused => ERR_MCP_SERVER_PAUSED,
            Denial::IdentityMissing => ERR_MCP_IDENTITY_MISSING,
            Denial::AgentIncapable => ERR_MCP_AGENT_INCAPABLE,
            Denial::LicenceInsufficient => ERR_MCP_LICENCE_INSUFFICIENT,
            Denial::LicenceUnavailable => ERR_MCP_LICENCE_UNAVAILABLE,
            Denial::RateLimited(_) => ERR_MCP_RATE_LIMITED,
            Denial::Unavailable => ERR_MCP_UNAVAILABLE,
        }
    }

    /// The stable word of the refusal (what the audit row stores and a client may switch on).
    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Denial::Disabled => "mcp_disabled",
            Denial::InvalidToken => "invalid_token",
            Denial::TokenExpired => "token_expired",
            Denial::TokenRevoked => "token_revoked",
            Denial::UserInactive => "user_inactive",
            Denial::NotAMember => "not_a_member",
            Denial::RoleTooLow => "role_too_low",
            Denial::ServerNotFound => "server_not_found",
            Denial::NotGranted => "not_granted",
            Denial::ApprovalRequired => "approval_required",
            Denial::ModeOff => "mode_off",
            Denial::ModeTooLow => "mode_too_low",
            Denial::FullExpired => "full_expired",
            Denial::ServerPaused => "server_paused",
            Denial::IdentityMissing => "identity_missing",
            Denial::AgentIncapable => "agent_incapable",
            Denial::LicenceInsufficient => "licence_insufficient",
            Denial::LicenceUnavailable => "licence_unavailable",
            Denial::RateLimited(_) => "rate_limited",
            Denial::Unavailable => "unavailable",
        }
    }

    pub(crate) const fn status(self) -> StatusCode {
        match self {
            Denial::Disabled | Denial::ServerNotFound => StatusCode::NOT_FOUND,
            Denial::InvalidToken | Denial::TokenExpired | Denial::TokenRevoked => {
                StatusCode::UNAUTHORIZED
            }
            Denial::AgentIncapable => StatusCode::CONFLICT,
            Denial::RateLimited(_) => StatusCode::TOO_MANY_REQUESTS,
            Denial::LicenceUnavailable | Denial::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::FORBIDDEN,
        }
    }

    /// The fixed text of the refusal: it names the rule, never an id, a role or a path of the caller.
    pub(crate) const fn text(self) -> &'static str {
        match self {
            Denial::Disabled => "MCP is not enabled",
            Denial::InvalidToken => "invalid MCP token",
            Denial::TokenExpired => "the MCP token has expired",
            Denial::TokenRevoked => "the MCP token has been revoked",
            Denial::UserInactive => "the account that minted this token is not in good standing",
            Denial::NotAMember => {
                "the account that minted this token is not a member of the cluster"
            }
            Denial::RoleTooLow => {
                "the account that minted this token has too low a role for this tool"
            }
            Denial::ServerNotFound => "server not found",
            Denial::NotGranted => "the token has no grant of this level on the server",
            Denial::ApprovalRequired => "this grant needs an approval, which is not available",
            Denial::ModeOff => "MCP access is switched off on this server",
            Denial::ModeTooLow => "the MCP mode of this server does not allow this tool",
            Denial::FullExpired => "the full-access period of this server has ended",
            Denial::ServerPaused => "the server is paused by the platform",
            Denial::IdentityMissing => {
                "the server has no identity secret; re-enrol it before using MCP"
            }
            Denial::AgentIncapable => "the agent of this server does not support this tool",
            Denial::LicenceInsufficient => {
                "MCP access needs a license of level 720 or Total on this server"
            }
            Denial::LicenceUnavailable => "the license of the server could not be read",
            Denial::RateLimited(_) => "too many requests",
            Denial::Unavailable => "MCP is temporarily unavailable",
        }
    }

    /// The refusal as the REST answer of the platform (the envelope `{code, error}`).
    pub(crate) fn into_api_error(self) -> ApiError {
        ApiError {
            status: self.status(),
            code: self.code(),
            message: self.text().to_string(),
            retry_after: match self {
                Denial::RateLimited(retry) => Some(retry.after_secs),
                _ => None,
            },
        }
    }
}

/// A call that is allowed, with what the endpoint needs to carry it out and to audit it.
///
/// TL-A3-01: "authorise before perform" is a property of the TYPES. The fields are PRIVATE to this module
/// and the only constructor is [`decide`] (the pure function of the rules), so a `Granted` exists only
/// for a call that the rules allowed; the rest of the crate reads it through the accessors. The next
/// step, [`super::audit::begin_call`], takes a `&Granted` and mints the `Permit` that the executor of a
/// tool needs, so the chain `authorize_call` (a `Granted`) -> `begin_call` (a `Permit`, the intent row
/// written) -> the agent call is the only way to a call, and the compiler enforces it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Granted {
    token_id: Uuid,
    token_name: String,
    cluster_id: Uuid,
    minting_user: Uuid,
    server_id: Uuid,
    /// The grant's level (at least the tool's) and the server's effective mode.
    grant: Level,
    mode: Mode,
    /// The cloud roots of the server (a JSON text), sent with EVERY file command.
    roots_json: Option<String>,
}

impl Granted {
    pub(crate) fn token_id(&self) -> Uuid {
        self.token_id
    }
    pub(crate) fn token_name(&self) -> &str {
        &self.token_name
    }
    pub(crate) fn cluster_id(&self) -> Uuid {
        self.cluster_id
    }
    /// The user the token acts as.
    pub(crate) fn minting_user(&self) -> Uuid {
        self.minting_user
    }
    pub(crate) fn server_id(&self) -> Uuid {
        self.server_id
    }
    /// The level of the token's grant on the server.
    #[cfg_attr(not(test), allow(dead_code))] // read by the tests of the decision
    pub(crate) fn grant(&self) -> Level {
        self.grant
    }
    /// The server's effective mode (`full` already folded back to `read` once its time box ended).
    #[cfg_attr(not(test), allow(dead_code))] // read by the tests of the decision
    pub(crate) fn mode(&self) -> Mode {
        self.mode
    }
    /// The cloud roots (a JSON text) to send with EVERY file command.
    pub(crate) fn roots_json(&self) -> Option<&str> {
        self.roots_json.as_deref()
    }
}

/// The rules 1 to 9 on the facts of one snapshot (see the module comment). Pure.
pub(crate) fn decide(
    token: &TokenRow,
    server_id: Uuid,
    facts: &CallFacts,
    requirement: Requirement,
) -> Result<Granted, Denial> {
    if facts.token_revoked {
        return Err(Denial::TokenRevoked);
    }
    if facts.token_expired {
        return Err(Denial::TokenExpired);
    }
    if !facts.user_present || facts.user_deleted || facts.user_blocked || facts.user_paused {
        return Err(Denial::UserInactive);
    }
    if facts.cluster_hidden {
        return Err(Denial::NotAMember);
    }
    let Some(role) = facts.explicit_role.as_deref() else {
        return Err(Denial::NotAMember);
    };
    if cluster_role_rank(role) > cluster_role_rank(requirement.level.min_role()) {
        return Err(Denial::RoleTooLow);
    }
    if facts.server_cluster != Some(token.cluster_id) {
        return Err(Denial::ServerNotFound);
    }
    let Some(grant) = facts.grant_level.as_deref().and_then(Level::parse) else {
        return Err(Denial::NotGranted);
    };
    if grant < requirement.level {
        return Err(Denial::NotGranted);
    }
    if facts.grant_requires_approval {
        return Err(Denial::ApprovalRequired);
    }
    let stored = Mode::parse(facts.mode.as_deref());
    // `full` is time-boxed: past `full_until` the server is back to `read`
    let mode = match stored {
        Mode::Full if !facts.full_active => Mode::Read,
        other => other,
    };
    let mode_level = match mode {
        Mode::Off => None,
        Mode::Read => Some(Level::Read),
        Mode::Full => Some(Level::Full),
    };
    match mode_level {
        Some(level) if level >= requirement.level => {}
        None => return Err(Denial::ModeOff),
        Some(_) if stored == Mode::Full => return Err(Denial::FullExpired),
        Some(_) => return Err(Denial::ModeTooLow),
    }
    if facts.server_paused {
        return Err(Denial::ServerPaused);
    }
    if !facts.server_has_identity {
        return Err(Denial::IdentityMissing);
    }
    if let Some(capability) = requirement.capability
        && !capabilities::has(&facts.server_capabilities, capability)
    {
        return Err(Denial::AgentIncapable);
    }
    Ok(Granted {
        token_id: token.id,
        token_name: token.name.clone(),
        cluster_id: token.cluster_id,
        minting_user: token.created_by,
        server_id,
        grant,
        mode,
        roots_json: facts.roots_json.clone(),
    })
}

/// Rule 10: does the server's effective licence allow MCP? `Ok(Some(level))` is the canonical spelling
/// (`360`, `720`, `Total`), `Ok(None)` no active licence, `Err` a lookup that failed.
pub(crate) fn licence_gate<E>(level: Result<Option<String>, E>) -> Result<(), Denial> {
    match level {
        Ok(Some(level)) if matches!(level.as_str(), "720" | "Total") => Ok(()),
        Ok(_) => Err(Denial::LicenceInsufficient),
        Err(_) => Err(Denial::LicenceUnavailable),
    }
}

/// The rules for one token and one server on the connection `client`: the facts of one snapshot, the
/// decision, then the licence. A failing read is [`Denial::Unavailable`], never a pass.
pub(crate) async fn authorize(
    store: Db<'_>,
    token: &TokenRow,
    server_id: Uuid,
    requirement: Requirement,
) -> Result<Granted, Denial> {
    let facts = store.load_call_facts(token.id, server_id)
        .await
        .map_err(|err| {
            tracing::warn!(error = %error_chain(&err), "mcp: the facts of a call could not be read");
            Denial::Unavailable
        })?
        // the token vanished since its lookup: it is no token any more
        .ok_or(Denial::InvalidToken)?;
    let granted = decide(token, server_id, &facts, requirement)?;
    let licence = crate::try_effective_license_level(store.client(), server_id).await;
    if let Err(err) = &licence {
        tracing::warn!(%server_id, error = %error_chain(err), "mcp: the licence of a server could not be read");
    }
    licence_gate(licence)?;
    Ok(granted)
}

/// Is `user_id` allowed to CREATE a grant (mint a token, switch a server to a mode) in the cluster?
/// Decision Q3: only an EXPLICIT cluster owner. A platform admin and a legacy grant holder are not
/// (they may list and revoke; that is `admin`'s rule, not this one).
pub(crate) async fn explicit_owner_may_grant(
    store: Db<'_>,
    cluster_id: Uuid,
    user_id: Uuid,
) -> Result<bool, tokio_postgres::Error> {
    store.is_explicit_owner(cluster_id, user_id).await
}

/// The whole of "may this request run": the entry point of `/mcp` (A5).
///
/// In order: the platform switch; the shape of the credential (a text that cannot be a token is refused
/// before any query and counts against the brake); for a token this process has seen exist, its own rate
/// limit, charged before any query, and for any other credential the brake on credentials that fail
/// (per source and per process, QA-3: a known token is never asked of it); the lookup by hash (an unknown
/// token, and a revoked or expired one, counts against the brake); the token's own rate limit (a revoked
/// or expired token is charged to it too); [`authorize`]; and, unless the token itself was
/// refused or the database was not there, the record of the use (`last_used_at` and `last_used_ip`,
/// best effort; the address is stored only when it parses, `audit::clean_ip`).
///
/// A connection is held only for the reads of the decision; nothing external is called under it.
///
/// Every 429 of this function is counted by cause on `vezha_mcp_refusals_total` (TL-V25-04): `brake` (the
/// per-source and process brake on credentials that fail), `token_rate` (the token's own calls a minute).
pub(crate) async fn authorize_call(
    state: &AppState,
    bearer: Option<&str>,
    server_id: Uuid,
    requirement: Requirement,
    ip: Option<&str>,
) -> Result<Granted, Denial> {
    let runtime = &state.mcp;
    if !runtime.enabled() {
        return Err(Denial::Disabled);
    }
    let now = Instant::now();
    // QA-3: the brake is for credentials that FAIL. A token this process has seen exist is never asked of the
    // brake: it is charged to its own bucket before any query (so even a token that has since been
    // revoked costs the database at most its own limit), and only a credential the process has not seen
    // valid is asked of the per-source and the process brake before the lookup.
    let Some(plain) = bearer.filter(|text| token::looks_like_token(text)) else {
        // (it costs no query, but the flood is still braked: the answer to it is the 429, and no token
        // is ever malformed, so no valid credential is held up by this)
        runtime
            .negative
            .check_for(ip, now)
            .map_err(rate_refused(runtime, "brake"))?;
        runtime.negative.record_failure_for(ip, now);
        return Err(Denial::InvalidToken);
    };
    let hash = token::hash(plain);
    let known = runtime.known.get(&hash);
    match known {
        Some(id) => runtime
            .tokens
            .try_call(id, now)
            .map_err(rate_refused(runtime, "token_rate"))?,
        None => runtime
            .negative
            .check_for(ip, now)
            .map_err(rate_refused(runtime, "brake"))?,
    }
    let guard = state.business_db.get().await.map_err(|err| {
        tracing::warn!(
            code = format_args!("0x{:08X}", err.code),
            "mcp: no database connection"
        );
        Denial::Unavailable
    })?;
    let store = Db::new(&guard);
    let found = store.find_token_by_hash(&hash).await.map_err(|err| {
        tracing::warn!(error = %error_chain(&err), "mcp: the token lookup failed");
        Denial::Unavailable
    })?;
    let Some(row) = found else {
        runtime.known.forget(&hash);
        runtime.negative.record_failure_for(ip, now);
        return Err(Denial::InvalidToken);
    };
    runtime.known.remember(hash, row.id);
    // A token that is revoked or expired is a credential that is not live, whoever holds it (the
    // likeliest holder of a well-formed token that is refused is the one it leaked to): it counts
    // against the brake like an unknown token, AND it is charged to its own bucket, so it is
    // limited at the rate of a live token (QA-A3-10). The bucket is NOT forgotten here: forgetting it
    // would hand the budget back at every call. (A token already known was charged before the lookup.)
    if row.revoked || row.expired {
        runtime.negative.record_failure_for(ip, now);
        if known.is_none() {
            runtime
                .tokens
                .try_call(row.id, now)
                .map_err(rate_refused(runtime, "token_rate"))?;
        }
        return Err(if row.revoked {
            Denial::TokenRevoked
        } else {
            Denial::TokenExpired
        });
    }
    if known.is_none() {
        runtime
            .tokens
            .try_call(row.id, now)
            .map_err(rate_refused(runtime, "token_rate"))?;
    }
    let outcome = authorize(store, &row, server_id, requirement).await;
    let token_refused = matches!(
        outcome,
        Err(Denial::TokenExpired
            | Denial::TokenRevoked
            | Denial::InvalidToken
            | Denial::Unavailable)
    );
    // only an address that parses is stored (QA-A3-15): anything else is recorded as no address
    let ip = ip.and_then(super::audit::clean_ip);
    if !token_refused && let Err(err) = store.touch_token(row.id, ip.as_deref()).await {
        tracing::debug!(error = %error_chain(&err), "mcp: last_used could not be recorded");
    }
    outcome
}

/// The refusal of a limiter as a [`Denial`], counted by `cause` on the state's MCP metrics.
fn rate_refused<'a>(
    runtime: &'a super::McpRuntime,
    cause: &'static str,
) -> impl FnOnce(Retry) -> Denial + 'a {
    move |retry| {
        runtime.metrics.refusal(cause);
        Denial::RateLimited(retry)
    }
}

// (this block stays LAST in the file: the source scans of the tests cut the production text at the first
// `#[cfg(test)]`)
#[cfg(test)]
impl Granted {
    /// A `Granted` for a test of the audit API that needs no database. TEST BUILDS ONLY: no production
    /// code can name this function (`decide` is the one constructor).
    pub(crate) fn for_tests(token_id: Uuid, server_id: Uuid) -> Self {
        Granted {
            token_id,
            token_name: "ci bot".to_string(),
            cluster_id: Uuid::from_u128(1),
            minting_user: Uuid::from_u128(2),
            server_id,
            grant: Level::Read,
            mode: Mode::Read,
            roots_json: Some("[\"/var/log\"]".to_string()),
        }
    }
}
