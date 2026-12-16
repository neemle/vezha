//! The placeholder behind [`crate::Ports::unwired`]: one struct that implements every port and fails every call with the
//! typed "not wired" error of that port. It exists so that `AppState::ports` can be built before the adapter slices
//! (O1..O5) replace its fields one by one; nothing in the backend calls a port yet, and a call that DID reach it would fail
//! loudly with the port and the operation named, never succeed or degrade silently.
//!
//! Some answers cannot be an error because the trait is infallible by contract, and all are the fail-closed ones:
//! [`TokenVerifier::verify_admin_role`] answers [`AdminVerdict::Unknown`] (no elevation, nothing written), the reads of
//! [`AgentGateway`] (`is_online`, `reachable`, `live_session_counts`) answer "nobody, nothing, zero". The agent directory ports
//! (VEZHA-36 O6) are infallible too, and they are LOUD instead (O6b): every call panics with the port and the operation named, because
//! "no agent connected" is a true answer of a node that has none and must not be what a forgotten port says.

use std::collections::HashMap;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use uuid::Uuid;

use crate::agent_directory::{AgentDirectory, OnDemandFeature, TelemetryViewers};
use crate::audit_log::{AuditEntry, AuditLog, AuditPage, AuditWindow, PageError, PageStep};
use crate::audit_retention::{AuditRetention, RetentionRun, RunBounds};
use crate::cache::{CacheError, CacheStore, NonceClaim};
use crate::cluster_access::{ClusterAccess, ClusterOwner};
use crate::clusters::{ClusterDirectory, ServerOwner};
use crate::error::NotWired;
use crate::event_bus::{BusError, EventBus, Subscription};
use crate::favorites::{
    CreateOutcome, FavoriteOwnership, NewProcessFavorite, ProcessFavorite, ProcessFavorites,
};
use crate::gateway::{
    AgentGateway, Command, CommandReply, GatewayError, GatewayErrorKind, LiveSessionCounts, Route,
    SessionId, Tunnel, TunnelKind,
};
use crate::identity::{
    AdminToken, AdminVerdict, IdentityAccount, IdentityAdmin, IdentityError, IdentityErrorKind,
    IdentityStep, IdentityUserId, NewIdentityUser, TokenGrant, TokenSet, TokenVerifier,
    UserProfile,
};
use crate::mail_guard::{MailGuard, SendDecision, SendKey};
use crate::mailer::{Mail, MailError, MailLimits, Mailer};
use crate::mcp_store::{
    AuditRow as McpAuditRow, CallFacts as McpCallFacts, Grant as McpGrant, GrantRow as McpGrantRow,
    McpStore, MintOutcome, MintToken, RevokeAllAudit, RevokeAudit, RevokeOutcome,
    ServerMcp as McpServer, SettingsDecide, SettingsOutcome, Step, StepError,
    TokenListItem as McpTokenListItem, TokenRow as McpTokenRow,
};
use crate::personal_channels::{
    ChannelInsert, CreateStep, DeadLetterRecord, DeleteStep, LifetimeAttempt, NewPersonalChannel,
    PersonalChannel, PersonalChannels, StepError as UnitError, VerifyAttempt, VerifyStep,
};
use crate::platform_admin_read::{
    AdminAccount, AdminCluster, AdminGeoBlock, AdminGlobalGeoBlock, AdminServerFilter,
    AdminServerList, ClusterServers, CustomerFilter, CustomerLicence, CustomerPageQuery,
    CustomerRow, EntityCounts, LatestIncident, LiveAccount, PlatformAdminRead, PlatformTotals,
    ServerAssignment, ServerScope, ServerSort,
};
use crate::repo::RepoError;
use crate::subjects::{Subject, SubjectPattern};
use vezha_domain::access::OwnerStanding;
use vezha_domain::datetime::Timestamp;
use vezha_domain::policy::LicenceFacts;

/// Implements every port by failing it as "not wired".
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Unwired;

fn nw(port: &'static str, operation: &'static str) -> NotWired {
    NotWired { port, operation }
}

fn identity(step: IdentityStep, operation: &'static str) -> IdentityError {
    IdentityError::new(step, IdentityErrorKind::NotWired(nw("identity", operation)))
}

fn gateway(operation: &'static str) -> GatewayError {
    GatewayError {
        kind: GatewayErrorKind::NotWired(nw("agent_gateway", operation)),
        route: Route::Unrouted,
        message: String::new(),
    }
}

#[async_trait]
impl EventBus for Unwired {
    async fn publish(&self, _subject: &Subject, _payload: Bytes) -> Result<(), BusError> {
        Err(BusError::NotWired(nw("event_bus", "publish")))
    }

    async fn request(
        &self,
        _subject: &Subject,
        _payload: Bytes,
        _timeout: Duration,
    ) -> Result<Bytes, BusError> {
        Err(BusError::NotWired(nw("event_bus", "request")))
    }

    async fn subscribe(
        &self,
        _pattern: &SubjectPattern,
    ) -> Result<Box<dyn Subscription>, BusError> {
        Err(BusError::NotWired(nw("event_bus", "subscribe")))
    }
}

#[async_trait]
impl CacheStore for Unwired {
    async fn put_latest_telemetry(
        &self,
        _server: Uuid,
        _snapshot: Bytes,
        _ttl: Duration,
    ) -> Result<(), CacheError> {
        Err(CacheError::NotWired(nw("cache", "put_latest_telemetry")))
    }

    async fn latest_telemetry(&self, _server: Uuid) -> Result<Option<Bytes>, CacheError> {
        Err(CacheError::NotWired(nw("cache", "latest_telemetry")))
    }

    async fn claim_hello_nonce(
        &self,
        _server: Uuid,
        _nonce_digest: &[u8],
        _ttl: Duration,
    ) -> Result<NonceClaim, CacheError> {
        Err(CacheError::NotWired(nw("cache", "claim_hello_nonce")))
    }
}

#[async_trait]
impl IdentityAdmin for Unwired {
    async fn admin_token(&self) -> Result<AdminToken, IdentityError> {
        Err(identity(IdentityStep::AdminToken, "admin_token"))
    }

    async fn create_user(
        &self,
        _token: &AdminToken,
        _user: &NewIdentityUser,
    ) -> Result<IdentityUserId, IdentityError> {
        Err(identity(IdentityStep::CreateUser, "create_user"))
    }

    async fn set_user_enabled(
        &self,
        _token: &AdminToken,
        _user: &IdentityUserId,
        _enabled: bool,
    ) -> Result<(), IdentityError> {
        Err(identity(IdentityStep::SetUserEnabled, "set_user_enabled"))
    }

    async fn delete_user(
        &self,
        _token: &AdminToken,
        _user: &IdentityUserId,
    ) -> Result<(), IdentityError> {
        Err(identity(IdentityStep::DeleteUser, "delete_user"))
    }

    async fn set_platform_admin_role(
        &self,
        _token: &AdminToken,
        _user: &IdentityUserId,
        _grant: bool,
    ) -> Result<(), IdentityError> {
        Err(identity(
            IdentityStep::RoleLookup,
            "set_platform_admin_role",
        ))
    }

    async fn user_exists(
        &self,
        _token: &AdminToken,
        _user: &IdentityUserId,
    ) -> Result<bool, IdentityError> {
        Err(identity(IdentityStep::UserLookup, "user_exists"))
    }

    async fn user_account(
        &self,
        _token: &AdminToken,
        _user: &IdentityUserId,
    ) -> Result<IdentityAccount, IdentityError> {
        Err(identity(IdentityStep::UserLookup, "user_account"))
    }

    async fn exchange_token(&self, _grant: &TokenGrant) -> Result<TokenSet, IdentityError> {
        Err(identity(IdentityStep::TokenExchange, "exchange_token"))
    }
}

#[async_trait]
impl TokenVerifier for Unwired {
    async fn userinfo(&self, _access_token: &str) -> Result<UserProfile, IdentityError> {
        Err(identity(IdentityStep::Userinfo, "userinfo"))
    }

    async fn verify_admin_role(&self, _token: &str) -> AdminVerdict {
        AdminVerdict::Unknown
    }
}

#[async_trait]
impl Mailer for Unwired {
    async fn send(&self, _mail: &Mail, _limits: MailLimits) -> Result<(), MailError> {
        Err(MailError::NotWired(nw("mailer", "send")))
    }
}

#[async_trait]
impl AgentGateway for Unwired {
    async fn send_command(
        &self,
        _server: Uuid,
        _command: Command,
    ) -> Result<CommandReply, GatewayError> {
        Err(gateway("send_command"))
    }

    async fn fire_command(&self, _server: Uuid, _command: Command) -> Result<(), GatewayError> {
        Err(gateway("fire_command"))
    }

    async fn open_tunnel(
        &self,
        _server: Uuid,
        _session: SessionId,
        _kind: TunnelKind,
        _start: Bytes,
    ) -> Result<Tunnel, GatewayError> {
        Err(gateway("open_tunnel"))
    }

    async fn is_online(&self, _server: Uuid) -> bool {
        false
    }

    async fn reachable(&self, _server: Uuid) -> bool {
        false
    }

    async fn live_session_counts(&self, _server: Option<Uuid>) -> LiveSessionCounts {
        LiveSessionCounts::default()
    }
}

#[async_trait]
impl ClusterDirectory for Unwired {
    async fn owner(&self, _cluster: Uuid) -> Result<Option<Uuid>, RepoError> {
        Err(RepoError::NotWired(nw("cluster_directory", "owner")))
    }

    async fn server_owner(&self, _server: Uuid) -> Result<Option<ServerOwner>, RepoError> {
        Err(RepoError::NotWired(nw("cluster_directory", "server_owner")))
    }
}

#[async_trait]
impl ClusterAccess for Unwired {
    async fn owner(&self, _cluster: Uuid) -> Result<Option<ClusterOwner>, RepoError> {
        Err(RepoError::NotWired(nw("cluster_access", "owner")))
    }

    async fn member_role(&self, _cluster: Uuid, _user: Uuid) -> Result<Option<String>, RepoError> {
        Err(RepoError::NotWired(nw("cluster_access", "member_role")))
    }

    async fn holds_grant(&self, _cluster: Uuid, _user: Uuid) -> Result<bool, RepoError> {
        Err(RepoError::NotWired(nw("cluster_access", "holds_grant")))
    }

    async fn server_cluster(&self, _server: Uuid) -> Result<Option<Uuid>, RepoError> {
        Err(RepoError::NotWired(nw("cluster_access", "server_cluster")))
    }

    async fn server_paused(&self, _server: Uuid) -> Result<Option<bool>, RepoError> {
        Err(RepoError::NotWired(nw("cluster_access", "server_paused")))
    }

    async fn server_licences(&self, _server: Uuid) -> Result<Option<LicenceFacts>, RepoError> {
        Err(RepoError::NotWired(nw("cluster_access", "server_licences")))
    }

    async fn licence_of_server_owner(
        &self,
        _server: Uuid,
        _licence: Uuid,
    ) -> Result<Option<bool>, RepoError> {
        Err(RepoError::NotWired(nw(
            "cluster_access",
            "licence_of_server_owner",
        )))
    }

    async fn account_standing(&self, _user: Uuid) -> Result<Option<OwnerStanding>, RepoError> {
        Err(RepoError::NotWired(nw(
            "cluster_access",
            "account_standing",
        )))
    }
}

#[async_trait]
impl PlatformAdminRead for Unwired {
    async fn ping(&self) -> Result<(), RepoError> {
        Err(RepoError::NotWired(nw("platform_admin_read", "ping")))
    }

    async fn platform_totals(&self) -> Result<PlatformTotals, RepoError> {
        Err(RepoError::NotWired(nw(
            "platform_admin_read",
            "platform_totals",
        )))
    }

    async fn entity_counts(&self) -> Result<EntityCounts, RepoError> {
        Err(RepoError::NotWired(nw(
            "platform_admin_read",
            "entity_counts",
        )))
    }

    async fn servers_by_license(&self) -> Result<Vec<(String, i64)>, RepoError> {
        Err(RepoError::NotWired(nw(
            "platform_admin_read",
            "servers_by_license",
        )))
    }

    async fn online_servers(&self, _within_secs: u32) -> Result<i64, RepoError> {
        Err(RepoError::NotWired(nw(
            "platform_admin_read",
            "online_servers",
        )))
    }

    async fn list_accounts(&self) -> Result<Vec<AdminAccount>, RepoError> {
        Err(RepoError::NotWired(nw(
            "platform_admin_read",
            "list_accounts",
        )))
    }

    async fn live_accounts(&self) -> Result<Vec<LiveAccount>, RepoError> {
        Err(RepoError::NotWired(nw(
            "platform_admin_read",
            "live_accounts",
        )))
    }

    async fn list_clusters(&self, _owner: Option<Uuid>) -> Result<Vec<AdminCluster>, RepoError> {
        Err(RepoError::NotWired(nw(
            "platform_admin_read",
            "list_clusters",
        )))
    }

    async fn latest_incidents(
        &self,
        _clusters: &[Uuid],
    ) -> Result<HashMap<Uuid, LatestIncident>, RepoError> {
        Err(RepoError::NotWired(nw(
            "platform_admin_read",
            "latest_incidents",
        )))
    }

    async fn cluster_servers(&self, _scope: ServerScope) -> Result<ClusterServers, RepoError> {
        Err(RepoError::NotWired(nw(
            "platform_admin_read",
            "cluster_servers",
        )))
    }

    async fn list_servers(
        &self,
        _filter: AdminServerFilter,
        _sort: ServerSort,
    ) -> Result<AdminServerList, RepoError> {
        Err(RepoError::NotWired(nw(
            "platform_admin_read",
            "list_servers",
        )))
    }

    async fn server_assignments(&self, _server: Uuid) -> Result<Vec<ServerAssignment>, RepoError> {
        Err(RepoError::NotWired(nw(
            "platform_admin_read",
            "server_assignments",
        )))
    }

    async fn count_customers(&self, _filter: &CustomerFilter) -> Result<i64, RepoError> {
        Err(RepoError::NotWired(nw(
            "platform_admin_read",
            "count_customers",
        )))
    }

    async fn list_customers(
        &self,
        _query: &CustomerPageQuery,
    ) -> Result<Vec<CustomerRow>, RepoError> {
        Err(RepoError::NotWired(nw(
            "platform_admin_read",
            "list_customers",
        )))
    }

    async fn customer_licences(&self, _customer: Uuid) -> Result<Vec<CustomerLicence>, RepoError> {
        Err(RepoError::NotWired(nw(
            "platform_admin_read",
            "customer_licences",
        )))
    }

    async fn geo_blocks_of(&self, _customer: Uuid) -> Result<Vec<AdminGeoBlock>, RepoError> {
        Err(RepoError::NotWired(nw(
            "platform_admin_read",
            "geo_blocks_of",
        )))
    }

    async fn global_geo_blocks(&self) -> Result<Vec<AdminGlobalGeoBlock>, RepoError> {
        Err(RepoError::NotWired(nw(
            "platform_admin_read",
            "global_geo_blocks",
        )))
    }
}

#[async_trait]
impl ProcessFavorites for Unwired {
    async fn list(&self, _cluster: Uuid) -> Result<Vec<ProcessFavorite>, RepoError> {
        Err(RepoError::NotWired(nw("process_favorites", "list")))
    }

    async fn create(
        &self,
        _new: NewProcessFavorite,
        _client_ip: Option<&str>,
    ) -> Result<CreateOutcome, RepoError> {
        Err(RepoError::NotWired(nw("process_favorites", "create")))
    }

    async fn ownership(&self, _favorite: Uuid) -> Result<Option<FavoriteOwnership>, RepoError> {
        Err(RepoError::NotWired(nw("process_favorites", "ownership")))
    }

    async fn delete(
        &self,
        _favorite: Uuid,
        _actor: Uuid,
        _client_ip: Option<&str>,
    ) -> Result<bool, RepoError> {
        Err(RepoError::NotWired(nw("process_favorites", "delete")))
    }
}

/// The loud answer of a port whose trait has no error to return (VEZHA-36 O6b, F-2 of the O6 QA): the call panics with the text of
/// [`NotWired`] (the port and the operation named), as every fallible port returns it as an error.
#[track_caller]
fn loud(port: &'static str, operation: &'static str) -> ! {
    panic!("{}", nw(port, operation))
}

// The agent directory (VEZHA-36 O6, made loud by O6b): the reads and the viewer control cannot fail (the traits are infallible by
// contract), so the placeholder cannot answer "not wired" as an error, and it must NOT answer "no agent, no sample, nobody": that is a
// true answer of a node with no agent, and a composition that forgot the port would report it for ever without a word (F-2). Every call
// panics with the port and the operation named; a production composition names every port (`business_ports` has no `..` tail), so the
// panic is reachable only from a test that built `Ports` on the placeholder and read the directory.
#[async_trait]
impl AgentDirectory for Unwired {
    async fn connected_count(&self) -> usize {
        loud("agent_directory", "connected_count")
    }

    async fn latest_telemetry(&self, _server: Uuid) -> Option<Bytes> {
        loud("agent_directory", "latest_telemetry")
    }

    fn ip_mismatch_ignored(&self, _server: Uuid) -> bool {
        loud("agent_directory", "ip_mismatch_ignored")
    }
}

#[async_trait]
impl TelemetryViewers for Unwired {
    async fn viewer_joined(&self, _server: Uuid, _feature: OnDemandFeature) -> u32 {
        loud("telemetry_viewers", "viewer_joined")
    }

    async fn viewer_left(&self, _server: Uuid, _feature: OnDemandFeature) {
        loud("telemetry_viewers", "viewer_left")
    }
}

// The audit log and its retention (VEZHA-29 S-RAW-13): a write that reached the placeholder is an error the caller COUNTS and logs
// (`record_audit_write_failure`), never a silent success.
#[async_trait]
impl AuditLog for Unwired {
    async fn append(&self, _entry: &AuditEntry) -> Result<(), RepoError> {
        Err(RepoError::NotWired(nw("audit_log", "append")))
    }

    async fn page(
        &self,
        _cluster_id: Uuid,
        _window: &AuditWindow,
        _limit: i64,
        _offset: i64,
    ) -> Result<AuditPage, PageError> {
        Err(PageError {
            step: PageStep::Connect,
            error: RepoError::NotWired(nw("audit_log", "page")),
        })
    }
}

#[async_trait]
impl AuditRetention for Unwired {
    async fn open_run(&self, _bounds: RunBounds) -> Result<Box<dyn RetentionRun>, String> {
        Err(nw("audit_retention", "open_run").to_string())
    }
}
#[async_trait]
impl McpStore for Unwired {
    async fn find_token_by_hash(&self, _hash: &[u8]) -> Result<Option<McpTokenRow>, RepoError> {
        Err(RepoError::NotWired(nw("mcp_store", "find_token_by_hash")))
    }

    async fn load_call_facts(
        &self,
        _token: Uuid,
        _server: Uuid,
    ) -> Result<Option<McpCallFacts>, RepoError> {
        Err(RepoError::NotWired(nw("mcp_store", "load_call_facts")))
    }

    async fn touch_token(&self, _token: Uuid, _ip: Option<&str>) -> Result<u64, RepoError> {
        Err(RepoError::NotWired(nw("mcp_store", "touch_token")))
    }

    async fn list_grant_rows(
        &self,
        _token: Uuid,
        _limit: i64,
    ) -> Result<Vec<McpGrantRow>, RepoError> {
        Err(RepoError::NotWired(nw("mcp_store", "list_grant_rows")))
    }

    async fn is_explicit_owner(&self, _cluster: Uuid, _user: Uuid) -> Result<bool, RepoError> {
        Err(RepoError::NotWired(nw("mcp_store", "is_explicit_owner")))
    }

    async fn explicit_role(
        &self,
        _cluster: Uuid,
        _user: Uuid,
    ) -> Result<Option<String>, RepoError> {
        Err(RepoError::NotWired(nw("mcp_store", "explicit_role")))
    }

    async fn set_agent_capabilities(
        &self,
        _server: Uuid,
        _capabilities: &[String],
    ) -> Result<u64, RepoError> {
        Err(RepoError::NotWired(nw(
            "mcp_store",
            "set_agent_capabilities",
        )))
    }

    async fn insert_audit_row(&self, _row: &McpAuditRow<'_>) -> Result<Uuid, RepoError> {
        Err(RepoError::NotWired(nw("mcp_store", "insert_audit_row")))
    }

    async fn finish_audit_row(
        &self,
        _id: Uuid,
        _status: &str,
        _patch_json: &str,
    ) -> Result<u64, RepoError> {
        Err(RepoError::NotWired(nw("mcp_store", "finish_audit_row")))
    }

    async fn count_unfinished_calls_within(
        &self,
        _older_than_secs: i64,
        _window_secs: i64,
        _limit: std::time::Duration,
    ) -> Result<i64, RepoError> {
        Err(RepoError::NotWired(nw(
            "mcp_store",
            "count_unfinished_calls_within",
        )))
    }

    async fn list_tokens(&self, _cluster: Uuid) -> Result<Vec<McpTokenListItem>, RepoError> {
        Err(RepoError::NotWired(nw("mcp_store", "list_tokens")))
    }

    async fn list_grants(&self, _cluster: Uuid) -> Result<Vec<McpGrant>, RepoError> {
        Err(RepoError::NotWired(nw("mcp_store", "list_grants")))
    }

    async fn server_mcp(
        &self,
        _cluster: Uuid,
        _server: Uuid,
        _capability: &str,
    ) -> Result<Option<McpServer>, RepoError> {
        Err(RepoError::NotWired(nw("mcp_store", "server_mcp")))
    }

    async fn mint_token(&self, _mint: MintToken<'_>) -> Result<MintOutcome, StepError> {
        Err(StepError {
            step: Step::Begin,
            error: RepoError::NotWired(nw("mcp_store", "mint_token")),
        })
    }

    async fn revoke_token(
        &self,
        _cluster: Uuid,
        _token: Uuid,
        _revoked_by: Uuid,
        _reason: &str,
        _audit: RevokeAudit<'_>,
    ) -> Result<RevokeOutcome, StepError> {
        Err(StepError {
            step: Step::Begin,
            error: RepoError::NotWired(nw("mcp_store", "revoke_token")),
        })
    }

    async fn revoke_all_tokens(
        &self,
        _cluster: Uuid,
        _revoked_by: Uuid,
        _reason: &str,
        _audit: RevokeAllAudit<'_>,
    ) -> Result<Vec<Uuid>, StepError> {
        Err(StepError {
            step: Step::Begin,
            error: RepoError::NotWired(nw("mcp_store", "revoke_all_tokens")),
        })
    }

    async fn change_server_settings(
        &self,
        _cluster: Uuid,
        _server: Uuid,
        _capability: &str,
        _decide: SettingsDecide<'_>,
    ) -> Result<SettingsOutcome, StepError> {
        Err(StepError {
            step: Step::Begin,
            error: RepoError::NotWired(nw("mcp_store", "change_server_settings")),
        })
    }
}

#[async_trait]
impl PersonalChannels for Unwired {
    async fn create_channel(
        &self,
        _channel: &NewPersonalChannel,
        _unverified_email_cap: i64,
    ) -> Result<ChannelInsert, UnitError<CreateStep>> {
        Err(UnitError::new(
            CreateStep::Probe,
            RepoError::NotWired(nw("personal_channels", "create_channel")),
        ))
    }

    async fn list_channels(&self, _user: Uuid) -> Result<Vec<PersonalChannel>, RepoError> {
        Err(RepoError::NotWired(nw(
            "personal_channels",
            "list_channels",
        )))
    }

    async fn find_channel(&self, _id: Uuid) -> Result<Option<PersonalChannel>, RepoError> {
        Err(RepoError::NotWired(nw("personal_channels", "find_channel")))
    }

    async fn channel_owner(&self, _id: Uuid) -> Result<Option<Uuid>, RepoError> {
        Err(RepoError::NotWired(nw(
            "personal_channels",
            "channel_owner",
        )))
    }

    async fn rename_channel(
        &self,
        _id: Uuid,
        _user: Uuid,
        _display_name: Option<&str>,
    ) -> Result<Option<PersonalChannel>, RepoError> {
        Err(RepoError::NotWired(nw(
            "personal_channels",
            "rename_channel",
        )))
    }

    async fn delete_channel(&self, _id: Uuid) -> Result<(), UnitError<DeleteStep>> {
        Err(UnitError::new(
            DeleteStep::Begin,
            RepoError::NotWired(nw("personal_channels", "delete_channel")),
        ))
    }

    async fn resend_guard_expiry(&self, _channel: Uuid) -> Result<Option<Timestamp>, RepoError> {
        Err(RepoError::NotWired(nw(
            "personal_channels",
            "resend_guard_expiry",
        )))
    }

    async fn store_verification_code(
        &self,
        _channel: Uuid,
        _code: &str,
        _expires_at: Timestamp,
    ) -> Result<(), RepoError> {
        Err(RepoError::NotWired(nw(
            "personal_channels",
            "store_verification_code",
        )))
    }

    async fn take_verify_attempt(
        &self,
        _channel: Uuid,
        _now: Timestamp,
        _max_attempts: i32,
    ) -> Result<VerifyAttempt, RepoError> {
        Err(RepoError::NotWired(nw(
            "personal_channels",
            "take_verify_attempt",
        )))
    }

    async fn take_lifetime_attempt(
        &self,
        _channel: Uuid,
        _now: Timestamp,
        _locked_until: Timestamp,
        _failure_cap: i32,
    ) -> Result<LifetimeAttempt, RepoError> {
        Err(RepoError::NotWired(nw(
            "personal_channels",
            "take_lifetime_attempt",
        )))
    }

    async fn verify_channel(&self, _channel: Uuid) -> Result<(), UnitError<VerifyStep>> {
        Err(UnitError::new(
            VerifyStep::Begin,
            RepoError::NotWired(nw("personal_channels", "verify_channel")),
        ))
    }

    async fn sweep_expired_telegram_links(
        &self,
        _older_than_secs: i64,
        _limit: i64,
    ) -> Result<u64, RepoError> {
        Err(RepoError::NotWired(nw(
            "personal_channels",
            "sweep_expired_telegram_links",
        )))
    }

    async fn store_telegram_link(
        &self,
        _id: Uuid,
        _user: Uuid,
        _token_hash: &str,
        _expires_at: Timestamp,
    ) -> Result<(), RepoError> {
        Err(RepoError::NotWired(nw(
            "personal_channels",
            "store_telegram_link",
        )))
    }

    async fn redeem_telegram_link(
        &self,
        _spellings: &[String],
        _channel_id: Uuid,
        _config_json: &str,
    ) -> Result<Option<Uuid>, RepoError> {
        Err(RepoError::NotWired(nw(
            "personal_channels",
            "redeem_telegram_link",
        )))
    }

    async fn record_dead_letter(
        &self,
        _user: Uuid,
        _config_json: &str,
        _letter: &DeadLetterRecord,
        _keep: i64,
    ) -> Result<Option<Uuid>, RepoError> {
        Err(RepoError::NotWired(nw(
            "personal_channels",
            "record_dead_letter",
        )))
    }
}

#[async_trait]
impl crate::server_registry::ServerRegistry for Unwired {
    async fn list_by_cluster(
        &self,
        _cluster: Uuid,
    ) -> Result<Vec<vezha_domain::entities::Server>, RepoError> {
        Err(RepoError::NotWired(nw(
            "server_registry",
            "list_by_cluster",
        )))
    }

    async fn get(
        &self,
        _server: Uuid,
    ) -> Result<Option<vezha_domain::entities::Server>, RepoError> {
        Err(RepoError::NotWired(nw("server_registry", "get")))
    }

    async fn update(
        &self,
        _server: Uuid,
        _update: crate::server_registry::ServerUpdate,
    ) -> Result<Option<vezha_domain::entities::Server>, RepoError> {
        Err(RepoError::NotWired(nw("server_registry", "update")))
    }

    async fn set_platform_paused(
        &self,
        _server: Uuid,
        _paused: bool,
    ) -> Result<Option<vezha_domain::entities::Server>, RepoError> {
        Err(RepoError::NotWired(nw(
            "server_registry",
            "set_platform_paused",
        )))
    }

    async fn delete(&self, _server: Uuid) -> Result<(), RepoError> {
        Err(RepoError::NotWired(nw("server_registry", "delete")))
    }
}

#[async_trait]
impl MailGuard for Unwired {
    async fn take_day_slot(&self, _day_start: Timestamp, _ceiling: i64) -> Result<bool, RepoError> {
        Err(RepoError::NotWired(nw("mail_guard", "take_day_slot")))
    }

    async fn purge_day_slots(&self, _before: Timestamp) -> Result<u64, RepoError> {
        Err(RepoError::NotWired(nw("mail_guard", "purge_day_slots")))
    }

    async fn release_day_slot(&self, _day_start: Timestamp) -> Result<(), RepoError> {
        Err(RepoError::NotWired(nw("mail_guard", "release_day_slot")))
    }

    async fn reserve_send(
        &self,
        _key: &SendKey,
        _now: Timestamp,
        _per_hour: i64,
        _per_day: i64,
    ) -> Result<SendDecision, RepoError> {
        Err(RepoError::NotWired(nw("mail_guard", "reserve_send")))
    }

    async fn purge_sends(&self, _key: &SendKey, _before: Timestamp) -> Result<u64, RepoError> {
        Err(RepoError::NotWired(nw("mail_guard", "purge_sends")))
    }

    async fn refund_user_send(&self, _user: Uuid, _at: Timestamp) -> Result<(), RepoError> {
        Err(RepoError::NotWired(nw("mail_guard", "refund_user_send")))
    }
}

#[async_trait]
impl crate::agent_runtime::AgentRuntime for Unwired {
    async fn policy_row(
        &self,
        _server: Uuid,
    ) -> Result<Option<crate::agent_runtime::PolicyRow>, RepoError> {
        Err(RepoError::NotWired(nw("agent_runtime", "policy_row")))
    }

    async fn licence_facts(&self, _server: Uuid) -> Result<Option<LicenceFacts>, RepoError> {
        Err(RepoError::NotWired(nw("agent_runtime", "licence_facts")))
    }

    async fn geo_rules(
        &self,
        _owner: Uuid,
    ) -> Result<Vec<vezha_domain::policy::GeoRule>, RepoError> {
        Err(RepoError::NotWired(nw("agent_runtime", "geo_rules")))
    }

    async fn pin_address(
        &self,
        _server: Uuid,
        _address: &str,
    ) -> Result<Option<vezha_domain::ip_stick::PinState>, RepoError> {
        Err(RepoError::NotWired(nw("agent_runtime", "pin_address")))
    }

    async fn record_hello(
        &self,
        _server: Uuid,
        _record: crate::agent_runtime::HelloRecord,
    ) -> Result<(), RepoError> {
        Err(RepoError::NotWired(nw("agent_runtime", "record_hello")))
    }

    async fn touch_last_seen(&self, _server: Uuid) -> Result<(), RepoError> {
        Err(RepoError::NotWired(nw("agent_runtime", "touch_last_seen")))
    }

    fn backing_off(&self) -> bool {
        false
    }

    async fn issue_bootstrap_token(
        &self,
        _hash: Vec<u8>,
        _server: Uuid,
        _ttl_minutes: i32,
    ) -> Result<(), RepoError> {
        Err(RepoError::NotWired(nw(
            "agent_runtime",
            "issue_bootstrap_token",
        )))
    }

    async fn take_bootstrap_token(
        &self,
        _hash: Vec<u8>,
        _server: Uuid,
    ) -> Result<Option<crate::agent_runtime::BootstrapGrant>, RepoError> {
        Err(RepoError::NotWired(nw(
            "agent_runtime",
            "take_bootstrap_token",
        )))
    }

    async fn restore_bootstrap_token(
        &self,
        _hash: Vec<u8>,
        _server: Uuid,
        _expires_at: vezha_domain::datetime::Timestamp,
    ) -> Result<bool, RepoError> {
        Err(RepoError::NotWired(nw(
            "agent_runtime",
            "restore_bootstrap_token",
        )))
    }

    async fn load_ca(&self) -> Result<Option<crate::agent_runtime::CaRow>, RepoError> {
        Err(RepoError::NotWired(nw("agent_runtime", "load_ca")))
    }

    async fn insert_ca(&self, _cert_pem: &str, _key_pem: &str) -> Result<bool, RepoError> {
        Err(RepoError::NotWired(nw("agent_runtime", "insert_ca")))
    }

    async fn cert_revoked(&self, _serial_hex: &str) -> Result<bool, RepoError> {
        Err(RepoError::NotWired(nw("agent_runtime", "cert_revoked")))
    }

    async fn revoke_cert(
        &self,
        _serial_hex: &str,
        _server: Option<Uuid>,
        _reason: &str,
    ) -> Result<bool, RepoError> {
        Err(RepoError::NotWired(nw("agent_runtime", "revoke_cert")))
    }
}

#[async_trait]
impl crate::accounts::Accounts for Unwired {
    async fn by_email(
        &self,
        _email: &str,
    ) -> Result<Option<vezha_domain::entities::User>, RepoError> {
        Err(RepoError::NotWired(nw("accounts", "by_email")))
    }

    async fn by_id(&self, _id: Uuid) -> Result<Option<vezha_domain::entities::User>, RepoError> {
        Err(RepoError::NotWired(nw("accounts", "by_id")))
    }

    async fn legacy_by_email(
        &self,
        _email: &str,
    ) -> Result<Option<vezha_domain::entities::User>, RepoError> {
        Err(RepoError::NotWired(nw("accounts", "legacy_by_email")))
    }

    async fn set_admin_flag(&self, _id: Uuid, _is_admin: bool) -> Result<(), RepoError> {
        Err(RepoError::NotWired(nw("accounts", "set_admin_flag")))
    }

    async fn provision(
        &self,
        _user: &vezha_domain::entities::User,
    ) -> Result<Option<vezha_domain::entities::User>, crate::accounts::ProvisionError> {
        Err(crate::accounts::ProvisionError {
            step: crate::accounts::ProvisionStep::Upsert,
            error: RepoError::NotWired(nw("accounts", "provision")),
        })
    }

    async fn accept_invitations(
        &self,
        _user: Uuid,
        _email: &str,
    ) -> Result<Vec<crate::accounts::Granted>, crate::accounts::AcceptFailure> {
        Err(crate::accounts::AcceptFailure { sqlstate: None })
    }
}

fn licences_unwired<T>(operation: &'static str) -> Result<T, crate::licences::StepError> {
    Err(crate::licences::StepError {
        step: crate::licences::Step::Begin,
        error: RepoError::NotWired(nw("licences", operation)),
    })
}

#[async_trait]
impl crate::licences::Licences for Unwired {
    async fn create(
        &self,
        _licence: &crate::licences::NewLicence,
    ) -> Result<crate::licences::CreateOutcome, crate::licences::StepError> {
        licences_unwired("create")
    }

    async fn pause(
        &self,
        _id: Uuid,
        _reason: &str,
    ) -> Result<crate::licences::PauseOutcome, crate::licences::StepError> {
        licences_unwired("pause")
    }

    async fn unpause(
        &self,
        _id: Uuid,
    ) -> Result<Option<crate::licences::LicenceRow>, crate::licences::StepError> {
        licences_unwired("unpause")
    }

    async fn cancellation_state(&self, _id: Uuid) -> Result<Option<bool>, RepoError> {
        Err(RepoError::NotWired(nw("licences", "cancellation_state")))
    }

    async fn cancel(
        &self,
        _id: Uuid,
        _reason: &str,
        _comment: Option<&str>,
    ) -> Result<crate::licences::CancelOutcome, crate::licences::StepError> {
        licences_unwired("cancel")
    }

    async fn delete(&self, _id: Uuid) -> Result<bool, crate::licences::StepError> {
        licences_unwired("delete")
    }

    async fn issue(
        &self,
        _request: &crate::licences::IssueLicence,
    ) -> Result<crate::licences::IssueOutcome, crate::licences::StepError> {
        licences_unwired("issue")
    }

    async fn assign(
        &self,
        _request: &crate::licences::AssignLicence,
    ) -> Result<crate::licences::AssignOutcome, crate::licences::StepError> {
        licences_unwired("assign")
    }

    async fn assignments(
        &self,
        _server_id: Uuid,
    ) -> Result<Vec<crate::licences::AssignmentRow>, RepoError> {
        Err(RepoError::NotWired(nw("licences", "assignments")))
    }

    async fn log(
        &self,
        _server_id: Uuid,
        _from: Option<vezha_domain::datetime::Day>,
        _to: Option<vezha_domain::datetime::Day>,
    ) -> Result<Vec<crate::licences::LogRow>, crate::licences::StepError> {
        licences_unwired("log")
    }
}
