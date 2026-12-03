//! The placeholder behind [`crate::Ports::unwired`]: one struct that implements every port and fails every call with the
//! typed "not wired" error of that port. It exists so that `AppState::ports` can be built before the adapter slices
//! (O1..O5) replace its fields one by one; nothing in the backend calls a port yet, and a call that DID reach it would fail
//! loudly with the port and the operation named, never succeed or degrade silently.
//!
//! Some answers cannot be an error because the trait is infallible by contract, and all are the fail-closed ones:
//! [`TokenVerifier::verify_admin_role`] answers [`AdminVerdict::Unknown`] (no elevation, nothing written), the reads of
//! [`AgentGateway`] (`is_online`, `reachable`, `live_session_counts`) answer "nobody, nothing, zero", and so do the agent
//! directory ports (VEZHA-36 O6: no agent connected, no sample, no viewer kept).

use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use uuid::Uuid;

use crate::agent_directory::{AgentDirectory, OnDemandFeature, TelemetryViewers};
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
use crate::mailer::{Mail, MailError, MailLimits, Mailer};
use crate::repo::RepoError;
use crate::subjects::{Subject, SubjectPattern};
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

// The agent directory (VEZHA-36 O6): a process that wires no hub (every test of a placeholder) answers what a node with no agent answers:
// nobody is connected, no sample, nothing ignored, and a viewer's count is not kept. The reads cannot fail (the trait is infallible by
// contract, like the two reads of the gateway), so "not wired" is the fail-closed answer, not an error.
#[async_trait]
impl AgentDirectory for Unwired {
    async fn connected_count(&self) -> usize {
        0
    }

    async fn latest_telemetry(&self, _server: Uuid) -> Option<Bytes> {
        None
    }

    fn ip_mismatch_ignored(&self, _server: Uuid) -> bool {
        false
    }
}

#[async_trait]
impl TelemetryViewers for Unwired {
    async fn viewer_joined(&self, _server: Uuid, _feature: OnDemandFeature) -> u32 {
        0
    }

    async fn viewer_left(&self, _server: Uuid, _feature: OnDemandFeature) {}
}
