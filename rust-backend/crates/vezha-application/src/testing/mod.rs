//! In-memory doubles of every port and the contract suites (feature `test-support`; always compiled in this crate's own
//! tests). Deterministic: no clock read (time comes from [`ManualClock`]), no sleep, no randomness, no socket, no runtime
//! (see `exec`).
//!
//! `Doubles::ports` builds a [`crate::Ports`] out of them and keeps the concrete handles for the test to drive and inspect.

use std::sync::Arc;

use crate::ports::Ports;

pub mod accounts;
pub mod agent_runtime;
pub mod audit_log;
pub mod audit_retention;
pub mod backoff;
pub mod bus;
pub mod cache;
pub mod channel_repo;
pub mod clock;
pub mod clusters;
pub mod contract;
pub mod contract_accounts;
pub mod contract_agent_runtime;
pub mod contract_audit_log;
pub mod contract_audit_retention;
pub mod contract_channel_repo;
pub mod contract_cluster_access;
pub mod contract_clusters;
pub mod contract_directory;
pub mod contract_favorites;
pub mod contract_gateway;
pub mod contract_kinds;
pub mod contract_licences;
pub mod contract_mail_guard;
pub mod contract_mcp_store;
pub mod contract_mcp_store_qa;
pub mod contract_notification;
pub mod contract_personal_channels;
pub mod contract_platform_admin_read;
pub mod contract_policy_repo;
mod contract_policy_scenarios;
pub mod contract_qa;
pub mod contract_scenarios;
pub mod contract_server_registry;
pub mod directory;
pub mod exec;
pub mod favorites;
pub mod gateway;
pub mod identity;
pub mod licences;
pub mod mail_guard;
pub mod mailer;
pub mod mcp_store;
pub mod notification;
pub mod personal_channels;
pub mod platform_admin_read;
pub mod policy_repo;
pub mod queue;
pub mod secret_cipher;
pub mod server_registry;

pub use accounts::InMemoryAccounts;
pub use agent_runtime::InMemoryAgentRuntime;
pub use audit_log::InMemoryAuditLog;
pub use audit_retention::InMemoryAuditRetention;
pub use backoff::{RecordingPause, ScriptedJitter};
pub use bus::InMemoryBus;
pub use cache::InMemoryCache;
pub use channel_repo::InMemoryChannels;
pub use clock::ManualClock;
pub use clusters::InMemoryClusters;
pub use contract::{
    port_contract_agent_gateway, port_contract_agent_gateway_online,
    port_contract_agent_gateway_tunnel_count, port_contract_cache, port_contract_clock,
    port_contract_event_bus, port_contract_identity_admin, port_contract_mailer,
    port_contract_token_verifier,
};
pub use contract_accounts::{
    AccountFixture, AccountSpec, LegacyUser, StoredAccount, port_contract_accounts,
};
pub use contract_agent_runtime::{AccountMark, AgentFixture, Marks, port_contract_agent_runtime};
pub use contract_audit_log::{AuditFixture, StoredAudit, compact, port_contract_audit_log};
pub use contract_audit_retention::{
    RetentionFixture, contract_bounds, port_contract_audit_retention,
};
pub use contract_channel_repo::{
    CANARY_TOKEN, CANARY_TOKEN_2, CANARY_URL, ChannelAuditEntry, ChannelFixture, KIND_OPEN,
    KIND_VAULT, RawChannel, contract_registry, port_contract_channel_repo,
    port_contract_delivery_log, port_contract_delivery_log_cluster, port_contract_last_delivery,
};
pub use contract_cluster_access::{AccessFixture, LicenceSpec, port_contract_cluster_access};
pub use contract_clusters::{
    ClusterFixture, port_contract_cluster_directory, port_contract_cluster_directory_servers,
};
pub use contract_directory::{
    DirectoryEnd, port_contract_agent_directory, port_contract_telemetry_viewers,
};
pub use contract_favorites::{AuditEntry, FavoritesFixture, port_contract_process_favorites};
pub use contract_gateway::{
    AbsentAgent, port_contract_agent_gateway_absent, port_contract_agent_gateway_absent_commands,
    port_contract_agent_gateway_commands, port_contract_agent_gateway_session,
};
pub use contract_kinds::port_contract_event_bus_kinds;
pub use contract_licences::{
    AuditEntry as LicenceAuditEntry, HeldAssignment, LicenceFixture, LicenceMarks,
    LicenceSpec as LifecycleLicenceSpec, ServerRef as LicenceServerRef, port_contract_licences,
};
pub use contract_mail_guard::{
    MailGuardFixture, base_instant as mail_guard_base_instant,
    contract_a_failing_store_is_an_error as contract_mail_guard_failing_store_is_an_error,
    port_contract_mail_guard,
};
pub use contract_mcp_store::{
    AuditEntry as McpAuditEntry, Identity as McpIdentity, McpFixture, ServerSpec as McpServerSpec,
    TokenMarks, port_contract_mcp_store,
};
pub use contract_mcp_store_qa::qa_contract_mcp_store_grants_are_per_token_and_per_server;
pub use contract_notification::{
    CONTRACT_LIMITS, hostile_messages, port_contract_notification_channel,
    port_contract_notification_channel_delivery, port_contract_notification_channel_failure,
    sample_message,
};
pub use contract_personal_channels::{
    PersonalFixture, StoredChannel, StoredCode, StoredLetter, StoredLink,
    contract_a_failing_store_is_an_error as contract_personal_channels_failing_store_is_an_error,
    port_contract_personal_channels,
};
pub use contract_platform_admin_read::{
    AccountSpec as AdminAccountSpec, AdminLicenceSpec, AdminReadFixture,
    ClusterSpec as AdminClusterSpec, ServerSpec as AdminServerSpec, at_minutes, day_after, day_of,
    port_contract_platform_admin_read,
};
pub use contract_policy_repo::{
    PolicyFixture, T0 as POLICY_T0, change_of, port_contract_notification_policy_repo, rich_policy,
    rich_state,
};
pub use contract_qa::{Wait, port_contract_cache_expiry, port_contract_event_bus_edges};
pub use contract_scenarios::{
    port_contract_agent_gateway_tunnel, port_contract_event_bus_timeout,
    port_contract_mailer_delivery, port_contract_mailer_disabled,
    port_contract_mailer_hostile_input, port_contract_token_lifetime,
};
pub use contract_server_registry::{
    DeleteStep, Held, RegistryFixture, port_contract_server_registry,
};
pub use directory::InMemoryAgentDirectory;
pub use exec::{block_on, is_pending, join_all, join2, run_alongside, yield_now};
pub use favorites::InMemoryFavorites;
pub use gateway::{AgentEnd, InMemoryAgents};
pub use identity::InMemoryIdentity;
pub use licences::InMemoryLicences;
pub use mail_guard::{InMemoryMailGuard, MailFlaw};
pub use mailer::RecordingMailer;
pub use mcp_store::InMemoryMcpStore;
pub use notification::{RecordingChannel, unavailable_error};
pub use personal_channels::{InMemoryPersonalChannels, PersonalFlaw};
pub use platform_admin_read::InMemoryPlatformAdminRead;
pub use policy_repo::InMemoryPolicyStore;
pub use secret_cipher::{IdentityCipher, TestCipher, port_contract_secret_cipher};
pub use server_registry::InMemoryServerRegistry;

/// The concrete doubles behind a [`Ports`], for the test to script and inspect.
pub struct Doubles {
    /// The clock every double that needs time reads (the cache, the identity provider, the bus for its request deadlines).
    pub clock: Arc<ManualClock>,
    /// The event bus.
    pub bus: Arc<InMemoryBus>,
    /// The cache.
    pub cache: Arc<InMemoryCache>,
    /// The identity provider (both ports).
    pub identity: Arc<InMemoryIdentity>,
    /// The mail relay.
    pub mailer: Arc<RecordingMailer>,
    /// The agents.
    pub agents: Arc<InMemoryAgents>,
    /// The agent directory and the viewers of the on-demand collectors (VEZHA-36 O6); not tied to `agents` (two ports).
    pub agent_directory: Arc<InMemoryAgentDirectory>,
    /// The process favourites (Persistence).
    pub favorites: Arc<InMemoryFavorites>,
    /// The clusters (Persistence): the registry the favourites double reads its clusters from.
    pub clusters: Arc<InMemoryClusters>,
    /// The MCP store (Persistence): tokens, grants, settings and audit rows, its own small database.
    pub mcp_store: Arc<InMemoryMcpStore>,
    /// The legacy per-user channels (Persistence): channels, codes, link tokens, dead letters.
    pub personal_channels: Arc<InMemoryPersonalChannels>,
    /// The database side of the verification-mail limits (Persistence).
    pub mail_guard: Arc<InMemoryMailGuard>,
    /// The server registry (Persistence): the servers of the clusters, their incidents and codes, its own small database.
    pub server_registry: Arc<InMemoryServerRegistry>,
    /// The agent runtime (Persistence): policy rows, licences, geo blocks, bootstrap tokens, the CA, revoked serials.
    pub agent_runtime: Arc<InMemoryAgentRuntime>,
    /// The audit log (Persistence): its own small database.
    pub audit_log: Arc<InMemoryAuditLog>,
    /// The audit retention store (Persistence): its own list of rows.
    pub audit_retention: Arc<InMemoryAuditRetention>,
    /// What the platform administrator's lists read (Persistence), its own small database.
    pub platform_admin_read: Arc<InMemoryPlatformAdminRead>,
    /// The accounts (Persistence): its own small database.
    pub accounts: Arc<InMemoryAccounts>,
    /// The licences (Persistence): its own small database.
    pub licences: Arc<InMemoryLicences>,
}

impl Doubles {
    /// Fresh doubles, the clock at 2027-01-01T00:00:00Z.
    pub fn new() -> Self {
        let clock = Arc::new(ManualClock::at_unix(1_798_761_600));
        let clusters = Arc::new(InMemoryClusters::new());
        Doubles {
            bus: Arc::new(InMemoryBus::with_clock(clock.clone())),
            cache: Arc::new(InMemoryCache::new(clock.clone())),
            identity: Arc::new(InMemoryIdentity::with_clock(clock.clone())),
            mailer: Arc::new(RecordingMailer::new()),
            agents: Arc::new(InMemoryAgents::new()),
            agent_directory: Arc::new(InMemoryAgentDirectory::new()),
            favorites: Arc::new(InMemoryFavorites::over(clock.clone(), clusters.clone())),
            mcp_store: Arc::new(InMemoryMcpStore::new(clock.clone())),
            personal_channels: Arc::new(InMemoryPersonalChannels::new(clock.clone())),
            mail_guard: Arc::new(InMemoryMailGuard::new()),
            server_registry: Arc::new(InMemoryServerRegistry::new(clock.clone())),
            agent_runtime: Arc::new(InMemoryAgentRuntime::new(clock.clone())),
            audit_log: Arc::new(InMemoryAuditLog::new(clock.clone())),
            audit_retention: Arc::new(InMemoryAuditRetention::new(clock.clone())),
            platform_admin_read: Arc::new(InMemoryPlatformAdminRead::new(clock.clone())),
            accounts: Arc::new(InMemoryAccounts::new(clock.clone())),
            licences: Arc::new(InMemoryLicences::new(clock.clone())),
            clusters,
            clock,
        }
    }

    /// A [`Ports`] over these doubles (the doubles stay shared: the returned value and `self` see the same state).
    pub fn ports(&self) -> Ports {
        Ports {
            clock: self.clock.clone(),
            bus: self.bus.clone(),
            cache: self.cache.clone(),
            identity_admin: self.identity.clone(),
            token_verifier: self.identity.clone(),
            mailer: self.mailer.clone(),
            agents: self.agents.clone(),
            agent_directory: self.agent_directory.clone(),
            telemetry_viewers: self.agent_directory.clone(),
            favorites: self.favorites.clone(),
            clusters: self.clusters.clone(),
            cluster_access: self.clusters.clone(),
            mcp_store: self.mcp_store.clone(),
            personal_channels: self.personal_channels.clone(),
            mail_guard: self.mail_guard.clone(),
            server_registry: self.server_registry.clone(),
            agent_runtime: self.agent_runtime.clone(),
            audit_log: self.audit_log.clone(),
            audit_retention: self.audit_retention.clone(),
            platform_admin_read: self.platform_admin_read.clone(),
            accounts: self.accounts.clone(),
            licences: self.licences.clone(),
        }
    }
}

impl Default for Doubles {
    fn default() -> Self {
        Self::new()
    }
}
