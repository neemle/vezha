//! [`Ports`]: every outbound port in ONE struct, held by `AppState` as `ports: Arc<Ports>` (VEZHA-36 O0). A later slice
//! that adds a port appends a field here and never touches `AppState`; the composition root builds the value in ONE place
//! (`AppState` assembly in the backend).

use std::sync::Arc;

use crate::accounts::Accounts;
use crate::agent_directory::{AgentDirectory, TelemetryViewers};
use crate::agent_runtime::AgentRuntime;
use crate::audit_log::AuditLog;
use crate::audit_retention::AuditRetention;
use crate::cache::CacheStore;
use crate::clock::Clock;
use crate::cluster_access::ClusterAccess;
use crate::clusters::ClusterDirectory;
use crate::event_bus::EventBus;
use crate::favorites::ProcessFavorites;
use crate::gateway::AgentGateway;
use crate::identity::{IdentityAdmin, TokenVerifier};
use crate::licences::Licences;
use crate::mail_guard::MailGuard;
use crate::mailer::Mailer;
use crate::mcp_store::McpStore;
use crate::personal_channels::PersonalChannels;
use crate::platform_admin_read::PlatformAdminRead;
use crate::server_registry::ServerRegistry;
use crate::unwired::Unwired;

/// The outbound ports of the application, each as a trait object.
///
/// An integration that the configuration leaves out (`NATS_URL`, `REDIS_CONNECTION`, `SMTP_*` unset) is still a field: its
/// adapter answers every call with the port's `NotConfigured` error, which the caller treats as it treats `None` today.
#[derive(Clone)]
pub struct Ports {
    /// What time it is.
    pub clock: Arc<dyn Clock>,
    /// The event bus (NATS).
    pub bus: Arc<dyn EventBus>,
    /// The cache (Redis).
    pub cache: Arc<dyn CacheStore>,
    /// The identity provider's admin side (Keycloak).
    pub identity_admin: Arc<dyn IdentityAdmin>,
    /// What a presented access token says (Keycloak).
    pub token_verifier: Arc<dyn TokenVerifier>,
    /// The mail relay (SMTP).
    pub mailer: Arc<dyn Mailer>,
    /// The way to the agents (the hub, the relay).
    pub agents: Arc<dyn AgentGateway>,
    /// What the handlers read of the agents connected to this node: their count, the latest telemetry sample, the address policy of
    /// their streams (the hub; VEZHA-36 O6).
    pub agent_directory: Arc<dyn AgentDirectory>,
    /// The viewers of the on-demand collectors of the live-telemetry stream (the hub; VEZHA-36 O6).
    pub telemetry_viewers: Arc<dyn TelemetryViewers>,
    /// The process favourites (Postgres): the first persistence port (VEZHA-35 PG1).
    pub favorites: Arc<dyn ProcessFavorites>,
    /// The clusters, as far as the moved routes read them (Postgres, VEZHA-35 PG2a): the owner of a cluster.
    pub clusters: Arc<dyn ClusterDirectory>,
    /// What the access rules of the routes read of a cluster: its owner and the owner's standing, the member rows, the legacy
    /// grants (Postgres, VEZHA-35 PG2b).
    pub cluster_access: Arc<dyn ClusterAccess>,
    /// What the MCP module reads and writes: the access tokens of a cluster, their grants, the per-server MCP settings and the audit
    /// rows of the calls and of the administration (Postgres, VEZHA-29 S-RAW-3).
    pub mcp_store: Arc<dyn McpStore>,
    /// The legacy per-user Email / Telegram channel path: the channels, their verification codes and attempt counters, the Telegram link
    /// tokens and the dead letters of the notification worker (Postgres, VEZHA-29 S-RAW-12).
    pub personal_channels: Arc<dyn PersonalChannels>,
    /// The database side of the verification-mail limits: the global day ceiling and the per-address and per-user send logs (Postgres,
    /// VEZHA-29 S-RAW-12). A failed call REFUSES the mail (fail closed).
    pub mail_guard: Arc<dyn MailGuard>,
    /// The servers of the clusters, as the administration of a cluster reads and writes them (Postgres, VEZHA-29 S-RAW-7).
    pub server_registry: Arc<dyn ServerRegistry>,
    /// What the agent side reads and writes in the business database: the policy of a stream, the hello, the HOT `last_seen_at`, the
    /// bootstrap tokens, the certificate authority, the revoked certificates (Postgres, VEZHA-29 S-RAW-7).
    pub agent_runtime: Arc<dyn AgentRuntime>,
    /// The audit log: the write path of the typed-line, remote-action and session rows and the cluster audit read (Postgres, VEZHA-29
    /// S-RAW-13).
    pub audit_log: Arc<dyn AuditLog>,
    /// The store side of the audit retention worker (Postgres, VEZHA-29 S-RAW-13): a session of its own per run.
    pub audit_retention: Arc<dyn AuditRetention>,
    /// What the platform administrator's lists, the admin dashboard, the health probe, the Prometheus gauges and the identity
    /// reconciliation read (Postgres, VEZHA-29 S-RAW-9).
    pub platform_admin_read: Arc<dyn PlatformAdminRead>,
    /// The accounts of the platform: the user lookups of every authenticated request, the provisioning, the admin-flag sync, the legacy
    /// identity tables and the acceptance of invitations (Postgres, VEZHA-29 S-RAW-11).
    pub accounts: Arc<dyn Accounts>,
    /// The licence lifecycle and its assignments to servers (Postgres, VEZHA-29 S-RAW-11).
    pub licences: Arc<dyn Licences>,
}

impl Ports {
    /// Ports with the real clock (the composition root's) and every other port NOT WIRED: each call fails with
    /// [`crate::NotWired`] naming the port and the operation (see `unwired.rs` for the infallible ones: the fail-closed answers of
    /// the token verifier and the gateway reads, and the LOUD panic of the agent directory ports). This is the placeholder of a
    /// test or of a slice that has not wired its port yet (`Ports { bus: adapter, ..Ports::unwired(clock) }`); the production
    /// composition (`business_ports`) does NOT build on it: it names every field, so a port added later and forgotten there does
    /// not compile (VEZHA-36 O6b, F-2). There is deliberately no constructor that fills the ports with the in-memory doubles in a
    /// build without the `test-support` feature.
    pub fn unwired(clock: Arc<dyn Clock>) -> Ports {
        let unwired = Arc::new(Unwired);
        Ports {
            clock,
            bus: unwired.clone(),
            cache: unwired.clone(),
            identity_admin: unwired.clone(),
            token_verifier: unwired.clone(),
            mailer: unwired.clone(),
            agents: unwired.clone(),
            agent_directory: unwired.clone(),
            telemetry_viewers: unwired.clone(),
            favorites: unwired.clone(),
            clusters: unwired.clone(),
            cluster_access: unwired.clone(),
            mcp_store: unwired.clone(),
            personal_channels: unwired.clone(),
            mail_guard: unwired.clone(),
            server_registry: unwired.clone(),
            agent_runtime: unwired.clone(),
            audit_log: unwired.clone(),
            audit_retention: unwired.clone(),
            platform_admin_read: unwired.clone(),
            accounts: unwired.clone(),
            licences: unwired,
        }
    }
}
