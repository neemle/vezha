// VEZHA-37: AppState, the entities and OidcConfig (slice H1). Filled by scripts/dev/move-region.py.
// VEZHA-34 D5: the eight entity structs (User, Cluster, Server, AlertRule, Incident, NotificationChannel, GeoBlock,
// GlobalGeoBlock) are plain data in `vezha_domain::entities`; the row mapping stays in `http/dto/convert.rs`.

use crate::*;

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) web_root: PathBuf,
    pub(crate) oidc: Arc<OidcConfig>,
    pub(crate) business_db: PgPool,
    pub(crate) metrics_db: Option<PgPool>,
    /// TEST ONLY (VEZHA-36 O6): the hub of the process, for the tests that play an agent against it. A production build has no such
    /// field: the handlers reach the agents through `ports` (the gateway for commands and tunnels, the directory and the viewers for
    /// what they read), the hub is the composition root's and the gRPC ingress's, so a handler that names it does not compile (the
    /// source scan `no_handler_names_the_agent_hub` pins the same rule in the test build).
    #[cfg(test)]
    pub(crate) agent_hub: Arc<grpc_modes::AgentHub>,
    pub(crate) geoip_reader: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
    pub(crate) metrics: Arc<metrics::VezhaMetrics>,
    /// SHA256 (hex lowercase) and byte size of each agent binary in
    /// the downloads directory, keyed by file name.
    pub(crate) agent_binary_checksums: HashMap<String, (String, u64)>,
    /// The directory the agent binaries (and their `.sig` sidecars) are read from: the one the
    /// checksums above were computed in (VEZHA-74: the upgrade used to read the sidecar from the
    /// literal `/app/downloads` whatever this was).
    pub(crate) agent_binary_dir: PathBuf,
    /// The public base URL (`PUBLIC_BASE_URL`, scheme and authority, no path) the agents download
    /// their upgrade from. The download URL of an upgrade command is built from this and from
    /// nothing a request carries (VEZHA-225). `None`: upgrades are refused.
    pub(crate) public_base_url: Option<String>,
    /// `INSECURE_DEV_UPGRADE_URL_FROM_HEADERS`: with no `public_base_url`, build the URL from the
    /// request's `X-Forwarded-Host` / `Host` as before. Development only; never set under
    /// `PRODUCTION` (the configuration drops it there).
    pub(crate) dev_upgrade_url_from_headers: bool,
    /// `INSECURE_DEV_COOKIES` (already false under `PRODUCTION`): a WebSocket handshake from the
    /// origin of the frontend dev server ([`WS_DEV_ORIGINS`]) is accepted too (VEZHA-144).
    pub(crate) ws_dev_origins: bool,
    /// Who counts as the caller of an HTTP request: the TCP peer, or an entry of
    /// `X-Forwarded-For` counted from the right (`TRUSTED_PROXY_COUNT`, VEZHA-209).
    pub(crate) client_ip: Arc<client_ip::ClientIpPolicy>,
    /// `SESSION_UNANSWERED_TICK_LIMIT` (VEZHA-214): consecutive watchdog ticks that could not
    /// reach the database after which a non-administrator's session ends; 0 = no bound.
    pub(crate) session_unanswered_tick_limit: u32,
    /// The abuse limits of the VEZHA-22 fix batch: the per-user limit on state-changing requests,
    /// the cap on concurrent WebSocket / SSE sessions, the limit on the agent download and the
    /// maximum age of a remote-control session (see `abuse_limits`).
    pub(crate) abuse: Arc<abuse_limits::AbuseLimits>,
    /// What the identity provider says about the accounts of open sessions (see `idp_standing`).
    pub(crate) idp_standing: Arc<idp_standing::IdpStanding>,
    /// The platform-wide bounds on verification mail: per source, per recipient domain and a
    /// global daily ceiling (VEZHA-235).
    pub(crate) verification_mail: Arc<verification_mail_guard::VerificationMailGuard>,
    /// The channels a `send-otp` is mailing right now (VEZHA-103): the code is stored only after
    /// the relay accepted the mail, so the 2-minute resend guard (which reads the stored code) is
    /// blind to a send that is still on its way; this is the part of it that covers that time. One
    /// per process, like the guard it completes.
    pub(crate) otp_sends_in_flight: Arc<std::sync::Mutex<std::collections::HashSet<Uuid>>>,
    /// Single flight, run bound and minimum interval of `POST /api/platform-admin/vacuum-metrics`
    /// (VEZHA-83, see `vacuum_gate`). One per process.
    pub(crate) metrics_vacuum: Arc<vacuum_gate::VacuumGate>,
    /// `AUDIT_TERMINAL_INPUT` (VEZHA-205), read once at start: what the terminal audit does with
    /// input typed while the PTY echoes nothing. Unset = `echo-aware`.
    pub(crate) audit_input_policy: terminal_audit_mode::InputPolicy,
    /// MCP access to managed servers (VEZHA-25 A3): the `MCP_ENABLED` switch, the per-token and the
    /// global negative limiters, the coalescer of denied-call audit rows. Off by default.
    pub(crate) mcp: Arc<mcp::McpRuntime>,
    /// The outbound ports of the application (VEZHA-36 O0): the agent gateway, the event bus, the cache, the identity provider,
    /// the mailer, the clock and (VEZHA-35 PG1) the process favourites, as trait objects. ONE field: a later slice appends a
    /// field to `Ports` and replaces its placeholder in [`business_ports`]; it never touches this struct. The favourites port
    /// is the first one a call site reads (`http/favorites.rs`); since VEZHA-36 O5b the agent commands (`execute_agent_command`, the
    /// agent upgrade) go through `ports.agents`, the routing gateway over the hub and, with a bus, the relay; since O5c so do the agent
    /// TUNNELS (the `http/ws*.rs` sessions: `open_tunnel`) and the dashboard's live session counts; since O6 what the handlers READ of
    /// the agents (`connected_count`, `latest_telemetry`, the address policy of a stream, the viewers of the on-demand collectors) goes
    /// through `ports.agent_directory` / `ports.telemetry_viewers`, and "is there a way to the agent" through `ports.agents.reachable`.
    /// What stays on the hub is its inbound side (streams, ingest, policy), which no handler of the HTTP side touches.
    pub(crate) ports: Arc<vezha_application::Ports>,
    /// The notification channel use cases of the clusters (VEZHA-208 S7b-2): create, update, delete, list, test send, the delivery log,
    /// over the notification repositories (a pool of their own), the registry of the HTTP channels and the secret cipher. Built ONCE by
    /// `bootstrap::notify_channels::compose_channel_service` from `open_pg_adapters`: only the business API has it (the other modes
    /// build nothing of it). The routes of `http/notification_channels.rs` call it and hold no SQL.
    pub(crate) channels: Arc<vezha_application::ChannelService>,
}

impl AppState {
    /// The event bus when the deployment HAS one (VEZHA-36 O1b: `NATS_URL` set and its settings usable), `None` for the disabled bus.
    /// What every handler that used to test `state.nats_client` for `Some` asks: the cases `None` stands for (no relay, no
    /// announcement, a closed socket) are the cases of a deployment without NATS and are not the cases of a NATS that is down (the
    /// bus is `Some` then and its calls fail).
    pub(crate) fn nats(&self) -> Option<SharedBus> {
        configured(&self.ports.bus)
    }
}

/// `Some(bus)` unless `bus` is the disabled bus (see [`AppState::nats`]).
pub(crate) fn configured(bus: &SharedBus) -> Option<SharedBus> {
    bus.is_configured().then(|| bus.clone())
}

/// The clock port over the backend's `datetime` facade (the one place that reads the system clock).
pub(crate) struct BackendClock;

impl vezha_application::Clock for BackendClock {
    fn now(&self) -> Timestamp {
        datetime::now()
    }
}

/// The adapters the composition root hands to [`business_ports`], by NAME (VEZHA-36 O3b integration; before it the function took them
/// as positional parameters). A slice that wires another port ADDS a field here, a line in the destructure of [`business_ports`] and
/// the `Ports { .. }` entry, and one `name: value` at the one call in `assemble_app_state_with`; no existing line changes, so the
/// slices that follow (O4b the mailer, O2b the cache and the bus, O1b the agent gateway and the bus) do not conflict on a parameter list.
pub(crate) struct BusinessAdapters {
    /// The process favourites over the Postgres adapter.
    pub(crate) favorites: Arc<dyn vezha_application::ProcessFavorites>,
    /// The cluster directory over the Postgres adapter (VEZHA-35 PG2a), on the SAME pool as `favorites`.
    pub(crate) clusters: Arc<dyn vezha_application::ClusterDirectory>,
    /// The cluster access facts over the Postgres adapter (VEZHA-35 PG2b), on the SAME pool as `favorites` and `clusters`.
    pub(crate) cluster_access: Arc<dyn vezha_application::ClusterAccess>,
    /// The MCP module's store over the Postgres adapter (VEZHA-29 S-RAW-3), on the favourites pool.
    pub(crate) mcp_store: Arc<dyn vezha_application::McpStore>,
    /// The legacy per-user Email / Telegram channel path over the Postgres adapter (VEZHA-29 S-RAW-12), on the favourites pool.
    pub(crate) personal_channels: Arc<dyn vezha_application::PersonalChannels>,
    /// The database side of the verification-mail limits over the Postgres adapter (VEZHA-29 S-RAW-12), on the favourites pool.
    pub(crate) mail_guard: Arc<dyn vezha_application::MailGuard>,
    /// The servers of the clusters over the Postgres adapter (VEZHA-29 S-RAW-7): the reads on the directory pool, the writes on the favourites pool.
    pub(crate) server_registry: Arc<dyn vezha_application::ServerRegistry>,
    /// The agent runtime over the Postgres adapter (VEZHA-29 S-RAW-7), on the agent pool of its own.
    pub(crate) agent_runtime: Arc<dyn vezha_application::AgentRuntime>,
    /// The audit log over the Postgres adapter (VEZHA-29 S-RAW-13), on the favourites pool.
    pub(crate) audit_log: Arc<dyn vezha_application::AuditLog>,
    /// The store side of the audit retention worker over the Postgres adapter (VEZHA-29 S-RAW-13): a connection of its own per run.
    pub(crate) audit_retention: Arc<dyn vezha_application::AuditRetention>,
    /// What the platform administrator's lists, the admin dashboard, the health probe, the gauges and the identity reconciliation read
    /// (VEZHA-29 S-RAW-9), over the Postgres adapter (on the directory pool; the online count on a pool of the metrics database).
    pub(crate) platform_admin_read: Arc<dyn vezha_application::PlatformAdminRead>,
    /// The accounts (VEZHA-29 S-RAW-11) over the Postgres adapter: the lookups on the account pool, the writes on the favourites pool.
    pub(crate) accounts: Arc<dyn vezha_application::Accounts>,
    /// The licence lifecycle (VEZHA-29 S-RAW-11) over the Postgres adapter, on the favourites pool.
    pub(crate) licences: Arc<dyn vezha_application::Licences>,
    /// The ONE Keycloak adapter that sits behind both identity ports.
    pub(crate) identity: Arc<vezha_adapter_keycloak::KeycloakIdentity>,
    /// The cache of the process (VEZHA-36 O2b): a `RedisCache` when `REDIS_CONNECTION` names a server, a `DisabledCache` when it is
    /// unset. Built ONCE by [`cache_from_addr`](crate::bootstrap::config::cache_from_addr); the embedded gRPC ingress shares it.
    pub(crate) cache: SharedCache,
    /// The mailer (VEZHA-36 O4b): the SMTP adapter or the disabled one, composed ONCE from `SMTP_*` by `bootstrap::mail::compose_mailer` (the
    /// `notifications` process composes its own, the same way: it builds no `Ports`).
    pub(crate) mailer: Arc<dyn vezha_application::Mailer>,
    /// The event bus (VEZHA-36 O1b): a `NatsEventBus` (the process-wide sealer, the bounded connect) when `NATS_URL` names a server, a
    /// `DisabledBus` when it is unset. Built ONCE by [`compose_bus`](crate::bootstrap::bus::compose_bus); the embedded gRPC ingress and
    /// the config relay of the hub take it from `Ports`.
    pub(crate) bus: SharedBus,
    /// The agent hub of the process (VEZHA-36 O5b): the one the gRPC ingress embedded in the process registers the agents' streams on.
    /// [`business_ports`] builds the agent gateway over it (the local link) and over `bus` (the relay, only when the deployment has
    /// a bus): the routing gateway `Ports::agents`, local first, else the relay, else "not connected".
    pub(crate) agent_hub: Arc<grpc_modes::AgentHub>,
}

#[cfg(test)]
impl BusinessAdapters {
    /// The adapters of a test that wires ONE port for real (the mailer, the identity provider): the persistence ports not wired, a
    /// disabled cache and bus, and a hub of its own that holds no agent.
    pub(crate) fn for_tests(
        identity: Arc<vezha_adapter_keycloak::KeycloakIdentity>,
        mailer: Arc<dyn vezha_application::Mailer>,
    ) -> BusinessAdapters {
        let unwired = unwired_ports();
        BusinessAdapters {
            favorites: unwired.favorites.clone(),
            clusters: unwired.clusters.clone(),
            cluster_access: unwired.cluster_access.clone(),
            mcp_store: unwired.mcp_store.clone(),
            personal_channels: unwired.personal_channels.clone(),
            mail_guard: unwired.mail_guard.clone(),
            server_registry: unwired.server_registry.clone(),
            agent_runtime: unwired.agent_runtime.clone(),
            audit_log: unwired.audit_log.clone(),
            audit_retention: unwired.audit_retention.clone(),
            platform_admin_read: unwired.platform_admin_read.clone(),
            accounts: unwired.accounts.clone(),
            licences: unwired.licences.clone(),
            identity,
            cache: crate::redis_stub::disabled_cache(),
            mailer,
            bus: crate::nats_stub::disabled_bus(),
            agent_hub: grpc_modes::AgentHub::new(),
        }
    }
}

/// The cache port as the call sites hold it: one per process, shared by the HTTP side, the replay guard and the agent loops.
pub(crate) type SharedCache = Arc<dyn vezha_application::CacheStore>;

/// The event bus port as the call sites hold it (VEZHA-36 O1b): one per process; defined in `nats_calls.rs` (see there). A holder that
/// must tell "no NATS in this deployment" from "NATS is down" keeps an `Option<SharedBus>` made by [`configured`] (the cases of the old
/// optional client).
pub(crate) use crate::nats_calls::SharedBus;

/// The ports of the process, built in ONE place (`assemble_app_state`): the real clock, the process favourites over the Postgres
/// adapter, the identity provider (VEZHA-36 O3b: ONE `KeycloakIdentity` behind BOTH identity ports, so the key-set cache and the
/// HTTP client are shared by the admin side and the verifier), the cache, the mailer, the event bus, the agent gateway and the agent
/// directory. EVERY field of `Ports` is named here and no port is left to the placeholder ([`vezha_application::Ports::unwired`] is for
/// tests): a port that a later slice adds to `Ports` is wired here or the crate does not compile (VEZHA-36 O6b, F-2). The in-memory
/// doubles are never constructed outside tests.
pub(crate) fn business_ports(adapters: BusinessAdapters) -> Arc<vezha_application::Ports> {
    // (an exhaustive destructure: a field a later slice adds to `BusinessAdapters` that is not put into `Ports` here does not compile)
    let BusinessAdapters {
        favorites,
        clusters,
        cluster_access,
        mcp_store,
        personal_channels,
        mail_guard,
        server_registry,
        agent_runtime,
        audit_log,
        audit_retention,
        platform_admin_read,
        accounts,
        licences,
        identity,
        cache,
        mailer,
        bus,
        agent_hub,
    } = adapters;
    // the reads and the viewer control of the hub (VEZHA-36 O6): ONE local implementation behind both ports, over the hub of the process
    // (the same one the gateway's local link and the gRPC ingress use)
    let directory = Arc::new(grpc_modes::LocalAgentDirectory::new(agent_hub.clone()));
    // (EXHAUSTIVE: every field of `Ports` is named, `clock` too, and there is no `..Ports::unwired(..)` tail. A port that a later slice
    // adds to `Ports` and forgets here does not compile, instead of being the placeholder of a test in production, which for an
    // infallible port answered "no agent, no sample" without a word: VEZHA-36 O6b, F-2 of the O6 QA. `exhaustive_composition_tests` pins it.)
    let agents = agent_gateway(agent_hub, &bus);
    Arc::new(vezha_application::Ports {
        clock: Arc::new(BackendClock),
        bus,
        cache,
        identity_admin: identity.clone(),
        token_verifier: identity,
        mailer,
        agents,
        agent_directory: directory.clone(),
        telemetry_viewers: directory,
        favorites,
        clusters,
        cluster_access,
        mcp_store,
        personal_channels,
        mail_guard,
        server_registry,
        agent_runtime,
        audit_log,
        audit_retention,
        platform_admin_read,
        accounts,
        licences,
    })
}

/// The agent gateway of the process (VEZHA-36 O5b): the routing gateway over the local link (the hub of this process) and, when the
/// deployment has a bus (`NATS_URL` set and usable: [`configured`]), the relay over it. The policy of `execute_agent_command` of
/// before, as a value: the hub when the agent is connected to THIS node, else the relay, else "Agent not connected" (single node).
/// Whether there is a bus does not change while the process runs (the disabled bus is a type, a connected one stays configured
/// while it retries), so deciding it here, once, is what `state.nats()` at each call decided.
pub(crate) fn agent_gateway(
    agent_hub: Arc<grpc_modes::AgentHub>,
    bus: &SharedBus,
) -> Arc<dyn vezha_application::AgentGateway> {
    // the relay asks the hub for its owner gate (VEZHA-174: the decision and its counters stay on the hub, shared by `Arc`, O5a decision Q3)
    let gate: Arc<dyn crate::agent_relay::TunnelOutGate> = agent_hub.clone();
    let local: Arc<dyn vezha_application::AgentGateway> =
        Arc::new(grpc_modes::LocalAgentLink::new(agent_hub));
    let relay = configured(bus).map(|bus| {
        Arc::new(crate::agent_relay::RelayAgentLink::new(bus, gate))
            as Arc<dyn vezha_application::AgentGateway>
    });
    Arc::new(vezha_application::RoutingGateway::new(local, relay))
}

/// TEST ONLY: [`agent_gateway`] over `hub` and an optional bus (`None`: the disabled bus, a single node), the gateway the session rigs of the tests
/// hand to the real session functions (VEZHA-36 O5c). One value per rig: it is the relay that counts the sessions it opened.
#[cfg(test)]
pub(crate) fn test_gateway(
    hub: &Arc<grpc_modes::AgentHub>,
    nats: Option<SharedBus>,
) -> Arc<dyn vezha_application::AgentGateway> {
    let bus: SharedBus = nats.unwrap_or_else(|| Arc::new(vezha_adapter_nats::DisabledBus));
    agent_gateway(hub.clone(), &bus)
}

/// Ports with EVERY port not wired (the tests of the placeholders).
#[cfg(test)]
pub(crate) fn unwired_ports() -> Arc<vezha_application::Ports> {
    Arc::new(vezha_application::Ports::unwired(Arc::new(BackendClock)))
}

/// What the handlers read of the identity provider's configuration (VEZHA-36 O3b). Everything else the OIDC / Keycloak settings
/// hold (the endpoint URLs, the secrets, the key-set cache, the audiences, the admin credentials) belongs to the
/// `vezha-adapter-keycloak` adapter, which `AppState::ports` carries behind the two identity ports; it is built from the same
/// settings in the same place (`build_oidc_with_clock`).
#[derive(Clone)]
pub(crate) struct OidcConfig {
    /// The issuer URL as the backend reaches it (no trailing slash).
    pub(crate) issuer_url: String,
    /// External (browser-facing) issuer URL; falls back to `issuer_url`.
    pub(crate) external_issuer_url: String,
    /// The backend's own client (`OIDC_CLIENT_ID`).
    pub(crate) client_id: String,
    /// The scope a password grant asks for.
    pub(crate) scope: String,
    /// Bounds the warning of a failed acceptance of pending invitations (VEZHA-70 batch 4).
    pub(crate) acceptance_failed_warn: Arc<LogGate>,
}
