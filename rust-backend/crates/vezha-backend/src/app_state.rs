// VEZHA-37: AppState, the entities and OidcConfig (slice H1). Filled by scripts/dev/move-region.py.
// VEZHA-34 D5: the eight entity structs (User, Cluster, Server, AlertRule, Incident, NotificationChannel, GeoBlock,
// GlobalGeoBlock) are plain data in `vezha_domain::entities`; the row mapping stays in `http/dto/convert.rs`.

use crate::*;

#[derive(Clone)]
pub(crate) struct SmtpConfig {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) user: String,
    pub(crate) pass: String,
    pub(crate) from: String,
}

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) web_root: PathBuf,
    pub(crate) oidc: Arc<OidcConfig>,
    pub(crate) business_db: PgPool,
    pub(crate) metrics_db: Option<PgPool>,
    pub(crate) agent_hub: Arc<grpc_modes::AgentHub>,
    pub(crate) geoip_reader: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
    pub(crate) redis_conn: Option<redis::aio::ConnectionManager>,
    pub(crate) nats_client: Option<async_nats::Client>,
    pub(crate) metrics: Arc<metrics::VezhaMetrics>,
    pub(crate) smtp_config: Option<SmtpConfig>,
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
    /// is the first one a call site reads (`http/favorites.rs`); the other ports are still the placeholders of
    /// [`vezha_application::Ports::unwired`] until slices O1..O5.
    pub(crate) ports: Arc<vezha_application::Ports>,
}

/// The clock port over the backend's `datetime` facade (the one place that reads the system clock).
pub(crate) struct BackendClock;

impl vezha_application::Clock for BackendClock {
    fn now(&self) -> Timestamp {
        datetime::now()
    }
}

/// The ports of the process, built in ONE place (`assemble_app_state`): the real clock, the process favourites over the Postgres
/// adapter, and every other port NOT WIRED ([`vezha_application::Ports::unwired`]: each call fails with a typed `NotWired` error
/// naming the port). The adapter slices replace the placeholders here, one integration each, and the in-memory doubles are never
/// constructed outside tests.
pub(crate) fn business_ports(
    favorites: Arc<dyn vezha_application::ProcessFavorites>,
) -> Arc<vezha_application::Ports> {
    Arc::new(vezha_application::Ports {
        favorites,
        ..vezha_application::Ports::unwired(Arc::new(BackendClock))
    })
}

/// Ports with EVERY port not wired (the tests of the placeholders).
#[cfg(test)]
pub(crate) fn unwired_ports() -> Arc<vezha_application::Ports> {
    Arc::new(vezha_application::Ports::unwired(Arc::new(BackendClock)))
}

#[derive(Clone)]
pub(crate) struct OidcConfig {
    pub(crate) issuer_url: String,
    /// External (browser-facing) issuer URL; falls back to `issuer_url`.
    pub(crate) external_issuer_url: String,
    pub(crate) token_url: String,
    pub(crate) userinfo_url: String,
    /// Keycloak JWKS endpoint, used by `verify_admin_role` (TASK-039-H)
    /// for defence-in-depth on the platform-admin claim. Without local
    /// signature verification, role elevation only requires bypassing
    /// the userinfo endpoint round-trip — anyone who could intercept or
    /// cache that response could mint a fake "platform-admin" claim.
    pub(crate) jwks_url: String,
    /// Lazily populated, cached for `jwks_ttl` (default `JWKS_CACHE_TTL`, 5 min). RwLock so the
    /// hot path (read for verify) doesn't serialise on the refresh.
    pub(crate) jwks_cache: Arc<tokio::sync::RwLock<JwksCacheInner>>,
    pub(crate) client_id: String,
    pub(crate) client_secret: Option<String>,
    pub(crate) scope: String,
    pub(crate) http_client: HttpClient,
    pub(crate) admin_base_url: String,
    pub(crate) admin_username: String,
    pub(crate) admin_password: String,
    pub(crate) realm: String,
    /// Service account client credentials (preferred over admin user/password)
    pub(crate) service_client_id: Option<String>,
    pub(crate) service_client_secret: Option<String>,
    /// Bounds the warning `verify_admin_role` logs when it cannot verify a token
    /// (VEZHA-213): while the JWKS endpoint is down EVERY authenticated request
    /// ends there, so an unbounded warning would be one line per request.
    pub(crate) admin_unverified_warn: Arc<LogGate>,
    /// Bounds the warning of a failed acceptance of pending invitations (VEZHA-70 batch 4).
    pub(crate) acceptance_failed_warn: Arc<LogGate>,
    /// `OIDC_AUDIENCE` (VEZHA-55): when not empty, `verify_admin_role` elevates only a token
    /// whose `aud` contains one of these or whose `azp` is one of these. Empty: not checked.
    pub(crate) audiences: Vec<String>,
    /// How long a fetched key set is trusted (`OIDC_JWKS_TTL_SECONDS`, default 300 s).
    pub(crate) jwks_ttl: StdDuration,
    /// The clock the key set's age is read from (a test moves it).
    pub(crate) jwks_clock: Arc<JwksClock>,
}
