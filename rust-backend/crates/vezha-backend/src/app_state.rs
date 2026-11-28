// VEZHA-37: AppState, the entities and OidcConfig (slice H1). Filled by scripts/dev/move-region.py.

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
    /// the mailer and the clock, as trait objects. ONE field: a later slice (O1..O5) appends a field to `Ports` and replaces
    /// its placeholder in [`unwired_ports`]; it never touches this struct. Nothing calls a port yet.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "no call site reads a port until slices O1..O5 (VEZHA-36)"
        )
    )]
    pub(crate) ports: Arc<vezha_application::Ports>,
}

/// The clock port over the backend's `datetime` facade (the one place that reads the system clock).
pub(crate) struct BackendClock;

impl vezha_application::Clock for BackendClock {
    fn now(&self) -> Timestamp {
        datetime::now()
    }
}

/// The ports of the process, built in ONE place (`build_app_state_from`): the real clock and every other port NOT WIRED
/// ([`vezha_application::Ports::unwired`]: each call fails with a typed `NotWired` error naming the port). The adapter slices
/// replace the placeholders here, one integration each, and the in-memory doubles are never constructed outside tests.
pub(crate) fn unwired_ports() -> Arc<vezha_application::Ports> {
    Arc::new(vezha_application::Ports::unwired(Arc::new(BackendClock)))
}

#[cfg(test)]
mod ports_tests {
    use vezha_application::{BusError, CacheError, Clock, NotWired};

    use super::*;

    #[test]
    fn the_clock_port_reads_the_backend_clock() {
        let before = datetime::now();
        let read = BackendClock.now();
        let after = datetime::now();
        assert!(before <= read && read <= after);
    }

    #[tokio::test]
    async fn the_unwired_ports_fail_with_the_name_of_the_port() {
        let ports = unwired_ports();
        let subject = vezha_application::Subject::new("t.s").unwrap();
        assert_eq!(
            ports.bus.publish(&subject, Default::default()).await,
            Err(BusError::NotWired(NotWired {
                port: "event_bus",
                operation: "publish"
            }))
        );
        assert!(matches!(
            ports.cache.latest_telemetry(Uuid::nil()).await,
            Err(CacheError::NotWired(_))
        ));
    }

    /// The real assembly (`build_app_state_from`) carries the ports: this is the only place a state is built, so a
    /// state without them cannot exist.
    #[tokio::test]
    async fn the_app_state_of_the_test_harness_carries_unwired_ports() {
        let app = crate::http_harness::TestApp::unconnected().await;
        let err = app
            .state
            .ports
            .agents
            .send_command(
                Uuid::nil(),
                vezha_application::Command {
                    kind: 1,
                    params: Default::default(),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.kind,
            vezha_application::GatewayErrorKind::NotWired(NotWired {
                port: "agent_gateway",
                operation: "send_command"
            })
        );
    }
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

#[derive(Clone)]
pub(crate) struct User {
    pub(crate) id: Uuid,
    pub(crate) email: String,
    pub(crate) password: String,
    pub(crate) name: String,
    pub(crate) is_admin: bool,
    pub(crate) created_at: Timestamp,
    pub(crate) license_level: String,
    pub(crate) license_expires_at: Option<Timestamp>,
    pub(crate) platform_paused: bool,
    pub(crate) ip_mismatch_policy: String,
    pub(crate) blocked_at: Option<Timestamp>,
    pub(crate) deleted_at: Option<Timestamp>,
}

#[derive(Clone)]
pub(crate) struct Cluster {
    pub(crate) id: Uuid,
    pub(crate) owner_id: Uuid,
    pub(crate) name: String,
    pub(crate) offline_threshold_seconds: i32,
    // The column is stored and returned by the SQL; no response carries it
    #[allow(dead_code)]
    pub(crate) metric_window_config_json: Option<String>,
    pub(crate) selected_charts_json: Option<String>,
    pub(crate) enabled_collectors_json: Option<String>,
    pub(crate) created_at: Timestamp,
}

#[derive(Clone)]
#[allow(dead_code)] // last_seen_at reserved for heartbeat-based presence calc
pub(crate) struct Server {
    pub(crate) id: Uuid,
    pub(crate) cluster_id: Uuid,
    pub(crate) name: String,
    pub(crate) hostname: Option<String>,
    pub(crate) os: Option<String>,
    pub(crate) pinned_ip: Option<String>,
    pub(crate) platform_paused: bool,
    pub(crate) ingest_mode: String,
    pub(crate) alias: Option<String>,
    pub(crate) ip_stick_mode: bool,
    pub(crate) created_at: Timestamp,
    pub(crate) agent_version: Option<String>,
    pub(crate) arch: Option<String>,
    pub(crate) last_ip: Option<String>,
    pub(crate) last_seen_at: Option<Timestamp>,
    pub(crate) has_gui: Option<bool>,
}

#[derive(Clone)]
pub(crate) struct AlertRule {
    pub(crate) id: Uuid,
    pub(crate) user_id: Uuid,
    pub(crate) cluster_id: Uuid,
    pub(crate) metric_key: String,
    pub(crate) dimension_filter_json: Option<String>,
    pub(crate) comparator: String,
    pub(crate) warn_enabled: bool,
    pub(crate) warn_threshold: i32,
    pub(crate) crit_enabled: bool,
    pub(crate) crit_threshold: i32,
    pub(crate) cooldown_seconds: i32,
    pub(crate) channels_json: Option<String>,
    pub(crate) target_user_id: Option<Uuid>,
    pub(crate) group_id: Option<Uuid>,
    pub(crate) created_at: Timestamp,
}

#[derive(Clone)]
pub(crate) struct Incident {
    pub(crate) id: Uuid,
    pub(crate) cluster_id: Uuid,
    pub(crate) server_id: Option<Uuid>,
    #[allow(dead_code)]
    pub(crate) title: String,
    pub(crate) incident_type: String,
    pub(crate) severity: String,
    pub(crate) is_global: bool,
    pub(crate) started_at: Option<Timestamp>,
    pub(crate) ended_at: Option<Timestamp>,
    pub(crate) metadata_json: Option<String>,
    pub(crate) acknowledged_at: Option<Timestamp>,
    pub(crate) acknowledged_by: Option<Uuid>,
    pub(crate) created_at: Timestamp,
}

#[derive(Clone)]
pub(crate) struct NotificationChannel {
    pub(crate) id: Uuid,
    pub(crate) user_id: Uuid,
    pub(crate) channel_type: String,
    pub(crate) config_json: String,
    pub(crate) display_name: Option<String>,
    pub(crate) verified: bool,
    pub(crate) created_at: Timestamp,
}

#[derive(Clone)]
pub(crate) struct GeoBlock {
    pub(crate) id: Uuid,
    pub(crate) customer_id: Uuid,
    pub(crate) level: String,
    pub(crate) code: String,
    pub(crate) created_at: Timestamp,
}

#[derive(Clone)]
pub(crate) struct GlobalGeoBlock {
    pub(crate) id: Uuid,
    pub(crate) level: String,
    pub(crate) code: String,
    pub(crate) block_type: String,
    pub(crate) created_at: Timestamp,
}
