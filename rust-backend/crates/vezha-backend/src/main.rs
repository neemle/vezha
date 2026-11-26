use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::env;
use std::net::{SocketAddr, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering};
use std::time::{Duration as StdDuration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{OriginalUri, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use base64::Engine;
use client_ip::extract_client_ip;
use datetime::{Day, Timestamp};
use futures_util::{SinkExt, StreamExt, stream};
use hello_text::{SERVER_LABEL_MAX_BYTES, sanitize_label_text};
use log_gate::{IntervalGate, LogGate, Window};
use path_rejection::ApiPath;
use pbkdf2::pbkdf2_hmac;
use reqwest::Client as HttpClient;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::net::TcpListener;
use tokio::sync::{RwLock, mpsc};
use tokio_postgres::error::SqlState;
use tracing::{error, info, warn};
use uuid::Uuid;

mod abuse_limits;
#[cfg(test)]
mod abuse_limits_tests;
#[cfg(test)]
mod admin_server_licence_tests;
mod admin_server_sort;
#[cfg(test)]
mod agent_download_tests;
#[cfg(test)]
mod agent_hub_tests;
#[cfg(test)]
mod agent_send_qa_tests;
#[cfg(test)]
mod agent_send_tests;
mod alert_eval;
#[cfg(test)]
mod alert_pipeline;
#[cfg(test)]
mod alert_rule_clear_tests;
#[cfg(test)]
mod alert_rule_reference_tests;
#[cfg(test)]
mod alert_rule_validation_tests;
mod alert_window;
#[cfg(test)]
mod app_config_tests;
mod audit_command;
#[cfg(test)]
mod audit_command_qa_tests;
#[cfg(test)]
mod audit_command_tests;
#[cfg(test)]
mod audit_integration_tests;
mod audit_retention;
#[cfg(test)]
mod audit_retention_qa_tests;
#[cfg(test)]
mod audit_retention_survivor_tests;
#[cfg(test)]
mod audit_retention_tests;
#[cfg(test)]
mod auth_admin_sync_tests;
#[cfg(test)]
mod auth_audience_tests;
#[cfg(test)]
mod auth_db_outage_tests;
mod auth_first;
#[cfg(test)]
mod auth_first_qa_tests;
#[cfg(test)]
mod auth_first_tests;
#[cfg(test)]
mod auth_qa64b_tests;
#[cfg(test)]
mod auth_qa_tests;
#[cfg(test)]
mod auth_tests;
#[cfg(test)]
mod berserk2_fix64_tests;
#[cfg(test)]
mod berserk2_qa151_tests;
#[cfg(test)]
mod berserk2_qa64_tests;
#[cfg(test)]
mod berserk2_s2a_tests;
#[cfg(test)]
mod berserk2_s3_tests;
#[cfg(test)]
mod berserk_s2g2_tests;
#[cfg(test)]
mod berserk_s2g2b_tests;
mod browser_socket;
mod ca;
mod channel_config;
#[cfg(test)]
mod channel_config_qa_tests;
#[cfg(test)]
mod channel_config_route_tests;
#[cfg(test)]
mod channel_config_tests;
#[cfg(test)]
mod characterization;
mod client_cert_header;
#[cfg(test)]
mod client_cert_header_tests;
mod client_ip;
#[cfg(test)]
mod client_ip_tests;
#[cfg(test)]
mod cluster_fixture;
#[cfg(test)]
mod cluster_owner_deleted_tests;
mod codes;
#[cfg(test)]
mod connection_string_tests;
mod datetime;
#[cfg(test)]
mod datetime_oracle_tests;
#[cfg(test)]
mod datetime_tests;
#[cfg(test)]
mod db_fault_harness;
mod disk_usage;
#[cfg(test)]
mod disk_usage_tests;
#[cfg(test)]
mod docker_input_tests;
mod enrolment_code;
#[cfg(test)]
mod enrolment_code_qa_tests;
#[cfg(test)]
mod enrolment_code_tests;
mod enrolment_guard;
#[cfg(test)]
mod enrolment_lockout_tests;
#[cfg(test)]
mod enrolment_otp_tests;
#[cfg(test)]
mod envelope_qa64b_tests;
#[cfg(test)]
mod fail_silent_tests;
#[cfg(test)]
mod fake_agent;
mod fixed_status;
#[cfg(test)]
mod grpc_ingress_tests;
mod grpc_modes;
#[cfg(test)]
mod grpc_wire_probe_tests;
mod hello_text;
#[cfg(test)]
mod hello_text_tests;
#[cfg(test)]
mod http_characterization_admin_tests;
#[cfg(test)]
mod http_characterization_alerts_tests;
#[cfg(test)]
mod http_characterization_clusters_tests;
#[cfg(test)]
mod http_characterization_streaming_tests;
#[cfg(test)]
mod http_characterization_tests;
#[cfg(test)]
mod http_harness;
mod idp_standing;
mod incident_visibility;
mod ingest_gate;
mod ingress_guard;
#[cfg(test)]
mod ingress_guard_tests;
mod integrity_input;
#[cfg(test)]
mod integrity_input_tests;
mod ip_stick;
#[cfg(test)]
mod ip_stick_qa_tests;
mod licence_resolver;
#[cfg(test)]
mod licence_resolver_tests;
mod license_duration;
#[cfg(test)]
mod license_duration_tests;
#[cfg(test)]
mod live_session_count_tests;
mod log_filter;
#[cfg(test)]
mod log_filter_tests;
mod log_gate;
#[cfg(test)]
mod log_gate_tests;
#[cfg(test)]
mod mail_stub;
mod metrics;
mod metrics_maintenance;
#[cfg(test)]
mod metrics_maintenance_tests;
mod metrics_partition;
#[cfg(test)]
mod metrics_partition_tests;
mod metrics_retention;
#[cfg(test)]
mod metrics_retention_tests;
mod metrics_rollup;
#[cfg(test)]
mod metrics_rollup_tests;
mod metrics_schema_partitioned;
#[cfg(test)]
mod metrics_t31_fix_tests;
#[cfg(test)]
mod metrics_t31_qa_tests;
mod nats_auth;
#[cfg(test)]
mod nats_auth_tests;
#[cfg(test)]
mod nats_command_error_tests;
#[cfg(test)]
mod nats_keyed_tests;
#[cfg(test)]
mod nats_qa_tests;
#[cfg(test)]
mod nats_stub;
mod nonce_cache;
#[cfg(test)]
mod nonce_cache_tests;
mod notify;
#[cfg(test)]
mod oidc_stub;
#[cfg(test)]
mod owner_gate_tests;
mod owner_standing;
mod pagination;
#[cfg(test)]
mod pagination_route_tests;
#[cfg(test)]
mod pagination_tests;
mod path_rejection;
#[cfg(test)]
mod path_rejection_qa_tests;
mod pg_pool;
#[cfg(test)]
pub(crate) use pg_pool::{BackoffClock, ReconnectBackoff};
pub(crate) use pg_pool::{
    CallerClass, PgConn, PgPool, TICK_CONNECTION, connect_postgres, connect_postgres_within,
};
#[cfg(test)]
mod pg_pool_qa_tests;
#[cfg(test)]
mod pg_pool_tests;
#[cfg(test)]
mod pg_test_harness;
#[cfg(test)]
mod pg_tx_tests;
#[cfg(test)]
mod platform_admin_constraint_tests;
#[cfg(test)]
mod platform_admin_error_mapping_tests;
#[cfg(test)]
mod platform_admin_race_qa_tests;
#[cfg(test)]
mod pool_backoff_tests;
mod prom_text;
#[cfg(test)]
mod prom_text_tests;
mod proto;
#[cfg(test)]
mod qa_run8_be_tests;
#[cfg(test)]
mod raw_h2;
#[cfg(test)]
mod redis_stub;
#[cfg(test)]
mod remote_action_audit_tests;
#[cfg(test)]
mod role_refusal_corpus_tests;
#[cfg(test)]
mod role_refusal_log_tests;
#[cfg(test)]
mod role_refusal_qa_tests;
#[cfg(test)]
mod route_inventory_tests;
#[cfg(test)]
mod security_fix_batch_tests;
#[cfg(test)]
mod security_review_qa22_tests;
#[cfg(test)]
mod server_role_gate_tests;
#[cfg(test)]
mod session_grace_tests;
#[cfg(test)]
mod session_idp_age_tests;
#[cfg(test)]
mod snapshot;
#[cfg(test)]
mod socket_harness;
mod startup;
#[cfg(test)]
mod startup_qa_tests;
#[cfg(test)]
mod startup_tests;
mod storage_health;
#[cfg(test)]
mod storage_health_tests;
#[cfg(test)]
mod stub_net;
#[cfg(test)]
mod surface_qa64b_tests;
#[cfg(test)]
mod telegram_stub;
mod telemetry_ingest;
#[cfg(test)]
mod telemetry_redaction_tests;
mod terminal_audit_mode;
#[cfg(test)]
mod terminal_audit_mode_qa_tests;
#[cfg(test)]
mod terminal_audit_mode_tests;
#[cfg(test)]
mod terminal_audit_tests;
#[cfg(test)]
mod trusted_proxies_wiring_tests;
#[cfg(test)]
mod tunnel_relay_tests;
#[cfg(test)]
mod tx_fault_harness;
#[cfg(test)]
mod upstream_text_guard_tests;
mod vacuum_gate;
#[cfg(test)]
mod vacuum_gate_tests;
#[cfg(test)]
mod vacuum_route_tests;
mod verification_mail_guard;
#[cfg(test)]
mod verification_mail_guard_tests;
#[cfg(test)]
mod wire_compat_edge_tests;
#[cfg(test)]
mod wire_compat_tests;
#[cfg(test)]
mod ws_origin_tests;
#[cfg(test)]
mod ws_platform_admin_recheck_tests;
#[cfg(test)]
mod ws_session_recheck_tests;

/// The latest agent version the server is aware of. When an agent's reported
/// version differs from this, the UI will surface an "upgrade" affordance.
/// Kept in sync with `agent/Cargo.toml` manually.
const LATEST_AGENT_VERSION: &str = "0.8.35";

/// Filename list of agent binaries that may exist in the downloads directory.
/// Used both by the download route and by the startup checksum pre-compute.
const AGENT_BINARY_FILENAMES: &[&str] = &[
    "vezha-agent-linux-musl-x86_64",
    "vezha-agent-macos-x86_64",
    "vezha-agent-macos-aarch64",
    "vezha-agent-windows-x86_64.exe",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServiceMode {
    BusinessApi,
    Enrollment,
    Ingress,
    LiveView,
    AlertEvaluator,
    Notifications,
    AuditExport,
    DbMigrator,
}

#[derive(Clone)]
struct AuxModeState {
    mode: &'static str,
    description: &'static str,
    startup_checks: Vec<AuxModeCheck>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct AuxModeCheck {
    name: String,
    status: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AuxModeInfoResponse {
    mode: &'static str,
    description: &'static str,
    startup_checks: Vec<AuxModeCheck>,
}

#[derive(Clone, Copy)]
struct AuxModeProfile {
    description: &'static str,
    requires_business_db: bool,
    requires_metrics_db: bool,
    required_env: &'static [&'static str],
}

#[derive(Clone)]
struct SmtpConfig {
    host: String,
    port: u16,
    user: String,
    pass: String,
    from: String,
}

#[derive(Clone)]
struct AppState {
    web_root: PathBuf,
    oidc: Arc<OidcConfig>,
    business_db: Option<PgPool>,
    metrics_db: Option<PgPool>,
    store: Arc<RwLock<Store>>,
    agent_hub: Arc<grpc_modes::AgentHub>,
    geoip_reader: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
    redis_conn: Option<redis::aio::ConnectionManager>,
    nats_client: Option<async_nats::Client>,
    metrics: Arc<metrics::VezhaMetrics>,
    smtp_config: Option<SmtpConfig>,
    /// SHA256 (hex lowercase) and byte size of each agent binary in
    /// the downloads directory, keyed by file name.
    agent_binary_checksums: HashMap<String, (String, u64)>,
    /// The directory the agent binaries (and their `.sig` sidecars) are read from: the one the
    /// checksums above were computed in (VEZHA-74: the upgrade used to read the sidecar from the
    /// literal `/app/downloads` whatever this was).
    agent_binary_dir: PathBuf,
    /// The public base URL (`PUBLIC_BASE_URL`, scheme and authority, no path) the agents download
    /// their upgrade from. The download URL of an upgrade command is built from this and from
    /// nothing a request carries (VEZHA-225). `None`: upgrades are refused.
    public_base_url: Option<String>,
    /// `INSECURE_DEV_UPGRADE_URL_FROM_HEADERS`: with no `public_base_url`, build the URL from the
    /// request's `X-Forwarded-Host` / `Host` as before. Development only; never set under
    /// `PRODUCTION` (the configuration drops it there).
    dev_upgrade_url_from_headers: bool,
    /// `INSECURE_DEV_COOKIES` (already false under `PRODUCTION`): a WebSocket handshake from the
    /// origin of the frontend dev server ([`WS_DEV_ORIGINS`]) is accepted too (VEZHA-144).
    ws_dev_origins: bool,
    /// Who counts as the caller of an HTTP request: the TCP peer, or an entry of
    /// `X-Forwarded-For` counted from the right (`TRUSTED_PROXY_COUNT`, VEZHA-209).
    client_ip: Arc<client_ip::ClientIpPolicy>,
    /// `SESSION_UNANSWERED_TICK_LIMIT` (VEZHA-214): consecutive watchdog ticks that could not
    /// reach the database after which a non-administrator's session ends; 0 = no bound.
    session_unanswered_tick_limit: u32,
    /// The abuse limits of the VEZHA-22 fix batch: the per-user limit on state-changing requests,
    /// the cap on concurrent WebSocket / SSE sessions, the limit on the agent download and the
    /// maximum age of a remote-control session (see `abuse_limits`).
    abuse: Arc<abuse_limits::AbuseLimits>,
    /// What the identity provider says about the accounts of open sessions (see `idp_standing`).
    idp_standing: Arc<idp_standing::IdpStanding>,
    /// The platform-wide bounds on verification mail: per source, per recipient domain and a
    /// global daily ceiling (VEZHA-235).
    verification_mail: Arc<verification_mail_guard::VerificationMailGuard>,
    /// The channels a `send-otp` is mailing right now (VEZHA-103): the code is stored only after
    /// the relay accepted the mail, so the 2-minute resend guard (which reads the stored code) is
    /// blind to a send that is still on its way; this is the part of it that covers that time. One
    /// per process, like the guard it completes.
    otp_sends_in_flight: Arc<std::sync::Mutex<std::collections::HashSet<Uuid>>>,
    /// Single flight, run bound and minimum interval of `POST /api/platform-admin/vacuum-metrics`
    /// (VEZHA-83, see `vacuum_gate`). One per process.
    metrics_vacuum: Arc<vacuum_gate::VacuumGate>,
    /// `AUDIT_TERMINAL_INPUT` (VEZHA-205), read once at start: what the terminal audit does with
    /// input typed while the PTY echoes nothing. Unset = `echo-aware`.
    audit_input_policy: terminal_audit_mode::InputPolicy,
}

#[derive(Clone)]
struct OidcConfig {
    issuer_url: String,
    /// External (browser-facing) issuer URL; falls back to `issuer_url`.
    external_issuer_url: String,
    token_url: String,
    userinfo_url: String,
    /// Keycloak JWKS endpoint, used by `verify_admin_role` (TASK-039-H)
    /// for defence-in-depth on the platform-admin claim. Without local
    /// signature verification, role elevation only requires bypassing
    /// the userinfo endpoint round-trip — anyone who could intercept or
    /// cache that response could mint a fake "platform-admin" claim.
    jwks_url: String,
    /// Lazily populated, cached for `jwks_ttl` (default `JWKS_CACHE_TTL`, 5 min). RwLock so the
    /// hot path (read for verify) doesn't serialise on the refresh.
    jwks_cache: Arc<tokio::sync::RwLock<JwksCacheInner>>,
    client_id: String,
    client_secret: Option<String>,
    scope: String,
    http_client: HttpClient,
    admin_base_url: String,
    admin_username: String,
    admin_password: String,
    realm: String,
    /// Service account client credentials (preferred over admin user/password)
    service_client_id: Option<String>,
    service_client_secret: Option<String>,
    /// Bounds the warning `verify_admin_role` logs when it cannot verify a token
    /// (VEZHA-213): while the JWKS endpoint is down EVERY authenticated request
    /// ends there, so an unbounded warning would be one line per request.
    admin_unverified_warn: Arc<LogGate>,
    /// Bounds the warning of a failed acceptance of pending invitations (VEZHA-70 batch 4).
    acceptance_failed_warn: Arc<LogGate>,
    /// `OIDC_AUDIENCE` (VEZHA-55): when not empty, `verify_admin_role` elevates only a token
    /// whose `aud` contains one of these or whose `azp` is one of these. Empty: not checked.
    audiences: Vec<String>,
    /// How long a fetched key set is trusted (`OIDC_JWKS_TTL_SECONDS`, default 300 s).
    jwks_ttl: StdDuration,
    /// The clock the key set's age is read from (a test moves it).
    jwks_clock: Arc<JwksClock>,
}

/// One "could not verify the admin role" warning per this long (VEZHA-213).
const ADMIN_UNVERIFIED_WARN_WINDOW: StdDuration = StdDuration::from_secs(60);

/// One "accepting pending cluster invitations failed" warning per this long (VEZHA-70 batch 4).
const ACCEPTANCE_FAILED_WARN_WINDOW: StdDuration = StdDuration::from_secs(60);

struct JwksCacheInner {
    /// kid -> decoding key. Empty until first refresh.
    keys: HashMap<String, jsonwebtoken::DecodingKey>,
    /// Instant of last successful fetch. None means "never fetched".
    fetched_at: Option<Instant>,
    /// Start of the current window of forced refetches for unknown kids, and how many of
    /// them it has used (VEZHA-55: a flood of unknown kids must not hammer the IdP).
    unknown_kid_window: Option<(Instant, u32)>,
    /// When the last fetch FAILED and why (VEZHA-55 batch 4: the negative cache). Within
    /// `JWKS_FAILURE_BACKOFF` of it no fetch is made: a verification that needs one is `Unknown`
    /// at once. Cleared by the next successful fetch. The keys and `fetched_at` are not touched.
    last_failure: Option<(Instant, String)>,
    /// Single flight: whoever holds it is the only one fetching. Held across the network call
    /// INSTEAD of the cache's write lock, so the readers of a fresh cache are never queued
    /// behind a slow or blackholed identity provider.
    flight: Arc<tokio::sync::Mutex<()>>,
}

impl JwksCacheInner {
    fn empty() -> Self {
        Self {
            keys: HashMap::new(),
            fetched_at: None,
            unknown_kid_window: None,
            last_failure: None,
            flight: Arc::new(tokio::sync::Mutex::new(())),
        }
    }
}

/// After a FAILED fetch of the key set the identity provider is not asked again for this long
/// (VEZHA-55 batch 4): while it is slow or down every authenticated request that reaches
/// `verify_admin_role` would otherwise retry the fetch (10 s each) one after the other.
const JWKS_FAILURE_BACKOFF: StdDuration = StdDuration::from_secs(10);

/// The DEFAULT lifetime of the cached key set (VEZHA-55: it was 1 h): a key withdrawn at
/// the identity provider stops verifying admin tokens after this long. `OIDC_JWKS_TTL_SECONDS`
/// overrides it within `JWKS_TTL_MIN..=JWKS_TTL_MAX`.
const JWKS_CACHE_TTL: StdDuration = StdDuration::from_secs(300);
/// Floor and ceiling of `OIDC_JWKS_TTL_SECONDS` (a value outside is clamped).
const JWKS_TTL_MIN: StdDuration = StdDuration::from_secs(60);
const JWKS_TTL_MAX: StdDuration = StdDuration::from_secs(3600);
/// A kid the fresh cache lacks forces a refetch (a key rotation), but at most this many
/// times per `JWKS_UNKNOWN_KID_WINDOW` per process; past it the token is "could not verify"
/// (`AdminVerdict::Unknown`: not elevated, nothing written) without a call to the IdP.
const JWKS_UNKNOWN_KID_BURST: u32 = 8;
const JWKS_UNKNOWN_KID_WINDOW: StdDuration = StdDuration::from_secs(60);

/// The clock of the JWKS cache: the monotonic clock plus an offset that only a test moves
/// (`advance`), so a test ages the cache past its lifetime without sleeping.
#[derive(Default)]
struct JwksClock {
    offset_millis: std::sync::atomic::AtomicU64,
}

impl JwksClock {
    fn now(&self) -> Instant {
        Instant::now()
            + StdDuration::from_millis(self.offset_millis.load(std::sync::atomic::Ordering::SeqCst))
    }

    #[cfg(test)]
    fn advance(&self, by: StdDuration) {
        self.offset_millis.fetch_add(
            u64::try_from(by.as_millis()).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::SeqCst,
        );
    }
}

/// `OIDC_JWKS_TTL_SECONDS` as a lifetime: absent or unparsable -> the default (an
/// unparsable value is logged), anything else clamped to `JWKS_TTL_MIN..=JWKS_TTL_MAX`.
fn jwks_ttl_from_setting(raw: Option<&str>) -> StdDuration {
    let Some(raw) = raw else {
        return JWKS_CACHE_TTL;
    };
    match raw.trim().parse::<u64>() {
        Ok(seconds) => StdDuration::from_secs(seconds).clamp(JWKS_TTL_MIN, JWKS_TTL_MAX),
        Err(_) => {
            warn!("OIDC_JWKS_TTL_SECONDS is not a whole number of seconds; using the default");
            JWKS_CACHE_TTL
        }
    }
}

/// `OIDC_AUDIENCE`: comma-separated, blanks dropped.
fn audiences_from_setting(raw: Option<&str>) -> Vec<String> {
    raw.map(|list| {
        list.split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(str::to_string)
            .collect()
    })
    .unwrap_or_default()
}

/// The bound on one call to the identity provider (userinfo, JWKS, token, admin API).
#[cfg(not(test))]
const OIDC_HTTP_TIMEOUT: StdDuration = StdDuration::from_secs(10);
/// The same bound in a test process, long enough never to fire by itself: the suites run
/// hundreds of apps and identity-provider stubs on a handful of threads, so under CPU load
/// (a busy CI runner, a loaded laptop) a loopback round trip to the in-process stub can wait
/// for the CPU longer than 10 s. The production bound then turned a slow answer into a
/// transport error, `0x0001001D` instead of the recorded answer (the `/metrics` cases of the
/// `health_auth` snapshots failed 3 runs of 5 under 48 busy loops; VEZHA-182 TL review).
/// A real IdP that never answers is not modelled by any test.
#[cfg(test)]
const OIDC_HTTP_TIMEOUT: StdDuration = StdDuration::from_secs(300);

#[derive(Default)]
struct Store {
    users: HashMap<Uuid, User>,
    users_by_email: HashMap<String, Uuid>,
    clusters: HashMap<Uuid, Cluster>,
    cluster_members: HashMap<Uuid, HashMap<Uuid, String>>,
    servers: HashMap<Uuid, Server>,
}

#[derive(Clone)]
struct User {
    id: Uuid,
    email: String,
    password: String,
    name: String,
    is_admin: bool,
    created_at: Timestamp,
    license_level: String,
    license_expires_at: Option<Timestamp>,
    platform_paused: bool,
    ip_mismatch_policy: String,
    blocked_at: Option<Timestamp>,
    deleted_at: Option<Timestamp>,
}

#[derive(Clone)]
struct Cluster {
    id: Uuid,
    owner_id: Uuid,
    name: String,
    offline_threshold_seconds: i32,
    // The column is stored and returned by the SQL; no response carries it (the only code that
    // used the field was the in-memory `update_cluster` twin, removed with VEZHA-33 D2)
    #[allow(dead_code)]
    metric_window_config_json: Option<String>,
    selected_charts_json: Option<String>,
    enabled_collectors_json: Option<String>,
    created_at: Timestamp,
}

#[derive(Clone)]
#[allow(dead_code)] // last_seen_at reserved for heartbeat-based presence calc
struct Server {
    id: Uuid,
    cluster_id: Uuid,
    name: String,
    hostname: Option<String>,
    os: Option<String>,
    pinned_ip: Option<String>,
    platform_paused: bool,
    ingest_mode: String,
    alias: Option<String>,
    ip_stick_mode: bool,
    created_at: Timestamp,
    agent_version: Option<String>,
    arch: Option<String>,
    last_ip: Option<String>,
    last_seen_at: Option<Timestamp>,
    has_gui: Option<bool>,
}

#[derive(Clone)]
struct AlertRule {
    id: Uuid,
    user_id: Uuid,
    cluster_id: Uuid,
    metric_key: String,
    dimension_filter_json: Option<String>,
    comparator: String,
    warn_enabled: bool,
    warn_threshold: i32,
    crit_enabled: bool,
    crit_threshold: i32,
    cooldown_seconds: i32,
    channels_json: Option<String>,
    target_user_id: Option<Uuid>,
    group_id: Option<Uuid>,
    created_at: Timestamp,
}

#[derive(Clone)]
struct Incident {
    id: Uuid,
    cluster_id: Uuid,
    server_id: Option<Uuid>,
    #[allow(dead_code)]
    title: String,
    incident_type: String,
    severity: String,
    is_global: bool,
    started_at: Option<Timestamp>,
    ended_at: Option<Timestamp>,
    metadata_json: Option<String>,
    acknowledged_at: Option<Timestamp>,
    acknowledged_by: Option<Uuid>,
    created_at: Timestamp,
}

#[derive(Clone)]
struct NotificationChannel {
    id: Uuid,
    user_id: Uuid,
    channel_type: String,
    config_json: String,
    display_name: Option<String>,
    verified: bool,
    created_at: Timestamp,
}

#[derive(Clone)]
struct GeoBlock {
    id: Uuid,
    customer_id: Uuid,
    level: String,
    code: String,
    created_at: Timestamp,
}

#[derive(Clone)]
struct GlobalGeoBlock {
    id: Uuid,
    level: String,
    code: String,
    block_type: String,
    created_at: Timestamp,
}

struct ApiError {
    status: StatusCode,
    code: u64,
    message: String,
    /// A wait (seconds) the answer itself computed, sent as `Retry-After` (VEZHA-234: the two
    /// verification-mail caps). `None` for every other answer, whose header (if any) is decided by
    /// `ApiError::retry_after_secs` from the status and the code.
    retry_after: Option<u64>,
}

// By hand so that the `Debug` text (logged by `grpc_modes` and pinned there) stays
// `ApiError { status, code, message }` unless a wait was attached.
impl std::fmt::Debug for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut shown = f.debug_struct("ApiError");
        shown
            .field("status", &self.status)
            .field("code", &self.code)
            .field("message", &self.message);
        if let Some(secs) = self.retry_after {
            shown.field("retry_after", &secs);
        }
        shown.finish()
    }
}

#[derive(Clone)]
struct AuthContext {
    user_id: Uuid,
    is_admin: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegisterRequest {
    email: String,
    password: String,
    name: String,
}

#[derive(Deserialize)]
struct LoginRequest {
    email: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RefreshRequest {
    /// VEZHA-64 (7): `refreshToken` (the wire name of every client so far) and `refresh_token`
    /// (the snake_case the other request fields use) are both read.
    #[serde(alias = "refresh_token")]
    refresh_token: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AuthResponse {
    access_token: String,
    refresh_token: String,
    expires_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OidcConfigResponse {
    issuer_url: String,
    client_id: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AuthMeResponse {
    id: String,
    email: String,
    name: String,
    is_platform_admin: bool,
}

#[derive(Deserialize)]
struct OidcTokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: String,
    #[serde(default)]
    expires_in: i64,
}

#[derive(Deserialize)]
struct OidcUserInfoResponse {
    sub: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    name: String,
    /// The identity provider's `email_verified` assertion (VEZHA-70). Absent, `false`, `null`
    /// or anything that is not a true assertion reads as `false` (fail closed): only a verified
    /// e-mail may accept a pending cluster invitation.
    #[serde(default, deserialize_with = "deserialize_email_verified")]
    email_verified: bool,
}

/// `true` only for the JSON boolean `true` or the string `"true"` (some providers send the
/// claim as a string); every other value, including a missing or malformed one, is `false`.
fn deserialize_email_verified<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(match value {
        serde_json::Value::Bool(flag) => flag,
        serde_json::Value::String(text) => text.trim().eq_ignore_ascii_case("true"),
        _ => false,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateClusterRequest {
    name: String,
    offline_threshold_seconds: Option<i32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateClusterRequest {
    name: Option<String>,
    offline_threshold_seconds: Option<i32>,
    metric_window_config_json: Option<String>,
    selected_charts: Option<Vec<String>>,
    enabled_collectors: Option<Vec<String>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ClusterResponse {
    id: String,
    owner_id: String,
    name: String,
    offline_threshold_seconds: i32,
    selected_charts: Option<Vec<String>>,
    enabled_collectors: Option<Vec<String>>,
    created_at: String,
}

#[derive(Deserialize)]
struct ClusterListQuery {
    search: Option<String>,
}

#[derive(Deserialize)]
struct AddClusterMemberRequest {
    email: String,
    role: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OtpResponse {
    otp: String,
    expires_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ServerResponse {
    id: String,
    cluster_id: String,
    name: String,
    hostname: Option<String>,
    os: Option<String>,
    pinned_ip: Option<String>,
    platform_paused: bool,
    ingest_mode: String,
    alias: Option<String>,
    ip_stick_mode: bool,
    created_at: String,
    effective_license_level: Option<String>,
    agent_version: Option<String>,
    latest_agent_version: String,
    arch: Option<String>,
    last_ip: Option<String>,
    /// Capability advertisement from the most recent telemetry sample.
    /// Used by the UI to decide whether to render the "Web Stats" and/or
    /// "Stream Web" sub-nav. Null when no telemetry has been seen yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    web_native_detected: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    web_stream_detected: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    web_stream_containers: Option<Vec<String>>,
    /// Web servers detected running but with access logging disabled
    /// (/dev/null or access_log off). UI shows a warning instead of
    /// silently hiding the page.
    #[serde(skip_serializing_if = "Option::is_none")]
    web_logs_disabled: Option<Vec<String>>,
    /// Whether the server has a graphical session (X11/Wayland on
    /// Linux, assumed true on Windows/macOS). Reported by the agent
    /// on Hello; `None` on legacy agents or before the first connect.
    /// UI hides the "Remote Desktop" action when this is explicitly
    /// false.
    #[serde(skip_serializing_if = "Option::is_none")]
    has_gui: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateServerRequest {
    name: Option<String>,
    ingest_mode: Option<String>,
    alias: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PauseServerRequest {
    platform_paused: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IpStickModeRequest {
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CancelLicenseRequest {
    reason: Option<String>,
    comment: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ClusterMemberResponse {
    user_id: String,
    email: String,
    name: String,
    role: String,
    created_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ClusterMyRoleResponse {
    role: Option<String>,
    is_platform_admin: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ClusterInvitationResponse {
    id: String,
    cluster_id: String,
    email: String,
    role: String,
    invited_by_user_id: String,
    created_at: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateClusterInvitationRequest {
    role: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateClusterMemberRequest {
    role: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateChannelDisplayNameRequest {
    display_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)] // cluster_id taken from URL path, DTO mirrors the public API
struct CreateAlertRuleGroupRequest {
    cluster_id: String,
    name: String,
    cooldown_seconds: Option<i32>,
    channels_json: Option<String>,
}

/// For a field of an UPDATE body that can be cleared (VEZHA-119): `Option<Option<T>>` with
/// `#[serde(default, deserialize_with = "present_or_null")]` tells an ABSENT field (`None`: keep
/// the stored value) from an explicit `null` (`Some(None)`: clear it) and from a value
/// (`Some(Some(v))`). A plain `Option<T>` reads absent and `null` alike.
fn present_or_null<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// What an update does with a `channelsJson` (VEZHA-119): `null` and a blank text (nothing but
/// whitespace, which the dispatch reads as no selection too) clear it, so the column is NULL;
/// any other text is stored as sent. `None`: the field was absent, keep the stored value.
fn channels_json_change(field: Option<Option<String>>) -> Option<Option<String>> {
    field.map(|value| value.filter(|text| !text.trim().is_empty()))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateAlertRuleGroupRequest {
    name: Option<String>,
    cooldown_seconds: Option<i32>,
    /// Absent keeps, `null` or a blank text clears (VEZHA-119). A group has no `targetUserId`
    /// (no column, nothing on create or in any answer), so one in the body is not a field.
    #[serde(default, deserialize_with = "present_or_null")]
    channels_json: Option<Option<String>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AlertRuleGroupResponse {
    id: String,
    user_id: String,
    cluster_id: String,
    name: String,
    cooldown_seconds: i32,
    channels_json: Option<String>,
    created_at: String,
    rules: Vec<AlertRuleResponse>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)] // cluster_id taken from URL path, DTO mirrors the public API
struct CreateProcessFavoriteRequest {
    cluster_id: String,
    cmdline_pattern: String,
    display_name: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProcessFavoriteResponse {
    id: String,
    user_id: String,
    cluster_id: String,
    cmdline_pattern: String,
    display_name: String,
    created_at: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateLicenseRequest {
    customer_id: String,
    level: String,
    duration_months: i32,
    start_date: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PauseLicenseRequest {
    reason: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IssueLicenseToServerRequest {
    level: String,
    start_date: String,
    end_date: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)] // cluster_id taken from URL path, DTO mirrors the public API
struct CreateAlertRuleRequest {
    cluster_id: String,
    metric_key: String,
    dimension_filter_json: Option<String>,
    comparator: String,
    warn_enabled: bool,
    /// Absent (or `null`) is refused when `warnEnabled` is true (VEZHA-107); a disabled level
    /// stores 0.
    warn_threshold: Option<i32>,
    crit_enabled: bool,
    /// As `warn_threshold`.
    crit_threshold: Option<i32>,
    cooldown_seconds: Option<i32>,
    channels_json: Option<String>,
    target_user_id: Option<String>,
    group_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateAlertRuleRequest {
    metric_key: Option<String>,
    dimension_filter_json: Option<String>,
    comparator: Option<String>,
    warn_enabled: Option<bool>,
    warn_threshold: Option<i32>,
    crit_enabled: Option<bool>,
    crit_threshold: Option<i32>,
    cooldown_seconds: Option<i32>,
    /// Absent keeps; `null` or a blank text clears (VEZHA-119).
    #[serde(default, deserialize_with = "present_or_null")]
    channels_json: Option<Option<String>>,
    /// Absent keeps; `null` detaches the rule from its group (VEZHA-119); a value is checked as
    /// on create (VEZHA-108).
    #[serde(default, deserialize_with = "present_or_null")]
    group_id: Option<Option<String>>,
    /// Absent keeps; `null` clears the target (the rule's creator is notified again); a value is
    /// checked as on create (VEZHA-108) and stored (VEZHA-119).
    #[serde(default, deserialize_with = "present_or_null")]
    target_user_id: Option<Option<String>>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct AlertRuleResponse {
    id: String,
    user_id: String,
    cluster_id: String,
    metric_key: String,
    dimension_filter_json: Option<String>,
    comparator: String,
    warn_enabled: bool,
    warn_threshold: i32,
    crit_enabled: bool,
    crit_threshold: i32,
    cooldown_seconds: i32,
    channels_json: Option<String>,
    target_user_id: Option<String>,
    group_id: Option<String>,
    created_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IncidentResponse {
    id: String,
    cluster_id: String,
    server_id: Option<String>,
    server_name: Option<String>,
    #[serde(rename = "type")]
    incident_type: String,
    severity: String,
    is_global: bool,
    started_at: Option<String>,
    ended_at: Option<String>,
    metadata_json: Option<String>,
    acknowledged_at: Option<String>,
    acknowledged_by: Option<String>,
    created_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IncidentListResponse {
    total: i64,
    page: i64,
    page_size: i64,
    items: Vec<IncidentResponse>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IncidentEventResponse {
    id: String,
    event_type: String,
    message: String,
    created_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IncidentMetricSnapshotResponse {
    metric_key: String,
    labels_json: Option<String>,
    metric_value: f64,
    recorded_at: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateNotificationChannelRequest {
    #[serde(rename = "type")]
    channel_type: String,
    #[serde(default)]
    config_json: String,
    email: Option<String>,
    display_name: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NotificationChannelResponse {
    id: String,
    user_id: String,
    #[serde(rename = "type")]
    channel_type: String,
    config_json: String,
    display_name: Option<String>,
    verified: bool,
    created_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TelegramLinkResponse {
    token: String,
    expires_at: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuditQuery {
    page: Option<u32>,
    #[serde(rename = "pageSize")]
    page_size: Option<u32>,
    from: Option<String>,
    to: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IncidentListQuery {
    page: Option<i64>,
    #[serde(rename = "pageSize")]
    page_size: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ClusterStatsResponse {
    total_servers: i64,
    online_servers: i64,
    unacknowledged_incidents: i64,
    active_incidents: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AuditResponse {
    total: u32,
    page: u32,
    page_size: u32,
    items: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CustomerListQuery {
    page: Option<u32>,
    #[serde(rename = "pageSize")]
    page_size: Option<u32>,
    search: Option<String>,
    #[serde(rename = "sortField")]
    sort_field: Option<String>,
    #[serde(rename = "sortOrder")]
    sort_order: Option<String>,
    from: Option<String>,
    to: Option<String>,
    #[serde(default)]
    include_deleted: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CustomerListResponse {
    total: u32,
    page: u32,
    page_size: u32,
    items: Vec<CustomerRowResponse>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CustomerRowResponse {
    id: String,
    email: String,
    name: String,
    is_platform_admin: bool,
    created_at: String,
    cluster_count: i64,
    server_count: i64,
    license_count: i64,
    active_ssh_sessions: i64,
    active_vnc_sessions: i64,
    blocked_at: Option<String>,
    deleted_at: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateGeoBlockRequest {
    user_id: String,
    level: String,
    code: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GeoBlockResponse {
    id: String,
    customer_id: String,
    level: String,
    code: String,
    created_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GlobalGeoBlockResponse {
    id: String,
    level: String,
    code: String,
    block_type: String,
    created_at: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateGlobalGeoBlockRequest {
    level: String,
    code: String,
    block_type: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateLicenseRequest {
    license_level: String,
    license_expires_at: Option<String>,
}

#[derive(Deserialize)]
struct UpdatePauseRequest {
    paused: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateIpPolicyRequest {
    ip_mismatch_policy: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateUserRoleRequest {
    is_platform_admin: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AdminUserResponse {
    id: String,
    name: String,
    is_platform_admin: bool,
    license_level: String,
    created_at: String,
    platform_paused: bool,
    ip_mismatch_policy: String,
    blocked_at: Option<String>,
    deleted_at: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UserLicenseResponse {
    id: String,
    email: String,
    name: String,
    is_platform_admin: bool,
    license_level: String,
    license_expires_at: Option<String>,
    platform_paused: bool,
    ip_mismatch_policy: String,
    created_at: String,
    /// Always `false`: the live platform has no definition of a customer grace period (owner
    /// decision, VEZHA-93, TESTING.md). Kept for the contract; nothing in the UI reads it.
    is_in_grace_period: bool,
    /// Always the stored `licenseLevel`: no customer-level effective-level resolver exists (the
    /// resolver is per server). Owner decision, VEZHA-93, TESTING.md.
    effective_license_level: String,
    /// When a platform admin blocked the account (the value `PUT .../users/{id}/...` answers
    /// carry as `blockedAt`, one mapper of the instant: VEZHA-93); `null` when not blocked. A
    /// deleted account is not listed at all, so there is no `deletedAt` here.
    blocked_at: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AdminServerSummaryResponse {
    id: String,
    name: String,
    hostname: Option<String>,
    os: Option<String>,
    last_seen_at: Option<String>,
    active_license_level: Option<String>,
    active_license_id: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AdminClusterDetailResponse {
    id: String,
    name: String,
    owner_id: String,
    owner_email: String,
    customer_id: String,
    customer_name: String,
    created_at: String,
    servers: Vec<AdminServerSummaryResponse>,
    selected_charts: Vec<String>,
    server_count: i64,
    active_license_count: i64,
    alert_count: i64,
    last_incident_title: Option<String>,
    last_incident_started_at: Option<String>,
    last_incident_ended_at: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdminClusterQuery {
    owner_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdminServerQuery {
    owner_id: Option<String>,
    cluster_id: Option<String>,
    /// `customer` | `cluster` | `name` (VEZHA-1); absent = by name
    sort: Option<String>,
    /// `asc` | `desc` (VEZHA-1); absent = ascending
    order: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AdminServerRow {
    id: String,
    name: String,
    alias: Option<String>,
    hostname: Option<String>,
    os: Option<String>,
    cluster_id: String,
    cluster_name: String,
    owner_id: String,
    owner_email: String,
    platform_paused: bool,
    ip_stick_mode: bool,
    ingest_mode: String,
    active_license_level: Option<String>,
    active_license_id: Option<String>,
    license_days_remaining: Option<i64>,
    active_ssh_session: bool,
    active_vnc_session: bool,
    /// `servers.pinned_ip`: the address the hub last accepted the server from (VEZHA-1); `null`
    /// while none is known (an empty stored text is shown as `null` too)
    pinned_ip: Option<String>,
    /// LIVE, from the hub of this node: an ingress stream of the server is decided Ignore with the
    /// reason IP_MISMATCH right now (VEZHA-1 TL review)
    ip_mismatch_ignored: bool,
    created_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AdminDashboardSnapshotResponse {
    total_users: i64,
    total_admins: i64,
    total_customers: i64,
    total_clusters: i64,
    total_servers: i64,
    online_servers: i64,
    servers_by_license: HashMap<String, i64>,
    active_terminal_sessions: i64,
    active_vnc_sessions: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LicenseResponse {
    id: String,
    customer_id: String,
    level: String,
    start_date: String,
    duration_months: i32,
    end_date: String,
    paused_at: Option<String>,
    pause_reason: Option<String>,
    created_by_user_id: String,
    created_at: String,
    is_active: bool,
    cancelled_at: Option<String>,
    cancel_reason: Option<String>,
    cancel_comment: Option<String>,
    deleted_at: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ServerLicenseAssignmentResponse {
    id: String,
    server_id: String,
    license_id: String,
    activates_at: String,
    deactivated_at: Option<String>,
    is_pending: bool,
    level: String,
    duration_months: i32,
    end_date: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AssignLicenseRequest {
    license_id: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DailyLicenseLogResponse {
    id: String,
    server_id: String,
    server_name: String,
    license_id: Option<String>,
    date: String,
    level: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HistoricalMetricsQuery {
    from: Option<String>,
    to: Option<String>,
    #[serde(default = "default_interval_minutes")]
    interval_minutes: i32,
}

fn default_interval_minutes() -> i32 {
    5
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HistoricalMetricsStreamQuery {
    token: Option<String>,
    /// VEZHA-20: the first and the last instant the stream carries (RFC 3339, or a UTC time
    /// without an offset, the formats of `historical-metrics`); absent or empty = the whole
    /// available range, one outside the range is clamped to it.
    from: Option<String>,
    to: Option<String>,
    #[serde(default = "default_interval_minutes")]
    interval_minutes: i32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HistoricalMetricsStreamChunk {
    chunk: usize,
    total_chunks: usize,
    metrics: Vec<MetricBucket>,
    done: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HistoricalMetricsResponse {
    interval_minutes: i32,
    host_metrics: Vec<MetricBucket>,
    process_metrics: Vec<ProcessMetricBucket>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MetricBucket {
    bucket: String,
    metric_key: String,
    avg: f64,
    min: f64,
    max: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProcessMetricBucket {
    bucket: String,
    group_kind: String,
    group_id: String,
    metric_key: String,
    value: f64,
}

const LEGACY_PASSWORD_PREFIX: u8 = 0x01;
const LEGACY_PASSWORD_SALT_LEN: usize = 16;
const LEGACY_PASSWORD_HASH_LEN: usize = 32;
const LEGACY_PASSWORD_TOTAL_LEN: usize = 1 + LEGACY_PASSWORD_SALT_LEN + LEGACY_PASSWORD_HASH_LEN;
const LEGACY_PASSWORD_ITERATIONS: u32 = 100_000;
const VALID_CHART_IDS: [&str; 14] = [
    "cpu",
    "cpu_cores",
    "cpu_iowait",
    "mem",
    "mem_pct",
    "net",
    "net_ifaces",
    "disk_throughput",
    "disk_iops",
    "fs",
    "fs_pct",
    "fs_mounts",
    "ssl",
    "license",
];
const SWAGGER_SPEC_JSON: &str = include_str!("swagger.json");

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();

    if run_utility_command().await? {
        return Ok(());
    }

    let mode = ServiceMode::from_env()?;
    if let Err(err) = run_mode(mode).await {
        error!(?err, "service startup failed");
        return Err(err);
    }

    Ok(())
}

fn init_tracing() {
    // VEZHA-207: RUST_LOG on top of a pin that keeps the targets that log payloads (statement
    // parameters, WebSocket frames) at `info`: `log_filter`
    let filter = log_filter::env_filter(env::var("RUST_LOG").ok().as_deref());

    tracing_subscriber::fmt().with_env_filter(filter).init();
}

async fn run_mode(mode: ServiceMode) -> Result<()> {
    match mode {
        ServiceMode::BusinessApi => run_business_api().await,
        ServiceMode::Enrollment => run_enrollment_mode().await,
        ServiceMode::Ingress => run_ingress_mode().await,
        ServiceMode::DbMigrator => run_db_migrator_mode().await,
        _ => run_aux_mode(mode).await,
    }
}

async fn run_utility_command() -> Result<bool> {
    let mut args = env::args().skip(1);
    let Some(command) = args.next() else {
        return Ok(false);
    };

    match command.as_str() {
        "healthcheck" => {
            run_healthcheck()?;
            Ok(true)
        }
        "migrate" => {
            run_migrate(args.collect()).await?;
            Ok(true)
        }
        "seed" => {
            run_seed().await?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn run_healthcheck() -> Result<()> {
    use std::io::{Read, Write};

    let port = resolve_port().context("failed to resolve healthcheck port")?;
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, StdDuration::from_secs(2))
        .with_context(|| format!("healthcheck tcp connect failed for {addr}"))?;
    stream.set_read_timeout(Some(StdDuration::from_secs(3)))?;

    // Try HTTP health endpoint first (business-api mode)
    write!(
        stream,
        "GET /api/health HTTP/1.0\r\nHost: localhost\r\n\r\n"
    )
    .context("healthcheck write failed")?;

    let mut buf = vec![0u8; 256];
    let n = stream.read(&mut buf).unwrap_or(0);
    let response = String::from_utf8_lossy(&buf[..n]);

    // Any HTTP response (even 404) means the server is alive and healthy.
    // TCP connect already succeeded, so the service is running.
    if response.contains("200") || response.contains("404") || response.contains("HTTP/") {
        return Ok(());
    }

    // For gRPC-only modes: TCP connect success is enough
    if n == 0 || !response.contains("HTTP/") {
        return Ok(());
    }

    anyhow::bail!(
        "healthcheck failed: {}",
        response.lines().next().unwrap_or("no response")
    );
}

async fn run_migrate(args: Vec<String>) -> Result<()> {
    validate_migrate_args(&args)?;

    let business_conn = required_business_connection_string()?;
    startup::apply_business_schema_at_start(&business_conn).await?;

    if let Some(metrics_conn) = optional_metrics_connection_string() {
        apply_migration(&metrics_conn, METRICS_SCHEMA_SQL, "metrics").await?;
    } else {
        warn!("metrics DB connection string is missing; skipping metrics migration");
    }

    info!("migrate command completed");
    Ok(())
}

async fn run_seed() -> Result<()> {
    let business_conn = required_business_connection_string()?;
    startup::apply_business_schema_at_start(&business_conn).await?;
    info!("seed command completed (admin seeding removed — use Keycloak realm roles)");
    Ok(())
}

async fn run_db_migrator_mode() -> Result<()> {
    run_migrate(vec!["up".to_string()]).await
}

async fn run_enrollment_mode() -> Result<()> {
    let bind_addr = resolve_bind_addr()?;
    // VEZHA-230: the lock-out protection of the enrolment codes, from the environment; a value
    // that is not a number in range stops the start, before the database is touched.
    let guard = enrolment_guard_from_lookup(&env_lookup).map_err(|message| anyhow!(message))?;
    let state = build_grpc_runtime_state(Some(guard), None).await?;
    grpc_modes::run_enrollment_server(bind_addr, state, shutdown_signal()).await
}

/// The enrolment lock-out protection (`ENROLMENT_LOCK_COOLDOWN_SECONDS`,
/// `ENROLMENT_PEER_FAILURE_LIMIT`, `ENROLMENT_PEER_FAILURE_WINDOW_SECONDS`, and the
/// `TRUSTED_PROXY_COUNT` that decides who a peer is) and what it says about it at start.
fn enrolment_guard_from_lookup(
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<Arc<grpc_modes::EnrolmentGuard>, String> {
    let limits = grpc_modes::EnrolmentLimits::from_lookup(lookup)?;
    let trusted_proxy_count =
        client_ip::parse_trusted_proxy_count(lookup("TRUSTED_PROXY_COUNT").as_deref())?;
    info!(
        lock_cooldown_seconds = limits.lock_cooldown_seconds,
        peer_failure_limit = limits.peer_failure_limit,
        peer_window_seconds = limits.peer_window_seconds,
        trusted_proxy_count,
        "enrolment code lock-out protection"
    );
    if trusted_proxy_count == 0 && limits.peer_failure_limit != 0 {
        warn!(
            "TRUSTED_PROXY_COUNT is 0 (unset) on the enrollment service: behind a reverse proxy the \
             callers cannot be told apart, so the per-peer limit on wrong enrolment codes is skipped \
             for every request that carries X-Forwarded-For and only the per-code cooldown protects \
             the codes. Set TRUSTED_PROXY_COUNT to the number of proxy hops (stack/DEPLOY.md)"
        );
    }
    Ok(Arc::new(grpc_modes::EnrolmentGuard::new(
        limits,
        trusted_proxy_count,
    )))
}

async fn run_ingress_mode() -> Result<()> {
    let bind_addr = resolve_bind_addr()?;
    // VEZHA-170: the hello deadline and the per-peer stream limits; a value that is not a number
    // in range stops the start, before the database is touched.
    let guard = ingress_guard_from_lookup(&env_lookup).map_err(|message| anyhow!(message))?;
    let state = build_grpc_runtime_state(None, Some(guard)).await?;
    grpc_modes::run_ingress_server(bind_addr, state, shutdown_signal()).await
}

/// The ingress protection (`INGRESS_MAX_UNAUTHENTICATED_STREAMS_PER_PEER`,
/// `INGRESS_MAX_STREAMS_PER_PEER`, and the `TRUSTED_PROXY_COUNT` that decides who a peer is) and
/// what it says about it at start.
fn ingress_guard_from_lookup(
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<Arc<grpc_modes::IngressGuard>, String> {
    let limits = grpc_modes::IngressLimits::from_lookup(lookup)?;
    let trusted_proxy_count =
        client_ip::parse_trusted_proxy_count(lookup("TRUSTED_PROXY_COUNT").as_deref())?;
    info!(
        hello_timeout_seconds = limits.hello_timeout.as_secs(),
        reject_linger_seconds = limits.reject_linger.as_secs(),
        max_unauthenticated_streams_per_peer = limits.max_unauthenticated,
        max_streams_per_peer = limits.max_streams,
        trusted_proxy_count,
        "agent ingress protection"
    );
    if trusted_proxy_count == 0 {
        warn!(
            "TRUSTED_PROXY_COUNT is 0 (unset) on the ingress service: behind a reverse proxy the \
             callers cannot be told apart, so the per-peer stream limits are skipped for every \
             call that carries X-Forwarded-For and only the hello deadline protects the ingress. \
             Set TRUSTED_PROXY_COUNT to the number of proxy hops (stack/DEPLOY.md)"
        );
    }
    Ok(Arc::new(grpc_modes::IngressGuard::new(
        limits,
        trusted_proxy_count,
    )))
}

/// The reverse proxies whose `X-Forwarded-For` the agent ingress believes when it places a hello
/// (`TRUSTED_PROXY_CIDRS`, VEZHA-161: unset or blank is loopback + RFC 1918 + the IPv6 unique-local
/// range, `none` trusts nobody, a malformed value stops the start) and what it says about it.
fn trusted_proxies_from_lookup(
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<Arc<client_ip::TrustedProxies>, String> {
    let proxies = client_ip::TrustedProxies::from_env_value(
        lookup(client_ip::TRUSTED_PROXY_CIDRS_KEY).as_deref(),
    )?;
    info!(
        trusted_proxy_networks = proxies.len(),
        "agent ingress: the client address of a hello is the TCP peer, or behind a trusted proxy the right-most untrusted X-Forwarded-For entry"
    );
    // one line each, at start (VEZHA-161 TL review, F3 and F4): an operator who trusts a public
    // network, or who runs a proxy chain on the default networks, should see it
    if let Some(line) = proxies.public_networks_warning() {
        warn!("{line}");
    }
    if let Some(line) = proxy_chain_warning_from_lookup(lookup) {
        warn!("{line}");
    }
    Ok(Arc::new(proxies))
}

/// [`client_ip::proxy_chain_warning`] for the environment's `TRUSTED_PROXY_COUNT` and
/// `TRUSTED_PROXY_CIDRS`. A malformed count is reported by the guards that own it: no line here.
fn proxy_chain_warning_from_lookup(lookup: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    let count =
        client_ip::parse_trusted_proxy_count(lookup("TRUSTED_PROXY_COUNT").as_deref()).unwrap_or(0);
    client_ip::proxy_chain_warning(count, lookup(client_ip::TRUSTED_PROXY_CIDRS_KEY).as_deref())
}

/// The runtime of `MODE=enrollment` (`ingress_guard` is `None`) and of `MODE=ingress`. Only the
/// ingress places a hello, so only the ingress reads `TRUSTED_PROXY_CIDRS` (VEZHA-161 TL review,
/// F5): the enrolment service does not use it and does not stop on a malformed value. The one
/// builder both modes go through, so that a test starts it as the process does.
#[allow(clippy::too_many_arguments)]
fn grpc_runtime_from_parts(
    pool: PgPool,
    agent_hub: Arc<grpc_modes::AgentHub>,
    geoip_reader: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
    redis_conn: Option<redis::aio::ConnectionManager>,
    nats_client: Option<async_nats::Client>,
    enrolment_guard: Option<Arc<grpc_modes::EnrolmentGuard>>,
    ingress_guard: Option<Arc<grpc_modes::IngressGuard>>,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<grpc_modes::GrpcRuntimeState, String> {
    // VEZHA-177: both gRPC modes read the forwarded-certificate settings (CLIENT_CERT_MODE,
    // CLIENT_CERT_PROXY_SECRET); an unreadable value is `off` with an ERROR, never a refusal,
    // unless CLIENT_CERT_STRICT_START=1 (then an `enforce` that cannot be honoured stops the start)
    let client_cert = client_cert_header::ClientCertConfig::from_lookup_checked(lookup)?;
    let mut state =
        grpc_modes::GrpcRuntimeState::new(pool, agent_hub, geoip_reader, redis_conn, nats_client)
            .with_client_cert(Arc::new(client_cert_header::ClientCertRuntime::new(
                client_cert,
                Default::default(),
            )));
    if let Some(guard) = enrolment_guard {
        state = state.with_enrolment_guard(guard);
    }
    if let Some(guard) = ingress_guard {
        state = state
            .with_ingress_guard(guard)
            .with_trusted_proxies(trusted_proxies_from_lookup(lookup)?);
    }
    Ok(state)
}

async fn build_grpc_runtime_state(
    enrolment_guard: Option<Arc<grpc_modes::EnrolmentGuard>>,
    ingress_guard: Option<Arc<grpc_modes::IngressGuard>>,
) -> Result<Arc<grpc_modes::GrpcRuntimeState>> {
    let business_conn = required_business_connection_string()?;
    startup::apply_business_schema_at_start(&business_conn).await?;
    let pool = PgPool::new(&business_conn, "business")
        .await
        .map_err(|e| startup::unreachable_at_start("business", e))?;
    let agent_hub = grpc_modes::AgentHub::new();
    let geoip_reader = load_geoip_reader();
    let redis_conn = connect_redis().await;
    let nats_settings = load_nats_settings()?;
    let nats_client = connect_nats_at(&nats_settings).await;
    let state = grpc_runtime_from_parts(
        pool,
        agent_hub,
        geoip_reader,
        redis_conn,
        nats_client,
        enrolment_guard,
        ingress_guard,
        &env_lookup,
    )
    .map_err(|m| anyhow!(m))?;
    Ok(Arc::new(state))
}

async fn start_embedded_grpc(
    state: &Arc<AppState>,
    agent_hub: Arc<grpc_modes::AgentHub>,
) -> Result<()> {
    let Some(pool) = state.business_db.clone() else {
        warn!("no business DB; embedded gRPC ingress disabled");
        return Ok(());
    };
    let grpc_port: u16 = env::var("VEZHA_GRPC_PORT")
        .unwrap_or_else(|_| "5002".to_string())
        .parse()
        .unwrap_or(5002);
    let grpc_addr = SocketAddr::from(([0, 0, 0, 0], grpc_port));
    // the embedded ingress reads the same INGRESS_MAX_* overrides as MODE=ingress (a value that is
    // not a number in range stops the start) and decides who a peer is as the HTTP API of this
    // process does (its TRUSTED_PROXY_COUNT)
    let limits =
        grpc_modes::IngressLimits::from_lookup(&env_lookup).map_err(|message| anyhow!(message))?;
    let ingress_guard = Arc::new(grpc_modes::IngressGuard::new(
        limits,
        state.client_ip.trusted_proxy_count(),
    ));
    let grpc_state = Arc::new(
        grpc_runtime_from_parts(
            pool,
            agent_hub,
            state.geoip_reader.clone(),
            state.redis_conn.clone(),
            state.nats_client.clone(),
            None,
            Some(ingress_guard),
            &env_lookup,
        )
        .map_err(|message| anyhow!(message))?
        // VEZHA-177: the embedded ingress counts into this process's scrape registry
        .with_client_cert_outcomes(state.metrics.client_cert.clone()),
    );
    tokio::spawn(async move {
        if let Err(e) =
            grpc_modes::run_ingress_server(grpc_addr, grpc_state, shutdown_signal()).await
        {
            error!(?e, "embedded gRPC ingress server failed");
        }
    });
    info!(%grpc_addr, "embedded gRPC ingress server started");
    Ok(())
}

fn validate_migrate_args(args: &[String]) -> Result<()> {
    if args.is_empty() || args[0] == "up" {
        return Ok(());
    }

    bail!(
        "unsupported migrate command {:?}; only `migrate up` is supported",
        args
    );
}

/// Environment keys for the two database connection strings, in
/// precedence order. Shared by the `*_connection_string` helpers and by
/// `AppConfig::from_lookup` so the lists cannot drift apart.
const BUSINESS_DB_KEYS: &[&str] = &["ConnectionStrings__BusinessDb", "BUSINESS_DB_CONNECTION"];
const METRICS_DB_KEYS: &[&str] = &["ConnectionStrings__MetricsDb", "METRICS_DB_CONNECTION"];

fn required_business_connection_string() -> Result<String> {
    first_present_env(BUSINESS_DB_KEYS).ok_or_else(|| {
        anyhow!(
            "missing business DB connection string; set ConnectionStrings__BusinessDb or BUSINESS_DB_CONNECTION"
        )
    })
}

fn required_metrics_connection_string() -> Result<String> {
    first_present_env(METRICS_DB_KEYS).ok_or_else(|| {
        anyhow!(
            "missing metrics DB connection string; set ConnectionStrings__MetricsDb or METRICS_DB_CONNECTION"
        )
    })
}

fn optional_metrics_connection_string() -> Option<String> {
    first_present_env(METRICS_DB_KEYS)
}

fn parse_keycloak_base_and_realm(issuer: &str) -> (String, String) {
    if let Some(idx) = issuer.find("/realms/") {
        let base = issuer[..idx].to_string();
        let realm = issuer[idx + 8..].to_string();
        (base, realm)
    } else {
        (issuer.to_string(), "vezha".to_string())
    }
}

/// How one exchange with the Keycloak admin API fails: what is logged and what the caller is
/// told, for the two ways it can go wrong (BERSERK run 1, stage 3, P2: this was written out in
/// each of the calls below). Every answer is a 500 and the text is public: the log line
/// names the call, never a body (see [`keycloak_exchange`]).
struct KeycloakFailure {
    /// Logged when no answer came (connection, timeout).
    transport_log: &'static str,
    transport_code: u64,
    /// Logged, with the status, when the answer was not a success.
    status_log: &'static str,
    status_code: u64,
    status_text: &'static str,
}

/// The request of one Keycloak admin API call: `method` on `/admin/realms/{realm}{path}` with
/// the admin bearer token and, when given, a JSON body.
fn keycloak_admin_request(
    oidc: &OidcConfig,
    method: reqwest::Method,
    path: &str,
    admin_token: &str,
    body: Option<&serde_json::Value>,
) -> reqwest::RequestBuilder {
    let url = format!(
        "{}/admin/realms/{}{}",
        oidc.admin_base_url, oidc.realm, path
    );
    let request = oidc
        .http_client
        .request(method, &url)
        .bearer_auth(admin_token);
    match body {
        Some(body) => request.json(body),
        None => request,
    }
}

/// Sends `request` and checks the answer: a transport failure or a status that is neither a
/// success nor one of `pass` is logged by `failure` and answered with its 500. A status in
/// `pass` comes back as `Ok` for the caller to read (a 404 that means "already gone", a 409
/// that means "exists"). The body of a refused answer is read and thrown away: Keycloak can
/// echo client-secret hints, tokens or the password just sent, and only the status is of use
/// to an operator; the rest is leak surface.
async fn keycloak_exchange(
    request: reqwest::RequestBuilder,
    failure: &KeycloakFailure,
    pass: &[reqwest::StatusCode],
) -> Result<reqwest::Response, ApiError> {
    let response = request.send().await.map_err(|err| {
        error!(?err, "{}", failure.transport_log);
        ApiError::internal(failure.transport_code, "identity provider unavailable")
    })?;
    let status = response.status();
    if !status.is_success() && !pass.contains(&status) {
        let _ = response.text().await;
        error!(status = %status.as_u16(), "{}", failure.status_log);
        return Err(ApiError::internal(failure.status_code, failure.status_text));
    }
    Ok(response)
}

/// The JSON body of an answer that was a success; a body that is not JSON is logged by
/// `log` and answered with the 500 of `code`.
async fn keycloak_json(
    response: reqwest::Response,
    log: &'static str,
    code: u64,
) -> Result<serde_json::Value, ApiError> {
    response.json().await.map_err(|err| {
        error!(?err, "{log}");
        ApiError::internal(code, "identity provider unavailable")
    })
}

async fn get_keycloak_admin_token(oidc: &OidcConfig) -> Result<String, ApiError> {
    request_keycloak_admin_token(oidc)
        .await
        .map(|(token, _expires_in)| token)
}

/// The admin token and the `expires_in` (seconds) the identity provider gave it, if it said (the
/// session watchdog caches the token for part of that time, see `idp_standing`).
async fn request_keycloak_admin_token(
    oidc: &OidcConfig,
) -> Result<(String, Option<u64>), ApiError> {
    // Prefer service account (client credentials) over admin user/password
    let (token_url, form_params) = if let (Some(cid), Some(csecret)) =
        (&oidc.service_client_id, &oidc.service_client_secret)
    {
        let url = format!(
            "{}/realms/{}/protocol/openid-connect/token",
            oidc.admin_base_url, oidc.realm,
        );
        (
            url,
            vec![
                ("grant_type", "client_credentials"),
                ("client_id", cid.as_str()),
                ("client_secret", csecret.as_str()),
            ],
        )
    } else {
        let url = format!(
            "{}/realms/master/protocol/openid-connect/token",
            oidc.admin_base_url,
        );
        (
            url,
            vec![
                ("grant_type", "password"),
                ("client_id", "admin-cli"),
                ("username", oidc.admin_username.as_str()),
                ("password", oidc.admin_password.as_str()),
            ],
        )
    };

    // Body intentionally NOT logged (see `keycloak_exchange`): the answer of a failed token
    // request can echo client_secret hints, tokens or stack traces.
    let response = keycloak_exchange(
        oidc.http_client.post(&token_url).form(&form_params),
        &KeycloakFailure {
            transport_log: "failed to obtain Keycloak admin token",
            transport_code: 0x00010001,
            status_log: "Keycloak admin token request failed",
            status_code: 0x00010002,
            status_text: "failed to authenticate with identity provider admin",
        },
        &[],
    )
    .await?;
    let body = keycloak_json(
        response,
        "failed to parse Keycloak admin token response",
        0x00010003,
    )
    .await?;
    let expires_in = body.get("expires_in").and_then(|v| v.as_u64());
    body.get("access_token")
        .and_then(|v| v.as_str())
        .map(|s| (s.to_string(), expires_in))
        .ok_or_else(|| ApiError::internal(0x00010004, "identity provider admin token missing"))
}

/// The Keycloak user representation of a self-serve registration. `emailVerified` is FALSE: the
/// registrant never proved that the address is theirs (BERSERK run 2 fix batch, F3; it was
/// `true`), and an invitation sent to that address is accepted only for a token whose
/// `email_verified` claim is true (VEZHA-70), so a registrant must not be able to claim somebody
/// else's invitation just by typing their address.
fn keycloak_registration_payload(email: &str, first: &str, last: &str) -> serde_json::Value {
    serde_json::json!({
        "username": email,
        "email": email,
        "emailVerified": false,
        "enabled": true,
        "firstName": first,
        "lastName": last,
    })
}

async fn create_keycloak_user(
    oidc: &OidcConfig,
    admin_token: &str,
    email: &str,
    password: &str,
    name: &str,
) -> Result<(), ApiError> {
    let parts: Vec<&str> = name.splitn(2, ' ').collect();
    let first = parts.first().copied().unwrap_or(name);
    let last = if parts.len() > 1 && !parts[1].is_empty() {
        parts[1]
    } else {
        first
    };

    let user_payload = keycloak_registration_payload(email, first, last);

    let response = keycloak_exchange(
        keycloak_admin_request(
            oidc,
            reqwest::Method::POST,
            "/users",
            admin_token,
            Some(&user_payload),
        ),
        &KeycloakFailure {
            transport_log: "failed to create user in Keycloak",
            transport_code: 0x00010005,
            status_log: "Keycloak user creation failed",
            status_code: 0x00010007,
            status_text: "failed to create user in identity provider",
        },
        &[reqwest::StatusCode::CONFLICT],
    )
    .await?;
    if response.status() == reqwest::StatusCode::CONFLICT {
        return Err(ApiError::conflict(
            0x00010006,
            "user with this email already exists",
        ));
    }

    let location = response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let kc_user_id = location.rsplit('/').next().unwrap_or("");
    if kc_user_id.is_empty() {
        return Err(ApiError::internal(
            0x00010008,
            "identity provider did not return user id",
        ));
    }

    let pwd_payload = serde_json::json!({
        "type": "password",
        "value": password,
        "temporary": false,
    });
    // The body of a refused answer stays out of the log: a misconfigured Keycloak can echo
    // the password we just sent.
    keycloak_exchange(
        keycloak_admin_request(
            oidc,
            reqwest::Method::PUT,
            &format!("/users/{kc_user_id}/reset-password"),
            admin_token,
            Some(&pwd_payload),
        ),
        &KeycloakFailure {
            transport_log: "failed to set password in Keycloak",
            transport_code: 0x00010009,
            status_log: "Keycloak password reset failed",
            status_code: 0x0001000A,
            status_text: "failed to set password in identity provider",
        },
        &[],
    )
    .await?;

    Ok(())
}

/// Set the `enabled` flag on a Keycloak user (block/unblock).
/// Performs `PUT /admin/realms/{realm}/users/{id}` with `{ "enabled": <bool> }`.
/// A 404 Not Found from Keycloak is treated as a success for block/unblock
/// (the Vezha-side state is still authoritative for login rejection).
async fn keycloak_set_user_enabled(
    oidc: &OidcConfig,
    admin_token: &str,
    keycloak_user_id: &str,
    enabled: bool,
) -> Result<(), ApiError> {
    let payload = serde_json::json!({ "enabled": enabled });
    // A 404 passes: the user is already gone from Keycloak, nothing to do.
    keycloak_exchange(
        keycloak_admin_request(
            oidc,
            reqwest::Method::PUT,
            &format!("/users/{keycloak_user_id}"),
            admin_token,
            Some(&payload),
        ),
        &KeycloakFailure {
            transport_log: "failed to update user enabled in Keycloak",
            transport_code: 0x0001000B,
            status_log: "Keycloak set user enabled failed",
            status_code: 0x0001000C,
            status_text: "failed to update user in identity provider",
        },
        &[reqwest::StatusCode::NOT_FOUND],
    )
    .await?;
    Ok(())
}

/// Delete a user in Keycloak (`DELETE /admin/realms/{realm}/users/{id}`).
/// A 404 is treated as success (already deleted).
async fn keycloak_delete_user(
    oidc: &OidcConfig,
    admin_token: &str,
    keycloak_user_id: &str,
) -> Result<(), ApiError> {
    keycloak_exchange(
        keycloak_admin_request(
            oidc,
            reqwest::Method::DELETE,
            &format!("/users/{keycloak_user_id}"),
            admin_token,
            None,
        ),
        &KeycloakFailure {
            transport_log: "failed to delete user in Keycloak",
            transport_code: 0x0001000D,
            status_log: "Keycloak delete user failed",
            status_code: 0x0001000E,
            status_text: "failed to delete user in identity provider",
        },
        &[reqwest::StatusCode::NOT_FOUND],
    )
    .await?;
    Ok(())
}

/// The realm role whose presence in a token's `realm_access.roles` makes a platform admin
/// (see `verify_admin_role`, which reads the same name).
const PLATFORM_ADMIN_REALM_ROLE: &str = "platform-admin";

/// Grants (`grant = true`) or removes the realm role [`PLATFORM_ADMIN_REALM_ROLE`] of a
/// Keycloak user (VEZHA-84): the platform-admin role is owned by the identity provider, the
/// token claim overwrites the stored flag on the user's next request, so a role change has to
/// be made THERE to last. Two calls: `GET /admin/realms/{realm}/roles/{role}` for the role's
/// representation (its id), then `POST` (grant) or `DELETE` (remove)
/// `/admin/realms/{realm}/users/{id}/role-mappings/realm` with that representation. Both are
/// idempotent in Keycloak (a role already held / not held answers 204 as well).
///
/// Unlike block / unblock / delete, a 404 is NOT a success here: a user Keycloak does not
/// know cannot hold the role, and the caller stores nothing on an `Err`. Response bodies are
/// kept out of the logs, as in the calls above.
async fn keycloak_set_platform_admin_role(
    oidc: &OidcConfig,
    admin_token: &str,
    keycloak_user_id: &str,
    grant: bool,
) -> Result<(), ApiError> {
    let response = keycloak_exchange(
        keycloak_admin_request(
            oidc,
            reqwest::Method::GET,
            &format!("/roles/{PLATFORM_ADMIN_REALM_ROLE}"),
            admin_token,
            None,
        ),
        &KeycloakFailure {
            transport_log: "failed to read the platform-admin role in Keycloak",
            transport_code: codes::ERR_IDP_ROLE_LOOKUP_UNAVAILABLE,
            status_log: "Keycloak platform-admin role lookup failed",
            status_code: codes::ERR_IDP_ROLE_LOOKUP_FAILED,
            status_text: "failed to update user in identity provider",
        },
        &[],
    )
    .await?;
    let role = keycloak_json(
        response,
        "failed to parse the Keycloak platform-admin role",
        codes::ERR_IDP_ROLE_UNREADABLE,
    )
    .await?;
    let Some(role_id) = role.get("id").and_then(|id| id.as_str()) else {
        error!("Keycloak platform-admin role has no id");
        return Err(ApiError::internal(
            codes::ERR_IDP_ROLE_HAS_NO_ID,
            "failed to update user in identity provider",
        ));
    };

    let payload = serde_json::json!([{ "id": role_id, "name": PLATFORM_ADMIN_REALM_ROLE }]);
    let method = if grant {
        reqwest::Method::POST
    } else {
        reqwest::Method::DELETE
    };
    keycloak_exchange(
        keycloak_admin_request(
            oidc,
            method,
            &format!("/users/{keycloak_user_id}/role-mappings/realm"),
            admin_token,
            Some(&payload),
        ),
        &KeycloakFailure {
            transport_log: "failed to change the platform-admin role in Keycloak",
            transport_code: codes::ERR_IDP_ROLE_MAPPING_UNAVAILABLE,
            status_log: "Keycloak platform-admin role mapping failed",
            status_code: codes::ERR_IDP_ROLE_MAPPING_FAILED,
            status_text: "failed to update user in identity provider",
        },
        &[],
    )
    .await?;
    Ok(())
}

/// Runs every 5 minutes: for each non-deleted `app_users` row, query the
/// Keycloak admin API and LOG a warning if the user is missing.
/// Does NOT auto-tombstone — admins must delete users manually via the UI
/// to prevent accidental mass deletion during Keycloak restarts/outages.
async fn sync_keycloak_users_loop(state: Arc<AppState>) {
    let interval = StdDuration::from_secs(5 * 60);
    tokio::time::sleep(StdDuration::from_secs(30)).await;
    loop {
        if let Err(err) = sync_keycloak_users_once(&state).await {
            warn!(?err, "Keycloak user sync iteration failed");
        }
        tokio::time::sleep(interval).await;
    }
}

async fn sync_keycloak_users_once(state: &AppState) -> Result<(), ApiError> {
    let Some(ref pool) = state.business_db else {
        return Ok(());
    };
    // VEZHA-33 S1, step (f): the connection is given back before the identity provider is asked
    // (one admin call per user, minutes in all), it is not held for the whole sweep.
    let rows = {
        let guard = pool.get().await?;
        let client: &tokio_postgres::Client = &guard;
        client
            .query(
                "SELECT id, email FROM app_users WHERE deleted_at IS NULL",
                &[],
            )
            .await
            .map_err(|err| db_error("failed to list app_users for sync", err))?
    };
    if rows.is_empty() {
        return Ok(());
    }

    let admin_token = get_keycloak_admin_token(&state.oidc).await?;

    let mut missing = 0usize;
    let mut errors = 0usize;

    for row in &rows {
        let id: Uuid = row.get("id");
        let email: String = row.get("email");
        match keycloak_user_exists(&state.oidc, &admin_token, &id.to_string()).await {
            Ok(true) => {}
            Ok(false) => {
                missing += 1;
                // the account's address is personal data: the id finds the user, the domain tells
                // which tenant (VEZHA-239)
                warn!(%id, email_domain = %mail_log_recipient(&email), "user exists in Vezha but not in Keycloak (use admin UI to delete)");
            }
            Err(_) => {
                errors += 1;
                if errors >= 3 {
                    // Keycloak is likely down — stop checking
                    break;
                }
            }
        }
    }

    if missing > 0 {
        info!(
            missing,
            "Keycloak sync found users missing from identity provider"
        );
    }
    Ok(())
}

/// Check if a user still exists in Keycloak.
/// Returns `Ok(true)` on 2xx, `Ok(false)` on 404, and Err on all other
/// failures (including transport/5xx), so callers can distinguish a true
/// "gone" from a transient error.
async fn keycloak_user_exists(
    oidc: &OidcConfig,
    admin_token: &str,
    keycloak_user_id: &str,
) -> Result<bool, ApiError> {
    let response = keycloak_exchange(
        keycloak_admin_request(
            oidc,
            reqwest::Method::GET,
            &format!("/users/{keycloak_user_id}"),
            admin_token,
            None,
        ),
        &KeycloakFailure {
            transport_log: "failed to query Keycloak user",
            transport_code: 0x0001000F,
            status_log: "Keycloak user lookup failed",
            status_code: 0x00010010,
            status_text: "failed to query user in identity provider",
        },
        &[reqwest::StatusCode::NOT_FOUND],
    )
    .await?;
    Ok(response.status() != reqwest::StatusCode::NOT_FOUND)
}

/// Explicit OIDC / Keycloak settings. Every field maps 1:1 to one
/// environment variable (`OIDC_*`, `KEYCLOAK_*`); optional URLs fall back
/// to the issuer-derived defaults inside `build_oidc_config_from`.
struct OidcSettings {
    issuer_url: String,
    client_id: String,
    client_secret: Option<String>,
    scope: String,
    external_issuer_url: Option<String>,
    token_url: Option<String>,
    userinfo_url: Option<String>,
    jwks_url: Option<String>,
    service_client_id: Option<String>,
    service_client_secret: Option<String>,
    admin_username: String,
    admin_password: String,
    /// `OIDC_AUDIENCE` (comma-separated); empty = the audience is not checked.
    audiences: Vec<String>,
    /// `OIDC_JWKS_TTL_SECONDS`, clamped to 60..=3600 s; default 300 s.
    jwks_ttl: StdDuration,
}

impl OidcSettings {
    /// Reads the settings through `lookup` (the process environment in
    /// production, a plain map in tests). The two required-variable checks
    /// keep their original order and wording.
    fn from_lookup(lookup: &dyn Fn(&str) -> Option<String>) -> Result<Self> {
        let issuer_url = first_present(lookup, &["OIDC_ISSUER_URL"])
            .ok_or_else(|| anyhow!("missing OIDC_ISSUER_URL (Keycloak issuer URL)"))?;
        let client_id = first_present(lookup, &["OIDC_CLIENT_ID"])
            .ok_or_else(|| anyhow!("missing OIDC_CLIENT_ID"))?;
        Ok(Self {
            issuer_url,
            client_id,
            client_secret: first_present(lookup, &["OIDC_CLIENT_SECRET"]),
            scope: first_present(lookup, &["OIDC_SCOPE"])
                .unwrap_or_else(|| "openid profile email".to_string()),
            external_issuer_url: first_present(lookup, &["OIDC_EXTERNAL_ISSUER_URL"]),
            token_url: first_present(lookup, &["OIDC_TOKEN_URL"]),
            userinfo_url: first_present(lookup, &["OIDC_USERINFO_URL"]),
            jwks_url: first_present(lookup, &["OIDC_JWKS_URL"]),
            service_client_id: first_present(lookup, &["KEYCLOAK_SERVICE_CLIENT_ID"]),
            service_client_secret: first_present(lookup, &["KEYCLOAK_SERVICE_CLIENT_SECRET"]),
            admin_username: first_present(lookup, &["KEYCLOAK_ADMIN"]).unwrap_or_default(),
            admin_password: first_present(lookup, &["KEYCLOAK_ADMIN_PASSWORD"]).unwrap_or_default(),
            audiences: audiences_from_setting(first_present(lookup, &["OIDC_AUDIENCE"]).as_deref()),
            jwks_ttl: jwks_ttl_from_setting(
                first_present(lookup, &["OIDC_JWKS_TTL_SECONDS"]).as_deref(),
            ),
        })
    }
}

fn build_oidc_config_from(settings: OidcSettings) -> Result<Arc<OidcConfig>> {
    let OidcSettings {
        issuer_url,
        client_id,
        client_secret,
        scope,
        external_issuer_url,
        token_url,
        userinfo_url,
        jwks_url,
        service_client_id,
        service_client_secret,
        admin_username,
        admin_password,
        audiences,
        jwks_ttl,
    } = settings;

    let issuer = issuer_url.trim_end_matches('/');
    let external_issuer_url = external_issuer_url.unwrap_or_else(|| issuer.to_string());
    let token_url = token_url.unwrap_or_else(|| format!("{issuer}/protocol/openid-connect/token"));
    let userinfo_url =
        userinfo_url.unwrap_or_else(|| format!("{issuer}/protocol/openid-connect/userinfo"));
    let jwks_url = jwks_url.unwrap_or_else(|| format!("{issuer}/protocol/openid-connect/certs"));
    let http_client = HttpClient::builder()
        .timeout(OIDC_HTTP_TIMEOUT)
        .build()
        .context("failed to build OIDC HTTP client")?;

    if service_client_id.is_none() && admin_username.is_empty() {
        return Err(anyhow!(
            "missing KEYCLOAK_SERVICE_CLIENT_ID or KEYCLOAK_ADMIN"
        ));
    }

    let (admin_base_url, realm) = parse_keycloak_base_and_realm(issuer);

    // Once per process (this is built once at startup): say that the admin role is verified
    // without looking at the token's audience until OIDC_AUDIENCE is set (VEZHA-55).
    if audiences.is_empty() {
        warn!(
            "OIDC_AUDIENCE is not set: the admin role is verified (signature, issuer, expiry, \
             role) but the token's audience (aud/azp) is NOT checked"
        );
    }

    Ok(Arc::new(OidcConfig {
        issuer_url: issuer.to_string(),
        external_issuer_url,
        token_url,
        userinfo_url,
        jwks_url,
        jwks_cache: Arc::new(tokio::sync::RwLock::new(JwksCacheInner::empty())),
        client_id,
        client_secret,
        scope,
        http_client,
        admin_base_url,
        admin_username,
        admin_password,
        realm,
        service_client_id,
        service_client_secret,
        admin_unverified_warn: Arc::new(LogGate::new()),
        acceptance_failed_warn: Arc::new(LogGate::new()),
        audiences,
        jwks_ttl,
        jwks_clock: Arc::new(JwksClock::default()),
    }))
}

fn env_lookup(key: &str) -> Option<String> {
    env::var(key).ok()
}

/// First of `keys` whose value (via `lookup`) is non-blank, trimmed.
fn first_present(lookup: &dyn Fn(&str) -> Option<String>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(value) = lookup(key) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn first_present_env(keys: &[&str]) -> Option<String> {
    first_present(&env_lookup, keys)
}

async fn apply_migration(connection: &str, sql: &str, label: &str) -> Result<()> {
    let client = connect_postgres(connection, label).await?;
    client
        .batch_execute(sql)
        .await
        .with_context(|| format!("failed to apply {label} database migration"))?;
    if label == "business" {
        report_missing_trial_index(&client).await;
    }
    Ok(())
}

/// VEZHA-164 (BERSERK fix batch 1): the start-up schema block that builds
/// `idx_licenses_one_trial_per_customer` downgrades its own failure to a WARNING (it must not
/// stop a start-up), and a warning raised inside the SQL script is only a database notice nobody
/// reads. So after the script this checks that the index really exists and, when it does not,
/// logs an ERROR (never fails the start-up: the join statement's NOT EXISTS still mints at most
/// one trial per customer; only the backstop against two racing joins is missing). Returns
/// `true` when the index is absent. A failing check is logged and counts as "not absent".
async fn report_missing_trial_index(client: &tokio_postgres::Client) -> bool {
    match client
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM pg_indexes WHERE indexname = \
             'idx_licenses_one_trial_per_customer')",
            &[],
        )
        .await
    {
        Ok(row) if !row.get::<_, bool>(0) => {
            error!(
                "VEZHA-164: idx_licenses_one_trial_per_customer is ABSENT after the start-up schema script: \
                 either another start-up was creating it, or a customer holds more than one trial licence \
                 (SELECT customer_id FROM licenses WHERE is_trial GROUP BY customer_id HAVING count(*) > 1). \
                 The join statement still mints at most one trial per customer through its NOT EXISTS, but two \
                 racing joins are no longer stopped by the index; review the rows and restart"
            );
            true
        }
        Ok(_) => false,
        Err(err) => {
            warn!(%err, "could not check that idx_licenses_one_trial_per_customer exists");
            false
        }
    }
}

async fn connect_redis() -> Option<redis::aio::ConnectionManager> {
    let addr = env::var("REDIS_CONNECTION").ok()?;
    connect_redis_at(addr).await
}

async fn connect_redis_at(addr: String) -> Option<redis::aio::ConnectionManager> {
    let url = if addr.starts_with("redis://") {
        addr.clone()
    } else {
        format!("redis://{addr}")
    };
    let client = redis::Client::open(url).ok()?;
    // `ConnectionManager` (vs `MultiplexedConnection`) auto-reconnects
    // on TCP / Redis error with internal exponential backoff. Without
    // this, a single Redis hiccup permanently kills the connection
    // and silently breaks every telemetry-backed page (live view,
    // process list, container list, services list) until the binary
    // is restarted. v1.11.10 redeploy hit this exact gap.
    //
    // We also retry the *initial* connect — Redis may be slower to
    // come up than this binary during a redeploy. After a successful
    // first connection, the manager handles any subsequent drops
    // transparently.
    for backoff_secs in [1_u64, 2, 5, 10] {
        match redis::aio::ConnectionManager::new(client.clone()).await {
            Ok(conn) => {
                info!(%addr, "connected to Redis (auto-reconnecting)");
                return Some(conn);
            }
            Err(e) => {
                warn!(?e, %addr, backoff_secs, "Redis connect failed; retrying");
                tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)).await;
            }
        }
    }
    warn!(%addr, "Redis connect exhausted retries; telemetry relay disabled");
    None
}

/// The NATS settings of the process environment, and the process-wide message authentication
/// installed from them (VEZHA-210). Fails (a startup failure) on an unusable value, and when
/// `NATS_REQUIRE_SIGNED` is on without a key.
fn load_nats_settings() -> Result<nats_auth::NatsSettings> {
    let settings = nats_auth::NatsSettings::from_lookup(&env_lookup).map_err(|e| anyhow!(e))?;
    nats_auth::install(&settings).map_err(|e| anyhow!(e))?;
    Ok(settings)
}

/// For the workers that start without a `Result` (they log and do not start on `None`).
async fn connect_nats() -> Option<async_nats::Client> {
    let settings = match load_nats_settings() {
        Ok(settings) => settings,
        Err(e) => {
            error!(%e, "NATS configuration is unusable");
            return None;
        }
    };
    connect_nats_at(&settings).await
}

/// The pauses between the initial connect attempts of a NATS client.
const NATS_CONNECT_BACKOFF_SECS: [u64; 4] = [1, 2, 5, 10];

/// Logs a failed connect attempt WITHOUT the error value. The error's `Debug` and `Display` carry
/// a source (an I/O, DNS or TLS error, and the client's parse errors) whose text this code does
/// not control and which may one day quote the server URL, userinfo included; only the error
/// KIND (a fixed description) is logged, with the URL stripped of its userinfo (VEZHA-210).
fn warn_nats_connect_failed(shown: &str, backoff_secs: u64, e: &async_nats::ConnectError) {
    warn!(error_kind = %e.kind(), url = %shown, backoff_secs, "NATS connect failed; retrying");
}

async fn connect_nats_at(settings: &nats_auth::NatsSettings) -> Option<async_nats::Client> {
    connect_nats_with_backoff(settings, &NATS_CONNECT_BACKOFF_SECS).await
}

async fn connect_nats_with_backoff(
    settings: &nats_auth::NatsSettings,
    backoff: &[u64],
) -> Option<async_nats::Client> {
    let url = settings.url.clone()?;
    // the URL may carry credentials: only the stripped form is ever logged (VEZHA-210)
    let shown = nats_auth::strip_userinfo(&url);
    let options = match settings.connect_options().await {
        Ok(options) => options,
        Err(e) => {
            error!(%e, url = %shown, "NATS credentials or TLS settings are unusable; command relay disabled");
            return None;
        }
    };
    // Retry the initial connect a few times — NATS may be slower to
    // come up than this binary during compose/k8s redeploys, and we
    // don't want to silently disable command relay for the whole
    // process lifetime over a transient startup race. async-nats
    // itself auto-reconnects after a successful initial connect.
    for &backoff_secs in backoff {
        match options.clone().connect(url.as_str()).await {
            Ok(client) => {
                info!(url = %shown, "connected to NATS (auto-reconnecting)");
                return Some(client);
            }
            Err(e) => {
                warn_nats_connect_failed(&shown, backoff_secs, &e);
                tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)).await;
            }
        }
    }
    warn!(url = %shown, "NATS connect exhausted retries; command relay disabled");
    None
}

fn normalize_pg_connection_string(raw: &str) -> Result<String> {
    if raw.starts_with("postgres://") || raw.starts_with("postgresql://") {
        return Ok(raw.to_string());
    }

    let kv = parse_dotnet_connection_string(raw)?;
    let host = required_connection_value(&kv, "host")?;
    let port = kv
        .get("port")
        .cloned()
        .unwrap_or_else(|| "5432".to_string());
    let dbname = kv
        .get("database")
        .or_else(|| kv.get("dbname"))
        .cloned()
        .ok_or_else(|| anyhow!("missing database in connection string"))?;
    let user = kv
        .get("username")
        .or_else(|| kv.get("user"))
        .cloned()
        .ok_or_else(|| anyhow!("missing username in connection string"))?;

    let mut parts = vec![
        format!("host={}", quote_pg_value(&host)),
        format!("port={}", quote_pg_value(&port)),
        format!("dbname={}", quote_pg_value(&dbname)),
        format!("user={}", quote_pg_value(&user)),
    ];

    if let Some(password) = kv.get("password") {
        parts.push(format!("password={}", quote_pg_value(password)));
    }

    parts.push("sslmode=disable".to_string());
    Ok(parts.join(" "))
}

fn parse_dotnet_connection_string(raw: &str) -> Result<BTreeMap<String, String>> {
    let mut values = BTreeMap::new();

    for (index, segment) in raw.split(';').enumerate() {
        let part = segment.trim();
        if part.is_empty() {
            continue;
        }

        // VEZHA-253: the error names the POSITION of the segment (1-based, counting every
        // `;`-separated segment, empty ones too) and never any part of the value: a password that
        // itself contains a `;` splits into a segment that is a password fragment, and this error
        // reaches the start-up log (`service startup failed`).
        let (key, value) = part.split_once('=').ok_or_else(|| {
            anyhow!(
                "invalid connection string: segment {} has no `key=value` form",
                index + 1
            )
        })?;
        values.insert(key.trim().to_lowercase(), value.trim().to_string());
    }

    Ok(values)
}

fn required_connection_value(map: &BTreeMap<String, String>, key: &str) -> Result<String> {
    map.get(key)
        .cloned()
        .ok_or_else(|| anyhow!("missing {key} in connection string"))
}

fn quote_pg_value(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('\'', "\\'");
    format!("'{escaped}'")
}

const BUSINESS_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS app_users (
    id UUID PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    name TEXT NOT NULL,
    is_admin BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    license_level TEXT NOT NULL DEFAULT 'Total',
    license_expires_at TIMESTAMPTZ NULL,
    platform_paused BOOLEAN NOT NULL DEFAULT FALSE,
    ip_mismatch_policy TEXT NOT NULL DEFAULT 'Allow'
);

CREATE TABLE IF NOT EXISTS refresh_tokens (
    token TEXT PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS clusters (
    id UUID PRIMARY KEY,
    owner_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    offline_threshold_seconds INTEGER NOT NULL,
    metric_window_config_json TEXT NULL,
    selected_charts_json TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE clusters ADD COLUMN IF NOT EXISTS metric_window_config_json TEXT NULL;
ALTER TABLE clusters ADD COLUMN IF NOT EXISTS selected_charts_json TEXT NULL;
ALTER TABLE clusters ADD COLUMN IF NOT EXISTS enabled_collectors_json TEXT NULL;

CREATE TABLE IF NOT EXISTS cluster_members (
    cluster_id UUID NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    role TEXT NOT NULL,
    PRIMARY KEY (cluster_id, user_id)
);

CREATE TABLE IF NOT EXISTS servers (
    id UUID PRIMARY KEY,
    cluster_id UUID NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
-- TASK-039-A residual — per-agent HMAC secret used to prove
-- Hello.server_id at admission time. Set by an enrolment mint_cert (a bootstrap token from an
-- OTP join or an admin reconnect OTP: current at once) and rotated by a renewal (VEZHA-178: a
-- proof-authorised mint_cert, two-phase, see pending_identity_secret below).
-- NULL for a legacy server enrolled before v0.8.24: it does NOT gain a secret by renewing its
-- certificate (a renewal is authorised BY the current secret); its first secret comes only
-- from an admin reconnect OTP.
ALTER TABLE servers ADD COLUMN IF NOT EXISTS identity_secret BYTEA NULL;
-- VEZHA-181: the secret a renewal issued, not yet acknowledged by the agent. The current secret
-- stays valid beside it; the first acknowledgement, or the first Hello signed with it, promotes
-- it to identity_secret (the old one is retired), and it expires at pending_identity_expires_at
-- (24 h after it was issued). At most one pending secret per server (one column). Stored like
-- identity_secret (raw bytes): the proof is an HMAC, so the server needs the key itself. The two
-- columns are set and cleared together by the statements of grpc_modes/identity_rotation.rs.
ALTER TABLE servers ADD COLUMN IF NOT EXISTS pending_identity_secret BYTEA NULL;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS pending_identity_expires_at TIMESTAMPTZ NULL;
-- the sweeper that expires unacknowledged pending secrets reads only the rows that have one
CREATE INDEX IF NOT EXISTS servers_pending_identity_expiry_idx
    ON servers (pending_identity_expires_at) WHERE pending_identity_secret IS NOT NULL;

CREATE TABLE IF NOT EXISTS cluster_join_otps (
    cluster_id UUID PRIMARY KEY REFERENCES clusters(id) ON DELETE CASCADE,
    otp TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
-- VEZHA-165: guesses taken by the stored code (grpc_modes::ENROLMENT_OTP_MAX_ATTEMPTS). The
-- mint upsert resets it to 0 together with the code. Same shape as otps.attempts (VEZHA-102).
ALTER TABLE cluster_join_otps ADD COLUMN IF NOT EXISTS attempts INTEGER NOT NULL DEFAULT 0;
-- VEZHA-230: when the last guess was counted. A code whose attempts are used up stays locked until
-- ENROLMENT_LOCK_COOLDOWN_SECONDS after it (then the count starts again). Nullable, no default: NULL
-- = no guess counted yet, or the code was re-minted (the mint upsert clears it); a used-up row that
-- has NULL (locked by an older build) counts as expired.
ALTER TABLE cluster_join_otps ADD COLUMN IF NOT EXISTS last_attempt_at TIMESTAMPTZ NULL;

CREATE TABLE IF NOT EXISTS server_reconnect_otps (
    server_id UUID PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
    otp TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
-- VEZHA-165: as cluster_join_otps.attempts.
ALTER TABLE server_reconnect_otps ADD COLUMN IF NOT EXISTS attempts INTEGER NOT NULL DEFAULT 0;
-- VEZHA-230: as cluster_join_otps.last_attempt_at.
ALTER TABLE server_reconnect_otps ADD COLUMN IF NOT EXISTS last_attempt_at TIMESTAMPTZ NULL;

-- VEZHA-168: the bootstrap tokens of the enrolment (JoinWithOtp / ReconnectWithOtp issue one,
-- MintCert takes it). ONLY the SHA-256 of the token is stored, never the token. One row is taken
-- by one `DELETE ... WHERE token_hash = $1 AND server_id = $2 AND expires_at > now() RETURNING`
-- (single use, the database clock), so a token issued by one process is valid on any other and
-- across a restart. The server's deletion removes its tokens (the cascade).
CREATE TABLE IF NOT EXISTS bootstrap_tokens (
    token_hash BYTEA PRIMARY KEY,
    server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS bootstrap_tokens_server_id_idx ON bootstrap_tokens (server_id);

CREATE TABLE IF NOT EXISTS alert_rules (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    cluster_id UUID NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    metric_key TEXT NOT NULL,
    comparator TEXT NOT NULL,
    warn_enabled BOOLEAN NOT NULL,
    warn_threshold INTEGER NOT NULL,
    crit_enabled BOOLEAN NOT NULL,
    crit_threshold INTEGER NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS incidents (
    id UUID PRIMARY KEY,
    cluster_id UUID NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS notification_channels (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    config_json TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- VEZHA-116: one row for every notification the worker could not deliver (a permanent failure, or the
-- last of its attempts failed). No message text, no address, no chat id, no bot token, no error text:
-- the channel id (NULL when the channel was deleted or never found), the incident id (NULL when the
-- message names none), the kind (alert / group_alert / resolved / other), the channel type, the number of
-- attempts and the CLASS of the last error (a fixed word). No foreign keys, so a record outlives its
-- channel and incident. The worker keeps the newest 1000 rows (every insert prunes the older ones,
-- `notify::retry::DEAD_LETTER_MAX_ROWS`). A plain CREATE ... IF NOT EXISTS is the whole migration: the
-- table is new, so there are no existing rows for an index to fail on (the DO block of VEZHA-135/92 guards
-- UNIQUE indexes over data that may already hold duplicates).
CREATE TABLE IF NOT EXISTS notification_dead_letters (
    id BIGSERIAL PRIMARY KEY,
    channel_id UUID NULL,
    incident_id UUID NULL,
    kind TEXT NOT NULL,
    channel_type TEXT NOT NULL,
    attempts INTEGER NOT NULL,
    error_class TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS geo_blocks (
    id UUID PRIMARY KEY,
    customer_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    level TEXT NOT NULL,
    code TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- VEZHA-92: one geo block per customer, level and code (byte for byte), exactly the shape of
-- VEZHA-135 above: POST geo-blocks/by-user inserts with ON CONFLICT DO NOTHING and answers 409, so
-- the insert is the check for concurrent requests (the route's SELECT answers the sequential
-- duplicate). Additive and idempotent; it NEVER fails the start-up and never deletes anything:
-- when a database already holds a block twice, the index is skipped with a WARNING and an
-- operator removes the surplus rows by hand (the SQL is in rust-backend/TESTING.md). The index
-- is on the MD5 of the code, not on the code (a btree entry cannot exceed about 2.7 kB and the
-- column has no length limit; rows saved before the code was validated may be long).
DO $vezha92$
BEGIN
    CREATE UNIQUE INDEX IF NOT EXISTS idx_geo_blocks_customer_level_code
        ON geo_blocks (customer_id, level, md5(code));
EXCEPTION WHEN unique_violation THEN
    RAISE WARNING 'VEZHA-92: idx_geo_blocks_customer_level_code was NOT created: geo_blocks holds % customer/level/code triple(s) more than once, or another start-up is creating it right now; no row was changed; remove the duplicates (SQL in rust-backend/TESTING.md) and restart, until then concurrent creates of one geo block can still duplicate',
        (SELECT count(*) FROM (SELECT 1 FROM geo_blocks
                               GROUP BY customer_id, level, code HAVING count(*) > 1) AS d);
END
$vezha92$;

CREATE TABLE IF NOT EXISTS global_geo_blocks (
    id UUID PRIMARY KEY,
    level TEXT NOT NULL,
    code TEXT NOT NULL,
    block_type TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (level, code, block_type)
);

ALTER TABLE servers ADD COLUMN IF NOT EXISTS hostname TEXT NULL;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS os TEXT NULL;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS pinned_ip TEXT NULL;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS platform_paused BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS ingest_mode TEXT NOT NULL DEFAULT 'Active';
ALTER TABLE servers ADD COLUMN IF NOT EXISTS alias TEXT NULL;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS ip_stick_mode BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS agent_version TEXT NULL;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS arch TEXT NULL;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS last_ip TEXT NULL;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ NULL;
-- Capability advertised by the agent at Hello. NULL on legacy agents
-- or before the first connect; false for headless Linux hosts;
-- true otherwise. The UI hides the Remote Desktop action when false.
ALTER TABLE servers ADD COLUMN IF NOT EXISTS has_gui BOOLEAN NULL;

ALTER TABLE alert_rules ADD COLUMN IF NOT EXISTS dimension_filter_json TEXT NULL;
ALTER TABLE alert_rules ADD COLUMN IF NOT EXISTS cooldown_seconds INTEGER NOT NULL DEFAULT 300;
ALTER TABLE alert_rules ADD COLUMN IF NOT EXISTS channels_json TEXT NULL;
ALTER TABLE alert_rules ADD COLUMN IF NOT EXISTS target_user_id UUID NULL;
ALTER TABLE alert_rules ADD COLUMN IF NOT EXISTS group_id UUID NULL;

ALTER TABLE incidents ADD COLUMN IF NOT EXISTS server_id UUID NULL;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS type TEXT NOT NULL DEFAULT 'MetricAlert';
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS severity TEXT NOT NULL DEFAULT 'Warning';
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS is_global BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS started_at TIMESTAMPTZ NULL;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS ended_at TIMESTAMPTZ NULL;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS metadata_json TEXT NULL;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS acknowledged_at TIMESTAMPTZ NULL;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS acknowledged_by UUID NULL;
-- VEZHA-110: the alert evaluator's cooldown window query (every incident of one server and type
-- started inside the window) was a sequential scan, about 210 ms at 250,000 incidents. Additive
-- and idempotent; no data change.
CREATE INDEX IF NOT EXISTS idx_incidents_cooldown_window
    ON incidents (cluster_id, server_id, type, started_at);
ALTER TABLE app_users ADD COLUMN IF NOT EXISTS blocked_at TIMESTAMPTZ NULL;
ALTER TABLE app_users ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ NULL;

ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS display_name TEXT NULL;
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS verified BOOLEAN NOT NULL DEFAULT FALSE;
-- VEZHA-201: the lifetime failed-verification counter of an email channel and the end of the
-- 24 h lock it earns (NULL = not locked). Same start-up mechanism and shape as otps.attempts
-- (VEZHA-102); both are decided by one UPDATE (take_lifetime_verify_attempt).
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS verify_failures INTEGER NOT NULL DEFAULT 0;
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS verify_locked_until TIMESTAMPTZ NULL;

-- VEZHA-201: the verification mails sent per destination address, across channels and users.
-- One row per address, keyed by the SHA-256 of the normalised address (the table holds no second
-- copy of third-party addresses); `sent_at` keeps the send times of the last 24 h only (at most
-- EMAIL_VERIFY_SENDS_PER_ADDRESS_PER_DAY entries), so a row cannot grow, and rows of addresses
-- not mailed for a day are deleted by the next send (reserve_email_verify_send).
CREATE TABLE IF NOT EXISTS email_verification_sends (
    address_hash TEXT PRIMARY KEY,
    sent_at TIMESTAMPTZ[] NOT NULL,
    last_sent_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS email_verification_sends_last_sent_idx ON email_verification_sends (last_sent_at);

-- VEZHA-201 (TL review): the verification mails sent on behalf of each user, in the last day: the
-- same shape and the same rules as email_verification_sends, keyed by the user (a UUID, no address
-- in it) instead of the address; at most EMAIL_VERIFY_SENDS_PER_USER_PER_DAY entries a row.
CREATE TABLE IF NOT EXISTS email_verification_user_sends (
    user_id UUID PRIMARY KEY,
    sent_at TIMESTAMPTZ[] NOT NULL,
    last_sent_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS email_verification_user_sends_last_sent_idx ON email_verification_user_sends (last_sent_at);

-- VEZHA-235: the verification mails the platform sent in each UTC day, all users and addresses:
-- the global daily ceiling (VERIFICATION_MAIL_DAILY_CEILING). One row per day, keyed by 00:00 UTC
-- of the day (a timestamptz, so no database time zone is involved); the next send after a week
-- deletes the older rows, so the table never holds more than about eight rows.
CREATE TABLE IF NOT EXISTS email_verification_daily_total (
    day_start TIMESTAMPTZ PRIMARY KEY,
    sent BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS incident_events (
    id UUID PRIMARY KEY,
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    message TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS cluster_invitations (
    id UUID PRIMARY KEY,
    cluster_id UUID NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    role TEXT NOT NULL,
    invited_by_user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- VEZHA-70: a second PENDING invitation for the same (cluster, e-mail in any case) is refused
-- (409 0x00020016, the route turns the 23505 into it) and the acceptance at sign-in looks the
-- e-mail up. The ONE data fix of this change, kept inside this idempotent schema SQL: rows that
-- repeat a (cluster, lower(email)) keep the OLDEST (created_at, then id) and the rest are deleted,
-- then the unique index is created. Both run in one block: when the index cannot be created
-- (a concurrent start-up creating it at the same moment) the whole block rolls back, a WARNING is
-- raised and the start-up goes on; it NEVER fails the start-up. A second run deletes nothing.
CREATE INDEX IF NOT EXISTS idx_cluster_invitations_email ON cluster_invitations (lower(email));
DO $vezha70$
BEGIN
    -- Batch 4: only while the index does not exist yet. In steady state (every start after the
    -- first) nothing below runs, so two replicas starting together take no lock on the table here
    -- (the SHARE lock of CREATE INDEX against the ROW EXCLUSIVE lock of the DELETE of the other
    -- replica could deadlock, the handler below swallowed it and logged a misleading line).
    IF NOT EXISTS (
        SELECT 1 FROM pg_indexes
        WHERE schemaname = current_schema()
          AND tablename = 'cluster_invitations'
          AND indexname = 'idx_cluster_invitations_cluster_email'
    ) THEN
        DELETE FROM cluster_invitations d USING cluster_invitations k
        WHERE d.cluster_id = k.cluster_id
          AND lower(d.email) = lower(k.email)
          AND d.id <> k.id
          AND (k.created_at, k.id) < (d.created_at, d.id);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_cluster_invitations_cluster_email
            ON cluster_invitations (cluster_id, lower(email));
    END IF;
EXCEPTION WHEN OTHERS THEN
    RAISE WARNING 'VEZHA-70: idx_cluster_invitations_cluster_email was NOT created and no invitation was removed (SQLSTATE %); duplicate pending invitations stay possible until the next start-up', SQLSTATE;
END
$vezha70$;

CREATE TABLE IF NOT EXISTS alert_rule_groups (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    cluster_id UUID NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    cooldown_seconds INTEGER NOT NULL DEFAULT 300,
    channels_json TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS process_favorites (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    cluster_id UUID NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    cmdline_pattern TEXT NOT NULL,
    display_name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
-- VEZHA-135: one favourite per cluster and command-line pattern (byte for byte: `NGINX` and `nginx`
-- stay two), whoever saved it. POST process-favorites checked that with a SELECT followed by an
-- INSERT, so concurrent requests could both pass; the index makes the insert itself the check
-- (the route inserts with ON CONFLICT DO NOTHING and answers the same 409). Additive and
-- idempotent. It NEVER fails the start-up and never deletes anything: when a database already
-- holds the same pattern twice in one cluster, the index is skipped with a WARNING (the route then
-- still refuses a sequential duplicate through its SELECT), and an operator removes the surplus
-- rows by hand (the SQL is in rust-backend/TESTING.md) and restarts. A concurrent start-up that
-- creates the index at the same moment lands in the same handler (also 23505) and skips.
-- The index is on the MD5 of the pattern, not on the pattern: a btree entry cannot exceed about
-- 2.7 kB (a longer command line, a Java class path for one, fails the INSERT with 54000 and, in a
-- database that already holds one, fails the CREATE INDEX itself, which is not a unique violation
-- and would stop the start-up), and the column has no length limit. Two patterns count as one
-- only when their MD5 is equal, which for patterns nobody crafted is the same as being equal.
DO $vezha135$
BEGIN
    CREATE UNIQUE INDEX IF NOT EXISTS idx_process_favorites_cluster_pattern
        ON process_favorites (cluster_id, md5(cmdline_pattern));
EXCEPTION WHEN unique_violation THEN
    RAISE WARNING 'VEZHA-135: idx_process_favorites_cluster_pattern was NOT created: process_favorites holds % cluster/pattern pair(s) more than once, or another start-up is creating it right now; no row was changed; remove the duplicates (SQL in rust-backend/TESTING.md) and restart, until then concurrent creates of one favourite can still duplicate',
        (SELECT count(*) FROM (SELECT 1 FROM process_favorites
                               GROUP BY cluster_id, cmdline_pattern HAVING count(*) > 1) AS d);
END
$vezha135$;

CREATE TABLE IF NOT EXISTS licenses (
    id UUID PRIMARY KEY,
    customer_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    level TEXT NOT NULL,
    start_date DATE NOT NULL,
    duration_months INTEGER NOT NULL,
    end_date DATE NOT NULL,
    paused_at TIMESTAMPTZ NULL,
    pause_reason TEXT NULL,
    created_by_user_id UUID NOT NULL REFERENCES app_users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    cancelled_at TIMESTAMPTZ NULL,
    cancel_reason TEXT NULL,
    cancel_comment TEXT NULL,
    deleted_at TIMESTAMPTZ NULL
);

-- VEZHA-164: the free 30-day Total trial of a customer is minted AT MOST ONCE. `is_trial` marks
-- the licence that the join of an agent (`redeem_join_otp_sql`) mints; a licence issued by an
-- admin is never one. Only licences minted after this column exists are marked: no rule tells a
-- trial minted earlier from an admin's licence with exactly the same fields, so no existing row
-- is touched (the default is FALSE) and a customer whose trials were minted before the column
-- can still get ONE more. The index is the backstop of the join statement's NOT EXISTS: two
-- joins that race both see no trial, the second one's insert meets the first one's row and (ON
-- CONFLICT DO NOTHING) mints nothing, the server is created without a trial and nothing fails.
-- A trial that was soft-deleted or ended stays a row and still counts (a deleted server does
-- not give a new trial).
ALTER TABLE licenses ADD COLUMN IF NOT EXISTS is_trial BOOLEAN NOT NULL DEFAULT FALSE;
DO $vezha164$
BEGIN
    CREATE UNIQUE INDEX IF NOT EXISTS idx_licenses_one_trial_per_customer
        ON licenses (customer_id) WHERE is_trial;
EXCEPTION WHEN unique_violation OR duplicate_table THEN
    RAISE WARNING 'VEZHA-164: idx_licenses_one_trial_per_customer was NOT created (SQLSTATE %): either another start-up is creating it right now, or a customer already holds more than one trial licence (is_trial) so the unique index cannot be built; no row was changed; the join statement still mints at most one trial per customer through its NOT EXISTS, and the start-up logs an ERROR while the index is absent', SQLSTATE;
END
$vezha164$;

CREATE TABLE IF NOT EXISTS server_license_assignments (
    id UUID PRIMARY KEY,
    server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    license_id UUID NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
    activates_at DATE NOT NULL,
    deactivated_at DATE NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS otps (
    otp_type TEXT NOT NULL,
    subject_id UUID NOT NULL,
    otp TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (otp_type, subject_id)
);
ALTER TABLE otps ADD COLUMN IF NOT EXISTS attempts INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS telegram_link_tokens (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    token TEXT NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ NULL
);
-- VEZHA-33 D1 QA: `token` holds the SHA-256 (hex) of the link token since this release, a row of
-- the previous release holds the token itself (it lives 15 minutes); the bounded sweep of the
-- mint route deletes by `expires_at`.
CREATE INDEX IF NOT EXISTS idx_telegram_link_tokens_expires
    ON telegram_link_tokens (expires_at);

CREATE TABLE IF NOT EXISTS audit_log (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cluster_id UUID NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    actor_type TEXT NOT NULL DEFAULT 'User',
    actor_id UUID NOT NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id UUID NULL,
    metadata JSONB NULL,
    ip TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_audit_log_cluster_created
    ON audit_log (cluster_id, created_at DESC);
-- VEZHA-206: the retention worker deletes by created_at over ALL clusters; the index above leads
-- with cluster_id and does not serve that cutoff (a sequential scan of the table per batch).
CREATE INDEX IF NOT EXISTS idx_audit_log_created_at
    ON audit_log (created_at);

CREATE TABLE IF NOT EXISTS incident_metric_snapshots (
    id BIGSERIAL PRIMARY KEY,
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    server_id UUID NOT NULL,
    metric_key TEXT NOT NULL,
    labels_json TEXT NULL,
    metric_value DOUBLE PRECISION NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incident_metric_snapshots_incident
    ON incident_metric_snapshots (incident_id, recorded_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_incident_metric_snapshots_unique
    ON incident_metric_snapshots (incident_id, metric_key, COALESCE(labels_json, ''), recorded_at);

-- TASK-039-A — singleton row holding the internal CA used to sign
-- per-agent client certificates. Populated lazily on first backend
-- startup; subsequent starts read the existing row. Storing in DB
-- (vs file) keeps replicas in sync, ties CA lifecycle to DB backups,
-- and makes rotation a row update. The id column is locked to 1 so
-- accidental second-row inserts trip the PRIMARY KEY check.
CREATE TABLE IF NOT EXISTS ca_credentials (
    id INT PRIMARY KEY CHECK (id = 1),
    cert_pem TEXT NOT NULL,
    key_pem TEXT NOT NULL,
    serial_counter BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- VEZHA-177 — the revoked agent certificates (by serial, lower-case hex of the DER serial). Read by
-- the forwarded-client-certificate check (CLIENT_CERT_MODE observe / enforce); with the mode off
-- nothing reads it. No foreign key: the serial of a certificate stays revoked when its server is
-- deleted, and the revoker may name a serial no server row knows any more.
CREATE TABLE IF NOT EXISTS revoked_agent_certs (
    serial_hex TEXT PRIMARY KEY,
    server_id UUID,
    reason TEXT NOT NULL DEFAULT '',
    revoked_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
"#;

const METRICS_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS metric_samples (
    server_id TEXT NOT NULL,
    metric_key TEXT NOT NULL,
    metric_value DOUBLE PRECISION NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    labels_json TEXT NOT NULL DEFAULT ''
);
-- Convert to hypertable if not already (idempotent).
-- Requires no PRIMARY KEY on id column — partitioning uses recorded_at.
SELECT create_hypertable('metric_samples', 'recorded_at',
    chunk_time_interval => INTERVAL '6 hours',
    if_not_exists => TRUE);
-- create_hypertable only sets the interval at creation time, so existing
-- deployments need this too. 6h chunks (was 1 day) shrink the always-hot
-- uncompressed window: at ~3.7 GB/day of ingest, day-sized chunks kept up
-- to 2 days (~6 GB) raw at all times.
SELECT set_chunk_time_interval('metric_samples', INTERVAL '6 hours');

-- Compound index for the dominant access pattern: filter by server +
-- (often) metric, return rows ordered by time DESC. Without this,
-- per-server queries scan whole uncompressed chunks for the time
-- predicate. Compressed chunks already have effective filtering via
-- compress_segmentby = (server_id, metric_key) below, so this index
-- only materialises on uncompressed chunks where it matters most.
-- Added in TASK-042-B.
CREATE INDEX IF NOT EXISTS idx_metric_samples_server_metric_time
    ON metric_samples (server_id, metric_key, recorded_at DESC);

-- TimescaleDB native compression (segments by server+metric, ordered by time)
ALTER TABLE metric_samples SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'server_id,metric_key',
    timescaledb.compress_orderby = 'recorded_at'
);
SELECT add_compression_policy('metric_samples', INTERVAL '1 day', if_not_exists => TRUE);

-- 7-day retention policy (automatic chunk drop)
SELECT add_retention_policy('metric_samples', INTERVAL '7 days', if_not_exists => TRUE);

-- Continuous aggregate: pre-bucketed 1-minute samples for fast
-- historical chart rendering (TASK-042-C). Refreshes every 5 minutes.
-- This view is MATERIALIZED-ONLY: it does NOT union the recent raw rows
-- (real-time aggregation is OFF). The statement below sets no
-- `timescaledb.materialized_only`, so the version's default applies, and
-- since TimescaleDB 2.13 that default is `true` (before it was `false`,
-- which is where an older version of this comment came from; BUG-005
-- records the live value). A chart therefore lags the raw table by up to
-- the 5-minute schedule plus the 1-minute end_offset below; the readers
-- that need the freshest edge add the raw table themselves
-- (METRICS_RANGE_SQL). Decision (VEZHA-2): stay materialized-only,
-- it is the cheaper mode (no raw scan on every read) and the lag is
-- acceptable for historical charts. To check what a deployment runs:
--   SELECT view_name, materialized_only
--     FROM timescaledb_information.continuous_aggregates
-- (this comment changes no SQL: the statement is exactly as it was)
CREATE MATERIALIZED VIEW IF NOT EXISTS metric_samples_1m
    WITH (timescaledb.continuous) AS
    SELECT time_bucket('1 minute', recorded_at) AS bucket,
           server_id,
           metric_key,
           labels_json,
           AVG(metric_value) AS avg_val,
           MIN(metric_value) AS min_val,
           MAX(metric_value) AS max_val,
           COUNT(*) AS sample_count
      FROM metric_samples
     GROUP BY bucket, server_id, metric_key, labels_json
    WITH NO DATA;

-- start_offset is the window re-materialised on every run. 7 days meant
-- re-aggregating a week every 5 minutes (wasted CPU) AND it forced
-- compress_after >= 7 days, since compressing inside the refresh window
-- makes the refresh decompress/recompress chunks. 12 hours is ample for
-- real-time telemetry and tolerates a 12h job outage; longer gaps are
-- recoverable via refresh_continuous_aggregate() while the raw data is
-- still inside its 7-day retention.
SELECT add_continuous_aggregate_policy('metric_samples_1m',
    start_offset      => INTERVAL '12 hours',
    end_offset        => INTERVAL '1 minute',
    schedule_interval => INTERVAL '5 minutes',
    if_not_exists     => TRUE);

-- The CAGG needs its OWN compression + retention policies (BUG-005).
-- The raw hypertable drops at 7 days, but a continuous aggregate is a
-- separate hypertable: without these it accumulates 1-minute buckets
-- forever, uncompressed. On prod it reached 12 GB — larger than the
-- 8.9 GB raw table it summarises — and filled the disk.
-- Keeping 90 days of compressed 1-minute history is the whole point of
-- the aggregate (raw data only survives 7 days) and costs ~1 GB.
ALTER MATERIALIZED VIEW metric_samples_1m SET (timescaledb.compress = true);
-- Must stay > the refresh start_offset above (12h), otherwise the refresh
-- job fights the compression job over the same chunks.
SELECT add_compression_policy('metric_samples_1m',
    compress_after => INTERVAL '1 day',
    if_not_exists  => TRUE);
SELECT add_retention_policy('metric_samples_1m',
    drop_after    => INTERVAL '90 days',
    if_not_exists => TRUE);
"#;

async fn run_aux_mode(mode: ServiceMode) -> Result<()> {
    let bind_addr = resolve_bind_addr()?;
    if matches!(mode, ServiceMode::AlertEvaluator) {
        // VEZHA-116: the host of the incident link; a value that is not a base URL stops the start
        notify::incident_link::configure(&env_lookup).map_err(|message| anyhow!(message))?;
    }
    let aux_state = Arc::new(build_aux_mode_state(mode).await?);
    let mode_name = aux_state.mode;

    // Spawn mode-specific background workers
    spawn_aux_workers(mode).await?;

    let app = build_aux_router(aux_state.clone());

    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind {bind_addr}"))?;

    info!(mode = mode_name, %bind_addr, checks = ?aux_state.startup_checks, "auxiliary mode started");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .with_context(|| format!("auxiliary mode {mode_name} terminated with error"))
}

/// The router of the six auxiliary modes (VEZHA-64 (10): its own function so that the route
/// inventory and the characterisation tests can build it without binding a port). It has no
/// authentication, no CSRF guard and no client-address layer: the aux ports are not published
/// by the production stack.
fn build_aux_router(aux_state: Arc<AuxModeState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/api/health", get(healthz))
        .route("/readyz", get(aux_mode_readyz))
        .route("/metrics", get(metrics_empty))
        .route("/", get(aux_mode_info))
        .with_state(aux_state)
}

/// Starts the background workers of a mode. VEZHA-33 T-START: a worker that needs a database the
/// process cannot reach ENDS THE START with an error (the process exits and its supervisor restarts
/// it), as the schema step before it does; it used to log the error and leave an auxiliary process
/// that answered `ready` and did nothing.
async fn spawn_aux_workers(mode: ServiceMode) -> Result<()> {
    match mode {
        ServiceMode::AlertEvaluator => {
            let business_conn = required_business_connection_string()
                .context("AlertEvaluator: missing business DB")?;
            let metrics_conn = required_metrics_connection_string()
                .context("AlertEvaluator: missing metrics DB")?;
            let business_db = PgPool::new(&business_conn, "alert-business")
                .await
                .map_err(|e| startup::unreachable_at_start("business", e))?;
            let metrics_db = PgPool::new(&metrics_conn, "alert-metrics")
                .await
                .map_err(|e| startup::unreachable_at_start("metrics", e))?;
            let nats = match connect_nats().await {
                Some(c) => c,
                None => {
                    error!("AlertEvaluator: failed to connect NATS");
                    return Ok(());
                }
            };
            // no Redis here since VEZHA-21: the sliding windows are in this process (alert_window)
            tokio::spawn(alert_eval::run(business_db, metrics_db, nats));
            info!("AlertEvaluator worker spawned");
        }
        ServiceMode::Notifications => {
            let business_conn = required_business_connection_string()
                .context("Notifications: missing business DB")?;
            let business_db = PgPool::new(&business_conn, "notify-business")
                .await
                .map_err(|e| startup::unreachable_at_start("business", e))?;
            let nats = match connect_nats().await {
                Some(c) => c,
                None => {
                    error!("Notifications: failed to connect NATS");
                    return Ok(());
                }
            };
            let smtp_config = match (
                std::env::var("SMTP_HOST").ok(),
                std::env::var("SMTP_FROM").ok(),
            ) {
                (Some(host), Some(from)) => Some(SmtpConfig {
                    host,
                    port: std::env::var("SMTP_PORT")
                        .ok()
                        .and_then(|p| p.parse().ok())
                        .unwrap_or(587),
                    user: std::env::var("SMTP_USER").unwrap_or_default(),
                    pass: std::env::var("SMTP_PASS").unwrap_or_default(),
                    from,
                }),
                _ => None,
            };
            let tg_token = std::env::var("TELEGRAM_BOT_TOKEN").ok();
            let tg_token2 = tg_token.clone();

            // Spawn dispatcher
            let notify_pool = business_db.clone();
            tokio::spawn(notify::run(business_db, nats, smtp_config, tg_token));

            // Spawn Telegram poller (shares the same PgPool)
            if tg_token2.is_some() {
                tokio::spawn(notify::telegram_poll(notify_pool, tg_token2));
            }
            info!("Notifications workers spawned");
        }
        _ => {}
    }
    Ok(())
}

async fn aux_mode_readyz() -> &'static str {
    "ready"
}

async fn aux_mode_info(State(state): State<Arc<AuxModeState>>) -> Json<AuxModeInfoResponse> {
    Json(AuxModeInfoResponse {
        mode: state.mode,
        description: state.description,
        startup_checks: state.startup_checks.clone(),
    })
}

async fn build_aux_mode_state(mode: ServiceMode) -> Result<AuxModeState> {
    let profile = aux_mode_profile(mode)?;
    let mut startup_checks = Vec::new();

    for key in profile.required_env {
        let _ = required_env_var(key)?;
        startup_checks.push(AuxModeCheck {
            name: format!("env:{key}"),
            status: "configured".to_string(),
        });
    }

    if profile.requires_business_db {
        let business_conn = required_business_connection_string()?;
        startup::apply_business_schema_at_start(&business_conn).await?;
        startup_checks.push(AuxModeCheck {
            name: "business-db".to_string(),
            status: "ready".to_string(),
        });
    }

    if profile.requires_metrics_db {
        let metrics_conn = required_metrics_connection_string()?;
        apply_migration(&metrics_conn, METRICS_SCHEMA_SQL, "metrics").await?;
        startup_checks.push(AuxModeCheck {
            name: "metrics-db".to_string(),
            status: "ready".to_string(),
        });
    }

    Ok(AuxModeState {
        mode: mode.as_env_value(),
        description: profile.description,
        startup_checks,
    })
}

fn aux_mode_profile(mode: ServiceMode) -> Result<AuxModeProfile> {
    let profile = match mode {
        ServiceMode::Enrollment => AuxModeProfile {
            description: "OTP enrollment and reconnect gateway",
            requires_business_db: true,
            requires_metrics_db: false,
            required_env: &[],
        },
        ServiceMode::Ingress => AuxModeProfile {
            description: "Agent ingress and telemetry forwarder",
            requires_business_db: true,
            requires_metrics_db: false,
            required_env: &["REDIS_CONNECTION", "NATS_URL"],
        },
        ServiceMode::LiveView => AuxModeProfile {
            description: "Live-view stream aggregator",
            requires_business_db: true,
            requires_metrics_db: false,
            required_env: &["REDIS_CONNECTION"],
        },
        ServiceMode::AlertEvaluator => AuxModeProfile {
            description: "Alert evaluation worker",
            requires_business_db: true,
            requires_metrics_db: true,
            // no REDIS_CONNECTION since VEZHA-21: the windows are in this process. A stack that
            // still passes it (`stack/stack.yml` does) is not refused; nothing reads it.
            required_env: &["NATS_URL"],
        },
        ServiceMode::Notifications => AuxModeProfile {
            description: "Notification dispatch worker",
            requires_business_db: true,
            requires_metrics_db: false,
            required_env: &["NATS_URL"],
        },
        ServiceMode::AuditExport => AuxModeProfile {
            description: "Audit export worker",
            requires_business_db: true,
            requires_metrics_db: false,
            required_env: &[
                "NATS_URL",
                "S3_ENDPOINT",
                "S3_ACCESS_KEY",
                "S3_SECRET_KEY",
                "S3_AUDIT_BUCKET",
            ],
        },
        _ => bail!("unsupported auxiliary mode {}", mode.as_env_value()),
    };

    Ok(profile)
}

fn required_env_var(name: &str) -> Result<String> {
    let value = env::var(name)
        .with_context(|| format!("missing required environment variable {name}"))?
        .trim()
        .to_string();

    if value.is_empty() {
        bail!("required environment variable {name} is empty");
    }

    Ok(value)
}

async fn run_business_api() -> Result<()> {
    let bind_addr = resolve_bind_addr()?;
    let web_root = resolve_web_root();
    let agent_hub = grpc_modes::AgentHub::new();
    let state = build_app_state(web_root, agent_hub.clone()).await?;
    // Set NATS client on hub for config relay (business-api → ingress)
    if let Some(ref nats) = state.nats_client {
        agent_hub.set_nats_for_config(nats.clone()).await;
    }
    start_embedded_grpc(&state, agent_hub).await?;
    // Spawn a background task that reconciles app_users with Keycloak,
    // tombstoning rows whose Keycloak user has been deleted out-of-band.
    {
        let state = state.clone();
        tokio::spawn(async move {
            sync_keycloak_users_loop(state).await;
        });
    }
    // VEZHA-206: the retention of audit_log rows (AUDIT_DB_RETENTION_DAYS; default 30, 0 = off).
    // Several business-api replicas run it side by side harmlessly (SKIP LOCKED batches).
    audit_retention::spawn_from_lookup(state.business_db.clone(), &env_lookup);
    let expose_swagger = should_expose_swagger_ui();
    let trusted_proxy_count = state.client_ip.trusted_proxy_count();
    // PRODUCTION unset exposes the swagger UI, so `!expose_swagger` is "PRODUCTION is set".
    if let Some(advice) = client_ip::startup_advice(!expose_swagger, trusted_proxy_count) {
        warn!("{advice}");
    }
    // VEZHA-22 (fix batch 2): without the proxy count the per-address download limit degenerates
    if let Some(advice) =
        abuse_limits::download_startup_warning(&state.abuse.settings, trusted_proxy_count)
    {
        warn!("{advice}");
    }
    if let Some(note) = state
        .verification_mail
        .limits()
        .startup_note(trusted_proxy_count)
    {
        info!("{note}");
    }

    let app = build_router(state, expose_swagger);

    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind {bind_addr}"))?;

    info!(%bind_addr, trusted_proxy_count, "business-api mode started");
    // With connect info, so the TCP peer is known to the client-address layer (VEZHA-209).
    let service = app.into_make_service_with_connect_info::<SocketAddr>();
    // the browsers' WebSockets (terminal, VNC, docker exec) run on these connections: see browser_socket.rs
    axum::serve(browser_socket::browser_listener(listener), service)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("business-api server terminated with error")
}

/// Assembles the business-api router: the route table, the SPA fallback, the
/// optional swagger routes, the CSRF guard layer and the application state.
///
/// Split out of `run_business_api` so the router can be built without the
/// startup side effects (embedded gRPC, Keycloak sync, socket bind) - first
/// in tests (VEZHA-40). The body is the original assembly moved verbatim:
/// route and layer ORDER is behaviour in axum, and `route_inventory_tests`
/// guards it.
fn build_router(state: Arc<AppState>, expose_swagger: bool) -> Router {
    let mut app = Router::new()
        .route("/healthz", get(healthz))
        .route("/api/health", get(health))
        .route("/api/downloads/{filename}", get(serve_agent_download))
        .route("/metrics", get(serve_metrics))
        .route("/api/auth/register", post(register))
        .route("/api/auth/login", post(login))
        .route("/api/auth/refresh", post(refresh))
        .route("/api/auth/refresh-cookie", post(refresh_cookie))
        .route("/api/auth/oidc-exchange", post(oidc_exchange))
        .route("/api/auth/logout", post(logout))
        .route("/api/auth/me", get(auth_me))
        .route("/api/auth/oidc-config", get(oidc_config))
        .route("/api/clusters", post(create_cluster).get(list_clusters))
        .route(
            "/api/clusters/{cluster_id}",
            get(get_cluster).put(update_cluster).delete(delete_cluster),
        )
        .route(
            "/api/clusters/{cluster_id}/my-role",
            get(get_cluster_my_role),
        )
        .route(
            "/api/clusters/{cluster_id}/members",
            get(list_cluster_members).post(add_cluster_member),
        )
        .route(
            "/api/clusters/{cluster_id}/members/{user_id}",
            put(update_member_role).delete(remove_cluster_member),
        )
        .route(
            "/api/clusters/{cluster_id}/invitations",
            get(list_cluster_invitations),
        )
        .route(
            "/api/clusters/{cluster_id}/invitations/{invitation_id}",
            put(update_cluster_invitation).delete(cancel_cluster_invitation),
        )
        // -- Servers (nested under clusters) --
        .route(
            "/api/clusters/{cluster_id}/servers",
            get(list_servers_by_cluster),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}",
            get(get_server).put(update_server).delete(delete_server),
        )
        .route("/api/clusters/{cluster_id}/servers/{server_id}/pause", put(pause_server))
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/upgrade",
            post(upgrade_agent),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/generate-otp",
            post(generate_join_otp),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/reconnect-otp",
            post(generate_reconnect_otp),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/license-assignments",
            get(list_server_license_assignments)
                .post(assign_license_to_server),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/license-log",
            get(get_server_license_log),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/metrics-range",
            get(get_metrics_range),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/historical-metrics",
            get(get_historical_metrics),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/historical-metrics-stream",
            get(stream_historical_metrics),
        )
        // -- Alert rules (nested under clusters, except user-scoped list) --
        .route("/api/alert-rules", get(list_my_alert_rules))
        .route(
            "/api/clusters/{cluster_id}/alert-rules",
            post(create_alert_rule).get(list_alert_rules_by_cluster),
        )
        .route(
            "/api/clusters/{cluster_id}/alert-rules/{rule_id}",
            put(update_alert_rule).delete(delete_alert_rule),
        )
        // -- Alert rule groups (nested under clusters) --
        .route(
            "/api/clusters/{cluster_id}/alert-rule-groups",
            post(create_alert_rule_group).get(list_alert_rule_groups),
        )
        .route(
            "/api/clusters/{cluster_id}/alert-rule-groups/{group_id}",
            get(get_alert_rule_group)
                .put(update_alert_rule_group)
                .delete(delete_alert_rule_group),
        )
        // -- Process favorites (nested under clusters) --
        .route(
            "/api/clusters/{cluster_id}/process-favorites",
            post(create_process_favorite).get(list_process_favorites),
        )
        .route(
            "/api/clusters/{cluster_id}/process-favorites/{favorite_id}",
            delete(delete_process_favorite),
        )
        // -- Incidents (nested under clusters) --
        .route(
            "/api/clusters/{cluster_id}/incidents",
            get(list_incidents_by_cluster),
        )
        .route("/api/clusters/{cluster_id}/incidents/{incident_id}", get(get_incident))
        .route(
            "/api/clusters/{cluster_id}/incidents/{incident_id}/acknowledge",
            post(acknowledge_incident),
        )
        .route("/api/clusters/{cluster_id}/stats", get(get_cluster_stats))
        .route(
            "/api/clusters/{cluster_id}/incidents/{incident_id}/events",
            get(get_incident_events),
        )
        .route(
            "/api/clusters/{cluster_id}/incidents/{incident_id}/metrics",
            get(get_incident_metric_snapshots),
        )
        .route(
            "/api/notifications/channels",
            post(create_notification_channel).get(list_notification_channels),
        )
        .route(
            "/api/notifications/channels/{channel_id}",
            delete(delete_notification_channel),
        )
        .route(
            "/api/notifications/channels/{channel_id}/display-name",
            put(update_channel_display_name),
        )
        .route(
            "/api/notifications/telegram/link",
            post(create_telegram_link),
        )
        .route(
            "/api/notifications/channels/{channel_id}/send-otp",
            post(send_channel_otp),
        )
        .route(
            "/api/notifications/channels/{channel_id}/verify-otp",
            post(verify_channel_otp),
        )
        .route("/api/clusters/{cluster_id}/audit", get(get_audit_by_cluster))
        .route("/api/platform-admin/users", get(list_admin_users))
        .route("/api/platform-admin/clusters", get(list_admin_clusters))
        .route("/api/platform-admin/servers", get(list_admin_servers))
        .route("/api/platform-admin/customers", get(list_admin_customers))
        .route("/api/platform-admin/dashboard", get(stream_admin_dashboard))
        .route(
            "/api/platform-admin/customers/{customer_id}/licenses",
            get(list_customer_licenses),
        )
        .route(
            "/api/platform-admin/customers/{customer_id}/block",
            post(admin_block_customer),
        )
        .route(
            "/api/platform-admin/customers/{customer_id}/unblock",
            post(admin_unblock_customer),
        )
        .route(
            "/api/platform-admin/customers/{customer_id}",
            delete(admin_delete_customer),
        )
        .route(
            "/api/platform-admin/geo-blocks/user/{user_id}",
            get(get_geo_blocks_by_user),
        )
        .route(
            "/api/platform-admin/geo-blocks/by-user",
            post(create_geo_block_by_user),
        )
        .route(
            "/api/platform-admin/geo-blocks/{geo_block_id}",
            delete(delete_geo_block),
        )
        .route(
            "/api/platform-admin/global-geo-blocks",
            get(list_global_geo_blocks).post(create_global_geo_block),
        )
        .route(
            "/api/platform-admin/global-geo-blocks/{id}",
            delete(delete_global_geo_block),
        )
        .route(
            "/api/platform-admin/licenses",
            post(create_license),
        )
        .route(
            "/api/platform-admin/licenses/{license_id}/pause",
            put(pause_license),
        )
        .route(
            "/api/platform-admin/licenses/{license_id}/unpause",
            put(unpause_license),
        )
        .route(
            "/api/platform-admin/licenses/{license_id}",
            delete(delete_license),
        )
        .route(
            "/api/platform-admin/servers/{server_id}/issue-license",
            post(issue_license_to_server),
        )
        .route(
            "/api/platform-admin/servers/{server_id}/block",
            put(admin_block_server),
        )
        .route(
            "/api/platform-admin/servers/{server_id}/unblock",
            put(admin_unblock_server),
        )
        .route(
            "/api/platform-admin/servers/{server_id}/ip-stick-mode",
            put(admin_set_ip_stick_mode),
        )
        .route(
            "/api/platform-admin/servers/{server_id}/license-assignments",
            get(admin_list_server_license_assignments),
        )
        .route(
            "/api/platform-admin/licenses/{license_id}/cancel",
            put(cancel_license),
        )
        .route(
            "/api/platform-admin/users/{user_id}/license",
            put(update_user_license),
        )
        .route(
            "/api/platform-admin/users/{user_id}/pause",
            put(update_user_pause),
        )
        .route(
            "/api/platform-admin/users/{user_id}/ip-policy",
            put(update_user_ip_policy),
        )
        .route(
            "/api/platform-admin/users/{user_id}/role",
            put(update_user_role),
        )
        .route(
            "/api/platform-admin/servers/disk-usage",
            get(admin_server_disk_usage),
        )
        .route(
            "/api/platform-admin/servers/{server_id}/clear-metrics",
            post(admin_clear_server_metrics),
        )
        .route(
            "/api/platform-admin/vacuum-metrics",
            post(admin_vacuum_metrics),
        )
        .route(
            "/api/prometheus/user/{user_id}",
            get(get_prometheus_user_metrics),
        )
        .route(
            "/api/prometheus/server/{server_id}",
            get(get_prometheus_server_metrics),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/live-telemetry",
            get(stream_live_telemetry),
        )
        .route("/api/clusters/{cluster_id}/servers/{server_id}/services", get(list_services))
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/services/{service_name}/{action}",
            post(control_service),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers",
            get(list_containers),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/{container_id}/{action}",
            post(control_container),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/{container_id}/logs",
            get(get_container_logs),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/{container_id}/exec",
            get(ws_docker_exec),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/docker/images/prune",
            post(prune_docker_images),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/web-stats/forensic-report",
            post(forensic_start),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/web-stats/forensic-report/{report_id}",
            get(forensic_status).delete(forensic_delete),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/web-stats/forensic-report/{report_id}/chunk",
            get(forensic_fetch),
        )
        // Directory integrity (Total plan, multi-watch)
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches",
            get(integrity_watch_list).post(integrity_watch_create),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/{watch_id}",
            get(integrity_watch_get)
                .put(integrity_watch_update)
                .delete(integrity_watch_delete),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/{watch_id}/reset-baseline",
            post(integrity_reset_baseline),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/{watch_id}/snapshots",
            get(integrity_snapshot_list),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/{watch_id}/snapshots/run-now",
            post(integrity_snapshot_run_now),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/{watch_id}/diff",
            post(integrity_diff_start),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/{watch_id}/diff/{report_id}",
            get(integrity_diff_status).delete(integrity_diff_delete),
        )
        .route(
            "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/{watch_id}/diff/{report_id}/chunk",
            get(integrity_diff_fetch),
        )
        .route("/api/clusters/{cluster_id}/servers/{server_id}/terminal", get(ws_terminal))
        .route("/api/clusters/{cluster_id}/servers/{server_id}/vnc", get(ws_vnc))
        .fallback(spa_fallback);

    if expose_swagger {
        app = app
            .route("/swagger", get(swagger_ui))
            .route("/swagger/", get(swagger_ui))
            .route("/swagger/index.html", get(swagger_ui))
            .route("/swagger/v1/swagger.json", get(swagger_spec));
    }

    // CSRF guard layered globally — it self-bypasses on safe methods,
    // bearer-auth requests, and the auth-flow exempt list.
    //
    // The client-address layer is the OUTERMOST one: it runs before everything else and
    // is the only place that decides which address a request is attributed to (VEZHA-209).
    //
    // VEZHA-94: the innermost layer answers an extractor's refusal (a text/plain 400 / 422 for a
    // body or query that does not fit) with the route's own 401 when the caller has no valid
    // credential, so that nothing about the shape of the API is told before authentication.
    let client_ip_policy = state.client_ip.clone();
    //
    // VEZHA-64 (6): the layer right outside it gives what is left of a framework rejection (an
    // authenticated caller's 400 / 415 / 422) the JSON `{code, error}` envelope.
    //
    // VEZHA-22 (G): the limit on state-changing requests (`abuse_limits::state_change_layer`) sits
    // OUTSIDE `auth_first` and the envelope layer and INSIDE the CSRF guard: its scope covers the
    // handler's authentication and the second one `auth_first` makes for a request an extractor
    // refused (charged once per request, so a malformed body is no free request), and a request
    // the CSRF guard refused is not counted.
    app.layer(axum::middleware::from_fn_with_state(
        state.clone(),
        auth_first::authenticate_before_extractor_errors,
    ))
    .layer(axum::middleware::from_fn(
        auth_first::envelope_extractor_refusals,
    ))
    .layer(axum::middleware::from_fn_with_state(
        state.clone(),
        abuse_limits::state_change_layer,
    ))
    .layer(axum::middleware::from_fn(csrf_guard))
    .layer(axum::middleware::from_fn_with_state(
        client_ip_policy,
        client_ip::stamp_client_ip,
    ))
    .with_state(state)
}

/// Everything `build_app_state` needs from the outside world, as plain
/// data. `AppConfig::from_lookup(&env_lookup)` is the production path;
/// tests build one directly (or from a map) and never touch the process
/// environment. `None` for an optional service means "not configured".
struct AppConfig {
    oidc: OidcSettings,
    business_db_url: Option<String>,
    metrics_db_url: Option<String>,
    redis_addr: Option<String>,
    nats_url: Option<String>,
    /// The NATS key, credentials and TLS settings (VEZHA-210); `nats.url` repeats `nats_url`.
    nats: nats_auth::NatsSettings,
    smtp: Option<SmtpConfig>,
    geoip_path: Option<String>,
    agent_binary_dir: PathBuf,
    /// `PUBLIC_BASE_URL`, validated and normalised (see [`parse_public_base_url`]); `None` when
    /// unset or blank.
    public_base_url: Option<String>,
    /// `INSECURE_DEV_UPGRADE_URL_FROM_HEADERS`, already false under `PRODUCTION`.
    dev_upgrade_url_from_headers: bool,
    /// `INSECURE_DEV_COOKIES`, already false under `PRODUCTION` (VEZHA-144).
    ws_dev_origins: bool,
    /// Any spelling of `PRODUCTION` says so (see [`PRODUCTION_KEYS`]).
    production: bool,
    /// `TRUSTED_PROXY_COUNT` (VEZHA-209): the number of reverse proxies in front of the
    /// HTTP API; 0 (the default) trusts no forwarded header.
    trusted_proxy_count: usize,
    /// `SESSION_UNANSWERED_TICK_LIMIT` (VEZHA-214, see [`DEFAULT_SESSION_UNANSWERED_TICK_LIMIT`]):
    /// 5 when unset, 0 = no bound.
    session_unanswered_tick_limit: u32,
    /// `STATE_CHANGE_RATE_PER_MIN`, `STREAM_MAX_PER_USER`, `AGENT_DOWNLOAD_RATE_PER_MIN` and
    /// `WS_MAX_SESSION_SECS` (VEZHA-22 fix batch); a typo stops the start.
    abuse: abuse_limits::AbuseSettings,
    /// `VERIFICATION_MAIL_DAILY_CEILING`, `VERIFICATION_MAIL_PER_IP_PER_HOUR` and
    /// `VERIFICATION_MAIL_PER_DOMAIN_PER_DAY` (VEZHA-235); a typo stops the start.
    verification_mail_limits: verification_mail_guard::VerificationMailLimits,
}

/// What the start-up says about where the agents download their upgrade from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpgradeBaseNotice {
    /// `PUBLIC_BASE_URL` is set (info).
    Configured,
    /// `PUBLIC_BASE_URL` is set, but it is a plain `http` URL in a production deployment (warn):
    /// the binary stays pinned by its SHA-256, but the network in between can read it and cut
    /// the download.
    PlainHttpInProduction,
    /// No base, the development flag is on (warn).
    DevHeaders,
    /// No base: upgrades are refused (warn).
    Unset,
}

fn upgrade_base_notice(
    base: Option<&str>,
    dev_upgrade_url_from_headers: bool,
    production: bool,
) -> UpgradeBaseNotice {
    match base {
        Some(base) if production && base.starts_with("http://") => {
            UpgradeBaseNotice::PlainHttpInProduction
        }
        Some(_) => UpgradeBaseNotice::Configured,
        None if dev_upgrade_url_from_headers => UpgradeBaseNotice::DevHeaders,
        None => UpgradeBaseNotice::Unset,
    }
}

/// Directory the agent binaries are served from (fixed in the image).
const AGENT_BINARY_DIR: &str = "/app/downloads";

/// The keys that mean "this is a production deployment" (the spellings `should_expose_swagger`
/// reads; the stack sets `PRODUCTION`).
const PRODUCTION_KEYS: &[&str] = &["produnction", "production", "PRODUNCTION", "PRODUCTION"];

/// `PUBLIC_BASE_URL` as the agents will use it: `http(s)://host[:port]`, no user info, no path
/// (the download route is `/api/downloads/...` at the root of the host), no query, no fragment,
/// no trailing slash. Anything else is an error that names the rule, so a typo stops the
/// start-up with a clear line instead of handing every agent a URL that cannot work (VEZHA-225).
fn parse_public_base_url(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("it must not contain whitespace or control characters".into());
    }
    let url = reqwest::Url::parse(raw)
        .map_err(|e| format!("it is not a URL ({e}); expected e.g. https://app.example.com"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!(
            "the scheme must be http or https, not {:?}",
            url.scheme()
        ));
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err("it has no host".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("it must not carry user info".into());
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err(
            "it must be the scheme and host only (no path, query or fragment); \
             the agent binaries are served from /api/downloads at the root of the host"
                .into(),
        );
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

impl AppConfig {
    /// OIDC is read first so that a missing OIDC variable still fails
    /// before any connection is attempted, exactly as before.
    fn from_lookup(lookup: &dyn Fn(&str) -> Option<String>) -> Result<Self> {
        let oidc = OidcSettings::from_lookup(lookup)?;
        let smtp = match (lookup("SMTP_HOST"), lookup("SMTP_FROM")) {
            (Some(host), Some(from)) => Some(SmtpConfig {
                host,
                port: lookup("SMTP_PORT")
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(587),
                user: lookup("SMTP_USER").unwrap_or_default(),
                pass: lookup("SMTP_PASS").unwrap_or_default(),
                // Docker env files don't strip quotes, so trim them
                from: from.trim_matches('"').to_string(),
            }),
            _ => None,
        };
        let public_base_url = match first_present(lookup, &["PUBLIC_BASE_URL"]) {
            Some(raw) => Some(
                parse_public_base_url(&raw)
                    .map_err(|why| anyhow!("invalid PUBLIC_BASE_URL {raw:?}: {why}"))?,
            ),
            None => None,
        };
        // Production if ANY spelling says so: `first_present` would let a blank-looking or false
        // `production=0` next to `PRODUCTION=true` shadow the true one, and the dev flag would
        // then survive in a production deployment.
        let production = production_by(lookup);
        let dev_upgrade_url_from_headers = !production
            && first_present(lookup, &["INSECURE_DEV_UPGRADE_URL_FROM_HEADERS"])
                .as_deref()
                .is_some_and(is_truthy_env_flag);
        let ws_dev_origins = !production
            && first_present(lookup, &["INSECURE_DEV_COOKIES"])
                .as_deref()
                .is_some_and(is_truthy_env_flag);
        let trusted_proxy_count =
            client_ip::parse_trusted_proxy_count(lookup("TRUSTED_PROXY_COUNT").as_deref())
                .map_err(|message| anyhow!(message))?;
        let session_unanswered_tick_limit =
            parse_session_unanswered_tick_limit(lookup("SESSION_UNANSWERED_TICK_LIMIT").as_deref())
                .map_err(|message| anyhow!(message))?;
        let verification_mail_limits =
            verification_mail_guard::VerificationMailLimits::from_lookup(lookup)
                .map_err(|message| anyhow!(message))?;
        let abuse =
            abuse_limits::AbuseSettings::from_lookup(lookup).map_err(|message| anyhow!(message))?;
        Ok(Self {
            oidc,
            trusted_proxy_count,
            session_unanswered_tick_limit,
            abuse,
            verification_mail_limits,
            business_db_url: first_present(lookup, BUSINESS_DB_KEYS),
            metrics_db_url: first_present(lookup, METRICS_DB_KEYS),
            redis_addr: lookup("REDIS_CONNECTION"),
            nats_url: lookup("NATS_URL"),
            nats: nats_auth::NatsSettings::from_lookup(lookup)
                .map_err(|message| anyhow!(message))?,
            smtp,
            geoip_path: lookup("GEOIP_DB_PATH"),
            agent_binary_dir: PathBuf::from(AGENT_BINARY_DIR),
            public_base_url,
            dev_upgrade_url_from_headers,
            ws_dev_origins,
            production,
        })
    }
}

async fn build_app_state(
    web_root: PathBuf,
    agent_hub: Arc<grpc_modes::AgentHub>,
) -> Result<Arc<AppState>> {
    let config = AppConfig::from_lookup(&env_lookup)?;
    // the process-wide message authentication (VEZHA-210): the production path only, tests build
    // their state with `build_app_state_from` and never touch it
    nats_auth::install(&config.nats).map_err(|message| anyhow!(message))?;
    build_app_state_from(config, web_root, agent_hub).await
}

async fn build_app_state_from(
    config: AppConfig,
    web_root: PathBuf,
    agent_hub: Arc<grpc_modes::AgentHub>,
) -> Result<Arc<AppState>> {
    let AppConfig {
        oidc,
        business_db_url,
        metrics_db_url,
        redis_addr,
        nats_url,
        nats,
        smtp,
        geoip_path,
        agent_binary_dir,
        public_base_url,
        dev_upgrade_url_from_headers,
        ws_dev_origins,
        production,
        trusted_proxy_count,
        session_unanswered_tick_limit,
        abuse,
        verification_mail_limits,
    } = config;
    let oidc = build_oidc_config_from(oidc)?;
    info!(
        issuer = %oidc.issuer_url,
        client_id = %oidc.client_id,
        "OIDC authentication enabled (local auth disabled)"
    );

    let mut store = Store::default();
    let business_db = if let Some(ref connection) = business_db_url {
        // VEZHA-33 T-START: the pool, then the phases of `startup` (schema, legacy-user sync, the
        // load of the in-memory mirror) in transactions behind one advisory lock and bounded; a
        // database that is not there ends the start with a clear error
        let pool = PgPool::new(connection, "business")
            .await
            .map_err(|e| startup::unreachable_at_start("business", e))?;
        {
            // the connection is exclusive to this caller, which a transaction needs (`&mut`)
            let mut conn = pool
                .get()
                .await
                .map_err(|_| anyhow!("could not take a connection from the new business pool"))?;
            let limits = startup::StartupLimits::production();
            startup::prepare_business_database(&mut conn, "business", &limits).await?;
            startup::load_mirror(&mut conn, &mut store, "business", &limits).await?;
        }
        Some(pool)
    } else {
        warn!("business DB connection string is missing; using in-memory persistence");
        None
    };

    let metrics_db = if let Some(ref conn) = metrics_db_url {
        match PgPool::new(conn, "metrics").await {
            Ok(pool) => Some(pool),
            Err(e) => {
                warn!(%e, "metrics DB connection failed; prometheus endpoint will be unavailable");
                None
            }
        }
    } else {
        None
    };

    let geoip_reader = geoip_path.and_then(load_geoip_reader_from);
    let redis_conn = match redis_addr {
        Some(addr) => connect_redis_at(addr).await,
        None => None,
    };
    let nats_client = match nats_url {
        Some(url) => {
            connect_nats_at(&nats_auth::NatsSettings {
                url: Some(url),
                ..nats
            })
            .await
        }
        None => None,
    };
    let vezha_metrics = metrics::VezhaMetrics::new(agent_hub.ingest_mode_drops());

    let smtp_config = match smtp {
        Some(cfg) => {
            info!(host = %cfg.host, from = %cfg.from, "SMTP configured");
            Some(cfg)
        }
        None => {
            warn!("SMTP env vars not configured; email sending disabled");
            None
        }
    };

    let agent_binary_checksums = compute_agent_binary_checksums_in(&agent_binary_dir);
    for (name, (sha, size)) in &agent_binary_checksums {
        info!(%name, %sha, %size, "agent binary checksum computed");
    }

    match upgrade_base_notice(
        public_base_url.as_deref(),
        dev_upgrade_url_from_headers,
        production,
    ) {
        UpgradeBaseNotice::Configured => {
            info!(base = ?public_base_url, "agent upgrades download from PUBLIC_BASE_URL")
        }
        UpgradeBaseNotice::PlainHttpInProduction => warn!(
            base = ?public_base_url,
            "PUBLIC_BASE_URL is a plain http URL in a production deployment: the agent binary is \
             still pinned by its SHA-256, but the network between the agent and the backend can read \
             it and cut the download; use https"
        ),
        UpgradeBaseNotice::DevHeaders => warn!(
            "PUBLIC_BASE_URL is not set and INSECURE_DEV_UPGRADE_URL_FROM_HEADERS is on: the agent \
             download URL follows the request's X-Forwarded-Host / Host header (development only)"
        ),
        UpgradeBaseNotice::Unset => warn!(
            "PUBLIC_BASE_URL is not set: agent upgrades are refused until it is (the download URL \
             is never taken from a request header)"
        ),
    }

    Ok(Arc::new(AppState {
        web_root,
        oidc,
        business_db,
        metrics_db,
        store: Arc::new(RwLock::new(store)),
        agent_hub,
        geoip_reader,
        redis_conn,
        nats_client,
        metrics: vezha_metrics,
        smtp_config,
        agent_binary_checksums,
        agent_binary_dir,
        public_base_url,
        dev_upgrade_url_from_headers,
        ws_dev_origins,
        client_ip: Arc::new(client_ip::ClientIpPolicy::new(trusted_proxy_count)),
        session_unanswered_tick_limit,
        abuse: Arc::new(abuse_limits::AbuseLimits::new(abuse)),
        idp_standing: Arc::new(idp_standing::IdpStanding::new()),
        verification_mail: Arc::new(verification_mail_guard::VerificationMailGuard::new(
            verification_mail_limits,
        )),
        otp_sends_in_flight: Arc::default(),
        metrics_vacuum: vacuum_gate::VacuumGate::production(),
        audit_input_policy: terminal_audit_mode::policy_from_lookup(&env_lookup),
    }))
}

/// Compute SHA256 of each agent binary in `/app/downloads/`. Called once at
/// startup; the result is cached in AppState so the upgrade endpoint can
/// hand the digest to the agent without re-hashing the file each request.
fn compute_agent_binary_checksums_in(base: &std::path::Path) -> HashMap<String, (String, u64)> {
    let mut out: HashMap<String, (String, u64)> = HashMap::new();
    for name in AGENT_BINARY_FILENAMES {
        let path = base.join(name);
        match sha256_and_size_of_file(&path) {
            Ok(found) => {
                out.insert((*name).to_string(), found);
            }
            Err(e) => {
                warn!(%name, error = %e, "agent binary not found; upgrade unavailable for that target");
            }
        }
    }
    out
}

/// SHA-256 (lowercase hex) and size of a file, read a chunk at a time: the binaries are about
/// 190 MB each and are hashed at every start-up, which must not cost their size in memory
/// (VEZHA-225 TL review: the whole-file read peaked at the size of the largest binary).
fn sha256_and_size_of_file(path: &std::path::Path) -> std::io::Result<(String, u64)> {
    use sha2::Digest;
    use std::io::Read;

    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; AGENT_DOWNLOAD_CHUNK_BYTES];
    let mut size: u64 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size += n as u64;
    }
    Ok((format!("{:x}", hasher.finalize()), size))
}

/// The sync of the legacy `users` / `customers` into `app_users`. Runs on the transaction of
/// `startup::sync_legacy_users` (behind the start-up lock): every statement of it is part of that
/// one transaction, so a failure leaves nothing of it.
async fn sync_legacy_users_into_app_users(client: &tokio_postgres::Transaction<'_>) -> Result<()> {
    let has_users = startup_table_exists(client, "users").await?;
    let has_customers = startup_table_exists(client, "customers").await?;
    if !has_users || !has_customers {
        return Ok(());
    }

    let remapped = reconcile_colliding_legacy_users(client).await?;
    let imported = import_missing_legacy_users(client).await?;
    if remapped > 0 || imported > 0 {
        info!(
            remapped,
            imported, "synchronized legacy users into app_users"
        );
    }

    Ok(())
}

async fn startup_table_exists(
    client: &tokio_postgres::Transaction<'_>,
    table_name: &str,
) -> Result<bool> {
    let qualified = format!("public.{table_name}");
    let row = client
        .query_one("SELECT to_regclass($1) IS NOT NULL", &[&qualified])
        .await
        .context("failed to inspect startup schema")?;
    Ok(row.get::<_, bool>(0))
}

async fn reconcile_colliding_legacy_users(client: &tokio_postgres::Transaction<'_>) -> Result<u64> {
    let rows = client
        .query(
            "SELECT au.id AS app_user_id, u.id AS legacy_user_id \
             FROM users u \
             JOIN app_users au ON LOWER(au.email) = LOWER(u.email) \
             WHERE au.id <> u.id \
             AND NOT EXISTS (SELECT 1 FROM app_users existing WHERE existing.id = u.id)",
            &[],
        )
        .await
        .context("failed to load colliding legacy users")?;

    let mut remapped = 0_u64;
    for row in rows {
        let app_user_id: Uuid = row.get("app_user_id");
        let legacy_user_id: Uuid = row.get("legacy_user_id");
        remap_app_user_id(client, app_user_id, legacy_user_id).await?;
        remapped += 1;
    }

    Ok(remapped)
}

async fn remap_app_user_id(
    client: &tokio_postgres::Transaction<'_>,
    app_user_id: Uuid,
    legacy_user_id: Uuid,
) -> Result<()> {
    let member_rows = client
        .query(
            "SELECT cluster_id, role FROM cluster_members WHERE user_id = $1",
            &[&app_user_id],
        )
        .await
        .context("failed to load old cluster memberships")?;

    client
        .execute(
            "DELETE FROM refresh_tokens WHERE user_id = $1",
            &[&app_user_id],
        )
        .await
        .context("failed to clear stale refresh tokens for remapped user")?;

    client
        .execute(
            "DELETE FROM cluster_members WHERE user_id = $1",
            &[&app_user_id],
        )
        .await
        .context("failed to clear old cluster memberships")?;

    let updated = client
        .execute(
            "UPDATE app_users au \
             SET id = $2, \
                 email = LOWER(u.email), \
                 password = u.password_hash, \
                 name = u.name, \
                 is_admin = u.is_platform_admin, \
                 created_at = u.created_at, \
                 license_level = c.license_level, \
                 license_expires_at = c.license_expires_at, \
                 platform_paused = c.platform_paused \
             FROM users u \
             JOIN customers c ON c.id = u.customer_id \
             WHERE au.id = $1 AND u.id = $2",
            &[&app_user_id, &legacy_user_id],
        )
        .await
        .with_context(|| {
            format!("failed to remap app user {app_user_id} to legacy user {legacy_user_id}")
        })?;
    if updated == 0 {
        bail!("expected app_users row while remapping {app_user_id}");
    }

    for row in member_rows {
        let cluster_id: Uuid = row.get("cluster_id");
        let role: String = row.get("role");
        client
            .execute(
                "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ($1, $2, $3) \
                 ON CONFLICT (cluster_id, user_id) DO UPDATE SET role = EXCLUDED.role",
                &[&cluster_id, &legacy_user_id, &role],
            )
            .await
            .context("failed to restore remapped cluster membership")?;
    }

    Ok(())
}

async fn import_missing_legacy_users(client: &tokio_postgres::Transaction<'_>) -> Result<u64> {
    client
        .execute(
            "INSERT INTO app_users \
             (id, email, password, name, is_admin, created_at, license_level, \
              license_expires_at, platform_paused, ip_mismatch_policy) \
             SELECT u.id, LOWER(u.email), u.password_hash, u.name, u.is_platform_admin, \
                    u.created_at, c.license_level, c.license_expires_at, c.platform_paused, 'Allow' \
             FROM users u \
             JOIN customers c ON c.id = u.customer_id \
             WHERE NOT EXISTS (SELECT 1 FROM app_users au WHERE au.id = u.id) \
             ON CONFLICT DO NOTHING",
            &[],
        )
        .await
        .context("failed to import missing legacy users into app_users")
}

/// Loads what is still mirrored in memory (VEZHA-33 T-START): the users (read by `auth_me` and the
/// platform-admin gate: slice F1). The clusters, the members and the servers are NOT loaded: since
/// D2 nothing reads them while a business database exists (their readers are the tails of the
/// no-database twins), so a start no longer reads those tables into memory. The refresh tokens are
/// not loaded either: nothing ever read them. The global geo blocks left the Store in slice D3.
async fn hydrate_store_from_business_db(
    client: &tokio_postgres::Transaction<'_>,
    store: &mut Store,
) -> Result<()> {
    store.users.clear();
    store.users_by_email.clear();

    let users = client
        .query(
            "SELECT id, email, password, name, is_admin, created_at, license_level, \
             license_expires_at, platform_paused, ip_mismatch_policy, blocked_at, deleted_at \
             FROM app_users WHERE deleted_at IS NULL",
            &[],
        )
        .await
        .context("failed to load users from database")?;

    for row in users {
        let user = User {
            id: row.get("id"),
            email: row.get("email"),
            password: row.get("password"),
            name: row.get("name"),
            is_admin: row.get("is_admin"),
            created_at: row.get("created_at"),
            license_level: row.get("license_level"),
            license_expires_at: row.get("license_expires_at"),
            platform_paused: row.get("platform_paused"),
            ip_mismatch_policy: row.get("ip_mismatch_policy"),
            blocked_at: row.get("blocked_at"),
            deleted_at: row.get("deleted_at"),
        };

        store.users_by_email.insert(user.email.clone(), user.id);
        store.users.insert(user.id, user);
    }

    Ok(())
}

fn resolve_web_root() -> PathBuf {
    let web_root = env::var("WWWROOT_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("./wwwroot"));

    if !web_root.exists() {
        warn!(path=%web_root.display(), "web root path is missing");
    }

    web_root
}

fn resolve_bind_addr() -> Result<SocketAddr> {
    let port = resolve_port().context("failed to resolve HTTP port")?;
    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    Ok(addr)
}

fn resolve_port() -> Result<u16> {
    if let Ok(port) = env::var("PORT") {
        return parse_port(&port);
    }

    if let Ok(urls) = env::var("ASPNETCORE_URLS") {
        if let Some(port) = parse_port_from_urls(&urls)? {
            return Ok(port);
        }
    }

    Ok(8080)
}

fn parse_port_from_urls(urls: &str) -> Result<Option<u16>> {
    for raw in urls.split(';') {
        let candidate = raw.trim();
        if candidate.is_empty() {
            continue;
        }

        let port_text = candidate
            .rsplit(':')
            .next()
            .ok_or_else(|| anyhow!("invalid ASPNETCORE_URLS entry: {candidate}"))?;

        if let Ok(port) = parse_port(port_text) {
            return Ok(Some(port));
        }
    }

    Ok(None)
}

fn parse_port(value: &str) -> Result<u16> {
    value
        .parse::<u16>()
        .with_context(|| format!("invalid port: {value}"))
}

async fn healthz() -> &'static str {
    "ok"
}

async fn health(State(state): State<Arc<AppState>>) -> (StatusCode, &'static str) {
    if let Some(ref pool) = state.business_db {
        let client = match pool.get().await {
            Ok(g) => g,
            Err(_) => return (StatusCode::SERVICE_UNAVAILABLE, "db_unavailable"),
        };
        match client.execute("SELECT 1", &[]).await {
            Ok(_) => (StatusCode::OK, "ok"),
            Err(_) => (StatusCode::SERVICE_UNAVAILABLE, "db_unavailable"),
        }
    } else {
        (StatusCode::OK, "ok_in_memory")
    }
}

async fn serve_agent_download(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::extract::Path(filename): axum::extract::Path<String>,
) -> Response {
    // VEZHA-22 (G, QA-5; TL notes 1): the route is unauthenticated and streams ~190 MB per request,
    // so it is limited: per client address (`AGENT_DOWNLOAD_RATE_PER_MIN`, default 30) and by the
    // downloads in flight (`AGENT_DOWNLOAD_MAX_CONCURRENT`, default 16). The name is looked up
    // FIRST and only a request that has a file to serve is charged: a garbage name (or a known name
    // whose file is absent) is a 404 that costs nobody a slot, so it cannot lock the fleet out.
    // VEZHA-64 (8): the directory of the state (`AppConfig.agent_binary_dir`, the one the
    // checksums and the upgrade sidecars are read from), not the literal of the image.
    let Some(found) = locate_agent_download(&state.agent_binary_dir, &filename).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let permit = match state.abuse.charge_download(&headers, Instant::now()) {
        Ok(permit) => permit,
        Err(refusal) => return refusal.into_response(),
    };
    stream_agent_download(found, Some(permit))
}

/// The size of one read of an agent binary being served.
const AGENT_DOWNLOAD_CHUNK_BYTES: usize = 64 * 1024;

/// A regular file opened for serving, with its size; a missing file, a directory or anything
/// else that is not a file is `None`.
async fn open_regular_file(path: &Path) -> Option<(tokio::fs::File, u64)> {
    let file = tokio::fs::File::open(path).await.ok()?;
    let meta = file.metadata().await.ok()?;
    meta.is_file().then_some((file, meta.len()))
}

/// The files that may answer a download of `filename`, best first, as `(path, name served)`: the
/// self-extracting `.sfx` (served as `<name>.sh`), then the raw binary. `None` for a name that is
/// not a known agent binary: the whitelist is the only defence of the path, nothing else the
/// caller sent reaches it. Pure (BERSERK run 2 stage 3: the path logic out of the IO).
fn agent_download_candidates(base: &Path, filename: &str) -> Option<[(PathBuf, String); 2]> {
    AGENT_BINARY_FILENAMES.contains(&filename).then(|| {
        [
            (
                base.join(format!("{filename}.sfx")),
                format!("{filename}.sh"),
            ),
            (base.join(filename), filename.to_string()),
        ]
    })
}

/// The unauthenticated download of an agent binary (VEZHA-225): the file is STREAMED, a chunk
/// at a time, with its `Content-Length`; it is never read into memory as a whole (the binary is
/// about 190 MB, and reading it per request let a few parallel requests cost the backend
/// gigabytes). The route itself (`serve_agent_download`) charges the limits between the two steps
/// below; this is the whole download without them (the tests of the streaming).
#[cfg(test)]
async fn agent_download_response(base: &Path, filename: &str) -> Response {
    match locate_agent_download(base, filename).await {
        Some(found) => stream_agent_download(found, None),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// An agent binary found for serving: the open file, its size and the name it is served under.
type FoundDownload = ((tokio::fs::File, u64), String);

/// Looks the name up: only known agent binary names, the .sfx (self-extracting) first if present,
/// else the raw one. `None` for a name that is not a known binary or has no regular file (a 404
/// that is not charged to any limit, VEZHA-22 TL notes finding 1).
async fn locate_agent_download(base: &Path, filename: &str) -> Option<FoundDownload> {
    let candidates = agent_download_candidates(base, filename)?;
    for (path, serve_name) in candidates {
        if let Some(opened) = open_regular_file(&path).await {
            return Some((opened, serve_name));
        }
    }
    None
}

/// The response of a found binary. The body owns the `permit` (when the route charged one): it is
/// released when the last chunk was read, a read failed, the client left (the body is dropped) or
/// the response was never polled, whichever comes first.
fn stream_agent_download(
    found: FoundDownload,
    permit: Option<abuse_limits::DownloadPermit>,
) -> Response {
    let ((file, len), serve_name) = found;

    // One chunk in memory at a time; a read error ends the body (the client sees a short body).
    let chunks = stream::unfold(Some((file, permit)), |state| async move {
        use tokio::io::AsyncReadExt;
        let (mut file, permit) = state?;
        let mut buf = vec![0u8; AGENT_DOWNLOAD_CHUNK_BYTES];
        match file.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok(bytes::Bytes::from(buf)), Some((file, permit))))
            }
            Err(e) => Some((Err(e), None)),
        }
    });

    let mut response = Response::new(axum::body::Body::from_stream(chunks));
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{serve_name}\""))
            .unwrap_or_else(|_| HeaderValue::from_static("attachment")),
    );
    response
}

async fn serve_metrics(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<
    (
        StatusCode,
        [(axum::http::header::HeaderName, &'static str); 1],
        String,
    ),
    ApiError,
> {
    // TASK-039-L — gate /metrics behind the same auth as the per-user
    // Prometheus endpoints. Previously unauthenticated; exposed total
    // user/server/cluster counts and per-server gauges to anyone with
    // network reach.  Static `PROMETHEUS_BEARER_TOKEN` env var lets
    // the scraper authenticate without an OIDC round-trip.
    // F5: the scrape or admin credential is read from the Authorization header ONLY. The cookie
    // fallback of `extract_bearer_token` serves the browser endpoints; a scraper has no cookies,
    // and an ambient cookie (a browser's) must not reach the global counts. Without a Bearer
    // header the answer is the usual 401 `0x000A0001` (a cookie-only caller is "missing bearer
    // token" here).
    if authorization_bearer_token(&headers).is_none() {
        return Err(ApiError::unauthorized(
            codes::ERR_PROMETHEUS_MISSING_BEARER,
            "missing bearer token",
        ));
    }
    let ctx = require_prometheus_auth(&headers, &state).await?;
    // VEZHA-64 (1): the exposition carries global counts (users, servers, clusters, per-server
    // gauges), so it is for a platform admin or the static scrape token (which
    // `require_prometheus_auth` answers as an admin context), not for any signed-in user.
    if !ctx.is_admin {
        return Err(ApiError::forbidden(
            codes::ERR_METRICS_ADMIN_ONLY,
            "metrics are for platform administrators",
        ));
    }

    // Update connected agents gauge from AgentHub
    let agent_count = state.agent_hub.connected_count().await;
    state.metrics.connected_agents.set(agent_count as i64);

    refresh_db_gauges(&state).await;
    // VEZHA-2 S1: the storage-health gauges of the metrics database (cached, bounded, absent without TimescaleDB)
    storage_health::refresh_gauges(&state).await;

    let body = state.metrics.encode();
    Ok((
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "application/openmetrics-text; version=1.0.0; charset=utf-8",
        )],
        body,
    ))
}

/// Update the DB-derived gauges of `/metrics` from the business database (no database, no
/// update). A scrape that cannot read them (VEZHA-214: the pool has no connection or the
/// statement fails) keeps serving, as before, the LAST values of the gauges, and now says so:
/// `vezha_db_up` is 0 while they are stale and 1 when the last scrape could read them. The
/// existing gauges keep their names and values. The first failure after a good scrape is
/// logged once at warn, and the recovery at info, not one line per scrape of an outage.
async fn refresh_db_gauges(state: &AppState) {
    let Some(ref pool) = state.business_db else {
        return;
    };
    let read = async {
        let client = pool
            .get()
            .await
            .map_err(|e| format!("pool: 0x{:08X}", e.code))?;
        let row = client
            .query_one(
                "SELECT \
                 (SELECT COUNT(*)::BIGINT FROM servers) AS servers, \
                 (SELECT COUNT(*)::BIGINT FROM clusters) AS clusters, \
                 (SELECT COUNT(*)::BIGINT FROM app_users) AS users",
                &[],
            )
            .await
            .map_err(|e| format!("query: {e}"))?;
        Ok::<(i64, i64, i64), String>((row.get("servers"), row.get("clusters"), row.get("users")))
    };
    match read.await {
        Ok((servers, clusters, users)) => {
            state.metrics.total_servers.set(servers);
            state.metrics.total_clusters.set(clusters);
            state.metrics.total_users.set(users);
            if state.metrics.db_up.set(1) == 0 {
                info!("metrics: the database answers again; the gauges are fresh");
            }
        }
        Err(cause) => {
            if state.metrics.db_up.set(0) != 0 {
                warn!(%cause, "metrics: the database could not be read; serving the last gauges (vezha_db_up 0)");
            }
        }
    }
}

async fn metrics_empty() -> (StatusCode, &'static str) {
    (StatusCode::OK, "")
}

fn should_expose_swagger_ui() -> bool {
    swagger_exposed_by(&env_lookup)
}

/// VEZHA-64 (9): the swagger UI is exposed unless the deployment is production, by the same
/// definition as `AppConfig` ([`production_by`]). (Stage 2 of run 2 FIXED a divergence: this read
/// `first_present` over the four spellings, so a blank-looking or false `production=0` listed
/// before `PRODUCTION=true` shadowed the true one and the UI stayed exposed in production.)
fn swagger_exposed_by(lookup: &dyn Fn(&str) -> Option<String>) -> bool {
    !production_by(lookup)
}

/// Production if ANY spelling of the flag says so ([`PRODUCTION_KEYS`]: the real key and the
/// legacy `produnction` typo that `docker-compose.yml` still passes and tests pin).
fn production_by(lookup: &dyn Fn(&str) -> Option<String>) -> bool {
    PRODUCTION_KEYS
        .iter()
        .any(|key| lookup(key).as_deref().is_some_and(is_truthy_env_flag))
}

fn is_truthy_env_flag(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

async fn swagger_ui() -> Html<String> {
    Html(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Vezha API Swagger UI</title>
  <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css">
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
  <script>
    window.onload = function () {
      window.ui = SwaggerUIBundle({
        url: '/swagger/v1/swagger.json',
        dom_id: '#swagger-ui',
        deepLinking: true,
        presets: [SwaggerUIBundle.presets.apis]
      });
    };
  </script>
</body>
</html>"#
            .to_string(),
    )
}

async fn swagger_spec() -> Response {
    let mut response = SWAGGER_SPEC_JSON.to_string().into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    response
}

async fn register(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<RegisterRequest>,
) -> Result<(HeaderMap, Json<AuthResponse>), ApiError> {
    enforce_auth_rate_limit(&headers, "register")?;
    // TASK-039-I — self-serve registration is off by default. Set
    // `ALLOW_SELF_SERVE_REGISTRATION=1` in the environment to enable.
    // Without this, anyone reachable could create Keycloak accounts
    // without email verification, captcha, or rate limit — every call
    // also costs a Keycloak admin-token round-trip.
    if !is_truthy_env_flag(&std::env::var("ALLOW_SELF_SERVE_REGISTRATION").unwrap_or_default()) {
        return Err(ApiError::forbidden(
            0x00010012,
            "self-serve registration is disabled; ask an administrator to invite you",
        ));
    }

    let email = payload.email.trim().to_lowercase();
    let password = payload.password.trim();
    let name = payload.name.trim();

    if email.is_empty() || password.is_empty() || name.is_empty() {
        return Err(ApiError::bad_request(
            0x00010011,
            "email, password and name are required",
        ));
    }
    if password.len() < 8 {
        return Err(ApiError::bad_request(
            codes::ERR_REGISTER_PASSWORD_TOO_SHORT,
            "password must be at least 8 characters",
        ));
    }

    let oidc = &state.oidc;
    let admin_token = get_keycloak_admin_token(oidc).await?;
    create_keycloak_user(oidc, &admin_token, &email, password, name).await?;

    let login_req = LoginRequest {
        email: email.clone(),
        password: password.to_string(),
    };
    let response = login_oidc(&state, &login_req).await?;
    Ok((set_auth_cookies(&response), Json(response)))
}

async fn login(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<LoginRequest>,
) -> Result<(HeaderMap, Json<AuthResponse>), ApiError> {
    enforce_auth_rate_limit(&headers, "login")?;
    let response = login_oidc(&state, &payload).await?;
    Ok((set_auth_cookies(&response), Json(response)))
}

async fn refresh(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<RefreshRequest>,
) -> Result<(HeaderMap, Json<AuthResponse>), ApiError> {
    enforce_auth_rate_limit(&headers, "refresh")?;
    let (response, _user) = refresh_oidc(&state, &payload).await?;
    Ok((set_auth_cookies(&response), Json(response)))
}

/// TASK-040-K cookie-cutover finale — refresh using only the
/// refresh cookie, no body. Used by the SPA's silentRefresh after
/// the v1.11.29 oidc-exchange flow stopped putting tokens in
/// localStorage. Rotates both cookies, returns minimal user info.
async fn refresh_cookie(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<(HeaderMap, Json<OidcExchangeResponse>), ApiError> {
    // VEZHA-64 (5): limited again, but with a burst (`auth_rate_limit_allowance`), not the 1
    // request / 5s / route / IP of TASK-039-G, which 429'd every tab but one of a silent refresh
    // from several open tabs. The cookie is HttpOnly + SameSite=Strict and signed by the
    // provider, so the limit only bounds what an address can drive through the provider.
    enforce_auth_rate_limit(&headers, "refresh-cookie")?;
    let refresh_token = extract_cookie_token(&headers, "auth_refresh_token")
        .ok_or_else(|| ApiError::unauthorized(0x00010026, "missing refresh cookie"))?;
    let payload = RefreshRequest {
        refresh_token: refresh_token.to_string(),
    };
    // `refresh_oidc` already synced the user for this very access token (and accepted the pending
    // invitations at this sign-in): its user is the body of the answer. A second sync of the same
    // token would repeat the userinfo call, the JWKS verification and the acceptance statements
    // of every silent refresh (VEZHA-70 batch 4).
    let (auth_resp, user) = refresh_oidc(&state, &payload).await?;
    let me = AuthMeResponse {
        id: user.id.to_string(),
        email: user.email.clone(),
        name: user.name.clone(),
        is_platform_admin: user.is_admin,
    };
    let cookies = set_auth_cookies(&auth_resp);
    Ok((cookies, Json(OidcExchangeResponse { user: me })))
}

/// TASK-040-K — clear the httpOnly auth cookies. Must be called
/// from the SPA before navigating to Keycloak's end-session endpoint
/// because the SPA can't clear httpOnly cookies itself.
async fn logout(headers: HeaderMap) -> Result<(HeaderMap, StatusCode), ApiError> {
    // VEZHA-64 (5): counted in the burst bucket of the address like the other cookie routes.
    enforce_auth_rate_limit(&headers, "logout")?;
    Ok((clear_auth_cookies(), StatusCode::NO_CONTENT))
}

async fn auth_me(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<AuthMeResponse>, ApiError> {
    // The one authenticated route a platform-paused user is let into (VEZHA-91): the frontend
    // reads the identity to show the paused state. Blocked and deleted are refused as ever.
    let auth = require_user_allowing_paused(&headers, &state).await?;
    let store = state.store.read().await;
    let user = store
        .users
        .get(&auth.user_id)
        .ok_or_else(|| ApiError::not_found(0x00010013, "user not found"))?;
    Ok(Json(AuthMeResponse {
        id: user.id.to_string(),
        email: user.email.clone(),
        name: user.name.clone(),
        // What THIS request was authorised as (`auth.is_admin`), not the stored flag
        // the store mirrors: when the admin role could not be verified the two differ
        // (VEZHA-213) and the answer must not claim an elevation the request lacks.
        is_platform_admin: auth.is_admin,
    }))
}

/// Returns the OIDC configuration the frontend needs for Authorization Code + PKCE.
/// This endpoint is unauthenticated so the login page can call it.
async fn oidc_config(State(state): State<Arc<AppState>>) -> Json<OidcConfigResponse> {
    Json(OidcConfigResponse {
        issuer_url: state.oidc.external_issuer_url.clone(),
        client_id: state.oidc.client_id.clone(),
    })
}

/// VEZHA-64 (3), as a pure function: is the e-mail the identity provider vouches for the one the
/// caller named? Case-insensitive (ASCII, as the submitted e-mail is lower-cased), the vouched
/// value trimmed; `submitted` is the caller's already trimmed and lower-cased e-mail.
fn vouched_email_is_submitted(vouched: &str, submitted: &str) -> bool {
    vouched.trim().eq_ignore_ascii_case(submitted)
}

async fn login_oidc(state: &AppState, payload: &LoginRequest) -> Result<AuthResponse, ApiError> {
    let email = payload.email.trim().to_lowercase();
    if email.is_empty() || payload.password.trim().is_empty() {
        return Err(ApiError::bad_request(
            0x00010014,
            "email and password are required",
        ));
    }

    let oidc = &state.oidc;
    let mut form = vec![
        ("grant_type".to_string(), "password".to_string()),
        ("username".to_string(), email.clone()),
        ("password".to_string(), payload.password.clone()),
        ("scope".to_string(), oidc.scope.clone()),
    ];
    let submitted_email = email;
    let token_response = exchange_oidc_token(oidc, &mut form, "invalid credentials").await?;
    // VEZHA-64 (3): the identity the provider vouches for must be the one the caller named. A
    // mismatch (case-insensitive) is refused exactly like bad credentials, before anything is
    // stored or any invitation is accepted for the other identity.
    let profile = fetch_oidc_profile(oidc, &token_response.access_token).await?;
    if !vouched_email_is_submitted(&profile.email, &submitted_email) {
        return Err(ApiError::unauthorized(
            codes::ERR_INVALID_CREDENTIALS,
            "invalid credentials",
        ));
    }
    let user = ensure_oidc_user_for_profile(
        state,
        &profile,
        &token_response.access_token,
        InvitationAcceptance::AtSignIn,
    )
    .await?;
    reject_if_blocked_or_deleted(state, &user.id).await?;
    Ok(oidc_token_to_auth_response(token_response))
}

/// TASK-040-K phase 2 — server-side OIDC code exchange.
///
/// The SPA used to talk directly to Keycloak's token endpoint to
/// exchange the authorization code for tokens, then store the
/// tokens in localStorage. That's the XSS-to-account-takeover
/// vector the audit flagged.
///
/// In the new flow the SPA POSTs `{code, state, verifier}` here.
/// The backend does the Keycloak round-trip itself, sets the
/// access + refresh tokens as HttpOnly + SameSite=Strict cookies,
/// and returns only minimal user info to the SPA. The browser
/// holds the secrets; JS never sees them.
#[derive(serde::Deserialize)]
struct OidcExchangeRequest {
    code: String,
    code_verifier: String,
    redirect_uri: String,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct OidcExchangeResponse {
    user: AuthMeResponse,
}

async fn oidc_exchange(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<OidcExchangeRequest>,
) -> Result<(HeaderMap, Json<OidcExchangeResponse>), ApiError> {
    // VEZHA-64 (5): limited with a burst (`auth_rate_limit_allowance`), not the 1 request / 5 s
    // that permanently broke a redirect loop, a back-button retry or two tabs racing to log in.
    // The `code` is a single-use, short-lived provider-signed token; the limit only bounds what
    // an address can drive through the provider.
    enforce_auth_rate_limit(&headers, "oidc-exchange")?;
    if payload.code.trim().is_empty() || payload.code_verifier.trim().is_empty() {
        return Err(ApiError::bad_request(
            0x00010025,
            "code and code_verifier are required",
        ));
    }

    let oidc = &state.oidc;
    let mut form = vec![
        ("grant_type".to_string(), "authorization_code".to_string()),
        ("code".to_string(), payload.code.clone()),
        ("code_verifier".to_string(), payload.code_verifier.clone()),
        ("redirect_uri".to_string(), payload.redirect_uri.clone()),
    ];
    let token_response = exchange_oidc_token(oidc, &mut form, "code exchange failed").await?;
    let user = ensure_oidc_user_for_access_token(
        &state,
        &token_response.access_token,
        InvitationAcceptance::AtSignIn,
    )
    .await?;
    reject_if_blocked_or_deleted(&state, &user.id).await?;

    let auth_resp = oidc_token_to_auth_response(token_response);
    let cookies = set_auth_cookies(&auth_resp);

    let me = AuthMeResponse {
        id: user.id.to_string(),
        email: user.email.clone(),
        name: user.name.clone(),
        is_platform_admin: user.is_admin,
    };
    Ok((cookies, Json(OidcExchangeResponse { user: me })))
}

/// The refreshed tokens and the user they belong to (synced once, invitations accepted at this
/// sign-in).
async fn refresh_oidc(
    state: &AppState,
    payload: &RefreshRequest,
) -> Result<(AuthResponse, User), ApiError> {
    if payload.refresh_token.trim().is_empty() {
        return Err(ApiError::unauthorized(0x00010015, "invalid refresh token"));
    }

    let oidc = &state.oidc;
    let mut form = vec![
        ("grant_type".to_string(), "refresh_token".to_string()),
        (
            "refresh_token".to_string(),
            payload.refresh_token.trim().to_string(),
        ),
    ];
    let token_response = exchange_oidc_token(oidc, &mut form, "invalid refresh token").await?;
    let user = ensure_oidc_user_for_access_token(
        state,
        &token_response.access_token,
        InvitationAcceptance::AtSignIn,
    )
    .await?;
    reject_if_blocked_or_deleted(state, &user.id).await?;
    Ok((oidc_token_to_auth_response(token_response), user))
}

/// `ERR_ACCOUNT_STATUS_UNAVAILABLE` (`codes.rs`) is the code of the refusal
/// `reject_if_blocked_or_deleted` answers (503) when it cannot read the account status
/// (VEZHA-96). Next free code of the auth family (0x00010016 / 0x00010017 are its 403 answers).
use codes::ERR_ACCOUNT_STATUS_UNAVAILABLE;

/// The uniform answer when the account status cannot be read: no cause in the
/// body (the cause goes to the log), the same for every user and every route.
fn account_status_unavailable() -> ApiError {
    ApiError::service_unavailable(
        ERR_ACCOUNT_STATUS_UNAVAILABLE,
        "account status temporarily unavailable",
    )
}

/// The fixed text of the refusal (403 `0x00010029`, the next free code of the auth family) a
/// platform-paused non-admin account gets on every authenticated request but `GET /api/auth/me`
/// (VEZHA-91): the same for every user and route.
const ACCOUNT_PAUSED_MESSAGE: &str = "account has been paused";

/// What a platform-paused account (`app_users.platform_paused`) meets in
/// `read_account_standing` (VEZHA-91).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PausedRule {
    /// Refuse it with 403 `0x00010029`, unless the stored row is a platform admin's
    /// (the flag never refuses an admin). Every authenticated request and the session
    /// watchdog.
    Refuse,
    /// Let it through: login, code exchange, refresh and `GET /api/auth/me`, so that a paused
    /// user can still sign in and the frontend can read the paused state from the identity.
    Allow,
}

/// Refuse authentication flows for users whose `app_users` row is marked
/// blocked or deleted. Called from login, code exchange, refresh and `GET /api/auth/me`
/// (a platform-paused user passes here on purpose: `PausedRule::Allow`). Every other
/// authenticated request (`require_user_from_token`) and the WebSocket session watchdog
/// also refuse a paused non-admin (`reject_if_blocked_deleted_or_paused`, VEZHA-91).
///
/// Three situations, told apart on purpose (VEZHA-96):
///
/// * no business database (`state.business_db` is `None`, the in-memory mode of
///   the dev and test builds): the in-memory store is asked instead and answers with the
///   same codes (`in_memory_account_standing`, VEZHA-55); a user the store does not
///   hold is refused with the same 503 (it used to pass);
/// * a pool, but the status cannot be read (`pool.get()` fails: the connection is
///   gone and the reconnect failed; or the query fails): the request is REFUSED
///   with 503 `0x00010028`, for everybody (a healthy user as well: that account
///   cannot be told from a blocked one while the database does not answer), and
///   the cause is logged at warn. It used to pass, so a blocked or deleted user
///   got through whenever the database broke between the first lookup of the
///   request (the user row, by e-mail) and this one (the status, by id);
/// * the lookup succeeds: deleted -> 403 `0x00010016`, blocked -> 403
///   `0x00010017`, otherwise it passes. A missing row also passes: nothing
///   marks the account blocked, and `ensure_oidc_user_db` has just created or
///   loaded the row (first logins are provisioned there, before this check).
///
/// No retry: nothing nearby retries a lookup, and the pool already reconnects once
/// per `get()`. The caller decides what a 503 means for it.
async fn reject_if_blocked_or_deleted(state: &AppState, user_id: &Uuid) -> Result<(), ApiError> {
    reject_by_standing(state, user_id, PausedRule::Allow).await
}

/// The one standing check of a request (VEZHA-91, VEZHA-55): the row under `paused`, then the
/// fixed 503 when the store cannot answer. `reject_if_blocked_or_deleted` is `Allow`, the
/// authenticated request (`require_user_with`) passes its own rule.
async fn reject_by_standing(
    state: &AppState,
    user_id: &Uuid,
    paused: PausedRule,
) -> Result<(), ApiError> {
    let row = read_account_standing(state, user_id, paused).await?;
    require_an_answer(state, user_id, row)
}

/// A REQUEST is let through only on an answer (VEZHA-55): in the in-memory mode a user the
/// store does not hold is `AccountRow::Missing`, and that is not "nothing marks it blocked"
/// as it is for a database row (which `ensure_oidc_user_db` has just created or loaded): the
/// store cannot answer, so the request is refused with the fixed 503. (The session watchdog
/// reads `read_account_standing` itself and treats the same row as "no platform authority".)
fn require_an_answer(state: &AppState, user_id: &Uuid, row: AccountRow) -> Result<(), ApiError> {
    if row == AccountRow::Missing && state.business_db.is_none() {
        warn!(
            %user_id,
            "account status lookup: the in-memory store holds no such user; refusing the request"
        );
        return Err(account_status_unavailable());
    }
    Ok(())
}

/// `reject_if_blocked_or_deleted` that also refuses a platform-paused non-admin account with
/// 403 `0x00010029` (VEZHA-91): what every authenticated request but `GET /api/auth/me` asks
/// (`require_user_with` passes `PausedRule::Refuse`; the tests name this one).
#[cfg(test)]
async fn reject_if_blocked_deleted_or_paused(
    state: &AppState,
    user_id: &Uuid,
) -> Result<(), ApiError> {
    reject_by_standing(state, user_id, PausedRule::Refuse).await
}

/// The row `reject_if_blocked_or_deleted` read, as far as the session watchdog needs it
/// (VEZHA-219): the STORED platform-admin flag, read with the status in the same statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AccountRow {
    /// No `app_users` row for the id (or, in the in-memory mode, no user in the store: a request
    /// then gets the 503, see `require_an_answer`).
    Missing,
    /// The row: `app_users.is_admin`.
    Stored { is_admin: bool },
}

/// `reject_if_blocked_or_deleted` that also says what it read (see there for the answers).
async fn read_account_standing(
    state: &AppState,
    user_id: &Uuid,
    paused: PausedRule,
) -> Result<AccountRow, ApiError> {
    let Some(ref pool) = state.business_db else {
        // No business database (the in-memory mode of the dev and test builds): the store
        // is the account record and answers with the same codes as the database does
        // (VEZHA-55). It fails CLOSED when it cannot answer: it no longer passes.
        return in_memory_account_standing(state, user_id, paused).await;
    };
    let guard = pool.get().await.map_err(|err| {
        warn!(
            %user_id,
            cause_code = format_args!("0x{:08X}", err.code),
            cause = %err.message,
            "account status lookup: no database connection; refusing the request"
        );
        account_status_unavailable()
    })?;
    let client: &tokio_postgres::Client = &*guard;
    // The statement and the classification are the shared ones (`owner_standing`, VEZHA-163):
    // the agent side asks the same question about the owner of a cluster. This side refuses
    // deleted and blocked accounts, and (VEZHA-91, `PausedRule::Refuse`) a platform-paused one
    // that is not a platform admin (the stored `is_admin` of the same row decides).
    let standing = owner_standing::read_user(client, user_id)
        .await
        .map_err(|err| {
            warn!(
                %user_id,
                error = %error_chain(&err),
                "account status lookup failed; refusing the request"
            );
            account_status_unavailable()
        })?;
    account_row_for(standing.state, standing.is_admin, paused)
}

/// What an account's standing means for a request: the ONE mapping of [`owner_standing::OwnerState`]
/// to the answer, shared by the database read (`read_account_standing`) and the in-memory twin
/// (`in_memory_account_standing`), so the two cannot drift. Deleted -> 403 `0x00010016`,
/// blocked -> 403 `0x00010017`, platform-paused under `PausedRule::Refuse` and not an admin ->
/// 403 `0x00010029` (the code is spelled as a literal HERE, once: the role-refusal source scan
/// classifies by it); `Missing` is `AccountRow::Missing`.
fn account_row_for(
    state: owner_standing::OwnerState,
    is_admin: bool,
    paused: PausedRule,
) -> Result<AccountRow, ApiError> {
    match state {
        owner_standing::OwnerState::Missing => Ok(AccountRow::Missing),
        owner_standing::OwnerState::Deleted => {
            Err(ApiError::forbidden(0x00010016, "account has been deleted"))
        }
        owner_standing::OwnerState::Blocked => {
            Err(ApiError::forbidden(0x00010017, "account has been blocked"))
        }
        owner_standing::OwnerState::PlatformPaused if paused == PausedRule::Refuse && !is_admin => {
            Err(ApiError::forbidden(
                codes::ERR_ACCOUNT_PAUSED,
                ACCOUNT_PAUSED_MESSAGE,
            ))
        }
        owner_standing::OwnerState::Active | owner_standing::OwnerState::PlatformPaused => {
            Ok(AccountRow::Stored { is_admin })
        }
    }
}

/// The account standing in the in-memory mode (VEZHA-55): the classification
/// `read_account_standing` makes of a database row, made of the store's `User`.
/// Deleted -> 403 `0x00010016`, blocked -> 403 `0x00010017`, platform-paused under
/// `PausedRule::Refuse` and not an admin -> 403 `0x00010029`. A user the store does not
/// hold is not "no row": every flow that authenticates a user puts it in the store first,
/// so its absence means the store cannot answer: `AccountRow::Missing`, which a request
/// answers with the fixed 503 (`require_an_answer`).
async fn in_memory_account_standing(
    state: &AppState,
    user_id: &Uuid,
    paused: PausedRule,
) -> Result<AccountRow, ApiError> {
    let store = state.store.read().await;
    let Some(user) = store.users.get(user_id) else {
        return Ok(AccountRow::Missing);
    };
    // the shared classification and the shared mapping to the answer (`OwnerState::classify`,
    // `account_row_for`): the same as a database row's
    let standing = owner_standing::OwnerState::classify(
        true,
        user.deleted_at,
        user.blocked_at,
        user.platform_paused,
    );
    account_row_for(standing, user.is_admin, paused)
}

async fn exchange_oidc_token(
    oidc: &OidcConfig,
    form: &mut Vec<(String, String)>,
    invalid_message: &str,
) -> Result<OidcTokenResponse, ApiError> {
    form.push(("client_id".to_string(), oidc.client_id.clone()));
    if let Some(secret) = &oidc.client_secret {
        form.push(("client_secret".to_string(), secret.clone()));
    }

    let response = oidc
        .http_client
        .post(&oidc.token_url)
        .form(form)
        .send()
        .await
        .map_err(|err| {
            error!(?err, "failed to call OIDC token endpoint");
            ApiError::internal(0x00010018, "identity provider token exchange failed")
        })?;

    let status = response.status();
    if status == reqwest::StatusCode::BAD_REQUEST || status == reqwest::StatusCode::UNAUTHORIZED {
        return Err(ApiError::unauthorized(
            codes::ERR_INVALID_CREDENTIALS,
            invalid_message,
        ));
    }
    if !status.is_success() {
        let _ = response.text().await;
        error!(
            status = %status.as_u16(),
            "OIDC token endpoint returned non-success"
        );
        return Err(ApiError::internal(
            0x0001001A,
            "identity provider token exchange failed",
        ));
    }

    let token_response = response.json::<OidcTokenResponse>().await.map_err(|err| {
        error!(?err, "failed to parse OIDC token response");
        ApiError::internal(0x0001001B, "identity provider token payload is invalid")
    })?;

    if token_response.access_token.trim().is_empty()
        || token_response.refresh_token.trim().is_empty()
    {
        return Err(ApiError::internal(
            0x0001001C,
            "identity provider returned incomplete token payload",
        ));
    }

    Ok(token_response)
}

fn oidc_token_to_auth_response(token_response: OidcTokenResponse) -> AuthResponse {
    let expires_in = token_response.expires_in.max(0);
    let expires_at = datetime::plus_seconds(datetime::now(), expires_in);
    AuthResponse {
        access_token: token_response.access_token,
        refresh_token: token_response.refresh_token,
        expires_at: to_rfc3339(expires_at),
    }
}

/// When pending cluster invitations (VEZHA-70) are accepted: at sign-in and at provisioning,
/// never on every authenticated request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InvitationAcceptance {
    /// The sync of a token exchange (login, code exchange, refresh): a user who already exists
    /// takes the invitations addressed to the verified e-mail now.
    AtSignIn,
    /// The sync of an ordinary authenticated request: an existing user is not asked again (the
    /// statement is a lookup the request does not need). A user PROVISIONED by this very request
    /// always takes the invitations, whichever kind of request it is.
    Skip,
}

async fn ensure_oidc_user_for_access_token(
    state: &AppState,
    token: &str,
    acceptance: InvitationAcceptance,
) -> Result<User, ApiError> {
    let profile = fetch_oidc_profile(&state.oidc, token).await?;
    ensure_oidc_user_for_profile(state, &profile, token, acceptance).await
}

/// `ensure_oidc_user_for_access_token` for a profile the caller already read (the login reads it
/// first to compare the identity with the submitted e-mail before anything is stored).
async fn ensure_oidc_user_for_profile(
    state: &AppState,
    profile: &OidcUserInfoResponse,
    token: &str,
    acceptance: InvitationAcceptance,
) -> Result<User, ApiError> {
    let oidc = &state.oidc;

    let synced = if let Some(ref pool) = state.business_db {
        // VEZHA-33 S1, step (f): no pooled connection is held across the identity provider's JWKS
        // call (`ensure_oidc_user_db` takes and gives one back around each group of statements).
        ensure_oidc_user_db(pool, oidc, profile, token, acceptance).await?
    } else {
        ensure_oidc_user_in_memory(state, profile, token).await?
    };
    let OidcUserSync {
        user: stored,
        admin_unverified,
        accepted_invitations,
    } = synced;

    // The mirror in the store holds the STORED flag: when the admin role could not be
    // verified (VEZHA-213) the stored flag was left alone, and the mirror follows it.
    let mut store = state.store.write().await;
    store.users_by_email.insert(stored.email.clone(), stored.id);
    store.users.insert(stored.id, stored.clone());
    for (cluster_id, role) in accepted_invitations {
        store
            .cluster_members
            .entry(cluster_id)
            .or_default()
            .insert(stored.id, role);
    }
    drop(store);

    // What THIS request may do: an unverified admin claim grants no elevation, whatever
    // the stored flag says (the answer is for this request only; nothing is written).
    let mut user = stored;
    if admin_unverified {
        user.is_admin = false;
    }
    Ok(user)
}

/// The user an OIDC token maps to, as stored, and whether the token's admin role
/// could be checked for this request (VEZHA-213).
struct OidcUserSync {
    /// The user as stored: `is_admin` is the stored flag, synced from the token only
    /// when the verdict was a decision (`AdminVerdict::Admin` / `NotAdmin`).
    user: User,
    /// `verify_admin_role` gave no decision (`AdminVerdict::Unknown` or `NoClaim`): the request is not
    /// elevated and the stored flag was not written.
    admin_unverified: bool,
    /// The memberships a pending invitation just became at this sign-in (VEZHA-70):
    /// `(cluster_id, role)`, to mirror into the store. Empty almost always.
    accepted_invitations: Vec<(Uuid, String)>,
}

async fn fetch_oidc_profile(
    oidc: &OidcConfig,
    token: &str,
) -> Result<OidcUserInfoResponse, ApiError> {
    let response = oidc
        .http_client
        .get(&oidc.userinfo_url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|err| {
            error!(?err, "failed to call OIDC userinfo endpoint");
            ApiError::unauthorized(0x0001001D, "invalid access token")
        })?;

    let status = response.status();
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        return Err(ApiError::unauthorized(0x0001001E, "invalid access token"));
    }
    if !status.is_success() {
        let _ = response.text().await;
        error!(
            status = %status.as_u16(),
            "OIDC userinfo endpoint returned non-success"
        );
        return Err(ApiError::unauthorized(0x0001001F, "invalid access token"));
    }

    let mut profile = response
        .json::<OidcUserInfoResponse>()
        .await
        .map_err(|err| {
            error!(?err, "failed to parse OIDC userinfo response");
            ApiError::unauthorized(0x00010020, "invalid access token")
        })?;
    profile.email = profile.email.trim().to_lowercase();

    if profile.email.is_empty() {
        return Err(ApiError::unauthorized(
            0x00010021,
            "access token email claim is required",
        ));
    }

    Ok(profile)
}

/// The answer of a write of `ensure_oidc_user_db` whose connection could not be taken again after
/// the verdict: the 500 of the statement that failed on the old single connection (`db_error`),
/// not the pool's 503 (the first lookup, before the verdict, keeps the 503).
fn write_without_connection(message: &str, cause: ApiError) -> ApiError {
    error!(code = cause.code, "{message}: no database connection");
    ApiError::internal(0x00FF0002, message)
}

/// The provisioning upsert of `ensure_oidc_user_db` (see the retry there).
const UPSERT_OIDC_USER_SQL: &str = "INSERT INTO app_users \
     (id, email, password, name, is_admin, created_at, license_level, \
      license_expires_at, platform_paused, ip_mismatch_policy) \
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
     ON CONFLICT (email) DO UPDATE SET \
     name = EXCLUDED.name";

/// The user an OIDC token maps to, stored or provisioned.
///
/// VEZHA-33 S1, step (f) of the architecture handoff: `verify_admin_role` may call the identity
/// provider (JWKS fetch, up to `OIDC_HTTP_TIMEOUT`), and a pooled connection is exclusive, so none
/// is held across that call. The lookups run on one connection that is given back BEFORE the
/// verdict is asked for; what the verdict decides (the admin-flag write, the provisioning insert,
/// the invitations) takes a connection again, as late as possible. The order of the statements and
/// of the verdict is the one of the single-connection code, and so is every answer.
async fn ensure_oidc_user_db(
    pool: &PgPool,
    oidc: &OidcConfig,
    profile: &OidcUserInfoResponse,
    token: &str,
    acceptance: InvitationAcceptance,
) -> Result<OidcUserSync, ApiError> {
    let (stored, legacy) = {
        let conn = pool.get().await?;
        let client: &tokio_postgres::Client = &conn;
        match load_user_by_email(client, &profile.email).await? {
            Some(user) => (Some(user), None),
            None => (
                None,
                load_legacy_user_by_email(client, &profile.email).await?,
            ),
        }
    };
    if let Some(mut user) = stored {
        // The token's admin claim is authoritative, but only when it was VERIFIED
        // (VEZHA-213): `Unknown` (the JWKS could not be fetched or parsed) writes
        // nothing, so an identity-provider hiccup never demotes (or promotes) anyone.
        let verdict = verify_admin_role(oidc, token).await;
        if let Some(kc_admin) = verdict.decided()
            && user.is_admin != kc_admin
        {
            let conn = pool
                .get()
                .await
                .map_err(|err| write_without_connection("sync admin role", err))?;
            let client: &tokio_postgres::Client = &conn;
            client
                .execute(
                    "UPDATE app_users SET is_admin = $2 WHERE id = $1",
                    &[&user.id, &kc_admin],
                )
                .await
                .map_err(|e| db_error("sync admin role", e))?;
            user.is_admin = kc_admin;
        }
        let accepted_invitations = if acceptance == InvitationAcceptance::AtSignIn {
            accept_pending_invitations(pool, oidc, &user, profile).await
        } else {
            Vec::new()
        };
        return Ok(OidcUserSync {
            user,
            admin_unverified: verdict.decided().is_none(),
            accepted_invitations,
        });
    }

    let mut admin_unverified = false;
    let user = if let Some(legacy_user) = legacy {
        legacy_user
    } else {
        // Use the Keycloak `sub` as the app_users.id so the row is
        // identifiable in Keycloak admin calls (block/unblock/delete/sync).
        let kc_id = Uuid::parse_str(&profile.sub).unwrap_or_else(|_| Uuid::new_v4());
        // A brand-new account starts as an ordinary user unless the role is
        // VERIFIED; an unverified claim (VEZHA-213) leaves it unelevated, and the
        // next request that can verify the token syncs it.
        let verdict = verify_admin_role(oidc, token).await;
        admin_unverified = verdict.decided().is_none();
        User {
            id: kc_id,
            email: profile.email.clone(),
            password: format!("oidc:{}", profile.sub),
            name: oidc_display_name(profile),
            is_admin: verdict.is_admin(),
            created_at: datetime::now(),
            license_level: "Total".to_string(),
            license_expires_at: None,
            platform_paused: false,
            ip_mismatch_policy: "Allow".to_string(),
            blocked_at: None,
            deleted_at: None,
        }
    };

    let conn = pool
        .get()
        .await
        .map_err(|err| write_without_connection("failed to upsert OIDC user", err))?;
    let client: &tokio_postgres::Client = &conn;
    let params: [&(dyn tokio_postgres::types::ToSql + Sync); 10] = [
        &user.id,
        &user.email,
        &user.password,
        &user.name,
        &user.is_admin,
        &user.created_at,
        &user.license_level,
        &user.license_expires_at,
        &user.platform_paused,
        &user.ip_mismatch_policy,
    ];
    // The statement arbitrates the `email` index only; two first requests of one new person share
    // the id (the token's `sub`), so the loser of a race that passed the check together with the
    // winner fails on the primary key (23505). The winner's row is committed by then: the same
    // statement again finds it by e-mail and updates the name. Only that SQLSTATE is retried, once.
    let mut upserted = client.execute(UPSERT_OIDC_USER_SQL, &params).await;
    if let Err(err) = &upserted
        && is_unique_violation(err)
    {
        upserted = client.execute(UPSERT_OIDC_USER_SQL, &params).await;
    }
    upserted.map_err(|err| db_error("failed to upsert OIDC user", err))?;

    let user = load_user_by_email(client, &profile.email)
        .await?
        .ok_or_else(|| ApiError::internal(0x00010022, "failed to load OIDC user after upsert"))?;
    drop(conn);
    let accepted_invitations = accept_pending_invitations(pool, oidc, &user, profile).await;
    Ok(OidcUserSync {
        user,
        admin_unverified,
        accepted_invitations,
    })
}

/// VEZHA-70: turns every PENDING invitation addressed to the signed-in user's VERIFIED e-mail
/// into a cluster membership with the invited role, and consumes the invitation, in ONE
/// statement (a data-modifying CTE, so all or nothing, and safe against a parallel sign-in:
/// the `(cluster_id, user_id)` key makes a second accept an update of the same row).
///
/// * Only when the identity provider asserted `email_verified = true` for this token (a
///   missing or false claim does nothing: the invitation stays pending) and the account is
///   neither blocked nor deleted (checked here and again inside the statement).
/// * An existing membership of the same cluster keeps the HIGHER role (never downgrades);
///   an invitation whose role is not a grantable one (`Viewer`, `Manager`, `Admin`) is left
///   alone, so no invitation can ever make an Owner.
/// * It never fails the sign-in: any database error is logged at warn with the user id and the
///   SQLSTATE only (never the e-mail, never the server's message) and the answer is empty;
///   the invitation stays pending and the next request tries again.
async fn accept_pending_invitations(
    pool: &PgPool,
    oidc: &OidcConfig,
    user: &User,
    profile: &OidcUserInfoResponse,
) -> Vec<(Uuid, String)> {
    if !profile.email_verified || user.blocked_at.is_some() || user.deleted_at.is_some() {
        return Vec::new();
    }
    // A connection of its own (VEZHA-33 S1, step (f): none is held across the JWKS call before
    // this). A pool that cannot give one fails like the statement does: the sign-in goes on.
    let result = match pool.get().await {
        Ok(conn) => conn
            .query(ACCEPT_PENDING_INVITATIONS_SQL, &[&user.id, &profile.email])
            .await
            .map_err(|err| err.code().map(|code| code.code().to_string())),
        Err(_) => Err(None),
    };
    match result {
        Ok(rows) => rows
            .iter()
            .map(|row| {
                (
                    row.get::<_, Uuid>("cluster_id"),
                    row.get::<_, String>("role"),
                )
            })
            .collect(),
        Err(err) => {
            // One line per window (VEZHA-70 batch 4): while the statement fails (a table
            // problem, an outage) EVERY sign-in and every first request of a user fails it, so
            // an unbounded warn would be one line per sign-in. The text is unchanged; the line
            // carries how many were held back since the last.
            if let Some(held_back) = oidc
                .acceptance_failed_warn
                .admit(Instant::now(), ACCEPTANCE_FAILED_WARN_WINDOW)
            {
                warn!(
                    user_id = %user.id,
                    sqlstate = err.as_deref().unwrap_or("none"),
                    similar_warnings_held_back = held_back,
                    "accepting pending cluster invitations failed; the sign-in goes on"
                );
            }
            Vec::new()
        }
    }
}

/// The acceptance statement (VEZHA-70). `$1` the user id, `$2` the verified, lower-cased
/// e-mail of the token. Rank: lower is higher (Owner 1, Admin 2, Manager 3, Viewer 4).
const ACCEPT_PENDING_INVITATIONS_SQL: &str = "\
WITH me AS ( \
    SELECT id FROM app_users \
    WHERE id = $1 AND blocked_at IS NULL AND deleted_at IS NULL \
), pending AS ( \
    SELECT DISTINCT ON (i.cluster_id) i.cluster_id, i.role \
    FROM cluster_invitations i CROSS JOIN me \
    WHERE lower(i.email) = lower($2) AND i.role IN ('Admin', 'Manager', 'Viewer') \
    ORDER BY i.cluster_id, \
             CASE i.role WHEN 'Admin' THEN 2 WHEN 'Manager' THEN 3 ELSE 4 END, \
             i.created_at, i.id \
), granted AS ( \
    INSERT INTO cluster_members (cluster_id, user_id, role) \
    SELECT p.cluster_id, me.id, p.role FROM pending p CROSS JOIN me \
    ON CONFLICT (cluster_id, user_id) DO UPDATE SET role = CASE \
        WHEN (CASE EXCLUDED.role WHEN 'Owner' THEN 1 WHEN 'Admin' THEN 2 \
                                 WHEN 'Manager' THEN 3 WHEN 'Viewer' THEN 4 ELSE 9 END) \
           < (CASE cluster_members.role WHEN 'Owner' THEN 1 WHEN 'Admin' THEN 2 \
                                        WHEN 'Manager' THEN 3 WHEN 'Viewer' THEN 4 ELSE 9 END) \
        THEN EXCLUDED.role ELSE cluster_members.role END \
    RETURNING cluster_id, role \
), consumed AS ( \
    DELETE FROM cluster_invitations c USING me \
    WHERE lower(c.email) = lower($2) AND c.role IN ('Admin', 'Manager', 'Viewer') \
    RETURNING c.id \
) \
SELECT cluster_id, role FROM granted";

async fn load_legacy_user_by_email(
    client: &tokio_postgres::Client,
    email: &str,
) -> Result<Option<User>, ApiError> {
    let row = match client
        .query_opt(
            "SELECT u.id AS id, LOWER(u.email) AS email, u.password_hash AS password, \
                    u.name AS name, u.is_platform_admin AS is_admin, u.created_at AS created_at, \
                    c.license_level AS license_level, c.license_expires_at AS license_expires_at, \
                    c.platform_paused AS platform_paused, 'Allow'::TEXT AS ip_mismatch_policy \
             FROM users u \
             JOIN customers c ON c.id = u.customer_id \
             WHERE LOWER(u.email) = LOWER($1)",
            &[&email],
        )
        .await
    {
        Ok(row) => row,
        Err(err) if is_undefined_table(&err) => return Ok(None),
        Err(err) => return Err(db_error("failed to load legacy user by email", err)),
    };

    Ok(row.map(|value| user_from_row(&value)))
}

async fn ensure_oidc_user_in_memory(
    state: &AppState,
    profile: &OidcUserInfoResponse,
    token: &str,
) -> Result<OidcUserSync, ApiError> {
    let verdict = verify_admin_role(&state.oidc, token).await;
    let admin_unverified = verdict.decided().is_none();
    let mut store = state.store.write().await;
    if let Some(user_id) = store.users_by_email.get(&profile.email).copied() {
        if let Some(user) = store.users.get_mut(&user_id) {
            // `Unknown` leaves the stored flag alone (VEZHA-213), as the database
            // path does.
            if let Some(kc_admin) = verdict.decided() {
                user.is_admin = kc_admin;
            }
            return Ok(OidcUserSync {
                user: user.clone(),
                admin_unverified,
                accepted_invitations: Vec::new(),
            });
        }
    }

    let kc_id = Uuid::parse_str(&profile.sub).unwrap_or_else(|_| Uuid::new_v4());
    let user = User {
        id: kc_id,
        email: profile.email.clone(),
        password: format!("oidc:{}", profile.sub),
        name: oidc_display_name(profile),
        is_admin: verdict.is_admin(),
        created_at: datetime::now(),
        license_level: "Total".to_string(),
        license_expires_at: None,
        platform_paused: false,
        ip_mismatch_policy: "Allow".to_string(),
        blocked_at: None,
        deleted_at: None,
    };
    store.users_by_email.insert(user.email.clone(), user.id);
    store.users.insert(user.id, user.clone());
    Ok(OidcUserSync {
        user,
        admin_unverified,
        accepted_invitations: Vec::new(),
    })
}

fn oidc_display_name(profile: &OidcUserInfoResponse) -> String {
    if !profile.name.trim().is_empty() {
        return profile.name.trim().to_string();
    }

    profile.email.clone()
}

/// What `verify_admin_role` established about a token's admin claim (VEZHA-213).
///
/// Three answers, because "the token says the user is not an admin" and "the token
/// could not be checked" are different facts and the caller must not treat them alike:
/// demoting a stored admin because the identity provider's key set was unreachable for
/// a moment is a false demotion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AdminVerdict {
    /// Verified: the signature, issuer and expiry check out and
    /// `realm_access.roles` contains `platform-admin`.
    Admin,
    /// A decision against admin: the token was checked and does not carry the role,
    /// OR it failed authentication (no `kid`, a `kid` the key set does not publish,
    /// a bad signature, an expired token, the wrong issuer, ...). Either way this
    /// request is not elevated, and the stored flag follows (a verified non-admin is
    /// demoted, as ever).
    NotAdmin,
    /// Could not verify: the JWKS endpoint could not be fetched or parsed, so the token
    /// was never checked. This request is not elevated, and nothing is written: the
    /// stored flag is neither cleared nor set.
    Unknown,
    /// Verified, and silent: the token authenticates but carries no `realm_access.roles`
    /// claim at all (VEZHA-219: a client of the same realm whose scope leaves the realm
    /// roles out, such as a CLI or service client). It says nothing about the role either
    /// way, so this request is not elevated (fail closed) and nothing is written: only a
    /// token that carries the role list may grant or take the stored flag, otherwise a
    /// narrower-scope client of an admin would end their dashboard and tunnels at the next
    /// tick. A role list that is present and lacks `platform-admin` is `NotAdmin`.
    NoClaim,
}

impl AdminVerdict {
    /// Only a verified admin elevates the request.
    fn is_admin(self) -> bool {
        self == AdminVerdict::Admin
    }

    /// The verdict as a decision to act on (`Some(is_admin)`), `None` for `Unknown` and
    /// `NoClaim`.
    fn decided(self) -> Option<bool> {
        match self {
            AdminVerdict::Admin => Some(true),
            AdminVerdict::NotAdmin => Some(false),
            AdminVerdict::Unknown | AdminVerdict::NoClaim => None,
        }
    }
}

/// Verify the token's signature against Keycloak's JWKS, then check
/// for the `platform-admin` role inside `realm_access.roles`.
/// (TASK-039-H — defence-in-depth.)
///
/// Only `AdminVerdict::Admin` elevates. The other two answers both deny
/// elevation for the request; they differ in what the caller may do with the
/// STORED flag (VEZHA-213):
///
/// `NotAdmin` (a decision; the stored flag follows it):
///   * Token has no `kid` header, or its header does not parse.
///   * The JWKS was fetched (or is fresh) and has no key for the token's `kid`.
///   * Signature verification fails (alg mismatch, tampered token,
///     wrong key, expired, wrong issuer): a failed authentication.
///   * `realm_access.roles` is present and doesn't contain `platform-admin`.
///
/// `NoClaim` (VEZHA-219; the token is valid and silent: no `realm_access.roles` at all, as
/// from a client whose scope leaves the realm roles out; not elevated, nothing is written, so
/// a narrower-scope client of an admin cannot demote them and end their sessions).
///
/// `Unknown` (the token was NOT checked; nothing is written):
///   * The JWKS endpoint could not be fetched (transport error, timeout,
///     non-2xx) or its body could not be parsed, or it holds no usable RSA key (an
///     empty key set cannot verify anything). The cache is left as it was.
///
/// Note on issuer validation: Keycloak token-bound issuers can be
/// either the internal or external URL depending on deployment, so
/// we accept either. `aud`/`azp` are validated ONLY when `OIDC_AUDIENCE` is set
/// (VEZHA-55; Keycloak's default audience policy doesn't include our backend's
/// client_id, so an unset variable keeps the old behaviour): a token for none of the
/// configured audiences is `NoClaim` (not elevated, nothing written). The exp
/// check is automatic via jsonwebtoken's `validate_exp = true`.
async fn verify_admin_role(oidc: &OidcConfig, token: &str) -> AdminVerdict {
    let header = match jsonwebtoken::decode_header(token) {
        Ok(h) => h,
        Err(_) => return AdminVerdict::NotAdmin,
    };
    let Some(kid) = header.kid else {
        return AdminVerdict::NotAdmin;
    };

    // Try the cache once; on miss, refresh and try again. We don't
    // refresh on every call — only when the kid isn't in the cache or
    // the cache is older than JWKS_CACHE_TTL.
    let key = match get_jwks_key(oidc, &kid).await {
        Ok(Some(k)) => k,
        // The key set answered and does not publish this kid.
        Ok(None) => return AdminVerdict::NotAdmin,
        Err(unavailable) => {
            warn_admin_unverified(oidc, &unavailable);
            return AdminVerdict::Unknown;
        }
    };

    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
    validation.set_issuer(&[oidc.issuer_url.as_str(), oidc.external_issuer_url.as_str()]);
    // The library does not enforce `aud` — Keycloak puts client_id there only for
    // tokens issued for this client, but tokens issued for other
    // realm clients (CLI, kcadm, service accounts) won't match. When `OIDC_AUDIENCE`
    // is set it is checked below, from the claims, once the signature has verified
    // (VEZHA-55).
    validation.validate_aud = false;

    #[derive(serde::Deserialize)]
    struct Claims {
        #[serde(default)]
        realm_access: Option<RealmAccess>,
        #[serde(default)]
        aud: Option<serde_json::Value>,
        #[serde(default)]
        azp: Option<String>,
    }
    #[derive(serde::Deserialize)]
    struct RealmAccess {
        #[serde(default)]
        roles: Option<Vec<String>>,
    }

    match jsonwebtoken::decode::<Claims>(token, &key, &validation) {
        Ok(data) => {
            // `OIDC_AUDIENCE` set (VEZHA-55): the token must be for one of those audiences
            // (`aud` is, or lists, one of them) or issued to one of those clients (`azp`).
            // Anything else gets no elevation and, like a client whose scope leaves the roles
            // out, writes nothing: `NoClaim` (a token of another client of the realm must not
            // demote a stored admin). It never grants authentication.
            if !oidc.audiences.is_empty()
                && !token_audience_matches(
                    &oidc.audiences,
                    data.claims.aud.as_ref(),
                    data.claims.azp.as_deref(),
                )
            {
                return AdminVerdict::NoClaim;
            }
            // No `realm_access.roles` at all (VEZHA-219): the token is silent, not a "no".
            let Some(roles) = data.claims.realm_access.and_then(|ra| ra.roles) else {
                return AdminVerdict::NoClaim;
            };
            if roles.iter().any(|r| r == PLATFORM_ADMIN_REALM_ROLE) {
                AdminVerdict::Admin
            } else {
                AdminVerdict::NotAdmin
            }
        }
        // A failed authentication (signature, expiry, issuer, ...): not Unknown.
        Err(_) => AdminVerdict::NotAdmin,
    }
}

/// Whether a token's `aud` (a string or a list of strings) holds one of the configured
/// audiences, or its `azp` is one of them (VEZHA-55). A missing or malformed claim matches
/// nothing.
fn token_audience_matches(
    configured: &[String],
    aud: Option<&serde_json::Value>,
    azp: Option<&str>,
) -> bool {
    let in_aud = match aud {
        Some(serde_json::Value::String(one)) => configured.iter().any(|c| c == one),
        Some(serde_json::Value::Array(list)) => list
            .iter()
            .filter_map(serde_json::Value::as_str)
            .any(|one| configured.iter().any(|c| c == one)),
        _ => false,
    };
    in_aud || azp.is_some_and(|azp| configured.iter().any(|c| c == azp))
}

/// Why the JWKS could not be used: the endpoint did not give a key set (VEZHA-213).
/// Carries the cause for the log only; it never holds a token or a claim.
struct JwksUnavailable(String);

/// The one warning of an `AdminVerdict::Unknown` (rate limited per config). Names
/// the consequence for the operator and logs the cause (the JWKS URL and the fetch
/// or parse error); never the token, never a claim.
fn warn_admin_unverified(oidc: &OidcConfig, cause: &JwksUnavailable) {
    let Some(held_back) = oidc
        .admin_unverified_warn
        .admit(Instant::now(), ADMIN_UNVERIFIED_WARN_WINDOW)
    else {
        return;
    };
    warn!(
        jwks_url = %oidc.jwks_url,
        cause = %cause.0,
        similar_warnings_held_back = held_back,
        "could not verify the admin role (JWKS unavailable); this request is not elevated \
         and the stored admin flag is left unchanged"
    );
}

/// Whether a key set fetched at `fetched_at` is still inside the configured lifetime.
fn jwks_is_fresh(oidc: &OidcConfig, fetched_at: Option<Instant>) -> bool {
    fetched_at.is_some_and(|t| oidc.jwks_clock.now().saturating_duration_since(t) < oidc.jwks_ttl)
}

/// Look up a JWK by `kid`. On cache miss or stale cache, refetch the
/// JWKS once and look again. `Ok(None)`: the key set (fresh or just fetched)
/// publishes no such key. `Err`: the JWKS endpoint could not be fetched or its
/// body parsed; the cache is left exactly as it was.
async fn get_jwks_key(
    oidc: &OidcConfig,
    kid: &str,
) -> Result<Option<jsonwebtoken::DecodingKey>, JwksUnavailable> {
    {
        let cache = oidc.jwks_cache.read().await;
        let fresh = jwks_is_fresh(oidc, cache.fetched_at);
        if fresh {
            if let Some(k) = cache.keys.get(kid) {
                return Ok(Some(k.clone()));
            }
            // Cache fresh but kid missing — Keycloak rotated keys.
            // Fall through to refresh.
        }
    }

    // Slow path, single flight (VEZHA-55 batch 4). The write lock of the cache is held only to
    // DECIDE and to SWAP, never across the network call: the single-flight mutex is what is held
    // while the identity provider is asked, so a slow or blackholed endpoint blocks the callers
    // that need a fetch (one fetch at a time, each of them then sees its outcome) and nobody
    // else. A caller that gets its turn first re-decides: the fetch before it may have refreshed
    // the keys (it returns them) or failed (the negative cache answers `Unknown` at once, so a
    // failing endpoint is asked once per `JWKS_FAILURE_BACKOFF`, not once per request).
    let flight = oidc.jwks_cache.read().await.flight.clone();
    let _turn = flight.lock().await;
    {
        let mut cache = oidc.jwks_cache.write().await;
        match jwks_plan(oidc, &mut cache, kid) {
            JwksStep::Done(answer) => return answer,
            JwksStep::Fetch => {}
        }
    }
    let fetched = refresh_jwks(&oidc.http_client, &oidc.jwks_url).await;
    let mut cache = oidc.jwks_cache.write().await;
    match fetched {
        Ok(new_keys) => {
            cache.keys = new_keys;
            cache.fetched_at = Some(oidc.jwks_clock.now());
            cache.last_failure = None;
            Ok(cache.keys.get(kid).cloned())
        }
        // The keys are not touched: a failed fetch neither empties the cache nor marks it
        // fresh. It is remembered for `JWKS_FAILURE_BACKOFF`.
        Err(err) => {
            let cause = format!("{err:#}");
            cache.last_failure = Some((oidc.jwks_clock.now(), cause.clone()));
            Err(JwksUnavailable(cause))
        }
    }
}

/// What `get_jwks_key` does next, decided under the cache's write lock.
enum JwksStep {
    /// The answer is known without asking the identity provider.
    Done(Result<Option<jsonwebtoken::DecodingKey>, JwksUnavailable>),
    /// The key set has to be fetched.
    Fetch,
}

fn jwks_plan(oidc: &OidcConfig, cache: &mut JwksCacheInner, kid: &str) -> JwksStep {
    let fresh = jwks_is_fresh(oidc, cache.fetched_at);
    if fresh && let Some(key) = cache.keys.get(kid) {
        // refreshed by the fetch that held the flight before this caller
        return JwksStep::Done(Ok(Some(key.clone())));
    }
    // the negative cache: the last fetch failed a moment ago, do not ask again yet
    let now = oidc.jwks_clock.now();
    if let Some((failed_at, cause)) = &cache.last_failure
        && now.saturating_duration_since(*failed_at) < JWKS_FAILURE_BACKOFF
    {
        return JwksStep::Done(Err(JwksUnavailable(format!(
            "{cause} (not asked again for {} s after this failure)",
            JWKS_FAILURE_BACKOFF.as_secs()
        ))));
    }
    if fresh {
        // A fresh key set without this kid (a rotation, or a flood of made-up kids): the
        // refetch is allowed a bounded number of times per window (VEZHA-55).
        let (started, used) = match cache.unknown_kid_window {
            Some((started, used))
                if now.saturating_duration_since(started) < JWKS_UNKNOWN_KID_WINDOW =>
            {
                (started, used)
            }
            _ => (now, 0),
        };
        if used >= JWKS_UNKNOWN_KID_BURST {
            cache.unknown_kid_window = Some((started, used));
            return JwksStep::Done(Err(JwksUnavailable(
                "unknown key id: the forced refetch budget of this window is used up".into(),
            )));
        }
        cache.unknown_kid_window = Some((started, used + 1));
    }
    JwksStep::Fetch
}

/// Fetch and parse Keycloak's JWKS endpoint. Only RSA RS256 keys are
/// extracted; other types are ignored (Keycloak ships HS, ES, and EdDSA
/// JWKs in its rotation set, but our token alg pin is RS256).
async fn refresh_jwks(
    http: &HttpClient,
    url: &str,
) -> Result<HashMap<String, jsonwebtoken::DecodingKey>, anyhow::Error> {
    #[derive(serde::Deserialize)]
    struct Jwks {
        keys: Vec<JwkEntry>,
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct JwkEntry {
        kid: Option<String>,
        kty: Option<String>,
        // RSA modulus + exponent, base64url-encoded. Skipped for non-RSA.
        n: Option<String>,
        e: Option<String>,
    }
    let response = http.get(url).send().await.context("fetch JWKS")?;
    if !response.status().is_success() {
        return Err(anyhow!("JWKS HTTP {}", response.status()));
    }
    let jwks: Jwks = response.json().await.context("parse JWKS body")?;
    let mut out = HashMap::new();
    for jwk in jwks.keys {
        let (Some(kid), Some(kty)) = (jwk.kid, jwk.kty) else {
            continue;
        };
        if kty != "RSA" {
            continue;
        }
        let (Some(n), Some(e)) = (jwk.n, jwk.e) else {
            continue;
        };
        if let Ok(key) = jsonwebtoken::DecodingKey::from_rsa_components(&n, &e) {
            out.insert(kid, key);
        }
    }
    // A key set with no usable key (`{"keys":[]}`, only non-RSA keys, ...) cannot verify
    // any token. A realm always publishes an active RSA signing key, so this is a broken
    // answer (a proxy, a half-started identity provider), not a statement about the
    // token: it is "could not verify", the same as a failed fetch (VEZHA-213 TL review).
    // Accepting it would also overwrite the cached keys with nothing and mark the empty
    // set fresh, and every stored admin would be demoted on the strength of it.
    if out.is_empty() {
        return Err(anyhow!("JWKS has no usable RSA key"));
    }
    Ok(out)
}

async fn create_cluster(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<CreateClusterRequest>,
) -> Result<(StatusCode, Json<ClusterResponse>), ApiError> {
    let auth = require_user(&headers, &state).await?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let cluster = Cluster {
        id: Uuid::new_v4(),
        owner_id: auth.user_id,
        name: payload.name,
        offline_threshold_seconds: payload.offline_threshold_seconds.unwrap_or(120),
        metric_window_config_json: None,
        selected_charts_json: None,
        enabled_collectors_json: None,
        created_at: datetime::now(),
    };

    ensure_legacy_user_row(client, auth.user_id).await?;
    client
        .execute(
            "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds, created_at) \
             VALUES ($1, $2, $3, $4, $5)",
            &[
                &cluster.id,
                &cluster.owner_id,
                &cluster.name,
                &cluster.offline_threshold_seconds,
                &cluster.created_at,
            ],
        )
        .await
        .map_err(|err| db_error("failed to create cluster", err))?;

    let response = cluster_to_response(&cluster);
    Ok((StatusCode::CREATED, Json(response)))
}

async fn list_clusters(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<ClusterListQuery>,
) -> Result<Json<Vec<ClusterResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let search_term = query
        .search
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(escape_like);

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let rows = match client
        .query(
            concat!(
                "SELECT DISTINCT c.id, c.owner_id, c.name, c.offline_threshold_seconds, \
                    c.metric_window_config_json, c.selected_charts_json, c.created_at \
             FROM clusters c \
             LEFT JOIN cluster_members cm ON cm.cluster_id = c.id AND cm.user_id = $1 \
             LEFT JOIN cluster_access_grants cag ON cag.cluster_id = c.id AND cag.user_id = $1 \
             WHERE (c.owner_id = $1 OR cm.user_id IS NOT NULL \
                OR cag.user_id IS NOT NULL) \
                AND ($2::TEXT IS NULL OR c.name ILIKE '%' || $2 || '%') \
                AND ",
                owner_standing::cluster_visible_to_members_sql!("$3"),
                " ORDER BY c.created_at ASC"
            ),
            &[&auth.user_id, &search_term, &auth.is_admin],
        )
        .await
    {
        Ok(rows) => rows,
        Err(err) if is_undefined_table(&err) => client
            .query(
                concat!(
                    "SELECT DISTINCT c.id, c.owner_id, c.name, c.offline_threshold_seconds, \
                        c.metric_window_config_json, c.selected_charts_json, c.created_at \
                 FROM clusters c \
                 LEFT JOIN cluster_members cm ON cm.cluster_id = c.id AND cm.user_id = $1 \
                 WHERE (c.owner_id = $1 OR cm.user_id IS NOT NULL) \
                 AND ($2::TEXT IS NULL OR c.name ILIKE '%' || $2 || '%') \
                 AND ",
                    owner_standing::cluster_visible_to_members_sql!("$3"),
                    " ORDER BY c.created_at ASC"
                ),
                &[&auth.user_id, &search_term, &auth.is_admin],
            )
            .await
            .map_err(|fallback_err| db_error("failed to list clusters", fallback_err))?,
        Err(err) => return Err(db_error("failed to list clusters", err)),
    };

    let clusters = rows
        .iter()
        .map(cluster_from_row)
        .map(|cluster| cluster_to_response(&cluster))
        .collect();
    Ok(Json(clusters))
}

async fn get_cluster(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<Json<ClusterResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let row = match client
        .query_opt(
            concat!(
                "SELECT c.id, c.owner_id, c.name, c.offline_threshold_seconds, \
                    c.metric_window_config_json, c.selected_charts_json, c.created_at \
             FROM clusters c \
             LEFT JOIN cluster_members cm ON cm.cluster_id = c.id AND cm.user_id = $2 \
             LEFT JOIN cluster_access_grants cag ON cag.cluster_id = c.id AND cag.user_id = $2 \
             WHERE c.id = $1 AND \
                 ($3::BOOLEAN OR c.owner_id = $2 OR cm.user_id IS NOT NULL OR cag.user_id IS NOT NULL) \
                 AND ",
                owner_standing::cluster_visible_to_members_sql!("$3")
            ),
            &[&cluster_id, &auth.user_id, &auth.is_admin],
        )
        .await
    {
        Ok(row) => row,
        Err(err) if is_undefined_table(&err) => client
            .query_opt(
                concat!(
                    "SELECT c.id, c.owner_id, c.name, c.offline_threshold_seconds, \
                        c.metric_window_config_json, c.selected_charts_json, c.created_at \
                 FROM clusters c \
                 LEFT JOIN cluster_members cm ON cm.cluster_id = c.id AND cm.user_id = $2 \
                 WHERE c.id = $1 AND ($3::BOOLEAN OR c.owner_id = $2 OR cm.user_id IS NOT NULL) \
                 AND ",
                    owner_standing::cluster_visible_to_members_sql!("$3")
                ),
                &[&cluster_id, &auth.user_id, &auth.is_admin],
            )
            .await
            .map_err(|fallback_err| db_error("failed to load cluster", fallback_err))?,
        Err(err) => return Err(db_error("failed to load cluster", err)),
    };

    let cluster = row.ok_or_else(|| ApiError::forbidden(0x00020001, "cluster access denied"))?;
    let cluster = cluster_from_row(&cluster);
    Ok(Json(cluster_to_response(&cluster)))
}

async fn update_cluster(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
    Json(payload): Json<UpdateClusterRequest>,
) -> Result<Json<ClusterResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    let UpdateClusterRequest {
        name,
        offline_threshold_seconds,
        metric_window_config_json,
        selected_charts,
        enabled_collectors,
    } = payload;
    let invalid_chart_ids = selected_charts
        .as_deref()
        .map(find_invalid_chart_ids)
        .unwrap_or_default();
    if !invalid_chart_ids.is_empty() {
        return Err(ApiError::bad_request(
            0x00020004,
            format!("Invalid chart ids: {}", invalid_chart_ids.join(", ")),
        ));
    }
    let selected_charts_json = selected_charts
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|err| {
            ApiError::internal(
                0x00020005,
                format!("failed to serialize selected charts: {err}"),
            )
        })?;
    let enabled_collectors_json = enabled_collectors
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|err| {
            ApiError::internal(
                0x00020006,
                format!("failed to serialize enabled collectors: {err}"),
            )
        })?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let owner_row = client
        .query_opt(
            "SELECT owner_id FROM clusters WHERE id = $1",
            &[&cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to load cluster owner", err))?;
    let owner_id = owner_row
        .map(|row| row.get::<_, Uuid>("owner_id"))
        .ok_or_else(|| ApiError::not_found(0x00020007, "cluster not found"))?;

    if owner_id != auth.user_id && !auth.is_admin {
        // Check if user is a cluster-level Admin member (VEZHA-81: not of a deleted
        // owner's cluster: the answer below is the non-member's)
        let owner_hides_cluster = cluster_hidden_from_caller_db(client, cluster_id, &auth).await?;
        let is_cluster_admin = !owner_hides_cluster
            && client
                .query_opt(
                    "SELECT 1 FROM cluster_members WHERE cluster_id = $1 AND user_id = $2 AND role = 'Admin'",
                    &[&cluster_id, &auth.user_id],
                )
                .await
                .map_err(|e| db_error("failed to check cluster membership", e))?
                .is_some();
        if !is_cluster_admin {
            return Err(refuse_role(
                &auth,
                GateResource::Cluster(cluster_id),
                "Admin",
                "unknown",
                0x00020008,
                "cluster update denied",
            ));
        }
    }

    let row = client
        .query_one(
            "UPDATE clusters \
             SET name = COALESCE($2, name), \
                 offline_threshold_seconds = COALESCE($3, offline_threshold_seconds), \
                 metric_window_config_json = COALESCE($4, metric_window_config_json), \
                 selected_charts_json = COALESCE($5, selected_charts_json), \
                 enabled_collectors_json = COALESCE($6, enabled_collectors_json) \
             WHERE id = $1 \
             RETURNING id, owner_id, name, offline_threshold_seconds, \
                       metric_window_config_json, selected_charts_json, \
                       enabled_collectors_json, created_at",
            &[
                &cluster_id,
                &name,
                &offline_threshold_seconds,
                &metric_window_config_json,
                &selected_charts_json,
                &enabled_collectors_json,
            ],
        )
        .await
        .map_err(|err| db_error("failed to update cluster", err))?;

    let cluster = cluster_from_row(&row);
    Ok(Json(cluster_to_response(&cluster)))
}

/// The one statement of `delete_cluster` (VEZHA-68). `otps` is polymorphic (`otp_type`,
/// `subject_id`: no foreign key can point at two tables), so the cluster's `cluster_join` code
/// is removed explicitly, in the same statement as the cluster's row: an error in either step
/// undoes the other. Everything else of the cluster goes by foreign-key cascade, as before. No
/// `BEGIN`: the pool's one connection is shared by every task (the precedent is
/// `ISSUE_LICENSE_SQL`).
const DELETE_CLUSTER_SQL: &str = "WITH dead_otps AS ( \
       DELETE FROM otps WHERE otp_type = 'cluster_join' AND subject_id = $1 RETURNING 1 \
     ) \
     DELETE FROM clusters WHERE id = $1";

async fn delete_cluster(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let owner_row = client
        .query_opt(
            "SELECT owner_id FROM clusters WHERE id = $1",
            &[&cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to load cluster owner for delete", err))?;
    let owner_id = owner_row
        .map(|row| row.get::<_, Uuid>("owner_id"))
        .ok_or_else(|| ApiError::not_found(0x0002000B, "cluster not found"))?;
    if owner_id != auth.user_id {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "Owner",
            "unknown",
            0x0002000C,
            "cluster delete denied",
        ));
    }

    let has_server = client
        .query_opt(
            "SELECT 1 FROM servers WHERE cluster_id = $1 LIMIT 1",
            &[&cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to check cluster servers for delete", err))?
        .is_some();
    if has_server {
        return Err(ApiError::conflict(
            0x0002000D,
            "Cannot delete cluster with existing servers. Remove all servers first.",
        ));
    }

    // ONE statement: the cluster's join code of the unified `otps` table goes with its row
    // (VEZHA-68), all or nothing (see `DELETE_CLUSTER_SQL`)
    client
        .execute(DELETE_CLUSTER_SQL, &[&cluster_id])
        .await
        .map_err(|err| db_error("failed to delete cluster", err))?;
    // the cluster's rules and groups went with it (ON DELETE CASCADE): drop its cache entry (VEZHA-114 QA)
    // (VEZHA-33 S1, step (f): the connection is given back before the NATS publish)
    drop(_pool_guard);
    alert_eval::announce_rules_changed(state.nats_client.as_ref(), cluster_id).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn add_cluster_member(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
    Json(payload): Json<AddClusterMemberRequest>,
) -> Result<Response, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    if !is_valid_cluster_role(&payload.role) {
        return Err(ApiError::bad_request(0x00020011, "invalid cluster role"));
    }

    let requested_rank = cluster_role_rank(&payload.role);

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let mut conn = pool.get().await?;
    let caller_rank = get_caller_cluster_role_db(&conn, cluster_id, &auth)
        .await?
        .ok_or_else(|| ApiError::not_found(0x00020012, "cluster not found"))?;
    if caller_rank > cluster_role_rank("Admin") {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "Admin",
            role_label(Some(caller_rank)),
            0x00020013,
            "cluster membership change denied",
        ));
    }
    if requested_rank < caller_rank {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "rule:grant_not_above_own",
            role_label(Some(caller_rank)),
            0x00020014,
            "cannot grant role higher than own",
        ));
    }

    let email = payload.email.trim().to_lowercase();
    // VEZHA-33 D2 (handoff item 12): the lookup of the person and the insert of the member or the
    // invitation are one transaction. Two requests that add the same address to the same
    // cluster need no lock of their own (VEZHA-33 D2 QA-fix: the advisory lock that was here
    // closed nothing): the unique constraints of `cluster_members` and of
    // `idx_cluster_invitations_cluster_email` make the second insert wait for the first
    // transaction and then lose with the usual conflict.
    let tx = conn
        .begin()
        .await
        .map_err(|e| db_error("failed to add cluster member", e))?;
    let member_row = tx
        .query_opt("SELECT id FROM app_users WHERE email = $1", &[&email])
        .await
        .map_err(|e| db_error("failed to load member user", e))?;

    if let Some(row) = member_row {
        let member_id: Uuid = row.get("id");
        let insert = tx
            .execute(
                "INSERT INTO cluster_members \
                 (cluster_id, user_id, role) VALUES ($1, $2, $3)",
                &[&cluster_id, &member_id, &payload.role],
            )
            .await;
        return match insert {
            Ok(_) => {
                tx.commit()
                    .await
                    .map_err(|e| db_error("failed to add cluster member", e))?;
                Ok(StatusCode::OK.into_response())
            }
            Err(err) if is_unique_violation(&err) => {
                let _ = tx.rollback().await;
                Err(ApiError::conflict(0x00020015, "member already exists"))
            }
            Err(err) => Err(db_error("failed to add cluster member", err)),
        };
    }

    // User doesn't exist — create invitation
    let inv_id = Uuid::new_v4();
    let insert = tx
        .execute(
            "INSERT INTO cluster_invitations \
             (id, cluster_id, email, role, invited_by_user_id) \
             VALUES ($1, $2, $3, $4, $5)",
            &[&inv_id, &cluster_id, &email, &payload.role, &auth.user_id],
        )
        .await;
    match insert {
        Ok(_) => {
            tx.commit()
                .await
                .map_err(|e| db_error("failed to create invitation", e))?;
            Ok(Json(serde_json::json!({ "invited": true })).into_response())
        }
        Err(err) if is_unique_violation(&err) => {
            let _ = tx.rollback().await;
            Err(ApiError::conflict(
                0x00020016,
                "invitation already pending for this email",
            ))
        }
        Err(err) => Err(db_error("failed to create invitation", err)),
    }
}

async fn remove_cluster_member(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, user_id)): AxumPath<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    let user_id = parse_uuid(&user_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let caller_rank = get_caller_cluster_role_db(client, cluster_id, &auth)
        .await?
        .ok_or_else(|| ApiError::not_found(0x0002001C, "cluster not found"))?;
    if caller_rank > cluster_role_rank("Admin") {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "Admin",
            role_label(Some(caller_rank)),
            0x0002001D,
            "cluster membership change denied",
        ));
    }

    // Check if target is the owner
    let owner_id: Uuid = client
        .query_one(
            "SELECT owner_id FROM clusters WHERE id = $1",
            &[&cluster_id],
        )
        .await
        .map_err(|e| db_error("failed to load cluster owner", e))?
        .get("owner_id");
    if user_id == owner_id {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "rule:owner_is_not_removable",
            role_label(Some(caller_rank)),
            0x0002001E,
            "owner cannot be removed",
        ));
    }

    // Check target role — cannot remove equal or higher role
    let target_row = client
        .query_opt(
            "SELECT role FROM cluster_members \
             WHERE cluster_id = $1 AND user_id = $2",
            &[&cluster_id, &user_id],
        )
        .await
        .map_err(|e| db_error("failed to load target member role", e))?;
    let target_row =
        target_row.ok_or_else(|| ApiError::not_found(0x0002001F, "cluster member not found"))?;
    let target_role: String = target_row.get("role");
    let target_rank = cluster_role_rank(&target_role);
    if target_rank <= caller_rank && user_id != auth.user_id {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "rule:target_below_caller",
            role_label(Some(caller_rank)),
            0x00020020,
            "cannot remove member with equal or higher role",
        ));
    }

    client
        .execute(
            "DELETE FROM cluster_members \
             WHERE cluster_id = $1 AND user_id = $2",
            &[&cluster_id, &user_id],
        )
        .await
        .map_err(|e| db_error("failed to remove cluster member", e))?;

    Ok(StatusCode::NO_CONTENT)
}

// ── TASK-028-D: Update member role ──────────────────────────────

async fn update_member_role(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, user_id)): AxumPath<(String, String)>,
    Json(payload): Json<UpdateClusterMemberRequest>,
) -> Result<Json<ClusterMemberResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    let user_id = parse_uuid(&user_id)?;

    if !is_valid_cluster_role(&payload.role) {
        return Err(ApiError::bad_request(0x00020027, "invalid cluster role"));
    }
    let new_rank = cluster_role_rank(&payload.role);

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let caller_rank = get_caller_cluster_role_db(client, cluster_id, &auth)
        .await?
        .ok_or_else(|| ApiError::not_found(0x00020028, "cluster not found"))?;
    if caller_rank > cluster_role_rank("Admin") {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "Admin",
            role_label(Some(caller_rank)),
            0x00020029,
            "cluster membership change denied",
        ));
    }

    // Cannot change the owner's role
    let owner_id: Uuid = client
        .query_one(
            "SELECT owner_id FROM clusters WHERE id = $1",
            &[&cluster_id],
        )
        .await
        .map_err(|e| db_error("failed to load cluster owner", e))?
        .get("owner_id");
    if user_id == owner_id {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "rule:owner_role_is_fixed",
            role_label(Some(caller_rank)),
            0x0002002A,
            "cannot change owner role",
        ));
    }

    // Cannot assign role higher than own
    if new_rank < caller_rank {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "rule:grant_not_above_own",
            role_label(Some(caller_rank)),
            0x0002002B,
            "cannot assign role higher than own",
        ));
    }

    let row = client
        .query_opt(
            "UPDATE cluster_members SET role = $3 \
             WHERE cluster_id = $1 AND user_id = $2 \
             RETURNING user_id",
            &[&cluster_id, &user_id, &payload.role],
        )
        .await
        .map_err(|e| db_error("failed to update member role", e))?
        .ok_or_else(|| ApiError::not_found(0x0002002C, "cluster member not found"))?;
    let member_id: Uuid = row.get("user_id");

    let user = load_user_by_id(client, member_id)
        .await?
        .ok_or_else(|| ApiError::internal(0x0002002D, "member user missing"))?;

    Ok(Json(ClusterMemberResponse {
        user_id: user.id.to_string(),
        email: user.email,
        name: user.name,
        role: payload.role,
        created_at: to_rfc3339(user.created_at),
    }))
}

async fn list_servers_by_cluster(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<Json<Vec<ServerResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let cluster_row = client
        .query_opt(
            "SELECT id, owner_id, name, offline_threshold_seconds, created_at \
             FROM clusters WHERE id = $1",
            &[&cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to load cluster for server list", err))?;
    let Some(cluster_row) = cluster_row else {
        return Err(ApiError::not_found(0x00030001, "cluster not found"));
    };
    let cluster = cluster_from_row(&cluster_row);

    let has_access = has_cluster_access_db(client, cluster.id, cluster.owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x00030002, "cluster access denied"));
    }

    let rows = client
        .query(
            "SELECT * FROM servers WHERE cluster_id = $1 ORDER BY created_at ASC",
            &[&cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to list servers", err))?;

    let mut servers = Vec::new();
    for row in &rows {
        let server = server_from_row(row);
        let mut resp = server_to_response(&server);
        resp.effective_license_level = resolve_effective_license_level(client, server.id).await;
        servers.push(resp);
    }
    Ok(Json(servers))
}

async fn get_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
) -> Result<Json<ServerResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let server_row = client
        .query_opt("SELECT * FROM servers WHERE id = $1", &[&server_id])
        .await
        .map_err(|err| db_error("failed to load server", err))?;
    let Some(server_row) = server_row else {
        return Err(ApiError::not_found(0x00030005, "server not found"));
    };
    let server = server_from_row(&server_row);
    // VEZHA-145: a path whose cluster is not the server's answers as an unknown server.
    if !path_cluster_owns_server(&cluster_id, server.cluster_id) {
        return Err(ApiError::not_found(0x00030005, "server not found"));
    }

    let cluster_row = client
        .query_opt(
            "SELECT id, owner_id, name, offline_threshold_seconds, created_at \
             FROM clusters WHERE id = $1",
            &[&server.cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to load server cluster", err))?;
    let Some(cluster_row) = cluster_row else {
        return Err(ApiError::not_found(0x00030006, "server cluster not found"));
    };
    let cluster = cluster_from_row(&cluster_row);

    let has_access = has_cluster_access_db(client, cluster.id, cluster.owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x00030007, "server access denied"));
    }

    let mut resp = server_response_db(client, &server).await;
    // VEZHA-33 D2 QA-fix: the connection goes back BEFORE the Redis read of the telemetry sample.
    drop(_pool_guard);
    enrich_web_discovery(&mut resp, &state, server.id).await;
    Ok(Json(resp))
}

/// The unified `otps` row of a reconnect code (VEZHA-33 D2 QA-fix, finding 3). It is written only
/// while the server row still exists: `otps` is polymorphic and has no foreign key, so a mint
/// overtaken by the server delete would leave an orphan row. `FOR KEY SHARE` is the lock a foreign
/// key takes; `delete_server` locks the server row first (`LOCK_SERVER_ROW_SQL`), so the delete
/// either finished before this statement (nothing is written) or waits for it and then sweeps the
/// row it wrote. One statement, so a failure of it (VEZHA-229) is still logged and never fails the
/// mint.
const RECONNECT_OTP_UNIFIED_UPSERT_SQL: &str = "INSERT INTO otps (otp_type, subject_id, otp, expires_at) \
     SELECT 'server_reconnect', $1::uuid, $2::text, $3::timestamptz \
     WHERE EXISTS (SELECT 1 FROM servers WHERE id = $1::uuid FOR KEY SHARE) \
     ON CONFLICT (otp_type, subject_id) DO UPDATE \
     SET otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at, attempts = 0";

/// The unified `otps` row of a join code, written only while the cluster row exists (finding 3).
/// No row lock: the cluster delete is one statement without a transaction, and a lock here could
/// meet it in the opposite order (the delete holds the join row of `otps`, waits for the cluster
/// row), so this closes the "delete finished first" case only.
const JOIN_OTP_UNIFIED_UPSERT_SQL: &str = "INSERT INTO otps (otp_type, subject_id, otp, expires_at) \
     SELECT 'cluster_join', $1::uuid, $2::text, $3::timestamptz \
     WHERE EXISTS (SELECT 1 FROM clusters WHERE id = $1::uuid) \
     ON CONFLICT (otp_type, subject_id) DO UPDATE \
     SET otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at, attempts = 0";

async fn generate_join_otp(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<Json<OtpResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let cluster_row = client
        .query_opt(
            "SELECT id, owner_id, name, offline_threshold_seconds, created_at \
             FROM clusters WHERE id = $1",
            &[&cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to load cluster for join OTP", err))?;
    let Some(cluster_row) = cluster_row else {
        return Err(ApiError::not_found(0x0003000B, "cluster not found"));
    };
    let cluster = cluster_from_row(&cluster_row);

    let has_access = has_cluster_access_db(client, cluster.id, cluster.owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x0003000C, "cluster access denied"));
    }
    // VEZHA-197: membership is not enough to enrol a server (see `OTP_MINT_MIN_ROLE`);
    // checked before any code is generated or stored.
    let caller_rank = get_caller_cluster_role_db(client, cluster.id, &auth).await?;
    if !caller_may_mint_otp(caller_rank) {
        return Err(otp_role_denied(
            &auth,
            GateResource::Cluster(cluster.id),
            caller_rank,
            0x0003002A,
            "generate a server join OTP",
        ));
    }

    let otp = enrolment_code::generate();
    let expires_at = datetime::plus_minutes(datetime::now(), 10);
    // Write to legacy table for backwards compat with grpc_modes.rs. A new code starts
    // with no guesses taken (VEZHA-165): without `attempts = 0` a code minted over a
    // locked one would stay locked.
    client
        .execute(
            "INSERT INTO cluster_join_otps (cluster_id, otp, expires_at) VALUES ($1, $2, $3) \
             ON CONFLICT (cluster_id) DO UPDATE SET otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at, attempts = 0, last_attempt_at = NULL",
            &[&cluster_id, &otp, &expires_at],
        )
        .await
        .map_err(|err| db_error("failed to persist cluster join OTP", err))?;
    // Write to unified otps table (enrolment reads only the legacy table; the count is
    // reset here too so the two rows never disagree). VEZHA-229: the row is only read back
    // by the start-up hydration, so a failure does not fail the mint (the legacy row, which
    // enrolment reads, is stored), but it is no longer swallowed: the warning names the
    // cluster and the database's error, never the code.
    if let Err(e) = client
        .execute(
            JOIN_OTP_UNIFIED_UPSERT_SQL,
            &[&cluster_id, &otp, &expires_at],
        )
        .await
    {
        warn!(error = %error_chain(&e), %cluster_id, "failed to store the unified otps row of a join code; the code in cluster_join_otps, which enrolment reads, is stored");
    }

    // VEZHA-226: a SUCCESSFUL mint of a code that enrols a server is a sensitive allowed
    // action like the exec / VNC / container / integrity rows (VEZHA-211, VEZHA-217): one
    // row with the ids and never the code. A refusal is only logged (`refuse_role`).
    write_audit_log(
        client,
        cluster.id,
        auth.user_id,
        "JoinOtpGenerate",
        "Cluster",
        Some(cluster.id),
        None,
        extract_client_ip(&headers).as_deref(),
    )
    .await;

    Ok(Json(OtpResponse {
        otp,
        expires_at: to_rfc3339(expires_at),
    }))
}

async fn generate_reconnect_otp(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
) -> Result<Json<OtpResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let server_row = client
        .query_opt("SELECT * FROM servers WHERE id = $1", &[&server_id])
        .await
        .map_err(|err| db_error("failed to load server for reconnect OTP", err))?;
    let Some(server_row) = server_row else {
        return Err(ApiError::not_found(0x0003000F, "server not found"));
    };
    let server = server_from_row(&server_row);
    // VEZHA-145: a path whose cluster is not the server's answers as an unknown server.
    if !path_cluster_owns_server(&cluster_id, server.cluster_id) {
        return Err(ApiError::not_found(0x0003000F, "server not found"));
    }

    let cluster_row = client
        .query_opt(
            "SELECT id, owner_id, name, offline_threshold_seconds, created_at \
             FROM clusters WHERE id = $1",
            &[&server.cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to load cluster for reconnect OTP", err))?;
    let Some(cluster_row) = cluster_row else {
        return Err(ApiError::not_found(0x00030010, "cluster not found"));
    };
    let cluster = cluster_from_row(&cluster_row);

    let has_access = has_cluster_access_db(client, cluster.id, cluster.owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x00030011, "server access denied"));
    }
    // VEZHA-197: a reconnect code lets an agent take the server record over and rotate
    // its identity secret (see `OTP_MINT_MIN_ROLE`). The role is the caller's role in the
    // cluster of the SERVER (`cluster`, loaded from the server row), never the path's
    // {cluster_id}, which must be the server's own (VEZHA-145). Checked before any code is generated.
    let caller_rank = get_caller_cluster_role_db(client, cluster.id, &auth).await?;
    if !caller_may_mint_otp(caller_rank) {
        return Err(otp_role_denied(
            &auth,
            GateResource::Server(server_id),
            caller_rank,
            0x0003002C,
            "generate a server reconnect OTP",
        ));
    }

    let otp = enrolment_code::generate();
    let expires_at = datetime::plus_minutes(datetime::now(), 10);
    // Write to legacy table for backwards compat with grpc_modes.rs; a new code starts
    // with no guesses taken (VEZHA-165), as on the join route.
    client
        .execute(
            "INSERT INTO server_reconnect_otps (server_id, otp, expires_at) VALUES ($1, $2, $3) \
             ON CONFLICT (server_id) DO UPDATE SET otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at, attempts = 0, last_attempt_at = NULL",
            &[&server_id, &otp, &expires_at],
        )
        .await
        .map_err(|err| db_error("failed to persist reconnect OTP", err))?;
    // Write to unified otps table (see the join route, VEZHA-229: logged, never swallowed)
    if let Err(e) = client
        .execute(
            RECONNECT_OTP_UNIFIED_UPSERT_SQL,
            &[&server_id, &otp, &expires_at],
        )
        .await
    {
        warn!(error = %error_chain(&e), %server_id, "failed to store the unified otps row of a reconnect code; the code in server_reconnect_otps, which enrolment reads, is stored");
    }

    // VEZHA-226: see `generate_join_otp`; the row is under the cluster of the SERVER.
    write_audit_log(
        client,
        cluster.id,
        auth.user_id,
        "ReconnectOtpGenerate",
        "Server",
        Some(server_id),
        None,
        extract_client_ip(&headers).as_deref(),
    )
    .await;

    Ok(Json(OtpResponse {
        otp,
        expires_at: to_rfc3339(expires_at),
    }))
}

/// Lower bound of an alert rule's `cooldownSeconds` (VEZHA-107). The evaluator raises anything
/// below 60 s to 60 s when it fires (`fire_incident`), so 1 .. 59 are accepted but behave as 60;
/// 0 and negative numbers used to be stored and are what this bound refuses.
const ALERT_COOLDOWN_MIN_SECONDS: i32 = 1;
/// Upper bound of an alert rule's `cooldownSeconds` (VEZHA-107): one day.
const ALERT_COOLDOWN_MAX_SECONDS: i32 = 86_400;

/// What one alert level (warning or critical) of a create or update request says.
#[derive(Clone, Copy)]
struct AlertLevelInput {
    /// The request switches the level on: on create, `enabled` is true; on update, the request
    /// says `enabled: true` for a level that is stored as off (a level that is already on keeps
    /// its stored threshold, so a request that only repeats `enabled: true` is not "enabling").
    enabling: bool,
    /// The request carries a threshold for the level (an explicit 0 counts; absent and `null`
    /// do not).
    threshold_given: bool,
}

/// The fields of a create or update request that [`validate_alert_rule_input`] looks at; `None`
/// means "not in the request" (always the case for `comparator` and `cooldown_seconds` on
/// create, where the cooldown defaults to 300 s).
struct AlertRuleInput<'a> {
    comparator: Option<&'a str>,
    cooldown_seconds: Option<i32>,
    warn: AlertLevelInput,
    crit: AlertLevelInput,
}

impl<'a> AlertRuleInput<'a> {
    fn for_create(payload: &'a CreateAlertRuleRequest) -> Self {
        Self {
            comparator: Some(payload.comparator.as_str()),
            cooldown_seconds: payload.cooldown_seconds,
            warn: AlertLevelInput {
                enabling: payload.warn_enabled,
                threshold_given: payload.warn_threshold.is_some(),
            },
            crit: AlertLevelInput {
                enabling: payload.crit_enabled,
                threshold_given: payload.crit_threshold.is_some(),
            },
        }
    }

    /// `stored_warn_enabled` / `stored_crit_enabled` are the flags of the rule being updated.
    fn for_update(
        payload: &'a UpdateAlertRuleRequest,
        stored_warn_enabled: bool,
        stored_crit_enabled: bool,
    ) -> Self {
        Self {
            comparator: payload.comparator.as_deref(),
            cooldown_seconds: payload.cooldown_seconds,
            warn: AlertLevelInput {
                enabling: payload.warn_enabled == Some(true) && !stored_warn_enabled,
                threshold_given: payload.warn_threshold.is_some(),
            },
            crit: AlertLevelInput {
                enabling: payload.crit_enabled == Some(true) && !stored_crit_enabled,
                threshold_given: payload.crit_threshold.is_some(),
            },
        }
    }
}

/// Reject an alert rule the evaluator could not run as written (VEZHA-107), for the create and
/// the update route alike and on both storage paths. Each refusal is a 400 whose text names the
/// field and never repeats what the caller sent:
///
/// * `0x00050020` the comparator is not one the evaluator knows ([`alert_eval::Comparator`]: the
///   list is the evaluator's own constant, there is no second copy); such a rule never fired,
///   silently;
/// * `0x00050021` the cooldown is outside [`ALERT_COOLDOWN_MIN_SECONDS`] ..=
///   [`ALERT_COOLDOWN_MAX_SECONDS`];
/// * `0x00050022` a level is enabled without a threshold in the request. A threshold used to
///   default to 0, so "warning on, no threshold" meant "fire as soon as the average reaches 0".
///   An explicit 0 is still a threshold.
///
/// The order of the thresholds is the next check, [`validate_alert_rule_threshold_order`]
/// (VEZHA-115). Rules stored before these checks are not re-validated; the evaluator is unchanged.
fn validate_alert_rule_input(input: &AlertRuleInput<'_>) -> Result<(), ApiError> {
    if let Some(comparator) = input.comparator
        && alert_eval::Comparator::parse(comparator).is_none()
    {
        return Err(ApiError::bad_request(
            0x00050020,
            format!(
                "comparator must be one of: {}",
                alert_eval::Comparator::spellings()
            ),
        ));
    }
    if let Some(cooldown) = input.cooldown_seconds
        && !(ALERT_COOLDOWN_MIN_SECONDS..=ALERT_COOLDOWN_MAX_SECONDS).contains(&cooldown)
    {
        return Err(ApiError::bad_request(
            0x00050021,
            format!(
                "cooldownSeconds must be between {ALERT_COOLDOWN_MIN_SECONDS} and \
                 {ALERT_COOLDOWN_MAX_SECONDS}"
            ),
        ));
    }
    for (level, enabled_field, threshold_field) in [
        (input.warn, "warnEnabled", "warnThreshold"),
        (input.crit, "critEnabled", "critThreshold"),
    ] {
        if level.enabling && !level.threshold_given {
            return Err(ApiError::bad_request(
                0x00050022,
                format!("{threshold_field} is required when {enabled_field} is true"),
            ));
        }
    }
    Ok(())
}

/// The thresholds of a rule as the evaluator reads them (`alert_eval::evaluate_threshold`): the
/// direction, and the threshold of each level that is switched on (`None`: the level is off, its
/// stored threshold is not looked at).
#[derive(Clone, Copy, PartialEq, Eq)]
struct AlertThresholds {
    /// `None` for a text the evaluator does not know (a rule stored before VEZHA-107: it never
    /// fires, so there is no order to keep).
    comparator: Option<alert_eval::Comparator>,
    warn: Option<i32>,
    crit: Option<i32>,
}

impl AlertThresholds {
    fn of_create(payload: &CreateAlertRuleRequest) -> Self {
        Self {
            comparator: alert_eval::Comparator::parse(&payload.comparator),
            // a level that is on has a threshold here (0x00050022 refused it before otherwise)
            warn: payload
                .warn_enabled
                .then(|| payload.warn_threshold.unwrap_or(0)),
            crit: payload
                .crit_enabled
                .then(|| payload.crit_threshold.unwrap_or(0)),
        }
    }

    fn of_rule(rule: &AlertRule) -> Self {
        Self {
            comparator: alert_eval::Comparator::parse(&rule.comparator),
            warn: rule.warn_enabled.then_some(rule.warn_threshold),
            crit: rule.crit_enabled.then_some(rule.crit_threshold),
        }
    }

    /// What the rule will be once the update is applied: a field the request leaves out keeps
    /// its stored value.
    fn after_update(payload: &UpdateAlertRuleRequest, stored: &AlertRule) -> Self {
        let comparator = payload.comparator.as_deref().unwrap_or(&stored.comparator);
        let warn_enabled = payload.warn_enabled.unwrap_or(stored.warn_enabled);
        let crit_enabled = payload.crit_enabled.unwrap_or(stored.crit_enabled);
        Self {
            comparator: alert_eval::Comparator::parse(comparator),
            warn: warn_enabled.then(|| payload.warn_threshold.unwrap_or(stored.warn_threshold)),
            crit: crit_enabled.then(|| payload.crit_threshold.unwrap_or(stored.crit_threshold)),
        }
    }

    /// Both levels are on and the warning level is not strictly on the inner side of the
    /// critical one, so the evaluator could never report it. It tests critical first and both
    /// comparisons include the threshold (`>=` for Above, `<=` for Below): with warning at or
    /// above critical (Above), or at or below it (Below), every average that reaches the warning
    /// threshold has already reached the critical one. EQUAL thresholds are therefore refused
    /// too: the warning level would be unreachable exactly as when it is misordered.
    fn warning_is_unreachable(self) -> bool {
        match (self.comparator, self.warn, self.crit) {
            (Some(alert_eval::Comparator::Above), Some(warn), Some(crit)) => warn >= crit,
            (Some(alert_eval::Comparator::Below), Some(warn), Some(crit)) => warn <= crit,
            _ => false,
        }
    }
}

/// `0x00050025` (VEZHA-115): both levels of the rule are on and the warning threshold is not
/// strictly below the critical one for an `Above` rule (strictly above it for a `Below` rule),
/// equal values included ([`AlertThresholds::warning_is_unreachable`]). The text is fixed: it
/// names the fields and repeats nothing the caller sent. A level that is off is not looked at.
///
/// `stored` is the rule being updated (`None` on create): a request that leaves the thresholds,
/// the comparator and the switches as the stored rule has them is not refused, so a rule that
/// was stored misordered before this check stays editable in its other fields (the edit form
/// sends every field back, as it does for the group of VEZHA-108), and it is never rewritten.
fn validate_alert_rule_threshold_order(
    after: AlertThresholds,
    stored: Option<AlertThresholds>,
) -> Result<(), ApiError> {
    if after.warning_is_unreachable() && stored != Some(after) {
        return Err(ApiError::bad_request(
            0x00050025,
            "warnThreshold must be below critThreshold for an Above rule and above critThreshold \
             for a Below rule when both levels are enabled",
        ));
    }
    Ok(())
}

/// Every body check of an alert-rule UPDATE, in one place so the two storage paths can not
/// drift: the dimension filter (VEZHA-109), then [`validate_alert_rule_input`] (VEZHA-107), then
/// the order of the thresholds of the rule as it will be stored (VEZHA-115).
/// Called only after the 404 and 403 gates, so a caller who may not touch the rule is never told
/// what is wrong with the body. `stored` is the rule as it is stored now.
fn validate_alert_rule_update(
    payload: &UpdateAlertRuleRequest,
    stored: &AlertRule,
) -> Result<(), ApiError> {
    reject_malformed_dimension_filter(payload.dimension_filter_json.as_deref())?;
    validate_alert_rule_input(&AlertRuleInput::for_update(
        payload,
        stored.warn_enabled,
        stored.crit_enabled,
    ))?;
    validate_alert_rule_threshold_order(
        AlertThresholds::after_update(payload, stored),
        Some(AlertThresholds::of_rule(stored)),
    )
}

/// The refusal of a `groupId` that is not a group of the rule's cluster (VEZHA-108): one code and
/// one text for a group that does not exist and for a group of another cluster, so the answer
/// never tells a caller whether a group id exists in a cluster that is not theirs. The text
/// does not repeat the id.
fn alert_rule_group_refusal() -> ApiError {
    ApiError::bad_request(0x00050023, "groupId must be a group of this cluster")
}

/// The refusal of a `targetUserId` that is not a member of the rule's cluster (VEZHA-108); the
/// text does not repeat the id.
fn alert_rule_target_refusal() -> ApiError {
    ApiError::bad_request(0x00050024, "targetUserId must be a member of this cluster")
}

/// What an alert-rule UPDATE does with a reference (`groupId`, `targetUserId`): the outer `None`
/// is "not in the request" (keep the stored value), `Some(None)` is an explicit `null` (clear it),
/// `Some(Some(id))` is a new value (VEZHA-119).
type ReferenceChange = Option<Option<Uuid>>;

/// The `groupId` and `targetUserId` of an alert-rule UPDATE as uuids; a value that is no uuid
/// (an empty text included) is the same `invalid uuid` 400 the create route answers.
fn parse_alert_rule_update_references(
    payload: &UpdateAlertRuleRequest,
) -> Result<(ReferenceChange, ReferenceChange), ApiError> {
    let parse = |field: &Option<Option<String>>| -> Result<ReferenceChange, ApiError> {
        field
            .as_ref()
            .map(|value| value.as_deref().map(parse_uuid).transpose())
            .transpose()
    };
    Ok((parse(&payload.group_id)?, parse(&payload.target_user_id)?))
}

/// VEZHA-108, database store: a rule of `cluster_id` may only name a group of that cluster
/// (`0x00050023`, the group first) and a target user who is a member of it (`0x00050024`).
/// The membership is [`alert_eval::target_may_be_notified`], the very check the dispatch makes
/// when the rule fires (owner, member, access-grant holder, platform admin), so a target this
/// accepts is a target the dispatch will notify. Absent references are not looked at. Runs after
/// the access gates and before anything is written.
async fn check_alert_rule_references_db(
    client: &tokio_postgres::Client,
    cluster_id: Uuid,
    group_id: Option<Uuid>,
    target_user_id: Option<Uuid>,
) -> Result<(), ApiError> {
    if let Some(group_id) = group_id {
        let group = client
            .query_opt(
                "SELECT 1 FROM alert_rule_groups WHERE id = $1 AND cluster_id = $2",
                &[&group_id, &cluster_id],
            )
            .await
            .map_err(|err| db_error("failed to check the alert rule group", err))?;
        if group.is_none() {
            return Err(alert_rule_group_refusal());
        }
    }
    if let Some(target) = target_user_id {
        let member = alert_eval::target_may_be_notified(client, cluster_id, target)
            .await
            .map_err(|err| db_error("failed to check the alert rule target", err))?;
        if !member {
            return Err(alert_rule_target_refusal());
        }
    }
    Ok(())
}

/// VEZHA-33 D1 TL-notes (finding 1): takes a `FOR KEY SHARE` lock on the CLUSTER row, as the first
/// lock of a rule write that also locks a group (`lock_alert_rule_group`), and answers whether the
/// cluster is still there. The order is the one of the cascade of a cluster delete: cluster, then its
/// groups and rules. Group first and cluster last (the rule row's own foreign key) was the opposite
/// order and ended in a database deadlock against a cluster delete. A cluster delete now waits for
/// the rule transaction (it needs the row exclusively), and no cycle is left.
async fn lock_alert_rule_cluster(
    tx: &tokio_postgres::Transaction<'_>,
    cluster_id: Uuid,
) -> Result<bool, ApiError> {
    let cluster = tx
        .query_opt(
            "SELECT 1 FROM clusters WHERE id = $1 FOR KEY SHARE",
            &[&cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to lock the alert rule cluster", err))?;
    Ok(cluster.is_some())
}

/// VEZHA-33 D1 QA fix (finding 1): takes a `FOR KEY SHARE` lock on the group row INSIDE the
/// transaction that writes a rule naming it, and answers whether the group (of this cluster) is
/// still there. The group delete takes the same row `FOR UPDATE` before it detaches the rules, so
/// the delete and the rule write are ordered by the row: no rule is ever committed with the id of
/// a group the delete had already finished with (there is no foreign key on `alert_rules.group_id`).
/// `KEY SHARE` and not `SHARE`: a rename or a channel edit of the group (`UPDATE` of non-key
/// columns) does not wait for it.
async fn lock_alert_rule_group(
    tx: &tokio_postgres::Transaction<'_>,
    group_id: Uuid,
    cluster_id: Uuid,
) -> Result<bool, ApiError> {
    let group = tx
        .query_opt(
            "SELECT 1 FROM alert_rule_groups WHERE id = $1 AND cluster_id = $2 FOR KEY SHARE",
            &[&group_id, &cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to lock the alert rule group", err))?;
    Ok(group.is_some())
}

/// Reject a malformed `dimensionFilterJson` with a 400 (VEZHA-109), for the create and the
/// update route alike. A filter that does not parse used to be stored and then matched every
/// label set. The message is a fixed reason and never echoes the filter. On create it runs
/// before any lookup, so the in-memory and the database stores answer alike; on update it runs
/// after the 404 / 403 gates with the rest of the body checks (VEZHA-107 TL).
fn reject_malformed_dimension_filter(filter: Option<&str>) -> Result<(), ApiError> {
    match filter.map(alert_eval::validate_dimension_filter) {
        Some(Err(reason)) => Err(ApiError::bad_request(
            0x0005001F,
            format!("invalid dimensionFilterJson: it {reason}"),
        )),
        _ => Ok(()),
    }
}

// The audit rows of the writes of alert rules, rule groups and process favourites (VEZHA-106).
//
// Every successful write is ONE statement that also writes its audit row, the shape of
// `ACKNOWLEDGE_INCIDENT_SQL` (VEZHA-124): the write is a data-modifying CTE and the
// `audit_log` row reads FROM its `RETURNING`, so the row exists if and only if the write
// changed a row (nothing for a refusal, a 404, a lost race, an `ON CONFLICT DO NOTHING`
// duplicate). The pool shares one connection and runs no transactions, so a second statement
// could not give "exactly one row" atomically. Policy on audit failure, as for acknowledge: a
// failing audit insert fails the statement, so the caller gets the 500 of the write and
// nothing was written (a retry is safe); it is not counted in `audit_write_failures`.
//
// The row carries the cluster STORED on the written row (never the path's), the actor, the
// target id as `resource_id`, the client address (`extract_client_ip`, as acknowledge) and a
// fixed detail of at most 64 characters (`left(.., 64)`): the metric key of a rule, the name
// of a group or the display name of a favourite; never a channel config, a threshold, a
// filter, a command line pattern or the body. The action is free text in the column (no CHECK,
// no enum anywhere: the list route returns it verbatim, old rows are untouched), so the
// values are additive: `CreateAlertRule` (the fixture's), `UpdateAlertRule`,
// `DeleteAlertRule`, `CreateAlertRuleGroup`, `UpdateAlertRuleGroup`, `DeleteAlertRuleGroup`,
// `CreateProcessFavorite`, `DeleteProcessFavorite`.

/// `$1`..`$15` as the former INSERT, `$16` the client address (or NULL). Returns the number of
/// rows written (`1`).
const CREATE_ALERT_RULE_SQL: &str = "\
WITH ins AS ( \
  INSERT INTO alert_rules \
  (id, user_id, cluster_id, metric_key, dimension_filter_json, comparator, \
   warn_enabled, warn_threshold, crit_enabled, crit_threshold, \
   cooldown_seconds, channels_json, target_user_id, group_id, created_at) \
  VALUES ($1, $2, $3, $4, $5, $6, $7, ($8::TEXT)::NUMERIC, $9, \
          ($10::TEXT)::NUMERIC, $11, $12, $13, $14, $15) \
  RETURNING id, user_id, cluster_id, metric_key \
), audit AS ( \
  INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
  SELECT gen_random_uuid(), ins.cluster_id, ins.user_id, 'CreateAlertRule', 'AlertRule', ins.id, \
         jsonb_build_object('metric', left(ins.metric_key, 64)), $16::text \
  FROM ins \
  RETURNING id \
) \
SELECT count(*)::bigint AS written FROM audit";

/// The update of a rule: `$1` the rule, the SET list of the route's own parameters, then the
/// actor (`$actor_param`) and the client address (`$ip_param`). Written once the SET list is
/// not empty (an empty one writes nothing, so no row).
fn alert_rule_update_sql(set_clauses: &str, actor_param: u32, ip_param: u32) -> String {
    format!(
        "WITH upd AS ( \
           UPDATE alert_rules SET {set_clauses} WHERE id = $1 \
           RETURNING id, cluster_id, metric_key \
         ), audit AS ( \
           INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
           SELECT gen_random_uuid(), upd.cluster_id, ${actor_param}::uuid, 'UpdateAlertRule', 'AlertRule', upd.id, \
                  jsonb_build_object('metric', left(upd.metric_key, 64)), ${ip_param}::text \
           FROM upd \
           RETURNING id \
         ) \
         SELECT count(*)::bigint AS written FROM audit"
    )
}

/// `$1` the rule, `$2` the actor, `$3` the client address.
const DELETE_ALERT_RULE_SQL: &str = "\
WITH del AS ( \
  DELETE FROM alert_rules WHERE id = $1::uuid \
  RETURNING id, cluster_id, metric_key \
), audit AS ( \
  INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
  SELECT gen_random_uuid(), del.cluster_id, $2::uuid, 'DeleteAlertRule', 'AlertRule', del.id, \
         jsonb_build_object('metric', left(del.metric_key, 64)), $3::text \
  FROM del \
  RETURNING id \
) \
SELECT count(*)::bigint AS written FROM audit";

/// `$1`..`$6` the group (id, user, cluster, name, cooldown, channels), `$7` the client address.
const CREATE_ALERT_RULE_GROUP_SQL: &str = "\
WITH ins AS ( \
  INSERT INTO alert_rule_groups (id, user_id, cluster_id, name, cooldown_seconds, channels_json) \
  VALUES ($1, $2, $3, $4, $5, $6) \
  RETURNING id, user_id, cluster_id, name \
), audit AS ( \
  INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
  SELECT gen_random_uuid(), ins.cluster_id, ins.user_id, 'CreateAlertRuleGroup', 'AlertRuleGroup', ins.id, \
         jsonb_build_object('name', left(ins.name, 64)), $7::text \
  FROM ins \
  RETURNING id \
) \
SELECT count(*)::bigint AS written FROM audit";

/// `$1` the group, `$2` name, `$3` cooldown, `$4` set channels, `$5` channels, `$6` the actor,
/// `$7` the client address. Returns the updated group row (the audit row is written from it).
/// A body that changes nothing (no name, no cooldown, no channels key: the UPDATE then only
/// rewrites the row with its own values) is a no-op and writes no audit row, as an empty update
/// of a rule writes no statement at all.
const UPDATE_ALERT_RULE_GROUP_SQL: &str = "\
WITH upd AS ( \
  UPDATE alert_rule_groups SET \
      name = COALESCE($2, name), \
      cooldown_seconds = COALESCE($3, cooldown_seconds), \
      channels_json = CASE WHEN $4::BOOLEAN THEN $5::TEXT ELSE channels_json END \
  WHERE id = $1 \
  RETURNING id, user_id, cluster_id, name, cooldown_seconds, channels_json, created_at \
), audit AS ( \
  INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
  SELECT gen_random_uuid(), upd.cluster_id, $6::uuid, 'UpdateAlertRuleGroup', 'AlertRuleGroup', upd.id, \
         jsonb_build_object('name', left(upd.name, 64)), $7::text \
  FROM upd \
  WHERE $2::text IS NOT NULL OR $3::int IS NOT NULL OR $4::boolean \
  RETURNING id \
) \
SELECT id, user_id, cluster_id, name, cooldown_seconds, channels_json, created_at FROM upd";

/// `$1` the group, `$2` the actor, `$3` the client address.
const DELETE_ALERT_RULE_GROUP_SQL: &str = "\
WITH del AS ( \
  DELETE FROM alert_rule_groups WHERE id = $1::uuid \
  RETURNING id, cluster_id, name \
), audit AS ( \
  INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
  SELECT gen_random_uuid(), del.cluster_id, $2::uuid, 'DeleteAlertRuleGroup', 'AlertRuleGroup', del.id, \
         jsonb_build_object('name', left(del.name, 64)), $3::text \
  FROM del \
  RETURNING id \
) \
SELECT count(*)::bigint AS written FROM audit";

/// `$1`..`$5` the favourite (id, user, cluster, pattern, display name), `$6` the client
/// address. `ON CONFLICT DO NOTHING` inserts nothing for a duplicate and then writes no audit
/// row; the number of rows written (`0` or `1`) is the route's "was it inserted".
const CREATE_PROCESS_FAVORITE_SQL: &str = "\
WITH ins AS ( \
  INSERT INTO process_favorites (id, user_id, cluster_id, cmdline_pattern, display_name) \
  VALUES ($1, $2, $3, $4, $5) \
  ON CONFLICT DO NOTHING \
  RETURNING id, user_id, cluster_id, display_name \
), audit AS ( \
  INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
  SELECT gen_random_uuid(), ins.cluster_id, ins.user_id, 'CreateProcessFavorite', 'ProcessFavorite', ins.id, \
         jsonb_build_object('name', left(ins.display_name, 64)), $6::text \
  FROM ins \
  RETURNING id \
) \
SELECT count(*)::bigint AS written FROM ins";

/// `$1` the favourite, `$2` the actor, `$3` the client address.
const DELETE_PROCESS_FAVORITE_SQL: &str = "\
WITH del AS ( \
  DELETE FROM process_favorites WHERE id = $1::uuid \
  RETURNING id, cluster_id, display_name \
), audit AS ( \
  INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
  SELECT gen_random_uuid(), del.cluster_id, $2::uuid, 'DeleteProcessFavorite', 'ProcessFavorite', del.id, \
         jsonb_build_object('name', left(del.display_name, 64)), $3::text \
  FROM del \
  RETURNING id \
) \
SELECT count(*)::bigint AS written FROM audit";

async fn create_alert_rule(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
    Json(payload): Json<CreateAlertRuleRequest>,
) -> Result<(StatusCode, Json<AlertRuleResponse>), ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    // Before any lookup, so the in-memory and the database stores answer alike (VEZHA-107, VEZHA-109).
    reject_malformed_dimension_filter(payload.dimension_filter_json.as_deref())?;
    validate_alert_rule_input(&AlertRuleInput::for_create(&payload))?;
    validate_alert_rule_threshold_order(AlertThresholds::of_create(&payload), None)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let mut _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let cluster_row = client
        .query_opt(
            "SELECT id, owner_id, name, offline_threshold_seconds, created_at \
             FROM clusters WHERE id = $1",
            &[&cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to load cluster for alert rule", err))?;
    let Some(cluster_row) = cluster_row else {
        return Err(ApiError::not_found(0x00050001, "cluster not found"));
    };
    let cluster = cluster_from_row(&cluster_row);

    // VEZHA-105: creating needs Manager or higher; an outsider and a Viewer get the one answer
    let caller_rank = get_caller_cluster_role_db(client, cluster.id, &auth).await?;
    if !caller_may_create_cluster_objects(caller_rank) {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster.id),
            CLUSTER_OBJECT_CREATE_MIN_ROLE,
            role_label(caller_rank),
            0x00050002,
            "cluster access denied",
        ));
    }

    ensure_legacy_user_row(client, auth.user_id).await?;
    let target_user_id = payload
        .target_user_id
        .as_deref()
        .map(parse_uuid)
        .transpose()?;
    let group_id = payload.group_id.as_deref().map(parse_uuid).transpose()?;
    check_alert_rule_references_db(client, cluster_id, group_id, target_user_id).await?;
    let rule = AlertRule {
        id: Uuid::new_v4(),
        user_id: auth.user_id,
        cluster_id,
        metric_key: payload.metric_key,
        dimension_filter_json: payload.dimension_filter_json,
        comparator: payload.comparator,
        warn_enabled: payload.warn_enabled,
        warn_threshold: payload.warn_threshold.unwrap_or(0),
        crit_enabled: payload.crit_enabled,
        crit_threshold: payload.crit_threshold.unwrap_or(0),
        cooldown_seconds: payload.cooldown_seconds.unwrap_or(300),
        channels_json: payload.channels_json,
        target_user_id,
        group_id,
        created_at: datetime::now(),
    };
    let warn_threshold_text = rule.warn_threshold.to_string();
    let crit_threshold_text = rule.crit_threshold.to_string();

    let client_ip = extract_client_ip(&headers);
    // VEZHA-33 D1 QA fix (finding 1): the group the rule names is locked (FOR KEY SHARE) in the
    // transaction of the INSERT, and the group delete takes the row FOR UPDATE before it detaches
    // the rules: a delete that commits first is seen here (the group is gone: the one refusal of
    // an unknown group), a delete that comes later waits for this commit and detaches the new rule.
    let tx = _pool_guard
        .begin()
        .await
        .map_err(|err| db_error("failed to begin the alert rule create", err))?;
    if let Some(group_id) = rule.group_id {
        // VEZHA-33 D1 TL-notes (finding 1): cluster first, then group (the order of a cluster delete)
        if !lock_alert_rule_cluster(&tx, cluster_id).await? {
            let _ = tx.rollback().await;
            return Err(ApiError::not_found(0x00050001, "cluster not found"));
        }
        if !lock_alert_rule_group(&tx, group_id, cluster_id).await? {
            let _ = tx.rollback().await;
            return Err(alert_rule_group_refusal());
        }
    }
    tx.execute(
        CREATE_ALERT_RULE_SQL,
        &[
            &rule.id,
            &rule.user_id,
            &rule.cluster_id,
            &rule.metric_key,
            &rule.dimension_filter_json,
            &rule.comparator,
            &rule.warn_enabled,
            &warn_threshold_text,
            &rule.crit_enabled,
            &crit_threshold_text,
            &rule.cooldown_seconds,
            &rule.channels_json,
            &rule.target_user_id,
            &rule.group_id,
            &rule.created_at,
            &client_ip,
        ],
    )
    .await
    .map_err(|err| db_error("failed to create alert rule", err))?;
    tx.commit()
        .await
        .map_err(|err| db_error("failed to commit the alert rule create", err))?;
    // the evaluator of this node sees the new rule at once (VEZHA-114)
    // (VEZHA-33 S1, step (f): the connection is given back before the NATS publish)
    drop(_pool_guard);
    alert_eval::announce_rules_changed(state.nats_client.as_ref(), rule.cluster_id).await;

    let response = alert_rule_to_response(&rule);
    Ok((StatusCode::CREATED, Json(response)))
}

async fn list_my_alert_rules(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<AlertRuleResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let rows = client
        .query(
            "SELECT * FROM alert_rules WHERE user_id = $1 ORDER BY created_at ASC",
            &[&auth.user_id],
        )
        .await
        .map_err(|err| db_error("failed to list alert rules", err))?;

    let rules = rows
        .iter()
        .map(alert_rule_from_row)
        .map(|rule| alert_rule_to_response(&rule))
        .collect();
    Ok(Json(rules))
}

/// The row the answer of `update_alert_rule` is built from: on the transaction of the UPDATE when
/// the request wrote, on the pool's connection when it did not (one statement either way).
async fn load_updated_alert_rule_row(
    client: &impl tokio_postgres::GenericClient,
    rule_id: Uuid,
) -> Result<tokio_postgres::Row, ApiError> {
    client
        .query_one("SELECT * FROM alert_rules WHERE id = $1", &[&rule_id])
        .await
        .map_err(|err| db_error("failed to load updated alert rule", err))
}

async fn update_alert_rule(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, rule_id)): AxumPath<(String, String)>,
    Json(payload): Json<UpdateAlertRuleRequest>,
) -> Result<Json<AlertRuleResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let rule_id = parse_uuid(&rule_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let mut _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let existing = client
        .query_opt("SELECT * FROM alert_rules WHERE id = $1", &[&rule_id])
        .await
        .map_err(|err| db_error("failed to load alert rule", err))?;
    let Some(existing) = existing else {
        return Err(ApiError::not_found(0x00050005, "alert rule not found"));
    };
    let existing_rule = alert_rule_from_row(&existing);
    // VEZHA-121: a rule of another cluster is an unknown id of this one
    require_object_in_path_cluster(&cluster_id, existing_rule.cluster_id, || {
        ApiError::not_found(0x00050005, "alert rule not found")
    })?;

    // VEZHA-125: the one ownership rule of rules, groups and favorites
    require_may_modify_cluster_object_db(
        client,
        existing_rule.cluster_id,
        existing_rule.user_id,
        &auth,
        || {
            ApiError::forbidden(
                codes::ERR_ALERT_RULE_UPDATE_DENIED,
                "alert rule update denied",
            )
        },
    )
    .await?;
    // After the access check, on the request merged with the stored flags; nothing is
    // written before it passes (VEZHA-107).
    validate_alert_rule_update(&payload, &existing_rule)?;
    // The references of the request, against the cluster the STORED rule belongs to
    // (VEZHA-108); nothing is written before they pass. A groupId that is the one the rule
    // already stores is not looked at: the edit form re-sends it, and a rule stored before
    // the check (a foreign or dangling group) would otherwise never be editable again.
    // A `null` clears and has nothing to check; a new non-empty value is checked as on create.
    let (group_change, target_change) = parse_alert_rule_update_references(&payload)?;
    let group_to_check = group_change
        .flatten()
        .filter(|group| existing_rule.group_id != Some(*group));
    check_alert_rule_references_db(
        client,
        existing_rule.cluster_id,
        group_to_check,
        target_change.flatten(),
    )
    .await?;

    let mut set_clauses = Vec::new();
    let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> =
        vec![Box::new(rule_id)];
    let mut idx = 2u32;

    if let Some(ref v) = payload.metric_key {
        set_clauses.push(format!("metric_key = ${idx}"));
        params.push(Box::new(v.clone()));
        idx += 1;
    }
    if let Some(ref v) = payload.dimension_filter_json {
        set_clauses.push(format!("dimension_filter_json = ${idx}"));
        params.push(Box::new(v.clone()));
        idx += 1;
    }
    if let Some(ref v) = payload.comparator {
        set_clauses.push(format!("comparator = ${idx}"));
        params.push(Box::new(v.clone()));
        idx += 1;
    }
    if let Some(v) = payload.warn_enabled {
        set_clauses.push(format!("warn_enabled = ${idx}"));
        params.push(Box::new(v));
        idx += 1;
    }
    if let Some(v) = payload.warn_threshold {
        set_clauses.push(format!("warn_threshold = (${idx}::TEXT)::NUMERIC"));
        params.push(Box::new(v.to_string()));
        idx += 1;
    }
    if let Some(v) = payload.crit_enabled {
        set_clauses.push(format!("crit_enabled = ${idx}"));
        params.push(Box::new(v));
        idx += 1;
    }
    if let Some(v) = payload.crit_threshold {
        set_clauses.push(format!("crit_threshold = (${idx}::TEXT)::NUMERIC"));
        params.push(Box::new(v.to_string()));
        idx += 1;
    }
    if let Some(v) = payload.cooldown_seconds {
        set_clauses.push(format!("cooldown_seconds = ${idx}"));
        params.push(Box::new(v));
        idx += 1;
    }
    // Absent keeps the column; an explicit null (or a blank channelsJson) writes NULL
    // (VEZHA-119); a value is bound.
    match channels_json_change(payload.channels_json.clone()) {
        Some(Some(v)) => {
            set_clauses.push(format!("channels_json = ${idx}"));
            params.push(Box::new(v));
            idx += 1;
        }
        Some(None) => set_clauses.push("channels_json = NULL".to_string()),
        None => {}
    }
    match group_change {
        // The group the rule already stores is re-sent by the edit form. It is not written
        // again: `group_id = group_id` keeps whatever the row holds when the statement runs, so
        // a group delete that detached the rule meanwhile is not undone (VEZHA-33 D1 QA, finding 1).
        Some(Some(gid)) if existing_rule.group_id == Some(gid) => {
            set_clauses.push("group_id = group_id".to_string());
        }
        Some(Some(gid)) => {
            set_clauses.push(format!("group_id = ${idx}"));
            params.push(Box::new(gid));
            idx += 1;
        }
        Some(None) => set_clauses.push("group_id = NULL".to_string()),
        None => {}
    }
    match target_change {
        Some(Some(target)) => {
            set_clauses.push(format!("target_user_id = ${idx}"));
            params.push(Box::new(target));
            idx += 1;
        }
        Some(None) => set_clauses.push("target_user_id = NULL".to_string()),
        None => {}
    }
    let wrote = !set_clauses.is_empty();
    // The row the answer is built from. When the request writes, it is read back INSIDE the
    // transaction of the UPDATE (VEZHA-33 wave A follow-up): a cluster delete that waited for
    // the commit can cascade the rule away before a read after the commit, and the committed
    // update would answer 500 "failed to load updated alert rule". The row lock of the UPDATE
    // holds that delete off until the commit, so the read sees the row the update wrote.
    let updated_row = if wrote {
        // VEZHA-106: the update and its audit row are one statement (`alert_rule_update_sql`)
        params.push(Box::new(auth.user_id));
        params.push(Box::new(extract_client_ip(&headers)));
        let sql = alert_rule_update_sql(&set_clauses.join(", "), idx, idx + 1);
        let param_refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();
        // VEZHA-33 D1 QA fix (finding 1): a NEW group is locked (FOR KEY SHARE) in the transaction
        // of the UPDATE, as the create does (`lock_alert_rule_group`).
        let tx = _pool_guard
            .begin()
            .await
            .map_err(|err| db_error("failed to begin the alert rule update", err))?;
        if let Some(group_id) = group_to_check {
            // VEZHA-33 D1 TL-notes (finding 1): cluster first, then group (the order of a cluster delete)
            if !lock_alert_rule_cluster(&tx, existing_rule.cluster_id).await? {
                let _ = tx.rollback().await;
                return Err(ApiError::not_found(0x00050001, "cluster not found"));
            }
            if !lock_alert_rule_group(&tx, group_id, existing_rule.cluster_id).await? {
                let _ = tx.rollback().await;
                return Err(alert_rule_group_refusal());
            }
        }
        tx.execute(&sql, &param_refs)
            .await
            .map_err(|err| db_error("failed to update alert rule", err))?;
        let row = load_updated_alert_rule_row(&*tx, rule_id).await?;
        tx.commit()
            .await
            .map_err(|err| db_error("failed to commit the alert rule update", err))?;
        row
    } else {
        load_updated_alert_rule_row(&*_pool_guard, rule_id).await?
    };
    let updated_rule = alert_rule_from_row(&updated_row);

    // VEZHA-33 D1 QA fix (finding 2): the connection is given back BEFORE the NATS publish. An edit, a disable or an enable is
    // seen by the evaluator of this node at once (VEZHA-114); the cluster is the one the STORED
    // rule belongs to.
    drop(_pool_guard);
    if wrote {
        alert_eval::announce_rules_changed(state.nats_client.as_ref(), existing_rule.cluster_id)
            .await;
    }

    Ok(Json(alert_rule_to_response(&updated_rule)))
}

async fn delete_alert_rule(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, rule_id)): AxumPath<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let rule_id = parse_uuid(&rule_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let owner_row = client
        .query_opt(
            "SELECT user_id, cluster_id FROM alert_rules WHERE id = $1",
            &[&rule_id],
        )
        .await
        .map_err(|err| db_error("failed to load alert rule owner", err))?
        .ok_or_else(|| ApiError::not_found(0x00050009, "alert rule not found"))?;
    let owner_id: Uuid = owner_row.get("user_id");
    let rule_cluster: Uuid = owner_row.get("cluster_id");
    // VEZHA-121: a rule of another cluster is an unknown id of this one
    require_object_in_path_cluster(&cluster_id, rule_cluster, || {
        ApiError::not_found(0x00050009, "alert rule not found")
    })?;

    // VEZHA-125: the one ownership rule of rules, groups and favorites
    require_may_modify_cluster_object_db(client, rule_cluster, owner_id, &auth, || {
        ApiError::forbidden(0x0005000A, "alert rule delete denied")
    })
    .await?;

    // VEZHA-106: the delete and its audit row are one statement
    client
        .execute(
            DELETE_ALERT_RULE_SQL,
            &[&rule_id, &auth.user_id, &extract_client_ip(&headers)],
        )
        .await
        .map_err(|err| db_error("failed to delete alert rule", err))?;
    // the evaluator of this node stops using the rule at once (VEZHA-114)
    // (VEZHA-33 S1, step (f): the connection is given back before the NATS publish)
    drop(_pool_guard);
    alert_eval::announce_rules_changed(state.nats_client.as_ref(), rule_cluster).await;

    Ok(StatusCode::NO_CONTENT)
}

async fn list_alert_rules_by_cluster(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<Json<Vec<AlertRuleResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let cluster_row = client
        .query_opt(
            "SELECT id, owner_id, name, offline_threshold_seconds, created_at \
             FROM clusters WHERE id = $1",
            &[&cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to load cluster for alert rules", err))?;
    let Some(cluster_row) = cluster_row else {
        return Err(ApiError::not_found(0x0005000D, "cluster not found"));
    };
    let cluster = cluster_from_row(&cluster_row);

    let has_access = has_cluster_access_db(client, cluster.id, cluster.owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x0005000E, "cluster access denied"));
    }

    let rows = client
        .query(
            "SELECT * FROM alert_rules WHERE cluster_id = $1 ORDER BY created_at ASC",
            &[&cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to list cluster alert rules", err))?;

    let rules = rows
        .iter()
        .map(alert_rule_from_row)
        .map(|rule| alert_rule_to_response(&rule))
        .collect();
    Ok(Json(rules))
}

async fn list_incidents_by_cluster(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
    Query(query): Query<IncidentListQuery>,
) -> Result<Json<IncidentListResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    let window = pagination::page_window(
        query.page,
        query.page_size,
        20,
        pagination::INCIDENT_MAX_PAGE_SIZE,
    );
    let (page, page_size, offset) = (window.page, window.page_size, window.offset);

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let cluster_row = client
        .query_opt(
            "SELECT id, owner_id, name, offline_threshold_seconds, created_at \
             FROM clusters WHERE id = $1",
            &[&cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to load cluster for incidents", err))?;
    let Some(cluster_row) = cluster_row else {
        return Err(ApiError::not_found(0x00040001, "cluster not found"));
    };
    let cluster = cluster_from_row(&cluster_row);

    let role = get_member_role_db(client, cluster.id, cluster.owner_id, &auth)
        .await?
        .ok_or_else(|| ApiError::forbidden(0x00040002, "cluster access denied"))?;

    // Role-based filtering (VEZHA-123: ONE predicate, shared with the by-id reads):
    // Viewer: only global incidents
    // Manager: global + incidents of the rules (or rule groups) that target them (VEZHA-122)
    // Admin/Owner: all
    let visibility = incident_visibility::IncidentVisibility::for_role(role.as_str(), auth.user_id);
    let filter = visibility.condition(2);
    let bound_user = visibility.bound_user();
    let mut filter_params: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = vec![&cluster_id];
    if let Some(ref user_id) = bound_user {
        filter_params.push(user_id);
    }
    let count_sql = format!(
        "SELECT COUNT(*)::BIGINT AS total FROM incidents \
         WHERE cluster_id = $1 AND {filter}"
    );
    let t = client
        .query_one(count_sql.as_str(), &filter_params)
        .await
        .map_err(|err| db_error("count incidents", err))?;
    let total = t.get::<_, i64>("total");
    let list_sql = format!(
        "{INCIDENT_WITH_SERVER_NAME_SQL} WHERE cluster_id = $1 AND {filter} \
         ORDER BY created_at DESC LIMIT ${} OFFSET ${}",
        filter_params.len() + 1,
        filter_params.len() + 2
    );
    let mut list_params = filter_params.clone();
    list_params.push(&page_size);
    list_params.push(&offset);
    let rows = client
        .query(list_sql.as_str(), &list_params)
        .await
        .map_err(|err| db_error("list incidents", err))?;

    // VEZHA-120: the server name comes with the row (`INCIDENT_WITH_SERVER_NAME_SQL`), as on
    // the by-id read and the acknowledge answer
    let items: Vec<IncidentResponse> = rows.iter().map(incident_response_from_row).collect();

    Ok(Json(IncidentListResponse {
        total,
        page,
        page_size,
        items,
    }))
}

async fn get_incident(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, incident_id)): AxumPath<(String, String)>,
) -> Result<Json<IncidentResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let incident_id = parse_uuid(&incident_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let incident_row = client
        .query_opt(
            format!("{INCIDENT_WITH_SERVER_NAME_SQL} WHERE id = $1").as_str(),
            &[&incident_id],
        )
        .await
        .map_err(|err| db_error("failed to load incident", err))?;
    let Some(incident_row) = incident_row else {
        return Err(incident_visibility::incident_not_found(0x00040005));
    };
    let incident = incident_from_row(&incident_row);
    // VEZHA-121: an incident of another cluster is an unknown id of this one
    require_object_in_path_cluster(&cluster_id, incident.cluster_id, || {
        incident_visibility::incident_not_found(0x00040005)
    })?;

    let cluster_row = client
        .query_opt(
            "SELECT id, owner_id, name, offline_threshold_seconds, created_at \
             FROM clusters WHERE id = $1",
            &[&incident.cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to load incident cluster", err))?;
    let Some(cluster_row) = cluster_row else {
        return Err(ApiError::not_found(
            0x00040006,
            "incident cluster not found",
        ));
    };
    let cluster = cluster_from_row(&cluster_row);

    let has_access = has_cluster_access_db(client, cluster.id, cluster.owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x00040007, "incident access denied"));
    }
    // VEZHA-123: what the list hides from this caller does not exist for them either
    incident_visibility::ensure_incident_visible(
        client,
        &incident,
        cluster.owner_id,
        &auth,
        0x00040005,
        0x00040007,
    )
    .await?;

    Ok(Json(incident_response_from_row(&incident_row)))
}

async fn get_incident_events(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, incident_id)): AxumPath<(String, String)>,
) -> Result<Json<Vec<IncidentEventResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let incident_id = parse_uuid(&incident_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let incident_row = client
        .query_opt("SELECT * FROM incidents WHERE id = $1", &[&incident_id])
        .await
        .map_err(|err| db_error("failed to load incident for events", err))?;
    let Some(incident_row) = incident_row else {
        return Err(incident_visibility::incident_not_found(0x0004000B));
    };
    let incident = incident_from_row(&incident_row);
    // VEZHA-121: an incident of another cluster is an unknown id of this one
    require_object_in_path_cluster(&cluster_id, incident.cluster_id, || {
        incident_visibility::incident_not_found(0x0004000B)
    })?;

    let cluster_row = client
        .query_opt(
            "SELECT id, owner_id, name, offline_threshold_seconds, created_at \
             FROM clusters WHERE id = $1",
            &[&incident.cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to load incident cluster for events", err))?;
    let Some(cluster_row) = cluster_row else {
        return Err(ApiError::not_found(
            0x0004000C,
            "incident cluster not found",
        ));
    };
    let cluster = cluster_from_row(&cluster_row);

    let has_access = has_cluster_access_db(client, cluster.id, cluster.owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x0004000D, "incident access denied"));
    }
    // VEZHA-123: what the list hides from this caller does not exist for them either
    incident_visibility::ensure_incident_visible(
        client,
        &incident,
        cluster.owner_id,
        &auth,
        0x0004000B,
        0x0004000D,
    )
    .await?;

    let event_rows = client
        .query(
            "SELECT id, event_type, message, created_at FROM incident_events \
             WHERE incident_id = $1 ORDER BY created_at ASC",
            &[&incident_id],
        )
        .await
        .map_err(|err| db_error("failed to list incident events", err))?;

    let events: Vec<IncidentEventResponse> = event_rows
        .iter()
        .map(|row| IncidentEventResponse {
            id: row.get::<_, Uuid>("id").to_string(),
            event_type: row.get("event_type"),
            message: row.get("message"),
            created_at: to_rfc3339(row.get("created_at")),
        })
        .collect();

    Ok(Json(events))
}

async fn get_incident_metric_snapshots(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, incident_id)): AxumPath<(String, String)>,
) -> Result<Json<Vec<IncidentMetricSnapshotResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let incident_id = parse_uuid(&incident_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;

    let incident_row = client
        .query_opt("SELECT * FROM incidents WHERE id = $1", &[&incident_id])
        .await
        .map_err(|e| db_error("load incident for metrics", e))?;
    let Some(incident_row) = incident_row else {
        return Err(incident_visibility::incident_not_found(0x00040012));
    };
    let incident = incident_from_row(&incident_row);
    // VEZHA-121: an incident of another cluster is an unknown id of this one
    require_object_in_path_cluster(&cluster_id, incident.cluster_id, || {
        incident_visibility::incident_not_found(0x00040012)
    })?;

    let cluster_row = client
        .query_opt(
            "SELECT id, owner_id, name, offline_threshold_seconds, \
             created_at FROM clusters WHERE id = $1",
            &[&incident.cluster_id],
        )
        .await
        .map_err(|e| db_error("load cluster for metrics", e))?;
    let Some(cluster_row) = cluster_row else {
        return Err(ApiError::not_found(0x00040013, "cluster not found"));
    };
    let cluster = cluster_from_row(&cluster_row);

    let has_access = has_cluster_access_db(client, cluster.id, cluster.owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x00040014, "incident access denied"));
    }
    // VEZHA-123: what the list hides from this caller does not exist for them either
    incident_visibility::ensure_incident_visible(
        client,
        &incident,
        cluster.owner_id,
        &auth,
        0x00040012,
        0x00040014,
    )
    .await?;

    // Determine cooldown from the alert rule that triggered this incident
    let cooldown_seconds: i64 = {
        let mut cd = 300i64; // default 5 minutes
        if let Some(ref meta_str) = incident.metadata_json {
            if let Ok(meta) = serde_json::from_str::<serde_json::Value>(meta_str) {
                if let Some(rule_id_str) = meta.get("rule_id").and_then(|v| v.as_str()) {
                    if let Ok(rule_uuid) = rule_id_str.parse::<Uuid>() {
                        if let Ok(Some(rule_row)) = client
                            .query_opt(
                                "SELECT cooldown_seconds FROM alert_rules WHERE id = $1",
                                &[&rule_uuid],
                            )
                            .await
                        {
                            cd = rule_row.get::<_, i32>("cooldown_seconds") as i64;
                        }
                    }
                }
            }
        }
        cd.max(60)
    };

    let half_cooldown_seconds = cooldown_seconds / 2;
    let range_from = incident
        .started_at
        .map(|t| datetime::minus_seconds(t, half_cooldown_seconds))
        .unwrap_or_else(|| datetime::minus_seconds(incident.created_at, half_cooldown_seconds));
    let range_to = incident
        .ended_at
        .map(|t| datetime::plus_seconds(t, half_cooldown_seconds))
        .unwrap_or_else(datetime::now);

    // VEZHA-33 (T-ALERT): the business connection is given back BEFORE the metrics pool is asked
    // for one (a pool of four, shared with the ingest): a handler that held a business connection
    // while it waited for a metrics one could starve both pools. The fallback below takes a
    // business connection again, only when it is needed.
    drop(_pool_guard);

    // Try querying metrics_db for the expanded time range
    let server_id_str = incident.server_id.map(|id| id.to_string());
    let mut snapshots: Vec<IncidentMetricSnapshotResponse> = Vec::new();

    // Extract the metric_key from metadata for filtering
    let metric_key: Option<String> = incident
        .metadata_json
        .as_deref()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
        .and_then(|meta| {
            meta.get("metric_key")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        });

    if let (Some(met_pool), Some(sid), Some(mk)) = (&state.metrics_db, &server_id_str, &metric_key)
    {
        if let Ok(met_client) = met_pool.get().await {
            let rows = met_client
                .query(
                    "SELECT metric_key, labels_json, metric_value, recorded_at \
                     FROM metric_samples \
                     WHERE server_id = $1 AND metric_key = $2 \
                       AND recorded_at >= $3 AND recorded_at <= $4 \
                     ORDER BY recorded_at ASC",
                    &[sid, mk, &range_from, &range_to],
                )
                .await;
            if let Ok(rows) = rows {
                snapshots = rows
                    .iter()
                    .map(|row| IncidentMetricSnapshotResponse {
                        metric_key: row.get("metric_key"),
                        labels_json: row.get("labels_json"),
                        metric_value: row.get("metric_value"),
                        recorded_at: to_rfc3339(row.get("recorded_at")),
                    })
                    .collect();
            }
        }
    }

    // Fallback to incident_metric_snapshots if metrics_db query returned nothing
    if snapshots.is_empty() {
        let _pool_guard = pool.get().await?;
        let client: &tokio_postgres::Client = &_pool_guard;
        let rows = client
            .query(
                "SELECT metric_key, labels_json, metric_value, \
                 recorded_at FROM incident_metric_snapshots \
                 WHERE incident_id = $1 ORDER BY recorded_at ASC",
                &[&incident_id],
            )
            .await
            .map_err(|e| db_error("list metric snapshots", e))?;

        snapshots = rows
            .iter()
            .map(|row| IncidentMetricSnapshotResponse {
                metric_key: row.get("metric_key"),
                labels_json: row.get("labels_json"),
                metric_value: row.get("metric_value"),
                recorded_at: to_rfc3339(row.get("recorded_at")),
            })
            .collect();
    }

    Ok(Json(snapshots))
}

/// The statement of `acknowledge_incident` (VEZHA-124). Parameters: `$1` incident, `$2` its
/// cluster, `$3` the acknowledging user, `$4` the trusted client address of the audit row (or
/// NULL).
///
/// ONE statement, so the acknowledgement and what records it are one atomic unit without a
/// transaction (the pool's single connection is shared by every task, a `BEGIN` on it would
/// capture their statements; the precedents are `ISSUE_LICENSE_SQL` and `redeem_join_otp_sql`):
///
/// * `acked` is the guarded UPDATE: it changes the row only while `acknowledged_at IS NULL`, so
///   a second acknowledge (sequential, or a parallel session that waited on the row lock and
///   re-checks the guard after the first commit) changes nothing and the first acknowledger and
///   time stay.
/// * `event` (the incident event of the kind `Acknowledged`, the evaluator's naming:
///   `AlertTriggered`, `GroupAlertTriggered`, `AutoResolved`; the message names the user, as the
///   incident's own `acknowledgedBy` does) and `audit` (the `AcknowledgeIncident` row the route
///   always wrote) read FROM `acked`, so they are written if and only if the UPDATE changed a
///   row: exactly once per incident, whatever the number of calls or sessions.
///
/// It returns one row, `changed` (1 for the call that acknowledged, 0 for every other). The
/// answer of the route is the incident re-read by a following statement (a statement does not
/// see its own writes, and a call that lost a race must see the winner's).
const ACKNOWLEDGE_INCIDENT_SQL: &str = "\
WITH acked AS ( \
  UPDATE incidents SET acknowledged_at = NOW(), acknowledged_by = $3::uuid \
  WHERE id = $1::uuid AND cluster_id = $2::uuid AND acknowledged_at IS NULL \
  RETURNING id \
), event AS ( \
  INSERT INTO incident_events (id, incident_id, event_type, message) \
  SELECT gen_random_uuid(), acked.id, 'Acknowledged', 'Acknowledged by ' || $3::uuid::text \
  FROM acked \
  RETURNING id \
), audit AS ( \
  INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
  SELECT gen_random_uuid(), $2::uuid, $3::uuid, 'AcknowledgeIncident', 'Incident', acked.id, \
         NULL, $4::text \
  FROM acked \
  RETURNING id \
) \
SELECT count(*)::bigint AS changed FROM acked";

async fn acknowledge_incident(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, incident_id)): AxumPath<(String, String)>,
) -> Result<Json<IncidentResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    let incident_id = parse_uuid(&incident_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;

    let cluster_row = client
        .query_opt(
            "SELECT id, owner_id, name, offline_threshold_seconds, created_at \
             FROM clusters WHERE id = $1",
            &[&cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to load cluster", err))?;
    let Some(cluster_row) = cluster_row else {
        return Err(ApiError::not_found(0x00040016, "cluster not found"));
    };
    let cluster = cluster_from_row(&cluster_row);

    let role = get_member_role_db(client, cluster.id, cluster.owner_id, &auth)
        .await?
        .ok_or_else(|| ApiError::forbidden(0x00040017, "cluster access denied"))?;

    // Load the incident
    let incident_row = client
        .query_opt(
            "SELECT * FROM incidents WHERE id = $1 AND cluster_id = $2",
            &[&incident_id, &cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to load incident", err))?;
    let Some(incident_row) = incident_row else {
        return Err(ApiError::not_found(0x00040018, "incident not found"));
    };
    let incident = incident_from_row(&incident_row);

    // Check acknowledge permissions:
    // Admin can acknowledge any incident
    // Manager can only acknowledge incidents that are not global
    // (i.e. their own server incidents based on target_user_id rules)
    // Viewer cannot acknowledge
    match role.as_str() {
        "Viewer" => {
            return Err(refuse_role(
                &auth,
                GateResource::Cluster(cluster_id),
                "Manager",
                "Viewer",
                0x00040019,
                "viewers cannot acknowledge incidents",
            ));
        }
        "Manager" if incident.is_global => {
            return Err(refuse_role(
                &auth,
                GateResource::Cluster(cluster_id),
                "Admin",
                "Manager",
                0x0004001A,
                "managers cannot acknowledge global incidents",
            ));
        }
        _ => {}
    }

    // VEZHA-124: what the list hides from this caller does not exist for them either (the
    // role gates above answer first, as on the by-id reads)
    incident_visibility::ensure_incident_visible(
        client,
        &incident,
        cluster.owner_id,
        &auth,
        0x00040018,
        0x00040017,
    )
    .await?;

    // VEZHA-124: the acknowledgement, its incident event and its audit row are ONE statement
    // that writes the event and the row only if it changed the incident: a second acknowledge
    // (or a parallel one) changes and records nothing
    let ip = extract_client_ip(&headers);
    client
        .query_one(
            ACKNOWLEDGE_INCIDENT_SQL,
            &[&incident_id, &cluster_id, &auth.user_id, &ip],
        )
        .await
        .map_err(|err| db_error("failed to acknowledge incident", err))?;

    // Re-read the incident (the statement does not see its own writes; a call that lost a race
    // reads the winner's acknowledgement)
    let updated_row = client
        .query_one(
            format!("{INCIDENT_WITH_SERVER_NAME_SQL} WHERE id = $1").as_str(),
            &[&incident_id],
        )
        .await
        .map_err(|err| db_error("failed to reload incident", err))?;

    // VEZHA-120: the same server name as the list and the by-id read (one select)
    Ok(Json(incident_response_from_row(&updated_row)))
}

/// VEZHA-75: the servers of cluster `$1` that count as online with offline threshold `$2`
/// (seconds): not platform-paused and seen (`servers.last_seen_at`, written by the agent hello and
/// by the presence refresh of a live stream, in whichever process holds the stream) within the
/// threshold.
const ONLINE_SERVERS_SQL: &str = "SELECT COUNT(*)::BIGINT AS online_servers FROM servers \
     WHERE cluster_id = $1 AND NOT platform_paused \
     AND last_seen_at > NOW() - make_interval(secs => $2)";

async fn get_cluster_stats(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<Json<ClusterStatsResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;

    let cluster_row = client
        .query_opt(
            "SELECT id, owner_id, name, offline_threshold_seconds, created_at \
             FROM clusters WHERE id = $1",
            &[&cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to load cluster for stats", err))?;
    let Some(cluster_row) = cluster_row else {
        return Err(ApiError::not_found(0x0004001C, "cluster not found"));
    };
    let cluster = cluster_from_row(&cluster_row);

    let has_access = has_cluster_access_db(client, cluster.id, cluster.owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x0004001D, "cluster access denied"));
    }

    let stats_row = client
        .query_one(
            "SELECT \
                 (SELECT COUNT(*) FROM servers WHERE cluster_id = $1)::BIGINT AS total_servers, \
                 (SELECT COUNT(*) FROM incidents WHERE cluster_id = $1 \
                  AND ended_at IS NULL AND acknowledged_at IS NULL)::BIGINT \
                  AS unacknowledged_incidents, \
                 (SELECT COUNT(*) FROM incidents WHERE cluster_id = $1 \
                  AND ended_at IS NULL)::BIGINT \
                  AS active_incidents",
            &[&cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to load cluster stats", err))?;

    // VEZHA-75: `onlineServers` has ONE definition that looks neither at the metrics database nor
    // at THIS process's agent hub: online = not platform-paused AND `servers.last_seen_at` newer
    // than the cluster's own `offline_threshold_seconds` (what the old fallback used; the agent
    // hello and the presence refresh of the stream, every 30 s, keep the column fresh). The hub is
    // per process: in production the agents connect to the ingress mode while this route is served
    // by the business API, whose hub is empty, so a hub check counted 0 for every cluster.
    let online_row = client
        .query_one(
            ONLINE_SERVERS_SQL,
            &[&cluster_id, &f64::from(cluster.offline_threshold_seconds)],
        )
        .await
        .map_err(|err| db_error("failed to count online servers", err))?;
    let online_count: i64 = online_row.get("online_servers");

    Ok(Json(ClusterStatsResponse {
        total_servers: stats_row.get("total_servers"),
        online_servers: online_count,
        unacknowledged_incidents: stats_row.get("unacknowledged_incidents"),
        active_incidents: stats_row.get("active_incidents"),
    }))
}

/// What `insert_notification_channel` did.
enum ChannelInsert {
    Created,
    /// The user already has `EMAIL_UNVERIFIED_CHANNELS_PER_USER` unverified Email channels (VEZHA-201);
    /// nothing was stored.
    CapReached,
}

/// Stores a new notification channel, unless it is an Email channel and its user already has
/// `EMAIL_UNVERIFIED_CHANNELS_PER_USER` unverified Email channels (verified channels and other
/// types are not counted).
///
/// The column set follows the table the database really has (a `config_json` or a `config` column,
/// with or without `created_at`, `verified` and (VEZHA-117) `display_name`), as before VEZHA-201.
///
/// Check and insert are ONE statement (`INSERT ... SELECT ... WHERE count < N`) in a transaction
/// that first takes the user's advisory lock (VEZHA-33 D1; before it, a second statement counted
/// again after the insert and took the new row back when the count was above N). Two creates for one
/// user, on any connection of any replica, serialise on the lock, and the second one's statement
/// starts (and takes its snapshot) after the first one committed: exactly N channels are admitted
/// however many requests arrive together, no row above N is ever visible, and nobody is turned
/// away that fits under the cap. Creates for different users do not wait for each other.
async fn insert_notification_channel(
    conn: &mut pg_pool::PgConn,
    channel: &NotificationChannel,
) -> Result<ChannelInsert, ApiError> {
    let client: &tokio_postgres::Client = conn;
    let has_created_at = column_exists(client, "notification_channels", "created_at").await?;
    let has_verified = column_exists(client, "notification_channels", "verified").await?;
    let has_display_name = column_exists(client, "notification_channels", "display_name").await?;
    let (config_column, config_value) =
        if column_exists(client, "notification_channels", "config_json").await? {
            ("config_json", "$4::text")
        } else if column_exists(client, "notification_channels", "config").await? {
            ("config", "($4::text)::jsonb")
        } else {
            return Err(ApiError::internal(
                0x00060004,
                "notification_channels table is missing config/config_json column",
            ));
        };

    let unverified = false;
    let cap = EMAIL_UNVERIFIED_CHANNELS_PER_USER;
    let mut columns = vec!["id", "user_id", "type", config_column];
    let mut values = vec![
        "$1::uuid".to_string(),
        "$2::uuid".to_string(),
        "$3::text".to_string(),
        config_value.to_string(),
    ];
    let mut params: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = vec![
        &channel.id,
        &channel.user_id,
        &channel.channel_type,
        &channel.config_json,
    ];
    if has_verified {
        columns.push("verified");
        params.push(&unverified);
        values.push(format!("${}::bool", params.len()));
    }
    if has_created_at {
        columns.push("created_at");
        params.push(&channel.created_at);
        values.push(format!("${}::timestamptz", params.len()));
    }
    // VEZHA-117: the display name given at create is stored by this same INSERT (it used to be
    // echoed in the answer and dropped; only PUT display-name stored one). NULL when none was sent.
    if has_display_name {
        columns.push("display_name");
        params.push(&channel.display_name);
        values.push(format!("${}::text", params.len()));
    }
    params.push(&cap);
    // A table without a `verified` column (a shape the start-up script never leaves behind, but
    // this function has always accepted) has no verified channels: every Email channel counts.
    let unverified_only = if has_verified {
        " AND verified = false"
    } else {
        ""
    };
    let sql = format!(
        "INSERT INTO notification_channels ({}) SELECT {} \
         WHERE $3::text <> 'Email' OR (SELECT count(*) FROM notification_channels \
         WHERE user_id = $2::uuid AND type = 'Email'{unverified_only}) < ${}::bigint",
        columns.join(", "),
        values.join(", "),
        params.len()
    );
    let tx = conn
        .begin()
        .await
        .map_err(|err| db_error("failed to begin the notification channel insert", err))?;
    if channel.channel_type == "Email" {
        tx.execute(CHANNEL_USER_LOCK_SQL, &[&channel.user_id])
            .await
            .map_err(|err| db_error("failed to lock the user for a notification channel", err))?;
    }
    let inserted = tx
        .execute(&sql, &params)
        .await
        .map_err(|err| db_error("failed to create notification channel", err))?;
    tx.commit()
        .await
        .map_err(|err| db_error("failed to commit the notification channel insert", err))?;
    Ok(if inserted == 0 {
        ChannelInsert::CapReached
    } else {
        ChannelInsert::Created
    })
}

/// The advisory lock (transaction-scoped, released by the commit or the rollback) that serialises
/// the creation of Email channels of one user (`insert_notification_channel`).
const CHANNEL_USER_LOCK_SQL: &str = "SELECT pg_advisory_xact_lock(\
     hashtextextended('vezha:notification-channels:' || $1::uuid::text, 0))";

async fn create_notification_channel(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<CreateNotificationChannelRequest>,
) -> Result<Json<NotificationChannelResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;

    // VEZHA-127: the type (any ASCII case, stored as `Email` / `Telegram`), the size of the config
    // and the config of that type are decided by `channel_config` before anything is stored. For an
    // Email channel the config is built from the `email` field when it is sent (TASK-039-K: with
    // serde_json, which escapes per RFC 8259). The refusals are fixed texts: nothing the caller
    // submitted is repeated in them.
    let channel_config::ValidChannel {
        channel_type,
        config_json,
    } = channel_config::validate_new_channel(
        &payload.channel_type,
        payload.email.as_deref(),
        &payload.config_json,
    )
    .map_err(|refusal| ApiError::bad_request(refusal.code(), refusal.message()))?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let mut _pool_guard = pool.get().await?;
    ensure_legacy_user_row(&_pool_guard, auth.user_id).await?;
    let channel = NotificationChannel {
        id: Uuid::new_v4(),
        user_id: auth.user_id,
        channel_type: channel_type.to_string(),
        config_json,
        display_name: payload.display_name.clone(),
        verified: false,
        created_at: datetime::now(),
    };
    if let ChannelInsert::CapReached =
        insert_notification_channel(&mut _pool_guard, &channel).await?
    {
        return Err(ApiError::too_many_requests(
            0x0006001A,
            "too many unverified email channels, verify or delete some first",
        ));
    }

    let response = notification_channel_to_response(&channel);
    Ok(Json(response))
}

async fn list_notification_channels(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<NotificationChannelResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let rows = client
        .query(
            "SELECT * FROM notification_channels WHERE user_id = $1 ORDER BY created_at ASC",
            &[&auth.user_id],
        )
        .await
        .map_err(|err| db_error("failed to list notification channels", err))?;

    let channels = rows
        .iter()
        .map(notification_channel_from_row)
        .map(|channel| notification_channel_to_response(&channel))
        .collect();
    Ok(Json(channels))
}

/// VEZHA-126: the ONE ownership decision of the four routes that take a channel id (delete,
/// PUT display-name, send-otp, verify-otp). A channel that exists but belongs to someone else is
/// answered exactly like an unknown id (same status, code and text: there is no existence oracle),
/// for every caller that is not its owner. `channel_owner` is `None` for an unknown id.
/// `platform_admin_may` is the delete route's override, which is pinned and is not given to the
/// other three (a platform admin mailing a code to, or verifying one for, a user's address is an
/// owner decision, see TESTING.md). `not_found_code` is the route's own code for "no such channel",
/// so a route's answer for an unknown id is exactly what it was before.
fn require_channel_owner(
    channel_owner: Option<Uuid>,
    auth: &AuthContext,
    platform_admin_may: bool,
    not_found_code: u64,
) -> Result<(), ApiError> {
    match channel_owner {
        Some(owner) if owner == auth.user_id || (platform_admin_may && auth.is_admin) => Ok(()),
        _ => Err(ApiError::not_found(not_found_code, "channel not found")),
    }
}

/// `require_channel_owner` for a channel row loaded with its `user_id` column: the row of a
/// channel the caller may act on.
fn owned_channel_row(
    row: Option<tokio_postgres::Row>,
    auth: &AuthContext,
    platform_admin_may: bool,
    not_found_code: u64,
) -> Result<tokio_postgres::Row, ApiError> {
    let owner = row.as_ref().map(|row| row.get::<_, Uuid>("user_id"));
    require_channel_owner(owner, auth, platform_admin_may, not_found_code)?;
    row.ok_or_else(|| ApiError::not_found(not_found_code, "channel not found"))
}

async fn delete_notification_channel(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(channel_id): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let channel_id = parse_uuid(&channel_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let mut _pool_guard = pool.get().await?;
    let owner_row = _pool_guard
        .query_opt(
            "SELECT user_id FROM notification_channels WHERE id = $1",
            &[&channel_id],
        )
        .await
        .map_err(|err| db_error("failed to load channel owner", err))?;
    owned_channel_row(owner_row, &auth, true, 0x00060005)?;

    // VEZHA-201 (TL review): the channel's stored verification code goes with it (an expired
    // code is not purged by anything else, so a channel that was added, mailed and deleted left
    // a row behind). VEZHA-33 D1: the two deletes are ONE transaction, so a channel is never
    // deleted with its code left behind, nor kept when the code cannot be removed.
    let tx = _pool_guard
        .begin()
        .await
        .map_err(|err| db_error("failed to begin the channel delete", err))?;
    tx.execute(
        "DELETE FROM notification_channels WHERE id = $1",
        &[&channel_id],
    )
    .await
    .map_err(|err| db_error("failed to delete notification channel", err))?;
    tx.execute(
        "DELETE FROM otps WHERE otp_type = 'email_verify' AND subject_id = $1",
        &[&channel_id],
    )
    .await
    .map_err(|err| {
        db_error(
            "failed to remove the verification code of a deleted channel",
            err,
        )
    })?;
    tx.commit()
        .await
        .map_err(|err| db_error("failed to commit the channel delete", err))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn create_telegram_link(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<TelegramLinkResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let expires_at = datetime::plus_minutes(datetime::now(), 15);
    let token = Uuid::new_v4().simple().to_string();
    let id = Uuid::new_v4();

    // VEZHA-131 (VEZHA-33 D1): the token is stored in the database or the route fails; the
    // in-memory fallback handed out a token that was stored nowhere and could never be redeemed.
    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    // VEZHA-33 D1 QA fix (finding 3): the table does not grow without bound. A bounded sweep of
    // rows that expired more than a day ago (used or not) runs on every mint; a failure of the
    // sweep never fails the mint.
    if let Err(err) = client
        .execute(
            "DELETE FROM telegram_link_tokens WHERE id IN ( \
               SELECT id FROM telegram_link_tokens \
               WHERE expires_at < NOW() - interval '1 day' LIMIT 100 \
               FOR UPDATE SKIP LOCKED)",
            &[],
        )
        .await
    {
        warn!(%err, "failed to sweep expired telegram link tokens");
    }
    // The table holds the SHA-256 of the token, never the token itself (`notify::link_token_hash`).
    let token_hash = notify::link_token_hash(&token);
    client
        .execute(
            "INSERT INTO telegram_link_tokens \
             (id, user_id, token, expires_at) \
             VALUES ($1, $2, $3, $4)",
            &[&id, &auth.user_id, &token_hash, &expires_at],
        )
        .await
        .map_err(|err| db_error("failed to persist telegram link token", err))?;

    Ok(Json(TelegramLinkResponse {
        token,
        expires_at: to_rfc3339(expires_at),
    }))
}

#[derive(Deserialize)]
struct VerifyOtpRequest {
    otp: String,
}

/// How many guesses one emailed verification code allows (VEZHA-102). Once a code has been
/// compared this many times, every later attempt is refused (429, `0x00060018`) until a new
/// `send-otp` stores a fresh code (which also resets the count). A product parameter: raising
/// it makes the 6-digit code easier to walk, lowering it makes a mistyped code costlier.
const EMAIL_VERIFY_MAX_ATTEMPTS: i32 = 5;

/// What `take_email_verify_attempt` found for a `verify-otp` attempt.
enum VerifyAttempt {
    /// An attempt was taken: the stored code to compare with the one sent, and how many attempts
    /// this code has taken now (this one included).
    Compare(String, i32),
    /// The code has not expired but its `EMAIL_VERIFY_MAX_ATTEMPTS` attempts are used up.
    UsedUp,
    /// The channel has no code, or the code has expired.
    NoCode,
}

/// Takes one of the attempts of the channel's stored verification code. Every attempt, right or
/// wrong, takes one.
///
/// ONE statement checks and counts: concurrent attempts serialise on the row and each re-checks
/// `attempts < N` after the one before it committed, so at most N guesses are ever compared per
/// code however many arrive at once or through however many connections or replicas (a
/// read-then-write here would let every parallel guess see the old count). A used-up code stays
/// stored: the resend guard of `send-otp` reads its expiry from the row (VEZHA-33 D1: there
/// is no in-memory copy any more), so a lock-out does not let anyone request a new code earlier
/// than the guard allows.
///
/// Whether the code is used up is decided here, before any comparison, so a lock-out is answered
/// the same way for the right code and for a wrong one.
async fn take_email_verify_attempt(
    client: &tokio_postgres::Client,
    channel_id: Uuid,
) -> Result<VerifyAttempt, ApiError> {
    let now = datetime::now();
    let row = client
        .query_opt(
            "UPDATE otps SET attempts = attempts + 1 \
             WHERE otp_type = 'email_verify' AND subject_id = $1 \
             AND expires_at > $2 AND attempts < $3 \
             RETURNING otp, attempts",
            &[&channel_id, &now, &EMAIL_VERIFY_MAX_ATTEMPTS],
        )
        .await
        .map_err(|e| db_error("failed to record verification attempt", e))?;
    if let Some(row) = row {
        return Ok(VerifyAttempt::Compare(row.get("otp"), row.get("attempts")));
    }
    // Nothing was taken. Told apart only so the owner of the channel can be told to ask for a
    // new code; the count only goes down through a new code, so reading it afterwards is safe.
    let used_up = client
        .query_opt(
            "SELECT 1 FROM otps \
             WHERE otp_type = 'email_verify' AND subject_id = $1 \
             AND expires_at > $2 AND attempts >= $3",
            &[&channel_id, &now, &EMAIL_VERIFY_MAX_ATTEMPTS],
        )
        .await
        .map_err(|e| db_error("failed to read verification attempts", e))?;
    Ok(if used_up.is_some() {
        VerifyAttempt::UsedUp
    } else {
        VerifyAttempt::NoCode
    })
}

// ---- VEZHA-201: caps on the abuse of email verification -----------------------------------
//
// VEZHA-102 limits the guesses at ONE code. Nothing limited how many codes, channels or
// addresses one member could use, so the platform could be made to mail a third party's address
// again and again, and the 6-digit codes could be walked across channels. Three product
// parameters, one constant each (the numbers are the ticket's own examples); raising one makes
// the abuse it caps cheaper, lowering one makes a legitimate retry costlier:
//
// 1. per DESTINATION ADDRESS, across channels and users: at most this many verification mails
//    an hour and a day (a sliding window, counted in the database, so every replica agrees).
const EMAIL_VERIFY_SENDS_PER_ADDRESS_PER_HOUR: i64 = 3;
const EMAIL_VERIFY_SENDS_PER_ADDRESS_PER_DAY: i64 = 10;
/// 2. per USER: at most this many unverified Email channels (verified and non-Email channels
///    are not counted).
const EMAIL_UNVERIFIED_CHANNELS_PER_USER: i64 = 10;
/// 3. per CHANNEL, over its lifetime and across all of its codes: this many failed verifications,
///    then its verification is locked for `EMAIL_VERIFY_LOCK_SECONDS`.
const EMAIL_VERIFY_LIFETIME_FAILURES: i32 = 25;
const EMAIL_VERIFY_LOCK_SECONDS: i64 = 24 * 60 * 60;
/// 4. per USER (TL review): at most this many verification mails a day on its behalf, whatever the
///    addresses. The per-address cap cannot bound distinct addresses (the QA mailed 1,500 of them
///    from one account) or spellings of one mailbox that no key can fold; this one does, and with
///    it the guesses an account can make in a day (30 codes x 5 guesses = 150 of 900,000).
const EMAIL_VERIFY_SENDS_PER_USER_PER_DAY: i64 = 30;

/// The key of a destination address in `email_verification_sends`: the SHA-256 (hex) of the
/// MAILBOX the mail goes to, folded by `canonical_mailbox`. `send_email` parses the stored text as a
/// mailbox with the very parser used here (`lettre::message::Mailbox`), so `Name <a@x.test>` and
/// `Other <a@x.test>` (the channel route only wants an `@` and a `.`) are mailed at `a@x.test` and
/// must share its allowance: the key is the address part of what the mail is addressed to (VEZHA-201
/// QA: keyed on the raw text, every display name was another address and the per-address cap was open
/// to anyone). Text that does not parse as a mailbox is never mailed; it is keyed as it stands
/// (trimmed, lower-cased).
fn email_verify_address_key(address: &str) -> String {
    use sha2::Digest;
    let trimmed = address.trim();
    let canonical = match trimmed.parse::<lettre::message::Mailbox>() {
        Ok(mailbox) => canonical_mailbox(mailbox.email.user(), mailbox.email.domain()),
        Err(_) => trimmed.to_lowercase(),
    };
    hex::encode(Sha256::digest(canonical.as_bytes()))
}

/// The mailbox as the per-address cap sees it (the KEY only: the stored address and the mail's
/// recipient are never changed). Lower case, and the spellings of one mailbox that cost nothing
/// to write are folded, because each would otherwise be an address of its own with its own
/// allowance (VEZHA-201 TL review: `victim+1@`, `victim+2@`, ... was 40 mails in 5 s):
/// the quotes of a quoted local part (`"a"@x.test` is `a@x.test` to every mail server), a `+tag`
/// (everything from the first `+`, unless the `+` starts the local part), and, for Gmail only,
/// the dots of the local part and the `googlemail.com` alias. Over-folding is harmless (a
/// verification mail is delayed, never lost; two real mailboxes `a+x@corp` and `a+y@corp` share an
/// allowance); under-folding is the hole. What is NOT folded, because its meaning belongs to the
/// provider: dots elsewhere, `-tag` or sub-domain addressing (Workspace dots, an owner decision,
/// VEZHA-236); the per-user daily cap (`EMAIL_VERIFY_SENDS_PER_USER_PER_DAY`) bounds those. The
/// Unicode spelling of a domain IS folded to its punycode spelling (`fold_domain`, VEZHA-236).
fn canonical_mailbox(local: &str, domain: &str) -> String {
    let mut domain = fold_domain(domain);
    let mut local = local.to_lowercase();
    let unquoted = local
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .filter(|inner| !inner.contains(['"', '\\']))
        .map(str::to_string);
    if let Some(unquoted) = unquoted {
        local = unquoted;
    }
    if let Some(plus) = local.find('+').filter(|plus| *plus > 0) {
        local.truncate(plus);
    }
    if domain == "gmail.com" || domain == "googlemail.com" {
        domain = "gmail.com".to_string();
        local.retain(|c| c != '.');
    }
    format!("{local}@{domain}")
}

/// The domain of a mailbox as the per-address cap sees it (VEZHA-236): lower case, and a Unicode
/// domain in its ASCII (punycode) spelling, so `bücher.example` and `xn--bcher-kva.example` are one
/// domain (lettre validates a domain with IDNA but keeps the text as written, so without this each
/// spelling of one domain was an address of its own with its own allowance).
///
/// An all-ASCII domain is only lower-cased, exactly as before: no stored key of an ASCII address
/// changes, and an `xn--` label that is not valid punycode stays as it stands (the same key as
/// today). A trailing dot never gets here: the `Mailbox` parser refuses it, so that text is never
/// mailed and is keyed as it stands, as before (the key test pins it). Only a
/// domain with a non-ASCII character goes through IDNA (UTS 46: it folds case, composed and
/// decomposed forms, full-width characters). The raw text is converted, not the lower-cased one,
/// because the UTS 46 mapping is the one that knows the final sigma and the like. A domain IDNA
/// refuses cannot be mailed (lettre refused it too, or `Mailbox` parsing failed and this is never
/// reached) and keeps the lower-cased text, the key it had before.
fn fold_domain(domain: &str) -> String {
    let lower = domain.to_lowercase();
    if lower.is_ascii() {
        return lower;
    }
    idna::domain_to_ascii(domain).unwrap_or(lower)
}

/// What `reserve_email_verify_send` decided.
enum SendReservation {
    /// The send is recorded; it may go ahead.
    Reserved,
    /// The address has had its share of mails in the last hour or day; nothing was recorded. The
    /// seconds until the window that tripped lets its oldest send go (VEZHA-234, `Retry-After`).
    Refused { retry_after_secs: u64 },
}

/// Records one verification mail to `address`, unless the address has already had
/// `EMAIL_VERIFY_SENDS_PER_ADDRESS_PER_HOUR` in the last hour or `..._PER_DAY` in the last day.
///
/// ONE statement checks and records: the row of the address is locked by the upsert and the
/// `WHERE` of its `DO UPDATE` is evaluated again on the latest committed version of the row
/// after a wait, so concurrent sends (from any connection or replica) are admitted one after the
/// other and exactly as many as the caps allow get through. A count followed by an insert would
/// let every parallel send see the old count. The same statement drops the send times older than a day
/// from the row. Rows of addresses idle for a day are then deleted (any send does it; the table
/// is bounded by the addresses mailed in the last day).
///
/// A send counts when it is ATTEMPTED, before the mail is handed to SMTP (and so before the code
/// is stored, which VEZHA-103 moved to after the mail): the attempt is what costs the platform and
/// the address owner something, so a failed delivery is not refunded (the code of a refused mail
/// is no longer stored and does not start the resend guard, but the cap still counts it: a relay
/// that refuses must not be a free probe). `now` is a parameter so the sliding window can be
/// tested without waiting.
async fn reserve_email_verify_send(
    client: &tokio_postgres::Client,
    address: &str,
    now: Timestamp,
) -> Result<SendReservation, ApiError> {
    let key = email_verify_address_key(address);
    reserve_in_send_log(
        client,
        SendLog::Address,
        &key,
        now,
        EMAIL_VERIFY_SENDS_PER_ADDRESS_PER_HOUR,
        EMAIL_VERIFY_SENDS_PER_ADDRESS_PER_DAY,
    )
    .await
}

/// Records one verification mail on behalf of `user_id`, unless the user has already had
/// `EMAIL_VERIFY_SENDS_PER_USER_PER_DAY` in the last day (the same single statement as the
/// per-address cap; the hourly bound is the daily one, so only the day counts). The cap that bounds
/// what no address key can: distinct addresses, and spellings of one mailbox that are not folded.
async fn reserve_user_verify_send(
    client: &tokio_postgres::Client,
    user_id: Uuid,
    now: Timestamp,
) -> Result<SendReservation, ApiError> {
    reserve_in_send_log(
        client,
        SendLog::User,
        &user_id,
        now,
        EMAIL_VERIFY_SENDS_PER_USER_PER_DAY,
        EMAIL_VERIFY_SENDS_PER_USER_PER_DAY,
    )
    .await
}

/// Gives back the reservation `reserve_user_verify_send` made at `now`: the user's allowance
/// counts the mails that were really attempted, not the sends the per-address cap then refused (or
/// a third party that used up an address would also use up the allowance of the person who keeps
/// trying to verify it). Best effort: a failure keeps the reservation, which only costs the user.
async fn refund_user_verify_send(client: &tokio_postgres::Client, user_id: Uuid, now: Timestamp) {
    if let Err(e) = client
        .execute(
            // Exactly ONE entry of that time (array_remove would take every equal one).
            "UPDATE email_verification_user_sends SET sent_at = ARRAY( \
               SELECT t FROM unnest(sent_at) WITH ORDINALITY AS u(t, n) \
               WHERE n IS DISTINCT FROM (SELECT min(v.n) FROM unnest(sent_at) WITH ORDINALITY AS v(t, n) \
                                         WHERE v.t = $2::timestamptz) \
               ORDER BY n) \
             WHERE user_id = $1",
            &[&user_id, &now],
        )
        .await
    {
        warn!(%e, "failed to give back a verification-mail reservation");
    }
}

/// The two send logs: one row per destination address (key: hash of its mailbox) and one per user
/// (key: the user id). The same shape and the same rules; only the names and the key differ.
#[derive(Clone, Copy)]
enum SendLog {
    Address,
    User,
}

impl SendLog {
    /// (table, key column): fixed literals, never built from input.
    fn names(self) -> (&'static str, &'static str) {
        match self {
            SendLog::Address => ("email_verification_sends", "address_hash"),
            SendLog::User => ("email_verification_user_sends", "user_id"),
        }
    }
}

async fn reserve_in_send_log(
    client: &tokio_postgres::Client,
    log: SendLog,
    key: &(dyn tokio_postgres::types::ToSql + Sync),
    now: Timestamp,
    per_hour: i64,
    per_day: i64,
) -> Result<SendReservation, ApiError> {
    let (table, key_column) = log.names();
    let hour_ago = datetime::minus_seconds(now, SEND_LOG_HOUR_SECS);
    let day_ago = datetime::minus_seconds(now, SEND_LOG_DAY_SECS);
    // VEZHA-234: the same statement also reads, from the log as it stood when the statement began
    // (`prior`: one aggregate row whether or not the key has a row), how many sends each window
    // counts and the oldest of them, so a refusal can say when the window that tripped lets one
    // go. No second round trip, and the decision is still the upsert's `WHERE` alone: the CTE only
    // informs the wait.
    let row = client
        .query_one(
            &format!(
                "WITH prior AS ( \
                   SELECT count(*) FILTER (WHERE t > $3::timestamptz) AS hour_count, \
                          min(t) FILTER (WHERE t > $3::timestamptz) AS hour_oldest, \
                          count(*) FILTER (WHERE t > $4::timestamptz) AS day_count, \
                          min(t) FILTER (WHERE t > $4::timestamptz) AS day_oldest \
                   FROM {table} AS p CROSS JOIN LATERAL unnest(p.sent_at) AS t \
                   WHERE p.{key_column} = $1), \
                 attempt AS ( \
                   INSERT INTO {table} AS s ({key_column}, sent_at, last_sent_at) \
                   VALUES ($1, ARRAY[$2::timestamptz], $2) \
                   ON CONFLICT ({key_column}) DO UPDATE \
                   SET sent_at = array_append(ARRAY(SELECT t FROM unnest(s.sent_at) AS t WHERE t > $4::timestamptz), $2::timestamptz), \
                       last_sent_at = GREATEST(s.last_sent_at, $2::timestamptz) \
                   WHERE (SELECT count(*) FROM unnest(s.sent_at) AS t WHERE t > $3::timestamptz) < $5::bigint \
                     AND (SELECT count(*) FROM unnest(s.sent_at) AS t WHERE t > $4::timestamptz) < $6::bigint \
                   RETURNING 1) \
                 SELECT EXISTS (SELECT 1 FROM attempt) AS reserved, \
                        prior.hour_count, prior.hour_oldest, prior.day_count, prior.day_oldest \
                 FROM prior"
            ),
            &[key, &now, &hour_ago, &day_ago, &per_hour, &per_day],
        )
        .await
        .map_err(|e| db_error("failed to record verification mail", e))?;
    // Housekeeping, not part of the decision: a failure here costs nothing but a longer table.
    if let Err(e) = client
        .execute(
            &format!("DELETE FROM {table} WHERE last_sent_at < $1"),
            &[&day_ago],
        )
        .await
    {
        warn!(%e, "failed to purge old verification-mail records");
    }
    if row.get::<_, bool>("reserved") {
        return Ok(SendReservation::Reserved);
    }
    let hour_count: i64 = row.get("hour_count");
    let day_count: i64 = row.get("day_count");
    let hour_oldest: Option<Timestamp> = row.get("hour_oldest");
    let day_oldest: Option<Timestamp> = row.get("day_oldest");
    Ok(SendReservation::Refused {
        retry_after_secs: send_log_retry_after_secs(
            now,
            hour_oldest.filter(|_| hour_count >= per_hour),
            day_oldest.filter(|_| day_count >= per_day),
            hour_oldest,
            day_oldest,
        ),
    })
}

/// The window of the hourly and of the daily cap, in seconds.
const SEND_LOG_HOUR_SECS: i64 = 60 * 60;
const SEND_LOG_DAY_SECS: i64 = 24 * 60 * 60;

/// `Retry-After` of a refused send (VEZHA-234): the seconds until the OLDEST send the window that
/// tripped counts leaves that window, rounded up, at least 1. `hour_tripped` / `day_tripped` hold
/// that window's oldest counted send when its cap is reached, else `None`; when both are, the
/// larger wait wins (a send is admitted only with both windows below their caps). The caps keep a
/// window at or below its cap, so the oldest send is the one whose leaving frees a place.
///
/// Neither tripped (the upsert refused although the snapshot of the same statement counted below
/// both caps: a concurrent send committed in between): the wait is the shorter of the windows'
/// oldest sends, so never more than the truth, and 1 s when the log holds nothing older.
fn send_log_retry_after_secs(
    now: Timestamp,
    hour_tripped: Option<Timestamp>,
    day_tripped: Option<Timestamp>,
    hour_oldest: Option<Timestamp>,
    day_oldest: Option<Timestamp>,
) -> u64 {
    let wait = |oldest: Timestamp, window_secs: i64| -> u64 {
        let remaining_ms = window_secs * 1000 - datetime::millis_between(now, oldest);
        u64::try_from((remaining_ms + 999).div_euclid(1000)).unwrap_or(0)
    };
    let tripped = [
        hour_tripped.map(|oldest| wait(oldest, SEND_LOG_HOUR_SECS)),
        day_tripped.map(|oldest| wait(oldest, SEND_LOG_DAY_SECS)),
    ];
    let secs = tripped.into_iter().flatten().max().unwrap_or_else(|| {
        [
            hour_oldest.map(|oldest| wait(oldest, SEND_LOG_HOUR_SECS)),
            day_oldest.map(|oldest| wait(oldest, SEND_LOG_DAY_SECS)),
        ]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(1)
    });
    secs.max(1)
}

/// What `take_lifetime_verify_attempt` found.
enum LifetimeAttempt {
    /// An attempt was taken; the channel's failure count now (this attempt included). The
    /// attempt that reaches `EMAIL_VERIFY_LIFETIME_FAILURES` also starts the lock.
    Taken(i32),
    /// The channel is locked: nothing was taken and nothing may be compared.
    Locked,
}

/// Takes one of the channel's lifetime verification attempts, before the code is compared.
///
/// ONE statement decides: it counts the attempt, starts the 24 h lock when the count reaches
/// `EMAIL_VERIFY_LIFETIME_FAILURES`, and refuses (no row) while a lock is running, so concurrent
/// attempts serialise on the row and exactly that many are ever compared per lock period, however
/// they arrive. A lock that has run out starts a new period at 1. The count is zeroed by a
/// successful verification (`verify_channel_otp`), so what it holds is the number of attempts
/// since the last success, every one of which failed.
async fn take_lifetime_verify_attempt(
    client: &tokio_postgres::Client,
    channel_id: Uuid,
    now: Timestamp,
) -> Result<LifetimeAttempt, ApiError> {
    let locked_until = datetime::plus_seconds(now, EMAIL_VERIFY_LOCK_SECONDS);
    let row = client
        .query_opt(
            "UPDATE notification_channels SET \
               verify_failures = CASE WHEN verify_locked_until IS NULL THEN verify_failures + 1 ELSE 1 END, \
               verify_locked_until = CASE WHEN \
                 (CASE WHEN verify_locked_until IS NULL THEN verify_failures + 1 ELSE 1 END) >= $3::int4 \
                 THEN $2::timestamptz ELSE NULL END \
             WHERE id = $1 AND (verify_locked_until IS NULL OR verify_locked_until <= $4::timestamptz) \
             RETURNING verify_failures",
            &[
                &channel_id,
                &locked_until,
                &EMAIL_VERIFY_LIFETIME_FAILURES,
                &now,
            ],
        )
        .await
        .map_err(|e| db_error("failed to record verification attempt", e))?;
    Ok(match row {
        Some(row) => LifetimeAttempt::Taken(row.get("verify_failures")),
        None => LifetimeAttempt::Locked,
    })
}

/// The refusal for a channel whose lifetime failures are used up. One answer for the right code
/// and a wrong one, for `verify-otp` and `send-otp` alike, and it carries no count and no address.
/// Not `0x00060018`: that answer tells the caller to request a new code, which `send-otp` refuses
/// while the lock runs.
fn email_verify_locked_error() -> ApiError {
    ApiError::too_many_requests(
        0x0006001B,
        "verification is locked for this channel, try again later",
    )
}

#[derive(Serialize)]
struct MessageResponse {
    message: String,
}

/// The right to mail a verification code for one channel (VEZHA-103). Taken before the mail
/// goes out and given back when the value is dropped, on every path out of `send_channel_otp`,
/// the dropping of a cancelled request included.
struct OtpSendSlot {
    in_flight: Arc<std::sync::Mutex<std::collections::HashSet<Uuid>>>,
    channel_id: Uuid,
}

impl OtpSendSlot {
    /// `None` while another send for the channel is on its way.
    fn take(
        in_flight: &Arc<std::sync::Mutex<std::collections::HashSet<Uuid>>>,
        channel_id: Uuid,
    ) -> Option<Self> {
        let mut set = in_flight.lock().unwrap_or_else(|e| e.into_inner());
        set.insert(channel_id).then(|| Self {
            in_flight: Arc::clone(in_flight),
            channel_id,
        })
    }
}

impl Drop for OtpSendSlot {
    fn drop(&mut self) {
        self.in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.channel_id);
    }
}

async fn send_channel_otp(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(channel_id): AxumPath<String>,
) -> Result<Json<MessageResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let channel_id = parse_uuid(&channel_id)?;

    let smtp_config = state
        .smtp_config
        .as_ref()
        .ok_or_else(|| ApiError::internal(0x00060009, "SMTP not configured".to_string()))?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;

    let row = client
        .query_opt(
            "SELECT id, user_id, type, config_json, verified, verify_locked_until \
             FROM notification_channels WHERE id = $1",
            &[&channel_id],
        )
        .await
        .map_err(|e| db_error("failed to load channel", e))?;
    let row = owned_channel_row(row, &auth, false, 0x0006000B)?;
    let ch_type: String = row.get("type");
    if ch_type != "Email" {
        return Err(ApiError::bad_request(
            0x0006000D,
            "OTP verification only for Email channels",
        ));
    }
    let verified: bool = row.get("verified");
    if verified {
        return Err(ApiError::bad_request(
            0x0006000E,
            "channel already verified",
        ));
    }
    let config_json: String = row.get("config_json");

    // VEZHA-201: a channel whose lifetime failures are used up is not mailed either, or the
    // platform would keep mailing the address for a channel that cannot be verified. (Read from
    // the row loaded above; the verifying side decides atomically, see `take_lifetime_verify_attempt`.)
    let locked_until: Option<Timestamp> = row.get("verify_locked_until");
    if locked_until.is_some_and(|until| until > datetime::now()) {
        return Err(email_verify_locked_error());
    }

    // VEZHA-103: the code is stored only AFTER the relay accepted the mail (below), so the guard
    // below cannot see a send that is still on its way. One send per channel at a time closes that
    // gap: a second request for the channel while one is mailing gets the guard's own answer, and
    // (like any refusal of the guard) takes nothing from the caps. Held until this function ends,
    // however it ends (an error, or the client giving up and the request being dropped), so
    // after the code is stored. Taken BEFORE the guard is read (QA): a request that read the guard
    // while no code was stored and took the slot only after the send ahead of it had stored its
    // code and given the slot back would mail a second code.
    let Some(_send_slot) = OtpSendSlot::take(&state.otp_sends_in_flight, channel_id) else {
        return Err(ApiError::bad_request(
            0x0006000F,
            "verification code already sent, please wait",
        ));
    };

    // Rate limit: check if OTP was sent recently. VEZHA-33 D1: read from the `otps` row itself, the
    // one copy of the code (the in-memory mirror, filled at start, did not see a code another
    // replica had just stored, so the guard was blind across replicas and after a restart).
    if let Some(existing) = client
        .query_opt(
            "SELECT expires_at FROM otps \
             WHERE otp_type = 'email_verify' AND subject_id = $1",
            &[&channel_id],
        )
        .await
        .map_err(|e| db_error("failed to read the verification resend guard", e))?
    {
        let expires_at: Timestamp = existing.get("expires_at");
        let cooldown = datetime::minus_minutes(expires_at, 8);
        if datetime::now() < cooldown {
            return Err(ApiError::bad_request(
                0x0006000F,
                "verification code already sent, please wait",
            ));
        }
    }

    // Extract email from config_json
    let email: String = serde_json::from_str::<serde_json::Value>(&config_json)
        .ok()
        .and_then(|v| v.get("email")?.as_str().map(String::from))
        .ok_or_else(|| ApiError::bad_request(0x00060010, "no email in channel config"))?;

    // VEZHA-201: at most N mails an hour and M a day to one address, whoever asks and through
    // whichever channel, and at most K a day on behalf of one user, whatever the addresses.
    // Recorded before the code is stored and the mail sent, one statement each. The user's
    // allowance is taken first and given back when the address refuses, so a send that mails
    // nobody costs the user nothing; if the address is taken first and the user then refuses, the
    // address would lose an allowance to a mail that was never sent. The answers carry neither the
    // address nor the counts.
    //
    // VEZHA-235, BEFORE those: the platform-wide limits (per source, per recipient domain, and the
    // global daily ceiling; see `verification_mail_guard`), cheapest first. A request they refuse
    // has taken nothing from the user's allowance, and what they took is given back when the
    // user's or the address's cap then refuses the request, so a mail that is never sent does not
    // use up the ceiling everybody shares.
    let guard = &state.verification_mail;
    let now = guard.now();
    let user_id = auth.user_id;
    let source_key = guard.source_key(&state.client_ip, &headers, now);
    let domain_key = verification_mail_guard::recipient_domain_key(&email);
    let permit = guard
        .admit(
            client,
            source_key.as_deref(),
            domain_key.as_deref(),
            user_id,
            now,
        )
        .await?;
    match reserve_user_verify_send(client, user_id, now).await {
        Ok(SendReservation::Reserved) => {}
        Ok(SendReservation::Refused { retry_after_secs }) => {
            guard.release(client, permit).await;
            return Err(ApiError::too_many_requests(
                0x0006001C,
                "too many verification codes requested, try again later",
            )
            .with_retry_after(retry_after_secs));
        }
        Err(e) => {
            guard.release(client, permit).await;
            return Err(e);
        }
    }
    match reserve_email_verify_send(client, &email, now).await {
        Ok(SendReservation::Reserved) => {}
        Ok(SendReservation::Refused { retry_after_secs }) => {
            refund_user_verify_send(client, user_id, now).await;
            guard.release(client, permit).await;
            return Err(ApiError::too_many_requests(
                0x00060019,
                "too many verification codes requested for this address, try again later",
            )
            .with_retry_after(retry_after_secs));
        }
        Err(e) => {
            // Nothing was recorded for the address, nothing is mailed.
            refund_user_verify_send(client, user_id, now).await;
            guard.release(client, permit).await;
            return Err(e);
        }
    }

    let otp = generate_numeric_otp();

    // VEZHA-103: MAIL FIRST, STORE AFTER. A code is valid only once it is stored, so it is stored
    // only once the relay has accepted the mail: a refused, dropped or timed-out delivery leaves no
    // code that nobody received and does not start the resend guard (the user can ask again at
    // once). No rollback is needed, because nothing was written before the mail went out (the pool
    // shares one connection and has no transactions to roll back in).
    //
    // The caps above are NOT given back for a failed delivery (decision, unchanged since
    // VEZHA-201/235: a send counts when it is attempted, see `reserve_email_verify_send`): a relay
    // that refuses or stalls must not be a way to probe or use the platform's mail limits for free.
    // The retry the user can now make at once is therefore paid for like any other attempt.
    //
    // The window the other way round: the relay accepted the mail and storing the code then fails
    // (the database errors, or the client goes away and the request is dropped between the two
    // steps). The user holds a code that is not stored, so it never verifies anything (`verify-otp`
    // reads the stored code only); the answer to a failed store is the usual 500, the resend guard
    // is not started, and asking again mails a new code. The unsafe direction (a valid code nobody
    // received) cannot happen.
    let body = format!(
        "Your Vezha verification code is: {otp}\n\n\
         This code expires in 10 minutes."
    );
    // VEZHA-33 S1, step (f): no pooled connection is held across the mail relay (up to its send
    // timeout): the one used so far is given back, the store below takes one again.
    drop(_pool_guard);
    send_verification_email(smtp_config, &email, "Vezha Email Verification", &body).await?;

    let expires_at = datetime::plus_minutes(datetime::now(), 10);

    // Persist OTP
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    client
        .execute(
            "INSERT INTO otps (otp_type, subject_id, otp, expires_at) \
             VALUES ('email_verify', $1, $2, $3) \
             ON CONFLICT (otp_type, subject_id) DO UPDATE \
             SET otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at, attempts = 0",
            &[&channel_id, &otp, &expires_at],
        )
        .await
        .map_err(|e| db_error("failed to persist OTP", e))?;

    Ok(Json(MessageResponse {
        message: "Verification code sent".to_string(),
    }))
}

async fn verify_channel_otp(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(channel_id): AxumPath<String>,
    Json(payload): Json<VerifyOtpRequest>,
) -> Result<Json<NotificationChannelResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let channel_id = parse_uuid(&channel_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let mut _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;

    // Load channel
    let row = client
        .query_opt(
            "SELECT id, user_id, type, config_json, display_name, \
             verified, created_at, verify_locked_until \
             FROM notification_channels WHERE id = $1",
            &[&channel_id],
        )
        .await
        .map_err(|e| db_error("failed to load channel", e))?;
    let row = owned_channel_row(row, &auth, false, 0x00060012)?;

    // VEZHA-201: a locked channel is refused before anything is read or counted (no per-code
    // attempt is spent on it), the same for the right code and a wrong one. This read only saves
    // work; the decision that no code is compared once the lifetime failures are used up is the
    // atomic statement below.
    let locked_until: Option<Timestamp> = row.get("verify_locked_until");
    if locked_until.is_some_and(|until| until > datetime::now()) {
        return Err(email_verify_locked_error());
    }

    // A wrong, expired or missing code is answered the same way, so the answer never says
    // whether a code exists. A used-up code is told apart (the caller owns the channel and has to
    // ask for a new code); that is decided before the comparison, so once the limit is reached
    // the right code and a wrong one get the same answer.
    let valid = match take_email_verify_attempt(client, channel_id).await? {
        VerifyAttempt::Compare(code, attempts) => {
            // VEZHA-201: the channel's lifetime failures, taken (and the lock decided) in one
            // statement BEFORE the comparison. Spent after the per-code attempt, so an expired or
            // missing code (nothing is compared) costs no lifetime attempt either.
            let failures =
                match take_lifetime_verify_attempt(client, channel_id, datetime::now()).await? {
                    LifetimeAttempt::Taken(failures) => failures,
                    LifetimeAttempt::Locked => return Err(email_verify_locked_error()),
                };
            let right = constant_time_eq(code.as_bytes(), payload.otp.as_bytes());
            if !right && failures >= EMAIL_VERIFY_LIFETIME_FAILURES {
                // Once per lock (the attempt that starts it); the code is never logged.
                warn!(
                    %channel_id,
                    user_id = %auth.user_id,
                    failures,
                    "email verification locked for 24 h after repeated wrong codes"
                );
            }
            if !right && attempts >= EMAIL_VERIFY_MAX_ATTEMPTS {
                // Once per code (the attempt that used it up), so a guesser cannot flood the
                // log; the code itself is never logged.
                warn!(
                    %channel_id,
                    user_id = %auth.user_id,
                    attempts,
                    "email verification code used up by wrong guesses; the channel needs a new code"
                );
            }
            right
        }
        VerifyAttempt::UsedUp => {
            return Err(ApiError::too_many_requests(
                0x00060018,
                "too many attempts, request a new verification code",
            ));
        }
        VerifyAttempt::NoCode => false,
    };

    if !valid {
        return Err(ApiError::bad_request(
            0x00060014,
            "invalid or expired verification code",
        ));
    }

    // Mark channel as verified (and clear its lifetime failures and lock, VEZHA-201) and consume
    // the code: VEZHA-33 D1, ONE transaction. A code that cannot be consumed no longer leaves a
    // verified channel behind it (it used to: the result of the delete was ignored).
    let tx = _pool_guard
        .begin()
        .await
        .map_err(|e| db_error("failed to begin the channel verification", e))?;
    tx.execute(
        "UPDATE notification_channels SET verified = true, \
         verify_failures = 0, verify_locked_until = NULL \
         WHERE id = $1",
        &[&channel_id],
    )
    .await
    .map_err(|e| db_error("failed to verify channel", e))?;
    tx.execute(
        "DELETE FROM otps \
         WHERE otp_type = 'email_verify' AND subject_id = $1",
        &[&channel_id],
    )
    .await
    .map_err(|e| db_error("failed to consume the verification code", e))?;
    tx.commit()
        .await
        .map_err(|e| db_error("failed to commit the channel verification", e))?;

    // Return updated channel
    let ch_type: String = row.get("type");
    let config_json: String = row.get("config_json");
    let display_name: Option<String> = row.try_get("display_name").ok().flatten();
    let created_at: Timestamp = row.get("created_at");

    Ok(Json(NotificationChannelResponse {
        id: channel_id.to_string(),
        user_id: auth.user_id.to_string(),
        channel_type: ch_type,
        config_json,
        display_name,
        verified: true,
        created_at: to_rfc3339(created_at),
    }))
}

/// The cluster audit log: Owner and Admin only (VEZHA-138). Its rows carry what
/// the typed-line audit of the terminal recorded, a password typed at a `sudo`
/// prompt included (the backend cannot tell an unechoed line from a command),
/// so the read-only roles must not read it. Membership is checked first, so an
/// outsider keeps the "cluster access denied" 403 of every cluster route; the
/// role is then checked BEFORE the audit table is touched. Platform admins and
/// grant holders rank as Owner (`get_caller_cluster_role_db`).
async fn get_audit_by_cluster(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
    Query(query): Query<AuditQuery>,
) -> Result<Json<AuditResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let cluster_row = client
        .query_opt(
            "SELECT id, owner_id, name, offline_threshold_seconds, created_at \
             FROM clusters WHERE id = $1",
            &[&cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to load cluster for audit", err))?;
    let Some(cluster_row) = cluster_row else {
        return Err(ApiError::not_found(0x00070001, "cluster not found"));
    };
    let cluster = cluster_from_row(&cluster_row);

    let has_access = has_cluster_access_db(client, cluster.id, cluster.owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x00070002, "cluster access denied"));
    }
    let caller_rank = get_caller_cluster_role_db(client, cluster.id, &auth)
        .await?
        .unwrap_or(u8::MAX);
    if caller_rank > cluster_role_rank("Admin") {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "Admin",
            role_label(Some(caller_rank)),
            0x00070005,
            "Admin or Owner role required to read the audit log",
        ));
    }

    let window = pagination::page_window_u32(
        query.page,
        query.page_size,
        50,
        pagination::LIST_MAX_PAGE_SIZE,
    );
    let (page, page_size) = (window.page_u32(), window.page_size_u32());
    let from = parse_optional_datetime(query.from.as_deref())?;
    let to = parse_optional_datetime(query.to.as_deref())?;

    if !table_exists(client, "audit_log").await? {
        let response = AuditResponse {
            total: 0,
            page,
            page_size,
            items: Vec::new(),
        };
        return Ok(Json(response));
    }

    let total_row = client
        .query_one(
            "SELECT COUNT(*)::BIGINT AS total \
             FROM audit_log \
             WHERE cluster_id = $1 \
             AND ($2::TIMESTAMPTZ IS NULL OR created_at >= $2) \
             AND ($3::TIMESTAMPTZ IS NULL OR created_at <= $3)",
            &[&cluster_id, &from, &to],
        )
        .await
        .map_err(|err| db_error("failed to count audit entries", err))?;
    let total_count = total_row.get::<_, i64>("total");
    let total = total_count.clamp(0, i64::from(u32::MAX)) as u32;
    let (limit, offset) = (window.page_size, window.offset);

    let rows = client
        .query(
            "SELECT a.id::TEXT AS id, a.actor_type, a.actor_id::TEXT AS actor_id, \
             a.action, a.resource_type, a.resource_id::TEXT AS resource_id, \
             COALESCE(a.metadata::TEXT, '{}') AS metadata, a.ip, a.created_at, \
             u.email AS actor_email \
             FROM audit_log a \
             LEFT JOIN app_users u ON u.id = a.actor_id \
             WHERE a.cluster_id = $1 \
             AND ($2::TIMESTAMPTZ IS NULL OR a.created_at >= $2) \
             AND ($3::TIMESTAMPTZ IS NULL OR a.created_at <= $3) \
             ORDER BY a.created_at DESC \
             LIMIT $4 OFFSET $5",
            &[&cluster_id, &from, &to, &limit, &offset],
        )
        .await
        .map_err(|err| db_error("failed to list audit entries", err))?;

    let items = rows
        .iter()
        .map(|row| {
            let metadata_raw: String = row.get("metadata");
            let metadata = serde_json::from_str::<serde_json::Value>(&metadata_raw)
                .unwrap_or(serde_json::Value::Null);
            let actor_email: Option<String> = row.try_get("actor_email").ok().flatten();
            serde_json::json!({
                "id": row.get::<_, String>("id"),
                "actorType": row.get::<_, Option<String>>("actor_type"),
                "actorId": actor_email.as_deref()
                    .unwrap_or_else(|| row.get::<_, Option<&str>>("actor_id").unwrap_or("—")),
                "action": row.get::<_, String>("action"),
                "resourceType": row.get::<_, Option<String>>("resource_type"),
                "resourceId": row.get::<_, Option<String>>("resource_id"),
                "metadata": metadata,
                "ip": row.get::<_, Option<String>>("ip"),
                "createdAt": to_rfc3339(row.get::<_, Timestamp>("created_at")),
            })
        })
        .collect();

    let response = AuditResponse {
        total,
        page,
        page_size,
        items,
    };
    Ok(Json(response))
}

async fn list_admin_users(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<UserLicenseResponse>>, ApiError> {
    let _ = require_admin(&headers, &state).await?;

    // VEZHA-33 D3: the database is the only source; without one the pool's 503.
    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let rows = client
        .query(
            "SELECT id, email, password, name, is_admin, created_at, license_level, \
             license_expires_at, platform_paused, ip_mismatch_policy, \
             blocked_at, deleted_at \
             FROM app_users \
             WHERE deleted_at IS NULL \
             ORDER BY created_at ASC",
            &[],
        )
        .await
        .map_err(|err| db_error("failed to list platform-admin users", err))?;

    let users = rows
        .iter()
        .map(user_from_row)
        .map(|user| user_license_to_response(&user))
        .collect();
    Ok(Json(users))
}

async fn list_admin_clusters(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<AdminClusterQuery>,
) -> Result<Json<Vec<AdminClusterDetailResponse>>, ApiError> {
    let _ = require_admin(&headers, &state).await?;

    let owner_id = query.owner_id.as_deref();

    // VEZHA-33 D3: the database is the only source; without one the pool's 503.
    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    list_admin_clusters_db(client, owner_id).await
}

async fn list_admin_clusters_db(
    client: &tokio_postgres::Client,
    owner_id: Option<&str>,
) -> Result<Json<Vec<AdminClusterDetailResponse>>, ApiError> {
    let owner_uuid = match owner_id {
        Some(id) => Some(
            Uuid::parse_str(id)
                .map_err(|_| ApiError::bad_request(0x00080001, "invalid ownerId"))?,
        ),
        None => None,
    };

    let cluster_rows = if let Some(uid) = &owner_uuid {
        client
            .query(
                "SELECT c.id, c.owner_id, c.name, \
                 c.offline_threshold_seconds, c.created_at, \
                 c.selected_charts_json, \
                 u.email AS owner_email, \
                 u.name AS customer_name, \
                 (SELECT COUNT(*) FROM servers s \
                  WHERE s.cluster_id = c.id) AS server_count, \
                 (SELECT COUNT(*) FROM licenses l \
                  WHERE l.customer_id = c.owner_id \
                  AND l.is_active = true \
                  AND l.paused_at IS NULL \
                  AND l.cancelled_at IS NULL \
                  AND l.deleted_at IS NULL) \
                  AS active_license_count, \
                 (SELECT COUNT(*) FROM alert_rules ar \
                  WHERE ar.cluster_id = c.id) AS alert_count \
                 FROM clusters c \
                 JOIN app_users u ON u.id = c.owner_id \
                 WHERE c.owner_id = $1 \
                 ORDER BY c.name ASC",
                &[uid],
            )
            .await
    } else {
        client
            .query(
                "SELECT c.id, c.owner_id, c.name, \
                 c.offline_threshold_seconds, c.created_at, \
                 c.selected_charts_json, \
                 u.email AS owner_email, \
                 u.name AS customer_name, \
                 (SELECT COUNT(*) FROM servers s \
                  WHERE s.cluster_id = c.id) AS server_count, \
                 (SELECT COUNT(*) FROM licenses l \
                  WHERE l.customer_id = c.owner_id \
                  AND l.is_active = true \
                  AND l.paused_at IS NULL \
                  AND l.cancelled_at IS NULL \
                  AND l.deleted_at IS NULL) \
                  AS active_license_count, \
                 (SELECT COUNT(*) FROM alert_rules ar \
                  WHERE ar.cluster_id = c.id) AS alert_count \
                 FROM clusters c \
                 JOIN app_users u ON u.id = c.owner_id \
                 ORDER BY c.name ASC",
                &[],
            )
            .await
    }
    .map_err(|e| db_error("failed to list admin clusters", e))?;

    let cluster_ids: Vec<Uuid> = cluster_rows
        .iter()
        .map(|r| r.get::<_, Uuid>("id"))
        .collect();

    let incident_map = load_latest_incidents(client, &cluster_ids).await?;

    let mut clusters = Vec::with_capacity(cluster_rows.len());
    let mut indices = HashMap::with_capacity(cluster_rows.len());
    for row in &cluster_rows {
        let cid: Uuid = row.get("id");
        let charts_json: Option<String> = row.try_get("selected_charts_json").ok().flatten();
        let charts = deserialize_selected_charts(charts_json.as_deref()).unwrap_or_default();

        let (inc_title, inc_started, inc_ended) = match incident_map.get(&cid) {
            Some(inc) => (Some(inc.0.clone()), Some(inc.1.clone()), inc.2.clone()),
            None => (None, None, None),
        };

        let index = clusters.len();
        indices.insert(cid, index);

        clusters.push(AdminClusterDetailResponse {
            id: cid.to_string(),
            name: row.get::<_, String>("name"),
            owner_id: row.get::<_, Uuid>("owner_id").to_string(),
            owner_email: row.get::<_, String>("owner_email"),
            customer_id: row.get::<_, Uuid>("owner_id").to_string(),
            customer_name: row.get::<_, String>("customer_name"),
            created_at: to_rfc3339(row.get("created_at")),
            servers: Vec::new(),
            selected_charts: charts,
            server_count: row.get::<_, i64>("server_count"),
            active_license_count: row.get::<_, i64>("active_license_count"),
            alert_count: row.get::<_, i64>("alert_count"),
            last_incident_title: inc_title,
            last_incident_started_at: inc_started,
            last_incident_ended_at: inc_ended,
        });
    }

    let server_rows = client
        .query("SELECT * FROM servers ORDER BY name ASC", &[])
        .await
        .map_err(|e| db_error("failed to list admin cluster servers", e))?;

    // The active licence of each listed server is the one the admin server list shows
    // (VEZHA-100: `listed_licences_of_servers`, the entitlement check's predicate), in the same
    // spelling; a server that holds none stays `null` (VEZHA-93).
    let listed_server_ids: Vec<Uuid> = server_rows
        .iter()
        .filter(|row| indices.contains_key(&row.get::<_, Uuid>("cluster_id")))
        .map(|row| row.get::<_, Uuid>("id"))
        .collect();
    let mut licences = listed_licences_of_servers(client, &listed_server_ids)
        .await
        .map_err(|e| db_error("failed to list admin cluster servers", e))?;

    for row in &server_rows {
        let server = server_from_row(row);
        if let Some(index) = indices.get(&server.cluster_id) {
            let mut summary = admin_server_summary_to_response(&server);
            if let Some(licence) = licences.remove(&server.id) {
                summary.active_license_level = Some(licence.level);
                summary.active_license_id = Some(licence.license_id.to_string());
            }
            clusters[*index].servers.push(summary);
        }
    }

    Ok(Json(clusters))
}

async fn load_latest_incidents(
    client: &tokio_postgres::Client,
    cluster_ids: &[Uuid],
) -> Result<HashMap<Uuid, (String, String, Option<String>)>, ApiError> {
    if cluster_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = client
        .query(
            "SELECT DISTINCT ON (cluster_id) \
             cluster_id, title, started_at, ended_at \
             FROM incidents \
             WHERE cluster_id = ANY($1) \
             ORDER BY cluster_id, created_at DESC",
            &[&cluster_ids],
        )
        .await
        .map_err(|e| db_error("failed to load latest incidents", e))?;

    let mut map = HashMap::with_capacity(rows.len());
    for row in &rows {
        let cid: Uuid = row.get("cluster_id");
        let title: String = row.get("title");
        let started_at: Option<Timestamp> = row.try_get("started_at").ok().flatten();
        let ended_at: Option<Timestamp> = row.try_get("ended_at").ok().flatten();
        map.insert(
            cid,
            (
                title,
                started_at.map(to_rfc3339).unwrap_or_default(),
                ended_at.map(to_rfc3339),
            ),
        );
    }
    Ok(map)
}

// ── Admin Servers List ───────────────────────────────────

async fn list_admin_servers(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<AdminServerQuery>,
) -> Result<Json<Vec<AdminServerRow>>, ApiError> {
    let _ = require_admin(&headers, &state).await?;

    let owner_id = query.owner_id.as_deref();
    let cluster_id = query.cluster_id.as_deref();
    // the whitelist (VEZHA-1): the raw values go no further than this call
    let sort =
        admin_server_sort::AdminServerSort::parse(query.sort.as_deref(), query.order.as_deref())?;

    // VEZHA-33 D3: the database is the only source; without one the pool's 503.
    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let Json(mut rows) = {
        let _pool_guard = pool.get().await?;
        let client: &tokio_postgres::Client = &*_pool_guard;
        list_admin_servers_db(client, owner_id, cluster_id, sort).await?
    };

    // The live sessions come from the hub of THIS node (VEZHA-93), after the connection is given back.
    mark_live_sessions(&state.agent_hub, &mut rows).await;
    Ok(Json(rows))
}

/// Sets `activeSshSession` / `activeVncSession` of each row from the hub's live sessions of that
/// server on this node ([`grpc_modes::AgentHub::live_session_counts_of`], VEZHA-149: the terminal
/// and VNC tunnels of the registry plus the sessions relayed over NATS whose browser socket is
/// here): true when at least one is open. A session whose browser socket is on another node of a
/// multi-node deployment is that node's to show, so this is a per-node view (as the dashboard's
/// counters are). Docker-exec tunnels are in neither field (as on the dashboard).
///
/// The same live merge sets `ipMismatchIgnored` (VEZHA-1 TL review, F1): true while an ingress
/// stream of the server on this node is decided Ignore with the reason IP_MISMATCH
/// ([`grpc_modes::AgentHub::ip_mismatch_ignored_of`]); a server with no stream here is false.
async fn mark_live_sessions(hub: &grpc_modes::AgentHub, rows: &mut [AdminServerRow]) {
    for row in rows {
        let Ok(server_id) = Uuid::parse_str(&row.id) else {
            continue;
        };
        let live = hub.live_session_counts_of(server_id).await;
        row.active_ssh_session = live.terminals > 0;
        row.active_vnc_session = live.vnc > 0;
        row.ip_mismatch_ignored = hub.ip_mismatch_ignored_of(server_id);
    }
}

async fn list_admin_servers_db(
    client: &tokio_postgres::Client,
    owner_id: Option<&str>,
    cluster_id: Option<&str>,
    sort: admin_server_sort::AdminServerSort,
) -> Result<Json<Vec<AdminServerRow>>, ApiError> {
    let owner_uuid = parse_optional_uuid(owner_id)?;
    let cluster_uuid = parse_optional_uuid(cluster_id)?;

    let (where_clause, params) = build_admin_server_where(&owner_uuid, &cluster_uuid);

    let sql = format!(
        "SELECT s.id, s.name, s.alias, s.hostname, s.os, \
         s.cluster_id, s.platform_paused, s.ip_stick_mode, s.pinned_ip, \
         s.ingest_mode, s.created_at, \
         c.name AS cluster_name, \
         c.owner_id, \
         u.email AS owner_email \
         FROM servers s \
         JOIN clusters c ON c.id = s.cluster_id \
         JOIN app_users u ON u.id = c.owner_id \
         {} \
         {}",
        where_clause,
        sort.order_by_sql()
    );

    let rows = client
        .query(&sql, &params)
        .await
        .map_err(|e| db_error("failed to list admin servers", e))?;

    let server_ids: Vec<Uuid> = rows.iter().map(|row| row.get::<_, Uuid>("id")).collect();
    let mut licences = listed_licences_of_servers(client, &server_ids)
        .await
        .map_err(|e| db_error("failed to list admin servers", e))?;

    let results = rows
        .iter()
        .map(|row| {
            let licence = licences.remove(&row.get::<_, Uuid>("id"));
            admin_server_row_from_db(row, licence)
        })
        .collect();
    Ok(Json(results))
}

/// The licence the admin server list shows as a server's active one (VEZHA-100).
struct ListedLicence {
    /// `licenses.level` as stored (`Level360` and `360` are both in the data).
    level: String,
    license_id: Uuid,
    /// `licenses.end_date` minus the database's today.
    days_remaining: i64,
}

/// The active licence of each of `server_ids` that holds one (the others are absent from the map).
///
/// The assignments of all the servers come in ONE statement, newest activation first, together
/// with the database's own `CURRENT_DATE` (VEZHA-180: the day the agent handshake judges by), and
/// the active one is the first that is in force by
/// [`licence_resolver::first_in_force`], the predicate of the entitlement check: an assignment
/// that has not begun (`activates_at` in the future) is not the active licence, nor is a licence
/// that has not started or has ended, or one that is paused, cancelled, deleted or deactivated.
async fn listed_licences_of_servers(
    client: &tokio_postgres::Client,
    server_ids: &[Uuid],
) -> Result<HashMap<Uuid, ListedLicence>, tokio_postgres::Error> {
    use licence_resolver::{Assignment, first_in_force};

    if server_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = client
        .query(
            "SELECT sla.server_id, sla.license_id, CURRENT_DATE AS db_date, l.level, \
                    l.start_date, l.end_date, l.is_active, \
                    (l.paused_at IS NOT NULL) AS paused, (l.deleted_at IS NOT NULL) AS deleted, \
                    sla.activates_at, (sla.deactivated_at IS NOT NULL) AS deactivated \
             FROM server_license_assignments sla \
             JOIN licenses l ON l.id = sla.license_id \
             WHERE sla.server_id = ANY($1) \
             ORDER BY sla.server_id, sla.activates_at DESC, sla.created_at DESC, sla.id",
            &[&server_ids],
        )
        .await?;

    let mut by_server: HashMap<Uuid, (Vec<Assignment>, Vec<Uuid>)> = HashMap::new();
    let mut db_date: Option<Day> = None;
    for row in &rows {
        db_date = Some(row.get("db_date"));
        let (assignments, license_ids) = by_server.entry(row.get("server_id")).or_default();
        assignments.push(Assignment {
            level: row.get("level"),
            start_date: row.get("start_date"),
            end_date: row.get("end_date"),
            is_active: row.get("is_active"),
            paused: row.get("paused"),
            deleted: row.get("deleted"),
            activates_at: row.get("activates_at"),
            deactivated: row.get("deactivated"),
        });
        license_ids.push(row.get("license_id"));
    }
    let Some(db_date) = db_date else {
        return Ok(HashMap::new());
    };
    Ok(by_server
        .into_iter()
        .filter_map(|(server_id, (assignments, license_ids))| {
            let at = first_in_force(&assignments, db_date)?;
            let held = &assignments[at];
            Some((
                server_id,
                ListedLicence {
                    level: held.level.clone(),
                    license_id: license_ids[at],
                    days_remaining: datetime::days_between(held.end_date, db_date),
                },
            ))
        })
        .collect())
}

fn admin_server_row_from_db(
    row: &tokio_postgres::Row,
    licence: Option<ListedLicence>,
) -> AdminServerRow {
    AdminServerRow {
        id: row.get::<_, Uuid>("id").to_string(),
        name: row.get::<_, String>("name"),
        alias: row.try_get::<_, String>("alias").ok(),
        hostname: row.try_get::<_, String>("hostname").ok(),
        os: row.try_get::<_, String>("os").ok(),
        cluster_id: row.get::<_, Uuid>("cluster_id").to_string(),
        cluster_name: row.get("cluster_name"),
        owner_id: row.get::<_, Uuid>("owner_id").to_string(),
        owner_email: row.get("owner_email"),
        platform_paused: row.try_get("platform_paused").unwrap_or(false),
        ip_stick_mode: row.try_get("ip_stick_mode").unwrap_or(true),
        ingest_mode: row
            .try_get("ingest_mode")
            .unwrap_or_else(|_| "Active".to_string()),
        active_license_level: licence.as_ref().map(|l| l.level.clone()),
        active_license_id: licence.as_ref().map(|l| l.license_id.to_string()),
        license_days_remaining: licence.as_ref().map(|l| l.days_remaining),
        active_ssh_session: false,
        active_vnc_session: false,
        pinned_ip: row
            .try_get::<_, Option<String>>("pinned_ip")
            .ok()
            .flatten()
            .filter(|p| !p.is_empty()),
        ip_mismatch_ignored: false,
        created_at: to_rfc3339(row.get("created_at")),
    }
}

fn parse_optional_uuid(value: Option<&str>) -> Result<Option<Uuid>, ApiError> {
    match value {
        Some(v) => Ok(Some(Uuid::parse_str(v).map_err(|_| {
            ApiError::bad_request(0x00FF0001, "invalid UUID parameter")
        })?)),
        None => Ok(None),
    }
}

fn build_admin_server_where<'a>(
    owner_uuid: &'a Option<Uuid>,
    cluster_uuid: &'a Option<Uuid>,
) -> (String, Vec<&'a (dyn tokio_postgres::types::ToSql + Sync)>) {
    let mut clauses = Vec::new();
    let mut params: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = Vec::new();

    if let Some(uid) = owner_uuid {
        params.push(uid);
        clauses.push(format!("c.owner_id = ${}", params.len()));
    }
    if let Some(cid) = cluster_uuid {
        params.push(cid);
        clauses.push(format!("s.cluster_id = ${}", params.len()));
    }

    let where_clause = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };

    (where_clause, params)
}

// ── Admin Server Actions ─────────────────────────────────

async fn admin_block_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(server_id): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    let auth = require_admin(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;
    set_server_platform_paused(&state, &headers, &auth, server_id, true).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn admin_unblock_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(server_id): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    let auth = require_admin(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;
    set_server_platform_paused(&state, &headers, &auth, server_id, false).await?;
    Ok(StatusCode::NO_CONTENT)
}

// The audit rows of the server-scoped writes of a platform admin (VEZHA-82, slice A): block,
// unblock, the IP-stick mode, the licence issue and the licence assignment of a platform
// admin. The shape is that of the alert writes (VEZHA-106): ONE statement in which the write
// is a data-modifying CTE and the `audit_log` row reads FROM its `RETURNING`, so the row exists
// if and only if the write changed a row (nothing for a refusal, a 404, an unknown id, a
// failed write), and exactly one per write, atomically, with no `BEGIN` on the shared
// connection. A failing audit insert fails the statement: the caller gets the 500 of the write
// and nothing was written. The row is `resource_type` "Server", `resource_id` the server, under
// the cluster STORED on the server's row (never a path's), the admin as the actor, the client
// address, and metadata of ids and fixed values only (never a caller's text, never a secret).
// Actions: `ServerBlock`, `ServerUnblock`, `ServerIpStickModeSet`, `LicenseIssue`,
// `LicenseAssign` (and `ServerMetricsClear`, VEZHA-90, which is written by `audit_server_write`).
// The platform-level writes that have no cluster (customer block / unblock / delete, create
// licence, role change) are not audited: `audit_log.cluster_id` is NOT NULL (TESTING.md).

/// `$1` server, `$2` the new `platform_paused`, `$3` the actor, `$4` the client address.
const SET_SERVER_PLATFORM_PAUSED_SQL: &str = "\
WITH upd AS ( \
  UPDATE servers SET platform_paused = $2::boolean WHERE id = $1::uuid \
  RETURNING id, cluster_id \
), audit AS ( \
  INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
  SELECT gen_random_uuid(), upd.cluster_id, $3::uuid, \
         CASE WHEN $2::boolean THEN 'ServerBlock' ELSE 'ServerUnblock' END, \
         'Server', upd.id, '{}'::jsonb, $4::text \
  FROM upd \
  RETURNING id \
) \
SELECT id FROM upd";

/// `$1` server, `$2` the new `ip_stick_mode`, `$3` the actor, `$4` the client address.
const SET_SERVER_IP_STICK_MODE_SQL: &str = "\
WITH upd AS ( \
  UPDATE servers SET ip_stick_mode = $2::boolean WHERE id = $1::uuid \
  RETURNING id, cluster_id \
), audit AS ( \
  INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
  SELECT gen_random_uuid(), upd.cluster_id, $3::uuid, 'ServerIpStickModeSet', \
         'Server', upd.id, jsonb_build_object('enabled', $2::boolean), $4::text \
  FROM upd \
  RETURNING id \
) \
SELECT id FROM upd";

async fn set_server_platform_paused(
    state: &AppState,
    headers: &HeaderMap,
    auth: &AuthContext,
    server_id: Uuid,
    paused: bool,
) -> Result<(), ApiError> {
    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let ip = extract_client_ip(headers);
    let row = client
        .query_opt(
            SET_SERVER_PLATFORM_PAUSED_SQL,
            &[&server_id, &paused, &auth.user_id, &ip],
        )
        .await
        .map_err(|e| db_error("failed to update server", e))?;
    if row.is_none() {
        return Err(ApiError::not_found(0x00080003, "server not found"));
    }
    Ok(())
}

async fn admin_set_ip_stick_mode(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(server_id): AxumPath<String>,
    Json(payload): Json<IpStickModeRequest>,
) -> Result<StatusCode, ApiError> {
    let auth = require_admin(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let ip = extract_client_ip(&headers);
    let row = client
        .query_opt(
            SET_SERVER_IP_STICK_MODE_SQL,
            &[&server_id, &payload.enabled, &auth.user_id, &ip],
        )
        .await
        .map_err(|e| db_error("failed to set ip stick mode", e))?;
    if row.is_none() {
        return Err(ApiError::not_found(0x00080005, "server not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

// The `is_active` / `is_pending` labels of the licence routes are decided by the DATABASE, from
// its own `CURRENT_DATE`: the date the ingress's licence checks (`resolve_license`) compare
// with. Computing them from the application's UTC date (`datetime::today()`) showed a licence
// the agent is admitted under as inactive or pending, and one that is over as active, for
// hours every day whenever the database's time zone is not UTC (VEZHA-180). These are macros
// so that a query can `concat!` them in. Use them in every query that feeds
// `license_response_from_row` / `assignment_response_from_row`.

/// The condition "this licence licenses a server today" for the `licenses` row aliased `$alias`
/// (BERSERK fix batch 1, VEZHA-76): the licence-side conditions of `licence_resolver::in_force`
/// (`is_active`, not paused, not deleted, `start_date <= today <= end_date`; a cancel also sets
/// `cancelled_at`), on the DATABASE's `CURRENT_DATE`. An assignment statement releases the
/// server's previous assignment only when the NEW licence passes this, so the server is never
/// left with no licence today.
macro_rules! licence_in_force_today {
    ($alias:literal) => {
        concat!(
            $alias,
            ".is_active AND ",
            $alias,
            ".paused_at IS NULL AND ",
            $alias,
            ".cancelled_at IS NULL AND ",
            $alias,
            ".deleted_at IS NULL AND ",
            $alias,
            ".start_date <= CURRENT_DATE AND ",
            $alias,
            ".end_date >= CURRENT_DATE"
        )
    };
}

/// A `licenses` row's label: not paused, cancelled or deleted, and today within its dates.
macro_rules! license_is_active_today {
    () => {
        "(paused_at IS NULL AND cancelled_at IS NULL AND deleted_at IS NULL \
          AND start_date <= CURRENT_DATE AND end_date >= CURRENT_DATE) AS is_active_today"
    };
}

/// A `server_license_assignments sla` row's label: not deactivated and not yet activated.
macro_rules! assignment_is_pending_today {
    () => {
        "(sla.deactivated_at IS NULL AND sla.activates_at > CURRENT_DATE) AS is_pending_today"
    };
}

async fn admin_list_server_license_assignments(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(server_id): AxumPath<String>,
) -> Result<Json<Vec<ServerLicenseAssignmentResponse>>, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;

    // VEZHA-33 D3: the pool's 503 without a business database (it was a 200 with an empty list)
    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;

    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let rows = client
        .query(
            concat!(
                "SELECT sla.id, sla.server_id, sla.license_id, \
                        sla.activates_at, sla.deactivated_at, ",
                assignment_is_pending_today!(),
                ", l.level, l.duration_months, l.end_date \
                 FROM server_license_assignments sla \
                 JOIN licenses l ON l.id = sla.license_id \
                 WHERE sla.server_id = $1 \
                 ORDER BY sla.activates_at DESC"
            ),
            &[&server_id],
        )
        .await
        .map_err(|e| db_error("failed to list license assignments", e))?;

    Ok(Json(
        rows.iter().map(assignment_response_from_row).collect(),
    ))
}

async fn cancel_license(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(license_id): AxumPath<String>,
    Json(payload): Json<CancelLicenseRequest>,
) -> Result<Json<LicenseResponse>, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let license_id = parse_uuid(&license_id)?;

    // VEZHA-33 D3: the pool's 503 without a business database (it was the 400 "cancel requires
    // database mode" of VEZHA-95)
    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;

    let mut _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;

    let reason = payload
        .reason
        .unwrap_or_else(|| "Cancelled by admin".to_string());
    let comment = payload.comment;

    // A NUL byte in the reason or the comment is refused by Postgres when the UPDATE is bound,
    // before its WHERE decides anything, so on this one input the statement below would answer
    // 500 for an unknown, a deleted and an already cancelled licence alike. The code before
    // VEZHA-98 read the licence first and answered 404 / 409 for those; it is kept for them (a
    // licence that is still to be cancelled stays the 500 it always was, nothing is written).
    // Plain input never takes this branch, and it writes nothing, so it opens no race.
    if reason.contains('\0') || comment.as_deref().is_some_and(|c| c.contains('\0')) {
        let existing = client
            .query_opt(
                "SELECT cancelled_at FROM licenses WHERE id = $1 AND deleted_at IS NULL",
                &[&license_id],
            )
            .await
            .map_err(|e| db_error("failed to look up license", e))?
            .ok_or_else(|| ApiError::not_found(0x00080008, "license not found"))?;
        let already: Option<Timestamp> = existing.try_get("cancelled_at").ok().flatten();
        if already.is_some() {
            return Err(ApiError::conflict(0x00080009, "license already cancelled"));
        }
    }

    // VEZHA-33 D3 (the S1 licence protocol, QA N9): the cancel and the release of the licence's
    // assignments are ONE transaction under the licence's advisory lock (`lock_license`), the lock
    // the attach takes (`lock_server_licenses`): an attach that is running either committed before
    // this one starts, so its assignment is released below, or starts after the commit and judges
    // the cancelled licence. A failing second statement leaves the licence NOT cancelled.
    let tx = _pool_guard
        .begin()
        .await
        .map_err(|e| db_error("failed to begin the license cancel", e))?;
    lock_license(&tx, license_id)
        .await
        .map_err(|e| db_error("failed to lock the license for the cancel", e))?;

    // One conditional statement (VEZHA-98): the guard `cancelled_at IS NULL` is part of the
    // UPDATE itself, so there is no gap between a read and the write in which a second cancel
    // could pass the same check. A concurrent cancel waits on the row lock, re-evaluates the
    // WHERE against the row the first one committed, matches nothing and answers 409: the time
    // and the reason of the FIRST cancellation are never overwritten.
    let cancelled = tx
        .query_opt(
            concat!(
                "UPDATE licenses \
                 SET cancelled_at = NOW(), \
                     cancel_reason = $2, \
                     cancel_comment = $3, \
                     is_active = false \
                 WHERE id = $1 \
                   AND deleted_at IS NULL \
                   AND cancelled_at IS NULL \
                 RETURNING *, ",
                license_is_active_today!()
            ),
            &[&license_id, &reason, &comment],
        )
        .await
        .map_err(|e| db_error("failed to cancel license", e))?;

    let Some(row) = cancelled else {
        // Nothing was written. Tell an unknown (or deleted) licence from one that is already
        // cancelled; a licence is never un-cancelled, so a row that is still there was cancelled.
        let known = tx
            .query_opt(
                "SELECT 1 FROM licenses WHERE id = $1 AND deleted_at IS NULL",
                &[&license_id],
            )
            .await
            .map_err(|e| db_error("failed to look up license", e))?;
        // nothing was written: the transaction ends at once and the connection goes back
        tx.rollback()
            .await
            .map_err(|e| db_error("failed to end the license cancel", e))?;
        if known.is_none() {
            return Err(ApiError::not_found(0x00080008, "license not found"));
        }
        return Err(ApiError::conflict(0x00080009, "license already cancelled"));
    };

    tx.execute(
        "UPDATE server_license_assignments \
         SET deactivated_at = CURRENT_DATE \
         WHERE license_id = $1 \
           AND deactivated_at IS NULL",
        &[&license_id],
    )
    .await
    .map_err(|e| db_error("failed to deactivate assignments", e))?;
    tx.commit()
        .await
        .map_err(|e| db_error("failed to commit the license cancel", e))?;

    Ok(Json(license_response_from_row(&row)))
}

fn validate_customer_sort_col(field: &str) -> &'static str {
    match field {
        "email" => "u.email",
        "name" => "u.name",
        "createdAt" | "created_at" => "u.created_at",
        "clusterCount" | "cluster_count" => "cluster_count",
        "serverCount" | "server_count" => "server_count",
        "licenseCount" | "license_count" => "license_count",
        _ => "u.created_at",
    }
}

fn validate_sort_dir(order: &str) -> &'static str {
    match order.to_uppercase().as_str() {
        "ASC" | "ASCEND" => "ASC",
        "DESC" | "DESCEND" => "DESC",
        _ => "DESC",
    }
}

async fn list_admin_customers(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<CustomerListQuery>,
) -> Result<Json<CustomerListResponse>, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    // Checked before the database is touched (VEZHA-193), so a bad bound is the 400 whatever the
    // state of the pool.
    let from = parse_customer_list_bound(query.from.as_deref(), CUSTOMER_LIST_FROM_INVALID)?;
    let to = parse_customer_list_bound(query.to.as_deref(), CUSTOMER_LIST_TO_INVALID)?;

    // VEZHA-33 D3: the database is the only source; without one the pool's 503.
    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    list_admin_customers_db(client, &query, from, to).await
}

/// The fixed texts of the 400 for an unreadable `from` / `to` of the customer list: they name the
/// parameter and the format that is accepted, never the reader or the value.
const CUSTOMER_LIST_FROM_INVALID: &str = "invalid from: expected an RFC 3339 date-time";
const CUSTOMER_LIST_TO_INVALID: &str = "invalid to: expected an RFC 3339 date-time";

/// One bound of the customer list (`from` / `to`, VEZHA-193): absent or empty = no filter, strict
/// RFC 3339 (`datetime::parse_rfc3339`: a date-time with an offset or `Z`, a fraction allowed) = the
/// instant, anything else (also a blank, a date without a time, an offset without a colon) = 400
/// `codes::ERR_CUSTOMER_LIST_BOUND_INVALID` with `invalid_text`. Until VEZHA-193 such a value was
/// read by a permissive reader and, when even that failed, silently dropped.
fn parse_customer_list_bound(
    value: Option<&str>,
    invalid_text: &'static str,
) -> Result<Option<Timestamp>, ApiError> {
    match value {
        // The reader is chrono-compatible (shared with other routes, golden-tested against chrono) and
        // so takes U+2212 (the Unicode minus) as the sign of an offset, which Postgres and RFC 3339
        // refuse: this route's contract is the Postgres/ISO reading, so it is refused here (QA, VEZHA-193).
        Some(s) if !s.is_empty() && !s.contains('\u{2212}') => {
            datetime::parse_rfc3339(s).map(Some).ok_or_else(|| {
                ApiError::bad_request(codes::ERR_CUSTOMER_LIST_BOUND_INVALID, invalid_text)
            })
        }
        Some(s) if !s.is_empty() => Err(ApiError::bad_request(
            codes::ERR_CUSTOMER_LIST_BOUND_INVALID,
            invalid_text,
        )),
        _ => Ok(None),
    }
}

async fn list_admin_customers_db(
    client: &tokio_postgres::Client,
    query: &CustomerListQuery,
    from: Option<Timestamp>,
    to: Option<Timestamp>,
) -> Result<Json<CustomerListResponse>, ApiError> {
    let window = pagination::page_window_u32(
        query.page,
        query.page_size,
        50,
        pagination::LIST_MAX_PAGE_SIZE,
    );
    let (page, page_size) = (window.page_u32(), window.page_size_u32());
    let (limit, offset) = (window.page_size, window.offset);
    let search: Option<String> = query
        .search
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(escape_like);
    let search = search.as_deref();

    let col = query
        .sort_field
        .as_deref()
        .map(validate_customer_sort_col)
        .unwrap_or("u.created_at");
    let dir = query
        .sort_order
        .as_deref()
        .map(validate_sort_dir)
        .unwrap_or("DESC");

    let has_licenses = table_exists(client, "licenses").await?;
    let license_join = if has_licenses {
        "LEFT JOIN (\
             SELECT customer_id, COUNT(*)::BIGINT AS cnt \
             FROM licenses WHERE deleted_at IS NULL \
             GROUP BY customer_id\
         ) lc ON lc.customer_id = u.id"
    } else {
        ""
    };
    let license_col = if has_licenses {
        "COALESCE(lc.cnt, 0)"
    } else {
        "0::BIGINT"
    };

    let deleted_clause = if query.include_deleted {
        ""
    } else {
        " AND u.deleted_at IS NULL"
    };

    let count_sql = format!(
        "SELECT COUNT(*)::BIGINT AS total FROM app_users u \
         WHERE ($1::TEXT IS NULL \
                OR u.email ILIKE '%' || $1 || '%' \
                OR u.name ILIKE '%' || $1 || '%') \
           AND ($2::TIMESTAMPTZ IS NULL OR u.created_at >= $2) \
           AND ($3::TIMESTAMPTZ IS NULL OR u.created_at <= $3)\
           {deleted_clause}"
    );
    let total_row = client
        .query_one(&count_sql, &[&search, &from, &to])
        .await
        .map_err(|e| db_error("failed to count customers", e))?;
    let total_i64: i64 = total_row.get("total");
    let total = total_i64.clamp(0, i64::from(u32::MAX)) as u32;

    let data_sql = format!(
        "SELECT u.id, u.email, u.name, u.is_admin, u.created_at, \
                u.blocked_at, u.deleted_at, \
                COALESCE(cc.cnt, 0) AS cluster_count, \
                COALESCE(sc.cnt, 0) AS server_count, \
                {license_col} AS license_count, \
                0::BIGINT AS active_ssh_sessions, \
                0::BIGINT AS active_vnc_sessions \
         FROM app_users u \
         LEFT JOIN (\
             SELECT owner_id, COUNT(*)::BIGINT AS cnt \
             FROM clusters GROUP BY owner_id\
         ) cc ON cc.owner_id = u.id \
         LEFT JOIN (\
             SELECT cl.owner_id, COUNT(*)::BIGINT AS cnt \
             FROM servers sv \
             JOIN clusters cl ON cl.id = sv.cluster_id \
             GROUP BY cl.owner_id\
         ) sc ON sc.owner_id = u.id \
         {license_join} \
         WHERE ($1::TEXT IS NULL \
                OR u.email ILIKE '%' || $1 || '%' \
                OR u.name ILIKE '%' || $1 || '%') \
           AND ($2::TIMESTAMPTZ IS NULL OR u.created_at >= $2) \
           AND ($3::TIMESTAMPTZ IS NULL OR u.created_at <= $3)\
           {deleted_clause} \
         ORDER BY {col} {dir} \
         LIMIT $4 OFFSET $5"
    );
    let rows = client
        .query(&data_sql, &[&search, &from, &to, &limit, &offset])
        .await
        .map_err(|e| db_error("failed to list customers", e))?;

    let items = rows
        .iter()
        .map(|row| {
            let blocked_at: Option<Timestamp> = row.get("blocked_at");
            let deleted_at: Option<Timestamp> = row.get("deleted_at");
            CustomerRowResponse {
                id: row.get::<_, Uuid>("id").to_string(),
                email: row.get("email"),
                name: row.get("name"),
                is_platform_admin: row.get("is_admin"),
                created_at: to_rfc3339(row.get("created_at")),
                cluster_count: row.get("cluster_count"),
                server_count: row.get("server_count"),
                license_count: row.get("license_count"),
                active_ssh_sessions: row.get("active_ssh_sessions"),
                active_vnc_sessions: row.get("active_vnc_sessions"),
                blocked_at: blocked_at.map(to_rfc3339),
                deleted_at: deleted_at.map(to_rfc3339),
            }
        })
        .collect();

    Ok(Json(CustomerListResponse {
        total,
        page,
        page_size,
        items,
    }))
}

async fn list_customer_licenses(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(customer_id): AxumPath<String>,
) -> Result<Json<Vec<LicenseResponse>>, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let customer_id = parse_uuid(&customer_id)?;

    // VEZHA-33 D3: the database is the only source; without one the pool's 503 (it was a 200 with
    // an empty list).
    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    if !table_exists(client, "licenses").await? {
        return Ok(Json(Vec::new()));
    }

    let rows = client
        .query(
            concat!(
                "SELECT id, customer_id, level, start_date, duration_months, end_date, \
                 paused_at, pause_reason, created_by_user_id, created_at, \
                 cancelled_at, cancel_reason, cancel_comment, deleted_at, ",
                license_is_active_today!(),
                " FROM licenses \
                 WHERE customer_id = $1 AND deleted_at IS NULL \
                 ORDER BY created_at DESC"
            ),
            &[&customer_id],
        )
        .await
        .map_err(|err| db_error("failed to list customer licenses", err))?;

    let licenses = rows.iter().map(license_response_from_row).collect();
    Ok(Json(licenses))
}

async fn stream_admin_dashboard(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    // VEZHA-144: the Origin first, before the credential is read (one check, four upgrade routes).
    require_allowed_ws_origin(&state, &headers)?;
    // VEZHA-143 (and VEZHA-99): the credential is the Authorization header or the auth cookie,
    // read by the function the tunnels use (`extract_bearer_token`, via `extract_streaming_token`).
    // The `?token=` query string is not read at all: a request that carries its token only there
    // is a request without a credential (401, nothing upgraded), and the token never reaches a
    // response or a log line because nothing here touches the query.
    let token = extract_bearer_token(&headers)
        .ok_or_else(|| ApiError::unauthorized(0x0008000A, "missing bearer token"))?;
    let auth = require_user_from_token(&state, token).await?;
    if !auth.is_admin {
        return Err(ApiError::forbidden(
            0x0008000B,
            "platform admin role is required",
        ));
    }

    // its own counter (`acquire_dashboard`): the dashboards of an administrator do not take the
    // slots of their terminals, and the terminals do not refuse the dashboard
    let stream_permit = state.abuse.acquire_dashboard(auth.user_id)?;
    let user_id = auth.user_id;
    let watchdog_state = state.clone();
    let app_state = state.clone();
    Ok(ws
        .on_upgrade(move |socket| async move {
            let _stream_permit = stream_permit;
            run_ws_with_session_watchdog(
                watchdog_state,
                user_id,
                SessionRecheck::PlatformAdmin,
                stream_admin_dashboard_socket(socket, app_state),
            )
            .await;
        })
        .into_response())
}

async fn stream_admin_dashboard_socket(mut socket: WebSocket, state: Arc<AppState>) {
    loop {
        let snapshot = match build_admin_dashboard_snapshot(&state).await {
            Ok(snapshot) => snapshot,
            Err(err) => {
                error!(?err, "failed to build admin dashboard snapshot");
                break;
            }
        };

        let payload = match serde_json::to_string(&snapshot) {
            Ok(payload) => payload,
            Err(err) => {
                error!(?err, "failed to serialize admin dashboard snapshot");
                break;
            }
        };

        if socket.send(Message::Text(payload.into())).await.is_err() {
            break;
        }

        let sleep = tokio::time::sleep(StdDuration::from_secs(3));
        tokio::pin!(sleep);
        tokio::select! {
            _ = &mut sleep => {}
            incoming = socket.next() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }
}

async fn build_admin_dashboard_snapshot(
    state: &AppState,
) -> Result<AdminDashboardSnapshotResponse, ApiError> {
    // VEZHA-33 D3: the database is the only source; without one the pool's 503 (the dashboard
    // socket then ends like it does on a failing snapshot).
    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    // VEZHA-33 D3 QA F4 (N2): the metrics count is taken BEFORE the business connection, so no
    // business connection is held while this tick waits for a metrics one (200 ticks beside the
    // ordinary requests held the whole business pool of 10 behind the metrics pool of 4).
    let online_servers = count_online_servers(state).await;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    build_admin_dashboard_snapshot_db(client, state, online_servers).await
}

/// Servers with a metric sample within 120 s, from the metrics database (0 without one, and when
/// it cannot be reached or asked).
async fn count_online_servers(state: &AppState) -> i64 {
    if let Some(ref met_pool) = state.metrics_db {
        match met_pool.get().await {
            Ok(mdb) => mdb
                .query_one(
                    "SELECT COUNT(DISTINCT server_id)::BIGINT AS cnt \
                     FROM metric_samples \
                     WHERE recorded_at > NOW() - INTERVAL '120 seconds'",
                    &[],
                )
                .await
                .map(|r| r.get::<_, i64>("cnt"))
                .unwrap_or(0),
            Err(_) => 0,
        }
    } else {
        0
    }
}

async fn build_admin_dashboard_snapshot_db(
    client: &tokio_postgres::Client,
    state: &AppState,
    online_servers: i64,
) -> Result<AdminDashboardSnapshotResponse, ApiError> {
    let total_users = query_count(client, "SELECT COUNT(*)::BIGINT FROM app_users").await?;
    let total_admins = query_count(
        client,
        "SELECT COUNT(*)::BIGINT FROM app_users WHERE is_admin = TRUE",
    )
    .await?;
    let total_clusters = query_count(client, "SELECT COUNT(*)::BIGINT FROM clusters").await?;
    let total_servers = query_count(client, "SELECT COUNT(*)::BIGINT FROM servers").await?;
    let total_customers = total_users - total_admins;

    let rows = client
        .query(
            "SELECT COALESCE(u.license_level, 'Free') AS license_level, \
             COUNT(s.id)::BIGINT AS server_count \
             FROM servers s \
             JOIN clusters c ON c.id = s.cluster_id \
             JOIN app_users u ON u.id = c.owner_id \
             GROUP BY COALESCE(u.license_level, 'Free')",
            &[],
        )
        .await
        .map_err(|err| db_error("failed to build servers-by-license snapshot", err))?;

    let mut servers_by_license = HashMap::new();
    for row in &rows {
        servers_by_license.insert(
            row.get::<_, String>("license_level"),
            row.get::<_, i64>("server_count"),
        );
    }

    // The live terminal / VNC sessions are counted from the hub's tunnel registry, one entry per
    // session (VEZHA-149), not from the audit log: an open/close row pair cannot tell two
    // concurrent sessions of one user and server apart, VNC writes no audit row, and a session
    // that died with its process never got a close row.
    let live = state.agent_hub.live_session_counts().await;

    Ok(AdminDashboardSnapshotResponse {
        total_users,
        total_admins,
        total_customers,
        total_clusters,
        total_servers,
        online_servers,
        servers_by_license,
        active_terminal_sessions: live.terminals,
        active_vnc_sessions: live.vnc,
    })
}

async fn query_count(client: &tokio_postgres::Client, sql: &str) -> Result<i64, ApiError> {
    let row = client
        .query_one(sql, &[])
        .await
        .map_err(|err| db_error("failed to query dashboard count", err))?;
    Ok(row.get::<_, i64>(0))
}

// The geo block routes (VEZHA-33 D3): the database is the only source. Without a business database
// every one of them answers the pool's 503 `0x00090001` (they acted on an in-memory map of their own
// before); nothing is mirrored any more (the maps are gone): the next request reads what the
// database holds, whichever replica wrote it.
async fn get_geo_blocks_by_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(user_id): AxumPath<String>,
) -> Result<Json<Vec<GeoBlockResponse>>, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let user_id = parse_uuid(&user_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let rows = client
        .query(
            "SELECT id, customer_id, level, code, created_at \
             FROM geo_blocks \
             WHERE customer_id = $1 \
             ORDER BY created_at ASC",
            &[&user_id],
        )
        .await
        .map_err(|err| db_error("failed to list geo blocks", err))?;

    let geo_blocks = rows
        .iter()
        .map(geo_block_from_row)
        .map(|block| geo_block_to_response(&block))
        .collect();
    Ok(Json(geo_blocks))
}

async fn create_geo_block_by_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<CreateGeoBlockRequest>,
) -> Result<(StatusCode, Json<GeoBlockResponse>), ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let user_id = parse_uuid(&payload.user_id)?;

    if !is_valid_geo_level(&payload.level) {
        return Err(ApiError::bad_request(0x0008000C, "invalid geo block level"));
    }
    validate_geo_code(&payload.level, &payload.code)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let user_exists = owner_standing::read_user(client, &user_id)
        .await
        .map_err(|err| db_error("failed to check geo block user", err))?;
    if !user_exists.exists() {
        return Err(ApiError::bad_request(
            0x0008000D,
            "user for geo block was not found",
        ));
    }

    ensure_legacy_user_row(client, user_id).await?;
    let block = GeoBlock {
        id: Uuid::new_v4(),
        customer_id: user_id,
        level: payload.level,
        code: payload.code,
        created_at: datetime::now(),
    };

    // VEZHA-92 (the VEZHA-135 shape): the SELECT answers the sequential duplicate, also in a
    // database whose unique index could not be created (LIMIT 1: such a database may hold the
    // pair several times); the insert is the check for the concurrent one: a request that
    // lost the race inserts nothing (no conflict target: it works with or without the
    // index) and is refused with the same 409. The user vanishing between the check above
    // and the insert (foreign key, 23503) is the same 400 as the check.
    let existing = client
        .query_opt(
            "SELECT id FROM geo_blocks \
             WHERE customer_id = $1 AND level = $2 AND code = $3 LIMIT 1",
            &[&block.customer_id, &block.level, &block.code],
        )
        .await
        .map_err(|err| db_error("failed to check duplicate geo block", err))?;
    if existing.is_some() {
        return Err(geo_block_exists());
    }
    let inserted = client
        .execute(
            "INSERT INTO geo_blocks (id, customer_id, level, code, created_at) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT DO NOTHING",
            &[
                &block.id,
                &block.customer_id,
                &block.level,
                &block.code,
                &block.created_at,
            ],
        )
        .await
        .map_err(|err| {
            if is_foreign_key_violation(&err) {
                return ApiError::bad_request(0x0008000D, "user for geo block was not found");
            }
            db_error("failed to create geo block", err)
        })?;
    if inserted == 0 {
        return Err(geo_block_exists());
    }

    let response = geo_block_to_response(&block);
    Ok((StatusCode::CREATED, Json(response)))
}

async fn delete_geo_block(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(geo_block_id): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let geo_block_id = parse_uuid(&geo_block_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let removed = client
        .execute("DELETE FROM geo_blocks WHERE id = $1", &[&geo_block_id])
        .await
        .map_err(|err| db_error("failed to delete geo block", err))?;
    if removed == 0 {
        return Err(ApiError::not_found(0x0008000F, "geo block not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn list_global_geo_blocks(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<GlobalGeoBlockResponse>>, ApiError> {
    let _ = require_admin(&headers, &state).await?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let rows = client
        .query(
            "SELECT id, level, code, block_type, created_at \
             FROM global_geo_blocks ORDER BY created_at ASC",
            &[],
        )
        .await
        .map_err(|e| db_error("failed to list global geo blocks", e))?;

    let items: Vec<GlobalGeoBlockResponse> = rows
        .iter()
        .map(global_geo_block_from_row)
        .map(|b| global_geo_block_to_response(&b))
        .collect();
    Ok(Json(items))
}

async fn create_global_geo_block(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<CreateGlobalGeoBlockRequest>,
) -> Result<(StatusCode, Json<GlobalGeoBlockResponse>), ApiError> {
    let _ = require_admin(&headers, &state).await?;

    if !is_valid_geo_level(&payload.level) {
        return Err(ApiError::bad_request(0x00080011, "invalid geo block level"));
    }
    if !is_valid_global_block_type(&payload.block_type) {
        return Err(ApiError::bad_request(0x00080012, "invalid block type"));
    }
    validate_geo_code(&payload.level, &payload.code)?;

    let block = GlobalGeoBlock {
        id: Uuid::new_v4(),
        level: payload.level,
        code: payload.code,
        block_type: payload.block_type,
        created_at: datetime::now(),
    };

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    client
        .execute(
            "INSERT INTO global_geo_blocks \
             (id, level, code, block_type, created_at) \
             VALUES ($1, $2, $3, $4, $5)",
            &[
                &block.id,
                &block.level,
                &block.code,
                &block.block_type,
                &block.created_at,
            ],
        )
        .await
        .map_err(|e| geo_block_insert_error("failed to create global geo block", e))?;

    let resp = global_geo_block_to_response(&block);
    Ok((StatusCode::CREATED, Json(resp)))
}

async fn delete_global_geo_block(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let id = parse_uuid(&id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let removed = client
        .execute("DELETE FROM global_geo_blocks WHERE id = $1", &[&id])
        .await
        .map_err(|e| db_error("failed to delete global geo block", e))?;
    if removed == 0 {
        return Err(ApiError::not_found(
            0x00080013,
            "global geo block not found",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// The returned row of a user PUT into the in-memory user entry (the pre-D3 write-through; see the
/// comment of `update_user_license`). The store lock is held for the insert only.
async fn refresh_store_user(state: &AppState, user: &User) {
    let mut store = state.store.write().await;
    store.users.insert(user.id, user.clone());
}

/// The four user PUTs (license, pause, ip-policy, role; VEZHA-87) share one shape: ONE UPDATE that
/// skips a deleted account (`AND deleted_at IS NULL`, so a deleted or unknown id is the route's own
/// 404 and nothing is written) and RETURNS the whole row with `blocked_at` / `deleted_at`. The
/// answer is built from that row, so a blocked account shows its real `blockedAt`. The row lock the
/// UPDATE takes makes a block or a delete that commits first visible to it. The first three write
/// the returned row into the in-memory user entry (`refresh_store_user`) AFTER the UPDATE's commit
/// and after the pooled connection went back, as they did before VEZHA-33 D3 (QA F5: the peer-admin
/// guard `target_is_platform_admin` of the F1 slice still reads `is_admin` from that entry, so
/// dropping the refresh changed which answer a block gave after an out-of-band demotion). The cache
/// write is a blind insert on purpose: re-reading the row under the store write lock would hold that
/// lock across a database round trip, so the two out-of-order cache writes this leaves open are an
/// OWNER NOTE in `TESTING.md` (VEZHA-87 TL review), not a fix. The role change mirrors in
/// `change_user_role` (F1). F1 deletes the map and this helper with it.
async fn update_user_license(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(user_id): AxumPath<String>,
    Json(payload): Json<UpdateLicenseRequest>,
) -> Result<Json<AdminUserResponse>, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let user_id = parse_uuid(&user_id)?;

    if !is_valid_license_level(&payload.license_level) {
        return Err(ApiError::bad_request(0x00080015, "invalid license level"));
    }

    let license_expires_at = parse_optional_datetime(payload.license_expires_at.as_deref())?;
    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let row = client
        .query_opt(
            "UPDATE app_users \
             SET license_level = $2, license_expires_at = $3 \
             WHERE id = $1 AND deleted_at IS NULL \
             RETURNING id, email, password, name, is_admin, created_at, license_level, \
                       license_expires_at, platform_paused, ip_mismatch_policy, \
                       blocked_at, deleted_at",
            &[&user_id, &payload.license_level, &license_expires_at],
        )
        .await
        .map_err(|err| db_error("failed to update user license", err))?;
    let Some(row) = row else {
        return Err(ApiError::not_found(0x00080016, "user not found"));
    };
    let user = user_from_row(&row);
    ensure_legacy_user_row(client, user_id).await?;
    drop(_pool_guard);
    refresh_store_user(&state, &user).await;

    Ok(Json(admin_user_to_response(&user)))
}

async fn update_user_pause(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(user_id): AxumPath<String>,
    Json(payload): Json<UpdatePauseRequest>,
) -> Result<Json<AdminUserResponse>, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let user_id = parse_uuid(&user_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let row = client
        .query_opt(
            "UPDATE app_users \
             SET platform_paused = $2 \
             WHERE id = $1 AND deleted_at IS NULL \
             RETURNING id, email, password, name, is_admin, created_at, license_level, \
                       license_expires_at, platform_paused, ip_mismatch_policy, \
                       blocked_at, deleted_at",
            &[&user_id, &payload.paused],
        )
        .await
        .map_err(|err| db_error("failed to update user pause state", err))?;
    let Some(row) = row else {
        return Err(ApiError::not_found(0x00080018, "user not found"));
    };
    let user = user_from_row(&row);
    ensure_legacy_user_row(client, user_id).await?;
    drop(_pool_guard);
    refresh_store_user(&state, &user).await;

    Ok(Json(admin_user_to_response(&user)))
}

async fn update_user_ip_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(user_id): AxumPath<String>,
    Json(payload): Json<UpdateIpPolicyRequest>,
) -> Result<Json<AdminUserResponse>, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let user_id = parse_uuid(&user_id)?;

    if !is_valid_ip_policy(&payload.ip_mismatch_policy) {
        return Err(ApiError::bad_request(
            0x0008001A,
            "invalid ip mismatch policy",
        ));
    }

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let row = client
        .query_opt(
            "UPDATE app_users \
             SET ip_mismatch_policy = $2 \
             WHERE id = $1 AND deleted_at IS NULL \
             RETURNING id, email, password, name, is_admin, created_at, license_level, \
                       license_expires_at, platform_paused, ip_mismatch_policy, \
                       blocked_at, deleted_at",
            &[&user_id, &payload.ip_mismatch_policy],
        )
        .await
        .map_err(|err| db_error("failed to update user IP policy", err))?;
    let Some(row) = row else {
        return Err(ApiError::not_found(0x0008001B, "user not found"));
    };
    let user = user_from_row(&row);
    ensure_legacy_user_row(client, user_id).await?;
    drop(_pool_guard);
    refresh_store_user(&state, &user).await;

    Ok(Json(admin_user_to_response(&user)))
}

/// Serialises the role changes of this process (VEZHA-84). The peer-admin check, the identity
/// provider calls and the store are separate steps; without it a role change that began on a
/// user who was not yet an admin could remove the role of a peer another admin granted in
/// between. (Role changes made in Keycloak itself are outside any lock of ours.)
static ROLE_CHANGE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// `PUT /api/platform-admin/users/{id}/role` (VEZHA-84, an orchestrator default pending the
/// owner's veto; TESTING.md "The platform-admin role is driven in Keycloak"). The role is owned
/// by the identity provider: the platform-admin claim of the user's token overwrites the stored
/// flag at every request. So the change is made in Keycloak (the realm role
/// [`PLATFORM_ADMIN_REALM_ROLE`] is granted or removed) and only after that succeeded is the
/// flag stored; a Keycloak failure answers the identity-provider failure and stores nothing.
/// The refusals come first and make no Keycloak call: yourself demoted (400), another platform
/// admin (403, VEZHA-88), an unknown user (404).
async fn update_user_role(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(user_id): AxumPath<String>,
    Json(payload): Json<UpdateUserRoleRequest>,
) -> Result<Json<AdminUserResponse>, ApiError> {
    let auth = require_admin(&headers, &state).await?;
    let user_id = parse_uuid(&user_id)?;

    if auth.user_id == user_id && !payload.is_platform_admin {
        return Err(ApiError::bad_request(0x0008001D, "cannot demote yourself"));
    }
    // VEZHA-84: from here the change is a task of its own. The Keycloak call and the store are
    // two steps with the identity provider ahead after the first; a client that disconnects in
    // between drops THIS future, and a handler that ran inline would never store the flag the
    // identity provider already holds. The task runs to its end whatever happens to the request.
    let state = Arc::clone(&state);
    let admin_id = auth.user_id;
    let make_admin = payload.is_platform_admin;
    tokio::spawn(async move { change_user_role(&state, admin_id, user_id, make_admin).await })
        .await
        .map_err(|e| {
            error!("the role change task ended abnormally: {e}");
            ApiError::internal(
                codes::ERR_ROLE_CHANGE_TASK_FAILED,
                "failed to update user role",
            )
        })?
}

/// The locked part of [`update_user_role`] (VEZHA-84, VEZHA-88): the peer-admin guard, the read
/// of the user, Keycloak FIRST, then the store. It runs as a spawned task, so it completes even
/// when the request that started it is dropped. LOCK ORDER (VEZHA-88): `ROLE_CHANGE_LOCK` is the
/// innermost lock; block and delete of a customer take the per-customer lock first and this one
/// second (see `customer_action`), the role change takes this one only: no cycle.
async fn change_user_role(
    state: &AppState,
    admin_id: Uuid,
    user_id: Uuid,
    make_admin: bool,
) -> Result<Json<AdminUserResponse>, ApiError> {
    let _serial = ROLE_CHANGE_LOCK.lock().await;
    // VEZHA-88: another platform admin's role is not changed from here, either way.
    if admin_id != user_id {
        refuse_if_target_is_platform_admin(state, user_id).await?;
    }

    // The user must exist before the identity provider is asked anything. The connection is
    // given back before the Keycloak calls (VEZHA-97).
    if let Some(ref pool) = state.business_db {
        let found = {
            let conn = pool.get().await?;
            let client: &tokio_postgres::Client = &conn;
            owner_standing::read_user(client, &user_id)
                .await
                .map_err(|e| db_error("failed to read user for role change", e))?
        };
        if !found.is_live() {
            return Err(ApiError::not_found(
                codes::ERR_ROLE_CHANGE_USER_NOT_FOUND,
                "user not found",
            ));
        }
    } else {
        let store = state.store.read().await;
        if !store
            .users
            .get(&user_id)
            .is_some_and(|user| user.deleted_at.is_none())
        {
            return Err(ApiError::not_found(
                codes::ERR_ROLE_CHANGE_USER_NOT_FOUND_IN_STORE,
                "user not found",
            ));
        }
    }

    // The role is changed in Keycloak FIRST; nothing is stored unless that succeeded.
    let admin_token = get_keycloak_admin_token(&state.oidc).await?;
    keycloak_set_platform_admin_role(&state.oidc, &admin_token, &user_id.to_string(), make_admin)
        .await?;

    if let Some(ref pool) = state.business_db {
        let _pool_guard = pool.get().await?;
        let client: &tokio_postgres::Client = &*_pool_guard;
        // The statement itself leaves another admin's row alone (the check above and the
        // write are two steps; a promotion between them must not be undone here).
        let row = client
            .query_opt(
                "UPDATE app_users SET is_admin = $2 \
                 WHERE id = $1 AND deleted_at IS NULL \
                   AND (is_admin = FALSE OR id = $3) \
                 RETURNING id, email, password, name, is_admin, \
                           created_at, license_level, \
                           license_expires_at, platform_paused, \
                           ip_mismatch_policy, blocked_at, deleted_at",
                &[&user_id, &make_admin, &admin_id],
            )
            .await
            .map_err(|e| db_error("failed to update user role", e))?;
        let Some(row) = row else {
            refuse_if_target_is_platform_admin(state, user_id).await?;
            return Err(ApiError::not_found(
                codes::ERR_ROLE_CHANGE_USER_NOT_FOUND,
                "user not found",
            ));
        };
        let user = user_from_row(&row);

        let mut store = state.store.write().await;
        store.users.insert(user.id, user.clone());
        drop(store);

        return Ok(Json(admin_user_to_response(&user)));
    }

    let mut store = state.store.write().await;
    let user = store
        .users
        .get_mut(&user_id)
        .filter(|user| user.deleted_at.is_none())
        .ok_or_else(|| {
            ApiError::not_found(
                codes::ERR_ROLE_CHANGE_USER_NOT_FOUND_IN_STORE,
                "user not found",
            )
        })?;

    user.is_admin = make_admin;
    Ok(Json(admin_user_to_response(user)))
}

/// The one answer of the platform-admin peer guard (VEZHA-88): block, delete and role change
/// of ANOTHER platform admin are refused with 403 `0x00080042` and this text, and nothing
/// changes. (The code stays a literal at the call: `role_refusal_log_tests` scans for it.)
const PEER_ADMIN_REFUSED_TEXT: &str =
    "cannot block, delete or change the role of another platform admin";

/// Whether `target` is a platform admin: the STORED flag (`app_users.is_admin`, which the
/// token's verified admin claim syncs at the target's own requests) or its in-memory mirror
/// says so. A target that does not exist is not an admin (the handler answers its own 404).
/// A database that cannot answer is an error, never "not an admin" (fail closed).
async fn target_is_platform_admin(state: &AppState, target: Uuid) -> Result<bool, ApiError> {
    if let Some(ref pool) = state.business_db {
        let conn = pool.get().await?;
        let client: &tokio_postgres::Client = &conn;
        let standing = owner_standing::read_user(client, &target)
            .await
            .map_err(|e| db_error("failed to read user role", e))?;
        if standing.is_live() && standing.is_admin {
            return Ok(true);
        }
    }
    let store = state.store.read().await;
    Ok(store
        .users
        .get(&target)
        .is_some_and(|user| user.deleted_at.is_none() && user.is_admin))
}

/// `403 0x00080042` when `target` is a platform admin (see
/// `target_is_platform_admin`). Callers apply it to another user only: the self-actions keep
/// their own answers.
async fn refuse_if_target_is_platform_admin(
    state: &AppState,
    target: Uuid,
) -> Result<(), ApiError> {
    if target_is_platform_admin(state, target).await? {
        return Err(ApiError::forbidden(
            codes::ERR_PEER_PLATFORM_ADMIN,
            PEER_ADMIN_REFUSED_TEXT,
        ));
    }
    Ok(())
}

/// One in-process lock per customer the platform-admin block / unblock / delete act on
/// (VEZHA-80, the pattern of `ROLE_CHANGE_LOCK`): those handlers ask the identity provider
/// first and write the row after, so two calls on one customer must not interleave between the
/// two steps. A lock is dropped from the map when its last user lets go.
static CUSTOMER_ACTION_LOCKS: std::sync::OnceLock<
    std::sync::Mutex<HashMap<Uuid, Arc<tokio::sync::Mutex<()>>>>,
> = std::sync::OnceLock::new();

/// Holds the lock of one customer (see `CUSTOMER_ACTION_LOCKS`) until dropped.
struct CustomerActionGuard {
    customer_id: Uuid,
    lock: Arc<tokio::sync::Mutex<()>>,
    held: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Drop for CustomerActionGuard {
    fn drop(&mut self) {
        let locks = CUSTOMER_ACTION_LOCKS.get_or_init(Default::default);
        let mut map = locks.lock().unwrap_or_else(|e| e.into_inner());
        // the map's share, this guard's `lock` and the one inside `held`: nobody else holds or
        // waits for it, so the entry can go
        if Arc::strong_count(&self.lock) <= 3 {
            map.remove(&self.customer_id);
        }
        drop(map);
        self.held = None;
    }
}

async fn lock_customer_action(customer_id: Uuid) -> CustomerActionGuard {
    let lock = {
        let locks = CUSTOMER_ACTION_LOCKS.get_or_init(Default::default);
        let mut map = locks.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(customer_id).or_default().clone()
    };
    let held = lock.clone().lock_owned().await;
    CustomerActionGuard {
        customer_id,
        lock,
        held: Some(held),
    }
}

/// Whether the customer is there to act on (not deleted; with `customers_only` also not a
/// platform admin). A plain read: the write comes after the identity provider answered. The
/// connection is given back at once, before any Keycloak call (VEZHA-97).
async fn customer_is_actionable(
    pool: &PgPool,
    customer_id: Uuid,
    customers_only: bool,
    what: &'static str,
) -> Result<bool, ApiError> {
    let conn = pool.get().await?;
    let client: &tokio_postgres::Client = &conn;
    let standing = owner_standing::read_user(client, &customer_id)
        .await
        .map_err(|e| db_error(what, e))?;
    Ok(standing.is_live() && !(customers_only && standing.is_admin))
}

/// What a platform admin does to a customer (VEZHA-80): one skeleton, [`customer_action`], and
/// three thin routes. What differs between the actions is here (the fixed answers, whether
/// another platform admin and yourself are refused) or at its one use inside the skeleton (the
/// Keycloak call and the one UPDATE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CustomerAction {
    Block,
    Unblock,
    Delete,
}

/// The fixed answers of one [`CustomerAction`]. The codes are the family `0x0008002x`, one trio
/// per action (the pairs are pinned by the HTTP tests).
struct CustomerActionTexts {
    /// 400 when the admin acts on themselves; `None` for unblock (nothing to refuse).
    self_refusal: Option<(u64, &'static str)>,
    /// 404 `customer not found`, at both places that answer it.
    not_found_code: u64,
    /// The fixed 500 text of the read before Keycloak and of the UPDATE after it.
    read_failed: &'static str,
    write_failed: &'static str,
}

impl CustomerAction {
    fn texts(self) -> CustomerActionTexts {
        match self {
            CustomerAction::Block => CustomerActionTexts {
                self_refusal: Some((0x00080020, "cannot block yourself")),
                not_found_code: codes::ERR_BLOCK_CUSTOMER_NOT_FOUND,
                read_failed: "failed to read customer for block",
                write_failed: "failed to block customer",
            },
            CustomerAction::Unblock => CustomerActionTexts {
                self_refusal: None,
                not_found_code: codes::ERR_UNBLOCK_CUSTOMER_NOT_FOUND,
                read_failed: "failed to read customer for unblock",
                write_failed: "failed to unblock customer",
            },
            CustomerAction::Delete => CustomerActionTexts {
                self_refusal: Some((0x00080025, "cannot delete yourself")),
                not_found_code: codes::ERR_DELETE_CUSTOMER_NOT_FOUND,
                read_failed: "failed to read customer for delete",
                write_failed: "failed to delete customer",
            },
        }
    }

    /// Block and delete act on customers only: another platform admin is refused (403
    /// `0x00080042`, VEZHA-88), the read and the UPDATE skip admins. Unblock acts on any user
    /// that is not deleted and asks neither.
    fn guards_admins(self) -> bool {
        self != CustomerAction::Unblock
    }
}

/// Block a customer (VEZHA-80, an orchestrator default pending the owner's veto; TESTING.md
/// "Customer block / unblock / delete ask Keycloak first"): the user is disabled in Keycloak
/// FIRST, so token exchange is rejected, and only after that succeeded is
/// `app_users.blocked_at` set. A Keycloak failure answers the identity-provider failure and
/// leaves the row alone, so a retry works. The refusals (yourself 400, another platform admin
/// 403, an unknown or deleted customer 404) come first and make no Keycloak call. Idempotent: an
/// already blocked customer keeps the time of the FIRST block (VEZHA-89). The keeping is done by
/// the one statement (`COALESCE(blocked_at, NOW())`), not by a read before it: the row lock the
/// UPDATE takes makes a second block, concurrent or not, see the value the first one wrote.
/// Unblock clears the column, so the next block starts a new time.
async fn admin_block_customer(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(customer_id): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    customer_action(&state, &headers, &customer_id, CustomerAction::Block).await
}

/// Unblock a customer: re-enables the user in Keycloak FIRST and clears
/// `app_users.blocked_at` only after that succeeded (VEZHA-80, as in `admin_block_customer`).
async fn admin_unblock_customer(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(customer_id): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    customer_action(&state, &headers, &customer_id, CustomerAction::Unblock).await
}

/// Soft-delete a customer: deletes the user in Keycloak FIRST and sets
/// `app_users.deleted_at = NOW()` only after that succeeded (VEZHA-80, as in
/// `admin_block_customer`), so a failed delete leaves the row as it was and can be retried
/// until it completes. The row is preserved to keep foreign-key-linked data (clusters,
/// servers, audit logs) intact. `deleted_at IS NOT NULL` is used everywhere to exclude the
/// user from listings.
async fn admin_delete_customer(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(customer_id): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    customer_action(&state, &headers, &customer_id, CustomerAction::Delete).await
}

/// The skeleton of block, unblock and delete (VEZHA-80): admin, id, the refusals, the
/// per-customer lock, the read, Keycloak FIRST, then the one UPDATE; the order is pinned by the
/// plain-tier source scans and the DB tests.
async fn customer_action(
    state: &AppState,
    headers: &HeaderMap,
    customer_id: &str,
    action: CustomerAction,
) -> Result<StatusCode, ApiError> {
    let texts = action.texts();
    let guards_admins = action.guards_admins();
    let auth = require_admin(headers, state).await?;
    let customer_id = parse_uuid(customer_id)?;

    match texts.self_refusal {
        Some((code, text)) if auth.user_id == customer_id => {
            return Err(ApiError::bad_request(code, text));
        }
        _ => {}
    }
    let require_pool = || {
        state
            .business_db
            .as_ref()
            // VEZHA-33 D3: the pool's 503 (it was the 500 "DB required" of VEZHA-95)
            .ok_or_else(ApiError::pool_unavailable)
    };
    // Unblock asks for the database before the lock; block and delete after it and after the
    // peer-admin refusal (the order of their answers when there is none).
    let early_pool = if guards_admins {
        None
    } else {
        Some(require_pool()?)
    };
    let _serial = lock_customer_action(customer_id).await;
    // VEZHA-88 (race): block and delete are refused for a platform admin, and Keycloak is asked
    // before the row is written. A promotion through the role API (which holds ROLE_CHANGE_LOCK
    // across its own Keycloak call and its write) must not land between the guard and the end of
    // this action, or Keycloak would disable / delete an account the database already treats as
    // an admin and nothing could compensate. So these two actions hold the role lock for the
    // whole of it. LOCK ORDER: the per-customer lock first, ROLE_CHANGE_LOCK second; the role
    // change takes the second only, so there is no cycle. Unblock needs neither the guard nor
    // the lock.
    let _role_serial = if guards_admins {
        Some(ROLE_CHANGE_LOCK.lock().await)
    } else {
        None
    };
    if guards_admins {
        refuse_if_target_is_platform_admin(state, customer_id).await?;
    }
    let pool = match early_pool {
        Some(pool) => pool,
        None => require_pool()?,
    };
    if !customer_is_actionable(pool, customer_id, guards_admins, texts.read_failed).await? {
        // absent, or (block, delete) promoted since the check above
        if guards_admins {
            refuse_if_target_is_platform_admin(state, customer_id).await?;
        }
        return Err(ApiError::not_found(
            texts.not_found_code,
            "customer not found",
        ));
    }

    // Keycloak FIRST: a failure here changes nothing in the database.
    let admin_token = get_keycloak_admin_token(&state.oidc).await?;
    let keycloak_id = customer_id.to_string();
    match action {
        CustomerAction::Block => {
            keycloak_set_user_enabled(&state.oidc, &admin_token, &keycloak_id, false).await?
        }
        CustomerAction::Unblock => {
            keycloak_set_user_enabled(&state.oidc, &admin_token, &keycloak_id, true).await?
        }
        CustomerAction::Delete => {
            keycloak_delete_user(&state.oidc, &admin_token, &keycloak_id).await?
        }
    }

    // The statement skips admins for block and delete: the one promotion outside the role lock is
    // the token sync of the target's own request (the stored flag follows its admin claim).
    let sql = match action {
        CustomerAction::Block => {
            "UPDATE app_users SET blocked_at = COALESCE(blocked_at, NOW()) \
                 WHERE id = $1 AND deleted_at IS NULL \
                   AND is_admin = FALSE \
                 RETURNING id"
        }
        CustomerAction::Unblock => {
            "UPDATE app_users SET blocked_at = NULL \
                 WHERE id = $1 AND deleted_at IS NULL \
                 RETURNING id"
        }
        CustomerAction::Delete => {
            "UPDATE app_users SET deleted_at = NOW() \
                 WHERE id = $1 AND deleted_at IS NULL \
                   AND is_admin = FALSE \
                 RETURNING id"
        }
    };
    // The connection is held for the one statement only (VEZHA-97).
    let row = {
        let conn = pool.get().await?;
        let client: &tokio_postgres::Client = &conn;
        client
            .query_opt(sql, &[&customer_id])
            .await
            .map_err(|e| db_error(texts.write_failed, e))?
    };
    if row.is_none() {
        // The row vanished or was promoted between the read and the write.
        if guards_admins {
            refuse_if_target_is_platform_admin(state, customer_id).await?;
        }
        return Err(ApiError::not_found(
            texts.not_found_code,
            "customer not found",
        ));
    }

    if action == CustomerAction::Delete {
        // Evict from the in-memory store so subsequent reads reflect the tombstone.
        let mut store = state.store.write().await;
        if let Some(user) = store.users.remove(&customer_id) {
            store.users_by_email.remove(&user.email);
        }
        drop(store);
    }

    Ok(StatusCode::NO_CONTENT)
}

// ── Per-server disk usage tracking & cleanup ─────────────────────

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ServerDiskUsage {
    server_id: String,
    row_count: i64,
    actual_bytes: i64,
    estimated_bytes: i64,
    oldest_record: Option<String>,
    newest_record: Option<String>,
    retention_days: i64,
}

async fn admin_server_disk_usage(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<ServerDiskUsage>>, ApiError> {
    let _ = require_admin(&headers, &state).await?;

    // VEZHA-2 S3: the retention the schema really applies (the variable this used to read never
    // reached the database policy); see `disk_usage`.
    let retention_days: i64 = disk_usage::RAW_RETENTION_DAYS;

    let Some(ref met_pool) = state.metrics_db else {
        return Ok(Json(vec![]));
    };
    let met_client = met_pool.get().await?;

    // Get real table size on disk
    let total_table_bytes: i64 = met_client
        .query_one(
            "SELECT COALESCE(hypertable_size('metric_samples'), \
                    pg_total_relation_size('metric_samples'))::BIGINT AS sz",
            &[],
        )
        .await
        .map(|r| r.get("sz"))
        .unwrap_or(0);

    // Per-server row count + time range
    let rows = met_client
        .query(
            "SELECT server_id, \
                    COUNT(*) AS row_count, \
                    MIN(recorded_at) AS oldest, \
                    MAX(recorded_at) AS newest \
             FROM metric_samples \
             GROUP BY server_id",
            &[],
        )
        .await
        .map_err(|e| db_error("failed to query server disk usage", e))?;

    // Total rows across all servers (for proportional size allocation)
    let total_rows: i64 = rows.iter().map(|r| r.get::<_, i64>("row_count")).sum();
    let retention_secs = retention_days * 86400;

    let mut result = Vec::with_capacity(rows.len());
    for row in &rows {
        let server_id: String = row.get("server_id");
        let row_count: i64 = row.get("row_count");
        let oldest: Option<Timestamp> = row.get("oldest");
        let newest: Option<Timestamp> = row.get("newest");

        // Actual bytes: proportion of total table size by row count
        let actual_bytes = if total_rows > 0 {
            (total_table_bytes as f64 * row_count as f64 / total_rows as f64) as i64
        } else {
            0
        };

        // Estimated bytes: rows_per_second * retention_seconds * bytes_per_row
        let data_span_secs = match (oldest, newest) {
            (Some(o), Some(n)) => {
                let s = datetime::seconds_between(n, o) as f64;
                if s < 1.0 { 1.0 } else { s }
            }
            _ => 1.0,
        };
        let rows_per_sec = row_count as f64 / data_span_secs;
        let bytes_per_row = if row_count > 0 {
            actual_bytes as f64 / row_count as f64
        } else {
            150.0
        };
        let estimated_bytes = (rows_per_sec * retention_secs as f64 * bytes_per_row) as i64;

        result.push(ServerDiskUsage {
            server_id,
            row_count,
            actual_bytes,
            estimated_bytes,
            oldest_record: oldest.map(to_rfc3339),
            newest_record: newest.map(to_rfc3339),
            retention_days,
        });
    }

    Ok(Json(result))
}

async fn admin_clear_server_metrics(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(server_id): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    let auth = require_admin(&headers, &state).await?;
    // VEZHA-90: the id is a UUID and names a server that exists before any metrics are
    // touched: the answers are those of the sibling `servers/{id}/...` routes (400
    // `invalid uuid`, 404 `server not found`). It used to be free text, always a 204.
    let server_id = parse_uuid(&server_id)?;

    let met_pool = state
        .metrics_db
        .as_ref()
        .ok_or_else(|| ApiError::internal(0x00080028, "metrics DB not available"))?;

    // The server's cluster is the scope of the audit row below.
    let cluster_id = {
        let pool = state
            .business_db
            .as_ref()
            .ok_or_else(ApiError::pool_unavailable)?;
        let _pool_guard = pool.get().await?;
        let client: &tokio_postgres::Client = &_pool_guard;
        let row = client
            .query_opt(
                "SELECT cluster_id FROM servers WHERE id = $1",
                &[&server_id],
            )
            .await
            .map_err(|e| db_error("failed to look up server", e))?
            .ok_or_else(|| ApiError::not_found(0x0008003E, "server not found"))?;
        row.get::<_, Uuid>("cluster_id")
    };

    let met_client = met_pool.get().await?;

    let deleted = met_client
        .execute(
            "DELETE FROM metric_samples WHERE server_id = $1",
            &[&server_id.to_string()],
        )
        .await
        .map_err(|e| db_error("failed to delete server metrics", e))?;

    info!(%server_id, deleted, "cleared server metrics");

    // VEZHA-90: one audit row for the clear (who, from where, which server; never the
    // metrics, not even their count). Best-effort like every audit row of this API.
    audit_server_write(
        &state,
        &headers,
        cluster_id,
        &auth,
        server_id,
        "ServerMetricsClear",
        serde_json::json!({}),
    )
    .await;

    // VACUUM in background (can take time, don't block the response)
    let pool_clone = met_pool.clone();
    tokio::spawn(async move {
        if let Ok(client) = pool_clone.get().await {
            let _ = client.execute("VACUUM metric_samples", &[]).await;
            info!("VACUUM metric_samples completed");
        }
    });

    Ok(StatusCode::NO_CONTENT)
}

async fn admin_vacuum_metrics(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let _ = require_admin(&headers, &state).await?;

    let met_pool = state
        .metrics_db
        .as_ref()
        .ok_or_else(|| ApiError::internal(0x00080029, "metrics DB not available"))?;
    // One run at a time, bounded, not back to back (VEZHA-83): a refused call spawns nothing. The
    // run owns the gate's permit, ends in a logged and counted outcome and gives the gate back on
    // every way out; the 202 below is the answer of the call that started it.
    let conn_str = met_pool.conn_str.clone();
    state
        .metrics_vacuum
        .spawn(move |limits| vacuum_full_metric_samples(conn_str, limits))
        .map_err(|refusal| match refusal {
            vacuum_gate::Refusal::AlreadyRunning => {
                ApiError::conflict(0x0008003C, "a metrics vacuum is already running")
            }
            vacuum_gate::Refusal::TooSoon => {
                ApiError::too_many_requests(0x0008003D, "a metrics vacuum ran recently")
            }
        })?;

    Ok(StatusCode::ACCEPTED)
}

/// `VACUUM FULL metric_samples` on a connection of its own (VEZHA-83). The pool of the metrics
/// database is ONE shared connection and a server runs one statement at a time per connection, so
/// on it a long `VACUUM FULL` would queue every other metrics statement behind it; here it is a
/// new connection (bounded connect), outside any transaction (`VACUUM` cannot run inside one),
/// that is closed when the run ends, however it ends (dropping the client closes it). The
/// database enforces the bounds itself (`statement_timeout`, `lock_timeout`); the gate's tokio
/// timeout around this future is the backstop. The errors carry the database's text, never a
/// parameter (the statement has none).
async fn vacuum_full_metric_samples(
    conn_str: String,
    limits: vacuum_gate::VacuumLimits,
) -> Result<(), vacuum_gate::RunError> {
    use vacuum_gate::RunError;

    const CONNECT_LIMIT: StdDuration = StdDuration::from_secs(10);
    let client = connect_postgres_within(&conn_str, "metrics-vacuum", CONNECT_LIMIT)
        .await
        .map_err(|e| RunError::Failed(format!("{e:#}")))?;
    // a timeout of 0 means "none" to the server: never send one
    let ms = |d: StdDuration| d.as_millis().max(1);
    client
        .batch_execute(&format!(
            "SET statement_timeout = {}; SET lock_timeout = {}",
            ms(limits.run_limit),
            ms(limits.lock_wait_limit)
        ))
        .await
        .map_err(|e| {
            RunError::Failed(format!(
                "could not set the run bounds: {}",
                vacuum_error_text(&e)
            ))
        })?;
    match client.execute("VACUUM FULL metric_samples", &[]).await {
        Ok(_) => Ok(()),
        Err(e) if e.code() == Some(&SqlState::QUERY_CANCELED) => Err(RunError::TimedOut),
        Err(e) => Err(RunError::Failed(vacuum_error_text(&e))),
    }
}

/// What the database said, for the log: severity, message and SQLSTATE of its error (the driver's
/// own `Display` of a database error is just "db error"). Never the error's detail or hint, which
/// may quote data; the statement has no parameters in any case.
fn vacuum_error_text(e: &tokio_postgres::Error) -> String {
    match e.as_db_error() {
        Some(db) => format!(
            "{}: {} (SQLSTATE {})",
            db.severity(),
            db.message(),
            db.code().code()
        ),
        None => match std::error::Error::source(e) {
            Some(source) => format!("{e}: {source}"),
            None => e.to_string(),
        },
    }
}

/// Query parameters for the Prometheus scrape endpoint.
#[derive(Debug, Deserialize)]
struct PrometheusQuery {
    #[serde(default = "default_prometheus_minutes")]
    minutes: i64,
}

fn default_prometheus_minutes() -> i64 {
    5
}

/// Is `presented` the configured static scrape token? An empty configured token never matches
/// (an unset-looking variable must not let an empty bearer in), and the comparison has no early
/// exit on the first differing byte (`constant_time_eq`, VEZHA-214: it was a plain `==`).
fn is_static_prometheus_token(configured: &str, presented: &str) -> bool {
    !configured.is_empty() && constant_time_eq(configured.as_bytes(), presented.as_bytes())
}

/// Authenticate for Prometheus endpoints.
/// Supports both OIDC tokens and static Prometheus bearer tokens.
/// For static tokens, the user_id in the URL path is trusted (the token just proves the
/// caller is authorised to scrape).
async fn require_prometheus_auth(
    headers: &HeaderMap,
    state: &AppState,
) -> Result<AuthContext, ApiError> {
    // Try OIDC first
    let token = extract_bearer_token(headers).ok_or_else(|| {
        ApiError::unauthorized(codes::ERR_PROMETHEUS_MISSING_BEARER, "missing bearer token")
    })?;

    // Check if this is a static Prometheus token
    if let Ok(static_token) = std::env::var("PROMETHEUS_BEARER_TOKEN") {
        if is_static_prometheus_token(&static_token, token) {
            // Static token matches — return a synthetic admin auth context
            // The caller is responsible for scoping by user_id / server_id in the URL
            return Ok(AuthContext {
                user_id: Uuid::nil(),
                is_admin: true,
            });
        }
    }

    // Fall back to normal OIDC auth
    require_user_from_token(state, token).await
}

async fn get_prometheus_user_metrics(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(user_id): AxumPath<String>,
    Query(params): Query<PrometheusQuery>,
) -> Result<Response, ApiError> {
    let auth = require_prometheus_auth(&headers, &state).await?;
    let target_user_id = parse_uuid(&user_id)?;

    if auth.user_id != target_user_id && !auth.is_admin {
        return Err(ApiError::forbidden(0x000A0002, "prometheus access denied"));
    }

    let minutes = params.minutes.clamp(1, 60);

    let body = if let (Some(biz_pool), Some(met_pool)) = (&state.business_db, &state.metrics_db) {
        let biz_guard = biz_pool.get().await?;
        let biz_client: &tokio_postgres::Client = &*biz_guard;
        // 1) Collect all server IDs the user can access (business DB)
        let server_rows = biz_client
            .query(
                concat!(
                    "SELECT DISTINCT s.id, s.name, s.alias, c.name AS cluster_name \
                 FROM servers s \
                 JOIN clusters c ON c.id = s.cluster_id \
                 LEFT JOIN cluster_members cm ON cm.cluster_id = c.id AND cm.user_id = $1 \
                 WHERE ($2::BOOLEAN OR c.owner_id = $1 OR cm.user_id IS NOT NULL) AND ",
                    owner_standing::cluster_visible_to_members_sql!("$2")
                ),
                &[&target_user_id, &auth.is_admin],
            )
            .await
            .map_err(|e| db_error("list servers for prometheus", e))?;
        // VEZHA-33 D3 QA F4: the business connection goes back before the wait for a metrics one.
        drop(biz_guard);
        let _met_guard = met_pool.get().await?;
        let met_client: &tokio_postgres::Client = &*_met_guard;

        if server_rows.is_empty() {
            "# No servers found\n".to_string()
        } else {
            // Build a map of server_id -> (display_name, cluster_name)
            let mut server_map: std::collections::HashMap<String, (String, String)> =
                std::collections::HashMap::new();
            let mut server_ids: Vec<String> = Vec::new();
            for row in &server_rows {
                let id: Uuid = row.get("id");
                let name: String = row.get("name");
                let alias: Option<String> = row.try_get("alias").ok().flatten();
                let cluster_name: String = row.get("cluster_name");
                let display = alias.unwrap_or(name);
                let id_str = id.to_string();
                server_ids.push(id_str.clone());
                server_map.insert(id_str, (display, cluster_name));
            }

            // 2) Query raw metrics from TimescaleDB (no grouping)
            let cutoff = datetime::minus_minutes(datetime::now(), minutes);
            let metric_rows = met_client
                .query(
                    "SELECT server_id, metric_key, labels_json, \
                            metric_value, \
                            EXTRACT(EPOCH FROM recorded_at)::BIGINT * 1000 AS ts_ms \
                     FROM metric_samples \
                     WHERE server_id = ANY($1) AND recorded_at >= $2 \
                     ORDER BY server_id, metric_key, labels_json, recorded_at DESC",
                    &[&server_ids, &cutoff],
                )
                .await
                .map_err(|e| db_error("query prometheus metrics", e))?;

            // 3) Build Prometheus exposition format with timestamps
            let mut out = String::new();
            let mut seen_keys: std::collections::HashSet<String> = std::collections::HashSet::new();

            for row in &metric_rows {
                let server_id: String = row.get("server_id");
                let metric_key: String = row.get("metric_key");
                let labels_json: String = row.get("labels_json");
                let value: f64 = row.get("metric_value");
                let ts_ms: i64 = row.get("ts_ms");

                let prom_key = prom_text::exposed_metric_name(&metric_key);

                if !seen_keys.contains(&prom_key) {
                    out.push_str(&prom_text::gauge_header(&prom_key, &metric_key));
                    seen_keys.insert(prom_key.clone());
                }

                let (display_name, cluster_name) = server_map
                    .get(&server_id)
                    .cloned()
                    .unwrap_or_else(|| (server_id.clone(), "unknown".to_string()));

                let mut label_parts = vec![
                    prom_text::label_pair("server_id", &server_id),
                    prom_text::label_pair("server", &display_name),
                    prom_text::label_pair("cluster", &cluster_name),
                ];

                if !labels_json.is_empty() {
                    if let Ok(labels) = serde_json::from_str::<
                        std::collections::HashMap<String, String>,
                    >(&labels_json)
                    {
                        let mut sorted: Vec<_> = labels.into_iter().collect();
                        sorted.sort_by(|a, b| a.0.cmp(&b.0));
                        label_parts.extend(prom_text::agent_label_pairs(
                            &prom_text::ROUTE_LABELS,
                            sorted,
                        ));
                    }
                }

                out.push_str(&format!(
                    "{}{{{}}} {} {}\n",
                    prom_key,
                    label_parts.join(","),
                    value,
                    ts_ms,
                ));
            }

            if out.is_empty() {
                "# No metrics in the requested time window\n".to_string()
            } else {
                out
            }
        }
    } else {
        "# No database configured\n".to_string()
    };

    let mut response = body.into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );

    Ok(response)
}

async fn get_prometheus_server_metrics(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(server_id): AxumPath<String>,
    Query(params): Query<PrometheusQuery>,
) -> Result<Response, ApiError> {
    let auth = require_prometheus_auth(&headers, &state).await?;
    let server_uuid = parse_uuid(&server_id)?;
    let minutes = params.minutes.clamp(1, 60);

    let body = if let (Some(biz_pool), Some(met_pool)) = (&state.business_db, &state.metrics_db) {
        let biz_guard = biz_pool.get().await?;
        let biz_client: &tokio_postgres::Client = &*biz_guard;
        // Verify user can access this server (skip for static token — already admin)
        if !auth.is_admin || auth.user_id != Uuid::nil() {
            require_server_cluster_admin_db(&biz_client, None, server_uuid, &auth).await?;
        }

        let srow = biz_client
            .query_one(
                "SELECT s.name, s.alias, c.name AS cluster_name \
                 FROM servers s \
                 JOIN clusters c ON c.id = s.cluster_id \
                 WHERE s.id = $1",
                &[&server_uuid],
            )
            .await
            .map_err(|e| db_error("load server info", e))?;
        // VEZHA-33 D3 QA F4: the business connection goes back before the wait for a metrics one.
        drop(biz_guard);
        let _met_guard = met_pool.get().await?;
        let met_client: &tokio_postgres::Client = &*_met_guard;

        let server_name: String = srow.get("name");
        let alias: Option<String> = srow.try_get("alias").ok().flatten();
        let cluster_name: String = srow.get("cluster_name");
        let display = alias.unwrap_or(server_name);
        let sid = server_uuid.to_string();

        let cutoff = datetime::minus_minutes(datetime::now(), minutes);
        let metric_rows = met_client
            .query(
                "SELECT metric_key, labels_json, \
                        metric_value, \
                        EXTRACT(EPOCH FROM recorded_at)::BIGINT * 1000 AS ts_ms \
                 FROM metric_samples \
                 WHERE server_id = $1 AND recorded_at >= $2 \
                 ORDER BY metric_key, labels_json, recorded_at DESC",
                &[&sid, &cutoff],
            )
            .await
            .map_err(|e| db_error("query server prometheus metrics", e))?;

        let mut out = String::new();
        let mut seen_keys: std::collections::HashSet<String> = std::collections::HashSet::new();
        let server_label = prom_text::label_pair("server", &display);
        let cluster_label = prom_text::label_pair("cluster", &cluster_name);

        for row in &metric_rows {
            let metric_key: String = row.get("metric_key");
            let labels_json: String = row.get("labels_json");
            let value: f64 = row.get("metric_value");
            let ts_ms: i64 = row.get("ts_ms");

            let prom_key = prom_text::exposed_metric_name(&metric_key);

            if !seen_keys.contains(&prom_key) {
                out.push_str(&prom_text::gauge_header(&prom_key, &metric_key));
                seen_keys.insert(prom_key.clone());
            }

            let mut label_parts = vec![
                prom_text::label_pair("server_id", &sid),
                server_label.clone(),
                cluster_label.clone(),
            ];

            if !labels_json.is_empty() {
                if let Ok(labels) =
                    serde_json::from_str::<std::collections::HashMap<String, String>>(&labels_json)
                {
                    let mut sorted: Vec<_> = labels.into_iter().collect();
                    sorted.sort_by(|a, b| a.0.cmp(&b.0));
                    label_parts.extend(prom_text::agent_label_pairs(
                        &prom_text::ROUTE_LABELS,
                        sorted,
                    ));
                }
            }

            out.push_str(&format!(
                "{}{{{}}} {} {}\n",
                prom_key,
                label_parts.join(","),
                value,
                ts_ms,
            ));
        }

        if out.is_empty() {
            "# No metrics in the requested time window\n".to_string()
        } else {
            out
        }
    } else {
        "# No database configured\n".to_string()
    };

    let mut response = body.into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    Ok(response)
}

// ── TASK-029-A: Cluster membership parity ────────────────────────

async fn get_cluster_my_role(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<Json<ClusterMyRoleResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let cluster_row = client
        .query_opt(
            "SELECT owner_id FROM clusters WHERE id = $1",
            &[&cluster_id],
        )
        .await
        .map_err(|e| db_error("failed to load cluster", e))?;
    let owner_id = cluster_row
        .map(|r| r.get::<_, Uuid>("owner_id"))
        .ok_or_else(|| ApiError::not_found(0x00020035, "cluster not found"))?;

    // VEZHA-81: a deleted owner's cluster answers as to a non-member
    if cluster_hidden_from_caller_db(client, cluster_id, &auth).await? {
        return Err(ApiError::forbidden(
            codes::ERR_CLUSTER_ACCESS_DENIED,
            "cluster access denied",
        ));
    }
    if owner_id == auth.user_id {
        return Ok(Json(ClusterMyRoleResponse {
            role: Some("Owner".to_string()),
            is_platform_admin: auth.is_admin,
        }));
    }
    let member_row = client
        .query_opt(
            "SELECT role FROM cluster_members \
             WHERE cluster_id = $1 AND user_id = $2",
            &[&cluster_id, &auth.user_id],
        )
        .await
        .map_err(|e| db_error("failed to load member role", e))?;
    let role = member_row.map(|r| r.get::<_, String>("role"));
    if role.is_none() && !auth.is_admin {
        return Err(ApiError::forbidden(
            codes::ERR_CLUSTER_ACCESS_DENIED,
            "cluster access denied",
        ));
    }
    Ok(Json(ClusterMyRoleResponse {
        role,
        is_platform_admin: auth.is_admin,
    }))
}

async fn list_cluster_members(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<Json<Vec<ClusterMemberResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let cluster_row = client
        .query_opt(
            "SELECT owner_id FROM clusters WHERE id = $1",
            &[&cluster_id],
        )
        .await
        .map_err(|e| db_error("failed to load cluster", e))?;
    let owner_id = cluster_row
        .map(|r| r.get::<_, Uuid>("owner_id"))
        .ok_or_else(|| ApiError::not_found(0x00020039, "cluster not found"))?;
    let has_access = has_cluster_access_db(client, cluster_id, owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x0002003A, "cluster access denied"));
    }

    let mut members = Vec::new();
    let owner = load_user_by_id(client, owner_id).await?;
    if let Some(owner) = owner {
        members.push(ClusterMemberResponse {
            user_id: owner.id.to_string(),
            email: owner.email,
            name: owner.name,
            role: "Owner".to_string(),
            created_at: to_rfc3339(owner.created_at),
        });
    }
    let rows = client
        .query(
            "SELECT cm.user_id, cm.role, u.email, u.name, u.created_at \
             FROM cluster_members cm \
             JOIN app_users u ON u.id = cm.user_id \
             WHERE cm.cluster_id = $1 \
             ORDER BY u.name ASC",
            &[&cluster_id],
        )
        .await
        .map_err(|e| db_error("failed to list cluster members", e))?;
    for row in &rows {
        members.push(ClusterMemberResponse {
            user_id: row.get::<_, Uuid>("user_id").to_string(),
            email: row.get("email"),
            name: row.get("name"),
            role: row.get("role"),
            created_at: to_rfc3339(row.get("created_at")),
        });
    }
    Ok(Json(members))
}

async fn list_cluster_invitations(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<Json<Vec<ClusterInvitationResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    let Some(ref pool) = state.business_db else {
        return Ok(Json(vec![]));
    };

    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let caller_rank = get_caller_cluster_role_db(client, cluster_id, &auth)
        .await?
        .ok_or_else(|| ApiError::not_found(0x0002003D, "cluster not found"))?;
    if caller_rank > cluster_role_rank("Admin") {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "Admin",
            role_label(Some(caller_rank)),
            0x0002003E,
            "admin access required",
        ));
    }

    let rows = client
        .query(
            "SELECT id, cluster_id, email, role, invited_by_user_id, created_at \
             FROM cluster_invitations WHERE cluster_id = $1 \
             ORDER BY created_at ASC",
            &[&cluster_id],
        )
        .await
        .map_err(|e| db_error("failed to list invitations", e))?;

    let invitations = rows
        .iter()
        .map(|row| ClusterInvitationResponse {
            id: row.get::<_, Uuid>("id").to_string(),
            cluster_id: row.get::<_, Uuid>("cluster_id").to_string(),
            email: row.get("email"),
            role: row.get("role"),
            invited_by_user_id: row.get::<_, Uuid>("invited_by_user_id").to_string(),
            created_at: to_rfc3339(row.get("created_at")),
        })
        .collect();
    Ok(Json(invitations))
}

async fn update_cluster_invitation(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, invitation_id)): AxumPath<(String, String)>,
    Json(payload): Json<UpdateClusterInvitationRequest>,
) -> Result<Json<ClusterInvitationResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    let invitation_id = parse_uuid(&invitation_id)?;

    if !is_valid_cluster_role(&payload.role) {
        return Err(ApiError::bad_request(0x0002003F, "invalid cluster role"));
    }

    let Some(ref pool) = state.business_db else {
        return Err(ApiError::not_found(0x00020040, "invitations not supported"));
    };

    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let caller_rank = get_caller_cluster_role_db(client, cluster_id, &auth)
        .await?
        .ok_or_else(|| ApiError::not_found(0x00020041, "cluster not found"))?;
    if caller_rank > cluster_role_rank("Admin") {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "Admin",
            role_label(Some(caller_rank)),
            0x00020042,
            "admin access required",
        ));
    }
    let new_rank = cluster_role_rank(&payload.role);
    if new_rank < caller_rank {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "rule:grant_not_above_own",
            role_label(Some(caller_rank)),
            0x00020043,
            "cannot assign role higher than own",
        ));
    }

    let row = client
        .query_opt(
            "UPDATE cluster_invitations SET role = $3 \
             WHERE id = $1 AND cluster_id = $2 \
             RETURNING id, cluster_id, email, role, invited_by_user_id, created_at",
            &[&invitation_id, &cluster_id, &payload.role],
        )
        .await
        .map_err(|e| db_error("failed to update invitation", e))?
        .ok_or_else(|| ApiError::not_found(0x00020044, "invitation not found"))?;

    Ok(Json(ClusterInvitationResponse {
        id: row.get::<_, Uuid>("id").to_string(),
        cluster_id: row.get::<_, Uuid>("cluster_id").to_string(),
        email: row.get("email"),
        role: row.get("role"),
        invited_by_user_id: row.get::<_, Uuid>("invited_by_user_id").to_string(),
        created_at: to_rfc3339(row.get("created_at")),
    }))
}

async fn cancel_cluster_invitation(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, invitation_id)): AxumPath<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    let invitation_id = parse_uuid(&invitation_id)?;

    let Some(ref pool) = state.business_db else {
        return Err(ApiError::not_found(0x00020045, "invitations not supported"));
    };

    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let caller_rank = get_caller_cluster_role_db(client, cluster_id, &auth)
        .await?
        .ok_or_else(|| ApiError::not_found(0x00020046, "cluster not found"))?;
    if caller_rank > cluster_role_rank("Admin") {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "Admin",
            role_label(Some(caller_rank)),
            0x00020047,
            "admin access required",
        ));
    }

    let removed = client
        .execute(
            "DELETE FROM cluster_invitations WHERE id = $1 AND cluster_id = $2",
            &[&invitation_id, &cluster_id],
        )
        .await
        .map_err(|e| db_error("failed to cancel invitation", e))?;
    if removed == 0 {
        return Err(ApiError::not_found(0x00020048, "invitation not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

// ── TASK-029-B: Server CRUD parity ──────────────────────────────

async fn update_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
    Json(payload): Json<UpdateServerRequest>,
) -> Result<Json<ServerResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;

    if let Some(ref mode) = payload.ingest_mode {
        if !is_valid_ingest_mode(mode) {
            return Err(ApiError::bad_request(0x00030015, "invalid ingest mode"));
        }
    }

    // VEZHA-169: a name or alias an admin types is bounded and cleaned like the text an agent
    // sends (control and bidi characters dropped, cut at 253 bytes on a character boundary): it
    // is never rejected, so a client that sent a plain name sees no change.
    let mut payload = payload;
    payload.name = payload
        .name
        .map(|n| sanitize_label_text(&n, SERVER_LABEL_MAX_BYTES));
    // Normalize empty alias (also one that is empty once cleaned) to None
    let alias_value: Option<Option<String>> = payload.alias.take().map(|a| {
        let clean = sanitize_label_text(&a, SERVER_LABEL_MAX_BYTES);
        if clean.is_empty() { None } else { Some(clean) }
    });

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    require_server_cluster_admin_db(client, Some(&cluster_id), server_id, &auth).await?;

    // Build nullable alias for SQL
    let alias_param: Option<&str> = match &alias_value {
        Some(Some(a)) => Some(a.as_str()),
        Some(None) => None, // explicit null
        None => None,       // no change
    };
    let set_alias_null = matches!(&alias_value, Some(None));

    let sql = if set_alias_null {
        "UPDATE servers SET \
             name = COALESCE($2, name), \
             ingest_mode = COALESCE($3, ingest_mode), \
             alias = NULL \
         WHERE id = $1 \
         RETURNING id, cluster_id, name, hostname, os, pinned_ip, \
                   platform_paused, ingest_mode, alias, ip_stick_mode, created_at, \
                   agent_version, arch, last_ip, last_seen_at, has_gui"
    } else {
        "UPDATE servers SET \
             name = COALESCE($2, name), \
             ingest_mode = COALESCE($3, ingest_mode), \
             alias = COALESCE($4, alias) \
         WHERE id = $1 \
         RETURNING id, cluster_id, name, hostname, os, pinned_ip, \
                   platform_paused, ingest_mode, alias, ip_stick_mode, created_at, \
                   agent_version, arch, last_ip, last_seen_at, has_gui"
    };

    // The set-null statement has three placeholders (id, name, ingest_mode): passing the
    // alias as a fourth parameter made the driver refuse it and the call answered 500
    // (VEZHA-169), so an empty alias never cleared.
    let updated = if set_alias_null {
        client
            .query_opt(sql, &[&server_id, &payload.name, &payload.ingest_mode])
            .await
    } else {
        client
            .query_opt(
                sql,
                &[
                    &server_id,
                    &payload.name,
                    &payload.ingest_mode,
                    &alias_param,
                ],
            )
            .await
    }
    .map_err(|e| db_error("failed to update server", e))?;
    // VEZHA-33 D2 QA-fix (finding 5): a row deleted between the role check and the update is the
    // same uniform not-found the role check gives, not a 500 ("no rows").
    let Some(updated) = updated else {
        return Err(ApiError::not_found(0x00FF0003, "server not found"));
    };
    let server = server_from_row(&updated);
    // VEZHA-71: the answer is the one `get_server` gives (the connection goes back before the
    // Redis read of the telemetry sample, VEZHA-33 D2 QA-fix).
    let mut resp = server_response_db(client, &server).await;
    drop(_pool_guard);
    enrich_web_discovery(&mut resp, &state, server.id).await;
    Ok(Json(resp))
}

async fn pause_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
    Json(payload): Json<PauseServerRequest>,
) -> Result<Json<ServerResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    require_server_cluster_admin_db(client, Some(&cluster_id), server_id, &auth).await?;
    let row = client
        .query_opt(
            "UPDATE servers SET platform_paused = $2 WHERE id = $1 \
             RETURNING id, cluster_id, name, hostname, os, pinned_ip, \
                       platform_paused, ingest_mode, alias, ip_stick_mode, created_at, \
                       agent_version, arch, last_ip, last_seen_at, has_gui",
            &[&server_id, &payload.platform_paused],
        )
        .await
        .map_err(|e| db_error("failed to pause server", e))?;
    // VEZHA-33 D2 QA-fix (finding 5): a row deleted between the role check and the update is the
    // same uniform not-found the role check gives, not a 500 ("no rows").
    let Some(row) = row else {
        return Err(ApiError::not_found(0x00FF0003, "server not found"));
    };
    let server = server_from_row(&row);
    // VEZHA-71: the answer is the one `get_server` gives (the connection goes back before the
    // Redis read of the telemetry sample, VEZHA-33 D2 QA-fix).
    let mut resp = server_response_db(client, &server).await;
    drop(_pool_guard);
    enrich_web_discovery(&mut resp, &state, server.id).await;
    Ok(Json(resp))
}

/// The one statement of `delete_server` (VEZHA-68), the dependents in the order the handler
/// always used: the events of the server's incidents, the incidents, the server's
/// `server_reconnect` code of the unified `otps` table (polymorphic, no foreign key can reach
/// it), then the server's row. An error in any step undoes the others, so a failure leaves
/// nothing deleted. No `BEGIN`: the pool's one connection is shared by every task (the
/// precedent is `ISSUE_LICENSE_SQL`). The rest of the server (its licence assignments, its
/// per-table reconnect code, the incident snapshots) goes by foreign-key cascade, as before.
const DELETE_SERVER_SQL: &str = "WITH dead_events AS ( \
       DELETE FROM incident_events \
       WHERE incident_id IN (SELECT id FROM incidents WHERE server_id = $1) RETURNING 1 \
     ), dead_incidents AS ( \
       DELETE FROM incidents WHERE server_id = $1 RETURNING 1 \
     ), dead_otps AS ( \
       DELETE FROM otps WHERE otp_type = 'server_reconnect' AND subject_id = $1 RETURNING 1 \
     ) \
     DELETE FROM servers WHERE id = $1";

/// The first statement of the server delete's transaction (VEZHA-33 D2 QA-fix): takes the row lock
/// that a reconnect mint's `FOR KEY SHARE` waits on (see `generate_reconnect_otp`).
const LOCK_SERVER_ROW_SQL: &str = "SELECT 1 FROM servers WHERE id = $1 FOR UPDATE";

/// Is the legacy `enrollment_otps` table there? Only a database created by the retired .NET
/// migrations (`InitialCreate`) has it: this repository's schema script never creates it. The
/// probe keeps the statement below from ever naming a table that is missing (VEZHA-68 TL).
const LEGACY_ENROLLMENT_OTPS_PROBE_SQL: &str = "SELECT to_regclass('enrollment_otps') IS NOT NULL";
/// `enrollment_otps.server_id` is a plain foreign key to `servers` (no ON DELETE action), so a
/// leftover row would fail the server's delete: the row goes first, as in the handler before
/// VEZHA-68. (`server_certificates.server_id` cascades; `enrollment_otps.cluster_id` cascades.)
const LEGACY_ENROLLMENT_OTPS_DELETE_SQL: &str = "DELETE FROM enrollment_otps WHERE server_id = $1";

/// Best effort and OUTSIDE the one statement of `DELETE_SERVER_SQL` (a missing table cannot be
/// part of it), but INSIDE the transaction of the server delete (VEZHA-33 D2, handoff item 8): when
/// the statement that follows fails, the legacy row it removed comes back with the rollback. On a
/// database without the legacy table nothing runs but the probe; an error of the delete is
/// logged and ignored (it runs in a savepoint, so it does not end the transaction), like the old
/// handler's ignored deletes.
async fn delete_legacy_enrollment_otps(tx: &mut pg_pool::Tx<'_>, server_id: Uuid) {
    let present = match tx.query_one(LEGACY_ENROLLMENT_OTPS_PROBE_SQL, &[]).await {
        Ok(row) => row.get::<_, bool>(0),
        Err(err) => {
            warn!(error = %err, "legacy enrollment_otps probe failed; skipping its cleanup");
            return;
        }
    };
    if !present {
        return;
    }
    if let Err(err) = tx
        .best_effort(LEGACY_ENROLLMENT_OTPS_DELETE_SQL, &[&server_id])
        .await
    {
        warn!(error = %err, %server_id, "legacy enrollment_otps cleanup failed");
    }
}

async fn delete_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let mut conn = pool.get().await?;
    require_server_cluster_admin_db(&conn, Some(&cluster_id), server_id, &auth).await?;

    let mut tx = conn
        .begin()
        .await
        .map_err(|e| db_error("failed to delete server", e))?;
    // a database built by the retired .NET migrations may still hold the legacy table that
    // blocks the server's row (best effort, before the one statement, as it always was; inside
    // the transaction, so a failing statement below gives the row back: VEZHA-33 D2)
    delete_legacy_enrollment_otps(&mut tx, server_id).await;

    // VEZHA-33 D2 QA-fix (finding 3): lock the server's row FIRST (the lock a reconnect mint's
    // `FOR KEY SHARE` conflicts with). A mint that holds the row finishes before the statement
    // below takes its snapshot, so its unified `otps` row is swept with the server; a mint that
    // comes after finds no row and writes nothing. No lock order is reversed: the mint takes
    // the server row, then its own `otps` row; this transaction takes the server row before any
    // `otps` row. A missing row (a concurrent delete won) is not an error here: the statement
    // below deletes nothing and the answer stays 204, as it always was.
    tx.query(LOCK_SERVER_ROW_SQL, &[&server_id])
        .await
        .map_err(|e| db_error("failed to delete server", e))?;

    // ONE statement (VEZHA-68): all or nothing (see `DELETE_SERVER_SQL`)
    tx.execute(DELETE_SERVER_SQL, &[&server_id])
        .await
        .map_err(|e| db_error("failed to delete server", e))?;
    tx.commit()
        .await
        .map_err(|e| db_error("failed to delete server", e))?;

    Ok(StatusCode::NO_CONTENT)
}

// ── TASK-029-E: Notification channel display-name ───────────────

async fn update_channel_display_name(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(channel_id): AxumPath<String>,
    Json(payload): Json<UpdateChannelDisplayNameRequest>,
) -> Result<Json<NotificationChannelResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let channel_id = parse_uuid(&channel_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let row = client
        .query_opt(
            "UPDATE notification_channels SET display_name = $3 \
             WHERE id = $1 AND user_id = $2 \
             RETURNING id, user_id, type, config_json, display_name, \
                       verified, created_at",
            &[&channel_id, &auth.user_id, &payload.display_name],
        )
        .await
        .map_err(|e| db_error("failed to update channel", e))?
        // the UPDATE only matches the caller's own channel (`AND user_id`), so an unknown id
        // and someone else's channel are the one refusal here, built like the other routes'
        // (VEZHA-126); the in-memory path below goes through `require_channel_owner`
        .ok_or_else(|| ApiError::not_found(0x00060015, "channel not found"))?;
    let channel = notification_channel_from_row(&row);
    Ok(Json(notification_channel_to_response(&channel)))
}

// ── TASK-029-D: Alert rule groups CRUD ──────────────────────────

/// The rules of one group as every answer that carries a group nests them (VEZHA-118): the
/// list, the single GET, and the POST / PUT write responses all read them here, so they cannot
/// drift apart. Same DTO as the rule list (`AlertRuleResponse`), oldest rule first, and every
/// rule of the group: neither GET nor a write filters the nested rules by caller (access to the
/// cluster, decided before this is called, is the only gate).
///
/// A write response reads them with this statement AFTER the write, on the connection the
/// handler already holds. The pool shares ONE connection and no handler runs a transaction
/// (another request's statements may interleave on that connection), so one statement cannot
/// carry both the write and the read as a unit; the write has completed before this statement
/// is sent on the same connection, so it never sees a state older than the write.
async fn load_alert_rule_group_rules(
    client: &tokio_postgres::Client,
    group_id: Uuid,
) -> Result<Vec<AlertRuleResponse>, ApiError> {
    let rule_rows = client
        .query(
            "SELECT id, user_id, cluster_id, metric_key, dimension_filter_json, \
                    comparator, warn_enabled, warn_threshold, crit_enabled, \
                    crit_threshold, cooldown_seconds, channels_json, \
                    target_user_id, group_id, created_at \
             FROM alert_rules WHERE group_id = $1 ORDER BY created_at ASC",
            &[&group_id],
        )
        .await
        .map_err(|e| db_error("failed to list group rules", e))?;
    Ok(rule_rows
        .iter()
        .map(alert_rule_from_row)
        .map(|r| alert_rule_to_response(&r))
        .collect())
}

async fn list_alert_rule_groups(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<Json<Vec<AlertRuleGroupResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;

    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let cluster_row = client
        .query_opt(
            "SELECT owner_id FROM clusters WHERE id = $1",
            &[&cluster_id],
        )
        .await
        .map_err(|e| db_error("failed to load cluster", e))?;
    let owner_id = cluster_row
        .map(|r| r.get::<_, Uuid>("owner_id"))
        .ok_or_else(|| ApiError::not_found(0x00050011, "cluster not found"))?;
    let has_access = has_cluster_access_db(client, cluster_id, owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x00050012, "cluster access denied"));
    }

    let rows = client
        .query(
            "SELECT id, user_id, cluster_id, name, cooldown_seconds, \
                    channels_json, created_at \
             FROM alert_rule_groups WHERE cluster_id = $1 \
             ORDER BY created_at ASC",
            &[&cluster_id],
        )
        .await
        .map_err(|e| db_error("failed to list alert rule groups", e))?;

    let mut groups = Vec::new();
    for row in &rows {
        let group_id: Uuid = row.get("id");
        let rules = load_alert_rule_group_rules(client, group_id).await?;

        groups.push(AlertRuleGroupResponse {
            id: group_id.to_string(),
            user_id: row.get::<_, Uuid>("user_id").to_string(),
            cluster_id: row.get::<_, Uuid>("cluster_id").to_string(),
            name: row.get("name"),
            cooldown_seconds: row.get("cooldown_seconds"),
            channels_json: row.try_get("channels_json").ok().flatten(),
            created_at: to_rfc3339(row.get("created_at")),
            rules,
        });
    }
    Ok(Json(groups))
}

async fn get_alert_rule_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((path_cluster, group_id)): AxumPath<(String, String)>,
) -> Result<Json<AlertRuleGroupResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let group_id = parse_uuid(&group_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;

    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let row = client
        .query_opt(
            "SELECT g.id, g.user_id, g.cluster_id, g.name, g.cooldown_seconds, \
                    g.channels_json, g.created_at, c.owner_id \
             FROM alert_rule_groups g \
             JOIN clusters c ON c.id = g.cluster_id \
             WHERE g.id = $1",
            &[&group_id],
        )
        .await
        .map_err(|e| db_error("failed to load group", e))?
        .ok_or_else(|| ApiError::not_found(0x00050014, "group not found"))?;

    let owner_id: Uuid = row.get("owner_id");
    let cluster_id: Uuid = row.get("cluster_id");
    // VEZHA-121: a group of another cluster is an unknown id of this one
    require_object_in_path_cluster(&path_cluster, cluster_id, || {
        ApiError::not_found(0x00050014, "group not found")
    })?;
    let has_access = has_cluster_access_db(client, cluster_id, owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x00050015, "cluster access denied"));
    }

    let rules = load_alert_rule_group_rules(client, group_id).await?;

    Ok(Json(AlertRuleGroupResponse {
        id: row.get::<_, Uuid>("id").to_string(),
        user_id: row.get::<_, Uuid>("user_id").to_string(),
        cluster_id: cluster_id.to_string(),
        name: row.get("name"),
        cooldown_seconds: row.get("cooldown_seconds"),
        channels_json: row.try_get("channels_json").ok().flatten(),
        created_at: to_rfc3339(row.get("created_at")),
        rules,
    }))
}

async fn create_alert_rule_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
    Json(payload): Json<CreateAlertRuleGroupRequest>,
) -> Result<(StatusCode, Json<AlertRuleGroupResponse>), ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    let cooldown = payload.cooldown_seconds.unwrap_or(300);

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;

    let mut _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let owner_row = client
        .query_opt(
            "SELECT owner_id FROM clusters WHERE id = $1",
            &[&cluster_id],
        )
        .await
        .map_err(|e| db_error("failed to load cluster", e))?;
    if owner_row.is_none() {
        return Err(ApiError::not_found(0x00050017, "cluster not found"));
    }
    // VEZHA-105: creating needs Manager or higher; an outsider and a Viewer get the one answer
    let caller_rank = get_caller_cluster_role_db(client, cluster_id, &auth).await?;
    if !caller_may_create_cluster_objects(caller_rank) {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            CLUSTER_OBJECT_CREATE_MIN_ROLE,
            role_label(caller_rank),
            0x00050018,
            "cluster access denied",
        ));
    }

    let id = Uuid::new_v4();
    // VEZHA-106: the insert and its audit row are one statement. The group is read back INSIDE
    // the transaction of the insert (VEZHA-33 wave A follow-up): a cluster delete that waited
    // for the insert (its foreign key holds the cluster row) can cascade the new group away
    // before a read after the commit, and the committed create would answer 500 "failed to load
    // created group".
    let tx = _pool_guard
        .begin()
        .await
        .map_err(|e| db_error("failed to begin the group create", e))?;
    tx.execute(
        CREATE_ALERT_RULE_GROUP_SQL,
        &[
            &id,
            &auth.user_id,
            &cluster_id,
            &payload.name,
            &cooldown,
            &payload.channels_json,
            &extract_client_ip(&headers),
        ],
    )
    .await
    .map_err(|e| db_error("failed to create group", e))?;
    let row = tx
        .query_one(
            "SELECT id, user_id, cluster_id, name, cooldown_seconds, \
                    channels_json, created_at \
             FROM alert_rule_groups WHERE id = $1",
            &[&id],
        )
        .await
        .map_err(|e| db_error("failed to load created group", e))?;
    tx.commit()
        .await
        .map_err(|e| db_error("failed to commit the group create", e))?;
    let client: &tokio_postgres::Client = &_pool_guard;
    // a new group answers what GET would: its rules, none of which exist yet (VEZHA-118)
    let rules = load_alert_rule_group_rules(client, id).await?;
    // VEZHA-33 D1 QA fix (finding 2): the read-backs are done, the connection goes back to the
    // pool BEFORE the NATS publish (up to 2 s when the client's queue is full).
    drop(_pool_guard);
    alert_eval::announce_rules_changed(state.nats_client.as_ref(), cluster_id).await;

    Ok((
        StatusCode::CREATED,
        Json(AlertRuleGroupResponse {
            id: row.get::<_, Uuid>("id").to_string(),
            user_id: row.get::<_, Uuid>("user_id").to_string(),
            cluster_id: row.get::<_, Uuid>("cluster_id").to_string(),
            name: row.get("name"),
            cooldown_seconds: row.get("cooldown_seconds"),
            channels_json: row.try_get("channels_json").ok().flatten(),
            created_at: to_rfc3339(row.get("created_at")),
            rules,
        }),
    ))
}

async fn update_alert_rule_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((path_cluster, group_id)): AxumPath<(String, String)>,
    Json(payload): Json<UpdateAlertRuleGroupRequest>,
) -> Result<Json<AlertRuleGroupResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let group_id = parse_uuid(&group_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;

    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let meta = client
        .query_opt(
            "SELECT g.user_id, g.cluster_id FROM alert_rule_groups g WHERE g.id = $1",
            &[&group_id],
        )
        .await
        .map_err(|e| db_error("failed to load group", e))?
        .ok_or_else(|| ApiError::not_found(0x0005001A, "group not found"))?;

    let group_user_id: Uuid = meta.get("user_id");
    // VEZHA-121: a group of another cluster is an unknown id of this one
    require_object_in_path_cluster(&path_cluster, meta.get::<_, Uuid>("cluster_id"), || {
        ApiError::not_found(0x0005001A, "group not found")
    })?;
    // VEZHA-125: the one ownership rule of rules, groups and favorites. VEZHA-121: the creator
    // of a group who has left its cluster no longer updates it (VEZHA-118 let them, and
    // answered `rules: []` so that they could not read the nested rules); a caller without
    // access is refused before anything is written.
    require_may_modify_cluster_object_db(
        client,
        meta.get::<_, Uuid>("cluster_id"),
        group_user_id,
        &auth,
        || ApiError::forbidden(codes::ERR_GROUP_UPDATE_DENIED, "group update denied"),
    )
    .await?;

    // `name` and `cooldownSeconds` are NOT NULL, so a `null` there keeps (as absent does);
    // `channelsJson` is nullable: absent keeps, `null` or a blank text clears (VEZHA-119).
    let (set_channels, channels_json) = match channels_json_change(payload.channels_json) {
        Some(value) => (true, value),
        None => (false, None),
    };
    // VEZHA-106: the update and its audit row are one statement
    let row = client
        .query_one(
            UPDATE_ALERT_RULE_GROUP_SQL,
            &[
                &group_id,
                &payload.name,
                &payload.cooldown_seconds,
                &set_channels,
                &channels_json,
                &auth.user_id,
                &extract_client_ip(&headers),
            ],
        )
        .await
        .map_err(|e| db_error("failed to update group", e))?;
    // the answer nests the group's rules exactly as GET does (VEZHA-118)
    let rules = load_alert_rule_group_rules(client, group_id).await?;
    // VEZHA-33 D1 QA fix (finding 2): the read-back is done, the connection goes back to the
    // pool BEFORE the NATS publish (up to 2 s when the client's queue is full).
    drop(_pool_guard);
    alert_eval::announce_rules_changed(
        state.nats_client.as_ref(),
        row.get::<_, Uuid>("cluster_id"),
    )
    .await;

    Ok(Json(AlertRuleGroupResponse {
        id: row.get::<_, Uuid>("id").to_string(),
        user_id: row.get::<_, Uuid>("user_id").to_string(),
        cluster_id: row.get::<_, Uuid>("cluster_id").to_string(),
        name: row.get("name"),
        cooldown_seconds: row.get("cooldown_seconds"),
        channels_json: row.try_get("channels_json").ok().flatten(),
        created_at: to_rfc3339(row.get("created_at")),
        rules,
    }))
}

async fn delete_alert_rule_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((path_cluster, group_id)): AxumPath<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let group_id = parse_uuid(&group_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;

    let mut _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let meta = client
        .query_opt(
            "SELECT g.user_id, g.cluster_id FROM alert_rule_groups g WHERE g.id = $1",
            &[&group_id],
        )
        .await
        .map_err(|e| db_error("failed to load group", e))?
        .ok_or_else(|| ApiError::not_found(0x0005001D, "group not found"))?;

    let group_user_id: Uuid = meta.get("user_id");
    let group_cluster: Uuid = meta.get("cluster_id");
    // VEZHA-121: a group of another cluster is an unknown id of this one
    require_object_in_path_cluster(&path_cluster, group_cluster, || {
        ApiError::not_found(0x0005001D, "group not found")
    })?;
    // VEZHA-125: the one ownership rule of rules, groups and favorites
    require_may_modify_cluster_object_db(client, group_cluster, group_user_id, &auth, || {
        ApiError::forbidden(codes::ERR_GROUP_DELETE_DENIED, "group delete denied")
    })
    .await?;

    // VEZHA-33 D1 (owner-approved change of a pin): the detach of the group's rules and the
    // audited delete of the group are ONE transaction. Before, the rules stayed detached when the
    // audited delete failed (VEZHA-106 pinned that); now a failed delete leaves the group and its
    // rules exactly as they were. The evaluator is told AFTER the commit (the connection is given
    // back first, step (f)); a rolled-back delete changed nothing and announces nothing.
    let tx = _pool_guard
        .begin()
        .await
        .map_err(|e| db_error("failed to begin the group delete", e))?;
    // VEZHA-33 integration 4 (D1 TL review finding 1, the one handler left with the opposite
    // order): the CLUSTER row is locked FOR KEY SHARE first, as the rule writes do
    // (`lock_alert_rule_cluster`) and as the cascade of a cluster delete takes its rows: cluster,
    // then group, then rules. The audit insert of the delete below needs a key share on the cluster
    // row at its end; taken after the group lock that was the cycle against a cluster delete
    // (cluster exclusive, then its cascade over the groups). A cluster that is already gone has no
    // row and the answer is ignored: its groups went with it, the statements below then change
    // nothing and the answer stays the 204 it was.
    tx.query_opt(
        "SELECT 1 FROM clusters WHERE id = $1 FOR KEY SHARE",
        &[&group_cluster],
    )
    .await
    .map_err(|e| db_error("failed to lock the cluster of the group for its delete", e))?;
    // VEZHA-33 D1 QA fix (finding 1): the group row is locked FOR UPDATE BEFORE the rules are
    // detached. A rule write that holds its FOR KEY SHARE lock (`lock_alert_rule_group`) commits
    // first and this detach sees its row; one that comes later finds the group gone and is
    // refused. (A group already deleted by another request has no row: the statements below then
    // change nothing, as before.)
    tx.query_opt(
        "SELECT id FROM alert_rule_groups WHERE id = $1 FOR UPDATE",
        &[&group_id],
    )
    .await
    .map_err(|e| db_error("failed to lock the group for its delete", e))?;
    tx.execute(
        "UPDATE alert_rules SET group_id = NULL WHERE group_id = $1",
        &[&group_id],
    )
    .await
    .map_err(|e| db_error("failed to detach rules from group", e))?;
    // VEZHA-106: the delete and its audit row are one statement
    tx.execute(
        DELETE_ALERT_RULE_GROUP_SQL,
        &[&group_id, &auth.user_id, &extract_client_ip(&headers)],
    )
    .await
    .map_err(|e| db_error("failed to delete group", e))?;
    tx.commit()
        .await
        .map_err(|e| db_error("failed to commit the group delete", e))?;
    drop(_pool_guard);
    alert_eval::announce_rules_changed(state.nats_client.as_ref(), group_cluster).await;
    Ok(StatusCode::NO_CONTENT)
}

// ── TASK-029-D: Process favorites CRUD ──────────────────────────

async fn list_process_favorites(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<Json<Vec<ProcessFavoriteResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;

    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let cluster_row = client
        .query_opt(
            "SELECT owner_id FROM clusters WHERE id = $1",
            &[&cluster_id],
        )
        .await
        .map_err(|e| db_error("failed to load cluster", e))?;
    let owner_id = cluster_row
        .map(|r| r.get::<_, Uuid>("owner_id"))
        .ok_or_else(|| ApiError::not_found(0x000F0001, "cluster not found"))?;
    let has_access = has_cluster_access_db(client, cluster_id, owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x000F0002, "cluster access denied"));
    }

    // VEZHA-215: a favourite stored before the fix may hold a FULL command line (the page used
    // to save `cmdline || exe || name`), and the list is read by every member. Below
    // `FULL_COMMAND_LINE_MIN_ROLE` such a pattern is shown as its executable only.
    let full_command_lines = get_caller_cluster_role_db(client, cluster_id, &auth)
        .await?
        .is_some_and(|rank| rank <= cluster_role_rank(FULL_COMMAND_LINE_MIN_ROLE));

    let rows = client
        .query(
            "SELECT id, user_id, cluster_id, cmdline_pattern, display_name, \
                    created_at \
             FROM process_favorites WHERE cluster_id = $1 \
             ORDER BY created_at ASC",
            &[&cluster_id],
        )
        .await
        .map_err(|e| db_error("failed to list favorites", e))?;

    let favorites = rows
        .iter()
        .map(|row| ProcessFavoriteResponse {
            id: row.get::<_, Uuid>("id").to_string(),
            user_id: row.get::<_, Uuid>("user_id").to_string(),
            cluster_id: row.get::<_, Uuid>("cluster_id").to_string(),
            cmdline_pattern: favorite_pattern_for_reader(
                row.get::<_, String>("cmdline_pattern"),
                full_command_lines,
            ),
            display_name: row.get("display_name"),
            created_at: to_rfc3339(row.get("created_at")),
        })
        .collect();
    Ok(Json(favorites))
}

/// Whether a stored favourite pattern looks like a command line WITH arguments (VEZHA-215)
/// rather than a name or an executable: an absolute path followed by anything, or a later word
/// that is an option (`-x`, `--password=...`), an assignment (`KEY=value`), an address
/// (`user@host`) or a URL. A heuristic by design: a pattern is free text, and a secret passed as
/// a bare positional argument is not recognised (the reviewed cleanup of TESTING.md is for
/// those). Titles such as `nginx: master` carry no argument and are left alone: alert rules
/// are keyed by the pattern.
fn favorite_pattern_carries_arguments(pattern: &str) -> bool {
    let mut words = pattern.split_whitespace();
    let Some(first) = words.next() else {
        return false;
    };
    let rest: Vec<&str> = words.collect();
    if rest.is_empty() {
        return false;
    }
    first.starts_with('/')
        || rest.iter().any(|word| {
            word.starts_with('-')
                || word.contains('=')
                || word.contains('@')
                || word.contains("://")
        })
}

/// The pattern of a favourite as the reader of the list may see it (VEZHA-215): as stored for
/// Owner, Admin and platform admin (`full`), and for everyone below only its first word (the
/// executable) when it looks like a command line with arguments. Its id, name, owner and
/// date stay, so the entry can still be listed and deleted.
fn favorite_pattern_for_reader(pattern: String, full: bool) -> String {
    if full || !favorite_pattern_carries_arguments(&pattern) {
        return pattern;
    }
    pattern
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_string()
}

async fn create_process_favorite(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
    Json(payload): Json<CreateProcessFavoriteRequest>,
) -> Result<(StatusCode, Json<ProcessFavoriteResponse>), ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;

    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let owner_row = client
        .query_opt(
            "SELECT owner_id FROM clusters WHERE id = $1",
            &[&cluster_id],
        )
        .await
        .map_err(|e| db_error("failed to load cluster", e))?;
    if owner_row.is_none() {
        return Err(ApiError::not_found(0x000F0004, "cluster not found"));
    }
    // VEZHA-105: creating needs Manager or higher; an outsider and a Viewer get the one answer
    let caller_rank = get_caller_cluster_role_db(client, cluster_id, &auth).await?;
    if !caller_may_create_cluster_objects(caller_rank) {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            CLUSTER_OBJECT_CREATE_MIN_ROLE,
            role_label(caller_rank),
            0x000F0005,
            "cluster access denied",
        ));
    }

    let existing = client
        .query_opt(
            "SELECT id FROM process_favorites \
             WHERE cluster_id = $1 AND cmdline_pattern = $2 LIMIT 1",
            &[&cluster_id, &payload.cmdline_pattern],
        )
        .await
        .map_err(|e| db_error("failed to check duplicate", e))?;
    if existing.is_some() {
        return Err(ApiError::conflict(0x000F0006, "duplicate cmdline pattern"));
    }

    // VEZHA-135: the SELECT above answers the sequential duplicate (and the one a database
    // without the unique index still gets, LIMIT 1 because such a database may hold the pair
    // several times and `query_opt` fails on a second row); the insert is the check for the
    // concurrent one: a request that lost the race inserts nothing (no conflict target: it
    // works with or without the index) and is refused with the same answer.
    let id = Uuid::new_v4();
    // VEZHA-106: the insert and its audit row are one statement; `written` is 1 only when the
    // row was inserted (a duplicate inserts nothing and writes no audit row).
    let inserted: i64 = client
        .query_one(
            CREATE_PROCESS_FAVORITE_SQL,
            &[
                &id,
                &auth.user_id,
                &cluster_id,
                &payload.cmdline_pattern,
                &payload.display_name,
                &extract_client_ip(&headers),
            ],
        )
        .await
        .map_err(|e| db_error("failed to create favorite", e))?
        .get("written");
    if inserted == 0 {
        return Err(ApiError::conflict(0x000F0006, "duplicate cmdline pattern"));
    }

    let row = client
        .query_one(
            "SELECT id, user_id, cluster_id, cmdline_pattern, display_name, \
                    created_at \
             FROM process_favorites WHERE id = $1",
            &[&id],
        )
        .await
        .map_err(|e| db_error("failed to load favorite", e))?;

    Ok((
        StatusCode::CREATED,
        Json(ProcessFavoriteResponse {
            id: row.get::<_, Uuid>("id").to_string(),
            user_id: row.get::<_, Uuid>("user_id").to_string(),
            cluster_id: row.get::<_, Uuid>("cluster_id").to_string(),
            cmdline_pattern: row.get("cmdline_pattern"),
            display_name: row.get("display_name"),
            created_at: to_rfc3339(row.get("created_at")),
        }),
    ))
}

async fn delete_process_favorite(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((path_cluster, favorite_id)): AxumPath<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let favorite_id = parse_uuid(&favorite_id)?;

    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;

    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let meta = client
        .query_opt(
            "SELECT pf.user_id, pf.cluster_id \
             FROM process_favorites pf \
             WHERE pf.id = $1",
            &[&favorite_id],
        )
        .await
        .map_err(|e| db_error("failed to load favorite", e))?
        .ok_or_else(|| ApiError::not_found(0x000F0008, "favorite not found"))?;

    let fav_user_id: Uuid = meta.get("user_id");
    let fav_cluster: Uuid = meta.get("cluster_id");
    // VEZHA-121: a favourite of another cluster is an unknown id of this one
    require_object_in_path_cluster(&path_cluster, fav_cluster, || {
        ApiError::not_found(0x000F0008, "favorite not found")
    })?;
    // VEZHA-125: the one ownership rule of rules, groups and favorites
    require_may_modify_cluster_object_db(client, fav_cluster, fav_user_id, &auth, || {
        ApiError::forbidden(codes::ERR_FAVORITE_DELETE_DENIED, "favorite delete denied")
    })
    .await?;

    // VEZHA-106: the delete and its audit row are one statement
    client
        .execute(
            DELETE_PROCESS_FAVORITE_SQL,
            &[&favorite_id, &auth.user_id, &extract_client_ip(&headers)],
        )
        .await
        .map_err(|e| db_error("failed to delete favorite", e))?;
    Ok(StatusCode::NO_CONTENT)
}

// ── TASK-029-F: Platform admin license lifecycle ────────────────

/// The 400 of a refused licence duration: a fixed text per cause, never the value (VEZHA-130).
fn license_duration_error(refusal: license_duration::DurationRefusal) -> ApiError {
    match refusal {
        license_duration::DurationRefusal::MonthsOutOfRange => ApiError::bad_request(
            0x0008003A,
            format!(
                "durationMonths must be between {} and {}",
                license_duration::MIN_DURATION_MONTHS,
                license_duration::MAX_DURATION_MONTHS
            ),
        ),
        license_duration::DurationRefusal::EndDateOutOfRange => {
            ApiError::bad_request(0x0008003B, "license end date is out of range")
        }
    }
}

async fn create_license(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<CreateLicenseRequest>,
) -> Result<(StatusCode, Json<LicenseResponse>), ApiError> {
    let auth = require_admin(&headers, &state).await?;
    let customer_id = parse_uuid(&payload.customer_id)?;

    if !is_valid_license_level(&payload.level) {
        return Err(ApiError::bad_request(0x0008002A, "invalid license level"));
    }
    // a client-controlled count: checked before anything else is touched (VEZHA-130)
    license_duration::months(payload.duration_months).map_err(license_duration_error)?;

    // VEZHA-33 D3: the pool's 503 without a business database (it was the 500 "DB required")
    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;

    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let start_date = if let Some(ref sd) = payload.start_date {
        datetime::parse_day(sd)
            .ok_or_else(|| ApiError::bad_request(0x0008002C, "invalid start_date"))?
    } else {
        // the day after the DATABASE's today, the date every licence check uses (VEZHA-180)
        client
            .query_one("SELECT CURRENT_DATE + 1", &[])
            .await
            .map_err(|e| db_error("failed to read the database date", e))?
            .get::<_, Day>(0)
    };
    // a start date near the last supported date can still push the end date out of range
    let end_date = license_duration::end_date(start_date, payload.duration_months)
        .map_err(license_duration_error)?;

    let id = Uuid::new_v4();
    client
        .execute(
            "INSERT INTO licenses \
             (id, customer_id, level, start_date, duration_months, end_date, \
              created_by_user_id) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
            &[
                &id,
                &customer_id,
                &payload.level,
                &start_date,
                &payload.duration_months,
                &end_date,
                &auth.user_id,
            ],
        )
        .await
        .map_err(license_insert_error)?;

    let row = client
        .query_one(
            concat!(
                "SELECT id, customer_id, level, start_date, duration_months, \
                        end_date, paused_at, pause_reason, created_by_user_id, \
                        created_at, is_active, cancelled_at, cancel_reason, \
                        cancel_comment, deleted_at, ",
                license_is_active_today!(),
                " FROM licenses WHERE id = $1"
            ),
            &[&id],
        )
        .await
        .map_err(|e| db_error("failed to load license", e))?;

    Ok((StatusCode::CREATED, Json(license_response_from_row(&row))))
}

async fn pause_license(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(license_id): AxumPath<String>,
    Json(payload): Json<PauseLicenseRequest>,
) -> Result<Json<LicenseResponse>, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let license_id = parse_uuid(&license_id)?;

    // VEZHA-33 D3: the pool's 503 without a business database (it was the 500 "DB required")
    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;

    let mut _pool_guard = pool.get().await?;
    // the licence's advisory lock first (D3, `lock_license`): the pause does not overtake an
    // attach or a cancel of the same licence that is running
    let tx = _pool_guard
        .begin()
        .await
        .map_err(|e| db_error("failed to begin the license pause", e))?;
    lock_license(&tx, license_id)
        .await
        .map_err(|e| db_error("failed to lock the license for the pause", e))?;
    let row = tx
        .query_opt(
            concat!(
                "UPDATE licenses SET paused_at = NOW(), pause_reason = $2 \
                 WHERE id = $1 AND paused_at IS NULL AND deleted_at IS NULL \
                   AND cancelled_at IS NULL \
                 RETURNING id, customer_id, level, start_date, duration_months, \
                           end_date, paused_at, pause_reason, created_by_user_id, \
                           created_at, is_active, cancelled_at, cancel_reason, \
                           cancel_comment, deleted_at, ",
                license_is_active_today!()
            ),
            &[&license_id, &payload.reason],
        )
        .await
        .map_err(|e| db_error("failed to pause license", e))?;

    let Some(row) = row else {
        // Nothing was written (the guard `cancelled_at IS NULL` is part of the UPDATE, VEZHA-86).
        // A licence that is cancelled and not deleted is a conflict; an unknown or deleted one,
        // and one that is already paused, keep the 404 they always had (cancel answers a deleted
        // licence 404 as well).
        let cancelled = tx
            .query_opt(
                "SELECT 1 FROM licenses \
                 WHERE id = $1 AND deleted_at IS NULL AND cancelled_at IS NOT NULL",
                &[&license_id],
            )
            .await
            .map_err(|e| db_error("failed to look up license", e))?;
        tx.rollback()
            .await
            .map_err(|e| db_error("failed to end the license pause", e))?;
        if cancelled.is_some() {
            return Err(ApiError::conflict(
                0x00080095,
                "license is cancelled and cannot be paused",
            ));
        }
        return Err(ApiError::not_found(
            0x0008002E,
            "license not found or already paused",
        ));
    };
    tx.commit()
        .await
        .map_err(|e| db_error("failed to commit the license pause", e))?;

    Ok(Json(license_response_from_row(&row)))
}

async fn unpause_license(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(license_id): AxumPath<String>,
) -> Result<Json<LicenseResponse>, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let license_id = parse_uuid(&license_id)?;

    // VEZHA-33 D3: the pool's 503 without a business database (it was the 500 "DB required")
    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;

    let mut _pool_guard = pool.get().await?;
    // under the licence's advisory lock, as the pause (D3, `lock_license`)
    let tx = _pool_guard
        .begin()
        .await
        .map_err(|e| db_error("failed to begin the license unpause", e))?;
    lock_license(&tx, license_id)
        .await
        .map_err(|e| db_error("failed to lock the license for the unpause", e))?;
    let row = tx
        .query_opt(
            concat!(
                "UPDATE licenses SET paused_at = NULL, pause_reason = NULL \
                 WHERE id = $1 AND paused_at IS NOT NULL AND deleted_at IS NULL \
                 RETURNING id, customer_id, level, start_date, duration_months, \
                           end_date, paused_at, pause_reason, created_by_user_id, \
                           created_at, is_active, cancelled_at, cancel_reason, \
                           cancel_comment, deleted_at, ",
                license_is_active_today!()
            ),
            &[&license_id],
        )
        .await
        .map_err(|e| db_error("failed to unpause license", e))?;
    let Some(row) = row else {
        tx.rollback()
            .await
            .map_err(|e| db_error("failed to end the license unpause", e))?;
        return Err(ApiError::not_found(
            0x00080030,
            "license not found or not paused",
        ));
    };
    tx.commit()
        .await
        .map_err(|e| db_error("failed to commit the license unpause", e))?;

    Ok(Json(license_response_from_row(&row)))
}

async fn delete_license(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(license_id): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let license_id = parse_uuid(&license_id)?;

    // VEZHA-33 D3: the pool's 503 without a business database (it was the 500 "DB required")
    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;

    let mut _pool_guard = pool.get().await?;
    // The licence's advisory lock first (D3, `lock_license`): the statement takes its snapshot
    // when it starts and only then waits for the rows, so an attach that is running (it holds the
    // lock) would otherwise leave its new assignment active under a deleted licence.
    let tx = _pool_guard
        .begin()
        .await
        .map_err(|e| db_error("failed to begin the license delete", e))?;
    lock_license(&tx, license_id)
        .await
        .map_err(|e| db_error("failed to lock the license for the delete", e))?;
    let deleted = tx
        .query_opt(DELETE_LICENSE_SQL, &[&license_id])
        .await
        .map_err(|e| db_error("failed to delete license", e))?;
    if deleted.is_none() {
        tx.rollback()
            .await
            .map_err(|e| db_error("failed to end the license delete", e))?;
        return Err(ApiError::not_found(0x00080032, "license not found"));
    }
    tx.commit()
        .await
        .map_err(|e| db_error("failed to commit the license delete", e))?;
    Ok(StatusCode::NO_CONTENT)
}

/// The one statement of `delete_license` (VEZHA-86). Deleting a licence deactivates its server
/// assignments exactly as `cancel_license` does (`deactivated_at = CURRENT_DATE` on the ones not
/// yet deactivated), in the SAME statement: an error in either step undoes the other, so no
/// licence is deleted with its assignments left active and none is deactivated for a licence
/// that stayed. Since VEZHA-33 D3 the handler runs it in a transaction under the licence's
/// advisory lock (`lock_license`; the statement itself is unchanged). The row returned exists if and only if the
/// licence was deleted now (an unknown or an already deleted one returns nothing and writes
/// nothing). The licence's `is_active` is left alone, as before; the server's effective level
/// does not change (the resolver already ignores a deleted licence).
const DELETE_LICENSE_SQL: &str = "WITH deleted AS ( \
       UPDATE licenses SET deleted_at = NOW() \
       WHERE id = $1 AND deleted_at IS NULL RETURNING id \
     ), released AS ( \
       UPDATE server_license_assignments SET deactivated_at = CURRENT_DATE \
       WHERE license_id IN (SELECT id FROM deleted) AND deactivated_at IS NULL RETURNING id \
     ) \
     SELECT id FROM deleted";

/// The statement of `issue_license_to_server`. Parameters: `$1` server, `$2` licence id, `$3`
/// customer (the cluster owner), `$4` level, `$5` start date, `$6` duration in months, `$7` end
/// date, `$8` the admin, `$9` assignment id, `$10` the client address of the audit row (or NULL).
///
/// ONE statement, so the issue is one atomic unit (it was written without a transaction because the
/// pool's single connection was shared by every task; since VEZHA-33 S1 the handler runs it inside
/// a transaction that first takes the server's advisory lock, `lock_server_licenses`, which is what
/// makes two issues for one server serialise: the statement alone cannot, see the known-gap test):
///
/// * `locked` is the activation of ingestion (`ingest_mode = 'Active'`, what the issue always
///   did) and, being an UPDATE of the server's row, also takes that row's lock and proves the
///   server still exists: every later step reads FROM it, so a server deleted since the lookup
///   gets nothing written. It also returns the server's cluster, the scope of the audit row.
/// * `released` deactivates the server's current assignments (`deactivated_at = CURRENT_DATE`,
///   as `assign_license_to_server` does), so the new one is the only active assignment. It does
///   not see the assignment inserted below: a statement has one snapshot. This release is
///   UNCONDITIONAL (the VEZHA-85 owner decision, kept by BERSERK fix batch 5): with a start date
///   in the future (or an already ended licence) every non-deactivated assignment, in force and
///   pending, is replaced today and the server holds no licence until the new one starts. The
///   assign route (`ASSIGN_LICENSE_SQL`) differs on purpose (VEZHA-76: it keeps the old
///   assignment until the new licence is in force).
/// * `new_license` and `new_assignment` insert the licence and its assignment (activating on the
///   licence's start date, as before). An error in any step undoes the others: no licence is
///   left without its assignment and no assignment is deactivated for a licence that was not
///   issued.
/// * `audit` (VEZHA-82) is the one `LicenseIssue` row of the issue, written FROM `new_assignment`
///   and so if and only if the assignment was inserted: under the server's cluster, the admin as
///   the actor, the server as the target, metadata of the licence's id, its level (one of the
///   fixed set) and the assignment's id.
///
/// The one row returned is the licence as the response shows it (its columns and
/// `is_active_today`, judged on the database's date); it exists if and only if the assignment
/// was inserted.
const ISSUE_LICENSE_SQL: &str = concat!(
    "WITH locked AS ( \
       UPDATE servers SET ingest_mode = 'Active' WHERE id = $1 RETURNING id, cluster_id \
     ), released AS ( \
       UPDATE server_license_assignments SET deactivated_at = CURRENT_DATE \
       WHERE server_id = (SELECT id FROM locked) AND deactivated_at IS NULL \
       RETURNING id \
     ), new_license AS ( \
       INSERT INTO licenses \
         (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id) \
       SELECT $2::uuid, $3::uuid, $4::text, $5::date, $6::int4, $7::date, $8::uuid \
       FROM locked \
       RETURNING * \
     ), new_assignment AS ( \
       INSERT INTO server_license_assignments (id, server_id, license_id, activates_at) \
       SELECT $9::uuid, locked.id, new_license.id, $5::date FROM locked, new_license \
       RETURNING id \
     ), audit AS ( \
       INSERT INTO audit_log \
         (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
       SELECT gen_random_uuid(), locked.cluster_id, $8::uuid, 'LicenseIssue', 'Server', locked.id, \
              jsonb_build_object('license_id', new_license.id, 'level', new_license.level, \
                                 'assignment_id', new_assignment.id), \
              $10::text \
       FROM locked, new_license, new_assignment \
       RETURNING id \
     ) \
     SELECT id, customer_id, level, start_date, duration_months, end_date, paused_at, \
            pause_reason, created_by_user_id, created_at, is_active, cancelled_at, \
            cancel_reason, cancel_comment, deleted_at, ",
    license_is_active_today!(),
    " FROM new_license WHERE EXISTS (SELECT 1 FROM new_assignment)"
);

/// The advisory lock keys of the licence writes (VEZHA-33 S1, D3): the name of the lock, hashed by
/// the database to the 64-bit key (`hashtextextended`, the way `alert_eval::lock_cooldown` names its
/// keys; the prefixes keep the families of keys apart). Transaction-scoped
/// (`pg_advisory_xact_lock`): released by the commit or the rollback, never by a connection that
/// goes back to the pool.
const LICENSE_SERVER_LOCK_SQL: &str = "SELECT pg_advisory_xact_lock(\
     hashtextextended('vezha:license-server:' || $1::uuid::text, 0))";
const LICENSE_LOCK_SQL: &str = "SELECT pg_advisory_xact_lock(\
     hashtextextended('vezha:license:' || $1::uuid::text, 0))";

/// Serialises the licence writes of one server: the issue (`ISSUE_LICENSE_SQL`) and the attach
/// (`ASSIGN_LICENSE_SQL`) are each one statement, but a statement takes its snapshot when it starts
/// and only then waits for the server's row, so two of them on two connections both leave their new
/// assignment active. Taken INSIDE the caller's transaction and BEFORE the statement, the second
/// writer waits here and its statement starts after the first one committed. The licence's lock
/// (the attach only; always taken after the server's, so there is no cycle) serialises two attaches
/// of one licence to two servers (the trial rule reads the assignments held elsewhere).
async fn lock_server_licenses(
    tx: &pg_pool::Tx<'_>,
    server_id: Uuid,
    license_id: Option<Uuid>,
) -> Result<(), tokio_postgres::Error> {
    tx.execute(LICENSE_SERVER_LOCK_SQL, &[&server_id]).await?;
    if let Some(license_id) = license_id {
        tx.execute(LICENSE_LOCK_SQL, &[&license_id]).await?;
    }
    Ok(())
}

/// The licence's advisory lock alone (VEZHA-33 D3): what the writers of ONE licence's own rows take
/// (cancel, delete, pause, unpause) so that they serialise with the attach of that licence
/// (`lock_server_licenses` with a licence) and with each other. Taken INSIDE the caller's
/// transaction and BEFORE its first statement. LOCK ORDER: these writers take no server lock, so
/// the order "the server's lock, then the licence's" of the issue and the attach is the only order
/// there is and no cycle among the advisory locks can form.
async fn lock_license(tx: &pg_pool::Tx<'_>, license_id: Uuid) -> Result<(), tokio_postgres::Error> {
    tx.execute(LICENSE_LOCK_SQL, &[&license_id]).await?;
    Ok(())
}

async fn issue_license_to_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(server_id): AxumPath<String>,
    Json(payload): Json<IssueLicenseToServerRequest>,
) -> Result<(StatusCode, Json<LicenseResponse>), ApiError> {
    let auth = require_admin(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;

    // VEZHA-33 D3: the pool's 503 without a business database (it was the 500 "DB required")
    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;

    let mut _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let server_meta = client
        .query_opt(
            "SELECT s.cluster_id, c.owner_id FROM servers s \
             JOIN clusters c ON c.id = s.cluster_id WHERE s.id = $1",
            &[&server_id],
        )
        .await
        .map_err(|e| db_error("failed to load server", e))?
        .ok_or_else(|| ApiError::not_found(0x00080034, "server not found"))?;
    let customer_id: Uuid = server_meta.get("owner_id");

    // every refusal comes before the first write (VEZHA-85); the level is one of the set the
    // create route accepts
    if !is_valid_license_level(&payload.level) {
        return Err(ApiError::bad_request(0x00080040, "invalid license level"));
    }
    let start_date = datetime::parse_day(&payload.start_date)
        .ok_or_else(|| ApiError::bad_request(0x00080035, "invalid start_date"))?;
    let end_date = datetime::parse_day(&payload.end_date)
        .ok_or_else(|| ApiError::bad_request(0x00080036, "invalid end_date"))?;
    // the same day is a licence of 0 months, as the create route's 0 months is; only an end
    // BEFORE the start is refused
    if end_date < start_date {
        return Err(ApiError::bad_request(
            0x00080041,
            "end_date must not be before start_date",
        ));
    }
    let (end_year, end_month) = datetime::year_month(end_date);
    let (start_year, start_month) = datetime::year_month(start_date);
    let duration_months = (end_year - start_year) * 12 + (end_month as i32 - start_month as i32);

    let license_id = Uuid::new_v4();
    let assignment_id = Uuid::new_v4();
    // VEZHA-33 S1 (D3, the owner-delegated decision): the statement runs in a transaction that
    // first takes the server's advisory lock, so two issues for one server on two pooled
    // connections serialise and the second one's statement (whose snapshot is taken AFTER the lock)
    // sees and deactivates the first one's assignment
    let tx = _pool_guard
        .begin()
        .await
        .map_err(|e| db_error("failed to begin the license issue", e))?;
    lock_server_licenses(&tx, server_id, None)
        .await
        .map_err(|e| db_error("failed to lock the server for the license issue", e))?;
    let ip = extract_client_ip(&headers);
    let row = tx
        .query_opt(
            ISSUE_LICENSE_SQL,
            &[
                &server_id,
                &license_id,
                &customer_id,
                &payload.level,
                &start_date,
                &duration_months,
                &end_date,
                &auth.user_id,
                &assignment_id,
                &ip,
            ],
        )
        .await
        .map_err(issue_license_error)?;
    tx.commit()
        .await
        .map_err(|e| db_error("failed to commit the license issue", e))?;
    // the server was deleted between the lookup and the statement: nothing was written
    let row = row.ok_or_else(|| ApiError::not_found(0x00080034, "server not found"))?;

    Ok((StatusCode::CREATED, Json(license_response_from_row(&row))))
}

// ── TASK-029-C: Server license assignments + log ────────────────

async fn list_server_license_assignments(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
) -> Result<Json<Vec<ServerLicenseAssignmentResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;

    // VEZHA-33 D3: the pool's 503 without a business database (it was a 200 with an empty list)
    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;

    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    require_server_cluster_admin_db(client, Some(&cluster_id), server_id, &auth).await?;

    let rows = client
        .query(
            concat!(
                "SELECT sla.id, sla.server_id, sla.license_id, \
                        sla.activates_at, sla.deactivated_at, ",
                assignment_is_pending_today!(),
                ", l.level, l.duration_months, l.end_date \
                 FROM server_license_assignments sla \
                 JOIN licenses l ON l.id = sla.license_id \
                 WHERE sla.server_id = $1 \
                 ORDER BY sla.activates_at DESC"
            ),
            &[&server_id],
        )
        .await
        .map_err(|e| db_error("failed to list license assignments", e))?;

    Ok(Json(
        rows.iter().map(assignment_response_from_row).collect(),
    ))
}

/// The statement of `assign_license_to_server` (VEZHA-67). Parameters: `$1` server, `$2` licence
/// id, `$3` the new assignment's id, `$4` the CALLER who attaches (an owner, an Admin of the
/// cluster or a platform admin: always bound, the actor of the audit row), `$5` the client address
/// of the audit row (or NULL).
///
/// ONE statement, so closing the current assignment and creating the new one are one atomic unit;
/// since VEZHA-33 S1 the handler runs it inside a transaction that first takes the server's and the
/// licence's advisory locks (`lock_server_licenses`, as `ISSUE_LICENSE_SQL`'s handler does):
///
/// * `new_assignment` inserts the assignment FROM the licence's row, so a licence id that does
///   not exist inserts nothing (the check of the licence's existence lives in the statement; a
///   platform admin is not asked whose licence it is). It activates on the DATABASE's today
///   (`CURRENT_DATE`, the date the licence checks use, VEZHA-180) and not on the day after
///   (VEZHA-76, an orchestrator default pending the owner's veto, see TESTING.md): the resolver
///   reads `deactivated_at IS NOT NULL` as "out of force" with no date comparison, so the
///   previous assignment, closed with `CURRENT_DATE` below, stops licensing the server today
///   and the new one licenses it from today: exactly one in force, no gap day, no overlap day.
///   To revert, put `CURRENT_DATE + 1` back here (the old one-day gap returns).
/// * `released` deactivates the server's current assignments (`deactivated_at = CURRENT_DATE`)
///   only when `new_assignment` produced its row AND the new licence is in force today
///   (`licence_in_force_today!`: not paused, cancelled, deleted or expired, `start_date` reached;
///   the licence-side conditions of the resolver). A licence that does not license the server
///   today (the DEFAULT create route starts it TOMORROW) would leave the server with no licence
///   at all, the original VEZHA-76 bug, so then the previous assignment stays active and the new
///   one is stored next to it (BERSERK fix batch 1, an orchestrator default pending the owner's
///   veto: the answer is still 201). Known limit: the previous assignment is not closed when the
///   new licence later starts (the resolver reads `deactivated_at` as a flag, not a date), so the
///   two then license the server together and the higher level wins. It does not see the row
///   inserted above (a statement has one snapshot). An error anywhere, a failing insert included, undoes the
///   other step: the current assignment stays active.
/// * `audit` (VEZHA-82, extended by VEZHA-194) is the one `LicenseAssign` row of EVERY successful
///   attach (owner, cluster Admin and platform admin alike), written FROM `new_assignment` (so
///   only when the assignment was inserted; a refusal or an unknown licence writes none). Under
///   the server's cluster (read from the server's row), the caller as the actor, the server as
///   the target, metadata of the licence's id and the assignment's id. A failing audit insert
///   fails the whole statement: the attach answers 500 and nothing changed.
///
/// The one row returned is the assignment as the response shows it; no row means the licence
/// does not exist (and nothing was changed), or (VEZHA-164) that it is a customer's free trial
/// that another server holds right now: a trial is bound to ONE server, so the attach is refused
/// the way an unknown licence is (nothing was changed). A trial nobody holds (its server was
/// deleted) can still be attached, to one server at a time.
const ASSIGN_LICENSE_SQL: &str = concat!(
    "WITH new_assignment AS ( \
       INSERT INTO server_license_assignments (id, server_id, license_id, activates_at) \
       SELECT $3::uuid, $1::uuid, l.id, CURRENT_DATE FROM licenses l WHERE l.id = $2::uuid \
         AND (NOT l.is_trial OR NOT EXISTS ( \
               SELECT 1 FROM server_license_assignments held \
               WHERE held.license_id = l.id AND held.deactivated_at IS NULL \
                 AND held.server_id <> $1::uuid)) \
       RETURNING id, server_id, license_id, activates_at, deactivated_at \
     ), released AS ( \
       UPDATE server_license_assignments SET deactivated_at = CURRENT_DATE \
       WHERE server_id = $1::uuid AND deactivated_at IS NULL \
         AND EXISTS (SELECT 1 FROM new_assignment) \
         AND EXISTS (SELECT 1 FROM licenses nl WHERE nl.id = $2::uuid AND ",
    licence_in_force_today!("nl"),
    ") \
       RETURNING id \
     ), audit AS ( \
       INSERT INTO audit_log \
         (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
       SELECT gen_random_uuid(), s.cluster_id, $4::uuid, 'LicenseAssign', 'Server', s.id, \
              jsonb_build_object('license_id', new_assignment.license_id, \
                                 'assignment_id', new_assignment.id), \
              $5::text \
       FROM new_assignment JOIN servers s ON s.id = new_assignment.server_id \
       RETURNING id \
     ) \
     SELECT sla.id, sla.server_id, sla.license_id, sla.activates_at, sla.deactivated_at, ",
    assignment_is_pending_today!(),
    ", l.level, l.duration_months, l.end_date \
     FROM new_assignment sla JOIN licenses l ON l.id = sla.license_id"
);

async fn assign_license_to_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
    Json(payload): Json<AssignLicenseRequest>,
) -> Result<(StatusCode, Json<ServerLicenseAssignmentResponse>), ApiError> {
    let auth = require_user(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;
    let license_id = parse_uuid(&payload.license_id)?;

    // VEZHA-33 D3: the pool's 503 without a business database (it was the 400 "license
    // assignments require database")
    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;

    let mut _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    require_server_cluster_admin_db(client, Some(&cluster_id), server_id, &auth).await?;
    // VEZHA-73: the denial happens BEFORE the current assignment is deactivated below.
    require_license_of_cluster_owner_db(client, server_id, license_id, &auth).await?;

    // ONE statement (VEZHA-67): the licence's existence, the new assignment and the closing of
    // the current ones stand or fall together. No row at all means the licence does not exist
    // and nothing was written (the answer owners and Admins already get from the check above).
    let assignment_id = Uuid::new_v4();
    // VEZHA-194: every successful attach leaves one audit row, the caller (owner, cluster Admin
    // or platform admin) as the actor.
    let ip = extract_client_ip(&headers);
    // VEZHA-33 S1 (D3): the same transaction and advisory locks as the issue (the server's, then
    // the licence's: a trial is bound to one server, and two attaches of it to two servers must
    // not both pass its "held elsewhere" check), then the one statement
    let tx = _pool_guard
        .begin()
        .await
        .map_err(|e| db_error("failed to begin the license assignment", e))?;
    lock_server_licenses(&tx, server_id, Some(license_id))
        .await
        .map_err(|e| db_error("failed to lock the server for the license assignment", e))?;
    // the server's row FOR KEY SHARE BEFORE the statement (D3 TL review F1): the attach then takes
    // its locks in the order of `delete_server` (the server's row first, the assignments after), and
    // a server that is being deleted is the not-found, not a deadlock between the two
    let present = tx
        .query_opt(
            "SELECT 1 FROM servers WHERE id = $1 FOR KEY SHARE",
            &[&server_id],
        )
        .await
        .map_err(|e| {
            db_error(
                "failed to lock the server's row for the license assignment",
                e,
            )
        })?;
    if present.is_none() {
        tx.rollback()
            .await
            .map_err(|e| db_error("failed to end the license assignment", e))?;
        return Err(ApiError::not_found(0x00FF0003, "server not found"));
    }
    let row = tx
        .query_opt(
            ASSIGN_LICENSE_SQL,
            &[&server_id, &license_id, &assignment_id, &auth.user_id, &ip],
        )
        .await
        .map_err(|e| db_error("failed to create license assignment", e))?;
    tx.commit()
        .await
        .map_err(|e| db_error("failed to commit the license assignment", e))?;
    let row = row.ok_or_else(|| ApiError::not_found(0x00080039, "license not found"))?;

    Ok((
        StatusCode::CREATED,
        Json(assignment_response_from_row(&row)),
    ))
}

async fn get_server_license_log(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<Vec<DailyLicenseLogResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;

    // VEZHA-33 D3: the pool's 503 without a business database (it was a 200 with an empty list)
    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;

    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    require_server_cluster_admin_db(client, Some(&cluster_id), server_id, &auth).await?;

    // Check if daily_license_logs table exists
    if !table_exists(client, "daily_license_logs").await? {
        return Ok(Json(vec![]));
    }

    let from_date = params.get("from").and_then(|s| datetime::parse_day(s));
    let to_date = params.get("to").and_then(|s| datetime::parse_day(s));

    let rows = match (from_date, to_date) {
        (Some(f), Some(t)) => {
            client
                .query(
                    "SELECT dll.id, dll.server_id, s.name AS server_name, \
                            dll.license_id, dll.date, dll.level \
                     FROM daily_license_logs dll \
                     JOIN servers s ON s.id = dll.server_id \
                     WHERE dll.server_id = $1 \
                       AND dll.date >= $2 AND dll.date <= $3 \
                     ORDER BY dll.date DESC",
                    &[&server_id, &f, &t],
                )
                .await
        }
        (Some(f), None) => {
            client
                .query(
                    "SELECT dll.id, dll.server_id, s.name AS server_name, \
                            dll.license_id, dll.date, dll.level \
                     FROM daily_license_logs dll \
                     JOIN servers s ON s.id = dll.server_id \
                     WHERE dll.server_id = $1 AND dll.date >= $2 \
                     ORDER BY dll.date DESC",
                    &[&server_id, &f],
                )
                .await
        }
        _ => {
            client
                .query(
                    "SELECT dll.id, dll.server_id, s.name AS server_name, \
                            dll.license_id, dll.date, dll.level \
                     FROM daily_license_logs dll \
                     JOIN servers s ON s.id = dll.server_id \
                     WHERE dll.server_id = $1 \
                     ORDER BY dll.date DESC \
                     LIMIT 90",
                    &[&server_id],
                )
                .await
        }
    }
    .map_err(|e| db_error("failed to load license log", e))?;

    let results = rows
        .iter()
        .map(|row| DailyLicenseLogResponse {
            id: row.get::<_, Uuid>("id").to_string(),
            server_id: row.get::<_, Uuid>("server_id").to_string(),
            server_name: row.get("server_name"),
            license_id: row
                .get::<_, Option<Uuid>>("license_id")
                .map(|u| u.to_string()),
            date: datetime::day_to_string(row.get::<_, Day>("date")),
            level: row.get("level"),
        })
        .collect();
    Ok(Json(results))
}

// ── TASK-036: Metrics date range ────────────────────────────────

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MetricsRangeResponse {
    earliest: Option<String>,
    latest: Option<String>,
}

/// The span of history one server has, as `(earliest, latest)`: the ONE source of both the
/// `metrics-range` route (what the range picker offers) and the chunk plan of the historical
/// stream (what the stream delivers), so the picker can never offer a day the stream does not
/// carry (VEZHA-20). It is the range of the 1-minute aggregate the historical routes read
/// (`metric_samples_1m`, kept 90 days), not the 7 days of raw samples; the raw table only adds
/// the freshest edge the aggregate has not materialised yet. LEAST and GREATEST skip a NULL
/// side, so a server known to only one table reports that table's span and a server with no
/// data in either gets two NULLs. Always for ONE server (`server_id = $1` on both tables).
const METRICS_RANGE_SQL: &str = "SELECT \
         LEAST(agg.earliest, raw.earliest) AS earliest, \
         GREATEST(agg.latest, raw.latest) AS latest \
     FROM \
         (SELECT MIN(bucket) AS earliest, MAX(bucket) AS latest \
            FROM metric_samples_1m WHERE server_id = $1) agg, \
         (SELECT MIN(recorded_at) AS earliest, MAX(recorded_at) AS latest \
            FROM metric_samples WHERE server_id = $1) raw";

async fn load_metrics_range(
    met_client: &tokio_postgres::Client,
    server_id: &str,
) -> Result<(Option<Timestamp>, Option<Timestamp>), tokio_postgres::Error> {
    let row = met_client
        .query_one(METRICS_RANGE_SQL, &[&server_id])
        .await?;
    Ok((row.get("earliest"), row.get("latest")))
}

async fn get_metrics_range(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
) -> Result<Json<MetricsRangeResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let server_uuid = parse_uuid(&server_id)?;

    let Some(ref biz_pool) = state.business_db else {
        return Ok(Json(MetricsRangeResponse {
            earliest: None,
            latest: None,
        }));
    };

    let biz_guard = biz_pool.get().await?;
    let biz_client: &tokio_postgres::Client = &*biz_guard;
    require_server_cluster_admin_db(biz_client, Some(&cluster_id), server_uuid, &auth).await?;
    // VEZHA-33 D3 QA F4: the business connection is held for the gate only.
    drop(biz_guard);

    let Some(ref met_pool) = state.metrics_db else {
        return Ok(Json(MetricsRangeResponse {
            earliest: None,
            latest: None,
        }));
    };
    let met_client = met_pool.get().await?;

    let (earliest, latest) = load_metrics_range(&met_client, &server_id)
        .await
        .map_err(|e| db_error("failed to query metrics range", e))?;

    Ok(Json(MetricsRangeResponse {
        earliest: earliest.map(to_rfc3339),
        latest: latest.map(to_rfc3339),
    }))
}

// ── TASK-029-I: Historical metrics ──────────────────────────────

async fn get_historical_metrics(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
    Query(params): Query<HistoricalMetricsQuery>,
) -> Result<Json<HistoricalMetricsResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let server_id_str = server_id.clone();
    let server_uuid = parse_uuid(&server_id)?;

    let interval = params.interval_minutes.clamp(1, 60);

    let Some(ref biz_pool) = state.business_db else {
        return Ok(Json(HistoricalMetricsResponse {
            interval_minutes: interval,
            host_metrics: vec![],
            process_metrics: vec![],
        }));
    };

    let biz_guard = biz_pool.get().await?;
    let biz_client: &tokio_postgres::Client = &*biz_guard;
    require_server_cluster_admin_db(biz_client, Some(&cluster_id), server_uuid, &auth).await?;
    // VEZHA-33 D3 QA F4: the business connection is held for the gate only.
    drop(biz_guard);

    let Some(ref met_pool) = state.metrics_db else {
        return Ok(Json(HistoricalMetricsResponse {
            interval_minutes: interval,
            host_metrics: vec![],
            process_metrics: vec![],
        }));
    };
    let met_client = met_pool.get().await?;

    // Parse optional from/to; if absent, query all data for this server
    let parse_dt = |s: &str| -> Result<Timestamp, ApiError> {
        datetime::parse_rfc3339(s)
            .or_else(|| datetime::parse_naive_utc(s))
            .ok_or_else(|| ApiError::bad_request(0x000A0003, "invalid datetime"))
    };

    let from_dt = match &params.from {
        Some(s) if !s.is_empty() => Some(parse_dt(s)?),
        _ => None,
    };
    let to_dt = match &params.to {
        Some(s) if !s.is_empty() => Some(parse_dt(s)?),
        _ => None,
    };

    // Query the 1-minute continuous aggregate (TASK-042-C). Real-time
    // aggregation unions materialised data with raw recent rows, so
    // the freshest minute is always present. Sample counts are stored
    // in the CAGG so we can do a properly weighted average when
    // collapsing N 1-minute buckets into a coarser bucket.
    let rows = match (from_dt, to_dt) {
        (Some(f), Some(t)) => {
            met_client
                .query(
                    "SELECT \
                         date_trunc('hour', bucket, 'UTC') \
                           + (EXTRACT(MINUTE FROM bucket AT TIME ZONE 'UTC')::int / $4) \
                             * ($4 || ' minutes')::interval AS coarse, \
                         metric_key, \
                         SUM(avg_val * sample_count) \
                             / NULLIF(SUM(sample_count), 0) AS avg_val, \
                         MIN(min_val) AS min_val, \
                         MAX(max_val) AS max_val \
                     FROM metric_samples_1m \
                     WHERE server_id = $1 \
                       AND bucket >= $2 AND bucket <= $3 \
                     GROUP BY coarse, metric_key \
                     ORDER BY coarse ASC, metric_key ASC",
                    &[&server_id_str, &f, &t, &interval],
                )
                .await
        }
        _ => {
            met_client
                .query(
                    "SELECT \
                         date_trunc('hour', bucket, 'UTC') \
                           + (EXTRACT(MINUTE FROM bucket AT TIME ZONE 'UTC')::int / $2) \
                             * ($2 || ' minutes')::interval AS coarse, \
                         metric_key, \
                         SUM(avg_val * sample_count) \
                             / NULLIF(SUM(sample_count), 0) AS avg_val, \
                         MIN(min_val) AS min_val, \
                         MAX(max_val) AS max_val \
                     FROM metric_samples_1m \
                     WHERE server_id = $1 \
                     GROUP BY coarse, metric_key \
                     ORDER BY coarse ASC, metric_key ASC",
                    &[&server_id_str, &interval],
                )
                .await
        }
    }
    .map_err(|e| db_error("failed to query historical metrics", e))?;

    let host_metrics: Vec<MetricBucket> = rows
        .iter()
        .map(|row| MetricBucket {
            bucket: to_rfc3339(row.get("coarse")),
            metric_key: row.get("metric_key"),
            avg: row.get("avg_val"),
            min: row.get("min_val"),
            max: row.get("max_val"),
        })
        .collect();

    Ok(Json(HistoricalMetricsResponse {
        interval_minutes: interval,
        host_metrics,
        process_metrics: vec![],
    }))
}

// ── Historical metrics SSE streaming (Splunk-style chunked) ───────

/// The most hourly chunks one historical stream plans: 100 days. The 1-minute aggregate the chunks
/// read, and the range is planned from, keeps 90 days (its retention policy in
/// `METRICS_SCHEMA_SQL`), so in production nothing is cut; the bound stops a database whose
/// retention was lifted from making one request run for as many hours as the history is old.
const HISTORY_MAX_CHUNKS: i64 = 24 * 100;

/// The hourly chunks `[start, end)` of the historical stream, oldest first and contiguous (each
/// one starts where the one before ended); the last one ends at `end`. `start` and `end` are
/// bucket bounds (see `stream_historical_metrics`); `end <= start` plans nothing.
///
/// A range longer than `HISTORY_MAX_CHUNKS` hours is planned from its NEWEST end: whole hours
/// are skipped at the old end, so the grid stays on a bucket start and the chunks stay
/// contiguous (VEZHA-154 QA: a history with one sample 400 days back and one now streamed
/// 9600 chunks, 9599 of them empty, for 20 s on one metrics connection).
fn plan_history_chunks(start: Timestamp, end: Timestamp) -> Vec<(Timestamp, Timestamp)> {
    let mut chunks = Vec::new();
    let hours = (datetime::seconds_between(end, start) + 3599) / 3600;
    let mut cursor = datetime::plus_hours(start, (hours - HISTORY_MAX_CHUNKS).max(0));
    while cursor < end {
        let chunk_end = datetime::plus_hours(cursor, 1).min(end);
        chunks.push((cursor, chunk_end));
        cursor = chunk_end;
    }
    chunks
}

/// The 400 of a `from` or `to` of the historical stream that is no instant (VEZHA-20; the next
/// free code of the 0x000E family after `ERR_HISTORY_STREAM_CHUNK`).
const ERR_HISTORY_STREAM_BOUND: u64 = 0x000E0006;

/// One optional bound of the historical stream: absent or empty = `None`, RFC 3339 or a UTC time
/// without an offset (the formats `historical-metrics` reads) = the instant, anything else a 400.
fn parse_history_bound(value: Option<&str>) -> Result<Option<Timestamp>, ApiError> {
    match value {
        Some(s) if !s.is_empty() => datetime::parse_rfc3339(s)
            .or_else(|| datetime::parse_naive_utc(s))
            .map(Some)
            .ok_or_else(|| ApiError::bad_request(ERR_HISTORY_STREAM_BOUND, "invalid datetime")),
        _ => Ok(None),
    }
}

/// The start of the minute of `t` (UTC).
fn floor_to_minute(t: Timestamp) -> Timestamp {
    let secs = datetime::unix_secs(t);
    datetime::from_unix(secs - secs.rem_euclid(60), 0).unwrap_or(t)
}

/// The start of the coarse bucket of `interval` minutes that holds `t`: the hour of `t` plus a
/// whole number of intervals into it, all in UTC, the expression the chunk query and
/// `historical-metrics` stamp their buckets with (`date_trunc('hour', bucket, 'UTC') +
/// (minute / interval) * interval`).
fn coarse_bucket_start(t: Timestamp, interval: i32) -> Timestamp {
    let secs = datetime::unix_secs(t);
    let into_hour = secs.rem_euclid(3600);
    let intervals = (into_hour / 60) / i64::from(interval.max(1));
    datetime::from_unix(
        secs - into_hour + intervals * i64::from(interval.max(1)) * 60,
        0,
    )
    .unwrap_or(t)
}

/// The hourly chunks of the historical stream of one server (VEZHA-20): the available range
/// (`earliest`, `latest` of `load_metrics_range`, the same as `metrics-range`) clamped to the
/// optional window `from` / `to`, which has the semantics of `historical-metrics`: the buckets
/// with `from <= bucket <= to`. A bound outside the range is clamped to it; no data, a window
/// outside the range and `from > to` all plan NOTHING (a stream of the `done` event alone, 0 of
/// 0, the way `historical-metrics` answers an empty window with an empty list). The scale is the
/// one of the BUCKETS the chunks read (VEZHA-154): a chunk keeps the buckets
/// `bucket >= chunk_start AND bucket < chunk_end` and a bucket is stamped with its START, so the
/// grid starts on the coarse bucket that holds the first instant and ends at the END of the
/// minute of the last one (a bucket stamped exactly at the newest sample, or the only sample of
/// a server, is inside the range, not on its open end). Every chunk is a whole number of hours
/// long, so every later boundary is a coarse bucket start as well: no coarse bucket is split
/// between two chunks (and sent twice). Hours and minutes are taken in UTC, whatever the time
/// zone of the database session is: in a zone that changes by 30 minutes inside the range
/// (Australia/Lord_Howe) the zone's hours drift off the grid of fixed 3600 s chunks, so a coarse
/// bucket of 45 or 60 minutes was cut between two chunks and sent twice (VEZHA-154 QA). Only the
/// first chunk's lower bound is then moved up to the window's own `from`, so the first coarse
/// bucket holds only the minutes at or after it.
fn plan_history_stream(
    earliest: Option<Timestamp>,
    latest: Option<Timestamp>,
    from: Option<Timestamp>,
    to: Option<Timestamp>,
    interval: i32,
) -> Vec<(Timestamp, Timestamp)> {
    let (Some(earliest), Some(latest)) = (earliest, latest) else {
        return Vec::new();
    };
    // the aggregate's buckets are stamped on whole minutes: a raw edge in the middle of a minute
    // belongs to the bucket that starts at the minute
    let first = floor_to_minute(earliest);
    let lo = from.map_or(first, |f| f.max(first));
    let hi = to.map_or(latest, |t| t.min(latest));
    if lo > hi {
        return Vec::new();
    }
    let end = datetime::plus_minutes(floor_to_minute(hi), 1);
    let mut chunks = plan_history_chunks(coarse_bucket_start(lo, interval), end);
    if let Some(first_chunk) = chunks.first_mut() {
        first_chunk.0 = first_chunk.0.max(lo);
    }
    chunks
}

/// Code of the error event that ends the historical stream when a chunk cannot be read
/// (VEZHA-150; the next free code of the 0x000E family after `0x000E0004`).
const ERR_HISTORY_STREAM_CHUNK: u64 = 0x000E0005;

/// The text of that event: fixed, never the database's own text and never SQL.
const HISTORY_STREAM_CHUNK_ERROR: &str = "failed to read historical metrics";

/// The event that ends a historical stream whose chunk failed (VEZHA-150): an SSE event NAMED
/// `error` whose data has the body of an [`ApiError`] (`{"error": text, "code": "0x000E0005"}`).
/// The name is what the browser's `EventSource` routes to its `onerror` handler (an unnamed
/// event would reach `onmessage` and be read as a chunk), the handler the history view already
/// has for a stream that ends without `done`: it keeps the partial chart and says it is not the
/// whole history, or says the load failed when nothing was drawn.
fn history_stream_error_event() -> SseEvent {
    let body = serde_json::json!({
        "error": HISTORY_STREAM_CHUNK_ERROR,
        "code": format!("0x{:08X}", ERR_HISTORY_STREAM_CHUNK),
    });
    SseEvent::default().event("error").data(body.to_string())
}

async fn stream_historical_metrics(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
    Query(params): Query<HistoricalMetricsStreamQuery>,
) -> Result<Sse<impl futures_util::Stream<Item = Result<SseEvent, Infallible>>>, ApiError> {
    // VEZHA-22 (QA-4): the Origin first, as on the four WebSocket upgrades.
    require_allowed_ws_origin(&state, &headers)?;
    let token = extract_streaming_token(&headers, &params.token)
        .ok_or_else(|| ApiError::unauthorized(0x000E0001, "missing token"))?;
    let auth = require_user_from_token(&state, token).await?;
    let server_id_str = server_id.clone();
    let server_uuid = parse_uuid(&server_id)?;

    let interval = params.interval_minutes.clamp(1, 60);

    let biz_pool = state
        .business_db
        .as_ref()
        .ok_or_else(|| ApiError::internal(0x000E0002, "no database"))?;
    // VEZHA-33 S1 x VEZHA-22 (integration): the business connection is an EXCLUSIVE checkout, so it
    // is held only for the gate and goes back to the pool before the stream slot is taken and the
    // metrics queries run (it used to stay checked out until the handler returned).
    {
        let biz_guard = biz_pool.get().await?;
        let biz_client: &tokio_postgres::Client = &*biz_guard;
        require_server_cluster_admin_db(biz_client, Some(&cluster_id), server_uuid, &auth).await?;
    }
    // VEZHA-22 (G): one of the user's `STREAM_MAX_PER_USER` slots (see `stream_live_telemetry`).
    let stream_permit = state.abuse.acquire_stream(auth.user_id)?;

    // VEZHA-20: the optional window, read AFTER the gate (another cluster's path is refused like an
    // unknown server whatever the query says). An empty value is an absent one, as in
    // `historical-metrics`; a value that is no instant is a 400.
    let from_dt = parse_history_bound(params.from.as_deref())?;
    let to_dt = parse_history_bound(params.to.as_deref())?;

    let met_pool = state
        .metrics_db
        .as_ref()
        .ok_or_else(|| ApiError::internal(0x000E0003, "no metrics database"))?;
    let met_client = met_pool.get().await?;

    // The span of history to stream is the one `metrics-range` reports (the ONE shared query
    // `load_metrics_range`: the 1-minute aggregate the chunks read, extended by the freshest raw
    // samples), clamped by `from`/`to`. It used to be planned from the RAW samples (7 days), so
    // every day the range picker offers beyond that was never streamed.
    let (earliest, latest) = load_metrics_range(&met_client, &server_id_str)
        .await
        .map_err(|e| db_error("failed to query time range", e))?;

    // Split into 1-hour chunks from oldest to newest (empty if no data or an empty window)
    let chunks = plan_history_stream(earliest, latest, from_dt, to_dt, interval);
    let total_chunks = chunks.len();

    // Clone the pool for the async stream
    let met_pool_clone = met_pool.clone();
    let server_id_owned = server_id_str.clone();

    let s = stream::unfold(
        (
            0usize,
            chunks,
            met_pool_clone,
            server_id_owned,
            interval,
            total_chunks,
        ),
        move |(idx, chunks, pool, sid, interval, total)| async move {
            if idx > chunks.len() {
                return None;
            }
            // After processing all chunks, send the final done event. Its `chunk` is `idx ==
            // totalChunks`, the index one past the last data chunk, and it is kept as it is
            // (VEZHA-150): the history view reads `chunk` of data events only (progress =
            // (chunk + 1) / totalChunks) and ends on `done` without reading it, and a stream
            // with no data has `chunk` 0 of 0, which a "last index" could not express. A stream
            // that failed has no `done` at all: it ends with the error event.
            if idx == chunks.len() {
                let chunk = HistoricalMetricsStreamChunk {
                    chunk: idx,
                    total_chunks: total,
                    metrics: vec![],
                    done: true,
                };
                let event = SseEvent::default()
                    .json_data(&chunk)
                    .unwrap_or_else(|_| SseEvent::default().data("{\"done\":true}"));
                return Some((
                    Ok::<_, Infallible>(event),
                    (idx + 1, chunks, pool, sid, interval, total),
                ));
            }

            let (chunk_start, chunk_end) = chunks[idx];

            // Query the chunk data from the 1-minute continuous aggregate
            // (TASK-042-C). We use a helper block + explicit drop to ensure
            // the RwLockReadGuard is released before we move pool.
            let metrics: Vec<MetricBucket> = {
                let query_result = async {
                    let met_client = pool.get().await.map_err(|e| {
                        // the pool's own answer: a fixed text and code, no SQL, no parameter
                        error!(
                            chunk = idx,
                            total_chunks = total,
                            code = %format!("0x{:08X}", e.code),
                            "historical stream chunk: no metrics connection: {}",
                            e.message
                        );
                    })?;
                    met_client
                        .query(
                            "SELECT \
                                 date_trunc('hour', bucket, 'UTC') \
                                   + (EXTRACT(MINUTE FROM bucket AT TIME ZONE 'UTC')::int / $4) \
                                     * ($4 || ' minutes')::interval AS coarse, \
                                 metric_key, \
                                 SUM(avg_val * sample_count) \
                                     / NULLIF(SUM(sample_count), 0) AS avg_val, \
                                 MIN(min_val) AS min_val, \
                                 MAX(max_val) AS max_val \
                             FROM metric_samples_1m \
                             WHERE server_id = $1 \
                               AND bucket >= $2 AND bucket < $3 \
                             GROUP BY coarse, metric_key \
                             ORDER BY coarse ASC, metric_key ASC",
                            &[&sid, &chunk_start, &chunk_end, &interval],
                        )
                        .await
                        .map_err(|e| {
                            // the cause WITHOUT the parameters (VEZHA-182, VEZHA-239: never the
                            // Debug form, it carries the DETAIL); the client gets the fixed event
                            error!(
                                chunk = idx,
                                total_chunks = total,
                                error = %error_chain(&e),
                                "historical stream chunk query failed"
                            );
                        })
                }
                .await;
                match query_result {
                    Ok(rows) => rows
                        .iter()
                        .map(|row| MetricBucket {
                            bucket: to_rfc3339(row.get("coarse")),
                            metric_key: row.get("metric_key"),
                            avg: row.get("avg_val"),
                            min: row.get("min_val"),
                            max: row.get("max_val"),
                        })
                        .collect(),
                    // VEZHA-150: a chunk that cannot be read ENDS the stream with an error event.
                    // Before, it was sent as an empty chunk and the stream went on to `done`: a
                    // client drew a silent gap and could not tell it from an hour with no data.
                    // The index after the `done` slot is past the end of the stream (`idx >
                    // chunks.len()` above returns `None`), so nothing follows the error: no
                    // more chunks and no `done`, as for a stream the watchdog cut.
                    Err(()) => {
                        return Some((
                            Ok(history_stream_error_event()),
                            (chunks.len() + 1, chunks, pool, sid, interval, total),
                        ));
                    }
                }
            };

            let chunk = HistoricalMetricsStreamChunk {
                chunk: idx,
                total_chunks: total,
                metrics,
                done: false,
            };
            let event = SseEvent::default()
                .json_data(&chunk)
                .unwrap_or_else(|_| SseEvent::default().data("{}"));
            Some((Ok(event), (idx + 1, chunks, pool, sid, interval, total)))
        },
    );

    // VEZHA-220: the stream is authorised once, above, and used to run to the end of the history
    // for a member removed (or blocked, deleted, demoted) meanwhile. The same watchdog as the
    // live stream asks again every `WS_REAUTH_INTERVAL`. The watchdog is a future of the response
    // body, polled beside the stream by `take_until` (not spawned: it goes with the body when the
    // client leaves) and never per chunk, so a healthy long history is no slower. It uses the
    // gate this route used at its start: the Admin gate `require_server_cluster_admin_db`, whose decision
    // `SessionRecheck::AdminHistory` (`verify_server_admin_access_with`) repeats for every kind
    // of caller (pinned by `db_the_historical_gate_and_the_recheck_that_cuts_its_stream_agree`).
    // It is NOT `RemoteControl`: that one also asks the paused / licence gate of the tunnels'
    // upgrade (VEZHA-146), which this route never asked, so a history of a server without a
    // licence would be cut at the first tick.
    // When a tick decides the access is gone the stream simply ENDS, as the live stream does: the
    // chunk query in flight is dropped with it and no `done` event is sent, so a client can tell
    // a cut history from a finished one. A tick that cannot get an answer keeps the stream. The
    // ticks read the business pool; the chunks are read on the metrics pool, so a long history
    // never holds the connection a tick needs (and a stalled tick condemns nothing it holds).
    let user_id = auth.user_id;
    let watchdog = session_watchdog(
        state.clone(),
        user_id,
        SessionRecheck::AdminHistory {
            server_id: server_uuid,
            auth,
        },
    );
    Ok(Sse::new(hold_permit(s.take_until(watchdog), stream_permit))
        .keep_alive(KeepAlive::default()))
}

// ─────────────────────────────────────────────────────────────────

async fn require_user(headers: &HeaderMap, state: &AppState) -> Result<AuthContext, ApiError> {
    let token = extract_bearer_token(headers).ok_or_else(|| {
        ApiError::unauthorized(codes::ERR_MISSING_BEARER_TOKEN, "missing bearer token")
    })?;
    require_user_from_token(state, token).await
}

async fn require_user_from_token(state: &AppState, token: &str) -> Result<AuthContext, ApiError> {
    require_user_with(state, token, PausedRule::Refuse).await
}

/// The one authenticated-request entry point (VEZHA-91): the user of the access token, then the
/// standing check under `paused` (`PausedRule::Refuse` for every request, `Allow` for
/// `GET /api/auth/me` alone).
async fn require_user_with(
    state: &AppState,
    token: &str,
    paused: PausedRule,
) -> Result<AuthContext, ApiError> {
    let user = ensure_oidc_user_for_access_token(state, token, InvitationAcceptance::Skip).await?;
    // VEZHA-22 (G): the identity provider has vouched for the token, so this is the verified user:
    // the per-user limit on state-changing requests is charged here (inside the scope the router
    // layer opened for a POST / PUT / PATCH / DELETE; a no-op for any other request).
    abuse_limits::charge_user(user.id)?;
    reject_by_standing(state, &user.id, paused).await?;
    Ok(AuthContext {
        user_id: user.id,
        is_admin: user.is_admin,
    })
}

/// `require_user` for `GET /api/auth/me` alone: a platform-paused user passes (VEZHA-91);
/// blocked, deleted and a database that cannot answer are refused as in `require_user`.
async fn require_user_allowing_paused(
    headers: &HeaderMap,
    state: &AppState,
) -> Result<AuthContext, ApiError> {
    let token = extract_bearer_token(headers).ok_or_else(|| {
        ApiError::unauthorized(codes::ERR_MISSING_BEARER_TOKEN, "missing bearer token")
    })?;
    require_user_with(state, token, PausedRule::Allow).await
}

async fn require_admin(headers: &HeaderMap, state: &AppState) -> Result<AuthContext, ApiError> {
    let auth = require_user(headers, state).await?;
    if !auth.is_admin {
        return Err(ApiError::forbidden(
            0x00080038,
            "platform admin role is required",
        ));
    }

    Ok(auth)
}

// ─────────────────────────────────────────────────────────────────
// TASK-039-G — per-IP rate limit on unauthenticated auth endpoints.
//
// Pure in-process state; sufficient for a single-replica deployment
// (Hetzner CX33). Behind a load balancer with multiple replicas this
// would become per-replica, doubling/quadrupling the effective rate
// — fine for a 5-second window since attacker request budget stays
// modest, but worth migrating to Redis if we ever shard.
// ─────────────────────────────────────────────────────────────────

const AUTH_RATE_LIMIT_WINDOW: StdDuration = StdDuration::from_secs(5);
/// Hard cap on tracked (route, client) buckets. Capped to stop a
/// rotating-IP attacker from bloating memory; oldest entries are
/// evicted past this point. 10k is well above realistic legitimate
/// concurrent unique-IP login traffic.
const AUTH_RATE_LIMIT_MAX_ENTRIES: usize = 10_000;

/// The bucket of one `(route, client)`: when its window opened and how many requests it let in.
type AuthRateBucket = (Instant, u32);

static AUTH_RATE_LIMIT: std::sync::OnceLock<
    std::sync::Mutex<HashMap<(&'static str, String), AuthRateBucket>>,
> = std::sync::OnceLock::new();

fn auth_rate_limit_map()
-> &'static std::sync::Mutex<HashMap<(&'static str, String), AuthRateBucket>> {
    AUTH_RATE_LIMIT.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

/// Requests one client may make per [`AUTH_RATE_LIMIT_WINDOW`] on `route`. The password-bearing
/// routes (`login`, `register`, `refresh`) keep the one request per window. The three cookie-flow
/// routes added by VEZHA-64 (`refresh-cookie`, `oidc-exchange`, `logout`) take a burst: several
/// open tabs silently refresh at once and a redirect loop retries within seconds, which a limit
/// of one per window broke before (the reason they were left out).
fn auth_rate_limit_allowance(route: &str) -> u32 {
    if is_cookie_flow_route(route) { 20 } else { 1 }
}

/// The three cookie-flow routes (VEZHA-64): called by every signed-in browser, anonymously.
fn is_cookie_flow_route(route: &str) -> bool {
    matches!(route, "refresh-cookie" | "oidc-exchange" | "logout")
}

/// At most one "the cookie routes are not limited" line per this long.
const AUTH_RATE_INDISTINCT_WARN_INTERVAL: StdDuration = StdDuration::from_secs(600);

static AUTH_RATE_INDISTINCT_GATE: IntervalGate =
    IntervalGate::new(AUTH_RATE_INDISTINCT_WARN_INTERVAL);
static AUTH_RATE_INDISTINCT_LOGGED: AtomicUsize = AtomicUsize::new(0);

/// Says (rate limited by `gate`: one line per interval) that a cookie route was let through
/// unlimited because its callers cannot be told apart. Returns whether a line was logged. Never
/// carries anything the caller sent.
fn note_cookie_route_unlimited(
    gate: &IntervalGate,
    logged: &AtomicUsize,
    route: &'static str,
    reason: client_ip::IndistinctPeer,
    now: Instant,
) -> bool {
    if gate.due(now).is_none() {
        return false;
    }
    let occurrence = logged.fetch_add(1, AtomicOrdering::Relaxed) + 1;
    warn!(
        occurrence,
        route,
        reason = reason.as_str(),
        "the auth rate limit is NOT applied to this cookie route: the callers cannot be told apart \
         (a reverse proxy is the TCP peer and TRUSTED_PROXY_COUNT does not name it), so one shared \
         bucket would let a single caller lock every user's silent refresh out; set \
         TRUSTED_PROXY_COUNT to the number of proxy hops (stack/DEPLOY.md). Logged at most once \
         every 10 minutes"
    );
    true
}

/// Enforce 1-request-per-AUTH_RATE_LIMIT_WINDOW per (route, client_ip).
/// `route` is a static label (`"login"`, `"register"`, `"refresh"`)
/// for keying the bucket by endpoint so a login retry doesn't lock
/// out a parallel register attempt from the same IP.
///
/// The client is the address `client_ip::stamp_client_ip` resolved: the TCP
/// peer, or the `TRUSTED_PROXY_COUNT`th entry from the right of
/// `X-Forwarded-For` (never a value the caller chose; VEZHA-209).
///
/// Fails CLOSED if there is no address (VEZHA-64 (5); it failed open): a request with no peer
/// information (a served connection always has one; only a request that did not come over a
/// socket, as in the in-process tests, lacks it) is counted in the one shared `unknown` bucket
/// of its route, so a path that strips the address gets the strictest treatment, not none.
fn enforce_auth_rate_limit(headers: &HeaderMap, route: &'static str) -> Result<(), ApiError> {
    // Behind a proxy the callers cannot be told apart (`TRUSTED_PROXY_COUNT` unset or wrong: the
    // TCP peer is the proxy): the same client-key policy as the other limiters (`ClientIpPolicy::
    // limit_key`) applies. The three cookie routes are called by every signed-in browser, so one
    // shared bucket would let ONE anonymous caller 429 everybody's silent refresh (and the
    // frontend turns a 429 on oidc-exchange into a navigation to /auth/login: a redirect loop):
    // they are not limited then, and the line says so once per interval. login, register and
    // refresh keep their one request per window (they carry a secret the caller must know).
    if is_cookie_flow_route(route)
        && let Some(reason) = client_ip::indistinct_peer(headers)
    {
        note_cookie_route_unlimited(
            &AUTH_RATE_INDISTINCT_GATE,
            &AUTH_RATE_INDISTINCT_LOGGED,
            route,
            reason,
            Instant::now(),
        );
        return Ok(());
    }
    let client = match extract_client_ip(headers) {
        Some(ip) => client_ip::throttle_key(&ip),
        None => client_ip::UNKNOWN_THROTTLE_KEY.to_string(),
    };
    let mut map = match auth_rate_limit_map().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    auth_rate_limit_check(&mut map, route, client, Instant::now())
}

/// The counting of [`enforce_auth_rate_limit`] on a map and a clock it is handed (a test seam of
/// the BERSERK run 2 stage 2: the process-global map and `Instant::now()` made the burst, the
/// window reset, the sweep and the entry cap untestable; the behaviour is unchanged, the
/// production caller passes the global map and the real clock).
fn auth_rate_limit_check(
    map: &mut HashMap<(&'static str, String), AuthRateBucket>,
    route: &'static str,
    client: String,
    now: Instant,
) -> Result<(), ApiError> {
    // Periodic sweep: every 100th call drops anything older than 2×window.
    // Keeps the map bounded without paying eviction cost on every call.
    if map.len().is_multiple_of(100) {
        let stale = AUTH_RATE_LIMIT_WINDOW * 2;
        map.retain(|_, (opened, _)| now.duration_since(*opened) < stale);
        // Hard cap as a backstop against an attacker rotating IPs to
        // skip eviction. Drop oldest first.
        while map.len() >= AUTH_RATE_LIMIT_MAX_ENTRIES {
            let oldest = map
                .iter()
                .min_by_key(|(_, (opened, _))| *opened)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    map.remove(&k);
                }
                None => break,
            }
        }
    }
    // IPv6 clients are keyed on their /64 (VEZHA-209); the audit log keeps the full address.
    let key = (route, client);
    let allowance = auth_rate_limit_allowance(route);
    match map.get_mut(&key) {
        Some((opened, count)) if now.duration_since(*opened) < AUTH_RATE_LIMIT_WINDOW => {
            if *count >= allowance {
                return Err(ApiError::too_many_requests(
                    codes::ERR_AUTH_RATE_LIMITED,
                    "rate limit: try again in a few seconds",
                ));
            }
            *count += 1;
        }
        _ => {
            map.insert(key, (now, 1));
        }
    }
    Ok(())
}

async fn write_audit_log(
    db: &tokio_postgres::Client,
    cluster_id: Uuid,
    actor_id: Uuid,
    action: &str,
    resource_type: &str,
    resource_id: Option<Uuid>,
    metadata_json: Option<&str>,
    ip: Option<&str>,
) {
    let result = exec_audit_insert(
        db,
        cluster_id,
        actor_id,
        action,
        resource_type,
        resource_id,
        metadata_json,
        ip,
    )
    .await;

    if let Err(e) = result {
        record_audit_write_failure(action, &format!("insert failed: {e}"));
    }
}

/// An audit row that could not be written (VEZHA-214): counted (`metrics::audit_write_failures`,
/// the running total is in the line) and logged at ERROR, so a gap in the audit trail is
/// visible to an operator instead of silent. Never fails the request or the session that asked
/// for the row, and never carries the row's content (the metadata of a terminal row is the
/// typed command line): only the action, the cause and the count. `cause` must not hold
/// content either: it is the pool's message or the database's own error text.
fn record_audit_write_failure(action: &str, cause: &str) {
    let total = metrics::audit_write_failures().inc() + 1;
    error!(%action, %cause, failures_total = total, "audit row NOT written");
}

/// `write_audit_log` on a connection of `pool`: the three terminal rows (open, close, typed
/// command) used to be written only `if let Ok(db) = pool.get().await`, so a pool that could
/// not connect dropped them without a trace. Now that failure is recorded like a failed
/// insert (see [`record_audit_write_failure`]); the session is never failed by either.
async fn write_audit_log_on_pool(
    pool: &PgPool,
    cluster_id: Uuid,
    actor_id: Uuid,
    action: &str,
    resource_type: &str,
    resource_id: Option<Uuid>,
    metadata_json: Option<&str>,
    ip: Option<&str>,
) {
    match pool.get().await {
        Ok(db) => {
            write_audit_log(
                &db,
                cluster_id,
                actor_id,
                action,
                resource_type,
                resource_id,
                metadata_json,
                ip,
            )
            .await;
        }
        Err(e) => record_audit_write_failure(
            action,
            &format!("no database connection (code 0x{:08X})", e.code),
        ),
    }
}

async fn exec_audit_insert(
    db: &tokio_postgres::Client,
    cluster_id: Uuid,
    actor_id: Uuid,
    action: &str,
    resource_type: &str,
    resource_id: Option<Uuid>,
    metadata_json: Option<&str>,
    ip: Option<&str>,
) -> Result<u64, tokio_postgres::Error> {
    // Convert metadata_json string to Option<String> to avoid JSONB cast issues with NULL &str
    let metadata_str: Option<String> = metadata_json.map(|s| s.to_string());
    let ip_str: Option<String> = ip.map(|s| s.to_string());
    db.execute(
        "INSERT INTO audit_log \
             (id, cluster_id, actor_id, action, resource_type, \
              resource_id, metadata, ip) \
         VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, \
                 CASE WHEN $6::TEXT IS NOT NULL THEN $6::TEXT::JSONB ELSE NULL END, $7)",
        &[
            &cluster_id,
            &actor_id,
            &(action.to_string()),
            &(resource_type.to_string()),
            &resource_id,
            &metadata_str,
            &ip_str,
        ],
    )
    .await
}

fn decode_legacy_password_hash(
    value: &str,
) -> Option<(
    [u8; LEGACY_PASSWORD_SALT_LEN],
    [u8; LEGACY_PASSWORD_HASH_LEN],
)> {
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(value)
        .ok()?;
    if decoded.len() != LEGACY_PASSWORD_TOTAL_LEN || decoded[0] != LEGACY_PASSWORD_PREFIX {
        return None;
    }

    let mut salt = [0_u8; LEGACY_PASSWORD_SALT_LEN];
    let mut hash = [0_u8; LEGACY_PASSWORD_HASH_LEN];
    salt.copy_from_slice(&decoded[1..1 + LEGACY_PASSWORD_SALT_LEN]);
    hash.copy_from_slice(&decoded[1 + LEGACY_PASSWORD_SALT_LEN..]);
    Some((salt, hash))
}

fn ensure_legacy_password_hash(value: &str) -> String {
    if decode_legacy_password_hash(value).is_some() {
        return value.to_string();
    }

    hash_legacy_password(value)
}

fn hash_legacy_password(password: &str) -> String {
    let salt: [u8; LEGACY_PASSWORD_SALT_LEN] = rand::random();
    let mut hash = [0_u8; LEGACY_PASSWORD_HASH_LEN];
    pbkdf2_hmac::<Sha256>(
        password.as_bytes(),
        &salt,
        LEGACY_PASSWORD_ITERATIONS,
        &mut hash,
    );

    let mut combined = [0_u8; LEGACY_PASSWORD_TOTAL_LEN];
    combined[0] = LEGACY_PASSWORD_PREFIX;
    combined[1..1 + LEGACY_PASSWORD_SALT_LEN].copy_from_slice(&salt);
    combined[1 + LEGACY_PASSWORD_SALT_LEN..].copy_from_slice(&hash);
    base64::engine::general_purpose::STANDARD.encode(combined)
}

async fn load_user_by_email(
    client: &tokio_postgres::Client,
    email: &str,
) -> Result<Option<User>, ApiError> {
    let row = client
        .query_opt(
            "SELECT id, email, password, name, is_admin, created_at, license_level, \
             license_expires_at, platform_paused, ip_mismatch_policy, \
             blocked_at, deleted_at \
             FROM app_users WHERE email = $1",
            &[&email],
        )
        .await
        .map_err(|err| db_error("failed to load user by email", err))?;
    Ok(row.map(|row| user_from_row(&row)))
}

async fn load_user_by_id(
    client: &tokio_postgres::Client,
    user_id: Uuid,
) -> Result<Option<User>, ApiError> {
    let row = client
        .query_opt(
            "SELECT id, email, password, name, is_admin, created_at, license_level, \
             license_expires_at, platform_paused, ip_mismatch_policy, \
             blocked_at, deleted_at \
             FROM app_users WHERE id = $1",
            &[&user_id],
        )
        .await
        .map_err(|err| db_error("failed to load user by id", err))?;
    Ok(row.map(|row| user_from_row(&row)))
}

fn user_from_row(row: &tokio_postgres::Row) -> User {
    User {
        id: row.get("id"),
        email: row.get("email"),
        password: row.get("password"),
        name: row.get("name"),
        is_admin: row.get("is_admin"),
        created_at: row.get("created_at"),
        license_level: row.get("license_level"),
        license_expires_at: row.get("license_expires_at"),
        platform_paused: row.get("platform_paused"),
        ip_mismatch_policy: row.get("ip_mismatch_policy"),
        blocked_at: row.try_get("blocked_at").ok().flatten(),
        deleted_at: row.try_get("deleted_at").ok().flatten(),
    }
}

fn cluster_from_row(row: &tokio_postgres::Row) -> Cluster {
    Cluster {
        id: row.get("id"),
        owner_id: row.get("owner_id"),
        name: row.get("name"),
        offline_threshold_seconds: row.get("offline_threshold_seconds"),
        metric_window_config_json: row.try_get("metric_window_config_json").ok().flatten(),
        selected_charts_json: row.try_get("selected_charts_json").ok().flatten(),
        enabled_collectors_json: row.try_get("enabled_collectors_json").ok().flatten(),
        created_at: row.get("created_at"),
    }
}

fn server_from_row(row: &tokio_postgres::Row) -> Server {
    Server {
        id: row.get("id"),
        cluster_id: row.get("cluster_id"),
        name: row.get("name"),
        hostname: row.try_get("hostname").ok().flatten(),
        os: row.try_get("os").ok().flatten(),
        pinned_ip: row.try_get("pinned_ip").ok().flatten(),
        platform_paused: row.try_get("platform_paused").unwrap_or(false),
        ingest_mode: row
            .try_get("ingest_mode")
            .unwrap_or_else(|_| "Active".to_string()),
        alias: row.try_get("alias").ok().flatten(),
        ip_stick_mode: row.try_get("ip_stick_mode").unwrap_or(true),
        created_at: row.get("created_at"),
        agent_version: row.try_get("agent_version").ok().flatten(),
        arch: row.try_get("arch").ok().flatten(),
        last_ip: row.try_get("last_ip").ok().flatten(),
        last_seen_at: row.try_get("last_seen_at").ok().flatten(),
        has_gui: row.try_get("has_gui").ok().flatten(),
    }
}

fn read_int_column(row: &tokio_postgres::Row, col: &str) -> i32 {
    row.try_get::<_, i32>(col)
        .or_else(|_| row.try_get::<_, i64>(col).map(|v| v as i32))
        .unwrap_or(0)
}

fn alert_rule_from_row(row: &tokio_postgres::Row) -> AlertRule {
    let warn_threshold = read_int_column(row, "warn_threshold");
    let crit_threshold = read_int_column(row, "crit_threshold");
    AlertRule {
        id: row.get("id"),
        user_id: row.get("user_id"),
        cluster_id: row.get("cluster_id"),
        metric_key: row.get("metric_key"),
        dimension_filter_json: row.try_get("dimension_filter_json").ok().flatten(),
        comparator: row.get("comparator"),
        warn_enabled: row.get("warn_enabled"),
        warn_threshold,
        crit_enabled: row.get("crit_enabled"),
        crit_threshold,
        cooldown_seconds: row.try_get("cooldown_seconds").unwrap_or(300),
        channels_json: row.try_get("channels_json").ok().flatten(),
        target_user_id: row.try_get("target_user_id").ok().flatten(),
        group_id: row.try_get("group_id").ok().flatten(),
        created_at: row.get("created_at"),
    }
}

fn incident_from_row(row: &tokio_postgres::Row) -> Incident {
    Incident {
        id: row.get("id"),
        cluster_id: row.get("cluster_id"),
        server_id: row.try_get("server_id").ok().flatten(),
        title: row.try_get("title").unwrap_or_default(),
        incident_type: row
            .try_get("type")
            .unwrap_or_else(|_| "MetricAlert".to_string()),
        severity: row
            .try_get("severity")
            .unwrap_or_else(|_| "Warning".to_string()),
        is_global: row.try_get("is_global").unwrap_or(false),
        started_at: row.try_get("started_at").ok().flatten(),
        ended_at: row.try_get("ended_at").ok().flatten(),
        metadata_json: row.try_get("metadata_json").ok().flatten(),
        acknowledged_at: row.try_get("acknowledged_at").ok().flatten(),
        acknowledged_by: row.try_get("acknowledged_by").ok().flatten(),
        created_at: row.get("created_at"),
    }
}

fn notification_channel_from_row(row: &tokio_postgres::Row) -> NotificationChannel {
    NotificationChannel {
        id: row.get("id"),
        user_id: row.get("user_id"),
        channel_type: row.get("type"),
        config_json: row.get("config_json"),
        display_name: row.try_get("display_name").ok().flatten(),
        verified: row.try_get("verified").unwrap_or(false),
        created_at: row.get("created_at"),
    }
}

fn geo_block_from_row(row: &tokio_postgres::Row) -> GeoBlock {
    GeoBlock {
        id: row.get("id"),
        customer_id: row.get("customer_id"),
        level: row.get("level"),
        code: row.get("code"),
        created_at: row.get("created_at"),
    }
}

/// The licence response of a `licenses` row selected with `license_is_active_today!()`: the
/// `is_active` label is the database's (its `CURRENT_DATE`), not the application's UTC date.
fn license_response_from_row(row: &tokio_postgres::Row) -> LicenseResponse {
    let start_date: Day = row.get("start_date");
    let end_date: Day = row.get("end_date");
    let paused_at: Option<Timestamp> = row.get("paused_at");
    let cancelled_at: Option<Timestamp> = row.get("cancelled_at");
    let deleted_at: Option<Timestamp> = row.get("deleted_at");
    let is_active: bool = row.get("is_active_today");

    LicenseResponse {
        id: row.get::<_, Uuid>("id").to_string(),
        customer_id: row.get::<_, Uuid>("customer_id").to_string(),
        level: row.get("level"),
        start_date: datetime::day_to_string(start_date),
        duration_months: row.get("duration_months"),
        end_date: datetime::day_to_string(end_date),
        paused_at: paused_at.map(to_rfc3339),
        pause_reason: row.get("pause_reason"),
        created_by_user_id: row.get::<_, Uuid>("created_by_user_id").to_string(),
        created_at: to_rfc3339(row.get("created_at")),
        is_active,
        cancelled_at: cancelled_at.map(to_rfc3339),
        cancel_reason: row.get("cancel_reason"),
        cancel_comment: row.get("cancel_comment"),
        deleted_at: deleted_at.map(to_rfc3339),
    }
}

/// The assignment response of a row selected with `assignment_is_pending_today!()`: the
/// `is_pending` label is the database's (its `CURRENT_DATE`), not the application's UTC date.
fn assignment_response_from_row(row: &tokio_postgres::Row) -> ServerLicenseAssignmentResponse {
    let deactivated_at = row.get::<_, Option<Day>>("deactivated_at");
    ServerLicenseAssignmentResponse {
        id: row.get::<_, Uuid>("id").to_string(),
        server_id: row.get::<_, Uuid>("server_id").to_string(),
        license_id: row.get::<_, Uuid>("license_id").to_string(),
        activates_at: datetime::day_to_string(row.get::<_, Day>("activates_at")),
        deactivated_at: deactivated_at.map(datetime::day_to_string),
        is_pending: row.get("is_pending_today"),
        level: row.get("level"),
        duration_months: row.get("duration_months"),
        end_date: datetime::day_to_string(row.get::<_, Day>("end_date")),
    }
}

async fn has_cluster_access_db(
    client: &tokio_postgres::Client,
    cluster_id: Uuid,
    owner_id: Uuid,
    auth: &AuthContext,
) -> Result<bool, ApiError> {
    if auth.is_admin {
        return Ok(true);
    }
    // VEZHA-81: a deleted owner's cluster is the non-member answer for everybody but a
    // platform admin (the one read `get_caller_cluster_role_db` also stands on).
    if cluster_hidden_from_caller_db(client, cluster_id, auth).await? {
        return Ok(false);
    }
    if owner_id == auth.user_id {
        return Ok(true);
    }

    let row = client
        .query_opt(
            "SELECT 1 FROM cluster_members WHERE cluster_id = $1 AND user_id = $2",
            &[&cluster_id, &auth.user_id],
        )
        .await
        .map_err(|err| db_error("failed to check cluster access", err))?;
    if row.is_some() {
        return Ok(true);
    }

    match client
        .query_opt(
            "SELECT 1 FROM cluster_access_grants WHERE cluster_id = $1 AND user_id = $2",
            &[&cluster_id, &auth.user_id],
        )
        .await
    {
        Ok(grant) => Ok(grant.is_some()),
        Err(err) if is_undefined_table(&err) => Ok(false),
        Err(err) => Err(db_error(
            "failed to check legacy cluster access grants",
            err,
        )),
    }
}

/// Returns the member role for a user in a cluster.
/// Owner gets "Admin". Platform admins get "Admin".
/// Returns None if the user has no access.
async fn get_member_role_db(
    client: &tokio_postgres::Client,
    cluster_id: Uuid,
    owner_id: Uuid,
    auth: &AuthContext,
) -> Result<Option<String>, ApiError> {
    if auth.is_admin {
        return Ok(Some("Admin".to_string()));
    }
    // VEZHA-81: as in `has_cluster_access_db`, a deleted owner's cluster has no role for anybody
    // but a platform admin.
    if cluster_hidden_from_caller_db(client, cluster_id, auth).await? {
        return Ok(None);
    }
    if owner_id == auth.user_id {
        return Ok(Some("Admin".to_string()));
    }
    let row = client
        .query_opt(
            "SELECT role FROM cluster_members WHERE cluster_id = $1 AND user_id = $2",
            &[&cluster_id, &auth.user_id],
        )
        .await
        .map_err(|err| db_error("failed to get member role", err))?;
    Ok(row.map(|r| r.get::<_, String>("role")))
}

async fn ensure_legacy_user_row(
    client: &tokio_postgres::Client,
    user_id: Uuid,
) -> Result<(), ApiError> {
    if !legacy_tables_present(client).await? {
        return Ok(());
    }

    let user = load_user_by_id(client, user_id).await?.ok_or_else(|| {
        ApiError::internal(0x00010024, "authenticated user is missing from app_users")
    })?;
    let legacy_password_hash = ensure_legacy_password_hash(&user.password);

    // VEZHA-33 T-START (handoff 1.2 item 2): the customer and the user are ONE statement (a
    // data-modifying CTE), so a failure of the second leaves no customer row without its user and
    // two callers cannot interleave the halves; the customer CTE is read by the user's insert so the
    // order is the foreign key's. The two statements this replaces were separate autocommits.
    client
        .execute(
            "WITH customer AS ( \
                 INSERT INTO customers \
                 (id, name, license_level, license_expires_at, platform_paused, created_at) \
                 VALUES ($1, $2, $3, $4, $5, $6) \
                 ON CONFLICT (id) DO UPDATE SET \
                 name = EXCLUDED.name, \
                 license_level = EXCLUDED.license_level, \
                 license_expires_at = EXCLUDED.license_expires_at, \
                 platform_paused = EXCLUDED.platform_paused \
                 RETURNING id \
             ) \
             INSERT INTO users \
             (id, email, password_hash, name, is_platform_admin, created_at, updated_at, customer_id) \
             SELECT $1, $7::text, $8::text, $2, $9::boolean, $6, NOW(), customer.id FROM customer \
             ON CONFLICT (id) DO UPDATE SET \
             email = EXCLUDED.email, \
             password_hash = EXCLUDED.password_hash, \
             name = EXCLUDED.name, \
             is_platform_admin = EXCLUDED.is_platform_admin, \
             updated_at = NOW(), \
             customer_id = EXCLUDED.customer_id",
            &[
                &user.id,
                &user.name,
                &user.license_level,
                &user.license_expires_at,
                &user.platform_paused,
                &user.created_at,
                &user.email,
                &legacy_password_hash,
                &user.is_admin,
            ],
        )
        .await
        .map_err(|err| db_error("failed to upsert legacy customer and user rows", err))?;

    Ok(())
}

async fn legacy_tables_present(client: &tokio_postgres::Client) -> Result<bool, ApiError> {
    let users_exists = table_exists(client, "users").await?;
    let customers_exists = table_exists(client, "customers").await?;
    Ok(users_exists && customers_exists)
}

async fn table_exists(client: &tokio_postgres::Client, table_name: &str) -> Result<bool, ApiError> {
    let qualified = format!("public.{table_name}");
    let row = client
        .query_one("SELECT to_regclass($1) IS NOT NULL", &[&qualified])
        .await
        .map_err(|err| db_error("failed to inspect database schema", err))?;
    Ok(row.get::<_, bool>(0))
}

async fn column_exists(
    client: &tokio_postgres::Client,
    table_name: &str,
    column_name: &str,
) -> Result<bool, ApiError> {
    let row = client
        .query_one(
            "SELECT EXISTS (
                SELECT 1
                FROM information_schema.columns
                WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2
            )",
            &[&table_name, &column_name],
        )
        .await
        .map_err(|err| db_error("failed to inspect table columns", err))?;
    Ok(row.get::<_, bool>(0))
}

/// An error and its causes as one log line, with a database error reduced to what is safe to log.
/// The `Debug` form of a `tokio_postgres::Error` carries the server's `DETAIL`, `HINT` and `WHERE`,
/// and the detail of a constraint failure holds the failing row or key (`Key (email)=(p@x) already
/// exists`, `Failing row contains (..., 123456, ...)`): an address or a one-time code in the log.
/// A `DbError` is therefore written as its severity, message, SQLSTATE and (when there is one)
/// constraint NAME, on one line, and never its detail, hint, context, column or datatype. No log
/// line may use `?err` for a database error: `db_error` and `db_status` use this (VEZHA-239, from
/// the VEZHA-229 TL branch's shared helper).
fn error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut parts = Vec::new();
    let mut current = Some(err);
    while let Some(cause) = current {
        parts.push(
            match cause.downcast_ref::<tokio_postgres::error::DbError>() {
                Some(db) => {
                    let mut text = format!("{}: {}", db.severity(), db.message());
                    match db.constraint() {
                        Some(constraint) => text.push_str(&format!(
                            " (SQLSTATE {}, constraint {constraint})",
                            db.code().code()
                        )),
                        None => text.push_str(&format!(" (SQLSTATE {})", db.code().code())),
                    }
                    // one line: a message of a RAISE in a trigger may hold a line break
                    text.replace(['\r', '\n'], " ")
                }
                // one line as well: no cause of a chain may split a log line in two
                None => cause.to_string().replace(['\r', '\n'], " "),
            },
        );
        current = cause.source();
    }
    parts.join(": ")
}

fn db_error(message: &str, err: tokio_postgres::Error) -> ApiError {
    // never the Debug form of the error: it carries the DETAIL (the failing row or key); the
    // response text is the fixed `message` (VEZHA-182, VEZHA-239)
    error!(error = %error_chain(&err), "{message}");
    ApiError::internal(0x00FF0002, message)
}

fn is_unique_violation(err: &tokio_postgres::Error) -> bool {
    err.code() == Some(&SqlState::UNIQUE_VIOLATION)
}

/// SQLSTATE 23503. Like [`is_unique_violation`] it reads the SQLSTATE only; no other database
/// error is ever read as a refusal of the caller (they all stay the 500 of [`db_error`]).
fn is_foreign_key_violation(err: &tokio_postgres::Error) -> bool {
    err.code() == Some(&SqlState::FOREIGN_KEY_VIOLATION)
}

/// The name of the constraint a failed statement violated, when the server named one.
fn violated_constraint(err: &tokio_postgres::Error) -> Option<&str> {
    err.as_db_error().and_then(|e| e.constraint())
}

/// The foreign key of `licenses.customer_id` (the name PostgreSQL gives the inline
/// `REFERENCES app_users(id)` of `BUSINESS_SCHEMA_SQL`). The table has a second foreign key
/// (`created_by_user_id`, the calling admin); only a violation of THIS one means the customer is
/// unknown, a violation of the other is the server's own inconsistency and stays a 500.
const LICENSES_CUSTOMER_FK: &str = "licenses_customer_id_fkey";

/// The refusal of the issue statement that the validation before it cannot see: a start date
/// before the first date Postgres can store (4714 BC; the supported range of the dates is wider)
/// is the 400 of any other start date that is not valid, the route's own code and text, not a
/// 500 (VEZHA-79). The statement is one, so nothing was written. The end date is never earlier
/// than the start date (refused before), so a date out of range is always the start date.
fn issue_license_error(err: tokio_postgres::Error) -> ApiError {
    if err.code() == Some(&SqlState::DATETIME_FIELD_OVERFLOW) {
        return ApiError::bad_request(0x00080035, "invalid start_date");
    }
    db_error("failed to issue license", err)
}

/// VEZHA-92: `POST licenses` for a customer that does not exist (SQLSTATE 23503 on
/// [`LICENSES_CUSTOMER_FK`]) is the 400 the sibling `POST geo-blocks/by-user` already gives an
/// unknown user in the body (an id in the body, not in the path: the path routes answer 404),
/// with a fixed text that echoes neither the id nor the constraint. Every other database error
/// is the 500 of [`db_error`], untouched.
fn license_insert_error(err: tokio_postgres::Error) -> ApiError {
    if is_foreign_key_violation(&err) && violated_constraint(&err) == Some(LICENSES_CUSTOMER_FK) {
        return ApiError::bad_request(0x00080092, "customer for license was not found");
    }
    // a start date before the first date Postgres can store (4714 BC; the supported range of the
    // dates is wider): the 400 of any other start date that is not valid, one fixed text, not a
    // 500 (VEZHA-79 QA). The end date is never earlier than the start date, so it cannot be the
    // cause.
    if err.code() == Some(&SqlState::DATETIME_FIELD_OVERFLOW) {
        return ApiError::bad_request(0x0008002C, "invalid start_date");
    }
    db_error("failed to create license", err)
}

/// VEZHA-92: a geo block that already exists (SQLSTATE 23505: the unique index of
/// `global_geo_blocks`, or the per-user one) is a 409 with one fixed text for both routes; the
/// INSERT of the per-user route answers the same through `ON CONFLICT DO NOTHING`
/// ([`geo_block_exists`]). Every other database error is the 500 of [`db_error`], untouched.
fn geo_block_insert_error(message: &str, err: tokio_postgres::Error) -> ApiError {
    if is_unique_violation(&err) {
        return geo_block_exists();
    }
    db_error(message, err)
}

fn geo_block_exists() -> ApiError {
    ApiError::conflict(0x00080093, "geo block already exists")
}

fn is_undefined_table(err: &tokio_postgres::Error) -> bool {
    err.code() == Some(&SqlState::UNDEFINED_TABLE)
}

/// Escape special LIKE/ILIKE pattern characters so user input is treated as literal text.
fn escape_like(input: &str) -> String {
    input
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

/// Pull the access token from either the Authorization header (legacy
/// path, used by API consumers / CLI / curl) or from the
/// `auth_token` cookie set by `set_auth_cookies` (TASK-040-K). The
/// header wins when both are present so that an ad-hoc `curl` against
/// a logged-in session's cookie jar doesn't accidentally pick up a
/// stale browser session.
///
/// Returned as a borrowed `&str` so existing callers don't have to
/// allocate. We re-borrow the header value's lifetime; the cookie
/// path borrows from the Cookie header. Either way the caller's
/// `&HeaderMap` lifetime bounds the result.
fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    authorization_bearer_token(headers).or_else(|| extract_cookie_token(headers, "auth_token"))
}

/// The token of an `Authorization: Bearer <token>` header and nothing else: a header of another
/// scheme (`Basic`, ...) is not taken, and neither is the cookie. This is the ONE place that says
/// whether authentication takes the Authorization header (the CSRF guard skips its check only
/// then, F6; `/metrics` reads its credential only from here, F5).
fn authorization_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    value.strip_prefix("Bearer ")
}

/// Read a cookie by name from the Cookie header. Cookie syntax is a
/// `; ` separated list of `name=value` pairs (RFC 6265). We don't
/// handle quoted-string values because Keycloak's bearer tokens are
/// base64url-safe — no whitespace, semicolons, or quotes.
fn extract_cookie_token<'a>(headers: &'a HeaderMap, cookie_name: &str) -> Option<&'a str> {
    // Every Cookie header line is read: HTTP/2 clients may send the cookie pairs as several
    // "crumb" lines, which the first-line-only read missed (F7). A line that is not text is skipped.
    for raw in headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
    {
        for piece in raw.split(';') {
            if let Some(value) = piece.trim().strip_prefix(&format!("{cookie_name}="))
                && !value.is_empty()
            {
                return Some(value);
            }
        }
    }
    None
}

/// Build the `Set-Cookie` header set attached to login / refresh
/// responses (TASK-040-K). Returns a HeaderMap rather than a `Cookie`
/// jar abstraction to avoid pulling in a fresh dep — Set-Cookie
/// values are simple enough to format inline.
///
/// Three cookies:
///   * `auth_token`     — HttpOnly + SameSite=Strict + Secure;
///                        short-lived access JWT, scoped to `/`
///   * `auth_refresh_token` — HttpOnly + SameSite=Strict + Secure;
///                        long-lived refresh JWT, scoped to
///                        `/api/auth` so it isn't sent on the bulk
///                        of API traffic
///   * `csrf_token`     — *non-*HttpOnly + SameSite=Strict + Secure;
///                        synchronizer token the SPA reads via JS
///                        and echoes in the `X-CSRF-Token` header on
///                        every state-changing request. Defends
///                        cookie-mode auth against forged-form
///                        attacks even if a future CSP / SameSite
///                        regression slips through.
///
/// `Secure` matters in production; on localhost dev we still want
/// the cookies to flow over plain HTTP, so we omit `Secure` when
/// `INSECURE_DEV_COOKIES=1`. The flag is opt-in so the production
/// default stays Secure even if someone forgets to set it.
fn set_auth_cookies(resp: &AuthResponse) -> HeaderMap {
    let mut h = HeaderMap::new();
    let secure = !is_truthy_env_flag(&std::env::var("INSECURE_DEV_COOKIES").unwrap_or_default());
    let secure_attr = if secure { "; Secure" } else { "" };
    // Compute access-token Max-Age from the AuthResponse's
    // `expires_at` (RFC 3339). Falls back to 5 minutes if parsing
    // fails — Keycloak's default access-token TTL is 5 minutes
    // anyway.
    let access_ttl = parse_rfc3339_to_max_age(&resp.expires_at).unwrap_or(300);
    // Refresh tokens last much longer (Keycloak default 30 min for
    // refresh, but configurable up to days). Set Max-Age slightly
    // shorter than the SSO session to be safe; 7 days is fine.
    let refresh_ttl: i64 = 7 * 24 * 3600;

    let access_cookie = format!(
        "auth_token={}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}{}",
        resp.access_token, access_ttl, secure_attr,
    );
    let refresh_cookie = format!(
        "auth_refresh_token={}; HttpOnly; SameSite=Strict; Path=/api/auth; Max-Age={}{}",
        resp.refresh_token, refresh_ttl, secure_attr,
    );
    // CSRF synchronizer. Random 32 bytes, URL-safe-base64, scoped
    // same as auth_token so it's sent on every API call. NOT
    // HttpOnly — JS needs to read it to mirror in the X-CSRF-Token
    // header.
    let csrf_value = generate_csrf_token();
    let csrf_cookie = format!(
        "csrf_token={csrf_value}; SameSite=Strict; Path=/; Max-Age={access_ttl}{secure_attr}",
    );
    if let Ok(v) = HeaderValue::from_str(&access_cookie) {
        h.append(header::SET_COOKIE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&refresh_cookie) {
        h.append(header::SET_COOKIE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&csrf_cookie) {
        h.append(header::SET_COOKIE, v);
    }
    h
}

/// Random URL-safe-base64-encoded 32-byte token used as the CSRF
/// synchronizer value. Uniqueness comes from `rand::rng`; we don't
/// need cryptographic strength — synchroniser tokens just need to
/// be unguessable by a cross-origin script and stable across a
/// session.
fn generate_csrf_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Build the `Set-Cookie` headers that clear the auth cookies. Used
/// by logout. Same attributes as `set_auth_cookies` plus `Max-Age=0`.
fn clear_auth_cookies() -> HeaderMap {
    let mut h = HeaderMap::new();
    let secure = !is_truthy_env_flag(&std::env::var("INSECURE_DEV_COOKIES").unwrap_or_default());
    let secure_attr = if secure { "; Secure" } else { "" };
    for (name, path, http_only) in [
        ("auth_token", "/", "HttpOnly; "),
        ("auth_refresh_token", "/api/auth", "HttpOnly; "),
        ("csrf_token", "/", ""),
    ] {
        let v =
            format!("{name}=; {http_only}SameSite=Strict; Path={path}; Max-Age=0{secure_attr}",);
        if let Ok(value) = HeaderValue::from_str(&v) {
            h.append(header::SET_COOKIE, value);
        }
    }
    h
}

/// CSRF synchronizer enforcement (TASK-040-K cookie-cutover finale).
///
/// When the request authenticates via the `auth_token` cookie *and*
/// uses an unsafe HTTP method (POST/PUT/PATCH/DELETE), require
/// `X-CSRF-Token` to match the `csrf_token` cookie. Bearer-token
/// auth requests bypass this — they're API consumers (CLI / curl)
/// that aren't subject to CSRF.
///
/// Routes that are inherently safe (login / oidc-exchange /
/// refresh-cookie / oidc-config) bypass this check because no
/// auth_token cookie is in play yet on those calls; the legacy
/// rate limiter is the only protection there.
async fn csrf_guard(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let unsafe_method = matches!(
        method,
        axum::http::Method::POST
            | axum::http::Method::PUT
            | axum::http::Method::PATCH
            | axum::http::Method::DELETE,
    );
    if !unsafe_method || !path_is_at_or_under(&path, "/api") || is_csrf_exempt_path(&path) {
        return next.run(request).await;
    }
    let headers = request.headers();
    // Only enforce CSRF when the request is using cookie auth.
    // A request with a Bearer Authorization header is a programmatic
    // API consumer (CLI / curl / CI) that isn't subject to CSRF.
    // VEZHA-64 (4): the cookie is read by its exact name from the parsed `name=value` pairs
    // (`xauth_token=` is another cookie), as `extract_bearer_token` reads it.
    // F6: only a Bearer header exempts the request. Authentication ignores an Authorization
    // header of another scheme and falls back to the cookie, so `Authorization: Basic x` plus the
    // cookie is cookie auth and is checked.
    let using_cookie = authorization_bearer_token(headers).is_none()
        && extract_cookie_token(headers, "auth_token").is_some();
    if !using_cookie {
        return next.run(request).await;
    }

    let header_token = headers.get("X-CSRF-Token").and_then(|v| v.to_str().ok());
    let cookie_token = extract_cookie_token(headers, "csrf_token");
    let ok = match (header_token, cookie_token) {
        (Some(h), Some(c)) => !h.is_empty() && constant_time_eq(h.as_bytes(), c.as_bytes()),
        _ => false,
    };
    if !ok {
        let body = serde_json::json!({
            "error": "missing or invalid X-CSRF-Token header",
            "code": "0x00010027",
        });
        return (StatusCode::FORBIDDEN, Json(body)).into_response();
    }
    next.run(request).await
}

fn is_csrf_exempt_path(path: &str) -> bool {
    matches!(
        path,
        "/api/auth/login"
            | "/api/auth/register"
            | "/api/auth/refresh"
            | "/api/auth/refresh-cookie"
            | "/api/auth/oidc-exchange"
            | "/api/auth/oidc-config"
            | "/api/auth/logout"
    )
}

/// Equality of two secrets without an early exit on the first differing byte (the lengths are
/// compared first: they are not secret). Used for the emailed channel code (VEZHA-102) and,
/// through `crate::constant_time_eq`, for the join and reconnect codes of `grpc_modes`
/// (VEZHA-165).
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn parse_rfc3339_to_max_age(s: &str) -> Option<i64> {
    let dt = datetime::parse_rfc3339(s)?;
    let secs = datetime::unix_secs(dt) - datetime::unix_now();
    if secs <= 0 { None } else { Some(secs) }
}

/// VEZHA-81, in-memory store: the same question as [`owner_standing::cluster_hidden_from_caller`]
/// (a platform admin is never refused; an owner the store does not hold is not "deleted"), the
/// classification being the shared [`owner_standing::OwnerState`] one.
fn cluster_owner_hidden_in_store(store: &Store, cluster: &Cluster, auth: &AuthContext) -> bool {
    !auth.is_admin
        && store.users.get(&cluster.owner_id).is_some_and(|owner| {
            owner_standing::OwnerState::classify(
                true,
                owner.deleted_at,
                owner.blocked_at,
                owner.platform_paused,
            )
            .hides_cluster_from_members()
        })
}

// No handler calls the in-memory access check since VEZHA-33 D1 + D2 (every route reads the
// database); the owner-standing test still compares it with the database resolver, F2 deletes it.
#[cfg(test)]
fn has_cluster_access(store: &Store, cluster: &Cluster, auth: &AuthContext) -> bool {
    if cluster_owner_hidden_in_store(store, cluster, auth) {
        return false;
    }
    if auth.is_admin || cluster.owner_id == auth.user_id {
        return true;
    }

    store
        .cluster_members
        .get(&cluster.id)
        .and_then(|members| members.get(&auth.user_id))
        .is_some()
}

fn is_valid_cluster_role(role: &str) -> bool {
    matches!(role, "Viewer" | "Manager" | "Admin")
}

fn is_valid_ingest_mode(mode: &str) -> bool {
    matches!(mode, "Active" | "Ignore")
}

/// Get the caller's cluster role rank for a server's cluster (DB path).
/// Loads cluster_id from the server row, then delegates to role check.
///
/// `path_cluster` is the `{cluster_id}` of a `/api/clusters/{cluster_id}/servers/{server_id}`
/// route (`None` on a route that has none): a path that is not the server's own cluster
/// answers like an unknown server (VEZHA-145), before the caller's role is looked at.
async fn require_server_cluster_admin_db(
    client: &tokio_postgres::Client,
    path_cluster: Option<&str>,
    server_id: Uuid,
    auth: &AuthContext,
) -> Result<Uuid, ApiError> {
    let row = client
        .query_opt(
            "SELECT s.cluster_id, c.owner_id \
             FROM servers s JOIN clusters c ON c.id = s.cluster_id \
             WHERE s.id = $1",
            &[&server_id],
        )
        .await
        .map_err(|e| db_error("failed to load server", e))?
        .ok_or_else(|| ApiError::not_found(0x00FF0003, "server not found"))?;
    let cluster_id: Uuid = row.get("cluster_id");
    if path_cluster.is_some_and(|path| !path_cluster_owns_server(path, cluster_id)) {
        return Err(ApiError::not_found(0x00FF0003, "server not found"));
    }
    let caller_rank = get_caller_cluster_role_db(client, cluster_id, auth)
        .await?
        .ok_or_else(|| {
            refuse_role(
                auth,
                GateResource::Server(server_id),
                "Admin",
                role_label(None),
                0x00FF0004,
                "server access denied",
            )
        })?;
    if caller_rank > cluster_role_rank("Admin") {
        return Err(refuse_role(
            auth,
            GateResource::Server(server_id),
            "Admin",
            role_label(Some(caller_rank)),
            0x00FF0005,
            "server access denied",
        ));
    }
    Ok(cluster_id)
}

/// A licence may only be attached to a server whose cluster is owned by the
/// licence's customer (`licenses.customer_id == clusters.owner_id`); being a
/// cluster Admin is not enough (VEZHA-73). The rule fails closed: a licence that
/// is not provably the owner's is answered with 404 "license not found"
/// (0x00080039), whether it belongs to someone else or does not exist, so the
/// denial does not tell the caller which of the two it is, and an unknown id
/// never reaches the statement that closes the current assignment. Platform
/// admins are exempt, as before the check existed; their unknown id is stopped by
/// the one statement of `assign_license_to_server` (`ASSIGN_LICENSE_SQL`: the
/// insert reads the licence's row, no row means the same 404 0x00080039 with
/// nothing written, VEZHA-67).
async fn require_license_of_cluster_owner_db(
    client: &tokio_postgres::Client,
    server_id: Uuid,
    license_id: Uuid,
    auth: &AuthContext,
) -> Result<(), ApiError> {
    if auth.is_admin {
        return Ok(());
    }
    let owned = client
        .query_opt(
            "SELECT l.customer_id = c.owner_id AS owned \
             FROM licenses l \
             JOIN servers s ON s.id = $2 \
             JOIN clusters c ON c.id = s.cluster_id \
             WHERE l.id = $1",
            &[&license_id, &server_id],
        )
        .await
        .map_err(|e| db_error("failed to check license ownership", e))?
        .map(|row| row.get::<_, bool>("owned"));
    if owned != Some(true) {
        // A log line, not an audit_log row (VEZHA-226: a row per refusal would let a
        // probing user fill the audit table), through the helper of every role refusal. The
        // license id is a request input, so it is no longer in the line; whether it exists
        // and is foreign is not logged either (the 404 hides it from the caller on purpose).
        log_role_refusal(
            auth,
            GateResource::Server(server_id),
            "rule:license_of_cluster_owner",
            "unknown",
            0x00080039,
        );
        return Err(ApiError::not_found(0x00080039, "license not found"));
    }
    Ok(())
}

/// Returns numeric rank for cluster roles (lower = more privileged).
/// Owner=1, Admin=2, Manager=3, Viewer=4. Unknown roles return u8::MAX.
fn cluster_role_rank(role: &str) -> u8 {
    match role {
        "Owner" => 1,
        "Admin" => 2,
        "Manager" => 3,
        "Viewer" => 4,
        _ => u8::MAX,
    }
}

/// The lowest cluster role that may mint a server JOIN OTP (`generate_join_otp`) or a
/// server RECONNECT OTP (`generate_reconnect_otp`) (VEZHA-197). A join OTP lets whoever
/// holds it enrol a server into the cluster and a reconnect OTP lets an agent take over
/// a server record and rotate its identity secret, so the read-only Viewer role must not
/// mint either. ONE constant for both routes and both storage paths: a product decision
/// to let Managers do it too is a change of this single line (`"Admin"` -> `"Manager"`;
/// the refusal text follows, and the tests that expect Manager to be refused flip).
/// Platform admins and cluster owners always pass. A grant holder passes only when no
/// `cluster_members` row says otherwise: `get_caller_cluster_role_db` ranks a grant holder as
/// Owner (TASK-039-J) but reads the member row first, so a Viewer who also holds a grant stays
/// a Viewer here, exactly as on every other role gate (`verify_server_role`, the audit log).
const OTP_MINT_MIN_ROLE: &str = "Admin";

/// Whether a caller with this cluster rank (`None`: no role found, which counts as the
/// lowest) may mint a join or reconnect OTP. The one comparison of both routes.
fn caller_may_mint_otp(caller_rank: Option<u8>) -> bool {
    caller_rank.unwrap_or(u8::MAX) <= cluster_role_rank(OTP_MINT_MIN_ROLE)
}

/// The 403 of a caller whose role is below [`OTP_MINT_MIN_ROLE`]. `code` is the route's
/// own code for its storage path; the text names the role, not anything the caller sent.
/// The refusal is logged by [`refuse_role`] (VEZHA-226).
fn otp_role_denied(
    auth: &AuthContext,
    resource: GateResource,
    caller_rank: Option<u8>,
    code: u64,
    what: &str,
) -> ApiError {
    refuse_role(
        auth,
        resource,
        OTP_MINT_MIN_ROLE,
        role_label(caller_rank),
        code,
        format!("{OTP_MINT_MIN_ROLE} role or higher required to {what}"),
    )
}

/// The lowest cluster role that may CREATE an alert rule, an alert rule group or a process
/// favorite (`create_alert_rule`, `create_alert_rule_group`, `create_process_favorite`;
/// VEZHA-105). A cluster Viewer is read-only: it reads rules, groups and favorites and creates
/// none. ORCHESTRATOR DEFAULT pending the owner's veto (TESTING.md, "Viewer is read-only for
/// alert rules, groups and favorites"): the owner answered "no preference". Reverting it is a
/// change of this single line (`"Manager"` -> `"Viewer"`, the lowest rank, which every member
/// passes; the refusal then never fires for a member, and the tests that expect a Viewer to be
/// refused flip). Platform admins, cluster owners and access-grant holders always pass (their
/// rank is Owner, as on every other gate). Update and delete are NOT gated here: ownership
/// decides them (VEZHA-121, VEZHA-125).
const CLUSTER_OBJECT_CREATE_MIN_ROLE: &str = "Manager";

/// Whether a caller with this cluster rank (`None`: no role found, which counts as the lowest
/// and is an outsider) may create a rule, a group or a favorite. The one comparison of the
/// three routes.
fn caller_may_create_cluster_objects(caller_rank: Option<u8>) -> bool {
    caller_rank.unwrap_or(u8::MAX) <= cluster_role_rank(CLUSTER_OBJECT_CREATE_MIN_ROLE)
}

/// The resource a role gate guards (VEZHA-226): the id is the one the gate already holds
/// (the cluster, or the server of the route), never anything else the request carried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GateResource {
    Cluster(Uuid),
    Server(Uuid),
}

impl GateResource {
    fn kind(self) -> &'static str {
        match self {
            GateResource::Cluster(_) => "cluster",
            GateResource::Server(_) => "server",
        }
    }

    fn id(self) -> Uuid {
        match self {
            GateResource::Cluster(id) | GateResource::Server(id) => id,
        }
    }
}

/// The name of a cluster role rank for the refusal log: `None` is a caller with no role in
/// the cluster. A fixed vocabulary: never the text of a role row.
fn role_label(rank: Option<u8>) -> &'static str {
    match rank {
        None => "none",
        Some(1) => "Owner",
        Some(2) => "Admin",
        Some(3) => "Manager",
        Some(4) => "Viewer",
        // the rank `unwrap_or(u8::MAX)` gives a caller with no role, and the rank of a role
        // text the ladder does not know: the gates that fold the two cannot tell them apart
        Some(_) => "none_or_unrecognised",
    }
}

/// How many refusals of one (user, resource, code) a minute may log before the rest are only
/// counted (VEZHA-226): a probing user makes one request per second at best, and one line per
/// request is the trace that is wanted, so the cap is a flood guard, not a sampler.
const ROLE_REFUSAL_LOG_BURST: u32 = 10;
/// The window of [`ROLE_REFUSAL_LOG_BURST`].
const ROLE_REFUSAL_LOG_WINDOW: StdDuration = StdDuration::from_secs(60);
/// The most (user, resource, code) triples the limiter remembers. A full table that holds no
/// expired entry logs without counting: the limiter may never be the reason a refusal is lost.
const ROLE_REFUSAL_LOG_MAX_KEYS: usize = 4096;

/// What the limiter says about one refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RefusalLogging {
    /// Log it; `suppressed` refusals of the same key were not logged since its last line.
    Log {
        suppressed: u32,
    },
    Suppress,
}

/// Per-process suppression of identical refusal lines: at most `burst` lines per `window` for
/// a (user, resource id, code) key, then a counter that the key's next line carries. The clock
/// is an argument so a test can move it.
struct RefusalLogLimiter {
    burst: u32,
    window: StdDuration,
    max_keys: usize,
    /// key -> its window (when it started, lines logged in it, refusals suppressed in it)
    seen: HashMap<(Uuid, Uuid, u64), Window>,
}

impl RefusalLogLimiter {
    fn new(burst: u32, window: StdDuration, max_keys: usize) -> Self {
        Self {
            burst,
            window,
            max_keys,
            seen: HashMap::new(),
        }
    }

    fn admit(&mut self, key: (Uuid, Uuid, u64), now: Instant) -> RefusalLogging {
        if self.seen.len() >= self.max_keys && !self.seen.contains_key(&key) {
            let window = self.window;
            self.seen.retain(|_, entry| {
                entry
                    .started()
                    .is_some_and(|start| now.saturating_duration_since(start) < window)
            });
            if self.seen.len() >= self.max_keys {
                return RefusalLogging::Log { suppressed: 0 };
            }
        }
        match self
            .seen
            .entry(key)
            .or_default()
            .admit(now, self.window, self.burst)
        {
            Some(carried) => RefusalLogging::Log {
                suppressed: u32::try_from(carried).unwrap_or(u32::MAX),
            },
            None => RefusalLogging::Suppress,
        }
    }
}

static ROLE_REFUSAL_LIMITER: std::sync::OnceLock<std::sync::Mutex<RefusalLogLimiter>> =
    std::sync::OnceLock::new();

/// The ONE place that records a refused role decision of a cluster or server gate
/// (VEZHA-226): a `warn!` with a stable text and structured fields, so that a user probing the
/// routes above their role leaves a trace an operator can search for. Fields: the user id, the
/// resource kind and id (the ones the gate holds), the role the gate requires, the caller's
/// role in the cluster (`none`, `unrecognised` or `unknown` when the gate did not look it up),
/// and the stable error code. NEVER the request's body, query, headers, an email or any free
/// text. It is a log line and not an `audit_log` row on purpose: a row per refusal would let a
/// probing user fill the audit table (TESTING.md, "Role refusals"). Identical lines of one user
/// are capped by [`RefusalLogLimiter`].
fn log_role_refusal(
    auth: &AuthContext,
    resource: GateResource,
    required: &str,
    caller: &str,
    code: u64,
) {
    let limiter = ROLE_REFUSAL_LIMITER.get_or_init(|| {
        std::sync::Mutex::new(RefusalLogLimiter::new(
            ROLE_REFUSAL_LOG_BURST,
            ROLE_REFUSAL_LOG_WINDOW,
            ROLE_REFUSAL_LOG_MAX_KEYS,
        ))
    });
    let verdict = limiter
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .admit((auth.user_id, resource.id(), code), Instant::now());
    if let RefusalLogging::Log { suppressed } = verdict {
        warn!(
            user_id = %auth.user_id,
            resource_kind = %resource.kind(),
            resource_id = %resource.id(),
            required_role = %required,
            caller_role = %caller,
            code = %format_args!("0x{code:08X}"),
            suppressed_since_last_line = suppressed,
            "role gate refused the request"
        );
    }
}

/// The 403 of a refused role decision, logged by [`log_role_refusal`]: every role refusal of
/// a cluster or server gate is built here, so a refusal cannot be answered without leaving the
/// line (the sweep in `role_refusal_log_tests` fails on a role 403 built any other way). The
/// answer is exactly `ApiError::forbidden(code, text)`.
fn refuse_role(
    auth: &AuthContext,
    resource: GateResource,
    required: &str,
    caller: &str,
    code: u64,
    text: impl Into<String>,
) -> ApiError {
    log_role_refusal(auth, resource, required, caller, code);
    ApiError::forbidden(code, text)
}

/// VEZHA-81, database form of the hidden-owner question for the handlers and helpers that cannot
/// take the rank of [`get_caller_cluster_role_db`] (they answer a role string, a bool, a 403 of
/// their own, or admit grant holders differently): is the cluster hidden from the caller because
/// its owner is deleted? The one place that maps a failed read (500 "failed to check cluster
/// owner standing"); the rule itself is [`owner_standing::cluster_hidden_from_caller`].
async fn cluster_hidden_from_caller_db(
    client: &tokio_postgres::Client,
    cluster_id: Uuid,
    auth: &AuthContext,
) -> Result<bool, ApiError> {
    owner_standing::cluster_hidden_from_caller(client, cluster_id, auth.is_admin)
        .await
        .map_err(|e| db_error("failed to check cluster owner standing", e))
}

/// Returns the caller's cluster role rank via DB lookup.
/// Owner is derived from `clusters.owner_id`, other roles from `cluster_members`.
/// Platform admins get Owner-equivalent rank.
/// Returns `None` if the caller has no access.
///
/// VEZHA-81 (an orchestrator default pending the owner's veto, TESTING.md "VEZHA-81"): when the
/// cluster's OWNER is a deleted customer, everybody but a platform admin has no access (`None`,
/// the non-member answer of every route; nothing says why), whatever the member, grant or owner
/// rows say. This is the central place of the rule for the role-based routes; the other
/// membership helpers ask [`cluster_hidden_from_caller`] / [`cluster_owner_hidden_in_store`]
/// (the guard `cluster_access_is_decided_only_by_the_central_helpers` lists them all).
async fn get_caller_cluster_role_db(
    client: &tokio_postgres::Client,
    cluster_id: Uuid,
    auth: &AuthContext,
) -> Result<Option<u8>, ApiError> {
    let owner_row = client
        .query_opt(
            &format!(
                "SELECT c.owner_id, {} FROM clusters c \
                 LEFT JOIN app_users u ON u.id = c.owner_id WHERE c.id = $1",
                owner_standing::COLUMNS
            ),
            &[&cluster_id],
        )
        .await
        .map_err(|e| db_error("failed to load cluster for role check", e))?;
    let (owner_id, owner_hides_cluster) = match owner_row {
        Some(row) => (
            row.get::<_, Uuid>("owner_id"),
            owner_standing::standing_of(&row)
                .state
                .hides_cluster_from_members(),
        ),
        None => return Ok(None),
    };
    if auth.is_admin {
        return Ok(Some(cluster_role_rank("Owner")));
    }
    if owner_hides_cluster {
        return Ok(None);
    }
    if owner_id == auth.user_id {
        return Ok(Some(cluster_role_rank("Owner")));
    }
    let member_row = client
        .query_opt(
            "SELECT role FROM cluster_members \
             WHERE cluster_id = $1 AND user_id = $2",
            &[&cluster_id, &auth.user_id],
        )
        .await
        .map_err(|e| db_error("failed to load member role", e))?;
    if let Some(row) = member_row {
        let role: String = row.get("role");
        return Ok(Some(cluster_role_rank(&role)));
    }
    // TASK-039-J — grant-holders "act as owner" per product intent.
    // Owner-equivalent rank lets them do everything an owner can:
    // manage members, change cluster config, open terminals, etc.
    // The one carve-out — "except removing the owner from cluster
    // users" — is already enforced by the explicit
    // `if user_id == owner_id` check in `remove_cluster_member`,
    // which fires before any rank comparison and applies to every
    // caller including platform admins.
    let grant_row = client
        .query_opt(
            "SELECT 1 FROM cluster_access_grants \
             WHERE cluster_id = $1 AND user_id = $2",
            &[&cluster_id, &auth.user_id],
        )
        .await;
    match grant_row {
        Ok(Some(_)) => Ok(Some(cluster_role_rank("Owner"))),
        Ok(None) => Ok(None),
        // Older deployments without the grants table — treat as no access.
        Err(err) if is_undefined_table(&err) => Ok(None),
        Err(err) => Err(db_error("failed to load access grant", err)),
    }
}

/// Returns the caller's cluster role rank from the in-memory store.
fn get_caller_cluster_role_mem(store: &Store, cluster_id: Uuid, auth: &AuthContext) -> Option<u8> {
    let cluster = store.clusters.get(&cluster_id)?;
    if cluster_owner_hidden_in_store(store, cluster, auth) {
        return None;
    }
    if auth.is_admin || cluster.owner_id == auth.user_id {
        return Some(cluster_role_rank("Owner"));
    }
    store
        .cluster_members
        .get(&cluster_id)
        .and_then(|m| m.get(&auth.user_id))
        .map(|role| cluster_role_rank(role))
}

fn find_invalid_chart_ids(selected_charts: &[String]) -> Vec<String> {
    selected_charts
        .iter()
        .filter(|chart_id| !VALID_CHART_IDS.contains(&chart_id.as_str()))
        .cloned()
        .collect()
}

fn deserialize_selected_charts(raw_json: Option<&str>) -> Option<Vec<String>> {
    let json = raw_json?.trim();
    if json.is_empty() {
        return None;
    }

    serde_json::from_str::<Vec<String>>(json).ok()
}

fn is_valid_geo_level(level: &str) -> bool {
    matches!(level, "Continent" | "Country" | "Region" | "City")
}

/// The seven continent codes of the GeoIP database (`continent.code`) and of the admin UI.
const GEO_CONTINENT_CODES: [&str; 7] = ["AF", "AN", "AS", "EU", "NA", "OC", "SA"];
/// Longest city name accepted (characters). A city is matched by its exact English name.
const GEO_CITY_MAX_CHARS: usize = 128;

/// Whether `code` can ever match what the ingress reads from the GeoIP database
/// (`grpc_modes::matches_geo`, an EXACT, case-sensitive string comparison, so a code is refused
/// rather than normalised: a lower-case `de` is not stored as `DE` behind the caller's back).
/// By level: a continent is one of the seven two-letter codes; a country is two upper-case ASCII
/// letters (ISO 3166-1 alpha-2); a region is the subdivision code of ISO 3166-2, one to three
/// upper-case ASCII letters or digits; a city is its English name: 1 to
/// [`GEO_CITY_MAX_CHARS`] characters, no control character, no space at either end. The level is
/// checked by the caller first.
fn is_valid_geo_code(level: &str, code: &str) -> bool {
    let upper_alnum = |c: char| c.is_ascii_uppercase() || c.is_ascii_digit();
    match level {
        "Continent" => GEO_CONTINENT_CODES.contains(&code),
        "Country" => code.len() == 2 && code.chars().all(|c| c.is_ascii_uppercase()),
        "Region" => (1..=3).contains(&code.len()) && code.chars().all(upper_alnum),
        "City" => {
            !code.is_empty()
                && code.chars().count() <= GEO_CITY_MAX_CHARS
                && !code.chars().any(char::is_control)
                && code.trim() == code
        }
        _ => false,
    }
}

/// VEZHA-92: the 400 `0x00080094` for a geo code [`is_valid_geo_code`] refuses; a fixed text
/// that does not echo the code.
fn validate_geo_code(level: &str, code: &str) -> Result<(), ApiError> {
    if is_valid_geo_code(level, code) {
        return Ok(());
    }
    Err(ApiError::bad_request(0x00080094, "invalid geo block code"))
}

/// The levels the admin API accepts (`create_license`, `update_user_license`): decided by the
/// ONE level parser the resolver uses (VEZHA-162), so a spelling accepted here is always a
/// level the ingress and the gates understand. The set is unchanged: `Total`, `Level360`,
/// `Level720`, `Free`.
fn is_valid_license_level(level: &str) -> bool {
    licence_resolver::parse_level_text(level).is_some_and(|t| t.admin_api)
}

fn is_valid_ip_policy(policy: &str) -> bool {
    matches!(policy, "Allow" | "Deny")
}

fn parse_uuid(value: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(value)
        .map_err(|_| ApiError::bad_request(codes::ERR_INVALID_UUID, "invalid uuid"))
}

fn parse_optional_datetime(input: Option<&str>) -> Result<Option<Timestamp>, ApiError> {
    if let Some(value) = input {
        let parsed = datetime::parse_rfc3339(value)
            .ok_or_else(|| ApiError::bad_request(0x00FF0007, "invalid RFC3339 datetime"))?;

        return Ok(Some(parsed));
    }

    Ok(None)
}

fn generate_numeric_otp() -> String {
    let value: u32 = rand::random_range(100_000..1_000_000);
    format!("{value:06}")
}

/// The bound on connecting to the SMTP relay (VEZHA-134). lettre's async transport applies its
/// `timeout` to the TCP connect only (a relay that accepts and then says nothing is not bounded
/// by it), so the dialogue itself is bounded by the caller: the notification worker wraps every
/// delivery in `notify::DeliveryLimits::delivery`.
#[cfg(not(test))]
const SMTP_CONNECT_TIMEOUT: StdDuration = notify::NOTIFY_SMTP_CONNECT_TIMEOUT;
/// The same bound in a test process, long enough never to fire by itself (the reason of
/// `OIDC_HTTP_TIMEOUT`); the bound is tested through `send_email_within` with its own limit.
#[cfg(test)]
const SMTP_CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(300);

/// The bound on the whole SMTP dialogue of a mail sent from a request (`send-otp`, VEZHA-134):
/// a relay that accepts the connection and then goes silent is not bounded by the connect
/// timeout, and without this the HTTP request would hang with it. The same bound as one delivery
/// of the notification worker.
#[cfg(not(test))]
const SMTP_DIALOGUE_TIMEOUT: StdDuration = notify::NOTIFY_DELIVERY_TIMEOUT;
/// The same bound in a test process, long enough never to fire by itself; tested through
/// `send_email_bounded` with its own limits.
#[cfg(test)]
const SMTP_DIALOGUE_TIMEOUT: StdDuration = StdDuration::from_secs(300);

#[cfg(test)]
tokio::task_local! {
    /// TEST BUILDS ONLY: lets one test give `send_email` a short dialogue bound for the task it
    /// runs in (the constant is 300 s there), so the wiring `send_email` -> `send_email_bounded`
    /// is exercised and not only the bounded function.
    static TEST_SMTP_DIALOGUE_TIMEOUT: StdDuration;
}

fn smtp_dialogue_timeout() -> StdDuration {
    #[cfg(test)]
    if let Ok(bound) = TEST_SMTP_DIALOGUE_TIMEOUT.try_with(|bound| *bound) {
        return bound;
    }
    SMTP_DIALOGUE_TIMEOUT
}

/// What the caller of `send-otp` is told when the mail could not be built or sent (VEZHA-103).
/// Fixed: the failure's own text (an SMTP server's reply, which may quote the recipient or name the
/// relay, a relay host, the stored address) goes to the server log only, never into the answer.
const MAIL_FAILURE_TEXT: &str = "failed to send the verification email, try again later";

/// The mail of `send-otp`: [`send_email`] with the failure the CALLER sees reduced to its code
/// (`0x00FF0008..C`, 500) and `MAIL_FAILURE_TEXT`. The SMTP failure and the timeout are logged
/// where they happen (domain only, the reply scrubbed of the address); the failures that happen
/// before any network (a configured sender or a stored recipient that does not parse, the relay
/// setup) are logged here, with their text scrubbed of the recipient the same way.
async fn send_verification_email(
    config: &SmtpConfig,
    to: &str,
    subject: &str,
    body: &str,
) -> Result<(), ApiError> {
    send_email(config, to, subject, body).await.map_err(|e| {
        if e.code != 0x00FF000C {
            error!(
                recipient_domain = %mail_log_recipient(to),
                %subject,
                code = format_args!("{:#010X}", e.code),
                error = %redact_mail_address(&e.message, to),
                "failed to send email: the message could not be prepared"
            );
        }
        ApiError::internal(e.code, MAIL_FAILURE_TEXT)
    })
}

async fn send_email(
    config: &SmtpConfig,
    to: &str,
    subject: &str,
    body: &str,
) -> Result<(), ApiError> {
    send_email_bounded(
        config,
        to,
        subject,
        body,
        SMTP_CONNECT_TIMEOUT,
        smtp_dialogue_timeout(),
    )
    .await
}

/// [`send_email_within`] under an outer bound on the whole dialogue. On a timeout the caller
/// gets the same 500 / `0x00FF000C` as for any other failed send, and the log names the domain.
async fn send_email_bounded(
    config: &SmtpConfig,
    to: &str,
    subject: &str,
    body: &str,
    connect_timeout: StdDuration,
    total_timeout: StdDuration,
) -> Result<(), ApiError> {
    match tokio::time::timeout(
        total_timeout,
        send_email_within(config, to, subject, body, connect_timeout),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => {
            error!(
                recipient_domain = %mail_log_recipient(to),
                %subject,
                bound_ms = total_timeout.as_millis() as u64,
                "failed to send email: the SMTP dialogue timed out"
            );
            Err(ApiError::internal(
                0x00FF000C,
                format!(
                    "failed to send email: timed out after {} ms",
                    total_timeout.as_millis()
                ),
            ))
        }
    }
}

async fn send_email_within(
    config: &SmtpConfig,
    to: &str,
    subject: &str,
    body: &str,
    connect_timeout: StdDuration,
) -> Result<(), ApiError> {
    send_email_classified(config, to, subject, body, connect_timeout)
        .await
        .map_err(|failure| failure.error)
}

/// Why a mail could not be sent, for the notification worker's retry (VEZHA-116): the failure as
/// [`send_email_within`] has always returned it, plus whether a later attempt can succeed.
struct MailFailure {
    error: ApiError,
    /// A fixed word for the class of failure (never a reply text, an address or a host):
    /// `smtp_transient` (4xx), `timeout` and `network` can pass; `smtp_permanent` (5xx),
    /// `smtp_setup` (TLS, client) and `invalid_request` (an address, a sender or a relay setting
    /// that cannot be built into a message) cannot. `notify::retry::FailureClass::from_mail` reads it.
    class: &'static str,
}

impl MailFailure {
    fn permanent(class: &'static str, error: ApiError) -> Self {
        MailFailure { error, class }
    }
}

/// [`send_email_within`] that also says what kind of failure it was. The message and the code of
/// the error are exactly those `send_email_within` returned before.
async fn send_email_classified(
    config: &SmtpConfig,
    to: &str,
    subject: &str,
    body: &str,
    connect_timeout: StdDuration,
) -> Result<(), MailFailure> {
    use lettre::message::header::ContentType;
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};
    let email = lettre::Message::builder()
        .from(config.from.parse().map_err(|e| {
            MailFailure::permanent(
                "invalid_request",
                ApiError::internal(0x00FF0008, format!("invalid from address: {e}")),
            )
        })?)
        .to(to.parse().map_err(|e| {
            MailFailure::permanent(
                "invalid_request",
                ApiError::internal(0x00FF0009, format!("invalid to address: {e}")),
            )
        })?)
        .subject(subject)
        .header(ContentType::TEXT_PLAIN)
        .body(body.to_string())
        .map_err(|e| {
            MailFailure::permanent(
                "invalid_request",
                ApiError::internal(0x00FF000A, format!("failed to build email: {e}")),
            )
        })?;
    let creds = Credentials::new(config.user.clone(), config.pass.clone());
    #[cfg(not(test))]
    let relay =
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&config.host).map_err(|e| {
            MailFailure::permanent(
                "invalid_request",
                ApiError::internal(0x00FF000B, format!("SMTP relay error: {e}")),
            )
        })?;
    // TEST BUILDS ONLY (VEZHA-47): the same transport without the TLS upgrade
    // and for loopback hosts only; see `mail_stub`. Production is unchanged.
    #[cfg(test)]
    let relay = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(
        mail_stub::checked_host(&config.host)
            .map_err(|e| MailFailure::permanent("invalid_request", e))?,
    );
    let mailer = relay
        .port(config.port)
        .credentials(creds)
        .timeout(Some(connect_timeout))
        .build();
    // The log names the recipient's DOMAIN only: the address is a third party's personal data
    // (any member can make the platform mail any address) and does not belong in log storage.
    let recipient = mail_log_recipient(to);
    mailer.send(email).await.map_err(|e| {
        // An SMTP server's refusal often quotes the address ("550 <person@x> unknown"): the text
        // is scrubbed of the recipient before it is logged AND before it is returned (VEZHA-239).
        let shown = redact_mail_address(&e.to_string(), to);
        error!(recipient_domain = %recipient, %subject, error = %shown, "failed to send email");
        // permanent: a 5xx reply (an unknown mailbox, a refused login, a refused message), a TLS
        // problem or a client error; everything else (a refused or dropped connection, a
        // timeout, a 4xx reply) can pass
        let class = if e.is_permanent() {
            "smtp_permanent"
        } else if e.is_tls() || e.is_client() {
            "smtp_setup"
        } else if e.is_transient() {
            "smtp_transient"
        } else if e.is_timeout() {
            "timeout"
        } else {
            "network"
        };
        MailFailure {
            error: ApiError::internal(0x00FF000C, format!("failed to send email: {shown}")),
            class,
        }
    })?;
    info!(recipient_domain = %recipient, %subject, "email sent");
    Ok(())
}

/// A character a log line must never carry: a control character (a line break, an escape sequence
/// that recolours or rewrites a terminal), a Unicode line or paragraph separator, or a bidirectional
/// override / invisible mark (the text would read differently from what it says). The mail log
/// helpers drop these from anything that came from a mailbox name or an SMTP server.
fn is_log_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}' | '\u{200E}' | '\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// What the mail log says about a recipient: the domain after the last `@` (lower case, log-unsafe
/// characters dropped, at most 255 characters), or `-` when there is none (no `@`, or nothing
/// after it). Never the local part, never a display name.
fn mail_log_recipient(to: &str) -> String {
    let domain: String = match to.trim().trim_end_matches('>').rsplit_once('@') {
        Some((_, domain)) => domain
            .trim()
            .to_lowercase()
            .chars()
            .filter(|c| !is_log_unsafe(*c))
            .take(255)
            .collect(),
        None => String::new(),
    };
    if domain.is_empty() {
        "-".to_string()
    } else {
        domain
    }
}

/// A character that can be part of the local part or the domain of an address in running text.
fn is_address_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-')
}

/// A character with its simple lower-case form (the character itself when the lower case is not
/// exactly one character), so a comparison keeps the character count and never splits one.
fn fold_char(c: char) -> char {
    let mut lower = c.to_lowercase();
    match (lower.next(), lower.next()) {
        (Some(one), None) => one,
        _ => c,
    }
}

/// `text` with every occurrence of `needle` (Unicode simple case folding) replaced by
/// `<address redacted>`. With `local_part` the needle is the `local@` of an address: it only counts
/// at the start of a word (the character before it is not part of an address) and the domain run
/// after it (letters, digits, `.`, `-`, without a closing `.` or `-`) is replaced with it.
fn replace_address(text: &str, needle: &str, local_part: bool) -> String {
    let haystack: Vec<char> = text.chars().collect();
    let folded: Vec<char> = haystack.iter().map(|c| fold_char(*c)).collect();
    let needle: Vec<char> = needle.chars().map(fold_char).collect();
    if needle.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while at < haystack.len() {
        let hit = folded[at..].starts_with(&needle)
            && (!local_part || at == 0 || !is_address_char(haystack[at - 1]));
        if hit {
            let start = at + needle.len();
            let mut end = start;
            if local_part {
                while end < haystack.len()
                    && (haystack[end].is_alphanumeric() || matches!(haystack[end], '.' | '-'))
                {
                    end += 1;
                }
                while end > start && matches!(haystack[end - 1], '.' | '-') {
                    end -= 1;
                }
            }
            out.push_str("<address redacted>");
            at = end;
        } else {
            out.push(haystack[at]);
            at += 1;
        }
    }
    out
}

/// `text` as it may be logged and returned: every occurrence of the recipient's address replaced by
/// `<address redacted>` and the log-unsafe characters replaced by a blank, for texts that come back
/// from an SMTP server (often a remote mail server's own words: "550 <address> unknown") or from
/// the mail library. The bare address is what sits between `<` and `>` of a `Name <address>`
/// recipient, or the whole trimmed string. Searched (case folded): the whole address; then
/// `local@domain` for the local part as written and without a `+tag`, since a server may quote
/// either or rewrite the domain. A local part with no `@` after it is NOT searched for: a short or
/// common one ("a", "info", "550") would mangle the very text that makes the error useful, and no
/// threshold makes the scrub complete. A recipient with no `@` has no address to find.
fn redact_mail_address(text: &str, to: &str) -> String {
    let to = to.trim();
    let address = match (to.rfind('<'), to.rfind('>')) {
        (Some(open), Some(close)) if open < close => &to[open + 1..close],
        _ => to,
    }
    .trim();
    let scrubbed = match address.rsplit_once('@') {
        None => text.to_string(),
        Some((local, _)) => {
            let mut out = replace_address(text, address, false);
            if !local.is_empty() {
                out = replace_address(&out, &format!("{local}@"), true);
                let base = local.split('+').next().unwrap_or("");
                if !base.is_empty() && base != local {
                    out = replace_address(&out, &format!("{base}@"), true);
                }
            }
            out
        }
    };
    scrubbed
        .chars()
        .map(|c| if is_log_unsafe(c) { ' ' } else { c })
        .collect()
}

fn cluster_to_response(cluster: &Cluster) -> ClusterResponse {
    ClusterResponse {
        id: cluster.id.to_string(),
        owner_id: cluster.owner_id.to_string(),
        name: cluster.name.clone(),
        offline_threshold_seconds: cluster.offline_threshold_seconds,
        selected_charts: deserialize_selected_charts(cluster.selected_charts_json.as_deref()),
        enabled_collectors: cluster
            .enabled_collectors_json
            .as_deref()
            .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok()),
        created_at: to_rfc3339(cluster.created_at),
    }
}

/// The effective license level of a server for DISPLAY: `None` for "no active license" and, as
/// before, for a lookup that failed (an absent value is shown as "no data"). A gate that
/// decides on the level must tell the two apart: [`try_effective_license_level`].
async fn resolve_effective_license_level(
    client: &tokio_postgres::Client,
    server_id: Uuid,
) -> Option<String> {
    try_effective_license_level(client, server_id)
        .await
        .ok()
        .flatten()
}

/// The effective license level of a server: `Ok(None)` when no license is active (the server
/// is on the Free level), `Err` when the lookup itself FAILED (VEZHA-214: that is not Free).
/// Decided by the same loader and resolver as the agent handshake (VEZHA-162): a paused, deleted,
/// not-yet-active, expired or unknown-level licence does not count, the highest level wins, and
/// the level is told in its one spelling (`360`, `720`, `Total`), whatever spelling the row
/// stores (`Level720` is `720`: the UI compares the bare form, BUG-002).
async fn try_effective_license_level(
    client: &tokio_postgres::Client,
    server_id: Uuid,
) -> Result<Option<String>, tokio_postgres::Error> {
    let held = grpc_modes::load_licence_of_server(client, server_id).await?;
    Ok(held.licence.map(|l| l.level.canonical().to_string()))
}

fn server_to_response(server: &Server) -> ServerResponse {
    ServerResponse {
        id: server.id.to_string(),
        cluster_id: server.cluster_id.to_string(),
        name: server.name.clone(),
        hostname: server.hostname.clone(),
        os: server.os.clone(),
        pinned_ip: server.pinned_ip.clone(),
        platform_paused: server.platform_paused,
        ingest_mode: server.ingest_mode.clone(),
        alias: server.alias.clone(),
        ip_stick_mode: server.ip_stick_mode,
        created_at: to_rfc3339(server.created_at),
        effective_license_level: None,
        agent_version: server.agent_version.clone(),
        latest_agent_version: LATEST_AGENT_VERSION.to_string(),
        arch: server.arch.clone(),
        last_ip: server.last_ip.clone(),
        web_native_detected: None,
        web_stream_detected: None,
        web_stream_containers: None,
        web_logs_disabled: None,
        has_gui: server.has_gui,
    }
}

/// VEZHA-71: THE server representation of the database path. `GET .../servers/{id}`, `PUT
/// .../servers/{id}` and `PUT .../servers/{id}/pause` answer it, so a client that replaces its
/// state with a write's answer loses nothing the read carries: the row's fields (`lastIp`,
/// `hasGui`, ...), the effective licence level (the one resolver of the agent handshake) and
/// the web-discovery flags of the latest telemetry sample. Must be called WITHOUT the store
/// lock held (the telemetry read takes it).
///
/// VEZHA-33 D2 QA-fix: in TWO steps so that no pooled business connection is held across the
/// Redis read of the telemetry sample. `server_response_db` is the database half (the row's
/// fields and the licence level, with the caller's connection); the caller then gives its
/// connection back (`drop`) and calls `enrich_web_discovery`, whose Redis `GET` is bounded by
/// [`TELEMETRY_REDIS_TIMEOUT`].
async fn server_response_db(client: &tokio_postgres::Client, server: &Server) -> ServerResponse {
    let mut resp = server_to_response(server);
    resp.effective_license_level = resolve_effective_license_level(client, server.id).await;
    resp
}

/// Populate the web-discovery capability flags on a server response from
/// the most recent telemetry sample. Silently leaves them unset when no
/// sample is available — UI treats absent as "no data yet" vs. `false`
/// (which means "agent reports nothing here").
async fn enrich_web_discovery(resp: &mut ServerResponse, state: &AppState, server_id: Uuid) {
    let sample = match get_telemetry_sample(state, server_id).await {
        Some(s) => s,
        None => return,
    };
    if let Some(disc) = sample.web_discovery {
        resp.web_native_detected = Some(disc.native_detected);
        resp.web_stream_detected = Some(disc.streamed_detected);
        resp.web_stream_containers = Some(disc.streamed_containers);
        resp.web_logs_disabled = Some(disc.logs_disabled);
    }
}

fn alert_rule_to_response(rule: &AlertRule) -> AlertRuleResponse {
    AlertRuleResponse {
        id: rule.id.to_string(),
        user_id: rule.user_id.to_string(),
        cluster_id: rule.cluster_id.to_string(),
        metric_key: rule.metric_key.clone(),
        dimension_filter_json: rule.dimension_filter_json.clone(),
        comparator: rule.comparator.clone(),
        warn_enabled: rule.warn_enabled,
        warn_threshold: rule.warn_threshold,
        crit_enabled: rule.crit_enabled,
        crit_threshold: rule.crit_threshold,
        cooldown_seconds: rule.cooldown_seconds,
        channels_json: rule.channels_json.clone(),
        target_user_id: rule.target_user_id.map(|id| id.to_string()),
        group_id: rule.group_id.map(|id| id.to_string()),
        created_at: to_rfc3339(rule.created_at),
    }
}

/// VEZHA-120: THE select of every route that answers the incident object (the list, the by-id
/// read and the acknowledge answer; each appends its own `WHERE`). The `server_name` column is
/// the one name of the incident's server: its alias unless that is empty, else its name, and NULL
/// only when the server row does not exist. It used to be resolved three ways (the list: alias,
/// else hostname, else name, an empty alias kept as ""; the by-id read: alias unless empty, else
/// name; the acknowledge answer: never, `null`). `alert_eval.rs` names the server in its
/// notifications by the same rule. Read it with [`incident_response_from_row`], nothing else.
const INCIDENT_WITH_SERVER_NAME_SQL: &str = "SELECT incidents.*, \
     (SELECT COALESCE(NULLIF(s.alias, ''), s.name) FROM servers s \
      WHERE s.id = incidents.server_id) AS server_name \
     FROM incidents";

/// The incident object of a row of [`INCIDENT_WITH_SERVER_NAME_SQL`]: the one mapping of the
/// server field (`serverId` from the row, `serverName` from its `server_name` column).
fn incident_response_from_row(row: &tokio_postgres::Row) -> IncidentResponse {
    let mut response = incident_to_response(&incident_from_row(row));
    response.server_name = row.get("server_name");
    response
}

fn incident_to_response(incident: &Incident) -> IncidentResponse {
    IncidentResponse {
        id: incident.id.to_string(),
        cluster_id: incident.cluster_id.to_string(),
        server_id: incident.server_id.map(|id| id.to_string()),
        server_name: None,
        incident_type: incident.incident_type.clone(),
        severity: incident.severity.clone(),
        is_global: incident.is_global,
        started_at: incident.started_at.map(to_rfc3339),
        ended_at: incident.ended_at.map(to_rfc3339),
        metadata_json: incident.metadata_json.clone(),
        acknowledged_at: incident.acknowledged_at.map(to_rfc3339),
        acknowledged_by: incident.acknowledged_by.map(|id| id.to_string()),
        created_at: to_rfc3339(incident.created_at),
    }
}

fn notification_channel_to_response(channel: &NotificationChannel) -> NotificationChannelResponse {
    NotificationChannelResponse {
        id: channel.id.to_string(),
        user_id: channel.user_id.to_string(),
        channel_type: channel.channel_type.clone(),
        config_json: channel.config_json.clone(),
        display_name: channel.display_name.clone(),
        verified: channel.verified,
        created_at: to_rfc3339(channel.created_at),
    }
}

fn geo_block_to_response(block: &GeoBlock) -> GeoBlockResponse {
    GeoBlockResponse {
        id: block.id.to_string(),
        customer_id: block.customer_id.to_string(),
        level: block.level.clone(),
        code: block.code.clone(),
        created_at: to_rfc3339(block.created_at),
    }
}

fn global_geo_block_to_response(b: &GlobalGeoBlock) -> GlobalGeoBlockResponse {
    GlobalGeoBlockResponse {
        id: b.id.to_string(),
        level: b.level.clone(),
        code: b.code.clone(),
        block_type: b.block_type.clone(),
        created_at: to_rfc3339(b.created_at),
    }
}

fn global_geo_block_from_row(row: &tokio_postgres::Row) -> GlobalGeoBlock {
    GlobalGeoBlock {
        id: row.get("id"),
        level: row.get("level"),
        code: row.get("code"),
        block_type: row.get("block_type"),
        created_at: row.get("created_at"),
    }
}

fn load_geoip_reader() -> Option<Arc<maxminddb::Reader<Vec<u8>>>> {
    let path = env::var("GEOIP_DB_PATH").ok()?;
    load_geoip_reader_from(path)
}

fn load_geoip_reader_from(path: String) -> Option<Arc<maxminddb::Reader<Vec<u8>>>> {
    if path.is_empty() {
        return None;
    }
    match maxminddb::Reader::open_readfile(&path) {
        Ok(reader) => {
            info!(path = %path, "loaded GeoIP database");
            Some(Arc::new(reader))
        }
        Err(err) => {
            warn!(path = %path, error = %err, "failed to load GeoIP database");
            None
        }
    }
}

fn is_valid_global_block_type(bt: &str) -> bool {
    matches!(bt, "Ingress" | "Total")
}

fn admin_user_to_response(user: &User) -> AdminUserResponse {
    AdminUserResponse {
        id: user.id.to_string(),
        name: user.name.clone(),
        is_platform_admin: user.is_admin,
        license_level: user.license_level.clone(),
        created_at: to_rfc3339(user.created_at),
        platform_paused: user.platform_paused,
        ip_mismatch_policy: user.ip_mismatch_policy.clone(),
        blocked_at: user.blocked_at.map(to_rfc3339),
        deleted_at: user.deleted_at.map(to_rfc3339),
    }
}

fn user_license_to_response(user: &User) -> UserLicenseResponse {
    UserLicenseResponse {
        id: user.id.to_string(),
        email: user.email.clone(),
        name: user.name.clone(),
        is_platform_admin: user.is_admin,
        license_level: user.license_level.clone(),
        license_expires_at: user.license_expires_at.map(to_rfc3339),
        platform_paused: user.platform_paused,
        ip_mismatch_policy: user.ip_mismatch_policy.clone(),
        created_at: to_rfc3339(user.created_at),
        is_in_grace_period: false,
        effective_license_level: user.license_level.clone(),
        blocked_at: user.blocked_at.map(to_rfc3339),
    }
}

fn admin_server_summary_to_response(server: &Server) -> AdminServerSummaryResponse {
    AdminServerSummaryResponse {
        id: server.id.to_string(),
        name: server.name.clone(),
        hostname: server.hostname.clone(),
        os: server.os.clone(),
        last_seen_at: server.last_seen_at.map(to_rfc3339),
        active_license_level: None,
        active_license_id: None,
    }
}

fn to_rfc3339(timestamp: Timestamp) -> String {
    datetime::to_rfc3339(timestamp)
}

// ───── Live telemetry, services, containers, terminal, VNC, docker-exec ─────

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LiveTelemetryQuery {
    token: Option<String>,
    include_processes: Option<bool>,
    include_services: Option<bool>,
    include_containers: Option<bool>,
    include_web_stats: Option<bool>,
    include_stream_web: Option<bool>,
}

#[derive(Deserialize)]
struct StreamingTokenQuery {
    token: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TelemetryEventDto {
    seq: u64,
    timestamp: String,
    metrics: Vec<MetricPointDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    process_groups: Option<Vec<ProcessGroupDto>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    process_entries: Option<Vec<ProcessEntryDto>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    services: Option<Vec<ServiceInfoDto>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    containers: Option<Vec<ContainerInfoDto>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    web_stats: Option<Vec<WebStatsDto>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_web: Option<Vec<StreamWebDto>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StreamWebDto {
    server_type: String,
    container_key: String,
    container_name: String,
    format: String,
    requests_per_min: i64,
    status_2xx: i64,
    status_3xx: i64,
    status_4xx: i64,
    status_5xx: i64,
    error_rate_pct: f64,
    top_offenders: Vec<WebOffenderDto>,
    offender_count: i64,
    worst_error_rate_pct: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WebOffenderDto {
    ip: String,
    count_4xx: i64,
    count_5xx: i64,
    total: i64,
    error_rate_pct: f64,
    last_seen: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MetricPointDto {
    key: String,
    labels: HashMap<String, String>,
    value: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProcessGroupDto {
    group_kind: String,
    group_id: String,
    labels: HashMap<String, String>,
    metrics: Vec<MetricPointDto>,
    is_watched: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProcessEntryDto {
    pid: u32,
    ppid: u32,
    name: String,
    exe: String,
    cmdline: String,
    status: String,
    user: String,
    cpu_pct: f64,
    rss_mib: f64,
    virt_mib: f64,
    read_bytes_sec: f64,
    write_bytes_sec: f64,
    start_time: u64,
    iowait_ticks: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ServiceInfoDto {
    name: String,
    display_name: String,
    status: String,
    enabled: bool,
    description: String,
    is_agent: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ContainerInfoDto {
    container_id: String,
    name: String,
    image: String,
    state: String,
    status: String,
    created: i64,
    stack_name: String,
    service_name: String,
    ports: Vec<ContainerPortDto>,
    cpu_pct: f64,
    memory_mib: f64,
    memory_limit_mib: f64,
    health_status: String,
    read_kib_s: f64,
    write_kib_s: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ContainerPortDto {
    private_port: u32,
    public_port: u32,
    protocol: String,
    ip: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WebStatsDto {
    server_type: String,
    vhost: String,
    requests_per_min: i64,
    status_2xx: i64,
    status_3xx: i64,
    status_4xx: i64,
    status_5xx: i64,
    avg_response_time_ms: f64,
    bytes_sent: i64,
    top_by_count: Vec<WebTopUrlDto>,
    top_by_time: Vec<WebTopUrlDto>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WebTopUrlDto {
    path: String,
    count: i64,
    avg_time_ms: f64,
    bytes: i64,
    status: i32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CommandResultDto {
    success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    output: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Deserialize)]
struct ResizeCommand {
    action: String,
}

fn is_resize_json(data: &[u8]) -> bool {
    serde_json::from_slice::<ResizeCommand>(data)
        .map(|r| r.action == "resize")
        .unwrap_or(false)
}

// ───── SSE: Live Telemetry ─────

async fn stream_live_telemetry(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id)): ApiPath<(String, Uuid)>,
    Query(query): Query<LiveTelemetryQuery>,
) -> Result<Sse<impl futures_util::Stream<Item = Result<SseEvent, Infallible>>>, ApiError> {
    // VEZHA-22 (QA-4): the Origin first, as on the four WebSocket upgrades (a missing header,
    // a non-browser client, stays allowed; a foreign origin is a 403 before the credential is read).
    require_allowed_ws_origin(&state, &headers)?;
    let token = extract_streaming_token(&headers, &query.token)
        .ok_or_else(|| ApiError::unauthorized(0x000E0004, "missing token"))?;
    let auth = require_user_from_token(&state, token).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // Membership first (the answer of every server route), then, from the same ladder, whether
    // the caller's role may read full process command lines (VEZHA-215): see
    // `FULL_COMMAND_LINE_MIN_ROLE`.
    let sees_full_command_lines = caller_sees_full_command_lines(&state, server_id, &auth).await?;
    // VEZHA-22 (G): one of the user's `STREAM_MAX_PER_USER` slots, taken before anything is
    // registered; it rides in the response stream and is released when the stream is dropped.
    let stream_permit = state.abuse.acquire_stream(auth.user_id)?;
    let full_command_lines = Arc::new(AtomicBool::new(sees_full_command_lines));
    let hub = state.agent_hub.clone();
    let redis = state.redis_conn.clone();
    let incl_proc = query.include_processes.unwrap_or(false);
    let incl_svc = query.include_services.unwrap_or(false);
    let incl_ctr = query.include_containers.unwrap_or(false);
    let incl_ws = query.include_web_stats.unwrap_or(false);
    let incl_sw = query.include_stream_web.unwrap_or(false);

    // Register viewer presence for the on-demand collectors; the first viewer of a
    // feature makes the hub push the agent a config that switches it on, and the
    // last one leaving (the `ViewerGuard` below, dropped with the stream whatever
    // ends it: client disconnect, watchdog, or a response that is never polled)
    // switches it off again after a 5 s debounce. Stream Web and classic Web Stats
    // share the same agent-side collector switch (`CollectionFeature::WebStats`:
    // the agent runs the access-log tailer and the Stream Web collector behind it),
    // so `includeWebStats` and `includeStreamWeb` both register ONE "web_stats"
    // viewer (VEZHA-155; before it the hub did not know that name and ignored it).
    // The flags only decide whether the collector runs and which section is copied
    // into the event: who may read the stream is the membership check above, and
    // that is unchanged.
    let mut features: Vec<&'static str> = Vec::new();
    if incl_proc {
        features.push("processes");
    }
    if incl_svc {
        features.push("services");
    }
    if incl_ctr {
        features.push("containers");
    }
    if incl_ws || incl_sw {
        features.push("web_stats");
    }
    for &f in &features {
        hub.increment_viewers(server_id, f).await;
    }

    let s = telemetry_event_stream(
        hub.clone(),
        redis,
        server_id,
        TelemetrySections {
            processes: incl_proc,
            services: incl_svc,
            containers: incl_ctr,
            web_stats: incl_ws,
            stream_web: incl_sw,
        },
        full_command_lines.clone(),
        features,
        server_id,
    );
    // VEZHA-139: the stream is authorised once, here; the watchdog asks the membership
    // gate again every `WS_REAUTH_INTERVAL` (and the account status, as for the sockets).
    // When it decides the access is gone the stream simply ENDS (a plain close of the body,
    // no final event, as the WebSocket watchdog drops its socket without a close frame); the
    // viewer guard inside the stream is dropped with it. A tick that cannot get an answer
    // keeps the stream. A demotion does not end it (membership is all the stream needs), but
    // VEZHA-215: a stream that started with full command lines asks the role again at the
    // tick and drops to redacted lines when the caller is no longer an Admin (see
    // `SessionRecheck::ServerAccess`); a stream never goes the other way (a promotion shows at
    // the next stream).
    let user_id = auth.user_id;
    let watchdog = session_watchdog(
        state,
        user_id,
        SessionRecheck::ServerAccess {
            server_id,
            auth,
            full_command_lines: Some(full_command_lines),
        },
    );
    Ok(Sse::new(hold_permit(s.take_until(watchdog), stream_permit))
        .keep_alive(KeepAlive::default()))
}

/// The stream of an SSE response that keeps its [`abuse_limits::StreamPermit`] until the stream is
/// dropped (the client left, the watchdog ended it, or the response was never polled).
fn hold_permit<S>(
    stream: S,
    permit: abuse_limits::StreamPermit,
) -> impl futures_util::Stream<Item = S::Item>
where
    S: futures_util::Stream,
{
    stream.map(move |item| {
        let _held = &permit;
        item
    })
}

/// Guard that decrements viewer counts when dropped (SSE client disconnects).
struct ViewerGuard {
    hub: Arc<grpc_modes::AgentHub>,
    server_id: Uuid,
    features: Vec<&'static str>,
}

impl Drop for ViewerGuard {
    fn drop(&mut self) {
        let hub = self.hub.clone();
        let server_id = self.server_id;
        let features = self.features.clone();
        tokio::spawn(async move {
            for f in features {
                hub.decrement_viewers(server_id, f).await;
            }
        });
    }
}

/// The optional sections of a live-telemetry event the caller asked for (the `include*` query
/// flags).
#[derive(Clone, Copy)]
struct TelemetrySections {
    processes: bool,
    services: bool,
    containers: bool,
    web_stats: bool,
    stream_web: bool,
}

/// The role a caller needs to read the FULL command line of a host process on the
/// live-telemetry stream (VEZHA-215). A command line routinely carries credentials
/// (`--password=...`, tokens, connection strings), and the terminal, VNC, docker exec and
/// container-log routes already need Admin to reach the same kind of data, so the command
/// lines are held to that level: Owner, Admin and platform admin (rank <= 2, through the same
/// ladder as `verify_server_role`: grant holders count as Owner). Below it (Manager, Viewer) a
/// process still appears, with `cmdline` replaced by its executable path (see
/// `redacted_command_line`).
const FULL_COMMAND_LINE_MIN_ROLE: &str = "Admin";

/// Membership (an outsider gets the "No access to this server" answer of every server route,
/// an unknown server a 404), then whether the caller's effective role reaches
/// [`FULL_COMMAND_LINE_MIN_ROLE`]: `Ok(true)` for an Owner, an Admin, a platform admin and a
/// grant holder, `Ok(false)` for a Manager, a Viewer and a role the ladder does not know. The
/// same ladder, platform-admin and grant-holder rules as the container-logs gate
/// (`verify_server_container_logs_access`), asked through `server_role_allows_with` so that a
/// caller below the level is not refused but redacted.
async fn caller_sees_full_command_lines(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
) -> Result<bool, ApiError> {
    let (_cluster_id, allowed) = server_role_allows_with(
        state,
        server_id,
        auth,
        cluster_role_rank(FULL_COMMAND_LINE_MIN_ROLE),
        LookupFailure::Deny,
    )
    .await?;
    Ok(allowed)
}

fn telemetry_event_stream(
    hub: Arc<grpc_modes::AgentHub>,
    redis: Option<redis::aio::ConnectionManager>,
    server_id: Uuid,
    sections: TelemetrySections,
    full_command_lines: Arc<AtomicBool>,
    features: Vec<&'static str>,
    _viewer_server_id: Uuid,
) -> impl futures_util::Stream<Item = Result<SseEvent, Infallible>> {
    let guard = Arc::new(ViewerGuard {
        hub: hub.clone(),
        server_id,
        features,
    });
    stream::unfold(
        (hub, redis, guard, full_command_lines),
        move |(hub, redis, guard, full_command_lines)| async move {
            tokio::time::sleep(StdDuration::from_secs(1)).await;
            // read at every event: the watchdog tick may have lowered it (VEZHA-215)
            let full = full_command_lines.load(AtomicOrdering::SeqCst);
            let event = build_sse_event(&hub, &redis, server_id, sections, full).await;
            Some((Ok(event), (hub, redis, guard, full_command_lines)))
        },
    )
}

async fn build_sse_event(
    hub: &grpc_modes::AgentHub,
    redis: &Option<redis::aio::ConnectionManager>,
    server_id: Uuid,
    sections: TelemetrySections,
    full_command_lines: bool,
) -> SseEvent {
    let sample = if let Some(s) = hub.latest_telemetry(server_id).await {
        s
    } else if let Some(s) = read_telemetry_from_redis(redis, server_id).await {
        s
    } else {
        return SseEvent::default().comment("no data");
    };
    let dto = build_telemetry_dto(&sample, sections, full_command_lines);
    let json = serde_json::to_string(&dto).unwrap_or_default();
    SseEvent::default().data(json)
}

/// The longest the telemetry `GET` of [`read_telemetry_from_redis`] may take (VEZHA-33 D2
/// QA-fix). The `ConnectionManager` of the redis crate has no response timeout of its own, so a
/// Redis that accepts and never answers would hold the caller for ever. A timeout answers like
/// an error of the command: no sample.
const TELEMETRY_REDIS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

async fn read_telemetry_from_redis(
    redis: &Option<redis::aio::ConnectionManager>,
    server_id: Uuid,
) -> Option<proto::v1::TelemetrySample> {
    use prost::Message;
    let conn = redis.as_ref()?;
    let key = format!("vezha:telemetry:{server_id}");
    let mut conn = conn.clone();
    let bytes: Vec<u8> = tokio::time::timeout(
        TELEMETRY_REDIS_TIMEOUT,
        redis::cmd("GET").arg(&key).query_async(&mut conn),
    )
    .await
    .ok()?
    .ok()?;
    proto::v1::TelemetrySample::decode(&bytes[..]).ok()
}

/// The event of one caller. `sample` is the hub's single shared sample and is never touched:
/// `full_command_lines` decides, per caller, whether the process entries are copied as they
/// are or with the command line redacted (VEZHA-215).
fn build_telemetry_dto(
    sample: &proto::v1::TelemetrySample,
    sections: TelemetrySections,
    full_command_lines: bool,
) -> TelemetryEventDto {
    let TelemetrySections {
        processes: include_processes,
        services: include_services,
        containers: include_containers,
        web_stats: include_web_stats,
        stream_web: include_stream_web,
    } = sections;
    let ts = sample
        .timestamp
        .as_ref()
        .and_then(|t| datetime::from_unix(t.seconds, t.nanos as u32))
        .map(to_rfc3339)
        .unwrap_or_else(|| to_rfc3339(datetime::now()));
    TelemetryEventDto {
        seq: sample.seq,
        timestamp: ts,
        metrics: sample.metrics.iter().map(convert_metric_point).collect(),
        // VEZHA-152: like every other optional section, the process sections are in the event
        // only when the stream asked for them (`includeProcesses`); before, both keys were in
        // every event and carried the sample's process data whatever the flag said. When asked
        // for, an empty sample section is still an empty array (the key answers the flag, not
        // the data).
        process_groups: if include_processes {
            Some(
                sample
                    .process_groups
                    .iter()
                    .map(convert_process_group)
                    .collect(),
            )
        } else {
            None
        },
        process_entries: if include_processes {
            Some(
                sample
                    .process_entries
                    .iter()
                    .map(|p| convert_process_entry(p, full_command_lines))
                    .collect(),
            )
        } else {
            None
        },
        services: if include_services {
            Some(sample.services.iter().map(convert_service_info).collect())
        } else {
            None
        },
        containers: if include_containers {
            Some(
                sample
                    .containers
                    .iter()
                    .map(convert_container_info)
                    .collect(),
            )
        } else {
            None
        },
        web_stats: if include_web_stats && !sample.web_stats.is_empty() {
            Some(
                sample
                    .web_stats
                    .iter()
                    .map(convert_web_stats_entry)
                    .collect(),
            )
        } else {
            None
        },
        stream_web: if include_stream_web && !sample.stream_web.is_empty() {
            Some(
                sample
                    .stream_web
                    .iter()
                    .map(convert_stream_web_entry)
                    .collect(),
            )
        } else {
            None
        },
    }
}

fn convert_stream_web_entry(e: &proto::v1::StreamWebEntry) -> StreamWebDto {
    StreamWebDto {
        server_type: e.server_type.clone(),
        container_key: e.container_key.clone(),
        container_name: e.container_name.clone(),
        format: e.format.clone(),
        requests_per_min: e.requests_per_min,
        status_2xx: e.status_2xx,
        status_3xx: e.status_3xx,
        status_4xx: e.status_4xx,
        status_5xx: e.status_5xx,
        error_rate_pct: e.error_rate_pct,
        top_offenders: e.top_offenders.iter().map(convert_web_offender).collect(),
        offender_count: e.offender_count,
        worst_error_rate_pct: e.worst_error_rate_pct,
    }
}

fn convert_web_offender(o: &proto::v1::WebOffenderIp) -> WebOffenderDto {
    WebOffenderDto {
        ip: o.ip.clone(),
        count_4xx: o.count_4xx,
        count_5xx: o.count_5xx,
        total: o.total,
        error_rate_pct: o.error_rate_pct,
        last_seen: o
            .last_seen
            .as_ref()
            .and_then(|t| datetime::from_unix(t.seconds, t.nanos as u32))
            .map(to_rfc3339),
    }
}

fn convert_metric_point(p: &proto::v1::MetricPoint) -> MetricPointDto {
    MetricPointDto {
        key: p.metric_key.clone(),
        labels: p.labels.clone(),
        value: p.value,
    }
}

fn convert_process_group(g: &proto::v1::ProcessGroupSample) -> ProcessGroupDto {
    ProcessGroupDto {
        group_kind: process_group_kind_str(g.group_kind),
        group_id: g.group_id.clone(),
        labels: g.labels.clone(),
        metrics: g.metrics.iter().map(convert_metric_point).collect(),
        is_watched: g.is_watched,
    }
}

fn process_group_kind_str(kind: i32) -> String {
    match kind {
        1 => "Exe",
        2 => "SystemdUnit",
        3 => "Docker",
        4 => "Podman",
        _ => "Unknown",
    }
    .to_string()
}

/// What a caller below [`FULL_COMMAND_LINE_MIN_ROLE`] sees as the command line of a process
/// (VEZHA-215): the executable path, or the process name when the agent could not read one
/// (kernel threads, a process of another user). The arguments are the part that carries
/// secrets; the executable is what the process list, its search and the favourites match on
/// anyway (the agent's favourite match is by executable). Redacted, not dropped: the field
/// keeps its place and its meaning "something to show and to search".
fn redacted_command_line(p: &proto::v1::ProcessEntry) -> String {
    if p.exe.is_empty() {
        p.name.clone()
    } else {
        p.exe.clone()
    }
}

fn convert_process_entry(p: &proto::v1::ProcessEntry, full_command_line: bool) -> ProcessEntryDto {
    ProcessEntryDto {
        pid: p.pid,
        ppid: p.ppid,
        name: p.name.clone(),
        exe: p.exe.clone(),
        cmdline: if full_command_line {
            p.cmdline.clone()
        } else {
            redacted_command_line(p)
        },
        status: p.status.clone(),
        user: p.user.clone(),
        cpu_pct: p.cpu_pct,
        rss_mib: p.rss_mib,
        virt_mib: p.virt_mib,
        read_bytes_sec: p.read_bytes_sec,
        write_bytes_sec: p.write_bytes_sec,
        start_time: p.start_time,
        iowait_ticks: p.iowait_ticks,
    }
}

fn convert_service_info(s: &proto::v1::ServiceInfo) -> ServiceInfoDto {
    ServiceInfoDto {
        name: s.name.clone(),
        display_name: s.display_name.clone(),
        status: s.status.clone(),
        enabled: s.enabled,
        description: s.description.clone(),
        is_agent: s.is_agent,
    }
}

fn convert_container_info(c: &proto::v1::ContainerInfo) -> ContainerInfoDto {
    ContainerInfoDto {
        container_id: c.container_id.clone(),
        name: c.name.clone(),
        image: c.image.clone(),
        state: container_state_str(c.state),
        status: c.status.clone(),
        created: c.created,
        stack_name: c.stack_name.clone(),
        service_name: c.service_name.clone(),
        ports: c.ports.iter().map(convert_container_port).collect(),
        cpu_pct: c.cpu_pct,
        memory_mib: c.memory_mib,
        memory_limit_mib: c.memory_limit_mib,
        health_status: c.health_status.clone(),
        read_kib_s: c.read_kib_s,
        write_kib_s: c.write_kib_s,
    }
}

fn container_state_str(state: i32) -> String {
    match state {
        1 => "running",
        2 => "exited",
        3 => "paused",
        4 => "restarting",
        5 => "created",
        6 => "removing",
        7 => "dead",
        _ => "unknown",
    }
    .to_string()
}

fn convert_container_port(p: &proto::v1::ContainerPort) -> ContainerPortDto {
    ContainerPortDto {
        private_port: p.private_port,
        public_port: p.public_port,
        protocol: p.protocol.clone(),
        ip: p.ip.clone(),
    }
}

fn convert_web_stats_entry(e: &proto::v1::WebStatsEntry) -> WebStatsDto {
    WebStatsDto {
        server_type: e.server_type.clone(),
        vhost: e.vhost.clone(),
        requests_per_min: e.requests_per_min,
        status_2xx: e.status_2xx,
        status_3xx: e.status_3xx,
        status_4xx: e.status_4xx,
        status_5xx: e.status_5xx,
        avg_response_time_ms: e.avg_response_time_ms,
        bytes_sent: e.bytes_sent,
        top_by_count: e.top_by_count.iter().map(convert_web_top_url).collect(),
        top_by_time: e.top_by_time.iter().map(convert_web_top_url).collect(),
    }
}

fn convert_web_top_url(u: &proto::v1::WebTopUrl) -> WebTopUrlDto {
    WebTopUrlDto {
        path: u.path.clone(),
        count: u.count,
        avg_time_ms: u.avg_time_ms,
        bytes: u.bytes,
        status: u.status,
    }
}

// ───── Docker and service parameters (VEZHA-196) ─────
//
// The container id, the service name and `tail` come out of the URL (percent-decoded by the
// router) and are handed to the agent as command parameters. The agent builds the Docker API
// path `/containers/{id}/{action}` from the id and the `docker exec` command line from it, so a
// `/`, `?` or `#` in it adds a path segment or a query (`web/json?x=` reads the container's
// environment, `web/archive?path=/etc/hostname&x=` a file, `web/pause?x=` turns a restart into a
// pause) and a leading `-` is an option. These checks run AFTER the role and membership check of
// each route (a caller who may not use the route is still told 403 / 404, never what a valid id
// looks like) and BEFORE anything is sent to the agent, over the local stream or the NATS relay
// alike. The agent checks the container id again (`agent/src/process/docker_input.rs`): the two
// crates share no code, so the rule is written twice and both test the same table.

/// A container id or name outside `^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$` (Docker's own charset).
const ERR_INVALID_CONTAINER_ID: u64 = 0x00030027;
/// A service name outside the unit-name charset ([`is_valid_service_name`]).
const ERR_INVALID_SERVICE_NAME: u64 = 0x00030028;
/// A `tail` that is not a whole number from 0 to [`MAX_LOG_TAIL`].
const ERR_INVALID_LOG_TAIL: u64 = 0x00030029;

const MAX_CONTAINER_ID_LEN: usize = 128;
const MAX_SERVICE_NAME_LEN: usize = 256;
/// The most log lines one read may ask for: ten times the default of 1000, and what the UI asks
/// for is the default. The read comes back as ONE command result (one gRPC message, one JSON
/// body), so it has to stay bounded; a `u32::MAX` would ask the host for the whole log.
const MAX_LOG_TAIL: u32 = 10_000;
const DEFAULT_LOG_TAIL: u32 = 1000;

/// `^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`, byte by byte (no `$` that also matches before a
/// trailing newline, no Unicode classes). A 64-hex container id and a name both pass.
fn is_valid_container_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_CONTAINER_ID_LEN
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// `^[A-Za-z0-9_][A-Za-z0-9:_.@\\-]{0,255}$`: the characters of a systemd unit name
/// (`systemd.unit(5)`: ASCII letters, digits, `:`, `-`, `_`, `.`, `\` and `@` for an instance;
/// `getty@tty1.service`, `systemd-fsck@dev-disk-by\x2duuid-1234.service`) and of a launchd label
/// (`com.apple.metadata.mds`), without `/`, whitespace, `;`, `?`, `%`, `$`, quotes or control
/// characters, and not starting with `-` (an option of the tool that would be handed the name).
fn is_valid_service_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_SERVICE_NAME_LEN
        && (bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_')
        && bytes.iter().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'.' | b'@' | b'\\' | b'-')
        })
}

/// `tail` as the agent will be told it: a whole number written with ASCII digits only (no sign,
/// no space, no fraction, no exponent) from 0 to [`MAX_LOG_TAIL`]. `None` is a missing parameter
/// and means [`DEFAULT_LOG_TAIL`]; leading zeros are accepted and dropped.
fn parse_log_tail(raw: Option<&str>) -> Option<u32> {
    let Some(raw) = raw else {
        return Some(DEFAULT_LOG_TAIL);
    };
    if raw.is_empty() || raw.len() > 10 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u32>().ok().filter(|n| *n <= MAX_LOG_TAIL)
}

fn validate_container_id(id: &str) -> Result<(), ApiError> {
    if is_valid_container_id(id) {
        Ok(())
    } else {
        // The text names nothing the caller sent.
        Err(ApiError::bad_request(
            ERR_INVALID_CONTAINER_ID,
            "Invalid container id; use 1 to 128 letters, digits, '_', '.' or '-', starting with a letter or digit",
        ))
    }
}

fn validate_service_name(name: &str) -> Result<(), ApiError> {
    if is_valid_service_name(name) {
        Ok(())
    } else {
        Err(ApiError::bad_request(
            ERR_INVALID_SERVICE_NAME,
            "Invalid service name; use 1 to 256 letters, digits, ':', '_', '.', '@', '\\' or '-', starting with a letter, digit or '_'",
        ))
    }
}

fn validate_log_tail(raw: Option<&str>) -> Result<u32, ApiError> {
    parse_log_tail(raw).ok_or_else(|| {
        ApiError::bad_request(
            ERR_INVALID_LOG_TAIL,
            "Invalid tail; use a whole number from 0 to 10000",
        )
    })
}

// ───── Services REST ─────

async fn get_telemetry_sample(
    state: &AppState,
    server_id: Uuid,
) -> Option<proto::v1::TelemetrySample> {
    if let Some(s) = state.agent_hub.latest_telemetry(server_id).await {
        return Some(s);
    }
    read_telemetry_from_redis(&state.redis_conn, server_id).await
}

async fn list_services(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id)): ApiPath<(String, Uuid)>,
) -> Result<Json<Vec<ServiceInfoDto>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    verify_server_access(&state, server_id, &auth).await?;
    let sample = get_telemetry_sample(&state, server_id).await;
    let services = match sample {
        Some(s) => s.services.iter().map(convert_service_info).collect(),
        None => Vec::new(),
    };
    Ok(Json(services))
}

/// Service start / stop / restart is not implemented by the agent (VEZHA-198): the three routes
/// answer a fixed 501. Set to `false` when the agent implements it (with a unit-name whitelist).
const SERVICE_CONTROL_NOT_IMPLEMENTED: bool = true;

async fn control_service(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, service_name, action)): ApiPath<(
        String,
        Uuid,
        String,
        String,
    )>,
) -> Result<Json<CommandResultDto>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // Starting or stopping a service changes the host: Manager or higher (VEZHA-137).
    let cluster_id = verify_server_manager_access(&state, server_id, &auth).await?;
    // After the role (a caller below Manager is refused first) and before the name is used for
    // anything, even the comparison below (VEZHA-196).
    validate_service_name(&service_name)?;
    if is_agent_service(&state, server_id, &service_name).await {
        return Err(ApiError::forbidden(
            0x0003001F,
            "Cannot control agent service",
        ));
    }
    let (cmd_type, audit_action) = match action.as_str() {
        "start" => (10, "ServiceStart"),
        "stop" => (11, "ServiceStop"),
        "restart" => (1, "ServiceRestart"),
        _ => {
            return Err(ApiError::bad_request(
                0x00030020,
                "Invalid action; use start, stop, or restart",
            ));
        }
    };
    // The agent has no arm for commands 1 / 10 / 11 (agent/src/grpc/stream.rs falls through, no
    // CommandResult), so a call waited 30 s and answered 504. Answer at once, after the role
    // and input gates above (a Viewer still gets 403, an anonymous caller 401, a bad name or
    // action 400) and BEFORE anything is sent to the agent (VEZHA-198). To restore the agent
    // round trip once the agent implements service control: set the flag to false (the lines
    // below are the previous behaviour, kept).
    if SERVICE_CONTROL_NOT_IMPLEMENTED {
        let _ = (cmd_type, audit_action);
        return Err(ApiError::not_implemented(
            codes::ERR_SERVICE_CONTROL_NOT_IMPLEMENTED,
            "service control is not implemented by the agent",
        ));
    }
    let audited_name = audit_service_name(&service_name);
    let params = HashMap::from([("service_name".to_string(), service_name)]);
    let result = execute_agent_command(&state, server_id, cmd_type, params).await?;
    // One metadata-only row per allowed control the agent reported as done (VEZHA-142): the
    // service name and nothing else. Never for a refused caller or an unknown server (the gate
    // above returned), for the agent's own service (refused above), for an agent that failed
    // (`success: false`) or did not answer (`?` above: a 502, a 504 or an unparsable reply is
    // NOT recorded as an unknown outcome here, unlike the integrity writes: today's agent has no
    // arm for commands 1 / 10 / 11, so every call times out and a row would claim an action that
    // never ran; see TESTING.md, VEZHA-142).
    if result.0.success {
        audit_server_write(
            &state,
            &headers,
            cluster_id,
            &auth,
            server_id,
            audit_action,
            serde_json::json!({ "service_name": audited_name }),
        )
        .await;
    }
    Ok(result)
}

/// The service name as written to an audit row: at most `MAX_SERVICE_NAME_LEN` (256)
/// characters, whatever a caller sent (the name is charset-validated since VEZHA-196; the cap is
/// the second line of defence, like `audit_container_id`).
fn audit_service_name(name: &str) -> String {
    name.chars().take(MAX_SERVICE_NAME_LEN).collect()
}

async fn is_agent_service(state: &AppState, server_id: Uuid, name: &str) -> bool {
    let Some(sample) = get_telemetry_sample(state, server_id).await else {
        return false;
    };
    sample.services.iter().any(|s| s.name == name && s.is_agent)
}

// ───── Containers REST ─────

async fn list_containers(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id)): ApiPath<(String, Uuid)>,
) -> Result<Json<Vec<ContainerInfoDto>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    verify_server_access(&state, server_id, &auth).await?;
    let sample = get_telemetry_sample(&state, server_id).await;
    let containers = match sample {
        Some(s) => s.containers.iter().map(convert_container_info).collect(),
        None => Vec::new(),
    };
    Ok(Json(containers))
}

async fn control_container(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, container_id, action)): ApiPath<(
        String,
        Uuid,
        String,
        String,
    )>,
) -> Result<Json<CommandResultDto>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // Starting or stopping a container changes the host: Manager or higher (VEZHA-137).
    let cluster_id = verify_server_manager_access(&state, server_id, &auth).await?;
    // After the role, before the id goes anywhere near the agent's Docker API path (VEZHA-196).
    validate_container_id(&container_id)?;
    let (cmd_type, audit_action) = match action.as_str() {
        "start" => (12, "ContainerStart"),
        "stop" => (13, "ContainerStop"),
        "restart" => (14, "ContainerRestart"),
        _ => {
            return Err(ApiError::bad_request(
                0x00030021,
                "Invalid action; use start, stop, or restart",
            ));
        }
    };
    let audited_id = audit_container_id(&container_id);
    let params = HashMap::from([("container_id".to_string(), container_id)]);
    let result = execute_agent_command(&state, server_id, cmd_type, params).await?;
    // One metadata-only row per allowed control the agent reported as done (VEZHA-217, the
    // audit policy of VEZHA-142): never for a refused caller (the gate above returned) nor
    // when the agent failed (`success: false`, or no answer: `?` above).
    if result.0.success {
        audit_server_write(
            &state,
            &headers,
            cluster_id,
            &auth,
            server_id,
            audit_action,
            serde_json::json!({ "container_id": audited_id }),
        )
        .await;
    }
    Ok(result)
}

async fn get_container_logs(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, container_id)): ApiPath<(String, Uuid, String)>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<CommandResultDto>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // Container logs can carry credentials and personal data, and the terminal, VNC and
    // docker exec already need Admin to reach the same data: Admin or higher (VEZHA-141).
    // The role is decided before the container id is read, before any command is built and
    // before anything is sent to the agent (local stream or NATS relay alike).
    let cluster_id = verify_server_container_logs_access(&state, server_id, &auth).await?;
    // Then the id and `tail` (VEZHA-196): a Viewer or Manager never learns what a valid one
    // looks like. The agent is told `tail` as the plain number (leading zeros dropped).
    validate_container_id(&container_id)?;
    let tail = validate_log_tail(query.get("tail").map(String::as_str))?;
    let audited_id = audit_container_id(&container_id);
    let params = HashMap::from([
        ("container_id".to_string(), container_id),
        ("tail".to_string(), tail.to_string()),
    ]);
    let result = execute_agent_command(&state, server_id, 15, params).await?;
    // One metadata-only row per allowed read the agent answered (VEZHA-217, the audit policy
    // of VEZHA-142): the action, the container id (capped) and the tail as a number. NEVER
    // the log content, which commonly carries credentials. A refused caller returned above,
    // an agent that failed (`success: false`, or no answer: `?` above) writes nothing, and
    // `audit_server_write` only logs a failing insert, so the read is never failed by it.
    if result.0.success {
        audit_server_write(
            &state,
            &headers,
            cluster_id,
            &auth,
            server_id,
            "ContainerLogsRead",
            serde_json::json!({ "container_id": audited_id, "tail": tail }),
        )
        .await;
    }
    Ok(result)
}

/// The container id as written to an audit row: at most `MAX_CONTAINER_ID_LEN` (128)
/// characters, whatever a caller sent (the id is charset-validated since VEZHA-196, the cap
/// keeps a row small even if that validation is ever loosened).
fn audit_container_id(id: &str) -> String {
    id.chars().take(MAX_CONTAINER_ID_LEN).collect()
}

async fn prune_docker_images(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id)): ApiPath<(String, Uuid)>,
) -> Result<Json<CommandResultDto>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // Pruning images deletes data on the host: Manager or higher (VEZHA-137; whether
    // Manager should be allowed here at all is a product question).
    let cluster_id = verify_server_manager_access(&state, server_id, &auth).await?;
    let result = execute_agent_command(&state, server_id, 18, HashMap::new()).await?;
    // One metadata-only row per allowed prune the agent reported as done (VEZHA-217): no
    // parameters exist, so the metadata is empty. Nothing for a refused caller or an agent
    // that failed.
    if result.0.success {
        audit_server_write(
            &state,
            &headers,
            cluster_id,
            &auth,
            server_id,
            "DockerImagesPrune",
            serde_json::json!({}),
        )
        .await;
    }
    Ok(result)
}

// ───── Web forensic report (Total plan, background + chunked fetch) ─────
//
// Long-running scan: START kicks off a background job on the agent, STATUS
// polls progress, FETCH streams the finished JSON in base64 chunks so no
// single round-trip exceeds the default command budget, DELETE cleans up
// the on-disk temp file. Each endpoint is a thin proxy that forwards the
// agent's reply verbatim.

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ForensicStartRequest {
    #[serde(default)]
    days: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ForensicFetchQuery {
    #[serde(default)]
    offset: Option<u64>,
    #[serde(default)]
    max_bytes: Option<u32>,
}

async fn forensic_start(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id)): ApiPath<(String, Uuid)>,
    Json(body): Json<ForensicStartRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // A log scan of up to 30 days runs on the customer's host: Manager or higher
    // (VEZHA-104). The role is decided before the licence and before anything is sent.
    let cluster_id = verify_server_forensics_write_access(&state, server_id, &auth).await?;
    require_total_license(&state, server_id).await?;
    let days = body.days.unwrap_or(7).clamp(1, 30);
    let params = HashMap::from([("days".to_string(), days.to_string())]);
    run_agent_json_command_audited(
        &state,
        server_id,
        20,
        params,
        AuditedWrite {
            headers: &headers,
            cluster_id,
            auth: &auth,
            action: "ForensicReportStart",
            metadata: serde_json::json!({ "days": days }),
        },
    )
    .await
}

async fn forensic_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, report_id)): ApiPath<(String, Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // The report is a log analysis with client IPs and URLs: Manager or higher (VEZHA-216),
    // decided before the licence, the id and anything sent to the agent.
    verify_server_forensics_read_access(&state, server_id, &auth).await?;
    require_total_license(&state, server_id).await?;
    validate_report_id(&report_id)?;
    let params = HashMap::from([("report_id".to_string(), report_id)]);
    run_agent_json_command(&state, server_id, 21, params).await
}

async fn forensic_fetch(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, report_id)): ApiPath<(String, Uuid, String)>,
    Query(query): Query<ForensicFetchQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // The chunks ARE the report (client IPs and URLs): Manager or higher (VEZHA-216).
    verify_server_forensics_read_access(&state, server_id, &auth).await?;
    require_total_license(&state, server_id).await?;
    validate_report_id(&report_id)?;
    let offset = query.offset.unwrap_or(0);
    let max_bytes = query
        .max_bytes
        .unwrap_or(256 * 1024)
        .clamp(1, 2 * 1024 * 1024);
    let params = HashMap::from([
        ("report_id".to_string(), report_id),
        ("offset".to_string(), offset.to_string()),
        ("max_bytes".to_string(), max_bytes.to_string()),
    ]);
    run_agent_json_command(&state, server_id, 22, params).await
}

async fn forensic_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, report_id)): ApiPath<(String, Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    let cluster_id = verify_server_forensics_write_access(&state, server_id, &auth).await?;
    require_total_license(&state, server_id).await?;
    validate_report_id(&report_id)?;
    let params = HashMap::from([("report_id".to_string(), report_id.clone())]);
    run_agent_json_command_audited(
        &state,
        server_id,
        23,
        params,
        AuditedWrite {
            headers: &headers,
            cluster_id,
            auth: &auth,
            action: "ForensicReportDelete",
            metadata: serde_json::json!({ "report_id": report_id }),
        },
    )
    .await
}

// ───── Directory integrity (Total plan) ─────
//
// Thin proxies that forward to the agent. Same Total-plan gate as the
// forensic report; same START/STATUS/FETCH/DELETE lifecycle for diff
// reports so an arbitrarily large diff never blocks on a single command
// round-trip.

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IntegrityWatchBody {
    /// Absolute path on the agent host.
    path: String,
    /// Display name. Optional — agent defaults to path basename.
    #[serde(default)]
    name: Option<String>,
    /// Gitignore-style globs; empty list means match everything (default
    /// `["**"]` on the agent side).
    #[serde(default)]
    includes: Vec<String>,
    /// Gitignore-style globs to skip.
    #[serde(default)]
    excludes: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IntegrityDiffRequest {
    from_ts: String,
    to_ts: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IntegrityDiffFetchQuery {
    #[serde(default)]
    offset: Option<u64>,
    #[serde(default)]
    max_bytes: Option<u32>,
}

// ───── List + CRUD on watches ─────

async fn integrity_watch_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id)): ApiPath<(String, Uuid)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // Watch configuration (watched directories, globs): Manager or higher (VEZHA-216).
    verify_server_forensics_read_access(&state, server_id, &auth).await?;
    require_integrity_license(&state, server_id, &auth).await?;
    run_agent_json_command(&state, server_id, 34, HashMap::new()).await
}

async fn integrity_watch_create(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id)): ApiPath<(String, Uuid)>,
    Json(body): Json<IntegrityWatchBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // Every write of the integrity feature changes what runs on the host: Manager or
    // higher (VEZHA-104). The read routes stay membership-only.
    let cluster_id = verify_server_forensics_write_access(&state, server_id, &auth).await?;
    require_integrity_license(&state, server_id, &auth).await?;
    let params = build_watch_set_params(None, &body)?;
    run_agent_json_command_audited(
        &state,
        server_id,
        25,
        params,
        AuditedWrite {
            headers: &headers,
            cluster_id,
            auth: &auth,
            action: "IntegrityWatchCreate",
            metadata: serde_json::json!({ "path": body.path }),
        },
    )
    .await
}

async fn integrity_watch_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, watch_id)): ApiPath<(String, Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    verify_server_forensics_read_access(&state, server_id, &auth).await?;
    require_integrity_license(&state, server_id, &auth).await?;
    validate_report_id(&watch_id)?; // same char set as a report id
    let params = HashMap::from([("watch_id".to_string(), watch_id)]);
    run_agent_json_command(&state, server_id, 24, params).await
}

async fn integrity_watch_update(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, watch_id)): ApiPath<(String, Uuid, String)>,
    Json(body): Json<IntegrityWatchBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // An update can switch the monitoring off (excludes `**`): Admin or Owner (VEZHA-211).
    let cluster_id = verify_server_integrity_admin_access(&state, server_id, &auth).await?;
    require_integrity_license(&state, server_id, &auth).await?;
    validate_report_id(&watch_id)?;
    let params = build_watch_set_params(Some(&watch_id), &body)?;
    run_agent_json_command_audited(
        &state,
        server_id,
        25,
        params,
        AuditedWrite {
            headers: &headers,
            cluster_id,
            auth: &auth,
            action: "IntegrityWatchUpdate",
            metadata: serde_json::json!({ "watch_id": watch_id, "path": body.path }),
        },
    )
    .await
}

async fn integrity_watch_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, watch_id)): ApiPath<(String, Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // Deleting a watch removes its snapshots and baseline: Admin or Owner (VEZHA-211).
    let cluster_id = verify_server_integrity_admin_access(&state, server_id, &auth).await?;
    require_integrity_license(&state, server_id, &auth).await?;
    validate_report_id(&watch_id)?;
    let params = HashMap::from([("watch_id".to_string(), watch_id.clone())]);
    run_agent_json_command_audited(
        &state,
        server_id,
        26,
        params,
        AuditedWrite {
            headers: &headers,
            cluster_id,
            auth: &auth,
            action: "IntegrityWatchDelete",
            metadata: serde_json::json!({ "watch_id": watch_id }),
        },
    )
    .await
}

// ───── Per-watch lifecycle ─────

async fn integrity_reset_baseline(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, watch_id)): ApiPath<(String, Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // A reset wipes every snapshot taken so far: Admin or Owner (VEZHA-211).
    let cluster_id = verify_server_integrity_admin_access(&state, server_id, &auth).await?;
    require_integrity_license(&state, server_id, &auth).await?;
    validate_report_id(&watch_id)?;
    let params = HashMap::from([("watch_id".to_string(), watch_id.clone())]);
    run_agent_json_command_audited(
        &state,
        server_id,
        27,
        params,
        AuditedWrite {
            headers: &headers,
            cluster_id,
            auth: &auth,
            action: "IntegrityBaselineReset",
            metadata: serde_json::json!({ "watch_id": watch_id }),
        },
    )
    .await
}

async fn integrity_snapshot_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, watch_id)): ApiPath<(String, Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    verify_server_forensics_read_access(&state, server_id, &auth).await?;
    require_integrity_license(&state, server_id, &auth).await?;
    validate_report_id(&watch_id)?;
    let params = HashMap::from([("watch_id".to_string(), watch_id)]);
    run_agent_json_command(&state, server_id, 28, params).await
}

async fn integrity_snapshot_run_now(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, watch_id)): ApiPath<(String, Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    let cluster_id = verify_server_forensics_write_access(&state, server_id, &auth).await?;
    require_integrity_license(&state, server_id, &auth).await?;
    validate_report_id(&watch_id)?;
    let params = HashMap::from([("watch_id".to_string(), watch_id.clone())]);
    run_agent_json_command_audited(
        &state,
        server_id,
        33,
        params,
        AuditedWrite {
            headers: &headers,
            cluster_id,
            auth: &auth,
            action: "IntegritySnapshotRun",
            metadata: serde_json::json!({ "watch_id": watch_id }),
        },
    )
    .await
}

async fn integrity_diff_start(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, watch_id)): ApiPath<(String, Uuid, String)>,
    Json(body): Json<IntegrityDiffRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    let cluster_id = verify_server_forensics_write_access(&state, server_id, &auth).await?;
    require_integrity_license(&state, server_id, &auth).await?;
    validate_report_id(&watch_id)?;
    validate_snapshot_ts(&body.from_ts)?;
    validate_snapshot_ts(&body.to_ts)?;
    let audit = serde_json::json!({
        "watch_id": watch_id,
        "from_ts": body.from_ts,
        "to_ts": body.to_ts,
    });
    let params = HashMap::from([
        ("watch_id".to_string(), watch_id),
        ("from_ts".to_string(), body.from_ts),
        ("to_ts".to_string(), body.to_ts),
    ]);
    run_agent_json_command_audited(
        &state,
        server_id,
        29,
        params,
        AuditedWrite {
            headers: &headers,
            cluster_id,
            auth: &auth,
            action: "IntegrityDiffStart",
            metadata: audit,
        },
    )
    .await
}

async fn integrity_diff_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, watch_id, report_id)): ApiPath<(
        String,
        Uuid,
        String,
        String,
    )>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    verify_server_forensics_read_access(&state, server_id, &auth).await?;
    require_integrity_license(&state, server_id, &auth).await?;
    // the watch id is not sent to the agent, but it is checked like on the other watch routes
    // (VEZHA-128)
    validate_report_id(&watch_id)?;
    validate_report_id(&report_id)?;
    let params = HashMap::from([("report_id".to_string(), report_id)]);
    run_agent_json_command(&state, server_id, 30, params).await
}

async fn integrity_diff_fetch(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, watch_id, report_id)): ApiPath<(
        String,
        Uuid,
        String,
        String,
    )>,
    Query(query): Query<IntegrityDiffFetchQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // The chunks ARE the diff (paths, sizes and hashes of the watched files): Manager or
    // higher (VEZHA-216).
    verify_server_forensics_read_access(&state, server_id, &auth).await?;
    require_integrity_license(&state, server_id, &auth).await?;
    validate_report_id(&watch_id)?; // not sent to the agent, checked like the other watch routes (VEZHA-128)
    validate_report_id(&report_id)?;
    let offset = query.offset.unwrap_or(0);
    let max_bytes = query
        .max_bytes
        .unwrap_or(256 * 1024)
        .clamp(1, 2 * 1024 * 1024);
    let params = HashMap::from([
        ("report_id".to_string(), report_id),
        ("offset".to_string(), offset.to_string()),
        ("max_bytes".to_string(), max_bytes.to_string()),
    ]);
    run_agent_json_command(&state, server_id, 31, params).await
}

async fn integrity_diff_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, watch_id, report_id)): ApiPath<(
        String,
        Uuid,
        String,
        String,
    )>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    let cluster_id = verify_server_forensics_write_access(&state, server_id, &auth).await?;
    require_integrity_license(&state, server_id, &auth).await?;
    // not sent to the agent, but checked like the other watch routes (VEZHA-128)
    validate_report_id(&watch_id)?;
    validate_report_id(&report_id)?;
    let params = HashMap::from([("report_id".to_string(), report_id.clone())]);
    run_agent_json_command_audited(
        &state,
        server_id,
        32,
        params,
        AuditedWrite {
            headers: &headers,
            cluster_id,
            auth: &auth,
            action: "IntegrityDiffDelete",
            // the watch id of the path is validated (VEZHA-128) but never sent to the agent,
            // so it is not written either
            metadata: serde_json::json!({ "report_id": report_id }),
        },
    )
    .await
}

/// Shared upsert-params builder. The agent treats empty `watch_id` as
/// "create new with fresh UUID" and non-empty as "update that id".
/// Include/exclude patterns come as newline-joined strings so the
/// gRPC params map (string→string) carries them without the agent
/// parsing a nested JSON array.
fn build_watch_set_params(
    watch_id: Option<&str>,
    body: &IntegrityWatchBody,
) -> Result<HashMap<String, String>, ApiError> {
    validate_watch_path(&body.path)?;
    // the display name is stored and shown as one line (VEZHA-128 QA)
    if body
        .name
        .as_deref()
        .is_some_and(integrity_input::has_control_character)
    {
        return Err(ApiError::bad_request(
            ERR_WATCH_NAME_CONTROL_CHARACTER,
            "name contains a control character",
        ));
    }
    // a pattern is ONE pattern (VEZHA-128): the agent splits what it receives at every newline,
    // so a newline (or any other control character) inside one would make two
    for p in body.includes.iter().chain(body.excludes.iter()) {
        match integrity_input::pattern(p) {
            Ok(()) => {}
            Err(integrity_input::PatternRefusal::Nul) => {
                return Err(ApiError::bad_request(0x000D0046, "pattern contains NUL"));
            }
            Err(integrity_input::PatternRefusal::ControlCharacter) => {
                return Err(ApiError::bad_request(
                    ERR_PATTERN_CONTROL_CHARACTER,
                    "pattern contains a control character",
                ));
            }
        }
    }
    let mut params: HashMap<String, String> = HashMap::new();
    if let Some(id) = watch_id {
        params.insert("watch_id".to_string(), id.to_string());
    }
    params.insert("path".to_string(), body.path.clone());
    params.insert("name".to_string(), body.name.clone().unwrap_or_default());
    params.insert("includes".to_string(), body.includes.join("\n"));
    params.insert("excludes".to_string(), body.excludes.join("\n"));
    Ok(params)
}

/// Basic shape check on the watched directory path before we hand it to
/// the agent. Deeper validation (exists, readable, not root, ...) lives
/// in the agent — it's the only side that can actually see the FS.
fn validate_watch_path(path: &str) -> Result<(), ApiError> {
    if path.is_empty() {
        return Err(ApiError::bad_request(0x000D0040, "path must not be empty"));
    }
    if path.len() > 4096 {
        return Err(ApiError::bad_request(0x000D0041, "path too long"));
    }
    // NUL and newline always were refused; every other control character is too (VEZHA-128 QA):
    // the agent writes the path to its log lines and its store
    if integrity_input::has_control_character(path) {
        return Err(ApiError::bad_request(
            0x000D0042,
            "path contains illegal byte",
        ));
    }
    if !(path.starts_with('/') || (path.len() >= 3 && path.as_bytes()[1] == b':')) {
        return Err(ApiError::bad_request(0x000D0043, "path must be absolute"));
    }
    // the whole filesystem is no watch root, however it is spelled (VEZHA-128)
    if integrity_input::is_filesystem_root(path) {
        return Err(ApiError::bad_request(
            ERR_WATCH_ROOT_IS_FILESYSTEM_ROOT,
            "path must not be the filesystem root",
        ));
    }
    Ok(())
}

/// Code of the 400 for a watch path that is the filesystem root (VEZHA-128); the next free code
/// of the 0x000D family after `ERR_LICENSE_LEVEL_UNAVAILABLE`.
const ERR_WATCH_ROOT_IS_FILESYSTEM_ROOT: u64 = 0x000D0048;
/// Code of the 400 for a pattern holding a control character other than NUL (VEZHA-128).
const ERR_PATTERN_CONTROL_CHARACTER: u64 = 0x000D0049;
/// Code of the 400 for a watch display name holding a control character (VEZHA-128 QA).
const ERR_WATCH_NAME_CONTROL_CHARACTER: u64 = 0x000D004A;

/// Snapshot timestamps are either the literal `"baseline"` or an ISO-8601
/// basic-UTC stamp like `20260422T040000Z`, exactly as the agent writes it
/// (`integrity_input::snapshot_stamp`, VEZHA-128). Reject anything else before
/// forwarding to the agent.
fn validate_snapshot_ts(ts: &str) -> Result<(), ApiError> {
    match integrity_input::snapshot_stamp(ts) {
        Ok(()) => Ok(()),
        Err(integrity_input::StampRefusal::WrongLength) => Err(ApiError::bad_request(
            0x000D0044,
            "invalid snapshot timestamp",
        )),
        Err(integrity_input::StampRefusal::NotCanonical) => Err(ApiError::bad_request(
            0x000D0045,
            "invalid snapshot timestamp",
        )),
    }
}

/// Guard against path-ish or otherwise malicious report IDs before we ship
/// them down to the agent. Real IDs come from `Uuid::new_v4().to_string()`.
fn validate_report_id(s: &str) -> Result<(), ApiError> {
    if s.is_empty() || s.len() > 64 {
        return Err(ApiError::bad_request(0x000D0035, "invalid report_id"));
    }
    if !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(ApiError::bad_request(0x000D0036, "invalid report_id"));
    }
    Ok(())
}

/// Code of the 503 `require_total_license` answers when it cannot read the license level
/// (VEZHA-214); the next free code of the 0x000D family.
const ERR_LICENSE_LEVEL_UNAVAILABLE: u64 = 0x000D0047;

/// The Total gate of the WEB FORENSICS routes: the text names the web log feature. A platform
/// admin is NOT exempt here (pinned by `forensic_start_as_a_platform_admin_still_needs_the_total_licence`).
async fn require_total_license(state: &AppState, server_id: Uuid) -> Result<(), ApiError> {
    require_total_license_or_refuse(
        state,
        server_id,
        "Web log forensics requires the Total license",
    )
    .await
}

/// Refusal text of the integrity routes' licence gate (VEZHA-129). The code stays `0x000D0032`
/// (the licence-required code, shared with the forensics gate); only the text names the feature.
const INTEGRITY_LICENSE_REFUSAL: &str = "Directory integrity monitoring requires the Total license";

/// The Total gate of the DIRECTORY INTEGRITY routes (VEZHA-129; before it they used
/// `require_total_license` and answered with the web forensics text). Same licence check, its own
/// text, and a platform admin is exempt exactly as on the other routes that carry an admin
/// override (`auth.is_admin`, as in `require_license_of_cluster_owner_db`): the licence is then
/// not even read. ORCHESTRATOR DEFAULT pending an owner veto (TESTING.md, VEZHA-129): to revert,
/// call `require_total_license` (the forensics gate) in the twelve integrity handlers instead.
async fn require_integrity_license(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
) -> Result<(), ApiError> {
    if auth.is_admin {
        return Ok(());
    }
    require_total_license_or_refuse(state, server_id, INTEGRITY_LICENSE_REFUSAL).await
}

async fn require_total_license_or_refuse(
    state: &AppState,
    server_id: Uuid,
    refusal: &'static str,
) -> Result<(), ApiError> {
    let Some(ref pool) = state.business_db else {
        // In-memory store is used in dev/tests only; skip enforcement.
        return Ok(());
    };
    let client_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*client_guard;
    // "no active license" is Free; a lookup that FAILED is not (VEZHA-214): it answers the 503 of
    // the outage contract, not a 403 that tells a licensed user the license is missing
    let level = match try_effective_license_level(client, server_id).await {
        Ok(level) => level.unwrap_or_else(|| "Free".to_string()),
        Err(err) => {
            warn!(%server_id, error = %err, "license level lookup failed; answering 503");
            return Err(ApiError::service_unavailable(
                ERR_LICENSE_LEVEL_UNAVAILABLE,
                "license level temporarily unavailable",
            ));
        }
    };
    if level == "Total" {
        Ok(())
    } else {
        Err(ApiError::forbidden(0x000D0032, refusal))
    }
}

/// Runs an agent command whose `output` field contains a JSON document,
/// parses it, and returns it verbatim to the caller. Used by forensic scans.
async fn run_agent_json_command(
    state: &AppState,
    server_id: Uuid,
    cmd_type: i32,
    params: HashMap<String, String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Json(result) = execute_agent_command(state, server_id, cmd_type, params).await?;
    if !result.success {
        return Err(ApiError::internal(
            0x000D0033,
            result
                .error
                .unwrap_or_else(|| "agent command failed".into()),
        ));
    }
    let raw = result.output.unwrap_or_else(|| "{}".into());
    // the agent's answer did not come back intact (it is not the JSON document the route
    // proxies): a transport failure like the rest (502), not a failure of this backend (VEZHA-151
    // fix batch; it was a 500)
    let parsed: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| agent_transport_error(0x000D0034, format!("invalid agent JSON: {e}")))?;
    Ok(Json(parsed))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UpgradeAgentResponse {
    accepted: bool,
    target_version: String,
    download_url: String,
    expected_sha256: String,
    file_size: u64,
}

/// POST /api/clusters/{cluster_id}/servers/{server_id}/upgrade
///
/// Fires a COMMAND_TYPE_UPGRADE_AGENT (= 19) at the agent. The agent will
/// download the new binary from `download_url`, verify its SHA256 against
/// `expected_sha256`, swap it in place of the running binary, and exit so
/// the service manager (systemd / launchd / Windows SCM) restarts it.
///
/// The endpoint returns 202 Accepted as soon as the command has been
/// dispatched; it does not wait for the agent to complete the upgrade.
async fn upgrade_agent(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((cluster_id, server_id)): ApiPath<(String, Uuid)>,
) -> Result<(StatusCode, Json<UpgradeAgentResponse>), ApiError> {
    let auth = require_user(&headers, &state).await?;
    let server_id = server_id;

    // Load server (need os + arch to pick the right binary).
    let server = {
        let pool = state
            .business_db
            .as_ref()
            .ok_or_else(ApiError::pool_unavailable)?;
        let client_guard = pool.get().await?;
        let client: &tokio_postgres::Client = &*client_guard;
        require_server_cluster_admin_db(client, Some(&cluster_id), server_id, &auth).await?;
        let row_opt = client
            .query_opt("SELECT * FROM servers WHERE id = $1", &[&server_id])
            .await
            .map_err(|e| db_error("failed to load server", e))?;
        match row_opt {
            Some(row) => server_from_row(&row),
            None => return Err(ApiError::not_found(0x000D0001, "server not found")),
        }
    };

    let filename = agent_binary_filename_for(
        server.os.as_deref().unwrap_or(""),
        server.arch.as_deref().unwrap_or(""),
    )
    .ok_or_else(|| {
        ApiError::bad_request(
            0x000D0005,
            format!(
                "no agent binary available for os={} arch={}",
                server.os.as_deref().unwrap_or("unknown"),
                server.arch.as_deref().unwrap_or("unknown")
            ),
        )
    })?;

    let (sha, size) = state
        .agent_binary_checksums
        .get(filename)
        .cloned()
        .ok_or_else(|| {
            ApiError::service_unavailable(
                ERR_AGENT_BINARY_NOT_INSTALLED,
                format!("agent binary {filename} is not installed on the server"),
            )
        })?;

    // The download URL comes from the server's own configuration, never from a request header
    // (VEZHA-225): the agent GETs whatever URL it is handed.
    let base = upgrade_download_base(&state, &headers)?;
    let download_url = format!("{base}/api/downloads/{filename}");

    let mut params: HashMap<String, String> = HashMap::new();
    params.insert("download_url".to_string(), download_url.clone());
    params.insert("expected_sha256".to_string(), sha.clone());
    // The size the agent bounds its download with (an older agent ignores the parameter).
    params.insert("expected_size".to_string(), size.to_string());
    params.insert(
        "target_version".to_string(),
        LATEST_AGENT_VERSION.to_string(),
    );

    // TASK-040-B — sidecar Ed25519 signature over the SHA256 bytes.
    // The release pipeline (or the operator manually) signs each
    // agent binary's hash with the private key matching the agent's
    // embedded SIGNING_PUBKEY_HEX, and stores the base64 signature
    // at `${filename}.sig` next to the binary, in the configured agent binary directory
    // (`/app/downloads` in the image).
    // If the .sig file is absent we send an empty string and let
    // the agent's policy decide (it'll refuse the upgrade if its
    // pubkey is set, or proceed legacy-mode if it isn't).
    let sig_path = state.agent_binary_dir.join(format!("{filename}.sig"));
    let signature_b64 = match tokio::fs::read_to_string(&sig_path).await {
        Ok(s) => s.trim().to_string(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            warn!(path = %sig_path.display(), error = %e, "agent signature sidecar unreadable; upgrading without a signature");
            String::new()
        }
    };
    params.insert("signature_b64".to_string(), signature_b64);

    // Fire the command — don't wait for a result. After the upgrade, the
    // agent will exit and reconnect with the new version.
    // Try direct hub first, then NATS relay (agent may be on ingress, not business-api).
    // The transport answers are those of `execute_agent_command` (VEZHA-151): the same status,
    // code and text for no agent (502 `0x000D0011`), a hub that cannot send (`hub_command_error`)
    // and a failed NATS publish (502 `0x000D000B`); the upgrade had its own `0x000D0010`,
    // `0x000D000F` and a 500 `0x000D0007` for the same three.
    if state.agent_hub.is_online(server_id).await {
        state
            .agent_hub
            .fire_command(server_id, 19, params)
            .await
            .map_err(hub_command_error)?;
    } else if let Some(ref nats) = state.nats_client {
        let payload = serde_json::json!({
            "command_type": 19,
            "params": params,
        });
        let bytes = serde_json::to_vec(&payload).unwrap_or_default();
        let subject = format!("vezha.cmd.{server_id}");
        nats_auth::publish(nats, subject, bytes)
            .await
            .map_err(|e| {
                agent_transport_error(
                    codes::ERR_AGENT_RELAY_PUBLISH_FAILED,
                    format!("NATS publish: {e}"),
                )
            })?;
    } else {
        return Err(agent_transport_error(
            codes::ERR_AGENT_NOT_CONNECTED,
            "Agent not connected",
        ));
    }

    Ok((
        StatusCode::ACCEPTED,
        Json(UpgradeAgentResponse {
            accepted: true,
            target_version: LATEST_AGENT_VERSION.to_string(),
            download_url,
            expected_sha256: sha,
            file_size: size,
        }),
    ))
}

/// Pick the correct agent binary filename for the given reported os/arch.
fn agent_binary_filename_for(os: &str, arch: &str) -> Option<&'static str> {
    let os_l = os.to_ascii_lowercase();
    let arch_l = arch.to_ascii_lowercase();
    match os_l.as_str() {
        "linux" => Some("vezha-agent-linux-musl-x86_64"),
        "macos" | "darwin" => {
            if arch_l.contains("aarch64") || arch_l.contains("arm64") {
                Some("vezha-agent-macos-aarch64")
            } else {
                Some("vezha-agent-macos-x86_64")
            }
        }
        "windows" => Some("vezha-agent-windows-x86_64.exe"),
        _ => None,
    }
}

/// The code of the refusal when no public base URL is configured.
const ERR_UPGRADE_BASE_URL_UNSET: u64 = 0x000D0016;

/// The code of the 503 an upgrade answers when the agent binary for the server's os and arch is
/// not installed in the agent binary directory (VEZHA-74; it was a 500 `0x000D0006`). A
/// deployment state an operator fixes, not a fault of the request or of the server's code.
const ERR_AGENT_BINARY_NOT_INSTALLED: u64 = 0x000D0017;

/// The base URL (`https://app.vezha.io`) of the download an upgrade command hands the agent:
/// `PUBLIC_BASE_URL`. Without it the upgrade is refused with a 503 that names the setting; only
/// with `INSECURE_DEV_UPGRADE_URL_FROM_HEADERS` (development, dropped under `PRODUCTION`) does
/// the old behaviour stay, the URL built from the request's headers.
fn upgrade_download_base(state: &AppState, headers: &HeaderMap) -> Result<String, ApiError> {
    if let Some(base) = &state.public_base_url {
        return Ok(base.clone());
    }
    if state.dev_upgrade_url_from_headers {
        return Ok(external_base_url_from_headers(headers));
    }
    Err(ApiError {
        status: StatusCode::SERVICE_UNAVAILABLE,
        code: ERR_UPGRADE_BASE_URL_UNSET,
        message: "agent upgrade is not available: the server has no PUBLIC_BASE_URL configured"
            .into(),
        retry_after: None,
    })
}

/// Derive the base URL from the incoming request headers (X-Forwarded-Host/Proto, then Host).
/// CLIENT INPUT: only [`upgrade_download_base`] may call it, and only behind the development
/// flag (VEZHA-225).
fn external_base_url_from_headers(headers: &HeaderMap) -> String {
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(',').next().unwrap_or(s).trim().to_string())
        .unwrap_or_else(|| "https".to_string());
    let host = headers
        .get("x-forwarded-host")
        .and_then(|v| v.to_str().ok())
        .or_else(|| headers.get(header::HOST).and_then(|v| v.to_str().ok()))
        .map(|s| s.split(',').next().unwrap_or(s).trim().to_string())
        .unwrap_or_else(|| "localhost".to_string());
    format!("{proto}://{host}")
}

async fn execute_agent_command(
    state: &AppState,
    server_id: Uuid,
    cmd_type: i32,
    params: HashMap<String, String>,
) -> Result<Json<CommandResultDto>, ApiError> {
    if state.agent_hub.is_online(server_id).await {
        return execute_agent_command_local(state, server_id, cmd_type, params).await;
    }
    if let Some(nats) = &state.nats_client {
        return execute_command_via_nats(nats, server_id, cmd_type, params).await;
    }
    Err(agent_transport_error(
        codes::ERR_AGENT_NOT_CONNECTED,
        "Agent not connected",
    ))
}

async fn execute_agent_command_local(
    state: &AppState,
    server_id: Uuid,
    cmd_type: i32,
    params: HashMap<String, String>,
) -> Result<Json<CommandResultDto>, ApiError> {
    let result = state
        .agent_hub
        .send_command(server_id, cmd_type, params)
        .await;
    match result {
        Ok(r) => Ok(Json(CommandResultDto {
            success: r.success,
            output: if r.output.is_empty() {
                None
            } else {
                Some(r.output)
            },
            error: if r.error.is_empty() {
                None
            } else {
                Some(r.error)
            },
        })),
        Err(e) => Err(hub_command_error(e)),
    }
}

/// The answer for an error of the agent hub while a command is sent or awaited (VEZHA-151): a
/// TRANSPORT failure, the same on every route that reaches an agent. The agent is not connected
/// (502 `0x000D0012`), the 30 s wait ended (504 `0x000D0013`), or the way to the agent or back
/// broke (502 `0x000D0008`: the send failed, or the hub dropped the waiter; it was a 500 before
/// VEZHA-151, the NATS relay already answered its lost reply as a 502). The code and the text
/// are untouched, so the VEZHA-211 outcome classifier (`unknown_outcome_reason`, it reads the
/// code and the text) is unaffected.
fn hub_command_error(e: String) -> ApiError {
    let kind = grpc_modes::HubErrorKind::classify(&e);
    hub_error_answer(kind, e, codes::ERR_AGENT_COMMAND_TIMED_OUT)
}

/// The answer for a hub error of the kind `kind` with the text `message`: the local hub's
/// (`hub_command_error`, the 30 s wait is `0x000D0013`) and the ingress node's, which reaches the
/// business node through the NATS relay as `transport_error` (`parse_nats_command_reply`, the wait
/// is `0x000D0015` there, the code of the relay's own wait). One mapping, so a hub failure is
/// the same answer whether the agent is on this node or behind the relay. The text is the hub's,
/// untouched: the VEZHA-211 classifier (`unknown_outcome_reason`) reads code and text.
fn hub_error_answer(
    kind: grpc_modes::HubErrorKind,
    message: String,
    timeout_code: u64,
) -> ApiError {
    use grpc_modes::HubErrorKind;
    match kind {
        HubErrorKind::NotConnected => {
            agent_transport_error(codes::ERR_AGENT_HUB_NOT_CONNECTED, message)
        }
        HubErrorKind::TimedOut => ApiError::gateway_timeout(timeout_code, message),
        HubErrorKind::SendFailed | HubErrorKind::WaiterDropped | HubErrorKind::Other => {
            agent_transport_error(codes::ERR_AGENT_SEND_FAILED, message)
        }
    }
}

/// A transport failure toward an agent (VEZHA-151): 502, with the code and the text of the call
/// site. Never a 500: the backend itself did not fail, the way to the agent did.
fn agent_transport_error(code: u64, message: impl Into<String>) -> ApiError {
    ApiError::bad_gateway(code, message)
}

async fn execute_command_via_nats(
    nats: &async_nats::Client,
    server_id: Uuid,
    cmd_type: i32,
    params: HashMap<String, String>,
) -> Result<Json<CommandResultDto>, ApiError> {
    let inbox = nats.new_inbox();
    let mut sub = nats.subscribe(inbox.clone()).await.map_err(|e| {
        agent_transport_error(
            codes::ERR_AGENT_RELAY_SUBSCRIBE_FAILED,
            format!("NATS subscribe: {e}"),
        )
    })?;

    // Use a closure so that early-return errors still unsubscribe.
    let result = async {
        nats.flush().await.map_err(|e| {
            agent_transport_error(
                codes::ERR_AGENT_RELAY_FLUSH_FAILED,
                format!("NATS flush: {e}"),
            )
        })?;
        let payload = serde_json::json!({
            "command_type": cmd_type,
            "params": params,
        });
        let bytes = serde_json::to_vec(&payload).unwrap_or_default();
        let subject = format!("vezha.cmd.{server_id}");
        nats_auth::publish_with_reply(nats, subject, inbox, bytes)
            .await
            .map_err(|e| {
                agent_transport_error(
                    codes::ERR_AGENT_RELAY_PUBLISH_FAILED,
                    format!("NATS publish: {e}"),
                )
            })?;
        let deadline = tokio::time::Instant::now() + StdDuration::from_secs(30);
        loop {
            let result = tokio::time::timeout_at(deadline, sub.next()).await;
            break match result {
                Ok(Some(msg)) => {
                    // VEZHA-151 fix batch: nobody listens on `vezha.cmd.{id}` (no node holds this
                    // agent): the server answers the request itself with a status message (503,
                    // no payload, "no responders"). It is not an agent's answer and is not signed,
                    // so it is read BEFORE `nats_auth::open`, which would drop it and leave the
                    // wait to run its 30 s out. The agent is not connected, at once.
                    if is_no_responders(&msg) {
                        break Err(agent_transport_error(
                            codes::ERR_AGENT_NOT_CONNECTED,
                            "Agent not connected",
                        ));
                    }
                    // VEZHA-210: only a reply that verifies is the agent's answer; a forged or
                    // unsigned one is dropped (one bounded warn) and the wait goes on, so a
                    // stranger on the inbox cannot cut the real answer short
                    match nats_auth::open(msg.subject.as_str(), &msg.payload) {
                        Some(payload) => parse_nats_command_reply(payload),
                        None => continue,
                    }
                }
                // the reply subscription closed after the publish: the command may have run, the
                // answer is lost (not "not connected": that is `0x000D0011` / `0x000D0012`)
                Ok(None) => Err(agent_transport_error(
                    codes::ERR_AGENT_RELAY_REPLY_LOST,
                    "Agent reply lost",
                )),
                Err(_) => Err(ApiError::gateway_timeout(
                    codes::ERR_AGENT_RELAY_TIMED_OUT,
                    "Command timed out",
                )),
            };
        }
    }
    .await;

    let _ = sub.unsubscribe().await;
    result
}

/// Whether `msg` is the server's "no responders" status (503 with no payload) for a request
/// nobody is subscribed to.
fn is_no_responders(msg: &async_nats::Message) -> bool {
    msg.status.is_some_and(|status| status.as_u16() == 503) && msg.payload.is_empty()
}

fn parse_nats_command_reply(data: &[u8]) -> Result<Json<CommandResultDto>, ApiError> {
    #[derive(Deserialize)]
    struct R {
        success: bool,
        output: String,
        error: String,
        /// VEZHA-151 fix batch: set by an ingress node when the hub failed to carry the command
        /// (`grpc_modes::command_reply_json`); an older ingress node does not send it, and its
        /// `success: false` stays a domain failure.
        #[serde(default)]
        transport_error: Option<String>,
    }
    let r: R = serde_json::from_slice(data).map_err(|e| {
        // never `{e}` itself: a serde type error quotes the offending VALUE of the reply
        // (`invalid type: string "..."`), and the answer goes to the HTTP caller
        agent_transport_error(
            0x00FF000D,
            format!(
                "bad NATS result: invalid reply ({:?} error at line {} column {})",
                e.classify(),
                e.line(),
                e.column()
            ),
        )
    })?;
    if let Some(word) = r.transport_error {
        // the same answers as the local hub's errors; the lost reply keeps the hub's text, which
        // the audit classifier reads, whatever the sender put in `error`
        let kind = grpc_modes::HubErrorKind::from_wire(&word);
        let message = if kind == grpc_modes::HubErrorKind::WaiterDropped {
            grpc_modes::COMMAND_WAITER_DROPPED.to_string()
        } else if r.error.is_empty() {
            word
        } else {
            r.error
        };
        return Err(hub_error_answer(
            kind,
            message,
            codes::ERR_AGENT_RELAY_TIMED_OUT,
        ));
    }
    Ok(Json(CommandResultDto {
        success: r.success,
        output: if r.output.is_empty() {
            None
        } else {
            Some(r.output)
        },
        error: if r.error.is_empty() {
            None
        } else {
            Some(r.error)
        },
    }))
}

/// `ERR_REMOTE_SESSION_GATE_UNAVAILABLE` (`codes.rs`) is the code of the 503 the remote-session
/// gate answers when it cannot read the server's paused flag or its licence (VEZHA-146): the gate
/// fails closed, it never opens a session on a guess.
use codes::ERR_REMOTE_SESSION_GATE_UNAVAILABLE;

/// The gate of the three remote-control sessions (terminal, VNC, docker exec; VEZHA-146, an
/// orchestrator default pending owner veto, see TESTING.md): the server must not be paused by the
/// platform (403 `0x000B000F`) and its effective licence must be in force (403 `0x000B0010`: no
/// active licence is the Free level, which has no remote control). It runs after the role gate
/// and the input checks and BEFORE the upgrade, so a refused attempt starts nothing, registers
/// nothing and writes no audit open row. Decided by the same resolver as the agent handshake
/// (`try_effective_license_level`) and the stored `servers.platform_paused`; a lookup that FAILS
/// is a 503 (`ERR_REMOTE_SESSION_GATE_UNAVAILABLE`), never an open session. No account is exempt
/// (a platform admin passes the role gate as before, not this one: the Total gate of the
/// forensics routes has no exemption either). With no business database the gate answers the
/// pool's 503 (`pool_unavailable`): the in-memory store no longer holds servers (VEZHA-33 D2).
async fn require_remote_session_allowed(state: &AppState, server_id: Uuid) -> Result<(), ApiError> {
    // No business database: the gate answers the pool's 503 (VEZHA-33 D2: there is no in-memory
    // copy of the server to read the paused flag from).
    let pool = state
        .business_db
        .as_ref()
        .ok_or_else(ApiError::pool_unavailable)?;
    let client_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*client_guard;
    let unavailable = || {
        ApiError::service_unavailable(
            ERR_REMOTE_SESSION_GATE_UNAVAILABLE,
            "remote-control availability temporarily unavailable",
        )
    };
    let paused = match client
        .query_opt(
            "SELECT platform_paused FROM servers WHERE id = $1",
            &[&server_id],
        )
        .await
    {
        Ok(Some(row)) => row.get::<_, bool>("platform_paused"),
        Ok(None) => {
            return Err(ApiError::not_found(
                codes::ERR_SERVER_NOT_FOUND,
                "Server not found",
            ));
        }
        Err(err) => {
            warn!(%server_id, error = %error_chain(&err), "paused lookup failed; answering 503");
            return Err(unavailable());
        }
    };
    if paused {
        return Err(ApiError::forbidden(
            codes::ERR_REMOTE_SESSION_SERVER_PAUSED,
            "Remote-control sessions are not available on a paused server",
        ));
    }
    match try_effective_license_level(client, server_id).await {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err(ApiError::forbidden(
            codes::ERR_REMOTE_SESSION_NO_LICENCE,
            "An active license is required for remote-control sessions on this server",
        )),
        Err(err) => {
            warn!(%server_id, error = %error_chain(&err), "license lookup failed; answering 503");
            Err(unavailable())
        }
    }
}

// ───── WebSocket: Terminal ─────

async fn ws_terminal(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id)): ApiPath<(String, Uuid)>,
    Query(query): Query<StreamingTokenQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    // VEZHA-144: the Origin first, before the credential is read (one check, four upgrade routes).
    require_allowed_ws_origin(&state, &headers)?;
    let token = extract_streaming_token(&headers, &query.token)
        .ok_or_else(|| ApiError::unauthorized(0x000B0001, "missing token"))?;
    let auth = require_user_from_token(&state, token).await?;
    // The `{cluster_id}` of the path must be the cluster that OWNS the server, else the
    // answer is the one of an unknown server and nothing is audited or started (VEZHA-145;
    // a malformed id is no owner either: it used to be a 400 after the role gate).
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // Remote control requires Admin/Owner per product policy.
    let server_cluster = verify_server_admin_access(&state, server_id, &auth).await?;
    // VEZHA-146: a paused or unlicensed server opens no session; before the upgrade, so before
    // the TerminalOpen row too.
    require_remote_session_allowed(&state, server_id).await?;
    // VEZHA-22 (G): one of the user's `STREAM_MAX_PER_USER` slots; released when the upgrade
    // closure (or the session it starts) is dropped, whatever ends it.
    let stream_permit = state.abuse.acquire_stream(auth.user_id)?;
    let watchdog_state = state.clone();
    let hub = state.agent_hub.clone();
    let nats = state.nats_client.clone();
    let audit_input_policy = state.audit_input_policy;
    let unknown_mode_rows = state.metrics.unknown_mode_rows.clone();
    // The audit rows go to the cluster that OWNS the server (VEZHA-138): the typed lines of
    // a server of cluster A must never land in the audit log of another cluster B, whose
    // Owner and Admins would read them (the audit read is Admin-only since VEZHA-138).
    let cluster_uuid = server_cluster;
    let user_id = auth.user_id;
    let ip = extract_client_ip(&headers);
    let biz_pool: Option<PgPool> = state.business_db.clone();
    let recheck = SessionRecheck::RemoteControl { server_id, auth };
    // The watchdog wraps ONLY the relay: the audit rows around it must survive the watchdog
    // ending the session (a cancelled future never reaches its tail: a session ended by a
    // revocation used to leave a TerminalOpen row with no TerminalClose).
    Ok(ws.on_upgrade(move |mut socket| {
        async move {
            let _stream_permit = stream_permit;
            // Resolve user email for audit metadata
            let user_email = if let Some(ref pool) = biz_pool {
                match pool.get().await {
                    Ok(db) => db
                        .query_opt("SELECT email FROM app_users WHERE id = $1", &[&user_id])
                        .await
                        .ok()
                        .flatten()
                        .map(|r| r.get::<_, String>("email"))
                        .unwrap_or_else(|| user_id.to_string()),
                    Err(_) => user_id.to_string(),
                }
            } else {
                user_id.to_string()
            };
            let mut audit_input = terminal_audit_mode::InputAudit::new(audit_input_policy);
            audit_input.bind_unknown_counter(unknown_mode_rows);
            let mut audit_ctx = TerminalAuditCtx {
                pool: biz_pool.clone(),
                cluster_id: cluster_uuid,
                user_id,
                server_id,
                ip: ip.clone(),
                user_email: user_email.clone(),
                cmd_buf: String::new(),
                cmd_over: Default::default(),
                in_escape: false,
                writer: None,
                input: audit_input,
            };
            let open_meta = serde_json::json!({"user_email": &user_email}).to_string();
            if let Some(ref pool) = biz_pool {
                write_audit_log_on_pool(
                    pool,
                    cluster_uuid,
                    user_id,
                    "TerminalOpen",
                    "Server",
                    Some(server_id),
                    Some(&open_meta),
                    ip.as_deref(),
                )
                .await;
            }
            let ended = run_ws_with_session_watchdog(
                watchdog_state,
                user_id,
                recheck,
                run_terminal_session_with_audit(hub, nats, server_id, &mut socket, &mut audit_ctx),
            )
            .await;
            // VEZHA-22 (fix batch 2): the maximum age is told to the browser (close frame 1008,
            // "max session age") and marked on the close row
            if ended == abuse_limits::SessionEnd::MaxAge {
                abuse_limits::tell_browser_max_age(&mut socket).await;
            }
            // Every queued command row is written before the TerminalClose row, also when the
            // watchdog ended the session (the cancelled relay never reaches a tail of its own,
            // so the drain is here, with the close row, and the context is only borrowed)
            audit_ctx.finish().await;
            let close_meta = abuse_limits::with_end_reason(
                serde_json::json!({"user_email": &user_email}),
                ended,
            )
            .to_string();
            if let Some(ref pool) = biz_pool {
                write_audit_log_on_pool(
                    pool,
                    cluster_uuid,
                    user_id,
                    "TerminalClose",
                    "Server",
                    Some(server_id),
                    Some(&close_meta),
                    ip.as_deref(),
                )
                .await;
            }
        }
    }))
}

// ───── WebSocket: VNC ─────

async fn ws_vnc(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id)): ApiPath<(String, Uuid)>,
    Query(query): Query<StreamingTokenQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    // VEZHA-144: the Origin first, before the credential is read (one check, four upgrade routes).
    require_allowed_ws_origin(&state, &headers)?;
    let token = extract_streaming_token(&headers, &query.token)
        .ok_or_else(|| ApiError::unauthorized(0x000B0002, "missing token"))?;
    let auth = require_user_from_token(&state, token).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // Remote control requires Admin/Owner per product policy.
    let cluster_id = verify_server_admin_access(&state, server_id, &auth).await?;
    // VEZHA-146: a paused or unlicensed server opens no session; before the upgrade, so before
    // the VncOpen row too.
    require_remote_session_allowed(&state, server_id).await?;
    let stream_permit = state.abuse.acquire_stream(auth.user_id)?;
    let user_id = auth.user_id;
    let watchdog_state = state.clone();
    let hub = state.agent_hub.clone();
    let nats = state.nats_client.clone();
    let audit = RemoteSessionAudit::new(&state, &headers, cluster_id, &auth, server_id);
    let recheck = SessionRecheck::RemoteControl { server_id, auth };
    Ok(ws.on_upgrade(move |mut socket| async move {
        let _stream_permit = stream_permit;
        let audited = remote_session_has_agent(&hub, nats.is_some(), server_id).await;
        audit.open(audited, "VncOpen", serde_json::json!({})).await;
        let ended = run_ws_with_session_watchdog(
            watchdog_state,
            user_id,
            recheck,
            run_tunnel_session(hub, nats, server_id, &mut socket, 3, 4, "vnc"),
        )
        .await;
        if ended == abuse_limits::SessionEnd::MaxAge {
            abuse_limits::tell_browser_max_age(&mut socket).await;
        }
        // After the watchdog (a session it ended must still leave its close row, as for the
        // terminal).
        audit
            .close(
                audited,
                "VncClose",
                abuse_limits::with_end_reason(serde_json::json!({}), ended),
            )
            .await;
    }))
}

/// What a remote-control session that has no audit rows of its own writes (VEZHA-217, the
/// policy of VEZHA-142): one open and one close row through `audit_server_write`, metadata
/// only (never what is typed or shown), under the cluster that owns the server. The
/// terminal keeps its own, richer rows.
struct RemoteSessionAudit {
    state: Arc<AppState>,
    headers: HeaderMap,
    cluster_id: Uuid,
    auth: AuthContext,
    server_id: Uuid,
}

impl RemoteSessionAudit {
    fn new(
        state: &Arc<AppState>,
        headers: &HeaderMap,
        cluster_id: Uuid,
        auth: &AuthContext,
        server_id: Uuid,
    ) -> Self {
        Self {
            state: state.clone(),
            headers: headers.clone(),
            cluster_id,
            auth: auth.clone(),
            server_id,
        }
    }

    async fn write(&self, action: &str, metadata: serde_json::Value) {
        audit_server_write(
            &self.state,
            &self.headers,
            self.cluster_id,
            &self.auth,
            self.server_id,
            action,
            metadata,
        )
        .await;
    }

    /// `audited` is false when no agent can be reached: the socket closes at once and no
    /// session ever ran, so nothing is recorded.
    async fn open(&self, audited: bool, action: &str, metadata: serde_json::Value) {
        if audited {
            self.write(action, metadata).await;
        }
    }

    async fn close(&self, audited: bool, action: &str, metadata: serde_json::Value) {
        if audited {
            self.write(action, metadata).await;
        }
    }
}

/// Whether `run_tunnel_session` / `run_docker_exec_session` will really start a session: the
/// agent is on this node, or another node can relay to it. Otherwise the socket is closed at
/// once and the upgrade, which already succeeded, did not open anything.
async fn remote_session_has_agent(
    hub: &grpc_modes::AgentHub,
    has_nats: bool,
    server_id: Uuid,
) -> bool {
    hub.is_online(server_id).await || has_nats
}

// ───── WebSocket: Docker Exec ─────

async fn ws_docker_exec(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, container_id)): ApiPath<(String, Uuid, String)>,
    Query(query): Query<StreamingTokenQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    // VEZHA-144: the Origin first, before the credential is read (one check, four upgrade routes).
    require_allowed_ws_origin(&state, &headers)?;
    let token = extract_streaming_token(&headers, &query.token)
        .ok_or_else(|| ApiError::unauthorized(0x000B0003, "missing token"))?;
    let auth = require_user_from_token(&state, token).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // Remote control requires Admin/Owner per product policy.
    let cluster_id = verify_server_admin_access(&state, server_id, &auth).await?;
    // After the role, BEFORE the upgrade: a bad id is a plain 400 answer to the handshake (as
    // every other refusal of this route is), and no session, no start command and no NATS
    // message exists for it. The id becomes an argument of `docker exec` on the host (VEZHA-196).
    validate_container_id(&container_id)?;
    // VEZHA-146: a paused or unlicensed server opens no session; after the input check (a bad id
    // keeps its 400), before the upgrade, so before the DockerExecOpen row too.
    require_remote_session_allowed(&state, server_id).await?;
    let stream_permit = state.abuse.acquire_stream(auth.user_id)?;
    let user_id = auth.user_id;
    let watchdog_state = state.clone();
    let hub = state.agent_hub.clone();
    let nats = state.nats_client.clone();
    let audit = RemoteSessionAudit::new(&state, &headers, cluster_id, &auth, server_id);
    let audited_id = audit_container_id(&container_id);
    let recheck = SessionRecheck::RemoteControl { server_id, auth };
    Ok(ws.on_upgrade(move |mut socket| async move {
        let _stream_permit = stream_permit;
        let audited = remote_session_has_agent(&hub, nats.is_some(), server_id).await;
        let metadata = serde_json::json!({ "container_id": audited_id });
        audit
            .open(audited, "DockerExecOpen", metadata.clone())
            .await;
        let ended = run_ws_with_session_watchdog(
            watchdog_state,
            user_id,
            recheck,
            run_docker_exec_session(hub, nats, server_id, container_id, &mut socket),
        )
        .await;
        if ended == abuse_limits::SessionEnd::MaxAge {
            abuse_limits::tell_browser_max_age(&mut socket).await;
        }
        audit
            .close(
                audited,
                "DockerExecClose",
                abuse_limits::with_end_reason(metadata, ended),
            )
            .await;
    }))
}

// ───── Terminal command audit ─────

struct TerminalAuditCtx {
    pool: Option<PgPool>,
    cluster_id: Uuid,
    user_id: Uuid,
    server_id: Uuid,
    ip: Option<String>,
    user_email: String,
    cmd_buf: String,
    /// What the pending line did past the cap of `cmd_buf` (VEZHA-206): rows already cut, blanks
    /// held back, characters dropped past the budget.
    cmd_over: LineOverflow,
    in_escape: bool,
    /// The one writer task of this session (VEZHA-156 QA), started with the first audited line.
    writer: Option<TerminalAuditWriter>,
    /// The typed-input policy of the session and what the agent reported about the echo mode of
    /// its PTY (VEZHA-205, `terminal_audit_mode`).
    input: terminal_audit_mode::InputAudit,
}

/// Hard cap of ONE stored row of a typed line and of the pending `cmd_buf` (VEZHA-156 QA): memory
/// safety only, not a secrets policy. It is `AUDIT_COMMAND_MAX_CHARS`, 4096 (the canonical line
/// limit of a Linux tty; VEZHA-206 set it, it was 8 KiB). A line longer than this is not truncated
/// to one row: it is CUT here, the part so far is audited with `TERMINAL_AUDIT_CUT_MARKER`
/// appended and the rest goes on in the next row, so everything typed stays on the record (a
/// destructive command behind a long benign prefix is still audited) while the buffer, and each
/// row, stay bounded. A line of exactly the cap is not cut. The parser only keeps printable
/// ASCII, so the cap is in bytes and in chars.
const TERMINAL_AUDIT_LINE_CAP: usize = audit_command::AUDIT_COMMAND_MAX_CHARS;
const TERMINAL_AUDIT_CUT_MARKER: &str = audit_command::CUT_MARKER;
/// The budget of ONE line (VEZHA-206): at most this many rows (16 x 4096 = 64 KiB). The last of
/// them ends with the truncation marker (`audit_command::truncation_marker`) instead of the cut
/// marker and names how many characters of the line were not stored, so a paste beyond the budget
/// is never silent and the row count of one paste is bounded.
const TERMINAL_AUDIT_LINE_ROWS: usize = 16;

/// What the pending line has done past the cap of `cmd_buf` (VEZHA-206).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct LineOverflow {
    /// Rows of this line already cut and queued (at most `TERMINAL_AUDIT_LINE_ROWS - 1`).
    rows: usize,
    /// Blanks that came while `cmd_buf` was full, not yet known to be inside the line: held back
    /// so a line that ends in blanks right at the cap is not cut (nor marked) for nothing.
    blanks: usize,
    /// Characters of the line beyond the last row of the budget: counted, not kept.
    dropped: usize,
}

/// How long the end of a session waits for its queued command rows (`TerminalAuditCtx::finish`).
const TERMINAL_AUDIT_DRAIN_LIMIT: StdDuration = StdDuration::from_secs(30);

/// The queue and the task that write the audit rows of one terminal session. ONE task per
/// session, fed in order, so the rows of a session are written in typing order across frames
/// (a task per frame raced: two quick frames could write their rows in either order).
struct TerminalAuditWriter {
    tx: tokio::sync::mpsc::UnboundedSender<Vec<terminal_audit_mode::AuditRow>>,
    done: tokio::task::JoinHandle<()>,
}

impl TerminalAuditCtx {
    /// The buffer as a row: trimmed, `None` when it is empty (an empty row stores nothing).
    fn take_buffer(&mut self) -> Option<String> {
        let cmd = self.cmd_buf.trim().to_string();
        self.cmd_buf.clear();
        if cmd.is_empty() { None } else { Some(cmd) }
    }

    /// The end of the line (Enter): its last row, `None` when it is empty (an empty line stores
    /// no row). A line that went beyond the budget ends with the truncation marker that names
    /// the characters not stored (`audit_command::cap_audit_command_counted`).
    fn take_line(&mut self) -> Option<String> {
        let over = std::mem::take(&mut self.cmd_over);
        if over.dropped == 0 {
            return self.take_buffer();
        }
        let kept = std::mem::take(&mut self.cmd_buf);
        Some(audit_command::cap_audit_command_counted(&kept, over.dropped).into_owned())
    }

    /// The buffer reached the cap and more printable input follows: the part so far is audited
    /// with the cut marker and the line goes on in an empty buffer (`TERMINAL_AUDIT_LINE_CAP`). A
    /// row of blanks only stores nothing and does not count against the budget of the line.
    fn cut_line(&mut self) -> Option<String> {
        self.take_buffer().map(|mut cmd| {
            self.cmd_over.rows += 1;
            cmd.push_str(TERMINAL_AUDIT_CUT_MARKER);
            cmd
        })
    }

    /// One frame of typed or pasted input: feed it to the line parser and queue one audit row per
    /// completed line, in order, for the ONE writer task of the session (non-blocking; one task
    /// so that the rows of a pasted block, and of successive frames, keep their order).
    fn feed(&mut self, data: &[u8]) {
        let rows = self.ingest_rows(data);
        self.audit_rows(rows);
    }

    /// Queue ordinary rows for the completed lines `cmds` (the lines of a caller that has no
    /// policy of its own to apply). Used by the tests that queue a line the parser did not cap.
    #[cfg(test)]
    fn audit_lines(&mut self, cmds: Vec<String>) {
        let mode = self.input.mode();
        let rows = cmds
            .into_iter()
            .map(|cmd| terminal_audit_mode::AuditRow::plain(cmd, mode))
            .collect();
        self.audit_rows(rows);
    }

    /// Queue the audit rows of completed lines for the session's writer task (non-blocking).
    fn audit_rows(&mut self, cmds: Vec<terminal_audit_mode::AuditRow>) {
        if cmds.is_empty() {
            return;
        }
        let Some(ref pool) = self.pool else { return };
        if self.writer.is_none() {
            let pool = pool.clone();
            let cluster_id = self.cluster_id;
            let user_id = self.user_id;
            let server_id = self.server_id;
            let ip = self.ip.clone();
            let email = self.user_email.clone();
            let (tx, mut rx) =
                tokio::sync::mpsc::unbounded_channel::<Vec<terminal_audit_mode::AuditRow>>();
            // Fire-and-forget for the relay loop. The task writes what is queued and ends when
            // the sender is dropped (the session is over)
            let done = tokio::spawn(async move {
                while let Some(cmds) = rx.recv().await {
                    for cmd in cmds {
                        // VEZHA-206: the stored text is capped HERE too, the one place every
                        // typed line passes before its INSERT (the parser already caps it; the
                        // helper leaves a capped line as it is)
                        // (VEZHA-205: the marker of a redacted row is added AFTER the cap of its
                        // type-ahead, so the cap never cuts the marker off)
                        let cmd = cmd.capped();
                        let metadata = cmd.metadata(&cmd.command_text(), &email);

                        // Row by row through the counting helper (VEZHA-214): a pool that
                        // cannot connect, or a failed insert, is counted and logged for
                        // every row, never a silent skip of the whole batch
                        write_audit_log_on_pool(
                            &pool,
                            cluster_id,
                            user_id,
                            "TerminalCommand",
                            "Server",
                            Some(server_id),
                            Some(&metadata),
                            ip.as_deref(),
                        )
                        .await;
                    }
                }
            });
            self.writer = Some(TerminalAuditWriter { tx, done });
        }
        if let Some(ref writer) = self.writer {
            let _ = writer.tx.send(cmds);
        }
    }

    /// The session is over: wait until every queued row is written, so that the `TerminalClose`
    /// row that follows is the last row of the session. A tail typed without Enter is not
    /// audited: the shell never ran it.
    async fn finish(&mut self) {
        self.finish_within(TERMINAL_AUDIT_DRAIN_LIMIT).await;
    }

    /// `finish` with its own bound. A writer that does not finish in time (a database that takes
    /// the statement and never answers it; a healthy one drains a queue in milliseconds) is
    /// stopped: the session's handler must not hang behind it, the `TerminalClose` row must
    /// still be written, and the queue must not outlive the session. The rows still queued are
    /// lost, COUNTED and logged like every other audit row that is not written (VEZHA-214).
    async fn finish_within(&mut self, limit: StdDuration) {
        let Some(writer) = self.writer.take() else {
            return;
        };
        drop(writer.tx);
        let mut done = writer.done;
        if tokio::time::timeout(limit, &mut done).await.is_err() {
            done.abort();
            record_audit_write_failure(
                "TerminalCommand",
                "the queued rows were not written in time, the rest of the queue is dropped",
            );
        }
    }

    /// The line parser. Returns the lines COMPLETED by this chunk, in order: CR, LF and CRLF each
    /// end a line (a CRLF, or a CR and an LF in two chunks, gives an empty line, which stores
    /// nothing), the unterminated tail stays in `cmd_buf` for the next chunk, and the edit rules
    /// (backspace, Ctrl+C, escape sequences) apply inside every line. The text of each row, a
    /// redacted one with its marker (the tests read the lines of the parser through it; the relay
    /// uses [`TerminalAuditCtx::ingest_rows`]).
    #[cfg(test)]
    fn ingest(&mut self, data: &[u8]) -> Vec<String> {
        self.ingest_rows(data)
            .iter()
            .map(terminal_audit_mode::AuditRow::command_text)
            .collect()
    }

    /// [`TerminalAuditCtx::ingest`] with the policy of `terminal_audit_mode` applied (VEZHA-205):
    /// the echo mode is read ONCE for the whole chunk; a typed character of a redacted line is
    /// counted and never kept, and its row says so.
    fn ingest_rows(&mut self, data: &[u8]) -> Vec<terminal_audit_mode::AuditRow> {
        let frame = self.input.begin_frame();
        let mut lines = Vec::new();
        for &b in data {
            // Skip ESC sequences: ESC [ ... letter, ESC O letter, CSI mouse etc.
            if b == 0x1b {
                self.in_escape = true;
                continue;
            }
            if self.in_escape && b < 0x20 {
                // A C0 control (CR, LF, Ctrl+C, BS, Tab...) is no part of an escape sequence: a
                // bare ESC followed by Enter (Alt+Enter), or an unfinished `ESC [ 1 ;` cut by a
                // newline, ends the sequence and the byte counts as typed, so the Enter still
                // ends the line (it was swallowed as the sequence's final byte before, and the
                // line it ended merged into the next one: the hole of the paste again)
                self.in_escape = false;
            }
            if self.in_escape {
                // ESC O <letter> — arrow keys etc
                if b == b'O' || b == b'[' {
                    continue;
                }
                // Still in params (digits, ;, ?, <, >, =)
                if b.is_ascii_digit()
                    || b == b';'
                    || b == b'?'
                    || b == b'<'
                    || b == b'>'
                    || b == b'='
                {
                    continue;
                }
                // Final byte ends the sequence
                self.in_escape = false;
                continue; // discard the final byte too
            }
            if b == b'\r' || b == b'\n' {
                // Enter: the line so far is complete. `held`: what of it was typed with the echo
                // on (VEZHA-205: an Enter that arrives while the policy redacts redacts the whole
                // line, the type-ahead too)
                let held = self.cmd_buf.len() + self.cmd_over.blanks + self.cmd_over.dropped;
                let prefix = self.take_line();
                lines.extend(self.input.end_line(&frame, prefix, held));
            } else if b == 0x7f || b == 0x08 {
                // the last character of the line: a redacted one first (VEZHA-205), a held blank,
                // then a counted one (past the budget), then the buffer's
                if self.input.erase() {
                    continue;
                }
                if self.cmd_over.blanks > 0 {
                    self.cmd_over.blanks -= 1;
                } else if self.cmd_over.dropped > 0 {
                    self.cmd_over.dropped -= 1;
                } else {
                    self.cmd_buf.pop();
                }
            } else if b == 0x03 {
                // Ctrl+C
                self.cmd_buf.clear();
                self.cmd_over = LineOverflow::default();
                self.input.reset_line();
            } else if b == 0x09 {
                // Tab — ignore (completion)
            } else if b >= 0x20 && b < 0x7f {
                if self.input.take_typed(&frame) {
                    // typed while nothing is echoed (VEZHA-205): counted, never kept
                    continue;
                }
                if b == b' ' && self.cmd_buf.is_empty() {
                    // leading blanks are trimmed anyway: not kept, so padding in front of a
                    // command (or of the rest of a cut line) uses neither the buffer nor the
                    // budget, and a full buffer always holds something that is not a blank
                    continue;
                }
                if self.cmd_buf.len() >= TERMINAL_AUDIT_LINE_CAP {
                    if b == b' ' {
                        // maybe trailing: held until something that is not a blank follows
                        self.cmd_over.blanks = self.cmd_over.blanks.saturating_add(1);
                        continue;
                    }
                    if self.cmd_over.rows + 1 >= TERMINAL_AUDIT_LINE_ROWS {
                        // the last row of the budget is full: the rest is counted, not kept
                        let held = std::mem::take(&mut self.cmd_over.blanks);
                        self.cmd_over.dropped =
                            self.cmd_over.dropped.saturating_add(held).saturating_add(1);
                        continue;
                    }
                    if let Some(cut) = self.cut_line() {
                        lines.push(self.input.plain_row(&frame, cut));
                    }
                    // blanks held between two rows are the leading blanks of the next: trimmed
                    self.cmd_over.blanks = 0;
                }
                self.cmd_buf.push(b as char);
            } else if b >= 0xC0 {
                // the lead byte of a multi-byte character: never kept (the parser keeps printable
                // ASCII only), but a character typed in a redacted line is counted (VEZHA-205)
                self.input.take_typed(&frame);
            }
            // else ignore control chars and continuation bytes
        }
        lines
    }
}

/// Sends the agent the STOP command of a tunnel session (terminal, VNC, docker exec) when it
/// is dropped still armed. The relay functions send the stop after their loop; when the
/// session watchdog ends a session it cancels the whole future, which never reaches that tail,
/// and the agent kept the shell, the desktop capture or the exec process of a revoked user.
/// The normal path sends the stop itself and calls `disarm`.
struct AgentStopOnDrop {
    stop: Option<Box<dyn FnOnce() + Send>>,
}

impl AgentStopOnDrop {
    fn new(stop: impl FnOnce() + Send + 'static) -> Self {
        Self {
            stop: Some(Box::new(stop)),
        }
    }

    /// The caller sent the stop itself.
    fn disarm(&mut self) {
        self.stop = None;
    }

    /// Over the local gRPC stream: `stop_cmd` with the session id.
    fn local(
        hub: &Arc<grpc_modes::AgentHub>,
        server_id: Uuid,
        stop_cmd: i32,
        session_id: &str,
    ) -> Self {
        let hub = hub.clone();
        let session_id = session_id.to_string();
        Self::new(move || {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let params = HashMap::from([("session_id".to_string(), session_id)]);
                    let _ = hub.fire_command(server_id, stop_cmd, params).await;
                });
            }
        })
    }

    /// Over NATS: an empty message on `subject`.
    fn nats(nats: &async_nats::Client, subject: String) -> Self {
        let nats = nats.clone();
        Self::new(move || {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let _ = nats_auth::publish(&nats, subject, Vec::new()).await;
                });
            }
        })
    }
}

impl Drop for AgentStopOnDrop {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop();
        }
    }
}

async fn run_terminal_session_with_audit(
    hub: Arc<grpc_modes::AgentHub>,
    nats: Option<async_nats::Client>,
    server_id: Uuid,
    socket: impl std::borrow::BorrowMut<WebSocket>,
    audit: &mut TerminalAuditCtx,
) {
    // an owned socket (the tests) or a borrowed one (the handler keeps it to tell the browser why
    // a session ended at its maximum age, VEZHA-22 fix batch 2)
    let mut socket = socket;
    let socket: &mut WebSocket = socket.borrow_mut();
    let online = hub.is_online(server_id).await;
    let nats_available = nats.is_some();
    tracing::info!(
        %server_id, online, nats_available,
        "ws_terminal: dispatching session",
    );
    if online {
        run_terminal_local_with_audit(&hub, server_id, socket, audit).await;
    } else if let Some(nats) = nats {
        run_terminal_nats_with_audit(&hub, &nats, server_id, socket, audit).await;
    } else {
        // No live agent and no NATS fallback. The FE will see this as a
        // very-fast WS close. Log so we can correlate user reports of
        // the "[disconnected, reconnecting in Ns…]" loop with backend
        // hub state.
        tracing::warn!(
            %server_id,
            "ws_terminal: closing socket — agent offline, no NATS fallback",
        );
        let _ = socket.close().await;
    }
    // the queued command rows are drained by the caller (`ws_terminal`, `finish`), after the
    // watchdog: this future is dropped when the watchdog ends the session
}

async fn run_terminal_local_with_audit(
    hub: &Arc<grpc_modes::AgentHub>,
    server_id: Uuid,
    socket: &mut WebSocket,
    audit: &mut TerminalAuditCtx,
) {
    let session_id = Uuid::new_v4().to_string();
    // 16 was too small under sustained high-throughput agent →
    // browser traffic (e.g. `tail -f` on a busy access log emitting
    // many KB/s). Each agent send is up to ~4 KiB, the channel
    // filled in ~1 second, agent's send blocked, PTY blocked, the
    // user's command appeared to "freeze" while still showing
    // Connected. Bump to 256 (~1 MB worst-case headroom) to absorb
    // bursts without changing the steady-state memory footprint.
    // Sized for sustained high-throughput streams (tail -f on a busy
    // access log, tcpdump, etc.) — at ~200 bytes/line average that's
    // ~2000+ lines of headroom before the agent's gRPC send blocks
    // and the PTY backpressures. 2048 × 4 KiB worst case = 8 MiB
    // ceiling, which is acceptable per terminal session. The buffer
    // only absorbs bursts; steady state holds whatever the WS->
    // browser pipeline currently has in flight.
    let (tunnel_tx, mut tunnel_rx) = mpsc::channel::<Vec<u8>>(2048);
    // RAII guard: clears tunnel_senders on drop (normal return OR panic
    // unwind). Replaces the explicit deregister_tunnel call below so a
    // panic in the relay loop can't leak the session entry.
    // (the stop command 9 is the one the hub sends to the old stream when a newer stream replaces
    // it, VEZHA-175)
    let tunnel_guard = hub
        .register_tunnel_with_stop(server_id, session_id.clone(), tunnel_tx, Some(9))
        .await;
    // the echo mode of the PTY as the AGENT reports it (VEZHA-205): the audit parser reads it
    audit.input.bind_mode(tunnel_guard.input_mode());
    let mut stop_guard = AgentStopOnDrop::local(hub, server_id, 9, &session_id);
    let params = HashMap::from([("session_id".to_string(), session_id.clone())]);
    // sent to the stream the tunnel was recorded on, or to nobody: when that stream ended or
    // was replaced since (or no stream was registered at all) nothing is started, so
    // nothing is stopped below
    let fire_result = hub.fire_command_on_tunnel(&tunnel_guard, 8, params).await;
    if let Err(ref err) = fire_result {
        tracing::warn!(
            %server_id, %session_id, error = %err,
            "ws_terminal: closing socket — fire_command(StartTerminal) failed",
        );
    }
    if fire_result.is_err() {
        let _ = socket.close().await;
    } else {
        tracing::debug!(
            %server_id, %session_id,
            "ws_terminal: StartTerminal dispatched, entering relay loop",
        );
        // 10 s keeps us comfortably under the 60 s idle-timeout that
        // many L7 ingresses default to. Browsers auto-Pong these, so
        // it doesn't surface to the user — it just resets the
        // middle-box read timer on both legs of the hop.
        let mut ping_interval = tokio::time::interval(tokio::time::Duration::from_secs(10));
        ping_interval.tick().await;
        // Reason that broke us out of the relay loop. Set right before
        // each `break` and logged once at loop exit. Avoids 5+ separate
        // log sites and gives a single, greppable cause line.
        // Reason that broke us out of the relay loop. We always assign
        // before each `break`, but the compiler can't prove that
        // statically — initialise to a placeholder so the warning stays
        // off and any future code path that breaks without setting one
        // is still greppable as "(unset)".
        #[allow(unused_assignments)]
        let mut break_reason: &'static str = "(unset)";
        // the channel of the tunnel was closed by the hub: the agent's stream ended, or the agent
        // reported the session over (VEZHA-147); the browser is told, see below
        let mut agent_side_over = false;
        loop {
            tokio::select! {
                data = tunnel_rx.recv() => {
                    match data {
                        Some(bytes) => {
                            match relay_send(socket, Message::Binary(bytes.into()), &tunnel_guard).await {
                                RelaySend::Sent => {}
                                RelaySend::Failed(e) => {
                                    tracing::debug!(
                                        %server_id, %session_id, error = %e,
                                        "ws_terminal: socket.send to client failed",
                                    );
                                    break_reason = "socket.send-failed";
                                    break;
                                }
                                RelaySend::Stalled => {
                                    break_reason = "tunnel-stalled";
                                    break;
                                }
                            }
                        }
                        None => {
                            break_reason = "tunnel_rx-closed";
                            agent_side_over = true;
                            break;
                        }
                    }
                }
                msg = socket.next() => {
                    match msg {
                        Some(Ok(Message::Binary(data))) => {
                            if is_resize_json(&data) {
                                let _ = hub.send_terminal_data(
                                    server_id, &session_id, data.to_vec(), 2,
                                ).await;
                            } else {
                                audit.feed(&data);
                                if let Err(e) = hub.send_terminal_data(
                                    server_id, &session_id, data.to_vec(), 1,
                                ).await {
                                    tracing::debug!(
                                        %server_id, %session_id, error = %e,
                                        "ws_terminal: send_terminal_data to agent failed",
                                    );
                                    break_reason = "send_terminal_data-failed";
                                    break;
                                }
                            }
                        }
                        Some(Ok(Message::Text(text))) => {
                            if let Ok(r) = serde_json::from_str::<ResizeCommand>(&text) {
                                if r.action == "resize" {
                                    let _ = hub.send_terminal_data(
                                        server_id, &session_id, text.as_bytes().to_vec(), 2,
                                    ).await;
                                }
                            }
                        }
                        Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => {}
                        Some(Ok(Message::Close(c))) => {
                            tracing::debug!(
                                %server_id, %session_id, close_frame = ?c,
                                "ws_terminal: client sent Close frame",
                            );
                            break_reason = "client-close";
                            break;
                        }
                        None => {
                            break_reason = "client-stream-end";
                            break;
                        }
                        Some(Err(e)) => {
                            tracing::debug!(
                                %server_id, %session_id, error = %e,
                                "ws_terminal: socket.next yielded error",
                            );
                            break_reason = "socket-next-error";
                            break;
                        }
                    }
                }
                _ = ping_interval.tick() => {
                    match relay_send(socket, Message::Ping(Vec::new().into()), &tunnel_guard).await {
                        RelaySend::Sent => {}
                        RelaySend::Failed(e) => {
                            tracing::debug!(
                                %server_id, %session_id, error = %e,
                                "ws_terminal: ping send failed",
                            );
                            break_reason = "ping-send-failed";
                            break;
                        }
                        RelaySend::Stalled => {
                            break_reason = "tunnel-stalled";
                            break;
                        }
                    }
                }
            }
        }
        tracing::info!(
            %server_id, %session_id, reason = break_reason,
            "ws_terminal: relay loop exited",
        );
        // the hub closed the tunnel because this browser stopped reading (VEZHA-241): tell it
        if tunnel_guard.closed_for_stall() {
            tell_stalled_browser(socket).await;
        } else if agent_side_over {
            // (VEZHA-147) a normal close frame, as for a relayed tunnel (VEZHA-240); the bytes
            // queued before the channel closed were relayed above. The reason tells a session
            // the agent ended (no reconnect) from an ended stream (reconnect).
            tell_browser_agent_side_over(socket, tunnel_guard.agent_ended_session()).await;
        }
    }
    // The stream that owned the session ended (the hub closed the tunnel, VEZHA-199): the
    // agent stopped its sessions with it, and a stop sent now would go to a newer stream
    // that never ran this one. Otherwise tell the agent to stop.
    if !tunnel_guard.agent_stream_ended() {
        let stop_params = HashMap::from([("session_id".to_string(), session_id.clone())]);
        let _ = hub.fire_command(server_id, 9, stop_params).await;
    }
    stop_guard.disarm();
    // tunnel_guard's Drop deregisters the tunnel as it goes out of scope.
}

async fn run_terminal_nats_with_audit(
    hub: &grpc_modes::AgentHub,
    nats: &async_nats::Client,
    server_id: Uuid,
    socket: &mut WebSocket,
    audit: &mut TerminalAuditCtx,
) {
    let session_id = Uuid::new_v4().to_string();
    let out_subject = format!("vezha.tunnel-out.{session_id}.>");
    let Ok(mut sub) = nats.subscribe(out_subject.clone()).await else {
        let _ = socket.close().await;
        return;
    };
    // VEZHA-205: the echo mode of the PTY comes from the agent's node on its own subject family,
    // NEVER on tunnel-out (the payload loop below relays everything there to the browser). The
    // subscription is made before the start message, so the mode of the first frame is heard.
    let mode_cell = Arc::new(std::sync::atomic::AtomicU8::new(0));
    audit.input.bind_mode(mode_cell.clone());
    let Ok(mut mode_sub) = nats
        .subscribe(terminal_audit_mode::mode_subscription(&session_id))
        .await
    else {
        let _ = sub.unsubscribe().await;
        let _ = socket.close().await;
        return;
    };
    let mut mode_sub_live = true;
    let start_subj = format!("vezha.tunnel.{server_id}.to-agent.{session_id}.start-terminal");
    if nats_auth::publish(nats, start_subj, Vec::new())
        .await
        .is_err()
    {
        let _ = sub.unsubscribe().await;
        let _ = mode_sub.unsubscribe().await;
        let _ = socket.close().await;
        return;
    }
    let stop_subj = format!("vezha.tunnel.{server_id}.to-agent.{session_id}.stop-terminal");
    let mut stop_guard = AgentStopOnDrop::nats(nats, stop_subj.clone());
    // counted by the dashboard until this function returns, however it ends (VEZHA-149)
    let _live_session = hub.track_remote_session(server_id, grpc_modes::TunnelKind::Terminal);
    // Relay loop with command capture. 10 s keeps us under the 60 s
    // idle-timeout used by typical L7 ingresses.
    let mut ping_interval = tokio::time::interval(tokio::time::Duration::from_secs(10));
    ping_interval.tick().await;
    // Sub-refresh watchdog. NATS auto-reconnects but messages
    // published *during* a reconnect window are lost (non-JetStream
    // subjects). Agents heartbeat every 15 s, so anything more than
    // ~25 s of silence on the tunnel-out subject means we're
    // downstream of a NATS hiccup — unsubscribe + re-subscribe
    // unconditionally so any queued activity we can see reaches us.
    let mut refresh_interval = tokio::time::interval(tokio::time::Duration::from_secs(5));
    refresh_interval.tick().await;
    let mut last_rx_at = std::time::Instant::now();
    let silence_threshold = std::time::Duration::from_secs(25);
    // Exponential backoff for consecutive resubscribe attempts. Resets
    // to 0 whenever we successfully receive a message. Without this a
    // wedged NATS connection where each new subscription fires None on
    // its first poll would tight-loop us into ~100% CPU.
    let mut resub_attempts: u32 = 0;
    const RESUB_MAX_ATTEMPTS: u32 = 6;
    loop {
        tokio::select! {
            // VEZHA-205: the mode of the session's PTY, from the node that holds the agent's
            // stream: verified like every NATS message and admitted only when it names the
            // server this session was opened for. A browser has no way to publish here.
            mode_msg = mode_sub.next(), if mode_sub_live => {
                match mode_msg {
                    Some(msg) => {
                        let Some(payload) = nats_auth::open(msg.subject.as_str(), &msg.payload) else { continue };
                        // (the ingress node re-publishes the current mode every few seconds,
                        // VEZHA-205 F4: a repeat stores the same value)
                        match terminal_audit_mode::apply_mode_message(
                            &mode_cell, msg.subject.as_str(), &session_id, server_id, payload,
                        ) {
                            Ok(_) => {}
                            Err(why) => tracing::debug!(
                                %session_id, ?why,
                                "ws_terminal: tunnel-mode message refused",
                            ),
                        }
                    }
                    None => {
                        // the subscription ended: what the agent said last can no longer be
                        // trusted to be current, the mode is unknown from here on
                        mode_sub_live = false;
                        mode_cell.store(0, std::sync::atomic::Ordering::SeqCst);
                    }
                }
            }
            msg = sub.next() => {
                match msg {
                    Some(msg) => {
                        // VEZHA-174: only a frame the agent this session was opened for
                        // sent; a refused one does not count as traffic for the watchdog
                        // VEZHA-210: a frame that does not verify is dropped (one bounded warn)
                        let Some(payload) = nats_auth::open(msg.subject.as_str(), &msg.payload) else { continue };
                        match hub.classify_tunnel_out(
                            msg.subject.as_str(), &session_id, server_id, payload.len(),
                        ) {
                            grpc_modes::TunnelOutVerdict::Refused => continue,
                            // VEZHA-240: the node that held the agent's stream says it ended
                            grpc_modes::TunnelOutVerdict::Closed => {
                                tell_browser_agent_gone(socket).await;
                                break;
                            }
                            // VEZHA-147: the agent reported the session over: the close
                            // reason the frontend does not reconnect on
                            grpc_modes::TunnelOutVerdict::Ended => {
                                tell_browser_session_ended(socket).await;
                                break;
                            }
                            grpc_modes::TunnelOutVerdict::Payload => {}
                        }
                        last_rx_at = std::time::Instant::now();
                        resub_attempts = 0;
                        if socket.send(Message::Binary(payload.to_vec().into())).await.is_err() {
                            break;
                        }
                    }
                    None => {
                        // Subscription stream ended — client shutdown or
                        // explicit unsubscribe. Try to re-establish with
                        // exponential backoff; give up after a few hops.
                        if resub_attempts >= RESUB_MAX_ATTEMPTS { break; }
                        let delay = resub_backoff(resub_attempts);
                        resub_attempts += 1;
                        tokio::time::sleep(delay).await;
                        match nats.subscribe(out_subject.clone()).await {
                            Ok(new_sub) => {
                                sub = new_sub;
                                last_rx_at = std::time::Instant::now();
                            }
                            Err(_) => continue,
                        }
                    }
                }
            }
            ws_msg = socket.next() => {
                match ws_msg {
                    Some(Ok(Message::Binary(data))) => {
                        let suffix = if is_resize_json(&data) {
                            "terminal-resize"
                        } else {
                            audit.feed(&data);
                            "terminal-data"
                        };
                        let subj = format!(
                            "vezha.tunnel.{server_id}.to-agent.{session_id}.{suffix}"
                        );
                        if !nats_auth::publish(nats, subj, data.to_vec()).await.is_ok() {
                            break;
                        }
                    }
                    Some(Ok(Message::Text(text))) => {
                        if let Ok(r) = serde_json::from_str::<ResizeCommand>(&text) {
                            if r.action == "resize" {
                                let subj = format!(
                                    "vezha.tunnel.{server_id}.to-agent.{session_id}.terminal-resize"
                                );
                                let _ = nats_auth::publish(nats, subj, text.as_bytes().to_vec()).await;
                            }
                        }
                    }
                    Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                }
            }
            _ = ping_interval.tick() => {
                if socket.send(Message::Ping(Vec::new().into())).await.is_err() { break; }
            }
            _ = refresh_interval.tick() => {
                if last_rx_at.elapsed() > silence_threshold {
                    // Silence longer than the agent's heartbeat cycle —
                    // the sub probably missed messages across a NATS
                    // reconnect. Drop and re-subscribe; any in-flight
                    // agent heartbeat will land on the new sub.
                    if resub_attempts >= RESUB_MAX_ATTEMPTS { break; }
                    let _ = sub.unsubscribe().await;
                    let delay = resub_backoff(resub_attempts);
                    resub_attempts += 1;
                    tokio::time::sleep(delay).await;
                    match nats.subscribe(out_subject.clone()).await {
                        Ok(new_sub) => {
                            sub = new_sub;
                            last_rx_at = std::time::Instant::now();
                            tracing::warn!(
                                %session_id,
                                "terminal NATS sub re-subscribed after {}s silence",
                                silence_threshold.as_secs()
                            );
                        }
                        Err(e) => {
                            tracing::warn!(%session_id, %e, "terminal NATS re-subscribe failed");
                            break;
                        }
                    }
                }
            }
        }
    }
    let _ = nats_auth::publish(nats, stop_subj, Vec::new()).await;
    stop_guard.disarm();
    let _ = sub.unsubscribe().await;
    let _ = mode_sub.unsubscribe().await;
}

// ───── Tunnel session helpers ─────

async fn run_tunnel_session(
    hub: Arc<grpc_modes::AgentHub>,
    nats: Option<async_nats::Client>,
    server_id: Uuid,
    socket: impl std::borrow::BorrowMut<WebSocket>,
    start_cmd: i32,
    stop_cmd: i32,
    kind: &str,
) {
    let mut socket = socket;
    let socket: &mut WebSocket = socket.borrow_mut();
    if hub.is_online(server_id).await {
        run_tunnel_local(&hub, server_id, socket, start_cmd, stop_cmd, kind).await;
    } else if let Some(nats) = nats {
        let start_kind = nats_start_kind(start_cmd);
        let stop_kind = nats_stop_kind(stop_cmd);
        run_tunnel_via_nats(
            &hub,
            &nats,
            server_id,
            socket,
            kind,
            start_kind,
            stop_kind,
            &[],
        )
        .await;
    } else {
        let _ = socket.close().await;
    }
}

fn nats_start_kind(cmd: i32) -> &'static str {
    match cmd {
        3 => "start-vnc",
        16 => "start-docker-exec",
        _ => "start-terminal",
    }
}

fn nats_stop_kind(cmd: i32) -> &'static str {
    match cmd {
        4 => "stop-vnc",
        17 => "stop-docker-exec",
        _ => "stop-terminal",
    }
}

async fn run_tunnel_local(
    hub: &Arc<grpc_modes::AgentHub>,
    server_id: Uuid,
    socket: &mut WebSocket,
    start_cmd: i32,
    stop_cmd: i32,
    kind: &str,
) {
    let session_id = Uuid::new_v4().to_string();
    // See run_terminal_local_with_audit for buffer-size rationale.
    let (tunnel_tx, tunnel_rx) = mpsc::channel::<Vec<u8>>(2048);
    // RAII guard: see run_terminal_local_with_audit for rationale.
    let tunnel_guard = hub
        .register_tunnel_with_stop(server_id, session_id.clone(), tunnel_tx, Some(stop_cmd))
        .await;
    let mut stop_guard = AgentStopOnDrop::local(hub, server_id, stop_cmd, &session_id);
    let params = HashMap::from([("session_id".to_string(), session_id.clone())]);
    // (to the stream the tunnel was recorded on, or to nobody: see run_terminal_local_with_audit)
    if hub
        .fire_command_on_tunnel(&tunnel_guard, start_cmd, params)
        .await
        .is_err()
    {
        let _ = socket.close().await;
    } else {
        relay_local_loop(
            hub,
            server_id,
            &session_id,
            socket,
            tunnel_rx,
            kind,
            &tunnel_guard,
        )
        .await;
    }
    // no stop to a stream that never ran the session (see run_terminal_local_with_audit)
    if !tunnel_guard.agent_stream_ended() {
        let stop_params = HashMap::from([("session_id".to_string(), session_id.clone())]);
        let _ = hub.fire_command(server_id, stop_cmd, stop_params).await;
    }
    stop_guard.disarm();
    // tunnel_guard's Drop deregisters the tunnel as it goes out of scope.
}

async fn relay_local_loop(
    hub: &grpc_modes::AgentHub,
    server_id: Uuid,
    session_id: &str,
    socket: &mut WebSocket,
    mut tunnel_rx: mpsc::Receiver<Vec<u8>>,
    kind: &str,
    tunnel_guard: &grpc_modes::TunnelGuard,
) {
    // 10 s keeps us comfortably under a 60 s L7 ingress idle timeout.
    let mut ping_interval = tokio::time::interval(tokio::time::Duration::from_secs(10));
    ping_interval.tick().await; // skip immediate first tick
    // the hub closed the channel: the agent's stream ended or the agent reported the session over
    // (VEZHA-147)
    let mut agent_side_over = false;
    loop {
        tokio::select! {
            data = tunnel_rx.recv() => {
                match data {
                    Some(bytes) => {
                        if !matches!(
                            relay_send(socket, Message::Binary(bytes.into()), tunnel_guard).await,
                            RelaySend::Sent
                        ) {
                            break;
                        }
                    }
                    None => {
                        agent_side_over = true;
                        break;
                    }
                }
            }
            msg = socket.next() => {
                if !handle_ws_to_local(hub, server_id, session_id, msg, kind).await { break; }
            }
            _ = ping_interval.tick() => {
                if !matches!(
                    relay_send(socket, Message::Ping(Vec::new().into()), tunnel_guard).await,
                    RelaySend::Sent
                ) {
                    break;
                }
            }
        }
    }
    // the hub closed the tunnel because this browser stopped reading (VEZHA-241): tell it
    if tunnel_guard.closed_for_stall() {
        tell_stalled_browser(socket).await;
    } else if agent_side_over {
        tell_browser_agent_side_over(socket, tunnel_guard.agent_ended_session()).await;
    }
}

/// How a send to the browser ended (see [`relay_send`]).
enum RelaySend {
    Sent,
    /// The socket is gone or broken.
    Failed(axum::Error),
    /// The hub closed the tunnel because the browser stopped reading while this send was
    /// waiting for it (VEZHA-241); the message was not sent.
    Stalled,
}

/// Sends `message` to the browser, or gives up when the hub closes the tunnel for a stall
/// (VEZHA-241). A browser that has stopped reading holds `socket.send` for good once the kernel
/// buffers are full, and the dropped sender of the channel cannot interrupt a send that is
/// already in progress: without this the relay task and the socket stayed until the browser read
/// again (the QA of VEZHA-241 saw no exit for 70 s). A send that is dropped half way leaves its
/// frame whole in the WebSocket's write buffer, so a close frame can still follow it.
async fn relay_send(
    socket: &mut WebSocket,
    message: Message,
    tunnel_guard: &grpc_modes::TunnelGuard,
) -> RelaySend {
    tokio::select! {
        sent = socket.send(message) => match sent {
            Ok(()) => RelaySend::Sent,
            Err(error) => RelaySend::Failed(error),
        },
        () = tunnel_guard.stalled() => RelaySend::Stalled,
    }
}

/// The close code the browser of a stalled tunnel is told (RFC 6455 1013, "try again later"): the
/// session was closed because its output was not read, and a new one may be opened.
const STALLED_TUNNEL_CLOSE_CODE: u16 = 1013;
/// The reason of that close frame.
const STALLED_TUNNEL_CLOSE_REASON: &str = "the session was closed: its output was not being read";
/// How long the relay of a stalled tunnel waits for the socket to take that close frame. A browser
/// that really stopped reading has a full socket, so the frame mostly does not fit and the
/// socket is dropped after this (the browser then sees the end of the connection); a browser
/// that was cut off while still reading, or that reads again at once, gets the frame.
const STALLED_TUNNEL_CLOSE_WAIT: StdDuration = StdDuration::from_secs(1);

/// Tells the browser of a tunnel the hub closed for a stall that the session ended, then lets the
/// socket go (the caller returns and drops it): bounded, never waits for the browser.
async fn tell_stalled_browser(socket: &mut WebSocket) {
    let frame = axum::extract::ws::CloseFrame {
        code: STALLED_TUNNEL_CLOSE_CODE,
        reason: STALLED_TUNNEL_CLOSE_REASON.into(),
    };
    let _ = tokio::time::timeout(
        STALLED_TUNNEL_CLOSE_WAIT,
        socket.send(Message::Close(Some(frame))),
    )
    .await;
}

/// The close code the browser of a NATS-relayed tunnel is told when the node that held the agent's
/// stream says the stream ended (VEZHA-240): RFC 6455 1000, a normal close (the session is over;
/// nothing went wrong on the browser's side).
const AGENT_GONE_CLOSE_CODE: u16 = 1000;
/// The reason of that close frame.
const AGENT_GONE_CLOSE_REASON: &str = "the agent's connection ended";

/// Tells the browser of a tunnel whose agent's STREAM ended (a NATS-relayed tunnel, VEZHA-240; a
/// local tunnel whose channel the hub closed, VEZHA-147) with a normal close frame and the reason
/// the frontend reconnects on; a session the agent ended has its own reason
/// ([`tell_browser_session_ended`]). Bounded like [`tell_stalled_browser`] (the caller then leaves its loop, runs the same
/// cleanup as for a stop and drops the socket).
async fn tell_browser_agent_gone(socket: &mut WebSocket) {
    tell_browser_close(socket, AGENT_GONE_CLOSE_REASON).await;
}

/// The same close frame with the reason of a session the AGENT reported over (VEZHA-147): the
/// frontend reconnects after any other close, never after this one (a shell that exited must not
/// respawn in a loop).
async fn tell_browser_session_ended(socket: &mut WebSocket) {
    tell_browser_close(socket, grpc_modes::SESSION_ENDED_CLOSE_REASON).await;
}

/// The close frame of a local tunnel whose channel the hub closed (VEZHA-147): the session-ended
/// one when the agent reported the session over, the stream-end one otherwise.
async fn tell_browser_agent_side_over(socket: &mut WebSocket, session_ended: bool) {
    if session_ended {
        tell_browser_session_ended(socket).await;
    } else {
        tell_browser_agent_gone(socket).await;
    }
}

async fn tell_browser_close(socket: &mut WebSocket, reason: &'static str) {
    let frame = axum::extract::ws::CloseFrame {
        code: AGENT_GONE_CLOSE_CODE,
        reason: reason.into(),
    };
    let _ = tokio::time::timeout(
        STALLED_TUNNEL_CLOSE_WAIT,
        socket.send(Message::Close(Some(frame))),
    )
    .await;
}

async fn handle_ws_to_local(
    hub: &grpc_modes::AgentHub,
    server_id: Uuid,
    session_id: &str,
    msg: Option<Result<Message, axum::Error>>,
    kind: &str,
) -> bool {
    match msg {
        Some(Ok(Message::Binary(data))) => {
            if kind == "vnc" {
                hub.send_vnc_data(server_id, session_id, data.to_vec(), 2)
                    .await
                    .is_ok()
            } else if is_resize_json(&data) {
                let _ = hub
                    .send_terminal_data(server_id, session_id, data.to_vec(), 2)
                    .await;
                true
            } else {
                hub.send_terminal_data(server_id, session_id, data.to_vec(), 1)
                    .await
                    .is_ok()
            }
        }
        Some(Ok(Message::Text(text))) => {
            handle_ws_text_to_local(hub, server_id, session_id, &text, kind).await
        }
        Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => true,
        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => false,
    }
}

async fn handle_ws_text_to_local(
    hub: &grpc_modes::AgentHub,
    server_id: Uuid,
    session_id: &str,
    text: &str,
    kind: &str,
) -> bool {
    if kind == "vnc" {
        let _ = hub
            .send_vnc_data(server_id, session_id, text.as_bytes().to_vec(), 2)
            .await;
    } else if let Ok(r) = serde_json::from_str::<ResizeCommand>(text) {
        if r.action == "resize" {
            let _ = hub
                .send_terminal_data(server_id, session_id, text.as_bytes().to_vec(), 2)
                .await;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
async fn run_tunnel_via_nats(
    hub: &grpc_modes::AgentHub,
    nats: &async_nats::Client,
    server_id: Uuid,
    socket: &mut WebSocket,
    kind: &str,
    start_kind: &str,
    stop_kind: &str,
    start_payload: &[u8],
) {
    let session_id = Uuid::new_v4().to_string();
    let out_subject = format!("vezha.tunnel-out.{session_id}.>");
    let Ok(mut sub) = nats.subscribe(out_subject.clone()).await else {
        let _ = socket.close().await;
        return;
    };
    let start_subj = format!("vezha.tunnel.{server_id}.to-agent.{session_id}.{start_kind}");
    if nats_auth::publish(nats, start_subj, start_payload.to_vec())
        .await
        .is_err()
    {
        let _ = sub.unsubscribe().await;
        let _ = socket.close().await;
        return;
    }
    let stop_subj = format!("vezha.tunnel.{server_id}.to-agent.{session_id}.{stop_kind}");
    let mut stop_guard = AgentStopOnDrop::nats(nats, stop_subj.clone());
    // counted by the dashboard until this function returns, however it ends (VEZHA-149)
    let _live_session = hub.track_remote_session(
        server_id,
        grpc_modes::TunnelKind::from_nats_stop_kind(stop_kind),
    );
    let final_sub = relay_nats_loop(
        hub,
        nats,
        server_id,
        &session_id,
        kind,
        socket,
        sub,
        out_subject,
    )
    .await;
    let _ = nats_auth::publish(nats, stop_subj, Vec::new()).await;
    stop_guard.disarm();
    if let Some(mut s) = final_sub {
        let _ = s.unsubscribe().await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn relay_nats_loop(
    hub: &grpc_modes::AgentHub,
    nats: &async_nats::Client,
    server_id: Uuid,
    session_id: &str,
    kind: &str,
    socket: &mut WebSocket,
    mut sub: async_nats::Subscriber,
    out_subject: String,
) -> Option<async_nats::Subscriber> {
    // 10 s keeps us comfortably under a 60 s L7 ingress idle timeout.
    let mut ping_interval = tokio::time::interval(tokio::time::Duration::from_secs(10));
    ping_interval.tick().await;
    // Re-subscribe if the NATS tunnel-out subject goes quiet — same
    // reason as run_terminal_nats_with_audit (non-JetStream publishes
    // during a NATS reconnect are dropped). Terminal agents emit a
    // heartbeat every 15 s, VNC fires ~10 fps; 25 s of silence on
    // either is evidence the sub missed traffic.
    let mut refresh_interval = tokio::time::interval(tokio::time::Duration::from_secs(5));
    refresh_interval.tick().await;
    let mut last_rx_at = std::time::Instant::now();
    let silence_threshold = std::time::Duration::from_secs(25);
    // See run_terminal_nats_with_audit for the rationale on backoff.
    let mut resub_attempts: u32 = 0;
    const RESUB_MAX_ATTEMPTS: u32 = 6;
    loop {
        tokio::select! {
            msg = sub.next() => {
                match msg {
                    Some(msg) => {
                        // VEZHA-174: see run_terminal_nats_with_audit
                        // VEZHA-210: a frame that does not verify is dropped (one bounded warn)
                        let Some(payload) = nats_auth::open(msg.subject.as_str(), &msg.payload) else { continue };
                        match hub.classify_tunnel_out(
                            msg.subject.as_str(), session_id, server_id, payload.len(),
                        ) {
                            grpc_modes::TunnelOutVerdict::Refused => continue,
                            // VEZHA-240: see run_terminal_nats_with_audit
                            grpc_modes::TunnelOutVerdict::Closed => {
                                tell_browser_agent_gone(socket).await;
                                break;
                            }
                            // VEZHA-147: the agent reported the session over: the close
                            // reason the frontend does not reconnect on
                            grpc_modes::TunnelOutVerdict::Ended => {
                                tell_browser_session_ended(socket).await;
                                break;
                            }
                            grpc_modes::TunnelOutVerdict::Payload => {}
                        }
                        last_rx_at = std::time::Instant::now();
                        resub_attempts = 0;
                        if socket.send(Message::Binary(payload.to_vec().into())).await.is_err() {
                            break;
                        }
                    }
                    None => {
                        if resub_attempts >= RESUB_MAX_ATTEMPTS { break; }
                        let delay = resub_backoff(resub_attempts);
                        resub_attempts += 1;
                        tokio::time::sleep(delay).await;
                        match nats.subscribe(out_subject.clone()).await {
                            Ok(new_sub) => {
                                sub = new_sub;
                                last_rx_at = std::time::Instant::now();
                            }
                            Err(_) => continue,
                        }
                    }
                }
            }
            ws_msg = socket.next() => {
                if !handle_ws_to_nats(nats, server_id, session_id, kind, ws_msg).await { break; }
            }
            _ = ping_interval.tick() => {
                if socket.send(Message::Ping(Vec::new().into())).await.is_err() { break; }
            }
            _ = refresh_interval.tick() => {
                if last_rx_at.elapsed() > silence_threshold {
                    if resub_attempts >= RESUB_MAX_ATTEMPTS { break; }
                    let _ = sub.unsubscribe().await;
                    let delay = resub_backoff(resub_attempts);
                    resub_attempts += 1;
                    tokio::time::sleep(delay).await;
                    match nats.subscribe(out_subject.clone()).await {
                        Ok(new_sub) => {
                            sub = new_sub;
                            last_rx_at = std::time::Instant::now();
                            tracing::warn!(
                                %session_id, %kind,
                                "tunnel NATS sub re-subscribed after {}s silence",
                                silence_threshold.as_secs()
                            );
                        }
                        Err(e) => {
                            tracing::warn!(%session_id, %kind, %e, "tunnel NATS re-subscribe failed");
                            break;
                        }
                    }
                }
            }
        }
    }
    Some(sub)
}

/// Exponential backoff for NATS sub.next()→None resubscribe attempts.
/// 0 → 0s (first attempt is immediate), then 250 ms doubling to a 5 s cap.
/// Total wait through 6 attempts ≈ 0+0.25+0.5+1+2+4 = ~7.75 s, which is
/// long enough to bridge a typical NATS reconnect without spinning the
/// CPU when the connection is genuinely down.
fn resub_backoff(attempt: u32) -> std::time::Duration {
    if attempt == 0 {
        return std::time::Duration::ZERO;
    }
    let ms = 250u64.saturating_mul(1u64 << (attempt - 1).min(5));
    std::time::Duration::from_millis(ms.min(5_000))
}

async fn handle_ws_to_nats(
    nats: &async_nats::Client,
    server_id: Uuid,
    session_id: &str,
    kind: &str,
    msg: Option<Result<Message, axum::Error>>,
) -> bool {
    match msg {
        Some(Ok(Message::Binary(data))) => {
            let suffix = if kind == "terminal" {
                if is_resize_json(&data) {
                    "terminal-resize"
                } else {
                    "terminal-data"
                }
            } else {
                kind
            };
            let subj = format!("vezha.tunnel.{server_id}.to-agent.{session_id}.{suffix}");
            nats_auth::publish(nats, subj, data.to_vec()).await.is_ok()
        }
        Some(Ok(Message::Text(text))) => {
            handle_ws_text_to_nats(nats, server_id, session_id, kind, &text).await
        }
        Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => true,
        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => false,
    }
}

async fn handle_ws_text_to_nats(
    nats: &async_nats::Client,
    server_id: Uuid,
    session_id: &str,
    kind: &str,
    text: &str,
) -> bool {
    if kind == "terminal" {
        if let Ok(r) = serde_json::from_str::<ResizeCommand>(text) {
            if r.action == "resize" {
                let subj =
                    format!("vezha.tunnel.{server_id}.to-agent.{session_id}.terminal-resize");
                let _ = nats_auth::publish(nats, subj, text.as_bytes().to_vec()).await;
            }
        }
    } else {
        let subj = format!("vezha.tunnel.{server_id}.to-agent.{session_id}.{kind}");
        let _ = nats_auth::publish(nats, subj, text.as_bytes().to_vec()).await;
    }
    true
}

async fn run_docker_exec_session(
    hub: Arc<grpc_modes::AgentHub>,
    nats: Option<async_nats::Client>,
    server_id: Uuid,
    container_id: String,
    socket: impl std::borrow::BorrowMut<WebSocket>,
) {
    let mut socket = socket;
    let socket: &mut WebSocket = socket.borrow_mut();
    if hub.is_online(server_id).await {
        run_docker_exec_local(&hub, server_id, container_id, socket).await;
    } else if let Some(nats) = nats {
        run_tunnel_via_nats(
            &hub,
            &nats,
            server_id,
            socket,
            "terminal",
            "start-docker-exec",
            "stop-docker-exec",
            container_id.as_bytes(),
        )
        .await;
    } else {
        let _ = socket.close().await;
    }
}

async fn run_docker_exec_local(
    hub: &Arc<grpc_modes::AgentHub>,
    server_id: Uuid,
    container_id: String,
    socket: &mut WebSocket,
) {
    let session_id = Uuid::new_v4().to_string();
    // See run_terminal_local_with_audit for buffer-size rationale.
    let (tunnel_tx, tunnel_rx) = mpsc::channel::<Vec<u8>>(2048);
    // RAII guard: see run_terminal_local_with_audit for rationale.
    let tunnel_guard = hub
        .register_tunnel_with_stop(server_id, session_id.clone(), tunnel_tx, Some(17))
        .await;
    let mut stop_guard = AgentStopOnDrop::local(hub, server_id, 17, &session_id);
    let params = HashMap::from([
        ("session_id".to_string(), session_id.clone()),
        ("container_id".to_string(), container_id),
    ]);
    if hub
        .fire_command_on_tunnel(&tunnel_guard, 16, params)
        .await
        .is_err()
    {
        let _ = socket.close().await;
    } else {
        relay_local_loop(
            hub,
            server_id,
            &session_id,
            socket,
            tunnel_rx,
            "terminal",
            &tunnel_guard,
        )
        .await;
    }
    // no stop to a stream that never ran the session (see run_terminal_local_with_audit)
    if !tunnel_guard.agent_stream_ended() {
        let stop_params = HashMap::from([("session_id".to_string(), session_id.clone())]);
        let _ = hub.fire_command(server_id, 17, stop_params).await;
    }
    stop_guard.disarm();
    // tunnel_guard's Drop deregisters the tunnel as it goes out of scope.
}

/// WebSocket / SSE auth — cookie + Authorization header only
/// (TASK-039-D, closed in v1.11.30). The legacy `?token=` query
/// string fallback was removed because access tokens in URL query
/// strings land in browser history, access logs, and referrer
/// headers. The `query_token` argument is still threaded so the
/// route signatures don't need to change, but it's intentionally
/// ignored.
fn extract_streaming_token<'a>(
    headers: &'a HeaderMap,
    _query_token: &'a Option<String>,
) -> Option<&'a str> {
    extract_bearer_token(headers)
}

/// The text of that refusal: fixed, it never repeats the `Origin` it refuses.
const WS_ORIGIN_REFUSED_TEXT: &str = "WebSocket origin is not allowed";

/// With `INSECURE_DEV_COOKIES` (development only): the origins of the frontend dev server
/// (`ng serve`, port 4200, `frontend/proxy.conf.json` forwards `/api` with `ws: true` and keeps
/// the browser's `Origin`), in the normalised form of [`parse_public_base_url`].
const WS_DEV_ORIGINS: &[&str] = &["http://localhost:4200", "http://127.0.0.1:4200"];

/// May a WebSocket handshake with these headers go on (VEZHA-144, cross-site WebSocket
/// hijacking)?
///
/// * no `Origin` header: yes, as before. Browsers always send one on a WebSocket handshake, so a
///   request without it is not a page of another site: it is an agent, curl or a test;
/// * more than one `Origin` header, a value that is not visible ASCII, `null`, anything that is
///   not exactly `scheme://host[:port]` (a path, a query, user info, a trailing slash, white
///   space): no;
/// * otherwise the origin, normalised by [`parse_public_base_url`] (the parser of
///   `PUBLIC_BASE_URL`: lower-case host, default port dropped), must EQUAL the origin of
///   `public_base_url` (compared whole: `https://app.example.com.evil.test` and prefixes do not
///   pass). Without a `PUBLIC_BASE_URL` (it is optional, the stack ships it commented out) the
///   origin must be `http(s)` on the host of the request's own `Host` header, which a browser
///   of another site cannot forge. With `dev_origins` (`INSECURE_DEV_COOKIES`) the dev server
///   origins of [`WS_DEV_ORIGINS`] pass as well.
fn ws_origin_allowed(
    headers: &HeaderMap,
    public_base_url: Option<&str>,
    dev_origins: bool,
) -> bool {
    let mut values = headers.get_all(header::ORIGIN).iter();
    let Some(first) = values.next() else {
        return true;
    };
    if values.next().is_some() {
        return false;
    }
    let Ok(raw) = first.to_str() else {
        return false;
    };
    // (the URL parser is lenient about `https:/host`, `https:host` and `https:///host`, and about a
    // trailing slash: a browser sends none of them, so none passes)
    let Some((_, rest)) = raw.split_once("://") else {
        return false;
    };
    if raw != raw.trim() || raw.ends_with('/') || rest.starts_with(['/', '\\']) {
        return false;
    }
    let Ok(origin) = parse_public_base_url(raw) else {
        return false;
    };
    // (VEZHA-144 QA) A browser serialises an origin canonically: lower-case scheme and host, the
    // default port left out, an IP address in its canonical spelling. The URL parser is more
    // lenient than that (`app%2eexample.com`, `host:`, `host:0443`, `127.1`, `2130706433`, an
    // IPv6 address written long), and the check is "exactly the normalised origin": the header
    // must BE the normalised origin (any case), or that origin with its default port spelled out.
    let lowered = raw.to_ascii_lowercase();
    let default_port = if origin.starts_with("https:") {
        443
    } else {
        80
    };
    if lowered != origin && lowered != format!("{origin}:{default_port}") {
        return false;
    }
    if dev_origins && WS_DEV_ORIGINS.contains(&origin.as_str()) {
        return true;
    }
    match public_base_url {
        Some(base) => origin == base,
        None => {
            let mut hosts = headers.get_all(header::HOST).iter();
            let (Some(host), None) = (hosts.next(), hosts.next()) else {
                return false;
            };
            let Ok(host) = host.to_str() else {
                return false;
            };
            ["https", "http"].iter().any(|scheme| {
                parse_public_base_url(&format!("{scheme}://{host}")).is_ok_and(|own| own == origin)
            })
        }
    }
}

/// The Origin check every WebSocket upgrade handler calls FIRST, before the credential is read and
/// before anything is audited, registered or started (VEZHA-144): a handshake from a page of
/// another site is a 403 here, nothing upgraded. The rule is [`ws_origin_allowed`].
fn require_allowed_ws_origin(state: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    if ws_origin_allowed(
        headers,
        state.public_base_url.as_deref(),
        state.ws_dev_origins,
    ) {
        Ok(())
    } else {
        // 0x000B0004: the refusal of a WebSocket handshake whose `Origin` is not the application's
        // own (VEZHA-144), one code for the four upgrade routes. A literal, like every other 403
        // code of this file, so the role-refusal inventory can classify it (it is not a role
        // gate: NOT_A_ROLE_GATE in role_refusal_log_tests.rs).
        Err(ApiError::forbidden(0x000B0004, WS_ORIGIN_REFUSED_TEXT))
    }
}

/// TASK-039-E, VEZHA-139 — the periodic re-check of a long-lived session: a WebSocket
/// (`run_ws_with_session_watchdog`) or the live-telemetry SSE stream (`stream_live_telemetry`).
/// Without it a session is authorised once, at its upgrade, and a user blocked, deleted,
/// removed from the cluster or demoted mid-session keeps it until they close the tab.
///
/// The watchdog ticks every `WS_REAUTH_INTERVAL` (60 s). A revocation takes effect up to 60 s
/// later while the database answers; during a database outage, at the next tick that can read the
/// status (VEZHA-214; see the unanswered-tick limit below). It asks our own database, in this
/// order:
///
/// 1. the account status of the captured user id (`read_account_standing`, the statement of
///    `reject_if_blocked_or_deleted`, which also returns the STORED platform-admin flag of the
///    row): a 403 (blocked, deleted) ends the session;
/// 2. only when that passed, the SAME gate the route used at its upgrade
///    (`SessionRecheck`): the Admin gate `verify_server_admin_access` for the three remote
///    control tunnels (terminal, VNC, docker exec), the membership gate
///    `verify_server_access` for the SSE stream. A removal from the cluster, a demotion below
///    Admin (tunnels only), the deletion of the server and a server that moved to a cluster the
///    caller cannot reach all answer 403 or 404 and end the session. Grant holders are decided
///    as at the upgrade; so is a platform admin, for as long as the stored flag is still true
///    (see below).
///
/// The platform-admin flag (VEZHA-219). A session whose `AuthContext` was captured with
/// `is_admin` (the claim of the token at the upgrade) is held by the platform flag, wholly or
/// in part: the dashboard socket (`SessionRecheck::PlatformAdmin`) entirely, a tunnel or SSE
/// stream of a server of a cluster the user is not in (the gates let `is_admin` through). The
/// tick reads the stored `app_users.is_admin` in the same statement as the status; once it is
/// no longer true, the dashboard ends, and a tunnel or stream is asked its gate AGAIN as a
/// non-admin (`current_authority`): a user who is also a member or the Owner of the cluster
/// keeps the access that membership gives (an Owner passes the Admin gate, a Viewer does not),
/// anyone else is refused and the session ends. A session captured without the flag never
/// reads it: a cluster role is not the platform's to withdraw. The BOUND, stated plainly: the
/// stored flag is written by `update_user_role` (the demotion route, at once) and by
/// `ensure_oidc_user_db` / `ensure_oidc_user_in_memory` when THAT user makes a request with a
/// token whose admin verdict is a decision (VEZHA-213: `Unknown` writes nothing; VEZHA-219:
/// neither does `NoClaim`, a token with no `realm_access.roles`, so a narrower-scope client of
/// the same user cannot demote them), so a platform
/// admin whose role is withdrawn only in the identity provider keeps the session until they
/// (or the route) next write the flag; and the identity provider is still the authority of
/// that flag: a user demoted by the route whose token still carries the role is promoted again
/// by their next request.
///
/// What does NOT end a session (VEZHA-96, VEZHA-139, VEZHA-218): a tick that cannot get an
/// answer. The status check answers 503 `0x00010028`; a failed lookup in the gate is a 500 (see
/// [`LookupFailure::Surface`]); a tick that gets no answer at all within `SESSION_TICK_TIMEOUT`
/// (a database that drops packets instead of refusing: the socket stays open and a statement
/// waits for the operating system, minutes) is given up on and counts the same. All keep the
/// session and ask again at the next tick. The number of such ticks IN A ROW is bounded for
/// NON-administrators (VEZHA-214, `UnansweredTicks`, `SESSION_UNANSWERED_TICK_LIMIT`, 5 by
/// default): at the limit the session ends with a log line; an answered tick resets the count.
/// Administrators are exempt (`SessionRecheck::holds_admin_authority`: their tunnels are the
/// repair terminals of the very outage), decided from what the session already holds, never from
/// a query. So the revocation latency is up to 60 s while the database answers; during a database
/// outage a non-administrator's session is kept for at most the limit's worth of ticks and an
/// administrator's until the next tick that can read the status. This is a conservative default of an OWNER
/// decision (the limit, and whether 0 = no bound is wanted, are the owner's to change by the
/// variable). Only a 403 / 404 closes otherwise.
///
/// It deliberately does NOT round-trip Keycloak's userinfo endpoint with the streaming-token
/// snapshot from upgrade time, and it does NOT enforce the access token's expiry (OWNER
/// decision, pinned by `a_session_is_not_ended_by_its_tokens_expiry`): the access cookie has a
/// 5-min TTL but sessions routinely run for hours, and the SPA's silent refresh rotates the cookie
/// without updating the snapshot, so the snapshot was guaranteed to fail within a few minutes,
/// killing terminals / VNC / docker exec for no security benefit. The cost: whatever lives only in
/// the identity provider (the platform-admin claim of `AuthContext::is_admin`) is read at the
/// upgrade and not again: the tick sees it only through the stored flag (above); everything that
/// lives in OUR database (status, the stored flag, cluster membership, cluster role, grants, the
/// server's cluster) is re-read each tick.
///
/// Since the VEZHA-22 fix batch two more things bound a session, neither of which reads the token:
///
/// * the identity provider is asked, once per user per tick, whether the ACCOUNT is still
///   enabled (`idp_standing`, the admin client the backend already has): a user disabled or
///   deleted only at Keycloak loses every open session within one interval. It fails OPEN: an
///   unreachable or confused identity provider keeps the session (logged, rate limited);
/// * a remote-control session (terminal, VNC, docker exec) has a MAXIMUM AGE,
///   `WS_MAX_SESSION_SECS` (default 28800 = 8 h, 0 = off), checked by the watchdog itself.
///
/// Cost of one tick per open session, all primary-key or two-column lookups: 1 (status), plus
/// the gate. A remote-control tunnel (terminal, VNC, docker exec) pays the licence gate of its
/// upgrade on top (VEZHA-146, `require_remote_session_allowed`: the paused flag and the
/// effective licence, two more statements on one connection; counts below are without it).
/// Platform admin: 1 (the server's cluster) = 2 queries. Cluster Owner: 1 + 1 +
/// 1 (owner) + 1 (role: owner) = 4. Admin member: 1 + 1 + 2 (owner, member-or-grant) + 2
/// (owner, member) = 6. Grant holder: 1 + 1 + 2 + 3 = 7. SSE (membership only): 1 + 1 + the
/// membership part (platform admin 2, Owner 3, member 4). An SSE stream that shows full process
/// command lines (VEZHA-215: Owner, Admin, platform admin, grant holder) pays the role ladder
/// as well, the same count as the Admin gate above, until its caller stops passing it; a
/// Viewer's or Manager's stream (redacted from the start) stays at the membership cost.
const WS_REAUTH_INTERVAL: StdDuration = StdDuration::from_secs(60);

/// What the session watchdog asks again at every tick, besides the account status.
#[derive(Clone)]
enum SessionRecheck {
    /// The platform-admin dashboard socket: its only gate is the platform-admin flag, so it
    /// ends as soon as the STORED flag of the user is not true any more (VEZHA-219).
    PlatformAdmin,
    /// The terminal, VNC and docker exec tunnels: the Admin gate of their upgrade AND the gate
    /// of the server (paused flag, licence; VEZHA-146, `require_remote_session_allowed`).
    RemoteControl { server_id: Uuid, auth: AuthContext },
    /// The historical-metrics stream: the Admin gate of its start and nothing else (that route
    /// never asked the server's paused / licence gate, so its tick does not either).
    AdminHistory { server_id: Uuid, auth: AuthContext },
    /// The live-telemetry stream: the membership gate of its upgrade. The role never ends the
    /// stream: a demotion that leaves the user a member does not close it. It does matter for
    /// the full process command lines (VEZHA-215): while `full_command_lines` is `Some(flag)`
    /// and the flag is set, the tick also asks the role ladder of the stream's upgrade
    /// (`FULL_COMMAND_LINE_MIN_ROLE`) and clears the flag when the caller no longer passes it,
    /// so the stream goes on with redacted command lines from its next event. The flag is only
    /// ever cleared here (a promotion shows at the next stream), a tick that cannot answer
    /// leaves it as it is (like every other tick, a failed lookup keeps the session as it was),
    /// and a stream that started redacted asks nothing more than the membership.
    ServerAccess {
        server_id: Uuid,
        auth: AuthContext,
        full_command_lines: Option<Arc<AtomicBool>>,
    },
}

impl SessionRecheck {
    /// Does this session hold the authority of an administrator (VEZHA-214)? Such a session is
    /// never ended by the count of unanswered ticks (`UnansweredTicks`): during an outage it is
    /// what an operator repairs the platform with. Decided from what the session already holds,
    /// never from a query (an outage is exactly when a query fails):
    ///
    /// * the platform-admin dashboard socket: a platform admin by definition;
    /// * the terminal, VNC and docker-exec tunnels, and the history stream that uses their gate:
    ///   their upgrade passed the Admin gate, which only a platform admin, a cluster Owner, an
    ///   Admin member or a grant holder (counted as Owner) passes;
    /// * the live-telemetry stream: a platform admin (`auth.is_admin`, from the upgrade), or a
    ///   stream that shows full command lines, which is the same ladder (Owner, Admin, platform
    ///   admin, grant holder, VEZHA-215) and is re-read here at every tick, so a stream that
    ///   dropped to redacted lines after a demotion is an ordinary session from then on. A
    ///   Manager's or a Viewer's stream is not an administrator's.
    ///
    /// The limits of that data: it is the authority of the UPGRADE (or the last tick that could
    /// ask): a user demoted while the database is unreachable is still exempt until a tick can
    /// ask, which then applies the demotion as ever. `admin_withdrawn` is what an answered tick
    /// last found about the platform flag the session was captured with
    /// (`UnansweredTicks::admin_withdrawn`, VEZHA-214 QA): a stream that stays open only because
    /// its caller is a member (a Viewer or Manager who was a platform admin at the upgrade and no
    /// longer is) must not keep the exemption of its upgrade through every later outage. The
    /// tunnels need no such input (the Admin gate at the tick ended them), and a stream with full
    /// command lines keeps the cluster's own Admin authority, which the tick re-reads.
    fn holds_admin_authority(&self, admin_withdrawn: bool) -> bool {
        match self {
            SessionRecheck::PlatformAdmin
            | SessionRecheck::RemoteControl { .. }
            | SessionRecheck::AdminHistory { .. } => true,
            SessionRecheck::ServerAccess {
                auth,
                full_command_lines,
                ..
            } => {
                (auth.is_admin && !admin_withdrawn)
                    || full_command_lines
                        .as_ref()
                        .is_some_and(|flag| flag.load(AtomicOrdering::SeqCst))
            }
        }
    }
}

/// What one tick of the watchdog decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionVerdict {
    Keep,
    End,
}

/// A gate answer that is a REFUSAL of the user's access (403: not a member, role too low;
/// 404: the server is gone). Anything else (500 database error, 503) is a failure to ask.
fn is_access_refusal(err: &ApiError) -> bool {
    err.status == StatusCode::FORBIDDEN || err.status == StatusCode::NOT_FOUND
}

/// The longest one tick may take, connection acquisition and every query of it together
/// (VEZHA-218). A tick that is not answered in this time is given up on, keeps the session and
/// asks again at the next one (see `WS_REAUTH_INTERVAL`). Shorter than the interval, so a stuck
/// tick never overlaps the next, and far longer than the primary-key lookups a tick makes on a
/// healthy database (milliseconds) or the reconnect it may have to make first (bounded by
/// `POSTGRES_CONNECT_TIMEOUT`, which is the same 10 s: a reconnect that the database does not
/// answer is cut by the earlier of the two).
///
/// The bound also discards a slow answer that would have come: while every tick takes longer than
/// this, a revoked session is kept, where the late answer used to close it. That is the price of
/// not waiting for the operating system on a socket that never answers, and it only exists in an
/// outage (a non-administrator's session ends after `SESSION_UNANSWERED_TICK_LIMIT` such ticks
/// in a row, VEZHA-214).
const SESSION_TICK_TIMEOUT: StdDuration = StdDuration::from_secs(10);

/// One tick, bounded: the account status, then the gate of `recheck`; the verdict only. See
/// `WS_REAUTH_INTERVAL`. The watchdog itself uses `session_tick_outcome_within` (it also needs to
/// know whether the tick was answered, VEZHA-214), so this form exists for the tests.
#[cfg(test)]
async fn session_tick(state: &AppState, user_id: Uuid, recheck: &SessionRecheck) -> SessionVerdict {
    session_tick_within(state, user_id, recheck, SESSION_TICK_TIMEOUT).await
}

/// `session_tick` with the bound as a parameter (the tests use a short one). What follows
/// describes the tick of `session_tick_outcome_within`, which does the work.
///
/// A database that drops packets (no RST: a firewall, a dead route, a failed-over node) does
/// not fail a statement, it never answers it, and the single connection of the pool is shared:
/// without this bound the tick waits for the operating system to give up on the socket, and the
/// session it guards outlives its revocation for that long (VEZHA-218). On expiry the tick
/// decides what it decides for a 503: KEEP, with a warning, and the next tick asks again.
///
/// The tick future is dropped when the bound runs out. That is safe for what it holds: its share
/// of the connection is released, a statement in flight is cancelled by dropping (the driver
/// discards the late answer and the protocol stays in step), and a reconnect in progress is
/// abandoned before it replaces anything. What is NOT safe is asking the same connection again:
/// the statement may sit unanswered in front of every later one, and the socket looks open. So
/// the pool is told (`PgPool::mark_stalled`) and the next `get()`, the next tick's first step,
/// replaces the connection instead of reusing it. The first tick after the database is
/// reachable again therefore asks on a fresh connection, and a revoked session is closed there.
#[cfg(test)]
async fn session_tick_within(
    state: &AppState,
    user_id: Uuid,
    recheck: &SessionRecheck,
    limit: StdDuration,
) -> SessionVerdict {
    session_tick_outcome_within(state, user_id, recheck, limit)
        .await
        .verdict
}

/// What one tick decided, and whether it could ask at all (VEZHA-214: the watchdog counts the
/// ticks that could not).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TickOutcome {
    verdict: SessionVerdict,
    /// `false`: the tick got no answer it could decide on (the account status could not be read,
    /// the gate's lookup failed, or the bound ran out) and kept the session only for that reason.
    answered: bool,
    /// What this tick learned about the platform-admin flag the session was captured with:
    /// `Some(true)` when the STORED flag is no longer set although the session holds it (a platform
    /// admin demoted since the upgrade), `Some(false)` when it is still as captured, `None` when
    /// the tick did not read it (or the flag is not part of what the session holds). The count
    /// of unanswered ticks keeps the last thing learned (VEZHA-214 QA): an exemption read from the
    /// upgrade alone would outlive a demotion that an answered tick had already seen.
    admin_withdrawn: Option<bool>,
}

impl TickOutcome {
    fn answered(verdict: SessionVerdict) -> Self {
        Self {
            verdict,
            answered: true,
            admin_withdrawn: None,
        }
    }

    fn unanswered() -> Self {
        Self {
            verdict: SessionVerdict::Keep,
            answered: false,
            admin_withdrawn: None,
        }
    }
}

/// `session_tick_within` that also says whether the tick was answered (see [`TickOutcome`]).
async fn session_tick_outcome_within(
    state: &AppState,
    user_id: Uuid,
    recheck: &SessionRecheck,
    limit: StdDuration,
) -> TickOutcome {
    // the connection the tick asked last is the one to condemn, and one the tick's future drops
    // when the bound runs out is closed, not put back in the pool (see `TICK_CONNECTION`)
    let scope = pg_pool::TickScope::session_tick(limit);
    let tick = TICK_CONNECTION.scope(
        scope.clone(),
        ask_the_session_gates(state, user_id, recheck),
    );
    match tokio::time::timeout(limit, tick).await {
        Ok(outcome) => outcome,
        Err(_elapsed) => {
            // (the tick future is gone, the connection it held with it: closed)
            let asked = scope.asked();
            let first_report = state
                .business_db
                .as_ref()
                .is_none_or(|pool| pool.mark_stalled(asked));
            if first_report {
                tracing::warn!(
                    user_id = %user_id,
                    bound = ?limit,
                    "session re-check got no answer from the database within its bound; keeping the session, the connection is replaced and the next tick asks again",
                );
            } else {
                // one warning per stalled connection, not one per open session and tick
                tracing::debug!(
                    user_id = %user_id,
                    bound = ?limit,
                    "session re-check got no answer from the database within its bound (still stalled)",
                );
            }
            TickOutcome::unanswered()
        }
    }
}

/// The unbounded body of a tick: the account status, then the gate of `recheck`.
async fn ask_the_session_gates(
    state: &AppState,
    user_id: Uuid,
    recheck: &SessionRecheck,
) -> TickOutcome {
    let stored_admin = match read_account_standing(state, &user_id, PausedRule::Refuse).await {
        Ok(AccountRow::Stored { is_admin }) => is_admin,
        // no row: no platform authority either (the user is not known to us)
        Ok(AccountRow::Missing) => false,
        // VEZHA-96: the status could not be read at this tick (the check answers 503
        // then). The session was authorised at its upgrade and a database hiccup must
        // not end every open terminal: keep it, the next tick asks again. (A new upgrade
        // in the same hiccup is refused by the extractor.)
        Err(err) if err.status == StatusCode::SERVICE_UNAVAILABLE => {
            tracing::warn!(
                user_id = %user_id,
                "session re-check could not read the account status; keeping the session until the next tick",
            );
            return TickOutcome::unanswered();
        }
        Err(err) => {
            tracing::info!(
                code = ?err.code,
                user_id = %user_id,
                "session invalidated mid-flight (user blocked/deleted); closing",
            );
            return TickOutcome::answered(SessionVerdict::End);
        }
    };
    // what the stored flag says about the platform authority the session was captured with
    let admin_withdrawn = match recheck {
        SessionRecheck::PlatformAdmin => None,
        SessionRecheck::RemoteControl { auth, .. }
        | SessionRecheck::AdminHistory { auth, .. }
        | SessionRecheck::ServerAccess { auth, .. } => Some(auth.is_admin && !stored_admin),
    };
    let (server_id, gate) = match recheck {
        SessionRecheck::PlatformAdmin => {
            if stored_admin {
                return TickOutcome::answered(SessionVerdict::Keep);
            }
            tracing::info!(
                user_id = %user_id,
                "session invalidated mid-flight (platform admin role withdrawn); closing",
            );
            return TickOutcome::answered(SessionVerdict::End);
        }
        SessionRecheck::RemoteControl { server_id, auth }
        | SessionRecheck::AdminHistory { server_id, auth } => {
            let auth = current_authority(user_id, auth, stored_admin);
            let gate = match verify_server_admin_access_with(
                state,
                *server_id,
                &auth,
                LookupFailure::Surface,
            )
            .await
            {
                // BERSERK fix batch 2 (VEZHA-146): the second gate of the tunnels' upgrade is
                // asked again too, by the very function the upgrade calls: a server paused, or
                // whose licence lapsed, after the session opened ends it at this tick. Its
                // refusals are 403 (end); a lookup that fails is a 503 and, like every
                // failed lookup of a tick, keeps the session (unanswered). The history stream
                // (`AdminHistory`) never had this gate and does not get it.
                Ok(cluster_id) if matches!(recheck, SessionRecheck::RemoteControl { .. }) => {
                    require_remote_session_allowed(state, *server_id)
                        .await
                        .map(|()| cluster_id)
                }
                other => other,
            };
            (*server_id, gate)
        }
        SessionRecheck::ServerAccess {
            server_id,
            auth,
            full_command_lines,
        } => {
            // VEZHA-219: the platform-admin flag of the upgrade is a snapshot; the tick holds
            // the STORED one (read with the status above, no extra query), and a platform
            // admin who lost it is asked as a non-admin. A token that gave no verdict
            // (`NoClaim`, `Unknown`) never lowered that stored flag, so it cannot lower this.
            let auth = current_authority(user_id, auth, stored_admin);
            (
                *server_id,
                match full_command_lines
                    .as_ref()
                    .filter(|flag| flag.load(AtomicOrdering::SeqCst))
                {
                    // the membership gate and, for a stream that shows full command lines, the
                    // role (one ladder: the answer is the membership's)
                    Some(flag) => {
                        match server_role_allows_with(
                            state,
                            *server_id,
                            &auth,
                            cluster_role_rank(FULL_COMMAND_LINE_MIN_ROLE),
                            LookupFailure::Surface,
                        )
                        .await
                        {
                            Ok((cluster_id, allowed)) => {
                                if !allowed {
                                    flag.store(false, AtomicOrdering::SeqCst);
                                    tracing::info!(
                                        user_id = %user_id,
                                        server_id = %server_id,
                                        "live-telemetry stream: the caller is no longer an Admin; command lines are redacted from now on",
                                    );
                                }
                                Ok(cluster_id)
                            }
                            Err(err) => Err(err),
                        }
                    }
                    None => {
                        verify_server_access_with(state, *server_id, &auth, LookupFailure::Surface)
                            .await
                    }
                },
            )
        }
    };
    // a gate that could not ask (a failed lookup: 500, an unreadable status: 503) kept the
    // session without deciding anything: that tick was not answered
    let answered = !matches!(&gate, Err(err) if !is_access_refusal(err));
    TickOutcome {
        verdict: gate_verdict(user_id, server_id, gate),
        answered,
        admin_withdrawn,
    }
}

/// The authority a session holds at this tick (VEZHA-219): the one captured at its upgrade,
/// except that a captured platform admin (`is_admin`) whose STORED flag is no longer true has
/// lost that part of it. The gate is then asked as a non-admin: the cluster side of the
/// user (the Owner, a member, a grant) is decided as ever, and a user who had nothing but the
/// platform flag is refused (403) and ends. A session captured without the flag is never
/// touched: the flag cannot give it anything it did not have, so it cannot take anything.
fn current_authority(user_id: Uuid, captured: &AuthContext, stored_admin: bool) -> AuthContext {
    if captured.is_admin && !stored_admin {
        tracing::debug!(
            user_id = %user_id,
            "session re-check: the platform admin role is withdrawn; asking the gate as a non-admin",
        );
        return AuthContext {
            user_id: captured.user_id,
            is_admin: false,
        };
    }
    captured.clone()
}

/// What a tick decides from the answer of the gate: only a REFUSAL (403, 404) ends the
/// session; an answer that is not one (a failed lookup: 500, an unavailable status: 503)
/// keeps it and is logged at warn. Kept apart from `session_tick` so the table of answers
/// is a plain function.
fn gate_verdict(user_id: Uuid, server_id: Uuid, gate: Result<Uuid, ApiError>) -> SessionVerdict {
    match gate {
        Ok(_) => SessionVerdict::Keep,
        Err(err) if is_access_refusal(&err) => {
            tracing::info!(
                code = format_args!("0x{:08X}", err.code),
                user_id = %user_id,
                %server_id,
                "session invalidated mid-flight (access to the server withdrawn); closing",
            );
            SessionVerdict::End
        }
        // The gate could not answer (a database error): not a refusal. Keep the session.
        Err(err) => {
            tracing::warn!(
                code = format_args!("0x{:08X}", err.code),
                user_id = %user_id,
                %server_id,
                "session re-check of the server access failed; keeping the session until the next tick",
            );
            SessionVerdict::Keep
        }
    }
}

/// Resolves when a tick decides the session must end (never otherwise). Shared by the
/// WebSocket wrapper below and the SSE stream (`take_until`).
async fn session_watchdog(
    state: Arc<AppState>,
    user_id: Uuid,
    recheck: SessionRecheck,
) -> abuse_limits::SessionEnd {
    session_watchdog_within(state, user_id, recheck, SESSION_TICK_TIMEOUT).await
}

/// `session_watchdog` with the bound of one tick as a parameter (the tests use a short one).
/// Returns why the session ended: the maximum age (`SessionEnd::MaxAge`) or a withdrawal.
async fn session_watchdog_within(
    state: Arc<AppState>,
    user_id: Uuid,
    recheck: SessionRecheck,
    tick_limit: StdDuration,
) -> abuse_limits::SessionEnd {
    let mut interval = tokio::time::interval(WS_REAUTH_INTERVAL);
    interval.tick().await; // skip immediate first tick
    let mut grace = UnansweredTicks::default();
    // VEZHA-22 (E): the maximum age of a remote-control session (`WS_MAX_SESSION_SECS`), counted
    // from here (the upgrade). It is raced against the WHOLE tick (biased: the age wins when both
    // are ready), so a session does not outlive it by up to a minute, nor by a tick that is slow
    // in the database or at the identity provider (VEZHA-22 fix batch 2).
    let max_age = session_max_age(&state, &recheck);
    let age_limit = async {
        match max_age {
            Some(age) => tokio::time::sleep(age).await,
            None => std::future::pending::<()>().await,
        }
    };
    tokio::pin!(age_limit);
    loop {
        let tick = async {
            interval.tick().await;
            let outcome = session_tick_outcome_within(&state, user_id, &recheck, tick_limit).await;
            grace.learn(&outcome);
            let verdict = grace.after_tick(
                outcome,
                state.session_unanswered_tick_limit,
                recheck.holds_admin_authority(grace.admin_withdrawn),
            );
            if verdict == SessionVerdict::End {
                if outcome.verdict == SessionVerdict::Keep {
                    tracing::warn!(
                        user_id = %user_id,
                        unanswered_ticks = grace.count,
                        limit = state.session_unanswered_tick_limit,
                        "session ended: the re-check could not be answered for too many ticks in a row (SESSION_UNANSWERED_TICK_LIMIT); the session is not an administrator's",
                    );
                }
                return true;
            }
            // VEZHA-22 (E): an account disabled or deleted at the IDENTITY PROVIDER ends the
            // session too (see `idp_standing`). Asked after our own database (a session our
            // database already ends does not cost a lookup), outside the tick's bound and the
            // unanswered-tick count: a lookup that gets no answer keeps the session (fail open)
            // and never counts toward that limit.
            let idp = state.idp_standing.account(&state.oidc, user_id).await;
            if idp.withdraws() {
                tracing::info!(
                    user_id = %user_id,
                    standing = ?idp,
                    "session invalidated mid-flight (the account is disabled or deleted at the identity provider); closing",
                );
                return true;
            }
            false
        };
        tokio::select! {
            biased;
            _ = &mut age_limit => {
                tracing::info!(
                    user_id = %user_id,
                    max_age_secs = max_age.map_or(0, |age| age.as_secs()),
                    "session ended: it reached its maximum age (WS_MAX_SESSION_SECS)",
                );
                return abuse_limits::SessionEnd::MaxAge;
            }
            ended = tick => {
                if ended {
                    return abuse_limits::SessionEnd::Withdrawn;
                }
            }
        }
    }
}

/// The maximum age of the session `recheck` guards: `WS_MAX_SESSION_SECS` for the three
/// remote-control tunnels (terminal, VNC, docker exec: root-level control of a host), none for the
/// dashboard and the two SSE streams (a read-only view; the watchdog still asks every tick).
///
/// What is NOT a bound, on purpose: the ACCESS TOKEN's expiry. A terminal outlives the 5-minute
/// token (the SPA refreshes the cookie out of band, the session was authorised at its upgrade and
/// the watchdog re-asks our database and the identity provider every minute), so the token's
/// `exp` is not read here; the maximum age is what bounds a session whose account stays valid.
fn session_max_age(state: &AppState, recheck: &SessionRecheck) -> Option<StdDuration> {
    match recheck {
        SessionRecheck::RemoteControl { .. } => state.abuse.settings.ws_max_session,
        SessionRecheck::PlatformAdmin
        | SessionRecheck::AdminHistory { .. }
        | SessionRecheck::ServerAccess { .. } => None,
    }
}

/// The default of `SESSION_UNANSWERED_TICK_LIMIT` (VEZHA-214): the number of CONSECUTIVE
/// watchdog ticks that could not be answered (the database could not be asked) after which the
/// session of a non-administrator ends. 5 ticks of 60 s = about 5 minutes of outage. This is
/// the conservative default of a decision that is the OWNER'S (VEZHA-214 left it open: without
/// a bound a user revoked while a session-holding process cannot reach the database keeps the
/// session for the outage plus up to a minute; a bound also ends sessions that a short
/// outage should not). It is changed with the environment variable, no rebuild: a larger number
/// is a longer grace, 0 turns the bound off (the behaviour before VEZHA-214).
const DEFAULT_SESSION_UNANSWERED_TICK_LIMIT: u32 = 5;

/// The largest value of `SESSION_UNANSWERED_TICK_LIMIT`: 1440 ticks of 60 s = one day. Start-up
/// refuses more (a typo such as 100000 would be "never" by another name).
const MAX_SESSION_UNANSWERED_TICK_LIMIT: u32 = 1440;

/// Reads `SESSION_UNANSWERED_TICK_LIMIT`: unset or blank = the default, otherwise a whole number
/// from 0 (no bound) to `MAX_SESSION_UNANSWERED_TICK_LIMIT`; anything else is an error that
/// stops the start-up (the same rule as `TRUSTED_PROXY_COUNT`).
fn parse_session_unanswered_tick_limit(raw: Option<&str>) -> Result<u32, String> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(DEFAULT_SESSION_UNANSWERED_TICK_LIMIT);
    };
    match raw.parse::<u32>() {
        Ok(limit) if limit <= MAX_SESSION_UNANSWERED_TICK_LIMIT => Ok(limit),
        _ => Err(format!(
            "SESSION_UNANSWERED_TICK_LIMIT must be a whole number from 0 (no bound) to \
             {MAX_SESSION_UNANSWERED_TICK_LIMIT} (consecutive 60 s watchdog ticks that could not \
             reach the database before a non-administrator's session ends), got {raw:?}"
        )),
    }
}

/// The count of consecutive unanswered ticks of ONE session (VEZHA-214).
#[derive(Default)]
struct UnansweredTicks {
    count: u32,
    /// The last thing a tick learned about the session's platform-admin flag (`TickOutcome::admin_withdrawn`):
    /// once a tick has seen it withdrawn, the session is no administrator's for the count, whatever
    /// the authority of its upgrade said.
    admin_withdrawn: bool,
}

impl UnansweredTicks {
    /// Remembers what the tick learned about the session's platform-admin flag; call it BEFORE
    /// asking `SessionRecheck::holds_admin_authority(self.admin_withdrawn)` for the tick.
    fn learn(&mut self, outcome: &TickOutcome) {
        if let Some(withdrawn) = outcome.admin_withdrawn {
            self.admin_withdrawn = withdrawn;
        }
    }

    /// Takes the outcome of a tick and decides: a tick that decided something ends or keeps the
    /// session as it said and RESETS the count (the database answered, so the revocation check
    /// works again); an unanswered one adds to the count and ends the session of a
    /// non-administrator once the count reaches `limit` (0 = no bound). `admin` sessions
    /// (`SessionRecheck::holds_admin_authority`) are never ended by the count: their tunnels
    /// are the repair terminals of an outage.
    fn after_tick(&mut self, outcome: TickOutcome, limit: u32, admin: bool) -> SessionVerdict {
        if outcome.answered {
            self.count = 0;
            return outcome.verdict;
        }
        self.count = self.count.saturating_add(1);
        if limit > 0 && self.count >= limit && !admin {
            return SessionVerdict::End;
        }
        outcome.verdict
    }
}

/// Runs `session` until it ends or the watchdog ends it; says which (`SessionEnd`). The session
/// future is dropped when this returns: a handler that wants to tell the browser why (the maximum
/// age) keeps the socket outside the future (`&mut socket`) and writes to it afterwards.
async fn run_ws_with_session_watchdog<F>(
    state: Arc<AppState>,
    user_id: Uuid,
    recheck: SessionRecheck,
    session: F,
) -> abuse_limits::SessionEnd
where
    F: std::future::Future<Output = ()>,
{
    let watchdog = session_watchdog(state, user_id, recheck);
    tokio::pin!(session);
    tokio::pin!(watchdog);
    tokio::select! {
        _ = &mut session => abuse_limits::SessionEnd::SessionOver,
        end = &mut watchdog => {
            // the session future is dropped with this function; a socket it only borrowed stays
            end
        }
    }
}

async fn verify_server_access(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
) -> Result<Uuid, ApiError> {
    verify_server_access_with(state, server_id, auth, LookupFailure::Deny).await
}

/// `verify_server_access` with a choice of what a membership lookup that FAILS means (see
/// [`LookupFailure`]): the request gates use `Deny` (no access, as always), the session
/// watchdog `Surface` (a 500 that is not a refusal).
async fn verify_server_access_with(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
    on_failure: LookupFailure,
) -> Result<Uuid, ApiError> {
    if auth.is_admin {
        return get_server_cluster_id(state, server_id).await;
    }
    let cluster_id = get_server_cluster_id(state, server_id).await?;
    let has_access = has_cluster_membership_with(state, cluster_id, auth, on_failure).await?;
    if !has_access {
        return Err(ApiError::forbidden(
            ERR_NO_ACCESS_TO_SERVER,
            "No access to this server",
        ));
    }
    Ok(cluster_id)
}

/// The code of the membership refusal of every server route ("No access to this server").
const ERR_NO_ACCESS_TO_SERVER: u64 = 0x00030022;

/// The one place that turns a minimum cluster role into a 403 for a server route:
/// membership first (an outsider gets the "No access to this server" answer of every
/// server route, an unknown server a 404), then the caller's effective rank against
/// `max_rank` (lower = more privileged, see `cluster_role_rank`) through
/// `server_role_allows_with` (platform admins pass, grant holders count as Owner), and
/// `code` / `text` are the denial of the route family. Returns the server's cluster id.
/// The `verify_server_*_access` gates below are one call each, so the ladder exists
/// once and the gates differ only by their rank, code and text.
async fn verify_server_role(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
    max_rank: u8,
    code: u64,
    text: &str,
) -> Result<Uuid, ApiError> {
    verify_server_role_with(
        state,
        server_id,
        auth,
        max_rank,
        code,
        text,
        LookupFailure::Deny,
    )
    .await
}

/// `verify_server_role` with a choice of what a membership lookup that FAILS means (see
/// [`LookupFailure`]); the ladder is the same.
async fn verify_server_role_with(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
    max_rank: u8,
    code: u64,
    text: &str,
    on_failure: LookupFailure,
) -> Result<Uuid, ApiError> {
    let required = role_label(Some(max_rank));
    let (cluster_id, rank) = match server_role_rank_with(state, server_id, auth, on_failure).await {
        Ok(found) => found,
        // an outsider: the membership answer of every server route, with the same line as a
        // role refusal (VEZHA-226): it is a probe of a gated route all the same
        Err(error) if error.code == ERR_NO_ACCESS_TO_SERVER => {
            return Err(refuse_role(
                auth,
                GateResource::Server(server_id),
                required,
                role_label(None),
                error.code,
                error.message,
            ));
        }
        Err(error) => return Err(error),
    };
    if rank <= max_rank {
        Ok(cluster_id)
    } else {
        Err(refuse_role(
            auth,
            GateResource::Server(server_id),
            required,
            role_label(Some(rank)),
            code,
            text,
        ))
    }
}

/// Stricter version of `verify_server_access` for "remote control"
/// endpoints — terminal, VNC, docker-exec — where the user can drive
/// arbitrary commands on the host. Requires the caller's effective
/// cluster role to be Owner or Admin (rank ≤ 2). Viewer and Manager
/// can still see metrics and audit logs but cannot start an
/// interactive session.
///
/// Platform admins always pass. Owners always pass. Grant-holders
/// pass because TASK-039-J makes their effective rank `Owner`.
/// `cluster_members` rows with `Manager` or `Viewer` role get 403.
async fn verify_server_admin_access(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
) -> Result<Uuid, ApiError> {
    verify_server_admin_access_with(state, server_id, auth, LookupFailure::Deny).await
}

/// The remote-control gate with a choice of what a membership lookup that FAILS means (see
/// [`LookupFailure`]). The upgrade of the three tunnels calls it as `Deny` (through
/// `verify_server_admin_access`); the session watchdog asks it again every tick as `Surface`
/// (VEZHA-139): one ladder, one code and one text.
async fn verify_server_admin_access_with(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
    on_failure: LookupFailure,
) -> Result<Uuid, ApiError> {
    verify_server_role_with(
        state,
        server_id,
        auth,
        cluster_role_rank("Admin"),
        0x000B0009,
        "Admin or Owner role required for remote-control sessions",
        on_failure,
    )
    .await
}

/// Role gate for reading the logs of a docker container (VEZHA-141). Container
/// logs commonly carry credentials and personal data, and the terminal, VNC and
/// docker exec routes already need Admin to reach the same data, so the read is
/// held to the same level: Owner or Admin (rank <= 2). Same ladder
/// (`server_role_allows_with`), platform-admin and grant-holder rules and
/// membership-first order as `verify_server_admin_access`, with its own code and
/// text because that message is about remote-control sessions.
///
/// Call it right after `require_user`, before the container id is used and before
/// anything is sent to the agent.
async fn verify_server_container_logs_access(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
) -> Result<Uuid, ApiError> {
    verify_server_role(
        state,
        server_id,
        auth,
        cluster_role_rank("Admin"),
        0x000B000C,
        "Admin or Owner role required to read container logs on a server",
    )
    .await
}

/// Role gate for the routes that change a host without opening an
/// interactive session: start / stop / restart a service or a docker
/// container and prune docker images (VEZHA-137). Requires the caller's
/// effective cluster role to be Owner, Admin or Manager (rank <= 3), so the
/// read-only Viewer role cannot take a service down. Same ladder, same
/// platform-admin and grant-holder rules and same 403 shape as
/// `verify_server_admin_access`; membership is checked first, so an outsider
/// still gets the "No access to this server" answer of every server route.
///
/// Call it before anything is sent to the agent.
async fn verify_server_manager_access(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
) -> Result<Uuid, ApiError> {
    verify_server_role(
        state,
        server_id,
        auth,
        cluster_role_rank("Manager"),
        0x000B000A,
        "Manager, Admin or Owner role required to control services and docker on a server",
    )
    .await
}

/// Role gate for the WRITE routes of the directory-integrity and web-forensic
/// features (VEZHA-104): create a watch, run a snapshot now, start / delete a
/// diff, start / delete a forensic report (a log scan of up to 30 days). The
/// agent executes every one of them on the host, so the read-only Viewer role
/// is refused. Update / delete of a watch and the baseline reset, which can
/// blind the monitoring, need `verify_server_integrity_admin_access`
/// (VEZHA-211). Same ladder, platform-admin and grant-holder rules and
/// membership-first order as
/// `verify_server_manager_access` (Owner, Admin or Manager pass), with its own
/// code and text because that message is about services and docker.
///
/// Call it right after `require_user`, before the licence check and before
/// anything is sent to the agent. The read routes of the same features (list,
/// get, status, chunk) are held to the same level by
/// `verify_server_forensics_read_access` (VEZHA-216).
async fn verify_server_forensics_write_access(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
) -> Result<Uuid, ApiError> {
    verify_server_role(
        state,
        server_id,
        auth,
        cluster_role_rank("Manager"),
        0x000B000B,
        "Manager, Admin or Owner role required to change integrity watches or run forensic scans on a server",
    )
    .await
}

/// Role gate for the three integrity operations that can BLIND file-integrity
/// monitoring (VEZHA-211): update a watch (an update whose excludes are `**` watches
/// nothing, which is a delete), delete a watch (its snapshots and baseline go with it) and
/// reset a baseline (every snapshot taken so far is wiped, so earlier tampering is no
/// longer a difference). Separation of duties: the Manager who creates watches, runs
/// snapshots and starts diffs and scans (`verify_server_forensics_write_access`) cannot
/// also switch the monitoring off. Owner or Admin (rank <= 2) pass; same ladder,
/// platform-admin and grant-holder rules and membership-first order as the other gates,
/// with its own code and text.
///
/// This is a DEFAULT of the product owner, documented in TESTING.md: the Manager level is
/// restored by calling `verify_server_forensics_write_access` instead of this gate in the
/// three handlers (`integrity_watch_update`, `integrity_watch_delete`,
/// `integrity_reset_baseline`).
///
/// Call it right after `require_user`, before the licence check, before the ids are
/// validated and before anything is sent to the agent.
async fn verify_server_integrity_admin_access(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
) -> Result<Uuid, ApiError> {
    verify_server_role(
        state,
        server_id,
        auth,
        cluster_role_rank("Admin"),
        0x000B000E,
        "Admin or Owner role required to change or delete integrity watches or reset the baseline",
    )
    .await
}

/// Role gate for the READ routes of the directory-integrity and web-forensic
/// features (VEZHA-216): forensic report status and chunk, integrity watch list
/// and get, snapshot list, diff status and chunk. What the agent answers is
/// the customer's web access-log analysis (client IPs and the URL paths they
/// requested), the watch configuration (watched directories, include and
/// exclude globs), snapshot metadata and file-level diffs (paths, sizes and
/// SHA-256 hashes, never file contents), so a read-only Viewer is refused.
/// Manager is the minimum, not Admin: a Manager may already start a scan and a
/// diff and create watches (`verify_server_forensics_write_access`), and the
/// status and chunk routes are how it reads back what it started. Same ladder,
/// platform-admin and grant-holder rules and membership-first order as the
/// write gate, with its own code and text because that message is about
/// changing watches and running scans.
///
/// Call it right after `require_user`, before the licence check, before the
/// ids are validated and before anything is sent to the agent.
async fn verify_server_forensics_read_access(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
) -> Result<Uuid, ApiError> {
    verify_server_role(
        state,
        server_id,
        auth,
        cluster_role_rank("Manager"),
        0x000B000D,
        "Manager, Admin or Owner role required to read integrity watches, snapshots, diffs and forensic reports on a server",
    )
    .await
}

/// Whether the agent DID what an integrity / forensic write asked for.
///
/// `run_agent_json_command` only checks `CommandResult.success`, and the agent
/// sets that to true for every one of these commands (`send_cmd_json`, the
/// forensic arms of `grpc/stream.rs`): a refusal travels INSIDE the output, as
/// `{"ok": false, "error": "..."}` (watch set, reset baseline, an invalid id) or
/// as a bare `{"error": "..."}` (diff start: watch or snapshot not found, a
/// panicked worker). The route still passes such a reply through unchanged (the
/// UI reads it), but nothing happened on the host, so no audit row is written
/// for it. `{"ok": true, ...}` and the `{"reportId": ...}` of a started scan or
/// diff are accepted.
fn agent_reply_accepted(reply: &serde_json::Value) -> bool {
    reply.get("ok").and_then(serde_json::Value::as_bool) != Some(false)
        && reply.get("error").is_none_or(serde_json::Value::is_null)
}

/// One `audit_log` row for an ALLOWED, SUCCESSFUL write on a server, in the
/// shape of the terminal rows: `resource_type` "Server", `resource_id` the
/// server, the client IP, small JSON metadata. Written under the cluster of
/// the server (the value `verify_server_*` returned), never the path's. A
/// failed write is counted and logged at ERROR (like every other audit row of this API,
/// `record_audit_write_failure`), so the action the user asked for is never failed by it
/// and the gap is not silent; with no business database
/// (the in-memory store) nothing is written.
async fn audit_server_write(
    state: &AppState,
    headers: &HeaderMap,
    cluster_id: Uuid,
    auth: &AuthContext,
    server_id: Uuid,
    action: &str,
    metadata: serde_json::Value,
) {
    let Some(ref pool) = state.business_db else {
        return;
    };
    let ip = extract_client_ip(headers);
    write_audit_log_on_pool(
        pool,
        cluster_id,
        auth.user_id,
        action,
        "Server",
        Some(server_id),
        Some(&metadata.to_string()),
        ip.as_deref(),
    )
    .await;
}

/// Whether the agent ANSWERED that the command changed nothing (VEZHA-211): the delete of a
/// watch that was already gone (`{"ok": true, "note": "watch did not exist"}`) and a snapshot
/// run that did not start because another cycle was running (`{"ok": true, "started": false,
/// "busy": true}`; `agent/src/integrity.rs`) and the delete of a forensic report that was
/// already gone (`{"ok": true, "note": "report not found"}`; `agent/src/metrics/webstats.rs`,
/// added by the VEZHA-211 QA: the same kind of reply as the watch). All are accepted replies
/// (`agent_reply_accepted`) but no action happened on the host, which is what an audit row
/// records, so they leave no row: the same rule as for a refusal and for an agent failure
/// (VEZHA-142), and what the caller wanted to know (the watch is gone, a cycle is running) is in
/// the reply it gets. The diff delete cannot be told: the agent answers a plain `{"ok": true}`
/// whether the report existed or not.
fn agent_reply_changed_nothing(reply: &serde_json::Value) -> bool {
    reply.get("started").and_then(serde_json::Value::as_bool) == Some(false)
        || matches!(
            reply.get("note").and_then(serde_json::Value::as_str),
            Some("watch did not exist" | "report not found")
        )
}

/// Why the outcome of an agent command that WAS sent is unknown (VEZHA-211), from the error
/// the call ended in; `None` for every other error. The command had left the backend and the
/// agent may well have run it:
/// - the 30 s wait ended with no answer (504, `0x000D0013` on the local stream, `0x000D0015` on
///   the NATS relay: the hub and the relay only time out after the command was sent),
/// - the agent answered with an output that is not JSON (`0x000D0034`), or the NATS reply
///   envelope was not (`0x00FF000D`),
/// - the way back was lost after the command was sent (`reply_lost`): the hub dropped the waiter
///   (502 `0x000D0008` since VEZHA-151, a 500 before; its text is `COMMAND_WAITER_DROPPED`; the same code and a different
///   text, `Send to agent failed`, mean the command never left and are NOT recorded), or the
///   relay's reply subscription closed after the publish (502 `0x000D0014`).
///
/// Errors that happen BEFORE the command leaves (no agent, a failed publish) and the agent's own
/// `success: false` (`0x000D0033`) mean it did not run, and stay unaudited.
fn unknown_outcome_reason(error: &ApiError) -> Option<&'static str> {
    match error.code {
        codes::ERR_AGENT_COMMAND_TIMED_OUT | codes::ERR_AGENT_RELAY_TIMED_OUT => Some("timeout"),
        0x000D0034 | 0x00FF000D => Some("unparsable_reply"),
        codes::ERR_AGENT_RELAY_REPLY_LOST => Some("reply_lost"),
        codes::ERR_AGENT_SEND_FAILED if error.message == grpc_modes::COMMAND_WAITER_DROPPED => {
            Some("reply_lost")
        }
        _ => None,
    }
}

/// The audit row an integrity / forensic write leaves, written by
/// `run_agent_json_command_audited` once the call has ended (VEZHA-104, VEZHA-211).
struct AuditedWrite<'a> {
    headers: &'a HeaderMap,
    /// The cluster of the server, as the role gate returned it.
    cluster_id: Uuid,
    auth: &'a AuthContext,
    action: &'static str,
    /// Small JSON, ids and paths only: never what the agent answered.
    metadata: serde_json::Value,
}

/// `run_agent_json_command` for a write that leaves an audit row. The row is a record of what
/// was done on the host, so:
/// - the agent ACCEPTED the command and changed something: one row with `metadata`;
/// - the call ended with an unknown outcome (`unknown_outcome_reason`): one row with the same
///   action and `metadata` plus `"outcome": "unknown"` and a fixed `"reason"` (`timeout`,
///   `unparsable_reply` or `reply_lost`), never the agent's text; a row without `outcome` is a success;
/// - the agent refused, failed, answered that nothing changed (`agent_reply_changed_nothing`),
///   or the command never left: no row. A refused CALLER (a role or membership 403) never gets
///   here, and is not recorded either (the policy of VEZHA-142).
///
/// The reply or the error is returned as it always was.
async fn run_agent_json_command_audited(
    state: &AppState,
    server_id: Uuid,
    cmd_type: i32,
    params: HashMap<String, String>,
    audit: AuditedWrite<'_>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let outcome = run_agent_json_command(state, server_id, cmd_type, params).await;
    let metadata = match &outcome {
        Ok(Json(reply)) if agent_reply_accepted(reply) && !agent_reply_changed_nothing(reply) => {
            Some(audit.metadata.clone())
        }
        Ok(_) => None,
        Err(error) => unknown_outcome_reason(error).map(|reason| {
            let mut metadata = audit.metadata.clone();
            if let Some(map) = metadata.as_object_mut() {
                map.insert("outcome".into(), serde_json::json!("unknown"));
                map.insert("reason".into(), serde_json::json!(reason));
            }
            metadata
        }),
    };
    if let Some(metadata) = metadata {
        audit_server_write(
            state,
            audit.headers,
            audit.cluster_id,
            audit.auth,
            server_id,
            audit.action,
            metadata,
        )
        .await;
    }
    outcome
}

/// Membership check plus the caller's effective rank against `max_rank`
/// (lower = more privileged, see `cluster_role_rank`). Returns the server's
/// cluster id and whether the rank is high enough; a caller without any
/// access to the server's cluster is an error here, like everywhere else.
/// Platform admins always pass. `on_failure` is what a membership lookup that FAILS
/// means (see [`LookupFailure`]).
async fn server_role_allows_with(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
    max_rank: u8,
    on_failure: LookupFailure,
) -> Result<(Uuid, bool), ApiError> {
    let (cluster_id, rank) = server_role_rank_with(state, server_id, auth, on_failure).await?;
    Ok((cluster_id, auth.is_admin || rank <= max_rank))
}

/// The membership check and the caller's effective rank behind [`server_role_allows_with`],
/// for the gates that also need the rank (the refusal log, VEZHA-226): the server's cluster id
/// and the rank (a caller with no role, and an unrecognised role, rank `u8::MAX`; a platform
/// admin ranks as Owner without a lookup).
async fn server_role_rank_with(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
    on_failure: LookupFailure,
) -> Result<(Uuid, u8), ApiError> {
    let cluster_id = verify_server_access_with(state, server_id, auth, on_failure).await?;
    if auth.is_admin {
        return Ok((cluster_id, cluster_role_rank("Owner")));
    }
    let rank = if let Some(ref pool) = state.business_db {
        let guard = pool.get().await?;
        let client: &tokio_postgres::Client = &*guard;
        get_caller_cluster_role_db(client, cluster_id, auth)
            .await?
            .unwrap_or(u8::MAX)
    } else {
        let store = state.store.read().await;
        get_caller_cluster_role_mem(&store, cluster_id, auth).unwrap_or(u8::MAX)
    };
    Ok((cluster_id, rank))
}

async fn get_server_cluster_id(state: &AppState, server_id: Uuid) -> Result<Uuid, ApiError> {
    lookup_server_cluster(state, server_id, None).await
}

/// Whether the `{cluster_id}` of a server sub-resource path names the cluster that OWNS the
/// server (VEZHA-145). The ONE comparison every route of `/api/clusters/{cluster_id}/servers/
/// {server_id}/...` makes, whichever lookup it runs: a path id that is not a UUID is not the
/// owner's either, so it is refused like any other cluster (a malformed id used to be ignored
/// by every route but the terminal).
fn path_cluster_owns_server(path_cluster: &str, server_cluster: Uuid) -> bool {
    path_cluster_owns(path_cluster, server_cluster)
}

/// The comparison itself, for any object that belongs to one cluster (a server, VEZHA-145; an
/// alert rule, rule group, process favourite or incident, VEZHA-121): the `{cluster_id}` of the
/// path names the object's cluster. A path id that is not a UUID is not the cluster's either.
fn path_cluster_owns(path_cluster: &str, object_cluster: Uuid) -> bool {
    Uuid::parse_str(path_cluster).is_ok_and(|path| path == object_cluster)
}

/// VEZHA-121: the ONE rule of every id-addressed route under `/api/clusters/{cluster_id}/...` that
/// is not a server sub-resource (alert rule update / delete, rule group get / update / delete,
/// process favourite delete, incident get / events / metrics; acknowledge binds the incident in
/// its own statement). The object the id names must belong to the path cluster, and a path that
/// is not its cluster answers exactly like an unknown id of the route (`unknown` is the route's
/// own not-found answer: the same status, code and text), for every caller and before membership
/// is looked at, so the answer is no oracle for an object of a cluster the caller is not in.
fn require_object_in_path_cluster(
    path_cluster: &str,
    object_cluster: Uuid,
    unknown: impl FnOnce() -> ApiError,
) -> Result<(), ApiError> {
    if path_cluster_owns(path_cluster, object_cluster) {
        Ok(())
    } else {
        Err(unknown())
    }
}

/// The lowest cluster role that may UPDATE or DELETE an alert rule, an alert rule group or a
/// process favorite THAT ANOTHER USER CREATED (VEZHA-125). ORCHESTRATOR DEFAULT pending the
/// owner's veto (TESTING.md, "Ownership of alert rules, groups and favorites"): the item's
/// creator, a cluster Admin, the cluster Owner (a grant holder ranks as Owner on every gate)
/// and a platform admin may modify it; a Manager or Viewer who is not the creator may not.
/// `"Owner"` drops the Admin (creator, Owner, platform admin: the old group and favorite
/// model); the old per-resource rules come back only by reverting the VEZHA-125 commit
/// (TESTING.md).
const CLUSTER_OBJECT_MODIFY_ANY_MIN_ROLE: &str = "Admin";

/// The ONE ownership rule of the update and delete routes of rules, groups and favorites
/// (VEZHA-125), from the caller's cluster rank (`None`: no access to the cluster; an outsider,
/// and a creator who has left the cluster, are refused: VEZHA-121). Fails closed: an unknown
/// role text ranks `u8::MAX`, which is neither an Admin nor, unless the creator, entitled.
fn caller_may_modify_cluster_object(caller_rank: Option<u8>, is_creator: bool) -> bool {
    match caller_rank {
        None => false,
        Some(_) if is_creator => true,
        Some(rank) => rank <= cluster_role_rank(CLUSTER_OBJECT_MODIFY_ANY_MIN_ROLE),
    }
}

/// [`caller_may_modify_cluster_object`] for the database path: `creator_id` is the stored
/// creator of the item, `cluster_id` the cluster it is bound to (the path cluster, once
/// `require_object_in_path_cluster` passed); `denied` is the route's own 403 (the ownership
/// codes are not role refusals: the role-refusal inventory lists them as such).
async fn require_may_modify_cluster_object_db(
    client: &tokio_postgres::Client,
    cluster_id: Uuid,
    creator_id: Uuid,
    auth: &AuthContext,
    denied: impl FnOnce() -> ApiError,
) -> Result<(), ApiError> {
    let caller_rank = get_caller_cluster_role_db(client, cluster_id, auth).await?;
    if caller_may_modify_cluster_object(caller_rank, creator_id == auth.user_id) {
        Ok(())
    } else {
        Err(denied())
    }
}

/// A server sub-resource route acts on the cluster that OWNS the server and refuses a path
/// whose cluster is not the server's, answering exactly like an unknown server id (VEZHA-145):
/// the same status, code and text, before membership or role is looked at, so the answer is no
/// oracle for the existence of a server in a cluster the caller is not a member of. Call it
/// right after sign-in (and after the server id is parsed) on every such route that has no
/// lookup of its own; it returns the server's cluster, the one the audit rows go under.
async fn require_server_in_path_cluster(
    state: &AppState,
    path_cluster: &str,
    server_id: Uuid,
) -> Result<Uuid, ApiError> {
    lookup_server_cluster(state, server_id, Some(path_cluster)).await
}

/// The server's cluster id, from the database or the in-memory store. With `path_cluster`
/// (VEZHA-145) a path that is not the owner's answers as the unknown server does.
async fn lookup_server_cluster(
    state: &AppState,
    server_id: Uuid,
    path_cluster: Option<&str>,
) -> Result<Uuid, ApiError> {
    if let Some(ref pool) = state.business_db {
        let _pool_guard = pool.get().await?;
        let client: &tokio_postgres::Client = &*_pool_guard;
        let row = client
            .query_opt(
                "SELECT cluster_id FROM servers WHERE id = $1",
                &[&server_id],
            )
            .await
            .map_err(|e| {
                error!(error = %error_chain(&e), "db error looking up server");
                ApiError::internal(0x00030023, "database error")
            })?;
        let Some(record) = row else {
            return Err(ApiError::not_found(
                codes::ERR_SERVER_NOT_FOUND,
                "Server not found",
            ));
        };
        let cluster_id: Uuid = record.get("cluster_id");
        if path_cluster.is_some_and(|path| !path_cluster_owns_server(path, cluster_id)) {
            return Err(ApiError::not_found(
                codes::ERR_SERVER_NOT_FOUND,
                "Server not found",
            ));
        }
        return Ok(cluster_id);
    }
    let store = state.store.read().await;
    let cluster_id = store
        .servers
        .get(&server_id)
        .map(|s| s.cluster_id)
        .ok_or_else(|| {
            ApiError::not_found(codes::ERR_SERVER_NOT_FOUND_IN_STORE, "Server not found")
        })?;
    if path_cluster.is_some_and(|path| !path_cluster_owns_server(path, cluster_id)) {
        return Err(ApiError::not_found(
            codes::ERR_SERVER_NOT_FOUND_IN_STORE,
            "Server not found",
        ));
    }
    Ok(cluster_id)
}

/// What a gate does with a lookup that FAILS (no database connection, a query error), as
/// opposed to one that answers "no" (VEZHA-139).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LookupFailure {
    /// The request gates: a lookup that cannot answer is "no access" (fail closed).
    Deny,
    /// The session watchdog: the failure is returned as an error (500), so that "this user
    /// was removed" (end the session) can be told from "the database did not answer" (keep
    /// the session, ask again at the next tick).
    Surface,
}

/// `ERR_MEMBERSHIP_LOOKUP_FAILED` (`codes.rs`) is the code of the error a lookup that failed
/// answers in [`LookupFailure::Surface`] mode.
use codes::ERR_MEMBERSHIP_LOOKUP_FAILED;

impl LookupFailure {
    /// `Ok(())`: carry on as if the lookup had found nothing; `Err`: give the error up.
    fn fold(self, err: ApiError) -> Result<(), ApiError> {
        match self {
            LookupFailure::Deny => Ok(()),
            LookupFailure::Surface => Err(err),
        }
    }

    fn query_failed(self, err: &tokio_postgres::Error) -> Result<(), ApiError> {
        if self == LookupFailure::Surface {
            warn!(error = %error_chain(err), "cluster membership lookup failed");
        }
        self.fold(ApiError::internal(
            ERR_MEMBERSHIP_LOOKUP_FAILED,
            "database error",
        ))
    }
}

/// Is the caller the owner, a member or a grant holder of the cluster? With
/// [`LookupFailure::Deny`] the answer is the historical one (a lookup that FAILS counts as no
/// membership, and the result is never an `Err`), with [`LookupFailure::Surface`] a failed
/// lookup is an `Err` (500).
async fn has_cluster_membership_with(
    state: &AppState,
    cluster_id: Uuid,
    auth: &AuthContext,
    on_failure: LookupFailure,
) -> Result<bool, ApiError> {
    if let Some(ref pool) = state.business_db {
        let client = match pool.get().await {
            Ok(g) => g,
            Err(err) => return on_failure.fold(err).map(|()| false),
        };
        // VEZHA-81: a deleted owner's cluster is the non-member answer (the one read of
        // `get_caller_cluster_role_db`); a failed read is no access under `Deny` (fail closed)
        // and a 500 under `Surface`.
        match owner_standing::cluster_hidden_from_caller(&client, cluster_id, auth.is_admin).await {
            Ok(true) => return Ok(false),
            Ok(false) => {}
            Err(err) => {
                on_failure.query_failed(&err)?;
                return Ok(false);
            }
        }
        let is_owner = match client
            .query_opt(
                "SELECT 1 FROM clusters WHERE id = $1 AND owner_id = $2",
                &[&cluster_id, &auth.user_id],
            )
            .await
        {
            Ok(row) => row.is_some(),
            Err(err) => {
                on_failure.query_failed(&err)?;
                false
            }
        };
        if is_owner {
            return Ok(true);
        }
        // TASK-039-J — also accept `cluster_access_grants` rows.
        // Per product intent ("if user is added to cluster they can act
        // as owner"), grants are equivalent to full membership for
        // every per-server endpoint (terminal, VNC, integrity,
        // metrics, etc). Mirrors `has_cluster_access_db`.
        let access = client
            .query_opt(
                "SELECT 1 FROM cluster_members WHERE cluster_id = $1 AND user_id = $2 \
                 UNION ALL \
                 SELECT 1 FROM cluster_access_grants WHERE cluster_id = $1 AND user_id = $2 \
                 LIMIT 1",
                &[&cluster_id, &auth.user_id],
            )
            .await;
        return match access {
            Ok(row) => Ok(row.is_some()),
            // `cluster_access_grants` is optional in the schema (older
            // deployments may not have run the grants migration yet).
            // Fall back to the membership-only check so we don't
            // 500 on a legit member.
            Err(err) if is_undefined_table(&err) => {
                match client
                    .query_opt(
                        "SELECT 1 FROM cluster_members WHERE cluster_id = $1 AND user_id = $2",
                        &[&cluster_id, &auth.user_id],
                    )
                    .await
                {
                    Ok(row) => Ok(row.is_some()),
                    Err(err) => on_failure.query_failed(&err).map(|()| false),
                }
            }
            Err(err) => on_failure.query_failed(&err).map(|()| false),
        };
    }
    let store = state.store.read().await;
    if let Some(c) = store.clusters.get(&cluster_id) {
        if cluster_owner_hidden_in_store(&store, c, auth) {
            return Ok(false);
        }
        if c.owner_id == auth.user_id {
            return Ok(true);
        }
    }
    Ok(store
        .cluster_members
        .get(&cluster_id)
        .map(|members| members.contains_key(&auth.user_id))
        .unwrap_or(false))
}

async fn spa_fallback(
    State(state): State<Arc<AppState>>,
    method: axum::http::Method,
    OriginalUri(uri): OriginalUri,
) -> Response {
    let path = uri.path();

    if is_internal_path(path) {
        return StatusCode::NOT_FOUND.into_response();
    }

    // VEZHA-64 (2): the shell is a page; only GET and HEAD read it. Any other method on a path
    // that is not an API route answers 405 instead of the page with a 200.
    if !matches!(method, axum::http::Method::GET | axum::http::Method::HEAD) {
        let mut response = StatusCode::METHOD_NOT_ALLOWED.into_response();
        response
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return response;
    }

    if let Some(file_path) = resolve_static_file(&state.web_root, path) {
        if let Some(response) = try_serve_file(&file_path).await {
            return response;
        }
    }

    let index_path = state.web_root.join("index.html");
    try_serve_file(&index_path)
        .await
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

/// The roots the process answers itself; the SPA fallback never serves the shell under them.
const INTERNAL_PATH_ROOTS: &[&str] = &["/api", "/swagger", "/metrics", "/healthz"];

/// Is `path` the root or below it, on a path-segment boundary (VEZHA-64 (2): `/apiary` and
/// `/healthzzz` are not under `/api` and `/healthz`; they are SPA routes).
fn path_is_at_or_under(path: &str, root: &str) -> bool {
    path.strip_prefix(root)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn is_internal_path(path: &str) -> bool {
    INTERNAL_PATH_ROOTS
        .iter()
        .any(|root| path_is_at_or_under(path, root))
}

fn resolve_static_file(web_root: &Path, request_path: &str) -> Option<PathBuf> {
    let normalized = normalize_request_path(request_path)?;
    let candidate = if normalized.as_os_str().is_empty() {
        web_root.join("index.html")
    } else {
        web_root.join(normalized)
    };

    if candidate.is_file() {
        return Some(candidate);
    }

    let nested_index = candidate.join("index.html");
    if nested_index.is_file() {
        return Some(nested_index);
    }

    None
}

fn normalize_request_path(request_path: &str) -> Option<PathBuf> {
    let trimmed = request_path.trim_start_matches('/');
    if trimmed.is_empty() {
        return Some(PathBuf::new());
    }

    let mut normalized = PathBuf::new();
    for component in Path::new(trimmed).components() {
        match component {
            Component::Normal(part) => normalized.push(part),
            Component::CurDir => {}
            _ => return None,
        }
    }

    Some(normalized)
}

async fn try_serve_file(path: &Path) -> Option<Response> {
    let bytes = tokio::fs::read(path).await.ok()?;
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let is_html = mime.essence_str() == "text/html";

    let mut response = bytes.into_response();
    if let Ok(content_type) = HeaderValue::from_str(mime.as_ref()) {
        response
            .headers_mut()
            .insert(header::CONTENT_TYPE, content_type);
    }

    // Cache-Control. Without an explicit value Chrome / Firefox fall
    // back to "heuristic caching" — they invent a TTL based on
    // Date - Last-Modified (we send neither), often choosing several
    // hours. The result is users serving stale index.html long after
    // a deploy: even hard-reload sometimes returns the cached copy
    // because there's no validator (ETag / Last-Modified) for the
    // browser to revalidate against. The user's "old CSS bundle is
    // still loaded after deploy" report traced back here.
    //
    // Two cache classes:
    //
    //   - HASHED ASSETS (Angular emits filenames like main-3BWOMYVS.js,
    //     styles-5N6SC7YP.css, chunk-XYRI4HA2.js — name + dash + a
    //     run of UPPERCASE alphanumerics + extension). The filename
    //     IS the validator: any content change yields a different
    //     hash. Safe to cache forever and mark immutable so even a
    //     manual reload doesn't re-fetch.
    //
    //   - HTML and everything else: must revalidate every load so a
    //     deploy reaches users immediately.
    let cache_value = if is_html {
        "no-cache, must-revalidate"
    } else if is_hashed_asset(path) {
        "public, max-age=31536000, immutable"
    } else {
        // Fonts, images, json — revalidate at least daily.
        "public, max-age=86400, must-revalidate"
    };
    if let Ok(v) = HeaderValue::from_str(cache_value) {
        response.headers_mut().insert(header::CACHE_CONTROL, v);
    }

    // TASK-040-L — apply security headers to every static asset.
    // CSP is the headline defence against XSS-to-token-exfil; the
    // others are cheap and catch related classes (clickjack, MIME
    // sniffing, referer leak, opener-pivot).
    apply_security_headers(&mut response, is_html);

    Some(response)
}

/// True if the file's basename matches Angular's hashed-output
/// pattern (e.g. `main-3BWOMYVS.js`, `styles-5N6SC7YP.css`,
/// `chunk-XYRI4HA2.js`). Conservative: requires the dash + 6+
/// uppercase-alnum char run + a JS / CSS extension. Other emit
/// pipelines may need extending.
fn is_hashed_asset(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    let ext_ok = lower.ends_with(".js") || lower.ends_with(".css");
    if !ext_ok {
        return false;
    }
    let stem = match name.rfind('.') {
        Some(i) => &name[..i],
        None => return false,
    };
    let Some(dash) = stem.rfind('-') else {
        return false;
    };
    let hash = &stem[dash + 1..];
    hash.len() >= 6
        && hash
            .chars()
            .all(|c| c.is_ascii_alphanumeric() && (c.is_ascii_digit() || c.is_ascii_uppercase()))
}

/// Stamp the response with our standard security header set. Called
/// from any path that returns HTML or static assets to a browser.
/// Mounted on `try_serve_file` so the SPA, its bundles, and the
/// SPA fallback all get the same policy.
fn apply_security_headers(response: &mut Response, is_html: bool) {
    let h = response.headers_mut();
    // No frame embedding — defends against clickjacking and the rare
    // tabnabbing-style attacks.
    if !h.contains_key("X-Frame-Options") {
        h.insert("X-Frame-Options", HeaderValue::from_static("DENY"));
    }
    // No MIME-sniffing — Content-Type is authoritative, browsers
    // shouldn't guess based on body bytes.
    if !h.contains_key("X-Content-Type-Options") {
        h.insert(
            "X-Content-Type-Options",
            HeaderValue::from_static("nosniff"),
        );
    }
    // Don't leak full referers cross-origin.
    if !h.contains_key("Referrer-Policy") {
        h.insert(
            "Referrer-Policy",
            HeaderValue::from_static("strict-origin-when-cross-origin"),
        );
    }
    if is_html {
        // Tight CSP for HTML responses.
        // - default 'self' so unknown directive types fall back here
        // - script-src 'self' only (no inline; the SPA bundle is
        //   already external)
        // - style-src includes cdn.jsdelivr.net + fonts.googleapis.com
        //   because the index.html and ng-zorro pull stylesheets
        //   from those CDNs today; pin to SRI in a follow-up
        // - 'unsafe-inline' for styles is unfortunately required by
        //   Angular's component style injection; revisit if/when the
        //   SPA migrates to nonces
        // - object-src 'none' kills Flash / plugin-based XSS
        // - frame-ancestors 'none' is stricter than X-Frame-Options
        // - base-uri 'self' prevents <base> hijack
        // - connect-src 'self' only (VEZHA-22 fix batch; it was `'self' wss: https:`, i.e. any
        //   script that ever ran could send data to ANY https or wss host). The SPA reads only
        //   same-origin: every `fetch`/`HttpClient` call is `/api/...`, the WebSockets and the
        //   EventSources are built from `window.location.host`, and the identity provider is
        //   reached by top-level NAVIGATION (authorize / logout redirects: not `connect-src`);
        //   the code exchange and the refresh go through `/api/auth/*`. `'self'` covers the
        //   same-host `wss:` of the terminal and VNC sockets in every browser that implements
        //   CSP3 (Chrome 59+, Firefox 63+, Safari 15.4+). Nothing is derived from the OIDC issuer
        //   because the browser never opens a connection to it.
        if !h.contains_key("Content-Security-Policy") {
            h.insert(
                "Content-Security-Policy",
                HeaderValue::from_static(
                    "default-src 'self'; \
                     script-src 'self'; \
                     style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; \
                     font-src 'self' data: https://fonts.gstatic.com; \
                     img-src 'self' data: blob:; \
                     connect-src 'self'; \
                     object-src 'none'; \
                     frame-ancestors 'none'; \
                     base-uri 'self'; \
                     form-action 'self'",
                ),
            );
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            warn!(?err, "failed to register CTRL+C signal handler");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(err) => {
                warn!(?err, "failed to register SIGTERM signal handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

impl ServiceMode {
    fn from_env() -> Result<Self> {
        if let Ok(value) = env::var("MODE") {
            let normalized = value.trim();
            if !normalized.is_empty() {
                return Self::parse_mode_name(normalized);
            }
        }

        if let Ok(value) = env::var("SERVICE_NAME") {
            let normalized = value.trim();
            if !normalized.is_empty() {
                return Self::parse_mode_name(normalized);
            }
        }

        Ok(Self::BusinessApi)
    }

    fn parse_mode_name(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "business-api" | "businessapi" | "vezha.businessapi" => Ok(Self::BusinessApi),
            "enrollment" | "vezha.enrollment" => Ok(Self::Enrollment),
            "ingress" | "vezha.ingress" => Ok(Self::Ingress),
            "live-view" | "liveview" | "vezha.liveview" => Ok(Self::LiveView),
            "alert-evaluator" | "alertevaluator" | "vezha.alertevaluator" => {
                Ok(Self::AlertEvaluator)
            }
            "notifications" | "vezha.notifications" => Ok(Self::Notifications),
            "audit-export" | "auditexport" | "vezha.auditexport" => Ok(Self::AuditExport),
            "db-migrator" | "dbmigrator" | "vezha.dbmigrator" => Ok(Self::DbMigrator),
            _ => bail!(
                "unsupported mode value '{value}', allowed values: business-api, enrollment, ingress, \
                 live-view, alert-evaluator, notifications, audit-export, db-migrator"
            ),
        }
    }

    fn as_env_value(self) -> &'static str {
        match self {
            Self::BusinessApi => "business-api",
            Self::Enrollment => "enrollment",
            Self::Ingress => "ingress",
            Self::LiveView => "live-view",
            Self::AlertEvaluator => "alert-evaluator",
            Self::Notifications => "notifications",
            Self::AuditExport => "audit-export",
            Self::DbMigrator => "db-migrator",
        }
    }
}

impl ApiError {
    fn bad_request(code: u64, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    fn unauthorized(code: u64, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    fn forbidden(code: u64, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    /// A 501: the route exists but what it asks for is not implemented (VEZHA-198).
    /// A 502: the way to an agent broke, not the backend (VEZHA-151).
    fn bad_gateway(code: u64, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_GATEWAY,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    /// A 504: an agent did not answer in time (VEZHA-151).
    fn gateway_timeout(code: u64, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::GATEWAY_TIMEOUT,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    fn not_implemented(code: u64, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_IMPLEMENTED,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    fn not_found(code: u64, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    fn conflict(code: u64, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    fn too_many_requests(code: u64, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    fn internal(code: u64, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    fn service_unavailable(code: u64, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    /// The one answer of a database that cannot be reached (VEZHA-214): `PgPool::get` could not
    /// hand out a connection (the reconnect failed or is being held off). A 503 like the status
    /// check's `0x00010028`, so the same outage reads the same in whichever lookup meets it
    /// first; the code stays the pool's own (`0x00090001`), which is in no snapshot and in the
    /// logs and the alerts that already name it.
    fn pool_unavailable() -> Self {
        Self::service_unavailable(ERR_POOL_UNAVAILABLE, "database temporarily unavailable")
    }
}

/// Code of the 503 `PgPool::get` answers when it cannot hand out a connection.
const ERR_POOL_UNAVAILABLE: u64 = 0x00090001;

/// The `Retry-After` of every 503 an [`ApiError`] answers (VEZHA-214), in seconds. Short on
/// purpose: the outages these answers describe are a restarting database or a dropped
/// connection, and a client that backs off by this long (the frontend's refresh policy reads
/// the header) neither hammers a recovering database nor waits long after it is back. A hint,
/// not a promise. The owner may change the number here (one place).
const SERVICE_UNAVAILABLE_RETRY_AFTER_SECS: u64 = 5;

/// The 503s that are NOT a passing condition: a retry changes nothing until an operator acts, so
/// they carry no `Retry-After` (a hint to retry in 5 s is a lie there, and a client that obeys
/// it only hammers a server that cannot help). Today: the agent upgrade refused because the
/// server has no `PUBLIC_BASE_URL` (VEZHA-225, a configuration error). Add the code of any new
/// 503 of that kind here; the default of a 503 is the hint. The agent upgrade whose binary is
/// not installed (VEZHA-74) is the second: it stays so until the binary is installed.
const NOT_TRANSIENT_503_CODES: &[u64] =
    &[ERR_UPGRADE_BASE_URL_UNSET, ERR_AGENT_BINARY_NOT_INSTALLED];

impl ApiError {
    /// Attaches the wait to send as `Retry-After` (VEZHA-234), at least 1 second.
    fn with_retry_after(mut self, secs: u64) -> Self {
        self.retry_after = Some(secs.max(1));
        self
    }

    /// The `Retry-After` of this answer in seconds: the wait the answer carries (VEZHA-234: the
    /// per-address and the per-user verification-mail caps, computed from their send logs), a
    /// transient 503, and the three 429s of the platform-wide verification-mail limits
    /// (VEZHA-235, `verification_mail_guard`).
    fn retry_after_secs(&self) -> Option<u64> {
        if self.retry_after.is_some() {
            return self.retry_after;
        }
        if self.status == StatusCode::TOO_MANY_REQUESTS
            && verification_mail_guard::REFUSAL_CODES.contains(&self.code)
        {
            return Some(verification_mail_guard::RETRY_AFTER_SECS);
        }
        (self.status == StatusCode::SERVICE_UNAVAILABLE
            && !NOT_TRANSIENT_503_CODES.contains(&self.code))
        .then_some(SERVICE_UNAVAILABLE_RETRY_AFTER_SECS)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = serde_json::json!({
            "error": self.message,
            "code": format!("0x{:08X}", self.code),
        });
        let retry_after = self.retry_after_secs();
        let mut response = (self.status, Json(body)).into_response();
        if let Some(secs) = retry_after {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(secs));
        }
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_paths_are_blocked_from_spa_fallback() {
        assert!(is_internal_path("/api/servers"));
        assert!(is_internal_path("/swagger"));
        assert!(is_internal_path("/metrics"));
        assert!(!is_internal_path("/dashboard"));
    }

    #[test]
    fn swagger_spec_defines_expected_tag_groups() {
        let spec = serde_json::from_str::<serde_json::Value>(SWAGGER_SPEC_JSON)
            .expect("swagger spec json should be valid");
        let tags = spec["tags"]
            .as_array()
            .expect("swagger spec should define top-level tags");
        let names: Vec<&str> = tags
            .iter()
            .map(|tag| {
                tag["name"]
                    .as_str()
                    .expect("each swagger tag should include a name")
            })
            .collect();

        assert_eq!(
            names,
            vec![
                "Auth",
                "Clusters",
                "Cluster Members",
                "Servers",
                "Alert Rules",
                "Alert Rule Groups",
                "Process Favorites",
                "Incidents",
                "Notifications",
                "Audit",
                "Platform Admin",
                "Licenses",
                "Prometheus",
                "Live Telemetry",
                "Services",
                "Containers",
                "Terminal",
                "VNC",
            ]
        );
    }

    #[test]
    fn swagger_operations_include_non_empty_tags() {
        let spec = serde_json::from_str::<serde_json::Value>(SWAGGER_SPEC_JSON)
            .expect("swagger spec json should be valid");
        let paths = spec["paths"]
            .as_object()
            .expect("swagger spec should define paths");

        for (path, methods) in paths {
            let methods = methods
                .as_object()
                .expect("each swagger path should contain operation objects");
            for (method, operation) in methods {
                let tags = operation["tags"]
                    .as_array()
                    .unwrap_or_else(|| panic!("swagger operation {method} {path} is missing tags"));
                assert!(
                    !tags.is_empty(),
                    "swagger operation {method} {path} has an empty tags array"
                );
            }
        }
    }

    /// VEZHA-202 QA: swagger lists, per status, exactly the `0x0006xxxx` codes the two Email OTP
    /// handlers answer with. The handler source is the oracle: every `ApiError::<kind>(0x0006....`
    /// in `send_channel_otp` / `verify_channel_otp` must be named under that kind's status in the
    /// operation's responses, and no `0x0006....` code may be documented that the handler does not
    /// return (the shared `0x0006001B` helper and the `0x00FF0006` uuid parse are added by hand).
    #[test]
    fn swagger_documents_exactly_the_codes_the_email_otp_handlers_return() {
        use std::collections::BTreeSet;

        /// Every `0x` + 8 hex digits in `text`, with the offset it starts at.
        fn codes_in(text: &str) -> Vec<(usize, String)> {
            let mut found = Vec::new();
            let mut from = 0;
            while let Some(at) = text[from..].find("0x") {
                let idx = from + at;
                from = idx + 2;
                if let Some(code) = text.get(idx..idx + 10)
                    && code[2..].chars().all(|c| c.is_ascii_hexdigit())
                {
                    found.push((idx, code.to_string()));
                }
            }
            found
        }

        let spec = serde_json::from_str::<serde_json::Value>(SWAGGER_SPEC_JSON)
            .expect("swagger spec json should be valid");
        let source = include_str!("main.rs");
        let routes = [
            ("send-otp", "async fn send_channel_otp("),
            ("verify-otp", "async fn verify_channel_otp("),
        ];
        for (route, handler) in routes {
            // Deliberate tripwire: this test reads the handler SOURCE. If a refactor (the hexagonal
            // move) takes the handler out of main.rs or renames it, do not delete the test: point
            // `include_str!` and `routes` at the handler's new file and keep the comparison.
            let start = source.find(handler).unwrap_or_else(|| {
                panic!(
                    "{route}: `{handler}` is not in main.rs any more. The handler moved or was \
                     renamed: update `include_str!` and `routes` of this test to its new place \
                     (the check that swagger.json documents the codes it returns must stay)"
                )
            });
            let body = &source[start..];
            let body = &body[..body.find("\n}\n").unwrap_or_else(|| {
                panic!(
                    "{route}: the end of `{handler}` was not found (this test expects the closing \
                     brace of the handler alone at column 0 and LF line endings)"
                )
            })];

            // (status, code) the handler itself returns
            let mut returned: BTreeSet<(String, String)> = BTreeSet::new();
            for (at, code) in codes_in(body) {
                if !code.starts_with("0x0006") {
                    continue;
                }
                let Some(ctor) = body[..at].rfind("ApiError::") else {
                    continue;
                };
                let after = &body[ctor + "ApiError::".len()..at];
                let (kind, args) = after.split_once('(').unwrap_or((after, "x"));
                if !args.trim().is_empty() {
                    continue; // a comment or a string that mentions a code, not a constructor call
                }
                let status = match kind {
                    "bad_request" => "400",
                    "unauthorized" => "401",
                    "forbidden" => "403",
                    "not_found" => "404",
                    "too_many_requests" => "429",
                    "internal" => "500",
                    other => panic!("{route}: unknown ApiError kind {other}"),
                };
                returned.insert((status.to_string(), code));
            }
            // VEZHA-126: the ownership helper answers 404 with the route's own code, passed to it
            for (at, code) in codes_in(body) {
                let helper_call = body[..at].rfind("owned_channel_row(");
                if code.starts_with("0x0006")
                    && helper_call.is_some_and(|call| !body[call..at].contains(')'))
                {
                    returned.insert(("404".to_string(), code));
                }
            }
            // answers that come from a helper and not from a literal in the handler body
            returned.insert(("429".to_string(), "0x0006001B".to_string())); // email_verify_locked_error
            if route == "send-otp" {
                // the platform-wide limits of VEZHA-235 (verification_mail_guard::Refusal)
                for code in ["0x0006001D", "0x0006001E", "0x0006001F"] {
                    returned.insert(("429".to_string(), code.to_string()));
                }
            }
            returned.insert(("400".to_string(), "0x00FF0006".to_string())); // parse_uuid

            let operation = spec["paths"]
                [format!("/api/notifications/channels/{{channel_id}}/{route}")]["post"]
                .as_object()
                .unwrap_or_else(|| panic!("swagger has no POST for {route}"));
            let mut documented: BTreeSet<(String, String)> = BTreeSet::new();
            for (status, response) in operation["responses"].as_object().expect("responses") {
                // a `$ref` response (the shared 503) carries no description of its own
                let Some(description) = response["description"].as_str() else {
                    assert!(
                        response["$ref"].is_string(),
                        "{route}: {status} has no description"
                    );
                    continue;
                };
                for (_, code) in codes_in(description) {
                    documented.insert((status.clone(), code));
                }
            }

            // VEZHA-33 D1 QA (finding 4): the pool's `0x00090001` is a 503 (`ApiError::pool_unavailable`),
            // for the handler's own pool lookup and for `pool.get()` alike. Swagger documents it as
            // the 503 of the shared `ServiceUnavailable` response and never under 500.
            assert!(
                body.contains("ApiError::pool_unavailable") && body.contains("pool.get().await?"),
                "{route}: the handler is expected to answer the pool's 503 (the pool lookup and the checkout)"
            );
            assert!(
                source.contains(
                    "Self::service_unavailable(ERR_POOL_UNAVAILABLE, \"database temporarily unavailable\")"
                ) && source.contains("const ERR_POOL_UNAVAILABLE: u64 = 0x00090001;"),
                "the pool's answer is no longer the 503 0x00090001 this test documents"
            );
            assert_eq!(
                operation["responses"]["503"]["$ref"].as_str(),
                Some("#/components/responses/ServiceUnavailable"),
                "{route}: the 503 of the pool is not documented"
            );
            assert!(
                !documented.contains(&("500".to_string(), "0x00090001".to_string())),
                "{route}: 0x00090001 is a 503, swagger documents it under 500"
            );

            for (status, code) in &returned {
                assert!(
                    documented.contains(&(status.clone(), code.clone())),
                    "{route}: the handler returns {status} {code} but swagger does not document it"
                );
            }
            for (status, code) in &documented {
                if code.starts_with("0x0006") {
                    assert!(
                        returned.contains(&(status.clone(), code.clone())),
                        "{route}: swagger documents {status} {code} but the handler never returns it"
                    );
                }
            }
            // (5 since VEZHA-33 D1: verify-otp lost its `0x00060011` "database not available", the
            // no-database answer is the pool's 503 now)
            assert!(
                returned.len() >= 5,
                "{route}: the scan of the handler found too little ({returned:?})"
            );
        }
    }

    #[test]
    fn find_invalid_chart_ids_reports_unknown_values() {
        let selected = vec![
            "cpu".to_string(),
            "mem".to_string(),
            "unknown".to_string(),
            "disk_iops".to_string(),
            "invalid".to_string(),
        ];

        let invalid = find_invalid_chart_ids(&selected);
        assert_eq!(invalid, vec!["unknown".to_string(), "invalid".to_string()]);
    }

    #[test]
    fn deserialize_selected_charts_handles_json_array() {
        let charts = deserialize_selected_charts(Some("[\"cpu\",\"mem\"]"));
        assert_eq!(charts, Some(vec!["cpu".to_string(), "mem".to_string()]));
    }

    #[test]
    fn deserialize_selected_charts_returns_none_for_invalid_json() {
        let charts = deserialize_selected_charts(Some("{\"cpu\":true}"));
        assert!(charts.is_none());
    }

    #[test]
    fn cluster_response_includes_selected_charts() {
        let cluster = Cluster {
            id: Uuid::new_v4(),
            owner_id: Uuid::new_v4(),
            name: "Prod".to_string(),
            offline_threshold_seconds: 120,
            metric_window_config_json: None,
            selected_charts_json: Some("[\"cpu\",\"net\"]".to_string()),
            enabled_collectors_json: None,
            created_at: datetime::now(),
        };

        let response = cluster_to_response(&cluster);
        assert_eq!(
            response.selected_charts,
            Some(vec!["cpu".to_string(), "net".to_string()])
        );
    }

    #[test]
    fn normalize_request_path_blocks_parent_segments() {
        assert!(normalize_request_path("/../etc/passwd").is_none());
        assert!(normalize_request_path("/a/../../b").is_none());
    }

    #[test]
    fn normalize_request_path_keeps_regular_segments() {
        let path = normalize_request_path("/assets/app.js").expect("path should normalize");
        assert_eq!(path, PathBuf::from("assets/app.js"));
    }

    #[test]
    fn parse_port_from_aspnetcore_urls() {
        let port = parse_port_from_urls("http://+:8080;https://+:8443")
            .expect("urls should parse")
            .expect("expected a parsed port");
        assert_eq!(port, 8080);
    }

    #[test]
    fn parse_port_rejects_invalid_values() {
        assert!(parse_port("not-a-port").is_err());
        assert!(parse_port("70000").is_err());
    }

    #[test]
    fn truthy_env_flag_values_are_recognized() {
        assert!(is_truthy_env_flag("true"));
        assert!(is_truthy_env_flag("TRUE"));
        assert!(is_truthy_env_flag("1"));
        assert!(is_truthy_env_flag("yes"));
        assert!(is_truthy_env_flag("on"));
        assert!(!is_truthy_env_flag("false"));
        assert!(!is_truthy_env_flag("0"));
        assert!(!is_truthy_env_flag(""));
    }

    #[test]
    fn parse_mode_name_supports_legacy_aliases() {
        assert_eq!(
            ServiceMode::parse_mode_name("businessapi").expect("businessapi should parse"),
            ServiceMode::BusinessApi
        );
        assert_eq!(
            ServiceMode::parse_mode_name("vezha.ingress").expect("vezha.ingress should parse"),
            ServiceMode::Ingress
        );
        assert_eq!(
            ServiceMode::parse_mode_name("liveview").expect("liveview should parse"),
            ServiceMode::LiveView
        );
        assert_eq!(
            ServiceMode::parse_mode_name("auditexport").expect("auditexport should parse"),
            ServiceMode::AuditExport
        );
    }

    #[test]
    fn parse_mode_name_rejects_unknown_value() {
        assert!(ServiceMode::parse_mode_name("unknown-mode").is_err());
    }

    #[test]
    fn aux_mode_profile_includes_expected_dependencies() {
        let ingress = aux_mode_profile(ServiceMode::Ingress).expect("ingress profile should exist");
        assert!(ingress.requires_business_db);
        assert_eq!(ingress.required_env, &["REDIS_CONNECTION", "NATS_URL"]);

        let alert = aux_mode_profile(ServiceMode::AlertEvaluator)
            .expect("alert-evaluator profile should exist");
        assert!(alert.requires_business_db);
        assert!(alert.requires_metrics_db);
        // FLIPPED (VEZHA-21 review, F2): it required REDIS_CONNECTION, but the evaluator keeps its
        // windows in memory and does not connect to Redis; a deploy without that variable must
        // start. The ingress and the live view still need Redis (asserted above and below).
        assert_eq!(alert.required_env, &["NATS_URL"]);
        let live_view =
            aux_mode_profile(ServiceMode::LiveView).expect("live-view profile should exist");
        assert_eq!(live_view.required_env, &["REDIS_CONNECTION"]);
    }

    /// The alert-evaluator profile start-up checks (`build_aux_mode_state` makes one `env:` check
    /// per required variable) are exactly NATS; a `REDIS_CONNECTION` in the environment adds
    /// nothing and is not refused.
    #[test]
    fn the_alert_evaluator_profile_neither_needs_nor_reads_redis() {
        let profile = aux_mode_profile(ServiceMode::AlertEvaluator).expect("profile");
        assert!(!profile.required_env.contains(&"REDIS_CONNECTION"));
        assert_eq!(profile.required_env, &["NATS_URL"]);
        let source = include_str!("alert_eval.rs");
        assert!(
            !source.contains("REDIS_CONNECTION") && !source.contains("connect_redis"),
            "the evaluator does not touch Redis"
        );
    }

    #[test]
    fn legacy_password_hash_is_decodable() {
        let hashed = hash_legacy_password("Admin12345");
        assert!(decode_legacy_password_hash(&hashed).is_some());
    }

    #[test]
    fn ensure_legacy_password_hash_keeps_existing_hash() {
        let hashed = hash_legacy_password("seed-pass");
        assert_eq!(ensure_legacy_password_hash(&hashed), hashed);
    }

    #[test]
    fn oidc_display_name_prefers_profile_name() {
        let profile = OidcUserInfoResponse {
            sub: "subject".to_string(),
            email: "user@example.com".to_string(),
            name: "Jane OIDC".to_string(),
            email_verified: false,
        };

        assert_eq!(oidc_display_name(&profile), "Jane OIDC");
    }

    #[test]
    fn oidc_display_name_falls_back_to_email() {
        let profile = OidcUserInfoResponse {
            sub: "subject".to_string(),
            email: "user@example.com".to_string(),
            name: String::new(),
            email_verified: false,
        };

        assert_eq!(oidc_display_name(&profile), "user@example.com");
    }

    /// Regression guard for the v1.6.x 504s — the forensic scan must stay
    /// a background job whose command round-trips are tiny. The backend
    /// talks to the agent via START/STATUS/FETCH/DELETE, not via a single
    /// synchronous scan that would re-introduce the timeout.
    #[test]
    fn forensic_report_id_validation_rejects_path_traversal() {
        assert!(validate_report_id("8f1c2d31-0000-4aaa-8fff-12345678abcd").is_ok());
        assert!(validate_report_id("").is_err());
        assert!(validate_report_id("../etc/passwd").is_err());
        assert!(validate_report_id("a/b").is_err());
        assert!(validate_report_id("a b").is_err());
        let too_long = "a".repeat(65);
        assert!(validate_report_id(&too_long).is_err());
    }

    #[test]
    fn integrity_watch_path_must_be_absolute_and_clean() {
        assert!(validate_watch_path("/var/www").is_ok());
        assert!(validate_watch_path("C:/inetpub/wwwroot").is_ok());
        assert!(validate_watch_path("").is_err());
        assert!(validate_watch_path("relative/path").is_err());
        assert!(validate_watch_path("/var/www\0evil").is_err());
        assert!(validate_watch_path("/var/www\nnewline").is_err());
    }

    #[test]
    fn integrity_snapshot_ts_accepts_baseline_or_iso_basic() {
        assert!(validate_snapshot_ts("baseline").is_ok());
        assert!(validate_snapshot_ts("20260422T040000Z").is_ok());
        assert!(validate_snapshot_ts("2026-04-22T04:00:00Z").is_err());
        assert!(validate_snapshot_ts("../etc/passwd").is_err());
        assert!(validate_snapshot_ts("").is_err());
    }

    #[test]
    fn forensic_start_request_accepts_days_only() {
        let r: ForensicStartRequest = serde_json::from_str(r#"{"days":7}"#).expect("deserialises");
        assert_eq!(r.days, Some(7));
        let r: ForensicStartRequest = serde_json::from_str(r#"{}"#).expect("deserialises");
        assert_eq!(r.days, None);
    }
}
