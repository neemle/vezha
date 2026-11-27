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
use tokio::sync::mpsc;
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
mod app_state;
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
#[cfg(test)]
mod auth_f1_qa_compare_tests;
#[cfg(test)]
mod auth_f1_qa_tests;
#[cfg(test)]
mod auth_f1_tests;
#[cfg(test)]
mod auth_f1_tl_tests;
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
mod bootstrap;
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
mod compat;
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
mod http;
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
mod integration;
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
mod mcp;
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
mod pagination_tests;
mod path_rejection;
#[cfg(test)]
mod path_rejection_qa_tests;
mod pg_pool;
#[cfg(test)]
mod vezha33_f2_tests;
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
#[cfg(test)]
mod source_corpus;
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

// The facades of the modules the main.rs split (VEZHA-37) moves code into: every moved item stays reachable by its
// old path (tests and the code still here say `use super::*`). Removed by slice F1.
#[allow(unused_imports)]
use compat::*;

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

-- Compound index (server_id, metric_key, recorded_at DESC), added in
-- TASK-042-B. It is exact for only two queries on the raw table: the
-- incident snapshot (alert_eval.rs, copy_metric_snapshots: server and
-- key equal, recorded_at inside the cooldown, ORDER BY recorded_at) and
-- the incident detail (server and key equal, recorded_at BETWEEN). It is
-- NOT the dominant access pattern: every historical chart reads the
-- metric_samples_1m aggregate, not this table. The per-server Prometheus
-- reads can use its server_id prefix, but on PostgreSQL 18 the planner
-- prefers the time-only index for short windows (a btree skip scan could
-- also serve them from this index alone); the DELETE by server uses only
-- the server_id prefix. The MIN/MAX(recorded_at) probe of the range
-- query is not an end-point probe on this index: for a server with rows
-- the time-only index is used, for a server without rows the planner may
-- pick this one, and dropping it is safe only after VEZHA-31 D8(a)
-- bounds the raw leg (see the TESTING.md section). The default
-- recorded_at index that create_hypertable adds serves the time-only
-- predicates. Compressed
-- chunks are served by compress_segmentby = (server_id, metric_key)
-- below, so the index costs space only on the uncompressed chunks.
-- Its size and use have not been measured: see the section
-- "VEZHA-14 index decision and measurement recipe" in
-- rust-backend/TESTING.md.
-- End state: decided by VEZHA-31 (decision D9: after TimescaleDB is
-- dropped the raw table keeps a BRIN index on recorded_at only, and
-- VEZHA-14 closes as the drop of this index). Until the VEZHA-31
-- production cutover this index stays.
-- Do NOT add or change an index in this script. It is applied by one
-- batch_execute with no BEGIN and no lock, only by migrate and by the
-- alert-evaluator start, and CREATE INDEX CONCURRENTLY cannot run inside
-- it. A change needs an explicit migrate step or an owner-run
-- CONCURRENTLY runbook, decided together with VEZHA-31.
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

/// `ERR_ACCOUNT_STATUS_UNAVAILABLE` (`codes.rs`) is the code of the refusal
/// `reject_if_blocked_or_deleted` answers (503) when it cannot read the account status
/// (VEZHA-96). Next free code of the auth family (0x00010016 / 0x00010017 are its 403 answers).
use codes::ERR_ACCOUNT_STATUS_UNAVAILABLE;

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

    let body = if let Some(met_pool) = &state.metrics_db {
        let biz_pool = &state.business_db;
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

    let body = if let Some(met_pool) = &state.metrics_db {
        let biz_pool = &state.business_db;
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
/// membership helpers ask [`cluster_hidden_from_caller`]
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

/// `ERR_REMOTE_SESSION_GATE_UNAVAILABLE` (`codes.rs`) is the code of the 503 the remote-session
/// gate answers when it cannot read the server's paused flag or its licence (VEZHA-146): the gate
/// fails closed, it never opens a session on a guess.
use codes::ERR_REMOTE_SESSION_GATE_UNAVAILABLE;

/// `ERR_MEMBERSHIP_LOOKUP_FAILED` (`codes.rs`) is the code of the error a lookup that failed
/// answers in [`LookupFailure::Surface`] mode.
use codes::ERR_MEMBERSHIP_LOOKUP_FAILED;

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
        let source = crate::source_corpus::MAIN;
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
                body.contains("pool.get().await?"),
                "{route}: the handler is expected to answer the pool's 503 (the checkout of a connection)"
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
