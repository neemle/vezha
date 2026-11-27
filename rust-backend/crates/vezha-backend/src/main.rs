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
