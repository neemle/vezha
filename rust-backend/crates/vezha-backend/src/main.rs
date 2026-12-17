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
use axum::routing::{any, delete, get, post, put};
use axum::{Json, Router};
use base64::Engine;
use client_ip::extract_client_ip;
use datetime::Timestamp;
use futures_util::{SinkExt, StreamExt, stream};
use hello_text::{SERVER_LABEL_MAX_BYTES, sanitize_label_text};
use log_gate::{IntervalGate, LogGate, Window};
use path_rejection::ApiPath;
use pbkdf2::pbkdf2_hmac;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::net::TcpListener;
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
mod agent_directory_golden_tests;
#[cfg(test)]
mod agent_directory_handlers_tests;
#[cfg(test)]
mod agent_directory_scan_tests;
#[cfg(test)]
mod agent_download_manifest_qa_tests;
#[cfg(test)]
mod agent_download_manifest_tests;
#[cfg(test)]
mod agent_download_tests;
#[cfg(test)]
mod agent_gateway_differential_tests;
#[cfg(test)]
mod agent_gateway_golden_tests;
#[cfg(test)]
mod agent_hub_tests;
#[cfg(test)]
mod agent_pool_budget_tests;
mod agent_relay;
#[cfg(test)]
mod agent_send_qa_tests;
#[cfg(test)]
mod agent_send_tests;
#[cfg(test)]
mod alert_catalog_scan_tests;
mod alert_eval;
#[cfg(test)]
mod alert_pipeline;
#[cfg(test)]
mod alert_rule_clear_tests;
#[cfg(test)]
mod alert_rule_reference_tests;
#[cfg(test)]
mod alert_rule_validation_tests;
#[cfg(test)]
mod alert_s11a_qa_runner_tests;
mod alert_window;
#[cfg(test)]
mod app_config_tests;
mod app_state;
#[cfg(test)]
mod audit_command_tests;
#[cfg(test)]
mod audit_insert_measure_tests;
#[cfg(test)]
mod audit_integration_tests;
mod audit_retention;
#[cfg(test)]
mod audit_retention_hard_qa_tests;
#[cfg(test)]
mod audit_retention_qa_tests;
#[cfg(test)]
mod audit_retention_survivor_tests;
#[cfg(test)]
mod audit_retention_test_support;
#[cfg(test)]
mod audit_retention_tests;
#[cfg(test)]
mod audit_write_semantics_tests;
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
#[cfg(test)]
mod bus_composition_tests;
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
#[cfg(test)]
mod d4_characterization_tests;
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
mod entity_paths_tests;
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
#[cfg(test)]
mod identity_facade_golden_tests;
#[cfg(test)]
mod identity_hardening_tests;
#[cfg(test)]
mod identity_real_keycloak_tests;
mod idp_standing;
mod incident_visibility;
mod ingest_gate;
mod ingress_guard;
#[cfg(test)]
mod ingress_guard_tests;
mod integration;
mod ip_stick;
#[cfg(test)]
mod ip_stick_qa_tests;
#[cfg(test)]
mod licence_resolver_tests;
#[cfg(test)]
mod licences_accounts_sraw11_xdiff_tests;
#[cfg(test)]
mod live_session_count_tests;
mod log_filter;
#[cfg(test)]
mod log_filter_tests;
#[cfg(test)]
mod mail_composition_tests;
#[cfg(test)]
mod mail_stub;
mod mcp;
#[cfg(test)]
mod mcp_a4_qa_tests;
#[cfg(test)]
mod mcp_a5_qa_tests;
#[cfg(test)]
mod mcp_admin_tests;
#[cfg(test)]
mod mcp_authz_tests;
#[cfg(test)]
mod mcp_hard_qa_tests;
#[cfg(test)]
mod mcp_qa_tests;
#[cfg(test)]
mod mcp_qasraw3_xdiff2_tests;
#[cfg(test)]
mod mcp_routes_tests;
#[cfg(test)]
mod mcp_sraw3_xdiff_tests;
#[cfg(test)]
mod mcp_store_tests;
#[cfg(test)]
mod qa_sraw7_pool_tests;
#[cfg(test)]
mod server_delete_fixtures_tests;
#[cfg(test)]
mod sraw7_lab_tests;
#[cfg(test)]
mod sraw7b_zone_tests;
#[cfg(test)]
pub(crate) use server_delete_fixtures_tests::{
    DELETE_SERVER_SQL, LEGACY_ENROLLMENT_OTPS_PROBE_SQL,
};
#[cfg(test)]
mod mcp_tl_tests;
#[cfg(test)]
mod mcp_unfinished_gauge_tests;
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
mod nats_calls;
#[cfg(test)]
mod nats_command_error_tests;
#[cfg(test)]
mod nats_failfast_tests;
#[cfg(test)]
mod nats_keyed_tests;
#[cfg(test)]
mod nats_o1b_golden_tests;
#[cfg(test)]
mod nats_qa_tests;
#[cfg(test)]
mod nats_registry_sealer_tests;
#[cfg(test)]
mod nats_start_golden_tests;
#[cfg(test)]
mod nats_stub;
#[cfg(test)]
mod nats_wire_golden_tests;
#[cfg(test)]
mod nats_wire_qa_tests;
mod nonce_cache;
#[cfg(test)]
mod nonce_cache_qa_o2_tests;
#[cfg(test)]
mod nonce_cache_tests;
#[cfg(test)]
mod notification_channel_kinds_tests;
#[cfg(test)]
mod notification_channels_tests;
#[cfg(test)]
mod notifications_sraw12_xdiff_tests;
mod notify;
#[cfg(test)]
mod oidc_stub;
#[cfg(test)]
mod owner_gate_tests;
mod owner_standing;
mod path_rejection;
#[cfg(test)]
mod path_rejection_qa_tests;
#[cfg(test)]
mod pg1_wiring_tests;
#[cfg(test)]
mod pg2b_access_port_tests;
#[cfg(test)]
mod pg2b_small_fixes_tests;
#[cfg(test)]
mod pg2c2_connection_order_tests;
#[cfg(test)]
mod pg2c2_read_failure_tests;
#[cfg(test)]
mod pg2c3_standing_tests;
mod pg_bounds_warning;
mod pg_pool;
#[cfg(test)]
mod qa_o1b_mut_tests;
#[cfg(test)]
mod qa_o1b_tests;
#[cfg(test)]
mod qa_o3b_diff_tests;
#[cfg(test)]
mod qa_o3b_real_diff_tests;
#[cfg(test)]
mod qa_o3b_wiring_tests;
#[cfg(test)]
mod qa_o6_tests;
#[cfg(test)]
mod qa_o6e_tests;
#[cfg(test)]
mod qa_pg2b_scan_tests;
#[cfg(test)]
mod qa_pg2c1b_matrix_tests;
#[cfg(test)]
mod qa_pg2c2_review_tests;
#[cfg(test)]
mod qa_sraw11_gate_tests;
#[cfg(test)]
mod qa_sraw11_xdiff2_tests;
#[cfg(test)]
mod qa_sraw12b_mcp_commit_refusal_tests;
#[cfg(test)]
mod qa_sraw13_faults_tests;
#[cfg(test)]
mod qa_sraw13_latency_tests;
#[cfg(test)]
mod qa_sraw13b_loss_tests;
#[cfg(test)]
mod qa_sraw13c_lab_tests;
#[cfg(test)]
mod qa_sraw13c_tests;
#[cfg(test)]
mod qa_sraw13d_tests;
#[cfg(test)]
mod qa_sraw13e_session_lab_tests;
#[cfg(test)]
mod qa_sraw13e_tests;
#[cfg(test)]
mod sraw13b_pool_lab_tests;
#[cfg(test)]
mod sraw13b_tests;
#[cfg(test)]
mod sraw13c_lab_tests;
#[cfg(test)]
mod sraw13c_tests;
#[cfg(test)]
mod sraw13d_db_tests;
#[cfg(test)]
mod sraw13d_lab_tests;
#[cfg(test)]
mod sraw13d_tests;
#[cfg(test)]
mod sraw13e_db_tests;
#[cfg(test)]
mod sraw13f_db_tests;
#[cfg(test)]
mod sraw13f_tests;
#[cfg(test)]
mod vezha33_f2_tests;
#[cfg(test)]
pub(crate) use pg_pool::{BackoffClock, ReconnectBackoff};
pub(crate) use pg_pool::{CallerClass, PgConn, PgPool, TICK_CONNECTION, connect_postgres_within};
// VEZHA-29 S-RAW-1: the plain connect (the pool's own default bound) is only used by test code since the start-up connects through the migrator
#[cfg(test)]
pub(crate) use pg_pool::connect_postgres;
#[cfg(test)]
mod pg2c4_bounds_tests;
#[cfg(test)]
mod pg2c4_channel_read_tests;
#[cfg(test)]
mod pg2c4_pool_verify_tests;
#[cfg(test)]
mod pg2c5_netfault_tests;
#[cfg(test)]
mod pg2c5_tests;
#[cfg(test)]
mod pg2c6_tests;
#[cfg(test)]
mod pg2c7_tests;
#[cfg(test)]
mod pg2c8_tests;
#[cfg(test)]
mod pg2c9_db_tests;
#[cfg(test)]
mod pg2c9_tests;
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
mod platform_admin_sraw9_qa_xdiff_tests;
#[cfg(test)]
mod platform_admin_sraw9_xdiff_tests;
#[cfg(test)]
mod pool_backoff_tests;
mod prom_text;
#[cfg(test)]
mod prom_text_tests;
mod proto;
#[cfg(test)]
mod qa_d4_differential_tests;
#[cfg(test)]
mod qa_d5_entity_sync_tests;
#[cfg(test)]
mod qa_pg2c4qa_tests;
#[cfg(test)]
mod qa_pg2c5_tests;
#[cfg(test)]
mod qa_pg2c6_netfault_tests;
#[cfg(test)]
mod qa_pg2c6_tests;
#[cfg(test)]
mod qa_pg2c7_tests;
#[cfg(test)]
mod qa_pg2c8_ssl_tests;
#[cfg(test)]
mod qa_pg2c8_tests;
#[cfg(test)]
mod qa_pg2c9_tests;
#[cfg(test)]
mod qa_run8_be_tests;
#[cfg(test)]
mod qa_sraw11_hammer_tests;
#[cfg(test)]
mod qa_sraw11_lab_tests;
#[cfg(test)]
mod qa_sraw11b_lab_tests;
#[cfg(test)]
mod qa_sraw11b_tests;
#[cfg(test)]
mod qa_sraw11b_xdiff3_tests;
#[cfg(test)]
mod qa_sraw2c_tests;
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
#[cfg(test)]
mod spa_i18n_cache_tests;
#[cfg(test)]
mod sraw11b_lab_tests;
#[cfg(test)]
mod sraw11b_tests;
#[cfg(test)]
mod sraw12_test_store_tests;
#[cfg(test)]
mod sraw12_xdiff_glue;
#[cfg(test)]
mod sraw2c_tests;
mod startup;
#[cfg(test)]
mod startup_qa_tests;
#[cfg(test)]
mod startup_sraw1_qa_tests;
#[cfg(test)]
mod startup_sraw1_tests;
#[cfg(test)]
mod startup_sraw1b_qa_tests;
#[cfg(test)]
mod startup_sraw1b_tests;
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
mod viewer_join_stream_tests;
#[cfg(test)]
mod wire_compat_edge_tests;
#[cfg(test)]
mod wire_compat_tests;
#[cfg(test)]
mod wire_conformance_tests;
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

/// `ERR_REMOTE_SESSION_GATE_UNAVAILABLE` (`codes.rs`) is the code of the 503 the remote-session
/// gate answers when it cannot read the server's paused flag or its licence (VEZHA-146): the gate
/// fails closed, it never opens a session on a guess.
use codes::ERR_REMOTE_SESSION_GATE_UNAVAILABLE;

/// `ERR_MEMBERSHIP_LOOKUP_FAILED` (`codes.rs`) is the code of the error a lookup that failed
/// answers: the failure of a read of the membership gate that is not the pool's 503 (VEZHA-35 PG2c-1b: for the request gates and the watchdog alike).
use codes::ERR_MEMBERSHIP_LOOKUP_FAILED;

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
                "Cluster Notification Channels",
                "Audit",
                "Platform Admin",
                "Licenses",
                "Prometheus",
                "Live Telemetry",
                "Services",
                "Containers",
                "Terminal",
                "VNC",
                "MCP",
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
            // (VEZHA-29 S-RAW-12: the handlers reach the database through the ports, whose `Unavailable` is the same fixed 503 by
            // `repo_api_error`/`ApiError::pool_unavailable`; the in-tree pool's own checkout is no longer in these two handlers)
            assert!(
                body.contains("pool.get().await?") || body.contains("repo_api_error("),
                "{route}: the handler is expected to answer the pool's 503 (the checkout of a connection, or the port's Unavailable)"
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
        let source = include_str!("alert_eval.rs").replace("\r\n", "\n");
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
