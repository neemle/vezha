//! Wire compatibility of the backend with the agents already deployed (VEZHA-192).
//!
//! The backend moved from tonic 0.12 / prost 0.13 to tonic 0.14 / prost 0.14; the agent crate
//! stays on its own tonic. What an agent in the field sees of the backend is bytes: the gRPC
//! frames (one byte of compression flag, four bytes of big-endian length, the protobuf message)
//! of the requests it sends and of the responses the backend sends. The fixtures in
//! `wire_fixtures/` were recorded on the tip BEFORE the bump (tonic 0.12 / prost 0.13) and are
//! committed; the same tests run unchanged after it, so they pass only if
//!
//! * the encoding of every message in both directions is byte for byte what it was
//!   (`the_encoded_frames_are_the_recorded_bytes`),
//! * a request frame encoded by the old build is read by the new server (plain tier: the
//!   requests are accepted, never answered with the unreadable-message text; DB tier: the
//!   recorded hello frame, written to the socket by hand, is answered with the recorded Welcome
//!   frame, `a_recorded_hello_frame_gets_the_recorded_welcome_frame_from_the_real_server` in
//!   `grpc_ingress_tests.rs`).
//!
//! Recording: `VEZHA_WIRE_FIXTURES_RECORD=1 cargo test wire_compat -- --include-ignored` rewrites
//! the files (the DB test needs the database). A normal run only compares, and a missing file
//! fails.

use std::path::PathBuf;

use crate::PgPool;
use crate::db_fault_harness::FaultyPostgres;
use crate::fake_agent::{Enrollment, Ingress, OpenStream};
use crate::http_harness::TestApp;
use crate::proto::v1 as grpc;
use crate::raw_h2::grpc_message;
use prost::Message;

const SERVER: &str = "5b0c1a2e-7d3f-4c8a-9e61-0a1b2c3d4e5f";

fn timestamp(seconds: i64) -> prost_types::Timestamp {
    prost_types::Timestamp { seconds, nanos: 0 }
}

fn one<V>(key: &str, value: V) -> std::collections::HashMap<String, V> {
    std::collections::HashMap::from([(key.to_string(), value)])
}

fn from_agent(payload: grpc::agent_to_server::Payload) -> Vec<u8> {
    grpc::AgentToServer {
        payload: Some(payload),
    }
    .encode_to_vec()
}

fn to_agent(payload: grpc::server_to_agent::Payload) -> Vec<u8> {
    grpc::ServerToAgent {
        payload: Some(payload),
    }
    .encode_to_vec()
}

/// The requests of an agent: (fixture name, protobuf bytes of the message). The first four are
/// messages of the `AgentStream` call, the rest are Enrollment requests (unary).
fn requests() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        (
            "agent_hello",
            from_agent(grpc::agent_to_server::Payload::Hello(grpc::Hello {
                server_id: SERVER.to_string(),
                agent_version: "0.8.31".to_string(),
                hostname: "wire-fixture-host".to_string(),
                os: "linux".to_string(),
                os_version: "6.1".to_string(),
                arch: "x86_64".to_string(),
                proxy_in_use: true,
                proxy_type: "http".to_string(),
                agent_public_ip: "203.0.113.9".to_string(),
                local_ips: vec!["10.0.0.4".to_string(), "fe80::1".to_string()],
                session_id: "wire-fixture-session".to_string(),
                has_gui: true,
                identity_hmac_hex: "ab".repeat(32),
                identity_nonce_hex: "cd".repeat(16),
                identity_timestamp: 1_700_000_000,
            })),
        ),
        (
            "agent_telemetry",
            from_agent(grpc::agent_to_server::Payload::Telemetry(
                grpc::TelemetrySample {
                    server_id: SERVER.to_string(),
                    session_id: "wire-fixture-session".to_string(),
                    seq: 42,
                    timestamp: Some(timestamp(1_700_000_060)),
                    metrics: vec![grpc::MetricPoint {
                        metric_key: "cpu.total_pct".to_string(),
                        labels: one("core", "0".to_string()),
                        value: 12.5,
                    }],
                    ..Default::default()
                },
            )),
        ),
        (
            "agent_heartbeat",
            from_agent(grpc::agent_to_server::Payload::Heartbeat(
                grpc::HeartbeatEvent {
                    server_id: SERVER.to_string(),
                    session_id: "wire-fixture-session".to_string(),
                    seq: 7,
                    timestamp: Some(timestamp(1_700_000_090)),
                },
            )),
        ),
        (
            "agent_command_result",
            from_agent(grpc::agent_to_server::Payload::CommandResult(
                grpc::CommandResult {
                    command_id: "cmd-1".to_string(),
                    success: false,
                    output: "out".to_string(),
                    error: "err".to_string(),
                    exit_code: -1,
                },
            )),
        ),
        (
            "enrol_join_with_otp_request",
            grpc::JoinWithOtpRequest {
                otp: "123456".to_string(),
                cluster_id: "7a1b2c3d-0000-4000-8000-000000000001".to_string(),
                hostname: "wire-fixture-host".to_string(),
                os: "linux".to_string(),
                os_version: "6.1".to_string(),
                arch: "x86_64".to_string(),
            }
            .encode_to_vec(),
        ),
        (
            "enrol_reconnect_with_otp_request",
            grpc::ReconnectWithOtpRequest {
                server_id: SERVER.to_string(),
                reconnect_otp: "654321".to_string(),
            }
            .encode_to_vec(),
        ),
        (
            "enrol_mint_cert_request",
            grpc::MintCertRequest {
                bootstrap_token: "bootstrap-token-fixture".to_string(),
            }
            .encode_to_vec(),
        ),
    ]
}

/// The responses of the backend: (fixture name, protobuf bytes of the message).
fn responses() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        (
            "server_welcome_admitted",
            to_agent(grpc::server_to_agent::Payload::Welcome(grpc::Welcome {
                admission: grpc::AdmissionStatus::Admitted as i32,
                rejection_reason: 0,
                rejection_message: String::new(),
                ingest_mode: grpc::IngestMode::Active as i32,
                ignore_reasons: vec![1],
                effective_license: grpc::LicenseLevel::Total as i32,
                license_expires_at: Some(timestamp(1_800_000_000)),
                ip_mismatch_policy: grpc::IpMismatchPolicy::Ignore as i32,
                effective_ip: "203.0.113.9".to_string(),
                pinned_ip: "203.0.113.9".to_string(),
                metric_config: Some(grpc::MetricConfig {
                    topn_size: 10,
                    metric_windows: one("cpu.total_pct", 60),
                    watches: Vec::new(),
                    watch_ttl_seconds: 30,
                    process_entry_limit: 50,
                    favorite_cmdlines: vec!["nginx".to_string()],
                    active_collectors: vec![10, 11],
                }),
            })),
        ),
        (
            "server_welcome_rejected",
            to_agent(grpc::server_to_agent::Payload::Welcome(grpc::Welcome {
                admission: grpc::AdmissionStatus::Rejected as i32,
                rejection_reason: grpc::RejectionReason::ServerNotFound as i32,
                rejection_message: "fixture refusal text".to_string(),
                ..Default::default()
            })),
        ),
        (
            "server_command",
            to_agent(grpc::server_to_agent::Payload::Command(grpc::Command {
                command_id: "cmd-1".to_string(),
                command_type: 9,
                params: one("session_id", "marker".to_string()),
            })),
        ),
        (
            "server_session_evicted",
            to_agent(grpc::server_to_agent::Payload::SessionEvicted(
                grpc::SessionEvicted {
                    reason: "another session took over".to_string(),
                },
            )),
        ),
        (
            "enrol_join_with_otp_response",
            grpc::JoinWithOtpResponse {
                server_id: SERVER.to_string(),
                bootstrap_token: "bootstrap-token-fixture".to_string(),
                pinned_ip: "203.0.113.9".to_string(),
                cluster_name: "Fixture cluster".to_string(),
            }
            .encode_to_vec(),
        ),
        (
            "enrol_reconnect_with_otp_response",
            grpc::ReconnectWithOtpResponse {
                bootstrap_token: "bootstrap-token-fixture".to_string(),
            }
            .encode_to_vec(),
        ),
        (
            "enrol_mint_cert_response",
            grpc::MintCertResponse {
                client_cert_pem: b"cert".to_vec(),
                client_key_pem: b"key".to_vec(),
                ca_chain_pem: b"chain".to_vec(),
                not_before: Some(timestamp(1_700_000_000)),
                not_after: Some(timestamp(1_800_000_000)),
                serial: "0a1b2c".to_string(),
                identity_secret_hex: "ef".repeat(32),
            }
            .encode_to_vec(),
        ),
    ]
}

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("wire_fixtures")
        .join(format!("{name}.frame.hex"))
}

fn recording() -> bool {
    std::env::var("VEZHA_WIRE_FIXTURES_RECORD").is_ok_and(|v| v == "1")
}

/// The recorded frame of `name`.
pub(crate) fn recorded_frame(name: &str) -> Vec<u8> {
    let path = fixture_path(name);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("the wire fixture {} is missing: {e}", path.display()));
    hex::decode(text.trim()).expect("a hex fixture")
}

/// Compares `frame` with the recorded one (or records it, with `VEZHA_WIRE_FIXTURES_RECORD=1`).
pub(crate) fn same_as_recorded(name: &str, frame: &[u8]) {
    if recording() {
        let path = fixture_path(name);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("a fixture directory");
        std::fs::write(&path, format!("{}\n", hex::encode(frame))).expect("write a fixture");
        return;
    }
    assert_eq!(
        hex::encode(frame),
        hex::encode(recorded_frame(name)),
        "{name}: the bytes on the wire are not the bytes recorded before the tonic/prost bump"
    );
}

/// The message bytes of a recorded frame, after checking the 5-byte gRPC prefix.
fn payload_of(frame: &[u8]) -> &[u8] {
    assert_eq!(frame[0], 0, "no compression flag");
    let len = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
    assert_eq!(frame.len(), 5 + len, "the length prefix names the message");
    &frame[5..]
}

#[test]
fn the_encoded_frames_are_the_recorded_bytes() {
    for (name, bytes) in requests().into_iter().chain(responses()) {
        let frame = grpc_message(&bytes);
        same_as_recorded(name, &frame);
        // and the recorded message reads back as the message it was made from
        assert_eq!(
            payload_of(&recorded_frame(name)),
            bytes.as_slice(),
            "{name}"
        );
    }
    // a recorded request decodes into the typed message of the new build
    let hello = recorded_frame("agent_hello");
    let decoded = grpc::AgentToServer::decode(payload_of(&hello)).expect("the recorded hello");
    match decoded.payload {
        Some(grpc::agent_to_server::Payload::Hello(h)) => {
            assert_eq!(h.server_id, SERVER);
            assert_eq!(h.identity_timestamp, 1_700_000_000);
            assert_eq!(h.local_ips.len(), 2);
        }
        other => panic!("not a hello: {other:?}"),
    }
}

/// The real ingress server over a pool whose database answers every query with an error: a
/// first message that is read and understood reaches the database layer and is answered with the
/// fixed database text; one that cannot be read is answered with the fixed unreadable text.
async fn ingress_without_a_database() -> (FaultyPostgres, TestApp, Ingress, crate::AppState) {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::new(fake.url(), "vezha192").await.unwrap();
    let app = TestApp::in_memory().await;
    let mut state = (*app.state).clone();
    state.business_db = Some(pool);
    let ingress = Ingress::start(&state).await;
    (fake, app, ingress, state)
}

#[tokio::test]
async fn requests_encoded_by_the_old_build_are_read_by_the_server() {
    let (_fake, _app, ingress, state) = ingress_without_a_database().await;
    let unreadable = "[0x000C0007] failed to read first message";
    for (name, expected) in [
        // read and understood as a hello: the next thing the server does is a query, which fails
        ("agent_hello", "[0x000C000D] database operation failed"),
        // read and understood as something that is not a hello
        (
            "agent_telemetry",
            "[0x000C0006] first message must be hello payload",
        ),
        (
            "agent_heartbeat",
            "[0x000C0006] first message must be hello payload",
        ),
        (
            "agent_command_result",
            "[0x000C0006] first message must be hello payload",
        ),
    ] {
        let frame = recorded_frame(name);
        let status = OpenStream::start_closed(
            ingress.channel().await,
            Some(payload_of(&frame).to_vec()),
            &[],
        )
        .await
        .err()
        .unwrap_or_else(|| panic!("{name}: the stream was opened"));
        let text = status.message().to_string();
        assert!(text.ends_with(expected), "{name}: {text}");
        assert!(!text.contains(unreadable), "{name}: {text}");
    }
    // the Enrollment requests: decoded by the handler, not turned away by the decode scrub
    let enrollment = Enrollment::start(&state).await;
    let client = enrollment.client().await;
    for (name, path) in [
        (
            "enrol_join_with_otp_request",
            "/vezha.v1.Enrollment/JoinWithOtp",
        ),
        (
            "enrol_reconnect_with_otp_request",
            "/vezha.v1.Enrollment/ReconnectWithOtp",
        ),
        ("enrol_mint_cert_request", "/vezha.v1.Enrollment/MintCert"),
    ] {
        let frame = recorded_frame(name);
        let status = client
            .raw(path, payload_of(&frame).to_vec())
            .await
            .err()
            .unwrap_or_else(|| panic!("{name}: no database, yet an answer"));
        assert!(
            !status.message().contains("could not be read") && !status.message().contains("decode"),
            "{name}: the request was not read: {} {}",
            status.code() as i32,
            status.message()
        );
    }
}
