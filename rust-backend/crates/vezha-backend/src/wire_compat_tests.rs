//! Wire compatibility of the backend with the agents already deployed (VEZHA-192).
//!
//! The backend moved from tonic 0.12 / prost 0.13 to tonic 0.14 / prost 0.14; the agent crate
//! stays on its own tonic. What an agent in the field sees of the backend is bytes: the gRPC
//! frames (one byte of compression flag, four bytes of big-endian length, the protobuf message)
//! of the requests it sends and of the responses the backend sends. The first 29 frames of `proto/conformance/` (the one
//! copy of the frames, which the agent reads too) were recorded on the tip BEFORE the bump (tonic 0.12 / prost 0.13) and are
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
//! Recording: `VEZHA_WIRE_FIXTURES_RECORD=1 cargo test wire_ -- --include-ignored` rewrites (the frames and `pins.txt`)
//! the files (the DB test needs the database). A normal run only compares, and a missing file
//! fails.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;

use crate::PgPool;
use crate::db_fault_harness::FaultyPostgres;
use crate::fake_agent::{Enrollment, Ingress, OpenStream};
use crate::http_harness::TestApp;
use crate::proto::v1 as grpc;
use crate::raw_h2::grpc_message;
use prost::Message;
use sha2::{Digest, Sha256};

pub(crate) const SERVER: &str = "5b0c1a2e-7d3f-4c8a-9e61-0a1b2c3d4e5f";

fn timestamp(seconds: i64) -> prost_types::Timestamp {
    prost_types::Timestamp { seconds, nanos: 0 }
}

/// Every `CollectionFeature` the wire carries, by the enum constants (a number written here would not follow a
/// renumbered value: the frame and the typed message would agree on the wrong number).
pub(crate) fn all_collectors() -> Vec<i32> {
    use grpc::CollectionFeature as F;
    [
        F::Processes,
        F::Containers,
        F::Services,
        F::Cpu,
        F::Memory,
        F::DiskIo,
        F::Network,
        F::Filesystem,
        F::Ssl,
        F::WebStats,
    ]
    .into_iter()
    .map(|f| f as i32)
    .collect()
}

fn one<V>(key: &str, value: V) -> std::collections::HashMap<String, V> {
    std::collections::HashMap::from([(key.to_string(), value)])
}

pub(crate) fn from_agent(payload: grpc::agent_to_server::Payload) -> Vec<u8> {
    grpc::AgentToServer {
        payload: Some(payload),
    }
    .encode_to_vec()
}

pub(crate) fn to_agent(payload: grpc::server_to_agent::Payload) -> Vec<u8> {
    grpc::ServerToAgent {
        payload: Some(payload),
    }
    .encode_to_vec()
}

/// A `MetricConfig` with every field set (one entry per map: a map with several entries is
/// encoded in the iteration order of a `HashMap`, which is not stable).
fn full_metric_config() -> grpc::MetricConfig {
    grpc::MetricConfig {
        topn_size: 10,
        metric_windows: one("cpu.total_pct", 60),
        watches: vec![grpc::ProcessWatch {
            watch_id: "watch-1".to_string(),
            group_kind: grpc::ProcessGroupKind::Docker as i32,
            group_id: "abc".to_string(),
            expires_at: Some(timestamp(1_700_000_500)),
            include_children: true,
        }],
        watch_ttl_seconds: 30,
        process_entry_limit: 50,
        favorite_cmdlines: vec!["nginx".to_string(), "postgres: main".to_string()],
        active_collectors: all_collectors(),
    }
}

/// A telemetry sample with every message type nested in it (VEZHA-192 QA).
fn full_telemetry() -> grpc::TelemetrySample {
    let top = |path: &str| grpc::WebTopUrl {
        path: path.to_string(),
        count: 9,
        avg_time_ms: 0.1,
        bytes: i64::MAX,
        status: -1,
    };
    grpc::TelemetrySample {
        server_id: SERVER.to_string(),
        session_id: "wire-fixture-session".to_string(),
        seq: u64::MAX,
        timestamp: Some(timestamp(1_700_000_060)),
        metrics: vec![
            grpc::MetricPoint {
                metric_key: "net.rx_kib_s".to_string(),
                labels: one("iface", "eth0".to_string()),
                value: 1e308,
            },
            grpc::MetricPoint {
                metric_key: "mem.used_pct".to_string(),
                labels: Default::default(),
                value: f64::MIN_POSITIVE,
            },
        ],
        process_groups: vec![grpc::ProcessGroupSample {
            group_kind: grpc::ProcessGroupKind::Docker as i32,
            group_id: "abc".to_string(),
            labels: one("image", "nginx:1".to_string()),
            metrics: vec![grpc::MetricPoint {
                metric_key: "cpu".to_string(),
                labels: Default::default(),
                value: 0.1,
            }],
            is_watched: true,
        }],
        process_entries: vec![grpc::ProcessEntry {
            pid: u32::MAX,
            ppid: 1,
            name: "nginx".to_string(),
            exe: "/usr/sbin/nginx".to_string(),
            cmdline: "nginx: master".to_string(),
            status: "S".to_string(),
            user: "root".to_string(),
            cpu_pct: 1.5,
            rss_mib: 20.25,
            virt_mib: 100.0,
            read_bytes_sec: 1.0,
            write_bytes_sec: 2.0,
            start_time: u64::MAX,
            iowait_ticks: 7,
        }],
        services: vec![grpc::ServiceInfo {
            name: "nginx.service".to_string(),
            display_name: "nginx".to_string(),
            status: "running".to_string(),
            enabled: true,
            description: "web".to_string(),
            is_agent: true,
        }],
        containers: vec![grpc::ContainerInfo {
            container_id: "c0ffee".to_string(),
            name: "web".to_string(),
            image: "nginx:1".to_string(),
            state: grpc::ContainerState::Running as i32,
            status: "Up 2 hours".to_string(),
            created: 1_700_000_000,
            stack_name: "stack".to_string(),
            service_name: "web".to_string(),
            ports: vec![grpc::ContainerPort {
                private_port: 80,
                public_port: 65535,
                protocol: "tcp".to_string(),
                ip: "0.0.0.0".to_string(),
            }],
            cpu_pct: 0.5,
            memory_mib: 12.5,
            memory_limit_mib: 512.0,
            health_status: "healthy".to_string(),
            read_kib_s: 3.0,
            write_kib_s: 4.0,
        }],
        web_stats: vec![grpc::WebStatsEntry {
            server_type: "nginx".to_string(),
            vhost: "_".to_string(),
            requests_per_min: 100,
            status_2xx: 90,
            status_3xx: 5,
            status_4xx: 4,
            status_5xx: 1,
            avg_response_time_ms: 12.5,
            bytes_sent: 1 << 40,
            top_by_count: vec![top("/a")],
            top_by_time: vec![top("/b"), top("/c")],
        }],
        stream_web: vec![grpc::StreamWebEntry {
            server_type: "traefik".to_string(),
            container_key: "web".to_string(),
            container_name: "web".to_string(),
            format: "traefik-json".to_string(),
            requests_per_min: 5,
            status_2xx: 1,
            status_3xx: 1,
            status_4xx: 1,
            status_5xx: 2,
            error_rate_pct: 60.0,
            top_offenders: vec![grpc::WebOffenderIp {
                ip: "198.51.100.9".to_string(),
                count_4xx: 1,
                count_5xx: 2,
                total: 3,
                error_rate_pct: 100.0,
                last_seen: Some(timestamp(1_700_000_050)),
            }],
            offender_count: 1,
            worst_error_rate_pct: 100.0,
        }],
        web_discovery: Some(grpc::WebServerDiscovery {
            native_detected: true,
            streamed_detected: true,
            streamed_containers: vec!["web".to_string(), "api".to_string()],
            logs_disabled: vec!["old".to_string()],
        }),
    }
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
                // none: the recorded frame is the Hello of an agent before contract 1.1.0
                capabilities: Vec::new(),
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
            "agent_user_session_event",
            from_agent(grpc::agent_to_server::Payload::UserSessionEvent(
                grpc::UserSessionEvent {
                    server_id: SERVER.to_string(),
                    session_id: "wire-fixture-session".to_string(),
                    event_type: grpc::UserSessionEventType::LoginSuccess as i32,
                    username: "alice".to_string(),
                    method: "ssh".to_string(),
                    source_ip: "198.51.100.7".to_string(),
                    logon_id: "42".to_string(),
                    timestamp: Some(prost_types::Timestamp {
                        seconds: 1_700_000_120,
                        nanos: 999_999_999,
                    }),
                },
            )),
        ),
        (
            "agent_removable_storage_event",
            from_agent(grpc::agent_to_server::Payload::RemovableStorageEvent(
                grpc::RemovableStorageEvent {
                    server_id: SERVER.to_string(),
                    session_id: "wire-fixture-session".to_string(),
                    event_type: grpc::RemovableStorageEventType::Mounted as i32,
                    device_id: "/dev/sdb1".to_string(),
                    mountpoint: "/media/usb".to_string(),
                    fs_type: "vfat".to_string(),
                    total_bytes: i64::MAX,
                    free_bytes: 1,
                    free_delta_bytes: -1,
                    free_delta_available: true,
                    timestamp: Some(timestamp(1_700_000_130)),
                },
            )),
        ),
        (
            "agent_vnc_data",
            from_agent(grpc::agent_to_server::Payload::VncData(grpc::VncData {
                session_id: "vnc-1".to_string(),
                data: (0..=255u8).collect(),
                action: grpc::VncAction::Frame as i32,
            })),
        ),
        (
            "agent_terminal_data",
            from_agent(grpc::agent_to_server::Payload::TerminalData(
                grpc::TerminalData {
                    session_id: "term-1".to_string(),
                    data: b"ls -la\r\n\x1b[0m\xff\x00".to_vec(),
                    action: grpc::TerminalAction::Data as i32,
                    ..Default::default()
                },
            )),
        ),
        (
            "agent_telemetry_full",
            from_agent(grpc::agent_to_server::Payload::Telemetry(full_telemetry())),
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
                ..Default::default()
            }
            .encode_to_vec(),
        ),
        // VEZHA-178 / VEZHA-181 (additive): the renewal by proof and the acknowledgement. The
        // fixtures above are unchanged (an old agent's bytes are what they were).
        (
            "enrol_mint_cert_renewal_request",
            grpc::MintCertRequest {
                bootstrap_token: String::new(),
                server_id: SERVER.to_string(),
                identity_hmac_hex: "ab".repeat(32),
                identity_nonce_hex: "cd".repeat(16),
                identity_timestamp: 1_800_000_000,
            }
            .encode_to_vec(),
        ),
        (
            "enrol_acknowledge_identity_rotation_request",
            grpc::AcknowledgeIdentityRotationRequest {
                server_id: SERVER.to_string(),
                identity_hmac_hex: "ab".repeat(32),
                identity_nonce_hex: "cd".repeat(16),
                identity_timestamp: 1_800_000_000,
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
                ignore_reasons: vec![grpc::IgnoreReason::LicenseExpired as i32],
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
                    active_collectors: vec![
                        grpc::CollectionFeature::Cpu as i32,
                        grpc::CollectionFeature::Memory as i32,
                    ],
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
                command_type: grpc::CommandType::TerminalStop as i32,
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
            "server_welcome_full",
            to_agent(grpc::server_to_agent::Payload::Welcome(grpc::Welcome {
                admission: grpc::AdmissionStatus::Rejected as i32,
                rejection_reason: grpc::RejectionReason::ServerNotFound as i32,
                rejection_message: "fixture refusal text".to_string(),
                ingest_mode: grpc::IngestMode::Active as i32,
                ignore_reasons: vec![
                    grpc::IgnoreReason::LicenseExpired as i32,
                    grpc::IgnoreReason::PlatformPaused as i32,
                ],
                effective_license: grpc::LicenseLevel::Total as i32,
                license_expires_at: Some(prost_types::Timestamp {
                    seconds: 1_800_000_000,
                    nanos: 5,
                }),
                ip_mismatch_policy: grpc::IpMismatchPolicy::Ignore as i32,
                effective_ip: "203.0.113.9".to_string(),
                pinned_ip: "203.0.113.10".to_string(),
                metric_config: Some(full_metric_config()),
            })),
        ),
        (
            "server_policy_update",
            to_agent(grpc::server_to_agent::Payload::PolicyUpdate(
                grpc::PolicyUpdate {
                    ingest_mode: grpc::IngestMode::Active as i32,
                    ignore_reasons: vec![
                        grpc::IgnoreReason::LicenseExpired as i32,
                        grpc::IgnoreReason::PlatformPaused as i32,
                    ],
                    effective_license: grpc::LicenseLevel::Total as i32,
                    license_expires_at: Some(timestamp(1_800_000_000)),
                    ip_mismatch_policy: grpc::IpMismatchPolicy::Ignore as i32,
                },
            )),
        ),
        (
            "server_config_update",
            to_agent(grpc::server_to_agent::Payload::ConfigUpdate(
                grpc::ConfigUpdate {
                    metric_config: Some(full_metric_config()),
                },
            )),
        ),
        (
            "server_vnc_data",
            to_agent(grpc::server_to_agent::Payload::VncData(grpc::VncData {
                session_id: "vnc-1".to_string(),
                data: (0..=255u8).rev().collect(),
                action: grpc::VncAction::Input as i32,
            })),
        ),
        (
            "server_terminal_data",
            to_agent(grpc::server_to_agent::Payload::TerminalData(
                grpc::TerminalData {
                    session_id: "term-1".to_string(),
                    data: b"\x1b[2J\xe2\x82\xac".to_vec(),
                    action: grpc::TerminalAction::Resize as i32,
                    ..Default::default()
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
                ..Default::default()
            }
            .encode_to_vec(),
        ),
        (
            "enrol_mint_cert_renewal_response",
            grpc::MintCertResponse {
                client_cert_pem: b"cert".to_vec(),
                client_key_pem: b"key".to_vec(),
                ca_chain_pem: b"chain".to_vec(),
                not_before: Some(timestamp(1_700_000_000)),
                not_after: Some(timestamp(1_800_000_000)),
                serial: "0a1b2c".to_string(),
                identity_secret_hex: "ef".repeat(32),
                identity_secret_pending: true,
                identity_pending_expires_at: Some(timestamp(1_700_086_400)),
            }
            .encode_to_vec(),
        ),
        (
            "enrol_acknowledge_identity_rotation_response",
            grpc::AcknowledgeIdentityRotationResponse { promoted: true }.encode_to_vec(),
        ),
    ]
}

/// The names of all fixtures: the messages of both lists, the frames of `wire_conformance_tests.rs` and the
/// frame the real server wrote (compared in `grpc_ingress_tests.rs`).
pub(crate) fn fixture_names() -> Vec<String> {
    let mut names: Vec<String> = requests()
        .into_iter()
        .chain(responses())
        .map(|(name, _)| name.to_string())
        .chain(
            crate::wire_conformance_tests::frames()
                .into_iter()
                .map(|(name, _)| name),
        )
        .collect();
    names.push("server_welcome_to_unknown_server_wire".to_string());
    names
}

/// The one copy of the frames: `proto/conformance` of the repository, which the agent's conformance test reads too.
/// The backend's own build already needs `../../../proto` from the crate directory for the `.proto` files, in every
/// layout that builds it (the Docker contexts copy `proto/` next to `rust-backend/`).
pub(crate) fn conformance_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../proto/conformance")
}

fn fixture_path(name: &str) -> PathBuf {
    conformance_dir().join(format!("{name}.frame.hex"))
}

/// The file of the sha256 pins, written by the recorder: one line `<sha256 hex>  <name>.frame.hex` per frame, sorted
/// by name, one line feed after each.
pub(crate) const PINS_FILE: &str = "pins.txt";

/// The lines of the pin file for every `*.frame.hex` file of the directory.
pub(crate) fn pin_lines() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(conformance_dir())
        .expect("the conformance directory")
        .map(|e| {
            e.expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|n| n.ends_with(".frame.hex"))
        .collect();
    names.sort();
    names
        .iter()
        .map(|n| {
            let text = std::fs::read_to_string(conformance_dir().join(n)).expect("a fixture");
            let frame = hex::decode(text.trim()).expect("a hex fixture");
            format!("{}  {n}", hex::encode(Sha256::digest(frame)))
        })
        .collect()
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

static PINS_LOCK: Mutex<()> = Mutex::new(());

/// Recording only: sets the pin line of `name` in the pin file, and drops the lines of frames that no longer exist.
fn record_pin(name: &str, frame: &[u8]) {
    let _guard = PINS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = conformance_dir().join(PINS_FILE);
    let mut pins: BTreeMap<String, String> = std::fs::read_to_string(&path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_once("  "))
        .map(|(hash, file)| (file.to_string(), hash.to_string()))
        .collect();
    pins.insert(
        format!("{name}.frame.hex"),
        hex::encode(Sha256::digest(frame)),
    );
    pins.retain(|file, _| conformance_dir().join(file).exists());
    let text: String = pins
        .iter()
        .map(|(file, hash)| format!("{hash}  {file}\n"))
        .collect();
    std::fs::write(&path, text).expect("write the pin file");
}

/// Compares `frame` with the recorded one (or records it, with `VEZHA_WIRE_FIXTURES_RECORD=1`: the file and its pin).
pub(crate) fn same_as_recorded(name: &str, frame: &[u8]) {
    if recording() {
        let path = fixture_path(name);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("a fixture directory");
        std::fs::write(&path, format!("{}\n", hex::encode(frame))).expect("write a fixture");
        record_pin(name, frame);
        return;
    }
    assert_eq!(
        hex::encode(frame),
        hex::encode(recorded_frame(name)),
        "{name}: the bytes on the wire are not the bytes of the recorded frame (proto/conformance)"
    );
}

/// The message bytes of a recorded frame, after checking the 5-byte gRPC prefix.
pub(crate) fn payload_of(frame: &[u8]) -> &[u8] {
    assert_eq!(frame[0], 0, "no compression flag");
    let len = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
    assert_eq!(frame.len(), 5 + len, "the length prefix names the message");
    &frame[5..]
}

/// The pin file is the recorder's own record of the sha256 of every frame: a frame edited by hand, or removed, or a
/// pin edited by hand, is red (the recorder writes both in one run).
#[test]
fn the_pin_file_is_the_sha256_of_every_frame() {
    if recording() {
        return;
    }
    let path = conformance_dir().join(PINS_FILE);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("the pin file {} cannot be read: {e}", path.display()));
    let expected: String = pin_lines().iter().map(|l| format!("{l}\n")).collect();
    assert_eq!(
        text.replace("\r\n", "\n"),
        expected,
        "pins.txt is not the sha256 of the frames (a recorded frame changed: that is a wire change, record it with VEZHA_WIRE_FIXTURES_RECORD=1)"
    );
}

#[test]
fn the_encoded_frames_are_the_recorded_bytes() {
    let all: Vec<(String, Vec<u8>)> = requests()
        .into_iter()
        .chain(responses())
        .map(|(name, bytes)| (name.to_string(), bytes))
        .chain(crate::wire_conformance_tests::frames())
        .collect();
    for (name, bytes) in &all {
        let frame = grpc_message(bytes);
        same_as_recorded(name, &frame);
        // and the recorded message reads back as the message it was made from
        assert_eq!(
            payload_of(&recorded_frame(name)),
            bytes.as_slice(),
            "{name}"
        );
        // and the backend decodes the recorded stream message and writes the same bytes again
        let message = payload_of(&recorded_frame(name)).to_vec();
        let again = if name.starts_with("agent_") {
            grpc::AgentToServer::decode(message.as_slice()).map(|m| m.encode_to_vec())
        } else if name.starts_with("server_") {
            grpc::ServerToAgent::decode(message.as_slice()).map(|m| m.encode_to_vec())
        } else {
            Ok(message.clone())
        };
        assert_eq!(
            again.expect("the recorded frame decodes"),
            message,
            "{name}"
        );
    }
    if recording() {
        // the pins of every frame of the directory, the one the real server wrote included
        let dir = conformance_dir();
        for line in pin_lines() {
            let file = line.split_once("  ").expect("a pin line").1.to_string();
            let name = file.trim_end_matches(".frame.hex");
            let text = std::fs::read_to_string(dir.join(&file)).expect("a frame");
            record_pin(name, &hex::decode(text.trim()).expect("hex"));
        }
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
pub(crate) async fn ingress_without_a_database()
-> (FaultyPostgres, TestApp, Ingress, crate::AppState) {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::new(fake.url(), "vezha192").await.unwrap();
    let app = TestApp::unconnected().await;
    let mut state = (*app.state).clone();
    state.business_db = pool;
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
        (
            "agent_user_session_event",
            "[0x000C0006] first message must be hello payload",
        ),
        (
            "agent_removable_storage_event",
            "[0x000C0006] first message must be hello payload",
        ),
        (
            "agent_vnc_data",
            "[0x000C0006] first message must be hello payload",
        ),
        (
            "agent_terminal_data",
            "[0x000C0006] first message must be hello payload",
        ),
        (
            "agent_telemetry_full",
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
