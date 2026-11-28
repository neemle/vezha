//! The frames of the shared wire conformance set that the first recording (`wire_compat_tests.rs`) did not cover.
//!
//! `proto/conformance/` is the one copy of the frames; this backend and the agent read it. The first 29 frames are
//! recorded by `wire_compat_tests.rs` (the bytes of the contract before 1.1.0). The messages added to the contract
//! since, and the enum values and fields that no first frame carried, are recorded HERE, from typed messages, so a frame is
//! never a hand-edited byte string.
//!
//! Rules every frame of this file follows (the README of `proto/conformance` says the same):
//!
//! * EVERY field of a message is set, through a struct literal with no `..Default::default()`: a field that the contract
//!   gains makes this file stop compiling, so it cannot go without a fixture. A frame that deliberately carries a
//!   message partly (one enum value of a list, an error answer) says so at the call.
//! * EVERY value comes from one counter (`Seq`), so no two fields of a message hold the same value, and a string says
//!   which field it was written to (`hostname-3`): a field renumbered, retyped or swapped with another of its type
//!   decodes to a value under the wrong name, which the agent's golden list and the pins turn red. An integer is
//!   wider than the narrower type it could be mistaken for (an `int64` is above 2^32, a `uint64` above 2^40) and a
//!   double is not representable as a float, so a retype is a different byte string.
//! * a map has ONE entry (the order of a `HashMap` is random per process).
//! * nothing is a real host, address, secret, path or person: the strings are the field names with a counter.

use std::collections::HashMap;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use prost::Message;
use sha2::{Digest, Sha256};

use crate::proto::v1 as grpc;
use crate::wire_compat_tests::{SERVER, all_collectors, from_agent, to_agent};

/// The one source of distinct values.
struct Seq(u32);

impl Seq {
    fn next(&mut self) -> u32 {
        self.0 += 1;
        self.0
    }
    /// `tag-<n>`: a string that names the field it was written to.
    fn s(&mut self, tag: &str) -> String {
        format!("{tag}-{}", self.next())
    }
    fn u32(&mut self) -> u32 {
        self.next() + 100
    }
    fn i32(&mut self) -> i32 {
        self.next() as i32 + 100
    }
    /// Above 2^32: an `int64` that is not an `int32`.
    fn i64(&mut self) -> i64 {
        (1 << 33) + i64::from(self.next())
    }
    /// Above 2^40: a `uint64` that is not a `uint32`.
    fn u64(&mut self) -> u64 {
        (1 << 40) + u64::from(self.next())
    }
    /// A double that a float cannot hold exactly.
    fn f(&mut self) -> f64 {
        f64::from(self.next()) + 0.1
    }
    /// Bytes that are not UTF-8 (a `bytes` field retyped to `string` fails to decode).
    fn bytes(&mut self) -> Vec<u8> {
        vec![0xff, 0x00, 0x80, self.next() as u8, 0xc3]
    }
    fn ts(&mut self) -> Option<prost_types::Timestamp> {
        let n = self.next();
        Some(prost_types::Timestamp {
            seconds: 1_700_000_000 + i64::from(n),
            nanos: n as i32,
        })
    }
    /// A map with one entry.
    fn map(&mut self, tag: &str) -> HashMap<String, String> {
        HashMap::from([(self.s(tag), self.s(&format!("{tag}_value")))])
    }
    fn path(&mut self, tag: &str) -> String {
        format!("/{}", self.s(tag))
    }
}

// ---- the telemetry sample, every field distinct ---------------------------------------------------------------

fn metric_point(q: &mut Seq) -> grpc::MetricPoint {
    grpc::MetricPoint {
        metric_key: q.s("metric_key"),
        labels: q.map("label"),
        value: q.f(),
    }
}

fn container(q: &mut Seq, state: grpc::ContainerState) -> grpc::ContainerInfo {
    grpc::ContainerInfo {
        container_id: q.s("container_id"),
        name: q.s("name"),
        image: q.s("image"),
        state: state as i32,
        status: q.s("status"),
        created: q.i64(),
        stack_name: q.s("stack_name"),
        service_name: q.s("service_name"),
        ports: vec![grpc::ContainerPort {
            private_port: q.u32(),
            public_port: q.u32(),
            protocol: q.s("protocol"),
            ip: q.s("ip"),
        }],
        cpu_pct: q.f(),
        memory_mib: q.f(),
        memory_limit_mib: q.f(),
        health_status: q.s("health_status"),
        read_kib_s: q.f(),
        write_kib_s: q.f(),
    }
}

/// A container that names its state and nothing else (the other states of the enum).
fn container_in_state(q: &mut Seq, state: grpc::ContainerState) -> grpc::ContainerInfo {
    grpc::ContainerInfo {
        container_id: q.s("container_id"),
        name: q.s("name"),
        state: state as i32,
        ..Default::default()
    }
}

fn top_url(q: &mut Seq) -> grpc::WebTopUrl {
    grpc::WebTopUrl {
        path: q.path("path"),
        count: q.i64(),
        avg_time_ms: q.f(),
        bytes: q.i64(),
        status: q.i32(),
    }
}

fn telemetry_distinct(q: &mut Seq) -> grpc::TelemetrySample {
    grpc::TelemetrySample {
        server_id: SERVER.to_string(),
        session_id: q.s("session_id"),
        seq: q.u64(),
        timestamp: q.ts(),
        metrics: vec![metric_point(q), metric_point(q)],
        process_groups: vec![
            grpc::ProcessGroupSample {
                group_kind: grpc::ProcessGroupKind::Host as i32,
                group_id: q.s("group_id"),
                labels: q.map("group_label"),
                metrics: vec![metric_point(q)],
                is_watched: true,
            },
            grpc::ProcessGroupSample {
                group_kind: grpc::ProcessGroupKind::Docker as i32,
                group_id: q.s("group_id"),
                labels: q.map("group_label"),
                metrics: vec![metric_point(q)],
                is_watched: true,
            },
        ],
        process_entries: vec![grpc::ProcessEntry {
            pid: q.u32(),
            ppid: q.u32(),
            name: q.s("name"),
            exe: q.path("exe"),
            cmdline: q.s("cmdline"),
            status: q.s("status"),
            user: q.s("user"),
            cpu_pct: q.f(),
            rss_mib: q.f(),
            virt_mib: q.f(),
            read_bytes_sec: q.f(),
            write_bytes_sec: q.f(),
            start_time: q.u64(),
            iowait_ticks: q.u64(),
        }],
        services: vec![grpc::ServiceInfo {
            name: q.s("name"),
            display_name: q.s("display_name"),
            status: q.s("status"),
            enabled: true,
            description: q.s("description"),
            is_agent: true,
        }],
        containers: vec![
            container(q, grpc::ContainerState::Exited),
            container_in_state(q, grpc::ContainerState::Paused),
            container_in_state(q, grpc::ContainerState::Restarting),
            container_in_state(q, grpc::ContainerState::Created),
            container_in_state(q, grpc::ContainerState::Removing),
            container_in_state(q, grpc::ContainerState::Dead),
        ],
        web_stats: vec![grpc::WebStatsEntry {
            server_type: q.s("server_type"),
            vhost: q.s("vhost"),
            requests_per_min: q.i64(),
            status_2xx: q.i64(),
            status_3xx: q.i64(),
            status_4xx: q.i64(),
            status_5xx: q.i64(),
            avg_response_time_ms: q.f(),
            bytes_sent: q.i64(),
            top_by_count: vec![top_url(q)],
            top_by_time: vec![top_url(q)],
        }],
        stream_web: vec![grpc::StreamWebEntry {
            server_type: q.s("server_type"),
            container_key: q.s("container_key"),
            container_name: q.s("container_name"),
            format: q.s("format"),
            requests_per_min: q.i64(),
            status_2xx: q.i64(),
            status_3xx: q.i64(),
            status_4xx: q.i64(),
            status_5xx: q.i64(),
            error_rate_pct: q.f(),
            top_offenders: vec![grpc::WebOffenderIp {
                ip: q.s("ip"),
                count_4xx: q.i64(),
                count_5xx: q.i64(),
                total: q.i64(),
                error_rate_pct: q.f(),
                last_seen: q.ts(),
            }],
            offender_count: q.i64(),
            worst_error_rate_pct: q.f(),
        }],
        web_discovery: Some(grpc::WebServerDiscovery {
            native_detected: true,
            streamed_detected: true,
            streamed_containers: vec![q.s("streamed_container"), q.s("streamed_container")],
            logs_disabled: vec![q.s("log_disabled")],
        }),
    }
}

// ---- the metric configuration, every field distinct -----------------------------------------------------------

fn metric_config(q: &mut Seq) -> grpc::MetricConfig {
    grpc::MetricConfig {
        topn_size: q.i32(),
        metric_windows: HashMap::from([(q.s("window_key"), q.i32())]),
        watches: vec![grpc::ProcessWatch {
            watch_id: q.s("watch_id"),
            group_kind: grpc::ProcessGroupKind::Host as i32,
            group_id: q.s("group_id"),
            expires_at: q.ts(),
            include_children: true,
        }],
        watch_ttl_seconds: q.i32(),
        process_entry_limit: q.i32(),
        favorite_cmdlines: vec![q.s("favorite_cmdline"), q.s("favorite_cmdline")],
        active_collectors: all_collectors(),
    }
}

// ---- the file messages of the MCP read-only file access (contract 1.1.0 to 1.3.0) ------------------------------

fn encoded<M: Message>(message: &M) -> String {
    STANDARD.encode(message.encode_to_vec())
}

fn fs_entry(q: &mut Seq, kind: grpc::FsEntryType) -> grpc::FsEntry {
    grpc::FsEntry {
        name: q.s("name"),
        r#type: kind as i32,
        size: q.u64(),
        mtime_unix: q.i64(),
        mode: q.u32(),
    }
}

fn roots(q: &mut Seq) -> Vec<String> {
    vec![q.path("root"), q.path("root")]
}

/// The commands as they travel: the file messages are protobuf then base64 in `params["req"]`.
fn command_params(q: &mut Seq, command: grpc::CommandType) -> HashMap<String, String> {
    use grpc::CommandType as C;
    let one = |q: &mut Seq, key: &str| HashMap::from([(key.to_string(), q.s(key))]);
    match command {
        C::Unspecified | C::CertRenew | C::DockerImagePrune | C::DirWatchList => HashMap::new(),
        C::RestartService | C::StartService | C::StopService => one(q, "name"),
        C::ExecShell => one(q, "command"),
        C::VncStart | C::VncStop | C::TerminalStart | C::TerminalStop | C::DockerExecStop => {
            one(q, "session_id")
        }
        C::SshKeyAdd | C::SshKeyRemove => one(q, "public_key"),
        C::DockerContainerStart
        | C::DockerContainerStop
        | C::DockerContainerRestart
        | C::DockerContainerLogs
        | C::DockerExecStart => one(q, "container_id"),
        C::UpgradeAgent => one(q, "download_url"),
        C::WebForensicStart => one(q, "days"),
        C::WebForensicStatus
        | C::WebForensicFetch
        | C::WebForensicDelete
        | C::DirDiffStatus
        | C::DirDiffFetch
        | C::DirDiffDelete => one(q, "report_id"),
        C::DirWatchGet
        | C::DirWatchDelete
        | C::DirWatchResetBaseline
        | C::DirSnapshotList
        | C::DirSnapshotRunNow => one(q, "watch_id"),
        C::DirWatchSet => one(q, "path"),
        C::DirDiffStart => one(q, "from_ts"),
        C::FsList => HashMap::from([(
            "req".to_string(),
            encoded(&grpc::FsListRequest {
                path: q.path("path"),
                cursor: q.s("cursor"),
                limit: q.u32(),
                roots: roots(q),
            }),
        )]),
        C::FsStat => HashMap::from([(
            "req".to_string(),
            encoded(&grpc::FsStatRequest {
                path: q.path("path"),
                roots: roots(q),
            }),
        )]),
        C::FsRead => HashMap::from([(
            "req".to_string(),
            encoded(&grpc::FsReadRequest {
                path: q.path("path"),
                offset: q.u64(),
                length: q.u32(),
                allow_binary: true,
                roots: roots(q),
            }),
        )]),
        C::McpProbe => HashMap::from([(
            "req".to_string(),
            encoded(&grpc::McpProbeRequest {
                contract_minor: q.u32(),
            }),
        )]),
    }
}

fn command_result(command_id: String, success: bool, output: String, error: String) -> Vec<u8> {
    from_agent(grpc::agent_to_server::Payload::CommandResult(
        grpc::CommandResult {
            command_id,
            success,
            output,
            error,
            exit_code: 0,
        },
    ))
}

/// The answer of an agent that refused a file command: `error` is `mcp_fs_<code>`, the body repeats the code. The
/// four response messages take turns, so each of them carries `error` and (three of them) `detail`.
fn fs_error_answer(q: &mut Seq, index: usize, code: grpc::FsErrorCode) -> Vec<u8> {
    let error = code as i32;
    let body = match index % 4 {
        0 => encoded(&grpc::FsListResponse {
            error,
            detail: q.s("detail"),
            ..Default::default()
        }),
        1 => encoded(&grpc::FsStatResponse {
            error,
            detail: q.s("detail"),
            entry: None,
        }),
        2 => encoded(&grpc::FsReadResponse {
            error,
            detail: q.s("detail"),
            ..Default::default()
        }),
        _ => encoded(&grpc::McpProbeResponse {
            error,
            ..Default::default()
        }),
    };
    let text = format!(
        "mcp_fs_{}",
        code.as_str_name()
            .trim_start_matches("FS_ERROR_CODE_")
            .to_lowercase()
    );
    command_result(q.s("command_id"), false, body, text)
}

// ---- the frames ---------------------------------------------------------------------------------------------

/// (file name without the suffix, protobuf bytes of the message).
pub(crate) fn frames() -> Vec<(String, Vec<u8>)> {
    let mut q = Seq(0);
    let q = &mut q;
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    let mut add = |name: &str, bytes: Vec<u8>| out.push((name.to_string(), bytes));

    // -- agent to server
    add(
        "agent_hello_capabilities",
        from_agent(grpc::agent_to_server::Payload::Hello(grpc::Hello {
            server_id: SERVER.to_string(),
            agent_version: q.s("agent_version"),
            hostname: q.s("hostname"),
            os: q.s("os"),
            os_version: q.s("os_version"),
            arch: q.s("arch"),
            proxy_in_use: true,
            proxy_type: q.s("proxy_type"),
            agent_public_ip: q.s("agent_public_ip"),
            local_ips: vec![q.s("local_ip"), q.s("local_ip")],
            session_id: q.s("session_id"),
            has_gui: true,
            identity_hmac_hex: q.s("identity_hmac_hex"),
            identity_nonce_hex: q.s("identity_nonce_hex"),
            // above 2^31: an int64 that an int32 cannot hold
            identity_timestamp: 4_000_000_000,
            capabilities: vec!["mcp_fs_v1".to_string(), q.s("capability")],
        })),
    );
    add(
        "agent_telemetry_distinct",
        from_agent(grpc::agent_to_server::Payload::Telemetry(
            telemetry_distinct(q),
        )),
    );
    add(
        "agent_command_result_success",
        command_result(q.s("command_id"), true, q.s("output"), String::new()),
    );
    add(
        "agent_command_result_full",
        from_agent(grpc::agent_to_server::Payload::CommandResult(
            grpc::CommandResult {
                command_id: q.s("command_id"),
                success: true,
                output: q.s("output"),
                error: q.s("error"),
                exit_code: q.i32(),
            },
        )),
    );
    for (name, kind) in [
        (
            "agent_user_session_event_login_failure",
            grpc::UserSessionEventType::LoginFailure,
        ),
        (
            "agent_user_session_event_logout",
            grpc::UserSessionEventType::Logout,
        ),
    ] {
        add(
            name,
            from_agent(grpc::agent_to_server::Payload::UserSessionEvent(
                grpc::UserSessionEvent {
                    server_id: SERVER.to_string(),
                    session_id: q.s("session_id"),
                    event_type: kind as i32,
                    username: q.s("username"),
                    method: q.s("method"),
                    source_ip: q.s("source_ip"),
                    logon_id: q.s("logon_id"),
                    timestamp: q.ts(),
                },
            )),
        );
    }
    add(
        "agent_removable_storage_event_unmounted",
        from_agent(grpc::agent_to_server::Payload::RemovableStorageEvent(
            grpc::RemovableStorageEvent {
                server_id: SERVER.to_string(),
                session_id: q.s("session_id"),
                event_type: grpc::RemovableStorageEventType::Unmounted as i32,
                device_id: q.s("device_id"),
                mountpoint: q.path("mountpoint"),
                fs_type: q.s("fs_type"),
                total_bytes: q.i64(),
                free_bytes: q.i64(),
                free_delta_bytes: -q.i64(),
                free_delta_available: true,
                timestamp: q.ts(),
            },
        )),
    );
    for (name, action) in [
        ("agent_vnc_data_started", grpc::VncAction::Started),
        ("agent_vnc_data_stopped", grpc::VncAction::Stopped),
        ("agent_vnc_data_error", grpc::VncAction::Error),
    ] {
        add(
            name,
            from_agent(grpc::agent_to_server::Payload::VncData(grpc::VncData {
                session_id: q.s("session_id"),
                data: q.bytes(),
                action: action as i32,
            })),
        );
    }
    for (name, action, mode) in [
        (
            "agent_terminal_data_echo",
            grpc::TerminalAction::Data,
            grpc::TerminalInputMode::Echo,
        ),
        (
            "agent_terminal_data_no_echo",
            grpc::TerminalAction::Data,
            grpc::TerminalInputMode::NoEcho,
        ),
        (
            "agent_terminal_started",
            grpc::TerminalAction::Started,
            grpc::TerminalInputMode::Echo,
        ),
        (
            "agent_terminal_exited",
            grpc::TerminalAction::Exited,
            grpc::TerminalInputMode::NoEcho,
        ),
    ] {
        add(
            name,
            from_agent(grpc::agent_to_server::Payload::TerminalData(
                grpc::TerminalData {
                    session_id: q.s("session_id"),
                    data: q.bytes(),
                    action: action as i32,
                    input_mode: mode as i32,
                },
            )),
        );
    }

    // -- the answers to the file commands, as they travel: protobuf then base64 in CommandResult.output
    add(
        "agent_command_result_fs_list",
        command_result(
            q.s("command_id"),
            true,
            encoded(&grpc::FsListResponse {
                // the error and detail fields are carried by the error answers below
                error: 0,
                detail: String::new(),
                entries: vec![
                    fs_entry(q, grpc::FsEntryType::File),
                    fs_entry(q, grpc::FsEntryType::Directory),
                    fs_entry(q, grpc::FsEntryType::Symlink),
                    fs_entry(q, grpc::FsEntryType::Other),
                ],
                next_cursor: q.s("next_cursor"),
                skipped: q.u32(),
            }),
            String::new(),
        ),
    );
    add(
        "agent_command_result_fs_stat",
        command_result(
            q.s("command_id"),
            true,
            encoded(&grpc::FsStatResponse {
                error: 0,
                detail: String::new(),
                entry: Some(fs_entry(q, grpc::FsEntryType::File)),
            }),
            String::new(),
        ),
    );
    let data = q.bytes();
    add(
        "agent_command_result_fs_read",
        command_result(
            q.s("command_id"),
            true,
            encoded(&grpc::FsReadResponse {
                error: 0,
                detail: String::new(),
                sha256: hex::encode(Sha256::digest(&data)),
                data,
                offset: q.u64(),
                total_size: q.u64(),
                next_offset: q.u64(),
                eof: true,
                mtime_unix: q.i64(),
                mtime_nsec: q.u32(),
            }),
            String::new(),
        ),
    );
    add(
        "agent_command_result_mcp_probe",
        command_result(
            q.s("command_id"),
            true,
            encoded(&grpc::McpProbeResponse {
                error: 0,
                root_count: q.u32(),
                max_read_bytes: q.u32(),
                max_list_entries: q.u32(),
                platform_supported: true,
                capabilities: vec!["mcp_fs_v1".to_string(), q.s("capability")],
            }),
            String::new(),
        ),
    );
    for n in 1..=11 {
        let code = grpc::FsErrorCode::try_from(n).expect("a code of the contract");
        let name = format!(
            "agent_command_result_fs_error_{}",
            code.as_str_name()
                .trim_start_matches("FS_ERROR_CODE_")
                .to_lowercase()
        );
        add(&name, fs_error_answer(q, n as usize, code));
    }
    // the agent refuses before it decodes anything: `error` only, no body
    add(
        "agent_command_result_fs_refused_before_decoding",
        command_result(
            q.s("command_id"),
            false,
            String::new(),
            "mcp_fs_disabled".to_string(),
        ),
    );

    // -- server to agent: one Command per CommandType (the TERMINAL_STOP one is `server_command`)
    for n in 1..=38 {
        let command = grpc::CommandType::try_from(n).expect("a command type of the contract");
        if command == grpc::CommandType::TerminalStop {
            continue;
        }
        let name = format!(
            "server_command_{}",
            command
                .as_str_name()
                .trim_start_matches("COMMAND_TYPE_")
                .to_lowercase()
        );
        add(
            &name,
            to_agent(grpc::server_to_agent::Payload::Command(grpc::Command {
                command_id: q.s("command_id"),
                command_type: command as i32,
                params: command_params(q, command),
            })),
        );
    }

    // -- server to agent: the admission and the policy, the enum values that the first frames do not carry
    let all_reasons = vec![
        grpc::IgnoreReason::LicenseExpired as i32,
        grpc::IgnoreReason::PlatformPaused as i32,
        grpc::IgnoreReason::GeoBlocked as i32,
        grpc::IgnoreReason::IpMismatch as i32,
    ];
    add(
        "server_welcome_ignore_geo_360",
        to_agent(grpc::server_to_agent::Payload::Welcome(grpc::Welcome {
            admission: grpc::AdmissionStatus::Admitted as i32,
            rejection_reason: 0,
            rejection_message: String::new(),
            ingest_mode: grpc::IngestMode::Ignore as i32,
            ignore_reasons: all_reasons.clone(),
            effective_license: grpc::LicenseLevel::LicenseLevel360 as i32,
            license_expires_at: q.ts(),
            ip_mismatch_policy: grpc::IpMismatchPolicy::Reject as i32,
            effective_ip: q.s("effective_ip"),
            pinned_ip: q.s("pinned_ip"),
            metric_config: Some(metric_config(q)),
        })),
    );
    add(
        "server_welcome_license_720_allow",
        to_agent(grpc::server_to_agent::Payload::Welcome(grpc::Welcome {
            admission: grpc::AdmissionStatus::Admitted as i32,
            rejection_reason: 0,
            rejection_message: String::new(),
            ingest_mode: grpc::IngestMode::Active as i32,
            ignore_reasons: Vec::new(),
            effective_license: grpc::LicenseLevel::LicenseLevel720 as i32,
            license_expires_at: q.ts(),
            ip_mismatch_policy: grpc::IpMismatchPolicy::Allow as i32,
            effective_ip: q.s("effective_ip"),
            pinned_ip: q.s("pinned_ip"),
            metric_config: None,
        })),
    );
    for (name, reason) in [
        (
            "server_welcome_rejected_invalid_cert",
            grpc::RejectionReason::InvalidCert,
        ),
        (
            "server_welcome_rejected_ip_mismatch",
            grpc::RejectionReason::IpMismatchRejected,
        ),
        (
            "server_welcome_rejected_cluster_disabled",
            grpc::RejectionReason::ClusterDisabled,
        ),
    ] {
        add(
            name,
            to_agent(grpc::server_to_agent::Payload::Welcome(grpc::Welcome {
                admission: grpc::AdmissionStatus::Rejected as i32,
                rejection_reason: reason as i32,
                rejection_message: q.s("rejection_message"),
                ingest_mode: 0,
                ignore_reasons: Vec::new(),
                effective_license: 0,
                license_expires_at: None,
                ip_mismatch_policy: 0,
                effective_ip: String::new(),
                pinned_ip: String::new(),
                metric_config: None,
            })),
        );
    }
    add(
        "server_policy_update_ignore",
        to_agent(grpc::server_to_agent::Payload::PolicyUpdate(
            grpc::PolicyUpdate {
                ingest_mode: grpc::IngestMode::Ignore as i32,
                ignore_reasons: all_reasons,
                effective_license: grpc::LicenseLevel::LicenseLevel360 as i32,
                license_expires_at: q.ts(),
                ip_mismatch_policy: grpc::IpMismatchPolicy::Reject as i32,
            },
        )),
    );
    add(
        "server_policy_update_720_allow",
        to_agent(grpc::server_to_agent::Payload::PolicyUpdate(
            grpc::PolicyUpdate {
                ingest_mode: grpc::IngestMode::Active as i32,
                ignore_reasons: Vec::new(),
                effective_license: grpc::LicenseLevel::LicenseLevel720 as i32,
                license_expires_at: q.ts(),
                ip_mismatch_policy: grpc::IpMismatchPolicy::Allow as i32,
            },
        )),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn the_frames_are_deterministic_and_have_distinct_names() {
        let first = frames();
        let second = frames();
        assert_eq!(first, second, "a recording is the same on every run");
        let names: BTreeSet<&str> = first.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names.len(), first.len(), "a frame name is used twice");
        assert!(
            first.len() >= 70,
            "the set shrank: {} frames of this file",
            first.len()
        );
    }

    /// `live_view.proto` has no frame because no implementation compiles it. The day this crate's build script lists it,
    /// its messages are on the wire of this implementation: record frames of `LiveViewRequest`, `LiveViewResponse` and
    /// `LiveViewStatus` in `frames()` (and in the agent's `qa_conformance.rs`), then retire this check.
    #[test]
    fn qa_live_view_has_no_frame_only_while_this_build_script_does_not_compile_it() {
        let script = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("build.rs");
        let text = std::fs::read_to_string(&script).expect("the build script of this crate");
        assert!(
            !text.contains("live_view"),
            "{} compiles live_view.proto: record the frames of its messages",
            script.display()
        );
    }

    #[test]
    fn every_command_type_of_the_contract_has_a_frame() {
        let names: BTreeSet<String> = frames().into_iter().map(|(n, _)| n).collect();
        for n in 1..=38 {
            let command = grpc::CommandType::try_from(n).expect("a command type");
            let wanted = if command == grpc::CommandType::TerminalStop {
                "server_command".to_string()
            } else {
                format!(
                    "server_command_{}",
                    command
                        .as_str_name()
                        .trim_start_matches("COMMAND_TYPE_")
                        .to_lowercase()
                )
            };
            // `server_command` is recorded by `wire_compat_tests.rs`
            assert!(
                names.contains(&wanted) || wanted == "server_command",
                "{wanted}"
            );
        }
        assert!(
            grpc::CommandType::try_from(39).is_err(),
            "a command type was added to the contract: record its frame here"
        );
        assert!(
            grpc::FsErrorCode::try_from(12).is_err(),
            "a file error code was added to the contract: record its frame here"
        );
    }
}
