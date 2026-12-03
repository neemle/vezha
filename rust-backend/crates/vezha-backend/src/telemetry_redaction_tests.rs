//! VEZHA-215: the live-telemetry stream shows the FULL command line of a host process only to
//! an Owner, an Admin and a platform admin; below that (Manager, Viewer) `cmdline` is the
//! executable path (the process name when the agent knew none), before the event is serialised.
//!
//! The roles against real tables, the streams themselves and the snapshots are in the database
//! tier (`http_characterization_streaming_tests.rs`, `server_role_gate_tests.rs`); here, with no
//! database, the event builder is pinned: what the flag does to the entries, that the shared
//! sample is never touched (the hub keeps ONE per server and every stream builds its own
//! event from it), that nothing else about the event depends on the flag, and the level.

use super::*;
use crate::fake_agent::{COMMAND_LINE_SECRET, SECRET_COMMAND_LINE, sample_telemetry};

const ALL_SECTIONS: TelemetrySections = TelemetrySections {
    processes: true,
    services: true,
    containers: true,
    web_stats: true,
    stream_web: true,
};

/// The stream of a caller that asked for nothing (`includeProcesses` and every other flag absent).
const NO_SECTIONS: TelemetrySections = TelemetrySections {
    processes: false,
    services: false,
    containers: false,
    web_stats: false,
    stream_web: false,
};

/// `includeProcesses=true` and nothing else: the process sections (VEZHA-152) are only in an
/// event whose stream asked for them, so every redaction test reads its entries through this one.
const PROCESSES_ONLY: TelemetrySections = TelemetrySections {
    processes: true,
    services: false,
    containers: false,
    web_stats: false,
    stream_web: false,
};

fn event(
    sample: &proto::v1::TelemetrySample,
    sections: TelemetrySections,
    full: bool,
) -> serde_json::Value {
    serde_json::to_value(build_telemetry_dto(sample, sections, full)).expect("the event is JSON")
}

fn cmdlines(event: &serde_json::Value) -> Vec<(u64, String)> {
    event["processEntries"]
        .as_array()
        .expect("processEntries")
        .iter()
        .map(|e| {
            (
                e["pid"].as_u64().unwrap(),
                e["cmdline"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[test]
fn a_caller_with_the_full_level_gets_every_command_line_as_the_agent_sent_it() {
    let sample = sample_telemetry(Uuid::nil());
    let got = cmdlines(&event(&sample, PROCESSES_ONLY, true));
    assert_eq!(
        got,
        vec![
            (
                812,
                "nginx: master process /usr/sbin/nginx -g daemon on;".to_string()
            ),
            (4242, SECRET_COMMAND_LINE.to_string()),
            (2, String::new()),
        ]
    );
}

#[test]
fn a_caller_below_the_full_level_gets_the_executable_or_else_the_name_and_never_an_argument() {
    let sample = sample_telemetry(Uuid::nil());
    let json = event(&sample, ALL_SECTIONS, false);
    assert_eq!(
        cmdlines(&json),
        vec![
            (812, "/usr/sbin/nginx".to_string()),
            (4242, "/usr/local/bin/backup".to_string()),
            // the agent could read no executable of this one: the name stands in
            (2, "kthreadd".to_string()),
        ]
    );
    let text = json.to_string();
    assert!(
        !text.contains(COMMAND_LINE_SECRET) && !text.contains("--password"),
        "a secret of a command line is in the event: {text}"
    );
}

#[test]
fn redaction_replaces_the_command_line_and_nothing_else() {
    let sample = sample_telemetry(Uuid::nil());
    for sections in [PROCESSES_ONLY, ALL_SECTIONS] {
        let mut full = event(&sample, sections, true);
        let mut redacted = event(&sample, sections, false);
        // the entries stay (redacted, not dropped), every field but `cmdline` is the same
        assert_eq!(
            full["processEntries"].as_array().unwrap().len(),
            redacted["processEntries"].as_array().unwrap().len()
        );
        for json in [&mut full, &mut redacted] {
            for entry in json["processEntries"].as_array_mut().unwrap() {
                entry.as_object_mut().unwrap().remove("cmdline");
            }
        }
        assert_eq!(full, redacted);
    }
    // the DTO shape is unchanged: the same keys, `cmdline` among them
    let json = event(&sample, PROCESSES_ONLY, false);
    let mut keys: Vec<&str> = json["processEntries"][0]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "cmdline",
            "cpuPct",
            "exe",
            "iowaitTicks",
            "name",
            "pid",
            "ppid",
            "readBytesSec",
            "rssMib",
            "startTime",
            "status",
            "user",
            "virtMib",
            "writeBytesSec",
        ]
    );
}

/// The hub keeps one sample and every open stream builds its event from it every second: an
/// event for a caller below the level must not be able to change what the next event of a caller
/// at the level carries, in either order.
#[test]
fn building_an_event_for_one_caller_never_changes_the_shared_sample_or_the_next_callers_event() {
    let sample = sample_telemetry(Uuid::nil());
    let untouched = sample.clone();
    let before = event(&sample, ALL_SECTIONS, true);
    for full in [false, true, false, false, true] {
        let json = event(&sample, ALL_SECTIONS, full);
        assert_eq!(
            cmdlines(&json)[1].1 == SECRET_COMMAND_LINE,
            full,
            "full = {full}"
        );
        assert_eq!(
            sample, untouched,
            "the shared sample was changed (full = {full})"
        );
    }
    assert_eq!(event(&sample, ALL_SECTIONS, true), before);
}

/// For a stream that asked for the process sections (`includeProcesses=true`), the flag decides
/// the command line whatever the other `include*` flags say (VEZHA-152: without the process flag
/// there are no entries to redact, see `a_stream_that_did_not_ask_for_processes_*`).
#[test]
fn the_command_line_flag_is_independent_of_the_section_flags() {
    let sample = sample_telemetry(Uuid::nil());
    for bits in 0..16u8 {
        let sections = TelemetrySections {
            processes: true,
            services: bits & 1 != 0,
            containers: bits & 2 != 0,
            web_stats: bits & 4 != 0,
            stream_web: bits & 8 != 0,
        };
        for full in [false, true] {
            let json = event(&sample, sections, full);
            assert_eq!(
                cmdlines(&json)[1].1 == SECRET_COMMAND_LINE,
                full,
                "sections {bits:04b}, full = {full}"
            );
            assert_eq!(
                json.to_string().contains(COMMAND_LINE_SECRET),
                full,
                "sections {bits:04b}, full = {full}"
            );
        }
    }
}

// ---- VEZHA-152: the process sections follow `includeProcesses` ------------------------------

/// The fake agent's sample (three process entries, one with a secret command line) plus one
/// process group, so that BOTH process sections of the event have data to leak.
fn processful_sample() -> proto::v1::TelemetrySample {
    let mut sample = sample_telemetry(Uuid::nil());
    sample.process_groups = vec![proto::v1::ProcessGroupSample {
        group_kind: 1,
        group_id: "exe:/opt/groupmark/worker".to_string(),
        labels: [("exe".to_string(), "/opt/groupmark/worker".to_string())].into(),
        metrics: vec![proto::v1::MetricPoint {
            metric_key: "proc.cpu".to_string(),
            labels: Default::default(),
            value: 9.5,
        }],
        is_watched: true,
    }];
    sample
}

/// The sections of one stream from the sixteen combinations of the four other flags.
fn sections_without_processes(bits: u8) -> TelemetrySections {
    TelemetrySections {
        processes: false,
        services: bits & 1 != 0,
        containers: bits & 2 != 0,
        web_stats: bits & 4 != 0,
        stream_web: bits & 8 != 0,
    }
}

/// A stream that did not ask for the processes gets neither process key and none of the process
/// data (no group, no entry, no command line, no secret), whichever other sections it asked for
/// and whatever its role: absent, not an empty array, like every other optional section. The
/// rest of the event is exactly the event of the same stream WITH the process sections minus
/// those two keys (names, order, values), and the shared sample is not touched.
#[test]
fn a_stream_that_did_not_ask_for_processes_gets_neither_key_nor_any_process_data() {
    let sample = processful_sample();
    let untouched = sample.clone();
    for bits in 0..16u8 {
        let without = sections_without_processes(bits);
        let with = TelemetrySections {
            processes: true,
            ..without
        };
        for full in [false, true] {
            let json = event(&sample, without, full);
            let text = serde_json::to_string(&build_telemetry_dto(&sample, without, full))
                .expect("the event is JSON");
            let obj = json.as_object().expect("an object");
            assert!(
                !obj.contains_key("processGroups") && !obj.contains_key("processEntries"),
                "sections {bits:04b}, full = {full}: {text}"
            );
            for leak in [
                "processGroups",
                "processEntries",
                "groupmark",
                "proc.cpu",
                "kthreadd",
                "/usr/local/bin/backup",
                COMMAND_LINE_SECRET,
                "--password",
            ] {
                assert!(
                    !text.contains(leak),
                    "sections {bits:04b}, full = {full}: {leak} is in {text}"
                );
            }
            // nothing else changed: the event of the same stream with the process sections, less
            // the two keys, is this event
            let mut rest = event(&sample, with, full);
            rest.as_object_mut().unwrap().remove("processGroups");
            rest.as_object_mut().unwrap().remove("processEntries");
            assert_eq!(json, rest, "sections {bits:04b}, full = {full}");
            // the field order of what is left is the DTO's (`Value` sorts its keys, the bytes
            // of the frame do not): the three always-there fields first, then the sections the
            // stream asked for in their declaration order
            assert!(
                text.starts_with(r#"{"seq":7,"timestamp":""#) && text.contains(r#","metrics":["#),
                "sections {bits:04b}, full = {full}: the field order moved: {text}"
            );
            let positions: Vec<usize> = ["services", "containers", "webStats", "streamWeb"]
                .iter()
                .filter_map(|key| text.find(&format!(r#","{key}":"#)))
                .collect();
            assert!(
                positions.windows(2).all(|w| w[0] < w[1]),
                "sections {bits:04b}, full = {full}: the section order moved: {text}"
            );
        }
    }
    assert_eq!(sample, untouched, "the shared sample was changed");
}

/// A stream that asked for the processes gets the event it got before VEZHA-152, byte for byte:
/// `processGroups` and `processEntries` between `metrics` and the other sections, in the order
/// the DTO declares (the raw string is the pin; the fields of each element in declaration order,
/// the command line as the caller's level allows).
#[test]
fn a_stream_that_asked_for_processes_gets_the_event_it_always_got_byte_for_byte() {
    let sample = proto::v1::TelemetrySample {
        seq: 3,
        timestamp: Some(prost_types::Timestamp {
            seconds: 1_767_225_600,
            nanos: 0,
        }),
        metrics: vec![proto::v1::MetricPoint {
            metric_key: "cpu.total".to_string(),
            labels: Default::default(),
            value: 1.5,
        }],
        process_groups: vec![proto::v1::ProcessGroupSample {
            group_kind: 1,
            group_id: "exe:/usr/bin/x".to_string(),
            labels: Default::default(),
            metrics: vec![],
            is_watched: true,
        }],
        process_entries: vec![proto::v1::ProcessEntry {
            pid: 5,
            ppid: 1,
            name: "x".to_string(),
            exe: "/usr/bin/x".to_string(),
            cmdline: "/usr/bin/x --flag".to_string(),
            status: "Run".to_string(),
            user: "u".to_string(),
            cpu_pct: 2.5,
            rss_mib: 3.0,
            virt_mib: 4.0,
            read_bytes_sec: 0.5,
            write_bytes_sec: 1.0,
            start_time: 9,
            iowait_ticks: 2,
        }],
        ..Default::default()
    };
    let sections = TelemetrySections {
        processes: true,
        ..NO_SECTIONS
    };
    let timestamp = event(&sample, sections, true)["timestamp"]
        .as_str()
        .unwrap()
        .to_string();
    for (full, cmdline) in [(true, "/usr/bin/x --flag"), (false, "/usr/bin/x")] {
        let expected = format!(
            concat!(
                r#"{{"seq":3,"timestamp":"{ts}","metrics":[{{"key":"cpu.total","labels":{{}},"value":1.5}}],"#,
                r#""processGroups":[{{"groupKind":"Exe","groupId":"exe:/usr/bin/x","labels":{{}},"metrics":[],"isWatched":true}}],"#,
                r#""processEntries":[{{"pid":5,"ppid":1,"name":"x","exe":"/usr/bin/x","cmdline":"{cmdline}","status":"Run","user":"u","#,
                r#""cpuPct":2.5,"rssMib":3.0,"virtMib":4.0,"readBytesSec":0.5,"writeBytesSec":1.0,"startTime":9,"iowaitTicks":2}}]}}"#,
            ),
            ts = timestamp,
            cmdline = cmdline,
        );
        assert_eq!(
            serde_json::to_string(&build_telemetry_dto(&sample, sections, full)).unwrap(),
            expected,
            "full = {full}"
        );
    }
}

/// When asked for, a sample without processes is still two EMPTY arrays (the key answers the
/// flag, not the data): a client that asked for the processes can tell "none" from "not sent".
#[test]
fn a_stream_that_asked_for_processes_gets_empty_arrays_from_a_sample_without_any() {
    let mut sample = sample_telemetry(Uuid::nil());
    sample.process_entries.clear();
    sample.process_groups.clear();
    let sections = TelemetrySections {
        processes: true,
        ..NO_SECTIONS
    };
    let json = event(&sample, sections, true);
    assert_eq!(json["processGroups"], serde_json::json!([]));
    assert_eq!(json["processEntries"], serde_json::json!([]));
    let text = serde_json::to_string(&build_telemetry_dto(&sample, sections, true)).unwrap();
    assert!(
        text.contains(r#""processGroups":[],"processEntries":[]"#),
        "{text}"
    );
}

#[test]
fn an_entry_with_neither_an_executable_nor_a_name_is_redacted_to_an_empty_line() {
    let entry = proto::v1::ProcessEntry {
        pid: 9,
        cmdline: "secret --token=abc".to_string(),
        ..Default::default()
    };
    assert_eq!(convert_process_entry(&entry, false).cmdline, "");
    assert_eq!(
        convert_process_entry(&entry, true).cmdline,
        "secret --token=abc"
    );
}

/// The level is the one of the container logs, the terminal, VNC and docker exec: Admin, rank 2.
#[test]
fn the_full_command_line_level_is_admin_like_the_container_logs() {
    assert_eq!(FULL_COMMAND_LINE_MIN_ROLE, "Admin");
    assert_eq!(cluster_role_rank(FULL_COMMAND_LINE_MIN_ROLE), 2);
    assert!(cluster_role_rank("Owner") <= cluster_role_rank(FULL_COMMAND_LINE_MIN_ROLE));
    assert!(cluster_role_rank("Manager") > cluster_role_rank(FULL_COMMAND_LINE_MIN_ROLE));
    assert!(cluster_role_rank("Viewer") > cluster_role_rank(FULL_COMMAND_LINE_MIN_ROLE));
}

/// The bytes of the SSE frame of one event, as the caller would read them.
async fn frame(event: SseEvent) -> String {
    let response = Sse::new(stream::iter([Ok::<_, Infallible>(event)])).into_response();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("the frame");
    String::from_utf8(bytes.to_vec()).expect("a text frame")
}

/// Another node's agent publishes its sample to Redis RAW (the encoded sample, command lines and
/// all) and a stream on THIS node reads it back when the hub has none (VEZHA-215 QA): the event
/// is built by the same function with the flag of the caller of that stream, so a Viewer reading
/// the raw sample of another node still gets no argument and an Admin gets the line.
#[tokio::test]
async fn a_sample_another_nodes_agent_left_in_redis_is_redacted_for_each_caller() {
    use prost::Message;
    let server = Uuid::new_v4();
    let redis = crate::redis_stub::RedisStub::start().await;
    redis.put_blob(
        &format!("vezha:telemetry:{server}"),
        sample_telemetry(server).encode_to_vec(),
    );
    let redis = crate::redis_stub::cache_at(redis.url()).await;
    // this node has no agent of the server: the hub has no sample
    let hub = grpc_modes::AgentHub::new();
    assert!(hub.latest_telemetry(server).await.is_none());
    for full in [false, true, false, false, true] {
        let text = frame(
            build_sse_event(
                &grpc_modes::LocalAgentDirectory::new(hub.clone()),
                &redis,
                server,
                ALL_SECTIONS,
                full,
            )
            .await,
        )
        .await;
        assert!(
            text.contains("/usr/local/bin/backup") && text.contains("\"seq\":7"),
            "the event of the Redis sample is empty: {text}"
        );
        assert_eq!(
            text.contains(COMMAND_LINE_SECRET),
            full,
            "full = {full}: {text}"
        );
        assert_eq!(text.contains("--password"), full, "full = {full}: {text}");
    }
    // no sample anywhere (a missing key reads as an EMPTY sample, an old quirk of
    // `read_telemetry_from_redis`): no entry, so nothing to redact
    let other = Uuid::new_v4();
    let text = frame(
        build_sse_event(
            &grpc_modes::LocalAgentDirectory::new(hub.clone()),
            &redis,
            other,
            ALL_SECTIONS,
            true,
        )
        .await,
    )
    .await;
    assert!(
        !text.contains("--password") && !text.contains("/usr/"),
        "{text}"
    );
}

/// VEZHA-215: a stored favourite pattern that looks like a command line with arguments is shown
/// to a reader below Admin as its executable (the first word); everything else, and every
/// pattern for Owner, Admin and platform admin, is shown as stored.
#[test]
fn a_favourite_pattern_with_arguments_is_shown_below_admin_as_its_executable() {
    let table: &[(&str, &str)] = &[
        // a full command line: path + anything, options, assignments, addresses, URLs
        (
            "/usr/local/bin/backup --password=S3CR3T",
            "/usr/local/bin/backup",
        ),
        ("/usr/bin/tool positional-secret", "/usr/bin/tool"),
        ("mysql -u root -pS3CR3T", "mysql"),
        ("java -jar app.jar", "java"),
        ("env TOKEN=abc worker", "env"),
        ("ssh deploy@10.0.0.7", "ssh"),
        ("curl https://user:pw@host/x", "curl"),
        ("  psql   --dbname=x  ", "psql"),
        // names, titles and single words are patterns, not command lines
        ("nginx: master", "nginx: master"),
        ("nginx: master process", "nginx: master process"),
        ("postgres", "postgres"),
        ("/usr/sbin/nginx", "/usr/sbin/nginx"),
        ("--password=S3CR3T", "--password=S3CR3T"),
        ("", ""),
    ];
    for (stored, below_admin) in table {
        assert_eq!(
            favorite_pattern_for_reader((*stored).to_string(), false),
            *below_admin,
            "below Admin, stored {stored:?}"
        );
        assert_eq!(
            favorite_pattern_for_reader((*stored).to_string(), true),
            *stored,
            "Admin and above, stored {stored:?}"
        );
    }
}
