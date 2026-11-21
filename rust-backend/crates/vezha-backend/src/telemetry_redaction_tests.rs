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
    services: true,
    containers: true,
    web_stats: true,
    stream_web: true,
};

const NO_SECTIONS: TelemetrySections = TelemetrySections {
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
    let got = cmdlines(&event(&sample, NO_SECTIONS, true));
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
    for sections in [NO_SECTIONS, ALL_SECTIONS] {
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
    let json = event(&sample, NO_SECTIONS, false);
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

/// A process entry is in every event whatever the `include*` flags say (VEZHA-152 pinned that),
/// and the flag decides the command line in each combination.
#[test]
fn the_command_line_flag_is_independent_of_the_section_flags() {
    let sample = sample_telemetry(Uuid::nil());
    for bits in 0..16u8 {
        let sections = TelemetrySections {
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
    let connection = connect_redis_at(redis.url())
        .await
        .expect("a Redis connection to the stub");
    let redis = Some(connection);
    // this node has no agent of the server: the hub has no sample
    let hub = grpc_modes::AgentHub::new();
    assert!(hub.latest_telemetry(server).await.is_none());
    for full in [false, true, false, false, true] {
        let text = frame(build_sse_event(&hub, &redis, server, ALL_SECTIONS, full).await).await;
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
    let text = frame(build_sse_event(&hub, &redis, other, ALL_SECTIONS, true).await).await;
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
