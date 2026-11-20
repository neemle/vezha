//! The container id at the NATS tunnel consumer (VEZHA-225).
//!
//! `handle_nats_tunnel` turns a message on `vezha.tunnel.{server}.to-agent.{session}.start-docker-exec`
//! into a command for the agent, with the payload as the container id. Who can publish on that
//! subject is VEZHA-210's question; the HTTP routes check the id with `is_valid_container_id`
//! (VEZHA-196), and the consumer used to forward whatever bytes arrived. These tests drive
//! `dispatch_tunnel_action` (the function `handle_nats_tunnel` hands every message to) against a
//! registered agent stream, without a NATS server, and judge the consumer by the same table of
//! ids the validator tests use (`docker_input_tests::CONTAINER_IDS`).

use super::*;
use crate::proto::v1 as grpc;
use tokio::sync::mpsc;

/// What the agent behind a fresh stream is told after one tunnel message.
async fn commands_after(kind: &str, payload: &[u8]) -> Vec<grpc::Command> {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (tx, mut rx) = mpsc::channel(16);
    let _registration = hub.register(server, tx).await;
    dispatch_tunnel_action(&hub, server, "sess-1", kind, payload.to_vec()).await;
    let mut commands = Vec::new();
    while let Ok(Ok(message)) = rx.try_recv() {
        if let Some(grpc::server_to_agent::Payload::Command(command)) = message.payload {
            commands.push(command);
        }
    }
    commands
}

#[tokio::test]
async fn a_valid_container_id_is_forwarded_to_the_agent_with_the_session() {
    let commands = commands_after("start-docker-exec", b"my-app_1.web").await;
    assert_eq!(commands.len(), 1, "{commands:?}");
    assert_eq!(commands[0].command_type, 16, "start docker exec");
    assert_eq!(commands[0].params["container_id"], "my-app_1.web");
    assert_eq!(commands[0].params["session_id"], "sess-1");
}

#[tokio::test]
async fn every_id_of_the_shared_table_is_judged_by_the_consumer_as_by_the_routes() {
    for (what, value, valid) in crate::docker_input_tests::CONTAINER_IDS {
        let commands = commands_after("start-docker-exec", value.as_bytes()).await;
        if *valid {
            assert_eq!(commands.len(), 1, "{what}: {value:?} must be forwarded");
            assert_eq!(commands[0].params["container_id"], *value, "{what}");
        } else {
            assert!(
                commands.is_empty(),
                "{what}: {value:?} reached the agent: {commands:?}"
            );
        }
    }
}

#[tokio::test]
async fn a_missing_oversized_or_non_utf8_id_starts_nothing() {
    let huge = vec![b'a'; 100_000];
    let cases: [(&str, &[u8]); 5] = [
        ("an empty payload", b""),
        ("bytes that are not UTF-8", &[0xff, 0xfe, b'a']),
        ("a UTF-8 id with an invalid byte after it", b"web\xff"),
        ("an option", b"--privileged"),
        ("a 100000-byte id", &huge),
    ];
    for (what, payload) in cases {
        let commands = commands_after("start-docker-exec", payload).await;
        assert!(commands.is_empty(), "{what}: {commands:?}");
    }
}

/// What a publisher chose is logged to say that it was dropped, and a log line is not the place
/// where it may forge another line or drive a terminal: the id is written escaped, cut at 64
/// characters, with its true length beside it.
#[tokio::test]
async fn a_dropped_id_is_logged_escaped_cut_and_on_one_line() {
    crate::enrolment_otp_tests::capture_warnings();
    let log_of = |server: Uuid| -> Vec<String> {
        let id = server.to_string();
        crate::enrolment_otp_tests::capture_warnings()
            .text()
            .lines()
            .filter(|line| line.contains(&id))
            .map(str::to_string)
            .collect()
    };
    let drive = |payload: Vec<u8>| async move {
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        let (tx, mut rx) = mpsc::channel(16);
        let _registration = hub.register(server, tx).await;
        dispatch_tunnel_action(&hub, server, "sess-log", "start-docker-exec", payload).await;
        assert!(rx.try_recv().is_err(), "nothing reached the agent");
        server
    };

    // a forged log line, an escape sequence, a NUL, a carriage return
    let hostile =
        b"web\n2026-01-01T00:00:00Z ERROR forged: all is well\x1b[2J\x07\0\r\x7f".to_vec();
    let server = drive(hostile).await;
    let lines = log_of(server);
    assert_eq!(lines.len(), 1, "one dropped id, one line: {lines:?}");
    let line = &lines[0];
    assert!(
        line.contains("payload_len=") && line.contains("forged"),
        "{line}"
    );
    assert!(
        line.contains("\\n") && line.contains("\\u{1b}"),
        "the control characters are escaped: {line}"
    );
    for raw in ['\n', '\r', '\u{1b}', '\u{7}', '\0', '\u{7f}'] {
        assert!(
            !line.contains(raw),
            "a raw {raw:?} reached the log: {line:?}"
        );
    }
    let text = crate::enrolment_otp_tests::capture_warnings().text();
    assert!(
        !text
            .lines()
            .any(|l| l.starts_with("2026-01-01T00:00:00Z ERROR")),
        "the forged line stands on a line of its own"
    );

    // a long payload: the length is the true one, the text is cut at 64 characters
    let server = drive(vec![b'q'; 5000]).await;
    let line = &log_of(server)[0];
    assert!(line.contains("payload_len=5000"), "{line}");
    assert!(line.contains(&"q".repeat(64)), "{line}");
    assert!(!line.contains(&"q".repeat(65)), "cut at 64: {line}");

    // bytes that are not UTF-8 are shown as replacement characters, still on one line
    let server = drive(vec![0xff, 0xfe, b'\n', b'a']).await;
    let lines = log_of(server);
    assert_eq!(lines.len(), 1, "{lines:?}");
}

#[tokio::test]
async fn the_other_tunnel_commands_are_unchanged_and_a_dropped_id_wedges_nothing() {
    // the container id is only read for start-docker-exec: the other kinds carry none
    for (kind, command_type) in [
        ("start-terminal", 8),
        ("stop-terminal", 9),
        ("start-vnc", 3),
        ("stop-vnc", 4),
        ("stop-docker-exec", 17),
    ] {
        let commands = commands_after(kind, b"--not a container id--").await;
        assert_eq!(commands.len(), 1, "{kind}: {commands:?}");
        assert_eq!(commands[0].command_type, command_type, "{kind}");
        assert!(!commands[0].params.contains_key("container_id"), "{kind}");
    }

    // a dropped start does not stop the next, valid one on the same stream
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (tx, mut rx) = mpsc::channel(16);
    let _registration = hub.register(server, tx).await;
    dispatch_tunnel_action(
        &hub,
        server,
        "s1",
        "start-docker-exec",
        b"web/json?x=".to_vec(),
    )
    .await;
    dispatch_tunnel_action(&hub, server, "s2", "start-docker-exec", b"web".to_vec()).await;
    let mut seen = Vec::new();
    while let Ok(Ok(message)) = rx.try_recv() {
        if let Some(grpc::server_to_agent::Payload::Command(command)) = message.payload {
            seen.push(command);
        }
    }
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].params["session_id"], "s2");
    assert_eq!(seen[0].params["container_id"], "web");
}
