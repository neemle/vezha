//! The size cap of a container log answer (VEZHA-148).
//!
//! The backend's gRPC server decodes a message of at most 4 MiB and ends the agent's whole stream
//! for a larger one. `tail` caps the number of log lines, not their length, so a log of long lines
//! used to make a `CommandResult` over that limit. These tests serve a fake Docker socket that
//! answers with a body of the test's size and check what the agent would put on the wire.

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;

use prost::Message;

use super::docker::{cap_log_output, docker_logs_at, DOCKER_LOGS_MAX_OUTPUT_BYTES};
use crate::grpc::proto::{agent_to_server, AgentToServer, CommandResult};

/// The limit of the backend's AgentControl service for one message from the agent. Written out
/// here on purpose: the cap must stay under what every deployed backend decodes.
const BACKEND_DECODE_LIMIT: usize = 4 * 1024 * 1024;

/// Serves ONE Docker API answer with `body` on a fresh Unix socket; returns the socket path (the
/// directory is kept alive by the returned guard).
fn fake_docker_answering(body: Vec<u8>) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let path = dir.path().join("docker.sock");
    let listener = UnixListener::bind(&path).expect("bind the fake docker socket");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let body = body.clone();
            std::thread::spawn(move || {
                let mut head = Vec::new();
                let mut buf = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(reply.as_bytes());
                let _ = stream.write_all(&body);
            });
        }
    });
    let socket = path.display().to_string();
    (dir, socket)
}

/// What the agent sends for a log answer `logs`: the whole message, as the stream encodes it.
fn wire_size_of_answer(logs: String) -> usize {
    AgentToServer {
        payload: Some(agent_to_server::Payload::CommandResult(CommandResult {
            command_id: "5f1c1c0e-8f7e-4a53-9a39-0d4b1d3f2a11".to_string(),
            success: true,
            output: logs,
            ..Default::default()
        })),
    }
    .encoded_len()
}

#[test]
fn the_cap_is_under_the_backend_limit_with_room_for_the_envelope() {
    assert_eq!(DOCKER_LOGS_MAX_OUTPUT_BYTES, 3 * 1024 * 1024);
    let at_the_cap = "x".repeat(DOCKER_LOGS_MAX_OUTPUT_BYTES);
    let size = wire_size_of_answer(at_the_cap);
    assert!(
        size < BACKEND_DECODE_LIMIT,
        "an answer at the cap is {size} bytes on the wire"
    );
}

#[test]
fn an_answer_within_the_cap_is_returned_byte_for_byte() {
    for text in [
        String::new(),
        "one line\n".to_string(),
        "é".repeat(1000),
        "a".repeat(DOCKER_LOGS_MAX_OUTPUT_BYTES),
    ] {
        assert_eq!(
            cap_log_output(text.clone(), DOCKER_LOGS_MAX_OUTPUT_BYTES),
            text
        );
    }
}

#[test]
fn a_longer_answer_keeps_its_most_recent_lines_under_a_notice() {
    let max = 1000;
    let text: String = (0..500).map(|n| format!("line {n:04}\n")).collect();
    let capped = cap_log_output(text.clone(), max);
    assert!(capped.len() <= max, "{} bytes", capped.len());
    let (notice, rest) = capped.split_once('\n').expect("a notice line");
    assert!(
        notice.starts_with("[vezha-agent: log output cut"),
        "{notice}"
    );
    assert!(text.ends_with(rest), "the kept part is the END of the log");
    assert!(
        rest.starts_with("line "),
        "it begins on a whole line: {rest:?}"
    );
    assert!(rest.ends_with("line 0499\n"), "the newest line is kept");
}

#[test]
fn a_cut_never_splits_a_character_and_one_huge_line_is_still_cut() {
    // a single line with no line break at all, of two-byte characters: the cut falls inside one
    for max in [999, 1000, 1001, 1002] {
        let text = "é".repeat(5000);
        let capped = cap_log_output(text, max);
        assert!(capped.len() <= max, "max {max}: {} bytes", capped.len());
        assert!(capped.contains("é"), "max {max}: something is kept");
    }
    // a line break only at the very end: it is not the place to start (nothing would follow it)
    let text = format!("{}\n", "z".repeat(5000));
    let capped = cap_log_output(text, 1000);
    assert!(capped.len() <= 1000);
    assert!(capped.contains('z'), "the kept part is not empty");
}

#[tokio::test]
async fn ten_thousand_long_lines_are_answered_under_the_backend_limit() {
    // 10 000 lines of 600 bytes: the tail the agent allows, 6 MB: over the 4 MiB message limit
    let line = format!("{}\n", "L".repeat(599));
    let body = line.repeat(10_000).into_bytes();
    assert!(
        body.len() > BACKEND_DECODE_LIMIT,
        "the premise: {}",
        body.len()
    );
    let (_dir, socket) = fake_docker_answering(body);
    let logs = docker_logs_at(&socket, "c0ffee0123", 10_000)
        .await
        .expect("the answer");
    assert!(
        logs.len() <= DOCKER_LOGS_MAX_OUTPUT_BYTES,
        "{} bytes",
        logs.len()
    );
    assert!(logs.starts_with("[vezha-agent: log output cut"));
    let size = wire_size_of_answer(logs);
    assert!(size < BACKEND_DECODE_LIMIT, "{size} bytes on the wire");
}

#[tokio::test]
async fn a_log_under_the_cap_reaches_the_backend_unchanged() {
    let body = "2026-11-22T05:00:00Z started\n".repeat(1000).into_bytes();
    let expected = String::from_utf8(body.clone()).unwrap();
    let (_dir, socket) = fake_docker_answering(body);
    let logs = docker_logs_at(&socket, "c0ffee0123", 1000)
        .await
        .expect("the answer");
    assert_eq!(logs, expected);
}
