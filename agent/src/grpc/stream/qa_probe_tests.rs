//! VEZHA-208 S0 QA: what a transport error does to a running terminal session (finding F-6 of
//! `rust-backend/TESTING.md`, section `## VEZHA-208 S0 QA and TL review`).
//!
//! A real shell is started through the real handlers; the stream then ends either with a transport
//! error or with a clean close (`stop_all`). The probe counts the live child processes of the test
//! process (Linux `/proc`) and measures how long the shell lives after the loop has returned and the
//! outbound channel is gone (as it is in `run_stream` once the call is dropped). Measured by the QA
//! of S0, with the loop that returned at the `?` of a transport error without `stop_all`: the clean
//! close kills the shell at once (well under a millisecond), the transport error left it until the
//! idle sweeper of the terminal manager (a 60 s tick) saw the closed channel: 59.99 s. VEZHA-208 S1
//! made the loop stop the sessions on a transport error too (its own commit, with the flip of
//! `executor_tests`): probe B's bound is "gone at once" now. The probes count the child processes of
//! the whole test process, so they are `#[ignore]`d and run alone:
//! `cargo test qa_probe -- --ignored --nocapture --test-threads 1`.
#![cfg(target_os = "linux")]

use super::super::proto::{server_to_agent, Command, CommandType, ServerToAgent};
use super::serve_messages;
use super::test_support::real_session;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

fn live_children_of_self() -> Vec<u32> {
    let me = std::process::id();
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
                continue;
            };
            let Some(rest) = stat.rsplit(')').next() else {
                continue;
            };
            let f: Vec<&str> = rest.split_whitespace().collect();
            if f.len() > 1 && f[1].parse::<u32>().ok() == Some(me) && f[0] != "Z" {
                out.push(pid);
            }
        }
    }
    out
}

/// Starts a shell, ends the stream (with a transport error or by closing it) and returns how long
/// after the end of the loop the shell was still alive (capped at 90 s).
async fn run(end_with_error: bool) -> Duration {
    let (tx, rx) = mpsc::channel(1024);
    let (session, _) = real_session(tx, Default::default());
    let (feed, from_server) = mpsc::channel::<Result<ServerToAgent, tonic::Status>>(16);
    let mut stream = ReceiverStream::new(from_server);
    let serving = serve_messages(&mut stream, session);
    let driver = async {
        feed.send(Ok(ServerToAgent {
            payload: Some(server_to_agent::Payload::Command(Command {
                command_id: "ts".into(),
                command_type: CommandType::TerminalStart as i32,
                params: HashMap::from([("session_id".to_string(), "t-1".to_string())]),
            })),
        }))
        .await
        .unwrap();
        let t0 = Instant::now();
        while live_children_of_self().is_empty() {
            assert!(t0.elapsed() < Duration::from_secs(10), "no shell came up");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if end_with_error {
            feed.send(Err(tonic::Status::unavailable("connection reset")))
                .await
                .unwrap();
        } else {
            drop(feed);
        }
    };
    let (end, ()) = tokio::join!(serving, driver);
    assert_eq!(end.is_err(), end_with_error);
    // the stream is over: the outbound channel goes with the call (`run_stream` returns)
    drop(rx);
    let t0 = Instant::now();
    while !live_children_of_self().is_empty() {
        if t0.elapsed() > Duration::from_secs(90) {
            return t0.elapsed();
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    t0.elapsed()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "QA probe: run alone (it counts child processes)"]
async fn qa_probe_a_clean_close_kills_the_shell_at_once() {
    let gone_after = run(false).await;
    eprintln!("QA-PROBE clean close: shell gone after {gone_after:?}");
    assert!(gone_after < Duration::from_secs(5), "{gone_after:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "QA probe: run alone (it counts child processes); waits up to 90 s if the fix is undone"]
async fn qa_probe_b_a_transport_error_kills_the_shell_at_once() {
    let gone_after = run(true).await;
    eprintln!("QA-PROBE transport error: shell gone after {gone_after:?}");
    assert!(
        gone_after < Duration::from_secs(5),
        "still alive after {gone_after:?}"
    );
}
