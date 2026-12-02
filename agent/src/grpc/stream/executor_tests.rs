//! The message loop against a `CommandExecutor` double (VEZHA-208 S0): what `serve_messages` itself
//! does with a command, an outcome, a session frame and the end of a stream, with no real
//! subsystem behind the port. (The behaviour of the real handlers through the loop is pinned by
//! `dispatch_golden_tests`, written before the dispatch moved.)

use super::super::proto::{
    agent_to_server, server_to_agent, AgentToServer, Command, CommandResult, CommandType,
    PolicyUpdate, ServerToAgent, SessionEvicted, TerminalAction, TerminalData, VncAction, VncData,
};
use super::super::reconnect::StreamEnd;
use super::serve_messages;
use super::test_support::session_with;
use crate::ports::command::{Outcome, SessionFrame};
use crate::ports::doubles::SpyExecutor;
use std::collections::HashMap;
use std::sync::atomic::AtomicI32;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

type Item = Result<ServerToAgent, tonic::Status>;

fn command(command_type: CommandType, id: &str, params: &[(&str, &str)]) -> Item {
    Ok(ServerToAgent {
        payload: Some(server_to_agent::Payload::Command(Command {
            command_id: id.to_string(),
            command_type: command_type as i32,
            params: params
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<HashMap<_, _>>(),
        })),
    })
}

fn result(id: &str, output: &str) -> CommandResult {
    CommandResult {
        command_id: id.to_string(),
        success: true,
        output: output.to_string(),
        ..Default::default()
    }
}

async fn serve(
    spy: Arc<SpyExecutor>,
    items: Vec<Item>,
) -> (
    Result<StreamEnd, String>,
    mpsc::Receiver<AgentToServer>,
    Arc<AtomicI32>,
) {
    let (tx, rx) = mpsc::channel(64);
    let (session, ingest) = session_with(tx, spy);
    let mut stream = tokio_stream::iter(items);
    let end = tokio::time::timeout(Duration::from_secs(5), serve_messages(&mut stream, session))
        .await
        .expect("the loop ended")
        .map_err(|e| e.to_string());
    (end, rx, ingest)
}

fn command_results(rx: &mut mpsc::Receiver<AgentToServer>) -> Vec<CommandResult> {
    let mut out = Vec::new();
    while let Ok(frame) = rx.try_recv() {
        if let Some(agent_to_server::Payload::CommandResult(r)) = frame.payload {
            out.push(r);
        }
    }
    out
}

/// Every command reaches the executor with its id, its type and its parameters unchanged, in the
/// order the server sent them; a reply is sent in line, so the results come in that order too.
#[tokio::test]
async fn commands_reach_the_executor_in_order_and_a_reply_is_sent_in_line() {
    let spy = Arc::new(SpyExecutor::new(|c| {
        Outcome::Reply(result(&c.command_id, "in line"))
    }));
    let (end, mut rx, _) = serve(
        spy.clone(),
        vec![
            command(CommandType::DirWatchGet, "a", &[("watch_id", "w")]),
            command(CommandType::FsRead, "b", &[]),
            command(CommandType::TerminalStart, "c", &[("session_id", "s")]),
        ],
    )
    .await;
    assert_eq!(end, Ok(StreamEnd::Closed));
    let seen = spy.commands.lock().unwrap().clone();
    assert_eq!(
        seen.iter()
            .map(|c| (c.command_id.as_str(), c.command_type))
            .collect::<Vec<_>>(),
        vec![
            ("a", CommandType::DirWatchGet as i32),
            ("b", CommandType::FsRead as i32),
            ("c", CommandType::TerminalStart as i32)
        ]
    );
    assert_eq!(
        seen[0].params.get("watch_id").map(String::as_str),
        Some("w")
    );
    let results = command_results(&mut rx);
    assert_eq!(
        results
            .iter()
            .map(|r| r.command_id.as_str())
            .collect::<Vec<_>>(),
        vec!["a", "b", "c"],
        "all three were sent by the time the loop returned"
    );
    assert!(results.iter().all(|r| r.output == "in line"));
}

/// A deferred answer does not hold the loop: the loop reads the next frame and returns while the
/// work is still pending, the later reply arrives first, and the deferred result is sent when its
/// work completes (also after the loop has returned).
#[tokio::test]
async fn deferred_work_runs_apart_from_the_loop_and_is_sent_when_it_completes() {
    let (release, released) = oneshot::channel::<()>();
    let released = Arc::new(Mutex::new(Some(released)));
    let spy = Arc::new(SpyExecutor::new(move |c| {
        if c.command_id == "slow" {
            let released = released.lock().unwrap().take().expect("asked once");
            Outcome::Deferred(Box::pin(async move {
                let _ = released.await;
                Some(result("slow", "late"))
            }))
        } else {
            Outcome::Reply(result(&c.command_id, "now"))
        }
    }));
    let (end, mut rx, _) = serve(
        spy,
        vec![
            command(CommandType::FsRead, "slow", &[]),
            command(CommandType::DirWatchGet, "fast", &[]),
        ],
    )
    .await;
    assert_eq!(
        end,
        Ok(StreamEnd::Closed),
        "the loop did not wait for the slow work"
    );
    let first = command_results(&mut rx);
    assert_eq!(first.len(), 1, "{first:?}");
    assert_eq!(first[0].command_id, "fast");
    release.send(()).unwrap();
    let late = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("the deferred result arrived")
        .and_then(|m| m.payload);
    match late {
        Some(agent_to_server::Payload::CommandResult(r)) => {
            assert_eq!((r.command_id.as_str(), r.output.as_str()), ("slow", "late"))
        }
        other => panic!("{other:?}"),
    }
}

/// `Done`, `Unhandled` and a deferred `None` send nothing; the loop goes on after each.
#[tokio::test]
async fn done_unhandled_and_an_empty_deferred_answer_send_nothing() {
    let spy = Arc::new(SpyExecutor::new(|c| match c.command_id.as_str() {
        "done" => Outcome::Done,
        "none" => Outcome::Deferred(Box::pin(async { None })),
        "unhandled" => Outcome::Unhandled,
        _ => Outcome::Reply(result("last", "")),
    }));
    let (end, mut rx, _) = serve(
        spy.clone(),
        vec![
            command(CommandType::VncStart, "done", &[]),
            command(CommandType::FsRead, "none", &[]),
            command(CommandType::ExecShell, "unhandled", &[]),
            command(CommandType::FsList, "last", &[]),
        ],
    )
    .await;
    assert_eq!(end, Ok(StreamEnd::Closed));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let results = command_results(&mut rx);
    assert_eq!(results.len(), 1, "{results:?}");
    assert_eq!(results[0].command_id, "last");
    assert_eq!(spy.commands.lock().unwrap().len(), 4);
}

/// Terminal and VNC frames go to the executor whole (it decides what they mean), the other
/// payloads of the stream (a policy update here) do not reach it.
#[tokio::test]
async fn session_frames_reach_the_executor_whole_and_other_payloads_do_not() {
    let spy = Arc::new(SpyExecutor::unhandled());
    let (end, _rx, ingest) = serve(
        spy.clone(),
        vec![
            Ok(ServerToAgent {
                payload: Some(server_to_agent::Payload::TerminalData(TerminalData {
                    session_id: "t".into(),
                    data: b"ls\n".to_vec(),
                    action: TerminalAction::Data as i32,
                    ..Default::default()
                })),
            }),
            Ok(ServerToAgent {
                payload: Some(server_to_agent::Payload::VncData(VncData {
                    session_id: "v".into(),
                    data: b"{}".to_vec(),
                    action: VncAction::Input as i32,
                })),
            }),
            Ok(ServerToAgent {
                payload: Some(server_to_agent::Payload::PolicyUpdate(PolicyUpdate {
                    ingest_mode: 2,
                    ..Default::default()
                })),
            }),
        ],
    )
    .await;
    assert_eq!(end, Ok(StreamEnd::Closed));
    assert_eq!(ingest.load(std::sync::atomic::Ordering::Relaxed), 2);
    let frames = spy.frames.lock().unwrap().clone();
    assert_eq!(frames.len(), 2, "{frames:?}");
    match (&frames[0], &frames[1]) {
        (SessionFrame::Terminal(t), SessionFrame::Vnc(v)) => {
            assert_eq!(
                (t.session_id.as_str(), t.data.as_slice()),
                ("t", &b"ls\n"[..])
            );
            assert_eq!(t.action, TerminalAction::Data as i32);
            assert_eq!(
                (v.session_id.as_str(), v.action),
                ("v", VncAction::Input as i32)
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(spy.commands.lock().unwrap().is_empty());
}

/// The end of the stream stops the sessions: once when the server closes the stream, once on an
/// eviction (which returns before it reads anything after it), and once on a transport error, which
/// then returns the error to the reconnect loop. (VEZHA-208 S1 flipped the last one: the S0 test pinned
/// "a transport error does NOT call it", as the old loop behaved, and the QA of S0 measured a live
/// shell for 59.99 s after such an error.)
#[tokio::test]
async fn the_sessions_are_stopped_when_the_stream_closes_is_evicted_or_fails() {
    let spy = Arc::new(SpyExecutor::unhandled());
    let (end, _rx, _) = serve(spy.clone(), vec![]).await;
    assert_eq!(end, Ok(StreamEnd::Closed));
    assert_eq!(spy.stop_calls(), 1);

    let spy = Arc::new(SpyExecutor::unhandled());
    let (end, _rx, _) = serve(
        spy.clone(),
        vec![
            Ok(ServerToAgent {
                payload: Some(server_to_agent::Payload::SessionEvicted(SessionEvicted {
                    reason: "x".into(),
                })),
            }),
            command(CommandType::FsRead, "never", &[]),
        ],
    )
    .await;
    assert_eq!(end, Ok(StreamEnd::Evicted));
    assert_eq!(spy.stop_calls(), 1);
    assert!(
        spy.commands.lock().unwrap().is_empty(),
        "nothing after the eviction is read"
    );

    let spy = Arc::new(SpyExecutor::unhandled());
    let (end, _rx, _) = serve(
        spy.clone(),
        vec![Err(tonic::Status::unavailable("connection reset"))],
    )
    .await;
    assert!(end.is_err());
    assert_eq!(
        spy.stop_calls(),
        1,
        "the sessions are stopped on a transport error too"
    );
}

/// A transport error after some commands: what came before it was handled, the sessions are stopped
/// once (not once per message), and the error that reaches the reconnect loop is the transport's own.
#[tokio::test]
async fn a_transport_error_after_commands_stops_the_sessions_once_and_is_returned_as_it_was() {
    let spy = Arc::new(SpyExecutor::unhandled());
    let (end, _rx, _) = serve(
        spy.clone(),
        vec![
            command(CommandType::FsRead, "before", &[]),
            Err(tonic::Status::unavailable("connection reset")),
            command(CommandType::FsRead, "after", &[]),
        ],
    )
    .await;
    let message = end.expect_err("the error is returned");
    assert!(message.contains("connection reset"), "{message}");
    assert_eq!(
        spy.commands.lock().unwrap().len(),
        1,
        "nothing after the error is read"
    );
    assert_eq!(spy.stop_calls(), 1);
}
