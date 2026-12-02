//! VEZHA-208 S0, the golden (characterization) tests of the command dispatch of the stream loop.
//!
//! They were written FIRST, against the loop as it was (one `match CommandType` in `serve_messages`
//! calling every subsystem directly), and they stay green, unchanged but for [`session`] (the one
//! function that builds a `StreamSession`), when the dispatch moves behind the `CommandExecutor`
//! port (`ports::command`) and its handlers (`adapters::commands`). They pin, through the real
//! message loop and the real subsystems:
//!
//! * which `CommandType` is answered and which is skipped silently (a skipped command makes the
//!   backend wait out its command budget; the eight types the agent never handled are listed);
//! * the shape of the answer: `command_id` echoed, `success`, `error`, the JSON of `output`,
//!   `exit_code` 0;
//! * how the wire parameters reach the subsystem (the names `container_id`, `tail`, `report_id`,
//!   `watch_id`, `from_ts`, `session_id` with its fallback to the command id, ...), observed through
//!   the answers the subsystems give to inputs they refuse before touching the host;
//! * the error mapping (a refused input is `success=false` with the subsystem's own text; a JSON
//!   subsystem answers `success=true` with `{"error": ...}` inside the output);
//! * the terminal and VNC frames, and the end of the stream (`SessionEvicted` or a closed stream)
//!   stopping the sessions.
//!
//! Every input is one the subsystem refuses (or answers for an unknown id) BEFORE it reads or
//! writes the host, so the table can run on any machine. The two cases that would reach a real
//! Docker daemon (a valid container id) are not in the table; `DockerImagePrune`, which has no
//! input to refuse, runs only on a host with no container-engine socket.

use super::super::proto::{
    agent_to_server, server_to_agent, AgentToServer, Command, CommandResult, CommandType,
    ServerToAgent, TerminalAction, TerminalData, VncAction, VncData,
};
use super::super::reconnect::StreamEnd;
use super::{serve_messages, StreamSession};
use crate::mcp::McpFsConfig;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::Duration;
use tokio::sync::mpsc;

/// The one function that knows how a `StreamSession` is built (VEZHA-208 S0 re-points only this).
fn session(tx: mpsc::Sender<AgentToServer>, mcp_fs: McpFsConfig) -> StreamSession {
    super::test_support::real_session(tx, mcp_fs).0
}

type Item = Result<ServerToAgent, tonic::Status>;

fn command_raw(command_type: i32, id: &str, params: &[(&str, &str)]) -> Item {
    Ok(ServerToAgent {
        payload: Some(server_to_agent::Payload::Command(Command {
            command_id: id.to_string(),
            command_type,
            params: params
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<HashMap<_, _>>(),
        })),
    })
}

fn command(command_type: CommandType, id: &str, params: &[(&str, &str)]) -> Item {
    command_raw(command_type as i32, id, params)
}

fn terminal_data(session_id: &str, action: TerminalAction, data: &[u8]) -> Item {
    Ok(ServerToAgent {
        payload: Some(server_to_agent::Payload::TerminalData(TerminalData {
            session_id: session_id.to_string(),
            data: data.to_vec(),
            action: action as i32,
            ..Default::default()
        })),
    })
}

fn vnc_data(session_id: &str, action: VncAction, data: &[u8]) -> Item {
    Ok(ServerToAgent {
        payload: Some(server_to_agent::Payload::VncData(VncData {
            session_id: session_id.to_string(),
            data: data.to_vec(),
            action: action as i32,
        })),
    })
}

fn evicted() -> Item {
    Ok(ServerToAgent {
        payload: Some(server_to_agent::Payload::SessionEvicted(
            super::super::proto::SessionEvicted {
                reason: "golden".into(),
            },
        )),
    })
}

/// Serves `items` to a fresh session (the default `[mcp_fs]`: the file commands are off) and
/// returns how the stream ended and every frame that was sent, in the order the loop and its tasks
/// sent them. The frames are collected until `expected` command results (or terminal / VNC frames)
/// have arrived and then for a short quiet period, so a frame that should NOT be there is seen.
async fn serve(items: Vec<Item>, expected: usize) -> (StreamEnd, Vec<AgentToServer>) {
    serve_with(McpFsConfig::default(), items, expected).await
}

async fn serve_with(
    mcp_fs: McpFsConfig,
    items: Vec<Item>,
    expected: usize,
) -> (StreamEnd, Vec<AgentToServer>) {
    let (tx, mut rx) = mpsc::channel::<AgentToServer>(256);
    let session = session(tx, mcp_fs);
    let mut stream = tokio_stream::iter(items);
    let end = tokio::time::timeout(Duration::from_secs(5), serve_messages(&mut stream, session))
        .await
        .expect("the loop ended within five seconds")
        .expect("the loop ended cleanly");
    let mut frames = Vec::new();
    let collect = async {
        while frames.len() < expected {
            match rx.recv().await {
                Some(frame) => frames.push(frame),
                None => break,
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), collect)
        .await
        .unwrap_or_else(|_| {
            panic!(
                "only {} of {expected} frames arrived in ten seconds",
                frames.len()
            )
        });
    // The quiet period: nothing else must come (a silent command stays silent).
    while let Ok(Some(frame)) = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await {
        frames.push(frame);
    }
    (end, frames)
}

fn results(frames: &[AgentToServer]) -> Vec<CommandResult> {
    let mut out: Vec<CommandResult> = frames
        .iter()
        .filter_map(|f| match &f.payload {
            Some(agent_to_server::Payload::CommandResult(r)) => Some(r.clone()),
            _ => None,
        })
        .collect();
    out.sort_by(|a, b| a.command_id.cmp(&b.command_id));
    out
}

fn terminal_frames(frames: &[AgentToServer]) -> Vec<TerminalData> {
    frames
        .iter()
        .filter_map(|f| match &f.payload {
            Some(agent_to_server::Payload::TerminalData(t)) => Some(t.clone()),
            _ => None,
        })
        .collect()
}

fn vnc_frames(frames: &[AgentToServer]) -> Vec<VncData> {
    frames
        .iter()
        .filter_map(|f| match &f.payload {
            Some(agent_to_server::Payload::VncData(v)) => Some(v.clone()),
            _ => None,
        })
        .collect()
}

// ── the table ───────────────────────────────────────────────────────────────────────────────────

/// What the stream must answer to one command.
enum Answer {
    /// `success=false`, `error` contains the text, `output` empty.
    Refused(&'static str),
    /// `success=true`, `error` empty, `output` is exactly this JSON document.
    Json(Value),
}

struct Case {
    id: &'static str,
    command_type: CommandType,
    params: &'static [(&'static str, &'static str)],
    answer: Answer,
}

const OK_UUID: &str = "00000000-0000-0000-0000-000000000000";
const BAD_ID: &str = "../x";

fn table() -> Vec<Case> {
    use Answer::*;
    use CommandType::*;
    vec![
        // docker: the container id and the tail are checked before any socket is opened
        Case {
            id: "docker-start",
            command_type: DockerContainerStart,
            params: &[("container_id", "bad id/x")],
            answer: Refused("invalid container id"),
        },
        Case {
            id: "docker-start-no-param",
            command_type: DockerContainerStart,
            params: &[],
            answer: Refused("invalid container id"),
        },
        Case {
            id: "docker-stop",
            command_type: DockerContainerStop,
            params: &[("container_id", "a?b")],
            answer: Refused("invalid container id"),
        },
        Case {
            id: "docker-restart",
            command_type: DockerContainerRestart,
            params: &[("container_id", "-rm")],
            answer: Refused("invalid container id"),
        },
        Case {
            id: "docker-logs-bad-id",
            command_type: DockerContainerLogs,
            params: &[("container_id", BAD_ID)],
            answer: Refused("invalid container id"),
        },
        // a valid id and a tail the parser reads as 10001: refused at the tail check, which is
        // how the `tail` parameter is observed without a daemon
        Case {
            id: "docker-logs-tail",
            command_type: DockerContainerLogs,
            params: &[("container_id", "web"), ("tail", "10001")],
            answer: Refused("tail is above 10000 lines"),
        },
        // web forensics: an unknown report answers with a JSON document, success=true
        Case {
            id: "forensic-status",
            command_type: WebForensicStatus,
            params: &[("report_id", "nope")],
            answer: Json(
                json!({"reportId": "nope", "status": "unknown", "error": "report not found"}),
            ),
        },
        Case {
            id: "forensic-fetch",
            command_type: WebForensicFetch,
            params: &[("report_id", "nope"), ("offset", "5"), ("max_bytes", "10")],
            answer: Json(json!({"error": "report not found"})),
        },
        Case {
            id: "forensic-delete",
            command_type: WebForensicDelete,
            params: &[("report_id", "nope")],
            answer: Json(json!({"ok": true, "note": "report not found"})),
        },
        // directory integrity: an id that is not a UUID is refused as JSON before any path is built
        Case {
            id: "dirwatch-get",
            command_type: DirWatchGet,
            params: &[("watch_id", BAD_ID)],
            answer: Json(json!({"ok": false, "error": "invalid watch_id"})),
        },
        Case {
            id: "dirwatch-set-bad-id",
            command_type: DirWatchSet,
            params: &[("watch_id", BAD_ID), ("path", "/")],
            answer: Json(json!({"ok": false, "error": "invalid watch_id"})),
        },
        // the `path` parameter reaches the subsystem: a relative path is refused as such
        Case {
            id: "dirwatch-set-path",
            command_type: DirWatchSet,
            params: &[
                ("path", "relative/dir"),
                ("name", "n"),
                ("includes", "a"),
                ("excludes", "b"),
            ],
            answer: Json(json!({"ok": false, "error": "path must be absolute"})),
        },
        Case {
            id: "dirwatch-delete",
            command_type: DirWatchDelete,
            params: &[("watch_id", BAD_ID)],
            answer: Json(json!({"ok": false, "error": "invalid watch_id"})),
        },
        Case {
            id: "dirwatch-reset",
            command_type: DirWatchResetBaseline,
            params: &[("watch_id", BAD_ID)],
            answer: Json(json!({"ok": false, "error": "invalid watch_id"})),
        },
        Case {
            id: "dirsnapshot-list",
            command_type: DirSnapshotList,
            params: &[("watch_id", BAD_ID)],
            answer: Json(json!({"ok": false, "error": "invalid watch_id"})),
        },
        Case {
            id: "dirsnapshot-run-now",
            command_type: DirSnapshotRunNow,
            params: &[("watch_id", BAD_ID)],
            answer: Json(json!({"ok": false, "error": "invalid watch_id"})),
        },
        Case {
            id: "dirdiff-start-bad-watch",
            command_type: DirDiffStart,
            params: &[
                ("watch_id", BAD_ID),
                ("from_ts", "baseline"),
                ("to_ts", "baseline"),
            ],
            answer: Json(json!({"ok": false, "error": "invalid watch_id"})),
        },
        // `from_ts` and `to_ts` reach the subsystem, in this order
        Case {
            id: "dirdiff-start-bad-from",
            command_type: DirDiffStart,
            params: &[
                ("watch_id", OK_UUID),
                ("from_ts", "x/y"),
                ("to_ts", "baseline"),
            ],
            answer: Json(json!({"ok": false, "error": "invalid from_ts"})),
        },
        Case {
            id: "dirdiff-start-bad-to",
            command_type: DirDiffStart,
            params: &[
                ("watch_id", OK_UUID),
                ("from_ts", "baseline"),
                ("to_ts", "x/y"),
            ],
            answer: Json(json!({"ok": false, "error": "invalid to_ts"})),
        },
        Case {
            id: "dirdiff-status",
            command_type: DirDiffStatus,
            params: &[("report_id", "nope")],
            answer: Json(json!({"status": "unknown", "error": "not found"})),
        },
        Case {
            id: "dirdiff-fetch",
            command_type: DirDiffFetch,
            params: &[("report_id", "nope"), ("offset", "1"), ("max_bytes", "2")],
            answer: Json(json!({"error": "report not found"})),
        },
        Case {
            id: "dirdiff-delete",
            command_type: DirDiffDelete,
            params: &[("report_id", "nope")],
            answer: Json(json!({"ok": true})),
        },
        // the list reads the watch directory, which the test points at an empty directory of its own
        Case {
            id: "dirwatch-list",
            command_type: DirWatchList,
            params: &[],
            answer: Json(json!({"watches": []})),
        },
        // the upgrade: refused before any download when the offer is empty
        Case {
            id: "upgrade-empty",
            command_type: UpgradeAgent,
            params: &[],
            answer: Refused("empty download_url"),
        },
        // the file commands, default config: answered, disabled (the file-command tests of
        // `mcp_tests` pin the rest)
        Case {
            id: "fs-list",
            command_type: FsList,
            params: &[("req", "")],
            answer: Refused("mcp_fs_disabled"),
        },
        Case {
            id: "fs-stat",
            command_type: FsStat,
            params: &[("req", "")],
            answer: Refused("mcp_fs_disabled"),
        },
        Case {
            id: "fs-read",
            command_type: FsRead,
            params: &[("req", "")],
            answer: Refused("mcp_fs_disabled"),
        },
        Case {
            id: "mcp-probe",
            command_type: McpProbe,
            params: &[("req", "")],
            answer: Refused("mcp_fs_disabled"),
        },
    ]
}

/// Every command of the table through ONE stream: each is answered exactly once, with its own
/// command id, in the shape of its row. The integrity store is a directory of the test's own.
#[tokio::test]
async fn every_answered_command_type_is_answered_in_the_shape_of_its_row() {
    let _store = crate::integrity::test_root::TestRoot::new();
    let cases = table();
    let items = cases
        .iter()
        .map(|c| command(c.command_type, c.id, c.params))
        .collect();
    let (end, frames) = serve(items, cases.len()).await;
    assert_eq!(end, StreamEnd::Closed);
    let got = results(&frames);
    assert_eq!(got.len(), cases.len(), "one result per command: {got:?}");
    assert_eq!(frames.len(), cases.len(), "nothing but results: {frames:?}");

    for case in &cases {
        let r = got
            .iter()
            .find(|r| r.command_id == case.id)
            .unwrap_or_else(|| panic!("{}: no result", case.id));
        assert_eq!(r.exit_code, 0, "{}", case.id);
        match &case.answer {
            Answer::Refused(text) => {
                assert!(!r.success, "{}: {r:?}", case.id);
                assert!(r.error.contains(text), "{}: error {:?}", case.id, r.error);
                assert!(r.output.is_empty(), "{}: output {:?}", case.id, r.output);
            }
            Answer::Json(expected) => {
                assert!(r.success, "{}: {r:?}", case.id);
                assert!(r.error.is_empty(), "{}: {r:?}", case.id);
                let doc: Value = serde_json::from_str(&r.output).unwrap_or_else(|e| {
                    panic!("{}: output is not JSON ({e}): {:?}", case.id, r.output)
                });
                assert_eq!(&doc, expected, "{}", case.id);
            }
        }
    }
}

/// The types the agent never handled are skipped without a word, a type it does not know too, and
/// the loop goes on to the command after them (it answers).
#[tokio::test]
async fn the_unhandled_command_types_stay_silent() {
    let silent = [
        CommandType::Unspecified as i32,
        CommandType::RestartService as i32,
        CommandType::ExecShell as i32,
        CommandType::SshKeyAdd as i32,
        CommandType::SshKeyRemove as i32,
        CommandType::CertRenew as i32,
        CommandType::StartService as i32,
        CommandType::StopService as i32,
        99,
        -1,
    ];
    let mut items: Vec<Item> = silent
        .iter()
        .map(|t| command_raw(*t, &format!("silent-{t}"), &[("container_id", "web")]))
        .collect();
    items.push(command(
        CommandType::DirDiffDelete,
        "after",
        &[("report_id", "nope")],
    ));
    let (end, frames) = serve(items, 1).await;
    assert_eq!(end, StreamEnd::Closed);
    let got = results(&frames);
    assert_eq!(
        frames.len(),
        1,
        "only the last command is answered: {frames:?}"
    );
    assert_eq!(got[0].command_id, "after");
}

/// The report of a web forensic scan: START answers at once with a `reportId`, the same id is
/// known to STATUS (any of its states) and DELETE answers `{"ok": true}` without the "not found"
/// note: the three commands share one job registry.
#[tokio::test]
async fn forensic_start_status_and_delete_share_one_report() {
    let (_, frames) = serve(
        vec![command(
            CommandType::WebForensicStart,
            "start",
            &[("days", "1")],
        )],
        1,
    )
    .await;
    let start = results(&frames).remove(0);
    assert!(start.success && start.error.is_empty(), "{start:?}");
    let doc: Value = serde_json::from_str(&start.output).expect("JSON");
    let report_id = doc["reportId"].as_str().expect("a reportId").to_string();
    assert_eq!(report_id.len(), 36, "a UUID: {report_id}");

    let (_, frames) = serve(
        vec![
            command(
                CommandType::WebForensicStatus,
                "status",
                &[("report_id", &report_id)],
            ),
            command(
                CommandType::WebForensicDelete,
                "delete",
                &[("report_id", &report_id)],
            ),
        ],
        2,
    )
    .await;
    let got = results(&frames);
    let status: Value = serde_json::from_str(&got[1].output).expect("JSON");
    assert_eq!(got[1].command_id, "status");
    assert_eq!(status["reportId"], json!(report_id));
    assert!(
        ["running", "done", "error"].contains(&status["status"].as_str().unwrap_or("")),
        "the report is known: {status}"
    );
    assert_eq!(got[0].command_id, "delete");
    assert_eq!(
        serde_json::from_str::<Value>(&got[0].output).unwrap(),
        json!({"ok": true})
    );
}

/// `DockerImagePrune` has no input to refuse, so it reaches the container engine. It is run only
/// on a host with no engine socket (then the answer is `success=false` with a connection error),
/// never where it could prune real images.
#[tokio::test]
async fn image_prune_is_answered_on_a_host_without_a_container_engine() {
    let engine_here = [
        "/var/run/docker.sock",
        "/run/podman/podman.sock",
        "/run/user/1000/podman/podman.sock",
    ]
    .iter()
    .any(|p| std::path::Path::new(p).exists())
        || std::env::var_os("DOCKER_HOST").is_some()
        || std::env::var_os("XDG_RUNTIME_DIR")
            .map(|d| std::path::Path::new(&d).join("podman/podman.sock").exists())
            .unwrap_or(false)
        || std::env::var_os("HOME")
            .map(|h| {
                std::path::Path::new(&h)
                    .join(".docker/run/docker.sock")
                    .exists()
            })
            .unwrap_or(false)
        || cfg!(windows);
    if engine_here {
        eprintln!("image_prune_is_answered...: a container engine may be present, case skipped");
        return;
    }
    let (_, frames) = serve(
        vec![command(CommandType::DockerImagePrune, "prune", &[])],
        1,
    )
    .await;
    let got = results(&frames);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].command_id, "prune");
    assert!(!got[0].success, "{:?}", got[0]);
    assert!(!got[0].error.is_empty());
}

// ── terminal, docker exec, VNC ──────────────────────────────────────────────────────────────────

/// A docker exec into a container id the agent refuses: one `Exited` terminal frame for the session
/// id of the command (the `session_id` parameter, else the command id), carrying the reason.
#[tokio::test]
async fn docker_exec_start_with_a_refused_id_answers_one_exited_frame() {
    let (_, frames) = serve(
        vec![
            command(
                CommandType::DockerExecStart,
                "c-exec",
                &[("session_id", "s-1"), ("container_id", "bad/id")],
            ),
            command(
                CommandType::DockerExecStart,
                "c-fallback",
                &[("container_id", "bad/id")],
            ),
            command(
                CommandType::DockerExecStop,
                "c-stop",
                &[("session_id", "s-1")],
            ),
        ],
        2,
    )
    .await;
    assert_eq!(frames.len(), 2, "the stop is silent: {frames:?}");
    let t = terminal_frames(&frames);
    assert_eq!(t.len(), 2);
    for (frame, session) in t.iter().zip(["s-1", "c-fallback"]) {
        assert_eq!(frame.session_id, session);
        assert_eq!(frame.action, TerminalAction::Exited as i32);
        assert!(
            String::from_utf8_lossy(&frame.data).starts_with("Failed to start docker exec:"),
            "{:?}",
            String::from_utf8_lossy(&frame.data)
        );
    }
}

/// `VncStart` answers `Started` at once for the session id of the command (its `session_id`
/// parameter, else the command id); `VncStop` of a session that is registered answers `Stopped`,
/// of one that is not: nothing.
#[tokio::test]
async fn vnc_start_answers_started_and_stop_answers_stopped() {
    let (_, frames) = serve(
        vec![
            command(
                CommandType::VncStart,
                "v-cmd",
                &[("session_id", "v-1"), ("quality", "30"), ("fps", "5")],
            ),
            command(CommandType::VncStart, "v-fallback", &[]),
            command(CommandType::VncStop, "stop-1", &[("session_id", "v-1")]),
            command(
                CommandType::VncStop,
                "stop-unknown",
                &[("session_id", "never-started")],
            ),
        ],
        3,
    )
    .await;
    let v = vnc_frames(&frames);
    let started: Vec<&VncData> = v
        .iter()
        .filter(|f| f.action == VncAction::Started as i32)
        .collect();
    assert_eq!(
        started
            .iter()
            .map(|f| f.session_id.as_str())
            .collect::<Vec<_>>(),
        vec!["v-1", "v-fallback"],
        "{v:?}"
    );
    let stopped: Vec<&VncData> = v
        .iter()
        .filter(|f| f.action == VncAction::Stopped as i32)
        .collect();
    assert_eq!(
        stopped
            .iter()
            .map(|f| f.session_id.as_str())
            .collect::<Vec<_>>(),
        vec!["v-1"],
        "only the registered session reports a stop: {v:?}"
    );
}

/// Terminal and VNC data frames for a session nobody started are dropped silently; a resize with
/// a body that is not JSON too; the stream ends as `Closed`.
#[tokio::test]
async fn data_for_unknown_sessions_is_dropped_silently() {
    let (end, frames) = serve(
        vec![
            terminal_data("ghost", TerminalAction::Data, b"ls\n"),
            terminal_data(
                "ghost",
                TerminalAction::Resize,
                b"{\"rows\":30,\"cols\":100}",
            ),
            terminal_data("ghost", TerminalAction::Resize, b"not json"),
            terminal_data("ghost", TerminalAction::Started, b""),
            vnc_data("ghost", VncAction::Input, b"{}"),
            vnc_data("ghost", VncAction::Frame, b"x"),
        ],
        0,
    )
    .await;
    assert_eq!(end, StreamEnd::Closed);
    assert!(frames.is_empty(), "{frames:?}");
}

/// A real shell session (Unix): `TerminalStart` opens it, a `Data` frame reaches its input, the
/// output comes back as `Data` frames of the same session id, a resize is accepted, `TerminalStop`
/// ends it and later input finds no session (nothing breaks, the loop goes on to the end).
#[cfg(unix)]
#[tokio::test]
async fn a_terminal_session_runs_a_shell_until_it_is_stopped() {
    let (tx, mut rx) = mpsc::channel::<AgentToServer>(1024);
    let (feed, from_server) = mpsc::channel::<Item>(16);
    let mut stream = tokio_stream::wrappers::ReceiverStream::new(from_server);
    let serving = serve_messages(&mut stream, session(tx, McpFsConfig::default()));

    let driver = async {
        feed.send(command(
            CommandType::TerminalStart,
            "ts",
            &[("session_id", "t-1")],
        ))
        .await
        .unwrap();
        feed.send(terminal_data(
            "t-1",
            TerminalAction::Resize,
            b"{\"rows\":30,\"cols\":100}",
        ))
        .await
        .unwrap();
        feed.send(terminal_data(
            "t-1",
            TerminalAction::Data,
            b"echo gold$((6*7)); stty size\n",
        ))
        .await
        .unwrap();
        let mut seen = String::new();
        let found = tokio::time::timeout(Duration::from_secs(20), async {
            while let Some(frame) = rx.recv().await {
                if let Some(agent_to_server::Payload::TerminalData(t)) = frame.payload {
                    assert_eq!(t.session_id, "t-1");
                    seen.push_str(&String::from_utf8_lossy(&t.data));
                    // the answer of the shell, and the size the resize frame gave the PTY (rows, then columns)
                    if seen.contains("gold42") && seen.contains("30 100") {
                        return true;
                    }
                }
            }
            false
        })
        .await
        .unwrap_or(false);
        assert!(
            found,
            "the shell's answer and the resized PTY came back as terminal data: {seen:?}"
        );
        feed.send(command(
            CommandType::TerminalStop,
            "tstop",
            &[("session_id", "t-1")],
        ))
        .await
        .unwrap();
        // the stop removed the session: later input finds nobody (no panic, the loop goes on)
        feed.send(terminal_data(
            "t-1",
            TerminalAction::Data,
            b"echo late$((3*3))\n",
        ))
        .await
        .unwrap();
        // and nothing answers it (the typed line is echoed as `late$((3*3))`, never as `late9`)
        let mut after_stop = String::new();
        let answered = tokio::time::timeout(Duration::from_secs(1), async {
            while let Some(frame) = rx.recv().await {
                if let Some(agent_to_server::Payload::TerminalData(t)) = frame.payload {
                    after_stop.push_str(&String::from_utf8_lossy(&t.data));
                    if after_stop.contains("late9") {
                        return true;
                    }
                }
            }
            false
        })
        .await
        .unwrap_or(false);
        assert!(
            !answered,
            "a stopped session answers no more input: {after_stop:?}"
        );
        drop(feed);
    };
    let (end, ()) = tokio::join!(serving, driver);
    assert_eq!(end.expect("clean end"), StreamEnd::Closed);
}

/// The end of a stream stops the sessions: after `SessionEvicted` the loop returns `Evicted` and a
/// VNC session that was registered is torn down (a second `VncStop` finds nothing to stop, which is
/// what the next stream's manager would also say; the observable is that the first stop's
/// `Stopped` frame is NOT sent by the cleanup, which cancels without a notification).
#[tokio::test]
async fn an_eviction_stops_the_registered_sessions_without_a_notice() {
    let (end, frames) = serve(
        vec![
            command(CommandType::VncStart, "v", &[("session_id", "v-9")]),
            evicted(),
            // not read: the loop ended at the eviction
            command(CommandType::VncStart, "after", &[("session_id", "v-10")]),
        ],
        1,
    )
    .await;
    assert_eq!(end, StreamEnd::Evicted);
    // (the capture of a session also sends an error on a headless host and frames on a desktop:
    // only the lifecycle frames are pinned here)
    let v: Vec<VncData> = vnc_frames(&frames)
        .into_iter()
        .filter(|f| f.action == VncAction::Started as i32 || f.action == VncAction::Stopped as i32)
        .collect();
    assert_eq!(v.len(), 1, "Started of v-9 and nothing else: {v:?}");
    assert_eq!(v[0].session_id, "v-9");
    assert_eq!(v[0].action, VncAction::Started as i32);
}
