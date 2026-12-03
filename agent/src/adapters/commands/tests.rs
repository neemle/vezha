//! The registry and its handlers (VEZHA-208 S0): which family owns which command type, how each
//! family answers (in line, deferred, or with the frames of its own session), that a handler needs
//! no stream, and how the helpers read the parameters. The behaviour through the real message loop
//! is pinned by `grpc::stream::dispatch_golden_tests` (written before the move).

use super::*;
use crate::mcp::McpFsConfig;
use crate::wire::{agent_to_server, CommandType, TerminalAction, TerminalData, VncData};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

fn command(command_type: CommandType, id: &str, params: &[(&str, &str)]) -> Command {
    Command {
        command_id: id.to_string(),
        command_type: command_type as i32,
        params: params
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect::<HashMap<_, _>>(),
    }
}

fn real_handlers() -> (Vec<Box<dyn CommandHandler>>, mpsc::Receiver<AgentToServer>) {
    let (tx, rx) = mpsc::channel(16);
    (
        handlers(
            tx,
            McpFsConfig::default(),
            crate::vnc::testing::platform().0,
        ),
        rx,
    )
}

/// The command types the dispatch of `grpc/stream.rs` handled before the move, with the family of
/// each: 3, 4, 8, 9 and 12 to 38 of the contract. Every other type was skipped.
fn old_dispatch() -> Vec<(i32, &'static str)> {
    use CommandType::*;
    let mut table: Vec<(CommandType, &str)> = vec![
        (VncStart, "session"),
        (VncStop, "session"),
        (TerminalStart, "session"),
        (TerminalStop, "session"),
        (DockerContainerStart, "docker"),
        (DockerContainerStop, "docker"),
        (DockerContainerRestart, "docker"),
        (DockerContainerLogs, "docker"),
        (DockerExecStart, "session"),
        (DockerExecStop, "session"),
        (DockerImagePrune, "docker"),
        (UpgradeAgent, "upgrade"),
        (WebForensicStart, "forensics"),
        (WebForensicStatus, "forensics"),
        (WebForensicFetch, "forensics"),
        (WebForensicDelete, "forensics"),
        (DirWatchGet, "dirwatch"),
        (DirWatchSet, "dirwatch"),
        (DirWatchDelete, "dirwatch"),
        (DirWatchResetBaseline, "dirwatch"),
        (DirSnapshotList, "dirwatch"),
        (DirDiffStart, "dirwatch"),
        (DirDiffStatus, "dirwatch"),
        (DirDiffFetch, "dirwatch"),
        (DirDiffDelete, "dirwatch"),
        (DirSnapshotRunNow, "dirwatch"),
        (DirWatchList, "dirwatch"),
        (FsList, "fs"),
        (FsStat, "fs"),
        (FsRead, "fs"),
        (McpProbe, "fs"),
    ];
    table.sort_by_key(|(t, _)| *t as i32);
    table.into_iter().map(|(t, f)| (t as i32, f)).collect()
}

/// Each command type is claimed by the family the old dispatch gave it, by exactly one handler, and
/// by none of the others: 3, 4, 8, 9, 12..=38 are claimed (31 types), the eight others of the
/// contract (0, 1, 2, 5, 6, 7, 10, 11) are not.
#[tokio::test]
async fn every_type_is_claimed_by_exactly_the_family_the_old_dispatch_gave_it() {
    let (handlers, _rx) = real_handlers();
    let expected: HashMap<i32, &str> = old_dispatch().into_iter().collect();
    assert_eq!(expected.len(), 31);
    let mut claimed = 0;
    for raw in 0..=60 {
        let Ok(command_type) = CommandType::try_from(raw) else {
            continue;
        };
        let claimers: Vec<&str> = handlers
            .iter()
            .filter(|h| h.handles(command_type))
            .map(|h| h.family())
            .collect();
        match expected.get(&raw) {
            Some(family) => {
                assert_eq!(claimers, vec![*family], "{command_type:?}");
                claimed += 1;
            }
            None => assert!(
                claimers.is_empty(),
                "{command_type:?} claimed by {claimers:?}"
            ),
        }
    }
    assert_eq!(claimed, 31);
    let silent: Vec<i32> = (0..=60)
        .filter(|raw| CommandType::try_from(*raw).is_ok() && !expected.contains_key(raw))
        .collect();
    assert_eq!(silent, vec![0, 1, 2, 5, 6, 7, 10, 11]);
}

/// How each family answers, as the old arms did: the session commands in line with no result, the
/// cheap integrity commands in line with a result, everything that can wait on the host as deferred
/// work, a type nobody claims as `Unhandled`. Only inputs that are refused before the host is
/// touched are used, and a deferred answer is never polled here.
#[tokio::test]
async fn each_family_answers_in_line_or_defers_as_the_old_arms_did() {
    let _store = crate::integrity::test_root::TestRoot::new();
    let (tx, _rx) = mpsc::channel(16);
    let registry = HandlerRegistry::new(handlers(
        tx,
        McpFsConfig::default(),
        crate::vnc::testing::platform().0,
    ));
    use CommandType::*;
    let bad = ("watch_id", "../x");
    let reply = [
        (DirWatchList, vec![]),
        (DirWatchGet, vec![bad]),
        (DirWatchDelete, vec![bad]),
        (DirWatchResetBaseline, vec![bad]),
        (DirSnapshotList, vec![bad]),
        (DirSnapshotRunNow, vec![bad]),
        (DirDiffStatus, vec![("report_id", "nope")]),
        (DirDiffDelete, vec![("report_id", "nope")]),
    ];
    for (command_type, params) in reply {
        match registry.handle(command(command_type, "c", &params)).await {
            Outcome::Reply(r) => {
                assert_eq!(r.command_id, "c", "{command_type:?}");
                assert!(r.success, "{command_type:?}");
            }
            other => panic!("{command_type:?}: {other:?}"),
        }
    }
    let deferred = [
        DockerContainerStart,
        DockerContainerStop,
        DockerContainerRestart,
        DockerContainerLogs,
        DockerImagePrune,
        UpgradeAgent,
        WebForensicStart,
        WebForensicStatus,
        WebForensicFetch,
        WebForensicDelete,
        DirWatchSet,
        DirDiffStart,
        DirDiffFetch,
        FsList,
        FsStat,
        FsRead,
        McpProbe,
    ];
    for command_type in deferred {
        match registry.handle(command(command_type, "c", &[])).await {
            Outcome::Deferred(work) => drop(work), // not polled: nothing ran
            other => panic!("{command_type:?}: {other:?}"),
        }
    }
    for command_type in [TerminalStop, VncStop, DockerExecStop] {
        let outcome = registry
            .handle(command(command_type, "c", &[("session_id", "nobody")]))
            .await;
        assert!(
            matches!(outcome, Outcome::Done),
            "{command_type:?}: {outcome:?}"
        );
    }
    for command_type in [
        Unspecified,
        RestartService,
        ExecShell,
        SshKeyAdd,
        SshKeyRemove,
        CertRenew,
        StartService,
        StopService,
    ] {
        let outcome = registry.handle(command(command_type, "c", &[])).await;
        assert!(
            matches!(outcome, Outcome::Unhandled),
            "{command_type:?}: {outcome:?}"
        );
    }
    // a type of a newer backend
    let unknown = Command {
        command_id: "c".into(),
        command_type: 99,
        params: HashMap::new(),
    };
    assert!(matches!(registry.handle(unknown).await, Outcome::Unhandled));
}

/// A handler needs no stream: the deferred work of the docker, upgrade and file families, run
/// directly, answers with the command id and the subsystem's own refusal.
#[tokio::test]
async fn deferred_work_runs_without_a_stream_and_carries_the_command_id() {
    async fn run(handler: &dyn CommandHandler, command: Command) -> CommandResult {
        match handler.handle(command).await {
            Outcome::Deferred(work) => work.await.expect("an answer"),
            other => panic!("{other:?}"),
        }
    }
    let docker = run(
        &docker::DockerHandler,
        command(
            CommandType::DockerContainerStop,
            "d-1",
            &[("container_id", "a/b")],
        ),
    )
    .await;
    assert_eq!(docker.command_id, "d-1");
    assert!(
        !docker.success && docker.error.contains("invalid container id"),
        "{docker:?}"
    );

    let upgrade = run(
        &upgrade::UpgradeHandler,
        command(CommandType::UpgradeAgent, "u-1", &[]),
    )
    .await;
    assert_eq!(upgrade.command_id, "u-1");
    assert!(!upgrade.success && !upgrade.error.is_empty(), "{upgrade:?}");

    let fs = run(
        &fs::FsHandler::new(McpFsConfig::default()),
        command(CommandType::FsRead, "f-1", &[("req", "")]),
    )
    .await;
    assert_eq!(fs.command_id, "f-1");
    assert_eq!(fs.error, "mcp_fs_disabled");

    let forensics = run(
        &forensics::ForensicsHandler,
        command(
            CommandType::WebForensicStatus,
            "w-1",
            &[("report_id", "nope")],
        ),
    )
    .await;
    assert_eq!(forensics.command_id, "w-1");
    assert!(forensics.success);
    assert!(
        forensics.output.contains("report not found"),
        "{forensics:?}"
    );
}

/// A docker exec into a refused container id is `Done` and the frame that says so comes from the
/// session manager on the channel it was built with (the family has no `CommandResult`).
#[tokio::test]
async fn the_session_family_streams_its_own_frames() {
    let (tx, mut rx) = mpsc::channel(16);
    let session = session::SessionHandler::with_platform(tx, crate::vnc::testing::platform().0);
    let outcome = session
        .handle(command(
            CommandType::DockerExecStart,
            "x",
            &[("session_id", "s-1"), ("container_id", "bad/id")],
        ))
        .await;
    assert!(matches!(outcome, Outcome::Done));
    match rx.recv().await.and_then(|m| m.payload) {
        Some(agent_to_server::Payload::TerminalData(t)) => {
            assert_eq!(t.session_id, "s-1");
            assert_eq!(t.action, TerminalAction::Exited as i32);
        }
        other => panic!("{other:?}"),
    }
    // data for nobody: no frame, no panic
    session
        .session_frame(&SessionFrame::Terminal(TerminalData {
            session_id: "nobody".into(),
            action: TerminalAction::Data as i32,
            data: b"x".to_vec(),
            ..Default::default()
        }))
        .await;
    session
        .session_frame(&SessionFrame::Vnc(VncData {
            session_id: "nobody".into(),
            action: crate::wire::VncAction::Input as i32,
            data: b"{}".to_vec(),
        }))
        .await;
    session.stop_all().await;
    assert!(rx.try_recv().is_err());
}

// ── the registry over handlers of its own ───────────────────────────────────────────────────────

struct Fake {
    name: &'static str,
    claims: Vec<i32>,
    handled: Mutex<Vec<String>>,
    frames: AtomicUsize,
    stops: AtomicUsize,
}

impl Fake {
    fn new(name: &'static str, claims: Vec<i32>) -> Self {
        Self {
            name,
            claims,
            handled: Mutex::new(Vec::new()),
            frames: AtomicUsize::new(0),
            stops: AtomicUsize::new(0),
        }
    }
}

impl CommandHandler for std::sync::Arc<Fake> {
    fn family(&self) -> &'static str {
        self.name
    }

    fn handles(&self, command_type: CommandType) -> bool {
        self.claims.contains(&(command_type as i32))
    }

    fn handle(&self, command: Command) -> LocalBoxFuture<'_, Outcome> {
        self.handled.lock().unwrap().push(command.command_id);
        Box::pin(async { Outcome::Done })
    }

    fn session_frame<'a>(&'a self, _frame: &'a SessionFrame) -> LocalBoxFuture<'a, ()> {
        self.frames.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {})
    }

    fn stop_all(&self) -> LocalBoxFuture<'_, ()> {
        self.stops.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {})
    }
}

/// The registry runs the handler that claims the type and no other, and `Unhandled` for the rest;
/// a session frame and the end of the stream reach every handler.
#[tokio::test]
async fn the_registry_routes_by_claim_and_fans_out_frames_and_the_stop() {
    let a = std::sync::Arc::new(Fake::new("a", vec![CommandType::VncStart as i32]));
    let b = std::sync::Arc::new(Fake::new("b", vec![CommandType::FsList as i32]));
    let registry = HandlerRegistry::new(vec![Box::new(a.clone()), Box::new(b.clone())]);

    for (t, id) in [(CommandType::FsList, "1"), (CommandType::VncStart, "2")] {
        assert!(matches!(
            registry.handle(command(t, id, &[])).await,
            Outcome::Done
        ));
    }
    assert!(matches!(
        registry
            .handle(command(CommandType::ExecShell, "3", &[]))
            .await,
        Outcome::Unhandled
    ));
    assert_eq!(*a.handled.lock().unwrap(), vec!["2".to_string()]);
    assert_eq!(*b.handled.lock().unwrap(), vec!["1".to_string()]);

    registry
        .session_frame(SessionFrame::Vnc(VncData::default()))
        .await;
    registry.stop_all().await;
    for fake in [&a, &b] {
        assert_eq!(fake.frames.load(Ordering::SeqCst), 1, "{}", fake.name);
        assert_eq!(fake.stops.load(Ordering::SeqCst), 1, "{}", fake.name);
    }
}

// ── the parameter helpers ───────────────────────────────────────────────────────────────────────

#[test]
fn parameters_are_read_as_the_old_arms_read_them() {
    let c = command(
        CommandType::VncStart,
        "cmd-id",
        &[
            ("quality", "300"),
            ("fps", "12"),
            ("tail", "-5"),
            ("name", "n"),
        ],
    );
    assert_eq!(param(&c, "name"), "n");
    assert_eq!(param(&c, "absent"), "");
    // a value that does not parse (300 is over u8, -5 is not u32) is the default, as `.parse().ok()` made it
    assert_eq!(param_or::<u8>(&c, "quality", 50), 50);
    assert_eq!(param_or::<u32>(&c, "fps", 10), 12);
    assert_eq!(param_or::<u32>(&c, "tail", 1000), 1000);
    assert_eq!(param_or::<u32>(&c, "absent", 7), 7);
    // the session id falls back to the command id only when the parameter is absent (an empty
    // parameter stays empty, as before)
    assert_eq!(session_id_of(&c), "cmd-id");
    let with = command(CommandType::VncStart, "cmd-id", &[("session_id", "s")]);
    assert_eq!(session_id_of(&with), "s");
    let empty = command(CommandType::VncStart, "cmd-id", &[("session_id", "")]);
    assert_eq!(session_id_of(&empty), "");
}

#[test]
fn result_builders_fill_only_what_their_name_says() {
    let ok = succeeded("c".into(), "out".into());
    assert_eq!(
        (
            ok.success,
            ok.output.as_str(),
            ok.error.as_str(),
            ok.exit_code
        ),
        (true, "out", "", 0)
    );
    let bad = failed("c".into(), "why".into());
    assert_eq!(
        (
            bad.success,
            bad.output.as_str(),
            bad.error.as_str(),
            bad.exit_code
        ),
        (false, "", "why", 0)
    );
    let json = json_result("c".into(), serde_json::json!({"a": 1}));
    assert!(json.success);
    assert_eq!(json.output, r#"{"a":1}"#);
}

/// VEZHA-26 R4a: the registry built on a platform hands it to the VNC manager, so a session started
/// through the port runs its capture on that platform and an `rdp_login` asks THAT platform's host.
/// A registry that dropped the platform (and built the manager on the real machine) would start the
/// live screen capture and ask the real host: here neither double would see a call.
#[tokio::test]
async fn the_registry_built_on_a_platform_runs_its_vnc_sessions_on_it() {
    let (tx, _rx) = mpsc::channel(64);
    let (platform, doubles) = crate::vnc::testing::platform();
    let registry = build_on(tx, McpFsConfig::default(), platform);
    let start = command(
        CommandType::VncStart,
        "v",
        &[("session_id", "v-1"), ("quality", "61"), ("fps", "7")],
    );
    assert!(matches!(registry.handle(start).await, Outcome::Done));
    assert_eq!(doubles.capture.started(), [("v-1".to_owned(), 61, 7)]);

    let login = br#"{"type":"rdp_login","username":"u","password":"p"}"#;
    registry
        .session_frame(SessionFrame::Vnc(VncData {
            session_id: "v-1".into(),
            action: crate::wire::VncAction::Input as i32,
            data: login.to_vec(),
        }))
        .await;
    // the bridge runs on a thread of its own: wait (real time) for it to ask the host
    for _ in 0..500 {
        if doubles.host.asked() == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(doubles.host.asked(), 1);
    registry.stop_all().await;
}
