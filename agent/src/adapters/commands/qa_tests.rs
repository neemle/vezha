//! VEZHA-208 S0 QA (rust-backend/TESTING.md, `## VEZHA-208 S0 QA and TL review`): what the plants of
//! the QA round found the S0 tests could not tell apart. The golden table refuses every input
//! before the host is touched, and several subsystem functions refuse with one and the same text, so
//! a handler that calls the wrong function, or reads a parameter under the wrong name, answered as
//! before. These tests use inputs that make the functions answer differently.

use super::*;
use crate::mcp::McpFsConfig;
use crate::wire::{agent_to_server, CommandType, TerminalAction};
use std::collections::HashMap;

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

/// The JSON document of an in-line reply (success = true, the document is the output).
async fn reply_json(registry: &HandlerRegistry, command: Command) -> serde_json::Value {
    match registry.handle(command).await {
        Outcome::Reply(r) => {
            assert!(r.success, "{r:?}");
            serde_json::from_str(&r.output).expect("the output is a JSON document")
        }
        other => panic!("{other:?}"),
    }
}

/// Eight command types answer in line from an `integrity` function of their own; the golden table
/// gives most of them an id that is refused with the same words (`invalid watch_id`), so it cannot
/// tell `DirWatchDelete` from `DirWatchGet`. With a well-formed id of a watch that does not exist
/// the functions answer differently: planted `DirWatchDelete` calling `cmd_watch_get`, or
/// `DirSnapshotRunNow` calling `cmd_snapshot_list`, survived the S0 tests.
#[tokio::test]
async fn qa_the_in_line_integrity_commands_call_the_function_of_their_name() {
    let _store = crate::integrity::test_root::TestRoot::new();
    let (tx, _rx) = mpsc::channel(16);
    let registry = HandlerRegistry::new(handlers(
        tx,
        McpFsConfig::default(),
        crate::vnc::testing::platform().0,
    ));
    let id = ("watch_id", "00000000-0000-0000-0000-000000000000");
    let none = serde_json::json!({"error": "watch not found"});
    assert_eq!(
        reply_json(&registry, command(CommandType::DirWatchGet, "c", &[id])).await,
        none
    );
    assert_eq!(
        reply_json(&registry, command(CommandType::DirSnapshotList, "c", &[id])).await,
        none
    );
    assert_eq!(
        reply_json(&registry, command(CommandType::DirWatchDelete, "c", &[id])).await,
        serde_json::json!({"ok": true, "note": "watch did not exist"})
    );
    assert_eq!(
        reply_json(
            &registry,
            command(CommandType::DirWatchResetBaseline, "c", &[id])
        )
        .await,
        serde_json::json!({"ok": false, "error": "watch not found"})
    );
    // `DirSnapshotRunNow` answers `{"ok": true, "started": ..}` (or `busy` while a scan runs)
    let run_now = reply_json(
        &registry,
        command(CommandType::DirSnapshotRunNow, "c", &[id]),
    )
    .await;
    assert_eq!(run_now["ok"], true, "{run_now}");
    assert!(
        run_now.get("started").is_some() && run_now.get("error").is_none(),
        "{run_now}"
    );
    // the thread that `DirSnapshotRunNow` starts reads the (empty) store of this test: let it end
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
}

/// Whether a container engine may be on this host: the cases below reach the engine's socket (the
/// id is valid), so they run only where the golden `image_prune` test runs, on a host with none.
fn engine_may_be_here() -> bool {
    [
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
        || cfg!(windows)
}

/// The golden table sends a `container_id` the subsystem refuses and so cannot tell a handler that
/// reads it from one that reads another name (a missing id is refused with the same text). With a
/// valid id the refusal is gone: the answer is the engine's (no socket here). Planted: the
/// `docker exec` handler reading `container` instead of `container_id` survived the S0 tests.
#[tokio::test]
async fn qa_a_valid_container_id_reaches_the_subsystem_under_its_parameter_name() {
    if engine_may_be_here() {
        eprintln!("qa_a_valid_container_id..: a container engine may be present, case skipped");
        return;
    }
    let (tx, mut rx) = mpsc::channel(16);
    let registry = HandlerRegistry::new(handlers(
        tx,
        McpFsConfig::default(),
        crate::vnc::testing::platform().0,
    ));
    for (command_type, name) in [
        (CommandType::DockerContainerStart, "start"),
        (CommandType::DockerContainerStop, "stop"),
        (CommandType::DockerContainerRestart, "restart"),
    ] {
        let answer = match registry
            .handle(command(
                command_type,
                "c",
                &[("container_id", "qa-no-such-container")],
            ))
            .await
        {
            Outcome::Deferred(work) => work.await.expect("an answer"),
            other => panic!("{name}: {other:?}"),
        };
        assert!(!answer.success, "{name}: {answer:?}");
        assert!(
            !answer.error.contains("invalid container id"),
            "{name}: the container_id parameter was not read: {answer:?}"
        );
    }
    // `docker exec`: one `Exited` frame whose text is the engine's, not the id refusal
    let outcome = registry
        .handle(command(
            CommandType::DockerExecStart,
            "x",
            &[
                ("session_id", "s-1"),
                ("container_id", "qa-no-such-container"),
            ],
        ))
        .await;
    assert!(matches!(outcome, Outcome::Done));
    match rx.recv().await.and_then(|m| m.payload) {
        Some(crate::wire::agent_to_server::Payload::TerminalData(t)) => {
            assert_eq!(t.action, TerminalAction::Exited as i32);
            let text = String::from_utf8_lossy(&t.data).to_string();
            assert!(text.starts_with("Failed to start docker exec:"), "{text}");
            assert!(
                !text.contains("invalid container id"),
                "the container_id parameter was not read: {text}"
            );
        }
        other => panic!("{other:?}"),
    }
}

/// Start, Stop and Restart of a container map to the three words of the Docker Engine API: the
/// engine cannot be asked here, so the golden table could not tell a Stop that runs as a start
/// (planted: it survived every S0 test).
#[test]
fn qa_a_container_command_asks_the_engine_for_the_action_of_its_name() {
    assert_eq!(
        docker::container_action(CommandType::DockerContainerStart),
        "start"
    );
    assert_eq!(
        docker::container_action(CommandType::DockerContainerStop),
        "stop"
    );
    assert_eq!(
        docker::container_action(CommandType::DockerContainerRestart),
        "restart"
    );
}

/// The end of the stream stops the sessions of BOTH managers of the session family. The golden
/// eviction test cannot see it (the cleanup cancels without a notice) and `executor_tests` only
/// count the calls of a double: planted, `SessionHandler::stop_all` without the VNC half, or
/// without the terminal half, survived the S0 tests. After `stop_all` a `VncStop` finds no session
/// (a registered one answers `Stopped`, see the golden VNC test) and a shell no longer answers.
#[cfg(unix)]
#[tokio::test]
async fn qa_stop_all_ends_the_terminal_and_the_vnc_sessions() {
    use crate::ports::command::SessionFrame;
    use crate::wire::VncAction;
    let (tx, mut rx) = mpsc::channel(4096);
    let registry = HandlerRegistry::new(handlers(
        tx,
        McpFsConfig::default(),
        crate::vnc::testing::platform().0,
    ));
    let started = |action: VncAction| {
        move |f: crate::wire::AgentToServer| match f.payload {
            Some(agent_to_server::Payload::VncData(v)) if v.action == action as i32 => {
                Some(v.session_id)
            }
            _ => None,
        }
    };
    let vnc_start = command(CommandType::VncStart, "v", &[("session_id", "v-1")]);
    assert!(matches!(registry.handle(vnc_start).await, Outcome::Done));
    let term_start = command(CommandType::TerminalStart, "t", &[("session_id", "t-1")]);
    assert!(matches!(registry.handle(term_start).await, Outcome::Done));
    // both are up: the VNC `Started` frame, and a shell that answers
    registry
        .session_frame(SessionFrame::Terminal(crate::wire::TerminalData {
            session_id: "t-1".into(),
            data: b"echo qa$((6*7))\n".to_vec(),
            action: TerminalAction::Data as i32,
            ..Default::default()
        }))
        .await;
    let (mut vnc_up, mut shell_up, mut seen) = (false, false, String::new());
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        while !(vnc_up && shell_up) {
            let Some(frame) = rx.recv().await else { break };
            if let Some(agent_to_server::Payload::TerminalData(t)) = &frame.payload {
                seen.push_str(&String::from_utf8_lossy(&t.data));
                shell_up = seen.contains("qa42");
            }
            vnc_up |= started(VncAction::Started)(frame).is_some();
        }
    })
    .await
    .ok();
    assert!(
        vnc_up && shell_up,
        "vnc {vnc_up}, shell {shell_up}: {seen:?}"
    );

    registry.stop_all().await;

    // the VNC session is gone: its stop is silent; the shell is gone: nothing answers its input
    registry
        .handle(command(
            CommandType::VncStop,
            "vs",
            &[("session_id", "v-1")],
        ))
        .await;
    registry
        .session_frame(SessionFrame::Terminal(crate::wire::TerminalData {
            session_id: "t-1".into(),
            data: b"echo late$((3*3))\n".to_vec(),
            action: TerminalAction::Data as i32,
            ..Default::default()
        }))
        .await;
    let mut late = String::new();
    let mut stopped_notice = false;
    tokio::time::timeout(std::time::Duration::from_millis(1500), async {
        while let Some(frame) = rx.recv().await {
            if let Some(agent_to_server::Payload::TerminalData(t)) = &frame.payload {
                late.push_str(&String::from_utf8_lossy(&t.data));
            }
            stopped_notice |= started(VncAction::Stopped)(frame).is_some();
        }
    })
    .await
    .ok();
    assert!(!stopped_notice, "the VNC session was still registered");
    assert!(
        !late.contains("late9"),
        "the shell was still alive: {late:?}"
    );
}

/// `DockerExecStop` ends a terminal session (the session manager is the same as the terminal's):
/// with a shell started by `TerminalStart`, a `DockerExecStop` for it ends it, and later input is
/// answered by nobody. Planted: `DockerExecStop` calling the VNC manager instead survived the S0
/// tests (nothing started a session the command could stop: a docker exec needs a daemon).
#[cfg(unix)]
#[tokio::test]
async fn qa_docker_exec_stop_ends_a_terminal_session() {
    use crate::ports::command::SessionFrame;
    let (tx, mut rx) = mpsc::channel(1024);
    let registry = HandlerRegistry::new(handlers(
        tx,
        McpFsConfig::default(),
        crate::vnc::testing::platform().0,
    ));
    let input = |data: &[u8]| {
        SessionFrame::Terminal(crate::wire::TerminalData {
            session_id: "t-1".into(),
            data: data.to_vec(),
            action: TerminalAction::Data as i32,
            ..Default::default()
        })
    };
    let start = command(CommandType::TerminalStart, "ts", &[("session_id", "t-1")]);
    assert!(matches!(registry.handle(start).await, Outcome::Done));
    registry.session_frame(input(b"echo qa$((6*7))\n")).await;
    let mut seen = String::new();
    let alive = tokio::time::timeout(std::time::Duration::from_secs(20), async {
        while let Some(frame) = rx.recv().await {
            if let Some(agent_to_server::Payload::TerminalData(t)) = frame.payload {
                seen.push_str(&String::from_utf8_lossy(&t.data));
                if seen.contains("qa42") {
                    return true;
                }
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(alive, "the shell answered: {seen:?}");
    let stop = command(CommandType::DockerExecStop, "x", &[("session_id", "t-1")]);
    assert!(matches!(registry.handle(stop).await, Outcome::Done));
    registry.session_frame(input(b"echo late$((3*3))\n")).await;
    let mut after = String::new();
    let answered = tokio::time::timeout(std::time::Duration::from_secs(1), async {
        while let Some(frame) = rx.recv().await {
            if let Some(agent_to_server::Payload::TerminalData(t)) = frame.payload {
                after.push_str(&String::from_utf8_lossy(&t.data));
                if after.contains("late9") {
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
        "a stopped session answers no more input: {after:?}"
    );
}

/// The wire names of the parameters of the upgrade and of the directory watch commands, and the
/// order in which they reach the subsystem. The offer of an upgrade is refused or accepted by the
/// network and the signing key, a watch is created on a real directory: nothing in the S0 tests
/// can run them without the host, and a checksum read from the signature parameter (planted), an
/// offset dropped or the includes and excludes swapped all survived. Text pins of the handler
/// source, as for the defaults below.
#[test]
fn qa_the_parameters_of_the_upgrade_and_the_watch_commands_are_wired_as_before() {
    let upgrade = include_str!("upgrade.rs");
    for pin in [
        r#"let url = param(&command, "download_url");"#,
        r#"let sha = param(&command, "expected_sha256");"#,
        r#"let ver = param(&command, "target_version");"#,
        r#"let sig = param(&command, "signature_b64");"#,
        "&url, &sha, &ver, &sig, size, &scope,",
    ] {
        assert!(upgrade.contains(pin), "upgrade.rs lost `{pin}`");
    }
    let dirwatch = include_str!("dirwatch.rs");
    for pin in [
        r#"let includes = param(&command, "includes");"#,
        r#"let excludes = param(&command, "excludes");"#,
        "&watch_id, &path, &name, &includes, &excludes,",
        "crate::integrity::cmd_diff_fetch(&report_id, offset, max_bytes)",
        "crate::integrity::cmd_diff_start(&watch_id, &from_ts, &to_ts)",
    ] {
        assert!(dirwatch.contains(pin), "dirwatch.rs lost `{pin}`");
    }
    // the container id: the golden table refuses an id and cannot tell which name was read (the
    // run-time test above skips itself on a host with a container engine, as on a hosted runner)
    for (file, source) in [
        ("docker.rs", include_str!("docker.rs")),
        ("session.rs", include_str!("session.rs")),
    ] {
        assert!(
            source.contains(r#"let container_id = param(&command, "container_id");"#),
            "{file} lost the read of the container_id parameter"
        );
    }
}

/// The defaults of the optional parameters are part of the contract with the backend (a backend
/// that sends no `tail`, `days`, `max_bytes`, `quality` or `fps` gets these), and nothing in the S0
/// tests could observe them without a daemon, a scan or a desktop: planted changes of the default
/// of the logs `tail`, the forensic `days` and `max_bytes`, and the VNC `fps` all survived. A text
/// pin of the handler source, as `upgrade/tests/ag6.rs` does for the upgrade text: it fails when a
/// default changes, and the change then has to be made here on purpose.
#[test]
fn qa_the_defaults_of_the_optional_parameters_are_the_old_ones() {
    let pins = [
        (
            include_str!("docker.rs"),
            r#"param_or(&command, "tail", 1000)"#,
        ),
        (
            include_str!("forensics.rs"),
            r#"param_or(&command, "days", 7)"#,
        ),
        (
            include_str!("forensics.rs"),
            r#"param_or(&command, "offset", 0)"#,
        ),
        (
            include_str!("forensics.rs"),
            r#"param_or(&command, "max_bytes", 256 * 1024)"#,
        ),
        (
            include_str!("dirwatch.rs"),
            r#"param_or(&command, "offset", 0)"#,
        ),
        (
            include_str!("dirwatch.rs"),
            r#"param_or(&command, "max_bytes", 256 * 1024)"#,
        ),
        (
            include_str!("session.rs"),
            r#"param_or(&command, "quality", 50)"#,
        ),
        (
            include_str!("session.rs"),
            r#"param_or(&command, "fps", 10)"#,
        ),
    ];
    for (source, pin) in pins {
        assert!(source.contains(pin), "the default `{pin}` changed");
    }
}
