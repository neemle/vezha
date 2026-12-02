//! VEZHA-36 O5c: the RULES of the tunnel that the O5a QA found only the double's unit tests killed (the 35 kills of the first column of its table, the
//! ones of a TUNNEL: the first end reason wins, a duplicate session id, the closing of a dropped half, the echo mode per session and only for an
//! open session and only from the agent that owns it, the stall wake for the cut consumer only, the order of the open, the stop rule), restated
//! as tests of the REAL local link over a real hub with a stub agent (`contract_tests::HubAgents`). The relay's own are `agent_relay/tunnel_tests.rs`.
//! An adapter does not inherit a rule from the contract suites: they ask what a double can answer.
//!
//! Each test names the plants of the QA table it kills in the double (`B4`, `C5`, ...).

use bytes::Bytes;
use uuid::Uuid;
use vezha_application as app;
use vezha_application::testing::AgentEnd;
use vezha_application::{AgentGateway, GatewayErrorKind, InputMode, Route, SessionId, TunnelEnd};

use super::contract_tests::HubAgents;
use super::*;

struct Rig {
    agents: HubAgents,
    link: LocalAgentLink,
    server: Uuid,
}

async fn rig() -> Rig {
    let agents = HubAgents::new(AgentHub::new(), Default::default());
    let server = Uuid::new_v4();
    agents.connect(server).await;
    let link = LocalAgentLink::new(agents.hub.clone());
    Rig {
        agents,
        link,
        server,
    }
}

fn session(name: &str) -> SessionId {
    SessionId(name.to_string())
}

impl Rig {
    async fn open(&self, name: &str, kind: app::TunnelKind) -> app::Tunnel {
        self.link
            .open_tunnel(self.server, session(name), kind, Bytes::new())
            .await
            .map_err(|e| e.to_string())
            .expect("a local tunnel opens")
    }
}

fn is_ready(fut: impl std::future::Future<Output = ()>) -> bool {
    futures_util::FutureExt::now_or_never(fut).is_some()
}

/// O-3 of the O5a QA, VEZHA-199: the tunnel is REGISTERED on the hub (it records the generation of the stream) BEFORE the start is sent, and the
/// start goes to that generation. The step between the two is parked with the hub's own test gate: at that point the registry holds the tunnel and
/// the agent has seen nothing.
#[tokio::test]
async fn the_tunnel_is_registered_before_the_start_is_sent() {
    let rig = rig().await;
    let gate = rig.agents.hub.gate_tunnel_step(TunnelStep::BeforeStartSend);
    let open = {
        let link = LocalAgentLink::new(rig.agents.hub.clone());
        let server = rig.server;
        tokio::spawn(async move {
            link.open_tunnel(
                server,
                session("order"),
                app::TunnelKind::Terminal,
                Bytes::new(),
            )
            .await
        })
    };
    gate.reached().await;
    assert_eq!(rig.agents.hub.tunnel_count().await, 1, "registered");
    assert_eq!(
        rig.agents.tunnel_started(&session("order")).await,
        None,
        "the agent has seen no start yet"
    );
    gate.release();
    let tunnel = open
        .await
        .expect("the task")
        .map_err(|e| e.to_string())
        .expect("opens");
    assert_eq!(
        rig.agents.tunnel_started(&session("order")).await,
        Some((app::TunnelKind::Terminal, Bytes::new()))
    );
    drop(tunnel);
}

/// VEZHA-199: the start goes to the stream the tunnel was RECORDED on, whichever stream is current when it leaves: a newer stream that takes the
/// server over while the start is parked (after the tunnel's stream was looked up) never receives it, the old stream does; the registration of
/// the old stream's tunnels is swept by the takeover (nothing counted), and the tunnel then ends as the end of its stream (no stop is sent to a
/// stream that never ran the session).
#[tokio::test]
async fn a_start_goes_to_the_stream_the_tunnel_was_recorded_on_and_never_to_a_newer_one() {
    let rig = rig().await;
    let gate = rig.agents.hub.gate_tunnel_step(TunnelStep::BeforeStartSend);
    let open = {
        let link = LocalAgentLink::new(rig.agents.hub.clone());
        let server = rig.server;
        tokio::spawn(async move {
            link.open_tunnel(server, session("late"), app::TunnelKind::Vnc, Bytes::new())
                .await
        })
    };
    gate.reached().await;
    // a newer stream takes the server over while the start is parked
    let (newer_tx, mut newer_rx) = tokio::sync::mpsc::channel(8);
    rig.agents.hub.register(rig.server, newer_tx).await;
    gate.release();
    let mut tunnel = open
        .await
        .expect("the task")
        .map_err(|e| e.to_string())
        .expect("the start leaves for the stream the tunnel was recorded on");
    assert_eq!(
        rig.agents.tunnel_started(&session("late")).await,
        Some((app::TunnelKind::Vnc, Bytes::new())),
        "the old stream received the start"
    );
    while let Ok(Ok(message)) = newer_rx.try_recv() {
        assert!(
            !matches!(
                message.payload,
                Some(grpc::server_to_agent::Payload::Command(ref c)) if c.command_type == 3
            ),
            "the newer stream was sent a start that belongs to the old one"
        );
    }
    assert_eq!(tunnel.rx.recv().await, Err(TunnelEnd::AgentStreamEnded));
    assert_eq!(rig.agents.hub.tunnel_count().await, 0);
    tunnel.tx.close().await.expect("close");
    assert_eq!(
        rig.agents.stops_received(&session("late")).await,
        1,
        "the hub's own stop to the replaced stream (VEZHA-175); the close adds none"
    );
    assert_eq!(rig.link.live_session_counts(None).await, Default::default());
}

/// Plant A9 and F-4 of the O5a QA: no stream registered is `Offline` ("Agent not connected") on the local route; nothing is registered and
/// nothing is stopped. An agent whose channel is closed (the stream is registered, nothing can be sent) is `SendFailed`, and the registry is
/// clean after it too.
#[tokio::test]
async fn an_open_that_cannot_start_fails_with_the_hubs_kind_and_leaves_nothing_registered() {
    let rig = rig().await;
    let err = rig
        .link
        .open_tunnel(
            Uuid::new_v4(),
            session("nobody"),
            app::TunnelKind::Terminal,
            Bytes::new(),
        )
        .await
        .err()
        .expect("no stream");
    assert_eq!(
        (err.kind, err.route, err.message.as_str()),
        (
            GatewayErrorKind::Offline,
            Route::Local,
            "Agent not connected"
        )
    );
    // a stream whose reader is gone
    let server = Uuid::new_v4();
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    rig.agents.hub.register(server, tx).await;
    rx.close();
    let err = rig
        .link
        .open_tunnel(
            server,
            session("closed"),
            app::TunnelKind::Terminal,
            Bytes::new(),
        )
        .await
        .err()
        .expect("the channel is closed");
    assert_eq!(
        (err.kind, err.route),
        (GatewayErrorKind::SendFailed, Route::Local)
    );
    assert_eq!(rig.agents.hub.tunnel_count().await, 0);
    assert_eq!(rig.link.live_session_counts(None).await, Default::default());
}

/// Plants B18, B2 and `AgentStopOnDrop` (VEZHA-139 QA): the sending half dropped WITHOUT a close (the watchdog ended the session's future) stops
/// the agent once and removes the entry; a close and then the drop add no second stop; a close of a session the agent ended itself sends none.
#[tokio::test]
async fn a_dropped_tunnel_stops_the_agent_once_and_a_close_then_the_drop_adds_no_second_stop() {
    let rig = rig().await;
    let dropped = rig.open("dropped", app::TunnelKind::Terminal).await;
    assert_eq!(rig.agents.hub.tunnel_count().await, 1);
    drop(dropped);
    assert_eq!(rig.agents.stops_received(&session("dropped")).await, 1);
    assert_eq!(
        rig.agents.hub.tunnel_count().await,
        0,
        "the entry went with it"
    );

    let closed = rig.open("closed", app::TunnelKind::Vnc).await;
    closed.tx.close().await.expect("close");
    assert_eq!(
        rig.agents.hub.tunnel_count().await,
        0,
        "the close removes the entry at once"
    );
    drop(closed);
    assert_eq!(
        rig.agents.stops_received(&session("closed")).await,
        1,
        "one, from the close"
    );

    // the agent ended the session itself: a close sends no stop (the drop is the only armed one, and it is disarmed by the close)
    let mut ended = rig.open("ended", app::TunnelKind::DockerExec).await;
    rig.agents
        .end(&session("ended"), TunnelEnd::AgentEndedSession)
        .await;
    assert_eq!(ended.rx.recv().await, Err(TunnelEnd::AgentEndedSession));
    ended.tx.close().await.expect("close");
    drop(ended);
    assert_eq!(rig.agents.stops_received(&session("ended")).await, 0);
}

/// Plants B4 / B9 / B10 / B11: the FIRST reason that ended a tunnel stays: a consumer the hub cut for a stall that then sees its stream end is
/// `Stalled`; a session the agent ended that then sees its stream end is `AgentEndedSession`; and after it a send fails with `SendFailed` (B19).
#[tokio::test]
async fn the_first_end_reason_wins_and_a_send_after_the_end_fails() {
    let rig = rig().await;
    let mut stalled = rig.open("stalled", app::TunnelKind::Terminal).await;
    let mut agent_ended = rig.open("agent-ended", app::TunnelKind::Terminal).await;
    rig.agents
        .end(&session("stalled"), TunnelEnd::Stalled)
        .await;
    rig.agents
        .end(&session("agent-ended"), TunnelEnd::AgentEndedSession)
        .await;
    // (the stream ends now: every tunnel still registered is swept; these two are gone already, so the reasons were first)
    rig.agents
        .end(&session("stalled"), TunnelEnd::AgentStreamEnded)
        .await;
    assert_eq!(stalled.rx.recv().await, Err(TunnelEnd::Stalled));
    assert_eq!(stalled.rx.recv().await, Err(TunnelEnd::Stalled));
    assert_eq!(
        agent_ended.rx.recv().await,
        Err(TunnelEnd::AgentEndedSession)
    );
    for tunnel in [&stalled, &agent_ended] {
        let err = tunnel
            .tx
            .send(app::TunnelFrame {
                kind: app::FrameKind::TerminalData,
                payload: Bytes::from_static(b"late"),
            })
            .await
            .expect_err("no send after the end");
        assert_eq!(err.kind, GatewayErrorKind::SendFailed);
    }
}

/// F-2 of the O5a QA, the stall wake is LEVEL-TRIGGERED (plants C1 / C2 / C16 / E10): it is pending for a consumer that reads and for every other
/// ending, and once the hub has cut the consumer it resolves on EVERY call, as often as it is asked (the hub's own `Notify` permit is spent by the
/// first completion; the link reads the flag the hub sets before it signals).
#[tokio::test]
async fn the_stall_wake_is_pending_for_a_reading_consumer_and_stays_resolved_once_it_is_cut() {
    let rig = rig().await;
    let reading = rig.open("reading", app::TunnelKind::Terminal).await;
    let cut = rig.open("cut", app::TunnelKind::Terminal).await;
    let over = rig.open("over", app::TunnelKind::Terminal).await;
    assert!(
        !is_ready(reading.watch.stalled()),
        "a reading consumer is not stalled"
    );
    rig.agents
        .end(&session("over"), TunnelEnd::AgentEndedSession)
        .await;
    assert!(
        !is_ready(over.watch.stalled()),
        "a session the agent ended is not a stall"
    );
    // before the cut: pending; the cut happens while NOBODY waits (a permit would be stored), then every call resolves
    assert!(!is_ready(cut.watch.stalled()));
    rig.agents.end(&session("cut"), TunnelEnd::Stalled).await;
    for call in 0..5 {
        assert!(is_ready(cut.watch.stalled()), "call {call} after the cut");
    }
    // a waiter that was already parked when the cut came is woken
    let parked = rig.open("parked", app::TunnelKind::Terminal).await;
    let watch = parked.watch.clone();
    let waiting = tokio::spawn(async move { watch.stalled().await });
    tokio::task::yield_now().await;
    assert!(!waiting.is_finished());
    rig.agents.end(&session("parked"), TunnelEnd::Stalled).await;
    tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
        .await
        .expect("woken by the cut")
        .expect("the task");
    // and the other tunnels were untouched
    assert!(!is_ready(reading.watch.stalled()));
}

/// Plants C3 / C4 / C5 / D6 / D10 / E7 (VEZHA-205): the echo mode of a local session is the report of the agent that OWNS it: from the right
/// server and the stream the session was started on. Another server's agent, a stale stream of the same server and the browser's own frames change
/// nothing; it is per session; and a session that is over no longer follows the reports.
#[tokio::test]
async fn the_echo_mode_follows_only_the_agent_that_owns_the_session_and_only_while_it_is_open() {
    let rig = rig().await;
    let typing = rig.open("mode-a", app::TunnelKind::Terminal).await;
    let other = rig.open("mode-b", app::TunnelKind::Terminal).await;
    assert_eq!(typing.watch.input_mode(), InputMode::Unknown);
    rig.agents
        .report_input_mode(&session("mode-a"), InputMode::Echo)
        .await;
    assert_eq!(typing.watch.input_mode(), InputMode::Echo);
    assert_eq!(other.watch.input_mode(), InputMode::Unknown, "per session");

    let report = |server: Uuid, generation: u64, session: &str, wire: i32| {
        let hub = rig.agents.hub.clone();
        let session = session.to_string();
        async move {
            handle_agent_message(
                &hub,
                server,
                generation,
                grpc::AgentToServer {
                    payload: Some(grpc::agent_to_server::Payload::TerminalData(
                        grpc::TerminalData {
                            session_id: session,
                            data: Vec::new(),
                            action: 1,
                            input_mode: wire,
                        },
                    )),
                },
                &crate::redis_stub::disabled_cache(),
                &None,
            )
            .await;
        }
    };
    // another agent (another server) names this session
    let stranger = Uuid::new_v4();
    let stranger_generation = rig.agents.connect_with(stranger, true).await;
    report(stranger, stranger_generation, "mode-a", 2).await;
    assert_eq!(
        typing.watch.input_mode(),
        InputMode::Echo,
        "a foreign agent changed it"
    );
    // the right server, but a generation that is not the stream the session was started on
    report(rig.server, 999_999, "mode-a", 2).await;
    assert_eq!(
        typing.watch.input_mode(),
        InputMode::Echo,
        "a stale stream changed it"
    );
    // the browser's frames
    typing
        .tx
        .send(app::TunnelFrame {
            kind: app::FrameKind::TerminalData,
            payload: Bytes::from_static(b"hunter2\r"),
        })
        .await
        .expect("send");
    assert_eq!(
        typing.watch.input_mode(),
        InputMode::Echo,
        "the browser changed it"
    );
    // the owner changes it, and a session that is over no longer follows
    rig.agents
        .report_input_mode(&session("mode-a"), InputMode::NoEcho)
        .await;
    assert_eq!(typing.watch.input_mode(), InputMode::NoEcho);
    typing.tx.close().await.expect("close");
    let generation = rig.agents.connect_with(rig.server, true).await;
    report(rig.server, generation, "mode-a", 1).await;
    assert_eq!(
        typing.watch.input_mode(),
        InputMode::NoEcho,
        "a session that is over follows no report"
    );
}

/// Plants B6 / B7 (and E13): the end of ONE server's stream ends the tunnels of THAT server and no other's, and the counts follow: the other
/// server's tunnel keeps relaying and stays counted.
#[tokio::test]
async fn the_end_of_one_servers_stream_ends_only_its_own_tunnels() {
    let rig = rig().await;
    let other = Uuid::new_v4();
    let other_generation = rig.agents.connect_with(other, true).await;
    let mut mine = rig.open("mine", app::TunnelKind::Terminal).await;
    let theirs = rig
        .link
        .open_tunnel(other, session("theirs"), app::TunnelKind::Vnc, Bytes::new())
        .await
        .map_err(|e| e.to_string())
        .expect("opens");
    assert_eq!(
        rig.link.live_session_counts(None).await,
        app::LiveSessionCounts {
            terminals: 1,
            vnc: 1,
            docker_exec: 0
        }
    );
    rig.agents
        .end(&session("mine"), TunnelEnd::AgentStreamEnded)
        .await;
    assert_eq!(mine.rx.recv().await, Err(TunnelEnd::AgentStreamEnded));
    assert_eq!(
        rig.link.live_session_counts(None).await,
        app::LiveSessionCounts {
            terminals: 0,
            vnc: 1,
            docker_exec: 0
        },
        "only the other server's tunnel is left"
    );
    theirs
        .tx
        .send(app::TunnelFrame {
            kind: app::FrameKind::Vnc,
            payload: Bytes::from_static(b"still open"),
        })
        .await
        .expect("the other tunnel still works");
    let _ = other_generation;
}

/// Plant B15, the REAL behaviour (the double refuses a session id already open; the hub does not, and it is not a contract line, the ids are fresh
/// UUIDs): a session id registered AGAIN replaces the entry, and dropping the OLDER tunnel does not remove the newer registration (VEZHA-199 QA).
#[tokio::test]
async fn a_session_id_opened_again_replaces_the_entry_and_the_older_tunnel_does_not_remove_the_newer()
 {
    let rig = rig().await;
    let older = rig.open("same-id", app::TunnelKind::Terminal).await;
    let newer = rig.open("same-id", app::TunnelKind::Terminal).await;
    assert_eq!(
        rig.agents.hub.tunnel_count().await,
        1,
        "one entry under the id"
    );
    drop(older);
    assert_eq!(
        rig.agents.hub.tunnel_count().await,
        1,
        "the older guard's drop leaves the newer registration"
    );
    drop(newer);
    assert_eq!(rig.agents.hub.tunnel_count().await, 0);
}

/// The kind of the frames of a local tunnel's receiving half: a VNC tunnel's bytes are VNC traffic, a terminal's and a docker exec's are the PTY.
#[tokio::test]
async fn the_frames_of_a_local_tunnel_are_of_its_own_kind() {
    let rig = rig().await;
    for (name, kind, expected) in [
        (
            "kind-t",
            app::TunnelKind::Terminal,
            app::FrameKind::TerminalData,
        ),
        (
            "kind-d",
            app::TunnelKind::DockerExec,
            app::FrameKind::TerminalData,
        ),
        ("kind-v", app::TunnelKind::Vnc, app::FrameKind::Vnc),
    ] {
        let mut tunnel = rig.open(name, kind).await;
        rig.agents
            .send_to_browser(
                &session(name),
                app::TunnelFrame {
                    kind: expected,
                    payload: Bytes::from_static(b"bytes"),
                },
            )
            .await;
        let frame = tunnel.rx.recv().await.expect("a frame");
        assert_eq!(
            (frame.kind, &frame.payload[..]),
            (expected, &b"bytes"[..]),
            "{kind:?}"
        );
    }
}

/// A tunnel kind the port has but the agent has no session for (`Other`: not counted anywhere) is refused with a kind of its own, and registers
/// nothing.
#[tokio::test]
async fn a_kind_without_a_session_on_the_agent_is_refused_and_registers_nothing() {
    let rig = rig().await;
    let err = rig
        .link
        .open_tunnel(
            rig.server,
            session("other"),
            app::TunnelKind::Other,
            Bytes::new(),
        )
        .await
        .err()
        .expect("refused");
    assert_eq!(
        (err.kind, err.route),
        (GatewayErrorKind::Other, Route::Local)
    );
    assert_eq!(rig.agents.hub.tunnel_count().await, 0);
}
