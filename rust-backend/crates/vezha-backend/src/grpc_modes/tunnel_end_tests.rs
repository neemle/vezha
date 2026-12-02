//! VEZHA-147: a dead tunnel must not stay open (no database: the REAL relays behind a loopback
//! listener, frames fed through `handle_agent_message`, the function the agent's stream loop
//! calls for every frame).
//!
//! (A) the agent side of a tunnel is gone (its stream ended, was replaced): the browser's socket
//! closes at once, without a keystroke, with a NORMAL close frame and a fixed reason.
//! (B) the agent reports the session over (`TerminalAction::Exited`: terminal and docker exec;
//! `VncAction::Stopped`: VNC): the payload the frame carries is relayed, no empty message is, and
//! the socket closes the same way. A frame that is only traffic (a VNC `Error` notice, an empty
//! `Started`) stays traffic.
//!
//! Local tunnels (the agent's stream is in the hub of the node) and the NATS-relayed path (the
//! browser node and the node holding the stream are two hubs on one NATS stub) for the terminal,
//! the VNC and the docker-exec relays. Nothing here sleeps for a duration: waits are bounded
//! reads of the socket.

use super::tunnel_out_qa_tests::{Agent, IngressNode};
use super::*;
use crate::nats_stub::NatsStub;
use crate::socket_harness::{STEP, SocketServer, WsClient, WsEvent, WsOutcome, within, ws_connect};
use axum::Router;
use axum::extract::{State, ws::WebSocketUpgrade};
use axum::response::Response;
use axum::routing::get;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

/// How long a socket may take to close once the agent side is over. The happy path takes a few
/// milliseconds; before the fix the socket never closed on its own (a keystroke or a ping
/// failure ended it, the NATS path waited for its silence watchdog, about 209 s).
const CLOSE_BOUND: Duration = Duration::from_secs(3);

const EXITED: i32 = 4; // TerminalAction::Exited; also VncAction::Stopped
const VNC_ERROR: i32 = 5;
const STARTED: i32 = 3;
const DATA: i32 = 1;

#[derive(Clone, Copy, Debug)]
enum Kind {
    Terminal,
    Vnc,
    DockerExec,
}

const KINDS: [Kind; 3] = [Kind::Terminal, Kind::Vnc, Kind::DockerExec];

impl Kind {
    fn path(self) -> &'static str {
        match self {
            Kind::Terminal => "/terminal",
            Kind::Vnc => "/vnc",
            Kind::DockerExec => "/docker",
        }
    }
    fn start_command(self) -> i32 {
        match self {
            Kind::Terminal => 8,
            Kind::Vnc => 3,
            Kind::DockerExec => 16,
        }
    }
    fn stop_command(self) -> i32 {
        match self {
            Kind::Terminal => 9,
            Kind::Vnc => 4,
            Kind::DockerExec => 17,
        }
    }
    fn nats_start_kind(self) -> &'static str {
        match self {
            Kind::Terminal => "start-terminal",
            Kind::Vnc => "start-vnc",
            Kind::DockerExec => "start-docker-exec",
        }
    }
    fn is_vnc(self) -> bool {
        matches!(self, Kind::Vnc)
    }
    /// One frame of the agent for `session` with `action`, in the message the kind uses.
    fn frame(self, session: &str, data: &[u8], action: i32) -> grpc::AgentToServer {
        let payload = if self.is_vnc() {
            grpc::agent_to_server::Payload::VncData(grpc::VncData {
                session_id: session.to_string(),
                data: data.to_vec(),
                action,
            })
        } else {
            grpc::agent_to_server::Payload::TerminalData(grpc::TerminalData {
                session_id: session.to_string(),
                data: data.to_vec(),
                action,
                ..Default::default()
            })
        };
        grpc::AgentToServer {
            payload: Some(payload),
        }
    }
}

/// What the routes of a rig need.
#[derive(Clone)]
struct RigState {
    server: Uuid,
    /// The agent gateway of the rig (VEZHA-36 O5c): the hub, and the relay over the bus when the rig has one.
    gateway: Arc<dyn vezha_application::AgentGateway>,
    relays_ended: Arc<AtomicUsize>,
}

async fn terminal(State(state): State<RigState>, ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(move |socket| async move {
        let mut audit = crate::TerminalAuditCtx {
            pool: None,
            cluster_id: Uuid::nil(),
            user_id: Uuid::nil(),
            server_id: state.server,
            ip: None,
            user_email: String::new(),
            cmd_buf: String::new(),
            cmd_over: Default::default(),
            in_escape: false,
            writer: None,
            input: Default::default(),
        };
        crate::run_terminal_session_with_audit(state.gateway, state.server, socket, &mut audit)
            .await;
        state.relays_ended.fetch_add(1, Ordering::SeqCst);
    })
}

async fn vnc(State(state): State<RigState>, ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(move |socket| async move {
        crate::run_tunnel_session(
            state.gateway,
            state.server,
            socket,
            vezha_application::TunnelKind::Vnc,
        )
        .await;
        state.relays_ended.fetch_add(1, Ordering::SeqCst);
    })
}

async fn docker(State(state): State<RigState>, ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(move |socket| async move {
        crate::run_docker_exec_session(state.gateway, state.server, "c0ffee".to_string(), socket)
            .await;
        state.relays_ended.fetch_add(1, Ordering::SeqCst);
    })
}

fn router(state: RigState) -> Router {
    Router::new()
        .route("/terminal", get(terminal))
        .route("/vnc", get(vnc))
        .route("/docker", get(docker))
        .with_state(state)
}

/// How the browser's socket ended and what it read before: data frames in order (pings and pongs
/// are dropped), then the closing event. Panics when the socket is still open after
/// [`CLOSE_BOUND`].
async fn read_until_closed(ws: &mut WsClient, what: &str) -> (Vec<WsEvent>, WsEvent) {
    let deadline = tokio::time::Instant::now() + CLOSE_BOUND;
    let mut data = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match ws.next_event(left).await {
            Some(event @ (WsEvent::Close(_) | WsEvent::Ended | WsEvent::Error(_))) => {
                return (data, event);
            }
            Some(WsEvent::Ping(_) | WsEvent::Pong(_)) => continue,
            Some(frame) => data.push(frame),
            None => panic!(
                "{what}: the socket was still open {CLOSE_BOUND:?} after the agent side was over \
                 (it read {data:?})"
            ),
        }
    }
}

/// The close the browser must be told: a normal close (1000) with a reason that is fixed text.
fn assert_normal_close(end: &WsEvent, what: &str) {
    assert_close_with_reason(end, STREAM_END_REASON, what);
}

/// The reason of the close after the end of the agent's STREAM: the frontend reconnects on it.
const STREAM_END_REASON: &str = "the agent's connection ended";
/// The reason of the close after the agent reported the SESSION over (VEZHA-147): the frontend
/// does NOT reconnect on it (a shell that exited must not respawn in a loop). Spelled out here
/// (not read from the constant) so that a change of the wire text is a visible test change; the
/// frontend spec pins the same text (`SESSION_ENDED_CLOSE_REASON`).
const SESSION_END_REASON: &str = "the session ended";

/// The close of a session the agent ended: a normal close (1000) with the DISTINCT fixed reason.
fn assert_session_ended_close(end: &WsEvent, what: &str) {
    assert_close_with_reason(end, SESSION_END_REASON, what);
}

fn assert_close_with_reason(end: &WsEvent, expected: &str, what: &str) {
    match end {
        WsEvent::Close(Some((code, reason))) => {
            assert_eq!(*code, 1000, "{what}: a normal close");
            assert_eq!(reason, expected, "{what}: the fixed reason");
        }
        other => panic!("{what}: expected a normal close frame, got {other:?}"),
    }
}

// ---- local tunnels -------------------------------------------------------------------------

struct Local {
    hub: Arc<AgentHub>,
    server: Uuid,
    generation: StreamGeneration,
    agent: mpsc::Receiver<Result<grpc::ServerToAgent, Status>>,
    http: SocketServer,
    relays_ended: Arc<AtomicUsize>,
}

async fn local() -> Local {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (tx, agent) = mpsc::channel(256);
    let registration = hub.register(server, tx).await;
    let relays_ended = Arc::new(AtomicUsize::new(0));
    let http = SocketServer::start(router(RigState {
        server,
        gateway: crate::app_state::test_gateway(&hub, None),
        relays_ended: relays_ended.clone(),
    }))
    .await;
    Local {
        hub,
        server,
        generation: registration.generation,
        agent,
        http,
        relays_ended,
    }
}

impl Local {
    /// A browser of `kind`: connects and waits for the start command; its socket and session id.
    async fn open(&mut self, kind: Kind) -> (WsClient, String) {
        let WsOutcome::Open(ws, _) = ws_connect(self.http.addr(), kind.path(), &[]).await else {
            panic!("{kind:?}: the route refused the handshake");
        };
        let session = loop {
            let message = within("the start command", STEP, self.agent.recv())
                .await
                .expect("the agent stream ended")
                .expect("a status instead of a command");
            if let Some(grpc::server_to_agent::Payload::Command(command)) = message.payload
                && command.command_type == kind.start_command()
            {
                break command.params["session_id"].clone();
            }
        };
        (*ws, session)
    }

    /// One frame of the agent's stream, through the handler the stream loop uses.
    async fn agent_sends(&self, message: grpc::AgentToServer) {
        handle_agent_message(
            &self.hub,
            self.server,
            self.generation,
            message,
            &crate::redis_stub::disabled_cache(),
            &None,
        )
        .await;
    }

    /// The stop commands of every kind the agent has been sent so far: `(type, session)`.
    fn stops(&mut self) -> Vec<(i32, String)> {
        let mut stops = Vec::new();
        while let Ok(Ok(message)) = self.agent.try_recv() {
            if let Some(grpc::server_to_agent::Payload::Command(command)) = message.payload
                && matches!(command.command_type, 9 | 4 | 17)
            {
                stops.push((command.command_type, command.params["session_id"].clone()));
            }
        }
        stops
    }

    /// Waits until the relay of the session has returned (the socket is dropped with it).
    async fn relays_ended(&self, count: usize) {
        within("the relay to return", CLOSE_BOUND, async {
            while self.relays_ended.load(Ordering::SeqCst) < count {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    }

    async fn assert_nothing_left(&self, what: &str) {
        assert_eq!(self.hub.tunnel_count().await, 0, "{what}: registry entry");
        let counts = self.hub.live_session_counts().await;
        assert_eq!(
            (counts.terminals, counts.vnc, counts.docker_exec),
            (0, 0, 0),
            "{what}: live session count"
        );
    }
}

/// (A, local) The agent's stream ends: every kind of tunnel closes at once, with a normal close
/// frame, and the hub holds nothing of it. No stop goes to a stream that is gone.
#[tokio::test]
async fn a_local_tunnel_closes_with_a_normal_close_frame_when_the_agents_stream_ends() {
    for kind in KINDS {
        let mut rig = local().await;
        let (mut ws, _session) = rig.open(kind).await;
        assert_eq!(rig.hub.tunnel_count().await, 1, "{kind:?}");
        assert!(
            rig.hub
                .deregister_if_current(rig.server, rig.generation)
                .await
        );
        let (data, end) = read_until_closed(&mut ws, &format!("{kind:?}")).await;
        assert!(data.is_empty(), "{kind:?}: {data:?}");
        assert_normal_close(&end, &format!("{kind:?}"));
        rig.relays_ended(1).await;
        rig.assert_nothing_left(&format!("{kind:?}")).await;
        assert!(
            rig.stops().is_empty(),
            "{kind:?}: a stop went to a dead stream"
        );
    }
}

/// (A, local) A newer stream replaces the old one: the tunnel of the old stream closes the same
/// way (the replaced agent is told to stop its session by the hub itself, once).
#[tokio::test]
async fn a_local_tunnel_closes_with_a_normal_close_frame_when_a_newer_stream_replaces_the_agent() {
    for kind in KINDS {
        let mut rig = local().await;
        let (mut ws, _session) = rig.open(kind).await;
        let (tx, _newer) = mpsc::channel(8);
        rig.hub.register(rig.server, tx).await;
        let (data, end) = read_until_closed(&mut ws, &format!("{kind:?}")).await;
        assert!(data.is_empty(), "{kind:?}: {data:?}");
        assert_normal_close(&end, &format!("{kind:?}"));
        rig.relays_ended(1).await;
        rig.assert_nothing_left(&format!("{kind:?}")).await;
    }
}

/// (B, local) The exited frame carries a last message ("Failed to start terminal: ..." is what the
/// agent puts there): it is relayed unchanged, then the socket closes. The entry and the count
/// are gone once, and no stop goes to an agent that ended the session itself.
#[tokio::test]
async fn a_local_exited_frame_relays_its_payload_then_closes_the_socket() {
    for kind in KINDS {
        let mut rig = local().await;
        let (mut ws, session) = rig.open(kind).await;
        rig.agent_sends(kind.frame(&session, b"before", DATA)).await;
        let last: &[u8] = b"Failed to start terminal: no such shell\r\n\x00\xff";
        rig.agent_sends(kind.frame(&session, last, EXITED)).await;
        let (data, end) = read_until_closed(&mut ws, &format!("{kind:?}")).await;
        assert_eq!(
            data,
            vec![
                WsEvent::Binary(b"before".to_vec()),
                WsEvent::Binary(last.to_vec())
            ],
            "{kind:?}: the traffic before and the exited frame's payload, nothing else"
        );
        assert_session_ended_close(&end, &format!("{kind:?}"));
        rig.relays_ended(1).await;
        rig.assert_nothing_left(&format!("{kind:?}")).await;
        assert!(
            rig.stops().is_empty(),
            "{kind:?}: the agent ended the session, it is not told to stop it"
        );
    }
}

/// (B, local) The usual exited frame has no payload (the shell's end): no empty message reaches
/// the browser, the socket closes.
#[tokio::test]
async fn a_local_exited_frame_without_payload_closes_the_socket_and_relays_no_empty_message() {
    for kind in KINDS {
        let mut rig = local().await;
        let (mut ws, session) = rig.open(kind).await;
        rig.agent_sends(kind.frame(&session, b"output", DATA)).await;
        rig.agent_sends(kind.frame(&session, b"", EXITED)).await;
        let (data, end) = read_until_closed(&mut ws, &format!("{kind:?}")).await;
        assert_eq!(
            data,
            vec![WsEvent::Binary(b"output".to_vec())],
            "{kind:?}: no empty message"
        );
        assert_session_ended_close(&end, &format!("{kind:?}"));
        rig.relays_ended(1).await;
        rig.assert_nothing_left(&format!("{kind:?}")).await;
    }
}

/// An exited frame ends only the session it names, and only for the agent that owns it: another
/// agent's frame, or one for a session nobody opened, closes nothing.
#[tokio::test]
async fn an_exited_frame_of_another_agent_or_for_an_unknown_session_closes_nothing() {
    let mut rig = local().await;
    let (mut ws, session) = rig.open(Kind::Terminal).await;
    let other = Uuid::new_v4();
    let (tx, _other_rx) = mpsc::channel(8);
    let other_generation = rig.hub.register(other, tx).await.generation;
    for (from, named) in [(other, session.as_str()), (rig.server, "no-such-session")] {
        let generation = if from == other {
            other_generation
        } else {
            rig.generation
        };
        handle_agent_message(
            &rig.hub,
            from,
            generation,
            Kind::Terminal.frame(named, b"", EXITED),
            &crate::redis_stub::disabled_cache(),
            &None,
        )
        .await;
    }
    rig.agent_sends(Kind::Terminal.frame(&session, b"marker", DATA))
        .await;
    assert_eq!(
        ws.expect_data("the marker", STEP).await,
        WsEvent::Binary(b"marker".to_vec())
    );
    assert_eq!(rig.hub.tunnel_count().await, 1);
}

/// Valid traffic is unchanged: a VNC `Error` notice (the agent keeps the session after it), an
/// empty `Started` of either kind and a data frame are relayed as before and close nothing.
#[tokio::test]
async fn local_frames_that_are_traffic_are_relayed_byte_for_byte_and_close_nothing() {
    let mut rig = local().await;
    let (mut vnc_ws, vnc_session) = rig.open(Kind::Vnc).await;
    let (mut term_ws, term_session) = rig.open(Kind::Terminal).await;
    rig.agent_sends(Kind::Vnc.frame(&vnc_session, b"Capture error: x", VNC_ERROR))
        .await;
    rig.agent_sends(Kind::Vnc.frame(&vnc_session, &[0xff, 0xd8, 0x00], DATA))
        .await;
    rig.agent_sends(Kind::Terminal.frame(&term_session, b"", STARTED))
        .await;
    rig.agent_sends(Kind::Terminal.frame(&term_session, &[0, 1, 2, 255], DATA))
        .await;
    for expected in [b"Capture error: x".to_vec(), vec![0xff, 0xd8, 0x00]] {
        assert_eq!(
            vnc_ws.expect_data("vnc traffic", STEP).await,
            WsEvent::Binary(expected)
        );
    }
    for expected in [Vec::new(), vec![0, 1, 2, 255]] {
        assert_eq!(
            term_ws.expect_data("terminal traffic", STEP).await,
            WsEvent::Binary(expected)
        );
    }
    assert_eq!(rig.hub.tunnel_count().await, 2);
}

/// The browser's own close is unchanged: the server drops the connection without a close frame of
/// its own, the agent is told to stop the session once, and nothing is left in the hub.
#[tokio::test]
async fn a_local_user_close_is_unchanged_one_stop_to_the_agent_and_no_close_frame() {
    for kind in KINDS {
        let mut rig = local().await;
        let (mut ws, session) = rig.open(kind).await;
        ws.send_close(1000, "bye").await;
        let end = ws.expect_end("the server's side of the close", STEP).await;
        assert!(
            matches!(end, WsEvent::Ended | WsEvent::Error(_)),
            "{kind:?}: {end:?}"
        );
        rig.relays_ended(1).await;
        rig.assert_nothing_left(&format!("{kind:?}")).await;
        assert_eq!(
            rig.stops(),
            vec![(kind.stop_command(), session)],
            "{kind:?}: one stop"
        );
    }
}

// ---- tunnels relayed over NATS --------------------------------------------------------------

/// The browser node (no agent in its hub, NATS on the stub) and the node that holds the agent's
/// stream (a second hub with the relay subscriptions), on one stub.
struct Relayed {
    gateway: Arc<dyn vezha_application::AgentGateway>,
    browser_hub: Arc<AgentHub>,
    ingress: IngressNode,
    agent: Agent,
    server: Uuid,
    stub: NatsStub,
    http: SocketServer,
    relays_ended: Arc<AtomicUsize>,
}

async fn relayed() -> Relayed {
    let stub = NatsStub::start().await;
    let server = Uuid::new_v4();
    let ingress = IngressNode::start(stub.url()).await;
    let agent = ingress.connect_agent(server).await;
    let relay = format!("vezha.tunnel.{server}.>");
    within("the ingress relay of the agent", STEP, async {
        while !stub.subscriptions().contains(&relay) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let browser_hub = AgentHub::new();
    let relays_ended = Arc::new(AtomicUsize::new(0));
    let gateway = crate::app_state::test_gateway(
        &browser_hub,
        Some(crate::nats_stub::connect_bus(&stub.url()).await),
    );
    let http = SocketServer::start(router(RigState {
        server,
        gateway: gateway.clone(),
        relays_ended: relays_ended.clone(),
    }))
    .await;
    Relayed {
        gateway,
        browser_hub,
        ingress,
        agent,
        server,
        stub,
        http,
        relays_ended,
    }
}

impl Relayed {
    /// A browser of `kind`; its socket and the session id of its start message on NATS. The
    /// agent got the start command through the ingress node's relay.
    async fn open(&mut self, kind: Kind) -> (WsClient, String) {
        let WsOutcome::Open(ws, _) = ws_connect(self.http.addr(), kind.path(), &[]).await else {
            panic!("{kind:?}: the route refused the handshake");
        };
        let prefix = format!("vezha.tunnel.{}.to-agent.", self.server);
        let suffix = format!(".{}", kind.nats_start_kind());
        let start = within("the start message on NATS", STEP, async {
            loop {
                if let Some(p) = self
                    .stub
                    .published_on(&prefix)
                    .into_iter()
                    .find(|p| p.subject.ends_with(&suffix))
                {
                    return p;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        let session = start.subject[prefix.len()..]
            .strip_suffix(&suffix)
            .expect("the session in the subject")
            .to_string();
        self.agent.wait_command(kind.start_command()).await;
        (*ws, session)
    }

    async fn agent_sends(&self, message: grpc::AgentToServer) {
        self.ingress.message(&self.agent, message).await;
    }

    /// Everything on `vezha.tunnel-out.<session>.` the agent's node published, as
    /// `(kind token, payload)` in order.
    fn out_of(&self, session: &str) -> Vec<(String, Vec<u8>)> {
        let prefix = format!("vezha.tunnel-out.{session}.");
        self.stub
            .published_on(&prefix)
            .into_iter()
            .map(|p| {
                let rest = &p.subject[prefix.len()..];
                (rest.split('.').next().unwrap_or("").to_string(), p.payload)
            })
            .collect()
    }

    async fn relays_ended(&self, count: usize) {
        within("the relay to return", CLOSE_BOUND, async {
            while self.relays_ended.load(Ordering::SeqCst) < count {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    }

    /// The live session count of the browser node is back to 0 (its guard dropped once with the
    /// relay) and the agent's node forgot the session.
    async fn assert_released(&self, what: &str) {
        // (the relay counts the sessions it opened since O5c: the gateway's sum is what the dashboard shows)
        let counts = self.gateway.live_session_counts(None).await;
        assert_eq!(
            (counts.terminals, counts.vnc, counts.docker_exec),
            (0, 0, 0),
            "{what}: live session count of the browser node"
        );
        assert_eq!(self.browser_hub.tunnel_count().await, 0, "{what}");
        assert_eq!(
            self.ingress.hub.nats_session_count().await,
            0,
            "{what}: the record of the relayed session"
        );
    }
}

/// (A, relayed) The agent's stream ends on the other node: the browser node's socket closes with a
/// normal close frame (VEZHA-240 did the NATS part; pinned here for the three relays).
#[tokio::test]
async fn a_relayed_tunnel_closes_with_a_normal_close_frame_when_the_agents_stream_ends() {
    for kind in KINDS {
        let mut rig = relayed().await;
        let (mut ws, session) = rig.open(kind).await;
        rig.agent_sends(kind.frame(&session, b"alive", DATA)).await;
        rig.ingress.end_agent(&rig.agent).await;
        let (data, end) = read_until_closed(&mut ws, &format!("{kind:?}")).await;
        assert_eq!(data, vec![WsEvent::Binary(b"alive".to_vec())], "{kind:?}");
        assert_normal_close(&end, &format!("{kind:?}"));
        rig.relays_ended(1).await;
        rig.assert_released(&format!("{kind:?}")).await;
    }
}

/// (B, relayed) The exited frame arrives at the node that holds the agent: its payload is relayed
/// over NATS, then the browser node is told the session is over, and the socket closes.
#[tokio::test]
async fn a_relayed_exited_frame_relays_its_payload_then_closes_the_socket() {
    for kind in KINDS {
        let mut rig = relayed().await;
        let (mut ws, session) = rig.open(kind).await;
        rig.agent_sends(kind.frame(&session, b"before", DATA)).await;
        let last: &[u8] = b"Failed to start terminal: no such shell\r\n\x00\xff";
        rig.agent_sends(kind.frame(&session, last, EXITED)).await;
        let (data, end) = read_until_closed(&mut ws, &format!("{kind:?}")).await;
        assert_eq!(
            data,
            vec![
                WsEvent::Binary(b"before".to_vec()),
                WsEvent::Binary(last.to_vec())
            ],
            "{kind:?}"
        );
        assert_session_ended_close(&end, &format!("{kind:?}"));
        rig.relays_ended(1).await;
        rig.assert_released(&format!("{kind:?}")).await;
    }
}

/// (B, relayed) No payload: nothing is published for the frame but the end of the session.
#[tokio::test]
async fn a_relayed_exited_frame_without_payload_publishes_no_empty_message_and_closes_the_socket() {
    for kind in KINDS {
        let mut rig = relayed().await;
        let (mut ws, session) = rig.open(kind).await;
        rig.agent_sends(kind.frame(&session, b"output", DATA)).await;
        rig.agent_sends(kind.frame(&session, b"", EXITED)).await;
        let (data, end) = read_until_closed(&mut ws, &format!("{kind:?}")).await;
        assert_eq!(data, vec![WsEvent::Binary(b"output".to_vec())], "{kind:?}");
        assert_session_ended_close(&end, &format!("{kind:?}"));
        rig.relays_ended(1).await;
        rig.assert_released(&format!("{kind:?}")).await;
        let out = rig.out_of(&session);
        assert_eq!(
            out.iter()
                .filter(|(token, payload)| token != "ended" && payload.is_empty())
                .count(),
            0,
            "{kind:?}: an empty message was published: {out:?}"
        );
    }
}

/// A frame of another agent naming a relayed session ends nothing (the owner gate of the record).
#[tokio::test]
async fn an_exited_frame_of_another_agent_does_not_close_a_relayed_tunnel() {
    let mut rig = relayed().await;
    let (mut ws, session) = rig.open(Kind::Terminal).await;
    let other = rig.ingress.connect_agent(Uuid::new_v4()).await;
    rig.ingress
        .message(&other, Kind::Terminal.frame(&session, b"", EXITED))
        .await;
    rig.agent_sends(Kind::Terminal.frame(&session, b"marker", DATA))
        .await;
    assert_eq!(
        ws.expect_data("the marker", STEP).await,
        WsEvent::Binary(b"marker".to_vec())
    );
    assert_eq!(rig.ingress.hub.nats_session_count().await, 1);
}

// ---- QA additions (VEZHA-147 QA): the races, the storm and the repeats --------------------------

/// The agent's exited frame and the user's close arrive at once (either may win): the relay
/// returns once, the registry entry and the count are gone, nothing panics, and the agent is
/// told AT MOST one stop: one when the user's close won (the agent did not end the session
/// before it), none when the exited frame won (the agent ended the session itself). Never two.
#[tokio::test]
async fn an_exited_frame_racing_the_users_close_leaves_nothing_and_sends_at_most_one_stop() {
    for kind in KINDS {
        let mut rig = local().await;
        for round in 1..=15usize {
            let (mut ws, session) = rig.open(kind).await;
            let frame = kind.frame(&session, b"bye", EXITED);
            let _ = tokio::join!(ws.send_close(1000, "bye"), rig.agent_sends(frame));
            let _ = read_until_closed(&mut ws, &format!("{kind:?} round {round}")).await;
            rig.relays_ended(round).await;
            rig.assert_nothing_left(&format!("{kind:?} round {round}"))
                .await;
            let stops = rig.stops();
            assert!(
                stops.is_empty() || stops == vec![(kind.stop_command(), session.clone())],
                "{kind:?} round {round}: at most one stop, for this session: {stops:?}"
            );
        }
    }
}

/// A storm of exited frames (every one twice, all at once) for terminals and docker execs ends
/// exactly those sessions: the live counts go 8/8/8 -> 0/8/0 (never negative, the VNC sessions of
/// the same agent untouched and still relaying), then the VNC sessions end one by one -> 0/0/0.
/// No stop goes to the agent that ended the sessions itself.
#[tokio::test]
async fn a_storm_of_exited_frames_releases_every_session_once_and_touches_no_other_kind() {
    let mut rig = local().await;
    let mut open: Vec<(Kind, WsClient, String)> = Vec::new();
    for kind in KINDS {
        for _ in 0..8 {
            let (ws, session) = rig.open(kind).await;
            open.push((kind, ws, session));
        }
    }
    let counts = rig.hub.live_session_counts().await;
    assert_eq!(
        (counts.terminals, counts.vnc, counts.docker_exec),
        (8, 8, 8)
    );

    let mut storm = tokio::task::JoinSet::new();
    for (kind, _, session) in open.iter().filter(|(kind, _, _)| !kind.is_vnc()) {
        for _ in 0..2 {
            let hub = rig.hub.clone();
            let (server, generation) = (rig.server, rig.generation);
            let frame = kind.frame(session, b"", EXITED);
            storm.spawn(async move {
                handle_agent_message(
                    &hub,
                    server,
                    generation,
                    frame,
                    &crate::redis_stub::disabled_cache(),
                    &None,
                )
                .await;
            });
        }
    }
    while storm.join_next().await.is_some() {}
    for (kind, ws, _) in open.iter_mut().filter(|(kind, _, _)| !kind.is_vnc()) {
        let (data, end) = read_until_closed(ws, &format!("{kind:?} of the storm")).await;
        assert!(data.is_empty(), "{kind:?}: {data:?}");
        assert_session_ended_close(&end, &format!("{kind:?} of the storm"));
    }
    rig.relays_ended(16).await;
    let counts = rig.hub.live_session_counts().await;
    assert_eq!(
        (counts.terminals, counts.vnc, counts.docker_exec),
        (0, 8, 0),
        "only the terminals and the docker execs were released, once each"
    );
    assert_eq!(rig.hub.tunnel_count().await, 8);
    // the VNC sessions are alive: a frame still reaches each of them
    for (kind, ws, session) in open.iter_mut().filter(|(kind, _, _)| kind.is_vnc()) {
        rig.agent_sends(kind.frame(session, b"still", DATA)).await;
        assert_eq!(
            ws.expect_data("a VNC frame after the storm", STEP).await,
            WsEvent::Binary(b"still".to_vec())
        );
    }
    for (kind, ws, session) in open.iter_mut().filter(|(kind, _, _)| kind.is_vnc()) {
        rig.agent_sends(kind.frame(session, b"", EXITED)).await;
        let (_, end) = read_until_closed(ws, "a VNC session after the storm").await;
        assert_session_ended_close(&end, "a VNC session after the storm");
    }
    rig.relays_ended(24).await;
    rig.assert_nothing_left("after the storm").await;
    assert!(rig.stops().is_empty(), "the agent ended all of them itself");
}

/// A repeated exited frame of a relayed session (and a data frame after the end) changes
/// nothing: the browser's socket closes once, ONE `closed` message is published, the late frame
/// is not published, and the agent's node and the browser's node hold nothing.
#[tokio::test]
async fn a_repeated_exited_frame_of_a_relayed_session_publishes_one_ended_message_and_leaves_nothing()
 {
    for kind in KINDS {
        let mut rig = relayed().await;
        let (mut ws, session) = rig.open(kind).await;
        rig.agent_sends(kind.frame(&session, b"", EXITED)).await;
        rig.agent_sends(kind.frame(&session, b"", EXITED)).await;
        rig.agent_sends(kind.frame(&session, b"late", DATA)).await;
        let (data, end) = read_until_closed(&mut ws, &format!("{kind:?}")).await;
        assert!(data.is_empty(), "{kind:?}: {data:?}");
        assert_session_ended_close(&end, &format!("{kind:?}"));
        rig.relays_ended(1).await;
        rig.assert_released(&format!("{kind:?}")).await;
        // the ended message goes out from a task of the hub: let the batches finish
        within("the closed batches to finish", STEP, async {
            while rig.ingress.hub.closed_batches_in_flight() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        let out = rig.out_of(&session);
        assert_eq!(
            out.iter().filter(|(token, _)| token == "ended").count(),
            1,
            "{kind:?}: one ended message: {out:?}"
        );
        assert_eq!(
            out.iter().filter(|(token, _)| token == "closed").count(),
            0,
            "{kind:?}: a session the agent ended is not a closed stream: {out:?}"
        );
        assert!(
            out.iter().all(|(_, payload)| payload != b"late"),
            "{kind:?}: a frame after the end was published: {out:?}"
        );
    }
}

// ---- TL decision (VEZHA-147): the two ends carry distinct reasons --------------------------------

/// A session that ends (the shell exited) and a stream that ends (the agent restarted) tell the
/// browser DIFFERENT fixed reasons, on both paths, for the same kind of tunnel: the frontend
/// reconnects after the second and not after the first. (The paths themselves are pinned above;
/// this is the pair side by side, and the wire text the frontend matches.)
#[tokio::test]
async fn a_session_end_and_a_stream_end_close_with_distinct_reasons_on_the_local_and_the_nats_path()
{
    assert_ne!(SESSION_END_REASON, STREAM_END_REASON);
    assert_eq!(SESSION_ENDED_CLOSE_REASON, SESSION_END_REASON);
    for kind in KINDS {
        // local: the same tunnel kind, once ended by the agent's exit, once by its stream
        let mut rig = local().await;
        let (mut by_exit, session) = rig.open(kind).await;
        rig.agent_sends(kind.frame(&session, b"", EXITED)).await;
        let (_, exit_end) = read_until_closed(&mut by_exit, &format!("{kind:?} local exit")).await;
        let (mut by_stream, _) = rig.open(kind).await;
        assert!(
            rig.hub
                .deregister_if_current(rig.server, rig.generation)
                .await
        );
        let (_, stream_end) =
            read_until_closed(&mut by_stream, &format!("{kind:?} local stream")).await;
        assert_session_ended_close(&exit_end, &format!("{kind:?} local exit"));
        assert_normal_close(&stream_end, &format!("{kind:?} local stream"));

        // relayed: the node of the agent publishes `ended` for the exit and `closed` for the stream
        // (one rig each: the `open` of a rig finds the first start message of its kind)
        let mut rig = relayed().await;
        let (mut by_exit, session_a) = rig.open(kind).await;
        rig.agent_sends(kind.frame(&session_a, b"", EXITED)).await;
        let (_, exit_end) =
            read_until_closed(&mut by_exit, &format!("{kind:?} relayed exit")).await;
        assert_session_ended_close(&exit_end, &format!("{kind:?} relayed exit"));
        let mut rig_b = relayed().await;
        let (mut by_stream, session_b) = rig_b.open(kind).await;
        rig_b.ingress.end_agent(&rig_b.agent).await;
        let (_, stream_end) =
            read_until_closed(&mut by_stream, &format!("{kind:?} relayed stream")).await;
        assert_normal_close(&stream_end, &format!("{kind:?} relayed stream"));
        for r in [&rig, &rig_b] {
            within("the end messages to be published", STEP, async {
                while r.ingress.hub.closed_batches_in_flight() > 0 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await;
        }
        let tokens = |r: &Relayed, session: &str| -> Vec<String> {
            r.out_of(session)
                .into_iter()
                .map(|(token, _)| token)
                .collect()
        };
        assert_eq!(
            tokens(&rig, &session_a),
            vec!["ended".to_string()],
            "{kind:?}"
        );
        assert_eq!(
            tokens(&rig_b, &session_b),
            vec!["closed".to_string()],
            "{kind:?}"
        );
    }
}

/// The browser node honours an `ended` message like a `closed` one: only with the owner token of
/// the session's server. Without an owner, or with another server's, it closes nothing; a node of
/// the previous version has no such kind and treats it as an (empty) payload frame, which this
/// node's verdict for an unknown kind (`Payload`) shows is how it is told apart.
#[test]
fn an_ended_message_needs_the_sessions_owner_like_a_closed_one() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let session = "s-147";
    let classify = |subject: String| hub.classify_tunnel_out(&subject, session, server, 0);
    assert_eq!(
        classify(format!("vezha.tunnel-out.{session}.ended.{server}")),
        TunnelOutVerdict::Ended
    );
    assert_eq!(
        classify(format!("vezha.tunnel-out.{session}.closed.{server}")),
        TunnelOutVerdict::Closed
    );
    assert_eq!(
        classify(format!("vezha.tunnel-out.{session}.ended")),
        TunnelOutVerdict::Refused,
        "no owner: ignored"
    );
    assert_eq!(
        classify(format!(
            "vezha.tunnel-out.{session}.ended.{}",
            Uuid::new_v4()
        )),
        TunnelOutVerdict::Refused,
        "another server's"
    );
    assert_eq!(
        classify(format!("vezha.tunnel-out.{session}.terminal.{server}")),
        TunnelOutVerdict::Payload
    );
}
