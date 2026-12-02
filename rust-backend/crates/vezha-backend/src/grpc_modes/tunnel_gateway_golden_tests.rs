//! VEZHA-36 O5c: the GOLDEN of the browser tunnels (terminal, VNC, docker exec), recorded FIRST against the code of before O5c (the
//! `run_*_local` / `run_tunnel_via_nats` / `run_terminal_*` functions of `http/ws.rs` and `http/ws_terminal.rs`, the hub's `track_remote_session`),
//! and run unchanged against the tunnels behind the `AgentGateway` port after it. The file `tunnel_gateway_golden.txt` next to this one is that
//! recording; a row that differs is a change of behaviour of the tunnels.
//!
//! The REAL session functions of the browser node behind a REAL loopback listener and a REAL WebSocket client (the PG2c-1 method; no
//! database: the audit context of the terminal has no pool). The local shape is a real hub with a stub agent stream that records what the hub
//! sent it; the relayed shape is a hub with no agent and a recording bus (the in-memory bus of `vezha-application` behind a decorator that
//! logs every subscribe and publish in order and can refuse one), with the agent's node played by the test (it publishes on
//! `vezha.tunnel-out.*`). What each row says is what the OTHER end saw, never a log line of the code under test.
//!
//! Rows are `<section>: <scenario> => <what happened>`. Sections: `local`, `relay` (fast, deterministic), `resub` (a subscription that ends is
//! taken again), `silence` (real time, about 31 s: the 25 s watchdog), `lost` (real time, about 9 s: the re-subscribe gives up),
//! `refused-start` (real time, about 3 minutes, `#[ignore]`: F-10 of the O5a QA, a start the ingress node never acted on).
//!
//! Recording: `VEZHA_TUNNEL_GOLDEN_OUT=<directory> cargo test ... tunnel_gateway_golden` writes `<directory>/<section>.txt` per section instead of
//! comparing; the committed file is the concatenation. Not set in CI.
//!
//! The SHIM at the top of the file is the only code that differs between the two trees (the entry points of the sessions and the dashboard
//! count); the scenarios, the rig and the rows are the same text.
//!
//! Rows that are EXPECTED to differ after O5c are tagged `DIFF-OLD` in the file and their new text is written in the test (`EXPECTED_DIFFERENCES`).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::Router;
use axum::extract::State;
use axum::extract::ws::{WebSocket, WebSocketUpgrade};
use axum::response::Response;
use axum::routing::get;
use bytes::Bytes;
use vezha_application::testing::InMemoryBus;
use vezha_application::{BusError, EventBus, Subject, SubjectPattern, Subscription};

use super::*;
use crate::socket_harness::{STEP, SocketServer, WsClient, WsEvent, WsOutcome, within, ws_connect};

const GOLDEN: &str = include_str!("tunnel_gateway_golden.txt");

// ---------------------------------------------------------------------------------------------------------------- the shim

/// What the routes of the rigs need.
#[derive(Clone)]
struct RigState {
    server: Uuid,
    gateway: Arc<dyn vezha_application::AgentGateway>,
    ended: Arc<AtomicUsize>,
}

/// SHIM: the three entry points of the browser sessions. The only lines that differ between the tree of before O5c and the tree after.
async fn session_terminal(state: RigState, socket: WebSocket, audit: &mut crate::TerminalAuditCtx) {
    crate::run_terminal_session_with_audit(state.gateway, state.server, socket, audit).await;
}

async fn session_vnc(state: RigState, socket: WebSocket) {
    crate::run_tunnel_session(
        state.gateway,
        state.server,
        socket,
        vezha_application::TunnelKind::Vnc,
    )
    .await;
}

async fn session_docker(state: RigState, socket: WebSocket) {
    crate::run_docker_exec_session(state.gateway, state.server, "c0ffee".to_string(), socket).await;
}

/// SHIM: what the dashboard counts (terminals, vnc, docker exec) for every server of this node.
async fn dashboard_counts(state: &RigState) -> (i64, i64, i64) {
    let counts = state.gateway.live_session_counts(None).await;
    (counts.terminals, counts.vnc, counts.docker_exec)
}

// ---------------------------------------------------------------------------------------------------------------- the rig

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
        let ended = state.ended.clone();
        session_terminal(state, socket, &mut audit).await;
        ended.fetch_add(1, AtomicOrdering::SeqCst);
    })
}

async fn vnc(State(state): State<RigState>, ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(move |socket| async move {
        let ended = state.ended.clone();
        session_vnc(state, socket).await;
        ended.fetch_add(1, AtomicOrdering::SeqCst);
    })
}

async fn docker(State(state): State<RigState>, ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(move |socket| async move {
        let ended = state.ended.clone();
        session_docker(state, socket).await;
        ended.fetch_add(1, AtomicOrdering::SeqCst);
    })
}

fn router(state: RigState) -> Router {
    Router::new()
        .route("/terminal", get(terminal))
        .route("/vnc", get(vnc))
        .route("/docker", get(docker))
        .with_state(state)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum K {
    Terminal,
    Vnc,
    Docker,
}

const KINDS: [K; 3] = [K::Terminal, K::Vnc, K::Docker];

impl K {
    fn name(self) -> &'static str {
        match self {
            K::Terminal => "terminal",
            K::Vnc => "vnc",
            K::Docker => "docker",
        }
    }
    fn path(self) -> &'static str {
        match self {
            K::Terminal => "/terminal",
            K::Vnc => "/vnc",
            K::Docker => "/docker",
        }
    }
    fn start_command(self) -> i32 {
        match self {
            K::Terminal => 8,
            K::Vnc => 3,
            K::Docker => 16,
        }
    }
    fn start_word(self) -> &'static str {
        match self {
            K::Terminal => "start-terminal",
            K::Vnc => "start-vnc",
            K::Docker => "start-docker-exec",
        }
    }
    /// One frame of the agent for `session`, in the message the kind uses.
    fn frame(self, session: &str, data: &[u8], action: i32) -> grpc::AgentToServer {
        let payload = if self == K::Vnc {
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

fn esc(bytes: &[u8]) -> String {
    format!("{:?}", String::from_utf8_lossy(bytes))
}

fn ws_event_row(event: &WsEvent) -> String {
    match event {
        WsEvent::Binary(b) => format!("bin {}", esc(b)),
        WsEvent::Text(t) => format!("text {t:?}"),
        WsEvent::Close(Some((code, reason))) => format!("close {code} {reason:?}"),
        WsEvent::Close(None) => "close (no body)".to_string(),
        // (a socket the server drops without a close frame reads as the end of the stream or as a protocol error, whichever the client
        // library meets first: the same fact, one row)
        WsEvent::Ended | WsEvent::Error(_) => "ended (no close frame)".to_string(),
        WsEvent::Ping(_) => "ping".to_string(),
        WsEvent::Pong(_) => "pong".to_string(),
    }
}

/// The browser's socket until it is over: the data frames it read, then the end (pings and pongs dropped).
async fn read_to_end(ws: &mut WsClient, limit: Duration) -> (Vec<String>, String) {
    let deadline = tokio::time::Instant::now() + limit;
    let mut data = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match ws.next_event(left).await {
            Some(event @ (WsEvent::Close(_) | WsEvent::Ended | WsEvent::Error(_))) => {
                return (data, ws_event_row(&event));
            }
            Some(WsEvent::Ping(_) | WsEvent::Pong(_)) => continue,
            Some(frame) => data.push(ws_event_row(&frame)),
            None => panic!(
                "the socket was still open {limit:?} after it should have ended (read {data:?})"
            ),
        }
    }
}

async fn read_data(ws: &mut WsClient, count: usize) -> Vec<String> {
    let mut out = Vec::new();
    for _ in 0..count {
        out.push(ws_event_row(
            &ws.expect_data("a frame of the agent", STEP).await,
        ));
    }
    out
}

fn resize_json(pad: usize) -> String {
    format!(
        "{{\"action\":\"resize\",\"cols\":80,\"rows\":24,\"pad\":\"{}\"}}",
        "x".repeat(pad)
    )
}

/// The browser's input of the scenario `in`: every kind of message, ending with the marker the other end waits for.
async fn send_input(ws: &mut WsClient, kind: K) {
    ws.send_binary(b"ls -la\r").await;
    ws.send_binary(resize_json(0).as_bytes()).await;
    ws.send_text(&resize_json(0)).await;
    ws.send_text("plain text").await;
    ws.send_text("{\"action\":\"nope\"}").await;
    ws.send_ping(b"p").await;
    ws.send_binary(&[0, 255, 1]).await;
    ws.send_binary(b"{\"action\":\"nope\"}").await;
    if kind == K::Vnc {
        ws.send_binary(b"{\"action\":\"resize\"}").await;
    }
    ws.send_binary(b"END").await;
}

// ---------------------------------------------------------------------------------------------------------------- the local shape

struct LocalRig {
    hub: Arc<AgentHub>,
    server: Uuid,
    generation: StreamGeneration,
    agent: mpsc::Receiver<Result<grpc::ServerToAgent, Status>>,
    http: SocketServer,
    state: RigState,
}

async fn local() -> LocalRig {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (tx, agent) = mpsc::channel(256);
    let registration = hub.register(server, tx).await;
    let state = RigState {
        server,
        gateway: crate::app_state::test_gateway(&hub, None),
        ended: Arc::new(AtomicUsize::new(0)),
    };
    let http = SocketServer::start(router(state.clone())).await;
    LocalRig {
        hub,
        server,
        generation: registration.generation,
        agent,
        http,
        state,
    }
}

/// What the agent's stream was sent, as one row: the commands with their parameters (the session id masked), the terminal and VNC frames.
fn agent_row(message: grpc::ServerToAgent, session: &str) -> String {
    match message.payload {
        Some(grpc::server_to_agent::Payload::Command(c)) => {
            let params: BTreeMap<_, _> = c
                .params
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        if v == session {
                            "<S>".to_string()
                        } else {
                            v.clone()
                        },
                    )
                })
                .collect();
            format!("cmd {} {params:?}", c.command_type)
        }
        Some(grpc::server_to_agent::Payload::TerminalData(t)) => {
            format!(
                "term action={} session={} {}",
                t.action,
                t.session_id == session,
                esc(&t.data)
            )
        }
        Some(grpc::server_to_agent::Payload::VncData(v)) => {
            format!(
                "vnc action={} session={} {}",
                v.action,
                v.session_id == session,
                esc(&v.data)
            )
        }
        _ => "other".to_string(),
    }
}

impl LocalRig {
    /// A browser of `kind`: connects, waits for the start command. The session id, the socket, and the row of the start: the command the agent
    /// received and what the hub's registry held at that moment (the tunnel is recorded BEFORE the start is sent: VEZHA-199, O-3 of the O5a QA).
    async fn open(&mut self, kind: K) -> (WsClient, String, String) {
        let WsOutcome::Open(ws, _) = ws_connect(self.http.addr(), kind.path(), &[]).await else {
            panic!("{kind:?}: the route refused the handshake");
        };
        loop {
            let message = within("the start command", STEP, self.agent.recv())
                .await
                .expect("the agent stream ended")
                .expect("a status instead of a command");
            if let Some(grpc::server_to_agent::Payload::Command(command)) = &message.payload
                && command.command_type == kind.start_command()
            {
                let session = command.params["session_id"].clone();
                let registry = self.hub.tunnel_count().await;
                let row = format!(
                    "{} registry_at_start={registry}",
                    agent_row(message, &session)
                );
                return (*ws, session, row);
            }
        }
    }

    /// What the agent was sent until the marker `END`, one row each, the marker's own row last.
    async fn agent_until_marker(&mut self, session: &str) -> Vec<String> {
        let mut rows = Vec::new();
        loop {
            let message = within("a message for the agent", STEP, self.agent.recv())
                .await
                .expect("the agent stream ended")
                .expect("a status instead of a command");
            let row = agent_row(message, session);
            let marker = row.ends_with("\"END\"");
            rows.push(row);
            if marker {
                return rows;
            }
        }
    }

    /// The commands the agent has been sent so far that are a stop, as `(type, session is ours)`.
    fn stops(&mut self, session: &str) -> Vec<String> {
        let mut stops = Vec::new();
        while let Ok(Ok(message)) = self.agent.try_recv() {
            if let Some(grpc::server_to_agent::Payload::Command(command)) = &message.payload
                && matches!(command.command_type, 9 | 4 | 17)
            {
                stops.push(format!(
                    "stop {} session={}",
                    command.command_type,
                    command.params.get("session_id").map(String::as_str) == Some(session)
                ));
            }
        }
        stops
    }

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

    async fn relay_returned(&self, count: usize) {
        within(
            "the session function to return",
            Duration::from_secs(10),
            async {
                while self.state.ended.load(AtomicOrdering::SeqCst) < count {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            },
        )
        .await;
    }

    async fn left(&self) -> String {
        format!(
            "registry={} counts={:?}",
            self.hub.tunnel_count().await,
            dashboard_counts(&self.state).await
        )
    }
}

async fn local_rows() -> Vec<String> {
    let mut rows = Vec::new();
    for kind in KINDS {
        let k = kind.name();
        // open, the frames both ways, the browser's close
        let mut rig = local().await;
        let (mut ws, session, start) = rig.open(kind).await;
        rows.push(format!("local: {k} open => {start}"));
        rows.push(format!(
            "local: {k} counts while open => {:?}",
            dashboard_counts(&rig.state).await
        ));
        send_input(&mut ws, kind).await;
        for row in rig.agent_until_marker(&session).await {
            rows.push(format!("local: {k} in => {row}"));
        }
        for (data, action) in [(&b"out-1"[..], 1), (&[0u8, 255][..], 1), (&b"out-3"[..], 1)] {
            rig.agent_sends(kind.frame(&session, data, action)).await;
        }
        rows.push(format!(
            "local: {k} out => {:?}",
            read_data(&mut ws, 3).await
        ));
        // a frame of another session, and one of another agent, are not delivered; the next one of ours is
        rig.agent_sends(kind.frame("no-such-session", b"stray", 1))
            .await;
        rig.agent_sends(kind.frame(&session, b"after-stray", 1))
            .await;
        rows.push(format!(
            "local: {k} stray frame => {:?}",
            read_data(&mut ws, 1).await
        ));
        ws.send_close(1000, "bye").await;
        let end = ws.expect_end("the server's side of the close", STEP).await;
        rig.relay_returned(1).await;
        rows.push(format!(
            "local: {k} browser close => {} stops={:?} left {}",
            ws_event_row(&end),
            rig.stops(&session),
            rig.left().await
        ));

        // the agent's stream ends
        let mut rig = local().await;
        let (mut ws, session, _) = rig.open(kind).await;
        rig.agent_sends(kind.frame(&session, b"queued", 1)).await;
        assert!(
            rig.hub
                .deregister_if_current(rig.server, rig.generation)
                .await
        );
        let (data, end) = read_to_end(&mut ws, Duration::from_secs(5)).await;
        rig.relay_returned(1).await;
        rows.push(format!(
            "local: {k} stream ends => {data:?} {end} stops={:?} left {}",
            rig.stops(&session),
            rig.left().await
        ));

        // a newer stream replaces the agent's
        let mut rig = local().await;
        let (mut ws, session, _) = rig.open(kind).await;
        let (tx, _newer) = mpsc::channel(8);
        rig.hub.register(rig.server, tx).await;
        let (data, end) = read_to_end(&mut ws, Duration::from_secs(5)).await;
        rig.relay_returned(1).await;
        rows.push(format!(
            "local: {k} stream replaced => {data:?} {end} left {}",
            rig.left().await
        ));
        let _ = session;

        // the agent ends the session (exited / stopped) with a last payload
        let mut rig = local().await;
        let (mut ws, session, _) = rig.open(kind).await;
        rig.agent_sends(kind.frame(&session, b"last words", 4))
            .await;
        let (data, end) = read_to_end(&mut ws, Duration::from_secs(5)).await;
        rig.relay_returned(1).await;
        rows.push(format!(
            "local: {k} session ended by the agent => {data:?} {end} stops={:?} left {}",
            rig.stops(&session),
            rig.left().await
        ));

        // the oversized frames: a data frame over the limit ends the session, a resize-shaped one is ignored
        let mut rig = local().await;
        let (mut ws, session, _) = rig.open(kind).await;
        if kind != K::Vnc {
            ws.send_text(&resize_json(vezha_application::TUNNEL_FRAME_MAX_BYTES))
                .await;
        }
        ws.send_binary(b"END").await;
        let seen = rig.agent_until_marker(&session).await;
        rows.push(format!("local: {k} oversized resize text => {seen:?}"));
        ws.send_binary(&vec![7u8; vezha_application::TUNNEL_FRAME_MAX_BYTES + 1])
            .await;
        let (data, end) = read_to_end(&mut ws, Duration::from_secs(10)).await;
        rig.relay_returned(1).await;
        rows.push(format!(
            "local: {k} oversized data frame => {data:?} {end} stops={:?} left {}",
            rig.stops(&session),
            rig.left().await
        ));

        // the largest frame is taken
        let mut rig = local().await;
        let (mut ws, session, _) = rig.open(kind).await;
        ws.send_binary(&vec![7u8; vezha_application::TUNNEL_FRAME_MAX_BYTES])
            .await;
        ws.send_binary(b"END").await;
        let seen = rig.agent_until_marker(&session).await;
        rows.push(format!(
            "local: {k} largest frame => {}",
            seen.iter()
                .map(|row| if row.len() > 80 {
                    format!("{} .. ({} chars)", &row[..40], row.len())
                } else {
                    row.clone()
                })
                .collect::<Vec<_>>()
                .join(" | ")
        ));
        drop(ws);
        rig.relay_returned(1).await;

        // the start cannot be sent (the agent's channel is closed): the socket closes, nothing is left
        let mut rig = local().await;
        rig.agent.close();
        let WsOutcome::Open(mut ws, _) = ws_connect(rig.http.addr(), kind.path(), &[]).await else {
            panic!("{k}: the route refused the handshake");
        };
        let (data, end) = read_to_end(&mut ws, Duration::from_secs(10)).await;
        rig.relay_returned(1).await;
        rows.push(format!(
            "local: {k} start cannot be sent => {data:?} {end} left {}",
            rig.left().await
        ));
    }
    // two sessions at once: the counts per kind, then each closes on its own
    let mut rig = local().await;
    let (mut a, session_a, _) = rig.open(K::Terminal).await;
    let (mut b, session_b, _) = rig.open(K::Vnc).await;
    let (mut c, session_c, _) = rig.open(K::Docker).await;
    rows.push(format!(
        "local: three sessions counts => {:?}",
        dashboard_counts(&rig.state).await
    ));
    a.send_close(1000, "bye").await;
    a.expect_end("close a", STEP).await;
    rig.relay_returned(1).await;
    rows.push(format!(
        "local: terminal closed counts => {:?}",
        dashboard_counts(&rig.state).await
    ));
    b.send_close(1000, "bye").await;
    b.expect_end("close b", STEP).await;
    c.send_close(1000, "bye").await;
    c.expect_end("close c", STEP).await;
    rig.relay_returned(3).await;
    let mut stops = rig.stops(&session_a);
    stops.extend(rig.stops(&session_b));
    stops.extend(rig.stops(&session_c));
    rows.push(format!("local: all closed => left {}", rig.left().await));
    let _ = stops;
    rows
}

// ---------------------------------------------------------------------------------------------------------------- the relayed shape

#[derive(Clone, Debug)]
enum Ev {
    Sub(String),
    Pub(String, Vec<u8>),
}

/// The in-memory bus behind a decorator that logs every subscribe and publish of the node under test, in order, and can refuse them.
struct RecBus {
    inner: Arc<InMemoryBus>,
    events: Mutex<Vec<Ev>>,
    refuse_subscribe: AtomicBool,
    refuse_publish_containing: Mutex<Option<String>>,
}

impl RecBus {
    fn new() -> Arc<RecBus> {
        Arc::new(RecBus {
            inner: Arc::new(InMemoryBus::new()),
            events: Mutex::new(Vec::new()),
            refuse_subscribe: AtomicBool::new(false),
            refuse_publish_containing: Mutex::new(None),
        })
    }
    fn events(&self) -> Vec<Ev> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
    /// The publishes whose subject contains `needle`.
    fn pubs(&self, needle: &str) -> Vec<(String, Vec<u8>)> {
        self.events()
            .into_iter()
            .filter_map(|e| match e {
                Ev::Pub(s, p) if s.contains(needle) => Some((s, p)),
                _ => None,
            })
            .collect()
    }
    fn subs(&self, needle: &str) -> usize {
        self.events()
            .iter()
            .filter(|e| matches!(e, Ev::Sub(s) if s.contains(needle)))
            .count()
    }
}

#[async_trait]
impl EventBus for RecBus {
    async fn publish(&self, subject: &Subject, payload: Bytes) -> Result<(), BusError> {
        let refused = self
            .refuse_publish_containing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_deref()
            .is_some_and(|needle| subject.as_str().contains(needle));
        if refused {
            return Err(BusError::PublishFailed("refused by the test".to_string()));
        }
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Ev::Pub(subject.as_str().to_string(), payload.to_vec()));
        self.inner.publish(subject, payload).await
    }

    async fn request(
        &self,
        subject: &Subject,
        payload: Bytes,
        timeout: Duration,
    ) -> Result<Bytes, BusError> {
        self.inner.request(subject, payload, timeout).await
    }

    async fn subscribe(&self, pattern: &SubjectPattern) -> Result<Box<dyn Subscription>, BusError> {
        if self.refuse_subscribe.load(AtomicOrdering::SeqCst) {
            return Err(BusError::SubscribeFailed("refused by the test".to_string()));
        }
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Ev::Sub(pattern.as_str().to_string()));
        self.inner.subscribe(pattern).await
    }
}

struct RelayRig {
    hub: Arc<AgentHub>,
    server: Uuid,
    bus: Arc<RecBus>,
    http: SocketServer,
    state: RigState,
}

async fn relayed() -> RelayRig {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let bus = RecBus::new();
    let shared: crate::SharedBus = bus.clone();
    let state = RigState {
        server,
        gateway: crate::app_state::test_gateway(&hub, Some(shared)),
        ended: Arc::new(AtomicUsize::new(0)),
    };
    let http = SocketServer::start(router(state.clone())).await;
    RelayRig {
        hub,
        server,
        bus,
        http,
        state,
    }
}

impl RelayRig {
    fn mask(&self, text: &str, session: &str) -> String {
        text.replace(session, "<S>")
            .replace(&self.server.to_string(), "<SRV>")
    }

    /// A browser of `kind`: connects and waits for its start message on the bus. The session id and the socket.
    async fn open(&self, kind: K) -> (WsClient, String) {
        let WsOutcome::Open(ws, _) = ws_connect(self.http.addr(), kind.path(), &[]).await else {
            panic!("{kind:?}: the route refused the handshake");
        };
        let prefix = format!("vezha.tunnel.{}.to-agent.", self.server);
        let suffix = format!(".{}", kind.start_word());
        let session = within("the start message on the bus", STEP, async {
            loop {
                for (subject, _) in self.bus.pubs(&prefix) {
                    if let Some(rest) = subject.strip_prefix(&prefix)
                        && let Some(session) = rest.strip_suffix(&suffix)
                    {
                        return session.to_string();
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        (*ws, session)
    }

    /// The events of the node under test from the start of the session, session and server masked.
    fn log(&self, session: &str) -> Vec<String> {
        self.bus
            .events()
            .into_iter()
            .map(|e| match e {
                Ev::Sub(p) => format!("sub {}", self.mask(&p, session)),
                Ev::Pub(s, p) => format!(
                    "pub {} {}",
                    self.mask(&s, session),
                    if p.len() > 60 {
                        format!("({} bytes)", p.len())
                    } else {
                        esc(&p)
                    }
                ),
            })
            .collect()
    }

    /// The agent's node publishes a frame for the session, naming its owner.
    async fn agent_frame(&self, session: &str, kind: &str, owner: Uuid, payload: &'static [u8]) {
        crate::nats_calls::publish_tunnel_out(&*self.bus.inner, session, kind, owner, payload)
            .await
            .expect("publish on tunnel-out");
    }

    async fn agent_frame_without_owner(&self, session: &str, kind: &str, payload: &'static [u8]) {
        let subject =
            Subject::new(format!("vezha.tunnel-out.{session}.{kind}")).expect("a subject");
        self.bus
            .inner
            .publish(&subject, Bytes::from_static(payload))
            .await
            .expect("publish");
    }

    /// The publishes of the browser's frames and the stop, in order, from the session's own subjects.
    fn to_agent(&self, session: &str) -> Vec<String> {
        let prefix = format!("vezha.tunnel.{}.to-agent.{session}.", self.server);
        self.bus
            .pubs(&prefix)
            .into_iter()
            .map(|(s, p)| {
                format!(
                    "{} {}",
                    &s[prefix.len()..],
                    if p.len() > 60 {
                        format!("({} bytes)", p.len())
                    } else {
                        esc(&p)
                    }
                )
            })
            .collect()
    }

    /// Waits for the publish of the marker `END` (the last of the browser's input) on the session's data subject.
    async fn until_marker(&self, session: &str) {
        within("the marker on the bus", STEP, async {
            while !self
                .to_agent(session)
                .iter()
                .any(|row| row.ends_with("\"END\""))
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    }

    async fn returned(&self, count: usize, limit: Duration) {
        within("the session function to return", limit, async {
            while self.state.ended.load(AtomicOrdering::SeqCst) < count {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    }

    async fn left(&self) -> String {
        format!(
            "counts={:?} subscriptions={}",
            dashboard_counts(&self.state).await,
            self.bus.inner.subscriber_count()
        )
    }
}

async fn relay_rows() -> Vec<String> {
    let mut rows = Vec::new();
    for kind in KINDS {
        let k = kind.name();
        // the order of the open: the subscriptions, then the start; the frames in; the counts; the owner gate; the browser's close
        let rig = relayed().await;
        let (mut ws, session) = rig.open(kind).await;
        for row in rig.log(&session) {
            rows.push(format!("relay: {k} open => {row}"));
        }
        rows.push(format!(
            "relay: {k} counts while open => {:?}",
            dashboard_counts(&rig.state).await
        ));
        send_input(&mut ws, kind).await;
        rig.until_marker(&session).await;
        rows.push(format!("relay: {k} in => {:?}", rig.to_agent(&session)));
        // the frames of the agent: one of the session's owner, one of ANOTHER server, one with no owner (an older node), the marker
        let wrong = Uuid::new_v4();
        rig.agent_frame(&session, "terminal-data", rig.server, b"out-1")
            .await;
        rig.agent_frame(&session, "terminal-data", wrong, b"foreign")
            .await;
        rig.agent_frame_without_owner(&session, "terminal-data", b"legacy")
            .await;
        rig.agent_frame(&session, "vnc", rig.server, b"out-vnc")
            .await;
        rig.agent_frame(&session, "terminal-data", rig.server, b"out-4")
            .await;
        rows.push(format!(
            "relay: {k} out => {:?}",
            read_data(&mut ws, 4).await
        ));
        // a closed marker that names no owner closes nothing; a foreign one is refused too
        rig.agent_frame_without_owner(&session, "closed", b"").await;
        rig.agent_frame(&session, "closed", wrong, b"").await;
        rig.agent_frame(&session, "terminal-data", rig.server, b"still-open")
            .await;
        rows.push(format!(
            "relay: {k} closed markers of nobody => {:?}",
            read_data(&mut ws, 1).await
        ));
        let stats = rig.hub.tunnel_relay_stats();
        rows.push(format!(
            "relay: {k} owner gate => wrong_owner={} legacy={} closed_unattributed_ignored={}",
            stats.out_wrong_owner, stats.out_legacy_accepted, stats.out_closed_unattributed_ignored
        ));
        ws.send_close(1000, "bye").await;
        let end = ws.expect_end("the server's side of the close", STEP).await;
        rig.returned(1, Duration::from_secs(10)).await;
        rows.push(format!(
            "relay: {k} browser close => {} stops={:?} left {}",
            ws_event_row(&end),
            rig.to_agent(&session)
                .into_iter()
                .filter(|r| r.starts_with("stop-"))
                .collect::<Vec<_>>(),
            rig.left().await
        ));

        // the markers of the agent's node
        for (marker, label) in [("closed", "stream ended"), ("ended", "session ended")] {
            let rig = relayed().await;
            let (mut ws, session) = rig.open(kind).await;
            rig.agent_frame(&session, "terminal-data", rig.server, b"before")
                .await;
            rig.agent_frame(&session, marker, rig.server, b"").await;
            let (data, end) = read_to_end(&mut ws, Duration::from_secs(5)).await;
            rig.returned(1, Duration::from_secs(10)).await;
            rows.push(format!(
                "relay: {k} {label} => {data:?} {end} stops={:?} left {}",
                rig.to_agent(&session)
                    .into_iter()
                    .filter(|r| r.starts_with("stop-"))
                    .collect::<Vec<_>>(),
                rig.left().await
            ));
        }

        // oversized frames: tagged, they differ after O5c (the relay refuses at the sender)
        let rig = relayed().await;
        let (mut ws, session) = rig.open(kind).await;
        if kind != K::Vnc {
            ws.send_text(&resize_json(vezha_application::TUNNEL_FRAME_MAX_BYTES))
                .await;
        }
        ws.send_binary(b"END").await;
        rig.until_marker(&session).await;
        rows.push(format!(
            "relay: {k} oversized resize text => {:?}",
            rig.to_agent(&session)
        ));
        ws.send_binary(&vec![7u8; vezha_application::TUNNEL_FRAME_MAX_BYTES + 1])
            .await;
        ws.send_binary(b"END2").await;
        let outcome = within("the next frame or the end", STEP, async {
            loop {
                let rows = rig.to_agent(&session);
                if rows.iter().any(|r| r.ends_with("\"END2\""))
                    || rig.state.ended.load(AtomicOrdering::SeqCst) > 0
                {
                    return rows;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        rows.push(format!(
            "relay: {k} oversized data frame => session ended={} frames={:?}",
            rig.state.ended.load(AtomicOrdering::SeqCst) > 0,
            outcome
        ));
        drop(ws);
        rig.returned(1, Duration::from_secs(10)).await;

        // a failed subscribe, a failed start: the socket closes and nothing is left behind
        let rig = relayed().await;
        rig.bus.refuse_subscribe.store(true, AtomicOrdering::SeqCst);
        let WsOutcome::Open(mut ws, _) = ws_connect(rig.http.addr(), kind.path(), &[]).await else {
            panic!("{k}: the route refused the handshake");
        };
        let (data, end) = read_to_end(&mut ws, Duration::from_secs(10)).await;
        rig.returned(1, Duration::from_secs(10)).await;
        rows.push(format!(
            "relay: {k} subscribe refused => {data:?} {end} events={} left {}",
            rig.bus.events().len(),
            rig.left().await
        ));
        let rig = relayed().await;
        *rig.bus.refuse_publish_containing.lock().unwrap() = Some("start-".to_string());
        let WsOutcome::Open(mut ws, _) = ws_connect(rig.http.addr(), kind.path(), &[]).await else {
            panic!("{k}: the route refused the handshake");
        };
        let (data, end) = read_to_end(&mut ws, Duration::from_secs(10)).await;
        rig.returned(1, Duration::from_secs(10)).await;
        rows.push(format!(
            "relay: {k} start refused => {data:?} {end} subs={} left {}",
            rig.bus.subs(""),
            rig.left().await
        ));
    }
    // sessions of every kind at once: the counts per kind and per close
    let rig = relayed().await;
    let (mut a, _sa) = rig.open(K::Terminal).await;
    let (mut b, _sb) = rig.open(K::Vnc).await;
    let (mut c, _sc) = rig.open(K::Docker).await;
    rows.push(format!(
        "relay: three sessions counts => {:?}",
        dashboard_counts(&rig.state).await
    ));
    a.send_close(1000, "bye").await;
    a.expect_end("close a", STEP).await;
    rig.returned(1, Duration::from_secs(10)).await;
    rows.push(format!(
        "relay: terminal closed counts => {:?}",
        dashboard_counts(&rig.state).await
    ));
    b.send_close(1000, "bye").await;
    b.expect_end("close b", STEP).await;
    c.send_close(1000, "bye").await;
    c.expect_end("close c", STEP).await;
    rig.returned(3, Duration::from_secs(10)).await;
    rows.push(format!("relay: all closed => left {}", rig.left().await));
    rows
}

/// A subscription that ends (the bus went away and came back) is taken again at once, and the traffic goes on.
async fn resub_rows() -> Vec<String> {
    let mut rows = Vec::new();
    for kind in KINDS {
        let k = kind.name();
        let rig = relayed().await;
        let (mut ws, session) = rig.open(kind).await;
        rig.bus.inner.set_down(Some("the test"));
        rig.bus.inner.set_down(None);
        within("the subscription to be taken again", STEP, async {
            while rig.bus.subs("tunnel-out") < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        rig.agent_frame(&session, "terminal-data", rig.server, b"after")
            .await;
        rows.push(format!(
            "resub: {k} => frame {:?}",
            read_data(&mut ws, 1).await
        ));
        rows.push(format!(
            "resub: {k} subscriptions made => {:?}",
            rig.log(&session)
                .into_iter()
                .filter(|r| r.starts_with("sub "))
                .collect::<Vec<_>>()
        ));
        ws.send_close(1000, "bye").await;
        ws.expect_end("the end", STEP).await;
        rig.returned(1, Duration::from_secs(10)).await;
        rows.push(format!(
            "resub: {k} closed => stops={:?} left {}",
            rig.to_agent(&session)
                .into_iter()
                .filter(|r| r.starts_with("stop-"))
                .collect::<Vec<_>>(),
            rig.left().await
        ));
    }
    rows
}

/// 25 s without a frame: the subscription is taken again (real time: the watchdog counts `std::time::Instant`s of the process).
async fn silence_rows() -> Vec<String> {
    let rig = relayed().await;
    let (mut ws, session) = rig.open(K::Terminal).await;
    let began = Instant::now();
    within(
        "the watchdog to take the subscription again",
        Duration::from_secs(60),
        async {
            while rig.bus.subs("tunnel-out") < 2 {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        },
    )
    .await;
    let waited = began.elapsed();
    assert!(
        waited >= Duration::from_secs(24) && waited <= Duration::from_secs(40),
        "the watchdog fired after {waited:?}, it counts 25 s of silence checked every 5 s"
    );
    rig.agent_frame(&session, "terminal-data", rig.server, b"after-silence")
        .await;
    let mut rows = vec![format!(
        "silence: terminal => frame {:?}",
        read_data(&mut ws, 1).await
    )];
    rows.push(format!(
        "silence: terminal subscriptions => {:?}",
        rig.log(&session)
            .into_iter()
            .filter(|r| r.starts_with("sub "))
            .collect::<Vec<_>>()
    ));
    ws.send_close(1000, "bye").await;
    ws.expect_end("the end", STEP).await;
    rig.returned(1, Duration::from_secs(10)).await;
    rows.push(format!(
        "silence: terminal closed => left {}",
        rig.left().await
    ));
    rows
}

/// The re-subscribe gives up: the subscription ends, every new one is refused, six attempts with the backoff 0 / 250 ms / 500 ms / 1 s / 2 s /
/// 4 s, then the relay ends, the stop is still published, the socket is dropped with no close frame.
async fn lost_rows() -> Vec<String> {
    let mut rows = Vec::new();
    for kind in KINDS {
        let k = kind.name();
        let rig = relayed().await;
        let (mut ws, session) = rig.open(kind).await;
        rig.bus.refuse_subscribe.store(true, AtomicOrdering::SeqCst);
        let began = Instant::now();
        rig.bus.inner.set_down(Some("the test"));
        rig.bus.inner.set_down(None);
        let (data, end) = read_to_end(&mut ws, Duration::from_secs(30)).await;
        let took = began.elapsed();
        assert!(
            took >= Duration::from_secs(7) && took <= Duration::from_secs(20),
            "{k}: the relay gave up after {took:?}; the backoff of six attempts is 7.75 s"
        );
        rig.returned(1, Duration::from_secs(10)).await;
        rows.push(format!(
            "lost: {k} => {data:?} {end} stops={:?} left {}",
            rig.to_agent(&session)
                .into_iter()
                .filter(|r| r.starts_with("stop-"))
                .collect::<Vec<_>>(),
            rig.left().await
        ));
    }
    rows
}

/// F-10 of the O5a QA: nobody answers (the ingress node refused the start, or nobody holds the agent): the socket stays open about three
/// minutes (six silences of 25 s checked every 5 s, the re-subscribes between them) and ends with no close frame; the stop is published.
async fn refused_start_rows() -> Vec<String> {
    let rig = relayed().await;
    let (mut ws, session) = rig.open(K::Terminal).await;
    let began = Instant::now();
    let (data, end) = read_to_end(&mut ws, Duration::from_secs(400)).await;
    let took = began.elapsed();
    assert!(
        took >= Duration::from_secs(150) && took <= Duration::from_secs(260),
        "the relay stayed open {took:?} for a start nobody acted on; about three minutes are expected"
    );
    rig.returned(1, Duration::from_secs(10)).await;
    eprintln!("tunnel_gateway_golden: refused start: the socket ended after {took:?}");
    vec![format!(
        "refused-start: terminal => {data:?} {end} subscriptions={} stops={:?} left {}",
        rig.bus.subs("tunnel-out"),
        rig.to_agent(&session)
            .into_iter()
            .filter(|r| r.starts_with("stop-"))
            .collect::<Vec<_>>(),
        rig.left().await
    )]
}

// ---------------------------------------------------------------------------------------------------------------- the comparison

/// The rows of the golden file of one section.
fn golden_of(section: &str) -> Vec<&'static str> {
    let prefix = format!("{section}:");
    let diff_prefix = format!("DIFF-OLD {section}:");
    GOLDEN
        .lines()
        .filter(|line| line.starts_with(&prefix) || line.starts_with(&diff_prefix))
        .collect()
}

/// What the rows tagged `DIFF-OLD` say after O5c, by scenario: the ONE deliberate difference of the slice (decision Q7 of O5b, the handover
/// item 6 of the O5b record): the relay refuses a frame over `TUNNEL_FRAME_MAX_BYTES` at the SENDER, as the local link always did. The old
/// relay published it and the ingress node dropped it silently, so a data frame over the limit ended a LOCAL session and was ignored on a
/// RELAYED one; a resize-shaped one was published on the relay and refused (and ignored) on the local link. Now both shapes refuse the frame:
/// a data frame ends the session, a resize-shaped one is ignored, and nothing over the limit is published.
const EXPECTED_DIFFERENCES: &[(&str, &str)] = &[
    (
        "relay: terminal oversized resize text",
        "relay: terminal oversized resize text => [\"start-terminal \\\"\\\"\", \"terminal-data \\\"END\\\"\"]",
    ),
    (
        "relay: docker oversized resize text",
        "relay: docker oversized resize text => [\"start-docker-exec \\\"c0ffee\\\"\", \"terminal-data \\\"END\\\"\"]",
    ),
    (
        "relay: terminal oversized data frame",
        "relay: terminal oversized data frame => session ended=true frames=[\"start-terminal \\\"\\\"\", \"terminal-data \\\"END\\\"\", \"stop-terminal \\\"\\\"\"]",
    ),
    (
        "relay: vnc oversized data frame",
        "relay: vnc oversized data frame => session ended=true frames=[\"start-vnc \\\"\\\"\", \"vnc \\\"END\\\"\", \"stop-vnc \\\"\\\"\"]",
    ),
    (
        "relay: docker oversized data frame",
        "relay: docker oversized data frame => session ended=true frames=[\"start-docker-exec \\\"c0ffee\\\"\", \"terminal-data \\\"END\\\"\", \"stop-docker-exec \\\"\\\"\"]",
    ),
];

fn check(section: &str, rows: Vec<String>) {
    let text = rows.join("\n") + "\n";
    if let Ok(dir) = std::env::var("VEZHA_TUNNEL_GOLDEN_OUT") {
        std::fs::write(
            std::path::Path::new(&dir).join(format!("{section}.txt")),
            &text,
        )
        .expect("write the golden");
        return;
    }
    let golden = golden_of(section);
    for (i, row) in rows.iter().enumerate() {
        let expected = golden.get(i).copied().unwrap_or("<no such row>");
        let changed = expected.strip_prefix("DIFF-OLD ").map(|old| {
            let scenario = old.split(" => ").next().unwrap_or(old);
            EXPECTED_DIFFERENCES
                .iter()
                .find(|(name, _)| *name == scenario)
                .map(|(_, new)| *new)
                .unwrap_or_else(|| panic!("{scenario}: a row tagged DIFF-OLD has no new text"))
        });
        assert_eq!(
            row.as_str(),
            changed.unwrap_or(expected),
            "row {i} of section {section} differs from the golden"
        );
    }
    assert_eq!(
        golden.len(),
        rows.len(),
        "the golden of section {section} has rows the run did not produce"
    );
}

#[tokio::test]
async fn the_local_tunnels_behave_as_they_always_did() {
    check("local", local_rows().await);
}

#[tokio::test]
async fn the_relayed_tunnels_behave_as_they_always_did() {
    check("relay", relay_rows().await);
}

#[tokio::test]
async fn a_relayed_tunnel_whose_subscription_ends_takes_it_again_and_goes_on() {
    check("resub", resub_rows().await);
}

#[tokio::test]
async fn a_relayed_tunnel_takes_its_subscription_again_after_25_seconds_of_silence() {
    check("silence", silence_rows().await);
}

#[tokio::test]
async fn a_relayed_tunnel_whose_resubscribe_gives_up_ends_and_still_publishes_its_stop() {
    check("lost", lost_rows().await);
}

/// About three minutes of real time (F-10): run by hand, `-- --ignored`.
#[tokio::test]
#[ignore = "three minutes of real time: the F-10 measurement of the O5a QA, run by hand"]
async fn a_relayed_tunnel_whose_start_nobody_acted_on_ends_after_about_three_minutes() {
    check("refused-start", refused_start_rows().await);
}

// ---------------------------------------------------------------------------------------------------------------- the generated differential

/// A tiny deterministic generator (splitmix64): the same sequence on every tree.
struct Gen(u64);

impl Gen {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn bytes(&mut self, min: u64, max: u64) -> Vec<u8> {
        let len = min + self.below(max - min + 1);
        (0..len).map(|_| self.next() as u8).collect()
    }
    fn text(&mut self) -> String {
        let len = self.below(24);
        (0..len)
            .map(|_| char::from(b' ' + (self.below(95) as u8)))
            .collect()
    }
}

/// One message of the browser, generated: binary of any bytes, a resize document in a binary or a text message, text, a ping.
#[derive(Clone)]
enum Input {
    Bin(Vec<u8>),
    ResizeBin,
    ResizeText,
    Text(String),
    Ping,
}

fn inputs_of(gen_: &mut Gen) -> Vec<Input> {
    (0..gen_.below(10))
        .map(|_| match gen_.below(6) {
            0 | 1 => Input::Bin(gen_.bytes(0, 40)),
            2 => Input::ResizeBin,
            3 => Input::ResizeText,
            4 => Input::Text(gen_.text()),
            _ => Input::Ping,
        })
        .collect()
}

async fn send_inputs(ws: &mut WsClient, inputs: &[Input]) {
    for input in inputs {
        match input {
            Input::Bin(bytes) => ws.send_binary(bytes).await,
            Input::ResizeBin => ws.send_binary(resize_json(0).as_bytes()).await,
            Input::ResizeText => ws.send_text(&resize_json(0)).await,
            Input::Text(text) => ws.send_text(text).await,
            Input::Ping => ws.send_ping(b"p").await,
        }
    }
    ws.send_binary(b"END").await;
}

/// The generated scenarios of the LOCAL shape: the same seed on the tree before and after, every row identical.
async fn diff_local_rows(count: u64) -> Vec<String> {
    let mut gen_ = Gen(0x0505_C0DE);
    let mut rows = Vec::new();
    for n in 0..count {
        for kind in KINDS {
            let k = kind.name();
            let inputs = inputs_of(&mut gen_);
            let frames: Vec<Vec<u8>> = (0..gen_.below(5)).map(|_| gen_.bytes(1, 60)).collect();
            let ending = gen_.below(4);
            let mut rig = local().await;
            let (mut ws, session, start) = rig.open(kind).await;
            send_inputs(&mut ws, &inputs).await;
            let seen = rig.agent_until_marker(&session).await;
            for frame in &frames {
                rig.agent_sends(kind.frame(&session, frame, 1)).await;
            }
            let out = read_data(&mut ws, frames.len()).await;
            let end = match ending {
                0 => {
                    ws.send_close(1000, "bye").await;
                    let end = ws.expect_end("the end", STEP).await;
                    ("browser close", Vec::new(), ws_event_row(&end))
                }
                1 => {
                    assert!(
                        rig.hub
                            .deregister_if_current(rig.server, rig.generation)
                            .await
                    );
                    let (data, end) = read_to_end(&mut ws, Duration::from_secs(5)).await;
                    ("stream ends", data, end)
                }
                2 => {
                    rig.agent_sends(kind.frame(&session, b"bye", 4)).await;
                    let (data, end) = read_to_end(&mut ws, Duration::from_secs(5)).await;
                    ("session ended", data, end)
                }
                _ => {
                    let (tx, _newer) = mpsc::channel(8);
                    rig.hub.register(rig.server, tx).await;
                    let (data, end) = read_to_end(&mut ws, Duration::from_secs(5)).await;
                    ("stream replaced", data, end)
                }
            };
            rig.relay_returned(1).await;
            rows.push(format!(
                "diff-local: #{n} {k} => start={start} inputs={} agent={seen:?} out={out:?} {} {:?} {} stops={:?} left {}",
                inputs.len(),
                end.0,
                end.1,
                end.2,
                rig.stops(&session),
                rig.left().await
            ));
        }
    }
    rows
}

/// The generated scenarios of the RELAYED shape.
async fn diff_relay_rows(count: u64) -> Vec<String> {
    let mut gen_ = Gen(0x0505_FACE);
    let mut rows = Vec::new();
    for n in 0..count {
        for kind in KINDS {
            let k = kind.name();
            let inputs = inputs_of(&mut gen_);
            let frames: Vec<Vec<u8>> = (0..gen_.below(5)).map(|_| gen_.bytes(1, 60)).collect();
            let ending = gen_.below(3);
            let rig = relayed().await;
            let (mut ws, session) = rig.open(kind).await;
            send_inputs(&mut ws, &inputs).await;
            rig.until_marker(&session).await;
            for frame in &frames {
                crate::nats_calls::publish_tunnel_out(
                    &*rig.bus.inner,
                    &session,
                    "terminal-data",
                    rig.server,
                    frame.clone(),
                )
                .await
                .expect("publish on tunnel-out");
            }
            let out = read_data(&mut ws, frames.len()).await;
            let end = match ending {
                0 => {
                    ws.send_close(1000, "bye").await;
                    let end = ws.expect_end("the end", STEP).await;
                    ("browser close", Vec::new(), ws_event_row(&end))
                }
                1 => {
                    rig.agent_frame(&session, "closed", rig.server, b"").await;
                    let (data, end) = read_to_end(&mut ws, Duration::from_secs(5)).await;
                    ("closed marker", data, end)
                }
                _ => {
                    rig.agent_frame(&session, "ended", rig.server, b"").await;
                    let (data, end) = read_to_end(&mut ws, Duration::from_secs(5)).await;
                    ("ended marker", data, end)
                }
            };
            rig.returned(1, Duration::from_secs(10)).await;
            let masked = rig.mask(&format!("{:?}", rig.to_agent(&session)), &session);
            rows.push(format!(
                "diff-relay: #{n} {k} => inputs={} bus={masked} out={out:?} {} {:?} {} left {}",
                inputs.len(),
                end.0,
                end.1,
                end.2,
                rig.left().await
            ));
        }
    }
    rows
}

/// Dumps the generated scenarios to `VEZHA_TUNNEL_DIFF_OUT` (a file): run on the tree before the move and on the tree after, and `cmp` the two.
/// `#[ignore]`d: the comparison is between two builds, and it is the dump that is compared. The database tier runs every ignored test of the
/// crate, so without the variable the test only RUNS the 360 scenarios (they must all complete) and writes nothing.
#[tokio::test]
#[ignore = "a dump for the comparison between two builds: VEZHA_TUNNEL_DIFF_OUT=<file> ... -- --ignored"]
async fn the_generated_tunnel_scenarios_dump_for_the_comparison_of_two_trees() {
    let path = std::env::var("VEZHA_TUNNEL_DIFF_OUT").ok();
    let mut rows = diff_local_rows(60).await;
    rows.extend(diff_relay_rows(60).await);
    assert_eq!(rows.len(), 360, "60 scenarios x 3 kinds x 2 shapes");
    if let Some(path) = path {
        std::fs::write(path, rows.join("\n") + "\n").expect("write the dump");
    }
}
