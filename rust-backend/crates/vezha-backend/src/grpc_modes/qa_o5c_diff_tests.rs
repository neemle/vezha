//! VEZHA-36 O5c QA: the differential of the browser tunnels with the frames and the ends the author's generator does not draw: every kind
//! of browser message (binary data, a resize document as binary and as text, valid UTF-8 text with multi-byte characters) at the sizes
//! 0, 1, limit - 1, limit, limit + 1 and three times the limit; every agent frame at the same sizes with four subject words and a
//! foreign owner; the ends with frames queued and the browser's input in flight; the opens that cannot be made; many sessions abandoned
//! and many cancelled. The rig is the author's golden rig (`tunnel_gateway_golden_tests`: a real hub with a stub agent stream, a recording
//! bus, a real WebSocket client); the shim is the only text that differs between the tree of before O5c and the tree after.
//!
//! One ignored test dumps the rows (`VEZHA_QA_DIFF_OUT=<file>`); the two dumps are compared with `cmp` and every difference is listed in the QA
//! record of `TESTING.md`.
#![allow(dead_code, unused_variables)]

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

include!("qa_o5c_diff_shim.inc");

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
        hub: hub.clone(),
        nats: None,
        gw: make_gw(&hub, &None),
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
        hub: hub.clone(),
        nats: Some(shared.clone()),
        gw: make_gw(&hub, &Some(shared)),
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

// ---------------------------------------------------------------------------------------------------------------- the QA differential

const LIMIT: usize = vezha_application::TUNNEL_FRAME_MAX_BYTES;

fn fnv(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// A payload as a row: short ones in full, long ones by length and hash (the rows are compared between two trees).
fn shown(bytes: &[u8]) -> String {
    if bytes.len() <= 24 {
        esc(bytes)
    } else {
        format!("({} bytes, fnv {:016x})", bytes.len(), fnv(bytes))
    }
}

/// Bytes of any value (invalid UTF-8 included), of an exact length.
fn payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// Valid UTF-8 with multi-byte characters, of an exact length in bytes (cut at a character boundary below).
fn unicode_text(len: usize) -> String {
    let mut s = String::new();
    while s.len() < len {
        s.push_str("é漢🙂 ok ");
    }
    let mut cut = len;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
    s
}

fn resize_of_len(total: usize) -> String {
    resize_json(total.saturating_sub(resize_json(0).len()))
}

fn ev_row(event: &WsEvent) -> String {
    match event {
        WsEvent::Binary(b) => format!("bin {}", shown(b)),
        WsEvent::Text(t) => format!("text {}", shown(t.as_bytes())),
        other => ws_event_row(other),
    }
}

/// The browser's socket until it is over: the data frames it read (shown), then the end.
async fn drain_to_end(ws: &mut WsClient, limit: Duration) -> (Vec<String>, String) {
    let deadline = tokio::time::Instant::now() + limit;
    let mut data = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match ws.next_event(left).await {
            Some(event @ (WsEvent::Close(_) | WsEvent::Ended | WsEvent::Error(_))) => {
                return (data, ev_row(&event));
            }
            Some(WsEvent::Ping(_) | WsEvent::Pong(_)) => continue,
            Some(frame) => data.push(ev_row(&frame)),
            None => return (data, "STILL OPEN".to_string()),
        }
    }
}

/// Reads until the frame `MARK` (the agent side sent it last) or the end of the socket.
async fn read_until_mark(ws: &mut WsClient) -> (Vec<String>, String) {
    let mut data = Vec::new();
    loop {
        match ws.next_event(Duration::from_secs(10)).await {
            Some(WsEvent::Binary(b)) if b == b"MARK" => return (data, "mark".to_string()),
            Some(WsEvent::Ping(_) | WsEvent::Pong(_)) => continue,
            Some(event @ (WsEvent::Close(_) | WsEvent::Ended | WsEvent::Error(_))) => {
                return (data, ev_row(&event));
            }
            Some(frame) => data.push(ev_row(&frame)),
            None => return (data, "TIMEOUT".to_string()),
        }
    }
}

fn agent_row2(message: grpc::ServerToAgent, session: &str) -> String {
    let own = match &message.payload {
        Some(grpc::server_to_agent::Payload::TerminalData(t)) => Some(format!(
            "term action={} session={} {}",
            t.action,
            t.session_id == session,
            shown(&t.data)
        )),
        Some(grpc::server_to_agent::Payload::VncData(v)) => Some(format!(
            "vnc action={} session={} {}",
            v.action,
            v.session_id == session,
            shown(&v.data)
        )),
        _ => None,
    };
    own.unwrap_or_else(|| agent_row(message, session))
}

fn to_agent2(rig: &RelayRig, session: &str) -> Vec<String> {
    let prefix = format!("vezha.tunnel.{}.to-agent.{session}.", rig.server);
    rig.bus
        .pubs(&prefix)
        .into_iter()
        .map(|(s, p)| format!("{} {}", &s[prefix.len()..], shown(&p)))
        .collect()
}

#[derive(Clone, Copy, Debug)]
enum Msg {
    Data,
    ResizeBin,
    ResizeText,
    UnicodeText,
}

const MSGS: [Msg; 4] = [Msg::Data, Msg::ResizeBin, Msg::ResizeText, Msg::UnicodeText];

impl Msg {
    fn sizes(self) -> Vec<usize> {
        match self {
            Msg::Data | Msg::UnicodeText => vec![0, 1, LIMIT - 1, LIMIT, LIMIT + 1, 3 * LIMIT],
            Msg::ResizeBin | Msg::ResizeText => vec![0, LIMIT - 1, LIMIT, LIMIT + 1, 3 * LIMIT],
        }
    }
    async fn send(self, ws: &mut WsClient, size: usize) {
        match self {
            Msg::Data => ws.send_binary(&payload(size, 3)).await,
            Msg::ResizeBin => ws.send_binary(resize_of_len(size).as_bytes()).await,
            Msg::ResizeText => ws.send_text(&resize_of_len(size)).await,
            Msg::UnicodeText => ws.send_text(&unicode_text(size)).await,
        }
    }
}

async fn wait_ended(state: &RigState, count: usize) {
    within("the session to return", Duration::from_secs(20), async {
        while state.ended.load(AtomicOrdering::SeqCst) < count {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

/// The browser's message of every kind and size, on the local shape: what the agent was sent, whether the session went on (the marker after the
/// message reached the agent) or ended, what the browser read at the end, the stops, what is left.
async fn b2a_local(kind: K, msg: Msg, size: usize) -> String {
    let mut rig = local().await;
    let (mut ws, session, start) = rig.open(kind).await;
    msg.send(&mut ws, size).await;
    ws.send_binary(b"END").await;
    let mut seen = Vec::new();
    let marker;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(Ok(message)) = rig.agent.try_recv() {
            let row = agent_row2(message, &session);
            let is_marker = row.ends_with("\"END\"");
            seen.push(row);
            if is_marker {
                marker = true;
                break;
            }
            continue;
        }
        if rig.state.ended.load(AtomicOrdering::SeqCst) >= 1 {
            marker = false;
            break;
        }
        assert!(Instant::now() < deadline, "neither the marker nor the end");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    if marker {
        ws.send_close(1000, "bye").await;
    }
    let (data, end) = drain_to_end(&mut ws, Duration::from_secs(10)).await;
    wait_ended(&rig.state, 1).await;
    while let Ok(Ok(message)) = rig.agent.try_recv() {
        seen.push(agent_row2(message, &session));
    }
    format!(
        "b2a local {} {msg:?} size={size} => start={start} agent={seen:?} marker={marker} browser={data:?} {end} left {}",
        kind.name(),
        rig.left().await
    )
}

async fn b2a_relay(kind: K, msg: Msg, size: usize) -> String {
    let rig = relayed().await;
    let (mut ws, session) = rig.open(kind).await;
    msg.send(&mut ws, size).await;
    ws.send_binary(b"END").await;
    let marker;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if to_agent2(&rig, &session)
            .iter()
            .any(|row| row.ends_with("\"END\""))
        {
            marker = true;
            break;
        }
        if rig.state.ended.load(AtomicOrdering::SeqCst) >= 1 {
            marker = false;
            break;
        }
        assert!(Instant::now() < deadline, "neither the marker nor the end");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    if marker {
        ws.send_close(1000, "bye").await;
    }
    let (data, end) = drain_to_end(&mut ws, Duration::from_secs(10)).await;
    wait_ended(&rig.state, 1).await;
    format!(
        "b2a relay {} {msg:?} size={size} => bus={:?} marker={marker} browser={data:?} {end} left {}",
        kind.name(),
        rig.mask_all(&to_agent2(&rig, &session), &session),
        rig.left().await
    )
}

impl RelayRig {
    fn mask_all(&self, rows: &[String], session: &str) -> Vec<String> {
        rows.iter().map(|r| self.mask(r, session)).collect()
    }
}

/// The agent's frames of every size and action, on the local shape.
async fn a2b_local(kind: K, size: usize, action: i32) -> String {
    let mut rig = local().await;
    let (mut ws, session, _) = rig.open(kind).await;
    rig.agent_sends(kind.frame(&session, &payload(size, 9), action))
        .await;
    rig.agent_sends(kind.frame(&session, b"MARK", 1)).await;
    let (data, end) = read_until_mark(&mut ws).await;
    if end == "mark" {
        ws.send_close(1000, "bye").await;
        ws.expect_end("the end", STEP).await;
    }
    wait_ended(&rig.state, 1).await;
    let mut stops = Vec::new();
    while let Ok(Ok(message)) = rig.agent.try_recv() {
        stops.push(agent_row2(message, &session));
    }
    format!(
        "a2b local {} size={size} action={action} => browser={data:?} {end} agent_after_start={stops:?} left {}",
        kind.name(),
        rig.left().await
    )
}

/// The agent's node publishes frames of every size, subject word and owner, on the relayed shape.
async fn a2b_relay(kind: K, size: usize, word: &str, foreign: bool) -> String {
    let rig = relayed().await;
    let (mut ws, session) = rig.open(kind).await;
    let owner = if foreign { Uuid::new_v4() } else { rig.server };
    crate::nats_calls::publish_tunnel_out(&*rig.bus.inner, &session, word, owner, payload(size, 9))
        .await
        .expect("publish on tunnel-out");
    crate::nats_calls::publish_tunnel_out(
        &*rig.bus.inner,
        &session,
        "terminal-data",
        rig.server,
        b"MARK".to_vec(),
    )
    .await
    .expect("publish on tunnel-out");
    let (data, end) = read_until_mark(&mut ws).await;
    if end == "mark" {
        ws.send_close(1000, "bye").await;
        ws.expect_end("the end", STEP).await;
    }
    wait_ended(&rig.state, 1).await;
    format!(
        "a2b relay {} size={size} word={word} foreign={foreign} => browser={data:?} {end} stops={:?} left {}",
        kind.name(),
        to_agent2(&rig, &session)
            .into_iter()
            .filter(|r| r.starts_with("stop-"))
            .collect::<Vec<_>>(),
        rig.left().await
    )
}

/// Ends of the local shape with agent frames queued and the browser's input in flight.
async fn ends_local(kind: K, queued: usize, qsize: usize, ending: u8, input: bool) -> String {
    let mut rig = local().await;
    let (mut ws, session, _) = rig.open(kind).await;
    let mut seen = Vec::new();
    if input {
        ws.send_binary(b"ls\r").await;
        ws.send_binary(b"END").await;
        seen = rig.agent_until_marker(&session).await;
    }
    for n in 0..queued {
        rig.agent_sends(kind.frame(&session, &payload(qsize, n as u8), 1))
            .await;
    }
    // the browser's own close ends a session that still has frames queued: how many of them the browser has read by then is a race of the two
    // sockets, so it reads them all first (the ends the agent's side causes deliver what was queued by their own rule and need no such step)
    let mut read_before = Vec::new();
    if ending == 0 {
        for _ in 0..queued {
            read_before.push(ev_row(&ws.expect_data("a queued frame", STEP).await));
        }
    }
    let what;
    let (data, end) = match ending {
        0 => {
            ws.send_close(1000, "bye").await;
            what = "browser close";
            drain_to_end(&mut ws, Duration::from_secs(10)).await
        }
        1 => {
            assert!(
                rig.hub
                    .deregister_if_current(rig.server, rig.generation)
                    .await
            );
            what = "stream ends";
            drain_to_end(&mut ws, Duration::from_secs(10)).await
        }
        2 => {
            rig.agent_sends(kind.frame(&session, b"bye", 4)).await;
            what = "session ended";
            drain_to_end(&mut ws, Duration::from_secs(10)).await
        }
        _ => {
            let (tx, _newer) = mpsc::channel(8);
            rig.hub.register(rig.server, tx).await;
            what = "stream replaced";
            drain_to_end(&mut ws, Duration::from_secs(10)).await
        }
    };
    wait_ended(&rig.state, 1).await;
    format!(
        "ends local {} queued={queued}x{qsize} input={input} {what} => agent={seen:?} read_before={read_before:?} browser_frames={} first_last={:?} {end} stops={:?} left {}",
        kind.name(),
        data.len(),
        (data.first(), data.last()),
        rig.stops(&session),
        rig.left().await
    )
}

async fn ends_relay(kind: K, queued: usize, qsize: usize, ending: u8, input: bool) -> String {
    let rig = relayed().await;
    let (mut ws, session) = rig.open(kind).await;
    if input {
        ws.send_binary(b"ls\r").await;
        ws.send_binary(b"END").await;
        rig.until_marker(&session).await;
    }
    for n in 0..queued {
        crate::nats_calls::publish_tunnel_out(
            &*rig.bus.inner,
            &session,
            "terminal-data",
            rig.server,
            payload(qsize, n as u8),
        )
        .await
        .expect("publish on tunnel-out");
    }
    // (see `ends_local`: the browser reads what is queued before it acts)
    let mut read_before = Vec::new();
    if matches!(ending, 0 | 4 | 5) {
        for _ in 0..queued {
            read_before.push(ev_row(&ws.expect_data("a queued frame", STEP).await));
        }
    }
    let what;
    let (data, end) = match ending {
        0 => {
            ws.send_close(1000, "bye").await;
            what = "browser close";
            drain_to_end(&mut ws, Duration::from_secs(10)).await
        }
        1 => {
            rig.agent_frame(&session, "closed", rig.server, b"").await;
            what = "closed marker";
            drain_to_end(&mut ws, Duration::from_secs(10)).await
        }
        2 => {
            rig.agent_frame(&session, "ended", rig.server, b"").await;
            what = "ended marker";
            drain_to_end(&mut ws, Duration::from_secs(10)).await
        }
        3 => {
            // a marker of another owner is refused and the session goes on; the real one ends it
            rig.agent_frame(&session, "closed", Uuid::new_v4(), b"")
                .await;
            rig.agent_frame(&session, "terminal-data", rig.server, b"MARK")
                .await;
            let (mut data, end) = read_until_mark(&mut ws).await;
            rig.agent_frame(&session, "ended", rig.server, b"").await;
            let (more, end2) = drain_to_end(&mut ws, Duration::from_secs(10)).await;
            data.extend(more);
            what = "foreign closed, then ended";
            (data, format!("{end} then {end2}"))
        }
        4 => {
            // the bus refuses what the browser sends: a data frame ends the session
            let word = if kind == K::Vnc {
                "vnc"
            } else {
                "terminal-data"
            };
            *rig.bus
                .refuse_publish_containing
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(word.to_string());
            ws.send_binary(b"after the refusal").await;
            what = "bus refuses a data frame";
            drain_to_end(&mut ws, Duration::from_secs(10)).await
        }
        _ => {
            // the bus refuses the stop: the end is the same, nothing is left
            *rig.bus
                .refuse_publish_containing
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some("stop-".to_string());
            ws.send_close(1000, "bye").await;
            what = "browser close, the stop refused";
            drain_to_end(&mut ws, Duration::from_secs(10)).await
        }
    };
    wait_ended(&rig.state, 1).await;
    let published = to_agent2(&rig, &session);
    format!(
        "ends relay {} queued={queued}x{qsize} input={input} {what} => read_before={read_before:?} browser_frames={} first_last={:?} {end} bus={:?} left {}",
        kind.name(),
        data.len(),
        (data.first(), data.last()),
        rig.mask_all(&published, &session),
        rig.left().await
    )
}

/// The open that cannot be made, on both shapes.
async fn open_failures(kind: K) -> Vec<String> {
    let mut rows = Vec::new();
    // relayed: the bus refuses the subscription
    let rig = relayed().await;
    rig.bus.refuse_subscribe.store(true, AtomicOrdering::SeqCst);
    let WsOutcome::Open(mut ws, _) = ws_connect(rig.http.addr(), kind.path(), &[]).await else {
        panic!("the route refused the handshake");
    };
    let (data, end) = drain_to_end(&mut ws, Duration::from_secs(10)).await;
    wait_ended(&rig.state, 1).await;
    rows.push(format!(
        "open relay {} subscribe refused => {data:?} {end} pubs={} left {}",
        kind.name(),
        rig.bus.pubs("to-agent").len(),
        rig.left().await
    ));
    // relayed: the bus refuses the start
    let rig = relayed().await;
    *rig.bus
        .refuse_publish_containing
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some("start-".to_string());
    let WsOutcome::Open(mut ws, _) = ws_connect(rig.http.addr(), kind.path(), &[]).await else {
        panic!("the route refused the handshake");
    };
    let (data, end) = drain_to_end(&mut ws, Duration::from_secs(10)).await;
    wait_ended(&rig.state, 1).await;
    rows.push(format!(
        "open relay {} start refused => {data:?} {end} pubs={} left {}",
        kind.name(),
        rig.bus.pubs("to-agent").len(),
        rig.left().await
    ));
    // local with no agent and no bus
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let state = RigState {
        hub: hub.clone(),
        server,
        nats: None,
        gw: make_gw(&hub, &None),
        ended: Arc::new(AtomicUsize::new(0)),
    };
    let http = SocketServer::start(router(state.clone())).await;
    let WsOutcome::Open(mut ws, _) = ws_connect(http.addr(), kind.path(), &[]).await else {
        panic!("the route refused the handshake");
    };
    let (data, end) = drain_to_end(&mut ws, Duration::from_secs(10)).await;
    wait_ended(&state, 1).await;
    rows.push(format!(
        "open nowhere {} => {data:?} {end} left {}",
        kind.name(),
        dashboard_counts(&state).await.0
    ));
    rows
}

/// Sessions opened and abandoned (the socket dropped without a close), and sessions whose future is cancelled, many at once: nothing is left.
async fn leaks_local(kind: K, n: usize) -> String {
    let mut rig = local().await;
    let mut sockets = Vec::new();
    let mut sessions = Vec::new();
    for _ in 0..n {
        let (ws, session, _) = rig.open(kind).await;
        sockets.push(ws);
        sessions.push(session);
    }
    let during = rig.left().await;
    drop(sockets);
    wait_ended(&rig.state, n).await;
    let mut stops = 0;
    while let Ok(Ok(message)) = rig.agent.try_recv() {
        if let Some(grpc::server_to_agent::Payload::Command(c)) = &message.payload
            && matches!(c.command_type, 9 | 4 | 17)
        {
            stops += 1;
        }
    }
    format!(
        "leak local {} n={n} => during {during} after {} stops={stops}",
        kind.name(),
        rig.left().await
    )
}

async fn leaks_relay(kind: K, n: usize) -> String {
    let rig = relayed().await;
    let mut sockets = Vec::new();
    let mut sessions = Vec::new();
    for _ in 0..n {
        let (ws, session) = rig.open(kind).await;
        sockets.push(ws);
        sessions.push(session);
    }
    let during = rig.left().await;
    drop(sockets);
    wait_ended(&rig.state, n).await;
    let stops = rig
        .bus
        .pubs("to-agent")
        .iter()
        .filter(|(s, _)| s.contains(".stop-"))
        .count();
    format!(
        "leak relay {} n={n} => during {during} after {} stops={stops}",
        kind.name(),
        rig.left().await
    )
}

async fn cancel_rows(kind: K) -> Vec<String> {
    async fn route(State(state): State<RigState>, kind: K, ws: WebSocketUpgrade) -> Response {
        ws.on_upgrade(move |socket| async move {
            let ended = state.ended.clone();
            // the session is cancelled after 400 ms, as the watchdog ends one
            let _ = tokio::time::timeout(Duration::from_millis(400), async move {
                match kind {
                    K::Terminal => {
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
                        session_terminal(state, socket, &mut audit).await;
                    }
                    K::Vnc => session_vnc(state, socket).await,
                    K::Docker => session_docker(state, socket).await,
                }
            })
            .await;
            ended.fetch_add(1, AtomicOrdering::SeqCst);
        })
    }
    let mut rows = Vec::new();
    for shape in ["local", "relay"] {
        let (state, agent, bus) = if shape == "local" {
            let rig = local().await;
            let state = rig.state.clone();
            let agent = Some(rig);
            (state, agent, None)
        } else {
            let rig = relayed().await;
            (rig.state.clone(), None, Some(rig))
        };
        let app = Router::new()
            .route(
                "/c",
                get(move |s: State<RigState>, ws: WebSocketUpgrade| route(s, kind, ws)),
            )
            .with_state(state.clone());
        let http = SocketServer::start(app).await;
        let WsOutcome::Open(mut ws, _) = ws_connect(http.addr(), "/c", &[]).await else {
            panic!("the route refused the handshake");
        };
        let (data, end) = drain_to_end(&mut ws, Duration::from_secs(10)).await;
        wait_ended(&state, 1).await;
        // let the spawned stop go out
        tokio::time::sleep(Duration::from_millis(300)).await;
        let (stops, left) = match (agent, bus) {
            (Some(mut rig), _) => {
                let mut stops = Vec::new();
                while let Ok(Ok(message)) = rig.agent.try_recv() {
                    if let Some(grpc::server_to_agent::Payload::Command(c)) = &message.payload
                        && matches!(c.command_type, 9 | 4 | 17)
                    {
                        stops.push(c.command_type);
                    }
                }
                (format!("{stops:?}"), rig.left().await)
            }
            (_, Some(rig)) => (
                format!(
                    "{:?}",
                    rig.bus
                        .pubs("to-agent")
                        .iter()
                        .filter(|(s, _)| s.contains(".stop-"))
                        .map(|(s, _)| s.rsplit('.').next().unwrap_or("").to_string())
                        .collect::<Vec<_>>()
                ),
                rig.left().await,
            ),
            _ => unreachable!(),
        };
        rows.push(format!(
            "cancel {shape} {} => {data:?} {end} stops={stops} left {left}",
            kind.name()
        ));
    }
    rows
}

/// Every scenario of the QA differential, in a fixed order.
async fn qa_diff_rows() -> Vec<String> {
    let mut rows = Vec::new();
    for kind in KINDS {
        for msg in MSGS {
            for size in msg.sizes() {
                rows.push(b2a_local(kind, msg, size).await);
                rows.push(b2a_relay(kind, msg, size).await);
            }
        }
        for size in [0usize, 1, 4096, LIMIT, LIMIT + 1, 3 * LIMIT] {
            rows.push(a2b_local(kind, size, 1).await);
            for word in ["terminal-data", "vnc", "terminal-resize", "bogus"] {
                rows.push(a2b_relay(kind, size, word, false).await);
            }
            rows.push(a2b_relay(kind, size, "terminal-data", true).await);
        }
        for action in [0, 2, 3, 5, 99] {
            rows.push(a2b_local(kind, 5, action).await);
        }
        for (queued, qsize) in [(0, 0), (3, 1), (3, 70_000), (40, 100_000)] {
            for input in [false, true] {
                for ending in 0..4u8 {
                    rows.push(ends_local(kind, queued, qsize, ending, input).await);
                }
                for ending in 0..6u8 {
                    rows.push(ends_relay(kind, queued, qsize, ending, input).await);
                }
            }
        }
        rows.extend(open_failures(kind).await);
        rows.push(leaks_local(kind, 40).await);
        rows.push(leaks_relay(kind, 40).await);
        rows.extend(cancel_rows(kind).await);
    }
    rows
}

/// Dumps the QA differential to `VEZHA_QA_DIFF_OUT` (a file): run on the tree before O5c and on the tree after, and `cmp` the two (the QA record of
/// VEZHA-36 O5c lists every difference). Without the variable it only runs the scenarios (the database tier runs every ignored test).
#[tokio::test]
#[ignore = "a dump for the comparison between two builds: VEZHA_QA_DIFF_OUT=<file> ... -- --ignored"]
async fn the_qa_differential_of_frames_and_ends_dump_for_the_comparison_of_two_trees() {
    let path = std::env::var("VEZHA_QA_DIFF_OUT").ok();
    let rows = qa_diff_rows().await;
    assert!(rows.len() > 500, "{} rows", rows.len());
    if let Some(path) = path {
        std::fs::write(path, rows.join("\n") + "\n").expect("write the dump");
    }
}

#[cfg(test)]
mod new_only;
