//! VEZHA-36 O5c QA: tests of the tree AFTER O5c only (they use the agent gateway, which the tree before does not have): the dashboard's counts with
//! local and relayed sessions open at once and ended in every way, and the terminal's audit fed and told the echo mode by the ONE session loop of
//! either shape (the plain tier could not see it: the plant W03 of the author's sweep, "the browser's input is not fed to the audit", survived).

use super::*;
use std::sync::PoisonError;
use vezha_application::{AgentGateway, SessionId, Tunnel, TunnelEnd, TunnelKind as PortKind};

fn session() -> SessionId {
    SessionId(Uuid::new_v4().to_string())
}

async fn open_tunnel(gateway: &dyn AgentGateway, server: Uuid, kind: PortKind) -> Tunnel {
    let start = if kind == PortKind::DockerExec {
        Bytes::from_static(b"c0ffee")
    } else {
        Bytes::new()
    };
    gateway
        .open_tunnel(server, session(), kind, start)
        .await
        .map_err(|e| e.to_string())
        .expect("a tunnel opens")
}

async fn counts_of(gateway: &dyn AgentGateway, server: Option<Uuid>) -> (i64, i64, i64) {
    let c = gateway.live_session_counts(server).await;
    (c.terminals, c.vnc, c.docker_exec)
}

fn stops_on_bus(bus: &InMemoryBus, word: &str) -> usize {
    bus.published()
        .iter()
        .filter(|m| m.subject.as_str().ends_with(&format!(".{word}")))
        .count()
}

/// Local and relayed sessions open at the same time through the ROUTING gateway: the dashboard's number is the sum, no session is counted twice
/// (the hub counts its registry only, the relay its own) or not at all, and every way a session can end takes exactly it off, the agent's side
/// included while the browser's half is still held. The stops that follow are one per session the agent still runs.
#[tokio::test]
async fn local_and_relayed_sessions_are_counted_once_each_and_leave_the_counts_whatever_ends_them()
{
    let hub = AgentHub::new();
    let bus = Arc::new(InMemoryBus::new());
    let shared: crate::SharedBus = bus.clone();
    let gateway = crate::app_state::test_gateway(&hub, Some(shared));
    let local = Uuid::new_v4();
    let (agent_tx, mut agent) = mpsc::channel(256);
    let registration = hub.register(local, agent_tx).await;
    let remote = Uuid::new_v4();
    assert_eq!(counts_of(&*gateway, None).await, (0, 0, 0));

    let l_term = open_tunnel(&*gateway, local, PortKind::Terminal).await;
    let l_vnc = open_tunnel(&*gateway, local, PortKind::Vnc).await;
    let mut l_exec = open_tunnel(&*gateway, local, PortKind::DockerExec).await;
    let r_term1 = open_tunnel(&*gateway, remote, PortKind::Terminal).await;
    let mut r_term2 = open_tunnel(&*gateway, remote, PortKind::Terminal).await;
    let r_vnc = open_tunnel(&*gateway, remote, PortKind::Vnc).await;
    let mut r_exec = open_tunnel(&*gateway, remote, PortKind::DockerExec).await;
    assert_eq!(counts_of(&*gateway, None).await, (3, 2, 2), "the sum");
    assert_eq!(counts_of(&*gateway, Some(local)).await, (1, 1, 1));
    assert_eq!(counts_of(&*gateway, Some(remote)).await, (2, 1, 1));
    assert_eq!(counts_of(&*gateway, Some(Uuid::new_v4())).await, (0, 0, 0));
    let own = hub.live_session_counts().await;
    assert_eq!(
        (own.terminals, own.vnc, own.docker_exec),
        (1, 1, 1),
        "the hub counts the sessions of its registry only (a relayed one counted by both would be counted twice)"
    );
    assert_eq!(hub.tunnel_count().await, 3);

    // a close of the browser's side
    l_term.tx.close().await.expect("close");
    assert_eq!(counts_of(&*gateway, None).await, (2, 2, 2));
    // a tunnel dropped (the watchdog cancelled the session's future)
    drop(l_vnc);
    assert_eq!(counts_of(&*gateway, None).await, (2, 1, 2));
    // (the stop of a dropped half is a spawned task: let it run while the agent's stream is still registered)
    tokio::time::sleep(Duration::from_millis(50)).await;
    r_term1.tx.close().await.expect("close");
    assert_eq!(counts_of(&*gateway, None).await, (1, 1, 2));
    drop(r_vnc);
    assert_eq!(counts_of(&*gateway, None).await, (1, 0, 2));
    // the ends the agent's side causes, the browser's half still held: the subscriptions of that session go with the end (a terminal holds two)
    let subscriptions = bus.subscriber_count();
    crate::nats_calls::publish_tunnel_out(&*bus, &r_term2.session.0, "closed", remote, Vec::new())
        .await
        .expect("publish");
    let end = tokio::time::timeout(Duration::from_secs(5), r_term2.rx.recv())
        .await
        .expect("the closed marker ends the relayed tunnel");
    assert_eq!(end.err(), Some(TunnelEnd::AgentStreamEnded));
    assert_eq!(counts_of(&*gateway, None).await, (0, 0, 2));
    assert_eq!(
        bus.subscriber_count(),
        subscriptions - 2,
        "the end of a relayed terminal releases its two subscriptions while the tunnel is still held"
    );
    crate::nats_calls::publish_tunnel_out(&*bus, &r_exec.session.0, "ended", remote, Vec::new())
        .await
        .expect("publish");
    let end = tokio::time::timeout(Duration::from_secs(5), r_exec.rx.recv())
        .await
        .expect("the ended marker ends the relayed tunnel");
    assert_eq!(end.err(), Some(TunnelEnd::AgentEndedSession));
    assert_eq!(counts_of(&*gateway, None).await, (0, 0, 1));
    assert_eq!(bus.subscriber_count(), subscriptions - 3);
    assert!(
        hub.deregister_if_current(local, registration.generation)
            .await
    );
    let end = tokio::time::timeout(Duration::from_secs(5), l_exec.rx.recv())
        .await
        .expect("the end of the agent's stream ends the local tunnel");
    assert_eq!(end.err(), Some(TunnelEnd::AgentStreamEnded));
    assert_eq!(counts_of(&*gateway, None).await, (0, 0, 0));
    assert_eq!(hub.tunnel_count().await, 0);

    // what is held is released: the stops of the sessions the agent still ran (the local terminal by its close, the local VNC by the drop;
    // none for the docker exec the agent's stream took with it), and on the bus one stop per relayed session
    drop((l_term, l_exec, r_term1, r_term2, r_exec));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut stops = (0, 0, 0);
    while let Ok(Ok(message)) = agent.try_recv() {
        if let Some(grpc::server_to_agent::Payload::Command(c)) = &message.payload {
            match c.command_type {
                9 => stops.0 += 1,
                4 => stops.1 += 1,
                17 => stops.2 += 1,
                _ => {}
            }
        }
    }
    assert_eq!(stops, (1, 1, 0), "the stops the local agent was sent");
    assert_eq!(stops_on_bus(&bus, "stop-terminal"), 2);
    assert_eq!(stops_on_bus(&bus, "stop-vnc"), 1);
    assert_eq!(stops_on_bus(&bus, "stop-docker-exec"), 1);
    assert_eq!(bus.subscriber_count(), 0, "no subscription is left");
    assert_eq!(counts_of(&*gateway, None).await, (0, 0, 0));
}

/// What the route of the audit rig leaves of the terminal's audit context when the session returns.
#[derive(Clone)]
struct AuditRig {
    gateway: Arc<dyn AgentGateway>,
    server: Uuid,
    seen: Arc<Mutex<Option<String>>>,
}

async fn audit_route(State(rig): State<AuditRig>, ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(move |socket| async move {
        let mut audit = crate::TerminalAuditCtx {
            pool: None,
            cluster_id: Uuid::nil(),
            user_id: Uuid::nil(),
            server_id: rig.server,
            ip: None,
            user_email: String::new(),
            cmd_buf: String::new(),
            cmd_over: Default::default(),
            in_escape: false,
            writer: None,
            input: Default::default(),
        };
        crate::run_terminal_session_with_audit(rig.gateway.clone(), rig.server, socket, &mut audit)
            .await;
        *rig.seen.lock().unwrap_or_else(PoisonError::into_inner) = Some(audit.cmd_buf.clone());
    })
}

async fn audit_server(
    gateway: Arc<dyn AgentGateway>,
    server: Uuid,
) -> (SocketServer, Arc<Mutex<Option<String>>>) {
    let seen = Arc::new(Mutex::new(None));
    let app = Router::new()
        .route("/t", get(audit_route))
        .with_state(AuditRig {
            gateway,
            server,
            seen: seen.clone(),
        });
    (SocketServer::start(app).await, seen)
}

async fn seen_after(seen: &Arc<Mutex<Option<String>>>) -> String {
    within("the session to return", STEP, async {
        loop {
            if let Some(text) = seen.lock().unwrap_or_else(PoisonError::into_inner).clone() {
                return text;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
}

fn mode_frame(session: &str, mode: i32) -> grpc::AgentToServer {
    grpc::AgentToServer {
        payload: Some(grpc::agent_to_server::Payload::TerminalData(
            grpc::TerminalData {
                session_id: session.to_string(),
                data: Vec::new(),
                action: 1,
                input_mode: mode,
                ..Default::default()
            },
        )),
    }
}

/// One terminal session on the LOCAL shape: the agent reports `mode` (`None`: it reports nothing), the browser sends each of `inputs` in turn, the
/// last is waited for at the agent (the session loop has fed the audit by then), the browser closes; what the audit's pending line holds.
async fn local_audit(mode: Option<i32>, inputs: &[&[u8]]) -> String {
    let mut rig = local().await;
    let (http, seen) = audit_server(rig.state.gw.clone(), rig.server).await;
    let WsOutcome::Open(mut ws, _) = ws_connect(http.addr(), "/t", &[]).await else {
        panic!("the route refused the handshake");
    };
    let session = loop {
        let message = within("the start command", STEP, rig.agent.recv())
            .await
            .expect("the agent stream ended")
            .expect("a status");
        if let Some(grpc::server_to_agent::Payload::Command(c)) = &message.payload
            && c.command_type == 8
        {
            break c.params["session_id"].clone();
        }
    };
    if let Some(mode) = mode {
        rig.agent_sends(mode_frame(&session, mode)).await;
    }
    for input in inputs {
        ws.send_binary(input).await;
    }
    let last = inputs.last().expect("an input");
    rig.agent_until_marker_of(&session, &String::from_utf8_lossy(last))
        .await;
    ws.send_close(1000, "bye").await;
    ws.expect_end("the end", STEP).await;
    seen_after(&seen).await
}

/// The terminal's audit on the LOCAL shape: the typed bytes are fed to the line parser by the session loop (a resize document is not), and the
/// echo mode the agent reports reaches the parser through the tunnel's watch (a line typed with the echo off is counted and never kept).
#[tokio::test]
async fn the_session_loop_feeds_the_audit_and_tells_it_the_echo_mode_on_the_local_shape() {
    let resize = resize_json(0);
    assert_eq!(
        local_audit(Some(2), &[b"hunter2"]).await,
        "",
        "typed with the echo off: counted, never kept"
    );
    assert_eq!(
        local_audit(Some(1), &[resize.as_bytes(), b"echo hi"]).await,
        "echo hi",
        "the pending line of the audit: the typed text, not the resize document"
    );
    assert_eq!(
        local_audit(None, &[b"plain"]).await,
        "plain",
        "no report: the mode is unknown and the default policy keeps the line"
    );
}

impl LocalRig {
    /// The messages the agent is sent until one carries exactly `text` as terminal data.
    async fn agent_until_marker_of(&mut self, session: &str, text: &str) -> Vec<String> {
        let wanted = format!("{:?}", text);
        let mut rows = Vec::new();
        loop {
            let message = within("a message for the agent", STEP, self.agent.recv())
                .await
                .expect("the agent stream ended")
                .expect("a status");
            let row = agent_row(message, session);
            let done = row.ends_with(&wanted);
            rows.push(row);
            if done {
                return rows;
            }
        }
    }
}

/// Waits until the bus saw `text` published as terminal data of the session.
async fn typed(rig: &RelayRig, prefix: &str, session: &str, text: &[u8]) {
    within("the typed bytes on the bus", STEP, async {
        loop {
            if rig
                .bus
                .pubs(&format!("{prefix}{session}.terminal-data"))
                .iter()
                .any(|(_, p)| p == text)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
}

/// One terminal session on the RELAYED shape: the mode comes over the bus on the mode subject (`None`: none is published) and is read on demand.
async fn relay_audit(mode: Option<u8>, inputs: &[&[u8]]) -> String {
    let rig = relayed().await;
    let (http, seen) = audit_server(rig.state.gw.clone(), rig.server).await;
    let WsOutcome::Open(mut ws, _) = ws_connect(http.addr(), "/t", &[]).await else {
        panic!("the route refused the handshake");
    };
    let prefix = format!("vezha.tunnel.{}.to-agent.", rig.server);
    let session = within("the start message", STEP, async {
        loop {
            for (subject, _) in rig.bus.pubs(&prefix) {
                if let Some(rest) = subject.strip_suffix(".start-terminal") {
                    return rest[prefix.len()..].to_string();
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    if let Some(mode) = mode {
        crate::nats_calls::publish_tunnel_mode(&*rig.bus.inner, &session, rig.server, vec![mode])
            .await
            .expect("publish the mode");
    }
    for input in inputs {
        ws.send_binary(input).await;
    }
    typed(&rig, &prefix, &session, inputs.last().expect("an input")).await;
    ws.send_close(1000, "bye").await;
    ws.expect_end("the end", STEP).await;
    seen_after(&seen).await
}

/// The same on the RELAYED shape.
#[tokio::test]
async fn the_session_loop_feeds_the_audit_and_tells_it_the_echo_mode_on_the_relayed_shape() {
    let resize = resize_json(0);
    assert_eq!(relay_audit(Some(2), &[b"hunter2"]).await, "");
    assert_eq!(
        relay_audit(Some(1), &[resize.as_bytes(), b"echo hi"]).await,
        "echo hi"
    );
    assert_eq!(relay_audit(None, &[b"plain"]).await, "plain");
}

/// An event bus whose `subscribe` takes a while once a delay is set (a NATS client that is reconnecting).
struct SlowSubscribe {
    inner: Arc<InMemoryBus>,
    delay: Mutex<Option<Duration>>,
    /// How many times `subscribe` was called.
    calls: AtomicUsize,
}

#[async_trait]
impl EventBus for SlowSubscribe {
    async fn publish(&self, subject: &Subject, payload: Bytes) -> Result<(), BusError> {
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
        self.calls.fetch_add(1, AtomicOrdering::SeqCst);
        let delay = *self.delay.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        self.inner.subscribe(pattern).await
    }
}

/// The session loop races the relay's `recv` against the browser's messages and the ping, so `recv` is DROPPED whenever another arm wins. A
/// subscribe that the watchdog started (25 s of silence) and that is still in flight when that happens must go on, not be lost with its attempt:
/// before the fix of F-3 the drop spent the attempt and left the tunnel with no subscription until the next check (five seconds later), and a
/// consumer that races often enough used up the six attempts and lost the tunnel. Paused clock: the subscribe takes 3 s, the consumer drops
/// `recv` every 200 ms.
#[tokio::test(start_paused = true)]
async fn a_resubscribe_in_flight_survives_the_drop_of_the_recv_that_started_it() {
    let inner = Arc::new(InMemoryBus::new());
    let slow = Arc::new(SlowSubscribe {
        inner: inner.clone(),
        delay: Mutex::new(None),
        calls: AtomicUsize::new(0),
    });
    let shared: crate::SharedBus = slow.clone();
    let relay = crate::agent_relay::RelayAgentLink::new(shared, AgentHub::new());
    let server = Uuid::new_v4();
    let session = SessionId(Uuid::new_v4().to_string());
    let mut tunnel = relay
        .open_tunnel(server, session.clone(), PortKind::Vnc, Bytes::new())
        .await
        .map_err(|e| e.to_string())
        .expect("the tunnel opens");
    *slow.delay.lock().unwrap_or_else(PoisonError::into_inner) = Some(Duration::from_secs(3));
    let began = tokio::time::Instant::now();
    let mut published = false;
    loop {
        tokio::select! {
            got = tunnel.rx.recv() => {
                let frame = got.expect("the tunnel is not lost: the subscribe that was in flight went on");
                assert_eq!(frame.payload.as_ref(), b"back");
                break;
            }
            _ = tokio::time::sleep(Duration::from_millis(200)) => {}
        }
        // the first check after 25 s of silence is at 30 s and its subscribe takes 3 s: at 40 s the subscription is back
        if !published && began.elapsed() >= Duration::from_secs(40) {
            published = true;
            crate::nats_calls::publish_tunnel_out(
                &*inner,
                &session.0,
                "vnc",
                server,
                b"back".to_vec(),
            )
            .await
            .expect("publish");
        }
        assert!(
            began.elapsed() < Duration::from_secs(120),
            "no frame after two minutes"
        );
    }
}

/// The silence is CHECKED every five seconds and COUNTED from the last frame: a frame at six seconds makes the first check that sees more than
/// 25 s of silence the one at 35 s, not the one at 30 s (and not one at 40 s, which a check every ten seconds would give). Paused clock; the
/// subscriptions of the tunnel are the calls of `subscribe` (the open, then the watchdog's).
#[tokio::test(start_paused = true)]
async fn the_silence_watchdog_takes_the_subscription_again_at_the_first_five_second_check_after_25_seconds()
 {
    let inner = Arc::new(InMemoryBus::new());
    let counting = Arc::new(SlowSubscribe {
        inner: inner.clone(),
        delay: Mutex::new(None),
        calls: AtomicUsize::new(0),
    });
    let shared: crate::SharedBus = counting.clone();
    let relay = crate::agent_relay::RelayAgentLink::new(shared, AgentHub::new());
    let server = Uuid::new_v4();
    let session = SessionId(Uuid::new_v4().to_string());
    let mut tunnel = relay
        .open_tunnel(server, session.clone(), PortKind::Vnc, Bytes::new())
        .await
        .map_err(|e| e.to_string())
        .expect("the tunnel opens");
    assert_eq!(counting.calls.load(AtomicOrdering::SeqCst), 1);
    let began = tokio::time::Instant::now();
    let (mut published, mut seen, mut at_34, mut at_36) = (false, false, None, None);
    while at_36.is_none() {
        tokio::select! {
            got = tunnel.rx.recv() => {
                let frame = got.expect("the tunnel stays open");
                assert_eq!(frame.payload.as_ref(), b"hello");
                seen = true;
            }
            _ = tokio::time::sleep(Duration::from_millis(100)) => {}
        }
        let at = began.elapsed();
        if !published && at >= Duration::from_secs(6) {
            published = true;
            crate::nats_calls::publish_tunnel_out(
                &*inner,
                &session.0,
                "vnc",
                server,
                b"hello".to_vec(),
            )
            .await
            .expect("publish");
        }
        if at_34.is_none() && at >= Duration::from_secs(34) {
            at_34 = Some(counting.calls.load(AtomicOrdering::SeqCst));
        }
        if at >= Duration::from_secs(36) {
            at_36 = Some(counting.calls.load(AtomicOrdering::SeqCst));
        }
    }
    assert!(seen, "the frame at six seconds was delivered");
    assert_eq!(
        at_34,
        Some(1),
        "34 s: 28 s since the frame at 6 s is not yet silence (24 s at the check of 30 s)"
    );
    assert_eq!(
        at_36,
        Some(2),
        "the check of 35 s sees 29 s of silence and takes the subscription again"
    );
}

/// The audit parser keeps the tunnel's `watch` (it reads the echo mode from it), so the browser's half can be dropped while the watch lives on:
/// the session must still leave the registry and the counts at the drop (the watchdog cancelled the session's future).
#[tokio::test]
async fn a_dropped_sending_half_releases_the_session_although_the_audit_still_holds_the_watch() {
    let hub = AgentHub::new();
    let bus = Arc::new(InMemoryBus::new());
    let shared: crate::SharedBus = bus.clone();
    let gateway = crate::app_state::test_gateway(&hub, Some(shared));
    let local = Uuid::new_v4();
    let (agent_tx, _agent) = mpsc::channel(256);
    hub.register(local, agent_tx).await;
    let remote = Uuid::new_v4();
    for server in [local, remote] {
        let tunnel = open_tunnel(&*gateway, server, PortKind::Terminal).await;
        let watch = tunnel.watch.clone();
        let Tunnel { tx, rx, .. } = tunnel;
        assert_eq!(counts_of(&*gateway, Some(server)).await.0, 1);
        drop(tx);
        assert_eq!(
            counts_of(&*gateway, Some(server)).await.0,
            0,
            "the session is not counted any more once its sending half is gone (local: {})",
            server == local
        );
        if server == local {
            assert_eq!(hub.tunnel_count().await, 0, "the hub's registry is empty");
        }
        drop((rx, watch));
    }
}
