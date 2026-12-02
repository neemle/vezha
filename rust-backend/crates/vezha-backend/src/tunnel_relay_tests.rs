//! The browser relay of a local tunnel over REAL sockets (VEZHA-241 TL review).
//!
//! The hub bounds the wait of an agent's frame for room in a tunnel's channel
//! ([`crate::grpc_modes::TUNNEL_SEND_TIMEOUT`]); the policy is that a browser that reads slowly
//! but steadily keeps its tunnel and only one that stopped reading is closed. The QA of VEZHA-241
//! showed the bound alone does not keep that promise on a real socket: room appears when the
//! relay's `socket.send` completes, and the kernel reports a socket writable again only after
//! about half of its 4 MiB send buffer drained, so readers below a few hundred KB/s were cut off
//! (defect D1). The fix is `TCP_NOTSENT_LOWAT` on the browser sockets (`browser_socket.rs`), and
//! only a real kernel socket can show it: the synthetic channels of `agent_hub_tests.rs` cannot.
//!
//! These tests run the REAL relay (`run_terminal_session_with_audit`, the terminal kind with no
//! database: its audit context has no pool) behind the REAL listener of the business API
//! (`BrowserListener`, through `SocketServer`), against a hub with a fake agent stream, over
//! loopback TCP, no database. They take a few seconds of real time each (a flood has to outlast
//! several bounds); the bound is lowered to one second.
//!
//! LINUX: the kernel behaviour they pin is Linux's (the production kernel). Elsewhere the
//! steady-reader tests do not run (`#[cfg(target_os = "linux")]`): a Windows or macOS socket
//! reports writability its own way and the bound may cut a very slow reader sooner there.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{State, ws::WebSocketUpgrade};
use axum::response::Response;
use axum::routing::get;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::grpc_modes::{AgentHub, TUNNEL_SEND_TIMEOUT};
use crate::proto::v1 as grpc;
use crate::socket_harness::{STEP, SocketServer, WsClient, WsEvent, WsOutcome, within, ws_connect};

type AgentRx = mpsc::Receiver<Result<grpc::ServerToAgent, tonic::Status>>;

/// The bound of the wait for room, lowered from 5 s so a test sees several of them.
const BOUND: Duration = Duration::from_secs(1);

/// What the route of a rig needs: the hub, the agent's server id, the count of finished relays.
#[derive(Clone)]
struct RigState {
    hub: Arc<AgentHub>,
    server: Uuid,
    relays_ended: Arc<AtomicUsize>,
}

/// A hub with one fake agent stream, and the real terminal relay served on a loopback port.
struct Rig {
    hub: Arc<AgentHub>,
    server: Uuid,
    http: SocketServer,
    agent: AgentRx,
    relays_ended: Arc<AtomicUsize>,
}

/// The route: the terminal relay of `main.rs`, as `ws_terminal` runs it after its checks.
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
        let gateway = crate::app_state::test_gateway(&state.hub, None);
        crate::run_terminal_session_with_audit(gateway, state.server, socket, &mut audit).await;
        state.relays_ended.fetch_add(1, Ordering::SeqCst);
    })
}

async fn rig(bound: Duration) -> Rig {
    let hub = AgentHub::new();
    hub.set_tunnel_send_timeout(bound);
    let server = Uuid::new_v4();
    let (tx, agent) = mpsc::channel(256);
    let _registration = hub.register(server, tx).await;
    let relays_ended = Arc::new(AtomicUsize::new(0));
    let state = RigState {
        hub: hub.clone(),
        server,
        relays_ended: relays_ended.clone(),
    };
    let router = Router::new().route("/t", get(terminal)).with_state(state);
    Rig {
        hub,
        server,
        http: SocketServer::start(router).await,
        agent,
        relays_ended,
    }
}

impl Rig {
    /// A browser: connects, and waits for the start command the relay sends the agent; returns
    /// the browser's socket and the session id of its tunnel.
    async fn open(&mut self) -> (WsClient, String) {
        let WsOutcome::Open(ws, _) = ws_connect(self.http.addr(), "/t", &[]).await else {
            panic!("the terminal route refused the handshake");
        };
        let session = loop {
            let message = within("the start command", STEP, self.agent.recv())
                .await
                .expect("the agent stream ended")
                .expect("a status instead of a command");
            if let Some(grpc::server_to_agent::Payload::Command(command)) = message.payload
                && command.command_type == 8
            {
                break command.params["session_id"].clone();
            }
        };
        (*ws, session)
    }

    /// The stop commands (type 9) the agent has been sent so far: their session ids.
    fn stops(&mut self) -> Vec<String> {
        let mut stops = Vec::new();
        while let Ok(Ok(message)) = self.agent.try_recv() {
            if let Some(grpc::server_to_agent::Payload::Command(command)) = message.payload
                && command.command_type == 9
            {
                stops.push(command.params["session_id"].clone());
            }
        }
        stops
    }
}

/// A frame of 4 KiB (what the agent sends) that carries its number.
fn frame(n: u32) -> Vec<u8> {
    let mut frame = vec![b'y'; 4096];
    frame[..4].copy_from_slice(&n.to_be_bytes());
    frame
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn number_of(frame: &[u8]) -> u32 {
    u32::from_be_bytes(frame[..4].try_into().expect("a frame of 4 bytes or more"))
}

/// The agent's stream task: floods `sessions` (round robin) as fast as the hub takes frames,
/// like `yes` does, until `stop`. Counts the frames the hub took.
fn flood(
    hub: Arc<AgentHub>,
    server: Uuid,
    sessions: Vec<String>,
    stop: Arc<AtomicBool>,
    delivered: Arc<AtomicU32>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut n = 0u32;
        while !stop.load(Ordering::SeqCst) {
            for session in &sessions {
                hub.deliver_tunnel_data(session, frame(n), server).await;
                delivered.fetch_add(1, Ordering::SeqCst);
                n = n.wrapping_add(1);
            }
            if n.is_multiple_of(32) {
                tokio::task::yield_now().await;
            }
        }
    })
}

/// A browser that reads `frames_per_second` frames of 4 KiB every second, for `run`, under a
/// sustained flood: it must keep its tunnel, get every frame once and in order, and the hub must
/// not stop its session. The channel is really full the whole time (the flood is held back).
#[cfg(target_os = "linux")]
async fn a_steady_reader_keeps_its_tunnel(frames_per_second: u32, bound: Duration, run: Duration) {
    let mut rig = rig(bound).await;
    let (mut ws, session) = rig.open().await;
    let stop = Arc::new(AtomicBool::new(false));
    let delivered = Arc::new(AtomicU32::new(0));
    let flood = flood(
        rig.hub.clone(),
        rig.server,
        vec![session],
        stop.clone(),
        delivered.clone(),
    );
    let period = Duration::from_secs_f64(1.0 / f64::from(frames_per_second));
    let started = Instant::now();
    let mut next = tokio::time::Instant::now();
    let mut read = 0u32;
    let mut stopped = false;
    while !(stopped && flood.is_finished()) {
        if !stopped && started.elapsed() >= run {
            // the flood ends; the browser goes on reading until its last frame is out of the hub
            stop.store(true, Ordering::SeqCst);
            stopped = true;
        }
        match ws.next_event(STEP).await {
            Some(WsEvent::Binary(data)) => {
                assert_eq!(
                    number_of(&data),
                    read,
                    "a frame out of order, twice or lost"
                );
                read += 1;
            }
            Some(WsEvent::Ping(_) | WsEvent::Pong(_)) => continue,
            other => panic!(
                "the socket of a browser reading {frames_per_second} frames a second ended after \
                 {:?} and {read} frames: {other:?}; tunnels left in the hub {}, stops sent {:?}",
                started.elapsed(),
                rig.hub.tunnel_count().await,
                rig.stops(),
            ),
        }
        next += period;
        tokio::time::sleep_until(next).await;
    }
    let delivered = delivered.load(Ordering::SeqCst);
    // The flood was held back: more frames were taken than were read plus the channel holds, so
    // the channel was full and frames waited for room for most of the run.
    assert!(
        delivered >= read + 2048,
        "the flood was not held back ({delivered} frames taken, {read} read): the channel never \
         filled, the test saw no wait for room"
    );
    flood.await.expect("the flood task panicked");
    assert_eq!(rig.hub.tunnel_count().await, 1, "the tunnel was closed");
    assert!(
        rig.stops().is_empty(),
        "the hub stopped the session of a browser that was reading"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_browser_reading_30_frames_a_second_under_a_flood_keeps_its_tunnel() {
    // 120 KB/s: the QA's real stack lost this session at 5.7 s (the kernel wakes a writer after
    // about 2 MiB are gone: 17 s at this rate)
    a_steady_reader_keeps_its_tunnel(30, TUNNEL_SEND_TIMEOUT, Duration::from_secs(12)).await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_browser_reading_50_frames_a_second_under_a_flood_keeps_its_tunnel() {
    a_steady_reader_keeps_its_tunnel(50, TUNNEL_SEND_TIMEOUT, Duration::from_secs(12)).await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_browser_reading_100_frames_a_second_under_a_flood_keeps_its_tunnel() {
    // 400 KB/s: the QA's real stack lost this session at 18.7 s under the production bound; a
    // bound of 2 s shows the same cut in a few seconds (half of the 4 MiB send buffer is 5 s of
    // reading at this rate) and the test stays short
    a_steady_reader_keeps_its_tunnel(100, Duration::from_secs(2), Duration::from_secs(9)).await;
}

/// Reads whatever the socket still holds until it is over; returns how it ended.
async fn read_to_the_end(ws: &mut WsClient) -> WsEvent {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match ws.next_event(left).await {
            Some(event @ (WsEvent::Close(_) | WsEvent::Ended | WsEvent::Error(_))) => return event,
            Some(_) => continue,
            None => panic!("the socket did not end within 60 s of the browser reading again"),
        }
    }
}

/// Polls until `done` holds; returns how long it took, or panics after `limit`.
async fn until<F, Fut>(what: &str, limit: Duration, mut done: F) -> Duration
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let started = Instant::now();
    while !done().await {
        assert!(started.elapsed() < limit, "{what}: not within {limit:?}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    started.elapsed()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_browser_that_stops_reading_is_closed_at_the_bound_and_its_relay_ends_without_waiting_for_it()
 {
    let mut rig = rig(BOUND).await;
    let (mut ws, session) = rig.open().await;
    let stop = Arc::new(AtomicBool::new(false));
    let flood = flood(
        rig.hub.clone(),
        rig.server,
        vec![session.clone()],
        stop.clone(),
        Arc::new(AtomicU32::new(0)),
    );
    // the browser reads NOTHING from now on
    let hub = rig.hub.clone();
    let closed_after = until(
        "the hub closes the tunnel of a browser that reads nothing",
        Duration::from_secs(30),
        || {
            let hub = hub.clone();
            async move { hub.tunnel_count().await == 0 }
        },
    )
    .await;
    stop.store(true, Ordering::SeqCst);
    flood.await.expect("the flood task panicked");
    assert!(
        closed_after >= BOUND,
        "closed after {closed_after:?}, before the bound of {BOUND:?} could have passed"
    );
    assert_eq!(rig.stops(), vec![session], "the session is stopped once");
    // D4: the relay was stuck inside socket.send to the browser; the hub's close wakes it, it ends
    // the socket (one second at most for the close frame) and returns, though the browser is
    // still not reading
    let ended = rig.relays_ended.clone();
    let relay_ended_after = until(
        "the relay of the closed tunnel ends while its browser still does not read",
        Duration::from_secs(10),
        || {
            let ended = ended.clone();
            async move { ended.load(Ordering::SeqCst) == 1 }
        },
    )
    .await;
    assert!(
        relay_ended_after < Duration::from_secs(5),
        "the relay took {relay_ended_after:?} to end after the hub closed its tunnel"
    );
    // the browser reads again: what the kernel held, then the end of the socket
    let end = read_to_the_end(&mut ws).await;
    assert!(
        matches!(end, WsEvent::Close(_) | WsEvent::Ended | WsEvent::Error(_)),
        "{end:?}"
    );
}

/// D2 (VEZHA-241 QA): stalled tunnels of one agent used to cost its stream one bound each, in
/// turn. The ones that held frames and had none taken during the wait are closed together.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_stalled_tunnels_of_one_agent_are_closed_together_and_a_reading_one_is_kept() {
    let mut rig = rig(BOUND).await;
    let (_stalled_a, a) = rig.open().await;
    let (_stalled_b, b) = rig.open().await;
    let (mut reading, c) = rig.open().await;
    let stop = Arc::new(AtomicBool::new(false));
    // the three tunnels are flooded by ONE stream task, as the agent's stream is; the third
    // browser reads everything at once
    let flood = flood(
        rig.hub.clone(),
        rig.server,
        vec![a.clone(), b.clone(), c.clone()],
        stop.clone(),
        Arc::new(AtomicU32::new(0)),
    );
    let reader = tokio::spawn(async move {
        let mut frames = 0u32;
        loop {
            match reading.next_event(Duration::from_secs(2)).await {
                Some(WsEvent::Binary(_)) => frames += 1,
                Some(WsEvent::Ping(_) | WsEvent::Pong(_)) => {}
                Some(other) => return (frames, Some(other)),
                None => return (frames, None),
            }
        }
    });
    let hub = rig.hub.clone();
    let first = until("one tunnel is closed", Duration::from_secs(30), || {
        let hub = hub.clone();
        async move { hub.tunnel_count().await < 3 }
    })
    .await;
    let both = until("the second stalled tunnel is closed", BOUND * 3, || {
        let hub = hub.clone();
        async move { hub.tunnel_count().await < 2 }
    })
    .await;
    assert!(
        both < BOUND / 2,
        "the second stalled tunnel was closed {both:?} after the first ({first:?} into the \
         flood): one bound each, in turn"
    );
    stop.store(true, Ordering::SeqCst);
    flood.await.expect("the flood task panicked");
    let mut stops = rig.stops();
    stops.sort();
    let mut want = vec![a, b];
    want.sort();
    assert_eq!(
        stops, want,
        "one stop for each stalled session, none for the reading one"
    );
    assert_eq!(
        rig.hub.tunnel_count().await,
        1,
        "the reading browser was cut off"
    );
    let (frames, ended) = reader.await.expect("the reader panicked");
    assert!(
        ended.is_none(),
        "the reading browser's socket ended after {frames} frames: {ended:?}"
    );
    assert!(frames > 0, "the reading browser got nothing");
}

/// D4: a browser cut off while its socket still takes bytes is told why (close code 1013).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_browser_whose_tunnel_the_hub_closed_is_sent_a_close_frame_with_the_reason() {
    async fn told(ws: WebSocketUpgrade) -> Response {
        ws.on_upgrade(|mut socket| async move { crate::tell_stalled_browser(&mut socket).await })
    }
    let router = Router::new().route("/t", get(told));
    let server = SocketServer::start(router).await;
    let WsOutcome::Open(mut ws, _) = ws_connect(server.addr(), "/t", &[]).await else {
        panic!("refused");
    };
    let Some(WsEvent::Close(Some((code, reason)))) = ws.next_event(STEP).await else {
        panic!("the browser got no close frame with a code");
    };
    assert_eq!(code, 1013, "try again later");
    assert!(reason.contains("not being read"), "{reason:?}");
}

/// Source pins: the production listener and both local relays use the pieces above, and the
/// tests above drive the production code, not a copy.
#[test]
fn the_business_api_serves_on_the_listener_that_sets_the_lowat_and_the_relays_send_through_the_guard()
 {
    let main = crate::source_corpus::MAIN;
    assert!(
        main.contains("axum::serve(browser_socket::browser_listener(listener), service)"),
        "the business API must serve through BrowserListener (TCP_NOTSENT_LOWAT, VEZHA-241)"
    );
    // (VEZHA-36 O5c: the local relays of the three kinds are ONE loop, `run_browser_session`, over the tunnel of the gateway)
    for relay in ["async fn run_browser_session("] {
        let start = main.find(relay).expect("the relay is in main.rs");
        let rest = &main[start + relay.len()..];
        // (the corpus drops `pub(crate) `: the next function starts at column zero with `async fn`)
        let end = rest.find("\nasync fn ").unwrap_or(rest.len());
        let body = &rest[..end];
        assert!(
            !body.contains("socket.send("),
            "{relay} must send through `relay_send` (a send to a browser that stopped reading \
             cannot be interrupted any other way)"
        );
        assert!(
            body.contains("relay_send("),
            "{relay} sends nothing through relay_send"
        );
        assert!(
            body.contains("tell_stalled_browser("),
            "{relay} never tells the browser"
        );
    }
    let harness = include_str!("socket_harness.rs");
    assert!(
        harness.contains("browser_socket::browser_listener(listener)"),
        "the socket harness must serve like production"
    );
}
