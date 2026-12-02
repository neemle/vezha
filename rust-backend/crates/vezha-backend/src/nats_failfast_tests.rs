//! VEZHA-36 O1b integration, fix F3 of the O1b QA (plain tier, the in-process NATS stub that can "go away"): what the callers of the
//! event bus see while NATS is DOWN.
//!
//! Before the fix a bus whose server had gone queued the publishes of its callers in the client's 2048 slots and then blocked them,
//! and a request waited its whole 30 s: the relay of a command answered 504 after 30 s where the code before O1b answered 502 at
//! once (a node that started with NATS down had no client: `None`), and a browser session hung instead of failing. The adapter
//! (`vezha-adapter-nats`, `tests/failfast_o1b.rs`) now refuses a publish and a request AT ONCE with `BusError::Down` while the client is
//! not connected, counts them (`vezha_nats_publish_dropped_down_total`) and logs one warn a minute. This file pins what the backend
//! does with that, through its REAL call paths:
//!
//! * `execute_command_via_nats` answers 502 (`0x000D000B`, "NATS publish: bus down: ...") at once, on paused time too (the 30 s of the
//!   504 are virtual there, so a refusal that waited anything would show), and publishes nothing;
//! * a browser session (`run_tunnel_session`, `run_docker_exec_session`, `run_terminal_session_with_audit`) opened while NATS is down
//!   closes its socket promptly instead of hanging (the start message is the first publish);
//! * the table `relay_error` keeps its words for `Down`.
//!
//! The telemetry publish of the agent loop (dropped, counted, never blocking) is in `grpc_modes/nats_dispatch/o1b_golden_tests.rs`
//! (`golden_the_telemetry_publish_while_nats_is_down_is_dropped_counted_and_blocks_nothing`).

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{State, ws::WebSocketUpgrade};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::get;
use uuid::Uuid;
use vezha_application::BusError;

use crate::grpc_modes::AgentHub;
use crate::nats_stub::{NatsStub, bus_of, wait_until_down};
use crate::socket_harness::{SocketServer, WsEvent, WsOutcome, within, ws_connect};

/// A bus over a client of the stub, after the stub went away and the client has seen it go.
async fn bus_of_a_server_that_went_away() -> (crate::SharedBus, NatsStub) {
    let stub = NatsStub::start().await;
    let client = async_nats::connect(stub.url()).await.expect("connect");
    let bus = bus_of(&client);
    stub.go_away();
    wait_until_down(&bus).await;
    (bus, stub)
}

/// The relay of a command, through the real call path, with the server gone, on PAUSED time: the 30 s deadline of the request would
/// show as 30 s of virtual time and a 504 (`an_agent_that_never_answers_is_a_504_after_30_seconds` is the same call with the server
/// there). A refusal takes no time at all, and nothing is published.
#[tokio::test]
async fn a_command_relayed_while_nats_is_down_is_a_502_at_once_not_a_504_after_30_seconds() {
    let (bus, stub) = bus_of_a_server_that_went_away().await;
    tokio::time::pause();
    let virtual_start = tokio::time::Instant::now();
    let real_start = Instant::now();
    let outcome = crate::execute_command_via_nats(&bus, Uuid::new_v4(), 5, HashMap::new()).await;
    let Err(error) = outcome else {
        panic!("a command relayed with NATS down must fail")
    };
    assert_eq!(error.status, StatusCode::BAD_GATEWAY, "{}", error.message);
    assert_eq!(error.code, 0x000D000B, "{}", error.message);
    assert!(
        error.message.starts_with("NATS publish: not connected"),
        "{}",
        error.message
    );
    assert!(
        virtual_start.elapsed() < Duration::from_secs(1),
        "the refusal waited: {:?} of virtual time (the 504 of before took 30 s)",
        virtual_start.elapsed()
    );
    assert!(real_start.elapsed() < Duration::from_secs(1));
    assert!(
        stub.published_on("vezha.cmd.").is_empty(),
        "nothing was published"
    );
    // the outcome is not an "unknown outcome" of a command that may have run: nothing went out
    assert_eq!(crate::unknown_outcome_reason(&error), None);
}

/// The words of the relay for a bus that is down (`## VEZHA-36 O1b`, "The relay codes"): the status 502 of the code before O1b, the
/// publish-failed code, the adapter's own text. Pinned apart from the call so that a change of either side is a visible change here.
#[test]
fn the_relay_error_table_answers_down_with_a_502_and_the_buses_words() {
    let error = crate::relay_error(&BusError::Down(
        "not connected to the NATS server (the message was refused, not queued)".to_string(),
    ));
    assert_eq!(error.status, StatusCode::BAD_GATEWAY);
    assert_eq!(error.code, 0x000D000B);
    assert_eq!(
        error.message,
        "NATS publish: not connected to the NATS server (the message was refused, not queued)"
    );
}

/// The code and the status of every step of the relay (`## VEZHA-36 O1b`, "The relay codes"), so that the row a call path can no longer
/// reach (the subscribe of a client that is closed for good: since F3 such a bus is `Down` before it subscribes) is still pinned.
#[test]
fn the_relay_error_table_keeps_the_code_of_every_step() {
    for (error, status, code, text) in [
        (
            BusError::SubscribeFailed("closed".to_string()),
            StatusCode::BAD_GATEWAY,
            0x000D0009,
            "NATS subscribe: closed",
        ),
        (
            BusError::FlushFailed("slow".to_string()),
            StatusCode::BAD_GATEWAY,
            0x000D000A,
            "NATS flush: slow",
        ),
        (
            BusError::PublishFailed("full".to_string()),
            StatusCode::BAD_GATEWAY,
            0x000D000B,
            "NATS publish: full",
        ),
        (
            BusError::NoResponders,
            StatusCode::BAD_GATEWAY,
            0x000D0011,
            "Agent not connected",
        ),
        (
            BusError::NotConfigured,
            StatusCode::BAD_GATEWAY,
            0x000D0011,
            "Agent not connected",
        ),
        (
            BusError::ReplyLost,
            StatusCode::BAD_GATEWAY,
            0x000D0014,
            "Agent reply lost",
        ),
        (
            BusError::Timeout,
            StatusCode::GATEWAY_TIMEOUT,
            0x000D0015,
            "Command timed out",
        ),
    ] {
        let answered = crate::relay_error(&error);
        assert_eq!(
            (answered.status, answered.code, answered.message.as_str()),
            (status, code, text),
            "{error:?}"
        );
    }
}

/// What the routes of the browser-session rigs need (shared with `nats_start_golden_tests`).
#[derive(Clone)]
pub(crate) struct RigState {
    pub(crate) server: Uuid,
    /// The agent gateway of the rig (VEZHA-36 O5c): the hub and, behind the bus of the rig, the relay.
    pub(crate) gateway: Arc<dyn vezha_application::AgentGateway>,
    pub(crate) relays_ended: Arc<AtomicUsize>,
}

/// The three routes of a rig: `/terminal`, `/vnc` and `/docker`, each the real session function of the browser node.
pub(crate) fn router(state: RigState) -> Router {
    Router::new()
        .route("/terminal", get(terminal))
        .route("/vnc", get(vnc))
        .route("/docker", get(docker))
        .with_state(state)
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

/// A browser of each kind, opened while NATS is down and the agent is on no node this one can reach (no local agent: the NATS path):
/// the socket closes within the bound and the relay returns, where it used to hang on the first publish (the start message) until NATS
/// came back. The session leaves nothing behind: no tunnel, no live session counted.
#[tokio::test]
async fn a_browser_session_opened_while_nats_is_down_closes_promptly_for_every_kind() {
    const CLOSE_BOUND: Duration = Duration::from_secs(3);
    let (bus, _stub) = bus_of_a_server_that_went_away().await;
    let hub = AgentHub::new();
    let relays_ended = Arc::new(AtomicUsize::new(0));
    let server = Uuid::new_v4();
    let gateway = crate::app_state::test_gateway(&hub, Some(bus));
    let http = SocketServer::start(router(RigState {
        server,
        gateway: gateway.clone(),
        relays_ended: relays_ended.clone(),
    }))
    .await;
    for (done, path) in ["/terminal", "/vnc", "/docker"].into_iter().enumerate() {
        let started = Instant::now();
        let WsOutcome::Open(mut ws, _) = ws_connect(http.addr(), path, &[]).await else {
            panic!("{path}: the route refused the handshake");
        };
        let end = loop {
            match ws.next_event(CLOSE_BOUND).await {
                Some(event @ (WsEvent::Close(_) | WsEvent::Ended | WsEvent::Error(_))) => {
                    break event;
                }
                Some(WsEvent::Ping(_) | WsEvent::Pong(_)) => continue,
                other => panic!(
                    "{path}: the socket was not closed within {CLOSE_BOUND:?} of a session opened with NATS down ({other:?}); it used to hang"
                ),
            }
        };
        let took = started.elapsed();
        eprintln!("nats_failfast: {path}: closed after {took:?} ({end:?})");
        within("the relay to return", CLOSE_BOUND, async {
            while relays_ended.load(Ordering::SeqCst) < done + 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        let counts = gateway.live_session_counts(None).await;
        assert_eq!(
            (counts.terminals, counts.vnc, counts.docker_exec),
            (0, 0, 0),
            "{path}: no live session counted"
        );
        assert_eq!(hub.tunnel_count().await, 0, "{path}");
    }
}
