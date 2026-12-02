//! VEZHA-36 O1b integration, F11 of the O1b QA: a golden test for EACH start site of the browser node's NATS relay (plain tier, the
//! in-process NATS stub, a real browser WebSocket, the real session functions).
//!
//! The QA's mutants N30a / N30b swapped the `(session, kind)` arguments of the two `start` call sites of `http/ws.rs`
//! (`run_tunnel_via_nats`, used by the VNC and the docker-exec relays) and `http/ws_terminal.rs` (`run_terminal_nats_with_audit`): the
//! start message then goes to `vezha.tunnel.<server>.to-agent.start-vnc.<session>` and the agent never starts the session. ONE test of
//! the whole suite noticed (`tunnel_end_tests::a_session_end_and_a_stream_end_close_with_distinct_reasons...`, by accident); the golden
//! frame tests of O1b drive `handle_ws_to_nats`, not the start. This file drives each of the THREE relays (terminal, VNC, docker exec)
//! through its real entry point and pins, on what the stub saw:
//!
//! * the subscriptions the session makes BEFORE it starts (`vezha.tunnel-out.<session>.>`, and for the terminal also
//!   `vezha.tunnel-mode.<session>.>`: the echo mode of the PTY) and that no other family is subscribed;
//! * the START message: exactly six tokens `vezha.tunnel.<server>.to-agent.<session>.<start kind>` with the session a UUID (a swap
//!   of session and kind puts a kind word where the UUID is), no reply subject, the exact payload (empty, the container id for the
//!   docker relay);
//! * one frame of the agent through a scripted source (a frame of ANOTHER owner is not relayed, the frame of the session's server is,
//!   byte for byte, to the browser's socket): the handler wiring of the subscription;
//! * the browser's keystrokes: `vezha.tunnel.<server>.to-agent.<session>.<data kind>`, the payload as sent;
//! * the STOP at the end of the session: one message, `.<stop kind>`, empty, the same session; and nothing after it.
//!
//! The same file is the golden of the order of the whole exchange: start, data, stop, on one session id.

use std::time::Duration;

use uuid::Uuid;

use crate::alert_pipeline::wait_until;
use crate::grpc_modes::AgentHub;
use crate::nats_failfast_tests::{RigState, router};
use crate::nats_stub::{NatsStub, connect_bus};
use crate::socket_harness::{SocketServer, WsEvent, WsOutcome, within, ws_connect};

/// What differs between the three relays.
struct Relay {
    path: &'static str,
    start: &'static str,
    stop: &'static str,
    /// The payload of the start message.
    start_payload: &'static [u8],
    /// The kind word of the browser's data frame (`to-agent.<session>.<this>`).
    data_kind: &'static str,
    /// Whether the session subscribes to the echo-mode subject too (the terminal only).
    mode_subscription: bool,
}

const RELAYS: [Relay; 3] = [
    Relay {
        path: "/terminal",
        start: "start-terminal",
        stop: "stop-terminal",
        start_payload: b"",
        data_kind: "terminal-data",
        mode_subscription: true,
    },
    Relay {
        path: "/vnc",
        start: "start-vnc",
        stop: "stop-vnc",
        start_payload: b"",
        data_kind: "vnc",
        mode_subscription: false,
    },
    Relay {
        path: "/docker",
        start: "start-docker-exec",
        stop: "stop-docker-exec",
        // the rig's route passes this container id (`nats_failfast_tests::docker`)
        start_payload: b"c0ffee",
        data_kind: "terminal-data",
        mode_subscription: false,
    },
];

const STEP: Duration = Duration::from_secs(10);

#[tokio::test]
async fn every_start_site_of_the_browser_nodes_relay_publishes_one_start_on_the_to_agent_subject_with_its_session_and_its_kind()
 {
    for relay in RELAYS {
        let what = relay.path;
        let stub = NatsStub::start().await;
        let bus = connect_bus(&stub.url()).await;
        let server = Uuid::new_v4();
        let relays_ended = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hub = AgentHub::new();
        let http = SocketServer::start(router(RigState {
            gateway: crate::app_state::test_gateway(&hub, Some(bus)),
            server,
            relays_ended: relays_ended.clone(),
        }))
        .await;
        let WsOutcome::Open(mut ws, _) = ws_connect(http.addr(), relay.path, &[]).await else {
            panic!("{what}: the route refused the handshake");
        };

        // the START message: the one publish of the session so far
        let to_agent = format!("vezha.tunnel.{server}.to-agent.");
        wait_until("the start message", || {
            !stub.published_on(&to_agent).is_empty()
        })
        .await;
        let published = stub.published_on(&to_agent);
        assert_eq!(
            published.len(),
            1,
            "{what}: exactly one start: {published:?}"
        );
        let start = &published[0];
        let tokens: Vec<&str> = start.subject.split('.').collect();
        assert_eq!(tokens.len(), 6, "{what}: six tokens: {}", start.subject);
        assert_eq!(
            tokens[..4],
            ["vezha", "tunnel", server.to_string().as_str(), "to-agent"],
            "{what}"
        );
        let session = tokens[4].to_string();
        assert!(
            Uuid::parse_str(&session).is_ok(),
            "{what}: the fifth token is the session id (a UUID), not {session:?}: the session and the kind were swapped"
        );
        assert_eq!(tokens[5], relay.start, "{what}: the kind of the start");
        assert_eq!(start.reply, None, "{what}: a start wants no reply");
        assert_eq!(
            start.payload, relay.start_payload,
            "{what}: the start payload"
        );

        // what the session subscribed to (before the start: the mode of the first frame is heard)
        let out_pattern = format!("vezha.tunnel-out.{session}.>");
        let mode_pattern = format!("vezha.tunnel-mode.{session}.>");
        wait_until("the tunnel-out subscription", || {
            stub.subscriptions().contains(&out_pattern)
        })
        .await;
        let mine: Vec<String> = stub
            .subscriptions()
            .into_iter()
            .filter(|s| s.contains(&session))
            .collect();
        let mut expected = vec![out_pattern.clone()];
        if relay.mode_subscription {
            expected.push(mode_pattern);
        }
        let mut seen = mine.clone();
        seen.sort();
        expected.sort();
        assert_eq!(seen, expected, "{what}: the subscriptions of the session");

        // one frame of the agent through a scripted source: another owner's frame is not relayed, the session's server's frame is
        let other = Uuid::new_v4();
        stub.inject(
            &format!("vezha.tunnel-out.{session}.terminal-data.{other}"),
            b"from another agent",
        );
        stub.inject(
            &format!("vezha.tunnel-out.{session}.terminal-data.{server}"),
            b"from the agent",
        );
        let frame = ws
            .expect_data(&format!("{what}: a frame of the agent"), STEP)
            .await;
        assert_eq!(
            frame,
            WsEvent::Binary(b"from the agent".to_vec()),
            "{what}: the handler relays the session's frame byte for byte, and only that one"
        );

        // the browser's keystrokes
        ws.send_binary(b"ls\n").await;
        wait_until("the data frame", || stub.published_on(&to_agent).len() >= 2).await;

        // the end of the session: the browser closes, the relay publishes the stop
        assert!(
            ws.send_close(1000, "bye").await,
            "{what}: the close frame was sent"
        );
        within("the relay to return", STEP, async {
            while relays_ended.load(std::sync::atomic::Ordering::SeqCst) < 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        wait_until("the stop message", || {
            stub.published_on(&to_agent).len() >= 3
        })
        .await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let all = stub.published_on("vezha.tunnel.");
        let seen: Vec<(String, Vec<u8>)> = all
            .iter()
            .map(|p| (p.subject.clone(), p.payload.clone()))
            .collect();
        let expected = vec![
            (
                format!("vezha.tunnel.{server}.to-agent.{session}.{}", relay.start),
                relay.start_payload.to_vec(),
            ),
            (
                format!(
                    "vezha.tunnel.{server}.to-agent.{session}.{}",
                    relay.data_kind
                ),
                b"ls\n".to_vec(),
            ),
            (
                format!("vezha.tunnel.{server}.to-agent.{session}.{}", relay.stop),
                Vec::new(),
            ),
        ];
        assert_eq!(
            seen, expected,
            "{what}: the whole exchange is start, data, stop, on one session, and nothing else (no second stop)"
        );
    }
}
