//! VEZHA-210 (BERSERK stage 2, round 2): the failure branches of `execute_command_via_nats`, the
//! relay of a command to an agent on another node: the subscribe and the publish can fail,
//! the reply stream can close, and the wait ends after 30 s. Each answers with its own code
//! (`0x000D0009`, `0x000D000B`, `0x000D0014`, `0x000D0015`) and never a success. The flush
//! (`0x000D000A`) cannot be made to fail on its own with the real client: `Client::flush` completes
//! when the bytes are written locally (it does not wait for a server answer), and a closed client
//! already refuses the SUBSCRIBE before it; the scripted server below showed it (a server that hangs
//! up on the flush's ping still left the flush Ok). That arm stays untested, see TESTING.md.
//!
//! The NATS stub of the other tests models no failure, so the connection-level ones run against a
//! tiny scripted server of this file ([`scripted_nats`]): it speaks just enough of the protocol for
//! the real client to connect, then closes the socket at a chosen moment. The client is made with
//! `max_reconnects(1)` and a server that serves ONE connection so a closed socket ends the client (the way a node that lost its NATS for
//! good would see it) instead of being healed behind the test's back. The publish failure (a request
//! larger than the server's `max_payload`) and the timeout use the ordinary stub; the 30 s of the
//! timeout run on tokio's paused clock (the client is connected before the clock stops).

mod transport_helpers;

use crate::nats_stub::NatsStub;
use std::collections::HashMap;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use uuid::Uuid;

/// When the scripted server closes its end.
#[derive(Clone, Copy, Default)]
struct Script {
    /// Close right after answering this many pings (the handshake's ping is the first).
    close_after_pongs: Option<usize>,
    /// Close when a publish arrives.
    close_on_publish: bool,
}

/// A scripted NATS server on a loopback port; returns its URL.
async fn scripted_nats(script: Script) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            // only ONE connection is served: the listener goes away with this scope, so a
            // reconnect is refused and the client (a bounded number of attempts) gives up
            drop(listener);
            tokio::spawn(async move {
                let (read, mut write) = stream.into_split();
                let info = format!(
                    "INFO {{\"server_id\":\"SCRIPT\",\"version\":\"2.10.20\",\"proto\":1,\
                     \"host\":\"127.0.0.1\",\"port\":{port},\"headers\":true,\
                     \"max_payload\":1048576}}\r\n"
                );
                if write.write_all(info.as_bytes()).await.is_err() {
                    return;
                }
                let mut read = BufReader::new(read);
                let mut line = String::new();
                let mut pings = 0usize;
                loop {
                    line.clear();
                    if read.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let op = line.to_ascii_uppercase();
                    if op.starts_with("PING") {
                        pings += 1;
                        if write.write_all(b"PONG\r\n").await.is_err() {
                            return;
                        }
                        if script.close_after_pongs == Some(pings) {
                            return;
                        }
                    } else if (op.starts_with("PUB") || op.starts_with("HPUB"))
                        && script.close_on_publish
                    {
                        return;
                    }
                }
            });
        }
    });
    format!("nats://127.0.0.1:{port}")
}

/// A client that does not reconnect: when the server closes its socket the client is finished.
async fn client_without_reconnect(url: &str) -> async_nats::Client {
    async_nats::ConnectOptions::new()
        .max_reconnects(1)
        .reconnect_delay_callback(|_| Duration::from_millis(10))
        .connect(url)
        .await
        .expect("connect to the scripted server")
}

type Outcome = Result<axum::Json<crate::CommandResultDto>, crate::ApiError>;

async fn command(nats: &async_nats::Client, params: HashMap<String, String>) -> Outcome {
    crate::execute_command_via_nats(&crate::nats_stub::bus_of(nats), Uuid::new_v4(), 5, params)
        .await
}

fn failure(result: Outcome) -> crate::ApiError {
    match result {
        Ok(_) => panic!("the command must fail"),
        Err(error) => error,
    }
}

/// O1b integration, F3 of the O1b QA (`O1b DIFFERENCE`): this test was `a_client_that_cannot_subscribe_fails_with_0x000d0009`. A client
/// that is gone for good (its server closed the socket and it gave up) is a bus that is NOT CONNECTED, and a request on a bus that is not
/// connected is refused at once as `Down` before it subscribes anything: the relay answers 502 `0x000D000B` "NATS publish: not
/// connected ..." (the publish-failed row of the table), where it answered 502 `0x000D0009` "NATS subscribe: ..." from the subscribe
/// that the closed client refused. The status is the same 502, at once; the code of the subscribe row is pinned by the table test
/// `nats_failfast_tests::the_relay_error_table_keeps_the_code_of_every_step`, and no production client is ever closed for good
/// (`max_reconnects(None)`).
#[tokio::test]
async fn a_client_that_is_gone_for_good_is_a_502_at_once_with_0x000d000b() {
    let url = scripted_nats(Script {
        close_after_pongs: Some(1),
        ..Script::default()
    })
    .await;
    let nats = client_without_reconnect(&url).await;
    // wait until the client has noticed that the connection is gone for good: a subscribe is refused
    let mut gone = false;
    for _ in 0..200 {
        if nats.subscribe("probe".to_string()).await.is_err() {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(gone, "the client never closed");
    let started = std::time::Instant::now();
    let error = failure(command(&nats, HashMap::new()).await);
    assert_eq!(error.code, 0x000D000B, "{}", error.message);
    assert_eq!(error.status, axum::http::StatusCode::BAD_GATEWAY);
    assert!(
        error.message.starts_with("NATS publish: not connected"),
        "{}",
        error.message
    );
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn a_request_larger_than_the_servers_limit_fails_with_0x000d000b() {
    let stub = NatsStub::start().await;
    let nats = async_nats::connect(stub.url()).await.expect("connect");
    // the stub announces a max_payload of 1 MiB: a parameter of 1.1 MiB cannot be published
    let params = HashMap::from([("blob".to_string(), "x".repeat(1_100_000))]);
    let error = failure(command(&nats, params).await);
    assert_eq!(error.code, 0x000D000B, "{}", error.message);
    assert_eq!(error.status, axum::http::StatusCode::BAD_GATEWAY);
    assert!(
        error.message.starts_with("NATS publish"),
        "{}",
        error.message
    );
    assert!(
        stub.published_on("vezha.cmd.").is_empty(),
        "nothing was published"
    );
}

#[tokio::test]
async fn a_reply_stream_that_closes_while_waiting_is_a_502_agent_reply_lost() {
    // handshake and flush are answered; the publish of the request makes the server hang up, and
    // the client (no reconnect) closes the subscription of the inbox
    let url = scripted_nats(Script {
        close_on_publish: true,
        ..Script::default()
    })
    .await;
    let nats = client_without_reconnect(&url).await;
    let error = failure(
        tokio::time::timeout(Duration::from_secs(10), command(&nats, HashMap::new()))
            .await
            .expect("the answer is prompt"),
    );
    assert_eq!(error.code, 0x000D0014, "{}", error.message);
    assert_eq!(error.status, axum::http::StatusCode::BAD_GATEWAY);
    assert_eq!(error.message, "Agent reply lost");
}

#[tokio::test]
async fn an_agent_that_never_answers_is_a_504_after_30_seconds() {
    let stub = NatsStub::start().await;
    let nats = async_nats::connect(stub.url()).await.expect("connect");
    // from here on the clock only moves when everything is idle: the 30 s are virtual
    tokio::time::pause();
    let started = tokio::time::Instant::now();
    let error = failure(command(&nats, HashMap::new()).await);
    assert_eq!(error.code, 0x000D0015, "{}", error.message);
    assert_eq!(error.status, axum::http::StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(error.message, "Command timed out");
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_secs(30) && waited < Duration::from_secs(40),
        "the wait is the 30 s of the code: {waited:?}"
    );
    assert_eq!(
        stub.published_on("vezha.cmd.").len(),
        1,
        "the request was published before the wait"
    );
}

// ---------------------------------------------------------------------------------------------
// VEZHA-151 fix batch (TL review): the ingress node's hub errors cross NATS as transport errors, and
// a request nobody listens to ends at once
// ---------------------------------------------------------------------------------------------

/// An ingress node in a box: its own client subscribed to `vezha.cmd.<server>`, answering each
/// command with the REAL handler (`handle_nats_command_with`) over `hub`, the way the ingress
/// mode does. The business node is the other client, calling `execute_command_via_nats`.
async fn ingress_node(
    stub: &NatsStub,
    hub: std::sync::Arc<crate::grpc_modes::AgentHub>,
    server: Uuid,
) -> tokio::task::JoinHandle<()> {
    // (VEZHA-36 O1b: the node's listener is a subscription of a bus, whose sealer opens the command, and the REAL handler
    // `handle_nats_command` answers on the bus, the way the ingress mode does)
    let client = async_nats::connect(stub.url()).await.expect("connect");
    let bus = crate::nats_stub::bus_of(&client);
    let subject = format!("vezha.cmd.{server}");
    let mut sub = bus
        .subscribe(&vezha_application::SubjectPattern::new(subject.clone()).expect("a subject"))
        .await
        .expect("subscribe");
    client.flush().await.expect("flush");
    crate::alert_pipeline::wait_until("the ingress subscription", || {
        stub.subscriptions().contains(&subject)
    })
    .await;
    tokio::spawn(async move {
        while let Some(msg) = sub.next().await {
            crate::grpc_modes::handle_nats_command(&hub, server, msg, &bus).await;
        }
    })
}

async fn relayed(nats: &async_nats::Client, server: Uuid) -> crate::ApiError {
    failure(
        tokio::time::timeout(
            Duration::from_secs(40),
            crate::execute_command_via_nats(
                &crate::nats_stub::bus_of(nats),
                server,
                14,
                HashMap::new(),
            ),
        )
        .await
        .expect("the answer ends the wait"),
    )
}

#[tokio::test]
async fn an_ingress_node_that_does_not_hold_the_agent_answers_a_502_not_a_failed_command() {
    // the ingress node is subscribed (it will hold the agent), its hub finds nobody: "Agent not
    // connected". It was `Ok(success: false)` on the business node: a 200 for a container
    // route, a 500 `0x000D0033` for a forensic one.
    let stub = NatsStub::start().await;
    let business = async_nats::connect(stub.url()).await.expect("connect");
    let server = Uuid::new_v4();
    let hub = crate::grpc_modes::AgentHub::new();
    let _ingress = ingress_node(&stub, hub, server).await;
    let error = relayed(&business, server).await;
    assert_eq!(error.status, axum::http::StatusCode::BAD_GATEWAY);
    assert_eq!(error.code, 0x000D0012, "{}", error.message);
    assert_eq!(error.message, "Agent not connected");
    assert_eq!(
        crate::unknown_outcome_reason(&error),
        None,
        "nothing was sent"
    );
}

#[tokio::test]
async fn an_ingress_hub_that_cannot_send_answers_the_transport_502_and_records_no_outcome() {
    let stub = NatsStub::start().await;
    let business = async_nats::connect(stub.url()).await.expect("connect");
    let server = Uuid::new_v4();
    let hub = crate::grpc_modes::AgentHub::new();
    // the agent is registered and its end of the channel is gone: the send fails
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    let _registration = hub.register(server, tx).await;
    drop(rx);
    let _ingress = ingress_node(&stub, hub, server).await;
    let error = relayed(&business, server).await;
    assert_eq!(error.status, axum::http::StatusCode::BAD_GATEWAY);
    assert_eq!(error.code, 0x000D0008, "{}", error.message);
    assert_eq!(error.message, "Send to agent failed");
    assert_eq!(
        crate::unknown_outcome_reason(&error),
        None,
        "the command never left"
    );
}

#[tokio::test]
async fn an_ingress_hub_that_loses_the_waiter_answers_the_transport_502_and_a_lost_reply() {
    let stub = NatsStub::start().await;
    let business = async_nats::connect(stub.url()).await.expect("connect");
    let server = Uuid::new_v4();
    let hub = crate::grpc_modes::AgentHub::new();
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    let registration = hub.register(server, tx).await;
    let _ingress = ingress_node(&stub, hub.clone(), server).await;
    let call = {
        let business = business.clone();
        tokio::spawn(async move { relayed(&business, server).await })
    };
    // the command reaches the agent's stream, then the stream ends: the waiter is dropped
    let sent = tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .expect("the command reaches the agent");
    assert!(sent.is_some());
    assert!(
        hub.deregister_if_current(server, registration.generation)
            .await
    );
    let error = call.await.expect("the call ends");
    assert_eq!(error.status, axum::http::StatusCode::BAD_GATEWAY);
    assert_eq!(error.code, 0x000D0008, "{}", error.message);
    assert_eq!(error.message, crate::grpc_modes::COMMAND_WAITER_DROPPED);
    assert_eq!(
        crate::unknown_outcome_reason(&error),
        Some("reply_lost"),
        "the command left and the way back was lost"
    );
}

#[tokio::test]
async fn an_ingress_hub_whose_wait_ends_answers_the_relay_504_and_a_timeout_row() {
    let stub = NatsStub::start().await;
    let business = async_nats::connect(stub.url()).await.expect("connect");
    let server = Uuid::new_v4();
    let hub = crate::grpc_modes::AgentHub::new();
    let (tx, _rx) = tokio::sync::mpsc::channel(4);
    let _registration = hub.register(server, tx).await;
    let _ingress = ingress_node(&stub, hub, server).await;
    // the hub's 30 s and the relay's 30 s run on the same virtual clock: either ends first, and
    // BOTH are the 504 `0x000D0015` (a race with one answer)
    tokio::time::pause();
    let error = relayed(&business, server).await;
    assert_eq!(error.status, axum::http::StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(error.code, 0x000D0015, "{}", error.message);
    assert_eq!(error.message, "Command timed out");
    assert_eq!(crate::unknown_outcome_reason(&error), Some("timeout"));
}

#[tokio::test]
async fn the_reply_of_an_ingress_node_without_the_field_is_still_a_domain_failure() {
    // a rolling upgrade: an ingress node of the version before this field answers `success:
    // false` and the hub's text; the business node reads it as it always did
    let stub = NatsStub::start().await;
    stub.respond("vezha.cmd.", |_| {
        Some(br#"{"success":false,"output":"","error":"Agent not connected"}"#.to_vec())
    });
    let business = async_nats::connect(stub.url()).await.expect("connect");
    let axum::Json(result) = crate::execute_command_via_nats(
        &crate::nats_stub::bus_of(&business),
        Uuid::new_v4(),
        14,
        HashMap::new(),
    )
    .await
    .expect("a reply with no `transport_error` is an answer, not a transport failure");
    assert!(!result.success);
    assert_eq!(result.error.as_deref(), Some("Agent not connected"));
}

#[tokio::test]
async fn a_request_nobody_listens_to_is_a_502_agent_not_connected_at_once() {
    // no node holds the agent: the server answers the request with its own "no responders"
    // status (503, no payload). It was parsed as a command result (500 `0x00FF000D`)
    let stub = NatsStub::start().await;
    stub.answer_no_responders();
    let nats = async_nats::connect(stub.url()).await.expect("connect");
    let error = failure(
        tokio::time::timeout(Duration::from_secs(10), command(&nats, HashMap::new()))
            .await
            .expect("the answer is at once, not after the 30 s wait"),
    );
    assert_eq!(error.status, axum::http::StatusCode::BAD_GATEWAY);
    assert_eq!(error.code, 0x000D0011, "{}", error.message);
    assert_eq!(error.message, "Agent not connected");
    assert_eq!(
        crate::unknown_outcome_reason(&error),
        None,
        "nothing was sent to an agent"
    );
}
