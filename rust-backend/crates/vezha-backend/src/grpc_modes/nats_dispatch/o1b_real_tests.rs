//! VEZHA-36 O1b: the backend's NATS sites against a REAL server (`nats:2-alpine`), end to end. Every test is `#[ignore]`d (the plain tier
//! has no server and no `VEZHA_TEST_*` variable) and has `real_nats` in its name, so the runner picks exactly these:
//!
//! ```text
//! VEZHA_TEST_NATS_URL=nats://<host>:4222 VEZHA_TEST_NATS_MONITOR=<host>:8222 bash scripts/ci/adapter-nats-tests.sh
//! ```
//!
//! They were written against the code BEFORE O1b (green there: the golden, written first) and carry the O1b seam: the handle the call
//! sites take (`seam::Nats`) and nothing else changed. They drive the real call sites through real sockets: the request site
//! (`execute_command_via_nats`) against the command listener of an ingress node (`run_nats_command_listener`, the responder side:
//! `handle_nats_command_with`), unkeyed and keyed (a child process: the key is process-wide), the no-responders answer, a browser
//! frame published by `handle_ws_to_nats` and read by a raw client, the config subscriber fed by a raw client.
//!
//! A subscription of one connection is not visible to ANOTHER connection the moment `subscribe` returns (`Client::flush` is a socket
//! flush, not a PING / PONG: `## VEZHA-36 O1a QA and TL review`, F13), so a test that publishes from a second connection repeats its
//! publish until the effect is seen, or waits for a message of its own connection to come back (`raw_ready`).

use super::*;
use crate::alert_pipeline::wait_for;
use crate::nats_keyed_tests::{child_prelude, peer, run_child};
use crate::nats_o1b_golden_tests::seam;
use futures_util::StreamExt;
use std::time::Duration;

const NEEDS: &str =
    "needs VEZHA_TEST_NATS_URL (a disposable NATS server, see rust-backend/TESTING.md)";

fn url() -> String {
    std::env::var("VEZHA_TEST_NATS_URL").expect(NEEDS)
}

/// A connection to the real server (the raw client of a test, or the handle of a site: see the seam).
async fn raw() -> async_nats::Client {
    async_nats::connect(url())
        .await
        .expect("connect to the server")
}

async fn site_handle() -> seam::Nats {
    seam::connect_url(&url()).await
}

/// Waits until the server knows the subscription of `client` on `subject`: a message the connection publishes to itself comes back.
async fn raw_ready(client: &async_nats::Client, subject: &str, sub: &mut async_nats::Subscriber) {
    client
        .publish(subject.to_owned(), bytes::Bytes::from_static(b"__ready__"))
        .await
        .unwrap();
    client.flush().await.unwrap();
    loop {
        let message = tokio::time::timeout(Duration::from_secs(5), sub.next())
            .await
            .expect("the readiness probe came back")
            .expect("open");
        if message.payload.as_ref() == b"__ready__" {
            return;
        }
    }
}

/// An ingress node's listener for `server` on its own connection; the readiness of the subscriptions is proved by a probe request.
async fn start_listener(
    hub: &Arc<AgentHub>,
    server: Uuid,
) -> (
    tokio::task::JoinHandle<()>,
    tokio_util::sync::CancellationToken,
) {
    let nats = site_handle().await;
    let cancel = tokio_util::sync::CancellationToken::new();
    let task = tokio::spawn(run_nats_command_listener(
        seam::some(&nats),
        hub.clone(),
        server,
        cancel.clone(),
    ));
    (task, cancel)
}

async fn command_to(server: Uuid, nats: &seam::Nats) -> Result<(), crate::ApiError> {
    crate::execute_command_via_nats(nats, server, 5, HashMap::new())
        .await
        .map(|_| ())
}

/// A request until a listener answers: the first requests of a test race the listener's SUB on the server (they are answered
/// `503 no responders`, which is also a legitimate answer of the real server and is pinned by its own test below).
async fn request_until_answered(server: Uuid, nats: &seam::Nats) -> crate::ApiError {
    for _ in 0..100 {
        match command_to(server, nats).await {
            Err(e) if e.code == crate::codes::ERR_AGENT_NOT_CONNECTED => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => return e,
            Ok(()) => panic!("an agent that is not connected ran the command"),
        }
    }
    panic!("the listener never answered");
}

#[tokio::test]
#[ignore = "needs a real NATS server (VEZHA_TEST_NATS_URL)"]
async fn real_nats_golden_a_request_with_no_listener_is_answered_not_connected_at_once() {
    let nats = site_handle().await;
    let started = std::time::Instant::now();
    let e = command_to(Uuid::new_v4(), &nats)
        .await
        .expect_err("nobody listens");
    assert_eq!(e.code, crate::codes::ERR_AGENT_NOT_CONNECTED);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the server's 503 ends the wait at once"
    );
}

#[tokio::test]
#[ignore = "needs a real NATS server (VEZHA_TEST_NATS_URL)"]
async fn real_nats_golden_a_request_reaches_the_command_listener_and_its_answer_comes_back_unkeyed()
{
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (task, cancel) = start_listener(&hub, server).await;
    let nats = site_handle().await;
    let e = request_until_answered(server, &nats).await;
    // no agent is connected to that hub: the listener answers with the transport error word, which the requester maps
    assert_eq!(e.code, crate::codes::ERR_AGENT_HUB_NOT_CONNECTED);
    cancel.cancel();
    let _ = task.await;
}

#[test]
#[ignore = "needs a real NATS server (VEZHA_TEST_NATS_URL)"]
fn real_nats_golden_keyed_a_request_and_its_answer_cross_a_real_server_sealed() {
    run_child(
        "grpc_modes::nats_dispatch::o1b_real_tests::child::real_nats_keyed_request_and_answer",
        &[],
    );
}

#[tokio::test]
#[ignore = "needs a real NATS server (VEZHA_TEST_NATS_URL)"]
async fn real_nats_golden_a_browser_frame_is_published_on_the_to_agent_subject_and_read_by_a_raw_client()
 {
    let observer = raw().await;
    let server = Uuid::new_v4();
    let session = "real-sess";
    let subject = format!("vezha.tunnel.{server}.to-agent.{session}.terminal-data");
    let mut sub = observer.subscribe(subject.clone()).await.unwrap();
    raw_ready(&observer, &subject, &mut sub).await;
    let nats = site_handle().await;
    assert!(
        crate::nats_o1b_golden_tests::seam::handle_ws_to_nats(
            &nats,
            server,
            session,
            "terminal",
            Some(Ok(axum::extract::ws::Message::Binary(
                b"ls\n".to_vec().into()
            ))),
        )
        .await
    );
    let message = tokio::time::timeout(Duration::from_secs(5), sub.next())
        .await
        .expect("the frame arrived")
        .expect("open");
    assert_eq!(message.subject.as_str(), subject);
    assert!(message.reply.is_none());
    assert_eq!(
        message.payload.as_ref(),
        b"ls\n",
        "unkeyed: the payload as it is"
    );
}

#[tokio::test]
#[ignore = "needs a real NATS server (VEZHA_TEST_NATS_URL)"]
async fn real_nats_golden_the_config_subscriber_takes_a_push_a_raw_client_publishes() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let nats = site_handle().await;
    let cancel = tokio_util::sync::CancellationToken::new();
    let task = tokio::spawn(run_nats_config_sub(
        nats,
        hub.clone(),
        server,
        cancel.clone(),
    ));
    let publisher = raw().await;
    let subject = format!("vezha.config.{server}");
    let push = br#"{"active_collectors":[1],"process_entry_limit":55}"#;
    // repeat until the server routes it (the subscription of the site is not yet known to this connection)
    for _ in 0..100 {
        publisher
            .publish(subject.clone(), bytes::Bytes::from_static(push))
            .await
            .unwrap();
        publisher.flush().await.unwrap();
        if hub
            .remote_on_demand
            .read()
            .await
            .get(&server)
            .is_some_and(|c| c.process_entry_limit == 55)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    wait_for("the push to be cached", || async {
        hub.remote_on_demand
            .read()
            .await
            .get(&server)
            .is_some_and(|c| c.process_entry_limit == 55)
    })
    .await;
    cancel.cancel();
    let _ = task.await;
}

/// A forwarding TCP proxy a test can cut and bring back on the same local port (the real server cannot be stopped by a test: the
/// runner shares it). The port is below the OS's ephemeral range and HELD from the start (bound, not listening: connections are
/// refused until the first `start`), so that no client's source port can equal it and nobody else can take it (F8 of the O1b QA: a
/// client that connects to a closed port of the ephemeral range can be handed the same number as its source port and connect to itself).
struct CutProxy {
    addr: std::net::SocketAddr,
    held: Option<tokio::net::TcpSocket>,
    acceptor: Option<tokio::task::JoinHandle<()>>,
    conns: Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>,
}

impl CutProxy {
    fn hold() -> CutProxy {
        let low = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
            .ok()
            .and_then(|text| {
                text.split_whitespace()
                    .next()
                    .and_then(|n| n.parse::<u16>().ok())
            })
            .unwrap_or(32_768);
        let (first, last) = (16_000u16, 29_999u16.min(low.saturating_sub(1)).max(16_001));
        let span = u32::from(last - first) + 1;
        let start = std::process::id().wrapping_mul(7919) % span;
        for step in 0..span {
            let port = first + u16::try_from((start + step) % span).unwrap_or(0);
            let addr: std::net::SocketAddr = ([127, 0, 0, 1], port).into();
            let Ok(socket) = tokio::net::TcpSocket::new_v4() else {
                continue;
            };
            // no SO_REUSEADDR while only held: with it two sockets could both hold the number
            if socket.bind(addr).is_ok() {
                return CutProxy {
                    addr,
                    held: Some(socket),
                    acceptor: None,
                    conns: Arc::new(std::sync::Mutex::new(Vec::new())),
                };
            }
        }
        panic!("no free port in {first}..={last}");
    }

    fn url(&self) -> String {
        format!("nats://{}", self.addr)
    }

    async fn start(&mut self) {
        let listener = match self.held.take() {
            Some(socket) => {
                socket.set_reuseaddr(true).expect("SO_REUSEADDR");
                socket.listen(1024).expect("listen on the held port")
            }
            None => {
                let mut bound = None;
                for _ in 0..100 {
                    match tokio::net::TcpListener::bind(self.addr).await {
                        Ok(listener) => {
                            bound = Some(listener);
                            break;
                        }
                        Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                    }
                }
                bound.expect("the proxy port could not be bound again")
            }
        };
        let upstream = url().trim_start_matches("nats://").to_string();
        let conns = self.conns.clone();
        self.acceptor = Some(tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let upstream = upstream.clone();
                let task = tokio::spawn(async move {
                    if let Ok(mut server) = tokio::net::TcpStream::connect(upstream).await {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                    }
                });
                conns.lock().unwrap().push(task);
            }
        }));
    }

    /// The port closes and every connection is cut.
    fn stop(&mut self) {
        if let Some(acceptor) = self.acceptor.take() {
            acceptor.abort();
        }
        for task in self.conns.lock().unwrap().drain(..) {
            task.abort();
        }
    }
}

/// O1b integration, F3 of the O1b QA, against a REAL server: the bus the composition builds (`NatsEventBus::connect`, the policy of the
/// backend, the process-wide sealer) reaches the server through a proxy; the proxy is cut. A command relayed meanwhile is a 502
/// `0x000D000B` "NATS publish: not connected ..." AT ONCE (before: a 504 after 30 s), a browser frame is refused at once, and when the
/// server is reachable again the relay works with no restart (the first request answered by the ingress node's listener within the
/// reconnect bound).
#[tokio::test]
#[ignore = "needs a real NATS server (VEZHA_TEST_NATS_URL)"]
async fn real_nats_failfast_a_command_while_the_server_is_cut_is_a_502_at_once_and_the_relay_works_again_when_it_returns()
 {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (task, cancel) = start_listener(&hub, server).await;
    let mut proxy = CutProxy::hold();
    proxy.start().await;
    let adapter = Arc::new(
        vezha_adapter_nats::NatsEventBus::connect(
            &vezha_adapter_nats::NatsConnect {
                url: proxy.url(),
                ..Default::default()
            },
            vezha_adapter_nats::ConnectPolicy::default(),
            Arc::new(crate::nats_auth::adapter_sealer::AuthSealer::process_wide()),
        )
        .await
        .expect("a bus"),
    );
    let nats: seam::Nats = adapter.clone();
    assert!(adapter.is_connected());
    // up: the ingress node's listener answers (no agent in its hub: the transport error word, mapped by the requester)
    let up = request_until_answered(server, &nats).await;
    assert_eq!(up.code, crate::codes::ERR_AGENT_HUB_NOT_CONNECTED);

    // cut
    proxy.stop();
    let noticed = std::time::Instant::now();
    while adapter.is_connected() && noticed.elapsed() < Duration::from_secs(5) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(!adapter.is_connected(), "the loss was not seen");
    let started = std::time::Instant::now();
    let error = command_to(server, &nats)
        .await
        .expect_err("the server is cut");
    let relay_took = started.elapsed();
    assert_eq!(error.status, axum::http::StatusCode::BAD_GATEWAY);
    assert_eq!(error.code, 0x000D000B, "{}", error.message);
    assert!(
        error.message.starts_with("NATS publish: not connected"),
        "{}",
        error.message
    );
    assert!(relay_took < Duration::from_secs(1), "{relay_took:?}");
    let frame = std::time::Instant::now();
    let kept = crate::nats_o1b_golden_tests::seam::handle_ws_to_nats(
        &nats,
        server,
        "cut-sess",
        "terminal",
        Some(Ok(axum::extract::ws::Message::Binary(b"x".to_vec().into()))),
    )
    .await;
    assert!(!kept, "a frame the bus refused ends the session");
    assert!(frame.elapsed() < Duration::from_secs(1));
    assert!(adapter.counters().dropped_down >= 2);

    // back: the relay works again with no restart, within the reconnect bound
    proxy.start().await;
    let returned = std::time::Instant::now();
    let mut again = None;
    while returned.elapsed() < Duration::from_secs(10) {
        match command_to(server, &nats).await {
            Err(e) if e.code == crate::codes::ERR_AGENT_HUB_NOT_CONNECTED => {
                again = Some(returned.elapsed());
                break;
            }
            _ => tokio::time::sleep(Duration::from_millis(25)).await,
        }
    }
    let again = again.expect("the relay did not work again within 10 s of the server's return");
    eprintln!(
        "real_nats_failfast: cut: the relay answered 502 in {relay_took:?}, worked again {again:?} after the return"
    );
    assert!(again < Duration::from_secs(4), "{again:?}");
    proxy.stop();
    cancel.cancel();
    let _ = task.await;
}

mod child {
    use super::*;

    /// The keyed request: a raw client reads the sealed command (it verifies for the subject AND the inbox), the listener of a hub
    /// answers sealed for the inbox, and the requester takes it; an unkeyed raw responder's plain answer is ignored.
    #[tokio::test]
    #[ignore = "needs a real NATS server (VEZHA_TEST_NATS_URL), run in a child process by the parent test"]
    async fn real_nats_keyed_request_and_answer() {
        if !child_prelude() {
            return;
        }
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        let (task, cancel) = start_listener(&hub, server).await;
        let nats = site_handle().await;
        let e = request_until_answered(server, &nats).await;
        assert_eq!(
            e.code,
            crate::codes::ERR_AGENT_HUB_NOT_CONNECTED,
            "the signed request was opened by the listener and its signed answer by the requester"
        );
        cancel.cancel();
        let _ = task.await;

        // a raw responder that answers PLAIN is ignored by a keyed requester: the wait ends at its deadline, not with the forged
        // answer; checked with a raw subscriber that reads the command and replies at once with an unsigned body
        let observer = raw().await;
        let other = Uuid::new_v4();
        let subject = format!("vezha.cmd.{other}");
        let mut sub = observer.subscribe(subject.clone()).await.unwrap();
        raw_ready(&observer, &subject, &mut sub).await;
        let reply_observer = observer.clone();
        let responder = tokio::spawn(async move {
            let message = sub.next().await.expect("the command");
            assert!(
                message
                    .payload
                    .starts_with(crate::nats_auth::ENVELOPE_MAGIC),
                "a keyed node's command is sealed"
            );
            let reply = message.reply.clone().expect("a reply subject");
            // the command verifies for its subject AND its inbox
            peer()
                .verify_reply(
                    message.subject.as_str(),
                    Some(reply.as_str()),
                    &message.payload,
                )
                .expect("the command verifies");
            reply_observer
                .publish(
                    reply,
                    bytes::Bytes::from_static(br#"{"success":true,"output":"x","error":""}"#),
                )
                .await
                .unwrap();
            reply_observer.flush().await.unwrap();
        });
        let outcome = tokio::time::timeout(Duration::from_secs(3), command_to(other, &nats)).await;
        assert!(
            outcome.is_err(),
            "an unsigned answer must not end a keyed request (it waits for the real one): {outcome:?}"
        );
        responder.await.unwrap();
    }
}
