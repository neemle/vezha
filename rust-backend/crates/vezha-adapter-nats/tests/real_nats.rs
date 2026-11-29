//! VEZHA-36 O1a: `NatsEventBus` against a REAL NATS server. Every test is `#[ignore]`d (the plain tier runs no server): run them with
//!
//! ```text
//! VEZHA_TEST_NATS_URL=nats://<host>:4222 [VEZHA_TEST_NATS_MONITOR=<host>:8222] \
//!     cargo test -p vezha-adapter-nats --test real_nats -- --ignored
//! ```
//!
//! against a DISPOSABLE server (`docker run --rm --name r8o1a-nats --network vezha165-net nats:2 -m 8222`; the recipe is in
//! `rust-backend/TESTING.md`, `## VEZHA-36 O1a`). The tests publish to the real subjects of the backend (`vezha.telemetry.accepted`,
//! `vezha.cmd.<id>` ...), so the server must not be a deployment's. The monitoring port is needed by the tests that count the
//! server's subscriptions of one connection (`/connz`), which are skipped (they fail with a clear message) without it.
//!
//! What runs here: the contract suites of `vezha-application` (`port_contract_event_bus`, `_edges`, `_timeout`, `_kinds`) through the
//! adapter, plain and with a sealer; the wire of the sealed and the plain subjects read with a raw client; the request exchange
//! with a raw responder (sealed command, sealed answer, a forged reply that must not cut the wait short); F8 (a peer publishes
//! `x.a.>` and the loop goes on); the classification of a payload over the server's limit; the absolute deadline; and that a
//! request leaves no subscription behind, finished or cancelled.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_nats::Client;
use bytes::Bytes;
use futures_util::StreamExt;
use uuid::Uuid;
use vezha_adapter_nats::NatsEventBus;
use vezha_application::testing::{
    port_contract_event_bus, port_contract_event_bus_edges, port_contract_event_bus_kinds,
    port_contract_event_bus_timeout,
};
use vezha_application::{
    BusError, EventBus, Sealer, Subject, SubjectPattern, Subjects, Subscription,
};

const NEEDS: &str =
    "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)";

fn url() -> String {
    std::env::var("VEZHA_TEST_NATS_URL").expect(NEEDS)
}

/// How long the whole test binary may run (it takes about 4 s): a suite that waits for a message an implementation never delivers (a
/// broken seal, a loop that ended) would wait for ever, and the contract suites have no timer of their own.
const WHOLE_BINARY_BOUND: Duration = Duration::from_secs(150);

fn arm_watchdog() {
    static ARMED: std::sync::Once = std::sync::Once::new();
    ARMED.call_once(|| {
        std::thread::spawn(|| {
            std::thread::sleep(WHOLE_BINARY_BOUND);
            eprintln!(
                "real_nats: still running after {WHOLE_BINARY_BOUND:?}: a test is waiting for a message nobody delivers; aborting the run"
            );
            std::process::exit(101);
        });
    });
}

async fn connect() -> Client {
    arm_watchdog();
    async_nats::connect(url())
        .await
        .expect("connect to the disposable NATS server")
}

/// The tests that publish to the singleton subjects of the registry (`vezha.telemetry.accepted` ...) must not run at the same time
/// (every subscriber of such a subject hears every test).
static SINGLETONS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn serial() -> tokio::sync::MutexGuard<'static, ()> {
    SINGLETONS.lock().await
}

fn fresh(tag: &str) -> String {
    format!("contract.{tag}.{}", Uuid::new_v4().simple())
}

fn subject(text: &str) -> Subject {
    Subject::new(text).unwrap()
}

fn pattern(text: &str) -> SubjectPattern {
    SubjectPattern::new(text).unwrap()
}

/// A sealer with a visible format (`S<subject>|<reply>|<payload>`): the wire tests read it with a raw client.
struct TestSealer;

impl TestSealer {
    fn prefix(subject: &str, reply: Option<&str>) -> Vec<u8> {
        format!("S{subject}|{}|", reply.unwrap_or("-")).into_bytes()
    }
}

impl Sealer for TestSealer {
    fn seal(&self, subject: &Subject, reply: Option<&Subject>, payload: Bytes) -> Bytes {
        let mut wire = Self::prefix(subject.as_str(), reply.map(Subject::as_str));
        wire.extend_from_slice(&payload);
        Bytes::from(wire)
    }

    fn open(&self, subject: &Subject, reply: Option<&Subject>, wire: Bytes) -> Option<Bytes> {
        let prefix = Self::prefix(subject.as_str(), reply.map(Subject::as_str));
        wire.strip_prefix(prefix.as_slice())
            .map(Bytes::copy_from_slice)
    }
}

async fn plain_bus() -> (NatsEventBus, Client) {
    let client = connect().await;
    (NatsEventBus::new(client.clone()), client)
}

async fn sealed_bus() -> (NatsEventBus, Client) {
    let client = connect().await;
    (
        NatsEventBus::with_sealer(client.clone(), Arc::new(TestSealer)),
        client,
    )
}

fn sleep_for(d: Duration) -> Pin<Box<dyn Future<Output = ()>>> {
    Box::pin(tokio::time::sleep(d))
}

/// What a subscriber publishes to itself to learn that the server knows its subscription.
const READY: &[u8] = b"__ready__";

/// `Client::flush` of async-nats 0.53 flushes the client's own socket (the connection handler answers a flush when `poll_flush` of the
/// writer is ready); it is NOT a round trip to the server. On ONE connection that is enough (its SUB precedes its PUB on the wire), but
/// when ANOTHER connection publishes, the server may not know the subscription yet: a message goes nowhere, and a request is answered
/// `503 no responders`. These tests hung one run in four before they waited for this: a subscription is READY when a message its own
/// connection publishes to it has come back.
async fn raw_ready(client: &Client, subject: &str, sub: &mut async_nats::Subscriber) {
    client
        .publish(subject.to_owned(), Bytes::from_static(READY))
        .await
        .unwrap();
    loop {
        let message = tokio::time::timeout(Duration::from_secs(10), sub.next())
            .await
            .expect("the raw subscription became ready")
            .expect("the raw subscription is alive");
        if message.payload.as_ref() == READY {
            return;
        }
    }
}

/// [`raw_ready`] for a subscription of the bus under test (the probe goes through the bus, sealed or not as its subject says).
async fn bus_ready(bus: &NatsEventBus, subject: &Subject, sub: &mut Box<dyn Subscription>) {
    bus.publish(subject, Bytes::from_static(READY))
        .await
        .unwrap();
    loop {
        let message = tokio::time::timeout(Duration::from_secs(10), sub.next())
            .await
            .expect("the bus subscription became ready")
            .expect("the bus subscription is alive");
        if message.payload.as_ref() == READY {
            return;
        }
    }
}

// ---- the contract suites of the port

#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn the_event_bus_contract_runs_against_a_real_nats_server() {
    let (bus, _) = plain_bus().await;
    port_contract_event_bus(&bus, &fresh("bus")).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn the_event_bus_edges_contract_runs_against_a_real_nats_server() {
    let (bus, _) = plain_bus().await;
    port_contract_event_bus_edges(&bus, &fresh("edges")).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn the_event_bus_timeout_contract_runs_against_a_real_nats_server() {
    let (bus, _) = plain_bus().await;
    port_contract_event_bus_timeout(&bus, &fresh("timeout"), &sleep_for).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn the_kinds_contract_runs_against_a_real_nats_server_with_no_sealer() {
    let _one = serial().await;
    let (bus, _) = plain_bus().await;
    port_contract_event_bus_kinds(&bus, Uuid::new_v4()).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn the_kinds_contract_runs_against_a_real_nats_server_with_a_sealer() {
    let _one = serial().await;
    let (bus, _) = sealed_bus().await;
    port_contract_event_bus_kinds(&bus, Uuid::new_v4()).await;
    assert_eq!(
        bus.counters().dropped_unopened,
        0,
        "everything the bus sealed, it opened"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn every_port_contract_passes_with_a_sealer_wired_because_the_plain_subjects_are_not_touched()
{
    let (bus, _) = sealed_bus().await;
    port_contract_event_bus(&bus, &fresh("sbus")).await;
    port_contract_event_bus_edges(&bus, &fresh("sedges")).await;
    port_contract_event_bus_timeout(&bus, &fresh("stimeout"), &sleep_for).await;
}

// ---- the wire: what a sealed and what a plain subject carry

#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn a_sealed_subject_goes_out_sealed_and_a_plain_one_goes_out_as_it_is() {
    let _one = serial().await;
    let (bus, _) = sealed_bus().await;
    let raw = connect().await;
    let id = Uuid::new_v4();
    let cmd = Subjects::cmd(id);
    let session = format!("s-{}", id.simple());
    let tunnel = Subjects::tunnel_to_agent(id, &session, "terminal-data").unwrap();
    let telemetry = Subjects::telemetry_accepted();
    let mut raw_cmd = raw.subscribe(cmd.as_str().to_owned()).await.unwrap();
    let mut raw_tunnel = raw.subscribe(tunnel.as_str().to_owned()).await.unwrap();
    let mut raw_telemetry = raw.subscribe(telemetry.as_str().to_owned()).await.unwrap();
    raw_ready(&raw, cmd.as_str(), &mut raw_cmd).await;
    raw_ready(&raw, tunnel.as_str(), &mut raw_tunnel).await;
    raw_ready(&raw, telemetry.as_str(), &mut raw_telemetry).await;

    bus.publish(&cmd, Bytes::from_static(b"{\"command_type\":1}"))
        .await
        .unwrap();
    bus.publish(&tunnel, Bytes::from_static(b"keys"))
        .await
        .unwrap();
    bus.publish(&telemetry, Bytes::from_static(b"{\"server\":1}"))
        .await
        .unwrap();

    let got = raw_cmd.next().await.unwrap();
    let mut want = TestSealer::prefix(cmd.as_str(), None);
    want.extend_from_slice(b"{\"command_type\":1}");
    assert_eq!(
        got.payload.as_ref(),
        want.as_slice(),
        "cmd is sealed for its subject"
    );
    let got = raw_tunnel.next().await.unwrap();
    let mut want = TestSealer::prefix(tunnel.as_str(), None);
    want.extend_from_slice(b"keys");
    assert_eq!(
        got.payload.as_ref(),
        want.as_slice(),
        "a tunnel frame is sealed"
    );
    let got = raw_telemetry.next().await.unwrap();
    assert_eq!(
        got.payload.as_ref(),
        b"{\"server\":1}",
        "telemetry.accepted is not touched"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn a_sealed_subject_is_opened_on_receive_and_what_does_not_open_is_dropped_not_delivered() {
    let (bus, _) = sealed_bus().await;
    let raw = connect().await;
    let id = Uuid::new_v4();
    let config = Subjects::config(id);
    let mut sub = bus
        .subscribe(&SubjectPattern::exact(&config))
        .await
        .unwrap();
    bus_ready(&bus, &config, &mut sub).await;
    // an unsigned push, a push sealed for another subject, then a good one
    raw.publish(
        config.as_str().to_owned(),
        Bytes::from_static(b"{\"active_collectors\":[1]}"),
    )
    .await
    .unwrap();
    let mut other = TestSealer::prefix("vezha.config.elsewhere", None);
    other.extend_from_slice(b"x");
    raw.publish(config.as_str().to_owned(), Bytes::from(other))
        .await
        .unwrap();
    let mut good = TestSealer::prefix(config.as_str(), None);
    good.extend_from_slice(b"{\"active_collectors\":[10,11]}");
    raw.publish(config.as_str().to_owned(), Bytes::from(good))
        .await
        .unwrap();
    raw.flush().await.unwrap();
    let got = sub.next().await.unwrap();
    assert_eq!(got.payload.as_ref(), b"{\"active_collectors\":[10,11]}");
    assert_eq!(bus.counters().dropped_unopened, 2);
}

// ---- the request exchange against a raw responder

#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn a_command_is_sealed_for_its_reply_subject_and_the_answer_comes_back_sealed_for_the_inbox()
{
    let (bus, _) = sealed_bus().await;
    let responder = connect().await;
    let id = Uuid::new_v4();
    let cmd = Subjects::cmd(id);
    let mut incoming = responder.subscribe(cmd.as_str().to_owned()).await.unwrap();
    raw_ready(&responder, cmd.as_str(), &mut incoming).await;

    let ask = bus.request(
        &cmd,
        Bytes::from_static(b"{\"command_type\":7}"),
        Duration::from_secs(10),
    );
    let answer = async {
        let request = incoming.next().await.unwrap();
        let reply = request
            .reply
            .clone()
            .expect("a request carries a reply subject");
        // the command is bound to the inbox it came with: that is what makes a redirected command not verify
        let mut want = TestSealer::prefix(cmd.as_str(), Some(reply.as_str()));
        want.extend_from_slice(b"{\"command_type\":7}");
        assert_eq!(request.payload.as_ref(), want.as_slice());
        // the answer is sealed for the inbox subject it is published to, with no reply of its own
        let mut sealed = TestSealer::prefix(reply.as_str(), None);
        sealed.extend_from_slice(b"{\"success\":true,\"output\":\"ok\",\"error\":\"\"}");
        responder.publish(reply, Bytes::from(sealed)).await.unwrap();
    };
    let (outcome, ()) = tokio::join!(ask, answer);
    assert_eq!(
        outcome.unwrap().as_ref(),
        b"{\"success\":true,\"output\":\"ok\",\"error\":\"\"}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn a_forged_reply_is_dropped_and_the_real_answer_still_arrives() {
    let (bus, _) = sealed_bus().await;
    let responder = connect().await;
    let id = Uuid::new_v4();
    let cmd = Subjects::cmd(id);
    let mut incoming = responder.subscribe(cmd.as_str().to_owned()).await.unwrap();
    raw_ready(&responder, cmd.as_str(), &mut incoming).await;
    let ask = bus.request(&cmd, Bytes::from_static(b"{}"), Duration::from_secs(10));
    let answer = async {
        let request = incoming.next().await.unwrap();
        let reply = request.reply.clone().unwrap();
        // a stranger answers first with something that does not open
        responder
            .publish(
                reply.clone(),
                Bytes::from_static(b"{\"success\":true,\"forged\":1}"),
            )
            .await
            .unwrap();
        responder.flush().await.unwrap();
        let mut sealed = TestSealer::prefix(reply.as_str(), None);
        sealed.extend_from_slice(b"real");
        responder.publish(reply, Bytes::from(sealed)).await.unwrap();
    };
    let (outcome, ()) = tokio::join!(ask, answer);
    assert_eq!(outcome.unwrap().as_ref(), b"real");
    assert_eq!(bus.counters().dropped_unopened, 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn a_forged_reply_does_not_extend_the_deadline() {
    let (bus, _) = sealed_bus().await;
    let responder = connect().await;
    let id = Uuid::new_v4();
    let cmd = Subjects::cmd(id);
    let mut incoming = responder.subscribe(cmd.as_str().to_owned()).await.unwrap();
    raw_ready(&responder, cmd.as_str(), &mut incoming).await;
    let started = Instant::now();
    // the time is taken when the REQUEST ends, not when the forger does
    let ask = async {
        let outcome = bus
            .request(&cmd, Bytes::from_static(b"{}"), Duration::from_millis(1500))
            .await;
        (outcome, started.elapsed())
    };
    let forge = async {
        let request = incoming.next().await.unwrap();
        let reply = request.reply.clone().unwrap();
        // one forged reply every 300 ms: a wait that restarted on each would never end
        for _ in 0..12 {
            responder
                .publish(reply.clone(), Bytes::from_static(b"forged"))
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    };
    let ((outcome, took), ()) = tokio::join!(ask, forge);
    assert_eq!(outcome, Err(BusError::Timeout));
    assert!(
        took >= Duration::from_millis(1500),
        "not before the deadline: {took:?}"
    );
    assert!(
        took < Duration::from_millis(2300),
        "the deadline was not extended by the forged replies: {took:?}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn a_command_nobody_listens_to_is_no_responders_at_once_also_on_a_sealed_subject() {
    let (bus, _) = sealed_bus().await;
    let started = Instant::now();
    let outcome = bus
        .request(
            &Subjects::cmd(Uuid::new_v4()),
            Bytes::from_static(b"{}"),
            Duration::from_secs(30),
        )
        .await;
    assert_eq!(outcome, Err(BusError::NoResponders));
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "at once, not after the timeout"
    );
    assert_eq!(
        bus.counters().dropped_unopened,
        0,
        "the 503 status was read before anything was opened"
    );
}

// ---- F8: a peer publishes a subject the port refuses

#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn a_peer_that_publishes_a_wildcard_subject_does_not_end_the_subscriber() {
    let (bus, _) = plain_bus().await;
    let raw = connect().await;
    let p = fresh("f8");
    let mut sub = bus.subscribe(&pattern(&format!("{p}.>"))).await.unwrap();
    bus_ready(&bus, &subject(&format!("{p}.ready")), &mut sub).await;
    for bad in ["a.>", "a.*", "a.b*", "a.>b"] {
        raw.publish(format!("{p}.{bad}"), Bytes::from_static(b"hostile"))
            .await
            .unwrap();
    }
    raw.publish(format!("{p}.good"), Bytes::from_static(b"fine"))
        .await
        .unwrap();
    raw.flush().await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), sub.next())
        .await
        .expect("the subscription is still alive")
        .expect("the subscription did not end on the bad subjects");
    assert_eq!(
        (got.subject.as_str(), got.payload.as_ref()),
        (format!("{p}.good").as_str(), &b"fine"[..])
    );
    assert_eq!(bus.counters().skipped_malformed, 4);
}

// ---- errors

#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn a_payload_over_the_servers_limit_is_payload_too_large_and_nothing_is_sent() {
    let (bus, client) = plain_bus().await;
    let limit = client.max_payload();
    let big = Bytes::from(vec![7u8; limit + 1]);
    let outcome = bus
        .publish(&subject(&format!("{}.big", fresh("big"))), big)
        .await;
    assert!(
        matches!(outcome, Err(BusError::PayloadTooLarge(_))),
        "{outcome:?}"
    );
    // a request over the limit fails at the publish step, with the same variant
    let outcome = bus
        .request(
            &subject(&format!("{}.bigreq", fresh("big"))),
            Bytes::from(vec![7u8; limit + 1]),
            Duration::from_secs(5),
        )
        .await;
    assert!(
        matches!(outcome, Err(BusError::PayloadTooLarge(_))),
        "{outcome:?}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn a_request_with_a_silent_responder_times_out_at_its_timeout() {
    let (bus, _) = plain_bus().await;
    let responder = connect().await;
    let subject_text = format!("{}.silent", fresh("silent"));
    let mut quiet = responder.subscribe(subject_text.clone()).await.unwrap();
    raw_ready(&responder, &subject_text, &mut quiet).await;
    let started = Instant::now();
    let outcome = bus
        .request(
            &subject(&subject_text),
            Bytes::from_static(b"x"),
            Duration::from_millis(800),
        )
        .await;
    assert_eq!(outcome, Err(BusError::Timeout));
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(800) && took < Duration::from_millis(1800),
        "{took:?}"
    );
}

// ---- what a request leaves behind (the server's own count of this connection's subscriptions)

fn monitor() -> String {
    std::env::var("VEZHA_TEST_NATS_MONITOR").expect(
        "needs VEZHA_TEST_NATS_MONITOR (host:8222 of the disposable server started with -m 8222)",
    )
}

/// The number of subscriptions the server holds for the connection `cid` (`/connz?cid=..`).
async fn server_subscriptions(cid: u64) -> u64 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(monitor())
        .await
        .expect("the monitoring port");
    let request =
        format!("GET /connz?cid={cid} HTTP/1.1\r\nHost: nats\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut body = String::new();
    stream.read_to_string(&mut body).await.unwrap();
    let marker = "\"subscriptions\":";
    let at = body
        .find(marker)
        .unwrap_or_else(|| panic!("no connection {cid} in: {body}"))
        + marker.len();
    body[at..]
        .trim_start()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .unwrap()
}

async fn settle_to(cid: u64, want: u64) -> u64 {
    let mut seen = server_subscriptions(cid).await;
    for _ in 0..40 {
        if seen == want {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        seen = server_subscriptions(cid).await;
    }
    seen
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn a_request_leaves_no_subscription_behind_finished_timed_out_or_cancelled() {
    let (bus, client) = plain_bus().await;
    let cid = client.server_info().client_id;
    client.flush().await.unwrap();
    let base = settle_to(cid, 0).await;
    assert_eq!(base, 0, "a fresh client holds no subscription");

    // finished: no responders (the exchange ran: subscribe, flush, publish, read the 503)
    let nobody = bus
        .request(
            &subject(&format!("{}.nobody", fresh("left"))),
            Bytes::new(),
            Duration::from_secs(5),
        )
        .await;
    assert_eq!(nobody, Err(BusError::NoResponders));
    assert_eq!(settle_to(cid, 0).await, 0, "after NoResponders");

    // timed out
    let responder = connect().await;
    let silent = format!("{}.silent", fresh("left"));
    let mut quiet = responder.subscribe(silent.clone()).await.unwrap();
    raw_ready(&responder, &silent, &mut quiet).await;
    let timed_out = bus
        .request(&subject(&silent), Bytes::new(), Duration::from_millis(300))
        .await;
    assert_eq!(timed_out, Err(BusError::Timeout));
    assert_eq!(settle_to(cid, 0).await, 0, "after Timeout");

    // cancelled: the request future is dropped while it waits (a relay that is cancelled)
    let waiting = tokio::time::timeout(
        Duration::from_millis(300),
        bus.request(&subject(&silent), Bytes::new(), Duration::from_secs(60)),
    )
    .await;
    assert!(
        waiting.is_err(),
        "the request was still waiting when it was dropped"
    );
    assert_eq!(settle_to(cid, 0).await, 0, "after a cancelled request");

    // a subscription counts while it lives and not after it is unsubscribed or dropped
    let mut one = bus
        .subscribe(&pattern(&format!("{}.>", fresh("left"))))
        .await
        .unwrap();
    bus.flush().await.unwrap();
    assert_eq!(settle_to(cid, 1).await, 1, "a live subscription");
    one.unsubscribe().await.unwrap();
    assert_eq!(settle_to(cid, 0).await, 0, "after unsubscribe");
    let dropped = bus
        .subscribe(&pattern(&format!("{}.>", fresh("left"))))
        .await
        .unwrap();
    bus.flush().await.unwrap();
    assert_eq!(settle_to(cid, 1).await, 1);
    drop(dropped);
    assert_eq!(
        settle_to(cid, 0).await,
        0,
        "after the subscription is dropped"
    );
}
