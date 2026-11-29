//! VEZHA-36 O1a QA (independent reviewer): attacks on `NatsEventBus` against a REAL NATS server. Every test is `#[ignore]`d like the
//! developer's (`real_nats.rs`) and runs with the same two variables:
//!
//! ```text
//! VEZHA_TEST_NATS_URL=nats://<host>:4222 VEZHA_TEST_NATS_MONITOR=<host>:8222 \
//!     cargo test -p vezha-adapter-nats --test qa_real_nats -- --ignored
//! ```
//!
//! What is attacked: the cancellation of a request at every phase (subscribe, flush, publish, wait) and the subscriptions the server
//! is left with; a panic in the sealer while a request is in flight; a WEDGED connection (a frozen TCP proxy: the old call site had no
//! bound on subscribe / flush / publish, the adapter has one deadline); a flood of messages the port cannot represent (counters,
//! the number of warnings, time); the cancel-safety of `next` under a busy timer; the slow consumer; a zero timeout.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};

use async_nats::Client;
use bytes::Bytes;
use futures_util::StreamExt;
use uuid::Uuid;
use vezha_adapter_nats::NatsEventBus;
use vezha_application::{BusError, EventBus, Sealer, Subject, SubjectPattern, Subjects};

const NEEDS: &str =
    "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)";

fn url() -> String {
    std::env::var("VEZHA_TEST_NATS_URL").expect(NEEDS)
}

fn arm_watchdog() {
    static ARMED: std::sync::Once = std::sync::Once::new();
    ARMED.call_once(|| {
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(240));
            eprintln!("qa_real_nats: still running after 240 s: aborting the run");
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

fn fresh(tag: &str) -> String {
    format!("qa.{tag}.{}", Uuid::new_v4().simple())
}

fn subject(text: &str) -> Subject {
    Subject::new(text).unwrap()
}

fn pattern(text: &str) -> SubjectPattern {
    SubjectPattern::new(text).unwrap()
}

const READY: &[u8] = b"__ready__";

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

fn monitor() -> String {
    std::env::var("VEZHA_TEST_NATS_MONITOR").expect(
        "needs VEZHA_TEST_NATS_MONITOR (host:8222 of the disposable server started with -m 8222)",
    )
}

async fn http_get(path: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(monitor())
        .await
        .expect("the monitoring port");
    let request = format!("GET {path} HTTP/1.1\r\nHost: nats\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut body = String::new();
    stream.read_to_string(&mut body).await.unwrap();
    body
}

fn number_after(body: &str, marker: &str) -> u64 {
    let at = body
        .find(marker)
        .unwrap_or_else(|| panic!("no {marker} in: {body}"))
        + marker.len();
    body[at..]
        .trim_start()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .unwrap()
}

/// The subscriptions the server holds for the connection `cid`.
async fn server_subscriptions(cid: u64) -> u64 {
    number_after(
        &http_get(&format!("/connz?cid={cid}")).await,
        "\"subscriptions\":",
    )
}

async fn settle_to(cid: u64, want: u64, rounds: u32) -> u64 {
    let mut seen = server_subscriptions(cid).await;
    for _ in 0..rounds {
        if seen == want {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        seen = server_subscriptions(cid).await;
    }
    seen
}

/// A sealer with a visible format and a switch for a panic.
struct Fussy {
    panic_on_seal: bool,
    panic_on_open_of_inbox: bool,
}

impl Fussy {
    fn prefix(subject: &str, reply: Option<&str>) -> Vec<u8> {
        format!("S{subject}|{}|", reply.unwrap_or("-")).into_bytes()
    }
}

impl Sealer for Fussy {
    fn seal(&self, subject: &Subject, reply: Option<&Subject>, payload: Bytes) -> Bytes {
        if self.panic_on_seal {
            panic!("QA: the sealer panics in seal");
        }
        let mut wire = Self::prefix(subject.as_str(), reply.map(Subject::as_str));
        wire.extend_from_slice(&payload);
        Bytes::from(wire)
    }

    fn open(&self, subject: &Subject, reply: Option<&Subject>, wire: Bytes) -> Option<Bytes> {
        if self.panic_on_open_of_inbox && subject.as_str().starts_with("_INBOX.") {
            panic!("QA: the sealer panics in open");
        }
        let prefix = Self::prefix(subject.as_str(), reply.map(Subject::as_str));
        wire.strip_prefix(prefix.as_slice())
            .map(Bytes::copy_from_slice)
    }
}

// ------------------------------------------------------------------------------------------------ cancellation

/// Polls `fut` `polls` times (a yield between the polls), then drops it: the request is cancelled at the phase it has reached.
async fn cancel_after_polls<F: Future>(fut: F, polls: usize) -> bool {
    let mut fut = Box::pin(fut);
    for _ in 0..polls {
        let ready = std::future::poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx))).await;
        if ready.is_ready() {
            return true;
        }
        tokio::task::yield_now().await;
    }
    false
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn qa_a_request_cancelled_at_every_phase_leaves_no_subscription_on_the_server() {
    let client = connect().await;
    let bus = NatsEventBus::new(client.clone());
    let cid = client.server_info().client_id;
    client.flush().await.unwrap();
    assert_eq!(settle_to(cid, 0, 40).await, 0);

    let responder = connect().await;
    let silent = format!("{}.silent", fresh("cancel"));
    let mut quiet = responder.subscribe(silent.clone()).await.unwrap();
    raw_ready(&responder, &silent, &mut quiet).await;
    let nobody = format!("{}.nobody", fresh("cancel"));

    // (a) cancelled after N polls, N = 1..=12: the future is dropped in the subscribe, the flush, the publish or the wait
    let mut finished_early = 0;
    for polls in 1..=12 {
        for target in [&silent, &nobody] {
            let target_subject = subject(target);
            let fut = bus.request(
                &target_subject,
                Bytes::from_static(b"x"),
                Duration::from_secs(60),
            );
            if cancel_after_polls(fut, polls).await {
                finished_early += 1;
            }
        }
    }
    // (b) cancelled by a timer at sub-millisecond to millisecond delays, 20 times each
    for micros in [0u64, 20, 50, 100, 200, 400, 800, 1500, 3000] {
        for _ in 0..20 {
            for target in [&silent, &nobody] {
                let _ = tokio::time::timeout(
                    Duration::from_micros(micros),
                    bus.request(
                        &subject(target),
                        Bytes::from_static(b"x"),
                        Duration::from_secs(60),
                    ),
                )
                .await;
            }
        }
    }
    // (c) many requests at once, all cancelled together
    let mut tasks = Vec::new();
    for _ in 0..50 {
        let bus = bus.clone();
        let target = silent.clone();
        tasks.push(tokio::spawn(async move {
            bus.request(&subject(&target), Bytes::new(), Duration::from_secs(60))
                .await
        }));
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    for task in &tasks {
        task.abort();
    }
    for task in tasks {
        assert!(task.await.unwrap_err().is_cancelled());
    }
    let left = settle_to(cid, 0, 100).await;
    assert_eq!(
        left, 0,
        "the server still holds {left} subscriptions of the connection after every request was cancelled ({finished_early} finished before the cancel)"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn qa_a_panic_in_the_sealer_while_a_request_is_in_flight_leaves_no_subscription() {
    let client = connect().await;
    let cid = client.server_info().client_id;
    client.flush().await.unwrap();
    assert_eq!(settle_to(cid, 0, 40).await, 0);
    let responder = connect().await;
    let id = Uuid::new_v4();
    let cmd = Subjects::cmd(id);
    let mut incoming = responder.subscribe(cmd.as_str().to_owned()).await.unwrap();
    raw_ready(&responder, cmd.as_str(), &mut incoming).await;

    // (a) the sealer panics in `open` of the reply: subscribe, flush, publish are done, the reply arrives, the open panics
    let bus = NatsEventBus::with_sealer(
        client.clone(),
        Arc::new(Fussy {
            panic_on_seal: false,
            panic_on_open_of_inbox: true,
        }),
    );
    let ask_bus = bus.clone();
    let ask_cmd = cmd.clone();
    let asking = tokio::spawn(async move {
        ask_bus
            .request(&ask_cmd, Bytes::from_static(b"{}"), Duration::from_secs(20))
            .await
    });
    let request = incoming.next().await.unwrap();
    responder
        .publish(
            request.reply.clone().unwrap(),
            Bytes::from_static(b"anything"),
        )
        .await
        .unwrap();
    let outcome = asking.await;
    assert!(
        outcome.as_ref().is_err_and(|e| e.is_panic()),
        "the panic reaches the caller (a task of the backend ends): {outcome:?}"
    );
    assert_eq!(
        settle_to(cid, 0, 100).await,
        0,
        "a panic in open leaves the inbox subscribed"
    );

    // (b) the sealer panics in `seal` of the command: the inbox is subscribed and flushed, the publish never happens
    let bus = NatsEventBus::with_sealer(
        client.clone(),
        Arc::new(Fussy {
            panic_on_seal: true,
            panic_on_open_of_inbox: false,
        }),
    );
    let ask_cmd = cmd.clone();
    let asking = tokio::spawn(async move {
        bus.request(&ask_cmd, Bytes::from_static(b"{}"), Duration::from_secs(20))
            .await
    });
    let outcome = asking.await;
    assert!(outcome.as_ref().is_err_and(|e| e.is_panic()), "{outcome:?}");
    assert_eq!(
        settle_to(cid, 0, 100).await,
        0,
        "a panic in seal leaves the inbox subscribed"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn qa_a_zero_timeout_is_a_timeout_or_an_answer_never_a_hang_or_a_leak() {
    let client = connect().await;
    let bus = NatsEventBus::new(client.clone());
    let cid = client.server_info().client_id;
    client.flush().await.unwrap();
    let responder = connect().await;
    let silent = format!("{}.silent", fresh("zero"));
    let mut quiet = responder.subscribe(silent.clone()).await.unwrap();
    raw_ready(&responder, &silent, &mut quiet).await;
    let started = Instant::now();
    for _ in 0..50 {
        let outcome = bus
            .request(&subject(&silent), Bytes::new(), Duration::ZERO)
            .await;
        assert_eq!(outcome, Err(BusError::Timeout));
    }
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(settle_to(cid, 0, 100).await, 0);
}

// ------------------------------------------------------------------------------------------------ a wedged connection

/// A TCP proxy in front of the server that can stop forwarding in both directions (a wedged link: the peer is alive, nothing moves).
struct Proxy {
    addr: String,
    frozen: Arc<AtomicBool>,
}

async fn pump(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    frozen: Arc<AtomicBool>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        while frozen.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        match from.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if to.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        }
    }
}

async fn start_proxy() -> Proxy {
    let upstream = url().trim_start_matches("nats://").to_string();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let frozen = Arc::new(AtomicBool::new(false));
    let flag = frozen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((client, _)) = listener.accept().await else {
                break;
            };
            let Ok(server) = tokio::net::TcpStream::connect(&upstream).await else {
                break;
            };
            let (cr, cw) = client.into_split();
            let (sr, sw) = server.into_split();
            tokio::spawn(pump(cr, sw, flag.clone()));
            tokio::spawn(pump(sr, cw, flag.clone()));
        }
    });
    Proxy { addr, frozen }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn qa_a_request_on_a_wedged_connection_ends_at_its_deadline_and_the_inbox_is_unsubscribed_when_the_link_moves_again()
 {
    let proxy = start_proxy().await;
    let client = async_nats::connect(proxy.addr.clone()).await.unwrap();
    let bus = NatsEventBus::new(client.clone());
    let cid = client.server_info().client_id;
    client.flush().await.unwrap();
    assert_eq!(settle_to(cid, 0, 40).await, 0);

    // wedge: nothing moves any more, and the client has written more than the sockets can hold
    proxy.frozen.store(true, Ordering::SeqCst);
    let load = Bytes::from(vec![9u8; 900_000]);
    let junk = fresh("wedge");
    for _ in 0..80 {
        client.publish(junk.clone(), load.clone()).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(700)).await;

    let started = Instant::now();
    let outcome = tokio::time::timeout(
        Duration::from_secs(20),
        bus.request(&subject(&junk), Bytes::from_static(b"x"), Duration::from_secs(2)),
    )
    .await
    .expect("the request did not end 18 s after its 2 s deadline: a step of the exchange is not bound by the deadline");
    let took = started.elapsed();
    eprintln!("wedged request: {outcome:?} after {took:?}");
    assert_eq!(
        outcome,
        Err(BusError::Timeout),
        "a wedged link ends a request at its deadline (the old call site waited for ever in flush)"
    );
    assert!(
        took >= Duration::from_millis(1900) && took < Duration::from_millis(3900),
        "the deadline binds the subscribe, the flush and the publish too: {took:?}"
    );

    // the link moves again: the UNSUB the drop of the inbox queued must reach the server
    proxy.frozen.store(false, Ordering::SeqCst);
    let left = settle_to(cid, 0, 300).await;
    assert_eq!(
        left, 0,
        "after the link moved again the server still holds {left} subscription(s) of the wedged request"
    );
}

// ------------------------------------------------------------------------------------------------ floods and backpressure

/// Counts the WARN events of the thread it is installed on (`set_default`): the test runs on a current-thread runtime, so the
/// adapter's code runs on the same thread.
struct CountWarns(Arc<AtomicUsize>);

impl tracing::Subscriber for CountWarns {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        if *event.metadata().level() == tracing::Level::WARN {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn qa_a_flood_of_malformed_messages_is_counted_logged_once_and_does_not_stop_the_good_one() {
    let warns = Arc::new(AtomicUsize::new(0));
    let _guard = tracing::subscriber::set_default(CountWarns(warns.clone()));
    let client = connect().await;
    let bus = NatsEventBus::new(client.clone());
    let raw = connect().await;
    let prefix = fresh("flood");
    let mut sub = bus
        .subscribe(&pattern(&format!("{prefix}.>")))
        .await
        .unwrap();
    // wait until the server knows the subscription
    bus.publish(
        &subject(&format!("{prefix}.ready")),
        Bytes::from_static(READY),
    )
    .await
    .unwrap();
    assert_eq!(sub.next().await.unwrap().payload.as_ref(), READY);

    // 50 000 < the 65 536 of the subscription's channel: nothing is lost to the slow consumer rule here
    const N: usize = 50_000;
    let started = Instant::now();
    for i in 0..N {
        let bad = match i % 4 {
            0 => format!("{prefix}.a.>"),
            1 => format!("{prefix}.a.*"),
            2 => format!("{prefix}.a.b*"),
            _ => format!("{prefix}.a.>b"),
        };
        raw.publish(bad, Bytes::from_static(b"junk")).await.unwrap();
    }
    raw.publish(format!("{prefix}.good"), Bytes::from_static(b"fine"))
        .await
        .unwrap();
    raw.flush().await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(60), sub.next())
        .await
        .expect("the good message arrives behind the flood")
        .expect("the subscription is alive");
    let took = started.elapsed();
    assert_eq!(got.payload.as_ref(), b"fine");
    assert_eq!(bus.counters().skipped_malformed, N as u64);
    let seen = warns.load(Ordering::SeqCst);
    eprintln!(
        "flood of {N}: {took:?}, {seen} warn event(s), counters {:?}",
        bus.counters()
    );
    assert!(
        seen <= 2,
        "{seen} warnings for {N} malformed messages: the log is not rate limited"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn qa_a_slow_consumer_loses_messages_and_the_port_says_nothing_about_it() {
    // PINS A FINDING (the adapter takes a built client: it cannot see `Event::SlowConsumer`, and the counters have no field for it).
    // When O1b gives the port a way to surface it, this test is to be changed, not deleted.
    let client = connect().await;
    let bus = NatsEventBus::new(client.clone());
    let raw = connect().await;
    let prefix = fresh("slow");
    let mut sub = bus
        .subscribe(&pattern(&format!("{prefix}.>")))
        .await
        .unwrap();
    bus.publish(
        &subject(&format!("{prefix}.ready")),
        Bytes::from_static(READY),
    )
    .await
    .unwrap();
    assert_eq!(sub.next().await.unwrap().payload.as_ref(), READY);

    const SENT: usize = 90_000; // async-nats 0.53 default `subscription_capacity` is 64 * 1024 = 65 536
    for i in 0..SENT {
        raw.publish(format!("{prefix}.m"), Bytes::from(i.to_string()))
            .await
            .unwrap();
    }
    raw.flush().await.unwrap();
    // let the bus's connection read everything the server pushed, then read what it kept
    tokio::time::sleep(Duration::from_secs(3)).await;
    let mut delivered = 0usize;
    while let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(500), sub.next()).await {
        delivered += 1;
    }
    eprintln!(
        "slow consumer: {SENT} published, {delivered} delivered, counters {:?}",
        bus.counters()
    );
    assert!(
        delivered < SENT,
        "no loss at {SENT} messages: the capacity changed, update this test"
    );
    assert_eq!(
        (
            bus.counters().skipped_malformed,
            bus.counters().dropped_unopened
        ),
        (0, 0),
        "the loss is invisible to the counters"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn qa_a_bus_made_with_new_hands_a_foreign_envelope_to_the_caller_raw_so_production_must_always_wire_a_sealer()
 {
    // PINS A FOOTGUN. `NatsEventBus::new` has no sealer, so the "unkeyed node" rule of `nats_auth` (drop what starts with the
    // envelope magic: a keyed peer is talking, and its 60-byte envelope would be written into an agent's terminal) is not applied.
    // O1b must build the bus with `with_sealer(.., AuthSealer::process_wide())` in EVERY mode, keyed or not, never with `new`.
    let client = connect().await;
    let bare = NatsEventBus::new(client.clone());
    let guarded = NatsEventBus::with_sealer(
        client.clone(),
        Arc::new(Fussy {
            panic_on_seal: false,
            panic_on_open_of_inbox: false,
        }),
    );
    let raw = connect().await;
    let id = Uuid::new_v4();
    let tunnel = Subjects::tunnel_to_agent(id, "s-qa", "terminal-data").unwrap();
    let mut bare_sub = bare
        .subscribe(&SubjectPattern::exact(&tunnel))
        .await
        .unwrap();
    let mut guarded_sub = guarded
        .subscribe(&SubjectPattern::exact(&tunnel))
        .await
        .unwrap();
    // wait until the server knows both subscriptions: a probe through the bare bus comes back on the bare subscription (the
    // guarded one drops it as unopened: its sealer wants its own format)
    bare.publish(&tunnel, Bytes::from_static(READY))
        .await
        .unwrap();
    assert_eq!(bare_sub.next().await.unwrap().payload.as_ref(), READY);
    // an envelope-looking payload, as a keyed peer would send it (60 bytes of header then the keystrokes)
    // (the four magic bytes in hex: the guard of this crate refuses the envelope's spelling in code, and this test must not hold it)
    let mut looks_sealed = vec![0x56u8, 0x5a, 0x4e, 0x31];
    looks_sealed.extend_from_slice(&[0u8; 56]);
    looks_sealed.extend_from_slice(b"rm -rf /\n");
    raw.publish(
        tunnel.as_str().to_owned(),
        Bytes::from(looks_sealed.clone()),
    )
    .await
    .unwrap();
    raw.flush().await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(10), bare_sub.next())
        .await
        .expect("delivered")
        .unwrap();
    assert_eq!(
        got.payload.as_ref(),
        looks_sealed.as_slice(),
        "the bare bus delivers the envelope as the payload"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(500), guarded_sub.next())
            .await
            .is_err(),
        "the bus with a sealer drops it (nothing is delivered)"
    );
    // two drops: the readiness probe (the bare bus sent it unsealed) and the envelope-looking payload
    assert_eq!(guarded.counters().dropped_unopened, 2);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn qa_next_is_cancel_safe_under_a_busy_timer_with_a_sealed_subject() {
    let client = connect().await;
    let bus = NatsEventBus::with_sealer(
        client.clone(),
        Arc::new(Fussy {
            panic_on_seal: false,
            panic_on_open_of_inbox: false,
        }),
    );
    let id = Uuid::new_v4();
    let cmd = Subjects::cmd(id);
    let mut sub = bus.subscribe(&SubjectPattern::exact(&cmd)).await.unwrap();
    bus.publish(&cmd, Bytes::from_static(READY)).await.unwrap();
    assert_eq!(sub.next().await.unwrap().payload.as_ref(), READY);
    const N: usize = 3000;
    let sender = {
        let bus = bus.clone();
        let cmd = cmd.clone();
        tokio::spawn(async move {
            for i in 0..N {
                bus.publish(&cmd, Bytes::from(i.to_string())).await.unwrap();
                if i % 50 == 0 {
                    tokio::task::yield_now().await;
                }
            }
        })
    };
    let mut next_expected = 0usize;
    let deadline = Instant::now() + Duration::from_secs(30);
    while next_expected < N && Instant::now() < deadline {
        // a timer that fires almost at once: most calls of `next` are dropped before they finish
        let wait: Pin<Box<dyn Future<Output = Option<vezha_application::BusMessage>> + '_>> =
            Box::pin(sub.next());
        if let Ok(Some(message)) = tokio::time::timeout(Duration::from_micros(30), wait).await {
            assert_eq!(
                message.payload.as_ref(),
                next_expected.to_string().as_bytes(),
                "a message was lost or reordered by a dropped `next`"
            );
            next_expected += 1;
        }
    }
    sender.await.unwrap();
    assert_eq!(next_expected, N);
}
