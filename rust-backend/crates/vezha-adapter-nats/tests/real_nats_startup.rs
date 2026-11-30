//! VEZHA-36 O1b: the start-up and the reconnect of `NatsEventBus::connect` against a REAL NATS server. Every test is `#[ignore]`d (run by
//! `scripts/ci/adapter-nats-tests.sh`, which sets `VEZHA_TEST_NATS_URL`, against a DISPOSABLE server).
//!
//! The server cannot be started and stopped by a test, so a small TCP PROXY stands between the bus and it: a listener on a fixed local
//! port that forwards every connection to the real server. Stopping it closes the port and cuts every connection (the same thing the
//! client sees when the server's container restarts: a refused port, then the same address answering again); starting it again on the
//! same port is the server "starting later". The model-server version of the first two scenarios, and the refused / blackholed / mute
//! listeners, are in `tests/startup_o1b.rs` (plain tier).

mod common;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::{Port, rebind};
use futures_util::StreamExt;
use tokio::net::TcpStream;
use uuid::Uuid;
use vezha_adapter_nats::{ConnectPolicy, NatsConnect, NatsEventBus};
use vezha_application::{BusError, EventBus, Sealer, Subject, SubjectPattern};

const NEEDS: &str =
    "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)";

fn server_url() -> String {
    std::env::var("VEZHA_TEST_NATS_URL").expect(NEEDS)
}

/// `host:port` of the real server.
fn server_hostport() -> String {
    let url = server_url();
    url.split("://")
        .last()
        .unwrap()
        .trim_end_matches('/')
        .to_string()
}

struct NoSeal;

impl Sealer for NoSeal {
    fn seal(&self, _: &Subject, _: Option<&Subject>, payload: Bytes) -> Bytes {
        payload
    }
    fn open(&self, _: &Subject, _: Option<&Subject>, wire: Bytes) -> Option<Bytes> {
        Some(wire)
    }
}

/// A forwarding TCP proxy on a local port that can be stopped (port closed, connections cut) and started again on the same port.
struct Proxy {
    addr: SocketAddr,
    /// The port while it is HELD and nothing listens on it yet (the first state of a test: "nothing there", connections refused).
    held: Option<Port>,
    acceptor: Option<tokio::task::JoinHandle<()>>,
    conns: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
}

impl Proxy {
    /// Holds a local port and does NOT listen on it: the first state of a test is "nothing there". F8 of the O1b QA: the port comes
    /// from below the ephemeral range (`tests/common`), where no client's source port can equal it (a client that connects to a closed
    /// port of the ephemeral range can be handed the same number as its source port and connect to itself), and it is held, not given
    /// back to the OS, until the first `start`.
    async fn reserve() -> Proxy {
        let port = Port::reserve();
        Proxy {
            addr: port.addr(),
            held: Some(port),
            acceptor: None,
            conns: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn url(&self) -> String {
        format!("nats://{}", self.addr)
    }

    async fn start(&mut self) {
        assert!(self.acceptor.is_none(), "already running");
        let listener = match self.held.take() {
            // the first start: the very socket that held the number listens (nobody could have taken it meanwhile)
            Some(mut port) => port.listen(),
            None => rebind(self.addr).await,
        };
        let conns = self.conns.clone();
        let target = server_hostport();
        self.acceptor = Some(tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let target = target.clone();
                let task = tokio::spawn(async move {
                    if let Ok(mut upstream) = TcpStream::connect(target).await {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    }
                });
                conns.lock().unwrap().push(task);
            }
        }));
    }

    fn stop(&mut self) {
        if let Some(acceptor) = self.acceptor.take() {
            acceptor.abort();
        }
        for task in self.conns.lock().unwrap().drain(..) {
            task.abort();
        }
    }
}

fn config(url: &str) -> NatsConnect {
    NatsConnect {
        url: url.to_string(),
        ..NatsConnect::default()
    }
}

async fn connect(url: &str) -> (NatsEventBus, Duration) {
    let started = Instant::now();
    let bus = tokio::time::timeout(
        Duration::from_secs(20),
        NatsEventBus::connect(&config(url), ConnectPolicy::default(), Arc::new(NoSeal)),
    )
    .await
    .expect("the start-up held the caller for 20 s")
    .expect("a bus");
    (bus, started.elapsed())
}

async fn wait_connected(bus: &NatsEventBus, within: Duration) -> Duration {
    let started = Instant::now();
    while started.elapsed() < within {
        if bus.is_connected() {
            return started.elapsed();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the bus was not connected within {within:?}");
}

async fn wait_not_connected(bus: &NatsEventBus, within: Duration) {
    let started = Instant::now();
    while started.elapsed() < within {
        if !bus.is_connected() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("the bus did not see the loss of its connection within {within:?}");
}

fn fresh(tag: &str) -> String {
    format!("contract.{tag}.{}", Uuid::new_v4().simple())
}

/// Reads one message of `sub`, within the bound.
async fn next_within(
    sub: &mut Box<dyn vezha_application::Subscription>,
    within: Duration,
) -> Option<vezha_application::BusMessage> {
    tokio::time::timeout(within, sub.next())
        .await
        .ok()
        .flatten()
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn real_nats_a_server_that_starts_later_is_used_without_a_restart() {
    let mut proxy = Proxy::reserve().await;
    let (bus, took) = connect(&proxy.url()).await;
    assert!(took < Duration::from_millis(1500), "{took:?}");
    assert!(!bus.is_connected());
    tokio::time::sleep(Duration::from_millis(1000)).await;
    proxy.start().await;
    let came_up = Instant::now();
    wait_connected(&bus, Duration::from_secs(6)).await;
    let usable_after = came_up.elapsed();
    eprintln!(
        "real_nats_startup: started later: connected {usable_after:?} after the server came up"
    );
    assert!(usable_after < Duration::from_secs(3), "{usable_after:?}");

    // a full round trip on the bus that was made before the server existed: subscribe, publish, and a request with a raw responder
    let subject = Subject::new(fresh("later")).unwrap();
    let mut sub = bus
        .subscribe(&SubjectPattern::exact(&subject))
        .await
        .unwrap();
    bus.publish(&subject, Bytes::from_static(b"hello"))
        .await
        .unwrap();
    let got = next_within(&mut sub, Duration::from_secs(5))
        .await
        .expect("the message came back");
    assert_eq!(got.payload.as_ref(), b"hello");

    let raw = async_nats::connect(server_url()).await.unwrap();
    let service = fresh("svc");
    let mut responder = raw.subscribe(service.clone()).await.unwrap();
    // readiness of the responder's subscription on the server: a message of its own connection comes back
    raw.publish(service.clone(), Bytes::from_static(b"__ready__"))
        .await
        .unwrap();
    assert_eq!(
        responder.next().await.unwrap().payload.as_ref(),
        b"__ready__"
    );
    let raw2 = raw.clone();
    let answering = tokio::spawn(async move {
        let request = responder.next().await.unwrap();
        raw2.publish(request.reply.unwrap(), Bytes::from_static(b"pong"))
            .await
            .unwrap();
        raw2.flush().await.unwrap();
    });
    let reply = bus
        .request(
            &Subject::new(service).unwrap(),
            Bytes::from_static(b"ping"),
            Duration::from_secs(5),
        )
        .await
        .expect("a request on a bus that connected late");
    assert_eq!(reply.as_ref(), b"pong");
    answering.await.unwrap();
    proxy.stop();
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn real_nats_a_server_that_restarts_mid_run_is_used_again_and_the_subscriptions_come_back() {
    let mut proxy = Proxy::reserve().await;
    proxy.start().await;
    let (bus, _) = connect(&proxy.url()).await;
    assert!(bus.is_connected());
    let subject = Subject::new(fresh("restart")).unwrap();
    let mut sub = bus
        .subscribe(&SubjectPattern::exact(&subject))
        .await
        .unwrap();
    bus.publish(&subject, Bytes::from_static(b"before"))
        .await
        .unwrap();
    assert_eq!(
        next_within(&mut sub, Duration::from_secs(5))
            .await
            .expect("before")
            .payload
            .as_ref(),
        b"before"
    );

    // the outage: port closed, every connection cut, for 3 s. F3 of the O1b QA: once the bus has seen the loss (an instant: the server
    // closes the sockets) a publish is REFUSED at once with `Down` (before: queued in the client's 2048 slots, and blocked when they were
    // full), counted, and never delivered; a subscribe made meanwhile is queued (the client re-establishes it)
    proxy.stop();
    wait_not_connected(&bus, Duration::from_secs(3)).await;
    let outage = Instant::now();
    let mut slowest = Duration::ZERO;
    let mut refused = 0u64;
    let during = Subject::new(fresh("during")).unwrap();
    let mut queued_sub = None;
    while outage.elapsed() < Duration::from_secs(3) {
        let started = Instant::now();
        let outcome = tokio::time::timeout(
            Duration::from_secs(1),
            bus.publish(&subject, Bytes::from_static(b"lost")),
        )
        .await
        .expect("a publish during the outage blocked for a second");
        assert!(
            matches!(outcome, Err(BusError::Down(_))),
            "a publish on a bus that is down is refused at once: {outcome:?}"
        );
        refused += 1;
        slowest = slowest.max(started.elapsed());
        if queued_sub.is_none() {
            queued_sub = Some(
                tokio::time::timeout(
                    Duration::from_secs(2),
                    bus.subscribe(&SubjectPattern::exact(&during)),
                )
                .await
                .expect("a subscribe during the outage blocked")
                .expect("a subscribe is queued while the bus is down"),
            );
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(!bus.is_connected(), "the outage was not seen");
    assert_eq!(bus.counters().dropped_down, refused);
    proxy.start().await;
    let returned = Instant::now();
    let usable = wait_connected(&bus, Duration::from_secs(8)).await;
    eprintln!(
        "real_nats_startup: restart mid-run: {refused} publishes refused during the outage, slowest {slowest:?}, connected {usable:?} after the return ({:?})",
        returned.elapsed()
    );
    assert!(usable < Duration::from_secs(3), "{usable:?}");
    assert!(slowest < Duration::from_millis(50), "{slowest:?}");

    // the subscription made BEFORE the outage hears a message published AFTER it (the client resubscribes) and NEVER one of the refused
    // publishes (nothing was queued: before F3 the first 2048 of them were delivered on the return); the one made DURING it hears too
    let marker = Bytes::from_static(b"after");
    let mut heard = false;
    for _ in 0..20 {
        bus.publish(&subject, marker.clone()).await.unwrap();
        while let Some(message) = next_within(&mut sub, Duration::from_millis(250)).await {
            assert_ne!(
                message.payload.as_ref(),
                b"lost",
                "a publish that was refused was delivered"
            );
            if message.payload == marker {
                heard = true;
                break;
            }
        }
        if heard {
            break;
        }
    }
    assert!(
        heard,
        "the subscription did not come back after the restart"
    );
    let mut queued_sub = queued_sub.expect("subscribed during the outage");
    let mut heard_queued = false;
    for _ in 0..20 {
        bus.publish(&during, marker.clone()).await.unwrap();
        if next_within(&mut queued_sub, Duration::from_millis(250))
            .await
            .is_some_and(|message| message.payload == marker)
        {
            heard_queued = true;
            break;
        }
    }
    assert!(
        heard_queued,
        "a subscribe made while the bus was down was lost"
    );
    proxy.stop();
}

/// F3 of the O1b QA, the storm of the QA's section 5 against the REAL server (the plain version is `tests/failfast_o1b.rs`): with the
/// server cut, 5000 concurrent publishes (2.4 times the client's 2048 slots) are ALL refused as `Down` within a couple of seconds, the
/// slowest within a fraction of a second (before: 2048 queued, the rest blocked), the bus counts every one, and when the server returns
/// NONE of them is delivered (before: the 2048 queued ones arrived, in order, long after they were made) while the bus works again.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_NATS_URL (disposable NATS server, see rust-backend/TESTING.md)"]
async fn real_nats_a_storm_of_publishes_while_the_server_is_cut_is_refused_at_once_and_nothing_is_delivered_on_the_return()
 {
    let mut proxy = Proxy::reserve().await;
    proxy.start().await;
    let (bus, _) = connect(&proxy.url()).await;
    assert!(bus.is_connected());
    let prefix = fresh("storm");
    let subject = Subject::new(format!("{prefix}.x")).unwrap();
    // a raw subscriber on a connection of its own (straight to the server, not through the proxy) counts what arrives
    let raw = async_nats::connect(server_url()).await.unwrap();
    let mut counted = raw.subscribe(format!("{prefix}.>")).await.unwrap();
    raw.flush().await.unwrap();
    let delivered = Arc::new(AtomicUsize::new(0));
    let ready = Arc::new(AtomicUsize::new(0));
    let (tally, readiness) = (delivered.clone(), ready.clone());
    tokio::spawn(async move {
        while let Some(message) = counted.next().await {
            // the readiness probe is not a message of the test
            if message.payload.as_ref() == b"__ready__" {
                readiness.fetch_add(1, Ordering::SeqCst);
            } else {
                tally.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    // `flush` is a socket flush, not a round trip: the server knows the subscription when a message of this very connection comes back
    // (O1a QA, F13), so the test publishes a probe until it does, and only then counts
    let probing = Instant::now();
    while ready.load(Ordering::SeqCst) == 0 {
        assert!(
            probing.elapsed() < Duration::from_secs(10),
            "the subscription never became ready"
        );
        raw.publish(format!("{prefix}.ready"), Bytes::from_static(b"__ready__"))
            .await
            .unwrap();
        raw.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    bus.publish(&subject, Bytes::from_static(b"up"))
        .await
        .unwrap();
    let started = Instant::now();
    while delivered.load(Ordering::SeqCst) < 1 && started.elapsed() < Duration::from_secs(5) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        delivered.load(Ordering::SeqCst),
        1,
        "a publish while up arrives"
    );

    proxy.stop();
    wait_not_connected(&bus, Duration::from_secs(3)).await;
    let began = Instant::now();
    let outcomes = tokio::time::timeout(
        Duration::from_secs(5),
        futures_util::future::join_all((0..5000).map(|n| {
            let (bus, subject) = (&bus, subject.clone());
            async move {
                let call = Instant::now();
                let outcome = bus
                    .publish(&subject, Bytes::from(format!("storm {n}")))
                    .await;
                (outcome, call.elapsed())
            }
        })),
    )
    .await
    .expect("the storm blocked: a publish on a bus that is down waited");
    let took = began.elapsed();
    let slowest = outcomes.iter().map(|(_, took)| *took).max().unwrap();
    assert!(
        outcomes
            .iter()
            .all(|(outcome, _)| matches!(outcome, Err(BusError::Down(_)))),
        "every publish of the storm is refused as Down"
    );
    assert!(slowest < Duration::from_millis(500), "{slowest:?}");
    assert_eq!(bus.counters().dropped_down, 5000);
    eprintln!(
        "real_nats_startup: storm: 5000 publishes refused in {took:?} in all, slowest {slowest:?}, counted {}",
        bus.counters().dropped_down
    );

    proxy.start().await;
    let usable = wait_connected(&bus, Duration::from_secs(8)).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        delivered.load(Ordering::SeqCst),
        1,
        "a publish of the outage was delivered on the return (only the one of the beginning is)"
    );
    bus.publish(&subject, Bytes::from_static(b"again"))
        .await
        .unwrap();
    let again = Instant::now();
    while delivered.load(Ordering::SeqCst) < 2 && again.elapsed() < Duration::from_secs(5) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(delivered.load(Ordering::SeqCst), 2, "the bus works again");
    eprintln!(
        "real_nats_startup: storm: connected {usable:?} after the return, nothing of the storm delivered"
    );
    proxy.stop();
}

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
async fn real_nats_a_slow_consumer_is_counted_every_time_and_logged_once() {
    let warns = Arc::new(AtomicUsize::new(0));
    let _guard = tracing::subscriber::set_default(CountWarns(warns.clone()));
    let (bus, _) = connect(&server_url()).await;
    assert!(bus.is_connected());
    let prefix = fresh("slow");
    let mut sub = bus
        .subscribe(&SubjectPattern::new(format!("{prefix}.>")).unwrap())
        .await
        .unwrap();
    let probe = Subject::new(format!("{prefix}.ready")).unwrap();
    bus.publish(&probe, Bytes::from_static(b"__ready__"))
        .await
        .unwrap();
    assert_eq!(sub.next().await.unwrap().payload.as_ref(), b"__ready__");
    assert_eq!(bus.counters().slow_consumers, 0);

    // 90 000 messages to a subscription nobody reads: the client's channel holds 65 536 and drops the rest (F2 of the O1a QA)
    let raw = async_nats::connect(server_url()).await.unwrap();
    let subject = format!("{prefix}.flood");
    for _ in 0..90_000 {
        raw.publish(subject.clone(), Bytes::from_static(b"x"))
            .await
            .unwrap();
    }
    raw.flush().await.unwrap();
    let started = Instant::now();
    while bus.counters().slow_consumers == 0 && started.elapsed() < Duration::from_secs(20) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let counted = bus.counters().slow_consumers;
    assert!(counted > 0, "the loss was silent: the counter is 0");
    // let the rest of the flood arrive, then ask again: more events, still ONE warn
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(bus.counters().slow_consumers >= counted);
    assert_eq!(
        warns.load(Ordering::SeqCst),
        1,
        "one warn for the whole flood"
    );
    // the subscription still works: what fits is delivered
    let mut got = 0usize;
    while next_within(&mut sub, Duration::from_millis(200))
        .await
        .is_some()
    {
        got += 1;
        if got > 70_000 {
            break;
        }
    }
    assert!(
        got > 60_000 && got < 90_000,
        "{got} messages were delivered, the rest dropped"
    );
}
