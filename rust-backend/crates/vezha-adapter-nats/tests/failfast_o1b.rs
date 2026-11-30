//! VEZHA-36 O1b integration, fix F3 of the O1b QA, plain tier (no NATS server, real sockets, real time): a bus that is NOT CONNECTED
//! refuses a publish and a request AT ONCE (`BusError::Down`), counts them, logs one warn a minute, queues NOTHING, and works again the
//! moment the server is back, without a restart.
//!
//! Before: the client queued the publishes of a disconnected bus in its 2048 slots and then BLOCKED every later one (500 publishers for
//! 5 s: 2048 `Ok` and 24 567 timeouts, `## VEZHA-36 O1b QA and TL review`, section 5), and a request waited its whole 30 s deadline, so
//! the relay answered 504 after 30 s where the code before O1b answered 502 at once, and a browser session hung instead of failing.
//!
//! The server of these tests is a MODEL (the three lines of the handshake, a count of the `PUB`s it receives, optionally a connection
//! cut at the first `PUB`); its ports are held below the ephemeral range (`tests/common`: F8). The real server's version of the
//! same scenarios is in `tests/real_nats_startup.rs`.

mod common;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::{Port, rebind};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use vezha_adapter_nats::{ConnectPolicy, NatsConnect, NatsEventBus};
use vezha_application::{BusError, EventBus, Sealer, Subject, SubjectPattern};

struct NoSeal;

impl Sealer for NoSeal {
    fn seal(&self, _: &Subject, _: Option<&Subject>, payload: Bytes) -> Bytes {
        payload
    }
    fn open(&self, _: &Subject, _: Option<&Subject>, wire: Bytes) -> Option<Bytes> {
        Some(wire)
    }
}

async fn connect(url: &str) -> NatsEventBus {
    tokio::time::timeout(
        Duration::from_secs(20),
        NatsEventBus::connect(
            &NatsConnect {
                url: url.to_string(),
                ..NatsConnect::default()
            },
            ConnectPolicy::default(),
            Arc::new(NoSeal),
        ),
    )
    .await
    .expect("the start-up held the caller for 20 s")
    .expect("a bus")
}

/// A model NATS server: INFO, PING / PONG, a count of the `PUB` / `HPUB` lines, and (when `cut_on_pub`) a connection that is closed by
/// the server at the first one.
struct Model {
    pubs: Arc<AtomicUsize>,
    acceptor: Option<tokio::task::JoinHandle<()>>,
    conns: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
}

impl Model {
    fn start(listener: TcpListener, cut_on_pub: bool) -> Model {
        let pubs = Arc::new(AtomicUsize::new(0));
        let conns = Arc::new(Mutex::new(Vec::new()));
        let (counted, kept) = (pubs.clone(), conns.clone());
        let acceptor = tokio::spawn(async move {
            let port = listener.local_addr().map_or(0, |a| a.port());
            while let Ok((stream, _)) = listener.accept().await {
                let task = tokio::spawn(serve(stream, port, counted.clone(), cut_on_pub));
                kept.lock().unwrap().push(task);
            }
        });
        Model {
            pubs,
            acceptor: Some(acceptor),
            conns,
        }
    }

    /// The port closes and every connection is cut: what the client sees when the server's container goes away.
    fn stop(&mut self) {
        if let Some(acceptor) = self.acceptor.take() {
            acceptor.abort();
        }
        for task in self.conns.lock().unwrap().drain(..) {
            task.abort();
        }
    }

    fn pubs(&self) -> usize {
        self.pubs.load(Ordering::SeqCst)
    }
}

async fn serve(stream: TcpStream, port: u16, pubs: Arc<AtomicUsize>, cut_on_pub: bool) {
    let (read, mut write) = stream.into_split();
    let info = format!(
        "INFO {{\"server_id\":\"MODEL\",\"server_name\":\"model\",\"version\":\"2.10.0\",\"proto\":1,\"headers\":true,\"max_payload\":1048576,\"host\":\"127.0.0.1\",\"port\":{port}}}\r\n"
    );
    if write.write_all(info.as_bytes()).await.is_err() {
        return;
    }
    let mut lines = BufReader::new(read).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        if line.starts_with("PING") {
            if write.write_all(b"PONG\r\n").await.is_err() {
                return;
            }
        } else if line.starts_with("PUB ") || line.starts_with("HPUB ") {
            pubs.fetch_add(1, Ordering::SeqCst);
            if cut_on_pub {
                return;
            }
        }
    }
}

async fn wait_for(what: &str, within: Duration, mut done: impl FnMut() -> bool) -> Duration {
    let started = Instant::now();
    while started.elapsed() < within {
        if done() {
            return started.elapsed();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{what}: not within {within:?}");
}

fn telemetry() -> Subject {
    Subject::new("vezha.telemetry.accepted").unwrap()
}

/// A bus whose server is not there: a held port that refuses every connection. Returns the port too (to start a server on it later).
async fn down_bus() -> (NatsEventBus, Port) {
    let port = Port::reserve();
    let bus = connect(&port.url()).await;
    assert!(!bus.is_connected());
    (bus, port)
}

fn is_down(outcome: &Result<(), BusError>) -> bool {
    matches!(outcome, Err(BusError::Down(text)) if text.contains("not connected") && !text.contains("127.0.0.1"))
}

#[tokio::test]
async fn a_bus_that_never_connected_refuses_a_publish_and_a_request_at_once_and_counts_them() {
    let (bus, _port) = down_bus().await;
    assert_eq!(bus.counters().dropped_down, 0);
    let started = Instant::now();
    let published = bus.publish(&telemetry(), Bytes::from_static(b"x")).await;
    let published_in = started.elapsed();
    assert!(is_down(&published), "{published:?}");
    assert!(
        published_in < Duration::from_millis(100),
        "{published_in:?}"
    );

    // a request with the relay's 30 s deadline: the answer is immediate, the deadline is not waited for
    let started = Instant::now();
    let requested = bus
        .request(
            &Subject::new("vezha.cmd.11111111-2222-3333-4444-555555555555").unwrap(),
            Bytes::from_static(b"x"),
            Duration::from_secs(30),
        )
        .await;
    let requested_in = started.elapsed();
    assert!(
        matches!(&requested, Err(BusError::Down(text)) if text.contains("not connected")),
        "{requested:?}"
    );
    assert!(
        requested_in < Duration::from_millis(100),
        "{requested_in:?}"
    );
    let counters = bus.counters();
    assert_eq!(counters.dropped_down, 2, "one publish and one request");
    assert_eq!(
        (
            counters.skipped_malformed,
            counters.dropped_unopened,
            counters.slow_consumers
        ),
        (0, 0, 0),
        "no other counter moves"
    );
    eprintln!(
        "failfast_o1b: never connected: publish refused after {published_in:?}, request (30 s deadline) after {requested_in:?}"
    );
}

#[tokio::test]
async fn a_bus_whose_server_goes_away_refuses_at_once_and_is_used_again_when_it_returns() {
    let mut port = Port::reserve();
    let addr: SocketAddr = port.addr();
    let mut model = Model::start(port.listen(), false);
    let bus = connect(&format!("nats://{addr}")).await;
    assert!(bus.is_connected());
    bus.publish(&telemetry(), Bytes::from_static(b"before"))
        .await
        .expect("connected: published");
    wait_for(
        "the server sees the publish",
        Duration::from_secs(3),
        || model.pubs() == 1,
    )
    .await;
    assert_eq!(bus.counters().dropped_down, 0);

    // the server goes away: the client sees the connection go (EOF) and says so
    model.stop();
    let noticed = wait_for("the bus notices the loss", Duration::from_secs(5), || {
        !bus.is_connected()
    })
    .await;
    let started = Instant::now();
    let during = bus.publish(&telemetry(), Bytes::from_static(b"lost")).await;
    let refused_in = started.elapsed();
    assert!(is_down(&during), "{during:?}");
    assert!(refused_in < Duration::from_millis(50), "{refused_in:?}");
    assert_eq!(bus.counters().dropped_down, 1);

    // the server returns: the first publish that goes through comes within the reconnect bound (a pause of at most 2 s and one attempt)
    let mut back = Model::start(rebind(addr).await, false);
    let returned = Instant::now();
    let mut first_ok = None;
    while returned.elapsed() < Duration::from_secs(6) {
        if bus
            .publish(&telemetry(), Bytes::from_static(b"after"))
            .await
            .is_ok()
        {
            first_ok = Some(returned.elapsed());
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let first_ok = first_ok.expect("the bus did not work again within 6 s of the server's return");
    eprintln!(
        "failfast_o1b: restart: loss noticed after {noticed:?}, refused after {refused_in:?}, first publish through {first_ok:?} after the return"
    );
    assert!(first_ok < Duration::from_millis(3500), "{first_ok:?}");
    wait_for(
        "the returned server sees the publish",
        Duration::from_secs(3),
        || back.pubs() >= 1,
    )
    .await;
    // what was refused during the outage was never queued: the returned server got the one publish made AFTER the return (plus the
    // refused ones of the polling loop, which are refusals and not messages)
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        back.pubs(),
        1,
        "only the message published after the return"
    );
    back.stop();
}

#[tokio::test]
async fn a_storm_of_publishes_while_down_neither_blocks_nor_queues_anything() {
    let (bus, mut port) = down_bus().await;
    // 5000 concurrent publishers (2.4 times the client's 2048 slots, the QA's storm): before, 2048 were queued and the rest blocked
    let started = Instant::now();
    let outcomes = tokio::time::timeout(
        Duration::from_secs(5),
        futures_util::future::join_all((0..5000).map(|n| {
            let bus = &bus;
            async move {
                let began = Instant::now();
                let outcome = bus
                    .publish(&telemetry(), Bytes::from(format!("storm {n}")))
                    .await;
                (outcome, began.elapsed())
            }
        })),
    )
    .await
    .expect("the storm blocked: a publish on a bus that is down waited");
    let took = started.elapsed();
    let slowest = outcomes.iter().map(|(_, took)| *took).max().unwrap();
    assert!(
        outcomes.iter().all(|(outcome, _)| is_down(outcome)),
        "every publish of the storm is refused as Down (none queued)"
    );
    assert!(slowest < Duration::from_millis(500), "{slowest:?}");
    assert_eq!(bus.counters().dropped_down, 5000);
    eprintln!(
        "failfast_o1b: storm: 5000 publishes refused in {took:?} in all, slowest {slowest:?}"
    );

    // nothing was queued: a server that comes up now receives none of them (before: 2048 of them, in order)
    let mut model = Model::start(port.listen(), false);
    wait_for("the bus connects", Duration::from_secs(6), || {
        bus.is_connected()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(model.pubs(), 0, "the storm was queued for the server");
    model.stop();
}

#[tokio::test]
async fn the_refusals_are_logged_as_one_warn_for_the_whole_outage_and_counted_every_time() {
    use tracing::field::{Field, Visit};
    struct DownWarns(Arc<AtomicUsize>);
    struct Text(String);
    impl Visit for Text {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.0 = format!("{value:?}");
            }
        }
    }
    impl tracing::Subscriber for DownWarns {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            if *event.metadata().level() != tracing::Level::WARN {
                return;
            }
            let mut text = Text(String::new());
            event.record(&mut text);
            if text.0.contains("was refused at once") {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }
    let warns = Arc::new(AtomicUsize::new(0));
    let _guard = tracing::subscriber::set_default(DownWarns(warns.clone()));
    let (bus, _port) = down_bus().await;
    for n in 0..1000 {
        let outcome = bus
            .publish(&telemetry(), Bytes::from(vec![b'x'; n % 7]))
            .await;
        assert!(is_down(&outcome));
    }
    assert_eq!(bus.counters().dropped_down, 1000, "counted every time");
    assert_eq!(
        warns.load(Ordering::SeqCst),
        1,
        "ONE warn for the outage (the rest is counted)"
    );
}

/// A request whose connection drops while it WAITS (the publish went out, the server cuts the connection before answering) ends at its
/// one absolute deadline, as before: the fast refusal is for the calls that START while the bus is down, a call in flight is the
/// deadline's (the client re-subscribes the inbox when it reconnects, so a late answer could still come).
#[tokio::test]
async fn a_request_in_flight_when_the_connection_drops_ends_at_its_deadline() {
    let mut port = Port::reserve();
    let addr = port.addr();
    let mut model = Model::start(port.listen(), true);
    let bus = connect(&format!("nats://{addr}")).await;
    assert!(bus.is_connected());
    let started = Instant::now();
    let outcome = tokio::time::timeout(
        Duration::from_secs(10),
        bus.request(
            &Subject::new("vezha.cmd.11111111-2222-3333-4444-555555555555").unwrap(),
            Bytes::from_static(b"x"),
            Duration::from_millis(700),
        ),
    )
    .await
    .expect("the request outlived its own deadline");
    let took = started.elapsed();
    assert_eq!(outcome, Err(BusError::Timeout));
    assert!(
        took >= Duration::from_millis(650) && took < Duration::from_millis(2000),
        "{took:?}"
    );
    assert_eq!(model.pubs(), 1, "the request did go out");
    model.stop();
}

/// A subscribe made while the bus is down is QUEUED (the client re-establishes it on reconnect; the listeners that start with NATS down
/// must not give up) but waits at most `SUBSCRIBE_DOWN_BOUND` (1 s) for room in the client's 2048-slot queue: with the queue full the
/// call ends in `Down` instead of blocking with the queue.
#[tokio::test]
async fn a_subscribe_while_down_is_queued_and_a_full_queue_ends_in_down_at_the_bound() {
    let (bus, _port) = down_bus().await;
    let pattern = SubjectPattern::new("failfast.o1b.>").unwrap();
    let started = Instant::now();
    let first = tokio::time::timeout(Duration::from_secs(2), bus.subscribe(&pattern))
        .await
        .expect("a subscribe while down waited with room in the queue");
    assert!(
        first.is_ok(),
        "queued while down, not refused (the listeners)"
    );
    assert!(started.elapsed() < Duration::from_millis(200));
    let mut kept = vec![first.unwrap()];
    let mut refused = None;
    let overall = Instant::now();
    for _ in 0..4000 {
        let began = Instant::now();
        match tokio::time::timeout(Duration::from_secs(5), bus.subscribe(&pattern))
            .await
            .expect("a subscribe on a full queue blocked for 5 s")
        {
            Ok(sub) => kept.push(sub),
            Err(error) => {
                refused = Some((error, began.elapsed()));
                break;
            }
        }
    }
    let (error, waited) = refused.expect("the queue never filled: 4000 subscriptions queued");
    eprintln!(
        "failfast_o1b: {} subscriptions queued while down, then {error:?} after {waited:?} (in {:?})",
        kept.len(),
        overall.elapsed()
    );
    assert!(matches!(error, BusError::Down(_)), "{error:?}");
    assert!(
        waited >= Duration::from_millis(900) && waited < Duration::from_millis(2500),
        "the bound is 1 s: {waited:?}"
    );
    assert!(kept.len() > 1000, "{}", kept.len());
    assert_eq!(
        bus.counters().dropped_down,
        0,
        "a subscribe is not a publish"
    );
}
