//! VEZHA-36 O1b QA: MEASUREMENTS of the bus against a REAL NATS server through a stoppable TCP proxy (the technique of
//! `real_nats_startup.rs`): a publisher storm while the server is gone, a paced publisher through a long outage, a link that
//! flaps for a minute, and a subject longer than the server's control line. An EXAMPLE, not a test, on purpose: the real-NATS runner
//! (`scripts/ci/adapter-nats-tests.sh`) runs every `--tests` target with `--ignored` in parallel against one server, and a 500-task
//! storm and a minute of flapping are measurements with loose bounds, not gates. Run one scenario at a time against a DISPOSABLE
//! server: `VEZHA_TEST_NATS_URL=nats://host:4222 cargo run -p vezha-adapter-nats --example qa_o1b_outage -- storm|flap|longsubject`
//! (a failed bound is a panic; the numbers are printed with the prefix `QA-O1B`).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::StreamExt;
use tokio::net::{TcpListener, TcpStream};
use vezha_adapter_nats::{ConnectPolicy, NatsConnect, NatsEventBus};
use vezha_application::{EventBus, Sealer, Subject};

fn server_url() -> String {
    std::env::var("VEZHA_TEST_NATS_URL").expect("needs VEZHA_TEST_NATS_URL")
}

fn server_hostport() -> String {
    server_url()
        .split("://")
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

struct Proxy {
    addr: SocketAddr,
    acceptor: Option<tokio::task::JoinHandle<()>>,
    conns: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    accepted: Arc<AtomicUsize>,
}

impl Proxy {
    async fn reserve() -> Proxy {
        // A port OUTSIDE the ephemeral range (32768-60999): a client that connects to a closed local port in that range can be given
        // the same port as its own source port and connect to ITSELF (TCP simultaneous open on the loopback), which then holds the
        // port for ever and makes the later `bind` fail ("the proxy port could not be bound again": seen in the flapping test of the
        // mutation round, and a latent hazard of `real_nats_startup.rs`, whose proxy takes its port from `bind("127.0.0.1:0")`).
        let mut addr = None;
        let seed = std::process::id() as u16;
        for i in 0..200u16 {
            let port = 20_000 + (seed.wrapping_mul(7).wrapping_add(i * 13)) % 10_000;
            let candidate: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
            if TcpListener::bind(candidate).await.is_ok() {
                addr = Some(candidate);
                break;
            }
        }
        let addr = addr.expect("a free port below the ephemeral range");
        Proxy {
            addr,
            acceptor: None,
            conns: Arc::new(Mutex::new(Vec::new())),
            accepted: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn url(&self) -> String {
        format!("nats://{}", self.addr)
    }

    async fn start(&mut self) {
        let mut listener = None;
        for _ in 0..50 {
            match TcpListener::bind(self.addr).await {
                Ok(l) => {
                    listener = Some(l);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
        let listener = listener.expect("the proxy port could not be bound again");
        let conns = self.conns.clone();
        let accepted = self.accepted.clone();
        let target = server_hostport();
        self.acceptor = Some(tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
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

async fn bus_over(url: &str) -> NatsEventBus {
    NatsEventBus::connect(
        &NatsConnect {
            url: url.to_string(),
            ..NatsConnect::default()
        },
        ConnectPolicy::default(),
        Arc::new(NoSeal),
    )
    .await
    .expect("a bus")
}

async fn wait_connected(bus: &NatsEventBus, within: Duration) {
    let started = Instant::now();
    while started.elapsed() < within {
        if bus.is_connected() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("not connected within {within:?}");
}

async fn wait_disconnected(bus: &NatsEventBus, within: Duration) {
    let started = Instant::now();
    while started.elapsed() < within {
        if !bus.is_connected() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("still connected after {within:?}");
}

/// (RSS in KiB, open fds, CPU ticks of the process (user + system, 100 per second))
fn process_numbers() -> (u64, usize, u64) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let rss = status
        .lines()
        .find(|l| l.starts_with("VmRSS:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    let fds = std::fs::read_dir("/proc/self/fd")
        .map(|d| d.count())
        .unwrap_or(0);
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let after = stat.rsplit(')').next().unwrap_or("");
    let f: Vec<&str> = after.split_whitespace().collect();
    let ticks = f.get(11).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0)
        + f.get(12).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    (rss, fds, ticks)
}

/// Counts what the production filter (`info`) would write: the events at INFO and above, and keeps the first lines.
#[derive(Default)]
struct Counts {
    info_and_above: usize,
    all: usize,
    sample: Vec<String>,
}

struct Capture(Arc<Mutex<Counts>>);

struct Visit<'a>(&'a mut String);

impl tracing::field::Visit for Visit<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!("{}={:?} ", field.name(), value));
    }
}

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut counts = self.0.lock().unwrap();
        counts.all += 1;
        if *event.metadata().level() <= tracing::Level::INFO {
            counts.info_and_above += 1;
            if counts.sample.len() < 12 {
                let mut text = format!(
                    "{} {}: ",
                    event.metadata().level(),
                    event.metadata().target()
                );
                event.record(&mut Visit(&mut text));
                counts.sample.push(text);
            }
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// The capture is GLOBAL (the tests run on a multi-thread runtime: the client's own tasks are on other threads than the test's, and a
/// thread-local default would not see them); installed once, reset by each test.
fn counter() -> (Arc<Mutex<Counts>>, ()) {
    static COUNTS: std::sync::OnceLock<Arc<Mutex<Counts>>> = std::sync::OnceLock::new();
    let counts = COUNTS
        .get_or_init(|| {
            let counts = Arc::new(Mutex::new(Counts::default()));
            let _ = tracing::subscriber::set_global_default(Capture(counts.clone()));
            counts
        })
        .clone();
    *counts.lock().unwrap() = Counts::default();
    (counts, ())
}

async fn raw_collect(
    subject: &str,
) -> (
    async_nats::Client,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let raw = async_nats::connect(server_url()).await.unwrap();
    let mut sub = raw.subscribe(subject.to_string()).await.unwrap();
    let got = Arc::new(AtomicUsize::new(0));
    let counted = got.clone();
    let task = tokio::spawn(async move {
        while sub.next().await.is_some() {
            counted.fetch_add(1, Ordering::SeqCst);
        }
    });
    raw.flush().await.unwrap();
    (raw, got, task)
}

/// 500 concurrent publishers while the server is gone, for 5 s, each publish bounded by 100 ms; then 1000 per second for 20 s.
async fn qa_measure_publishers_while_the_server_is_gone() {
    let (_counts, _guard) = counter();
    let mut proxy = Proxy::reserve().await;
    proxy.start().await;
    let bus = Arc::new(bus_over(&proxy.url()).await);
    wait_connected(&bus, Duration::from_secs(5)).await;
    let (_raw, got, _task) = raw_collect("qa.outage.>").await;
    let subject = Subject::new("qa.outage.x").unwrap();
    // sanity: a publish while up arrives
    bus.publish(&subject, Bytes::from_static(b"up"))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(got.load(Ordering::SeqCst), 1);
    got.store(0, Ordering::SeqCst);

    proxy.stop();
    wait_disconnected(&bus, Duration::from_secs(5)).await;
    let (rss0, fds0, cpu0) = process_numbers();

    // phase 1: a storm
    let ok = Arc::new(AtomicUsize::new(0));
    let timed_out = Arc::new(AtomicUsize::new(0));
    let failed = Arc::new(AtomicUsize::new(0));
    let slowest = Arc::new(Mutex::new(Duration::ZERO));
    let stop_at = Instant::now() + Duration::from_secs(5);
    let payload = Bytes::from(vec![b'x'; 1024]);
    let mut tasks = Vec::new();
    for _ in 0..500 {
        let (bus, subject, payload) = (bus.clone(), subject.clone(), payload.clone());
        let (ok, timed_out, failed, slowest) = (
            ok.clone(),
            timed_out.clone(),
            failed.clone(),
            slowest.clone(),
        );
        tasks.push(tokio::spawn(async move {
            while Instant::now() < stop_at {
                let started = Instant::now();
                match tokio::time::timeout(
                    Duration::from_millis(100),
                    bus.publish(&subject, payload.clone()),
                )
                .await
                {
                    Ok(Ok(())) => {
                        ok.fetch_add(1, Ordering::SeqCst);
                    }
                    Ok(Err(_)) => {
                        failed.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(_) => {
                        timed_out.fetch_add(1, Ordering::SeqCst);
                    }
                }
                let took = started.elapsed();
                {
                    let mut s = slowest.lock().unwrap();
                    if took > *s {
                        *s = took;
                    }
                }
                tokio::task::yield_now().await;
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    let (rss1, fds1, cpu1) = process_numbers();
    eprintln!(
        "QA-O1B storm: 500 publishers x 5 s, server gone: ok(queued)={} failed={} timed_out_at_100ms={} slowest={:?}; rss {} -> {} KiB, fds {} -> {}, cpu ticks +{}",
        ok.load(Ordering::SeqCst),
        failed.load(Ordering::SeqCst),
        timed_out.load(Ordering::SeqCst),
        slowest.lock().unwrap(),
        rss0,
        rss1,
        fds0,
        fds1,
        cpu1 - cpu0
    );

    // F3 of the O1b QA (fixed in the O1b integration): with the server gone a publish is REFUSED at once (`Down`), never queued in the
    // client's 2048 slots and never waiting (before: 2048 `Ok` and 24 567 timeouts at 100 ms, slowest 105 ms)
    assert_eq!(ok.load(Ordering::SeqCst), 0, "a publish was queued");
    assert_eq!(timed_out.load(Ordering::SeqCst), 0, "a publish waited");
    assert_eq!(
        failed.load(Ordering::SeqCst) as u64,
        bus.counters().dropped_down,
        "every refusal is counted"
    );
    assert!(
        *slowest.lock().unwrap() < Duration::from_millis(100),
        "the slowest publish of the storm waited"
    );

    // phase 2: paced 1000/s for 20 s
    let ok2 = Arc::new(AtomicUsize::new(0));
    let to2 = Arc::new(AtomicUsize::new(0));
    let mut tick = tokio::time::interval(Duration::from_millis(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let end = Instant::now() + Duration::from_secs(20);
    let mut inflight = Vec::new();
    let (rss2, _, _) = process_numbers();
    while Instant::now() < end {
        tick.tick().await;
        let (bus, subject, payload) = (bus.clone(), subject.clone(), payload.clone());
        let (ok2, to2) = (ok2.clone(), to2.clone());
        inflight.push(tokio::spawn(async move {
            match tokio::time::timeout(Duration::from_millis(100), bus.publish(&subject, payload))
                .await
            {
                Ok(Ok(())) => {
                    ok2.fetch_add(1, Ordering::SeqCst);
                }
                _ => {
                    to2.fetch_add(1, Ordering::SeqCst);
                }
            }
        }));
    }
    for t in inflight {
        let _ = t.await;
    }
    let (rss3, fds3, _) = process_numbers();
    eprintln!(
        "QA-O1B paced 1000/s x 20 s, server gone: ok(queued)={} timed_out_at_100ms={}; rss {} -> {} KiB, fds {}",
        ok2.load(Ordering::SeqCst),
        to2.load(Ordering::SeqCst),
        rss2,
        rss3,
        fds3
    );

    // the server comes back: what of the queued messages arrives
    proxy.start().await;
    wait_connected(&bus, Duration::from_secs(8)).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let total_ok = ok.load(Ordering::SeqCst) + ok2.load(Ordering::SeqCst);
    eprintln!(
        "QA-O1B after the return: publishes that returned Ok during the outage={} ; messages the raw subscriber received={} (lost in the queue: {})",
        total_ok,
        got.load(Ordering::SeqCst),
        total_ok as i64 - got.load(Ordering::SeqCst) as i64
    );
    // nothing was queued, so nothing of the outage arrives (before F3: 2048 messages, in order)
    assert_eq!(
        got.load(Ordering::SeqCst),
        0,
        "a message of the outage was delivered"
    );
    eprintln!(
        "QA-O1B refusals counted by the bus: {}",
        bus.counters().dropped_down
    );
    // the bus is usable again
    bus.publish(&subject, Bytes::from_static(b"again"))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(got.load(Ordering::SeqCst) >= 1);
    // no unbounded growth: well under 200 MiB over the baseline
    assert!(rss3 < rss0 + 200 * 1024, "rss {rss0} -> {rss3} KiB");
}

/// The link flaps (1 s up, 1 s down) for 60 s under a paced publisher of 100 per second, each publish bounded by 300 ms.
async fn qa_measure_a_flapping_link_for_a_minute() {
    let (counts, _guard) = counter();
    let mut proxy = Proxy::reserve().await;
    proxy.start().await;
    let bus = Arc::new(bus_over(&proxy.url()).await);
    wait_connected(&bus, Duration::from_secs(5)).await;
    let (_raw, got, _task) = raw_collect("qa.flap.>").await;
    let subject = Subject::new("qa.flap.x").unwrap();
    let (rss0, fds0, cpu0) = process_numbers();
    let t0 = Instant::now();

    let ok = Arc::new(AtomicUsize::new(0));
    let bad = Arc::new(AtomicUsize::new(0));
    let publisher = {
        let (bus, subject, ok, bad) = (bus.clone(), subject.clone(), ok.clone(), bad.clone());
        tokio::spawn(async move {
            let end = Instant::now() + Duration::from_secs(60);
            let mut tick = tokio::time::interval(Duration::from_millis(10));
            while Instant::now() < end {
                tick.tick().await;
                match tokio::time::timeout(
                    Duration::from_millis(300),
                    bus.publish(&subject, Bytes::from_static(b"flap")),
                )
                .await
                {
                    Ok(Ok(())) => ok.fetch_add(1, Ordering::SeqCst),
                    _ => bad.fetch_add(1, Ordering::SeqCst),
                };
            }
        })
    };
    let mut max_fds = fds0;
    while t0.elapsed() < Duration::from_secs(60) {
        proxy.stop();
        tokio::time::sleep(Duration::from_secs(1)).await;
        proxy.start().await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        max_fds = max_fds.max(process_numbers().1);
    }
    publisher.await.unwrap();
    // (the loop above ends with the proxy started: a second `start` would fail to bind its own port)
    wait_connected(&bus, Duration::from_secs(8)).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (rss1, fds1, cpu1) = process_numbers();
    let counts = counts.lock().unwrap();
    eprintln!(
        "QA-O1B flap 1s/1s x 60 s: proxy accepted {} connections; publishes ok={} failed_or_slow={}; raw subscriber received {}; rss {} -> {} KiB; fds {} -> {} (max {}); cpu +{:.2} s over 60 s; tracing events: {} at INFO and above, {} in all",
        proxy.accepted.load(Ordering::SeqCst),
        ok.load(Ordering::SeqCst),
        bad.load(Ordering::SeqCst),
        got.load(Ordering::SeqCst),
        rss0,
        rss1,
        fds0,
        fds1,
        max_fds,
        (cpu1 - cpu0) as f64 / 100.0,
        counts.info_and_above,
        counts.all
    );
    for line in &counts.sample {
        eprintln!("QA-O1B   sample: {line}");
    }
    assert!(fds1 <= fds0 + 5, "fds leaked: {fds0} -> {fds1}");
}

/// A subject longer than the server's control line (4096 bytes): what the server does to the connection, and whether the bus
/// (and a subscription made before) survive it.
#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    // one scenario per run: `storm`, `flap` (62 s) or `longsubject`; the numbers are printed with the prefix `QA-O1B`
    match std::env::args().nth(1).as_deref() {
        Some("storm") => qa_measure_publishers_while_the_server_is_gone().await,
        Some("flap") => qa_measure_a_flapping_link_for_a_minute().await,
        Some("longsubject") => qa_measure_a_subject_longer_than_the_control_line().await,
        other => {
            eprintln!(
                "usage: qa_o1b_outage storm|flap|longsubject (got {other:?}); needs VEZHA_TEST_NATS_URL"
            );
            std::process::exit(2);
        }
    }
}

async fn qa_measure_a_subject_longer_than_the_control_line() {
    let bus = bus_over(&server_url()).await;
    wait_connected(&bus, Duration::from_secs(5)).await;
    let (_raw, got, _task) = raw_collect("qa.long.>").await;
    let sub = bus
        .subscribe(&vezha_application::SubjectPattern::new("qa.alive.>").unwrap())
        .await
        .unwrap();
    let _keep = sub;
    let ok = Subject::new("qa.long.ok").unwrap();
    bus.publish(&ok, Bytes::from_static(b"1")).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(got.load(Ordering::SeqCst), 1);

    let long = Subject::new(format!("qa.long.{}", "s".repeat(5000))).unwrap();
    let outcome = bus.publish(&long, Bytes::from_static(b"2")).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let reconnect_started = Instant::now();
    wait_connected(&bus, Duration::from_secs(10)).await;
    bus.publish(&ok, Bytes::from_static(b"3")).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    eprintln!(
        "QA-O1B long subject (5000 chars): publish returned {outcome:?}; the bus is connected again after {:?}; raw subscriber received {} of the 2 plain messages (the long one is delivered to nobody)",
        reconnect_started.elapsed(),
        got.load(Ordering::SeqCst)
    );
}
