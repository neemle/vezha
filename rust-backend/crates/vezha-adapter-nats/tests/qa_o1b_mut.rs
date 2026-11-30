//! VEZHA-36 O1b QA, mutation round 3: tests that close the survivors of the plain tier of the adapter (plants N10a, N10b, N14, N40,
//! N41 of the round: a request clamp that is gone or wrong, the start-up bound that the attempt bound hides, the warn window of a
//! flood and the length of the subject a warn shows). They talk to a model server (INFO, PONG for each PING, a mute one, a flood of
//! messages on a subject the port refuses), run in the plain tier and need no NATS server.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use vezha_adapter_nats::{ConnectPolicy, NatsConnect, NatsEventBus};
use vezha_application::{BusError, EventBus, Sealer, Subject, Subjects};

struct NoSeal;

impl Sealer for NoSeal {
    fn seal(&self, _: &Subject, _: Option<&Subject>, payload: Bytes) -> Bytes {
        payload
    }
    fn open(&self, _: &Subject, _: Option<&Subject>, wire: Bytes) -> Option<Bytes> {
        Some(wire)
    }
}

#[derive(Clone, Copy)]
enum Mode {
    /// INFO, PONG for each PING, nothing else (a request is never answered).
    Quiet,
    /// the TCP connection is accepted and nothing is ever sent.
    Mute,
    /// like `Quiet`, and every SUB is answered with this many messages on a subject the port refuses (a `*` inside a token, 300
    /// characters long).
    Flood(usize),
    /// like `Quiet` until a PUB that carries a reply subject (a request) arrives; from then on the server reads NOTHING more, so the
    /// socket jams and the client's writer stops.
    Stall,
}

/// Set by the model in `Mode::Stall` when it has seen the PUB of a request.
static REQUEST_PUB_SEEN: AtomicBool = AtomicBool::new(false);

async fn model(mode: Mode) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            match mode {
                Mode::Mute => held.push(stream),
                _ => {
                    tokio::spawn(serve(stream, addr.port(), mode));
                }
            }
        }
    });
    addr
}

async fn serve(stream: TcpStream, port: u16, mode: Mode) {
    let (read, mut write) = stream.into_split();
    let info = format!(
        "INFO {{\"server_id\":\"MODEL\",\"server_name\":\"model\",\"version\":\"2.10.0\",\"proto\":1,\"headers\":true,\"max_payload\":1048576,\"host\":\"127.0.0.1\",\"port\":{port}}}\r\n"
    );
    if write.write_all(info.as_bytes()).await.is_err() {
        return;
    }
    let mut reader = BufReader::new(read);
    let mut line = Vec::new();
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let text = String::from_utf8_lossy(&line).to_string();
        if text.starts_with("PING") {
            if write.write_all(b"PONG\r\n").await.is_err() {
                return;
            }
        } else if text.starts_with("PUB") || text.starts_with("HPUB") {
            let size: usize = text
                .split_whitespace()
                .last()
                .and_then(|n| n.parse().ok())
                .unwrap_or(0);
            let mut payload = vec![0u8; size + 2];
            if reader.read_exact(&mut payload).await.is_err() {
                return;
            }
            // `PUB <subject> <reply> <size>`: four tokens; a publish with no reply has three
            if matches!(mode, Mode::Stall) && text.split_whitespace().count() == 4 {
                REQUEST_PUB_SEEN.store(true, Ordering::SeqCst);
                std::future::pending::<()>().await;
            }
        } else if text.starts_with("SUB")
            && let Mode::Flood(n) = mode
        {
            let sid = text.split_whitespace().last().unwrap_or("1").to_string();
            let subject = format!("vezha.tunnel-out.{}.a*b", "s".repeat(300));
            let mut burst = String::new();
            for _ in 0..n {
                burst.push_str(&format!("MSG {subject} {sid} 2\r\nxx\r\n"));
            }
            if write.write_all(burst.as_bytes()).await.is_err() {
                return;
            }
        }
    }
}

fn config(addr: SocketAddr) -> NatsConnect {
    NatsConnect {
        url: format!("nats://{addr}"),
        ..NatsConnect::default()
    }
}

async fn bus_over(addr: SocketAddr, policy: ConnectPolicy) -> NatsEventBus {
    NatsEventBus::connect(&config(addr), policy, Arc::new(NoSeal))
        .await
        .expect("a bus")
}

fn cmd() -> Subject {
    Subjects::cmd(uuid::Uuid::from_u128(1))
}

/// `Duration::MAX` means "no bound" (the doc of `LONGEST_REQUEST`): the request must wait, not panic on an `Instant` that cannot
/// hold the deadline (plant N10a: `Instant::now() + timeout` without the clamp).
#[tokio::test]
async fn qa_a_request_with_the_largest_timeout_waits_and_does_not_panic() {
    let addr = model(Mode::Quiet).await;
    let bus = bus_over(addr, ConnectPolicy::default()).await;
    let outcome = tokio::time::timeout(
        Duration::from_millis(700),
        bus.request(&cmd(), Bytes::new(), Duration::MAX),
    )
    .await;
    assert!(
        outcome.is_err(),
        "a request with no bound ended by itself: {outcome:?}"
    );
}

/// A long timeout is a long wait: a request of a minute is still waiting after four seconds (plant N10b: the clamp of one year
/// became three seconds, so every request longer than that ended at three seconds with a `Timeout`).
#[tokio::test]
async fn qa_a_request_of_a_minute_is_not_cut_at_three_seconds() {
    let addr = model(Mode::Quiet).await;
    let bus = bus_over(addr, ConnectPolicy::default()).await;
    let outcome = tokio::time::timeout(
        Duration::from_millis(4200),
        bus.request(&cmd(), Bytes::new(), Duration::from_secs(60)),
    )
    .await;
    assert!(
        outcome.is_err(),
        "a request of 60 s ended before 4.2 s: {outcome:?}"
    );
}

/// The start-up never waits longer than `start_wait`, even when ONE attempt may last longer (a mute server, an attempt bound of 4 s,
/// a start bound of 400 ms): the process starts at 0.4 s, not at the end of the attempt (plant N14: the `start_wait` test of the
/// loop removed, the start waits for the first failed attempt).
#[tokio::test]
async fn qa_the_start_waits_for_the_start_bound_and_not_for_the_attempt_bound() {
    let addr = model(Mode::Mute).await;
    let policy = ConnectPolicy {
        attempt_timeout: Duration::from_secs(4),
        start_wait: Duration::from_millis(400),
        first_pause: Duration::from_millis(100),
        max_pause: Duration::from_millis(200),
    };
    let started = Instant::now();
    let bus = bus_over(addr, policy).await;
    let took = started.elapsed();
    assert!(
        took < Duration::from_millis(2000),
        "the start took {took:?} against a mute server: the start bound is 400 ms"
    );
    assert!(!bus.is_connected());
}

/// The unsubscribe after a request is BOUNDED (`UNSUBSCRIBE_GRACE`, one second): when the connection is jammed (the server reads
/// nothing, the socket buffers and the client's command queue are full) the explicit unsubscribe cannot be queued, and the request
/// must still end one second after its own deadline, not a minute (plant N46: the grace is 60 s). 600 ms of deadline, about a second
/// of grace: the request ends with a `Timeout` in well under 4 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn qa_a_request_on_a_jammed_connection_still_ends_one_grace_after_its_deadline() {
    let addr = model(Mode::Stall).await;
    let bus = bus_over(addr, ConnectPolicy::default()).await;
    let storm_bus = bus.clone();
    let storm = tokio::spawn(async move {
        while !REQUEST_PUB_SEEN.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // fill the socket buffers and then the command queue of the client (they hold the same shared bytes)
        let blob = Bytes::from(vec![7u8; 1_000_000]);
        let subject = Subjects::telemetry_accepted();
        for _ in 0..6000 {
            if storm_bus.publish(&subject, blob.clone()).await.is_err() {
                break;
            }
        }
    });
    let started = Instant::now();
    let outcome = tokio::time::timeout(
        Duration::from_secs(6),
        bus.request(&cmd(), Bytes::new(), Duration::from_millis(600)),
    )
    .await;
    let took = started.elapsed();
    storm.abort();
    assert!(
        matches!(outcome, Ok(Err(BusError::Timeout))),
        "the request did not end with a Timeout within 6 s: {outcome:?}"
    );
    assert!(
        took < Duration::from_secs(4),
        "the request on a jammed connection took {took:?}: deadline 0.6 s + grace 1 s"
    );
}

/// Every event of the thread as text (the target, the message and the fields), for the counts and the lengths below.
struct Capture(Arc<Mutex<String>>);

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
        let mut text = self.0.lock().unwrap();
        text.push_str(&format!("{}: ", event.metadata().target()));
        event.record(&mut Visit(&mut text));
        text.push('\n');
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// A flood of 500 messages the port cannot represent gives ONE warn (at most one a minute), not 500 (plant N40: the window of the
/// gate is 0), and the subject the warn shows is cut at 80 characters, not shown whole (plant N41: 800). The counter still counts
/// every one.
#[tokio::test]
async fn qa_a_flood_of_malformed_messages_warns_once_and_shows_a_bounded_subject() {
    let log = Arc::new(Mutex::new(String::new()));
    let _guard = tracing::subscriber::set_default(Capture(log.clone()));
    let addr = model(Mode::Flood(500)).await;
    let bus = bus_over(addr, ConnectPolicy::default()).await;
    let mut sub = bus
        .subscribe(&Subjects::tunnel_out_session("flood").unwrap())
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_millis(800), sub.next()).await;
    assert!(
        got.is_err(),
        "a malformed message reached the subscriber: {got:?}"
    );
    assert!(
        bus.counters().skipped_malformed >= 400,
        "{:?}",
        bus.counters()
    );
    let logged = log.lock().unwrap().clone();
    let warns: Vec<&str> = logged
        .lines()
        .filter(|l| l.contains("skipped a NATS message the event bus cannot represent"))
        .collect();
    assert_eq!(
        warns.len(),
        1,
        "one warn for the flood, not {}",
        warns.len()
    );
    assert!(
        warns[0].contains("vezha.tunnel-out.sss"),
        "the warn does not name the subject: {}",
        warns[0]
    );
    assert!(
        !warns[0].contains(&"s".repeat(100)),
        "the warn shows more than 80 characters of the subject: {}",
        warns[0]
    );
}
