//! VEZHA-36 O1b, plain tier (no NATS server, real sockets, real time): what the start of a bus does when nothing useful answers at the
//! other end, and that it recovers by itself.
//!
//! The four listeners of the F1 measurement (`## VEZHA-36 O1b`, "Connect"): with the code before O1b (`connect_nats_with_backoff`:
//! four attempts, pauses of 1, 2, 5 and 10 s after each) the caller was held 18 s by a refused port and 38 s by a blackholed address or
//! a server that accepts and never answers, and a server that came up later was never used. The table of what `NatsEventBus::connect`
//! does is in the tests below:
//!
//! | listener | before | now |
//! |---|---|---|
//! | a refused port | 18 s | returns at once (the first failure ends the wait) |
//! | an unresolvable host | 18 s | returns at once |
//! | a blackholed address (a listener whose accept queue is full: the SYN is dropped) | 38 s | returns at the bound of one attempt (2 s) |
//! | a server that accepts and never answers | 38 s | returns at the bound of one attempt (2 s) |
//! | a server that starts LATER | never used | connected within a pause and an attempt of its start |
//!
//! "Returns" means a bus that is not connected yet and keeps trying (`ConnectPolicy`: pauses of 0, 250 ms, 500 ms, 1 s, 2 s, 2 s ...).
//! The server of these tests is a MODEL: it speaks the three lines of the NATS handshake (`INFO`, `CONNECT`, `PING` / `PONG`) and nothing
//! else; the real server's version of the same scenarios is `tests/real_nats_startup.rs`.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use vezha_adapter_nats::{ConnectError, ConnectPolicy, NatsConnect, NatsEventBus};
use vezha_application::{BusError, EventBus, Sealer, Subject};

struct NoSeal;

impl Sealer for NoSeal {
    fn seal(&self, _: &Subject, _: Option<&Subject>, payload: bytes::Bytes) -> bytes::Bytes {
        payload
    }
    fn open(&self, _: &Subject, _: Option<&Subject>, wire: bytes::Bytes) -> Option<bytes::Bytes> {
        Some(wire)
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
    .expect("the start-up held the caller for 20 s: it is not bounded")
    .expect("an address the client can parse is a bus");
    (bus, started.elapsed())
}

/// A model NATS server on `listener`: accepts, says INFO, answers PING with PONG; `connections` counts the accepted ones. Dropping the
/// returned handle's `abort` stops accepting and cuts nothing (the tasks of the connections are returned to be aborted by the test).
fn model_server(
    listener: TcpListener,
    connections: Arc<Mutex<usize>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let port = listener.local_addr().unwrap().port();
        let mut tasks = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            *connections.lock().unwrap() += 1;
            tasks.push(tokio::spawn(serve(stream, port)));
        }
    })
}

async fn serve(stream: TcpStream, port: u16) {
    let (read, mut write) = stream.into_split();
    let info = format!(
        "INFO {{\"server_id\":\"MODEL\",\"server_name\":\"model\",\"version\":\"2.10.0\",\"proto\":1,\"headers\":true,\"max_payload\":1048576,\"host\":\"127.0.0.1\",\"port\":{port}}}\r\n"
    );
    if write.write_all(info.as_bytes()).await.is_err() {
        return;
    }
    let mut lines = BufReader::new(read).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        if line.starts_with("PING") && write.write_all(b"PONG\r\n").await.is_err() {
            return;
        }
    }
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

#[tokio::test]
async fn a_refused_port_starts_at_once_and_the_bus_says_it_is_not_connected() {
    let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    let (bus, took) = connect(&format!("nats://127.0.0.1:{port}")).await;
    eprintln!("startup_o1b: refused: the start-up returned after {took:?}");
    assert!(took < Duration::from_millis(1500), "{took:?}");
    assert!(!bus.is_connected());
    assert!(bus.is_configured(), "configured, and down");
}

#[tokio::test]
async fn an_unresolvable_host_starts_within_the_bound_of_one_attempt() {
    let (bus, took) = connect("nats://no-such-host.vezha-o1b.invalid:4222").await;
    eprintln!("startup_o1b: unresolvable: the start-up returned after {took:?}");
    assert!(took < Duration::from_millis(3500), "{took:?}");
    assert!(!bus.is_connected());
}

/// A listener whose accept queue is full, so that the next SYN is dropped (Linux; the F1 measurement used the same).
async fn blackhole() -> (TcpListener, Vec<std::net::TcpStream>, String) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(0).unwrap();
    let addr = listener.local_addr().unwrap();
    let mut fillers = Vec::new();
    for _ in 0..4 {
        let attempt = tokio::task::spawn_blocking(move || {
            std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(300))
        })
        .await
        .unwrap();
        if let Ok(stream) = attempt {
            fillers.push(stream);
        }
    }
    (listener, fillers, addr.to_string())
}

#[tokio::test]
async fn a_blackholed_address_starts_at_the_bound_of_one_attempt() {
    let (_listener, _fillers, addr) = blackhole().await;
    let probe = TcpStream::connect(&addr);
    assert!(
        tokio::time::timeout(Duration::from_millis(400), probe)
            .await
            .is_err(),
        "the address accepts connections: this is not a blackhole"
    );
    let (bus, took) = connect(&format!("nats://{addr}")).await;
    eprintln!("startup_o1b: blackholed: the start-up returned after {took:?}");
    let policy = ConnectPolicy::default();
    assert!(
        took >= policy.attempt_timeout - Duration::from_millis(100),
        "{took:?}"
    );
    assert!(
        took <= policy.start_wait + Duration::from_secs(1),
        "{took:?}"
    );
    assert!(!bus.is_connected());
}

#[tokio::test]
async fn a_server_that_accepts_and_never_answers_starts_at_the_bound_of_one_attempt() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let held = Arc::new(Mutex::new(Vec::new()));
    let keep = held.clone();
    let acceptor = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            keep.lock().unwrap().push(stream);
        }
    });
    let (bus, took) = connect(&format!("nats://{addr}")).await;
    eprintln!("startup_o1b: mute: the start-up returned after {took:?}");
    let policy = ConnectPolicy::default();
    assert!(
        took >= policy.attempt_timeout - Duration::from_millis(100),
        "{took:?}"
    );
    assert!(
        took <= policy.start_wait + Duration::from_secs(1),
        "{took:?}"
    );
    assert!(!bus.is_connected());
    // the background attempts go on: a second connection arrives
    let started = Instant::now();
    while held.lock().unwrap().len() < 2 && started.elapsed() < Duration::from_secs(8) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        held.lock().unwrap().len() >= 2,
        "the bus gave up after one attempt"
    );
    acceptor.abort();
}

#[tokio::test]
async fn a_server_that_is_there_is_connected_before_the_start_up_returns() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connections = Arc::new(Mutex::new(0));
    let _server = model_server(listener, connections.clone());
    let (bus, took) = connect(&format!("nats://{addr}")).await;
    assert!(bus.is_connected(), "connected when the start-up returns");
    assert!(took < Duration::from_millis(1000), "{took:?}");
    assert_eq!(*connections.lock().unwrap(), 1);
}

#[tokio::test]
async fn a_server_that_starts_later_is_used_without_a_restart() {
    // reserve a port, give it back, start the bus against it, bring a server up on the same port later
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let (bus, took) = connect(&format!("nats://{addr}")).await;
    assert!(took < Duration::from_millis(1500));
    assert!(!bus.is_connected());
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let listener = TcpListener::bind(addr)
        .await
        .expect("the port is free again");
    let connections = Arc::new(Mutex::new(0));
    let _server = model_server(listener, connections.clone());
    let came_up = Instant::now();
    wait_connected(&bus, Duration::from_secs(5)).await;
    let took = came_up.elapsed();
    eprintln!("startup_o1b: started later: connected {took:?} after the server came up");
    // a pause (at most 2 s) and an attempt (a few ms against a live server)
    assert!(took < Duration::from_millis(2500), "{took:?}");
}

/// F2 of the O1a QA, in the plain tier: a server that floods the one subscription of a client with 90 000 messages (the client's
/// channel holds 65 536 and drops the rest). The bus made by `connect` hears the client's `SlowConsumer` event, counts it and logs ONE
/// warn; a bus built over somebody else's client could not (its real-server twin is `real_nats_startup.rs`).
#[tokio::test]
async fn a_subscription_that_overflows_is_counted_and_logged_once() {
    use std::sync::atomic::{AtomicUsize, Ordering};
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
    let warns = Arc::new(AtomicUsize::new(0));
    let _guard = tracing::subscriber::set_default(CountWarns(warns.clone()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let port = addr.port();
                let (read, mut write) = stream.into_split();
                let info = format!(
                    "INFO {{\"server_id\":\"FLOOD\",\"server_name\":\"flood\",\"version\":\"2.10.0\",\"proto\":1,\"headers\":true,\"max_payload\":1048576,\"host\":\"127.0.0.1\",\"port\":{port}}}\r\n"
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
                    } else if let Some(rest) = line.strip_prefix("SUB ") {
                        // `SUB <subject> <sid>`: answer with a flood on that subscription
                        let mut parts = rest.split(' ');
                        let (subject, sid) =
                            (parts.next().unwrap_or("x"), parts.next().unwrap_or("1"));
                        let one = format!("MSG {subject} {sid} 1\r\nx\r\n");
                        let flood = one.repeat(90_000);
                        if write.write_all(flood.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    let (bus, _) = connect(&format!("nats://{addr}")).await;
    assert_eq!(bus.counters().slow_consumers, 0);
    let _never_read = bus
        .subscribe(&vezha_application::SubjectPattern::new("flood.subject").unwrap())
        .await
        .expect("subscribe");
    let started = Instant::now();
    while bus.counters().slow_consumers == 0 && started.elapsed() < Duration::from_secs(10) {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        bus.counters().slow_consumers > 0,
        "the loss was silent: the counter is 0"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        warns.load(Ordering::SeqCst),
        1,
        "one warn for the whole flood"
    );
}

#[tokio::test]
async fn an_address_the_client_cannot_parse_is_an_error_at_once_and_names_no_value() {
    let started = Instant::now();
    let result = NatsEventBus::connect(
        &config("nats://user:s3cr3t@host:notaport"),
        ConnectPolicy::default(),
        Arc::new(NoSeal),
    )
    .await;
    assert!(started.elapsed() < Duration::from_secs(1));
    let Err(ConnectError::Address(kind)) = result else {
        panic!("expected an address error")
    };
    assert!(
        !kind.contains("s3cr3t") && !kind.contains("notaport"),
        "{kind}"
    );
}

#[tokio::test]
async fn a_bus_with_no_connection_publishes_into_the_queue_and_a_request_ends_at_its_deadline() {
    let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    let (bus, _) = connect(&format!("nats://127.0.0.1:{port}")).await;
    let subject = Subject::new("vezha.telemetry.accepted").unwrap();
    // the client queues the message for the connection to come (as during a reconnect): the call returns
    tokio::time::timeout(
        Duration::from_secs(1),
        bus.publish(&subject, bytes::Bytes::from_static(b"x")),
    )
    .await
    .expect("a publish is queued, it does not wait for the connection")
    .expect("queued");
    // a request needs the connection (its flush): it ends at its own deadline, not before and not much after
    let started = Instant::now();
    let outcome = bus
        .request(
            &subject,
            bytes::Bytes::from_static(b"x"),
            Duration::from_millis(600),
        )
        .await;
    assert_eq!(outcome, Err(BusError::Timeout));
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(550) && took < Duration::from_millis(1600),
        "{took:?}"
    );
}

/// The deadline of a request is ABSOLUTE and covers the wait for the answer too: a server that takes the subscribe, the flush and the
/// publish and never answers ends the request at its own deadline (`Timeout`), not at the end of a fresh wait. The call is bounded by the
/// test, so a bus that waited longer FAILS here instead of hanging the tier.
#[tokio::test]
async fn a_request_nobody_answers_ends_at_its_deadline_and_not_after() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let _server = model_server(listener, Arc::new(Mutex::new(0)));
    let (bus, _) = connect(&format!("nats://{addr}")).await;
    assert!(bus.is_connected());
    let subject = Subject::new("vezha.cmd.11111111-2222-3333-4444-555555555555").unwrap();
    let started = Instant::now();
    let outcome = tokio::time::timeout(
        Duration::from_secs(10),
        bus.request(
            &subject,
            bytes::Bytes::from_static(b"x"),
            Duration::from_millis(700),
        ),
    )
    .await
    .expect("the request outlived its own deadline by seconds: the wait has a deadline of its own");
    assert_eq!(outcome, Err(BusError::Timeout));
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(650) && took < Duration::from_millis(2000),
        "{took:?}"
    );
}
