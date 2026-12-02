//! VEZHA-36 O1b QA, plain tier: PLANTED SECRETS at TRACE.
//!
//! The dev's `secrets_o1b.rs` captures INFO and above and says in its own comment that at DEBUG the client's connector
//! (`async_nats::connector`, `server = ?entry.addr`) prints the `ServerAddr` with the user and the password of the URL. This file
//! captures EVERYTHING (TRACE, every target, every field of every event) over every path of the bus that talks to a server, with
//! a secret planted in each place one can sit (the user info of the URL, the user and the password of the options, the token, the
//! payloads), and asserts that no secret reaches a log line. A `RUST_LOG` an operator sets on a production host is a verbose
//! directive the backend's filter may not defeat, so the proof is at the SOURCE: the adapter hands the client a URL with no user
//! info (it is the client's own `Debug` of the address that leaks), and these tests are what keeps it so.
//!
//! The model server is a model: INFO, PONG for each PING, and the modes the paths need (an authorization violation after the
//! CONNECT, a connection that drops after the handshake, a flood of messages on a subscription).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use vezha_adapter_nats::{ConnectPolicy, NatsConnect, NatsCredentials, NatsEventBus};
use vezha_application::{BusError, EventBus, Sealer, Subject, SubjectPattern, Subjects};

const URL_USER: &str = "URL-USER-LEAK";
const URL_PASS: &str = "URL-PASS-LEAK/+@:x";
const OPT_USER: &str = "OPT-USER-LEAK";
const OPT_PASS: &str = "OPT-PASS-LEAK";
const TOKEN: &str = "TOKEN-LEAK";
const PAYLOAD: &str = "PAYLOAD-LEAK";

/// The strings that must never be in a log line (the URL password is checked in the pieces a parser would cut it into too).
const SECRETS: [&str; 7] = [
    URL_USER,
    "URL-PASS-LEAK",
    OPT_USER,
    OPT_PASS,
    TOKEN,
    PAYLOAD,
    "%2F",
];

struct NoSeal;

impl Sealer for NoSeal {
    fn seal(&self, _: &Subject, _: Option<&Subject>, payload: Bytes) -> Bytes {
        payload
    }
    fn open(&self, _: &Subject, _: Option<&Subject>, wire: Bytes) -> Option<Bytes> {
        Some(wire)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// INFO, PONG, nothing else.
    Plain,
    /// `-ERR 'Authorization Violation'` after the CONNECT, then close.
    AuthViolation,
    /// the handshake, then the connection is closed after 150 ms (the client reconnects).
    DropAfterHandshake,
    /// every SUB is answered with this many valid messages carrying the payload marker.
    Flood(usize),
    /// every SUB is answered with this many messages on a subject the port cannot represent.
    Malformed(usize),
}

struct Model {
    addr: std::net::SocketAddr,
    connections: Arc<Mutex<usize>>,
    /// every CONNECT line the client sent (what the server sees as credentials)
    connect_lines: Arc<Mutex<Vec<String>>>,
}

async fn model(mode: Mode) -> Model {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connections = Arc::new(Mutex::new(0usize));
    let connect_lines = Arc::new(Mutex::new(Vec::new()));
    let counted = connections.clone();
    let lines = connect_lines.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            *counted.lock().unwrap() += 1;
            tokio::spawn(serve(stream, addr.port(), mode, lines.clone()));
        }
    });
    Model {
        addr,
        connections,
        connect_lines,
    }
}

async fn serve(stream: TcpStream, port: u16, mode: Mode, connect_lines: Arc<Mutex<Vec<String>>>) {
    let (read, mut write) = stream.into_split();
    let info = format!(
        "INFO {{\"server_id\":\"MODEL\",\"server_name\":\"model\",\"version\":\"2.10.0\",\"proto\":1,\"headers\":true,\"max_payload\":1048576,\"host\":\"127.0.0.1\",\"port\":{port}}}\r\n"
    );
    if write.write_all(info.as_bytes()).await.is_err() {
        return;
    }
    let mut reader = BufReader::new(read);
    let mut line = Vec::new();
    let started = std::time::Instant::now();
    loop {
        line.clear();
        let wait = reader.read_until(b'\n', &mut line);
        let got = if mode == Mode::DropAfterHandshake {
            match tokio::time::timeout(Duration::from_millis(150), wait).await {
                Ok(r) => r,
                Err(_) => return, // cut the connection
            }
        } else {
            wait.await
        };
        match got {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let text = String::from_utf8_lossy(&line).to_string();
        if text.starts_with("CONNECT") {
            connect_lines.lock().unwrap().push(text.clone());
            if mode == Mode::AuthViolation {
                let _ = write.write_all(b"-ERR 'Authorization Violation'\r\n").await;
                return;
            }
        } else if text.starts_with("PING") {
            if write.write_all(b"PONG\r\n").await.is_err() {
                return;
            }
        } else if text.starts_with("PUB") || text.starts_with("HPUB") {
            // the payload line that follows: read and drop it
            let size: usize = text
                .split_whitespace()
                .last()
                .and_then(|n| n.parse().ok())
                .unwrap_or(0);
            let mut payload = vec![0u8; size + 2];
            if reader.read_exact(&mut payload).await.is_err() {
                return;
            }
        } else if text.starts_with("SUB") {
            let parts: Vec<&str> = text.split_whitespace().collect();
            let sid = parts.last().copied().unwrap_or("1");
            let body = PAYLOAD;
            match mode {
                Mode::Flood(n) => {
                    let subject =
                        "vezha.tunnel-out.flood.data.00000000-0000-0000-0000-000000000001";
                    let mut burst = String::new();
                    for _ in 0..n {
                        burst
                            .push_str(&format!("MSG {subject} {sid} {}\r\n{body}\r\n", body.len()));
                    }
                    if write.write_all(burst.as_bytes()).await.is_err() {
                        return;
                    }
                }
                Mode::Malformed(n) => {
                    let mut burst = String::new();
                    for _ in 0..n {
                        burst.push_str(&format!(
                            "MSG vezha.tunnel-out.flood.a*b {sid} {}\r\n{body}\r\n",
                            body.len()
                        ));
                    }
                    if write.write_all(burst.as_bytes()).await.is_err() {
                        return;
                    }
                }
                _ => {}
            }
        }
        let _ = started;
    }
}

/// Everything the tracing events of the thread say at ANY level: the target, the message and every field, as text.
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
    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(tracing::level_filters::LevelFilter::TRACE)
    }
    fn new_span(&self, attributes: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        // the fields of a span are text a log layer shows: capture them too
        let mut text = self.0.lock().unwrap();
        text.push_str(&format!("SPAN {}: ", attributes.metadata().target()));
        attributes.record(&mut Visit(&mut text));
        text.push('\n');
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut text = self.0.lock().unwrap();
        text.push_str(&format!(
            "{} {}: ",
            event.metadata().level(),
            event.metadata().target()
        ));
        event.record(&mut Visit(&mut text));
        text.push('\n');
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

fn capture() -> (Arc<Mutex<String>>, tracing::subscriber::DefaultGuard) {
    let log = Arc::new(Mutex::new(String::new()));
    (log.clone(), tracing::subscriber::set_default(Capture(log)))
}

fn assert_no_secret(logged: &str, path: &str) {
    // The ONE thing the client's own TRACE line shows that is not masked: the USER NAME of the options in its `CONNECT`
    // (`async_nats::connection`, "write operation: CONNECT connect_info=ConnectInfo { .. user: Some(..), pass: Some(\"XXXXXXXX\") .. }":
    // the client's `Debug` masks the password, the token, the JWT and the signature, and shows the user and the nkey's public key).
    // A user name is not a secret and the line is TRACE only; it is reported as a LOW finding in `## VEZHA-36 O1b QA and TL review`.
    //
    // And the client's TRACE line of every message it READS, `async_nats::connection` "read operation completed op=Message {..
    // payload: b".." }": the payload of every received message, at TRACE. That is the library's line; the adapter cannot stop it
    // (the subscriber of THIS test has no filter), the BACKEND's log filter pins `async_nats` at `info` so that no `RUST_LOG` can
    // bring it into a log (`log_filter_tests::the_real_nats_client_logs_no_payload_whatever_rust_log_says`). Everything else the
    // adapter and the client log must be free of the payload marker.
    let logged: String = logged
        .lines()
        .filter(|l| {
            !(l.contains("async_nats::connection")
                && (l.contains("write operation: CONNECT")
                    || l.contains("read operation completed")))
        })
        .collect::<Vec<_>>()
        .join("\n");
    let logged = logged.as_str();
    for secret in SECRETS {
        assert!(
            !logged.contains(secret),
            "PATH {path}: {secret:?} is in the log:\n{}",
            logged
                .lines()
                .filter(|l| l.contains(secret))
                .take(5)
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
}

/// The URL as the operator writes it: user info with characters that a parser cuts at, and the options with credentials of their own.
fn config(addr: std::net::SocketAddr, credentials: NatsCredentials) -> NatsConnect {
    NatsConnect {
        url: format!("nats://{URL_USER}:{}@{addr}", URL_PASS.replace('/', "%2F")),
        credentials,
        ..NatsConnect::default()
    }
}

fn user_password() -> NatsCredentials {
    NatsCredentials::UserPassword {
        user: OPT_USER.into(),
        password: OPT_PASS.into(),
    }
}

async fn bus_of(config: &NatsConnect) -> NatsEventBus {
    NatsEventBus::connect(config, ConnectPolicy::default(), Arc::new(NoSeal))
        .await
        .expect("a bus")
}

/// The capture proves itself: it is at TRACE for every target, so the client's own DEBUG lines of the connector are in it.
fn assert_capture_is_wide(logged: &str) {
    assert!(
        logged.contains("async_nats"),
        "the capture holds no line of the client: it proves nothing:\n{logged}"
    );
}

#[tokio::test]
async fn trace_connect_to_a_refused_port_logs_no_secret() {
    let (log, _guard) = capture();
    let refused = {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        probe.local_addr().unwrap()
    };
    let bus = bus_of(&config(refused, user_password())).await;
    tokio::time::sleep(Duration::from_millis(1500)).await; // several attempts
    drop(bus);
    let logged = log.lock().unwrap().clone();
    assert_capture_is_wide(&logged);
    assert_no_secret(&logged, "refused port");
}

#[tokio::test]
async fn trace_connect_with_the_token_and_with_no_options_credentials_logs_no_secret() {
    let (log, _guard) = capture();
    let server = model(Mode::Plain).await;
    for credentials in [NatsCredentials::Token(TOKEN.into()), NatsCredentials::None] {
        let bus = bus_of(&config(server.addr, credentials)).await;
        assert!(bus.is_connected());
    }
    let logged = log.lock().unwrap().clone();
    assert_capture_is_wide(&logged);
    assert_no_secret(&logged, "connect, token and url-only");
}

#[tokio::test]
async fn trace_authorization_failure_logs_no_secret() {
    let (log, _guard) = capture();
    let server = model(Mode::AuthViolation).await;
    let bus = bus_of(&config(server.addr, user_password())).await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    drop(bus);
    let logged = log.lock().unwrap().clone();
    assert_capture_is_wide(&logged);
    assert!(
        *server.connections.lock().unwrap() >= 1,
        "the model server was never reached"
    );
    assert_no_secret(&logged, "authorization violation");
}

#[tokio::test]
async fn trace_reconnect_logs_no_secret() {
    let (log, _guard) = capture();
    let server = model(Mode::DropAfterHandshake).await;
    let bus = bus_of(&config(server.addr, user_password())).await;
    tokio::time::sleep(Duration::from_millis(1600)).await; // several drops and reconnects
    drop(bus);
    let logged = log.lock().unwrap().clone();
    assert_capture_is_wide(&logged);
    assert!(
        *server.connections.lock().unwrap() >= 2,
        "the client did not reconnect: {}",
        server.connections.lock().unwrap()
    );
    assert_no_secret(&logged, "reconnect");
}

#[tokio::test]
async fn trace_publish_error_request_timeout_and_a_good_publish_log_no_secret() {
    let (log, _guard) = capture();
    let server = model(Mode::Plain).await;
    let bus = bus_of(&config(server.addr, user_password())).await;
    let subject = Subjects::telemetry_accepted();
    // a good publish with a payload marker
    bus.publish(&subject, Bytes::from(PAYLOAD)).await.unwrap();
    // a publish the client refuses (larger than max_payload): the payload holds the marker
    let big = Bytes::from(format!("{PAYLOAD}{}", "x".repeat(2 * 1024 * 1024)));
    let refused = bus.publish(&subject, big).await;
    assert!(
        matches!(refused, Err(BusError::PayloadTooLarge(_))),
        "{refused:?}"
    );
    // a request nobody answers
    let outcome = bus
        .request(
            &Subjects::cmd(uuid_of(1)),
            Bytes::from(PAYLOAD),
            Duration::from_millis(300),
        )
        .await;
    assert_eq!(outcome, Err(BusError::Timeout));
    // the text of every error the bus gave is clean too
    let logged = format!("{}\n{refused:?}\n{outcome:?}", log.lock().unwrap());
    assert_capture_is_wide(&logged);
    assert_no_secret(&logged, "publish, publish error, request timeout");
}

fn uuid_of(n: u128) -> uuid::Uuid {
    uuid::Uuid::from_u128(n)
}

#[tokio::test]
async fn trace_a_flood_of_malformed_messages_logs_no_secret_and_no_payload() {
    let (log, _guard) = capture();
    let server = model(Mode::Malformed(2000)).await;
    let bus = bus_of(&config(server.addr, user_password())).await;
    let mut sub = bus
        .subscribe(&Subjects::tunnel_out_session("flood").unwrap())
        .await
        .unwrap();
    // every message is refused by the port: the subscription yields nothing
    let got = tokio::time::timeout(Duration::from_millis(800), sub.next()).await;
    assert!(
        got.is_err(),
        "a malformed message reached the subscriber: {got:?}"
    );
    assert!(
        bus.counters().skipped_malformed >= 1000,
        "{:?}",
        bus.counters()
    );
    let logged = log.lock().unwrap().clone();
    assert_capture_is_wide(&logged);
    // the adapter's own warn is ONE line for the whole flood
    let warns = logged
        .lines()
        .filter(|l| l.contains("skipped a NATS message the event bus cannot represent"))
        .count();
    assert_eq!(warns, 1, "one warn for the flood, not {warns}");
    assert_no_secret(&logged, "malformed message flood");
}

#[tokio::test]
async fn trace_a_slow_consumer_logs_no_secret_and_no_payload() {
    let (log, _guard) = capture();
    let server = model(Mode::Flood(70_000)).await;
    let bus = bus_of(&config(server.addr, user_password())).await;
    let sub = bus
        .subscribe(&Subjects::tunnel_out_session("flood").unwrap())
        .await
        .unwrap();
    // the subscriber reads nothing: the channel of the subscription (65 536) overflows. VEZHA-35 PG2c-1b (PG2c-1 QA F-9): this used to
    // sleep 2.5 s and ASSERT that a debug build had read 70 000 messages from the model server by then, which a loaded host does not
    // (6 failures of 8 at a load of 44). The condition is what is waited for, with a bound that is a failure and not a rate: the slow
    // consumer is counted AND the adapter's own warn is in the capture (a line that names its metric, `vezha_nats_slow_consumer_total`: the
    // client writes lines of its own that say "slow consumer", and a poll on those let a build whose warn was removed pass; the count is taken before the warn is written, so a poll that saw only the
    // count could read the capture a moment too early). What the test proves is unchanged: the line of the slow-consumer path exists
    // in the capture and holds no secret and no payload.
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    loop {
        let counted = bus.counters().slow_consumers >= 1;
        let warned = log
            .lock()
            .unwrap()
            .contains("vezha_nats_slow_consumer_total");
        if counted && warned {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no slow consumer counted and logged within 120 s: counters {:?}, warn logged: {warned}",
            bus.counters()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop(sub);
    let logged = log.lock().unwrap().clone();
    assert_capture_is_wide(&logged);
    assert_no_secret(&logged, "slow consumer");
}

#[tokio::test]
async fn trace_a_subscribe_and_an_unsubscribe_log_no_secret() {
    let (log, _guard) = capture();
    let server = model(Mode::Plain).await;
    let bus = bus_of(&config(server.addr, user_password())).await;
    let pattern = SubjectPattern::exact(&Subjects::presence());
    let mut sub = bus.subscribe(&pattern).await.unwrap();
    sub.unsubscribe().await.unwrap();
    assert!(sub.next().await.is_none());
    let logged = log.lock().unwrap().clone();
    assert_capture_is_wide(&logged);
    assert_no_secret(&logged, "subscribe / unsubscribe");
}

/// What authenticates is the OPTIONS, never the user info of the URL: the client (0.53) sends the options' user, password and token in
/// its CONNECT and ignores the user info of the address. So taking the user info out of the address before it reaches the client
/// changes no CONNECT: the server sees the same credentials with a URL that carries user info and with one that does not, and a URL
/// that carries user info and no options credentials authenticates nothing (before and after the fix alike).
#[tokio::test]
async fn the_connect_the_server_sees_does_not_depend_on_the_user_info_of_the_url() {
    let server = model(Mode::Plain).await;
    let with_userinfo = config(server.addr, user_password());
    let mut without = with_userinfo.clone();
    without.url = format!("nats://{}", server.addr);
    for c in [&with_userinfo, &without] {
        let bus = bus_of(c).await;
        assert!(bus.is_connected());
    }
    let url_only = NatsConnect {
        credentials: NatsCredentials::None,
        ..with_userinfo.clone()
    };
    let bus = bus_of(&url_only).await;
    assert!(bus.is_connected());
    let lines = server.connect_lines.lock().unwrap().clone();
    assert_eq!(lines.len(), 3, "{lines:?}");
    let user = |l: &str| l.contains(&format!("\"user\":\"{OPT_USER}\""));
    assert!(user(&lines[0]) && user(&lines[1]), "{lines:?}");
    assert!(
        lines[2].contains("\"user\":null")
            && lines[2].contains("\"pass\":null")
            && lines[2].contains("\"auth_token\":null")
            && !lines[2].contains(URL_USER),
        "the user info of the URL authenticated: {}",
        lines[2]
    );
}
