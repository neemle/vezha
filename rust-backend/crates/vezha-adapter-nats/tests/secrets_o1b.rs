//! VEZHA-36 O1b, plain tier: the connect of the bus and what it logs and what it asks of the client.
//!
//! * VEZHA-210 (moved from the backend's `nats_keyed_tests`, which tested `connect_nats_at` / `connect_options`): every credential form is
//!   used to connect; a failed connect with a credentialed URL logs neither the password nor the user, neither in the adapter's lines nor in
//!   the client's own; an unusable creds file says which file and which error KIND, never a value;
//! * **F5 of the O1a QA**: the client the bus makes uses the default inbox prefix (`_INBOX`): the registry seals the subjects under it, so
//!   a reply to a request is sealed; a request published by a bus made by `connect` carries a reply subject under `_INBOX.`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use vezha_adapter_nats::{ConnectError, ConnectPolicy, NatsConnect, NatsCredentials, NatsEventBus};
use vezha_application::{EventBus, Sealer, Subject};

struct NoSeal;

impl Sealer for NoSeal {
    fn seal(&self, _: &Subject, _: Option<&Subject>, payload: bytes::Bytes) -> bytes::Bytes {
        payload
    }
    fn open(&self, _: &Subject, _: Option<&Subject>, wire: bytes::Bytes) -> Option<bytes::Bytes> {
        Some(wire)
    }
}

/// A model NATS server: INFO, PONG for each PING, and every PUB / HPUB line recorded.
struct Model {
    addr: std::net::SocketAddr,
    published: Arc<Mutex<Vec<String>>>,
    connects: Arc<Mutex<Vec<String>>>,
}

async fn model() -> Model {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let published = Arc::new(Mutex::new(Vec::new()));
    let connects = Arc::new(Mutex::new(Vec::new()));
    let (p, c) = (published.clone(), connects.clone());
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve(stream, addr.port(), p.clone(), c.clone()));
        }
    });
    Model {
        addr,
        published,
        connects,
    }
}

async fn serve(
    stream: TcpStream,
    port: u16,
    published: Arc<Mutex<Vec<String>>>,
    connects: Arc<Mutex<Vec<String>>>,
) {
    let (read, mut write) = stream.into_split();
    let info = format!(
        "INFO {{\"server_id\":\"MODEL\",\"server_name\":\"model\",\"version\":\"2.10.0\",\"proto\":1,\"headers\":true,\"max_payload\":1048576,\"host\":\"127.0.0.1\",\"port\":{port}}}\r\n"
    );
    if write.write_all(info.as_bytes()).await.is_err() {
        return;
    }
    let mut lines = BufReader::new(read).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        if line.starts_with("CONNECT") {
            connects.lock().unwrap().push(line.clone());
        } else if line.starts_with("PING") {
            if write.write_all(b"PONG\r\n").await.is_err() {
                return;
            }
        } else if line.starts_with("PUB") || line.starts_with("HPUB") {
            published.lock().unwrap().push(line.clone());
        }
    }
}

/// Everything the tracing events of the thread say at INFO and above (what the production filter admits: `RUST_LOG` unset is `info`):
/// the message and every field, as text.
///
/// **A finding, not asserted away** (`## VEZHA-36 O1b`, residuals): at DEBUG the client's own connector logs the server address
/// WITH its user info (`attempting connection ... server=ServerAddr(Url { username: .., password: Some(..) })`). That is the client
/// library's line, it is the same library the backend used before O1b, and the backend's log filter (`log_filter.rs`) pins only
/// `tokio_postgres` and `tungstenite`; `RUST_LOG=debug` on a deployment whose `NATS_URL` carries a password writes the password to the
/// log. The adapter's own lines and every INFO line of the client are free of it (this test); the pin of `async_nats::connector` at
/// `info` is the proposed follow-up.
struct Capture(Arc<Mutex<String>>);

struct Visit<'a>(&'a mut String);

impl tracing::field::Visit for Visit<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!("{}={:?} ", field.name(), value));
    }
}

impl tracing::Subscriber for Capture {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= tracing::Level::INFO
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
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

#[tokio::test]
async fn every_credential_form_is_used_to_connect() {
    let server = model().await;
    let url = format!("nats://{}", server.addr);
    for credentials in [
        NatsCredentials::None,
        NatsCredentials::UserPassword {
            user: "svc".into(),
            password: "pw".into(),
        },
        NatsCredentials::Token("tok".into()),
    ] {
        let config = NatsConnect {
            url: url.clone(),
            credentials: credentials.clone(),
            ..NatsConnect::default()
        };
        let bus = NatsEventBus::connect(&config, ConnectPolicy::default(), Arc::new(NoSeal))
            .await
            .expect("a bus");
        assert!(bus.is_connected(), "{credentials:?}");
    }
    // what reached the server: the user and the password, the token
    let sent = server.connects.lock().unwrap().join("\n");
    assert!(
        sent.contains("\"user\":\"svc\"") && sent.contains("\"pass\":\"pw\""),
        "{sent}"
    );
    assert!(sent.contains("\"auth_token\":\"tok\""), "{sent}");
}

#[tokio::test]
async fn a_failed_connect_with_a_credentialed_url_logs_no_password_and_no_user() {
    let (log, _guard) = capture();
    let config = NatsConnect {
        url: "nats://svc-user:p4ss-LEAK@127.0.0.1:1".to_string(),
        credentials: NatsCredentials::UserPassword {
            user: "u-LEAK".into(),
            password: "pw-LEAK".into(),
        },
        ..NatsConnect::default()
    };
    let bus = NatsEventBus::connect(&config, ConnectPolicy::default(), Arc::new(NoSeal))
        .await
        .expect("a bus that retries");
    assert!(!bus.is_connected());
    // let a few background attempts run: their events are logged by the client
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let logged = log.lock().unwrap().clone();
    assert!(logged.contains("NATS is not reachable yet"), "{logged}");
    assert!(
        logged.contains("127.0.0.1:1"),
        "the stripped URL is shown: {logged}"
    );
    for secret in ["p4ss-LEAK", "svc-user", "u-LEAK", "pw-LEAK"] {
        assert!(!logged.contains(secret), "{secret} leaked: {logged}");
    }
    // the debug text of the configuration is the same: redacted
    for secret in ["p4ss-LEAK", "svc-user", "u-LEAK", "pw-LEAK"] {
        assert!(!format!("{config:?}").contains(secret));
    }
}

#[tokio::test]
async fn an_unusable_creds_file_is_an_error_that_names_the_file_and_no_value() {
    let config = NatsConnect {
        url: "nats://svc:urlpassword@127.0.0.1:1".to_string(),
        credentials: NatsCredentials::CredsFile("/nonexistent/creds-file".into()),
        ..NatsConnect::default()
    };
    let Err(error) =
        NatsEventBus::connect(&config, ConnectPolicy::default(), Arc::new(NoSeal)).await
    else {
        panic!("an unreadable creds file must fail");
    };
    let ConnectError::Unusable(text) = &error else {
        panic!("{error:?}")
    };
    assert!(
        text.contains("NATS_CREDS_FILE") && text.contains("/nonexistent/creds-file"),
        "{text}"
    );
    assert!(!text.contains("urlpassword") && !format!("{error:?}").contains("urlpassword"));
}

/// F5: a request published by a bus the adapter connected carries a reply subject under `_INBOX.`: the client's own prefix, never
/// another one (the registry seals `_INBOX.*`, so the answer to this request is sealed).
#[tokio::test]
async fn a_request_carries_an_inbox_under_the_default_prefix() {
    let server = model().await;
    let config = NatsConnect {
        url: format!("nats://{}", server.addr),
        ..NatsConnect::default()
    };
    let bus = NatsEventBus::connect(&config, ConnectPolicy::default(), Arc::new(NoSeal))
        .await
        .expect("a bus");
    let subject = Subject::new("vezha.cmd.11111111-2222-3333-4444-555555555555").unwrap();
    let outcome = bus
        .request(
            &subject,
            bytes::Bytes::from_static(b"x"),
            Duration::from_millis(500),
        )
        .await;
    assert_eq!(
        outcome,
        Err(vezha_application::BusError::Timeout),
        "the model server never answers"
    );
    let published = server.published.lock().unwrap().clone();
    assert_eq!(published.len(), 1, "{published:?}");
    let parts: Vec<&str> = published[0].split(' ').collect();
    assert_eq!(parts[1], subject.as_str());
    assert!(
        parts[2].starts_with("_INBOX."),
        "the reply subject: {published:?}"
    );
}
