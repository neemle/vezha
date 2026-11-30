//! TEST-ONLY in-process NATS server stub (VEZHA-47).
//!
//! The backend talks to NATS in three places that the alerts suite reaches:
//! the agent command relay (`execute_command_via_nats`: a request on
//! `vezha.cmd.<server id>` answered on an inbox), the evaluator's subscription
//! to `vezha.telemetry.accepted`, and its publishes (`vezha.incident.started`,
//! `vezha.incident.resolved`, `vezha.notification.request`). This stub speaks
//! just enough of the NATS text protocol on `127.0.0.1:0` for the REAL
//! `async_nats` client to connect, subscribe, publish and request:
//!
//! * `INFO` on connect, `PONG` for every `PING`, `SUB` / `UNSUB`, `PUB` and
//!   `HPUB` (headers are skipped), and `MSG` delivery to every matching
//!   subscription (`*` and `>` wildcards), so a request's reply subject (the
//!   client's inbox) is delivered like on a real server.
//! * every `PUB` is RECORDED ([`NatsStub::published`]); a responder registered
//!   with [`NatsStub::respond`] answers requests (a `PUB` that carries a reply
//!   subject) on a subject prefix, and [`NatsStub::inject`] pushes a message
//!   to the subscribers (how a test plays "Ingress published telemetry").
//!
//! Not modelled (and not needed): queue groups, authentication, JetStream,
//! flow control, slow-consumer handling. The server never sends a request
//! timeout, so a test must always register a responder for a request it
//! provokes (the backend waits 30 s for an answer).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::stub_net::{StubTask, accept_loop, bind_loopback};

/// One message a client published to the stub.
#[derive(Clone, Debug)]
pub(crate) struct Published {
    pub(crate) subject: String,
    pub(crate) reply: Option<String>,
    pub(crate) payload: Vec<u8>,
}

impl Published {
    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.payload).into_owned()
    }

    pub(crate) fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.payload).unwrap_or(serde_json::Value::Null)
    }
}

type Responder = Arc<dyn Fn(&Published) -> Option<Vec<u8>> + Send + Sync>;

struct Sub {
    conn: u64,
    sid: String,
    subject: String,
    tx: mpsc::UnboundedSender<Vec<u8>>,
}

struct Shared {
    published: Mutex<Vec<Published>>,
    subs: Mutex<Vec<Sub>>,
    responders: Mutex<Vec<(String, Responder)>>,
    next_conn: AtomicU64,
    port: u16,
    /// The `max_payload` the INFO line announces (a client refuses a larger publish itself).
    max_payload: usize,
    /// Answers a request nobody can answer (no subscription on its subject, no responder) with
    /// the "no responders" status message, as a real server does for a client that asked for it
    /// (the real client does, on a server that announces headers).
    no_responders: std::sync::atomic::AtomicBool,
    /// The tasks of the accepted connections ([`NatsStub::go_away`] aborts them: the server "goes away").
    conns: Mutex<Vec<tokio::task::AbortHandle>>,
}

pub(crate) struct NatsStub {
    shared: Arc<Shared>,
    // Held for its drop: aborts the accept loop.
    _task: StubTask,
}

/// NATS subject match: tokens split by `.`, `*` = exactly one token, `>` =
/// one or more trailing tokens.
fn subject_matches(pattern: &str, subject: &str) -> bool {
    let mut p = pattern.split('.');
    let mut s = subject.split('.');
    loop {
        match (p.next(), s.next()) {
            (Some(">"), Some(_)) => return true,
            (Some("*"), Some(_)) => {}
            (Some(a), Some(b)) if a == b => {}
            (None, None) => return true,
            _ => return false,
        }
    }
}

impl Shared {
    fn deliver(&self, subject: &str, reply: Option<&str>, payload: &[u8]) {
        for sub in self.subs.lock().unwrap().iter() {
            if subject_matches(&sub.subject, subject) {
                let mut msg = format!("MSG {subject} {}", sub.sid);
                if let Some(reply) = reply {
                    msg.push(' ');
                    msg.push_str(reply);
                }
                msg.push_str(&format!(" {}\r\n", payload.len()));
                let mut bytes = msg.into_bytes();
                bytes.extend_from_slice(payload);
                bytes.extend_from_slice(b"\r\n");
                let _ = sub.tx.send(bytes);
            }
        }
    }

    /// Delivers the "no responders" status message (`HMSG`, header block `NATS/1.0 503`, no
    /// payload) to the subscriptions of `subject`, the inbox of a request.
    fn deliver_no_responders(&self, subject: &str) {
        const HEADERS: &str = "NATS/1.0 503\r\n\r\n";
        for sub in self.subs.lock().unwrap().iter() {
            if subject_matches(&sub.subject, subject) {
                let msg = format!(
                    "HMSG {subject} {} {len} {len}\r\n{HEADERS}\r\n",
                    sub.sid,
                    len = HEADERS.len()
                );
                let _ = sub.tx.send(msg.into_bytes());
            }
        }
    }

    fn on_publish(&self, published: Published) {
        self.published.lock().unwrap().push(published.clone());
        let listeners = self
            .subs
            .lock()
            .unwrap()
            .iter()
            .any(|sub| subject_matches(&sub.subject, &published.subject));
        self.deliver(
            &published.subject,
            published.reply.as_deref(),
            &published.payload,
        );
        if let Some(reply) = published.reply.as_deref() {
            let responder = self
                .responders
                .lock()
                .unwrap()
                .iter()
                .find(|(prefix, _)| published.subject.starts_with(prefix.as_str()))
                .map(|(_, responder)| responder.clone());
            if self.no_responders.load(Ordering::SeqCst) && !listeners && responder.is_none() {
                self.deliver_no_responders(reply);
            } else if let Some(answer) = responder.and_then(|responder| responder(&published)) {
                self.deliver(reply, None, &answer);
            }
        }
    }
}

async fn serve(shared: Arc<Shared>, stream: TcpStream) {
    let conn = shared.next_conn.fetch_add(1, Ordering::SeqCst);
    let (read, mut write) = stream.into_split();
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let writer = tokio::spawn(async move {
        while let Some(bytes) = rx.recv().await {
            if write.write_all(&bytes).await.is_err() {
                break;
            }
        }
    });
    let info = format!(
        "INFO {{\"server_id\":\"STUB\",\"server_name\":\"stub\",\"version\":\"2.10.20\",\
         \"proto\":1,\"go\":\"go1.22\",\"host\":\"127.0.0.1\",\"port\":{},\"headers\":true,\
         \"max_payload\":{},\"client_id\":{conn},\"client_ip\":\"127.0.0.1\"}}\r\n",
        shared.port, shared.max_payload
    );
    let _ = tx.send(info.into_bytes());

    let mut read = BufReader::new(read);
    let mut line = String::new();
    loop {
        line.clear();
        if read.read_line(&mut line).await.unwrap_or(0) == 0 {
            break;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        let Some(op) = parts.first() else { continue };
        match op.to_ascii_uppercase().as_str() {
            "PING" => {
                let _ = tx.send(b"PONG\r\n".to_vec());
            }
            "SUB" if parts.len() >= 3 => {
                // SUB <subject> [queue] <sid>
                shared.subs.lock().unwrap().push(Sub {
                    conn,
                    sid: parts[parts.len() - 1].to_string(),
                    subject: parts[1].to_string(),
                    tx: tx.clone(),
                });
            }
            "UNSUB" if parts.len() >= 2 => {
                let sid = parts[1];
                shared
                    .subs
                    .lock()
                    .unwrap()
                    .retain(|sub| !(sub.conn == conn && sub.sid == sid));
            }
            op @ ("PUB" | "HPUB") => {
                // PUB <subject> [reply] <len>; HPUB <subject> [reply] <hdr len> <total len>
                let header_fields = if op == "HPUB" { 2 } else { 1 };
                if parts.len() < 2 + header_fields {
                    continue;
                }
                let reply = (parts.len() == 2 + header_fields + 1).then(|| parts[2].to_string());
                let total: usize = parts[parts.len() - 1].parse().unwrap_or(0);
                let header_len: usize = if op == "HPUB" {
                    parts[parts.len() - 2].parse().unwrap_or(0)
                } else {
                    0
                };
                let mut buf = vec![0u8; total + 2];
                if read.read_exact(&mut buf).await.is_err() {
                    break;
                }
                let payload = buf[header_len.min(total)..total].to_vec();
                shared.on_publish(Published {
                    subject: parts[1].to_string(),
                    reply,
                    payload,
                });
            }
            _ => {}
        }
    }
    shared.subs.lock().unwrap().retain(|sub| sub.conn != conn);
    writer.abort();
}

impl NatsStub {
    pub(crate) async fn start() -> NatsStub {
        Self::start_with_max_payload(1_048_576).await
    }

    /// A stub that announces `max_payload` bytes as the largest publish it takes: the real client
    /// refuses a bigger one itself (the publish failure `0x000D000B`, VEZHA-151 stage 2).
    pub(crate) async fn start_with_max_payload(max_payload: usize) -> NatsStub {
        let (listener, addr) = bind_loopback("NATS").await;
        let port = addr.port();
        let shared = Arc::new(Shared {
            published: Mutex::new(Vec::new()),
            subs: Mutex::new(Vec::new()),
            responders: Mutex::new(Vec::new()),
            next_conn: AtomicU64::new(1),
            port,
            max_payload,
            no_responders: std::sync::atomic::AtomicBool::new(false),
            conns: Mutex::new(Vec::new()),
        });
        let accept_shared = shared.clone();
        let task = accept_loop(listener, move |stream| {
            let connection = tokio::spawn(serve(accept_shared.clone(), stream));
            accept_shared
                .conns
                .lock()
                .unwrap()
                .push(connection.abort_handle());
        });
        NatsStub {
            shared,
            _task: task,
        }
    }

    /// From now on a request with no subscriber and no responder is answered the way a real
    /// server answers it: a 503 status message with no payload, "no responders" (VEZHA-151 fix
    /// batch: an agent that no node holds). Off by default: the other tests leave such a request
    /// unanswered.
    pub(crate) fn answer_no_responders(&self) {
        self.shared.no_responders.store(true, Ordering::SeqCst);
    }

    /// The server goes away (VEZHA-36 O1b integration, F3 of the O1b QA): the port is closed and every connection is cut, for good (the
    /// stub cannot start again on its port). A client sees the loss at once, its state is `Disconnected` and it retries in vain.
    pub(crate) fn go_away(&self) {
        self._task.abort();
        for connection in self.shared.conns.lock().unwrap().drain(..) {
            connection.abort();
        }
    }

    /// `nats://127.0.0.1:<port>`, the value of the backend's `NATS_URL`.
    pub(crate) fn url(&self) -> String {
        format!("nats://127.0.0.1:{}", self.shared.port)
    }

    /// Every message clients published, in order.
    pub(crate) fn published(&self) -> Vec<Published> {
        self.shared.published.lock().unwrap().clone()
    }

    /// The published messages whose subject starts with `prefix`.
    pub(crate) fn published_on(&self, prefix: &str) -> Vec<Published> {
        self.published()
            .into_iter()
            .filter(|p| p.subject.starts_with(prefix))
            .collect()
    }

    /// Answers requests on subjects starting with `prefix`: `Some(bytes)` is
    /// delivered to the request's reply subject, `None` leaves it unanswered.
    pub(crate) fn respond(
        &self,
        prefix: &str,
        responder: impl Fn(&Published) -> Option<Vec<u8>> + Send + Sync + 'static,
    ) {
        self.shared
            .responders
            .lock()
            .unwrap()
            .push((prefix.to_string(), Arc::new(responder)));
    }

    /// Delivers a message to every matching subscription, as if a client had
    /// published it (it is not recorded in [`NatsStub::published`]).
    pub(crate) fn inject(&self, subject: &str, payload: &[u8]) {
        self.shared.deliver(subject, None, payload);
    }

    /// [`NatsStub::inject`] with the reply subject the message carries (a command with its inbox).
    pub(crate) fn inject_with_reply(&self, subject: &str, reply: Option<&str>, payload: &[u8]) {
        self.shared.deliver(subject, reply, payload);
    }

    /// The subjects the clients are subscribed to right now.
    pub(crate) fn subscriptions(&self) -> Vec<String> {
        self.shared
            .subs
            .lock()
            .unwrap()
            .iter()
            .map(|sub| sub.subject.clone())
            .collect()
    }
}

/// The bus a test hands to a call site, over a client the test made: what `compose_bus` builds in production but the connect
/// (`NatsEventBus::with_sealer`, the process-wide sealer: the unkeyed-node rule is the sealer's, F1 of the O1a QA).
pub(crate) fn bus_of(client: &async_nats::Client) -> crate::SharedBus {
    std::sync::Arc::new(vezha_adapter_nats::NatsEventBus::with_sealer(
        client.clone(),
        std::sync::Arc::new(crate::nats_auth::adapter_sealer::AuthSealer::process_wide()),
    ))
}

/// [`bus_of`] with an authentication of its own (`None`: an unkeyed node), for the tests that run a keyed and an unkeyed node in one
/// process.
pub(crate) fn bus_with_auth(
    client: &async_nats::Client,
    auth: Option<std::sync::Arc<crate::nats_auth::NatsAuth>>,
) -> crate::SharedBus {
    std::sync::Arc::new(vezha_adapter_nats::NatsEventBus::with_sealer(
        client.clone(),
        std::sync::Arc::new(crate::nats_auth::adapter_sealer::AuthSealer::with_auth(
            auth,
        )),
    ))
}

/// How long `sync` and `deliver` wait for the STUB to see what the bus sent. The stub is on the loopback, so a healthy wait is a few
/// milliseconds; the shared `alert_pipeline::wait_until` allows a minute (the evaluator's pipeline under load, VEZHA-228), and under a
/// plant that stops the bus from sending (the mutation rounds of the O1b QA) 28 tests then ran for more than 60 s before they failed.
/// Twenty seconds is far above any loaded host's round trip to a loopback socket and a third of the minute.
const STUB_WAIT: std::time::Duration = std::time::Duration::from_secs(20);

async fn stub_wait(what: &str, mut condition: impl FnMut() -> bool) {
    let started = std::time::Instant::now();
    while started.elapsed() < STUB_WAIT {
        if condition() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {what} (the stub waits {STUB_WAIT:?})");
}

/// Publishes `marker` (a plain subject) through `bus`: the tests that wait for "everything published before the marker has reached the
/// stub" (the messages of one connection reach it in order; the bus has no `flush`: `Client::flush` was only a socket flush anyway).
pub(crate) async fn publish_marker(bus: &crate::SharedBus, marker: &str) {
    bus.publish(
        &vezha_application::Subject::new(marker).expect("a marker subject"),
        bytes::Bytes::from_static(b"m"),
    )
    .await
    .expect("publish the marker");
}

/// Everything `bus` published before this call has reached `stub` when this returns (a marker published after it has).
pub(crate) async fn sync(bus: &crate::SharedBus, stub: &NatsStub) {
    let marker = format!("vezha.marker.{}", uuid::Uuid::new_v4());
    publish_marker(bus, &marker).await;
    stub_wait("the marker to reach the stub", || {
        stub.published().iter().any(|p| p.subject == marker)
    })
    .await;
}

/// Delivers ONE message, as the wire would carry it (`wire` is the payload bytes: an envelope or not), to `bus` through a REAL
/// subscription on `subject` and returns what the bus handed to the subscriber, `None` when it dropped the message (a sealed subject
/// that did not open, a subject the port cannot represent) or nothing arrived in 300 ms. The tests that used to hand a hand-made message
/// to a handler that opened it itself (`handle_nats_command_with(auth, ..)`) go through this: the opening is the bus's now.
pub(crate) async fn deliver(
    bus: &crate::SharedBus,
    stub: &NatsStub,
    subject: &str,
    reply: Option<&str>,
    wire: &[u8],
) -> Option<vezha_application::BusMessage> {
    let mut sub = bus
        .subscribe(&vezha_application::SubjectPattern::new(subject).expect("a subject"))
        .await
        .expect("subscribe");
    // The SUBs of one connection reach the stub in order: a subscription on a subject nobody else uses, made AFTER the one under test,
    // is seen by the stub only once the earlier one has been (the stub keeps stale subscriptions of closed connections for a while,
    // so the subject under test cannot be waited for by name).
    let probe = format!("o1b.probe.{}", uuid::Uuid::new_v4().simple());
    let _probe_sub = bus
        .subscribe(&vezha_application::SubjectPattern::new(probe.clone()).expect("a subject"))
        .await
        .expect("subscribe the probe");
    stub_wait("the subscriptions", || {
        stub.subscriptions().contains(&probe)
    })
    .await;
    stub.inject_with_reply(subject, reply, wire);
    let got = tokio::time::timeout(std::time::Duration::from_millis(300), sub.next())
        .await
        .ok()
        .flatten();
    let _ = sub.unsubscribe().await;
    got
}

/// A bus that takes `room` publishes and then holds EVERY further call for ever (O1b integration, F3 of the O1b QA): what a CONNECTED
/// client whose server stopped reading looks like to its callers (the client's queue is full and the next publish waits for room that
/// never comes). It replaces the former model of these tests, a client that was never connected and held four commands: a bus that is not
/// connected refuses at once now (`BusError::Down`, `tests/failfast_o1b.rs` of the adapter), so that client would no longer wedge anything.
/// `subscribe` is refused (nothing in the tests that use it subscribes through it).
pub(crate) fn wedged_bus(room: usize) -> crate::SharedBus {
    struct Wedged {
        room: std::sync::atomic::AtomicUsize,
    }

    // `EventBus` is an `async_trait` trait and this crate has no `async-trait` dependency of its own (tonic re-exports the macro, marked
    // deprecated since 0.14): not worth a new dependency edge for one test double
    #[expect(deprecated, reason = "tonic's re-export of the async_trait macro")]
    #[tonic::async_trait]
    impl vezha_application::EventBus for Wedged {
        async fn publish(
            &self,
            _subject: &vezha_application::Subject,
            _payload: bytes::Bytes,
        ) -> Result<(), vezha_application::BusError> {
            let took = self
                .room
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |room| {
                    room.checked_sub(1)
                });
            if took.is_ok() {
                return Ok(());
            }
            std::future::pending().await
        }

        async fn request(
            &self,
            _subject: &vezha_application::Subject,
            _payload: bytes::Bytes,
            _timeout: std::time::Duration,
        ) -> Result<bytes::Bytes, vezha_application::BusError> {
            std::future::pending().await
        }

        async fn subscribe(
            &self,
            _pattern: &vezha_application::SubjectPattern,
        ) -> Result<Box<dyn vezha_application::Subscription>, vezha_application::BusError> {
            Err(vezha_application::BusError::SubscribeFailed(
                "the wedged bus of the tests takes no subscription".to_string(),
            ))
        }
    }

    std::sync::Arc::new(Wedged {
        room: std::sync::atomic::AtomicUsize::new(room),
    })
}

/// Returns once `bus` refuses a publish as `Down` (the client has seen its server go away). Call it BEFORE pausing the clock.
pub(crate) async fn wait_until_down(bus: &crate::SharedBus) {
    let probe = vezha_application::Subject::new("vezha.marker.down-probe").expect("a subject");
    for _ in 0..500 {
        if matches!(
            bus.publish(&probe, bytes::Bytes::new()).await,
            Err(vezha_application::BusError::Down(_))
        ) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("the bus never saw its server go away");
}

/// The disabled bus (`NATS_URL` unset) as a `SharedBus`.
pub(crate) fn disabled_bus() -> crate::SharedBus {
    std::sync::Arc::new(vezha_adapter_nats::DisabledBus)
}

/// A bus connected to the stub, the way a test that needs only a handle makes one.
pub(crate) async fn connect_bus(url: &str) -> crate::SharedBus {
    bus_of(&async_nats::connect(url).await.expect("connect to the stub"))
}

/// `vezha.tunnel-mode.<session>.<server>` as text: what the production code builds through the registry
/// (`Subjects::tunnel_mode`), for the tests that compare it with what a stub recorded.
pub(crate) fn mode_subject(session: &str, server: uuid::Uuid) -> String {
    vezha_application::Subjects::tunnel_mode(session, server)
        .expect("a valid session")
        .as_str()
        .to_string()
}

/// The subjects the production code no longer spells (the registry builds them: `vezha_application::Subjects`); the tests that read
/// what a call site published name them here.
pub(crate) const PRESENCE_SUBJECT: &str = "vezha.alert-evaluator.presence";
pub(crate) const RULES_CHANGED_SUBJECT: &str = "vezha.alert_rules.changed";

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt;

    #[test]
    fn subject_wildcards_follow_nats_rules() {
        assert!(subject_matches("a.b", "a.b"));
        assert!(!subject_matches("a.b", "a.c"));
        assert!(!subject_matches("a.b", "a.b.c"));
        assert!(subject_matches("a.*", "a.b"));
        assert!(!subject_matches("a.*", "a.b.c"));
        assert!(subject_matches("a.>", "a.b.c"));
        assert!(!subject_matches("a.>", "a"));
    }

    #[tokio::test]
    async fn the_real_client_can_subscribe_publish_and_request_through_the_stub() {
        let stub = NatsStub::start().await;
        stub.respond("svc.", |p| Some(format!("echo:{}", p.text()).into_bytes()));
        let client = async_nats::connect(stub.url()).await.expect("connect");

        let mut sub = client.subscribe("news.>").await.unwrap();
        // `flush` only empties the client's own buffer, it is not a round trip
        crate::alert_pipeline::wait_until("the SUB to reach the stub", || {
            stub.subscriptions() == ["news.>"]
        })
        .await;
        stub.inject("news.sport", b"goal");
        let msg = tokio::time::timeout(std::time::Duration::from_secs(5), sub.next())
            .await
            .expect("delivered")
            .expect("open");
        assert_eq!(msg.subject.as_str(), "news.sport");
        assert_eq!(&msg.payload[..], b"goal");

        client.publish("log.line", "hello".into()).await.unwrap();
        client.flush().await.unwrap();
        let reply = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.request("svc.echo", "ping".into()),
        )
        .await
        .expect("answered")
        .expect("request ok");
        assert_eq!(&reply.payload[..], b"echo:ping");

        let logged = stub.published_on("log.");
        assert_eq!(logged.len(), 1);
        assert_eq!(logged[0].text(), "hello");
    }
}
