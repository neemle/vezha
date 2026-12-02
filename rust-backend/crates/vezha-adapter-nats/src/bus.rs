//! `NatsEventBus`: the `EventBus` port over an `async-nats` client (VEZHA-36 O1a).
//!
//! # Shape
//!
//! * `publish`: the registry says whether the subject is sealed; a sealed payload goes through the injected [`Sealer`]
//!   (the backend's `nats_auth`), a plain one is not touched. The call returns when the client has QUEUED the message (as
//!   `Client::publish` does today); it does not flush. [`NatsEventBus::flush`] is there for a shutdown that must not lose the
//!   queue. **While the client is not connected the call is refused at once with `BusError::Down`** (counted in
//!   [`BusCounters::dropped_down`], one throttled warn a minute): a message queued for a server that may not come back for minutes
//!   is stale, and the queue (2048 slots) would fill and block every later caller (F3 of the O1b QA). `request` is refused the same
//!   way; `subscribe` is queued (a standing interest the client re-establishes) with a short bound.
//! * `subscribe`: the pattern goes to the server as it is (NATS matches it, with its own rules: the port's `SubjectPattern::matches`
//!   is the same rule, and the real-NATS contract run proves they agree). A [`NatsSubscription`] turns each raw message into a
//!   `BusMessage`: a subject or reply subject the port cannot represent, and a sealed message that does not open, are SKIPPED and
//!   counted, never the end of the stream (F8).
//! * `request`: the exchange of `execute_command_via_nats`, step for step: subscribe the inbox, FLUSH, publish with the reply
//!   subject, wait. ONE absolute deadline for the whole call; a reply that does not open is dropped and the wait goes on
//!   WITHOUT extending it; the server's 503 status is read before a reply is opened; the inbox is unsubscribed on every exit
//!   (explicitly, bounded, on a normal exit; by the drop of the subscriber when the call is cancelled). What the FLUSH
//!   guarantees in `async-nats` 0.53: the client's writer has written the SUB to the socket (`Client::flush` is answered when
//!   the connection handler's `poll_flush` is ready; it is NOT a PING / PONG round trip with the server). That is exactly
//!   what a request needs: the SUB and the PUB travel on ONE connection, in order, so the server knows the inbox before it
//!   routes the request. It does NOT make a subscription visible to ANOTHER connection that publishes right after: a caller
//!   that must know the server has a subscription (a test with a raw second client) waits for a message of its own to come
//!   back (`tests/real_nats.rs`: `raw_ready`).
//! * no echo suppression: the client is used as the caller made it, and the default NATS behaviour (a client hears its own
//!   publishes on its own subscriptions) is what the contract suite pins.
//!
//! The pieces that need no server are separate on purpose: [`MessageSource`] is what a subscription reads, [`Intake`] is
//! everything done to a message between the wire and the caller, [`await_reply`] is the wait of a request. The unit tests run
//! them over a scripted source; the real-NATS tests run the whole bus.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::StreamExt;
use tokio::time::{Instant, timeout, timeout_at};
use tracing::warn;
use vezha_application::{
    BusError, BusMessage, EventBus, Seal, Sealer, Subject, SubjectPattern, Subjects, Subscription,
};
use vezha_domain::log_gate::AtomicGate;

use crate::classify;
use crate::connect::{ConnectError, ConnectPolicy, LinkStats, NatsConnect, connect_client};

/// The longest a request may wait: a larger `timeout` is clamped (a caller that passes `Duration::MAX` means "no bound",
/// and an `Instant` cannot hold it). One year.
const LONGEST_REQUEST: Duration = Duration::from_secs(365 * 24 * 60 * 60);
/// How long an explicit unsubscribe after a request may take: past it the subscriber is dropped (its drop sends the
/// unsubscribe best-effort), so a wedged connection cannot hold a request past its deadline.
const UNSUBSCRIBE_GRACE: Duration = Duration::from_secs(1);
/// The longest a `subscribe` made while the bus is NOT connected waits for room in the client's command queue (2048 slots). A
/// subscription is a standing interest the client re-establishes when it reconnects, so it is queued and not refused (the listeners
/// that start with NATS down must not give up); past this the queue is full and the call ends with `BusError::Down` instead of blocking
/// with the queue.
const SUBSCRIBE_DOWN_BOUND: Duration = Duration::from_secs(1);
/// The text of the refusal of a publish or a request while the bus is not connected. No subject, no address, no payload.
const DOWN_TEXT: &str = "not connected to the NATS server (the message was refused, not queued)";
/// At most one warn per this long per kind of drop (the rest is counted and reported in the next warn).
const WARN_WINDOW_MS: u64 = 60_000;
/// The most of a subject a log line shows (a peer names it).
const SUBJECT_LOG_MAX: usize = 80;

// ------------------------------------------------------------------------------------------------ the pieces

/// One message as the wire gave it, before anything is checked.
#[derive(Debug)]
pub(crate) struct RawMessage {
    pub(crate) subject: String,
    pub(crate) reply: Option<String>,
    pub(crate) payload: Bytes,
    /// The NATS status of the message (503 for "no responders"), when it has one.
    pub(crate) status: Option<u16>,
}

/// What a subscription reads from: the `async-nats` subscriber in production, a script in a unit test.
#[async_trait]
pub(crate) trait MessageSource: Send {
    /// The next raw message; `None` once the source has ended. Cancel-safe.
    async fn next(&mut self) -> Option<RawMessage>;
    /// Ends the source at the server.
    async fn unsubscribe(&mut self) -> Result<(), BusError>;
}

struct NatsSource(async_nats::Subscriber);

#[async_trait]
impl MessageSource for NatsSource {
    async fn next(&mut self) -> Option<RawMessage> {
        // `Subscriber` is a stream over a channel: `next` is cancel-safe (a dropped call has taken nothing off the channel)
        let message = StreamExt::next(&mut self.0).await?;
        Some(RawMessage {
            subject: message.subject.as_str().to_owned(),
            reply: message.reply.as_ref().map(|r| r.as_str().to_owned()),
            payload: message.payload,
            status: message.status.map(|s| s.as_u16()),
        })
    }

    async fn unsubscribe(&mut self) -> Result<(), BusError> {
        self.0
            .unsubscribe()
            .await
            .map_err(|e| classify::unsubscribe_error(&e))
    }
}

/// What the bus counted since it was made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BusCounters {
    /// Messages skipped because their subject or reply subject is not one the port can represent (a peer published to
    /// `x.a.>` or `x.a.*b`: NATS delivers it, `Subject::new` refuses it).
    pub skipped_malformed: u64,
    /// Messages of a sealed subject that did not open (unsigned, bad MAC, stale, replayed), on a subscription or as a reply.
    pub dropped_unopened: u64,
    /// Subscriptions that lost messages because their channel was full (`Event::SlowConsumer` of the client, counted per EVENT:
    /// the client sends one each time a message does not fit). Only a bus made by [`NatsEventBus::connect`] sees the events (it
    /// owns the connect options); a bus built over a client somebody else made reports 0 (F2 of the O1a QA).
    pub slow_consumers: u64,
    /// Publishes and requests REFUSED because the bus was not connected (F3 of the O1b QA: `BusError::Down` at once, nothing queued).
    /// Counted for every bus (also one built over somebody else's client: the state is the client's).
    pub dropped_down: u64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn shown(subject: &str) -> String {
    subject.chars().take(SUBJECT_LOG_MAX).collect()
}

/// What the wait of a request makes of one raw message.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReplyStep {
    /// The server's "no responders" status.
    NoResponders,
    /// Not an answer (it did not open, or its subject is not a subject): keep waiting.
    Skip,
    /// The answer, opened.
    Reply(Bytes),
}

/// Everything done to a message between the wire and the caller: the seal policy, the skips, the counters, the bounded logs.
pub(crate) struct Intake {
    sealer: Option<Arc<dyn Sealer>>,
    skipped_malformed: AtomicU64,
    dropped_unopened: AtomicU64,
    malformed_gate: AtomicGate,
    unopened_gate: AtomicGate,
}

impl Intake {
    pub(crate) fn new(sealer: Option<Arc<dyn Sealer>>) -> Self {
        Self {
            sealer,
            skipped_malformed: AtomicU64::new(0),
            dropped_unopened: AtomicU64::new(0),
            malformed_gate: AtomicGate::new(),
            unopened_gate: AtomicGate::new(),
        }
    }

    pub(crate) fn counters(&self) -> BusCounters {
        BusCounters {
            skipped_malformed: self.skipped_malformed.load(Ordering::Relaxed),
            dropped_unopened: self.dropped_unopened.load(Ordering::Relaxed),
            // the connection's, not the intake's: `NatsEventBus::counters` fills them in
            slow_consumers: 0,
            dropped_down: 0,
        }
    }

    /// The bytes for the wire: sealed when the subject is sealed and a sealer is wired, the payload itself otherwise.
    pub(crate) fn seal(&self, subject: &Subject, reply: Option<&Subject>, payload: Bytes) -> Bytes {
        match &self.sealer {
            Some(sealer) if Subjects::seal_of(subject) == Seal::Sealed => {
                sealer.seal(subject, reply, payload)
            }
            _ => payload,
        }
    }

    fn note_malformed(&self, raw_subject: &str, what: &str) {
        self.skipped_malformed.fetch_add(1, Ordering::Relaxed);
        if let Some(held) = self.malformed_gate.admit(now_ms(), WARN_WINDOW_MS) {
            warn!(
                subject = ?shown(raw_subject),
                what,
                suppressed_since_last = held,
                "skipped a NATS message the event bus cannot represent (at most one such warn a minute)"
            );
        }
    }

    fn note_unopened(&self, subject: &Subject) {
        self.dropped_unopened.fetch_add(1, Ordering::Relaxed);
        if let Some(held) = self.unopened_gate.admit(now_ms(), WARN_WINDOW_MS) {
            warn!(
                subject = ?shown(subject.as_str()),
                suppressed_since_last = held,
                "dropped a NATS message of a sealed subject that did not open (at most one such warn a minute)"
            );
        }
    }

    /// Opens `wire` for `subject` when the subject is sealed and a sealer is wired. `force` opens whatever the subject says (the
    /// reply of a request). `None`: drop it.
    fn open(
        &self,
        subject: &Subject,
        reply: Option<&Subject>,
        wire: Bytes,
        force: bool,
    ) -> Option<Bytes> {
        let Some(sealer) = &self.sealer else {
            return Some(wire);
        };
        if !force && Subjects::seal_of(subject) != Seal::Sealed {
            return Some(wire);
        }
        let opened = sealer.open(subject, reply, wire);
        if opened.is_none() {
            self.note_unopened(subject);
        }
        opened
    }

    /// A message of a subscription: `None` means it was skipped (counted, logged with a bound).
    pub(crate) fn admit(&self, raw: RawMessage) -> Option<BusMessage> {
        let Ok(subject) = Subject::new(raw.subject.as_str()) else {
            self.note_malformed(&raw.subject, "subject");
            return None;
        };
        let reply = match raw.reply {
            None => None,
            Some(text) => match Subject::new(text.as_str()) {
                Ok(reply) => Some(reply),
                Err(_) => {
                    self.note_malformed(&text, "reply subject");
                    return None;
                }
            },
        };
        let payload = self.open(&subject, reply.as_ref(), raw.payload, false)?;
        Some(BusMessage {
            subject,
            payload,
            reply,
        })
    }

    /// A message on the inbox of a request.
    pub(crate) fn admit_reply(&self, raw: RawMessage) -> ReplyStep {
        // BEFORE anything is opened: the server's own answer has no payload and no envelope
        if classify::is_no_responders(raw.status, &raw.payload) {
            return ReplyStep::NoResponders;
        }
        let Ok(subject) = Subject::new(raw.subject.as_str()) else {
            self.note_malformed(&raw.subject, "reply");
            return ReplyStep::Skip;
        };
        // the reply of a request is opened under the inbox subject it travelled on, with no reply subject of its own
        match self.open(&subject, None, raw.payload, true) {
            Some(payload) => ReplyStep::Reply(payload),
            None => ReplyStep::Skip,
        }
    }
}

/// The wait of a request: the first message of `source` that is an answer, `NoResponders` when the server says so,
/// `ReplyLost` when the source ends, `Timeout` when `deadline` passes. The deadline is ABSOLUTE: a message that does not open
/// is skipped without a new wait, so a stranger on the inbox cannot hold a request past it.
pub(crate) async fn await_reply(
    source: &mut dyn MessageSource,
    intake: &Intake,
    deadline: Instant,
) -> Result<Bytes, BusError> {
    let waiting = async {
        loop {
            let Some(raw) = source.next().await else {
                return Err(BusError::ReplyLost);
            };
            match intake.admit_reply(raw) {
                ReplyStep::NoResponders => return Err(BusError::NoResponders),
                ReplyStep::Skip => continue,
                ReplyStep::Reply(payload) => return Ok(payload),
            }
        }
    };
    match timeout_at(deadline, waiting).await {
        Ok(outcome) => outcome,
        Err(_) => Err(BusError::Timeout),
    }
}

/// The instant `timeout` from now, clamped to [`LONGEST_REQUEST`].
fn deadline_after(timeout: Duration) -> Instant {
    Instant::now() + timeout.min(LONGEST_REQUEST)
}

/// A step of a request, bounded by the request's deadline (a step that outlives it is a `Timeout`).
async fn within<T>(
    deadline: Instant,
    step: impl std::future::Future<Output = Result<T, BusError>>,
) -> Result<T, BusError> {
    match timeout_at(deadline, step).await {
        Ok(outcome) => outcome,
        Err(_) => Err(BusError::Timeout),
    }
}

// ------------------------------------------------------------------------------------------------ the subscription

/// A live subscription of [`NatsEventBus`].
pub struct NatsSubscription {
    source: Option<Box<dyn MessageSource>>,
    intake: Arc<Intake>,
}

impl NatsSubscription {
    pub(crate) fn new(source: Box<dyn MessageSource>, intake: Arc<Intake>) -> Self {
        Self {
            source: Some(source),
            intake,
        }
    }
}

#[async_trait]
impl Subscription for NatsSubscription {
    async fn next(&mut self) -> Option<BusMessage> {
        loop {
            // `None` here is "the subscription has ended" (unsubscribed, or the connection is gone): the only way out besides
            // a message. A message that cannot be taken is skipped and the loop asks for the next one.
            let raw = self.source.as_mut()?.next().await?;
            if let Some(message) = self.intake.admit(raw) {
                return Some(message);
            }
        }
    }

    async fn unsubscribe(&mut self) -> Result<(), BusError> {
        // what is already buffered is NOT delivered afterwards (the port says later calls to `next` return `None`)
        match self.source.take() {
            Some(mut source) => source.unsubscribe().await,
            None => Ok(()),
        }
    }
}

// ------------------------------------------------------------------------------------------------ the bus

/// The `EventBus` port over an `async-nats` client.
#[derive(Clone)]
pub struct NatsEventBus {
    client: async_nats::Client,
    intake: Arc<Intake>,
    link: Arc<LinkStats>,
}

impl NatsEventBus {
    /// The production constructor (VEZHA-36 O1b): connects as `config` says with the bounds of `policy` (see `connect.rs`: the start
    /// never waits longer than `policy.start_wait`, the bus connects and reconnects in the background, a slow consumer is counted and
    /// logged) and seals through `sealer`. EVERY mode that holds NATS builds its bus here with the process-wide sealer (F1 of the O1a
    /// QA: [`Self::new`] has no unkeyed-node rule).
    pub async fn connect(
        config: &NatsConnect,
        policy: ConnectPolicy,
        sealer: Arc<dyn Sealer>,
    ) -> Result<Self, ConnectError> {
        Self::connect_inner(config, policy, sealer, None).await
    }

    /// [`Self::connect`] with a smaller channel per subscription (`capacity` messages; the client's default is 65 536). For the tests
    /// that must make a subscriber a slow consumer: with the default a model server has to send tens of thousands of messages and the
    /// time that takes depends on the load of the host; with a capacity of a few messages a few hundred are enough, whatever the load.
    /// Nothing in the backend calls it.
    pub async fn connect_with_subscription_capacity(
        config: &NatsConnect,
        policy: ConnectPolicy,
        sealer: Arc<dyn Sealer>,
        capacity: usize,
    ) -> Result<Self, ConnectError> {
        Self::connect_inner(config, policy, sealer, Some(capacity)).await
    }

    async fn connect_inner(
        config: &NatsConnect,
        policy: ConnectPolicy,
        sealer: Arc<dyn Sealer>,
        subscription_capacity: Option<usize>,
    ) -> Result<Self, ConnectError> {
        let link = Arc::new(LinkStats::new());
        let client = connect_client(config, policy, link.clone(), subscription_capacity).await?;
        Ok(Self {
            client,
            intake: Arc::new(Intake::new(Some(sealer))),
            link,
        })
    }

    /// Whether the client is connected to a server right now.
    pub fn is_connected(&self) -> bool {
        self.client.connection_state() == async_nats::connection::State::Connected
    }

    /// A bus that seals nothing and opens nothing (an adapter for a deployment with no message key: the plain subjects
    /// and the sealed ones alike go out as they are). A keyed or mixed deployment uses [`Self::with_sealer`], whose sealer
    /// has its own rule for an unkeyed node.
    ///
    /// The client must use the default inbox prefix (`_INBOX`): the seal policy of the registry treats `_INBOX.*` as the
    /// reply subjects.
    pub fn new(client: async_nats::Client) -> Self {
        Self {
            client,
            intake: Arc::new(Intake::new(None)),
            link: Arc::new(LinkStats::new()),
        }
    }

    /// A bus that seals the payloads of the sealed subjects of the registry (and opens what arrives on them) through
    /// `sealer`.
    pub fn with_sealer(client: async_nats::Client, sealer: Arc<dyn Sealer>) -> Self {
        Self {
            client,
            intake: Arc::new(Intake::new(Some(sealer))),
            link: Arc::new(LinkStats::new()),
        }
    }

    /// What the bus skipped, dropped and lost so far, over every subscription and request.
    pub fn counters(&self) -> BusCounters {
        BusCounters {
            slow_consumers: self.link.slow_consumers(),
            dropped_down: self.link.dropped_down(),
            ..self.intake.counters()
        }
    }

    /// F3 of the O1b QA: while the client is not connected a publish or a request is refused AT ONCE (`Down`, counted, one throttled
    /// warn a minute) instead of being queued in the client's 2048 slots and then blocking, or waiting its whole deadline. The client's
    /// state is `Pending` before its first connection and `Disconnected` from the moment it sees the connection go until the
    /// reconnect has completed; a connection that is dead without the client having noticed (a cut cable: the client's ping interval
    /// finds it) is still `Connected`, and then the one absolute deadline of the call decides, as before.
    fn refuse_when_down(&self, what: &'static str) -> Result<(), BusError> {
        if self.is_connected() {
            return Ok(());
        }
        self.link.note_dropped_down(what);
        Err(BusError::Down(DOWN_TEXT.to_string()))
    }

    /// Waits until everything published so far has been written to the socket (`async-nats` 0.53: the client's own writer is
    /// flushed; the server has not necessarily processed it: it is no PING / PONG round trip). `publish` only queues.
    pub async fn flush(&self) -> Result<(), BusError> {
        self.client
            .flush()
            .await
            .map_err(|e| classify::flush_error(&e))
    }

    async fn request_steps(
        &self,
        subject: &Subject,
        payload: Bytes,
        deadline: Instant,
    ) -> Result<Bytes, BusError> {
        let inbox = self.client.new_inbox();
        let inbox_subject = Subject::new(inbox.as_str()).map_err(|e| {
            BusError::SubscribeFailed(format!("the reply inbox is not a subject: {e}"))
        })?;
        let subscriber = within(deadline, async {
            self.client
                .subscribe(inbox.clone())
                .await
                .map_err(|e| classify::subscribe_error(&e))
        })
        .await?;
        let mut source = NatsSource(subscriber);
        let outcome = async {
            within(deadline, async {
                self.client
                    .flush()
                    .await
                    .map_err(|e| classify::flush_error(&e))
            })
            .await?;
            let wire = self.intake.seal(subject, Some(&inbox_subject), payload);
            within(deadline, async {
                self.client
                    .publish_with_reply(subject.as_str().to_owned(), inbox.clone(), wire)
                    .await
                    .map_err(|e| classify::publish_error(&e))
            })
            .await?;
            await_reply(&mut source, &self.intake, deadline).await
        }
        .await;
        // every normal exit unsubscribes; a cancelled call never gets here, and the drop of the subscriber does it
        let _ = timeout(UNSUBSCRIBE_GRACE, source.unsubscribe()).await;
        outcome
    }
}

#[async_trait]
impl EventBus for NatsEventBus {
    async fn publish(&self, subject: &Subject, payload: Bytes) -> Result<(), BusError> {
        self.refuse_when_down("publish")?;
        let wire = self.intake.seal(subject, None, payload);
        self.client
            .publish(subject.as_str().to_owned(), wire)
            .await
            .map_err(|e| classify::publish_error(&e))
    }

    async fn request(
        &self,
        subject: &Subject,
        payload: Bytes,
        timeout: Duration,
    ) -> Result<Bytes, BusError> {
        self.refuse_when_down("request")?;
        let deadline = deadline_after(timeout);
        self.request_steps(subject, payload, deadline).await
    }

    async fn subscribe(&self, pattern: &SubjectPattern) -> Result<Box<dyn Subscription>, BusError> {
        let subscribing = async {
            self.client
                .subscribe(pattern.as_str().to_owned())
                .await
                .map_err(|e| classify::subscribe_error(&e))
        };
        // queued while the bus is down (the client re-establishes it), but never waiting for a full queue for ever
        let subscriber = if self.is_connected() {
            subscribing.await?
        } else {
            match timeout(SUBSCRIBE_DOWN_BOUND, subscribing).await {
                Ok(outcome) => outcome?,
                Err(_) => return Err(BusError::Down(DOWN_TEXT.to_string())),
            }
        };
        Ok(Box::new(NatsSubscription::new(
            Box::new(NatsSource(subscriber)),
            self.intake.clone(),
        )))
    }
}
