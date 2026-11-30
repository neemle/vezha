//! The event bus port: publish, request / reply and subscribe over typed subjects. Today a NATS client held in
//! `AppState::nats_client` and used from ~30 sites (the command relay, the tunnel relay, the config push, the
//! telemetry and incident events, the notification requests, the presence beat); the adapter is `vezha-adapter-nats`
//! (O1).
//!
//! # What the ADAPTER owns, so that no caller sees it
//!
//! Connecting and the backoff, the flush before a request, the "no responders" status of the server, and the message
//! authentication of the subjects that have it (below). What the CALLER owns: the subjects and their payloads, the bound
//! around a call it must not wait on (a `publish` bound of VEZHA-171), what a failure means for it.
//!
//! # Sealing is a property of the SUBJECT, not of the port
//!
//! The port does NOT seal. Today (`nats_auth`, the `VZN1` envelope MAC) the sealing is decided per subject, and an adapter
//! must keep it that way: it seals the payload of every subject the subject registry (O1) marks `sealed`, opens what it
//! receives on them (a message that does not open is DROPPED inside [`Subscription::next`] and inside [`EventBus::request`],
//! which then keeps waiting) and touches the payload of every other subject not at all. **A uniform sealing adapter is
//! FORBIDDEN**: it would change the wire (a consumer of an unsealed subject reads `VZN1...` where it expects JSON, a keyed
//! receiver that opens would drop the unsealed messages of an older node) and break a rolling upgrade.
//!
//! The exact list today (QA audit of VEZHA-36 O0, F1). Since O1a the registry carries it as data
//! ([`crate::Subjects::seal_of`], [`crate::SubjectKind::seal`]), the adapter (`vezha-adapter-nats`) calls a [`crate::Sealer`]
//! for the sealed ones only, and the contract suite `port_contract_event_bus_kinds` runs a sealed and an unsealed kind through
//! every implementation:
//!
//! * SEALED (published through `nats_auth::publish*`, received through `nats_auth::open*`): `vezha.cmd.{server}` (the
//!   command relay; the seal is bound to the REPLY subject as well), `vezha.tunnel.{server}.to-agent.{session}.{kind}`
//!   (start, stop and the browser frames), `vezha.tunnel-out.{session}.{kind}.{server}` (the agent's frames and the closed
//!   marker), `vezha.tunnel-mode.{session}.{server}` (the input-mode byte and its republish), `vezha.config.{server}` (the
//!   collector configuration push).
//! * UNSEALED (raw JSON or a bare UUID text, no envelope, no `open` on the receiving side: seven publishers and four
//!   subscribers): `vezha.telemetry.accepted` (published by the ingest, read by the alert evaluator),
//!   `vezha.alert_rules.changed` (published and read by the evaluator), `vezha.alert-evaluator.presence` (the presence
//!   beat), `vezha.incident.started` and `vezha.incident.resolved` and `vezha.notification.request` (published by the
//!   evaluator, the last read by the notification worker).
//!
//! The ANSWER to a request is published to the reply subject (an `_INBOX.*` subject): that publish is sealed for the inbox
//! subject it goes to, and [`EventBus::request`] opens every reply (`handle_nats_command_with` / `execute_command_via_nats`
//! today). The rule is the subject's, like the others (`Subjects::seal_of`: a reply inbox is sealed), because the responder
//! that publishes the answer cannot know whether the request was sealed.
//!
//! # Request semantics (what the call site `execute_command_via_nats` has and every adapter must keep)
//!
//! * the `timeout` of [`EventBus::request`] is ONE absolute deadline for the whole call (`timeout_at`), not a timeout per
//!   reply;
//! * a reply that fails to open (a sealed subject) is DROPPED and the wait goes on WITHOUT extending the deadline;
//! * the server's 503 "no responders" status is read BEFORE the payload is opened (it has no payload and would not open):
//!   [`BusError::NoResponders`] at once;
//! * the reply subscription is made and FLUSHED before the request is published (a fast responder must not answer to an
//!   inbox the server does not know yet), and is unsubscribed on EVERY exit, including a dropped (cancelled) request future;
//! * [`Subscription::next`] is cancel-safe: the call sites `select!` on it, and a dropped call loses no message.
//!
//! # A message the subscriber cannot take is SKIPPED, never the end of the stream (F8 of the O0 QA)
//!
//! A peer can publish to a subject [`Subject::new`] refuses: NATS delivers `x.a.>`, `x.a.*`, `x.a.b*` and `x.a.>b` to an `x.>`
//! subscriber (proved on a real NATS 2), and the agents' `tunnel-out` tail is agent-controlled. [`Subscription::next`] returns
//! `None` only when the subscription has ended; an implementation that cannot represent a message (its subject or its reply
//! subject does not validate) or whose sealed payload does not open DROPS it, counts it, logs it with a bound, and waits for the
//! next one. A hostile publisher must not be able to end a subscriber loop.

use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;

use crate::error::NotWired;
use crate::subjects::{Subject, SubjectPattern};

/// Why a bus call failed. One variant per step of today's relay, because each has an answer of its own at the call
/// site (`execute_command_via_nats` maps them to six different codes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BusError {
    /// Nobody is subscribed to the subject of a request (the server's 503 status, no payload): the peer is not there.
    NoResponders,
    /// The wait for the reply ended.
    Timeout,
    /// The reply subscription closed after the request was published: the peer may have acted, the answer is lost.
    ReplyLost,
    /// The subscription (for a request: the reply inbox) could not be made.
    SubscribeFailed(String),
    /// The flush that makes the subscription visible to the server failed.
    FlushFailed(String),
    /// The message could not be published (the client's channel is closed, or the subject was refused).
    PublishFailed(String),
    /// The payload is larger than the server accepts (`max_payload`, 1 MiB by default): nothing was sent. A call site that
    /// maps every publish failure to one answer maps this to the same one; the variant exists so that a caller which cares
    /// can tell "this message is the problem" from "the bus is the problem".
    PayloadTooLarge(String),
    /// The bus is down or the client is disconnected (what is left of the failures above: an unsubscribe that cannot be sent).
    Down(String),
    /// The configuration has no bus (`NATS_URL` unset): the single-node deployment. Callers that skip the bus today when
    /// `nats_client` is `None` skip it on this.
    NotConfigured,
    /// No adapter is wired ([`crate::Ports::unwired`]).
    NotWired(NotWired),
}

impl fmt::Display for BusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BusError::NoResponders => f.write_str("no responders"),
            BusError::Timeout => f.write_str("timed out waiting for a reply"),
            BusError::ReplyLost => f.write_str("the reply subscription closed"),
            BusError::SubscribeFailed(e) => write!(f, "subscribe failed: {e}"),
            BusError::FlushFailed(e) => write!(f, "flush failed: {e}"),
            BusError::PublishFailed(e) => write!(f, "publish failed: {e}"),
            BusError::PayloadTooLarge(e) => write!(f, "payload too large: {e}"),
            BusError::Down(e) => write!(f, "bus down: {e}"),
            BusError::NotConfigured => f.write_str("no event bus is configured"),
            BusError::NotWired(e) => fmt::Display::fmt(e, f),
        }
    }
}

impl std::error::Error for BusError {}

/// One message of a subscription. The payload is what the sender published: the adapter has already opened it when the
/// subject is sealed (see the module doc).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BusMessage {
    /// The concrete subject it was published to.
    pub subject: Subject,
    /// The payload (the seal removed, for a sealed subject).
    pub payload: Bytes,
    /// Where to answer, when the sender made a request.
    pub reply: Option<Subject>,
}

/// A live subscription: the messages that match its pattern, in the order the bus delivered them.
#[async_trait]
pub trait Subscription: Send {
    /// The next message; `None` once the subscription has ended (unsubscribed, or the bus went away).
    ///
    /// Cancel-safe: dropping the call before it completes loses no message (the call sites `select!` on it together with a
    /// cancellation token and a timer).
    async fn next(&mut self) -> Option<BusMessage>;
    /// Ends the subscription; later calls to `next` return `None`. Dropping the subscription ends it as well.
    async fn unsubscribe(&mut self) -> Result<(), BusError>;
}

/// The event bus.
#[async_trait]
pub trait EventBus: Send + Sync {
    /// Publishes `payload` to `subject` (fire and forget). Also the way to ANSWER a request: publish to
    /// [`BusMessage::reply`].
    async fn publish(&self, subject: &Subject, payload: Bytes) -> Result<(), BusError>;

    /// Publishes `payload` as a request and returns the first verified reply. [`BusError::NoResponders`] at once when
    /// nobody listens; [`BusError::Timeout`] when `timeout` passes first. The timer belongs to the implementation (it
    /// is the 30 s of `execute_command_via_nats` today); the in-memory double has none of its own and is driven by hand
    /// or by the injected clock (`InMemoryBus::with_clock`).
    ///
    /// The semantics an implementation must keep (module doc, "Request semantics"): `timeout` is one absolute deadline;
    /// a reply that does not open is dropped without extending it; the 503 status is read before the payload is opened; the
    /// reply subscription is made and flushed before the publish and removed on every exit, a cancelled call included.
    async fn request(
        &self,
        subject: &Subject,
        payload: Bytes,
        timeout: Duration,
    ) -> Result<Bytes, BusError>;

    /// Subscribes to every subject `pattern` matches.
    async fn subscribe(&self, pattern: &SubjectPattern) -> Result<Box<dyn Subscription>, BusError>;

    /// Whether the deployment has a bus at all (VEZHA-36 O1b): `false` only for the DISABLED bus (`NATS_URL` unset), whose every call is
    /// [`BusError::NotConfigured`]. A bus that is configured and not reachable right now is `true` (its calls fail, the configuration
    /// is there), and so is every double. A call site that does one thing when there is no NATS and another when NATS is down asks
    /// this instead of probing with a call.
    fn is_configured(&self) -> bool {
        true
    }
}
