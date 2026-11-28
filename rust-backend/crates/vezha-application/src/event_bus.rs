//! The event bus port: publish, request / reply and subscribe over typed subjects. Today a NATS client held in
//! `AppState::nats_client` and used from ~30 sites (the command relay, the tunnel relay, the config push, the
//! telemetry and incident events, the notification requests, the presence beat); the adapter is `vezha-adapter-nats`
//! (O1).
//!
//! What the ADAPTER owns, so that no caller sees it: connecting and the backoff, the message authentication
//! (`nats_auth`: every payload is sealed for its subject and, for a request, its reply subject; a message that does not
//! open is DROPPED inside [`Subscription::next`] and inside [`EventBus::request`], which then keeps waiting), the
//! flush before a request, the "no responders" status of the server. What the CALLER owns: the subjects and their
//! payloads, the bound around a call it must not wait on (a `publish` bound of VEZHA-171), what a failure means for it.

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
    /// The message could not be published.
    PublishFailed(String),
    /// The bus is down or the client is disconnected (what is left of the failures above).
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
            BusError::Down(e) => write!(f, "bus down: {e}"),
            BusError::NotConfigured => f.write_str("no event bus is configured"),
            BusError::NotWired(e) => fmt::Display::fmt(e, f),
        }
    }
}

impl std::error::Error for BusError {}

/// One message of a subscription. The payload is what the sender published: the adapter has already opened it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BusMessage {
    /// The concrete subject it was published to.
    pub subject: Subject,
    /// The payload (authentication removed).
    pub payload: Bytes,
    /// Where to answer, when the sender made a request.
    pub reply: Option<Subject>,
}

/// A live subscription: the messages that match its pattern, in the order the bus delivered them.
#[async_trait]
pub trait Subscription: Send {
    /// The next message; `None` once the subscription has ended (unsubscribed, or the bus went away).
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
    /// is the 30 s of `execute_command_via_nats` today); the in-memory double has none and is driven by hand.
    async fn request(
        &self,
        subject: &Subject,
        payload: Bytes,
        timeout: Duration,
    ) -> Result<Bytes, BusError>;

    /// Subscribes to every subject `pattern` matches.
    async fn subscribe(&self, pattern: &SubjectPattern) -> Result<Box<dyn Subscription>, BusError>;
}
