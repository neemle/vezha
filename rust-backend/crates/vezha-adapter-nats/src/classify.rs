//! How the failures of `async-nats` become the `BusError` of the port: one function per call, the whole table in one place.
//!
//! The rule (VEZHA-36 O1a): the STEP decides the variant, because each step has an answer of its own at today's call site
//! (`execute_command_via_nats` maps a failed subscribe, flush and publish to three different codes), and the `async-nats` kind
//! only decides the finer cases. The text is `async-nats`'s own `Display` (the call site prints `NATS publish: {e}` today, and
//! the facade will print the same words around this detail), so a message that reaches an operator is byte-identical.
//!
//! | call | `async-nats` error | `BusError` |
//! |---|---|---|
//! | `publish`, the publish step of `request` | `PublishErrorKind::MaxPayloadExceeded` | `PayloadTooLarge` |
//! | | `PublishErrorKind::InvalidSubject` (the registry's subjects always pass; a safety net) | `PublishFailed` |
//! | | `PublishErrorKind::Send` (the client's command channel is closed) | `PublishFailed` |
//! | `subscribe`, the inbox step of `request` | `SubscribeErrorKind::InvalidSubject` / `InvalidQueueName` / `Other` | `SubscribeFailed` |
//! | the flush step of `request` | `FlushErrorKind::SendError` / `FlushError` | `FlushFailed` |
//! | `Subscription::unsubscribe` | `UnsubscribeError` (the command channel is closed) | `Down` |
//! | the wait of `request` | the server's 503 status with no payload | `NoResponders` |
//! | | the deadline | `Timeout` |
//! | | the reply subscription ends | `ReplyLost` |
//!
//! `RequestErrorKind` (`TimedOut`, `NoResponders`, ...) is NOT used: `Client::request` is not called, the exchange is the same
//! hand-rolled one as today (subscribe the inbox, flush, publish with the reply subject, wait) so that each step keeps its
//! own error. `BusError::NotConfigured` and `NotWired` are not produced by this adapter (no `NATS_URL` means no adapter).

use async_nats::client::{FlushError, PublishError, PublishErrorKind, SubscribeError};
use vezha_application::BusError;

/// A failed `publish` / `publish_with_reply`.
pub(crate) fn publish_error(error: &PublishError) -> BusError {
    match error.kind() {
        PublishErrorKind::MaxPayloadExceeded => BusError::PayloadTooLarge(error.to_string()),
        PublishErrorKind::InvalidSubject | PublishErrorKind::Send => {
            BusError::PublishFailed(error.to_string())
        }
    }
}

/// A failed `subscribe`.
pub(crate) fn subscribe_error(error: &SubscribeError) -> BusError {
    BusError::SubscribeFailed(error.to_string())
}

/// A failed `flush`.
pub(crate) fn flush_error(error: &FlushError) -> BusError {
    BusError::FlushFailed(error.to_string())
}

/// An unsubscribe that could not be sent: the connection task is gone.
pub(crate) fn unsubscribe_error(error: &dyn std::fmt::Display) -> BusError {
    BusError::Down(error.to_string())
}

/// The server's own answer to a request nobody is subscribed to: status 503 and NO payload ("no responders"). It is not an
/// answer of a peer and carries no envelope, so it is read BEFORE a reply is opened. A 503 WITH a payload is a message like
/// another (a peer's body that happens to carry the status): `is_no_responders` of the backend says the same.
pub(crate) fn is_no_responders(status: Option<u16>, payload: &[u8]) -> bool {
    status == Some(503) && payload.is_empty()
}
