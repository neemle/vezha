//! VEZHA-36 O5b: the ONE table that turns a failure of the agent gateway into the answer of the business API (VEZHA-151: a TRANSPORT
//! failure toward an agent is a 502 or a 504, never a 500: the backend itself did not fail, the way to the agent did).
//!
//! Before O5b there were three tables that said the same things in three places: `hub_command_error` (the local hub's texts),
//! `relay_error` (the steps of the bus) and `parse_nats_command_reply` (a hub failure that reached the business node as
//! `transport_error`), over one `hub_error_answer`. They are now thin delegates that make a [`GatewayError`] of what they were given
//! (`grpc_modes::hub_error`, `agent_relay::bus_error`, `agent_relay::wire::decode_reply`) and call [`gateway_error_answer`]; every row
//! below is the answer of one of them, row for row (`rust-backend/TESTING.md`, `## VEZHA-36 O5a`, section 1.5, and the golden of
//! `agent_gateway_golden_tests`).
//!
//! | kind | route | answer | code |
//! |---|---|---|---|
//! | `Offline` | any | 502 | `0x000D0012` the hub says "Agent not connected" |
//! | `NoResponders` | any | 502 | `0x000D0011` nobody could be asked (no responders, or no relay and not here) |
//! | `Timeout` | `Relay` | 504 | `0x000D0015` the relay's own wait, or a remote hub's `timeout` word |
//! | `Timeout` | `Local`, `Unrouted` | 504 | `0x000D0013` the hub's 30 s wait |
//! | `SendFailed`, `WaiterDropped`, `Other` | any | 502 | `0x000D0008` |
//! | `ReplyLost` | any | 502 | `0x000D0014` the relay's reply subscription closed |
//! | `RelaySubscribeFailed` | any | 502 | `0x000D0009` |
//! | `RelayFlushFailed` | any | 502 | `0x000D000A` |
//! | `RelayPublishFailed` | any | 502 | `0x000D000B` |
//! | `BadReply` | any | 502 | `0x00FF000D` |
//! | `NotWired` | any | 502 | `0x000D0008` (a composition error: no answer existed before; it is a failure of the way to the agent) |
//!
//! The text is the implementation's, UNTOUCHED: the outcome classifier of VEZHA-211 (`unknown_outcome_reason`) reads code AND text.

use vezha_application::{GatewayError, GatewayErrorKind, Route};

use crate::codes;
use crate::http::api_error::ApiError;
use crate::http::server_ops::agent_transport_error;

/// The answer for a failure of the agent gateway (see the table above).
pub(crate) fn gateway_error_answer(error: &GatewayError) -> ApiError {
    let message = error_text(error);
    match error.kind {
        GatewayErrorKind::Offline => {
            agent_transport_error(codes::ERR_AGENT_HUB_NOT_CONNECTED, message)
        }
        GatewayErrorKind::NoResponders => {
            agent_transport_error(codes::ERR_AGENT_NOT_CONNECTED, message)
        }
        GatewayErrorKind::Timeout => ApiError::gateway_timeout(
            match error.route {
                Route::Relay => codes::ERR_AGENT_RELAY_TIMED_OUT,
                Route::Local | Route::Unrouted => codes::ERR_AGENT_COMMAND_TIMED_OUT,
            },
            message,
        ),
        GatewayErrorKind::SendFailed
        | GatewayErrorKind::WaiterDropped
        | GatewayErrorKind::Other
        | GatewayErrorKind::NotWired(_) => {
            agent_transport_error(codes::ERR_AGENT_SEND_FAILED, message)
        }
        GatewayErrorKind::ReplyLost => {
            agent_transport_error(codes::ERR_AGENT_RELAY_REPLY_LOST, message)
        }
        GatewayErrorKind::RelaySubscribeFailed => {
            agent_transport_error(codes::ERR_AGENT_RELAY_SUBSCRIBE_FAILED, message)
        }
        GatewayErrorKind::RelayFlushFailed => {
            agent_transport_error(codes::ERR_AGENT_RELAY_FLUSH_FAILED, message)
        }
        GatewayErrorKind::RelayPublishFailed => {
            agent_transport_error(codes::ERR_AGENT_RELAY_PUBLISH_FAILED, message)
        }
        GatewayErrorKind::BadReply => agent_transport_error(0x00FF000D, message),
    }
}

/// The text of the answer: the implementation's own; a port that is not wired has none, so it names itself.
fn error_text(error: &GatewayError) -> String {
    match error.kind {
        GatewayErrorKind::NotWired(not_wired) => not_wired.to_string(),
        _ => error.message.clone(),
    }
}

#[cfg(test)]
mod tests;
