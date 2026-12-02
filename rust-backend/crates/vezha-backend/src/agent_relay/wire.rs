//! VEZHA-36 O5b: the wire of the agent-command relay, in ONE place: the request a business node publishes on `vezha.cmd.<server>`, the
//! reply the ingress node that holds the agent answers with, and the `transport_error` words that tell a failure of the HUB from a
//! command the agent ran and failed.
//!
//! BOTH halves use it: the relay client (`client.rs`, the business node) and the ingress node's handler
//! (`grpc_modes::handle_nats_command`, `command_reply_json`). It names no backend type (only the application's `Command`,
//! `CommandReply` and `GatewayError`), so it can move into a crate of its own when the grpc side becomes one (decision Q1 of the
//! O5a record). The bytes are the bytes of before O5b (`nats_wire_golden_tests`, `agent_gateway_golden_tests`): a rolling upgrade
//! mixes nodes of both versions on the same subjects.
//!
//! ```text
//! request  {"command_type": <i32>, "params": {<string>: <string>}}
//! reply    {"success": <bool>, "output": <string>, "error": <string>}                              the agent's answer
//! reply    {"success": false, "output": "", "error": <hub text>, "transport_error": <word>}        a failure of the hub
//! words    not_connected | timeout | send_failed | waiter_dropped        (any other word = a failure the hub did not name)
//! ```
//!
//! An old ingress node sends no `transport_error`, and its `success: false` stays a domain failure; an old business node reads the
//! three old fields of a new reply as it always did. A request that is not the JSON above gets NO reply (the requester then times
//! out after 30 s: kept, recorded).

use std::collections::HashMap;

use bytes::Bytes;
use serde::Deserialize;
use vezha_application::{Command, CommandReply, GatewayError, GatewayErrorKind, Route};

/// The text of a hub whose waiter was dropped (the agent's stream ended or was replaced after the command left). The relay keeps
/// the HUB's text for the word `waiter_dropped` whatever the sender put in `error`: the outcome classifier of VEZHA-211 reads it.
/// (`grpc_modes::COMMAND_WAITER_DROPPED` is this very text; a test pins that they are equal.)
pub(crate) const WAITER_DROPPED_TEXT: &str = "Command waiter dropped";

/// The request that carries `command` to the node that holds the agent.
pub(crate) fn encode_request(command: &Command) -> Bytes {
    let payload = serde_json::json!({
        "command_type": command.kind,
        "params": command.params,
    });
    Bytes::from(serde_json::to_vec(&payload).unwrap_or_default())
}

/// The command a request carries; `None` for a payload that is not a request (the ingress node answers it with nothing).
pub(crate) fn decode_request(payload: &[u8]) -> Option<Command> {
    #[derive(Deserialize)]
    struct Request {
        command_type: i32,
        #[serde(default)]
        params: HashMap<String, String>,
    }
    let request = serde_json::from_slice::<Request>(payload).ok()?;
    Some(Command {
        kind: request.command_type,
        params: request.params,
    })
}

/// The `transport_error` word of a hub failure. A hub text the hub does not classify travels as `send_failed` (its local answer is
/// the same 502 `0x000D0008`); only the four kinds a HUB produces have a word of their own.
pub(crate) fn transport_word(kind: GatewayErrorKind) -> &'static str {
    match kind {
        GatewayErrorKind::Offline => "not_connected",
        GatewayErrorKind::Timeout => "timeout",
        GatewayErrorKind::WaiterDropped => "waiter_dropped",
        GatewayErrorKind::SendFailed
        | GatewayErrorKind::Other
        | GatewayErrorKind::NoResponders
        | GatewayErrorKind::ReplyLost
        | GatewayErrorKind::RelaySubscribeFailed
        | GatewayErrorKind::RelayFlushFailed
        | GatewayErrorKind::RelayPublishFailed
        | GatewayErrorKind::BadReply
        | GatewayErrorKind::NotWired(_) => "send_failed",
    }
}

/// The kind a `transport_error` word names; a word this version does not know is [`GatewayErrorKind::Other`] (still a transport
/// failure: the sender said so). The comparison is exact: another case, a padded or a prefixed word is an unknown word.
pub(crate) fn kind_of_word(word: &str) -> GatewayErrorKind {
    match word {
        "not_connected" => GatewayErrorKind::Offline,
        "timeout" => GatewayErrorKind::Timeout,
        "send_failed" => GatewayErrorKind::SendFailed,
        "waiter_dropped" => GatewayErrorKind::WaiterDropped,
        _ => GatewayErrorKind::Other,
    }
}

/// The body of the reply to a relayed command. The agent's own answer keeps its three fields. A hub error (no agent here, the wait
/// ended, the send failed, the waiter was dropped) is a TRANSPORT failure, not a command the agent ran and failed: it carries
/// `transport_error` next to the old fields (`success: false`, the text in `error`), so a business node of the version before the
/// field reads it as a domain failure, as it always did.
pub(crate) fn encode_reply(result: &Result<CommandReply, GatewayError>) -> serde_json::Value {
    match result {
        Ok(reply) => serde_json::json!({
            "success": reply.success, "output": reply.output, "error": reply.error,
        }),
        Err(error) => serde_json::json!({
            "success": false, "output": "", "error": error.message,
            "transport_error": transport_word(error.kind),
        }),
    }
}

/// The largest reply this side reads: 64 MiB, the most a NATS server can be configured to carry in one message (`max_payload`, 1 MiB by
/// default). The bus is the bound of a reply today and a conformant one never gets here with more; the wire has a bound of its own so that
/// an adapter or a server that does not hold the line (the O5b QA, F-2) cannot make the business node parse a body of any size. A reply over
/// it is a [`GatewayErrorKind::BadReply`] with a fixed text.
pub(crate) const REPLY_MAX_BYTES: usize = 64 * 1024 * 1024;

/// What a reply says: the agent's answer, or the failure it carries. A body that is not a reply is [`GatewayErrorKind::BadReply`]
/// (the text never holds the serde message: it quotes the offending VALUE, and the answer goes to the HTTP caller).
pub(crate) fn decode_reply(data: &[u8]) -> Result<CommandReply, GatewayError> {
    if data.len() > REPLY_MAX_BYTES {
        return Err(GatewayError {
            kind: GatewayErrorKind::BadReply,
            route: Route::Relay,
            message: format!(
                "bad NATS result: invalid reply (too large: {} bytes, at most {REPLY_MAX_BYTES})",
                data.len()
            ),
        });
    }
    #[derive(Deserialize)]
    struct Reply {
        success: bool,
        output: String,
        error: String,
        /// Set by an ingress node when the hub failed to carry the command; an older one does not send it.
        #[serde(default)]
        transport_error: Option<String>,
    }
    let reply: Reply = serde_json::from_slice(data).map_err(|e| GatewayError {
        kind: GatewayErrorKind::BadReply,
        route: Route::Relay,
        message: format!(
            "bad NATS result: invalid reply ({:?} error at line {} column {})",
            e.classify(),
            e.line(),
            e.column()
        ),
    })?;
    if let Some(word) = reply.transport_error {
        let kind = kind_of_word(&word);
        let message = if kind == GatewayErrorKind::WaiterDropped {
            WAITER_DROPPED_TEXT.to_string()
        } else if reply.error.is_empty() {
            word
        } else {
            reply.error
        };
        return Err(GatewayError {
            kind,
            route: Route::Relay,
            message,
        });
    }
    Ok(CommandReply {
        success: reply.success,
        output: reply.output,
        error: reply.error,
    })
}
