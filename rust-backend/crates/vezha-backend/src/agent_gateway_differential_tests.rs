//! VEZHA-36 O5b: the DIFFERENTIAL of the three answer helpers against a verbatim copy of the code they had before the move.
//!
//! `reference` below is `hub_command_error`, `hub_error_answer`, `relay_error`, `parse_nats_command_reply` and the two word functions of
//! `HubErrorKind` (`wire`, `from_wire`) as `http/server_ops.rs` and `grpc_modes/hub_types.rs` had them at the commit before O5b (copied
//! without a change, only the paths of the types are spelled out). The tests run the reference and the code of today on the same inputs
//! and compare the whole answer (the status, the code, the text; or the agent's result), on:
//!
//! * every text the hub says, with every edit of it a text could suffer (a prefix, a suffix, another case, a dot, a space, empty);
//! * every `BusError` the bus can answer with, texts included;
//! * 20 000 generated reply bodies of an ingress node: the old and the new field sets, every `transport_error` word and a hundred
//!   unknown ones, fields of the wrong type, missing, extra, and random single-byte damage to all of them;
//! * the request the relay writes (the JSON bytes) for generated commands, against the `serde_json::json!` of the old call site.
//!
//! The generator is a fixed xorshift (no external randomness: a failure is reproducible from the seed it names).

use std::collections::HashMap;

use axum::Json;
use vezha_application::{BusError, NotWired};

use crate::grpc_modes::{COMMAND_WAITER_DROPPED, HubErrorKind};
use crate::{ApiError, CommandResultDto, codes};

/// The code before O5b, verbatim.
mod reference {
    use super::*;

    pub(super) fn agent_transport_error(code: u64, message: impl Into<String>) -> ApiError {
        ApiError::bad_gateway(code, message)
    }

    pub(super) fn wire(kind: HubErrorKind) -> &'static str {
        match kind {
            HubErrorKind::NotConnected => "not_connected",
            HubErrorKind::TimedOut => "timeout",
            HubErrorKind::SendFailed | HubErrorKind::Other => "send_failed",
            HubErrorKind::WaiterDropped => "waiter_dropped",
        }
    }

    pub(super) fn from_wire(word: &str) -> HubErrorKind {
        match word {
            "not_connected" => HubErrorKind::NotConnected,
            "timeout" => HubErrorKind::TimedOut,
            "send_failed" => HubErrorKind::SendFailed,
            "waiter_dropped" => HubErrorKind::WaiterDropped,
            _ => HubErrorKind::Other,
        }
    }

    pub(super) fn hub_command_error(e: String) -> ApiError {
        let kind = HubErrorKind::classify(&e);
        hub_error_answer(kind, e, codes::ERR_AGENT_COMMAND_TIMED_OUT)
    }

    pub(super) fn hub_error_answer(
        kind: HubErrorKind,
        message: String,
        timeout_code: u64,
    ) -> ApiError {
        match kind {
            HubErrorKind::NotConnected => {
                agent_transport_error(codes::ERR_AGENT_HUB_NOT_CONNECTED, message)
            }
            HubErrorKind::TimedOut => ApiError::gateway_timeout(timeout_code, message),
            HubErrorKind::SendFailed | HubErrorKind::WaiterDropped | HubErrorKind::Other => {
                agent_transport_error(codes::ERR_AGENT_SEND_FAILED, message)
            }
        }
    }

    pub(super) fn relay_error(error: &BusError) -> ApiError {
        match error {
            BusError::NoResponders | BusError::NotConfigured => {
                agent_transport_error(codes::ERR_AGENT_NOT_CONNECTED, "Agent not connected")
            }
            BusError::Timeout => {
                ApiError::gateway_timeout(codes::ERR_AGENT_RELAY_TIMED_OUT, "Command timed out")
            }
            BusError::ReplyLost => {
                agent_transport_error(codes::ERR_AGENT_RELAY_REPLY_LOST, "Agent reply lost")
            }
            BusError::SubscribeFailed(e) => agent_transport_error(
                codes::ERR_AGENT_RELAY_SUBSCRIBE_FAILED,
                format!("NATS subscribe: {e}"),
            ),
            BusError::FlushFailed(e) => agent_transport_error(
                codes::ERR_AGENT_RELAY_FLUSH_FAILED,
                format!("NATS flush: {e}"),
            ),
            BusError::PublishFailed(e) | BusError::PayloadTooLarge(e) | BusError::Down(e) => {
                agent_transport_error(
                    codes::ERR_AGENT_RELAY_PUBLISH_FAILED,
                    format!("NATS publish: {e}"),
                )
            }
            BusError::NotWired(e) => agent_transport_error(
                codes::ERR_AGENT_RELAY_PUBLISH_FAILED,
                format!("NATS publish: {e}"),
            ),
        }
    }

    pub(super) fn parse_nats_command_reply(
        data: &[u8],
    ) -> Result<Json<CommandResultDto>, ApiError> {
        #[derive(serde::Deserialize)]
        struct R {
            success: bool,
            output: String,
            error: String,
            #[serde(default)]
            transport_error: Option<String>,
        }
        let r: R = serde_json::from_slice(data).map_err(|e| {
            agent_transport_error(
                0x00FF000D,
                format!(
                    "bad NATS result: invalid reply ({:?} error at line {} column {})",
                    e.classify(),
                    e.line(),
                    e.column()
                ),
            )
        })?;
        if let Some(word) = r.transport_error {
            let kind = from_wire(&word);
            let message = if kind == HubErrorKind::WaiterDropped {
                COMMAND_WAITER_DROPPED.to_string()
            } else if r.error.is_empty() {
                word
            } else {
                r.error
            };
            return Err(hub_error_answer(
                kind,
                message,
                codes::ERR_AGENT_RELAY_TIMED_OUT,
            ));
        }
        Ok(Json(CommandResultDto {
            success: r.success,
            output: if r.output.is_empty() {
                None
            } else {
                Some(r.output)
            },
            error: if r.error.is_empty() {
                None
            } else {
                Some(r.error)
            },
        }))
    }

    /// The reply of the ingress node before O5b (`command_reply_json`), over the reference words.
    pub(super) fn command_reply_json(
        result: Result<crate::proto::v1::CommandResult, String>,
    ) -> serde_json::Value {
        match result {
            Ok(r) => serde_json::json!({
                "success": r.success, "output": r.output, "error": r.error,
            }),
            Err(e) => serde_json::json!({
                "success": false, "output": "", "error": e,
                "transport_error": wire(HubErrorKind::classify(&e)),
            }),
        }
    }
}

/// xorshift64*: the same sequence for the same seed, on every machine.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

fn row(answer: &Result<Json<CommandResultDto>, ApiError>) -> String {
    match answer {
        Ok(Json(result)) => format!(
            "ok {} {:?} {:?}",
            result.success, result.output, result.error
        ),
        Err(error) => format!(
            "{} {:#010X} {:?} {:?}",
            error.status, error.code, error.message, error.retry_after
        ),
    }
}

fn error_row(error: &ApiError) -> String {
    row(&Err(ApiError {
        status: error.status,
        code: error.code,
        message: error.message.clone(),
        retry_after: error.retry_after,
    }))
}

const HUB_WORDS: &[&str] = &[
    "Agent not connected",
    "Command timed out",
    "Send to agent failed",
    "Command waiter dropped",
    "Agent not connected: it stopped reading its stream and the stream was dropped",
    "The agent stream that owns the tunnel has ended",
    "Tunnel frame too large: 5 bytes, at most 4",
    "",
];

const EDITS: &[fn(&str) -> String] = &[
    |t| t.to_string(),
    |t| format!("{t}."),
    |t| format!("{t} "),
    |t| format!(" {t}"),
    |t| format!("the {t}"),
    |t| format!("{t}: more"),
    |t| format!("{t} ({t})"),
    |t| t.to_lowercase(),
    |t| t.to_uppercase(),
    |t| t.replace(' ', "_"),
    |t| t.chars().take(t.len() / 2).collect(),
    |t| format!("{t}\n"),
    |t| format!("\u{fc}{t}"),
];

#[test]
fn every_hub_text_and_every_edit_of_it_is_answered_as_before() {
    for word in HUB_WORDS {
        for edit in EDITS {
            let text = edit(word);
            assert_eq!(
                error_row(&crate::hub_command_error(text.clone())),
                error_row(&reference::hub_command_error(text.clone())),
                "{text:?}"
            );
        }
    }
}

#[test]
fn every_bus_error_is_answered_as_before() {
    let texts = [
        "",
        "boom",
        "a: b",
        "NATS publish: nested",
        "\u{fc}ber \"q\"",
        &"x".repeat(5000),
    ];
    let mut errors = vec![
        BusError::NoResponders,
        BusError::Timeout,
        BusError::ReplyLost,
        BusError::NotConfigured,
        BusError::NotWired(NotWired {
            port: "event_bus",
            operation: "request",
        }),
    ];
    for text in texts {
        errors.push(BusError::SubscribeFailed(text.to_string()));
        errors.push(BusError::FlushFailed(text.to_string()));
        errors.push(BusError::PublishFailed(text.to_string()));
        errors.push(BusError::PayloadTooLarge(text.to_string()));
        errors.push(BusError::Down(text.to_string()));
    }
    for error in errors {
        assert_eq!(
            error_row(&crate::relay_error(&error)),
            error_row(&reference::relay_error(&error)),
            "{error:?}"
        );
    }
}

/// A random JSON value of any type, to put where a field of the reply is expected.
fn any_value(rng: &mut Rng) -> String {
    match rng.below(9) {
        0 => "null".into(),
        1 => "true".into(),
        2 => "false".into(),
        3 => "0".into(),
        4 => "-1.5".into(),
        5 => "[]".into(),
        6 => "{}".into(),
        7 => "\"\"".into(),
        _ => format!("\"{}\"", rng.pick(HUB_WORDS)),
    }
}

fn string_value(rng: &mut Rng) -> String {
    let words = [
        "",
        "out",
        "it failed",
        "Agent not connected",
        "Command waiter dropped",
        "caf\u{e9} \\\" \\n",
        "<b>x</b>",
    ];
    format!("\"{}\"", rng.pick(&words))
}

fn bool_value(rng: &mut Rng) -> &'static str {
    if rng.below(2) == 0 { "true" } else { "false" }
}

/// One reply body: a plausible one, a body with one field off, or a damaged one.
fn reply_body(rng: &mut Rng) -> Vec<u8> {
    let words = [
        "not_connected",
        "timeout",
        "send_failed",
        "waiter_dropped",
        "Timeout",
        "timeout ",
        "from_the_future",
        "",
        "null",
        "not-connected",
    ];
    let field = |rng: &mut Rng, name: &str, good: String| -> Option<String> {
        match rng.below(10) {
            0 => None,
            1 => Some(format!("\"{name}\":{}", any_value(rng))),
            _ => Some(format!("\"{name}\":{good}")),
        }
    };
    let mut parts = Vec::new();
    let success = bool_value(rng).to_string();
    let output = string_value(rng);
    let error = string_value(rng);
    parts.extend(field(rng, "success", success));
    parts.extend(field(rng, "output", output));
    parts.extend(field(rng, "error", error));
    match rng.below(4) {
        0 => {}
        1 => parts.push(format!("\"transport_error\":\"{}\"", rng.pick(&words))),
        2 => parts.push(format!("\"transport_error\":{}", any_value(rng))),
        _ => parts.push(format!("\"extra\":{}", any_value(rng))),
    }
    // the order of the keys does not matter to a JSON reader: shuffle
    for i in (1..parts.len()).rev() {
        parts.swap(i, rng.below(i + 1));
    }
    let mut body = format!("{{{}}}", parts.join(",")).into_bytes();
    match rng.below(8) {
        0 if !body.is_empty() => {
            let at = rng.below(body.len());
            body[at] = (rng.next() % 256) as u8;
        }
        1 if !body.is_empty() => {
            let at = rng.below(body.len());
            body.truncate(at);
        }
        2 => body.insert(0, b' '),
        _ => {}
    }
    body
}

#[test]
fn twenty_thousand_generated_replies_are_answered_as_before() {
    let mut rng = Rng(0x5EED_0F_05B);
    let mut transport = 0;
    let mut results = 0;
    let mut bad = 0;
    for n in 0..20_000 {
        let body = reply_body(&mut rng);
        let new = crate::parse_nats_command_reply(&body);
        let old = reference::parse_nats_command_reply(&body);
        assert_eq!(
            row(&new),
            row(&old),
            "reply {n} (seed 0x5EED0F05B): {:?}",
            String::from_utf8_lossy(&body)
        );
        match &new {
            Ok(_) => results += 1,
            Err(e) if e.code == 0x00FF000D => bad += 1,
            Err(_) => transport += 1,
        }
    }
    // (the generator reaches every branch: a test that compared only one kind of answer would prove less than it says)
    assert!(
        results > 2000 && transport > 1000 && bad > 1000,
        "{results} {transport} {bad}"
    );
}

#[test]
fn the_ingress_reply_is_the_json_it_was_before_for_every_hub_text_and_result() {
    for word in HUB_WORDS {
        for edit in EDITS {
            let text = edit(word);
            assert_eq!(
                crate::grpc_modes::command_reply_json(Err(text.clone())),
                reference::command_reply_json(Err(text.clone())),
                "{text:?}"
            );
        }
    }
    let mut rng = Rng(77);
    for _ in 0..500 {
        let result = crate::proto::v1::CommandResult {
            command_id: "id".into(),
            success: rng.below(2) == 0,
            output: rng.pick(&HUB_WORDS).to_string(),
            error: rng.pick(&HUB_WORDS).to_string(),
            exit_code: rng.below(5) as i32,
        };
        assert_eq!(
            crate::grpc_modes::command_reply_json(Ok(result.clone())),
            reference::command_reply_json(Ok(result))
        );
    }
}

#[test]
fn the_request_the_relay_writes_is_the_json_of_the_old_call_site() {
    let mut rng = Rng(4242);
    for _ in 0..500 {
        let params: HashMap<String, String> = (0..rng.below(4))
            .map(|i| {
                (
                    format!("k{i}{}", rng.pick(&["", "\u{fc}", " ", "\""])),
                    rng.pick(&HUB_WORDS).to_string(),
                )
            })
            .collect();
        let kind = (rng.next() % 200) as i32 - 20;
        // the old call site, verbatim (a `HashMap` serialises in its own order, so the comparison parses both)
        let old = serde_json::to_vec(&serde_json::json!({
            "command_type": kind,
            "params": params,
        }))
        .unwrap();
        let new = crate::agent_relay::wire::encode_request(&vezha_application::Command {
            kind,
            params: params.clone(),
        });
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&old).unwrap(),
            serde_json::from_slice::<serde_json::Value>(&new).unwrap()
        );
        if params.len() <= 1 {
            assert_eq!(&old[..], &new[..], "one key or none: byte for byte");
        }
    }
}
