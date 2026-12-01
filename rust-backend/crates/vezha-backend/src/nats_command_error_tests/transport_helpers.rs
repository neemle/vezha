//! VEZHA-151 (BERSERK stage 2, group C): the two helpers that give a transport failure toward an
//! agent its answer, `agent_transport_error` and `hub_command_error`. Every route that reaches an
//! agent ends in one of them, so their status, code and text are what a caller sees; the routes
//! themselves are driven in the database tier (`http_characterization_streaming_tests::qa151`).

use crate::grpc_modes::{
    AGENT_STUCK_ERROR, COMMAND_WAITER_DROPPED, HUB_COMMAND_TIMED_OUT, HUB_NOT_CONNECTED,
    HUB_SEND_FAILED, HubErrorKind, command_reply_json,
};
use crate::{
    agent_transport_error, hub_command_error, parse_nats_command_reply, unknown_outcome_reason,
};
use axum::http::StatusCode;

#[test]
fn the_hub_error_texts_are_read_through_the_shared_constants() {
    // `hub_command_error` matched the text with `contains`; it reads the hub's own constants now
    assert_eq!(
        HubErrorKind::classify(HUB_NOT_CONNECTED),
        HubErrorKind::NotConnected
    );
    assert_eq!(
        HubErrorKind::classify(AGENT_STUCK_ERROR),
        HubErrorKind::NotConnected
    );
    assert_eq!(
        HubErrorKind::classify(HUB_COMMAND_TIMED_OUT),
        HubErrorKind::TimedOut
    );
    assert_eq!(
        HubErrorKind::classify(HUB_SEND_FAILED),
        HubErrorKind::SendFailed
    );
    assert_eq!(
        HubErrorKind::classify(COMMAND_WAITER_DROPPED),
        HubErrorKind::WaiterDropped
    );
    assert_eq!(
        HubErrorKind::classify("something else"),
        HubErrorKind::Other
    );
    // a text that merely mentions a word is not the hub's error
    assert_eq!(
        HubErrorKind::classify("the disk timed out"),
        HubErrorKind::Other
    );
    assert_eq!(
        HubErrorKind::classify("is not connected"),
        HubErrorKind::Other
    );
    // the words of the wire round trip, an unknown word is `Other` (VEZHA-36 O5b: the words are the relay wire's, over the port's kinds)
    use crate::agent_relay::wire::{kind_of_word, transport_word};
    use vezha_application::GatewayErrorKind as Kind;
    for kind in [
        Kind::Offline,
        Kind::Timeout,
        Kind::SendFailed,
        Kind::WaiterDropped,
    ] {
        assert_eq!(kind_of_word(transport_word(kind)), kind);
    }
    assert_eq!(kind_of_word("from_the_future"), Kind::Other);
    assert_eq!(transport_word(Kind::Other), "send_failed");
}

#[test]
fn the_reply_of_the_ingress_handler_marks_only_hub_errors() {
    let ok = command_reply_json(Ok(crate::proto::v1::CommandResult {
        success: false,
        error: "the agent says no".into(),
        ..Default::default()
    }));
    assert_eq!(ok["success"], false);
    assert_eq!(ok["error"], "the agent says no");
    assert!(ok.get("transport_error").is_none(), "{ok}");
    for (said, word) in [
        (HUB_NOT_CONNECTED, "not_connected"),
        (AGENT_STUCK_ERROR, "not_connected"),
        (HUB_COMMAND_TIMED_OUT, "timeout"),
        (HUB_SEND_FAILED, "send_failed"),
        (COMMAND_WAITER_DROPPED, "waiter_dropped"),
    ] {
        let reply = command_reply_json(Err(said.to_string()));
        assert_eq!(reply["success"], false, "the old fields stay: {said}");
        assert_eq!(reply["output"], "");
        assert_eq!(reply["error"], said);
        assert_eq!(reply["transport_error"], word);
    }
}

#[test]
fn a_relayed_transport_error_is_the_answer_of_the_local_hub_error() {
    // (the word on the wire, the text, status, code, outcome of the VEZHA-211 audit)
    let cases = [
        (
            "not_connected",
            "Agent not connected",
            StatusCode::BAD_GATEWAY,
            0x000D0012,
            None,
        ),
        (
            "timeout",
            "Command timed out",
            StatusCode::GATEWAY_TIMEOUT,
            0x000D0015,
            Some("timeout"),
        ),
        (
            "send_failed",
            "Send to agent failed",
            StatusCode::BAD_GATEWAY,
            0x000D0008,
            None,
        ),
        (
            "waiter_dropped",
            COMMAND_WAITER_DROPPED,
            StatusCode::BAD_GATEWAY,
            0x000D0008,
            Some("reply_lost"),
        ),
        // a word of a newer ingress node is still a transport failure, never a command result
        (
            "from_the_future",
            "odd",
            StatusCode::BAD_GATEWAY,
            0x000D0008,
            None,
        ),
    ];
    for (word, text, status, code, reason) in cases {
        let body = serde_json::json!({
            "success": false, "output": "", "error": text, "transport_error": word,
        })
        .to_string();
        let Err(error) = parse_nats_command_reply(body.as_bytes()) else {
            panic!("{word}: a transport error is not a command result");
        };
        assert_eq!(error.status, status, "{word}");
        assert_eq!(error.code, code, "{word}");
        assert_eq!(error.message, text, "{word}");
        assert_eq!(unknown_outcome_reason(&error), reason, "{word}");
    }
    // the lost reply keeps the hub's text for the audit whatever the sender put in `error`
    let body = r#"{"success":false,"output":"","error":"","transport_error":"waiter_dropped"}"#;
    let Err(error) = parse_nats_command_reply(body.as_bytes()) else {
        panic!("a transport error");
    };
    assert_eq!(error.message, COMMAND_WAITER_DROPPED);
    assert_eq!(unknown_outcome_reason(&error), Some("reply_lost"));
    // an empty text falls back to the word
    let body = r#"{"success":false,"output":"","error":"","transport_error":"timeout"}"#;
    let Err(error) = parse_nats_command_reply(body.as_bytes()) else {
        panic!("a transport error");
    };
    assert_eq!(error.message, "timeout");
}

#[test]
fn a_reply_without_the_field_or_with_the_agents_own_failure_is_a_command_result() {
    let body = r#"{"success":false,"output":"","error":"Agent not connected"}"#;
    let Ok(axum::Json(result)) = parse_nats_command_reply(body.as_bytes()) else {
        panic!("an old ingress node's reply is a result");
    };
    assert!(!result.success);
    assert_eq!(result.error.as_deref(), Some("Agent not connected"));
    let body = r#"{"success":true,"output":"done","error":"","transport_error":null}"#;
    let Ok(axum::Json(result)) = parse_nats_command_reply(body.as_bytes()) else {
        panic!("a null field is no transport error");
    };
    assert_eq!(result.output.as_deref(), Some("done"));
}

#[test]
fn a_reply_that_is_no_command_result_is_a_502_not_a_500() {
    // the answer did not come back intact (VEZHA-151 fix batch: it was a 500)
    let Err(error) = parse_nats_command_reply(b"this is not an envelope") else {
        panic!("not a result");
    };
    assert_eq!(error.status, StatusCode::BAD_GATEWAY);
    assert_eq!(error.code, 0x00FF000D);
    assert!(
        error.message.starts_with("bad NATS result"),
        "{}",
        error.message
    );
    assert_eq!(unknown_outcome_reason(&error), Some("unparsable_reply"));
}

#[test]
fn agent_transport_error_is_a_502_with_the_code_and_text_of_the_call_site() {
    let error = agent_transport_error(0x000D000B, "NATS publish: boom");
    assert_eq!(error.status, StatusCode::BAD_GATEWAY);
    assert_eq!(error.code, 0x000D000B);
    assert_eq!(error.message, "NATS publish: boom");
    assert_eq!(error.retry_after, None);
    // an owned text and another code go through unchanged; never a 500 whatever the code
    let error = agent_transport_error(0x000D0009, String::from("NATS subscribe: closed"));
    assert_eq!(error.status, StatusCode::BAD_GATEWAY);
    assert_eq!(error.code, 0x000D0009);
    assert_eq!(error.message, "NATS subscribe: closed");
}

#[test]
fn hub_command_error_maps_each_hub_error_to_its_status_and_keeps_code_and_text() {
    // (what the hub said, status, code)
    let cases = [
        ("Agent not connected", StatusCode::BAD_GATEWAY, 0x000D0012),
        (AGENT_STUCK_ERROR, StatusCode::BAD_GATEWAY, 0x000D0012),
        ("Command timed out", StatusCode::GATEWAY_TIMEOUT, 0x000D0013),
        ("Send to agent failed", StatusCode::BAD_GATEWAY, 0x000D0008),
        (COMMAND_WAITER_DROPPED, StatusCode::BAD_GATEWAY, 0x000D0008),
        // a text the hub does not say today is still the transport 502, never a 500
        ("something else", StatusCode::BAD_GATEWAY, 0x000D0008),
    ];
    for (said, status, code) in cases {
        let error = hub_command_error(said.to_string());
        assert_eq!(error.status, status, "{said}");
        assert_eq!(error.code, code, "{said}");
        assert_eq!(error.message, said, "the text is the hub's, untouched");
        assert_eq!(error.retry_after, None, "{said}");
    }
}

#[test]
fn the_outcome_classifier_of_vezha_211_reads_the_same_codes_and_texts_after_the_alignment() {
    // 502 / 504 changed the status only: a waiter dropped is a lost reply, a timeout is a
    // timeout, and a send that failed (the command never left) is NOT recorded
    let reason = |said: &str| unknown_outcome_reason(&hub_command_error(said.to_string()));
    assert_eq!(reason(COMMAND_WAITER_DROPPED), Some("reply_lost"));
    assert_eq!(reason("Command timed out"), Some("timeout"));
    assert_eq!(reason("Send to agent failed"), None);
    assert_eq!(reason("Agent not connected"), None);
    // the relay's own failures: before the send nothing is recorded, after it the row is
    assert_eq!(
        unknown_outcome_reason(&agent_transport_error(0x000D0009, "NATS subscribe: x")),
        None
    );
    assert_eq!(
        unknown_outcome_reason(&agent_transport_error(0x000D000B, "NATS publish: x")),
        None
    );
    assert_eq!(
        unknown_outcome_reason(&agent_transport_error(0x000D0014, "Agent not connected")),
        Some("reply_lost")
    );
}
