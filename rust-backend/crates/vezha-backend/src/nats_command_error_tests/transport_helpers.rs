//! VEZHA-151 (BERSERK stage 2, group C): the two helpers that give a transport failure toward an
//! agent its answer, `agent_transport_error` and `hub_command_error`. Every route that reaches an
//! agent ends in one of them, so their status, code and text are what a caller sees; the routes
//! themselves are driven in the database tier (`http_characterization_streaming_tests::qa151`).

use crate::grpc_modes::{AGENT_STUCK_ERROR, COMMAND_WAITER_DROPPED};
use crate::{agent_transport_error, hub_command_error, unknown_outcome_reason};
use axum::http::StatusCode;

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
