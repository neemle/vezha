//! VEZHA-36 O5b: the ONE table of the agent gateway's answers, row by row (the 13 rows of `## VEZHA-36 O5a`, section 1.5, with the route where
//! the answer depends on it), and the property the VEZHA-211 classifier lives on: the text is the implementation's, untouched.

use axum::http::StatusCode;
use vezha_application::{GatewayError, GatewayErrorKind as Kind, NotWired, Route};

use super::gateway_error_answer;
use crate::codes;
use crate::unknown_outcome_reason;

fn answer(kind: Kind, route: Route, text: &str) -> (StatusCode, u64, String) {
    let error = gateway_error_answer(&GatewayError {
        kind,
        route,
        message: text.to_string(),
    });
    (error.status, error.code, error.message)
}

#[test]
fn every_row_of_the_table_answers_as_the_table_says() {
    let bad = StatusCode::BAD_GATEWAY;
    let timeout = StatusCode::GATEWAY_TIMEOUT;
    for (kind, route, status, code) in [
        (
            Kind::Offline,
            Route::Local,
            bad,
            codes::ERR_AGENT_HUB_NOT_CONNECTED,
        ),
        (
            Kind::Offline,
            Route::Relay,
            bad,
            codes::ERR_AGENT_HUB_NOT_CONNECTED,
        ),
        (
            Kind::NoResponders,
            Route::Relay,
            bad,
            codes::ERR_AGENT_NOT_CONNECTED,
        ),
        (
            Kind::NoResponders,
            Route::Unrouted,
            bad,
            codes::ERR_AGENT_NOT_CONNECTED,
        ),
        (
            Kind::Timeout,
            Route::Local,
            timeout,
            codes::ERR_AGENT_COMMAND_TIMED_OUT,
        ),
        (
            Kind::Timeout,
            Route::Relay,
            timeout,
            codes::ERR_AGENT_RELAY_TIMED_OUT,
        ),
        (
            Kind::SendFailed,
            Route::Local,
            bad,
            codes::ERR_AGENT_SEND_FAILED,
        ),
        (
            Kind::SendFailed,
            Route::Relay,
            bad,
            codes::ERR_AGENT_SEND_FAILED,
        ),
        (
            Kind::WaiterDropped,
            Route::Local,
            bad,
            codes::ERR_AGENT_SEND_FAILED,
        ),
        (
            Kind::WaiterDropped,
            Route::Relay,
            bad,
            codes::ERR_AGENT_SEND_FAILED,
        ),
        (
            Kind::ReplyLost,
            Route::Relay,
            bad,
            codes::ERR_AGENT_RELAY_REPLY_LOST,
        ),
        (
            Kind::RelaySubscribeFailed,
            Route::Relay,
            bad,
            codes::ERR_AGENT_RELAY_SUBSCRIBE_FAILED,
        ),
        (
            Kind::RelayFlushFailed,
            Route::Relay,
            bad,
            codes::ERR_AGENT_RELAY_FLUSH_FAILED,
        ),
        (
            Kind::RelayPublishFailed,
            Route::Relay,
            bad,
            codes::ERR_AGENT_RELAY_PUBLISH_FAILED,
        ),
        (Kind::BadReply, Route::Relay, bad, 0x00FF000D),
        (Kind::Other, Route::Local, bad, codes::ERR_AGENT_SEND_FAILED),
        (Kind::Other, Route::Relay, bad, codes::ERR_AGENT_SEND_FAILED),
    ] {
        let (got_status, got_code, text) = answer(kind, route, "the implementation's text");
        assert_eq!(
            (got_status, got_code),
            (status, code),
            "{kind:?} via {route:?}"
        );
        assert_eq!(text, "the implementation's text", "{kind:?} via {route:?}");
    }
}

#[test]
fn the_text_is_untouched_whatever_it_holds_and_the_classifier_reads_code_and_text() {
    for text in ["", "a", "<b>x</b>\n\0", &"x".repeat(70_000)] {
        for kind in [Kind::Offline, Kind::Timeout, Kind::SendFailed, Kind::Other] {
            assert_eq!(answer(kind, Route::Local, text).2, text);
        }
    }
    // the VEZHA-211 outcome classifier: the same code with another text is not "reply lost"
    let dropped = gateway_error_answer(&GatewayError {
        kind: Kind::WaiterDropped,
        route: Route::Local,
        message: "Command waiter dropped".into(),
    });
    assert_eq!(unknown_outcome_reason(&dropped), Some("reply_lost"));
    let never_left = gateway_error_answer(&GatewayError {
        kind: Kind::SendFailed,
        route: Route::Local,
        message: "Send to agent failed".into(),
    });
    assert_eq!(unknown_outcome_reason(&never_left), None);
    let timed_out = |route| {
        gateway_error_answer(&GatewayError {
            kind: Kind::Timeout,
            route,
            message: "Command timed out".into(),
        })
    };
    assert_eq!(
        unknown_outcome_reason(&timed_out(Route::Local)),
        Some("timeout")
    );
    assert_eq!(
        unknown_outcome_reason(&timed_out(Route::Relay)),
        Some("timeout")
    );
    let bad = gateway_error_answer(&GatewayError {
        kind: Kind::BadReply,
        route: Route::Relay,
        message: "bad NATS result".into(),
    });
    assert_eq!(unknown_outcome_reason(&bad), Some("unparsable_reply"));
}

#[test]
fn a_port_that_is_not_wired_answers_a_502_that_names_itself() {
    let error = gateway_error_answer(&GatewayError {
        kind: Kind::NotWired(NotWired {
            port: "agent_gateway",
            operation: "send_command",
        }),
        route: Route::Unrouted,
        message: String::new(),
    });
    assert_eq!(
        (error.status, error.code),
        (StatusCode::BAD_GATEWAY, codes::ERR_AGENT_SEND_FAILED)
    );
    assert_eq!(
        error.message,
        "port `agent_gateway` is not wired to an adapter (operation `send_command`)"
    );
}
