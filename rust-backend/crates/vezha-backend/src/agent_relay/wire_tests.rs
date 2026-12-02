//! VEZHA-36 O5b: the relay wire's own table, over the port's kinds (the words moved here from `HubErrorKind`): every kind has a word, the
//! four a hub produces round trip, an unknown word is `Other`, the reply of an ingress node and the way a business node reads it are
//! each other's inverse, and the hub's text for a dropped waiter is this module's constant.

use vezha_application::{CommandReply, GatewayError, GatewayErrorKind as Kind, NotWired, Route};

use super::wire::*;

const EVERY_KIND: [Kind; 12] = [
    Kind::Offline,
    Kind::NoResponders,
    Kind::Timeout,
    Kind::SendFailed,
    Kind::ReplyLost,
    Kind::WaiterDropped,
    Kind::RelaySubscribeFailed,
    Kind::RelayFlushFailed,
    Kind::RelayPublishFailed,
    Kind::BadReply,
    Kind::Other,
    Kind::NotWired(NotWired {
        port: "agent_gateway",
        operation: "send_command",
    }),
];

#[test]
fn the_four_kinds_a_hub_produces_have_a_word_of_their_own_and_round_trip() {
    for (kind, word) in [
        (Kind::Offline, "not_connected"),
        (Kind::Timeout, "timeout"),
        (Kind::SendFailed, "send_failed"),
        (Kind::WaiterDropped, "waiter_dropped"),
    ] {
        assert_eq!(transport_word(kind), word);
        assert_eq!(kind_of_word(word), kind);
    }
}

#[test]
fn every_other_kind_travels_as_send_failed_and_an_unknown_word_is_other() {
    for kind in EVERY_KIND {
        let word = transport_word(kind);
        assert!(
            ["not_connected", "timeout", "send_failed", "waiter_dropped"].contains(&word),
            "{kind:?}: {word}"
        );
    }
    for kind in [
        Kind::NoResponders,
        Kind::ReplyLost,
        Kind::RelaySubscribeFailed,
        Kind::RelayFlushFailed,
        Kind::RelayPublishFailed,
        Kind::BadReply,
        Kind::Other,
    ] {
        assert_eq!(transport_word(kind), "send_failed", "{kind:?}");
    }
    for word in [
        "",
        "from_the_future",
        "Timeout",
        "timeout ",
        " timeout",
        "timeouts",
        "send-failed",
    ] {
        assert_eq!(kind_of_word(word), Kind::Other, "{word:?}");
    }
}

#[test]
fn the_ingress_reply_and_the_business_nodes_reading_of_it_are_each_others_inverse() {
    // the agent's own answer, empty fields included
    for reply in [
        CommandReply {
            success: true,
            output: "o".into(),
            error: String::new(),
        },
        CommandReply {
            success: false,
            output: String::new(),
            error: "it failed".into(),
        },
    ] {
        let body = encode_reply(&Ok(reply.clone())).to_string();
        assert_eq!(decode_reply(body.as_bytes()), Ok(reply));
    }
    // a failure of the hub: the kind and the text come back, with the relay route, for the four words
    for (kind, text) in [
        (Kind::Offline, "Agent not connected"),
        (Kind::Timeout, "Command timed out"),
        (Kind::SendFailed, "Send to agent failed"),
        (Kind::WaiterDropped, WAITER_DROPPED_TEXT),
    ] {
        let sent = GatewayError {
            kind,
            route: Route::Local,
            message: text.to_string(),
        };
        let body = encode_reply(&Err(sent.clone())).to_string();
        assert_eq!(
            decode_reply(body.as_bytes()),
            Err(GatewayError {
                route: Route::Relay,
                ..sent
            })
        );
    }
    // the old fields stay next to the new one: a business node of before reads the reply as it always did
    let body = encode_reply(&Err(GatewayError {
        kind: Kind::Offline,
        route: Route::Local,
        message: "Agent not connected".into(),
    }));
    assert_eq!(body["success"], false);
    assert_eq!(body["output"], "");
    assert_eq!(body["error"], "Agent not connected");
}

#[test]
fn the_hubs_text_for_a_dropped_waiter_is_the_text_the_wire_keeps() {
    assert_eq!(
        WAITER_DROPPED_TEXT,
        crate::grpc_modes::COMMAND_WAITER_DROPPED,
        "the relay keeps the HUB's text for the word `waiter_dropped`: the audit classifier reads it"
    );
}

#[test]
fn the_frame_limit_of_the_port_is_the_hubs_limit() {
    assert_eq!(
        vezha_application::TUNNEL_FRAME_MAX_BYTES,
        crate::grpc_modes::TUNNEL_FRAME_MAX_BYTES
    );
}

/// F-2 of the O5b QA, the wire's own cap: a reply over `REPLY_MAX_BYTES` (64 MiB, the most a NATS server can carry in one message) is a
/// `BadReply` with a fixed text that quotes no byte of it; one of exactly that size is read as any other (the bus's own `max_payload`, 1 MiB by
/// default, is what a deployment meets first).
#[test]
fn a_reply_over_the_wires_own_cap_is_a_bad_reply_with_a_fixed_text_and_one_at_the_cap_is_read() {
    let mut body = br#"{"success":true,"output":""#.to_vec();
    let tail = br#"","error":""}"#;
    body.resize(REPLY_MAX_BYTES - tail.len(), b'x');
    body.extend_from_slice(tail);
    assert_eq!(body.len(), REPLY_MAX_BYTES);
    let reply = decode_reply(&body).expect("a reply of exactly the cap is read");
    assert!(reply.success && reply.output.len() > 60 * 1024 * 1024);

    body.push(b' ');
    let err = decode_reply(&body).expect_err("a reply over the cap");
    assert_eq!((err.kind, err.route), (Kind::BadReply, Route::Relay));
    assert_eq!(
        err.message,
        format!(
            "bad NATS result: invalid reply (too large: {} bytes, at most {REPLY_MAX_BYTES})",
            REPLY_MAX_BYTES + 1
        )
    );
    assert!(
        !err.message.contains("xxxx"),
        "no byte of the body is quoted"
    );
}
