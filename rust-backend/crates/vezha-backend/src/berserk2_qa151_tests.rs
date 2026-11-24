//! BERSERK run 2, independent QA of VEZHA-151 / VEZHA-198 (rulebook 0.22): the gaps the mutants of the QA
//! found in the plain tier, and the wire-level compatibility matrix of the rolling upgrade.
//!
//! * `is_no_responders` is exactly "status 503 and an empty payload": a 503 that carries a payload, any other
//!   status and a message without a status are NOT "no responders" (it was only driven by the stub's own
//!   503, so a looser test of the status or of the payload stayed green).
//! * A `transport_error` word is compared exactly: a typo, another case, a prefix or a padded word is an
//!   unknown word (the transport 502 `0x000D0008`), never the timeout or the not-connected of the word it
//!   resembles; an unknown word, an empty one, one next to `success: true` and extra unknown fields are
//!   transport failures / ignored and never a panic.
//! * Rolling upgrade, both directions, at the wire: the reply of a NEW ingress node read by the parser of
//!   an OLD business node (a copy of its three-field struct) stays the domain failure it always was; the
//!   reply of an OLD ingress node (no field) read by the new parser is a command result.
//! * The text of a reply is carried as it is (a very large one, one with HTML), and the logs of every new
//!   transport path hold neither the reply nor its text.

use crate::grpc_modes::{COMMAND_WAITER_DROPPED, HubErrorKind, command_reply_json};
use crate::nats_stub::{NatsStub, message};
use crate::{execute_command_via_nats, is_no_responders, parse_nats_command_reply};
use axum::http::StatusCode;
use std::collections::HashMap;
use std::time::Duration;
use uuid::Uuid;

fn with_status(status: Option<u16>, payload: &[u8]) -> async_nats::Message {
    let mut msg = message("_INBOX.x", None, payload.to_vec());
    msg.status = status.map(|s| async_nats::StatusCode::from_u16(s).expect("a status"));
    msg
}

#[test]
fn no_responders_is_a_503_with_an_empty_payload_and_nothing_else() {
    assert!(is_no_responders(&with_status(Some(503), b"")));
    // a 503 that carries a payload is somebody's answer, not the server's status
    assert!(!is_no_responders(&with_status(
        Some(503),
        b"{\"success\":true}"
    )));
    assert!(!is_no_responders(&with_status(Some(503), b" ")));
    // other statuses of the server (no body) are not "no responders"
    for status in [100, 200, 404, 408, 409, 500, 502, 504] {
        assert!(
            !is_no_responders(&with_status(Some(status), b"")),
            "{status}"
        );
    }
    // an ordinary reply with an empty payload has no status
    assert!(!is_no_responders(&with_status(None, b"")));
    assert!(!is_no_responders(&with_status(None, b"{}")));
}

#[tokio::test]
async fn a_plain_reply_is_read_as_a_result_through_the_whole_call() {
    // through the whole call over a scripted reply: the stub answers with a plain payload, the
    // status paths are the unit cell above; here the plain payload of a transport reply on a
    // stub that ALSO announces no responders for the others is still read as the reply
    let stub = NatsStub::start().await;
    stub.respond("vezha.cmd.", |_| {
        Some(br#"{"success":true,"output":"fine","error":""}"#.to_vec())
    });
    let nats = async_nats::connect(stub.url()).await.expect("connect");
    let axum::Json(result) = tokio::time::timeout(
        Duration::from_secs(10),
        execute_command_via_nats(&nats, Uuid::new_v4(), 14, HashMap::new()),
    )
    .await
    .expect("prompt")
    .expect("a result");
    assert!(result.success);
    assert_eq!(result.output.as_deref(), Some("fine"));
}

fn transport(word: &str, success: bool, error: &str) -> Vec<u8> {
    serde_json::json!({
        "success": success, "output": "", "error": error, "transport_error": word,
    })
    .to_string()
    .into_bytes()
}

#[test]
fn a_typo_of_a_transport_word_is_an_unknown_word_not_the_word_it_resembles() {
    for word in [
        "Timeout",
        "TIMEOUT",
        "timeout ",
        " timeout",
        "timeouts",
        "time_out",
        "timeout\n",
        "Not_Connected",
        "not-connected",
        "not_connected ",
        "send_fail",
        "Send_Failed",
        "waiter_drop",
        "Waiter_Dropped",
        "",
        "null",
    ] {
        let Err(error) = parse_nats_command_reply(&transport(word, false, "hub text")) else {
            panic!("{word:?}: a transport_error is never a result");
        };
        assert_eq!(error.status, StatusCode::BAD_GATEWAY, "{word:?}");
        assert_eq!(error.code, 0x000D0008, "{word:?}: an unknown word");
        assert_eq!(error.message, "hub text", "{word:?}");
        assert_eq!(crate::unknown_outcome_reason(&error), None, "{word:?}");
    }
    // an unknown word with no text: the text is the word itself (a fixed fallback, never empty)
    let Err(error) = parse_nats_command_reply(&transport("from_the_future", false, "")) else {
        panic!("a transport failure");
    };
    assert_eq!(error.message, "from_the_future");
}

#[test]
fn the_word_decides_not_the_success_flag_and_extra_fields_are_ignored() {
    // a word next to `success: true` is still a transport failure (the sender said so); it must
    // not become a successful result
    for (word, status, code) in [
        ("not_connected", StatusCode::BAD_GATEWAY, 0x000D0012),
        ("timeout", StatusCode::GATEWAY_TIMEOUT, 0x000D0015),
        ("send_failed", StatusCode::BAD_GATEWAY, 0x000D0008),
        ("waiter_dropped", StatusCode::BAD_GATEWAY, 0x000D0008),
        ("a_future_word", StatusCode::BAD_GATEWAY, 0x000D0008),
    ] {
        let Err(error) = parse_nats_command_reply(&transport(word, true, "text")) else {
            panic!("{word}: success true does not make a transport error a result");
        };
        assert_eq!(error.status, status, "{word}");
        assert_eq!(error.code, code, "{word}");
    }
    // unknown extra fields of a newer ingress node (of any JSON type) change nothing
    let body = br#"{"success":false,"output":"","error":"e","transport_error":"timeout",
        "node":"ingress-7","attempt":3,"trace":{"a":[1,2,3]},"flags":null}"#;
    let Err(error) = parse_nats_command_reply(body) else {
        panic!("a transport failure");
    };
    assert_eq!(error.code, 0x000D0015);
    let body = br#"{"success":true,"output":"o","error":"","node":"x","extra":[1]}"#;
    let Ok(axum::Json(result)) = parse_nats_command_reply(body) else {
        panic!("a result");
    };
    assert!(result.success);
    assert_eq!(result.output.as_deref(), Some("o"));
    // a missing field of the three is a bad envelope (the audit reads it as an unparsable reply)
    let Err(error) = parse_nats_command_reply(br#"{"success":false,"transport_error":"timeout"}"#)
    else {
        panic!("a bad envelope");
    };
    assert_eq!(error.code, 0x00FF000D);
    assert_eq!(error.status, StatusCode::BAD_GATEWAY);
    // the field as another type than a string or null is a bad envelope, never a panic
    for field in ["1", "true", "[]", "{}"] {
        let body =
            format!(r#"{{"success":false,"output":"","error":"","transport_error":{field}}}"#);
        let Err(error) = parse_nats_command_reply(body.as_bytes()) else {
            panic!("{field}: not a result");
        };
        assert_eq!(error.code, 0x00FF000D, "{field}");
    }
}

/// The parser of the business node of the version BEFORE the `transport_error` field (VEZHA-151 fix
/// batch): a copy of its three-field reply struct and of its mapping.
fn old_business_node(data: &[u8]) -> Result<(bool, String, String), String> {
    #[derive(serde::Deserialize)]
    struct Old {
        success: bool,
        output: String,
        error: String,
    }
    let r: Old = serde_json::from_slice(data).map_err(|e| e.to_string())?;
    Ok((r.success, r.output, r.error))
}

#[test]
fn rolling_upgrade_a_new_ingress_reply_read_by_an_old_business_node_is_the_domain_failure_it_was() {
    for said in [
        crate::grpc_modes::HUB_NOT_CONNECTED,
        crate::grpc_modes::AGENT_STUCK_ERROR,
        crate::grpc_modes::HUB_COMMAND_TIMED_OUT,
        crate::grpc_modes::HUB_SEND_FAILED,
        COMMAND_WAITER_DROPPED,
        "something the hub may say tomorrow",
    ] {
        let body = command_reply_json(Err(said.to_string())).to_string();
        let (success, output, error) =
            old_business_node(body.as_bytes()).expect("the old parser reads the new reply");
        assert!(!success, "{said}");
        assert_eq!(output, "");
        assert_eq!(error, said, "the text is the hub's, as before");
    }
    // the agent's own answer is the same bytes as before the field (no new key at all)
    let body = command_reply_json(Ok(crate::proto::v1::CommandResult {
        success: true,
        output: "out".into(),
        error: String::new(),
        ..Default::default()
    }));
    assert_eq!(
        body.as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>()
            .len(),
        3,
        "{body}"
    );
    let (success, output, _) = old_business_node(body.to_string().as_bytes()).unwrap();
    assert!(success);
    assert_eq!(output, "out");
}

#[test]
fn rolling_upgrade_an_old_ingress_reply_read_by_the_new_business_node_is_a_command_result() {
    // an old ingress node says "Agent not connected" etc. as `success: false` with no field
    for said in [
        crate::grpc_modes::HUB_NOT_CONNECTED,
        crate::grpc_modes::HUB_COMMAND_TIMED_OUT,
        crate::grpc_modes::HUB_SEND_FAILED,
        COMMAND_WAITER_DROPPED,
    ] {
        let body = serde_json::json!({"success": false, "output": "", "error": said}).to_string();
        let Ok(axum::Json(result)) = parse_nats_command_reply(body.as_bytes()) else {
            panic!("{said}: an old ingress reply is a result, not a transport failure");
        };
        assert!(!result.success, "{said}");
        assert_eq!(result.error.as_deref(), Some(said));
    }
}

#[test]
fn a_very_large_error_text_and_html_in_the_text_pass_through_untouched_and_never_panic() {
    // the text of a relayed transport error is the ingress node's: carried as written (the NATS
    // limit bounds it at 1 MiB), JSON-encoded on the way out, never interpreted
    let hostile = "<script>alert(1)</script><img src=x onerror=alert(2)> & \"q\" 'a'";
    let Err(error) = parse_nats_command_reply(&transport("send_failed", false, hostile)) else {
        panic!("a transport failure");
    };
    assert_eq!(error.message, hostile);
    let big = "A".repeat(900_000);
    let Err(error) = parse_nats_command_reply(&transport("timeout", false, &big)) else {
        panic!("a transport failure");
    };
    assert_eq!(error.message.len(), 900_000);
    assert_eq!(error.status, StatusCode::GATEWAY_TIMEOUT);
    // the same text as an agent's own failure is a result with the text intact
    let body = serde_json::json!({"success": false, "output": "", "error": hostile}).to_string();
    let Ok(axum::Json(result)) = parse_nats_command_reply(body.as_bytes()) else {
        panic!("a result");
    };
    assert_eq!(result.error.as_deref(), Some(hostile));
    // the wire word of a text a hub could say is fixed, whatever the text holds
    assert_eq!(HubErrorKind::classify(hostile), HubErrorKind::Other);
    assert_eq!(
        command_reply_json(Err(hostile.to_string()))["transport_error"],
        "send_failed"
    );
}

#[test]
fn the_text_the_hub_error_kinds_read_is_matched_exactly() {
    // a text that merely STARTS WITH or CONTAINS the timeout / send / dropped text is not it
    for text in [
        "Command timed out after 30s",
        "the Command timed out",
        "Send to agent failed: broken pipe",
        "Command waiter dropped!",
        "command timed out",
        "agent not connected",
        "",
    ] {
        assert_eq!(
            HubErrorKind::classify(text),
            HubErrorKind::Other,
            "{text:?}"
        );
    }
    // "not connected" is a PREFIX match on purpose (the stuck-agent text starts with it)
    assert_eq!(
        HubErrorKind::classify(crate::grpc_modes::AGENT_STUCK_ERROR),
        HubErrorKind::NotConnected
    );
    // a word is compared exactly
    assert_eq!(HubErrorKind::from_wire("timeout "), HubErrorKind::Other);
    assert_eq!(HubErrorKind::from_wire("Timeout"), HubErrorKind::Other);
    assert_eq!(HubErrorKind::from_wire("timeouts"), HubErrorKind::Other);
    assert_eq!(HubErrorKind::Other.wire(), "send_failed");
    assert_eq!(HubErrorKind::WaiterDropped.wire(), "waiter_dropped");
}

/// A bad envelope must not echo the reply back in the answer or in the logs: the text of a serde type
/// error quotes the offending VALUE of the reply (`invalid type: string "..."`).
#[tokio::test]
async fn the_logs_and_the_answer_of_the_new_transport_paths_hold_no_reply_content() {
    use crate::auth_db_outage_tests::LogBuffer;
    let marker = "SECRETMARKER-7f3a9c";
    let buffer = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let replies: Vec<Vec<u8>> = vec![
        // a transport reply carrying the marker as its text
        transport("send_failed", false, marker),
        transport("from_the_future", false, marker),
        // a domain failure with the marker
        serde_json::json!({"success": false, "output": marker, "error": marker})
            .to_string()
            .into_bytes(),
        // a bad envelope whose value is the marker
        format!(r#"{{"success":"{marker}","output":"","error":""}}"#).into_bytes(),
        format!("not json {marker}").into_bytes(),
    ];
    let mut answers = Vec::new();
    for reply in replies {
        let stub = NatsStub::start().await;
        let nats = async_nats::connect(stub.url()).await.expect("connect");
        stub.respond("vezha.cmd.", move |_| Some(reply.clone()));
        let outcome = tokio::time::timeout(
            Duration::from_secs(10),
            execute_command_via_nats(&nats, Uuid::new_v4(), 14, HashMap::new()),
        )
        .await
        .expect("prompt");
        answers.push(match outcome {
            Ok(axum::Json(result)) => {
                format!("{} {:?} {:?}", result.success, result.output, result.error)
            }
            Err(error) => format!("{} {}", error.code, error.message),
        });
    }
    let logs = buffer.text();
    assert!(
        !logs.contains(marker),
        "a reply's content reached the logs: {logs}"
    );
    // the two envelopes that are not results answer the fixed text with no value of the reply
    for answer in &answers[3..] {
        assert!(
            answer.contains("bad NATS result"),
            "a bad envelope is the 0x00FF000D answer: {answer}"
        );
        assert!(
            !answer.contains(marker),
            "the answer of a bad envelope echoes the reply's value: {answer}"
        );
    }
}
