//! The classification table of `classify.rs`, one case per `async-nats` error kind the adapter uses.

use async_nats::client::{
    FlushError, FlushErrorKind, PublishError, PublishErrorKind, SubscribeError, SubscribeErrorKind,
};
use vezha_application::BusError;

use crate::classify::{
    flush_error, is_no_responders, publish_error, subscribe_error, unsubscribe_error,
};

#[test]
fn a_payload_over_the_servers_limit_is_payload_too_large_and_every_other_publish_failure_is_publish_failed()
 {
    let too_large = PublishError::with_source(
        PublishErrorKind::MaxPayloadExceeded,
        "Payload size limit of 1048576 exceeded by message size of 2097152",
    );
    assert_eq!(
        publish_error(&too_large),
        BusError::PayloadTooLarge(too_large.to_string())
    );
    assert!(too_large.to_string().contains("max payload size exceeded"));
    for kind in [PublishErrorKind::InvalidSubject, PublishErrorKind::Send] {
        let error = PublishError::new(kind);
        assert_eq!(
            publish_error(&error),
            BusError::PublishFailed(error.to_string()),
            "{kind:?}"
        );
    }
}

#[test]
fn every_subscribe_failure_is_subscribe_failed_with_the_clients_own_text() {
    for kind in [
        SubscribeErrorKind::InvalidSubject,
        SubscribeErrorKind::InvalidQueueName,
        SubscribeErrorKind::Other,
    ] {
        let error = SubscribeError::new(kind);
        assert_eq!(
            subscribe_error(&error),
            BusError::SubscribeFailed(error.to_string()),
            "{kind:?}"
        );
    }
}

#[test]
fn every_flush_failure_is_flush_failed_with_the_clients_own_text() {
    for kind in [FlushErrorKind::SendError, FlushErrorKind::FlushError] {
        let error = FlushError::new(kind);
        assert_eq!(
            flush_error(&error),
            BusError::FlushFailed(error.to_string()),
            "{kind:?}"
        );
    }
}

#[test]
fn a_failed_unsubscribe_means_the_bus_is_down() {
    // `async_nats::UnsubscribeError` has no public constructor (a closed command channel makes it); the function takes any
    // `Display`, which is all it reads
    let error = String::from("failed to send unsubscribe");
    assert_eq!(
        unsubscribe_error(&error),
        BusError::Down("failed to send unsubscribe".to_string())
    );
}

#[test]
fn only_a_503_with_no_payload_is_no_responders() {
    assert!(is_no_responders(Some(503), b""));
    assert!(
        !is_no_responders(Some(503), b"x"),
        "a 503 with a body is a message"
    );
    assert!(!is_no_responders(Some(408), b""));
    assert!(!is_no_responders(Some(200), b""));
    assert!(!is_no_responders(None, b""));
    // (VEZHA-36 O1b: the table of the backend's `berserk2_qa151_tests::no_responders_is_a_503_with_an_empty_payload_and_nothing_else`,
    // which tested the backend's own copy of this rule, moved here with the rule)
    assert!(!is_no_responders(Some(503), b"{\"success\":true}"));
    assert!(!is_no_responders(Some(503), b" "));
    for status in [100, 200, 404, 408, 409, 500, 502, 504] {
        assert!(!is_no_responders(Some(status), b""), "{status}");
    }
    assert!(!is_no_responders(None, b"{}"));
}
