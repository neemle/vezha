//! The text of a failed command: a fixed vocabulary, never the client's own message (no echo).

use std::io;

use redis::{ErrorKind, RedisError};
use vezha_application::CacheError;

use crate::classify::{describe, timed_out, unavailable};

const MARKER: &str = "SECRET-MARKER-9f3a";

fn io_error(kind: io::ErrorKind) -> RedisError {
    RedisError::from(io::Error::new(kind, MARKER))
}

/// The error the client builds from an error line of the server, as it does on the wire (`-CODE detail`).
fn server_error(line: &str) -> RedisError {
    redis::parse_redis_value(format!("{line}\r\n").as_bytes())
        .expect("a RESP error line")
        .extract_error()
        .expect_err("an error line is an error")
}

fn text(error: &CacheError) -> &str {
    match error {
        CacheError::Unavailable(text) => text,
        other => panic!("expected Unavailable, got {other:?}"),
    }
}

#[test]
fn an_io_failure_is_named_by_what_happened() {
    assert_eq!(
        describe(&io_error(io::ErrorKind::TimedOut)),
        "the connection timed out"
    );
    assert_eq!(
        describe(&io_error(io::ErrorKind::WouldBlock)),
        "the connection timed out"
    );
    assert_eq!(
        describe(&io_error(io::ErrorKind::ConnectionRefused)),
        "connection refused"
    );
    for dropped in [
        io::ErrorKind::BrokenPipe,
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::UnexpectedEof,
    ] {
        assert_eq!(describe(&io_error(dropped)), "connection dropped");
    }
    assert_eq!(
        describe(&io_error(io::ErrorKind::PermissionDenied)),
        "i/o error"
    );
}

#[test]
fn a_server_error_is_named_by_its_code_word_alone() {
    for (line, word) in [
        (
            format!("-WRONGTYPE Operation against a key holding the wrong kind of value {MARKER}"),
            "WRONGTYPE",
        ),
        (format!("-ERR syntax error {MARKER}"), "ERR"),
        (
            format!("-LOADING Redis is loading the dataset {MARKER}"),
            "LOADING",
        ),
        (
            format!("-READONLY You can't write against a read only replica {MARKER}"),
            "READONLY",
        ),
        (
            format!("-OOM command not allowed when used memory > 'maxmemory' {MARKER}"),
            "OOM",
        ),
        (
            format!("-NOAUTH Authentication required {MARKER}"),
            "NOAUTH",
        ),
        (
            format!("-MISCONF Redis is configured to save RDB snapshots {MARKER}"),
            "MISCONF",
        ),
    ] {
        let said = describe(&server_error(&line));
        assert_eq!(
            said,
            format!("the server answered with the error {word}"),
            "{line}"
        );
        assert!(!said.contains(MARKER));
    }
}

#[test]
fn every_code_redis_defines_is_named_and_nothing_else_of_the_reply_is() {
    // B12: the allow-list is the vocabulary; every word of it comes out as itself, with no part of the detail
    for code in crate::classify::KNOWN_CODES {
        let said = describe(&server_error(&format!("-{code} some detail {MARKER}")));
        assert_eq!(said, format!("the server answered with the error {code}"));
        assert!(!said.contains(MARKER));
    }
    // the list holds no duplicate and only upper-case words (a word that is not could never be matched by a reply's code position)
    let mut seen = std::collections::BTreeSet::new();
    for code in crate::classify::KNOWN_CODES {
        assert!(seen.insert(*code), "{code} twice");
        assert!(code.bytes().all(|b| b.is_ascii_uppercase()), "{code}");
    }
}

#[test]
fn a_code_that_is_not_a_code_word_says_nothing() {
    for odd in [
        format!("-lower case words {MARKER}"),
        format!("-ERR-DASH {MARKER}"),
        format!("-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 {MARKER}"),
        format!("-{MARKER} detail"),
        // B12: a token of the shape of a code (upper case, at most 24) that Redis does not define is not echoed either
        format!("-SKLIVEABC123DEF4567X {MARKER}"),
        format!("-ERRX {MARKER}"),
        format!("-WRONGTYPES {MARKER}"),
    ] {
        let said = describe(&server_error(&odd));
        assert_eq!(
            said, "the server answered with the error of an unknown kind",
            "{odd}"
        );
        assert!(!said.contains(MARKER));
    }
}

#[test]
fn a_reply_of_the_wrong_type_is_a_category_not_the_reply() {
    // the client's own message for this prints the value it could not convert
    let error = RedisError::from((
        ErrorKind::TypeError,
        "Response was of incompatible type",
        format!("(response was bulk-string('{MARKER}'))"),
    ));
    assert!(
        error.to_string().contains(MARKER),
        "the premise: the client echoes"
    );
    let said = describe(&error);
    assert_eq!(said, "type error");
    assert!(!said.contains(MARKER));
}

#[test]
fn the_text_never_carries_a_key_an_address_or_a_reply() {
    let errors = [
        io_error(io::ErrorKind::ConnectionRefused),
        io_error(io::ErrorKind::TimedOut),
        io_error(io::ErrorKind::Other),
        server_error(&format!("-ERR {MARKER}")),
        server_error(&format!("-WRONGTYPE {MARKER}")),
        RedisError::from((ErrorKind::TypeError, "t", MARKER.to_string())),
        RedisError::from((ErrorKind::ParseError, "p", MARKER.to_string())),
        RedisError::from((ErrorKind::AuthenticationFailed, "a", MARKER.to_string())),
        RedisError::from((ErrorKind::InvalidClientConfig, "c", MARKER.to_string())),
        RedisError::from((ErrorKind::ClientError, "c", MARKER.to_string())),
    ];
    for error in &errors {
        let said = describe(error);
        assert!(!said.contains(MARKER), "{said}");
        assert!(!said.is_empty());
        assert!(!text(&unavailable(error)).contains(MARKER));
    }
}

#[test]
fn every_failure_is_unavailable() {
    assert!(matches!(
        unavailable(&io_error(io::ErrorKind::BrokenPipe)),
        CacheError::Unavailable(_)
    ));
    let timeout = timed_out();
    assert!(matches!(timeout, CacheError::Unavailable(_)));
    assert_eq!(
        text(&timeout),
        "the command did not answer within its bound"
    );
}
