//! From the redis client's errors to the port's [`CacheError`] (VEZHA-36 O2).
//!
//! Every failure of a command is [`CacheError::Unavailable`]: today's three call sites treat an error and a timeout alike (the
//! telemetry read answers "no sample", the telemetry write logs and goes on, the nonce claim fails open or closed by the caller's
//! choice), so the port has one variant for "the cache did not do it". What this module decides is the TEXT, which is for a log
//! line and never for a caller (the port's doc): it is built from a FIXED vocabulary (the kind of failure, the server's error code
//! word), never from the client's own message. The client's message can carry the address (with a password in its userinfo), a key
//! or part of a reply (`invalid_type_error!` prints the whole value it could not convert): a telemetry sample or a secret must not
//! reach a log through an error.

use redis::RedisError;
use vezha_application::CacheError;

/// The text of a failed command: which kind of failure, in words this module owns.
pub(crate) fn describe(error: &RedisError) -> String {
    if error.is_timeout() {
        "the connection timed out".to_string()
    } else if error.is_connection_refusal() {
        "connection refused".to_string()
    } else if error.is_connection_dropped() {
        "connection dropped".to_string()
    } else if error.is_io_error() {
        "i/o error".to_string()
    } else if let Some(code) = error.code() {
        format!("the server answered with the error {}", code_word(code))
    } else {
        error.category().to_string()
    }
}

/// The error codes Redis defines (the first word of an error reply: `-ERR ...`, `-WRONGTYPE ...`). An ALLOW-LIST since VEZHA-36 O2b (B12 of
/// the acceptance list, F5 of `## VEZHA-36 O2 QA and TL review`): before, any upper-case token of at most 24 characters in the code position
/// was printed, so a peer that put a secret-shaped token there had it written to the log; now only a word of this list is.
pub(crate) const KNOWN_CODES: &[&str] = &[
    "ERR",
    "WRONGTYPE",
    "OOM",
    "BUSY",
    "BUSYKEY",
    "BUSYGROUP",
    "NOGROUP",
    "NOSCRIPT",
    "EXECABORT",
    "LOADING",
    "MASTERDOWN",
    "MISCONF",
    "NOREPLICAS",
    "READONLY",
    "NOAUTH",
    "WRONGPASS",
    "NOPERM",
    "NOPROTO",
    "NOTBUSY",
    "UNKILLABLE",
    "UNBLOCKED",
    "CLUSTERDOWN",
    "CROSSSLOT",
    "MOVED",
    "ASK",
    "TRYAGAIN",
    "NOMASTERLINK",
];

/// The error code of the server's answer as long as it is one Redis defines ([`KNOWN_CODES`]). Anything else, whatever its shape, is not
/// echoed: it says "of an unknown kind".
fn code_word(code: &str) -> &str {
    let word = code.split_whitespace().next().unwrap_or("");
    KNOWN_CODES
        .iter()
        .find(|known| **known == word)
        .copied()
        .unwrap_or("of an unknown kind")
}

/// A command the client could not carry out.
pub(crate) fn unavailable(error: &RedisError) -> CacheError {
    CacheError::Unavailable(describe(error))
}

/// A call on a cache that has no connection yet (its start-up attempt failed and the background task has not succeeded): no wait.
pub(crate) fn not_connected() -> CacheError {
    CacheError::Unavailable("not connected".to_string())
}

/// A command that did not answer within the adapter's bound.
pub(crate) fn timed_out() -> CacheError {
    CacheError::Unavailable("the command did not answer within its bound".to_string())
}
