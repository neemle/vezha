//! What the agent accepts from the backend before it talks to Docker (VEZHA-196).
//!
//! The container id of a command is a path segment of the Docker API URL
//! (`/containers/{id}/{action}`) and, for a docker exec session, an argument of the
//! `docker exec` command line. Neither place may take a free-form string: `web/json?x=` in a
//! URL reads the container's environment, `web/archive?path=/etc/hostname&x=` reads a file out
//! of it, `web/pause?x=` turns a restart into a pause, and an id that starts with `-` is an
//! option of the CLI. The rule is Docker's own charset for container ids and names; a 64-hex
//! id and a name both pass.
//!
//! The backend checks the same rule before it sends the command (`is_valid_container_id` in
//! `vezha-backend`, answer 400 / 0x00030027). The two crates share no code, so the rule is
//! written twice and both sides test the same table of cases (`CASES` below, `tests` in the
//! backend's `docker_input_tests.rs`): change one, change the other.

use std::fmt;

/// The longest container id or name the agent accepts.
pub const MAX_CONTAINER_ID_LEN: usize = 128;

/// The most log lines one read may ask for (the backend answers 400 above it). Ten times the
/// default of 1000: a read comes back as ONE command result over the gRPC stream, so it has to
/// stay bounded, and the UI never asks for more than the default.
pub const MAX_LOG_TAIL: u32 = 10_000;

/// A value the agent refuses to put into a Docker path or a command line. The text names the
/// kind of value, never the value (it is attacker-controlled and returned to the caller).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidDockerInput(&'static str);

impl fmt::Display for InvalidDockerInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for InvalidDockerInput {}

/// `^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`, checked byte by byte (no regex: nothing like a
/// `$` that also matches before a trailing newline).
pub fn is_valid_container_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_CONTAINER_ID_LEN
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// The id, or the refusal.
pub fn validate_container_id(id: &str) -> Result<&str, InvalidDockerInput> {
    if is_valid_container_id(id) {
        Ok(id)
    } else {
        Err(InvalidDockerInput(
            "refused: invalid container id (1 to 128 letters, digits, '_', '.' or '-', starting with a letter or digit)",
        ))
    }
}

/// The container actions the agent runs through the Docker API.
pub fn validate_container_action(action: &str) -> Result<&str, InvalidDockerInput> {
    match action {
        "start" | "stop" | "restart" => Ok(action),
        _ => Err(InvalidDockerInput(
            "refused: invalid container action (start, stop or restart)",
        )),
    }
}

/// The number of log lines to read: at most [`MAX_LOG_TAIL`].
pub fn validate_log_tail(tail: u32) -> Result<u32, InvalidDockerInput> {
    if tail <= MAX_LOG_TAIL {
        Ok(tail)
    } else {
        Err(InvalidDockerInput("refused: tail is above 10000 lines"))
    }
}

/// The argument list of `docker exec` (after the program name) that opens a shell in
/// `container_id`. The id is checked again here and sits behind `--`, so that an id that starts
/// with `-` could never be read as an option even if the check were bypassed.
pub fn docker_exec_args(container_id: &str) -> Result<Vec<String>, InvalidDockerInput> {
    let id = validate_container_id(container_id)?;
    Ok(["exec", "-it", "--", id, "/bin/sh"]
        .into_iter()
        .map(String::from)
        .collect())
}

/// The cases both crates test: `(what, value, valid)`. The values are what the handler sees
/// after the router has percent-decoded the path, so `a/b` is `a%2Fb` on the wire.
#[cfg(test)]
pub(crate) const CASES: &[(&str, &str, bool)] = &[
    // the Docker ids and names that must keep working
    ("a short hex id", "c0ffee0123", true),
    (
        "a 64-hex id",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        true,
    ),
    ("a name with ._-", "my-app_1.web", true),
    ("a compose name", "Stack-Web_1", true),
    ("one letter", "a", true),
    ("one digit", "0", true),
    ("a dot inside", "a.b", true),
    ("a dash at the end", "a-", true),
    // the three injections confirmed against a real dockerd
    ("inspect query (reads Env)", "web/json?x=", false),
    (
        "archive query (reads a file)",
        "web/archive?path=/etc/hostname&x=",
        false,
    ),
    ("pause query (restart becomes pause)", "web/pause?x=", false),
    ("kill through the path", "web/kill?signal=9&x=", false),
    // the rest of the table of the ticket
    ("empty", "", false),
    ("a leading dash option", "--privileged", false),
    ("a single dash", "-", false),
    ("a leading dash short option", "-it", false),
    ("a space and an option", "web --privileged $(id)", false),
    ("a space", "a b", false),
    ("a tab", "a\tb", false),
    ("a trailing newline", "web\n", false),
    ("a NUL inside", "a\0b", false),
    ("a NUL alone", "\0", false),
    ("unicode", "caf\u{e9}", false),
    ("a non-ASCII digit", "\u{661}", false),
    ("dot", ".", false),
    ("dot dot", "..", false),
    ("a leading dot", ".hidden", false),
    ("a leading underscore", "_x", false),
    ("dot dot slash", "../../etc", false),
    ("a slash", "a/b", false),
    ("a backslash", "a\\b", false),
    ("a question mark", "a?b", false),
    ("an ampersand", "a&b", false),
    ("a hash", "a#b", false),
    ("an equals sign", "a=b", false),
    ("a semicolon", "a;b", false),
    ("a plus", "a+b", false),
    ("a percent sign", "a%b", false),
    ("an encoded slash left in the text", "a%2Fb", false),
    ("an image tag", "web:latest", false),
    ("an at sign", "a@sha256", false),
    ("a quote", "a'b", false),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_container_id_rule_matches_the_shared_table() {
        for (what, value, valid) in CASES {
            assert_eq!(is_valid_container_id(value), *valid, "{what}: {value:?}");
            assert_eq!(
                validate_container_id(value).is_ok(),
                *valid,
                "{what}: {value:?}"
            );
        }
    }

    #[test]
    fn the_container_id_length_limit_is_128() {
        assert!(is_valid_container_id(&"a".repeat(128)));
        assert!(!is_valid_container_id(&"a".repeat(129)));
        assert!(!is_valid_container_id(&"a".repeat(10_000)));
    }

    #[test]
    fn a_refused_id_is_not_echoed_in_the_error() {
        let err = validate_container_id("web/json?x=SECRET").unwrap_err();
        let text = err.to_string();
        assert!(
            !text.contains("SECRET") && !text.contains("web/json"),
            "{text}"
        );
        assert!(text.starts_with("refused: invalid container id"), "{text}");
    }

    #[test]
    fn only_start_stop_and_restart_are_container_actions() {
        for ok in ["start", "stop", "restart"] {
            assert_eq!(validate_container_action(ok), Ok(ok));
        }
        for bad in [
            "",
            "kill",
            "pause",
            "json",
            "Restart",
            "start ",
            "start/../x",
            "restart?x=",
            "stop/",
            "/stop",
            "start\0",
        ] {
            assert!(validate_container_action(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_log_tail_is_capped_at_10000() {
        for ok in [0, 1, 1000, 10_000] {
            assert_eq!(validate_log_tail(ok), Ok(ok));
        }
        for bad in [10_001, 100_000, u32::MAX] {
            assert!(validate_log_tail(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_exec_argument_list_puts_the_id_behind_a_double_dash() {
        let args = docker_exec_args("my-app_1.web").unwrap();
        assert_eq!(args, ["exec", "-it", "--", "my-app_1.web", "/bin/sh"]);
        // everything before the `--` is ours; the id is the first argument after it
        let dash = args.iter().position(|a| a == "--").unwrap();
        assert_eq!(args[dash + 1], "my-app_1.web");
        assert!(args[..dash].iter().all(|a| a == "exec" || a == "-it"));
    }

    #[test]
    fn no_exec_argument_list_is_built_for_a_bad_id_and_none_starts_with_a_dash() {
        for (what, value, valid) in CASES {
            match docker_exec_args(value) {
                Ok(args) => {
                    assert!(*valid, "{what}: {value:?} got an argument list");
                    assert!(!args[3].starts_with('-'), "{what}: {args:?}");
                }
                Err(_) => assert!(!*valid, "{what}: {value:?} was refused"),
            }
        }
        for dash in ["-", "--", "-it", "--privileged", "-v/:/host", "--help"] {
            assert!(docker_exec_args(dash).is_err(), "{dash}");
        }
    }

    /// `CASES` is a sample: a rule that also let through one character nobody listed (`$`, `*`,
    /// `(`, `<`, `|` ...) would still pass it. This judges EVERY ASCII character, first and after
    /// a letter, and a few non-ASCII ones, against the charset spelled out here.
    #[test]
    fn every_ascii_character_is_judged_by_the_charset_not_only_the_characters_the_table_lists() {
        for byte in 0u8..=127 {
            let c = byte as char;
            let first = c.is_ascii_alphanumeric();
            let rest = first || matches!(c, '_' | '.' | '-');
            assert_eq!(
                is_valid_container_id(&format!("{c}")),
                first,
                "{byte:#04x} first"
            );
            assert_eq!(
                is_valid_container_id(&format!("a{c}")),
                rest,
                "{byte:#04x} last"
            );
            assert_eq!(
                is_valid_container_id(&format!("a{c}b")),
                rest,
                "{byte:#04x} inside"
            );
            // a refused id never becomes an exec argument list
            assert_eq!(
                docker_exec_args(&format!("a{c}b")).is_ok(),
                rest,
                "{byte:#04x} exec"
            );
        }
        for c in [
            '\u{80}',
            '\u{a0}',
            '\u{e9}',
            '\u{ff}',
            '\u{100}',
            '\u{661}',
            '\u{2215}',
            '\u{ff0f}',
            '\u{1f600}',
        ] {
            for value in [format!("{c}"), format!("a{c}"), format!("a{c}b")] {
                assert!(!is_valid_container_id(&value), "{value:?}");
            }
        }
    }
}
