//! The connection-string normaliser never echoes the value it rejects (VEZHA-253).
//!
//! `Password=ab;cd` splits at the `;` of the password, and the segment `cd` (a password fragment)
//! used to be printed by `invalid connection string segment: cd`; that error reaches the start-up
//! log (`service startup failed`). The error now names the POSITION of the segment and carries a
//! fixed text. No test here reads or writes the process environment or needs a database.
//!
//! Every assertion is on the EXACT text, which is stronger than "the fragment is absent": any
//! echo of any part of the input changes the text.

use super::*;
use tracing::Instrument;

/// Passwords that split at a `;` into fragments without `=`, with the characters that make quoting
/// and logging interesting: `=`, both quotes, a backslash, a space, unicode.
const SECRETS: &[&str] = &[
    "ab;cd",
    "pa;ss;word",
    "pa=ss;wo\"rd;it's",
    "p\u{e4}ssw\u{f6}rd;\u{65e5}\u{672c}\u{8a9e};\u{1f512}key",
    "x;back\\slash;'quoted'",
    "a b;c d",
];

/// The exact error for a rejected segment at 1-based position `n`.
fn rejected(n: usize) -> String {
    format!("invalid connection string: segment {n} has no `key=value` form")
}

/// `Host;Database;Username` and then the password: the password is the 4th segment, so the first
/// fragment of every secret above is the 5th.
fn with_password(secret: &str) -> String {
    format!("Host=db;Database=d;Username=u;Password={secret}")
}

#[test]
fn a_rejected_segment_is_reported_by_position_and_never_echoed() {
    for secret in SECRETS {
        let raw = with_password(secret);
        let error = normalize_pg_connection_string(&raw).expect_err(&raw);
        assert_eq!(error.to_string(), rejected(5), "{secret:?}");
        assert_eq!(format!("{error:#}"), rejected(5), "{secret:?}");
        // `{error:?}` is the message (plus a backtrace when RUST_BACKTRACE is set)
        assert!(format!("{error:?}").starts_with(&rejected(5)), "{secret:?}");
    }
}

#[test]
fn the_position_counts_every_segment_the_empty_ones_too() {
    for (raw, position) in [
        ("nokey", 1),
        ("Host=db;nokey", 2),
        ("Host=db;;nokey", 3),
        (" ; ;Host=db;;;Port=1; tail with spaces ", 7),
        ("Host=db;Password=a;b;Username=u", 3),
    ] {
        let error = normalize_pg_connection_string(raw).expect_err(raw);
        assert_eq!(error.to_string(), rejected(position), "{raw:?}");
    }
}

/// CRLF line endings and quoted or escaped semicolons do not change the rule: the normaliser
/// splits at every `;` (it has no quoting), a segment is trimmed (a `\r\n` around it is not part
/// of it), and the position is the one of the segment in that split.
#[test]
fn crlf_and_quoted_semicolons_are_counted_by_the_plain_split() {
    for (raw, position) in [
        ("Host=h;\r\nDatabase=d;\r\nbad\r\n", 3),
        ("Host=h;\r\n;\r\nbad", 3),
        ("Host=h;Database=d;Username=u;Password='a;b'", 5),
        ("Host=h;Database=d;Username=u;Password=\"a;b\"", 5),
        ("Host=h;Database=d;Username=u;Password=a\\;b", 5),
        // a line break inside a segment does not split it: `c` is the 5th segment
        ("Host=h;Database=d;Username=u;Password=a\r\nb;c", 5),
    ] {
        let error = normalize_pg_connection_string(raw).expect_err(raw);
        assert_eq!(error.to_string(), rejected(position), "{raw:?}");
    }
}

/// The error of the connect path (`connect_postgres_within`) is the normaliser's, with no context
/// that could add the string: its whole chain is the one fixed line. (The normaliser runs before
/// any connection is attempted, so no server is needed.)
#[tokio::test]
async fn the_connect_path_adds_nothing_to_the_rejection() {
    for secret in SECRETS {
        let raw = with_password(secret);
        let error = connect_postgres_within(&raw, "probe", StdDuration::from_millis(100))
            .await
            .expect_err(&raw);
        assert_eq!(format!("{error:#}"), rejected(5), "{secret:?}");
    }
}

/// The start-up log line (`error!(?err, "service startup failed")` in `main`) for such an error
/// holds the fixed text and nothing of the password.
#[tokio::test]
async fn the_start_up_log_line_holds_the_position_and_no_part_of_the_password() {
    let log = crate::enrolment_otp_tests::capture_warnings();
    for secret in SECRETS {
        let marker = Uuid::new_v4();
        let raw = with_password(secret);
        async {
            let err = normalize_pg_connection_string(&raw).expect_err("rejected");
            error!(?err, "service startup failed");
        }
        .instrument(tracing::error_span!("vezha253_probe", %marker))
        .await;
        let lines: Vec<String> = log
            .text()
            .lines()
            .filter(|line| line.contains(&marker.to_string()))
            .map(str::to_string)
            .collect();
        assert_eq!(lines.len(), 1, "one line: {lines:?}");
        let (_, after) = lines[0]
            .split_once("service startup failed")
            .expect("the message");
        assert!(
            after.starts_with(&format!(" err={}", rejected(5))),
            "the exact text after the message: {after:?}"
        );
        // everything before the message is the level, the span and the module path
        let (before, _) = lines[0].split_once("service startup failed").unwrap();
        assert!(
            before.starts_with("ERROR vezha253_probe{marker=")
                && before.ends_with("connection_string_tests: "),
            "{before:?}"
        );
    }
}

/// Valid strings parse exactly as before: the keys case-insensitive, the values trimmed, the
/// aliases (`user`, `dbname`), a password that holds `=`, quotes, a backslash and unicode quoted
/// and escaped for the driver; the URL spellings pass through untouched.
#[test]
fn valid_strings_parse_byte_identically() {
    let cases: &[(&str, &str)] = &[
        (
            "Host=db.internal;Port=6432;Database=vz;Username=app;Password=s3cret",
            "host='db.internal' port='6432' dbname='vz' user='app' password='s3cret' sslmode=disable",
        ),
        (
            " host = db ; DBNAME = vz ; user = app ;; ",
            "host='db' port='5432' dbname='vz' user='app' sslmode=disable",
        ),
        (
            "Host=db;Database=vz;Username=app;Password=p=w\"'\\\u{e4}\u{65e5}",
            "host='db' port='5432' dbname='vz' user='app' password='p=w\"\\'\\\\\u{e4}\u{65e5}' sslmode=disable",
        ),
        ("postgres://u:p;w@h:5432/d", "postgres://u:p;w@h:5432/d"),
        ("postgresql://h/d", "postgresql://h/d"),
    ];
    for (raw, expected) in cases {
        assert_eq!(
            normalize_pg_connection_string(raw).expect(raw),
            *expected,
            "{raw:?}"
        );
    }
}

/// The other errors of the normaliser name a KEY (a constant of the code), never a value.
#[test]
fn the_missing_value_errors_name_only_the_key() {
    let secret = "S3cr3t;Pw=\u{e4}";
    for (raw, expected) in [
        (
            format!("Database=d;Username=u;Password={secret}"),
            "missing host in connection string",
        ),
        (
            format!("Host=h;Username=u;Password={secret}"),
            "missing database in connection string",
        ),
        (
            format!("Host=h;Database=d;Password={secret}"),
            "missing username in connection string",
        ),
    ] {
        let error = normalize_pg_connection_string(&raw).expect_err(&raw);
        assert_eq!(error.to_string(), expected);
    }
}

/// The driver parses the normalised string itself, and its parse errors reach the same log line
/// as a context of `connect_postgres_within`. Measured against the real driver (tokio-postgres
/// 0.7.18, pinned by Cargo.lock) with a password in the string: every parse error names an OPTION
/// (`port`, `sslmode`, `host`) or a position, never a value, so the password is not in the chain.
/// The exact text is asserted: a driver that starts to echo a value changes it.
#[tokio::test]
async fn the_drivers_parse_errors_carry_the_option_name_and_never_the_password() {
    let option = |name: &str| {
        format!(
            "failed to connect to probe database: invalid connection string: invalid value for option `{name}`"
        )
    };
    let cases: Vec<(String, String)> = vec![
        // dotnet spelling: the normaliser quotes every value, the driver rejects the port
        (
            "Host=h;Database=d;Username=u;Port=notaport;Password=S3cr;3t=pw'x".to_string(),
            option("port"),
        ),
        (
            "Host=h;Database=d;Username=u;Port=999999;Password=S3cr3t".to_string(),
            option("port"),
        ),
        // URL spelling passes through the normaliser untouched
        (
            "postgres://u:S3cr3t@h:5432/d?sslmode=bogus".to_string(),
            option("sslmode"),
        ),
        ("postgres://u:S3cr3t@h:badport/d".to_string(), option("port")),
        ("postgres://u:S3cr3t@[::1/d".to_string(), option("host")),
        (
            "postgres://u:S3cr3t@h/d?connect_timeout=x".to_string(),
            option("connect_timeout"),
        ),
        (
            "postgres://u:S3cr3t@h/d?host=%ff".to_string(),
            "failed to connect to probe database: invalid connection string: invalid utf-8 sequence of 1 bytes from index 0"
                .to_string(),
        ),
        (
            "postgres://u:S3cr3t@h/d?x".to_string(),
            "failed to connect to probe database: invalid connection string: unterminated parameter"
                .to_string(),
        ),
    ];
    for (raw, expected) in cases {
        let error = connect_postgres_within(&raw, "probe", StdDuration::from_millis(300))
            .await
            .expect_err(&raw);
        let chain = format!("{error:#}");
        assert_eq!(chain, expected, "{raw:?}");
        assert!(!chain.contains("S3cr"), "{raw:?}: {chain}");
    }
}

/// The one word of the string the driver does echo: the NAME of an option of a `postgres://` URL
/// it does not know (`?name=..`). That is a word of the operator's URL query, never the userinfo
/// (the password sits before the `@` and is not parsed as an option), and the dotnet spelling
/// cannot reach it (the normaliser only ever hands the driver its own option names). Pinned so
/// that a change of this behaviour is a decision, not a surprise.
#[tokio::test]
async fn an_unknown_url_option_name_is_the_only_word_of_the_string_the_driver_names() {
    let raw = "postgres://u:S3cr3t;pw@h/d?sslmod=disable";
    let error = connect_postgres_within(raw, "probe", StdDuration::from_millis(300))
        .await
        .expect_err(raw);
    assert_eq!(
        format!("{error:#}"),
        "failed to connect to probe database: invalid connection string: unknown option `sslmod`"
    );
}
