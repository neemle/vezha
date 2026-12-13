//! VEZHA-35 PG2c-5 QA (plain tier, no server): the string the pool DIALS against odd operator URLs, judged by what the driver does with it
//! (a parse failure says "invalid connection string" before any network is touched; a string that parses ends in a refused connection).
//!
//! The first test is the shapes where the guard always kept the operator's string working. The shapes where it did NOT (a query that is
//! empty or ends in `&`: the guard appended `&key=value` after the `?` or the `&`, and the driver refuses an empty parameter) are QA finding
//! F-1 of `rust-backend/TESTING.md`, `## VEZHA-35 PG2c-5 QA`; its repro was printed there, not committed red, and is the second test here,
//! green since PG2c-6.
mod common;

use diesel_async::{AsyncConnection, AsyncPgConnection};
use vezha_adapter_postgres::{PgConfig, SocketGuard};

/// What `establish` says of a URL that points at a closed local port.
async fn what_the_driver_says(url: &str) -> String {
    match AsyncPgConnection::establish(url).await {
        Ok(_) => "connected".to_string(),
        Err(e) => e.to_string(),
    }
}

fn dial(raw: &str) -> String {
    PgConfig::new(raw, 1)
        .expect("a usable connection string")
        .with_socket_guard(SocketGuard::production())
        .dial_url()
        .expect("the dial string")
}

/// The shapes of an operator URL that the guard keeps working: the string the pool dials is refused by the driver exactly when the
/// operator's own string is (here: never).
#[tokio::test]
async fn qa_the_guard_keeps_the_url_shapes_that_work_working() {
    for raw in [
        "postgres://u:p@127.0.0.1:1/db",
        "postgres://u:p@127.0.0.1:1/db?sslmode=disable",
        "postgres://u:p@127.0.0.1:1/db?application_name=a%20b",
        "postgres://u:p@127.0.0.1:1",
        "postgres://u:p@127.0.0.1:1/",
        "postgres://u:p@[::1]:1/db",
    ] {
        let control = what_the_driver_says(raw).await;
        let guarded = what_the_driver_says(&dial(raw)).await;
        assert!(
            !control.contains("invalid connection string"),
            "premise: `{raw}` is a string the driver accepts: {control}"
        );
        assert!(
            !guarded.contains("invalid connection string"),
            "the string the pool dials for `{raw}` (`{}`) is refused by the driver: {guarded}",
            dial(raw)
        );
    }
}

/// F-1 of the PG2c-5 QA (fixed in PG2c-6; it was the QA's repro, red on f861c854 and never committed red): a query that is EMPTY
/// (`...db?`, a template `...?${params}` with nothing in it) or ends in `&` works as the operator wrote it, and the string the pool dials
/// with the guard (and, for the repositories' pools, with the server-side `options`: `dial_string` had the same fault) must work too: the
/// driver refuses an empty parameter (`invalid connection string`), so the guard must not append `?&key=...` or `&&key=...`.
/// The driver's verdict on the operator's own string is the control.
#[tokio::test]
async fn qa_f1_a_query_that_is_empty_or_ends_in_an_ampersand_still_dials() {
    for raw in [
        "postgres://u:p@127.0.0.1:1/db?",
        "postgres://u:p@127.0.0.1:1/db?sslmode=disable&",
        "postgres://u:p@127.0.0.1:1/db?application_name=a&",
        "postgresql://u:p@127.0.0.1:1/db?",
        "postgres://u:p@127.0.0.1:1/?",
    ] {
        let control = what_the_driver_says(raw).await;
        assert!(
            !control.contains("invalid connection string"),
            "premise: `{raw}` is a string the driver accepts: {control}"
        );
        let config = || PgConfig::new(raw, 1).expect("a usable connection string");
        let bounded = || {
            config()
                .with_statement_timeout(std::time::Duration::from_secs(15))
                .with_lock_timeout(std::time::Duration::from_secs(2))
        };
        for (what, url) in [
            (
                "the guard",
                config()
                    .with_socket_guard(SocketGuard::production())
                    .dial_url()
                    .expect("the dial string"),
            ),
            (
                "the server-side options",
                bounded().dial_string().expect("the dial string"),
            ),
            (
                "the options and the guard",
                bounded()
                    .with_socket_guard(SocketGuard::production())
                    .dial_url()
                    .expect("the dial string"),
            ),
        ] {
            let verdict = what_the_driver_says(&url).await;
            assert!(
                !verdict.contains("invalid connection string"),
                "{what}: the string the pool dials for `{raw}` (`{url}`) is refused by the driver: {verdict}"
            );
        }
    }
}
