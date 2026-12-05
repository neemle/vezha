//! VEZHA-35 PG2c-5 QA (plain tier, no server): the string the pool DIALS against odd operator URLs, judged by what the driver does with it
//! (a parse failure says "invalid connection string" before any network is touched; a string that parses ends in a refused connection).
//!
//! The shapes below are the ones where the guard keeps the operator's string working. The shapes where it does NOT (a query that is empty
//! or ends in `&`: the guard appends `&key=value` after the `?` or the `&`, and the driver refuses an empty parameter) are QA finding F-1
//! of `rust-backend/TESTING.md`, `## VEZHA-35 PG2c-5 QA`; their repro is printed there, not committed red.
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
