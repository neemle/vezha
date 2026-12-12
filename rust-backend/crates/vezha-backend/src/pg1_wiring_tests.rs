//! VEZHA-35 PG1: how the favourites repository is wired into the backend (plain tier: no database).
//!
//! * the composition root builds the adapter's pool from the business connection string, with the in-tree bounds, at most
//!   `REPOSITORY_POOL_MAX_SIZE` connections and never more than the in-tree pool;
//! * QA F2: a connection string that asks for TLS (the .NET form `SSL Mode=Require`, `Encrypt=true`, ...) is REFUSED at the start,
//!   by the in-tree normaliser (which serves every pool) and by the adapter's configuration, naming the key and never the value;
//! * the state's `ports.favorites` is the adapter, not the placeholder: a call on a state whose pool never connects fails with the
//!   pool's refusal (a typed `Unavailable` with the cause), not with `NotWired`;
//! * `repo_api_error`: the one place a failure of a persistence port becomes an HTTP answer.

use axum::http::StatusCode;
use vezha_application::RepoError;

use crate::bootstrap::config::{
    REPOSITORY_POOL_MAX_SIZE, normalize_pg_connection_string, repository_pool_config,
};
use crate::http::support::repo_api_error;

const PASSWORD: &str = "S3cr3tPw";

fn dotnet(extra: &str) -> String {
    format!("Host=db;Database=vz;Username=app;Password={PASSWORD};{extra}")
}

/// F2, the in-tree normaliser: a requirement of TLS is refused (it used to be dropped and the string said `sslmode=disable`).
#[test]
fn the_dotnet_form_that_asks_for_tls_is_refused_and_one_that_does_not_is_not() {
    for asks in [
        "SSL Mode=Require",
        "SslMode=VerifyCA",
        "ssl mode=verify-full",
        "Encrypt=true",
        "Encrypt=Yes",
        "SSL Certificate=/etc/c.crt",
    ] {
        let error = normalize_pg_connection_string(&dotnet(asks)).expect_err(asks);
        let shown = format!("{error:#}");
        assert!(shown.contains("TLS"), "{asks}: {shown}");
        assert!(
            !shown.contains(PASSWORD),
            "{asks}: the password is in the error: {shown}"
        );
        let value = asks.split_once('=').unwrap().1;
        assert!(
            !shown.contains(value) || value.len() <= 3,
            "{asks}: the value is in the error: {shown}"
        );
    }
    for quiet in [
        "SSL Mode=Disable",
        "SslMode=Prefer",
        "Encrypt=false",
        "Trust Server Certificate=true",
    ] {
        let got = normalize_pg_connection_string(&dotnet(quiet)).expect(quiet);
        assert!(got.ends_with("sslmode=disable"), "{quiet}: {got}");
    }
    // the URL form of the in-tree normaliser is not touched (the driver judges it, as before)
    assert_eq!(
        normalize_pg_connection_string("postgres://u@h/d?sslmode=require").unwrap(),
        "postgres://u@h/d?sslmode=require"
    );
}

#[test]
fn the_repository_pool_is_built_from_the_business_string_and_refuses_what_it_cannot_honour() {
    // a string that asks for TLS stops the start, with the key named and nothing else of the string
    for raw in [
        dotnet("SSL Mode=Require"),
        "postgres://u:S3cr3tPw@h/d?sslmode=verify-full".to_string(),
    ] {
        let error = repository_pool_config(&raw, 10).expect_err(&raw);
        let shown = format!("{error:#}");
        assert!(shown.contains("TLS"), "{shown}");
        assert!(!shown.contains(PASSWORD), "{shown}");
        assert!(
            !shown.contains("verify-full") && !shown.contains("Require"),
            "{shown}"
        );
    }
    // the size: the in-tree pool's, at most REPOSITORY_POOL_MAX_SIZE
    // (PG2c-1b: eight, it was four; VEZHA-35 PG2c-4: six, the account standing has two of the eight)
    assert_eq!(REPOSITORY_POOL_MAX_SIZE, 6, "PG2c-4: six (it was eight)");
    for (business, expected) in [(10, 6), (8, 6), (4, 4), (3, 3), (1, 1), (0, 1), (70, 6)] {
        let config = repository_pool_config("postgres://u@h/d", business).unwrap();
        assert_eq!(config.max_size, expected, "business pool of {business}");
    }
    // the bounds are the in-tree ones (PG0b section 4): the adapter's defaults
    let config = repository_pool_config(&dotnet("SSL Mode=Disable"), 10).unwrap();
    assert!(format!("{config:?}").contains("<redacted>"));
    assert!(!format!("{config:?}").contains(PASSWORD));
}

/// F-2 (PG1 QA, closed at the PG1 integration): the repository pool is built WITHOUT dialling (no runtime, no server: a port nothing
/// listens on is not an error of the construction), and the TLS refusal (F2) is still a refusal of the construction, naming the key.
/// What the pool holds on the server after the start and after a call is counted in `app_config_tests.rs`
/// (`the_repository_pool_holds_no_connection_of_its_own_until_a_favourites_call_uses_it`, database tier).
#[test]
fn the_repository_pool_is_built_without_dialling_and_still_refuses_tls_at_construction() {
    let started = std::time::Instant::now();
    assert!(
        crate::bootstrap::config::open_pg_adapters("postgres://nobody@127.0.0.1:1/none", 10)
            .is_ok()
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
    for raw in [dotnet("SSL Mode=Require"), dotnet("SSL=true")] {
        let shown = crate::bootstrap::config::open_pg_adapters(&raw, 10)
            .err()
            .map(|e| format!("{e:#}"))
            .expect("refused at the construction");
        assert!(shown.contains("TLS"), "{shown}");
        assert!(!shown.contains(PASSWORD), "{shown}");
    }
}

/// A state whose pool never connects: the favourites port of the state is the ADAPTER (a typed refusal of the pool, with the
/// cause), not the placeholder (`NotWired`), and building the state did not dial.
#[tokio::test]
async fn the_state_carries_the_adapter_for_the_favourites_port() {
    let app = crate::http_harness::TestApp::unconnected().await;
    let started = std::time::Instant::now();
    let error = app
        .state
        .ports
        .favorites
        .list(uuid::Uuid::nil())
        .await
        .expect_err("nothing listens");
    match &error {
        RepoError::Unavailable(why) => {
            assert!(
                why.contains("connect"),
                "the refusal names what failed: {why}"
            );
        }
        other => panic!("the adapter's refusal, not {other:?}"),
    }
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "a refused connect is quick: {:?}",
        started.elapsed()
    );
    // the cache is wired since VEZHA-36 O2b (this state has no `REDIS_CONNECTION`, so it is the DISABLED cache: `NotConfigured`, not the
    // placeholder's `NotWired`: the composition root did build it); the ports no slice has wired yet are still the placeholders
    assert!(matches!(
        app.state
            .ports
            .cache
            .latest_telemetry(uuid::Uuid::nil())
            .await,
        Err(vezha_application::CacheError::NotConfigured)
    ));
}

/// VEZHA-35 PG2a: the cluster directory of the state is the adapter too (a typed refusal of the pool with the cause, not `NotWired`),
/// and (PG2c-1, the bulkhead) it is on the pool of the ACCESS port and NOT on the favourites': one failed connect is told to the caller
/// of the access port as well (the held-off pool answers both), while the favourites have a pool of their own, which dials for itself
/// and says that ITS connect failed. At PG2a / PG2b this test asserted that the favourites were held off too (one pool).
#[tokio::test]
async fn the_state_carries_the_adapter_for_the_cluster_directory_on_the_pool_of_the_access_port_and_not_the_favourites()
 {
    let app = crate::http_harness::TestApp::unconnected().await;
    let error = app
        .state
        .ports
        .clusters
        .owner(uuid::Uuid::nil())
        .await
        .expect_err("nothing listens");
    match &error {
        RepoError::Unavailable(why) => assert!(why.contains("connect"), "{why}"),
        other => panic!("the adapter's refusal, not {other:?}"),
    }
    // the access port shares the pool: it was held off by the failed connect of the call above (3 s), and says so to this caller too
    // without dialling
    let shared = app
        .state
        .ports
        .cluster_access
        .owner(uuid::Uuid::nil())
        .await
        .expect_err("nothing listens");
    match &shared {
        RepoError::Unavailable(why) => assert!(why.contains("held off"), "{why}"),
        wrong => panic!("the shared pool's hold-off, not {wrong:?}"),
    }
    // the favourites do NOT: their pool is another one, it was never dialled, so it dials for itself and says that the connect failed
    // (a favourites repository on the directory pool would say "held off")
    let other = app
        .state
        .ports
        .favorites
        .list(uuid::Uuid::nil())
        .await
        .expect_err("nothing listens");
    match &other {
        RepoError::Unavailable(why) => assert!(
            why.contains("connect") && !why.contains("held off"),
            "the favourites' own pool dials for itself: {why}"
        ),
        wrong => panic!("the favourites' own refusal, not {wrong:?}"),
    }
}

/// `repo_api_error` (VEZHA-35 PG2a: F-4 and F-5 of the PG1 QA): a call that could not run NOW and may be repeated is the pool's 503
/// `0x00090001` with a `Retry-After` (`Unavailable` and a lock that could not be taken: 5 s, the unit the database asks to run again: 1 s);
/// everything else the fixed 500 of the route, with no `Retry-After`; a text of the error never reaches the answer.
#[test]
fn a_repository_failure_becomes_the_pools_503_with_a_retry_after_or_the_routes_fixed_500() {
    let secret = "BOUND-VALUE";
    for (error, retry_after) in [
        (
            RepoError::Unavailable(format!("held off after a recent connect failure: {secret}")),
            5,
        ),
        (RepoError::LockNotAvailable, 5),
        (RepoError::Retryable, 1),
        // PG2b (F-3): the server out of resources is the same 503 (and a warning in the log: `pg2b_small_fixes_tests`)
        (RepoError::Overloaded, 5),
    ] {
        let answer = repo_api_error("failed to list favorites", error.clone());
        assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE, "{error:?}");
        assert_eq!(answer.code, 0x0009_0001, "{error:?}");
        assert_eq!(
            answer.message, "database temporarily unavailable",
            "{error:?}"
        );
        assert_eq!(answer.retry_after_secs(), Some(retry_after), "{error:?}");
        assert!(!format!("{answer:?}").contains(secret), "{error:?}");
    }

    for error in [
        RepoError::ConnectionLost,
        RepoError::Timeout,
        RepoError::Conflict {
            constraint: Some(secret.into()),
        },
        RepoError::Reference {
            constraint: Some(secret.into()),
        },
        RepoError::NotNull {
            column: Some(secret.into()),
        },
        RepoError::Internal(format!("sqlstate 22P02 {secret}")),
        RepoError::NotWired(vezha_application::NotWired {
            port: "process_favorites",
            operation: "list",
        }),
    ] {
        let answer = repo_api_error("failed to list favorites", error.clone());
        assert_eq!(
            answer.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{error:?}"
        );
        assert_eq!(answer.code, 0x00FF_0002, "{error:?}");
        assert_eq!(answer.retry_after_secs(), None, "{error:?}");
        assert_eq!(answer.message, "failed to list favorites", "{error:?}");
        assert!(!format!("{answer:?}").contains(secret), "{error:?}");
    }
}

/// F-6 (PG1 QA, closed at the PG1 integration): the legacy and newer .NET keys that ask for TLS are refused by the in-tree normaliser
/// too (it serves every pool that is not behind the adapter yet), each naming its key and no value; the same keys with a value
/// that asks for nothing are not.
#[test]
fn the_legacy_dotnet_keys_that_ask_for_tls_are_refused_by_the_in_tree_normaliser() {
    for (asks, key) in [
        ("SSL=true", "`SSL`"),
        ("Use SSL Stream=true", "`Use SSL Stream`"),
        ("Channel Binding=Require", "`Channel Binding`"),
        ("SSL Negotiation=direct", "`SSL Negotiation`"),
        ("Gss Encryption Mode=Require", "`Gss Encryption Mode`"),
    ] {
        let error = normalize_pg_connection_string(&dotnet(asks)).expect_err(asks);
        let shown = format!("{error:#}");
        assert!(shown.contains(key), "{asks}: {shown}");
        assert!(!shown.contains(PASSWORD), "{asks}: {shown}");
        let value = asks.split_once('=').unwrap().1;
        assert!(
            !shown.contains(value),
            "{asks}: the value is in the error: {shown}"
        );
    }
    for quiet in [
        "SSL=false",
        "Use SSL Stream=false",
        "Channel Binding=Prefer",
        "SSL Negotiation=postgres",
        "Gss Encryption Mode=Disable",
    ] {
        let got = normalize_pg_connection_string(&dotnet(quiet)).expect(quiet);
        assert!(got.ends_with("sslmode=disable"), "{quiet}: {got}");
    }
}
