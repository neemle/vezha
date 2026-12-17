//! VEZHA-35 PG2c-5, plain tier (the fake server of `db_fault_harness`, no Postgres): what the slice pins without a database.
//!
//! * the kernel-level guard (`tcp_user_timeout`, keepalive) of every connection a pool dials, as the DRIVER reads it (the effective
//!   `tokio_postgres::Config`), for the in-tree pool and for the four repositories' pools, the `options` fallback included;
//! * `Retry-After`: one value per class of 503, with the reason, and the relation to the pools' hold-offs that makes the value true;
//! * the idle check cut by the CALLER's deadline closes its own connection and nothing else (PG2c-4 QA P-1).
//!
//! The real-network measurements are `pg2c5_netfault_tests` and `vezha-adapter-postgres/tests/real_netfault.rs`.

use std::time::Duration;

use super::db_fault_harness::FaultyPostgres;
use super::*;
use crate::pg_pool::{PoolConfig, VERIFY_IDLE_AFTER, apply_socket_guard, guarded_config};
use vezha_adapter_postgres::SocketGuard;
use vezha_application::RepoError;

/// The business connection string of these tests (it never reaches a network).
const URL: &str = "postgres://vezha:secret@db.example.invalid:5432/vezha?sslmode=disable";

/// The guard as the driver reads it from the connection string a pool dials (`tokio_postgres::Config` is what `connect` would use).
fn effective(
    config: &tokio_postgres::Config,
) -> (
    Option<Duration>,
    bool,
    Duration,
    Option<Duration>,
    Option<u32>,
) {
    (
        config.get_tcp_user_timeout().copied(),
        config.get_keepalives(),
        config.get_keepalives_idle(),
        config.get_keepalives_interval(),
        config.get_keepalives_retries(),
    )
}

/// What the production guard makes of a driver configuration: 30 s of unanswered data (PG2c-6; it was 10 s: rulebook 701.1, flipped with
/// the numbers), keepalive on, probed after 10 s of idleness, 5 s apart, 3 times (the count is the driver's; the kernel ignores it where it
/// has the user timeout).
fn production_guard_as_the_driver_reads_it() -> (
    Option<Duration>,
    bool,
    Duration,
    Option<Duration>,
    Option<u32>,
) {
    (
        Some(Duration::from_secs(30)),
        true,
        Duration::from_secs(10),
        Some(Duration::from_secs(5)),
        Some(3),
    )
}

/// F-A (PG2c-4 QA): every repositories' pool dials with the guard, read back from the string it dials, and so does the pool whose
/// connection string sets `options` itself (the fallback that runs without the statement and lock bounds keeps the guard).
#[test]
fn every_pool_of_the_repositories_dials_with_the_kernel_level_guard() {
    let pools: [(&str, vezha_adapter_postgres::PgConfig); 4] = [
        (
            "directory",
            crate::bootstrap::config::repository_pool_config(URL, 10).expect("config"),
        ),
        (
            "account",
            crate::bootstrap::config::account_pool_config(URL, 10).expect("config"),
        ),
        (
            "favourites",
            crate::bootstrap::config::favorites_pool_config(URL, 10).expect("config"),
        ),
        (
            "notification",
            crate::bootstrap::config::notification_pool_config(URL, 10).expect("config"),
        ),
    ];
    for (name, config) in &pools {
        let dial = config.dial_url().expect("dial string");
        let parsed: tokio_postgres::Config = dial.parse().expect("the driver parses it");
        assert_eq!(
            effective(&parsed),
            production_guard_as_the_driver_reads_it(),
            "the {name} pool dials without the guard: {}",
            dial.replace("secret", "<password>")
        );
        assert!(
            parsed.get_options().is_some(),
            "the {name} pool keeps its server-side bounds"
        );
    }
    // a string that sets `options` cannot take the statement and lock bounds: the pool runs without them, WITH the guard
    let own_options = "postgres://u:p@h/db?sslmode=disable&options=-c%20work_mem%3D1MB";
    for config in [
        crate::bootstrap::config::repository_pool_config(own_options, 10).expect("config"),
        crate::bootstrap::config::account_pool_config(own_options, 10).expect("config"),
        crate::bootstrap::config::favorites_pool_config(own_options, 10).expect("config"),
        crate::bootstrap::config::notification_pool_config(own_options, 10).expect("config"),
    ] {
        let parsed: tokio_postgres::Config =
            config.dial_url().expect("dial").parse().expect("parse");
        assert_eq!(
            effective(&parsed),
            production_guard_as_the_driver_reads_it()
        );
        assert_eq!(
            parsed.get_options(),
            Some("-c work_mem=1MB"),
            "the operator's own options are kept"
        );
    }
}

/// The in-tree pool's connections carry the same guard (`connect_postgres_within` goes through `guarded_config`); the numbers are the
/// adapter's (`SocketGuard::production`), so the two kinds of pool cannot drift apart.
#[test]
fn the_in_tree_pool_dials_with_the_same_guard_as_the_adapters_pools() {
    for url in [URL, "host=db.example.invalid port=5432 user=u dbname=d"] {
        let config = guarded_config(url).expect("a configuration");
        assert_eq!(
            effective(&config),
            production_guard_as_the_driver_reads_it(),
            "{url}"
        );
    }
    // the adapter's string and the in-tree configuration agree
    let adapter = crate::bootstrap::config::repository_pool_config(URL, 10).expect("config");
    let from_string: tokio_postgres::Config =
        adapter.dial_url().expect("dial").parse().expect("parse");
    assert_eq!(
        effective(&from_string),
        effective(&guarded_config(URL).expect("a configuration"))
    );
    // the connect path really uses it (a source pin of the production text: a plain refactor that goes back to `connect(&str)` is red)
    let source = include_str!("pg_pool.rs").replace("\r\n", "\n");
    let connect = source
        .split("pub(crate) async fn connect_postgres_within(")
        .nth(1)
        .and_then(|rest| rest.split("tokio::spawn(").next())
        .expect("connect_postgres_within");
    assert!(
        connect.contains("guarded_config(&normalized)") && connect.contains(".connect(NoTls)"),
        "connect_postgres_within dials the guarded configuration"
    );
    assert!(
        !connect.contains("tokio_postgres::connect("),
        "no unguarded connect left in connect_postgres_within"
    );
}

/// A key the connection string sets itself is the operator's (the in-tree pool, like the adapter's): it is not overridden.
#[test]
fn an_operators_own_keepalive_and_user_timeout_are_not_overridden() {
    let url = "postgres://u@h/db?keepalives_idle=60&tcp_user_timeout=45";
    let config = guarded_config(url).expect("a configuration");
    assert_eq!(config.get_keepalives_idle(), Duration::from_secs(60));
    assert_eq!(
        config.get_tcp_user_timeout().copied(),
        Some(Duration::from_secs(45))
    );
    // what the operator did not set is the guard's
    assert_eq!(
        config.get_keepalives_interval(),
        Some(Duration::from_secs(5))
    );
    assert_eq!(config.get_keepalives_retries(), Some(3));
    // and the function on a bare configuration sets all four
    let mut bare = tokio_postgres::Config::new();
    apply_socket_guard(&mut bare, "host=h", &SocketGuard::production());
    assert_eq!(effective(&bare), production_guard_as_the_driver_reads_it());
}

/// `Retry-After`, one value per class of 503 (VEZHA-35 PG2c-5, the PG2c-4 QA's mismatch: "the 503 says 5 while the account pool retries
/// after 1 s"). The classes and the reason:
///
/// * **5 s** for everything that says "no connection could be had NOW or the server is busy": the pool's refusal, a held-off reconnect,
///   a server out of connections, memory or disk, a lock that could not be taken, and the ACCOUNT lookup's 503 `0x00010028` (VEZHA-214:
///   one outage reads the same whichever lookup meets it first, pinned by `db_one_outage_answers_503_with_retry_after_whichever_...`).
///   It is longer than every hold-off a pool applies after a failed connect (3 s; the account pool's own is 1 s), so a client that obeys
///   it finds a pool that is willing to try (the reasoning of `RECONNECT_BACKOFF`): the account pool's 1 s is the window of the SERVER
///   protecting the database, not a promise to the client, and the hint is never EARLIER than the window.
/// * **1 s** for a unit of work the database asks to run again (40001, 40P01) and for a connection cut under a READ: the conflict is
///   over in milliseconds and the next connection of the pool is a fresh one; no hold-off is involved.
///
/// The test pins the values through the real mapping functions and the relation (hint >= every hold-off) through the pools' real
/// configurations, so a change of either number is made on purpose.
#[test]
fn retry_after_is_five_seconds_for_a_busy_database_and_one_for_a_unit_to_run_again_and_never_below_a_hold_off()
 {
    use crate::http::api_error::SERVICE_UNAVAILABLE_RETRY_AFTER_SECS as BUSY;
    use crate::http::support::{
        RETRYABLE_RETRY_AFTER_SECS as AGAIN, repo_api_error, repo_read_api_error,
    };
    let hint = |e: &crate::http::api_error::ApiError| e.retry_after_secs();
    for busy in [
        RepoError::Unavailable("pool exhausted".into()),
        RepoError::Overloaded,
        RepoError::LockNotAvailable,
    ] {
        assert_eq!(hint(&repo_api_error("m", busy.clone())), Some(5), "{busy}");
        assert_eq!(
            hint(&repo_read_api_error("m", busy.clone())),
            Some(5),
            "{busy}"
        );
    }
    assert_eq!(
        hint(&crate::http::api_error::ApiError::pool_unavailable()),
        Some(5)
    );
    assert_eq!(
        hint(&crate::http::auth_support::account_status_unavailable()),
        Some(5)
    );
    assert_eq!(
        hint(&repo_api_error("m", RepoError::Retryable)),
        Some(1),
        "a unit the database asks to run again"
    );
    assert_eq!(
        hint(&repo_read_api_error("m", RepoError::ConnectionLost)),
        Some(1),
        "a connection cut under a read"
    );
    assert_eq!((BUSY, AGAIN), (5, 1));
    // the relation that makes the 5 s true: never earlier than a window a pool holds after a failed connect
    let hold_offs = [
        (
            "directory",
            crate::bootstrap::config::repository_pool_config(URL, 10)
                .expect("config")
                .reconnect_backoff,
        ),
        (
            "account",
            crate::bootstrap::config::account_pool_config(URL, 10)
                .expect("config")
                .reconnect_backoff,
        ),
        (
            "favourites",
            crate::bootstrap::config::favorites_pool_config(URL, 10)
                .expect("config")
                .reconnect_backoff,
        ),
        (
            "notification",
            crate::bootstrap::config::notification_pool_config(URL, 10)
                .expect("config")
                .reconnect_backoff,
        ),
    ];
    for (name, hold_off) in hold_offs {
        assert!(
            hold_off.as_secs() <= BUSY,
            "the {name} pool holds off {hold_off:?}: a client told to come back after {BUSY} s would meet the window"
        );
    }
    // the account pool's window is the shortest on purpose (1 s), the others are the adapter's default (3 s)
    assert_eq!(
        crate::bootstrap::config::ACCOUNT_RECONNECT_BACKOFF,
        Duration::from_secs(1)
    );
    assert_eq!(
        vezha_adapter_postgres::config::DEFAULT_RECONNECT_BACKOFF,
        Duration::from_secs(3)
    );
    // the in-tree pool's production window is 3 s (the test build has none: a source pin of the line)
    assert!(
        include_str!("pg_pool.rs").replace("\r\n", "\n").contains(
            "#[cfg(not(test))]\nconst RECONNECT_BACKOFF: StdDuration = StdDuration::from_secs(3);"
        ),
        "the in-tree pool's production hold-off is 3 s"
    );
}

/// The check of an idle connection is cut by the CALLER's deadline (PG2c-4 QA P-1): the caller arrives with less time left than the
/// check's bound. A check that ran out of its OWN bound is a black hole's silence and closes every connection that sat idle as long
/// (`a_swallowed_check_closes_the_connection_and_every_other_that_sat_idle_as_long`); one cut short by the caller's deadline says
/// nothing about the others, which are left alone. Three idle connections, the deadline 300 ms, the bound 5 s, a paused clock.
#[tokio::test]
async fn a_check_cut_by_the_callers_deadline_closes_its_own_connection_and_not_the_others() {
    let fake = FaultyPostgres::never_answering_a_query().await;
    let pool = PgPool::with_config(fake.url(), "pg2c5-p1", PoolConfig::new(4))
        .await
        .expect("a pool")
        .with_acquire_limit(Duration::from_millis(300))
        .with_verification(VERIFY_IDLE_AFTER, Duration::from_secs(5));
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(pool.get().await.expect("a connection"));
    }
    drop(held);
    assert_eq!(
        pool.open_connections(),
        3,
        "premise: three idle connections"
    );
    pool.backdate_idle(Duration::from_secs(10), 0..usize::MAX);
    // the clock is PAUSED from here: the time is virtual and exact, the host's speed decides nothing
    tokio::time::pause();
    let outcome = pool.get().await;
    assert!(
        outcome.is_err(),
        "no answer within the caller's deadline: the pool's 503"
    );
    assert_eq!(
        pool.open_connections(),
        2,
        "the connection that was asked is closed; the two others, which nobody asked, are NOT swept by a check the deadline cut"
    );
}
