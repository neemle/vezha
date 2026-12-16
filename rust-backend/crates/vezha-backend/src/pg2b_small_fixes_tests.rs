//! VEZHA-35 PG2b: the small fixes the PG2a QA left for this slice (plain tier: no database).
//!
//! * F-1: the repositories' pool carries a server-side `statement_timeout` of 15 s (a repository READ runs in no transaction, so this
//!   is its only bound; the database tier pins what it does to a read behind an `ACCESS EXCLUSIVE` lock);
//! * F-3: class 53 at statement time (the server is out of disk, memory or connections) is logged at `warn`, once per 30 s per process
//!   (the pool's own refusals stay quiet at `debug`).

use std::time::{Duration, Instant};

use vezha_application::RepoError;

use crate::auth_db_outage_tests::LogBuffer;
use crate::bootstrap::config::{
    REPOSITORY_STATEMENT_TIMEOUT, open_pg_adapters, repository_pool_config,
    repository_pool_config_with,
};
use crate::http::support::{OVERLOADED_LOG_INTERVAL, repo_api_error, repo_api_error_gated};
use crate::log_gate::IntervalGate;

const PASSWORD: &str = "S3cr3tPw";

fn dotnet(extra: &str) -> String {
    format!("Host=db;Database=vz;Username=app;Password={PASSWORD};{extra}")
}

/// F-1: the bound travels in the connection string the pool dials (the startup packet: no SQL), in the URL form and in the key/value
/// form alike; a different bound is a seam of the tests only.
#[test]
fn the_repository_pool_carries_a_statement_timeout_of_fifteen_seconds() {
    assert_eq!(REPOSITORY_STATEMENT_TIMEOUT, Duration::from_secs(15));
    let url = repository_pool_config("postgres://u@h/d", 10).unwrap();
    assert_eq!(url.statement_timeout, Some(REPOSITORY_STATEMENT_TIMEOUT));
    // (PG2c-1b: the DIRECTORY pool's connections carry the `lock_timeout` of 2 s in the same `options`, after the statement bound.
    // PG2c-7, rulebook 701.1, FLIPPED: the production guard brings the SERVER's dead-client detection into the same `options` after the
    // bounds, so the string had ended with the lock bound and now ends with the four settings of `ServerKeepalive::production`)
    assert_eq!(
        url.dial_string().unwrap(),
        "postgres://u@h/d?options=-c%20statement_timeout%3D15000%20-c%20lock_timeout%3D2000%20-c%20tcp_keepalives_idle%3D10%20-c%20tcp_keepalives_interval%3D5%20-c%20tcp_keepalives_count%3D3%20-c%20tcp_user_timeout%3D30000%20-c%20plan_cache_mode%3Dforce_custom_plan"
    );
    let key_value = repository_pool_config(&dotnet("SSL Mode=Disable"), 10).unwrap();
    let dialled = key_value.dial_string().unwrap();
    assert!(
        dialled.ends_with(" options='-c statement_timeout=15000 -c lock_timeout=2000 -c tcp_keepalives_idle=10 -c tcp_keepalives_interval=5 -c tcp_keepalives_count=3 -c tcp_user_timeout=30000 -c plan_cache_mode=force_custom_plan'"),
        "{dialled}"
    );
    let short = repository_pool_config_with("postgres://u@h/d", 4, Duration::from_secs(1)).unwrap();
    assert!(
        short
            .dial_string()
            .unwrap()
            .contains("statement_timeout%3D1000%20")
    );
}

/// VEZHA-35 PG2c-1b (PG2c-1 QA F-1, F-2): what the composition root says of the two repository pools, in the one place a test reads it. The
/// DIRECTORY pool (it only reads, a gate reads on it) has EIGHT connections, a `lock_timeout` of 2 s on every connection and an acquire
/// bound of 2 s; the FAVOURITES pool (its writes can wait for a lock and set their own `lock_timeout` in their transaction) has two
/// connections, no `lock_timeout` of its own and the adapter's 5 s acquire bound. A business-api replica therefore holds at most
/// 10 (in-tree) + 8 + 2 = **20** connections for the pools of THIS test (TESTING.md, `## VEZHA-35 PG2c-1b`; the owner's DEPLOY.md line);
/// with the notification pool of 2 (VEZHA-208 S7b-2) the replica holds 22 (`notification_channels_tests`).
#[test]
fn the_directory_pool_has_eight_connections_a_lock_timeout_and_a_two_second_acquire_bound_and_the_favourites_do_not()
 {
    use crate::bootstrap::config::{
        ACCOUNT_POOL_MAX_SIZE, ACCOUNT_RECONNECT_BACKOFF, DIRECTORY_ACQUIRE_TIMEOUT,
        DIRECTORY_LOCK_TIMEOUT, FAVORITES_POOL_MAX_SIZE, REPOSITORY_POOL_MAX_SIZE,
        account_pool_config, favorites_pool_config,
    };
    // VEZHA-35 PG2c-4 (the F-4 of the PG2c-3 QA): the directory pool has SIX connections and the account standing a pool of TWO of its own,
    // carved out of the eight (the 22 per replica did not change then).
    // VEZHA-29 S-RAW-11 (701.1): the account class is FOUR now (the user lookup of every request joined the standing read on it and two
    // connections missed D9: `rust-backend/TESTING.md`, `## VEZHA-29 S-RAW-11`, section 5), so the two are ten and the replica holds 2 more
    assert_eq!(REPOSITORY_POOL_MAX_SIZE, 6);
    // (VEZHA-29 S-RAW-11b, 701.1: the account size is `PINNED_ACCOUNT_POOL` (6 since S-RAW-11b, 4 before it); the sums below are derived)
    let account_size = crate::sraw13b_tests::PINNED_ACCOUNT_POOL;
    assert_eq!(ACCOUNT_POOL_MAX_SIZE, account_size);
    assert_eq!(
        REPOSITORY_POOL_MAX_SIZE + ACCOUNT_POOL_MAX_SIZE,
        6 + account_size
    );
    assert_eq!(FAVORITES_POOL_MAX_SIZE, 2);
    assert_eq!(DIRECTORY_LOCK_TIMEOUT, Duration::from_secs(2));
    // VEZHA-35 PG2c-3 (the F-5 of the PG2c-2 QA, decided with the burst measurements of TESTING.md `## VEZHA-35 PG2c-3`, section 7): 3 s,
    // above the lock bound (a caller queued behind a wave of reads that wait for a lock is not refused at the instant the wave ends) and
    // below the in-tree pool's 5 s
    assert_eq!(DIRECTORY_ACQUIRE_TIMEOUT, Duration::from_secs(3));
    assert!(DIRECTORY_ACQUIRE_TIMEOUT > DIRECTORY_LOCK_TIMEOUT);
    assert!(DIRECTORY_ACQUIRE_TIMEOUT < Duration::from_secs(5));
    // the accounting of one business-api replica: the in-tree pool's default (10) and the two repository pools; with the notification
    // pool of 2 (VEZHA-208 S7b-2) the replica holds **22** (the owner's DEPLOY.md line, TESTING.md `## VEZHA-35 PG2c-3`, section 11)
    assert_eq!(
        10 + REPOSITORY_POOL_MAX_SIZE + ACCOUNT_POOL_MAX_SIZE + FAVORITES_POOL_MAX_SIZE,
        10 + 6 + account_size + 2
    );
    assert_eq!(
        10 + REPOSITORY_POOL_MAX_SIZE
            + ACCOUNT_POOL_MAX_SIZE
            + FAVORITES_POOL_MAX_SIZE
            + vezha_adapter_postgres::NOTIFICATION_POOL_MAX_SIZE,
        10 + 6 + account_size + 2 + 2
    );

    let directory = repository_pool_config("postgres://u@h/d", 10).unwrap();
    assert_eq!(directory.max_size, 6);
    // the account pool: its own size, the directory pool's bounds (a lock bound under the acquire bound) and its own, shorter hold-off
    let account = account_pool_config("postgres://u@h/d", 10).unwrap();
    assert_eq!(account.max_size, account_size);
    assert_eq!(account.lock_timeout, Some(DIRECTORY_LOCK_TIMEOUT));
    assert_eq!(account.acquire_timeout, DIRECTORY_ACQUIRE_TIMEOUT);
    assert_eq!(account.reconnect_backoff, ACCOUNT_RECONNECT_BACKOFF);
    assert_eq!(ACCOUNT_RECONNECT_BACKOFF, Duration::from_secs(1));
    assert!(account.reconnect_backoff < directory.reconnect_backoff);
    assert_eq!(
        account.statement_timeout,
        Some(REPOSITORY_STATEMENT_TIMEOUT)
    );
    assert_eq!(
        account_pool_config("postgres://u@h/d", 1).unwrap().max_size,
        1,
        "DB_POOL_MAX_SIZE makes it smaller too"
    );
    assert_eq!(directory.lock_timeout, Some(DIRECTORY_LOCK_TIMEOUT));
    assert_eq!(directory.acquire_timeout, DIRECTORY_ACQUIRE_TIMEOUT);
    assert_eq!(
        directory.statement_timeout,
        Some(REPOSITORY_STATEMENT_TIMEOUT)
    );
    // the lock bound ends a wait for a lock BEFORE the statement bound does (else it would never be the class that answers)
    assert!(DIRECTORY_LOCK_TIMEOUT < REPOSITORY_STATEMENT_TIMEOUT);

    let favorites = favorites_pool_config("postgres://u@h/d", 10).unwrap();
    assert_eq!(favorites.max_size, 2);
    assert_eq!(
        favorites.lock_timeout, None,
        "the favourites' writes set their own lock_timeout in their transaction"
    );
    assert_eq!(favorites.acquire_timeout, Duration::from_secs(5));
    assert_eq!(
        favorites.statement_timeout,
        Some(REPOSITORY_STATEMENT_TIMEOUT)
    );
    assert_eq!(
        favorites.dial_string().unwrap(),
        "postgres://u@h/d?options=-c%20statement_timeout%3D15000%20-c%20tcp_keepalives_idle%3D10%20-c%20tcp_keepalives_interval%3D5%20-c%20tcp_keepalives_count%3D3%20-c%20tcp_user_timeout%3D30000%20-c%20plan_cache_mode%3Dforce_custom_plan",
        "the favourites' connections carry the statement bound alone (PG2c-7, flipped: and the server's dead-client detection, no lock bound; VEZHA-29 S-RAW-2c: and the plan cache mode, last)"
    );
    // `DB_POOL_MAX_SIZE` makes both smaller
    assert_eq!(
        repository_pool_config("postgres://u@h/d", 3)
            .unwrap()
            .max_size,
        3
    );
}

/// A string that already sets `options` cannot take the bound (the adapter refuses a second `options`); a start that worked before
/// the bound existed must still work: the string is used as it is and the pool is built.
#[test]
fn a_connection_string_that_sets_options_still_builds_the_pool_without_the_bound() {
    for raw in [
        "postgres://u@h/d?options=-c%20work_mem%3D1MB",
        "postgres://u@h/d?sslmode=disable&options=-c%20search_path%3Dpublic",
    ] {
        let config = repository_pool_config(raw, 10).expect(raw);
        assert_eq!(config.statement_timeout, None, "{raw}");
        assert_eq!(config.lock_timeout, None, "{raw}");
        assert_eq!(config.dial_string().unwrap(), raw);
        assert!(open_pg_adapters(raw, 10).is_ok(), "{raw}");
    }
}

/// PG2b: the cluster access port of the state is the adapter too (a typed refusal of the pool with the cause, not `NotWired`), and the
/// access port and the cluster directory are on ONE pool (PG2c-1: the DIRECTORY pool; the favourites have a pool of their own): after the
/// first failed connect (the call of the access port) the pool is held off and says so to a caller of the directory without dialling; a
/// pool of its own would dial for itself and say that the connect failed, which is what the FAVOURITES' call says (the bulkhead; at
/// PG2b the favourites were held off too).
#[tokio::test]
async fn the_state_carries_the_adapter_for_the_cluster_access_port_on_the_one_pool_of_the_directory_and_the_favourites_on_their_own()
 {
    let app = crate::http_harness::TestApp::unconnected().await;
    let (cluster, user) = (uuid::Uuid::nil(), uuid::Uuid::nil());
    let first = app
        .state
        .ports
        .cluster_access
        .owner(cluster)
        .await
        .expect_err("nothing listens");
    match &first {
        RepoError::Unavailable(why) => assert!(why.contains("connect"), "{why}"),
        other => panic!("the adapter's refusal, not {other:?}"),
    }
    let held_off = |error: RepoError, who: &str| match error {
        RepoError::Unavailable(why) => assert!(why.contains("held off"), "{who}: {why}"),
        wrong => panic!("{who}: the shared pool's hold-off, not {wrong:?}"),
    };
    held_off(
        app.state
            .ports
            .cluster_access
            .member_role(cluster, user)
            .await
            .expect_err("nothing listens"),
        "member_role",
    );
    held_off(
        app.state
            .ports
            .cluster_access
            .holds_grant(cluster, user)
            .await
            .expect_err("nothing listens"),
        "holds_grant",
    );
    held_off(
        app.state
            .ports
            .clusters
            .owner(cluster)
            .await
            .expect_err("nothing listens"),
        "the cluster directory",
    );
    // the favourites' pool is another one: never dialled, it dials for itself and says that ITS connect failed
    match app
        .state
        .ports
        .favorites
        .list(cluster)
        .await
        .expect_err("nothing listens")
    {
        RepoError::Unavailable(why) => assert!(
            why.contains("connect") && !why.contains("held off"),
            "the favourites' own pool dials for itself: {why}"
        ),
        wrong => panic!("the favourites' own refusal, not {wrong:?}"),
    }
}

/// Everything logged at any level on this thread.
fn capture() -> (LogBuffer, tracing::subscriber::DefaultGuard) {
    let buffer = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    (buffer, tracing::subscriber::set_default(subscriber))
}

fn lines_with(buffer: &LogBuffer, needle: &str) -> Vec<String> {
    buffer
        .text()
        .lines()
        .filter(|line| line.contains(needle))
        .map(str::to_string)
        .collect()
}

/// F-3: the server is out of resources (class 53 at statement time) is a `warn` line, and the answer stays the pool's 503 with
/// `Retry-After: 5`. Before this slice the line was `debug` ("no database connection"): at the default level nothing said the
/// database ran out of disk.
#[test]
fn a_database_that_is_out_of_resources_is_logged_at_warn_and_answered_with_the_503() {
    let (buffer, _guard) = capture();
    let gate = IntervalGate::new(OVERLOADED_LOG_INTERVAL);
    let answer = repo_api_error_gated(
        "failed to list favorites",
        RepoError::Overloaded,
        &gate,
        Instant::now(),
    );
    assert_eq!(answer.status, axum::http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer.code, 0x0009_0001);
    assert_eq!(answer.retry_after_secs(), Some(5));
    let lines = lines_with(&buffer, "out of resources");
    assert_eq!(lines.len(), 1, "{}", buffer.text());
    assert!(lines[0].contains("WARN"), "{}", lines[0]);
    assert!(
        lines[0].contains("failed to list favorites"),
        "{}",
        lines[0]
    );
}

/// The warning is rate limited: one line per 30 s per process, and the next one says how many it held back.
#[test]
fn the_out_of_resources_warning_is_one_line_per_thirty_seconds_with_the_count_it_held_back() {
    assert_eq!(OVERLOADED_LOG_INTERVAL, Duration::from_secs(30));
    let (buffer, _guard) = capture();
    let gate = IntervalGate::new(OVERLOADED_LOG_INTERVAL);
    let start = Instant::now();
    for at in [0, 1, 10, 29] {
        let answer = repo_api_error_gated(
            "failed to list favorites",
            RepoError::Overloaded,
            &gate,
            start + Duration::from_secs(at),
        );
        // the answer is the 503 every time: only the line is held back
        assert_eq!(answer.retry_after_secs(), Some(5), "at {at} s");
    }
    assert_eq!(lines_with(&buffer, "out of resources").len(), 1);
    let _ = repo_api_error_gated(
        "failed to list favorites",
        RepoError::Overloaded,
        &gate,
        start + Duration::from_secs(30),
    );
    let lines = lines_with(&buffer, "out of resources");
    assert_eq!(lines.len(), 2, "{}", buffer.text());
    assert!(lines[1].contains("held_back=3"), "{}", lines[1]);
}

/// The other `Unavailable` causes (the pool is full, a reconnect failed a moment ago, held off) stay at `debug`: they are expected
/// noise of a busy or restarting database, and the 503 says it.
#[test]
fn the_pools_own_refusals_stay_quiet_at_the_default_level() {
    let (buffer, _guard) = capture();
    let gate = IntervalGate::new(OVERLOADED_LOG_INTERVAL);
    let answer = repo_api_error_gated(
        "failed to list favorites",
        RepoError::Unavailable("held off after a recent connect failure".into()),
        &gate,
        Instant::now(),
    );
    assert_eq!(answer.retry_after_secs(), Some(5));
    let lines = lines_with(&buffer, "no database connection");
    assert_eq!(lines.len(), 1, "{}", buffer.text());
    assert!(lines[0].contains("DEBUG"), "{}", lines[0]);
    assert!(lines_with(&buffer, "WARN").is_empty(), "{}", buffer.text());
}

/// The production entry point is the same function over the process's own gate: two class-53 failures in a row are at most one
/// line (whatever the other tests of this process have logged before: the gate is one per process).
#[test]
fn the_production_entry_point_is_gated_by_one_gate_per_process() {
    let (buffer, _guard) = capture();
    for _ in 0..2 {
        let answer = repo_api_error("failed to create favorite", RepoError::Overloaded);
        assert_eq!(answer.retry_after_secs(), Some(5));
    }
    assert!(
        lines_with(&buffer, "out of resources").len() <= 1,
        "{}",
        buffer.text()
    );
}
