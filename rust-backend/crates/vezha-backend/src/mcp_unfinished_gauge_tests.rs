//! VEZHA-25 hardening, QA-V25H-01: the statement behind the gauge `vezha_mcp_calls_unfinished` runs under a
//! `statement_timeout`. It reads the last 24 hours of audit rows on the ONE shared business connection (997 ms at
//! 4.5 million rows, no limit), so a slow reading held every request that waits for that connection. Now the database
//! cancels it after 2 seconds (`SET LOCAL`, inside a transaction of its own); a reading that runs out of time leaves the
//! last value of the gauge, is counted (`vezha_mcp_unfinished_read_errors_total`) and logged, and the connection is as
//! it was (no timeout left on it for the next user).
//!
//! The slow statement is planted with a lock: another connection holds `ACCESS EXCLUSIVE` on `audit_log`, so the
//! gauge's `SELECT` waits for it for as long as the lock is held, exactly like a statement that cannot finish, and
//! nothing depends on how many rows the machine can scan in a given time. Database tier (`#[ignore]`, see TESTING.md);
//! every test has its own database, so the lock reaches no other test.

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::mcp_store_tests::World;

/// `n` unfinished-looking `McpCall` rows (`started`, ten minutes old, so older than the 5 minutes of the gauge).
async fn started_rows(world: &World, n: i32) {
    world
        .client
        .execute(
            "INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type, metadata, created_at) \
             SELECT $1, 'McpToken', $2, 'McpCall', 'Server', jsonb_build_object('status', 'started'), NOW() - interval '10 minutes' \
             FROM generate_series(1, $3)",
            &[&world.cluster, &world.admin.id, &n],
        )
        .await
        .unwrap();
}

/// The value of `statement_timeout` as the connection of the pool and a connection of the test see it.
async fn timeouts(world: &World) -> (String, String) {
    let pooled = {
        let conn = world.app.state.business_db.get().await.unwrap();
        conn.query_one("SHOW statement_timeout", &[])
            .await
            .unwrap()
            .get::<_, String>(0)
    };
    (pooled, world.scalar("SHOW statement_timeout").await)
}

/// A statement that cannot finish: the reading is cancelled by the server after the ceiling it was given (not after
/// the 10 seconds the test would otherwise wait), the gauge keeps its last value, the failure is counted once, the
/// connection holds no timeout afterwards and, when the lock is gone, the next reading succeeds on the same connection.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_reading_that_runs_out_of_time_keeps_the_last_value_and_is_counted() {
    let world = World::create_with(&[("MCP_ENABLED", "1")]).await;
    let state = Arc::clone(&world.app.state);
    let before = timeouts(&world).await;
    assert_eq!(
        before.0, before.1,
        "the pool and a plain connection start alike"
    );

    started_rows(&world, 3).await;
    crate::mcp::read_unfinished_gauge(&state, Duration::from_secs(2)).await;
    assert_eq!(state.metrics.mcp.unfinished_rows(), 3);
    assert_eq!(state.metrics.mcp.unfinished_read_errors(), 0);

    started_rows(&world, 2).await; // a reading that finished would now say 5
    world
        .exec("BEGIN; LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE")
        .await;
    let started = Instant::now();
    tokio::time::timeout(
        Duration::from_secs(10),
        crate::mcp::read_unfinished_gauge(&state, Duration::from_millis(300)),
    )
    .await
    .expect("the reading never came back: the statement has no statement_timeout");
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(250),
        "the reading gave up after {took:?}, before its 300 ms ceiling"
    );
    assert_eq!(
        state.metrics.mcp.unfinished_rows(),
        3,
        "a reading that failed changed the gauge"
    );
    assert_eq!(state.metrics.mcp.unfinished_read_errors(), 1);
    assert!(
        state
            .metrics
            .encode()
            .lines()
            .any(|line| line == "vezha_mcp_unfinished_read_errors_total 1"),
        "the failure is not in the exposition"
    );
    // the `SET LOCAL` went with its transaction: the pooled connection holds no timeout of 300 ms
    assert_eq!(
        timeouts(&world).await,
        before,
        "the statement_timeout of the reading is still set on the connection"
    );

    world.exec("ROLLBACK").await;
    crate::mcp::read_unfinished_gauge(&state, Duration::from_secs(2)).await;
    assert_eq!(
        state.metrics.mcp.unfinished_rows(),
        5,
        "the gauge did not recover on the same connection"
    );
    assert_eq!(state.metrics.mcp.unfinished_read_errors(), 1);
}

/// The scrape path (`refresh_unfinished_gauge`, the 2 second ceiling of production): with a statement that cannot
/// finish it comes back after about two seconds and not never, counts the failure once, leaves the gauge, and a scrape
/// right after it does NOT ask the database again (the minute was claimed by the failed reading).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_scrape_path_gives_up_after_two_seconds_and_does_not_ask_again_within_the_minute() {
    let world = World::create_with(&[("MCP_ENABLED", "1")]).await;
    let state = Arc::clone(&world.app.state);
    started_rows(&world, 4).await;
    world
        .exec("BEGIN; LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE")
        .await;

    let started = Instant::now();
    tokio::time::timeout(
        Duration::from_secs(15),
        crate::mcp::refresh_unfinished_gauge(&state),
    )
    .await
    .expect("the scrape path hung on a statement that cannot finish");
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(1_800),
        "the scrape path gave up after {took:?}, before its 2 second ceiling"
    );
    assert_eq!(state.metrics.mcp.unfinished_rows(), 0);
    assert_eq!(state.metrics.mcp.unfinished_read_errors(), 1);

    // the lock is gone, the minute is not: no second reading, so no second statement and no second error
    world.exec("ROLLBACK").await;
    let again = Instant::now();
    crate::mcp::refresh_unfinished_gauge(&state).await;
    assert!(
        again.elapsed() < Duration::from_millis(500),
        "the scrape right after a failed reading asked the database again"
    );
    assert_eq!(state.metrics.mcp.unfinished_rows(), 0);
    assert_eq!(state.metrics.mcp.unfinished_read_errors(), 1);

    // a reading outside the claim (what a later minute does) now sees the rows
    crate::mcp::read_unfinished_gauge(&state, Duration::from_secs(2)).await;
    assert_eq!(state.metrics.mcp.unfinished_rows(), 4);
}
