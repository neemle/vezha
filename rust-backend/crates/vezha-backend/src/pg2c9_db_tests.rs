//! VEZHA-35 PG2c-9, database tier: the unattributed failure of `http_characterization_streaming_tests::database_cases_match_their_snapshots`
//! (F-6 of the PG2c-8 QA), made deterministic.
//!
//! The mechanism the QA found: the account pool is lazy and the FIRST checkout of it is bounded at 3 s, so a first connect that takes
//! longer (a stall of the database's backend start or of the host) refuses the first account read of the app, a 503 `0x00010028`
//! "account status temporarily unavailable", and the 23 `own_db()` cases of the streaming snapshot test each build a fresh app and so each
//! meet a first connect. The stall here is injected, ONE connect of the forwarding endpoint taking 3.6 s (`delay_first_connections`): no
//! test reads a clock, and the outcome (refused or served) does not depend on how fast the host is, only on the stall being longer than the
//! bound.

use std::time::Duration;

use uuid::Uuid;

use crate::db_fault_harness::FaultyPostgres;
use crate::http_harness::{TestApp, warm_adapter_pools};
use crate::pg_test_harness::TestDb;

/// Longer than the 3 s the account pool gives its first checkout (`DIRECTORY_ACQUIRE_TIMEOUT`).
const STALL: Duration = Duration::from_millis(3600);

/// An app on a fresh database whose repositories' pools (lazy, cold) connect through a forwarding endpoint, with the product's acquire and
/// connect bounds and no hold-off after a failed connect (the fault harness's own configuration, `repositories_without_hold_off`).
async fn cold_app() -> (TestApp, FaultyPostgres) {
    let db = TestDb::create().await.expect("create the test database");
    let endpoint = FaultyPostgres::forwarding(db.url()).await;
    let app = TestApp::builder()
        .database_through(db, endpoint.url())
        .build()
        .await;
    (app, endpoint)
}

/// The premise, before the harness warm-up: the first account read of a cold app is REFUSED when the first connect outlasts the bound.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_stalled_first_connect_refuses_the_first_account_read_of_a_cold_app() {
    let (app, endpoint) = cold_app().await;
    endpoint.delay_first_connections(1, STALL);
    let refused = crate::reject_if_blocked_or_deleted(&app.state, &Uuid::new_v4())
        .await
        .expect_err(
            "the first connect of the account pool outlasts its 3 s bound: the read is refused",
        );
    assert_eq!(refused.status, axum::http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refused.code, 0x0001_0028);
    assert_eq!(refused.message, "account status temporarily unavailable");
}

/// After the harness warm-up the same stall does not reach the test: the warm-up meets it (and says so: at least one refused read), and the
/// first account read of the test is served.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_harness_warm_up_takes_a_stalled_first_connect_out_of_the_first_request() {
    let (app, endpoint) = cold_app().await;
    endpoint.delay_first_connections(1, STALL);
    let refused_while_warming = warm_adapter_pools(&app.state).await;
    assert!(
        refused_while_warming >= 1,
        "the stall hit the warm-up, not the test (refused reads: {refused_while_warming})"
    );
    crate::reject_if_blocked_or_deleted(&app.state, &Uuid::new_v4())
        .await
        .expect("after the warm-up the first account read is served");
    // and the other pools: a directory read, a favourites read, a channel list
    let nil = Uuid::nil();
    app.state
        .ports
        .cluster_access
        .owner(nil)
        .await
        .expect("the directory pool is warm");
    app.state
        .ports
        .favorites
        .list(nil)
        .await
        .expect("the favourites pool is warm");
    app.state
        .channels
        .list(nil)
        .await
        .expect("the notification pool is warm");
}
