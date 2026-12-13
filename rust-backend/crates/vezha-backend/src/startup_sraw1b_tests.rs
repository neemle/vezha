//! VEZHA-29 S-RAW-1b: the migrator's connection and the connection accounting of a replica.
//!
//! The E-INC-8 QA test `qa8_the_connection_accounting_of_the_evaluator_process_is_six_and_one_container_per_mode_is_forty_three` read 39 on the
//! merged tree where it expected 41 (S-RAW-1 QA, section 5). Isolation: the number is a sum of CONSTANTS (the in-tree defaults and the pools the
//! repositories open), none of which the migrator touches. The difference was batch 14's PG2c-4 split of the directory pool (8 -> 6 + the account
//! pool 2), which the E-INC-8 QA's sum left out; the test is corrected (see the comment there). What is left to prove about S-RAW-1 is that the
//! migrator's ONE connection never counts against that budget: it is opened before any pool of the process, and closed when the run ends.

use crate::startup::{StartupLimits, migrate_database};
use std::time::{Duration, Instant};
use vezha_adapter_postgres::MigrationSet;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_migrators_connection_is_closed_when_the_schema_step_ends_so_it_never_counts_against_a_replicas_budget()
 {
    let db = crate::pg_test_harness::TestDb::create_empty()
        .await
        .expect("a database");
    let probe = crate::connect_postgres(db.url(), "sraw1b-probe")
        .await
        .expect("a probe");
    let sessions = || async {
        probe
            .query_one(
                "SELECT count(*)::bigint FROM pg_stat_activity WHERE datname = current_database() \
                 AND backend_type = 'client backend' AND pid <> pg_backend_pid()",
                &[],
            )
            .await
            .expect("pg_stat_activity")
            .get::<_, i64>(0)
    };
    assert_eq!(sessions().await, 0, "an empty database, one probe");
    let outcome = migrate_database(
        db.url(),
        "business",
        MigrationSet::Business,
        &StartupLimits::production(),
    )
    .await
    .expect("the schema step");
    assert!(!outcome.applied.is_empty(), "{outcome:?}");
    // the server notices the close a moment later: wait for it (bounded), never assert a speed
    let until = Instant::now() + Duration::from_secs(20);
    let mut left = sessions().await;
    while left != 0 && Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(50)).await;
        left = sessions().await;
    }
    assert_eq!(
        left, 0,
        "no pool is open yet and the migrator's connection is closed: the replica's budget starts at nothing"
    );
    // and a second start (nothing pending) leaves nothing behind either
    migrate_database(
        db.url(),
        "business",
        MigrationSet::Business,
        &StartupLimits::production(),
    )
    .await
    .expect("the second start");
    let mut left = sessions().await;
    let until = Instant::now() + Duration::from_secs(20);
    while left != 0 && Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(50)).await;
        left = sessions().await;
    }
    assert_eq!(left, 0, "an up-to-date start leaves no connection either");
}
