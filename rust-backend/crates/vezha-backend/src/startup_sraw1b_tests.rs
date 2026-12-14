//! VEZHA-29 S-RAW-1b: the migrator's connection and the connection accounting of a replica.
//!
//! The E-INC-8 QA test `qa8_the_connection_accounting_of_the_evaluator_process_is_six_and_one_container_per_mode_is_forty_three` read 39 on the
//! merged tree where it expected 41 (S-RAW-1 QA, section 5). Isolation: the number is a sum of CONSTANTS (the in-tree defaults and the pools the
//! repositories open), none of which the migrator touches. The difference was batch 14's PG2c-4 split of the directory pool (8 -> 6 + the account
//! pool 2), which the E-INC-8 QA's sum left out; the test is corrected (see the comment there). What is left to prove about S-RAW-1 is that the
//! migrator's ONE connection never counts against that budget: it is opened before any pool of the process, and closed when the run ends.

use crate::startup::{StartupLimits, migrate_database, migration_failure};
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

// ---- VEZHA-29 S-RAW-1c: what the start-up says when the schema step is refused (QB-2) and when a role may not change the schema (QB-10).
// Plain tests, no database: the mapping of the adapter's error to the start-up's words. (They live here and not in a file of their own because
// the corpus guard reads only the first 500 lines of main.rs for the module list, and a new `mod` line there pushed `verification_mail_guard` out.)

use vezha_adapter_postgres::MigrateError;


#[test]
fn a_pooler_refusal_says_the_pooler_and_never_blames_another_start_or_session() {
    let text = format!(
        "{:#}",
        migration_failure(
            "business",
            "the schema script",
            MigrateError::Pooler(
                "two connections of the migrator ran on ONE server backend (7): a connection pooler ..".into()
            ),
        )
    );
    assert!(
        text.contains("failed to ensure business database schema")
            && text.contains("needs a direct connection")
            && text.contains("ONE server backend (7)"),
        "{text}"
    );
    // the S-RAW-1b QA's finding: the refusal was worded as the lock's ("another start or session holds it"), which sends the operator to the
    // wrong place (a lock nobody holds) while the cause is the address of the database
    assert!(
        !text.contains("another start or session") && !text.contains("start-up lock"),
        "{text}"
    );
}

#[test]
fn a_role_that_may_not_change_the_schema_is_told_what_the_message_of_the_server_says() {
    // QB-10: the business API runs the schema step at start since S-RAW-1. A role without the right to create a table (the bookkeeping
    // table of the migrator) or to alter one is refused by the SERVER; the start-up passes the server's words through, under the words it
    // always used for a failed schema step, so an operator searches for "failed to ensure business database schema".
    let harness = format!(
        "{:#}",
        migration_failure(
            "business",
            "the schema script",
            MigrateError::Harness("permission denied for schema public".into()),
        )
    );
    assert!(
        harness.contains("failed to ensure business database schema")
            && harness.contains("permission denied for schema public"),
        "{harness}"
    );
    let migration = format!(
        "{:#}",
        migration_failure(
            "business",
            "the schema script",
            MigrateError::Migration {
                name: "00000000000004_notification_deliveries_s7d1_cluster_id_index".into(),
                // the words measured against a real server (adapter test `qb10_..`): diesel's own prefix, then the server's
                cause: "Failed to run 00000000000004_notification_deliveries_s7d1_cluster_id_index with: must be owner of table notification_deliveries".into(),
            },
        )
    );
    assert!(
        migration.contains("failed to ensure business database schema")
            && migration.contains("00000000000004_notification_deliveries_s7d1_cluster_id_index")
            && migration.contains("must be owner of table notification_deliveries"),
        "{migration}"
    );
}
