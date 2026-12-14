//! VEZHA-29 S-RAW-9b QA, database tier (`#[ignore]`d): the rolling-deploy compatibility of the new migrations 10 to 14, and the by-hand
//! pre-build of the four indexes.
//!
//! * a replica of the OLD release (its set stops at migration 9) that restarts on a database the NEW release has already migrated
//!   (14 recorded) starts: the facility applies what its own set has and ignores a recorded version it does not know;
//! * the four indexes built BY HAND first (the `up.sql` statements run outside a transaction, as the runbook in each file says), the
//!   facility then records the migrations WITHOUT building anything (the index OIDs are unchanged) and a second `up` applies nothing;
//! * an INVALID leftover of a killed build of one of the four is dropped and built again by the start (the migrator's own-name cleanup).
mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::baseline_schema_sql;
use common::migrator_db::{
    EmptyDb, TestMigration, TestSource, exec, limits, recorded_versions, text,
};
use diesel_async::SimpleAsyncConnection;
use vezha_adapter_postgres::{MigrationSet, migrate_up, migrate_up_with};

const LOCK_NAME: &str = "vezha:startup:business-database";
const INDEXES: [(&str, &str, &str); 4] = [
    (
        "idx_clusters_owner_id",
        "clusters",
        "00000000000011_clusters_owner_id_index",
    ),
    (
        "idx_servers_cluster_id",
        "servers",
        "00000000000012_servers_cluster_id_index",
    ),
    (
        "idx_licenses_customer_id",
        "licenses",
        "00000000000013_licenses_customer_id_index",
    ),
    (
        "idx_alert_rules_cluster_id",
        "alert_rules",
        "00000000000014_alert_rules_cluster_id_index",
    ),
];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_an_old_release_restarts_on_a_database_the_new_release_migrated() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let outcome = migrate_up(db.url(), MigrationSet::Business, &limits())
        .await
        .expect("the new release's start");
    assert_eq!(outcome.applied.len(), 14);
    // the old release: a source that holds only what it knew (versions 1 and 2 of a made-up set), against a database that records 14
    let old = TestSource(vec![TestMigration::new(
        "00000000000001_baseline",
        "SELECT 1",
        "SELECT 1",
        true,
    )]);
    let again = migrate_up_with(db.url(), old, LOCK_NAME, &limits())
        .await
        .expect("an old release starts on a newer schema");
    assert!(again.applied.is_empty(), "{again:?}");
    let mut conn = db.connect().await;
    assert_eq!(
        recorded_versions(&mut conn).await.len(),
        14,
        "the old start deleted none of the newer records"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_indexes_built_by_hand_first_are_recorded_without_a_rebuild() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let mut conn = db.connect().await;
    // the schema the previous release left: the baseline, and nothing of 10 to 14
    conn.batch_execute(&baseline_schema_sql())
        .await
        .expect("the baseline");
    let migrations = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations/business");
    for (name, _, dir) in INDEXES {
        let up = std::fs::read_to_string(migrations.join(dir).join("up.sql")).expect("up.sql");
        // the runbook: the statement of the file, by hand, outside a transaction (psql autocommit = one simple query)
        conn.batch_execute(&up).await.expect(name);
    }
    let mut oids = Vec::new();
    for (name, _, _) in INDEXES {
        oids.push(
            text(
                &mut conn,
                &format!("SELECT '{name}'::regclass::oid::text AS line"),
            )
            .await,
        );
    }
    let outcome = migrate_up(db.url(), MigrationSet::Business, &limits())
        .await
        .expect("the start after a hand build");
    assert!(
        outcome
            .applied
            .iter()
            .any(|m| m.starts_with("00000000000013")),
        "the facility records the migration: {outcome:?}"
    );
    for ((name, _, _), oid) in INDEXES.iter().zip(&oids) {
        let now = text(
            &mut conn,
            &format!("SELECT '{name}'::regclass::oid::text AS line"),
        )
        .await;
        assert_eq!(&now, oid, "{name} was not rebuilt (same relation)");
    }
    let again = migrate_up(db.url(), MigrationSet::Business, &limits())
        .await
        .expect("a second start");
    assert!(again.applied.is_empty(), "{again:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_an_invalid_leftover_of_each_of_the_four_is_dropped_and_rebuilt_by_the_start() {
    let _ = NEEDS_DATABASE;
    let db = EmptyDb::create().await;
    let mut conn = db.connect().await;
    conn.batch_execute(&baseline_schema_sql())
        .await
        .expect("the baseline");
    for (name, table, _) in INDEXES {
        // a killed build leaves the index INVALID: planted by the catalogue's own state (a unique build that fails on duplicates would
        // also leave one; here the flag is set directly on a built index of the same name, on this throw-away database)
        let column = match table {
            "clusters" => "owner_id",
            "servers" => "cluster_id",
            "licenses" => "customer_id",
            _ => "cluster_id",
        };
        exec(
            &mut conn,
            &format!("CREATE INDEX {name} ON {table} ({column})"),
        )
        .await;
        exec(
            &mut conn,
            &format!(
                "UPDATE pg_index SET indisvalid = false WHERE indexrelid = '{name}'::regclass"
            ),
        )
        .await;
    }
    let outcome = migrate_up(db.url(), MigrationSet::Business, &limits())
        .await
        .expect("the start");
    assert_eq!(outcome.applied.len(), 14, "{outcome:?}");
    for (name, _, _) in INDEXES {
        let valid = text(
            &mut conn,
            &format!("SELECT indisvalid::text AS line FROM pg_index WHERE indexrelid = '{name}'::regclass"),
        )
        .await;
        assert_eq!(valid, "true", "{name} is valid after the start");
    }
}
