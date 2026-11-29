//! VEZHA-35 PG1: the contract suite of the process favourites port (`vezha_application::testing::port_contract_process_favorites`),
//! the same text that runs against the in-memory double in the application crate, run against the REAL adapter on a database of
//! its own (the baseline schema, `common::favorites_db`). A double and an adapter that disagree on one line of it are a bug in
//! one of them. Database tier (`#[ignore]`d: it needs `VEZHA_TEST_DATABASE_URL`).
//!
//! Then the repository's own facts that the port does not express: what the transaction does when the audit row or the write
//! fails (both or neither), that the data written is what the schema says (the audit row's defaults, the stored `created_at`),
//! and that a failure of the database reaches the caller as the port's error with nothing of the statement in it.
mod common;

use std::sync::Arc;

use common::favorites_db::FavoritesDb;
use common::{NEEDS_DATABASE, pid};
use diesel_async::SimpleAsyncConnection;
use uuid::Uuid;
use vezha_application::testing::{FavoritesFixture, port_contract_process_favorites};
use vezha_application::{CreateOutcome, NewProcessFavorite, ProcessFavorites, RepoError};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_postgres_adapter_passes_the_process_favorites_contract() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.fixture().await;
    // room for the concurrent scenario (eight callers at once)
    let repository = db.repository(16);
    port_contract_process_favorites(repository.as_ref(), &fixture).await;
}

fn new_favorite(user: Uuid, cluster: Uuid, pattern: &str) -> NewProcessFavorite {
    NewProcessFavorite {
        id: Uuid::new_v4(),
        user_id: user,
        cluster_id: cluster,
        cmdline_pattern: pattern.to_string(),
        display_name: "name".to_string(),
    }
}

/// A fixture with one user and one cluster.
async fn world(db: &FavoritesDb) -> (common::favorites_db::RealFavoritesFixture, Uuid, Uuid) {
    let fixture = db.fixture().await;
    let user = fixture.user().await;
    let cluster = fixture.cluster(user).await;
    (fixture, user, cluster)
}

/// VEZHA-106: the audit row is part of the write. An audit insert that fails rolls the favourite back; a write that fails
/// writes no audit row; a delete whose audit insert fails deletes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_write_and_its_audit_row_are_both_or_neither() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (fixture, user, cluster) = world(&db).await;
    let repository = db.repository(4);
    let mut probe = db.connection().await;

    // (a) the audit insert fails: the create is refused and the favourite is not there
    probe
        .batch_execute(
            "CREATE FUNCTION pg1_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'planted' USING ERRCODE = 'P0001'; END $$; \
             CREATE TRIGGER pg1_fail_audit BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION pg1_fail();",
        )
        .await
        .unwrap();
    let refused = repository
        .create(
            new_favorite(user, cluster, "pg1-atomic"),
            Some("198.51.100.1"),
        )
        .await;
    assert!(
        matches!(refused, Err(RepoError::Internal(_))),
        "{refused:?}"
    );
    assert!(
        repository.list(cluster).await.unwrap().is_empty(),
        "the write was rolled back with the audit row that failed"
    );
    probe
        .batch_execute("DROP TRIGGER pg1_fail_audit ON audit_log")
        .await
        .unwrap();

    // the same pattern is free: nothing of the refused create is left (no row, no index entry)
    let made = match repository
        .create(
            new_favorite(user, cluster, "pg1-atomic"),
            Some("198.51.100.1"),
        )
        .await
        .unwrap()
    {
        CreateOutcome::Created(row) => row,
        CreateOutcome::Duplicate => panic!("the refused create left a favourite behind"),
    };

    // (b) the delete's audit insert fails: the favourite stays
    probe
        .batch_execute(
            "CREATE TRIGGER pg1_fail_audit BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION pg1_fail();",
        )
        .await
        .unwrap();
    let refused = repository.delete(made.id, user, Some("198.51.100.1")).await;
    assert!(
        matches!(refused, Err(RepoError::Internal(_))),
        "{refused:?}"
    );
    assert_eq!(
        repository.list(cluster).await.unwrap().len(),
        1,
        "the delete was rolled back with its audit row"
    );
    probe
        .batch_execute("DROP TRIGGER pg1_fail_audit ON audit_log")
        .await
        .unwrap();
    let audit_before = fixture.audit(cluster).await.len();

    // (c) the write itself fails: no audit row
    probe
        .batch_execute(
            "CREATE TRIGGER pg1_fail_write BEFORE INSERT OR DELETE ON process_favorites FOR EACH ROW EXECUTE FUNCTION pg1_fail();",
        )
        .await
        .unwrap();
    assert!(
        repository
            .create(
                new_favorite(user, cluster, "pg1-never"),
                Some("198.51.100.1")
            )
            .await
            .is_err()
    );
    assert!(
        repository
            .delete(made.id, user, Some("198.51.100.1"))
            .await
            .is_err()
    );
    assert_eq!(
        fixture.audit(cluster).await.len(),
        audit_before,
        "a write that failed wrote no audit row"
    );
    assert_eq!(repository.list(cluster).await.unwrap().len(), 1);
    probe
        .batch_execute("DROP TRIGGER pg1_fail_write ON process_favorites")
        .await
        .unwrap();

    // and with nothing planted the same calls work
    assert!(
        repository
            .delete(made.id, user, Some("198.51.100.1"))
            .await
            .unwrap()
    );
}

/// Every write of the repository runs under the in-tree transaction limits (`set_local_timeouts` first: 5 s lock, 15 s statement,
/// 30 s idle in transaction): a trigger on the audit table stamps what the SERVER says those settings are into the row the
/// transaction writes. Without the call the settings are the session's (`0`: no limit).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_writes_of_the_repository_run_under_the_transaction_limits() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (fixture, user, cluster) = world(&db).await;
    let repository = db.repository(2);
    let mut probe = db.connection().await;
    probe
        .batch_execute(
            "CREATE FUNCTION pg1_settings() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
               NEW.ip := current_setting('lock_timeout') || '/' || current_setting('statement_timeout') || '/' \
                         || current_setting('idle_in_transaction_session_timeout'); RETURN NEW; END $$; \
             CREATE TRIGGER pg1_settings BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION pg1_settings();",
        )
        .await
        .unwrap();
    let made = match repository
        .create(
            new_favorite(user, cluster, "pg1-limits"),
            Some("203.0.113.5"),
        )
        .await
        .unwrap()
    {
        CreateOutcome::Created(row) => row,
        CreateOutcome::Duplicate => panic!("a new pattern"),
    };
    assert!(
        repository
            .delete(made.id, user, Some("203.0.113.5"))
            .await
            .unwrap()
    );
    let trail = fixture.audit(cluster).await;
    assert_eq!(trail.len(), 2, "{trail:?}");
    for entry in &trail {
        assert_eq!(
            entry.client_ip.as_deref(),
            Some("5s/15s/30s"),
            "the {} ran under the limits of the in-tree transactions",
            entry.action
        );
    }
}

/// QA F6: a server error whose message and detail quote the bound value (a 22P02 `invalid input syntax`, a 22023
/// `invalid parameter value`, a unique violation's `Key (..)=(..)`) reaches the caller as the port's error with NONE of the
/// value in it, in `Display` or in `Debug`. The values are secret-looking; the repository's statements bind them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_bound_value_never_reaches_the_error_the_caller_gets() {
    let _ = NEEDS_DATABASE;
    const SECRET: &str = "hunter2-secret-pattern";
    let db = FavoritesDb::create().await;
    let (_fixture, user, cluster) = world(&db).await;
    let repository = db.repository(4);
    let mut probe = db.connection().await;

    for (code, expected) in [
        ("22P02", "Internal"),
        ("22023", "Internal"),
        ("22003", "Internal"),
        ("23514", "Internal"),
        // the classified ones copy a constraint name, never the value
        ("23505", "Conflict"),
        ("23503", "Reference"),
        ("23502", "NotNull"),
        ("40001", "Retryable"),
        ("40P01", "Retryable"),
        ("55P03", "LockNotAvailable"),
        ("57014", "Timeout"),
    ] {
        probe
            .batch_execute(&format!(
                "CREATE OR REPLACE FUNCTION pg1_leak() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
                   RAISE EXCEPTION 'invalid input syntax: \"%\"', NEW.cmdline_pattern \
                     USING ERRCODE = '{code}', DETAIL = 'Key (cmdline_pattern)=(' || NEW.cmdline_pattern || ') is bad.', \
                           CONSTRAINT = 'a_constraint', COLUMN = 'a_column'; \
                 END $$; \
                 DROP TRIGGER IF EXISTS pg1_leak ON process_favorites; \
                 CREATE TRIGGER pg1_leak BEFORE INSERT ON process_favorites FOR EACH ROW EXECUTE FUNCTION pg1_leak();"
            ))
            .await
            .unwrap();
        let error = repository
            .create(new_favorite(user, cluster, SECRET), Some("198.51.100.1"))
            .await
            .expect_err("the trigger raises");
        let shown = format!("{error} | {error:?}");
        assert!(
            !shown.contains(SECRET) && !shown.contains("hunter2") && !shown.contains("Key ("),
            "SQLSTATE {code}: the error holds a bound value or the server's detail: {shown}"
        );
        assert!(
            format!("{error:?}").starts_with(expected),
            "SQLSTATE {code} should be `{expected}`: {error:?}"
        );
    }
}

/// A statement that meets a connection the server killed: the repository answers `ConnectionLost` for it (the old pool
/// answered a 500 for this: a statement on a dropped connection) and the NEXT call works on a replacement (the pool's
/// verified checkout, or the condemned connection).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_connection_killed_under_the_repository_is_replaced_for_the_next_call() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (_fixture, _user, cluster) = world(&db).await;
    let pool = db.pool(2);
    let repository = Arc::new(vezha_adapter_postgres::PgProcessFavorites::new(
        pool.clone(),
    ));
    assert!(repository.list(cluster).await.unwrap().is_empty());
    // find the pool's connection and kill it from outside
    let victim = {
        let mut conn = pool.get().await.unwrap();
        pid(&mut conn).await
    };
    let mut admin = db.connection().await;
    admin
        .batch_execute(&format!("SELECT pg_terminate_backend({victim})"))
        .await
        .unwrap();
    // the checkout verifies the idle connection (`SELECT 1`), finds it dead and opens another: the call works
    assert!(repository.list(cluster).await.unwrap().is_empty());
    assert_eq!(
        pool.stats().size,
        1,
        "the dead connection was replaced, not added to"
    );
}
