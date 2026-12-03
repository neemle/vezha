//! VEZHA-208 S9b: the contract suite of the notification policy store
//! (`vezha_application::testing::port_contract_notification_policy_repo`), the same text that runs against the
//! in-memory double in the application crate, run against the REAL adapter on a database of its own (the baseline
//! schema, with the S9b migration in it). A double and an adapter that disagree on one line of it are a bug in one of
//! them. Database tier (`#[ignore]`d: it needs `VEZHA_TEST_DATABASE_URL`).
//!
//! Then the adapter's own facts the port does not express and that need real concurrency or a planted failure: the
//! commit is ONE unit when a later statement fails (a planted trigger), the compare-and-set with many writers, and a
//! slice that is one snapshot with its version. (`policy_stored_form.rs` holds the stored form, the envelope and the
//! scale.) Every database of these tests is its own: no assertion reads a counter that another test, or the server,
//! also moves.
mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use common::policy_db::{
    RealPolicyFixture, a_notice, alert_row, full_change, key, policy_store, request, text_of, world,
};
use diesel_async::{AsyncPgConnection, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_application::testing::{POLICY_T0, port_contract_notification_policy_repo};
use vezha_application::{CommitOutcome, NewOutbox, NotificationPolicyRepo, RepoError, StateChange};
use vezha_domain::notification_policy::notice_identity;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_postgres_adapter_passes_the_policy_repo_contract() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = RealPolicyFixture::new(&db).await;
    let repo = policy_store(&db, 8);
    port_contract_notification_policy_repo(repo.as_ref(), &fixture).await;
}

async fn nothing_was_written(db: &FavoritesDb, repo: &dyn NotificationPolicyRepo, cluster: Uuid) {
    let asked = request(vec![key(cluster, 1)], POLICY_T0 + 1_000_000, true);
    let slice = repo.load_slice(cluster, &asked).await.unwrap();
    assert_eq!(slice.version, 0, "the version did not move");
    assert!(
        slice.alerts.is_empty() && slice.groups.is_empty(),
        "no state row was written"
    );
    assert!(
        repo.pending_outbox(cluster, 10).await.unwrap().is_empty(),
        "no notice was written"
    );
    assert!(
        repo.decision_log(cluster, 10).await.unwrap().is_empty(),
        "no decision was logged"
    );
    for table in [
        "notification_policy_rows",
        "notification_policy_outbox",
        "notification_policy_log",
    ] {
        let count = text_of(db, &format!("SELECT count(*)::text AS text FROM {table}")).await;
        assert_eq!(count, "0", "{table} holds a row of a commit that failed");
    }
}

/// A trigger that refuses every insert into `table`.
async fn plant_failing_trigger(probe: &mut AsyncPgConnection, table: &str, trigger: &str) {
    let sql = format!(
        "CREATE FUNCTION {trigger}() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN RAISE EXCEPTION 'planted' USING ERRCODE = 'P0001'; END $$; \
         CREATE TRIGGER {trigger} BEFORE INSERT ON {table} \
         FOR EACH ROW EXECUTE FUNCTION {trigger}();"
    );
    probe.batch_execute(&sql).await.unwrap();
}

/// Removes the trigger.
async fn remove_trigger(probe: &mut AsyncPgConnection, table: &str, trigger: &str) {
    let sql = format!("DROP TRIGGER {trigger} ON {table}; DROP FUNCTION {trigger}();");
    probe.batch_execute(&sql).await.unwrap();
}

/// Removes every row of the four tables.
async fn remove_every_row(probe: &mut AsyncPgConnection) {
    probe
        .batch_execute(
            "DELETE FROM notification_policy_log; DELETE FROM notification_policy_outbox; \
             DELETE FROM notification_policy_rows; DELETE FROM notification_policy_clusters;",
        )
        .await
        .unwrap();
}

/// VEZHA-208 S9b: the state, the notice and the log row are one unit. A statement that fails AFTER the others ran
/// rolls all of them back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_commit_whose_last_statement_fails_leaves_no_state_no_notice_and_no_log() {
    let _ = NEEDS_DATABASE;
    let (db, _fixture, cluster) = world().await;
    let repo = policy_store(&db, 4);
    let mut probe = db.connection().await;
    for (table, trigger) in [
        ("notification_policy_log", "s9b_fail_log"),
        ("notification_policy_outbox", "s9b_fail_outbox"),
    ] {
        plant_failing_trigger(&mut probe, table, trigger).await;
        let refused = repo.commit(cluster, full_change(cluster, 0)).await;
        assert!(
            matches!(refused, Err(RepoError::Internal(_))),
            "{table}: {refused:?}"
        );
        nothing_was_written(&db, repo.as_ref(), cluster).await;
        remove_trigger(&mut probe, table, trigger).await;
        let again = repo.commit(cluster, full_change(cluster, 0)).await;
        let expected = Ok(CommitOutcome::Committed { version: 1 });
        assert_eq!(
            again, expected,
            "the same change commits once the trigger is gone"
        );
        remove_every_row(&mut probe).await;
    }
}

/// Reads the version, writes one alert row and one notice at that version, and retries after a conflict; the version it
/// won and the conflicts it lost.
async fn write_until_committed(
    repo: std::sync::Arc<vezha_adapter_postgres::PgNotificationPolicy>,
    cluster: Uuid,
    writer: u128,
) -> (i64, u32) {
    let mut conflicts = 0u32;
    loop {
        let read = repo
            .load_slice(cluster, &request(Vec::new(), POLICY_T0, false))
            .await
            .unwrap();
        let mut change = StateChange::empty(read.version, POLICY_T0);
        change
            .alerts
            .upsert
            .push(alert_row(cluster, 100 + writer, POLICY_T0, None));
        let notice = a_notice(cluster, writer as u32);
        change.outbox.push(NewOutbox {
            identity: notice_identity(&notice),
            notice,
        });
        match repo.commit(cluster, change).await.unwrap() {
            CommitOutcome::Committed { version } => return (version, conflicts),
            CommitOutcome::Conflict => conflicts += 1,
        }
    }
}

/// A conflict is decided by the database, not by the order of the calls: many writers read the same version and
/// race; each commit is retried after a conflict, and in the end every row, every notice and every version is there
/// exactly once.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn concurrent_writers_win_one_at_a_time_and_lose_nothing() {
    let _ = NEEDS_DATABASE;
    let (db, _fixture, cluster) = world().await;
    let repo = policy_store(&db, 16);
    let writers: u128 = 12;
    let tasks: Vec<_> = (0..writers)
        .map(|writer| tokio::spawn(write_until_committed(repo.clone(), cluster, writer)))
        .collect();
    let mut versions = Vec::new();
    for task in tasks {
        versions.push(task.await.unwrap().0);
    }
    versions.sort_unstable();
    assert_eq!(
        versions,
        (1..=writers as i64).collect::<Vec<_>>(),
        "every version was won by exactly one writer"
    );
    every_write_landed(repo.as_ref(), cluster, writers).await;
}

async fn every_write_landed(repo: &dyn NotificationPolicyRepo, cluster: Uuid, writers: u128) {
    let keys = (0..writers).map(|w| key(cluster, 100 + w)).collect();
    let slice = repo
        .load_slice(cluster, &request(keys, POLICY_T0, false))
        .await
        .unwrap();
    assert_eq!(slice.alerts.len(), writers as usize, "no row was lost");
    assert_eq!(slice.version, writers as i64);
    let pending = repo.pending_outbox(cluster, 100).await.unwrap();
    assert_eq!(
        pending.len(),
        writers as usize,
        "every notice was written once"
    );
    let mut steps: Vec<u32> = pending.iter().map(|e| e.notice.step).collect();
    steps.sort_unstable();
    assert_eq!(steps, (0..writers as u32).collect::<Vec<_>>());
    let order: Vec<i64> = pending.iter().map(|e| e.id).collect();
    assert!(
        order.windows(2).all(|pair| pair[0] < pair[1]),
        "in the order of the commits"
    );
}

/// Commits `commits` versions, each writing two rows stamped with the version it makes.
async fn commit_stamped_versions(
    repo: std::sync::Arc<vezha_adapter_postgres::PgNotificationPolicy>,
    cluster: Uuid,
    commits: i64,
) {
    for next in 1..=commits {
        let mut change = StateChange::empty(next - 1, POLICY_T0);
        change
            .alerts
            .upsert
            .push(alert_row(cluster, 1, next, Some(next)));
        change
            .alerts
            .upsert
            .push(alert_row(cluster, 2, next, Some(next)));
        let outcome = repo.commit(cluster, change).await.unwrap();
        assert_eq!(outcome, CommitOutcome::Committed { version: next });
    }
}

/// Reads `reads` slices and checks that every row carries the version of its slice.
async fn read_slices_of_one_version(
    repo: std::sync::Arc<vezha_adapter_postgres::PgNotificationPolicy>,
    cluster: Uuid,
    reads: u32,
) {
    let keys = vec![key(cluster, 1), key(cluster, 2)];
    for _ in 0..reads {
        let slice = repo
            .load_slice(cluster, &request(keys.clone(), POLICY_T0, false))
            .await
            .unwrap();
        for row in slice.alerts.values() {
            assert_eq!(
                row.value.opened_at, slice.version,
                "a slice mixed two versions"
            );
        }
        assert_eq!(slice.alerts.len(), if slice.version == 0 { 0 } else { 2 });
    }
}

/// The version a slice reports is the version of the rows it holds, while another connection commits all the time: a
/// row written at version N carries N in `opened_at`, so a slice that mixed versions would show it.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_slice_is_one_snapshot_whose_version_is_the_version_of_its_rows() {
    let _ = NEEDS_DATABASE;
    let (db, _fixture, cluster) = world().await;
    let repo = policy_store(&db, 16);
    let writer = tokio::spawn(commit_stamped_versions(repo.clone(), cluster, 150));
    let readers: Vec<_> = (0..3)
        .map(|_| tokio::spawn(read_slices_of_one_version(repo.clone(), cluster, 100)))
        .collect();
    writer.await.unwrap();
    for reader in readers {
        reader.await.unwrap();
    }
}
