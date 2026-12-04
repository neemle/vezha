//! VEZHA-208 S9b: what the notification policy store keeps in its tables, on a real database: the stored form of a row,
//! a notice and a decision (pinned as the text the database holds), the envelope of a version this build does not know,
//! and the rows at a scale. Database tier (`#[ignore]`d: it needs `VEZHA_TEST_DATABASE_URL`); every database is its
//! own, and no assertion reads a counter that another test, or the server, also moves.
mod common;

use std::sync::Arc;
use std::time::Instant;

use common::NEEDS_DATABASE;
use common::policy_db::{alert_row, full_change, id, key, policy_store, request, text_of, world};
use diesel_async::SimpleAsyncConnection;
use uuid::Uuid;
use vezha_adapter_postgres::PgNotificationPolicy;
use vezha_application::testing::{POLICY_T0, PolicyFixture};
use vezha_application::{CommitOutcome, NotificationPolicyRepo, RepoError, StateChange};

async fn committed(repo: &dyn NotificationPolicyRepo, cluster: Uuid, change: StateChange) -> i64 {
    match repo.commit(cluster, change).await {
        Ok(CommitOutcome::Committed { version }) => version,
        other => panic!("{other:?}"),
    }
}

fn key_json(cluster: Uuid) -> serde_json::Value {
    serde_json::json!({
        "cluster": cluster.to_string(), "server": id(2).to_string(), "rule": id(1).to_string(), "dim": "d"
    })
}

async fn stored(
    db: &common::favorites_db::FavoritesDb,
    column: &str,
    table: &str,
) -> serde_json::Value {
    let sql = format!("SELECT {column}::text AS text FROM {table}");
    serde_json::from_str(&text_of(db, &sql).await).unwrap()
}

/// The stored form of a row is part of the schema: pinned here as the text the database holds (envelope version 1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_stored_form_of_a_row_a_notice_and_a_decision_is_pinned() {
    let _ = NEEDS_DATABASE;
    let (db, _fixture, cluster) = world().await;
    let repo = policy_store(&db, 4);
    committed(repo.as_ref(), cluster, full_change(cluster, 0)).await;
    let alert = serde_json::json!({
        "key": key_json(cluster), "labels": {}, "severity": "Warning", "opened_at": POLICY_T0,
        "external_flapping": false, "acked": null, "chains": [], "notified": []
    });
    let row = stored(&db, "body", "notification_policy_rows").await;
    assert_eq!(row, serde_json::json!({"v": 1, "body": alert}));
    let notice = serde_json::json!({
        "kind": "Alert", "keys": [key_json(cluster)], "severity": "Warning",
        "target": {"Channel": id(11).to_string()}, "route": id(5).to_string(), "step": 0, "opened_at": POLICY_T0
    });
    let sent = stored(&db, "notice", "notification_policy_outbox").await;
    assert_eq!(sent, serde_json::json!({"v": 1, "body": notice}));
    let decision =
        serde_json::json!({"Record": {"key": key_json(cluster), "what": {"Opened": "Warning"}}});
    let logged = stored(&db, "decision", "notification_policy_log").await;
    assert_eq!(logged, serde_json::json!({"v": 1, "body": decision}));
    let name = text_of(&db, "SELECT row_key AS text FROM notification_policy_rows").await;
    assert_eq!(name, key(cluster, 1).dedupe_key());
}

/// A value of an envelope version this build does not know is an error that names the version, never a guess; so is
/// a body that does not load (the call fails whole).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_row_of_an_unknown_version_or_a_corrupt_body_fails_the_read_and_says_why() {
    let _ = NEEDS_DATABASE;
    let (db, _fixture, cluster) = world().await;
    let repo = policy_store(&db, 4);
    let mut probe = db.connection().await;
    for (damage, expect) in [
        ("jsonb_set(body, '{v}', '2')", "version 2"),
        ("jsonb_set(body, '{v}', '\"1\"')", "no version"),
        ("'[]'::jsonb", "not an envelope"),
        ("jsonb_set(body, '{body}', '[1]')", "does not load"),
    ] {
        committed(repo.as_ref(), cluster, full_change(cluster, 0)).await;
        let update = format!("UPDATE notification_policy_rows SET body = {damage}");
        probe.batch_execute(&update).await.unwrap();
        let asked = request(vec![key(cluster, 1)], POLICY_T0, false);
        match repo.load_slice(cluster, &asked).await {
            Err(RepoError::Internal(text)) => assert!(text.contains(expect), "{expect}: {text}"),
            other => panic!("{expect}: {other:?}"),
        }
        let clear = "DELETE FROM notification_policy_rows; DELETE FROM notification_policy_clusters; \
                     DELETE FROM notification_policy_outbox; DELETE FROM notification_policy_log";
        probe.batch_execute(clear).await.unwrap();
    }
}

/// Writes 20 000 alert rows into `cluster`, 1 000 a commit; the rule 7777 is due at once, the others a day later.
async fn fill(repo: &PgNotificationPolicy, cluster: Uuid) {
    let mut version = 0;
    for chunk in 0..20u128 {
        let mut change = StateChange::empty(version, POLICY_T0);
        for n in 0..1_000u128 {
            let rule = chunk * 1_000 + n + 1;
            let wake = if rule == 7_777 {
                POLICY_T0
            } else {
                POLICY_T0 + 100_000
            };
            change
                .alerts
                .upsert
                .push(alert_row(cluster, rule, POLICY_T0, Some(wake)));
        }
        let started = Instant::now();
        version = committed(repo, cluster, change).await;
        if chunk == 19 {
            eprintln!(
                "commit of 1000 rows into a cluster of 19000: {:?}",
                started.elapsed()
            );
        }
    }
}

/// A slice of one key among the rows of `fill` holds that alert and the one row that is due.
async fn one_key_and_the_due_row_come_back(repo: &PgNotificationPolicy, cluster: Uuid) {
    let started = Instant::now();
    let asked = request(vec![key(cluster, 12_345)], POLICY_T0 + 1, true);
    let one = repo.load_slice(cluster, &asked).await.unwrap();
    eprintln!(
        "slice of one key and the due rows among 40000: {:?}",
        started.elapsed()
    );
    let mut found: Vec<String> = one.alerts.keys().cloned().collect();
    found.sort();
    let mut expected = vec![
        key(cluster, 12_345).dedupe_key(),
        key(cluster, 7_777).dedupe_key(),
    ];
    expected.sort();
    assert_eq!(found, expected);
    assert_eq!(one.wakeup, Some(POLICY_T0));
}

/// 20 000 alert rows in one cluster and 20 000 in another: an event reads the rows it needs, not the cluster.
/// Correctness is asserted; the times are printed for the record (`--nocapture`), a loaded host is not a reason to
/// fail.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_slice_of_one_alert_among_forty_thousand_rows_holds_that_alert_and_the_due_ones() {
    let _ = NEEDS_DATABASE;
    let (db, fixture, cluster) = world().await;
    let other = fixture.cluster().await;
    let repo: Arc<_> = policy_store(&db, 8);
    fill(&repo, cluster).await;
    fill(&repo, other).await;
    one_key_and_the_due_row_come_back(&repo, cluster).await;
    let all_due = request(Vec::new(), POLICY_T0 + 200_000, true);
    let slice = repo.load_slice(cluster, &all_due).await.unwrap();
    assert_eq!(
        slice.alerts.len(),
        1_000,
        "the limit of the request holds among 20000 due rows"
    );
    assert!(slice.more_due);
    let rows = text_of(
        &db,
        "SELECT count(*)::text AS text FROM notification_policy_rows",
    )
    .await;
    assert_eq!(rows, "40000");
}
