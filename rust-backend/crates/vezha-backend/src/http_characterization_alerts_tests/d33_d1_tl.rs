//! VEZHA-33 wave A, slice D1, tech-lead review: the lock the rule write takes on its group
//! (`FOR KEY SHARE`, QA-fix finding 1) against the cascade of a cluster delete.
//!
//! Both `alert_rule_groups` and `alert_rules` have a foreign key to `clusters` with `ON DELETE
//! CASCADE`, and the rule INSERT (which holds the group's key-share lock for the whole transaction)
//! needs the cluster row for its own foreign-key check at the end of the statement, while the
//! cluster delete holds the cluster row and its cascade needs the group row. Two lock orders, one
//! cycle: the database reports a deadlock (SQLSTATE 40P01) after `deadlock_timeout` and aborts one of
//! the two. Before the QA fix the rule write held no lock on a group, so this cycle did not exist
//! for the rule create. Pinned here as a defect (flip the assertion when it is fixed); nothing
//! asserts a process-global counter.

use std::time::Duration;

use super::*;

const GROUPS: &str = "/api/clusters/{cluster_id}/alert-rule-groups";
const RULES_PATH: &str = "/api/clusters/{cluster_id}/alert-rules";
const RULE_BODY_IN_GROUP: &str = r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":71,"critEnabled":false,"groupId":"{group}"}"#;

/// Waits until a statement whose text contains `like` sleeps in a planted `pg_sleep` trigger.
async fn wait_parked(probe: &tokio_postgres::Client, like: &str) {
    for _ in 0..400 {
        let parked: i64 = probe
            .query_one(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
                 AND wait_event = 'PgSleep' AND query LIKE $1",
                &[&format!("%{like}%")],
            )
            .await
            .unwrap()
            .get(0);
        if parked > 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no statement with `{like}` ever reached the planted trigger");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tl_pinned_a_rule_create_in_a_group_and_a_cluster_delete_end_in_a_database_deadlock() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let made = call(&built, Some(Who::Owner), "POST", GROUPS, Some(GROUP_BODY)).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
    let group = made.json()["id"].as_str().expect("a group id").to_string();
    // the rule INSERT is parked for 2.5 s AFTER the transaction took the group's key-share lock
    run_sql(
        &built,
        "CREATE FUNCTION tl_d1_park() RETURNS trigger LANGUAGE plpgsql AS \
         $f$ BEGIN PERFORM pg_sleep(2.5); RETURN NEW; END $f$; \
         CREATE TRIGGER tl_d1_park BEFORE INSERT ON alert_rules \
         FOR EACH ROW EXECUTE FUNCTION tl_d1_park()",
    )
    .await;
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let probe = connect_postgres(&url, "tl-deadlock-probe")
        .await
        .expect("a probe");
    let deleter = connect_postgres(&url, "tl-deadlock-cluster-delete")
        .await
        .expect("a second probe");
    let delete_sql = built
        .fixture
        .as_ref()
        .expect("a database app")
        .resolve("DELETE FROM clusters WHERE id = '{cluster_id}'");
    let body = RULE_BODY_IN_GROUP.replace("{group}", &group);
    let create = call(&built, Some(Who::Owner), "POST", RULES_PATH, Some(&body));
    let cluster_delete = async {
        wait_parked(&probe, "INSERT INTO alert_rules").await;
        deleter.batch_execute(&delete_sql).await
    };
    let (rule, deleted) = futures_util::future::join(create, cluster_delete).await;

    // The deadlock detector's own count of this test database (a private database: no other test
    // moves it). Its statistics are flushed with a delay, so it is polled. A create that failed for
    // another reason (the cluster it names is gone: a foreign-key error, also a 500) does not count.
    let mut deadlocks: i64 = 0;
    for _ in 0..120 {
        deadlocks = probe
            .query_one(
                "SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        if deadlocks > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let deadlock_in_delete = deleted
        .as_ref()
        .err()
        .and_then(|err| err.code())
        .is_some_and(|state| state.code() == "40P01");
    // pinned defect: the database reports a deadlock between the two requests, and one of them is
    // its victim (the rule create answers 500, or the cluster delete fails with SQLSTATE 40P01)
    assert!(
        deadlocks >= 1,
        "no deadlock this time: create {} {}, cluster delete {:?}",
        rule.status,
        rule.text(),
        deleted.as_ref().err().map(|e| e.to_string())
    );
    assert!(
        deadlock_in_delete || rule.status == StatusCode::INTERNAL_SERVER_ERROR,
        "a deadlock was counted, yet both requests completed"
    );
}
