//! VEZHA-33 D3 TL review F1: the attach against the server delete.
//!
//! The attach (`assign_license_to_server`: the server's and the licence's advisory locks, then ONE
//! statement) and `delete_server` (`SELECT .. FOR UPDATE` of the server's row, then
//! `DELETE_SERVER_SQL`, whose foreign-key cascade deletes the server's assignments) took the same two
//! kinds of row in opposite orders:
//!
//! * the attach's statement first UPDATEs the server's active assignments (its `released` step: the
//!   row locks) and only at the end of the statement, when the queued foreign-key check of the new
//!   assignment runs, asks for the `FOR KEY SHARE` of the servers' row;
//! * the delete holds that row `FOR UPDATE` and then waits, in the cascade, for the assignment rows the
//!   attach holds.
//!
//! The database broke the cycle after its `deadlock_timeout` (1 s) with ONE victim, a 500 (the attach)
//! or a failed delete. Nothing was corrupted (both transactions are all or nothing), but both requests
//! stalled for a second and one of them failed, on a server that holds a licence (every enrolled
//! server does: the trial). Found by the QA-fix batch under CPU load (a storm test counted one
//! deadlock and tolerated it, "F7"); the TL review made it deterministic as a pinned defect: a raw
//! session plays the two statements of `delete_server`, and the real attach route runs between them.
//!
//! FIXED at integration 5 (the TL's patch): the attach takes the server's row `FOR KEY SHARE` right
//! after `lock_server_licenses`, before the statement, and answers the not-found of a server that is
//! gone. The pin is flipped: the attach waits at that first statement (it holds no assignment row
//! yet), the delete goes through, and the attach answers 404 `0x00FF0003`: no victim, no stall.

use axum::http::StatusCode;

use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call,
    connect_postgres, scalar,
};

const ADVISORY_LOCKS: &str = "SELECT count(*)::text FROM pg_locks \
     WHERE locktype = 'advisory' \
       AND database = (SELECT oid FROM pg_database WHERE datname = current_database())";
const IDLE_IN_TX: &str = "SELECT count(*)::text FROM pg_stat_activity \
     WHERE datname = current_database() AND state LIKE 'idle in transaction%' \
       AND pid <> pg_backend_pid()";

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_attach_and_the_server_delete_do_not_deadlock_and_the_attach_to_the_deleted_server_is_the_not_found()
 {
    assert_clean_environment();
    let built: Built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let url = built.app.db.as_ref().unwrap().url().to_string();
    let fixture = built.fixture.as_ref().expect("a database app");
    let cluster = fixture.id("cluster_id").to_string();
    let owner = fixture.id("owner_user_id").to_string();
    let admin_user = fixture.id("platform_admin_user_id").to_string();

    // a server of its own that holds a licence in force (what an enrolled server has), and a second
    // licence in force to attach to it
    let server = uuid::Uuid::new_v4();
    let held = uuid::Uuid::new_v4();
    let attached = uuid::Uuid::new_v4();
    let admin = connect_postgres(&url, "d3-tl-admin")
        .await
        .expect("connect");
    admin
        .batch_execute(&format!(
            "INSERT INTO servers (id, cluster_id, name, hostname, os, pinned_ip, platform_paused, \
                                  ingest_mode, ip_stick_mode) \
             VALUES ('{server}', '{cluster}', 'tl-doomed', 'doomed.test', 'linux', '', false, \
                     'Active', true); \
             INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, \
                                   created_by_user_id) \
             VALUES ('{held}', '{owner}', 'Level360', '2020-01-01', 12, '2099-12-31', '{admin_user}'), \
                    ('{attached}', '{owner}', 'Level360', '2020-01-01', 12, '2099-12-31', '{admin_user}'); \
             INSERT INTO server_license_assignments (id, server_id, license_id, activates_at) \
             VALUES (gen_random_uuid(), '{server}', '{held}', '2020-01-01')"
        ))
        .await
        .expect("the world of the race");

    // the first statement of `delete_server`: the server's row, FOR UPDATE, held to the commit
    let holder = connect_postgres(&url, "d3-tl-delete")
        .await
        .expect("connect");
    holder
        .batch_execute(&format!(
            "BEGIN; SELECT 1 FROM servers WHERE id = '{server}' FOR UPDATE"
        ))
        .await
        .expect("lock the server's row");
    let probe = connect_postgres(&url, "d3-tl-probe")
        .await
        .expect("connect");

    let path = format!("/api/clusters/{cluster}/servers/{server}/license-assignments");
    let body = format!(r#"{{"licenseId":"{attached}"}}"#);
    let attach = call(&built, Some(Who::Admin), "POST", &path, Some(&body));
    // the attach is SEEN queued at the server's row (its first lock after the advisory ones; it holds
    // no assignment row), then the second statement of `delete_server` runs: no cycle
    let delete = async {
        let waited = crate::pg_test_harness::wait_for_a_queued_statement(
            &probe,
            // VEZHA-29 S-RAW-11 (701.1): the attach is the licence port's unit now; its lock of the server's row is the typed `FOR KEY SHARE` read
            "SELECT \"servers\".\"cluster_id\" FROM \"servers\"",
        )
        .await;
        let deleted = holder
            .batch_execute(&format!("DELETE FROM servers WHERE id = '{server}'"))
            .await;
        let victim = match &deleted {
            Ok(()) => {
                holder.batch_execute("COMMIT").await.expect("commit");
                false
            }
            Err(error) => {
                let deadlock =
                    error.code() == Some(&tokio_postgres::error::SqlState::T_R_DEADLOCK_DETECTED);
                holder.batch_execute("ROLLBACK").await.expect("rollback");
                assert!(
                    deadlock,
                    "the delete failed, but not as a deadlock: {error}"
                );
                true
            }
        };
        (waited, victim)
    };
    let (answer, (waited, delete_is_the_victim)) = futures_util::future::join(attach, delete).await;
    assert!(
        waited.is_ok(),
        "the attach must be seen waiting in its statement: {}",
        waited.unwrap_err()
    );

    // FIXED: nobody is the victim; the delete went through and the attach to the server that is gone
    // answers the not-found (it was a 500 or a failed delete)
    assert!(
        !delete_is_the_victim,
        "the delete must not be the victim of a deadlock"
    );
    assert_eq!(
        answer.status,
        StatusCode::NOT_FOUND,
        "the attach to a deleted server: {}",
        answer.text()
    );
    assert!(
        answer.text().contains("0x00FF0003"),
        "the not-found of the server: {}",
        answer.text()
    );
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT (SELECT count(*) FROM servers WHERE id = '{server}')::text \
                 || '|' || (SELECT count(*) FROM server_license_assignments \
                            WHERE server_id = '{server}' OR license_id = '{attached}')::text"
            )
        )
        .await,
        "0|0",
        "the server and every assignment of it are gone, the attach wrote nothing"
    );
    assert_eq!(scalar(&built, ADVISORY_LOCKS).await, "0", "no lock is left");
    assert_eq!(
        scalar(&built, IDLE_IN_TX).await,
        "0",
        "no transaction is left"
    );
}
