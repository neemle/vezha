//! BERSERK RUN 1, stage 2 (VEZHA-80): the tests the run owed for "customer block / unblock / delete
//! ask Keycloak first, under a per-target lock".
//!
//! Owed (debt comment of the ticket): a database test of the lock excluding a block from an
//! unblock on one target, the write failing AFTER a successful Keycloak call (and its retry), the
//! lock guard's clean-up when another caller waits (`Arc::strong_count <= 3`), and the planted
//! reorder mutation. (The promotion between the read and the write is in `s2_vezha88`.) Every test
//! fails when the behaviour it names is removed (planted failures in TESTING.md "BERSERK stage 2
//! (VEZHA-80)").

use axum::http::StatusCode;
use uuid::Uuid;

use super::s2_vezha88::kc;
use super::s2_vezha91::sql;
use super::{
    Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of, scalar,
};
use crate::oidc_stub::AdminHoldPoint;
use crate::{CUSTOMER_ACTION_LOCKS, lock_customer_action};

const BLOCK: &str = "/api/platform-admin/customers/{outsider_user_id}/block";
const UNBLOCK: &str = "/api/platform-admin/customers/{outsider_user_id}/unblock";

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_block_and_an_unblock_of_one_customer_run_one_after_the_other() {
    // VEZHA-80: the lock is per target. While the block is parked in its Keycloak token call, the
    // unblock of the SAME customer makes no Keycloak call and does not finish; after the release
    // the block completes first and the unblock second, so the last word (Keycloak enabled, the
    // row unblocked) is the unblock's.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let hold = built.app.stub.hold_admin_call(AdminHoldPoint::Token);
    let block = call(&built, Some(Who::Admin), "POST", BLOCK, None);
    let unblock = async {
        hold.reached().await;
        let second = call(&built, Some(Who::Admin), "POST", UNBLOCK, None);
        tokio::pin!(second);
        let early = tokio::time::timeout(std::time::Duration::from_millis(500), &mut second).await;
        assert!(
            early.is_err(),
            "the unblock ran while the block of the same customer was in flight"
        );
        assert_eq!(
            kc(&built).len(),
            1,
            "only the parked token call of the block: {:?}",
            kc(&built)
        );
        hold.release();
        second.await
    };
    let (block, unblock) = tokio::join!(block, unblock);
    assert_eq!(block.status, StatusCode::NO_CONTENT, "{}", block.text());
    assert_eq!(unblock.status, StatusCode::NO_CONTENT, "{}", unblock.text());
    let calls = built.app.stub.admin_calls();
    let users: Vec<&str> = calls
        .iter()
        .filter(|c| c.method == "PUT")
        .map(|c| c.body.as_str())
        .collect();
    assert_eq!(users.len(), 2, "{calls:?}");
    assert!(
        users[0].contains("false") && users[1].contains("true"),
        "{users:?}"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT (blocked_at IS NULL)::text FROM app_users WHERE id = '{outsider_user_id}'"
        )
        .await,
        "true"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_database_write_that_fails_after_keycloak_answered_changes_nothing_and_the_retry_completes()
 {
    // VEZHA-80: Keycloak first, then the write. When the WRITE fails (a constraint that refuses
    // the new value, in this test's own database) the answer is a 500, Keycloak was already
    // asked, the row is as it was, and the retry (constraint gone) completes. The routes and what
    // the failing statement would have written:
    assert_clean_environment();
    for (what, method, route, constraint, column_unchanged) in [
        (
            "block",
            "POST",
            BLOCK,
            "CHECK (blocked_at IS NULL)",
            "SELECT (blocked_at IS NULL)::text FROM app_users WHERE id = '{outsider_user_id}'",
        ),
        (
            "unblock",
            "POST",
            "/api/platform-admin/customers/{blocked_user_id}/unblock",
            "CHECK (blocked_at IS NOT NULL)",
            "SELECT (blocked_at IS NOT NULL)::text FROM app_users WHERE id = '{blocked_user_id}'",
        ),
        (
            "delete",
            "DELETE",
            "/api/platform-admin/customers/{outsider_user_id}",
            "CHECK (deleted_at IS NULL)",
            "SELECT (deleted_at IS NULL)::text FROM app_users WHERE id = '{outsider_user_id}'",
        ),
    ] {
        let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
        sql(
            &built,
            &format!("ALTER TABLE app_users ADD CONSTRAINT s2_refuse_write {constraint} NOT VALID"),
        )
        .await;
        let failed = call(&built, Some(Who::Admin), method, route, None).await;
        assert!(
            failed.status.is_server_error(),
            "{what}: {} {}",
            failed.status,
            failed.text()
        );
        assert_eq!(
            code_of(&failed).as_deref().map(|c| c.len()),
            Some(10),
            "{what}"
        );
        assert!(
            kc(&built)
                .iter()
                .any(|c| c.starts_with("PUT ") || c.starts_with("DELETE ")),
            "{what}: Keycloak was asked first: {:?}",
            kc(&built)
        );
        assert_eq!(
            scalar(&built, column_unchanged).await,
            "true",
            "{what}: row unchanged"
        );

        sql(
            &built,
            "ALTER TABLE app_users DROP CONSTRAINT s2_refuse_write",
        )
        .await;
        let retry = call(&built, Some(Who::Admin), method, route, None).await;
        assert_eq!(
            retry.status,
            StatusCode::NO_CONTENT,
            "{what} retry: {}",
            retry.text()
        );
        assert_eq!(
            scalar(&built, column_unchanged).await,
            "false",
            "{what}: the retry wrote"
        );
    }
}

#[tokio::test]
async fn the_lock_entry_of_a_customer_stays_while_another_caller_waits_and_goes_when_nobody_does() {
    // VEZHA-80: the guard removes the map entry on drop only when nobody else holds or waits for
    // the lock (`Arc::strong_count <= 3`). With a waiter queued the entry must stay, or a third
    // caller would get a NEW lock and run beside the waiter.
    let customer = Uuid::new_v4();
    let present = || {
        CUSTOMER_ACTION_LOCKS
            .get()
            .is_some_and(|m| m.lock().unwrap().contains_key(&customer))
    };
    let first = lock_customer_action(customer).await;
    assert!(present());
    let waiter = tokio::spawn(lock_customer_action(customer));
    // the waiter is queued once it holds its own clones of the lock (map + first + held + waiter's two)
    for _ in 0..200 {
        let queued = CUSTOMER_ACTION_LOCKS
            .get()
            .and_then(|m| {
                m.lock()
                    .unwrap()
                    .get(&customer)
                    .map(std::sync::Arc::strong_count)
            })
            .unwrap_or(0);
        if queued >= 5 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    drop(first);
    let second = waiter.await.expect("the waiter acquires the lock");
    assert!(present(), "the entry went while a waiter held the lock");
    // a third caller meets the SAME lock: it waits for the second guard
    let third = tokio::spawn(lock_customer_action(customer));
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(!third.is_finished(), "a third caller ran beside the holder");
    drop(second);
    let third = third.await.unwrap();
    drop(third);
    assert!(
        !present(),
        "the entry stays in the map after the last user let go"
    );
}
