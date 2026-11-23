//! BERSERK QA 1 (VEZHA-80 / VEZHA-88, independent): the lifecycle of one customer under the
//! per-customer lock and the role lock, and what the developers' tests do not name.
//!
//! * an unblock parked in Keycloak holds a DELETE of the same customer back (the per-customer
//!   lock of the delete: the delete takes the role lock too, so a lock that is missing from the
//!   delete alone is hidden from every block / delete test, but not from an unblock, which takes
//!   the per-customer lock only);
//! * a customer that was deleted answers 404 to block, unblock, delete and role change, and none
//!   of them reaches Keycloak;
//! * a block and a delete of one customer fired together end in one of the two legal orders.

use axum::http::StatusCode;

use super::s2_vezha88::kc;
use super::s2_vezha91::sql;
use super::{
    Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of, scalar,
};
use crate::oidc_stub::AdminHoldPoint;

const BLOCK: &str = "/api/platform-admin/customers/{outsider_user_id}/block";
const UNBLOCK: &str = "/api/platform-admin/customers/{outsider_user_id}/unblock";
const DELETE: &str = "/api/platform-admin/customers/{outsider_user_id}";
const ROLE: &str = "/api/platform-admin/users/{outsider_user_id}/role";

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_delete_waits_for_an_unblock_of_the_same_customer_parked_in_keycloak() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    sql(
        &built,
        "UPDATE app_users SET blocked_at = NOW() WHERE id = '{outsider_user_id}'",
    )
    .await;
    let hold = built.app.stub.hold_admin_call(AdminHoldPoint::Token);
    let unblock = call(&built, Some(Who::Admin), "POST", UNBLOCK, None);
    let delete = async {
        hold.reached().await;
        let second = call(&built, Some(Who::Admin), "DELETE", DELETE, None);
        tokio::pin!(second);
        let early = tokio::time::timeout(std::time::Duration::from_millis(500), &mut second).await;
        assert!(
            early.is_err(),
            "the delete ran while an unblock of the same customer was in flight"
        );
        assert_eq!(
            kc(&built).len(),
            1,
            "only the parked token call of the unblock: {:?}",
            kc(&built)
        );
        hold.release();
        second.await
    };
    let (unblock, delete) = tokio::join!(unblock, delete);
    assert_eq!(unblock.status, StatusCode::NO_CONTENT, "{}", unblock.text());
    assert_eq!(delete.status, StatusCode::NO_CONTENT, "{}", delete.text());
    let users: Vec<String> = built
        .app
        .stub
        .admin_calls()
        .iter()
        .filter(|c| c.path.contains("/users/"))
        .map(|c| c.method.clone())
        .collect();
    assert_eq!(
        users,
        ["PUT", "DELETE"],
        "the unblock reached Keycloak before the delete did"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT (deleted_at IS NOT NULL)::text FROM app_users WHERE id = '{outsider_user_id}'"
        )
        .await,
        "true"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_deleted_customer_is_a_404_for_every_action_and_nothing_reaches_keycloak_again() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let first = call(&built, Some(Who::Admin), "DELETE", DELETE, None).await;
    assert_eq!(first.status, StatusCode::NO_CONTENT, "{}", first.text());
    let calls_after_the_delete = kc(&built);
    assert!(!calls_after_the_delete.is_empty(), "premise");
    for (what, method, path, code, role_body) in [
        ("block", "POST", BLOCK, "0x00080022", None),
        ("unblock", "POST", UNBLOCK, "0x00080024", None),
        ("delete again", "DELETE", DELETE, "0x00080027", None),
        (
            "promote",
            "PUT",
            ROLE,
            "0x0008001E",
            Some(r#"{"isPlatformAdmin":true}"#),
        ),
        (
            "demote",
            "PUT",
            ROLE,
            "0x0008001E",
            Some(r#"{"isPlatformAdmin":false}"#),
        ),
    ] {
        let answer = call(&built, Some(Who::Admin), method, path, role_body).await;
        assert_eq!(
            (answer.status, code_of(&answer).as_deref()),
            (StatusCode::NOT_FOUND, Some(code)),
            "{what}: {}",
            answer.text()
        );
        assert_eq!(
            kc(&built),
            calls_after_the_delete,
            "{what}: a deleted customer must not be sent to Keycloak again"
        );
    }
    assert_eq!(
        scalar(
            &built,
            "SELECT (blocked_at IS NULL AND is_admin = FALSE)::text FROM app_users \
             WHERE id = '{outsider_user_id}'"
        )
        .await,
        "true",
        "the refused actions changed nothing"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_block_and_a_delete_fired_together_end_in_one_of_the_two_legal_orders() {
    assert_clean_environment();
    for round in 0..3 {
        let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
        let (block, delete) = tokio::time::timeout(std::time::Duration::from_secs(30), async {
            tokio::join!(
                call(&built, Some(Who::Admin), "POST", BLOCK, None),
                call(&built, Some(Who::Admin), "DELETE", DELETE, None)
            )
        })
        .await
        .expect("a block and a delete of one customer must not deadlock");
        assert_eq!(
            delete.status,
            StatusCode::NO_CONTENT,
            "{round}: {}",
            delete.text()
        );
        let methods: Vec<String> = built
            .app
            .stub
            .admin_calls()
            .iter()
            .filter(|c| c.path.contains("/users/"))
            .map(|c| c.method.clone())
            .collect();
        match block.status {
            // block first: Keycloak disabled the user, then deleted it
            StatusCode::NO_CONTENT => assert_eq!(methods, ["PUT", "DELETE"], "{round}"),
            // delete first: the block found no customer and asked Keycloak nothing
            StatusCode::NOT_FOUND => {
                assert_eq!(code_of(&block).as_deref(), Some("0x00080022"), "{round}");
                assert_eq!(methods, ["DELETE"], "{round}");
            }
            other => panic!("{round}: the block answered {other}: {}", block.text()),
        }
        assert_eq!(
            scalar(
                &built,
                "SELECT (deleted_at IS NOT NULL)::text FROM app_users \
                 WHERE id = '{outsider_user_id}'"
            )
            .await,
            "true",
            "{round}"
        );
    }
}
