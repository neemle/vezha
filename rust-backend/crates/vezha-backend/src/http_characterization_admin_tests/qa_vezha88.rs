//! BERSERK QA 1 (VEZHA-88, independent): the peer-admin refusal does not depend on the peer's
//! other standing, and its answer names nobody.
//!
//! A platform admin that is ALSO blocked and paused is still another platform admin: block,
//! delete and both role changes are refused 403 `0x00080042` with the fixed text, Keycloak is not
//! asked, and the row stays exactly as it was. A deleted admin is not "another platform admin"
//! any more (it is gone): 404, as for any deleted customer.

use axum::http::StatusCode;

use super::s2_vezha88::kc;
use super::s2_vezha91::sql;
use super::{
    Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of, scalar,
};

const BLOCK: &str = "/api/platform-admin/customers/{outsider_user_id}/block";
const DELETE: &str = "/api/platform-admin/customers/{outsider_user_id}";
const ROLE: &str = "/api/platform-admin/users/{outsider_user_id}/role";

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_blocked_and_paused_peer_admin_is_still_refused_and_a_deleted_one_is_gone() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let outsider = built
        .fixture
        .as_ref()
        .unwrap()
        .id("outsider_user_id")
        .to_string();
    sql(
        &built,
        "UPDATE app_users SET is_admin = TRUE, blocked_at = NOW(), platform_paused = TRUE \
         WHERE id = '{outsider_user_id}'",
    )
    .await;
    let before = scalar(
        &built,
        "SELECT (is_admin::text || blocked_at::text || platform_paused::text || \
         COALESCE(deleted_at::text, '-')) FROM app_users WHERE id = '{outsider_user_id}'",
    )
    .await;
    for (what, method, path, body) in [
        ("block", "POST", BLOCK, None),
        ("delete", "DELETE", DELETE, None),
        ("promote", "PUT", ROLE, Some(r#"{"isPlatformAdmin":true}"#)),
        ("demote", "PUT", ROLE, Some(r#"{"isPlatformAdmin":false}"#)),
    ] {
        let answer = call(&built, Some(Who::Admin), method, path, body).await;
        assert_eq!(
            (answer.status, code_of(&answer).as_deref()),
            (StatusCode::FORBIDDEN, Some("0x00080042")),
            "{what}: {}",
            answer.text()
        );
        assert!(
            !answer.text().contains(&outsider),
            "{what}: the refusal names the peer: {}",
            answer.text()
        );
    }
    assert!(
        kc(&built).is_empty(),
        "Keycloak was asked: {:?}",
        kc(&built)
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT (is_admin::text || blocked_at::text || platform_paused::text || \
             COALESCE(deleted_at::text, '-')) FROM app_users WHERE id = '{outsider_user_id}'"
        )
        .await,
        before,
        "the refused actions changed the peer"
    );
    // the same peer, deleted: not another platform admin any more, just a customer that is gone
    sql(
        &built,
        "UPDATE app_users SET deleted_at = NOW() WHERE id = '{outsider_user_id}'",
    )
    .await;
    for (what, method, path, body, code) in [
        ("block", "POST", BLOCK, None, "0x00080022"),
        ("delete", "DELETE", DELETE, None, "0x00080027"),
        (
            "promote",
            "PUT",
            ROLE,
            Some(r#"{"isPlatformAdmin":true}"#),
            "0x0008001E",
        ),
    ] {
        let answer = call(&built, Some(Who::Admin), method, path, body).await;
        assert_eq!(
            (answer.status, code_of(&answer).as_deref()),
            (StatusCode::NOT_FOUND, Some(code)),
            "{what} on a deleted admin: {}",
            answer.text()
        );
    }
    assert!(
        kc(&built).is_empty(),
        "Keycloak was asked: {:?}",
        kc(&built)
    );
}
