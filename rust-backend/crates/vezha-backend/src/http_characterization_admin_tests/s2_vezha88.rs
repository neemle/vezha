//! BERSERK RUN 1, stage 2 (VEZHA-88, with the races of VEZHA-80 and VEZHA-84 it shares): the tests
//! the run owed for "a platform admin cannot block, delete or re-role another platform admin".
//!
//! Owed (debt comment of the ticket): fail-closed on a database error, the in-memory path, the
//! race branch (the UPDATE matches no row and the guard is asked again), the stored flag against
//! its in-memory mirror, a refused admin carrying on afterwards, the IdP-only admin that is not
//! synced yet. Every test fails when the behaviour it names is removed (planted failures in
//! TESTING.md "BERSERK stage 2 (VEZHA-88)").

use axum::http::StatusCode;
use uuid::Uuid;

use super::s2_vezha91::sql;
use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of,
    scalar,
};
use crate::http_harness::{TestApp, TestRequest, next_client_ip};
use crate::oidc_stub::{AdminHoldPoint, TokenSpec};
use crate::{refuse_if_target_is_platform_admin, target_is_platform_admin};

const REFUSED: (StatusCode, Option<&str>) = (StatusCode::FORBIDDEN, Some("0x00080042"));

/// The Keycloak admin calls so far, as `METHOD path`.
pub(super) fn kc(built: &Built) -> Vec<String> {
    built
        .app
        .stub
        .admin_calls()
        .iter()
        .map(|c| format!("{} {}", c.method, c.path))
        .collect()
}

/// A user of the in-memory app: signs it in (so the store holds it) and returns its token and id.
pub(super) async fn memory_user(app: &TestApp, email: &str, admin: bool) -> (String, Uuid) {
    let spec = TokenSpec::user(email);
    let token = app.stub.mint(&if admin { spec.admin() } else { spec });
    let me = app
        .fetch(
            TestRequest::new("GET", "/api/auth/me")
                .bearer(&token)
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(me.status, StatusCode::OK, "{}", me.text());
    let id = me.json()["id"].as_str().unwrap().parse().unwrap();
    (token, id)
}

pub(super) async fn memory_call(
    app: &TestApp,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> crate::http_harness::HttpResponse {
    let mut request = TestRequest::new(method, path)
        .bearer(token)
        .client_ip(&next_client_ip());
    if let Some(body) = body {
        request = request.json_body(body);
    }
    app.fetch(request).await
}

fn answer(response: &crate::http_harness::HttpResponse) -> (StatusCode, Option<String>) {
    (response.status, code_of(response))
}

#[tokio::test]
async fn in_memory_a_peer_admin_is_refused_on_block_delete_and_role_and_nothing_reaches_keycloak() {
    // VEZHA-88, the in-memory path: the guard answers from the store's mirror. A non-admin target
    // keeps the answers it always had (the role change goes through, block and delete say
    // "DB required"); the self-actions keep their 400s.
    let app = TestApp::in_memory().await;
    let (root, root_id) = memory_user(&app, "root@vezha.test", true).await;
    let (_, peer) = memory_user(&app, "root2@vezha.test", true).await;
    let (_, plain) = memory_user(&app, "plain@vezha.test", false).await;
    let refused = |what: &str, response: crate::http_harness::HttpResponse| {
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            REFUSED,
            "{what}: {}",
            response.text()
        );
        assert!(
            response
                .text()
                .contains("cannot block, delete or change the role of another platform admin"),
            "{what}: {}",
            response.text()
        );
    };
    for body in [
        r#"{"isPlatformAdmin":false}"#,
        r#"{"isPlatformAdmin":true}"#,
    ] {
        refused(
            body,
            memory_call(
                &app,
                &root,
                "PUT",
                &format!("/api/platform-admin/users/{peer}/role"),
                Some(body),
            )
            .await,
        );
    }
    refused(
        "block",
        memory_call(
            &app,
            &root,
            "POST",
            &format!("/api/platform-admin/customers/{peer}/block"),
            None,
        )
        .await,
    );
    refused(
        "delete",
        memory_call(
            &app,
            &root,
            "DELETE",
            &format!("/api/platform-admin/customers/{peer}"),
            None,
        )
        .await,
    );
    assert!(
        app.stub.admin_calls().is_empty(),
        "a refusal makes no Keycloak call: {:?}",
        app.stub.admin_calls()
    );
    // the peer is untouched in the store
    assert!(app.state.store.read().await.users[&peer].is_admin);
    // a non-admin target: the guard lets it by (block / delete answer their own "DB required")
    let block = memory_call(
        &app,
        &root,
        "POST",
        &format!("/api/platform-admin/customers/{plain}/block"),
        None,
    )
    .await;
    assert_eq!(
        answer(&block),
        (StatusCode::INTERNAL_SERVER_ERROR, Some("0x00080021".into())),
        "{}",
        block.text()
    );
    // (VEZHA-80) unblock and delete answer their own "DB required" in this mode, after the guards
    for (method, path, code) in [
        (
            "POST",
            format!("/api/platform-admin/customers/{plain}/unblock"),
            "0x00080023",
        ),
        (
            "DELETE",
            format!("/api/platform-admin/customers/{plain}"),
            "0x00080026",
        ),
    ] {
        let response = memory_call(&app, &root, method, &path, None).await;
        assert_eq!(
            answer(&response),
            (StatusCode::INTERNAL_SERVER_ERROR, Some(code.into())),
            "{method} {path}: {}",
            response.text()
        );
    }
    // the self-actions keep their answers
    for (method, path, body, code) in [
        (
            "PUT",
            format!("/api/platform-admin/users/{root_id}/role"),
            Some(r#"{"isPlatformAdmin":false}"#),
            "0x0008001D",
        ),
        (
            "POST",
            format!("/api/platform-admin/customers/{root_id}/block"),
            None,
            "0x00080020",
        ),
        (
            "DELETE",
            format!("/api/platform-admin/customers/{root_id}"),
            None,
            "0x00080025",
        ),
    ] {
        let response = memory_call(&app, &root, method, &path, body).await;
        assert_eq!(
            answer(&response),
            (StatusCode::BAD_REQUEST, Some(code.to_string())),
            "{method} {path}: {}",
            response.text()
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_peer_admin_check_reads_the_row_and_the_mirror_and_fails_closed() {
    // VEZHA-88: "is admin" is the stored `app_users.is_admin` OR its in-memory mirror; a target
    // that is not there is no admin; a database that cannot answer is an ERROR, never "no".
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let state = &built.app.state;
    let fixture = built.fixture.as_ref().unwrap();
    let (admin, plain, unknown) = (
        fixture.id("second_admin_user_id"),
        fixture.id("outsider_user_id"),
        Uuid::new_v4(),
    );
    assert!(target_is_platform_admin(state, admin).await.unwrap());
    assert!(!target_is_platform_admin(state, plain).await.unwrap());
    assert!(!target_is_platform_admin(state, unknown).await.unwrap());
    assert!(
        refuse_if_target_is_platform_admin(state, plain)
            .await
            .is_ok()
    );
    let refused = refuse_if_target_is_platform_admin(state, admin)
        .await
        .expect_err("a peer admin is refused");
    assert_eq!(
        (refused.status, refused.code),
        (StatusCode::FORBIDDEN, 0x0008_0042)
    );

    // the stored flag and its mirror disagree: either one says "admin"
    sql(
        &built,
        "UPDATE app_users SET is_admin = FALSE WHERE id = '{second_admin_user_id}'",
    )
    .await;
    let mut mirror = state
        .store
        .read()
        .await
        .users
        .get(&admin)
        .cloned()
        .unwrap_or_else(|| crate::User {
            id: admin,
            email: "root2@vezha.test".into(),
            password: "x".into(),
            name: "root2".into(),
            is_admin: true,
            created_at: crate::datetime::now(),
            license_level: "Total".into(),
            license_expires_at: None,
            platform_paused: false,
            ip_mismatch_policy: "Allow".into(),
            blocked_at: None,
            deleted_at: None,
        });
    mirror.is_admin = false;
    state
        .store
        .write()
        .await
        .users
        .insert(admin, mirror.clone());
    assert!(
        !target_is_platform_admin(state, admin).await.unwrap(),
        "neither the row nor the mirror says admin"
    );
    mirror.is_admin = true;
    state
        .store
        .write()
        .await
        .users
        .insert(admin, mirror.clone());
    assert!(
        target_is_platform_admin(state, admin).await.unwrap(),
        "the mirror says admin, the row does not"
    );
    // a deleted user is nobody's peer, in the row or in the mirror
    sql(
        &built,
        "UPDATE app_users SET is_admin = TRUE, deleted_at = NOW() WHERE id = '{second_admin_user_id}'",
    )
    .await;
    mirror.deleted_at = Some(crate::datetime::now());
    state.store.write().await.users.insert(admin, mirror);
    assert!(!target_is_platform_admin(state, admin).await.unwrap());

    // the database cannot answer: an error, not "not an admin" (fail closed)
    sql(
        &built,
        "ALTER TABLE app_users RENAME COLUMN is_admin TO is_admin_unreadable",
    )
    .await;
    let err = target_is_platform_admin(state, plain)
        .await
        .expect_err("a failed read is an error");
    assert!(err.status.is_server_error(), "{}", err.status);
    let err = refuse_if_target_is_platform_admin(state, plain)
        .await
        .expect_err("the guard does not wave a target through on a failed read");
    assert!(err.status.is_server_error(), "{}", err.status);
}

/// Runs `method route` as the platform admin with the stub's Keycloak call of `point` parked,
/// makes `plain_user` a platform admin in the database while it is parked (a promotion that lands
/// between the guard's read and the write), then releases it. Returns the answer.
async fn promoted_while_parked(
    built: &Built,
    method: &str,
    route: &str,
    body: Option<&str>,
    point: AdminHoldPoint,
) -> crate::http_harness::HttpResponse {
    let hold = built.app.stub.hold_admin_call(point);
    let request = call(built, Some(Who::Admin), method, route, body);
    let parked = async {
        hold.reached().await;
        sql(
            built,
            "UPDATE app_users SET is_admin = TRUE WHERE id = '{outsider_user_id}'",
        )
        .await;
        hold.release();
    };
    let (response, ()) = tokio::join!(request, parked);
    response
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_promotion_between_the_check_and_the_write_is_refused_and_the_row_stays() {
    // VEZHA-88 / VEZHA-80 / VEZHA-84: the guard and the write are separate steps. A promotion
    // that lands between them (here: while the Keycloak call is parked) is caught by the
    // `AND is_admin = FALSE` of each UPDATE, which matches no row; the handler asks the guard
    // again and answers 403, not 404 and not success; the row is not blocked / deleted / re-roled.
    assert_clean_environment();
    for (what, method, route, body, point, unchanged) in [
        (
            "block",
            "POST",
            "/api/platform-admin/customers/{outsider_user_id}/block",
            None,
            AdminHoldPoint::User,
            "SELECT (blocked_at IS NULL)::text FROM app_users WHERE id = '{outsider_user_id}'",
        ),
        (
            "delete",
            "DELETE",
            "/api/platform-admin/customers/{outsider_user_id}",
            None,
            AdminHoldPoint::User,
            "SELECT (deleted_at IS NULL)::text FROM app_users WHERE id = '{outsider_user_id}'",
        ),
        (
            "role",
            "PUT",
            "/api/platform-admin/users/{outsider_user_id}/role",
            Some(r#"{"isPlatformAdmin":false}"#),
            AdminHoldPoint::Token,
            // the promotion stays, the demotion the route asked for is NOT written
            "SELECT is_admin::text FROM app_users WHERE id = '{outsider_user_id}'",
        ),
    ] {
        let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
        let before = scalar(&built, unchanged).await;
        let response = promoted_while_parked(&built, method, route, body, point).await;
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            REFUSED,
            "{what}: {}",
            response.text()
        );
        let after = scalar(&built, unchanged).await;
        match what {
            "role" => assert_eq!(after, "true", "{what}: the promotion is not undone"),
            _ => assert_eq!(
                (before.as_str(), after.as_str()),
                ("true", "true"),
                "{what}"
            ),
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_refused_admin_carries_on_and_a_stale_admin_flag_decides_until_the_next_sync() {
    // VEZHA-88: (1) a platform admin whose block / delete was refused is untouched: its next
    // request is served. (2) The documented residue: "admin" is the STORED flag, which the
    // admin claim syncs at the target's OWN requests; an IdP-only admin that has not been seen
    // since its promotion can still be blocked, one that has is refused.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().unwrap();
    let second = fixture.id("second_admin_user_id");
    for (method, route) in [
        (
            "POST",
            "/api/platform-admin/customers/{second_admin_user_id}/block",
        ),
        (
            "DELETE",
            "/api/platform-admin/customers/{second_admin_user_id}",
        ),
    ] {
        let refused = call(&built, Some(Who::Admin), method, route, None).await;
        assert_eq!(answer(&refused).1.as_deref(), Some("0x00080042"));
    }
    assert_eq!(
        scalar(
            &built,
            "SELECT (blocked_at IS NULL AND deleted_at IS NULL)::text FROM app_users WHERE id = '{second_admin_user_id}'"
        )
        .await,
        "true"
    );
    let email = scalar(
        &built,
        "SELECT email FROM app_users WHERE id = '{second_admin_user_id}'",
    )
    .await;
    let token = built
        .app
        .stub
        .mint(&TokenSpec::user(&email).sub(second).admin());
    let users = built
        .app
        .fetch(
            TestRequest::new("GET", "/api/platform-admin/users")
                .bearer(&token)
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(users.status, StatusCode::OK, "{}", users.text());

    // (2) the outsider holds the admin role at the IdP only; the row does not say so yet
    let block = call(
        &built,
        Some(Who::Admin),
        "POST",
        "/api/platform-admin/customers/{outsider_user_id}/block",
        None,
    )
    .await;
    assert_eq!(
        block.status,
        StatusCode::NO_CONTENT,
        "unsynced: {}",
        block.text()
    );
    // another unsynced one signs in with the admin claim (the sync stores the flag), then is refused
    let owner_email = scalar(
        &built,
        "SELECT email FROM app_users WHERE id = '{owner_user_id}'",
    )
    .await;
    let owner = fixture.id("owner_user_id");
    let owner_token = built
        .app
        .stub
        .mint(&TokenSpec::user(&owner_email).sub(owner).admin());
    let me = built
        .app
        .fetch(
            TestRequest::new("GET", "/api/auth/me")
                .bearer(&owner_token)
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(me.status, StatusCode::OK, "{}", me.text());
    assert_eq!(
        scalar(
            &built,
            "SELECT is_admin::text FROM app_users WHERE id = '{owner_user_id}'"
        )
        .await,
        "true",
        "the claim synced the stored flag"
    );
    let refused = call(
        &built,
        Some(Who::Admin),
        "POST",
        "/api/platform-admin/customers/{owner_user_id}/block",
        None,
    )
    .await;
    assert_eq!(
        (refused.status, code_of(&refused).as_deref()),
        REFUSED,
        "synced: {}",
        refused.text()
    );
    assert_eq!(
        kc(&built).iter().filter(|c| c.starts_with("PUT")).count(),
        1,
        "only the unsynced block reached Keycloak"
    );
}
