//! BERSERK QA 1 (VEZHA-91, independent): edge cases the developers' tests do not name.
//!
//! * a paused user whose access token EXPIRED: the 401 of the token comes first, the paused text
//!   never reaches a caller that is not authenticated;
//! * a paused platform admin whose realm role was withdrawn in the identity provider: the token
//!   claim syncs the stored flag first, so the row the standing check reads is no longer an
//!   admin's and the pause applies (an admin is exempt only while the identity provider says so);
//! * the 403 of a paused user carries the fixed text and nothing else (no SQL, no id).

use axum::http::StatusCode;

use super::s2_vezha91::sql;
use super::{
    Env, SUITE, TestDirs, assert_clean_environment, build_database_app, code_of, scalar, token_spec,
};
use crate::characterization::Who;
use crate::http_harness::{TestRequest, next_client_ip};

const ROUTE: &str = "/api/clusters";

async fn get(built: &super::Built, token: &str, path: &str) -> crate::http_harness::HttpResponse {
    built
        .app
        .fetch(
            TestRequest::new("GET", path)
                .bearer(token)
                .client_ip(&next_client_ip()),
        )
        .await
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_paused_user_with_an_expired_token_gets_the_401_of_the_token_not_the_paused_403() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().unwrap();
    sql(
        &built,
        "UPDATE app_users SET platform_paused = TRUE WHERE id = '{outsider_user_id}'",
    )
    .await;
    let valid = built.app.stub.mint(&token_spec(Who::User, Some(fixture)));
    let paused = get(&built, &valid, ROUTE).await;
    assert_eq!(
        (paused.status, code_of(&paused).as_deref()),
        (StatusCode::FORBIDDEN, Some("0x00010029")),
        "premise: the valid token of a paused user is refused: {}",
        paused.text()
    );
    let expired = built
        .app
        .stub
        .mint(&token_spec(Who::User, Some(fixture)).expired());
    let answer = get(&built, &expired, ROUTE).await;
    assert_eq!(
        answer.status,
        StatusCode::UNAUTHORIZED,
        "an expired token is not authenticated: {}",
        answer.text()
    );
    assert!(
        !answer.text().contains("paused") && code_of(&answer).as_deref() != Some("0x00010029"),
        "the paused state of an unauthenticated caller must not be disclosed: {}",
        answer.text()
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_paused_platform_admin_whose_realm_role_is_gone_is_refused_like_any_paused_user() {
    // the stored flag of the platform admin is TRUE; the token that arrives no longer carries the
    // `platform-admin` role (withdrawn in the identity provider). The claim syncs the stored flag
    // at this very request, BEFORE the standing check, so the pause is not exempted by a stale row.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().unwrap();
    sql(
        &built,
        "UPDATE app_users SET platform_paused = TRUE WHERE id = '{platform_admin_user_id}'",
    )
    .await;
    let with_role = built.app.stub.mint(&token_spec(Who::Admin, Some(fixture)));
    let ok = get(&built, &with_role, "/api/platform-admin/users").await;
    assert_eq!(
        ok.status,
        StatusCode::OK,
        "premise: a paused platform admin is not refused while the role is held: {}",
        ok.text()
    );
    let without_role = built
        .app
        .stub
        .mint(&fixture.auth.platform_admin.token_spec());
    let refused = get(&built, &without_role, ROUTE).await;
    assert_eq!(
        (refused.status, code_of(&refused).as_deref()),
        (StatusCode::FORBIDDEN, Some("0x00010029")),
        "a paused ex-admin is refused: {}",
        refused.text()
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT is_admin::text FROM app_users WHERE id = '{platform_admin_user_id}'"
        )
        .await,
        "false",
        "the claim withdrew the stored flag"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_paused_refusal_is_the_fixed_text_and_names_neither_the_user_nor_the_store() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().unwrap();
    sql(
        &built,
        "UPDATE app_users SET platform_paused = TRUE WHERE id = '{outsider_user_id}'",
    )
    .await;
    let token = built.app.stub.mint(&token_spec(Who::User, Some(fixture)));
    let answer = get(&built, &token, ROUTE).await;
    let text = answer.text();
    let id = fixture.id("outsider_user_id").to_string();
    for leak in [
        id.as_str(),
        "platform_paused",
        "app_users",
        "SELECT",
        "postgres",
        "tokio_postgres",
        "127.0.0.1",
    ] {
        assert!(!text.contains(leak), "the refusal leaks `{leak}`: {text}");
    }
    assert!(text.contains("account has been paused"), "{text}");
}
