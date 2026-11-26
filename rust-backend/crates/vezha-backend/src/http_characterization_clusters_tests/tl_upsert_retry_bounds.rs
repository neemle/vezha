//! TL review of VEZHA-233 / the OIDC provisioning upsert fix: the BOUNDS of the retry in
//! `ensure_oidc_user_db`. The QA barrier test (`qa_first_sign_in_race`) proves the retry exists and
//! cures the race; nothing pinned that it is run ONCE (not in a loop) and ONLY on SQLSTATE 23505.
//!
//! Both tests count how many times the provisioning INSERT reaches the database: a `BEFORE INSERT`
//! trigger takes `nextval` of a sequence (a sequence is not rolled back with the failed statement)
//! for the e-mails of the test, and in the second test then raises a different SQLSTATE.
//!
//! * a `sub` that already belongs to a row of ANOTHER e-mail (a person who changed e-mail at the
//!   identity provider) is not a race: the statement fails on `app_users_pkey` both times, the answer
//!   is the 500 it always was, and the statement ran exactly TWICE (one retry, no loop);
//! * any other SQLSTATE is not retried: the statement ran exactly ONCE.

use axum::http::StatusCode;
use uuid::Uuid;

use crate::characterization::{
    Env, TestDirs, assert_clean_environment, build_database_app, scalar,
};
use crate::http_characterization_clusters_tests::{SUITE, exec_sql};
use crate::http_harness::{TestRequest, next_client_ip};
use crate::oidc_stub::TokenSpec;

async fn first_request(
    built: &crate::characterization::Built,
    spec: &TokenSpec,
) -> crate::http_harness::HttpResponse {
    let request = TestRequest::new("GET", "/api/clusters")
        .bearer(&built.app.stub.mint(spec))
        .client_ip(&next_client_ip());
    // bounded: a retry loop that never ends must fail the test, not hang it
    tokio::time::timeout(std::time::Duration::from_secs(30), built.app.fetch(request))
        .await
        .expect(
            "the request ended within 30 s (a retry in a loop never ends on a persistent 23505)",
        )
}

async fn insert_count(built: &crate::characterization::Built) -> String {
    scalar(
        built,
        "SELECT CASE WHEN is_called THEN last_value ELSE 0 END::text FROM tl_upsert_count",
    )
    .await
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_sub_that_belongs_to_another_email_is_retried_once_and_answers_the_old_500() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    exec_sql(
        &built,
        "CREATE SEQUENCE tl_upsert_count; \
         CREATE FUNCTION tl_upsert_counter() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN PERFORM nextval('tl_upsert_count'); RETURN NEW; END $$; \
         CREATE TRIGGER tl_upsert_counter BEFORE INSERT ON app_users FOR EACH ROW \
         WHEN (NEW.email LIKE 'tl.changed.%@vezha.test') EXECUTE FUNCTION tl_upsert_counter()",
    )
    .await;

    // the person exists under a first e-mail (not counted: it is another pattern)
    let sub = Uuid::new_v4();
    let first = TokenSpec::verified("tl.original.0@vezha.test").sub(sub);
    assert_eq!(first_request(&built, &first).await.status, StatusCode::OK);

    // the same `sub` arrives with another e-mail: the row is found by neither, the INSERT collides on
    // the primary key, the one retry collides again, and the answer is the 500 of before the fix
    let changed = TokenSpec::verified("tl.changed.0@vezha.test").sub(sub);
    let answer = first_request(&built, &changed).await;
    assert_eq!(
        answer.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "a sub that belongs to another e-mail stays a 500: {}",
        answer.text()
    );
    assert_eq!(
        insert_count(&built).await,
        "2",
        "the provisioning INSERT ran once and was retried once (not zero times, not in a loop)"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM app_users WHERE email LIKE 'tl.%@vezha.test'"
        )
        .await,
        "1",
        "no second row was created for the changed e-mail"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_error_that_is_not_a_unique_violation_is_not_retried() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    exec_sql(
        &built,
        "CREATE SEQUENCE tl_upsert_count; \
         CREATE FUNCTION tl_upsert_boom() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN PERFORM nextval('tl_upsert_count'); \
         RAISE EXCEPTION 'tl planted failure' USING ERRCODE = '22023'; END $$; \
         CREATE TRIGGER tl_upsert_boom BEFORE INSERT ON app_users FOR EACH ROW \
         WHEN (NEW.email LIKE 'tl.boom.%@vezha.test') EXECUTE FUNCTION tl_upsert_boom()",
    )
    .await;

    let spec = TokenSpec::verified("tl.boom.0@vezha.test");
    let answer = first_request(&built, &spec).await;
    assert_eq!(
        answer.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "a failed provisioning is a 500: {}",
        answer.text()
    );
    assert_eq!(
        insert_count(&built).await,
        "1",
        "SQLSTATE 22023 is not a unique violation: the INSERT ran once and was not retried"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM app_users WHERE email LIKE 'tl.boom.%'"
        )
        .await,
        "0"
    );
}
