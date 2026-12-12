//! VEZHA-35 PG2c-3 QA (independent), database tier: the survivor `h06` of the author's plants, killed. `create_geo_block_by_user` answers the 400
//! `0x0008000D` for a user that is not there BEFORE it takes its in-tree connection and BEFORE `ensure_legacy_user_row`; without that early answer
//! the foreign key of the INSERT gives the same 400 on a database without the legacy tables (which is why the 4606-line differential and the
//! author's tests could not see the plant), but on an old deployment that still has the legacy `users` / `customers` mirror the mirror runs first and
//! finds no row: the fixed 500 `0x00010024` ("authenticated user is missing from app_users"). This test creates the legacy tables, as the VEZHA-87 suite
//! does, and asks for a geo block of a user that does not exist: the 400, and no row.

use axum::http::StatusCode;

use super::{
    Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, scalar,
};
use crate::characterization::status_code_text;

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pg2c3qa_a_geo_block_for_an_unknown_user_is_the_400_on_a_database_with_the_legacy_mirror()
 {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let probe = crate::connect_postgres(&url, "qa-pg2c3qa-geo")
        .await
        .expect("a probe");
    probe
        .batch_execute(
            "CREATE TABLE customers (id uuid PRIMARY KEY, name text, license_level text, \
               license_expires_at timestamptz, platform_paused boolean, created_at timestamptz); \
             CREATE TABLE users (id uuid PRIMARY KEY, email text, password_hash text, name text, \
               is_platform_admin boolean, created_at timestamptz, updated_at timestamptz, \
               customer_id uuid)",
        )
        .await
        .expect("the legacy tables");
    let unknown = uuid::Uuid::new_v4();
    let before = scalar(&built, "SELECT count(*)::text FROM geo_blocks").await;
    let body = format!(r#"{{"userId":"{unknown}","level":"Country","code":"FR"}}"#);
    let response = call(
        &built,
        Some(Who::Admin),
        "POST",
        "/api/platform-admin/geo-blocks/by-user",
        Some(&body),
    )
    .await;
    let answer = status_code_text(&response);
    assert_eq!(
        (answer.0, answer.1.as_str(), answer.2.as_str()),
        (
            StatusCode::BAD_REQUEST,
            "0x0008000D",
            "user for geo block was not found"
        ),
        "{}",
        response.text()
    );
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM geo_blocks").await,
        before,
        "nothing is written"
    );
}
