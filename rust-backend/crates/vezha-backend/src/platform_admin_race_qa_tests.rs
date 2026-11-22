//! VEZHA-92 QA: the foreign-key race, without luck (database tier; every test is `#[ignore]`
//! without `VEZHA_TEST_DATABASE_URL`).
//!
//! A user that exists when the handler looks and is gone when its INSERT runs: the INSERT is held
//! at the row lock of `app_users` (a second session holds `FOR UPDATE` on the row, so the foreign
//! key check of the INSERT queues behind it), the second session deletes the row and commits, and
//! the held INSERT then fails with SQLSTATE 23503 on the real driver path. The test waits until
//! the handler's statement is queued in `pg_stat_activity` before it releases the lock (the method
//! of VEZHA-89 and VEZHA-98).
//!
//! * `POST geo-blocks/by-user`: the unmapped-by-name 23503 is the 400 `0x0008000D` of the check
//!   before it, with its fixed text, and nothing is written;
//! * `POST licenses`: the same race on `licenses_customer_id_fkey` is the 400 `0x00080092`.

use axum::http::StatusCode;

use super::characterization::{
    Built, Env, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of, scalar,
};
use super::connect_postgres;
use super::http_characterization_admin_tests::SUITE;

const VANISHING: &str = "00000000-0000-4000-8000-0000000092aa";

/// Creates the user, holds its row `FOR UPDATE` in a rival session, sends `body` to `path`, waits
/// (bounded) until a statement that starts with `queued_statement` waits on a lock, deletes the
/// user in the rival session and commits. Returns the route's answer.
async fn answer_when_the_user_vanishes_at_the_insert(
    built: &Built,
    path: &str,
    body: &str,
    queued_statement: &str,
) -> crate::http_harness::HttpResponse {
    let url = built.app.db.as_ref().unwrap().url().to_string();
    let rival = connect_postgres(&url, "vezha92-qa-rival").await.unwrap();
    let watcher = connect_postgres(&url, "vezha92-qa-watcher").await.unwrap();
    rival
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name, is_admin) \
             VALUES ('{VANISHING}', 'vanishing-92@example.test', 'x', 'Vanishing', FALSE);"
        ))
        .await
        .unwrap();
    rival
        .batch_execute(&format!(
            "BEGIN; SELECT id FROM app_users WHERE id = '{VANISHING}' FOR UPDATE;"
        ))
        .await
        .unwrap();

    let request = call(built, Some(Who::Admin), "POST", path, Some(body));
    let rival_deletes = async {
        let mut waiting = false;
        for _ in 0..400 {
            let n: i64 = watcher
                .query_one(
                    "SELECT count(*) FROM pg_stat_activity \
                     WHERE wait_event_type = 'Lock' AND datname = current_database() \
                     AND query LIKE $1",
                    &[&format!("{queued_statement}%")],
                )
                .await
                .unwrap()
                .get(0);
            if n == 1 {
                waiting = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        // always release the lock, so that a failed wait cannot hang the request
        rival
            .batch_execute(&format!(
                "DELETE FROM app_users WHERE id = '{VANISHING}'; COMMIT;"
            ))
            .await
            .unwrap();
        assert!(
            waiting,
            "the statement `{queued_statement}...` never queued behind the row lock"
        );
    };
    let (answer, ()) = tokio::join!(request, rival_deletes);
    answer
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_geo_block_whose_user_vanished_at_the_insert_is_the_400_of_the_check() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let before = scalar(&built, "SELECT count(*)::text FROM geo_blocks").await;
    let body = format!(r#"{{"userId":"{VANISHING}","level":"Country","code":"NO"}}"#);
    let answer = answer_when_the_user_vanishes_at_the_insert(
        &built,
        "/api/platform-admin/geo-blocks/by-user",
        &body,
        "INSERT INTO geo_blocks",
    )
    .await;
    assert_eq!(
        (answer.status, code_of(&answer)),
        (StatusCode::BAD_REQUEST, Some("0x0008000D".to_string())),
        "{}",
        answer.text()
    );
    assert_eq!(
        answer.json(),
        serde_json::json!({
            "code": "0x0008000D",
            "error": "user for geo block was not found"
        })
    );
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM geo_blocks").await,
        before,
        "nothing was written"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_licence_whose_customer_vanished_at_the_insert_is_the_400_0x00080092() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let before = scalar(&built, "SELECT count(*)::text FROM licenses").await;
    let body = format!(
        r#"{{"customerId":"{VANISHING}","level":"Total","durationMonths":12,"startDate":"2020-01-01"}}"#
    );
    let answer = answer_when_the_user_vanishes_at_the_insert(
        &built,
        "/api/platform-admin/licenses",
        &body,
        "INSERT INTO licenses",
    )
    .await;
    assert_eq!(
        (answer.status, code_of(&answer)),
        (StatusCode::BAD_REQUEST, Some("0x00080092".to_string())),
        "{}",
        answer.text()
    );
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM licenses").await,
        before,
        "nothing was written"
    );
}
