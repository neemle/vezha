//! BERSERK QA 2 (independent), VEZHA-75: the online count of the cluster stats
//! (`ONLINE_SERVERS_SQL`). Database tier, the real router and SQL. What the developers' tests did
//! not pin:
//!
//! * the threshold is sharp to a few seconds (their pair of cases is 90 s / 110 s against 100 s,
//!   which a threshold 30 s too long or too short does not always separate);
//! * a `last_seen_at` in the FUTURE counts as online (clock skew between the database and an
//!   agent cannot make a server vanish; documented behaviour of a strict `>` against
//!   `NOW() - threshold`, a note for the owner, not a wish);
//! * each cluster is judged by ITS OWN threshold (two clusters, the numbers swapped);
//! * extreme thresholds (0, negative, `i32::MAX`: the route accepts any number) never fail the
//!   stats and give the arithmetic answer;
//! * the 500 of a failing count carries no SQL, column or table name and the log line carries no
//!   token.

use axum::http::StatusCode;

use super::{STATS, SUITE, exec_sql};
use crate::characterization::{
    Built, Env, TestDirs, Who, assert_clean_environment, build_database_app, call,
};
use crate::http_harness::{TestRequest, next_client_ip};
use crate::oidc_stub::TokenSpec;

async fn online(built: &Built) -> i64 {
    let answer = call(built, Some(Who::Viewer), "GET", STATS, None).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text());
    answer.json()["onlineServers"].as_i64().expect("a number")
}

/// The online count of cluster B (`other-owner` is its owner).
async fn online_of_b(built: &Built) -> i64 {
    let fixture = built.fixture.as_ref().expect("a database app");
    let spec = TokenSpec::user("other-owner@vezha.test").sub(fixture.id("other_owner_user_id"));
    let request = TestRequest::new(
        "GET",
        &fixture.resolve("/api/clusters/{other_cluster_id}/stats"),
    )
    .client_ip(&next_client_ip())
    .bearer(&built.app.stub.mint(&spec));
    let answer = built.app.fetch(request).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text());
    answer.json()["onlineServers"].as_i64().expect("a number")
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_online_threshold_is_sharp_and_a_future_last_seen_counts() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    exec_sql(
        &built,
        "UPDATE clusters SET offline_threshold_seconds = 100 WHERE id = '{cluster_id}'",
    )
    .await;
    let mut seen = Vec::new();
    for ago in ["97 seconds", "103 seconds"] {
        exec_sql(
            &built,
            &format!(
                "UPDATE servers SET last_seen_at = NOW() - interval '{ago}' WHERE id = '{{server_id}}'"
            ),
        )
        .await;
        seen.push(online(&built).await);
    }
    // a server seen in the future (clock skew) is online; a day and a year ahead too
    for ahead in ["5 seconds", "1 day", "1 year"] {
        exec_sql(
            &built,
            &format!(
                "UPDATE servers SET last_seen_at = NOW() + interval '{ahead}' WHERE id = '{{server_id}}'"
            ),
        )
        .await;
        seen.push(online(&built).await);
    }
    assert_eq!(
        seen,
        vec![1, 0, 1, 1, 1],
        "97, 103 s ago; 5 s, 1 day, 1 year ahead"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn each_cluster_is_judged_by_its_own_threshold() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    // the same age (150 s) in both clusters; web-01 of A and b-01 of B are both unpaused
    let mut seen = Vec::new();
    for (a, b) in [(120, 200), (200, 120), (145, 155), (155, 145)] {
        // re-aged every round: the 5 s margin of the last two pairs must not drift
        exec_sql(
            &built,
            "UPDATE servers SET last_seen_at = NOW() - interval '150 seconds' \
             WHERE id IN ('{server_id}', '{other_server_id}')",
        )
        .await;
        exec_sql(
            &built,
            &format!(
                "UPDATE clusters SET offline_threshold_seconds = {a} WHERE id = '{{cluster_id}}'"
            ),
        )
        .await;
        exec_sql(
            &built,
            &format!("UPDATE clusters SET offline_threshold_seconds = {b} WHERE id = '{{other_cluster_id}}'"),
        )
        .await;
        seen.push((online(&built).await, online_of_b(&built).await));
    }
    assert_eq!(
        seen,
        vec![(0, 1), (1, 0), (0, 1), (1, 0)],
        "thresholds (A, B) read per cluster"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn extreme_thresholds_never_fail_the_stats() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    exec_sql(
        &built,
        "UPDATE servers SET last_seen_at = NOW() - interval '1 second' WHERE id = '{server_id}'",
    )
    .await;
    let mut seen = Vec::new();
    for threshold in [0_i64, -5, 2_147_483_647] {
        exec_sql(
            &built,
            &format!("UPDATE clusters SET offline_threshold_seconds = {threshold} WHERE id = '{{cluster_id}}'"),
        )
        .await;
        seen.push(online(&built).await);
    }
    // zero and negative thresholds: nothing seen in the past is "within" them; the largest one
    // (68 years) holds a server seen a second ago
    assert_eq!(seen, vec![0, 0, 1]);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_failed_count_leaks_no_sql_names_and_its_log_line_no_token() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    exec_sql(
        &built,
        "ALTER TABLE servers RENAME COLUMN last_seen_at TO last_seen_renamed",
    )
    .await;
    let (log, _guard) = crate::auth_db_outage_tests::capture_warnings();
    let failed = call(&built, Some(Who::Viewer), "GET", STATS, None).await;
    assert_eq!(
        failed.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        failed.text()
    );
    let body = failed.text().to_lowercase();
    for needle in [
        "last_seen",
        "platform_paused",
        "select",
        "from servers",
        "column",
        "postgres",
        "tokio_postgres",
        "viewer@",
    ] {
        assert!(
            !body.contains(needle),
            "the answer leaks {needle:?}: {body}"
        );
    }
    let logged = log.text();
    assert!(!logged.is_empty(), "the failure is logged for the operator");
    for needle in ["Bearer", "eyJ", "authorization"] {
        assert!(
            !logged.contains(needle),
            "the log line carries {needle:?}: {logged}"
        );
    }
}
