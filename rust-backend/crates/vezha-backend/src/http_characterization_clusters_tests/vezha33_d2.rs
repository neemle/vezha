//! VEZHA-33 wave A, slice D2: clusters, members, servers, join and reconnect codes and the remote
//! gate no longer have an in-memory copy; the database is the only source of truth. What moved,
//! on the database tier, through the real router and the real SQL:
//!
//! * the reads of the slice follow the database (a row changed by SQL is what the next request
//!   shows: nothing is served from a mirror that could be older);
//! * the server delete is ONE transaction with its best-effort legacy cleanup: a failing statement
//!   gives the legacy `enrollment_otps` rows back (handoff item 8);
//! * adding a member or an invitation is one transaction (no advisory lock: the unique
//!   constraints make the second request wait and lose, VEZHA-33 D2 QA-fix): two requests for the
//!   same address make one member or one invitation and one 409 each (handoff item 12).
//!
//! The mints (handoff item 7) stay as they are: the audit row of a mint never fails it
//! (VEZHA-214 / 226, `a_failing_audit_table_never_stops_an_otp_mint...`), so the only mandatory
//! write is the legacy upsert, one statement; see `## VEZHA-33 wave A D2` in TESTING.md.

use axum::http::StatusCode;

use super::{GENERATE_OTP, LEGACY_DOTNET_TABLES_SQL, MEMBERS, SERVER, SUITE, probe_client};
use crate::characterization::{
    Env, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of, scalar,
};
use crate::tx_fault_harness::plant_failure;

const LEGACY_ROWS: &str =
    "SELECT coalesce(string_agg(otp_hash, ',' ORDER BY otp_hash), '') FROM enrollment_otps";

/// A server delete whose statement fails (a trigger on the `servers` delete) answers 500 and
/// leaves EVERYTHING: the server, and the legacy `enrollment_otps` rows the handler had already
/// removed before the statement ran (they are given back by the rollback). With the failure
/// gone the same call deletes the server and its legacy rows.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_server_delete_gives_the_legacy_enrollment_rows_back() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let client = probe_client(&built, "vezha33-d2-legacy").await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let (web, cluster_a) = (fixture.id("server_id"), fixture.id("cluster_id"));
    client
        .batch_execute(LEGACY_DOTNET_TABLES_SQL)
        .await
        .expect("create the legacy tables");
    client
        .batch_execute(&format!(
            "INSERT INTO enrollment_otps (id, cluster_id, server_id, otp_hash, type, expires_at) VALUES \
             (gen_random_uuid(), '{cluster_a}', '{web}', 'h1', 'reconnect', NOW() + interval '1 hour'), \
             (gen_random_uuid(), '{cluster_a}', '{web}', 'h2', 'enroll', NOW() + interval '1 hour')"
        ))
        .await
        .expect("plant the legacy rows");
    let planted = plant_failure(&client, "servers", "DELETE").await;
    let failed = call(&built, Some(Who::Owner), "DELETE", SERVER, None).await;
    assert_eq!(
        (failed.status, code_of(&failed).as_deref()),
        (StatusCode::INTERNAL_SERVER_ERROR, Some("0x00FF0002")),
        "{}",
        failed.text()
    );
    assert_eq!(
        scalar(&built, LEGACY_ROWS).await,
        "h1,h2",
        "the legacy rows removed before the failing statement are back"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM servers WHERE id = '{server_id}'"
        )
        .await,
        "1"
    );
    planted.remove(&client).await;
    let deleted = call(&built, Some(Who::Owner), "DELETE", SERVER, None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
    assert_eq!(scalar(&built, LEGACY_ROWS).await, "");
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM servers WHERE id = '{server_id}'"
        )
        .await,
        "0"
    );
}

/// Eight requests add the same address to the same cluster at once. For an address of a user
/// that exists there is one member row, one 200 and seven 409 `0x00020015`; for an address nobody
/// holds there is one invitation, one `{"invited":true}` and seven 409 `0x00020016`. The pool of
/// the test app has four places: the requests that wait on the unique index hold one each, and all
/// of them are answered.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn parallel_adds_of_one_address_make_one_member_or_one_invitation() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for (email, conflict, rows_sql) in [
        (
            "outsider@vezha.test",
            "0x00020015",
            "SELECT count(*)::text FROM cluster_members m JOIN app_users u ON u.id = m.user_id \
             WHERE m.cluster_id = '{cluster_id}' AND u.email = 'outsider@vezha.test'",
        ),
        (
            "newcomer-d2@vezha.test",
            "0x00020016",
            "SELECT count(*)::text FROM cluster_invitations \
             WHERE cluster_id = '{cluster_id}' AND lower(email) = 'newcomer-d2@vezha.test'",
        ),
    ] {
        assert_eq!(
            scalar(&built, rows_sql).await,
            "0",
            "{email}: a fresh start"
        );
        let body = format!(r#"{{"email":"{email}","role":"Viewer"}}"#);
        let answers = futures_util::future::join_all(
            (0..8).map(|_| call(&built, Some(Who::Owner), "POST", MEMBERS, Some(&body))),
        )
        .await;
        let accepted = answers
            .iter()
            .filter(|a| a.status == StatusCode::OK)
            .count();
        let conflicts = answers
            .iter()
            .filter(|a| a.status == StatusCode::CONFLICT && code_of(a).as_deref() == Some(conflict))
            .count();
        assert_eq!(
            (accepted, conflicts),
            (1, 7),
            "{email}: {:?}",
            answers.iter().map(|a| a.text()).collect::<Vec<_>>()
        );
        assert_eq!(scalar(&built, rows_sql).await, "1", "{email}: one row");
    }
}

/// The reads of the slice answer from the database every time: a cluster renamed, a server
/// renamed, a member removed and a cluster deleted by SQL (nothing went through the API) are
/// what the very next request shows. Before VEZHA-33 D2 a mirror of these rows lived in the
/// process; no request reads one any more.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_reads_of_the_slice_follow_the_database_and_no_mirror() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let cluster = call(
        &built,
        Some(Who::Owner),
        "GET",
        "/api/clusters/{cluster_id}",
        None,
    )
    .await;
    assert_eq!(cluster.status, StatusCode::OK, "{}", cluster.text());
    let server = call(&built, Some(Who::Owner), "GET", SERVER, None).await;
    assert_eq!(server.status, StatusCode::OK, "{}", server.text());

    super::exec_sql(
        &built,
        "UPDATE clusters SET name = 'renamed by sql' WHERE id = '{cluster_id}'; \
         UPDATE servers SET name = 'renamed-by-sql', platform_paused = TRUE WHERE id = '{server_id}'",
    )
    .await;
    let cluster = call(
        &built,
        Some(Who::Owner),
        "GET",
        "/api/clusters/{cluster_id}",
        None,
    )
    .await;
    assert_eq!(
        cluster.json()["name"],
        "renamed by sql",
        "{}",
        cluster.text()
    );
    let server = call(&built, Some(Who::Owner), "GET", SERVER, None).await;
    assert_eq!(server.json()["name"], "renamed-by-sql", "{}", server.text());
    assert_eq!(server.json()["platformPaused"], true, "{}", server.text());
    let listed = call(
        &built,
        Some(Who::Owner),
        "GET",
        "/api/clusters/{cluster_id}/servers",
        None,
    )
    .await;
    assert!(
        listed.text().contains("renamed-by-sql"),
        "the list too: {}",
        listed.text()
    );

    // a member removed by SQL loses the cluster at the next request
    let viewer_before = call(
        &built,
        Some(Who::Viewer),
        "GET",
        "/api/clusters/{cluster_id}",
        None,
    )
    .await;
    assert_eq!(
        viewer_before.status,
        StatusCode::OK,
        "{}",
        viewer_before.text()
    );
    super::exec_sql(
        &built,
        "DELETE FROM cluster_members WHERE cluster_id = '{cluster_id}' AND user_id = '{user_id}'",
    )
    .await;
    let viewer_after = call(
        &built,
        Some(Who::Viewer),
        "GET",
        "/api/clusters/{cluster_id}",
        None,
    )
    .await;
    assert_eq!(
        viewer_after.status,
        StatusCode::FORBIDDEN,
        "{}",
        viewer_after.text()
    );

    // a join code deleted by SQL is replaced by a fresh one, not by a remembered one
    let first = call(&built, Some(Who::Owner), "POST", GENERATE_OTP, None).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text());
    super::exec_sql(
        &built,
        "DELETE FROM cluster_join_otps WHERE cluster_id = '{cluster_id}'",
    )
    .await;
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM cluster_join_otps WHERE cluster_id = '{cluster_id}'"
        )
        .await,
        "0"
    );
    let second = call(&built, Some(Who::Owner), "POST", GENERATE_OTP, None).await;
    assert_eq!(second.status, StatusCode::OK, "{}", second.text());
    assert_eq!(
        scalar(
            &built,
            "SELECT otp FROM cluster_join_otps WHERE cluster_id = '{cluster_id}'"
        )
        .await,
        second.json()["otp"].as_str().unwrap()
    );
}
