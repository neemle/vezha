//! VEZHA-208 E-UX1 (found by the e2e run, findings 6 and 7): two answers that used to hide a
//! state from the operator.
//!
//! 1. A server that holds no licence is online and its row says `ingestMode: Active`, yet its agent
//!    is told `Ignore` and sends nothing. The server representation now carries
//!    `ingestBlockedReason` (`licenceRequired`, `platformPaused`, `ignoreMode`), decided in the same
//!    order as the agent's policy (`vezha_domain::policy::ingest_block`, pinned against
//!    `decide_policy` in the domain crate), absent while the server ingests.
//! 2. A cluster holds ONE outstanding join code, so minting a second one voids the first. The mint
//!    now says so (`replacedPrevious`, `previousExpiresAt`), without ever returning the voided code.
//!
//! The database tier, through the real router and the real SQL, on the cluster fixture.

use axum::http::StatusCode;

use super::{GENERATE_OTP, PAUSE, RECONNECT_OTP, SERVER, SERVERS, SUITE, exec_sql};
use crate::characterization::{
    Built, Env, TestDirs, Who, assert_clean_environment, build_database_app, call,
};
use crate::datetime;

const DB_SERVER: &str = "/api/clusters/{cluster_id}/servers/{db_server_id}";

async fn reason_of_get(built: &Built, who: Who, path: &str) -> Option<String> {
    let response = call(built, Some(who), "GET", path, None).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    response.json()["ingestBlockedReason"]
        .as_str()
        .map(str::to_string)
}

async fn reason_in_list(built: &Built, who: Who, server: &str) -> Option<String> {
    let response = call(built, Some(who), "GET", SERVERS, None).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let id = built
        .fixture
        .as_ref()
        .expect("a database app")
        .id(server)
        .to_string();
    let listed = response.json();
    let row = listed
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["id"] == id.as_str()))
        .unwrap_or_else(|| panic!("{server} is not in the list: {listed}"));
    row["ingestBlockedReason"].as_str().map(str::to_string)
}

/// The reason, through GET and through the list, for the owner and the platform admin: the two
/// must agree.
async fn assert_reason(
    built: &Built,
    server: &str,
    path: &str,
    expected: Option<&str>,
    cell: &str,
) {
    for who in [Who::Owner, Who::Admin, Who::Viewer] {
        assert_eq!(
            reason_of_get(built, who, path).await.as_deref(),
            expected,
            "{cell}: GET as {}",
            who.label()
        );
        assert_eq!(
            reason_in_list(built, who, server).await.as_deref(),
            expected,
            "{cell}: the list as {}",
            who.label()
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_that_is_online_but_not_ingesting_says_why() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let web = "/api/clusters/{cluster_id}/servers/{server_id}";

    // web-01 holds the Total licence and is not paused: nothing to say (the field is absent)
    assert_reason(&built, "server_id", web, None, "licensed").await;
    // db-01 has no assignment: the licence is what it lacks
    assert_reason(
        &built,
        "db_server_id",
        DB_SERVER,
        Some("licenceRequired"),
        "no licence at all",
    )
    .await;

    // the licence of web-01 ends: from that day on it is told Ignore and sends nothing
    exec_sql(
        &built,
        "UPDATE licenses SET end_date = CURRENT_DATE - 1 WHERE id = '{license_id}'",
    )
    .await;
    assert_reason(
        &built,
        "server_id",
        web,
        Some("licenceRequired"),
        "the licence expired",
    )
    .await;

    // the licence valid again, the platform pauses the server
    exec_sql(
        &built,
        "UPDATE licenses SET end_date = '2099-12-31' WHERE id = '{license_id}'; \
         UPDATE servers SET platform_paused = true WHERE id = '{server_id}'",
    )
    .await;
    assert_reason(&built, "server_id", web, Some("platformPaused"), "paused").await;

    // paused AND unlicensed: the licence is the first reason (the order of the agent's policy)
    exec_sql(
        &built,
        "UPDATE licenses SET end_date = CURRENT_DATE - 1 WHERE id = '{license_id}'",
    )
    .await;
    assert_reason(
        &built,
        "server_id",
        web,
        Some("licenceRequired"),
        "paused and unlicensed",
    )
    .await;

    // the row's own Ignore, licensed and not paused: its own reason, no licence claim
    exec_sql(
        &built,
        "UPDATE licenses SET end_date = '2099-12-31' WHERE id = '{license_id}'; \
         UPDATE servers SET platform_paused = false, ingest_mode = 'Ignore' WHERE id = '{server_id}'",
    )
    .await;
    assert_reason(
        &built,
        "server_id",
        web,
        Some("ignoreMode"),
        "the row's own Ignore",
    )
    .await;

    // back to a plain licensed server: the field is gone again
    exec_sql(
        &built,
        "UPDATE servers SET ingest_mode = 'Active' WHERE id = '{server_id}'",
    )
    .await;
    assert_reason(&built, "server_id", web, None, "licensed again").await;
}

/// VEZHA-208 E-UX2 (F-6 of the E-UX1 QA): the agent of a server whose cluster owner is blocked, deleted
/// or paused by the platform is refused at the hello, so the page must not draw a green "Ingesting"
/// for it whatever the licence says. Through the real router: the single GET and the list agree, the
/// reason outranks the licence (a licensed server and an unlicensed one both say `ownerBlocked`), and it
/// is gone again when the owner is restored.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_of_a_blocked_deleted_or_paused_owner_says_owner_blocked_in_get_and_list() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let web = "/api/clusters/{cluster_id}/servers/{server_id}";
    for (what, out, back) in [
        (
            "blocked",
            "UPDATE app_users SET blocked_at = now() WHERE id = '{owner_user_id}'",
            "UPDATE app_users SET blocked_at = NULL WHERE id = '{owner_user_id}'",
        ),
        (
            "platform-paused",
            "UPDATE app_users SET platform_paused = true WHERE id = '{owner_user_id}'",
            "UPDATE app_users SET platform_paused = false WHERE id = '{owner_user_id}'",
        ),
        (
            "deleted",
            "UPDATE app_users SET deleted_at = now() WHERE id = '{owner_user_id}'",
            "UPDATE app_users SET deleted_at = NULL WHERE id = '{owner_user_id}'",
        ),
    ] {
        exec_sql(&built, out).await;
        // a platform admin reads every cluster (a deleted owner's cluster is hidden from members)
        for (server, path) in [("server_id", web), ("db_server_id", DB_SERVER)] {
            assert_eq!(
                reason_of_get(&built, Who::Admin, path).await.as_deref(),
                Some("ownerBlocked"),
                "{what} owner: GET of {server} (licensed and unlicensed alike)"
            );
            assert_eq!(
                reason_in_list(&built, Who::Admin, server).await.as_deref(),
                Some("ownerBlocked"),
                "{what} owner: the list for {server}"
            );
        }
        exec_sql(&built, back).await;
        assert_reason(&built, "server_id", web, None, "owner restored").await;
        assert_reason(
            &built,
            "db_server_id",
            DB_SERVER,
            Some("licenceRequired"),
            "owner restored, no licence",
        )
        .await;
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_answer_of_a_write_carries_the_reason_like_the_read() {
    // VEZHA-71: a write answers the server representation of the read; an unlicensed server paused
    // and unpaused by an owner says the same as GET right after (the licence is the reason either way)
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    exec_sql(
        &built,
        "UPDATE licenses SET end_date = CURRENT_DATE - 1 WHERE id = '{license_id}'",
    )
    .await;
    for body in [r#"{"platformPaused":true}"#, r#"{"platformPaused":false}"#] {
        let put = call(&built, Some(Who::Owner), "PUT", PAUSE, Some(body)).await;
        assert_eq!(put.status, StatusCode::OK, "{}", put.text());
        assert_eq!(
            put.json()["ingestBlockedReason"].as_str(),
            Some("licenceRequired"),
            "the write {body}"
        );
        let get = call(&built, Some(Who::Owner), "GET", SERVER, None).await;
        assert_eq!(
            get.json()["ingestBlockedReason"],
            put.json()["ingestBlockedReason"],
            "GET after {body}"
        );
    }
}

fn expiry_of(body: &serde_json::Value, key: &str) -> Option<String> {
    body[key].as_str().map(str::to_string)
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_second_join_code_says_it_voided_the_first_and_never_returns_it() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;

    // the fixture's cluster holds a live code (222222): the first mint voids it
    let first = call(&built, Some(Who::Owner), "POST", GENERATE_OTP, Some("{}")).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text());
    let first_body = first.json();
    assert_eq!(first_body["replacedPrevious"], true, "{first_body}");
    let first_previous =
        expiry_of(&first_body, "previousExpiresAt").expect("the voided code's expiry is told");
    let first_text = first.text();
    assert!(
        !first_text.contains("222222"),
        "the voided code must never be in the answer: {first_text}"
    );

    // a second mint voids the first mint's code: its expiry is the one the first answer promised
    let second = call(&built, Some(Who::Owner), "POST", GENERATE_OTP, Some("{}")).await;
    let second_body = second.json();
    assert_eq!(second_body["replacedPrevious"], true, "{second_body}");
    // (the database keeps microseconds, the first answer was formatted from the clock's nanoseconds:
    // the two spellings of one instant are compared as instants)
    let voided = datetime::parse_rfc3339(
        &expiry_of(&second_body, "previousExpiresAt").expect("the voided code's expiry"),
    )
    .expect("an RFC 3339 instant");
    let promised = datetime::parse_rfc3339(
        &expiry_of(&first_body, "expiresAt").expect("the first code's expiry"),
    )
    .expect("an RFC 3339 instant");
    assert!(
        datetime::millis_between(voided, promised).abs() < 2,
        "the code that was voided is the one the first answer returned"
    );
    assert_ne!(
        expiry_of(&second_body, "previousExpiresAt"),
        Some(first_previous),
        "and not the fixture's"
    );
    assert!(
        !second
            .text()
            .contains(first_body["otp"].as_str().expect("a code")),
        "the voided code of the first mint is not in the second answer"
    );
    assert_ne!(first_body["otp"], second_body["otp"], "a new code");

    // the stored code is the new one, with the guess count back at zero
    let stored = crate::characterization::scalar(
        &built,
        "SELECT otp FROM cluster_join_otps WHERE cluster_id = '{cluster_id}'",
    )
    .await;
    assert_eq!(second_body["otp"].as_str(), Some(stored.as_str()));

    // a code that had already expired is not "voided": nothing alive was lost
    exec_sql(
        &built,
        "UPDATE cluster_join_otps SET expires_at = NOW() - interval '1 minute' WHERE cluster_id = '{cluster_id}'",
    )
    .await;
    let third = call(&built, Some(Who::Owner), "POST", GENERATE_OTP, Some("{}")).await;
    let third_body = third.json();
    assert_eq!(third_body["replacedPrevious"], false, "{third_body}");
    assert!(
        third_body.get("previousExpiresAt").is_none(),
        "no expiry of a voided code when none was voided: {third_body}"
    );

    // a redeemed code is deleted: the next mint voids nothing
    exec_sql(
        &built,
        "DELETE FROM cluster_join_otps WHERE cluster_id = '{cluster_id}'",
    )
    .await;
    let fourth = call(&built, Some(Who::Owner), "POST", GENERATE_OTP, Some("{}")).await;
    assert_eq!(fourth.json()["replacedPrevious"], false);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_refused_mint_voids_nothing_and_a_reconnect_code_has_no_replaced_field() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let before = crate::characterization::scalar(
        &built,
        "SELECT otp FROM cluster_join_otps WHERE cluster_id = '{cluster_id}'",
    )
    .await;
    // a Viewer may not mint: the live code is untouched and nothing about it is said
    let denied = call(&built, Some(Who::Viewer), "POST", GENERATE_OTP, Some("{}")).await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN, "{}", denied.text());
    assert!(!denied.text().contains("replacedPrevious"));
    let after = crate::characterization::scalar(
        &built,
        "SELECT otp FROM cluster_join_otps WHERE cluster_id = '{cluster_id}'",
    )
    .await;
    assert_eq!(before, after, "a refused mint leaves the code alone");

    // the reconnect code is per server and replaced the same way, but this slice does not touch it
    let reconnect = call(&built, Some(Who::Owner), "POST", RECONNECT_OTP, Some("{}")).await;
    assert_eq!(reconnect.status, StatusCode::OK, "{}", reconnect.text());
    let body = reconnect.json();
    assert!(body.get("replacedPrevious").is_none(), "{body}");
    assert!(body.get("previousExpiresAt").is_none(), "{body}");
    assert!(body["otp"].is_string() && body["expiresAt"].is_string());
}

// -- the plain tier: the one rule of "voided" -----------------------------------------------------

#[test]
fn only_a_code_that_was_still_alive_counts_as_voided() {
    use crate::voided_join_code_expiry;
    let now = datetime::now();
    let later = datetime::plus_minutes(now, 3);
    let earlier = datetime::minus_minutes(now, 3);
    assert_eq!(voided_join_code_expiry(None, now), None, "no row before");
    assert_eq!(
        voided_join_code_expiry(Some(later), now),
        Some(later),
        "a live code was voided"
    );
    assert_eq!(
        voided_join_code_expiry(Some(earlier), now),
        None,
        "an expired code was already dead"
    );
    assert_eq!(
        voided_join_code_expiry(Some(now), now),
        None,
        "a code expiring this very instant is expired (the redeem compares with a strict `>`)"
    );
}
