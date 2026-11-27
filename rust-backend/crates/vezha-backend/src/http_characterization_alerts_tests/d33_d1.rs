//! VEZHA-33 wave A, slice D1: alerts, incidents, rule groups and notification channels leave the
//! in-memory `Store`. What these tests pin: the Telegram link token is stored in the database
//! (VEZHA-131: it used to be handed out and stored nowhere without one) and survives a restart;
//! the state of the alert and channel routes is the database's alone (a second instance started on
//! the same database sees it); the `send-otp` resend guard reads the `otps` row (a code another
//! replica stored is seen); the pairs of statements that became transactions are all-or-nothing
//! (a verification that cannot consume its code verifies nothing, a channel delete that cannot
//! remove its code deletes nothing); and without a database every one of these routes answers the
//! pool's 503.

use axum::http::StatusCode;

use super::{
    Env, MailMode, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call,
    code_of, run_sql, scalar,
};
use crate::characterization::{Built, build_unconnected_app, token_spec};
use crate::http_harness::{HttpResponse, TestApp, TestRequest, next_client_ip};

const TELEGRAM_LINK: &str = "/api/notifications/telegram/link";
const CHANNELS: &str = "/api/notifications/channels";
const MY_RULES: &str = "/api/alert-rules";
const RULES: &str = "/api/clusters/{cluster_id}/alert-rules";
const RULE_BODY: &str = r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":71,"critEnabled":false}"#;

/// A second instance (a restart, or another replica) on the database of `built`: its own router,
/// its own start-up, nothing carried over in memory. `built` keeps the database alive.
async fn restarted(built: &Built) -> TestApp {
    let url = built
        .app
        .db
        .as_ref()
        .expect("a database app")
        .url()
        .to_string();
    TestApp::builder().database_url_of(&url).build().await
}

/// `call` against another instance of the same database (the fixture's users, tokens minted by
/// that instance's own identity-provider stub).
pub(super) async fn call_on(
    app: &TestApp,
    built: &Built,
    who: Who,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> HttpResponse {
    let fixture = built.fixture.as_ref().expect("a database app");
    let mut request = TestRequest::new(method, &fixture.resolve(path))
        .client_ip(&next_client_ip())
        .bearer(&app.stub.mint(&token_spec(who, Some(fixture))));
    if let Some(body) = body {
        request = request.json_body(&fixture.resolve(body));
    }
    app.fetch(request).await
}

/// VEZHA-131: the link token is a row of `telegram_link_tokens` (the notification bot redeems it
/// from there), it belongs to the caller and expires in the future, and a restart changes
/// nothing about it (no copy of it lives in the process).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_telegram_link_token_is_stored_in_the_database_and_survives_a_restart() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let link = call(&built, Some(Who::Owner), "POST", TELEGRAM_LINK, None).await;
    assert_eq!(link.status, StatusCode::OK, "{}", link.text());
    let token = link.json()["token"].as_str().expect("a token").to_string();
    assert_eq!(token.len(), 32, "a uuid without dashes");
    // VEZHA-33 D1 QA fix (finding 3): the table holds the SHA-256 of the token, never the token
    let hash = crate::notify::link_token_hash(&token);
    assert_eq!(hash.len(), 64);
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT count(*)::text FROM telegram_link_tokens \
                 WHERE token = '{hash}' AND expires_at > NOW()"
            )
        )
        .await,
        "1"
    );
    assert_eq!(
        scalar(
            &built,
            &format!("SELECT count(*)::text FROM telegram_link_tokens WHERE token = '{token}'")
        )
        .await,
        "0",
        "the token itself is stored nowhere in the table"
    );

    let second_instance = restarted(&built).await;
    assert_eq!(
        scalar(
            &built,
            &format!("SELECT count(*)::text FROM telegram_link_tokens WHERE token = '{hash}'")
        )
        .await,
        "1",
        "the token is still there after the second instance started"
    );
    let again = call_on(
        &second_instance,
        &built,
        Who::Owner,
        "POST",
        TELEGRAM_LINK,
        None,
    )
    .await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text());
    assert_ne!(again.json()["token"], link.json()["token"]);
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM telegram_link_tokens").await,
        "2"
    );
}

/// VEZHA-33 D1 QA fix (finding 3): the mint sweeps the table, bounded. Rows that expired more than a
/// day ago (used or not) are deleted, at most 100 a mint; a token that expired an hour ago and a live
/// one stay.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_link_mint_deletes_expired_tokens_a_hundred_at_a_time() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    run_sql(
        &built,
        "INSERT INTO telegram_link_tokens (id, user_id, token, expires_at, used_at) \
         SELECT gen_random_uuid(), '{owner_user_id}', 'old-' || g, NOW() - interval '2 days', \
                CASE WHEN g % 2 = 0 THEN NOW() - interval '2 days' END \
         FROM generate_series(1, 150) g; \
         INSERT INTO telegram_link_tokens (id, user_id, token, expires_at) VALUES \
         (gen_random_uuid(), '{owner_user_id}', 'expired-an-hour-ago', NOW() - interval '1 hour'), \
         (gen_random_uuid(), '{owner_user_id}', 'live', NOW() + interval '10 minutes')",
    )
    .await;
    let old = "SELECT count(*)::text FROM telegram_link_tokens WHERE token LIKE 'old-%'";
    let first = call(&built, Some(Who::Owner), "POST", TELEGRAM_LINK, None).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text());
    assert_eq!(
        scalar(&built, old).await,
        "50",
        "a hundred of 150 were swept"
    );
    let second = call(&built, Some(Who::Owner), "POST", TELEGRAM_LINK, None).await;
    assert_eq!(second.status, StatusCode::OK, "{}", second.text());
    assert_eq!(scalar(&built, old).await, "0");
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM telegram_link_tokens \
             WHERE token IN ('expired-an-hour-ago', 'live')"
        )
        .await,
        "2",
        "a token that expired less than a day ago and a live one are kept"
    );
}

/// Without a database the link route stores nothing and says so: it no longer hands out a token
/// that was stored nowhere.
#[tokio::test]
async fn without_a_database_the_telegram_link_route_hands_out_no_token() {
    assert_clean_environment();
    let built = build_unconnected_app(Env::Plain, &TestDirs::create()).await;
    let token = built.app.stub.mint(&token_spec(Who::User, None));
    let response = built
        .app
        .fetch(
            TestRequest::new("POST", TELEGRAM_LINK)
                .client_ip(&next_client_ip())
                .bearer(&token),
        )
        .await;
    assert_eq!(
        (response.status, code_of(&response).as_deref()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("0x00090001")),
        "{}",
        response.text()
    );
    assert!(!response.text().contains("token"), "{}", response.text());
}

/// What the alert rule and channel routes hold is the database's: a rule and a channel created
/// through one instance are listed by a second instance that started afterwards, and a rule edited
/// and a channel renamed through the second are what the first one lists (no per-process copy
/// stands between the routes and the rows).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_state_of_the_alert_and_channel_routes_survives_a_restart() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let made = call(&built, Some(Who::Owner), "POST", RULES, Some(RULE_BODY)).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
    let rule = made.json()["id"].as_str().expect("a rule id").to_string();
    let channel = call(
        &built,
        Some(Who::Owner),
        "POST",
        CHANNELS,
        Some(r#"{"type":"Email","email":"restart@vezha.test","displayName":"before"}"#),
    )
    .await;
    assert_eq!(channel.status, StatusCode::OK, "{}", channel.text());
    let channel_id = channel.json()["id"].as_str().unwrap().to_string();

    let second = restarted(&built).await;
    let rules = call_on(&second, &built, Who::Owner, "GET", MY_RULES, None).await;
    assert!(
        rules
            .json()
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == rule.as_str()),
        "the second instance lists the rule: {}",
        rules.text()
    );
    let channels = call_on(&second, &built, Who::Owner, "GET", CHANNELS, None).await;
    assert!(
        channels
            .json()
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == channel_id.as_str() && c["displayName"] == "before"),
        "the second instance lists the channel: {}",
        channels.text()
    );

    // a change through the second instance is what the first one lists
    let renamed = call_on(
        &second,
        &built,
        Who::Owner,
        "PUT",
        &format!("{CHANNELS}/{channel_id}/display-name"),
        Some(r#"{"displayName":"after"}"#),
    )
    .await;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.text());
    let edited = call_on(
        &second,
        &built,
        Who::Owner,
        "PUT",
        &format!("{RULES}/{rule}"),
        Some(r#"{"warnThreshold":65}"#),
    )
    .await;
    assert_eq!(edited.status, StatusCode::OK, "{}", edited.text());
    let channels = call(&built, Some(Who::Owner), "GET", CHANNELS, None).await;
    assert!(
        channels
            .json()
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == channel_id.as_str() && c["displayName"] == "after"),
        "{}",
        channels.text()
    );
    let rules = call(&built, Some(Who::Owner), "GET", RULES, None).await;
    assert!(
        rules
            .json()
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == rule.as_str() && r["warnThreshold"] == 65),
        "{}",
        rules.text()
    );
    // and a delete through the first is gone for the second
    let deleted = call(
        &built,
        Some(Who::Owner),
        "DELETE",
        &format!("{RULES}/{rule}"),
        None,
    )
    .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
    let rules = call_on(&second, &built, Who::Owner, "GET", MY_RULES, None).await;
    assert!(
        !rules
            .json()
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == rule.as_str()),
        "{}",
        rules.text()
    );
}

/// The `send-otp` resend guard reads the `otps` row: a code that ANOTHER replica stored after this
/// instance started (it expires in 9 minutes, so it was sent a minute ago) blocks the resend,
/// nothing is mailed, and once that row is older than the guard's window the send goes through. It
/// used to read an in-memory copy filled at start-up, which neither a second replica's code nor
/// anything stored after the start-up could reach.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_resend_guard_sees_a_code_another_replica_stored_after_this_one_started() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    let path = "/api/notifications/channels/{owner_unverified_channel_id}/send-otp";
    let row = |seconds: i64| {
        format!(
            "INSERT INTO otps (otp_type, subject_id, otp, expires_at) VALUES \
             ('email_verify', '{{owner_unverified_channel_id}}', '111111', \
              NOW() + interval '{seconds} seconds') \
             ON CONFLICT (otp_type, subject_id) DO UPDATE \
             SET otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at, attempts = 0"
        )
    };
    run_sql(&built, &row(540)).await;
    let blocked = call(&built, Some(Who::Owner), "POST", path, None).await;
    assert_eq!(
        (blocked.status, code_of(&blocked).as_deref()),
        (StatusCode::BAD_REQUEST, Some("0x0006000F")),
        "{}",
        blocked.text()
    );
    assert!(built.mail.as_ref().unwrap().messages().is_empty());
    run_sql(&built, &row(450)).await;
    let sent = call(&built, Some(Who::Owner), "POST", path, None).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.text());
    assert_eq!(built.mail.as_ref().unwrap().messages().len(), 1);
    // the new code is the row: its guard window starts now, so the next send is refused again
    let again = call(&built, Some(Who::Owner), "POST", path, None).await;
    assert_eq!(code_of(&again).as_deref(), Some("0x0006000F"));
}

const FAIL_OTP_DELETE: &str = "CREATE FUNCTION d33_d1_refuse() RETURNS trigger LANGUAGE plpgsql AS \
     $f$ BEGIN RAISE EXCEPTION 'planted failure'; END $f$; \
     CREATE TRIGGER d33_d1_refuse_delete BEFORE DELETE ON otps \
     FOR EACH ROW EXECUTE FUNCTION d33_d1_refuse();";

const VIEWER_CHANNEL: &str = "/api/notifications/channels/{viewer_channel_id}";

/// The channel verification marks the channel verified AND consumes its code in one transaction:
/// when the code cannot be consumed (a planted failure on the delete from `otps`) the answer is
/// the 500 and the channel is NOT verified, its code is still stored; with the failure gone the
/// retry verifies it with exactly one set of rows.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_verification_that_cannot_consume_its_code_verifies_nothing() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let verify = format!("{VIEWER_CHANNEL}/verify-otp");
    let verified =
        "SELECT verified::text FROM notification_channels WHERE id = '{viewer_channel_id}'";
    let code_rows = "SELECT count(*)::text FROM otps WHERE otp_type = 'email_verify' \
                     AND subject_id = '{viewer_channel_id}'";
    assert_eq!(scalar(&built, verified).await, "false");
    run_sql(&built, FAIL_OTP_DELETE).await;
    let failed = call(
        &built,
        Some(Who::Viewer),
        "POST",
        &verify,
        Some(r#"{"otp":"TEST-CODE"}"#),
    )
    .await;
    assert_eq!(
        failed.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        failed.text()
    );
    assert_eq!(scalar(&built, verified).await, "false", "not verified");
    assert_eq!(
        scalar(&built, code_rows).await,
        "1",
        "the code is still stored"
    );
    run_sql(&built, "DROP TRIGGER d33_d1_refuse_delete ON otps").await;
    // the failed attempt took one of the code's guesses, the retry still has four left
    let retried = call(
        &built,
        Some(Who::Viewer),
        "POST",
        &verify,
        Some(r#"{"otp":"TEST-CODE"}"#),
    )
    .await;
    assert_eq!(retried.status, StatusCode::OK, "{}", retried.text());
    assert_eq!(scalar(&built, verified).await, "true");
    assert_eq!(
        scalar(&built, code_rows).await,
        "0",
        "the code was consumed"
    );
}

/// The channel delete removes the channel AND its stored code in one transaction: with the code's
/// delete failing, the answer is the 500 and the channel is still there with its code; the retry
/// deletes both.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_channel_delete_that_cannot_remove_its_code_deletes_nothing() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let channel_rows =
        "SELECT count(*)::text FROM notification_channels WHERE id = '{viewer_channel_id}'";
    let code_rows = "SELECT count(*)::text FROM otps WHERE otp_type = 'email_verify' \
                     AND subject_id = '{viewer_channel_id}'";
    assert_eq!(
        (
            scalar(&built, channel_rows).await,
            scalar(&built, code_rows).await
        ),
        ("1".to_string(), "1".to_string())
    );
    run_sql(&built, FAIL_OTP_DELETE).await;
    let failed = call(&built, Some(Who::Viewer), "DELETE", VIEWER_CHANNEL, None).await;
    assert_eq!(
        failed.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        failed.text()
    );
    assert_eq!(
        (
            scalar(&built, channel_rows).await,
            scalar(&built, code_rows).await
        ),
        ("1".to_string(), "1".to_string()),
        "nothing was deleted"
    );
    run_sql(&built, "DROP TRIGGER d33_d1_refuse_delete ON otps").await;
    let retried = call(&built, Some(Who::Viewer), "DELETE", VIEWER_CHANNEL, None).await;
    assert_eq!(retried.status, StatusCode::NO_CONTENT, "{}", retried.text());
    assert_eq!(
        (
            scalar(&built, channel_rows).await,
            scalar(&built, code_rows).await
        ),
        ("0".to_string(), "0".to_string())
    );
}

/// The audited group delete is all-or-nothing now (VEZHA-33 D1, owner-approved): when its audit
/// insert fails the group stays AND its rules stay attached, and the evaluator is told nothing.
/// (The older `the_group_delete_audits_once_and_a_failed_audit_rolls_the_detach_back` pins the
/// same through the whole footprint; this one adds that a rule of the group is still evaluated
/// as a member of it, i.e. `group_id` is untouched, and that the retry detaches exactly them.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_delete_whose_audit_fails_keeps_the_group_and_its_rules_together() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let group = "/api/clusters/{cluster_id}/alert-rule-groups/{owner_group_id}";
    let members = "SELECT count(*)::text FROM alert_rules WHERE group_id = '{owner_group_id}'";
    run_sql(
        &built,
        "UPDATE alert_rules SET group_id = '{owner_group_id}' WHERE id = '{rule_id}'",
    )
    .await;
    assert_eq!(scalar(&built, members).await, "1");
    run_sql(
        &built,
        "CREATE FUNCTION d33_d1_refuse_audit() RETURNS trigger LANGUAGE plpgsql AS \
         $f$ BEGIN RAISE EXCEPTION 'planted failure'; END $f$; \
         CREATE TRIGGER d33_d1_refuse_audit BEFORE INSERT ON audit_log \
         FOR EACH ROW EXECUTE FUNCTION d33_d1_refuse_audit();",
    )
    .await;
    let failed = call(&built, Some(Who::Owner), "DELETE", group, None).await;
    assert_eq!(
        failed.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        failed.text()
    );
    assert_eq!(
        scalar(&built, members).await,
        "1",
        "the rule is still a member"
    );
    run_sql(&built, "DROP TRIGGER d33_d1_refuse_audit ON audit_log").await;
    let retried = call(&built, Some(Who::Owner), "DELETE", group, None).await;
    assert_eq!(retried.status, StatusCode::NO_CONTENT, "{}", retried.text());
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM alert_rules WHERE id = '{rule_id}' AND group_id IS NULL"
        )
        .await,
        "1",
        "the retry detached the rule"
    );
}
