//! Route-level tests of the channel validation (VEZHA-127), driving the REAL router.
//!
//! * plain tier (no database; the validation runs before the route chooses between the database
//!   and the in-memory path, so the same answers are given by both): the answers of valid and
//!   refused bodies, the spelling of the stored type, no echo of the submitted text in a refusal
//!   or in the logs, the size cap at the route;
//! * database tier (`#[ignore]`d, they need `VEZHA_TEST_DATABASE_URL`): what is stored, that a
//!   refusal stores nothing, and a channel created with a mixed-case type carried end to end
//!   through the send-otp route and the SMTP stub to a verified channel.
//!
//! The VEZHA-47 snapshots (`snapshots/alerts/create_channel_*`) pin the same routes with the
//! fixture world; the deliberate changes of VEZHA-127 are listed in TESTING.md.

use axum::http::StatusCode;

use super::channel_config::MAX_CONFIG_JSON_BYTES;
use super::characterization::{
    Built, Env, TestDirs, Who, assert_clean_environment, build_database_app, build_memory_app,
    call, code_of, scalar, token_spec,
};
use super::enrolment_otp_tests::capture_warnings;
use super::http_characterization_alerts_tests::SUITE;
use super::http_harness::{HttpResponse, TestRequest, next_client_ip};
use super::mail_stub::MailMode;

const CHANNELS: &str = "/api/notifications/channels";

async fn memory_post(built: &Built, body: &str) -> HttpResponse {
    let token = built.app.stub.mint(&token_spec(Who::User, None));
    let request = TestRequest::new("POST", CHANNELS)
        .client_ip(&next_client_ip())
        .bearer(&token)
        .json_body(body);
    built.app.fetch(request).await
}

fn body(channel_type: &str, email: Option<&str>, config: Option<&str>) -> String {
    let mut object = serde_json::json!({ "type": channel_type });
    if let Some(email) = email {
        object["email"] = email.into();
    }
    if let Some(config) = config {
        object["configJson"] = config.into();
    }
    object.to_string()
}

/// A mixed-case type is accepted and answered, and stored, as `Email` / `Telegram`; everything else
/// in the answer is what it always was.
#[tokio::test]
async fn a_mixed_case_type_is_accepted_and_answered_in_the_canonical_spelling() {
    assert_clean_environment();
    let built = build_memory_app(Env::Plain, &TestDirs::create()).await;
    for (sent, config_email, expected) in [
        ("Email", "a@vezha.test", "Email"),
        ("email", "b@vezha.test", "Email"),
        ("EMAIL", "c@vezha.test", "Email"),
        ("eMaIl", "d@vezha.test", "Email"),
    ] {
        let response = memory_post(&built, &body(sent, Some(config_email), None)).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{sent}: {}",
            response.text()
        );
        let json = response.json();
        assert_eq!(json["type"], expected, "{sent}");
        assert_eq!(
            json["configJson"],
            format!(r#"{{"email":"{config_email}"}}"#)
        );
        assert_eq!(json["verified"], false);
        assert!(json["displayName"].is_null());
        let mut keys: Vec<&str> = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "configJson",
                "createdAt",
                "displayName",
                "id",
                "type",
                "userId",
                "verified"
            ],
            "the response shape is unchanged"
        );
    }
    for sent in ["Telegram", "telegram", "TELEGRAM", "tElEgRaM"] {
        let response = memory_post(&built, &body(sent, None, Some(r#"{"chat_id":-1001}"#))).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{sent}: {}",
            response.text()
        );
        assert_eq!(response.json()["type"], "Telegram", "{sent}");
        assert_eq!(response.json()["configJson"], r#"{"chat_id":-1001}"#);
    }
}

/// The configs the consumers can use are answered exactly as before: an Email config built from
/// the address, a raw Email config and a Telegram config echoed as submitted.
#[tokio::test]
async fn valid_inputs_are_answered_as_before() {
    assert_clean_environment();
    let built = build_memory_app(Env::Plain, &TestDirs::create()).await;
    let raw_email = "{ \"email\" : \"raw@vezha.test\", \"label\": \"x\" }";
    let raw_telegram = "{\"chat_id\": 42, \"note\": [1]}";
    for (request, config) in [
        (
            r#"{"type":"Email","email":"new-address@vezha.test","displayName":"Night shift"}"#
                .to_string(),
            r#"{"email":"new-address@vezha.test"}"#,
        ),
        (body("Email", None, Some(raw_email)), raw_email),
        (body("Telegram", None, Some(raw_telegram)), raw_telegram),
    ] {
        let response = memory_post(&built, &request).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{request}: {}",
            response.text()
        );
        assert_eq!(response.json()["configJson"], config, "{request}");
    }
}

/// The refusals: status, stable code, fixed text, and nothing of what was submitted in the answer
/// or in any log line.
#[tokio::test]
async fn refusals_have_stable_codes_and_echo_nothing_in_the_answer_or_the_logs() {
    assert_clean_environment();
    let marker = format!("m{}", uuid::Uuid::new_v4().simple());
    let address = format!("{marker}@leak.test");
    let built = build_memory_app(Env::Plain, &TestDirs::create()).await;
    let cases: Vec<(String, &str, &str)> = vec![
        (
            body("Webhook", None, Some(&format!(r#"{{"url":"{marker}"}}"#))),
            "0x00060001",
            "invalid notification channel type",
        ),
        (
            body("Email", Some(&format!("{marker} not an address")), None),
            "0x00060002",
            "invalid email address",
        ),
        (
            body(
                "Email",
                Some(&format!("{address}\r\nBcc: {marker}@x.test")),
                None,
            ),
            "0x00060002",
            "invalid email address",
        ),
        (
            body("Email", None, None),
            "0x00060003",
            "email address is required for Email channels",
        ),
        (
            body("email", None, Some(&format!(r#"{{"email":"{marker}"}}"#))),
            "0x00060022",
            "invalid Email channel config: an object with a valid `email`",
        ),
        (
            body(
                "EMAIL",
                None,
                Some(&format!(r#"{{"email":"{address}\n"}}"#)),
            ),
            "0x00060022",
            "invalid Email channel config: an object with a valid `email`",
        ),
        (
            body("Email", None, Some(&format!("{{{marker}"))),
            "0x00060022",
            "invalid Email channel config: an object with a valid `email`",
        ),
        (
            body("Telegram", None, None),
            "0x00060023",
            "invalid Telegram channel config: an object with a non-zero integer `chat_id`",
        ),
        (
            body(
                "telegram",
                None,
                Some(&format!(r#"{{"chat_id":"{marker}"}}"#)),
            ),
            "0x00060023",
            "invalid Telegram channel config: an object with a non-zero integer `chat_id`",
        ),
        (
            body(
                "Telegram",
                None,
                Some(&format!(r#"{{"bot_token":"{marker}:SECRET","chat_id":0}}"#)),
            ),
            "0x00060023",
            "invalid Telegram channel config: an object with a non-zero integer `chat_id`",
        ),
        (
            body(
                "Telegram",
                None,
                Some(&format!(r#"{{"bot_token":"{marker}:SECRET"}}"#)),
            ),
            "0x00060023",
            "invalid Telegram channel config: an object with a non-zero integer `chat_id`",
        ),
        (
            body(
                "Telegram",
                None,
                Some(&format!(
                    r#"{{"chat_id":1,"t":"{}{marker}"}}"#,
                    "x".repeat(MAX_CONFIG_JSON_BYTES)
                )),
            ),
            "0x00060021",
            "channel config is too large",
        ),
        (
            body(
                "Email",
                Some("ops@vezha.test"),
                Some(&format!("{marker}{}", "y".repeat(MAX_CONFIG_JSON_BYTES))),
            ),
            "0x00060021",
            "channel config is too large",
        ),
    ];
    for (request, code, text) in &cases {
        let response = memory_post(&built, request).await;
        assert_eq!(
            response.status,
            StatusCode::BAD_REQUEST,
            "{request:.200}: {}",
            response.text()
        );
        assert_eq!(code_of(&response).as_deref(), Some(*code), "{request:.200}");
        assert_eq!(response.json()["error"], *text, "{request:.200}");
        let answer = response.text();
        assert!(
            !answer.contains(&marker)
                && !answer.contains("leak.test")
                && !answer.contains("SECRET"),
            "the answer repeats the submission: {answer}"
        );
    }
    let log = capture_warnings().text();
    assert!(
        !log.contains(&marker),
        "a log line repeats what a refused request carried: {}",
        log.lines()
            .filter(|l| l.contains(&marker))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// The cap at the route: exactly 8 KiB passes, one byte more is refused with the new code.
#[tokio::test]
async fn the_size_cap_is_exact_at_the_route() {
    assert_clean_environment();
    let built = build_memory_app(Env::Plain, &TestDirs::create()).await;
    let padded = |total: usize| {
        let head = r#"{"chat_id":5,"pad":""#;
        let tail = r#""}"#;
        format!(
            "{head}{}{tail}",
            "a".repeat(total - head.len() - tail.len())
        )
    };
    let at_cap = memory_post(
        &built,
        &body("Telegram", None, Some(&padded(MAX_CONFIG_JSON_BYTES))),
    )
    .await;
    assert_eq!(at_cap.status, StatusCode::OK, "{:.300}", at_cap.text());
    let over = memory_post(
        &built,
        &body("Telegram", None, Some(&padded(MAX_CONFIG_JSON_BYTES + 1))),
    )
    .await;
    assert_eq!(
        (over.status, code_of(&over).as_deref()),
        (StatusCode::BAD_REQUEST, Some("0x00060021")),
        "{}",
        over.text()
    );
}

/// Authorisation comes first and is unchanged: no token is a 401 whatever the body is.
#[tokio::test]
async fn authorisation_is_decided_before_the_body() {
    assert_clean_environment();
    let built = build_memory_app(Env::Plain, &TestDirs::create()).await;
    for request in [
        body("Webhook", None, None),
        body("Email", Some("nope"), None),
    ] {
        let response = built
            .app
            .fetch(
                TestRequest::new("POST", CHANNELS)
                    .client_ip(&next_client_ip())
                    .json_body(&request),
            )
            .await;
        assert_eq!(
            response.status,
            StatusCode::UNAUTHORIZED,
            "{}",
            response.text()
        );
    }
}

// ---------------------------------------------------------------------------------------------
// database tier
// ---------------------------------------------------------------------------------------------

/// A channel created with a mixed-case type is stored as `Email`, counted as an Email channel by the
/// INSERT's cap, mailed a code by send-otp through the SMTP stub, and verified by that code.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_mixed_case_channel_is_stored_canonical_and_verifies_through_send_otp() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Mail(MailMode::Accept), &TestDirs::create()).await;
    let created = call(
        &built,
        Some(Who::Owner),
        "POST",
        CHANNELS,
        Some(r#"{"type":"eMaIl","email":"mixed.case@vezha.test","displayName":"Mixed"}"#),
    )
    .await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.text());
    let id = created.json()["id"].as_str().expect("an id").to_string();
    assert_eq!(created.json()["type"], "Email");
    assert_eq!(
        scalar(
            &built,
            &format!("SELECT type FROM notification_channels WHERE id = '{id}'")
        )
        .await,
        "Email"
    );
    assert_eq!(
        scalar(
            &built,
            &format!("SELECT config_json FROM notification_channels WHERE id = '{id}'")
        )
        .await,
        r#"{"email":"mixed.case@vezha.test"}"#
    );

    let send = call(
        &built,
        Some(Who::Owner),
        "POST",
        &format!("{CHANNELS}/{id}/send-otp"),
        None,
    )
    .await;
    assert_eq!(send.status, StatusCode::OK, "{}", send.text());
    let messages = built.mail.as_ref().expect("a mail env").messages();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].rcpt_to, ["mixed.case@vezha.test"]);
    let text = messages[0].body();
    let start = text.find("code is: ").expect("the code line") + "code is: ".len();
    let code = &text[start..start + 6];

    let verify_body = format!(r#"{{"otp":"{code}"}}"#);
    let verified = call(
        &built,
        Some(Who::Owner),
        "POST",
        &format!("{CHANNELS}/{id}/verify-otp"),
        Some(&verify_body),
    )
    .await;
    assert_eq!(verified.status, StatusCode::OK, "{}", verified.text());
    assert_eq!(
        scalar(
            &built,
            &format!("SELECT verified::text FROM notification_channels WHERE id = '{id}'")
        )
        .await,
        "true"
    );
    // the list shows it with the canonical type
    let list = call(&built, Some(Who::Owner), "GET", CHANNELS, None).await;
    let listed = list
        .json()
        .as_array()
        .unwrap()
        .iter()
        .find(|channel| channel["id"] == id.as_str())
        .cloned()
        .expect("the new channel is listed");
    assert_eq!(listed["type"], "Email");
    assert_eq!(listed["verified"], true);
}

/// A Telegram channel of any letter case is stored as `Telegram` with the config as submitted, and
/// a refusal stores nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn stored_rows_are_canonical_and_a_refusal_stores_nothing() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let count =
        || async { scalar(&built, "SELECT count(*)::text FROM notification_channels").await };
    let before = count().await;
    let created = call(
        &built,
        Some(Who::Owner),
        "POST",
        CHANNELS,
        Some(r#"{"type":"TELEGRAM","configJson":"{ \"chat_id\": -1002, \"x\": 1 }"}"#),
    )
    .await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.text());
    let id = created.json()["id"].as_str().unwrap().to_string();
    assert_eq!(
        scalar(
            &built,
            &format!("SELECT type FROM notification_channels WHERE id = '{id}'")
        )
        .await,
        "Telegram"
    );
    assert_eq!(
        scalar(
            &built,
            &format!("SELECT config_json FROM notification_channels WHERE id = '{id}'")
        )
        .await,
        "{ \"chat_id\": -1002, \"x\": 1 }"
    );
    let after_valid = count().await;
    assert_eq!(
        after_valid.parse::<i64>().unwrap(),
        before.parse::<i64>().unwrap() + 1
    );

    for request in [
        r#"{"type":"Email","configJson":"{\"email\":"}"#,
        r#"{"type":"email","configJson":"{\"email\":\"not-an-address\"}"}"#,
        r#"{"type":"Email","email":"ops@vezha.test\r\nBcc: v@y.test"}"#,
        r#"{"type":"Telegram","configJson":"{\"anything\":true}"}"#,
        r#"{"type":"telegram"}"#,
        r#"{"type":"Webhook","configJson":"{}"}"#,
    ] {
        let refused = call(&built, Some(Who::Owner), "POST", CHANNELS, Some(request)).await;
        assert_eq!(
            refused.status,
            StatusCode::BAD_REQUEST,
            "{request}: {}",
            refused.text()
        );
    }
    assert_eq!(
        count().await,
        after_valid,
        "nothing was stored by a refusal"
    );
}
