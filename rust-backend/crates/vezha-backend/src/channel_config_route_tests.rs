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
    Built, Env, TestDirs, Who, assert_clean_environment, build_database_app, build_unconnected_app,
    build_unseeded_database_app, call, code_of, scalar, token_spec,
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

/// POST of a channel as the fixture's plain user on a database app (VEZHA-33 D1: a created channel
/// is stored, so the tests that read a 200 answer run on the database tier).
async fn db_post(built: &Built, body: &str) -> HttpResponse {
    call(built, Some(Who::User), "POST", CHANNELS, Some(body)).await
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
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_mixed_case_type_is_accepted_and_answered_in_the_canonical_spelling() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for (sent, config_email, expected) in [
        ("Email", "a@vezha.test", "Email"),
        ("email", "b@vezha.test", "Email"),
        ("EMAIL", "c@vezha.test", "Email"),
        ("eMaIl", "d@vezha.test", "Email"),
    ] {
        let response = db_post(&built, &body(sent, Some(config_email), None)).await;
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
        let response = db_post(&built, &body(sent, None, Some(r#"{"chat_id":-1001}"#))).await;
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
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn valid_inputs_are_answered_as_before() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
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
        let response = db_post(&built, &request).await;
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
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn refusals_have_stable_codes_and_echo_nothing_in_the_answer_or_the_logs() {
    assert_clean_environment();
    let marker = format!("m{}", uuid::Uuid::new_v4().simple());
    let address = format!("{marker}@leak.test");
    let built = build_unseeded_database_app(Env::Plain, &TestDirs::create()).await;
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
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_size_cap_is_exact_at_the_route() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let padded = |total: usize| {
        let head = r#"{"chat_id":5,"pad":""#;
        let tail = r#""}"#;
        format!(
            "{head}{}{tail}",
            "a".repeat(total - head.len() - tail.len())
        )
    };
    let at_cap = db_post(
        &built,
        &body("Telegram", None, Some(&padded(MAX_CONFIG_JSON_BYTES))),
    )
    .await;
    assert_eq!(at_cap.status, StatusCode::OK, "{:.300}", at_cap.text());
    let over = db_post(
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
    let built = build_unconnected_app(Env::Plain, &TestDirs::create()).await;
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

// ---------------------------------------------------------------------------------------------
// VEZHA-117: the display name given at create is stored
// ---------------------------------------------------------------------------------------------

/// The display name of one channel as the DATABASE holds it (`<null>` for NULL).
async fn stored_name(built: &Built, id: &str) -> String {
    scalar(
        built,
        &format!(
            "SELECT COALESCE(display_name, '<null>') FROM notification_channels WHERE id = '{id}'"
        ),
    )
    .await
}

/// The `displayName` of one channel as the LIST route shows it.
async fn listed_name(built: &Built, id: &str) -> serde_json::Value {
    let list = call(built, Some(Who::Owner), "GET", CHANNELS, None).await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.text());
    list.json()
        .as_array()
        .unwrap()
        .iter()
        .find(|channel| channel["id"] == id)
        .cloned()
        .expect("the new channel is listed")["displayName"]
        .clone()
}

/// POST with a `displayName` -> the row holds it, the answer shows the stored value, and the list
/// shows the same (before VEZHA-117 the answer echoed it and the row and the list had NULL). No
/// `displayName` (absent or `null`) stays NULL in the row, the answer and the list; an empty one
/// and one with blanks are stored as sent, like PUT display-name stores them (no trim, no limit).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_display_name_given_at_create_is_stored_and_listed() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for (n, (sent, expected)) in [
        (Some(r#""Ops mailbox""#), Some("Ops mailbox")),
        (Some(r#""  padded  ""#), Some("  padded  ")),
        (
            Some(r#""Düsseldorf \u0001 ops""#),
            Some("Düsseldorf \u{1} ops"),
        ),
        (Some(r#""""#), Some("")),
        (Some("null"), None),
        (None, None),
    ]
    .into_iter()
    .enumerate()
    {
        let mut request = format!(r#"{{"type":"Email","email":"named-{n}@vezha.test""#);
        if let Some(sent) = sent {
            request.push_str(&format!(r#","displayName":{sent}"#));
        }
        request.push('}');
        let created = call(&built, Some(Who::Owner), "POST", CHANNELS, Some(&request)).await;
        assert_eq!(
            created.status,
            StatusCode::OK,
            "{request}: {}",
            created.text()
        );
        let json = created.json();
        let id = json["id"].as_str().expect("an id").to_string();
        let want = expected.map_or(serde_json::Value::Null, serde_json::Value::from);
        assert_eq!(json["displayName"], want, "{request}: the answer");
        assert_eq!(
            stored_name(&built, &id).await,
            expected.unwrap_or("<null>"),
            "{request}: the row"
        );
        assert_eq!(listed_name(&built, &id).await, want, "{request}: the list");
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
            "{request}: the answer keeps its shape"
        );
    }
}

/// A `displayName` PUT display-name would refuse is refused by create with the same answer (PUT's
/// only rule is the extractor's: a JSON string; it has no length, trim or character rule, and
/// create adds none), and nothing is stored. VEZHA-127's refusals and the per-user cap still come
/// first or unchanged, with a display name next to them.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_invalid_display_name_is_refused_like_put_and_nothing_is_stored() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let seed = call(
        &built,
        Some(Who::Owner),
        "POST",
        CHANNELS,
        Some(r#"{"type":"Email","email":"seed@vezha.test"}"#),
    )
    .await;
    assert_eq!(seed.status, StatusCode::OK, "{}", seed.text());
    let seed_id = seed.json()["id"].as_str().unwrap().to_string();
    let count =
        || async { scalar(&built, "SELECT count(*)::text FROM notification_channels").await };
    let before = count().await;

    for sent in ["5", "true", "[]", r#"{"a":1}"#, r#""NUL \u0000 inside""#] {
        let create =
            format!(r#"{{"type":"Email","email":"refused@vezha.test","displayName":{sent}}}"#);
        let created = call(&built, Some(Who::Owner), "POST", CHANNELS, Some(&create)).await;
        let put = format!(r#"{{"displayName":{sent}}}"#);
        let put = call(
            &built,
            Some(Who::Owner),
            "PUT",
            &format!("{CHANNELS}/{seed_id}/display-name"),
            Some(&put),
        )
        .await;
        assert!(
            !created.status.is_success(),
            "{sent}: create answered {}",
            created.status
        );
        assert_eq!(
            (created.status, code_of(&created)),
            (put.status, code_of(&put)),
            "{sent}: create {} / put {}",
            created.text(),
            put.text()
        );
    }
    assert_eq!(count().await, before, "nothing was stored by a refusal");
    assert_eq!(stored_name(&built, &seed_id).await, "<null>");

    // VEZHA-127's refusals keep their codes and order with a display name beside them
    for (request, code) in [
        (
            r#"{"type":"Webhook","email":"x","configJson":"{}","displayName":"N"}"#,
            "0x00060001",
        ),
        (
            r#"{"type":"Email","email":"no-at","displayName":"N"}"#,
            "0x00060002",
        ),
        (r#"{"type":"Email","displayName":"N"}"#, "0x00060003"),
        (
            r#"{"type":"Telegram","configJson":"{\"anything\":true}","displayName":"N"}"#,
            "0x00060023",
        ),
    ] {
        let refused = call(&built, Some(Who::Owner), "POST", CHANNELS, Some(request)).await;
        assert_eq!(
            (refused.status, code_of(&refused).as_deref()),
            (StatusCode::BAD_REQUEST, Some(code)),
            "{request}: {}",
            refused.text()
        );
    }
    // authorisation is first
    let anonymous = call(
        &built,
        None,
        "POST",
        CHANNELS,
        Some(r#"{"type":"Email","email":"a@vezha.test","displayName":"N"}"#),
    )
    .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert_eq!(count().await, before, "nothing was stored by a refusal");
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM notification_channels WHERE display_name = 'N'"
        )
        .await,
        "0"
    );

    // the per-user cap of unverified Email channels (VEZHA-201) turns a named channel away too,
    // and the name of the turned-away channel is not left behind
    let mut turned_away = None;
    for n in 0..12 {
        let request = format!(
            r#"{{"type":"Email","email":"cap-{n}@vezha.test","displayName":"cap-name-{n}"}}"#
        );
        let response = call(&built, Some(Who::Owner), "POST", CHANNELS, Some(&request)).await;
        if response.status == StatusCode::OK {
            continue;
        }
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::TOO_MANY_REQUESTS, Some("0x0006001A")),
            "{}",
            response.text()
        );
        turned_away = Some(n);
        break;
    }
    let n = turned_away.expect("the cap turned a channel away within 12");
    let named = |name: String| {
        let built = &built;
        async move {
            scalar(
                built,
                &format!(
                    "SELECT count(*)::text FROM notification_channels WHERE display_name = '{name}'"
                ),
            )
            .await
        }
    };
    assert_eq!(
        named(format!("cap-name-{n}")).await,
        "0",
        "the turned-away channel left no name behind"
    );
    assert_eq!(
        named(format!("cap-name-{}", n - 1)).await,
        "1",
        "the last admitted channel kept its name"
    );
}

/// QA (VEZHA-117): the odd names. A NUL character cannot be stored by Postgres TEXT: create and PUT
/// both answer 500 with the fixed database code `0x00FF0002` (no text of the name in the answer),
/// create stores NOTHING (one statement: no row, no name, and no cap slot is used up) and the PUT
/// leaves the old name. A long name (100 kB), Unicode (emoji, right-to-left, combining marks), CR/LF
/// and markup are stored as sent and listed back byte for byte by create and by PUT.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_nul_name_leaves_no_row_and_odd_names_round_trip_on_create_and_put() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let seed = call(
        &built,
        Some(Who::Owner),
        "POST",
        CHANNELS,
        Some(r#"{"type":"Email","email":"seed@vezha.test","displayName":"seed name"}"#),
    )
    .await;
    assert_eq!(seed.status, StatusCode::OK, "{}", seed.text());
    let seed_id = seed.json()["id"].as_str().unwrap().to_string();
    let rows =
        || async { scalar(&built, "SELECT count(*)::text FROM notification_channels").await };
    let before = rows().await;

    let nul = serde_json::json!("qa-nul-marker \u{0} inside").to_string();
    let create = format!(r#"{{"type":"Email","email":"nul@vezha.test","displayName":{nul}}}"#);
    let created = call(&built, Some(Who::Owner), "POST", CHANNELS, Some(&create)).await;
    let put = call(
        &built,
        Some(Who::Owner),
        "PUT",
        &format!("{CHANNELS}/{seed_id}/display-name"),
        Some(&format!(r#"{{"displayName":{nul}}}"#)),
    )
    .await;
    for (route, response) in [("create", &created), ("put", &put)] {
        assert_eq!(
            (response.status, code_of(response).as_deref()),
            (StatusCode::INTERNAL_SERVER_ERROR, Some("0x00FF0002")),
            "{route}: {}",
            response.text()
        );
        assert!(
            !response.text().contains("qa-nul-marker"),
            "{route}: the name is repeated in the answer"
        );
    }
    assert_eq!(rows().await, before, "the NUL create stored nothing");
    assert_eq!(stored_name(&built, &seed_id).await, "seed name");
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM notification_channels WHERE display_name LIKE 'qa-nul%'"
        )
        .await,
        "0"
    );
    // the failures used up no cap slot: the owner (the fixture world already gave her some
    // unverified Email channels) is admitted up to exactly ten unverified Email channels
    let unverified = || async {
        scalar(
            &built,
            "SELECT count(*)::text FROM notification_channels WHERE type = 'Email' \
             AND verified = false AND user_id = (SELECT user_id FROM notification_channels \
             WHERE display_name = 'seed name')",
        )
        .await
    };
    let held: usize = unverified().await.parse().unwrap();
    let mut fillers = Vec::new();
    for n in 0..(10 - held) {
        let request = format!(r#"{{"type":"Email","email":"after-{n}@vezha.test"}}"#);
        let ok = call(&built, Some(Who::Owner), "POST", CHANNELS, Some(&request)).await;
        assert_eq!(ok.status, StatusCode::OK, "after {n}: {}", ok.text());
        fillers.push(ok.json()["id"].as_str().unwrap().to_string());
    }
    assert_eq!(unverified().await, "10");
    let over = call(
        &built,
        Some(Who::Owner),
        "POST",
        CHANNELS,
        Some(r#"{"type":"Email","email":"over@vezha.test","displayName":"over"}"#),
    )
    .await;
    assert_eq!(
        over.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        over.text()
    );

    // odd but valid names: first by PUT on the seed
    let long = "x".repeat(100_000);
    let odd = [
        long.as_str(),
        "emoji \u{1F600} \u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467} \u{202E}rtl\u{202C} e\u{301}",
        "line one\r\nBcc: x@vezha.test\r\nline three <b>&amp;</b> '\";--",
    ];
    for (n, name) in odd.iter().enumerate() {
        let put = call(
            &built,
            Some(Who::Owner),
            "PUT",
            &format!("{CHANNELS}/{seed_id}/display-name"),
            Some(&serde_json::json!({ "displayName": name }).to_string()),
        )
        .await;
        assert_eq!(put.status, StatusCode::OK, "put {n}");
        assert_eq!(put.json()["displayName"], *name, "put {n}: the answer");
        assert_eq!(
            same_name_in_row(&built, &seed_id, name).await,
            "true",
            "put {n}: the row"
        );
        assert_eq!(
            listed_name(&built, &seed_id).await,
            *name,
            "put {n}: the list"
        );
    }
    // then by create: delete the fillers first so the cap has room
    for id in &fillers {
        let deleted = call(
            &built,
            Some(Who::Owner),
            "DELETE",
            &format!("{CHANNELS}/{id}"),
            None,
        )
        .await;
        assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
    }
    for (n, name) in odd.iter().enumerate() {
        let request = serde_json::json!({
            "type": "Email",
            "email": format!("odd-{n}@vezha.test"),
            "displayName": name,
        })
        .to_string();
        let created = call(&built, Some(Who::Owner), "POST", CHANNELS, Some(&request)).await;
        assert_eq!(created.status, StatusCode::OK, "create {n}");
        assert_eq!(
            created.json()["displayName"],
            *name,
            "create {n}: the answer"
        );
        let id = created.json()["id"].as_str().unwrap().to_string();
        assert_eq!(
            same_name_in_row(&built, &id, name).await,
            "true",
            "create {n}: the row"
        );
        assert_eq!(
            listed_name(&built, &id).await,
            *name,
            "create {n}: the list"
        );
    }
}

/// Whether the row holds exactly `name` (compared by the database: `true` / `false`); the test
/// names hold no NUL and no backslash, so doubling the quote makes a safe SQL literal.
async fn same_name_in_row(built: &Built, id: &str, name: &str) -> String {
    scalar(
        built,
        &format!(
            "SELECT (display_name = '{}')::text FROM notification_channels WHERE id = '{id}'",
            name.replace('\'', "''")
        ),
    )
    .await
}

/// VEZHA-208 S7b-1 QA (F-4): a channel of a CLUSTER (a row with `kind` set, made by the channel use cases of S7b) is not a personal
/// channel, even for the user who made it. The three old per-user routes that find a row by its owner (the list, the delete, the
/// display-name change) must not see it: the creator who left the cluster, or whose role was lowered, would otherwise list, rename and
/// delete the cluster's channel with no role check and no audit row. The user's own legacy channel is still handled as before.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_cluster_channel_is_not_listed_renamed_or_deleted_by_the_legacy_routes_of_its_creator() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let mine = db_post(&built, &body("Email", Some("legacy@vezha.test"), None)).await;
    assert_eq!(mine.status, StatusCode::OK, "{}", mine.text());
    let legacy_id = mine.json()["id"].as_str().unwrap().to_string();
    let user_id = mine.json()["userId"].as_str().unwrap().to_string();
    let cluster_id = scalar(
        &built,
        "SELECT id::text FROM clusters ORDER BY created_at, id LIMIT 1",
    )
    .await;
    let cluster_channel = scalar(
        &built,
        &format!(
            "INSERT INTO notification_channels (id, user_id, type, config_json, display_name, cluster_id, kind, secrets_sealed, created_by) \
             VALUES (gen_random_uuid(), '{user_id}', 'slack', '{{\"label\":\"ops\"}}', 'Cluster slack', '{cluster_id}', 'slack', '{{}}', '{user_id}') \
             RETURNING id::text"
        ),
    )
    .await;

    // the list: the legacy channel only
    let listed = call(&built, Some(Who::User), "GET", CHANNELS, None).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text());
    let ids: Vec<String> = listed
        .json()
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap().to_string())
        .collect();
    assert!(
        ids.contains(&legacy_id),
        "the user's own channel is listed: {ids:?}"
    );
    assert!(
        !ids.contains(&cluster_channel),
        "a cluster channel is not in the personal list: {ids:?}"
    );

    // the rename: the answer of an unknown channel, and the name is untouched
    let renamed = call(
        &built,
        Some(Who::User),
        "PUT",
        &format!("{CHANNELS}/{cluster_channel}/display-name"),
        Some(&serde_json::json!({ "displayName": "hijacked" }).to_string()),
    )
    .await;
    assert_eq!(renamed.status, StatusCode::NOT_FOUND, "{}", renamed.text());
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT display_name FROM notification_channels WHERE id = '{cluster_channel}'"
            )
        )
        .await,
        "Cluster slack"
    );

    // the delete: the answer of an unknown channel, the row is still there
    let deleted = call(
        &built,
        Some(Who::User),
        "DELETE",
        &format!("{CHANNELS}/{cluster_channel}"),
        None,
    )
    .await;
    assert_eq!(deleted.status, StatusCode::NOT_FOUND, "{}", deleted.text());
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT count(*)::text FROM notification_channels WHERE id = '{cluster_channel}'"
            )
        )
        .await,
        "1"
    );

    // the user's own channel is renamed and deleted as before
    let renamed = call(
        &built,
        Some(Who::User),
        "PUT",
        &format!("{CHANNELS}/{legacy_id}/display-name"),
        Some(&serde_json::json!({ "displayName": "mine" }).to_string()),
    )
    .await;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.text());
    let deleted = call(
        &built,
        Some(Who::User),
        "DELETE",
        &format!("{CHANNELS}/{legacy_id}"),
        None,
    )
    .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
}
