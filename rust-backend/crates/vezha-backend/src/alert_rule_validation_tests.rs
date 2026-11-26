//! VEZHA-107: the alert-rule create and update routes refuse a comparator the evaluator does not
//! know, a cooldown outside 1 .. 86400 seconds, and an enabled level without an explicit
//! threshold, on both storage paths (in memory and the business database).
//!
//! Before the fix `POST .../alert-rules` stored any comparator text (an unknown one made a rule
//! that never fires, silently), any cooldown (0 and negative included; the evaluator raises it to
//! 60 s at firing time) and, for a level that was enabled without a threshold, a threshold of 0
//! (a default rule fired as soon as the average reached 0). `PUT` did the same.
//!
//! The same checks run against the in-memory store (every `cargo test`) and against a database
//! (`#[ignore]`d, needs `VEZHA_TEST_DATABASE_URL`: see rust-backend/TESTING.md). The database
//! tier also records the refusals as snapshots in the alerts characterization suite.

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::alert_eval::{ABOVE_SPELLINGS, BELOW_SPELLINGS, Comparator};
use super::http_harness::{HttpResponse, TestApp, TestRequest, next_client_ip};
use super::oidc_stub::TokenSpec;
use super::pg_test_harness::TestDb;
use super::{
    ALERT_COOLDOWN_MAX_SECONDS, ALERT_COOLDOWN_MIN_SECONDS, AlertLevelInput, AlertRuleInput,
    validate_alert_rule_input,
};

const BAD_COMPARATOR: u64 = 0x0005_0020;
const BAD_COOLDOWN: u64 = 0x0005_0021;
const MISSING_THRESHOLD: u64 = 0x0005_0022;

/// A text that must never come back in an error message.
const MARKER: &str = "marker-7f3a<script>";

// VEZHA-115 (C): the order of the warning and critical thresholds
mod threshold_order;

// ---------------------------------------------------------------------------------------------
// the validator itself
// ---------------------------------------------------------------------------------------------

fn level(enabling: bool, threshold_given: bool) -> AlertLevelInput {
    AlertLevelInput {
        enabling,
        threshold_given,
    }
}

fn input<'a>(
    comparator: Option<&'a str>,
    cooldown_seconds: Option<i32>,
    warn: AlertLevelInput,
    crit: AlertLevelInput,
) -> AlertRuleInput<'a> {
    AlertRuleInput {
        comparator,
        cooldown_seconds,
        warn,
        crit,
    }
}

fn code_of(result: Result<(), super::ApiError>) -> Option<u64> {
    result.err().map(|e| {
        assert_eq!(e.status, StatusCode::BAD_REQUEST);
        e.code
    })
}

#[test]
fn the_bounds_are_one_second_to_one_day() {
    assert_eq!(ALERT_COOLDOWN_MIN_SECONDS, 1);
    assert_eq!(ALERT_COOLDOWN_MAX_SECONDS, 86_400);
}

#[test]
fn valid_inputs_pass() {
    let table: Vec<(&str, AlertRuleInput<'_>)> = vec![
        (
            "a full create",
            input(
                Some("Above"),
                Some(600),
                level(true, true),
                level(true, true),
            ),
        ),
        (
            "an absent cooldown (the default applies)",
            input(Some("Below"), None, level(true, true), level(false, false)),
        ),
        (
            "both levels off, no thresholds",
            input(
                Some("Above"),
                Some(300),
                level(false, false),
                level(false, false),
            ),
        ),
        (
            "a disabled level may carry a threshold",
            input(
                Some("Above"),
                Some(300),
                level(false, true),
                level(false, true),
            ),
        ),
        (
            "the lower cooldown bound",
            input(
                Some("Above"),
                Some(1),
                level(true, true),
                level(false, false),
            ),
        ),
        (
            "the upper cooldown bound",
            input(
                Some("Above"),
                Some(86_400),
                level(true, true),
                level(false, false),
            ),
        ),
        (
            "an update that touches nothing",
            input(None, None, level(false, false), level(false, false)),
        ),
        (
            "an update that only changes the comparator",
            input(
                Some("below"),
                None,
                level(false, false),
                level(false, false),
            ),
        ),
        (
            "an update that enables a level and says its threshold",
            input(None, None, level(false, false), level(true, true)),
        ),
    ];
    for (label, case) in table {
        assert_eq!(code_of(validate_alert_rule_input(&case)), None, "{label}");
    }
}

#[test]
fn every_spelling_the_evaluator_understands_is_accepted_and_nothing_else() {
    for spelling in ABOVE_SPELLINGS.iter().chain(BELOW_SPELLINGS.iter()) {
        let case = input(
            Some(spelling),
            None,
            level(false, false),
            level(false, false),
        );
        assert_eq!(
            code_of(validate_alert_rule_input(&case)),
            None,
            "{spelling}"
        );
        assert!(Comparator::parse(spelling).is_some(), "{spelling}");
    }
    for spelling in [
        "", " ", "ABOVE", "BELOW", "Above ", " Above", ">", ">=", "<", "<=", "=", "!=", "gt",
        "Equal", "Abové", "Above\0", MARKER,
    ] {
        let case = input(
            Some(spelling),
            None,
            level(false, false),
            level(false, false),
        );
        assert_eq!(
            code_of(validate_alert_rule_input(&case)),
            Some(BAD_COMPARATOR),
            "{spelling:?}"
        );
        assert!(Comparator::parse(spelling).is_none(), "{spelling:?}");
    }
}

#[test]
fn cooldown_outside_the_bounds_is_refused() {
    for cooldown in [0, -1, -300, i32::MIN, 86_401, 1_000_000, i32::MAX] {
        let case = input(
            Some("Above"),
            Some(cooldown),
            level(true, true),
            level(false, false),
        );
        assert_eq!(
            code_of(validate_alert_rule_input(&case)),
            Some(BAD_COOLDOWN),
            "{cooldown}"
        );
    }
    for cooldown in [1, 2, 59, 60, 61, 300, 86_399, 86_400] {
        let case = input(
            Some("Above"),
            Some(cooldown),
            level(true, true),
            level(false, false),
        );
        assert_eq!(
            code_of(validate_alert_rule_input(&case)),
            None,
            "{cooldown}"
        );
    }
}

#[test]
fn an_enabled_level_without_a_threshold_is_refused_and_names_its_field() {
    let warn = input(
        Some("Above"),
        Some(300),
        level(true, false),
        level(false, false),
    );
    let error = validate_alert_rule_input(&warn).expect_err("warn without a threshold");
    assert_eq!(
        (error.status, error.code),
        (StatusCode::BAD_REQUEST, MISSING_THRESHOLD)
    );
    assert!(error.message.contains("warnThreshold"), "{}", error.message);
    assert!(error.message.contains("warnEnabled"), "{}", error.message);

    let crit = input(
        Some("Above"),
        Some(300),
        level(false, false),
        level(true, false),
    );
    let error = validate_alert_rule_input(&crit).expect_err("crit without a threshold");
    assert_eq!(
        (error.status, error.code),
        (StatusCode::BAD_REQUEST, MISSING_THRESHOLD)
    );
    assert!(error.message.contains("critThreshold"), "{}", error.message);
    assert!(error.message.contains("critEnabled"), "{}", error.message);

    // an explicit zero is a threshold
    let zero = input(
        Some("Above"),
        Some(300),
        level(true, true),
        level(true, true),
    );
    assert_eq!(code_of(validate_alert_rule_input(&zero)), None);
}

#[test]
fn the_first_problem_found_wins_in_the_order_comparator_cooldown_warn_crit() {
    let all_wrong = input(Some("?"), Some(0), level(true, false), level(true, false));
    assert_eq!(
        code_of(validate_alert_rule_input(&all_wrong)),
        Some(BAD_COMPARATOR)
    );
    let rest = input(
        Some("Above"),
        Some(0),
        level(true, false),
        level(true, false),
    );
    assert_eq!(
        code_of(validate_alert_rule_input(&rest)),
        Some(BAD_COOLDOWN)
    );
    let levels = input(
        Some("Above"),
        Some(60),
        level(true, false),
        level(true, false),
    );
    let error = validate_alert_rule_input(&levels).unwrap_err();
    assert!(error.message.contains("warnThreshold"), "{}", error.message);
}

#[test]
fn messages_name_the_field_and_never_echo_the_input() {
    let comparator = validate_alert_rule_input(&input(
        Some(MARKER),
        None,
        level(false, false),
        level(false, false),
    ))
    .unwrap_err();
    assert!(
        comparator.message.contains("comparator"),
        "{}",
        comparator.message
    );
    assert!(!comparator.message.contains(MARKER));
    assert!(!comparator.message.contains("script"));
    for spelling in ABOVE_SPELLINGS.iter().chain(BELOW_SPELLINGS.iter()) {
        assert!(
            comparator.message.contains(spelling),
            "{}",
            comparator.message
        );
    }
    let cooldown = validate_alert_rule_input(&input(
        Some("Above"),
        Some(-123_456),
        level(false, false),
        level(false, false),
    ))
    .unwrap_err();
    assert!(
        cooldown.message.contains("cooldownSeconds"),
        "{}",
        cooldown.message
    );
    assert!(!cooldown.message.contains("123456"), "{}", cooldown.message);
    assert!(cooldown.message.contains("1") && cooldown.message.contains("86400"));
}

// ---------------------------------------------------------------------------------------------
// the routes
// ---------------------------------------------------------------------------------------------

struct World {
    app: TestApp,
    token: String,
    cluster: String,
}

impl World {
    async fn new(app: TestApp) -> World {
        let token = app
            .stub
            .mint(&TokenSpec::user("rules-owner@validation.test"));
        // the database app creates its cluster through the route; the in-memory app has no such route
        // since VEZHA-33 D2 and gets the cluster in its store
        let cluster = if app.state.business_db.is_some() {
            let created = app
                .fetch(
                    TestRequest::new("POST", "/api/clusters")
                        .client_ip(&next_client_ip())
                        .bearer(&token)
                        .json_body(r#"{"name":"validation","offlineThresholdSeconds":300}"#),
                )
                .await;
            assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
            created.json()["id"].as_str().unwrap().to_string()
        } else {
            crate::cluster_fixture::seed_memory_cluster(&app, &token, "validation").await
        };
        World {
            app,
            token,
            cluster,
        }
    }

    async fn send(&self, method: &str, path: &str, body: Option<&Value>) -> HttpResponse {
        let mut request = TestRequest::new(method, path)
            .client_ip(&next_client_ip())
            .bearer(&self.token);
        if let Some(body) = body {
            request = request.json_body(&body.to_string());
        }
        self.app.fetch(request).await
    }

    async fn create(&self, body: &Value) -> HttpResponse {
        self.send(
            "POST",
            &format!("/api/clusters/{}/alert-rules", self.cluster),
            Some(body),
        )
        .await
    }

    async fn update(&self, rule: &str, body: &Value) -> HttpResponse {
        self.send(
            "PUT",
            &format!("/api/clusters/{}/alert-rules/{rule}", self.cluster),
            Some(body),
        )
        .await
    }

    async fn rules(&self) -> Vec<Value> {
        let listed = self
            .send(
                "GET",
                &format!("/api/clusters/{}/alert-rules", self.cluster),
                None,
            )
            .await;
        assert_eq!(listed.status, StatusCode::OK, "{}", listed.text());
        listed.json().as_array().unwrap().clone()
    }

    async fn rule(&self, id: &str) -> Value {
        self.rules()
            .await
            .into_iter()
            .find(|rule| rule["id"] == id)
            .expect("the rule is listed")
    }

    /// Creates a rule that must be accepted and returns its id.
    async fn create_ok(&self, body: &Value) -> String {
        let created = self.create(body).await;
        assert_eq!(
            created.status,
            StatusCode::CREATED,
            "{body}: {}",
            created.text()
        );
        created.json()["id"].as_str().unwrap().to_string()
    }
}

/// A valid create body; `edit` changes it.
fn body(edit: impl FnOnce(&mut serde_json::Map<String, Value>)) -> Value {
    let mut map = json!({
        "clusterId": "ignored",
        "metricKey": "cpu.total",
        "comparator": "Above",
        "warnEnabled": true,
        "warnThreshold": 70,
        "critEnabled": true,
        "critThreshold": 90,
        "cooldownSeconds": 600,
    })
    .as_object()
    .unwrap()
    .clone();
    edit(&mut map);
    Value::Object(map)
}

fn refusal(response: &HttpResponse, code: u64, field: &str, label: &str) {
    assert_eq!(
        response.status,
        StatusCode::BAD_REQUEST,
        "{label}: {}",
        response.text()
    );
    let json = response.json();
    assert_eq!(
        json["code"].as_str().map(str::to_ascii_uppercase),
        Some(format!("0X{code:08X}")),
        "{label}: {json}"
    );
    let message = json["error"].as_str().unwrap_or_default();
    assert!(message.contains(field), "{label}: {message}");
    assert!(!message.contains("marker-7f3a"), "{label}: {message}");
}

async fn create_refuses_each_invalid_class(w: &World) {
    let before = w.rules().await.len();
    let classes: Vec<(&str, Value, u64, &str)> = vec![
        (
            "unknown comparator >=",
            body(|b| {
                b.insert("comparator".into(), json!(">="));
            }),
            BAD_COMPARATOR,
            "comparator",
        ),
        (
            "unknown comparator >",
            body(|b| {
                b.insert("comparator".into(), json!(">"));
            }),
            BAD_COMPARATOR,
            "comparator",
        ),
        (
            "upper case comparator",
            body(|b| {
                b.insert("comparator".into(), json!("ABOVE"));
            }),
            BAD_COMPARATOR,
            "comparator",
        ),
        (
            "empty comparator",
            body(|b| {
                b.insert("comparator".into(), json!(""));
            }),
            BAD_COMPARATOR,
            "comparator",
        ),
        (
            "comparator with a trailing blank",
            body(|b| {
                b.insert("comparator".into(), json!("Above "));
            }),
            BAD_COMPARATOR,
            "comparator",
        ),
        (
            "a comparator that must not be echoed",
            body(|b| {
                b.insert("comparator".into(), json!(MARKER));
            }),
            BAD_COMPARATOR,
            "comparator",
        ),
        (
            "cooldown 0",
            body(|b| {
                b.insert("cooldownSeconds".into(), json!(0));
            }),
            BAD_COOLDOWN,
            "cooldownSeconds",
        ),
        (
            "cooldown -5",
            body(|b| {
                b.insert("cooldownSeconds".into(), json!(-5));
            }),
            BAD_COOLDOWN,
            "cooldownSeconds",
        ),
        (
            "cooldown over a day",
            body(|b| {
                b.insert("cooldownSeconds".into(), json!(86_401));
            }),
            BAD_COOLDOWN,
            "cooldownSeconds",
        ),
        (
            "cooldown i32::MAX",
            body(|b| {
                b.insert("cooldownSeconds".into(), json!(i32::MAX));
            }),
            BAD_COOLDOWN,
            "cooldownSeconds",
        ),
        (
            "warn enabled, no threshold",
            body(|b| {
                b.remove("warnThreshold");
            }),
            MISSING_THRESHOLD,
            "warnThreshold",
        ),
        (
            "warn enabled, null threshold",
            body(|b| {
                b.insert("warnThreshold".into(), Value::Null);
            }),
            MISSING_THRESHOLD,
            "warnThreshold",
        ),
        (
            "crit enabled, no threshold",
            body(|b| {
                b.remove("critThreshold");
            }),
            MISSING_THRESHOLD,
            "critThreshold",
        ),
        (
            "both enabled, no thresholds at all",
            body(|b| {
                b.remove("warnThreshold");
                b.remove("critThreshold");
            }),
            MISSING_THRESHOLD,
            "warnThreshold",
        ),
    ];
    for (label, request, code, field) in classes {
        let response = w.create(&request).await;
        refusal(&response, code, field, label);
    }
    assert_eq!(
        w.rules().await.len(),
        before,
        "a refused create stores nothing"
    );
}

async fn create_accepts_the_valid_inputs(w: &World) {
    for spelling in ABOVE_SPELLINGS.iter().chain(BELOW_SPELLINGS.iter()) {
        let id = w
            .create_ok(&body(|b| {
                b.insert("comparator".into(), json!(spelling));
                // VEZHA-115: a `Below` rule has its warning level ABOVE the critical one (the
                // default body's 70 / 90 is the order of an `Above` rule)
                if BELOW_SPELLINGS.contains(spelling) {
                    b.insert("warnThreshold".into(), json!(90));
                    b.insert("critThreshold".into(), json!(70));
                }
            }))
            .await;
        assert_eq!(w.rule(&id).await["comparator"], *spelling);
    }
    for cooldown in [1, 59, 60, 86_400] {
        let id = w
            .create_ok(&body(|b| {
                b.insert("cooldownSeconds".into(), json!(cooldown));
            }))
            .await;
        assert_eq!(w.rule(&id).await["cooldownSeconds"], cooldown);
    }
    // no cooldown: the default of 300 s
    let id = w
        .create_ok(&body(|b| {
            b.remove("cooldownSeconds");
        }))
        .await;
    assert_eq!(w.rule(&id).await["cooldownSeconds"], 300);
    // an explicit zero (and a negative number) is a threshold
    let id = w
        .create_ok(&body(|b| {
            // VEZHA-115: warn -5, crit 0 (was warn 0, crit -5, the order a rule cannot have)
            b.insert("warnThreshold".into(), json!(-5));
            b.insert("critThreshold".into(), json!(0));
        }))
        .await;
    let stored = w.rule(&id).await;
    assert_eq!(
        (
            stored["warnThreshold"].clone(),
            stored["critThreshold"].clone()
        ),
        (json!(-5), json!(0))
    );
    // a disabled level needs no threshold and keeps the stored 0
    let id = w
        .create_ok(&body(|b| {
            b.insert("critEnabled".into(), json!(false));
            b.remove("critThreshold");
        }))
        .await;
    let stored = w.rule(&id).await;
    assert_eq!(
        (
            stored["critEnabled"].clone(),
            stored["critThreshold"].clone()
        ),
        (json!(false), json!(0))
    );
    // both levels off and no thresholds: allowed (a rule that never fires, but it says so)
    w.create_ok(&body(|b| {
        b.insert("warnEnabled".into(), json!(false));
        b.insert("critEnabled".into(), json!(false));
        b.remove("warnThreshold");
        b.remove("critThreshold");
    }))
    .await;
}

async fn update_refuses_each_invalid_class_and_changes_nothing(w: &World) {
    let id = w.create_ok(&body(|_| {})).await;
    // a rule whose critical level is off and has never had a threshold
    let warn_only = w
        .create_ok(&body(|b| {
            b.insert("critEnabled".into(), json!(false));
            b.remove("critThreshold");
        }))
        .await;
    // a rule whose warning level is off and has never had a threshold
    let crit_only = w
        .create_ok(&body(|b| {
            b.insert("warnEnabled".into(), json!(false));
            b.remove("warnThreshold");
        }))
        .await;
    let (before_id, before_warn_only, before_crit_only) = (
        w.rule(&id).await,
        w.rule(&warn_only).await,
        w.rule(&crit_only).await,
    );

    let classes: Vec<(&str, &str, Value, u64, &str)> = vec![
        (
            "unknown comparator",
            &id,
            json!({"comparator": ">="}),
            BAD_COMPARATOR,
            "comparator",
        ),
        (
            "a comparator that must not be echoed",
            &id,
            json!({"comparator": MARKER}),
            BAD_COMPARATOR,
            "comparator",
        ),
        (
            "empty comparator",
            &id,
            json!({"comparator": ""}),
            BAD_COMPARATOR,
            "comparator",
        ),
        (
            "cooldown 0",
            &id,
            json!({"cooldownSeconds": 0}),
            BAD_COOLDOWN,
            "cooldownSeconds",
        ),
        (
            "cooldown -1",
            &id,
            json!({"cooldownSeconds": -1}),
            BAD_COOLDOWN,
            "cooldownSeconds",
        ),
        (
            "cooldown over a day",
            &id,
            json!({"cooldownSeconds": 86_401}),
            BAD_COOLDOWN,
            "cooldownSeconds",
        ),
        // nothing of a refused request is applied: the valid fields next to the bad one stay unsaved
        (
            "a bad comparator next to valid fields",
            &id,
            json!({"metricKey": "mem.used", "warnThreshold": 11, "comparator": "x"}),
            BAD_COMPARATOR,
            "comparator",
        ),
        (
            "a bad cooldown next to valid fields",
            &id,
            json!({"metricKey": "mem.used", "comparator": "Below", "cooldownSeconds": 0}),
            BAD_COOLDOWN,
            "cooldownSeconds",
        ),
        (
            "enabling critical without a threshold",
            &warn_only,
            json!({"critEnabled": true}),
            MISSING_THRESHOLD,
            "critThreshold",
        ),
        (
            "enabling critical with a null threshold",
            &warn_only,
            json!({"critEnabled": true, "critThreshold": null}),
            MISSING_THRESHOLD,
            "critThreshold",
        ),
        (
            "enabling warning without a threshold",
            &crit_only,
            json!({"warnEnabled": true, "metricKey": "mem.used"}),
            MISSING_THRESHOLD,
            "warnThreshold",
        ),
    ];
    for (label, target, request, code, field) in classes {
        let response = w.update(target, &request).await;
        refusal(&response, code, field, label);
    }
    assert_eq!(
        w.rule(&id).await,
        before_id,
        "a refused update changes nothing"
    );
    assert_eq!(w.rule(&warn_only).await, before_warn_only);
    assert_eq!(w.rule(&crit_only).await, before_crit_only);
}

async fn update_accepts_the_valid_inputs(w: &World) {
    let id = w.create_ok(&body(|_| {})).await;
    for spelling in ABOVE_SPELLINGS.iter().chain(BELOW_SPELLINGS.iter()) {
        // VEZHA-115: the pair that fits the direction travels with it (stored: warn 70, crit 90)
        let pair = if BELOW_SPELLINGS.contains(spelling) {
            json!({"comparator": spelling, "warnThreshold": 90, "critThreshold": 70})
        } else {
            json!({"comparator": spelling, "warnThreshold": 70, "critThreshold": 90})
        };
        let response = w.update(&id, &pair).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{spelling}: {}",
            response.text()
        );
        assert_eq!(response.json()["comparator"], *spelling);
    }
    for cooldown in [1, 60, 86_400] {
        let response = w.update(&id, &json!({ "cooldownSeconds": cooldown })).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{cooldown}: {}",
            response.text()
        );
        assert_eq!(response.json()["cooldownSeconds"], cooldown);
    }
    // nothing at all, and what the form always sends
    assert_eq!(w.update(&id, &json!({})).await.status, StatusCode::OK);
    let form = json!({
        "metricKey": "cpu.total", "comparator": "Below", "warnEnabled": true, "warnThreshold": 15,
        "critEnabled": true, "critThreshold": 5, "cooldownSeconds": 120,
    });
    assert_eq!(w.update(&id, &form).await.status, StatusCode::OK);
    // a level that is already enabled may be switched on again, or have its threshold left alone
    assert_eq!(
        w.update(&id, &json!({"critEnabled": true})).await.status,
        StatusCode::OK
    );
    assert_eq!(
        w.update(&id, &json!({"warnEnabled": true, "metricKey": "x"}))
            .await
            .status,
        StatusCode::OK
    );

    // enabling a disabled level with an explicit threshold (zero included) is fine
    // (VEZHA-115: the level that is off is the WARNING one, so that 0 is inside the critical 90;
    // it was the critical level, 0 under the stored warning 70 of an `Above` rule)
    let off = w
        .create_ok(&body(|b| {
            b.insert("warnEnabled".into(), json!(false));
            b.remove("warnThreshold");
        }))
        .await;
    let enabled = w
        .update(&off, &json!({"warnEnabled": true, "warnThreshold": 0}))
        .await;
    assert_eq!(enabled.status, StatusCode::OK, "{}", enabled.text());
    assert_eq!(enabled.json()["warnEnabled"], true);
    assert_eq!(enabled.json()["warnThreshold"], 0);
    // and a level that is switched off needs nothing
    let disabled = w
        .update(&off, &json!({"warnEnabled": false, "critEnabled": false}))
        .await;
    assert_eq!(disabled.status, StatusCode::OK, "{}", disabled.text());
}

#[tokio::test]
async fn in_memory_create_refuses_each_invalid_class() {
    create_refuses_each_invalid_class(&World::new(TestApp::in_memory().await).await).await;
}

#[tokio::test]
async fn in_memory_create_accepts_the_valid_inputs() {
    create_accepts_the_valid_inputs(&World::new(TestApp::in_memory().await).await).await;
}

#[tokio::test]
async fn in_memory_update_refuses_each_invalid_class_and_changes_nothing() {
    update_refuses_each_invalid_class_and_changes_nothing(
        &World::new(TestApp::in_memory().await).await,
    )
    .await;
}

#[tokio::test]
async fn in_memory_update_accepts_the_valid_inputs() {
    update_accepts_the_valid_inputs(&World::new(TestApp::in_memory().await).await).await;
}

async fn database_world() -> World {
    let db = TestDb::create().await.expect("a test database");
    World::new(TestApp::with_database(db).await).await
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_create_refuses_each_invalid_class() {
    create_refuses_each_invalid_class(&database_world().await).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_create_accepts_the_valid_inputs() {
    create_accepts_the_valid_inputs(&database_world().await).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_update_refuses_each_invalid_class_and_changes_nothing() {
    update_refuses_each_invalid_class_and_changes_nothing(&database_world().await).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_update_accepts_the_valid_inputs() {
    update_accepts_the_valid_inputs(&database_world().await).await;
}

/// Rules stored before the fix keep working: the evaluator is unchanged and the stored rows are
/// not validated again, so an old rule with a legacy comparator can still be listed (and a PUT
/// that does not touch the bad field is not blocked by it).
#[tokio::test]
async fn a_stored_rule_with_a_legacy_value_is_not_blocked_by_an_update_that_leaves_it_alone() {
    let w = World::new(TestApp::in_memory().await).await;
    let id = w.create_ok(&body(|_| {})).await;
    {
        let mut store = w.app.state.store.write().await;
        let rule = store
            .alert_rules
            .values_mut()
            .next()
            .expect("the rule is stored");
        rule.comparator = ">".to_string();
        rule.cooldown_seconds = 0;
    }
    let renamed = w.update(&id, &json!({"metricKey": "mem.used"})).await;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.text());
    assert_eq!(renamed.json()["comparator"], ">");
    assert_eq!(renamed.json()["cooldownSeconds"], 0);
    // naming the bad field again is validated
    let again = w.update(&id, &json!({"comparator": ">"})).await;
    refusal(
        &again,
        BAD_COMPARATOR,
        "comparator",
        "legacy comparator sent again",
    );
}

// ---------------------------------------------------------------------------------------------
// QA of VEZHA-107: the order of the checks, partial writes, odd JSON, rows stored before the fix
// ---------------------------------------------------------------------------------------------

/// A request of `who` (`None`: no token at all) on one of the alert-rule routes.
async fn send_as(
    w: &World,
    who: Option<&str>,
    method: &str,
    path: &str,
    body: &Value,
) -> HttpResponse {
    let mut request = TestRequest::new(method, path)
        .client_ip(&next_client_ip())
        .json_body(&body.to_string());
    if let Some(token) = who {
        request = request.bearer(token);
    }
    w.app.fetch(request).await
}

/// The body that is invalid in two ways at once (the comparator is the marker, the cooldown is
/// 0): whoever sees the 400 must see only the first problem and no echo of the marker.
fn invalid_body() -> Value {
    body(|b| {
        b.insert("comparator".into(), json!(MARKER));
        b.insert("cooldownSeconds".into(), json!(0));
    })
}

fn code_text(response: &HttpResponse) -> Option<String> {
    response.json()["code"]
        .as_str()
        .map(str::to_ascii_uppercase)
}

fn is_validation_refusal(response: &HttpResponse) -> bool {
    response.status == StatusCode::BAD_REQUEST
        && code_text(response) == Some(format!("0X{BAD_COMPARATOR:08X}"))
}

/// POST: the caller is authenticated first, then the body is validated, then the cluster is
/// looked up. A caller with no access to the cluster, and a cluster that does not exist, are
/// told about the body, never about the cluster (so the 400 leaks nothing), and no rule is
/// stored whatever the order.
async fn create_checks_run_after_authentication_and_before_every_lookup(w: &World) {
    let outsider = w
        .app
        .stub
        .mint(&TokenSpec::user("outsider@validation.test"));
    let base = format!("/api/clusters/{}/alert-rules", w.cluster);
    let unknown_cluster = "/api/clusters/aaaaaaaa-1111-4000-8000-0000000000ff/alert-rules";
    let before = w.rules().await.len();

    let anonymous = send_as(w, None, "POST", &base, &invalid_body()).await;
    assert_eq!(
        anonymous.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        anonymous.text()
    );
    assert!(
        !anonymous.text().contains("comparator must"),
        "{}",
        anonymous.text()
    );

    let stranger = send_as(w, Some(&outsider), "POST", &base, &invalid_body()).await;
    assert!(
        is_validation_refusal(&stranger),
        "outsider, invalid: {}",
        stranger.text()
    );
    assert!(
        !stranger.text().contains("marker-7f3a"),
        "{}",
        stranger.text()
    );
    let stranger_valid = send_as(w, Some(&outsider), "POST", &base, &body(|_| {})).await;
    assert_eq!(
        stranger_valid.status,
        StatusCode::FORBIDDEN,
        "the same caller with a valid body: {}",
        stranger_valid.text()
    );

    let nowhere = send_as(w, Some(&w.token), "POST", unknown_cluster, &invalid_body()).await;
    assert!(
        is_validation_refusal(&nowhere),
        "unknown cluster, invalid: {}",
        nowhere.text()
    );
    let nowhere_valid = send_as(w, Some(&w.token), "POST", unknown_cluster, &body(|_| {})).await;
    assert_eq!(
        nowhere_valid.status,
        StatusCode::NOT_FOUND,
        "unknown cluster, valid body: {}",
        nowhere_valid.text()
    );

    // a cluster id that is no uuid is refused before the body is looked at
    let garbled = send_as(
        w,
        Some(&w.token),
        "POST",
        "/api/clusters/not-a-uuid/alert-rules",
        &invalid_body(),
    )
    .await;
    assert_eq!(garbled.status, StatusCode::BAD_REQUEST);
    assert_eq!(code_text(&garbled).as_deref(), Some("0X00FF0006"));
    assert_eq!(w.rules().await.len(), before, "nothing was stored");
}

/// PUT: authenticated, then the rule must exist (404), then the caller must own it or be a
/// platform admin (403), and only then is the body validated (400). So a caller who may not
/// touch a rule is never told what is wrong with the body, and the 400 of a refused update leaves
/// the stored rule as it was.
async fn update_checks_run_after_authentication_existence_and_ownership(w: &World) {
    let outsider = w
        .app
        .stub
        .mint(&TokenSpec::user("outsider@validation.test"));
    let padmin = w
        .app
        .stub
        .mint(&TokenSpec::user("padmin@validation.test").admin());
    let id = w.create_ok(&body(|_| {})).await;
    let path = format!("/api/clusters/{}/alert-rules/{id}", w.cluster);
    let before = w.rule(&id).await;

    let anonymous = send_as(w, None, "PUT", &path, &invalid_body()).await;
    assert_eq!(
        anonymous.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        anonymous.text()
    );

    let missing = send_as(
        w,
        Some(&w.token),
        "PUT",
        &format!(
            "/api/clusters/{}/alert-rules/aaaaaaaa-1111-4000-8000-0000000000ff",
            w.cluster
        ),
        &invalid_body(),
    )
    .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND, "{}", missing.text());

    let garbled = send_as(
        w,
        Some(&w.token),
        "PUT",
        &format!("/api/clusters/{}/alert-rules/not-a-uuid", w.cluster),
        &invalid_body(),
    )
    .await;
    assert_eq!(garbled.status, StatusCode::BAD_REQUEST);
    assert_eq!(code_text(&garbled).as_deref(), Some("0X00FF0006"));

    let stranger = send_as(w, Some(&outsider), "PUT", &path, &invalid_body()).await;
    assert_eq!(
        stranger.status,
        StatusCode::FORBIDDEN,
        "{}",
        stranger.text()
    );
    assert!(
        !stranger.text().contains("comparator"),
        "{}",
        stranger.text()
    );
    assert!(
        !stranger.text().contains("marker-7f3a"),
        "{}",
        stranger.text()
    );

    let admin = send_as(w, Some(&padmin), "PUT", &path, &invalid_body()).await;
    assert!(
        is_validation_refusal(&admin),
        "platform admin, invalid: {}",
        admin.text()
    );
    let owner = send_as(w, Some(&w.token), "PUT", &path, &invalid_body()).await;
    assert!(
        is_validation_refusal(&owner),
        "owner, invalid: {}",
        owner.text()
    );
    assert!(!owner.text().contains("marker-7f3a"), "{}", owner.text());

    assert_eq!(
        w.rule(&id).await,
        before,
        "no refused request changed the rule"
    );
}

/// A refused update applies none of the fields that were valid next to the bad one.
async fn a_refused_update_applies_none_of_its_other_fields(w: &World) {
    let id = w
        .create_ok(&body(|b| {
            b.insert("critEnabled".into(), json!(false));
            b.remove("critThreshold");
        }))
        .await;
    let before = w.rule(&id).await;
    let side_effects = |extra: Value| {
        let mut request = json!({
            "metricKey": "mem.used",
            "dimensionFilterJson": "{}",
            "warnThreshold": 55,
            "channelsJson": "[]",
        });
        for (key, value) in extra.as_object().unwrap() {
            request[key] = value.clone();
        }
        request
    };
    let refused = [
        (
            "bad comparator",
            side_effects(json!({"comparator": ">="})),
            BAD_COMPARATOR,
        ),
        (
            "bad cooldown",
            side_effects(json!({"cooldownSeconds": 0})),
            BAD_COOLDOWN,
        ),
        (
            "crit switched on without a threshold",
            side_effects(json!({"critEnabled": true})),
            MISSING_THRESHOLD,
        ),
    ];
    for (label, request, code) in refused {
        let response = w.update(&id, &request).await;
        refusal(&response, code, "", label);
        assert_eq!(w.rule(&id).await, before, "{label}: the rule is as it was");
    }
    // the same fields without the bad one are applicable (so the check above is not vacuous)
    let accepted = w
        .update(&id, &side_effects(json!({"comparator": "Below"})))
        .await;
    assert_eq!(accepted.status, StatusCode::OK, "{}", accepted.text());
    let after = w.rule(&id).await;
    assert_eq!(after["metricKey"], "mem.used");
    assert_eq!(after["warnThreshold"], 55);
    assert_eq!(after["comparator"], "Below");
}

/// Values of the wrong JSON type never reach the validator and never store anything; `null` on
/// an update means "not sent".
async fn odd_json_is_refused_without_a_write_and_null_means_not_sent(w: &World) {
    let before = w.rules().await.len();
    let odd: Vec<(&str, Value)> = vec![
        (
            "comparator is a number",
            body(|b| {
                b.insert("comparator".into(), json!(5));
            }),
        ),
        (
            "comparator is null",
            body(|b| {
                b.insert("comparator".into(), Value::Null);
            }),
        ),
        (
            "comparator is an array",
            body(|b| {
                b.insert("comparator".into(), json!(["Above"]));
            }),
        ),
        (
            "cooldown is a string",
            body(|b| {
                b.insert("cooldownSeconds".into(), json!("60"));
            }),
        ),
        (
            "cooldown is a float",
            body(|b| {
                b.insert("cooldownSeconds".into(), json!(60.5));
            }),
        ),
        (
            "cooldown is past i32",
            body(|b| {
                b.insert("cooldownSeconds".into(), json!(2_147_483_648_i64));
            }),
        ),
        (
            "threshold is a string",
            body(|b| {
                b.insert("warnThreshold".into(), json!("70"));
            }),
        ),
        (
            "threshold is a float",
            body(|b| {
                b.insert("warnThreshold".into(), json!(70.5));
            }),
        ),
        (
            "threshold is past i32",
            body(|b| {
                b.insert("critThreshold".into(), json!(2_147_483_648_i64));
            }),
        ),
        (
            "enabled flag is a string",
            body(|b| {
                b.insert("warnEnabled".into(), json!("true"));
            }),
        ),
        (
            "enabled flag is missing",
            body(|b| {
                b.remove("warnEnabled");
            }),
        ),
    ];
    for (label, request) in &odd {
        let response = w.create(request).await;
        assert!(
            response.status.is_client_error() && response.status != StatusCode::UNAUTHORIZED,
            "{label}: {} {}",
            response.status,
            response.text()
        );
    }
    assert_eq!(w.rules().await.len(), before, "none of them stored a rule");

    let id = w.create_ok(&body(|_| {})).await;
    let stored = w.rule(&id).await;
    for request in [
        json!({"comparator": null, "cooldownSeconds": null}),
        json!({"warnThreshold": null, "critThreshold": null, "warnEnabled": true}),
    ] {
        let response = w.update(&id, &request).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{request}: {}",
            response.text()
        );
    }
    assert_eq!(w.rule(&id).await, stored, "null is not a value");
    for request in [
        json!({"comparator": 5}),
        json!({"cooldownSeconds": "60"}),
        json!({"warnThreshold": 70.5}),
        json!({"critEnabled": "true"}),
    ] {
        let response = w.update(&id, &request).await;
        assert!(
            response.status.is_client_error(),
            "{request}: {}",
            response.status
        );
    }
    assert_eq!(
        w.rule(&id).await,
        stored,
        "a refused update changes nothing"
    );
}

/// TL of VEZHA-107: EVERY body check of a PUT (the dimension filter of VEZHA-109 as well as the
/// comparator, cooldown and threshold checks) runs after the 404 and the 403. An unknown rule
/// and a rule the caller may not touch answer 404 / 403 for a malformed filter exactly as they
/// do for a valid body; only an owner or a platform admin is told about the filter. (Before the
/// TL review the filter check ran first, so an outsider could tell a bad filter from a good one
/// while a bad comparator got 403.)
async fn the_dimension_filter_check_of_an_update_runs_after_existence_and_ownership(w: &World) {
    let outsider = w
        .app
        .stub
        .mint(&TokenSpec::user("outsider@validation.test"));
    let padmin = w
        .app
        .stub
        .mint(&TokenSpec::user("padmin@validation.test").admin());
    let id = w.create_ok(&body(|_| {})).await;
    let path = format!("/api/clusters/{}/alert-rules/{id}", w.cluster);
    let missing = format!(
        "/api/clusters/{}/alert-rules/aaaaaaaa-1111-4000-8000-0000000000ff",
        w.cluster
    );
    let before = w.rule(&id).await;
    let bad_filter = json!({"dimensionFilterJson": "mount=/", "warnThreshold": 55});
    let bad_both = json!({"dimensionFilterJson": "mount=/", "comparator": MARKER});
    let good = json!({"warnThreshold": 55});

    let unknown = send_as(w, Some(&w.token), "PUT", &missing, &bad_filter).await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND, "{}", unknown.text());
    let unknown_valid = send_as(w, Some(&w.token), "PUT", &missing, &good).await;
    assert_eq!(unknown.json(), unknown_valid.json(), "same 404 either way");

    let stranger = send_as(w, Some(&outsider), "PUT", &path, &bad_filter).await;
    assert_eq!(
        stranger.status,
        StatusCode::FORBIDDEN,
        "{}",
        stranger.text()
    );
    let stranger_valid = send_as(w, Some(&outsider), "PUT", &path, &good).await;
    assert_eq!(
        stranger.json(),
        stranger_valid.json(),
        "an outsider hears the same 403 for a bad and for a good filter"
    );
    let stranger_both = send_as(w, Some(&outsider), "PUT", &path, &bad_both).await;
    assert_eq!(stranger_both.status, StatusCode::FORBIDDEN);
    assert!(!stranger_both.text().contains("filter"));

    for (who, token) in [("owner", &w.token), ("platform admin", &padmin)] {
        let refused = send_as(w, Some(token), "PUT", &path, &bad_filter).await;
        assert_eq!(
            refused.status,
            StatusCode::BAD_REQUEST,
            "{who}: {}",
            refused.text()
        );
        assert_eq!(
            code_text(&refused).as_deref(),
            Some("0X0005001F"),
            "{who}: {}",
            refused.text()
        );
        // the filter is the first problem found, as on create
        let both = send_as(w, Some(token), "PUT", &path, &bad_both).await;
        assert_eq!(code_text(&both).as_deref(), Some("0X0005001F"), "{who}");
        assert!(!both.text().contains("marker-7f3a"), "{}", both.text());
    }
    assert_eq!(
        w.rule(&id).await,
        before,
        "no refused request changed the rule"
    );
    let applied = send_as(w, Some(&w.token), "PUT", &path, &good).await;
    assert_eq!(applied.status, StatusCode::OK, "{}", applied.text());
    assert_eq!(w.rule(&id).await["warnThreshold"], 55);
}

/// TL of VEZHA-107: a `groupId` that is no uuid is a 400 that applies NONE of the other fields of
/// the request, on both stores (the in-memory store used to apply the fields above `groupId`
/// before it noticed).
async fn a_bad_group_id_applies_none_of_the_other_fields(w: &World) {
    let id = w.create_ok(&body(|_| {})).await;
    let before = w.rule(&id).await;
    let refused = w
        .update(
            &id,
            &json!({
                "metricKey": "mem.used",
                "comparator": "Below",
                // VEZHA-115: 95 (was 55, under the stored critical 90 of what is now a Below rule)
                "warnThreshold": 95,
                "cooldownSeconds": 900,
                "channelsJson": "[]",
                "groupId": "not-a-uuid",
            }),
        )
        .await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{}",
        refused.text()
    );
    assert_eq!(code_text(&refused).as_deref(), Some("0X00FF0006"));
    assert_eq!(
        w.rule(&id).await,
        before,
        "the fields before groupId were not applied"
    );
}

#[tokio::test]
async fn in_memory_the_dimension_filter_check_of_an_update_runs_after_existence_and_ownership() {
    the_dimension_filter_check_of_an_update_runs_after_existence_and_ownership(
        &World::new(TestApp::in_memory().await).await,
    )
    .await;
}

#[tokio::test]
async fn in_memory_a_bad_group_id_applies_none_of_the_other_fields() {
    a_bad_group_id_applies_none_of_the_other_fields(&World::new(TestApp::in_memory().await).await)
        .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_the_dimension_filter_check_of_an_update_runs_after_existence_and_ownership() {
    the_dimension_filter_check_of_an_update_runs_after_existence_and_ownership(
        &database_world().await,
    )
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_a_bad_group_id_applies_none_of_the_other_fields() {
    a_bad_group_id_applies_none_of_the_other_fields(&database_world().await).await;
}

#[tokio::test]
async fn in_memory_create_checks_run_after_authentication_and_before_every_lookup() {
    create_checks_run_after_authentication_and_before_every_lookup(
        &World::new(TestApp::in_memory().await).await,
    )
    .await;
}

#[tokio::test]
async fn in_memory_update_checks_run_after_authentication_existence_and_ownership() {
    update_checks_run_after_authentication_existence_and_ownership(
        &World::new(TestApp::in_memory().await).await,
    )
    .await;
}

#[tokio::test]
async fn in_memory_a_refused_update_applies_none_of_its_other_fields() {
    a_refused_update_applies_none_of_its_other_fields(
        &World::new(TestApp::in_memory().await).await,
    )
    .await;
}

#[tokio::test]
async fn in_memory_odd_json_is_refused_without_a_write_and_null_means_not_sent() {
    odd_json_is_refused_without_a_write_and_null_means_not_sent(
        &World::new(TestApp::in_memory().await).await,
    )
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_create_checks_run_after_authentication_and_before_every_lookup() {
    create_checks_run_after_authentication_and_before_every_lookup(&database_world().await).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_update_checks_run_after_authentication_existence_and_ownership() {
    update_checks_run_after_authentication_existence_and_ownership(&database_world().await).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_a_refused_update_applies_none_of_its_other_fields() {
    a_refused_update_applies_none_of_its_other_fields(&database_world().await).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_odd_json_is_refused_without_a_write_and_null_means_not_sent() {
    odd_json_is_refused_without_a_write_and_null_means_not_sent(&database_world().await).await;
}

/// The database path of "rows stored before the fix keep working": the row is changed with SQL
/// (as it was before the fix, or by hand) to a comparator the evaluator ignores, a cooldown of 0
/// and a critical level that is off. An update that leaves those fields alone is not blocked by
/// them; naming a bad field again, or switching an OFF level on without a threshold, is refused
/// and writes nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_a_stored_legacy_rule_is_not_blocked_by_an_update_that_leaves_it_alone() {
    let w = database_world().await;
    let id = w.create_ok(&body(|_| {})).await;
    let client = super::connect_postgres(w.app.db.as_ref().unwrap().url(), "validation-qa-probe")
        .await
        .expect("connect the probe");
    client
        .batch_execute(&format!(
            "UPDATE alert_rules SET comparator = 'ABOVE', cooldown_seconds = 0, \
             warn_threshold = 0, crit_enabled = FALSE WHERE id = '{id}'"
        ))
        .await
        .expect("write the legacy row");
    let legacy = w.rule(&id).await;
    assert_eq!(legacy["comparator"], "ABOVE");
    assert_eq!(legacy["cooldownSeconds"], 0);

    let renamed = w
        .update(&id, &json!({"metricKey": "mem.used", "warnEnabled": true}))
        .await;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.text());
    let after = w.rule(&id).await;
    assert_eq!(after["metricKey"], "mem.used");
    assert_eq!(
        after["comparator"], "ABOVE",
        "the stored comparator is left alone"
    );
    assert_eq!(
        after["cooldownSeconds"], 0,
        "the stored cooldown is left alone"
    );

    let again = w.update(&id, &json!({"comparator": "ABOVE"})).await;
    refusal(
        &again,
        BAD_COMPARATOR,
        "comparator",
        "legacy comparator sent again",
    );
    let zero = w.update(&id, &json!({"cooldownSeconds": 0})).await;
    refusal(
        &zero,
        BAD_COOLDOWN,
        "cooldownSeconds",
        "legacy cooldown sent again",
    );
    let enabling = w.update(&id, &json!({"critEnabled": true})).await;
    refusal(
        &enabling,
        MISSING_THRESHOLD,
        "critThreshold",
        "a level switched on",
    );
    assert_eq!(w.rule(&id).await, after, "the refusals wrote nothing");

    let fixed = w
        .update(&id, &json!({"comparator": "Above", "cooldownSeconds": 300}))
        .await;
    assert_eq!(fixed.status, StatusCode::OK, "{}", fixed.text());
}
