//! VEZHA-119: a PUT of an alert rule or of a rule group tells an ABSENT field (keep the stored
//! value) from an explicit `null` (clear it), and the rule's `targetUserId` is stored.
//!
//! Before the fix both kinds of request were read as `Option<T>`, so `groupId: null` and an
//! absent `groupId` were the same thing: a rule could leave its group only by the group being
//! deleted, `channelsJson` of a rule or of a group could never be emptied (the group's update
//! kept it with `COALESCE`), and the `targetUserId` of a rule update was checked (VEZHA-108) and
//! then dropped, so a rule's target could never change.
//!
//! The decisions (TESTING.md has them with the owner notes):
//!
//! * `groupId`, `targetUserId` (rule): absent keeps, `null` clears, a value is checked exactly as
//!   on create (`0x00050023`, `0x00050024`) and stored; an empty text is still no uuid
//!   (`0x00FF0006`), as before.
//! * `channelsJson` (rule and group): absent keeps, `null` or a blank text clears (NULL: the
//!   dispatch reads that as "every verified channel of the recipient"), any other text is stored
//!   as sent, exactly as on create.
//! * A rule group has no target (no column, no field on create, in no answer), so a
//!   `targetUserId` in a group's body is no field: create and update both ignore it, the
//!   answers never mention it. The ticket text named the group by mistake; the field that was
//!   dropped is the RULE's.
//!
//! The database tier (`#[ignore]`d, needs `VEZHA_TEST_DATABASE_URL`: see rust-backend/TESTING.md)
//! is the real one (real routes, real SQL); the plain tests pin the request reading and the
//! in-memory store.

use axum::http::StatusCode;
use serde_json::{Value, json};
use uuid::Uuid;

use super::connect_postgres;
use super::http_harness::{HttpResponse, TestApp, TestRequest, next_client_ip};
use super::oidc_stub::{AuthFixture, TokenSpec};
use super::pg_test_harness::TestDb;
use super::{UpdateAlertRuleGroupRequest, UpdateAlertRuleRequest, channels_json_change};

const GROUP_REFUSAL: &str = "0X00050023";
const TARGET_REFUSAL: &str = "0X00050024";
const INVALID_UUID: &str = "0X00FF0006";
const COMPARATOR_REFUSAL: &str = "0X00050020";

const CHANNELS: &str = r#"["11111111-1111-4111-8111-111111111111"]"#;
const OTHER_CHANNELS: &str = r#"["22222222-2222-4222-8222-222222222222"]"#;

fn code_of(response: &HttpResponse) -> String {
    response.json()["code"]
        .as_str()
        .unwrap_or_default()
        .to_ascii_uppercase()
}

fn assert_refused(response: &HttpResponse, code: &str, label: &str) {
    assert_eq!(
        response.status,
        StatusCode::BAD_REQUEST,
        "{label}: {}",
        response.text()
    );
    assert_eq!(code_of(response), code, "{label}: {}", response.text());
}

fn assert_ok(response: &HttpResponse, label: &str) {
    assert_eq!(
        response.status,
        StatusCode::OK,
        "{label}: {}",
        response.text()
    );
}

/// A valid rule body; `extra` adds or replaces fields.
fn rule_body(extra: &[(&str, Value)]) -> Value {
    let mut map = json!({
        "clusterId": "ignored",
        "metricKey": "cpu.total",
        "comparator": "Above",
        "warnEnabled": true,
        "warnThreshold": 70,
        "critEnabled": false,
    })
    .as_object()
    .unwrap()
    .clone();
    for (key, value) in extra {
        map.insert((*key).to_string(), value.clone());
    }
    Value::Object(map)
}

async fn call(app: &TestApp, token: &str, method: &str, path: &str, body: &Value) -> HttpResponse {
    app.fetch(
        TestRequest::new(method, path)
            .client_ip(&next_client_ip())
            .json_body(&body.to_string())
            .bearer(token),
    )
    .await
}

/// A request whose body text is sent as written (to send `null` and absent fields exactly).
async fn call_raw(
    app: &TestApp,
    token: &str,
    method: &str,
    path: &str,
    body: &str,
) -> HttpResponse {
    app.fetch(
        TestRequest::new(method, path)
            .client_ip(&next_client_ip())
            .json_body(body)
            .bearer(token),
    )
    .await
}

// ---------------------------------------------------------------------------------------------
// the request reading and the clearing rule (plain tests)
// ---------------------------------------------------------------------------------------------

#[test]
fn a_rule_update_tells_an_absent_field_from_null_from_a_value() {
    let absent: UpdateAlertRuleRequest = serde_json::from_str("{}").unwrap();
    assert_eq!(absent.group_id, None);
    assert_eq!(absent.channels_json, None);
    assert_eq!(absent.target_user_id, None);

    let nulls: UpdateAlertRuleRequest =
        serde_json::from_str(r#"{"groupId":null,"channelsJson":null,"targetUserId":null}"#)
            .unwrap();
    assert_eq!(nulls.group_id, Some(None));
    assert_eq!(nulls.channels_json, Some(None));
    assert_eq!(nulls.target_user_id, Some(None));

    let values: UpdateAlertRuleRequest =
        serde_json::from_str(r#"{"groupId":"g","channelsJson":"[]","targetUserId":""}"#).unwrap();
    assert_eq!(values.group_id, Some(Some("g".to_string())));
    assert_eq!(values.channels_json, Some(Some("[]".to_string())));
    assert_eq!(values.target_user_id, Some(Some(String::new())));

    // a field of another type is still the extractor's refusal, not a clear
    assert!(serde_json::from_str::<UpdateAlertRuleRequest>(r#"{"groupId":5}"#).is_err());
    assert!(serde_json::from_str::<UpdateAlertRuleRequest>(r#"{"channelsJson":["a"]}"#).is_err());
}

#[test]
fn a_group_update_tells_an_absent_channels_json_from_null_from_a_value() {
    let absent: UpdateAlertRuleGroupRequest = serde_json::from_str("{}").unwrap();
    assert_eq!(absent.channels_json, None);
    let null: UpdateAlertRuleGroupRequest =
        serde_json::from_str(r#"{"channelsJson":null,"name":null,"cooldownSeconds":null}"#)
            .unwrap();
    assert_eq!(null.channels_json, Some(None));
    // a NOT NULL column: null reads as absent, as before
    assert_eq!(null.name, None);
    assert_eq!(null.cooldown_seconds, None);
    let value: UpdateAlertRuleGroupRequest =
        serde_json::from_str(r#"{"channelsJson":"[]"}"#).unwrap();
    assert_eq!(value.channels_json, Some(Some("[]".to_string())));
    // a body `targetUserId` is not a field of a group
    let with_target: UpdateAlertRuleGroupRequest =
        serde_json::from_str(r#"{"targetUserId":"anyone"}"#).unwrap();
    assert_eq!(with_target.channels_json, None);
}

#[test]
fn only_null_and_blank_text_clear_a_channels_json() {
    assert_eq!(channels_json_change(None), None);
    assert_eq!(channels_json_change(Some(None)), Some(None));
    assert_eq!(channels_json_change(Some(Some(String::new()))), Some(None));
    assert_eq!(
        channels_json_change(Some(Some(" \t\n".to_string()))),
        Some(None)
    );
    // an empty LIST is a value (it is stored as sent, like on create)
    assert_eq!(
        channels_json_change(Some(Some("[]".to_string()))),
        Some(Some("[]".to_string()))
    );
    assert_eq!(
        channels_json_change(Some(Some(CHANNELS.to_string()))),
        Some(Some(CHANNELS.to_string()))
    );
}

// ---------------------------------------------------------------------------------------------
// the database store
// ---------------------------------------------------------------------------------------------

struct DbWorld {
    app: TestApp,
    fx: AuthFixture,
    client: tokio_postgres::Client,
    owner_token: String,
    manager_token: String,
    group_a: String,
    group_a2: String,
    group_b: Uuid,
}

impl DbWorld {
    async fn new() -> DbWorld {
        let db = TestDb::create().await.expect("a test database");
        let fx = AuthFixture::seed(&db).await;
        let client = connect_postgres(db.url(), "alert-rule-clear")
            .await
            .expect("connect to the test database");
        let (cluster_b, group_b) = (Uuid::new_v4(), Uuid::new_v4());
        client
            .batch_execute(&format!(
                "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
                   VALUES ('{b}', '{outsider}', 'cluster-b', 120); \
                 INSERT INTO alert_rule_groups (id, user_id, cluster_id, name) \
                   VALUES ('{gb}', '{outsider}', '{b}', 'group of b')",
                b = cluster_b,
                gb = group_b,
                outsider = fx.outsider.id,
            ))
            .await
            .expect("seed the foreign cluster and its group");
        let app = TestApp::with_database(db).await;
        let owner_token = app.stub.mint(&fx.owner.token_spec());
        let manager_token = app.stub.mint(&fx.manager.token_spec());
        let mut world = DbWorld {
            app,
            fx,
            client,
            owner_token,
            manager_token,
            group_a: String::new(),
            group_a2: String::new(),
            group_b,
        };
        world.group_a = world.group_created("group a", Some(CHANNELS)).await;
        world.group_a2 = world.group_created("group a2", None).await;
        world
    }

    fn rules_path(&self) -> String {
        format!("/api/clusters/{}/alert-rules", self.fx.cluster_id)
    }

    fn rule_path(&self, rule: &str) -> String {
        format!("/api/clusters/{}/alert-rules/{rule}", self.fx.cluster_id)
    }

    fn group_path(&self, group: &str) -> String {
        format!(
            "/api/clusters/{}/alert-rule-groups/{group}",
            self.fx.cluster_id
        )
    }

    async fn group_created(&self, name: &str, channels: Option<&str>) -> String {
        let mut body = json!({"clusterId": "ignored", "name": name});
        if let Some(channels) = channels {
            body["channelsJson"] = json!(channels);
        }
        let response = call(
            &self.app,
            &self.owner_token,
            "POST",
            &format!("/api/clusters/{}/alert-rule-groups", self.fx.cluster_id),
            &body,
        )
        .await;
        assert_eq!(response.status, StatusCode::CREATED, "{}", response.text());
        response.json()["id"].as_str().unwrap().to_string()
    }

    async fn put_rule(&self, rule: &str, body: &str) -> HttpResponse {
        call_raw(
            &self.app,
            &self.owner_token,
            "PUT",
            &self.rule_path(rule),
            body,
        )
        .await
    }

    async fn put_group(&self, group: &str, body: &str) -> HttpResponse {
        call_raw(
            &self.app,
            &self.owner_token,
            "PUT",
            &self.group_path(group),
            body,
        )
        .await
    }

    /// A rule with a group, channels and a target (the manager), made through the real POST.
    async fn full_rule(&self) -> String {
        let response = call(
            &self.app,
            &self.owner_token,
            "POST",
            &self.rules_path(),
            &rule_body(&[
                ("groupId", json!(self.group_a)),
                ("channelsJson", json!(CHANNELS)),
                ("targetUserId", json!(self.fx.manager.id.to_string())),
            ]),
        )
        .await;
        assert_eq!(response.status, StatusCode::CREATED, "{}", response.text());
        let json = response.json();
        assert_eq!(json["groupId"], json!(self.group_a));
        assert_eq!(json["channelsJson"], json!(CHANNELS));
        assert_eq!(json["targetUserId"], json!(self.fx.manager.id.to_string()));
        json["id"].as_str().unwrap().to_string()
    }

    /// `(group_id, channels_json, target_user_id)` as stored.
    async fn stored(&self, rule: &str) -> (Option<String>, Option<String>, Option<String>) {
        let row = self
            .client
            .query_one(
                "SELECT group_id::text, channels_json, target_user_id::text \
                 FROM alert_rules WHERE id::text = $1",
                &[&rule],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1), row.get(2))
    }

    /// The whole stored row as text, to prove what a request did NOT touch.
    async fn row_text(&self, rule: &str) -> String {
        self.client
            .query_one(
                "SELECT row_to_json(r)::text FROM alert_rules r WHERE id::text = $1",
                &[&rule],
            )
            .await
            .unwrap()
            .get(0)
    }

    async fn stored_group_channels(&self, group: &str) -> Option<String> {
        self.client
            .query_one(
                "SELECT channels_json FROM alert_rule_groups WHERE id::text = $1",
                &[&group],
            )
            .await
            .unwrap()
            .get(0)
    }

    async fn group_row_text(&self, group: &str) -> String {
        self.client
            .query_one(
                "SELECT row_to_json(g)::text FROM alert_rule_groups g WHERE id::text = $1",
                &[&group],
            )
            .await
            .unwrap()
            .get(0)
    }
}

/// `groupId`: absent keeps, `null` detaches (the other two references stay), the rule then shows
/// in no group, and a new group can be attached again.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_put_rule_group_id_absent_keeps_and_null_detaches() {
    let w = DbWorld::new().await;
    let rule = w.full_rule().await;
    let before = w.stored(&rule).await;
    let row_before = w.row_text(&rule).await;

    for body in [
        r#"{}"#,
        r#"{"metricKey":"mem.used"}"#,
        r#"{"cooldownSeconds":120}"#,
    ] {
        let response = w.put_rule(&rule, body).await;
        assert_ok(&response, body);
        assert_eq!(response.json()["groupId"], json!(w.group_a), "{body}");
        assert_eq!(
            w.stored(&rule).await,
            before,
            "{body}: the references are kept"
        );
    }
    assert_ne!(w.row_text(&rule).await, row_before, "the edits did apply");

    let cleared = w.put_rule(&rule, r#"{"groupId":null}"#).await;
    assert_ok(&cleared, "groupId null");
    assert_eq!(cleared.json()["groupId"], Value::Null);
    assert_eq!(
        w.stored(&rule).await,
        (None, before.1.clone(), before.2.clone()),
        "only the group is cleared: channels and target stay"
    );
    // the group no longer nests the rule
    let group = call(
        &w.app,
        &w.owner_token,
        "GET",
        &w.group_path(&w.group_a),
        &json!({}),
    )
    .await;
    assert_ok(&group, "GET group");
    assert_eq!(
        group.json()["rules"],
        json!([]),
        "a detached rule is no group member"
    );

    // clearing again is idempotent; attaching a group of the cluster works again
    assert_ok(
        &w.put_rule(&rule, r#"{"groupId":null}"#).await,
        "clear twice",
    );
    let attached = w
        .put_rule(&rule, &json!({"groupId": w.group_a2}).to_string())
        .await;
    assert_ok(&attached, "attach");
    assert_eq!(w.stored(&rule).await.0, Some(w.group_a2.clone()));
}

/// `channelsJson`: absent keeps, `null` and a blank text clear, any other text (an empty list
/// too) is stored as sent.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_put_rule_channels_json_absent_keeps_null_and_blank_clear() {
    let w = DbWorld::new().await;
    let rule = w.full_rule().await;
    let before = w.stored(&rule).await;

    for body in [r#"{}"#, r#"{"metricKey":"mem.used"}"#] {
        let response = w.put_rule(&rule, body).await;
        assert_ok(&response, body);
        assert_eq!(response.json()["channelsJson"], json!(CHANNELS), "{body}");
        assert_eq!(w.stored(&rule).await, before, "{body}");
    }

    for (label, body) in [
        ("null", r#"{"channelsJson":null}"#),
        ("empty text", r#"{"channelsJson":""}"#),
        ("blank text", r#"{"channelsJson":"  \n"}"#),
    ] {
        // put the channels back, then clear them
        let set = w
            .put_rule(&rule, &json!({"channelsJson": CHANNELS}).to_string())
            .await;
        assert_ok(&set, "restore");
        assert_eq!(w.stored(&rule).await.1.as_deref(), Some(CHANNELS));
        let cleared = w.put_rule(&rule, body).await;
        assert_ok(&cleared, label);
        assert_eq!(cleared.json()["channelsJson"], Value::Null, "{label}");
        assert_eq!(
            w.stored(&rule).await,
            (before.0.clone(), None, before.2.clone()),
            "{label}: only the channels are cleared, the group and the target stay"
        );
    }

    // a new non-empty value is stored as sent (as on create), an empty list is a value
    for text in [OTHER_CHANNELS, "[]", "not even json"] {
        let response = w
            .put_rule(&rule, &json!({"channelsJson": text}).to_string())
            .await;
        assert_ok(&response, text);
        assert_eq!(response.json()["channelsJson"], json!(text));
        assert_eq!(w.stored(&rule).await.1.as_deref(), Some(text));
    }
}

/// `targetUserId` of a rule: stored under the rules of create (member, `0x00050024` otherwise),
/// `null` clears, absent keeps, an empty text is no uuid.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_put_rule_target_user_id_is_stored_checked_and_cleared_by_null() {
    let w = DbWorld::new().await;
    let rule = w.full_rule().await;
    let manager = w.fx.manager.id.to_string();
    let viewer = w.fx.viewer.id.to_string();

    let response = w.put_rule(&rule, r#"{"metricKey":"mem.used"}"#).await;
    assert_ok(&response, "absent keeps");
    assert_eq!(response.json()["targetUserId"], json!(manager));
    assert_eq!(w.stored(&rule).await.2.as_deref(), Some(manager.as_str()));

    // another member: stored, answered, and nothing else of the rule moved
    let row_before = w.stored(&rule).await;
    let changed = w
        .put_rule(&rule, &json!({"targetUserId": viewer}).to_string())
        .await;
    assert_ok(&changed, "a member");
    assert_eq!(changed.json()["targetUserId"], json!(viewer));
    assert_eq!(
        w.stored(&rule).await,
        (
            row_before.0.clone(),
            row_before.1.clone(),
            Some(viewer.clone())
        )
    );

    // the owner and an access-less user: same rule as create
    let owner = w.fx.owner.id.to_string();
    assert_ok(
        &w.put_rule(&rule, &json!({"targetUserId": owner}).to_string())
            .await,
        "the owner",
    );
    let post_refusal = call(
        &w.app,
        &w.owner_token,
        "POST",
        &w.rules_path(),
        &rule_body(&[("targetUserId", json!(w.fx.outsider.id.to_string()))]),
    )
    .await;
    assert_refused(&post_refusal, TARGET_REFUSAL, "create refuses a non-member");
    let put_refusal = w
        .put_rule(
            &rule,
            &json!({"targetUserId": w.fx.outsider.id.to_string(), "metricKey": "disk.used"})
                .to_string(),
        )
        .await;
    assert_refused(&put_refusal, TARGET_REFUSAL, "update refuses a non-member");
    assert_eq!(
        put_refusal.text(),
        post_refusal.text(),
        "create and update refuse with the same bytes"
    );
    assert_eq!(
        w.stored(&rule).await.2.as_deref(),
        Some(owner.as_str()),
        "a refused target is not stored"
    );
    assert!(
        !put_refusal.text().contains(&w.fx.outsider.id.to_string()),
        "the id is not echoed"
    );

    // no uuid: the old answer, also for an empty text (which does NOT clear)
    for bad in ["", "nope"] {
        let response = w
            .put_rule(&rule, &json!({"targetUserId": bad}).to_string())
            .await;
        assert_refused(&response, INVALID_UUID, bad);
    }
    assert_eq!(w.stored(&rule).await.2.as_deref(), Some(owner.as_str()));

    // null clears the target and leaves the group and the channels
    let cleared = w.put_rule(&rule, r#"{"targetUserId":null}"#).await;
    assert_ok(&cleared, "null");
    assert_eq!(cleared.json()["targetUserId"], Value::Null);
    assert_eq!(
        w.stored(&rule).await,
        (row_before.0, row_before.1, None),
        "only the target is cleared"
    );
}

/// One request that clears all three references and edits another field.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_put_rule_one_request_clears_all_three_and_edits_another_field() {
    let w = DbWorld::new().await;
    let rule = w.full_rule().await;
    let response = w
        .put_rule(
            &rule,
            r#"{"groupId":null,"channelsJson":null,"targetUserId":null,"metricKey":"mem.used"}"#,
        )
        .await;
    assert_ok(&response, "clear all");
    let json = response.json();
    assert_eq!(json["groupId"], Value::Null);
    assert_eq!(json["channelsJson"], Value::Null);
    assert_eq!(json["targetUserId"], Value::Null);
    assert_eq!(json["metricKey"], json!("mem.used"));
    assert_eq!(w.stored(&rule).await, (None, None, None));
}

/// What the web form sends on an edit (every field of the rule, the references as they are
/// stored) changes nothing but what it edits: the stored row is the same in every other column.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_put_rule_a_full_object_changes_only_what_it_sets() {
    let w = DbWorld::new().await;
    let rule = w.full_rule().await;
    let body = json!({
        "metricKey": "cpu.total",
        "dimensionFilterJson": null,
        "comparator": "Above",
        "warnEnabled": true,
        "warnThreshold": 70,
        "critEnabled": false,
        "critThreshold": 0,
        "cooldownSeconds": 300,
        "groupId": w.group_a,
        "channelsJson": CHANNELS,
        "targetUserId": w.fx.manager.id.to_string(),
    })
    .to_string();
    let before = w.row_text(&rule).await;
    let response = w.put_rule(&rule, &body).await;
    assert_ok(&response, "the form's full object");
    assert_eq!(
        w.row_text(&rule).await,
        before,
        "a full object that equals the stored rule changes nothing"
    );

    // the same object with one value edited: that value moves, the rest is byte for byte
    let edited = body.replace("\"warnThreshold\":70", "\"warnThreshold\":75");
    assert_ok(&w.put_rule(&rule, &edited).await, "an edit");
    let after: Value = serde_json::from_str(&w.row_text(&rule).await).unwrap();
    let mut expected: Value = serde_json::from_str(&before).unwrap();
    expected["warn_threshold"] = after["warn_threshold"].clone();
    assert_eq!(after, expected);
    assert_ne!(
        after["warn_threshold"],
        serde_json::from_str::<Value>(&before).unwrap()["warn_threshold"]
    );
}

/// A refused request applies nothing of what it asked, a clear included; a new non-empty value
/// is checked as on create (the group before the target), also next to a `null`.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_put_rule_a_refused_request_clears_nothing_and_new_values_are_checked() {
    let w = DbWorld::new().await;
    let rule = w.full_rule().await;
    let before = w.row_text(&rule).await;

    let bad_comparator = w
        .put_rule(
            &rule,
            r#"{"groupId":null,"channelsJson":null,"targetUserId":null,"comparator":"sideways"}"#,
        )
        .await;
    assert_refused(&bad_comparator, COMPARATOR_REFUSAL, "a bad comparator");
    assert_eq!(w.row_text(&rule).await, before, "nothing was cleared");

    let foreign_group = w
        .put_rule(
            &rule,
            &json!({"groupId": w.group_b.to_string(), "channelsJson": null}).to_string(),
        )
        .await;
    assert_refused(&foreign_group, GROUP_REFUSAL, "a group of another cluster");
    assert_eq!(
        w.row_text(&rule).await,
        before,
        "the null next to it was not applied"
    );

    let bad_target = w
        .put_rule(
            &rule,
            &json!({"targetUserId": w.fx.outsider.id.to_string(), "groupId": null}).to_string(),
        )
        .await;
    assert_refused(
        &bad_target,
        TARGET_REFUSAL,
        "a non-member target next to a clear",
    );
    assert_eq!(
        w.row_text(&rule).await,
        before,
        "the group was not detached"
    );

    let both = w
        .put_rule(
            &rule,
            &json!({
                "groupId": w.group_b.to_string(),
                "targetUserId": w.fx.outsider.id.to_string(),
            })
            .to_string(),
        )
        .await;
    assert_refused(&both, GROUP_REFUSAL, "the group is reported first");

    // the gates still come first: a Viewer-owned rule is not reachable by another member
    let denied = call_raw(
        &w.app,
        &w.manager_token,
        "PUT",
        &w.rule_path(&rule),
        r#"{"groupId":null}"#,
    )
    .await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN, "{}", denied.text());
    assert_eq!(w.row_text(&rule).await, before);
}

/// A rule group's `channelsJson`: absent keeps, `null` and a blank text clear, text is stored;
/// `name` and `cooldownSeconds` are NOT NULL, so `null` there keeps.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_put_group_channels_json_absent_keeps_null_and_blank_clear() {
    let w = DbWorld::new().await;
    let group = w.group_a.clone();
    assert_eq!(
        w.stored_group_channels(&group).await.as_deref(),
        Some(CHANNELS)
    );
    let row_before = w.group_row_text(&group).await;

    for body in [r#"{}"#, r#"{"name":null,"cooldownSeconds":null}"#] {
        let response = w.put_group(&group, body).await;
        assert_ok(&response, body);
        assert_eq!(response.json()["channelsJson"], json!(CHANNELS), "{body}");
        assert_eq!(
            w.group_row_text(&group).await,
            row_before,
            "{body}: nothing changed"
        );
    }
    let renamed = w.put_group(&group, r#"{"name":"renamed"}"#).await;
    assert_ok(&renamed, "rename");
    assert_eq!(
        renamed.json()["channelsJson"],
        json!(CHANNELS),
        "a rename keeps them"
    );

    for (label, body) in [
        ("null", r#"{"channelsJson":null}"#),
        ("empty text", r#"{"channelsJson":""}"#),
        ("blank text", r#"{"channelsJson":"   "}"#),
    ] {
        assert_ok(
            &w.put_group(&group, &json!({"channelsJson": CHANNELS}).to_string())
                .await,
            "restore",
        );
        let cleared = w.put_group(&group, body).await;
        assert_ok(&cleared, label);
        let json = cleared.json();
        assert_eq!(json["channelsJson"], Value::Null, "{label}");
        assert_eq!(json["name"], json!("renamed"), "{label}: the name stays");
        assert_eq!(w.stored_group_channels(&group).await, None, "{label}");
    }

    // a value, an empty list included, is stored as sent; the group's rules still nest
    for text in [OTHER_CHANNELS, "[]"] {
        let response = w
            .put_group(&group, &json!({"channelsJson": text}).to_string())
            .await;
        assert_ok(&response, text);
        assert_eq!(response.json()["channelsJson"], json!(text));
        assert_eq!(w.stored_group_channels(&group).await.as_deref(), Some(text));
    }
    let with_rule = w.full_rule().await;
    let response = w.put_group(&group, r#"{"channelsJson":null}"#).await;
    assert_ok(&response, "clear with a rule in the group");
    assert_eq!(response.json()["rules"][0]["id"], json!(with_rule));
}

/// A rule group has no target user: create and update ignore a `targetUserId` in the body
/// alike, and no answer (POST, PUT, GET) ever carries one. The stored group is unchanged by it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_put_group_has_no_target_user_id_and_one_in_the_body_changes_nothing() {
    let w = DbWorld::new().await;
    let target = w.fx.manager.id.to_string();

    let created = call(
        &w.app,
        &w.owner_token,
        "POST",
        &format!("/api/clusters/{}/alert-rule-groups", w.fx.cluster_id),
        &json!({"clusterId": "ignored", "name": "with target", "targetUserId": target}),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    assert!(
        created.json().get("targetUserId").is_none(),
        "{}",
        created.text()
    );
    let group = created.json()["id"].as_str().unwrap().to_string();
    let columns: i64 = w
        .client
        .query_one(
            "SELECT count(*) FROM information_schema.columns \
             WHERE table_name = 'alert_rule_groups' AND column_name LIKE '%target%'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(columns, 0, "the table has no target column");

    let before = w.group_row_text(&group).await;
    let updated = w
        .put_group(
            &group,
            &json!({"targetUserId": w.fx.viewer.id.to_string()}).to_string(),
        )
        .await;
    assert_ok(&updated, "a group PUT with a target");
    assert!(
        updated.json().get("targetUserId").is_none(),
        "{}",
        updated.text()
    );
    assert_eq!(w.group_row_text(&group).await, before);
    let read = call(
        &w.app,
        &w.owner_token,
        "GET",
        &w.group_path(&group),
        &json!({}),
    )
    .await;
    assert_ok(&read, "GET");
    assert!(read.json().get("targetUserId").is_none());
}

// ---------------------------------------------------------------------------------------------
// the in-memory store
// ---------------------------------------------------------------------------------------------

/// The store has no groups, so the in-memory update has no group to clear; `channelsJson` and the
/// target follow the same rule as the database path.
#[tokio::test]
async fn in_memory_put_rule_absent_keeps_null_clears_channels_and_target() {
    let app = TestApp::in_memory().await;
    let owner = Uuid::new_v4();
    let token = app
        .stub
        .mint(&TokenSpec::user("owner@clear.test").sub(owner));
    let cluster = call(
        &app,
        &token,
        "POST",
        "/api/clusters",
        &json!({"name": "clear", "offlineThresholdSeconds": 300}),
    )
    .await
    .json()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let created = call(
        &app,
        &token,
        "POST",
        &format!("/api/clusters/{cluster}/alert-rules"),
        &rule_body(&[
            ("channelsJson", json!(CHANNELS)),
            ("targetUserId", json!(owner.to_string())),
        ]),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let rule = created.json()["id"].as_str().unwrap().to_string();
    let path = format!("/api/clusters/{cluster}/alert-rules/{rule}");

    for body in ["{}", r#"{"metricKey":"mem.used"}"#] {
        let response = call_raw(&app, &token, "PUT", &path, body).await;
        assert_ok(&response, body);
        assert_eq!(response.json()["channelsJson"], json!(CHANNELS), "{body}");
        assert_eq!(
            response.json()["targetUserId"],
            json!(owner.to_string()),
            "{body}"
        );
    }
    let nulls = call_raw(
        &app,
        &token,
        "PUT",
        &path,
        r#"{"channelsJson":null,"targetUserId":null,"groupId":null}"#,
    )
    .await;
    assert_ok(&nulls, "nulls");
    assert_eq!(nulls.json()["channelsJson"], Value::Null);
    assert_eq!(nulls.json()["targetUserId"], Value::Null);
    assert_eq!(nulls.json()["groupId"], Value::Null);
    let stored = app
        .state
        .store
        .read()
        .await
        .alert_rules
        .values()
        .next()
        .unwrap()
        .clone();
    assert_eq!(
        (stored.channels_json, stored.target_user_id, stored.group_id),
        (None, None, None)
    );

    // blank text clears too; a new value is stored; a non-member target is refused (create's rule)
    let set = call_raw(
        &app,
        &token,
        "PUT",
        &path,
        &json!({"channelsJson": CHANNELS, "targetUserId": owner.to_string()}).to_string(),
    )
    .await;
    assert_ok(&set, "set");
    assert_eq!(set.json()["targetUserId"], json!(owner.to_string()));
    let blank = call_raw(&app, &token, "PUT", &path, r#"{"channelsJson":"  "}"#).await;
    assert_ok(&blank, "blank");
    assert_eq!(blank.json()["channelsJson"], Value::Null);
    assert_eq!(blank.json()["targetUserId"], json!(owner.to_string()));
    let refused = call_raw(
        &app,
        &token,
        "PUT",
        &path,
        &json!({"targetUserId": Uuid::new_v4().to_string(), "channelsJson": CHANNELS}).to_string(),
    )
    .await;
    assert_refused(&refused, TARGET_REFUSAL, "a stranger");
    let stored = app
        .state
        .store
        .read()
        .await
        .alert_rules
        .values()
        .next()
        .unwrap()
        .clone();
    assert_eq!(
        stored.channels_json, None,
        "the refused request applied nothing"
    );
    let _ = GROUP_REFUSAL;
}

// ---------------------------------------------------------------------------------------------
// QA (VEZHA-119): bodies that are not a clear, a refused caller, the NOT NULL fields
// ---------------------------------------------------------------------------------------------

/// A body the reader cannot take (a field of another type, a repeated key) is refused as a whole
/// and applies nothing, and a `null` in a field that has no empty state (`metricKey`,
/// `comparator`, `cooldownSeconds`, `warnEnabled`) keeps the stored value as an absent field does.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_put_wrong_types_and_repeated_keys_apply_nothing_and_required_nulls_keep() {
    let w = DbWorld::new().await;
    let rule = w.full_rule().await;
    let before = w.row_text(&rule).await;

    for body in [
        r#"{"groupId":5}"#,
        r#"{"groupId":false,"channelsJson":null}"#,
        r#"{"channelsJson":["a"]}"#,
        r#"{"channelsJson":{"a":1},"groupId":null}"#,
        r#"{"targetUserId":true,"groupId":null}"#,
        r#"{"groupId":null,"groupId":"not-read"}"#,
        r#"{"channelsJson":null,"channelsJson":null}"#,
        r#"{"targetUserId":null,"targetUserId":null}"#,
    ] {
        let response = w.put_rule(&rule, body).await;
        assert!(
            response.status.is_client_error(),
            "{body}: {} {}",
            response.status,
            response.text()
        );
        assert_eq!(
            w.row_text(&rule).await,
            before,
            "{body}: a refused body applied nothing"
        );
    }

    // a whole-body refusal is the same for the group
    let group_before = w.group_row_text(&w.group_a).await;
    for body in [
        r#"{"channelsJson":5}"#,
        r#"{"channelsJson":null,"channelsJson":null}"#,
        r#"{"channelsJson":null,"name":5}"#,
    ] {
        let response = w.put_group(&w.group_a, body).await;
        assert!(
            response.status.is_client_error(),
            "{body}: {} {}",
            response.status,
            response.text()
        );
        assert_eq!(w.group_row_text(&w.group_a).await, group_before, "{body}");
    }

    let nulls = w
        .put_rule(
            &rule,
            r#"{"metricKey":null,"comparator":null,"cooldownSeconds":null,"warnEnabled":null,"critEnabled":null,"dimensionFilterJson":null}"#,
        )
        .await;
    assert_ok(&nulls, "null of the required fields");
    assert_eq!(
        w.row_text(&rule).await,
        before,
        "a null there keeps the stored value"
    );
}

/// A caller the gates refuse clears nothing: a Manager who is neither the creator of the group
/// nor the owner of the cluster gets the group's 403 for a clearing body, an unknown group is a
/// 404, and the stored group is the same row after both.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_put_group_a_refused_caller_or_unknown_group_clears_nothing() {
    let w = DbWorld::new().await;
    let before = w.group_row_text(&w.group_a).await;

    let denied = call_raw(
        &w.app,
        &w.manager_token,
        "PUT",
        &w.group_path(&w.group_a),
        r#"{"channelsJson":null,"name":"taken over"}"#,
    )
    .await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN, "{}", denied.text());
    assert_eq!(w.group_row_text(&w.group_a).await, before);

    let unknown = w
        .put_group(&Uuid::new_v4().to_string(), r#"{"channelsJson":null}"#)
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND, "{}", unknown.text());
    assert_eq!(w.group_row_text(&w.group_a).await, before);

    // the owner's own clear still works afterwards
    assert_ok(
        &w.put_group(&w.group_a, r#"{"channelsJson":null}"#).await,
        "the owner clears",
    );
    assert_eq!(w.stored_group_channels(&w.group_a).await, None);
}
