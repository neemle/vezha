//! VEZHA-108: an alert rule may only name a group of ITS OWN cluster and a target user who is a
//! member of that cluster, on create and on update, on both storage paths.
//!
//! Before the fix `POST` and `PUT` stored any `groupId` (a group of another cluster: the other
//! cluster's group listing then nested the rule; a group that does not exist: the evaluator
//! skips every rule that has a group id on its standalone path, so the rule never fired and
//! nothing said so) and any `targetUserId` (the dispatch of VEZHA-132 then refuses to notify a
//! non-member, silently). Both are `400` now: `0x00050023` for the group (the same answer for an
//! unknown group and for a foreign one, so it never tells whether a group id exists in a
//! cluster that is not the caller's) and `0x00050024` for the target. The membership is the
//! dispatch's own: owner, member, access-grant holder, platform admin.
//!
//! The database tier (`#[ignore]`d, needs `VEZHA_TEST_DATABASE_URL`: see rust-backend/TESTING.md)
//! is the real one; the in-memory tests cover the store that has no groups at all.

use axum::http::StatusCode;
use serde_json::{Value, json};
use uuid::Uuid;

use super::connect_postgres;
use super::http_harness::{HttpResponse, TestApp, TestRequest, next_client_ip};
use super::oidc_stub::{AuthFixture, SeedUser, TokenSpec};
use super::pg_test_harness::TestDb;

const GROUP_REFUSAL: &str = "0X00050023";
const TARGET_REFUSAL: &str = "0X00050024";
const INVALID_UUID: &str = "0X00FF0006";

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

async fn call(
    app: &TestApp,
    token: Option<&str>,
    method: &str,
    path: &str,
    body: &Value,
) -> HttpResponse {
    let mut request = TestRequest::new(method, path)
        .client_ip(&next_client_ip())
        .json_body(&body.to_string());
    if let Some(token) = token {
        request = request.bearer(token);
    }
    app.fetch(request).await
}

fn rules_path(cluster: impl std::fmt::Display) -> String {
    format!("/api/clusters/{cluster}/alert-rules")
}

fn rule_path(cluster: impl std::fmt::Display, rule: &str) -> String {
    format!("/api/clusters/{cluster}/alert-rules/{rule}")
}

// ---------------------------------------------------------------------------------------------
// the database store
// ---------------------------------------------------------------------------------------------

/// Cluster A (`fx.cluster_id`: owner, a cluster Admin, a Manager, a Viewer) with a group, a
/// cluster B owned by the outsider with a group, and an access-grant holder of cluster A.
struct DbWorld {
    app: TestApp,
    fx: AuthFixture,
    client: tokio_postgres::Client,
    group_a: Uuid,
    cluster_b: Uuid,
    group_b: Uuid,
    grantee: SeedUser,
    owner_token: String,
    viewer_token: String,
}

impl DbWorld {
    async fn new() -> DbWorld {
        let db = TestDb::create().await.expect("a test database");
        let fx = AuthFixture::seed(&db).await;
        let client = connect_postgres(db.url(), "alert-rule-references")
            .await
            .expect("connect to the test database");
        let grantee = SeedUser::new("grantee@vezha.test");
        grantee.insert(&client).await;
        let (group_a, cluster_b, group_b) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        client
            .batch_execute(&format!(
                "CREATE TABLE IF NOT EXISTS cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL); \
                 INSERT INTO cluster_access_grants (cluster_id, user_id) VALUES ('{a}', '{grantee}'); \
                 INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
                   VALUES ('{b}', '{outsider}', 'cluster-b', 120); \
                 INSERT INTO alert_rule_groups (id, user_id, cluster_id, name) VALUES \
                   ('{ga}', '{owner}', '{a}', 'group of a'), \
                   ('{gb}', '{outsider}', '{b}', 'group of b')",
                a = fx.cluster_id,
                b = cluster_b,
                ga = group_a,
                gb = group_b,
                grantee = grantee.id,
                owner = fx.owner.id,
                outsider = fx.outsider.id,
            ))
            .await
            .expect("seed the groups and the grant");
        let app = TestApp::with_database(db).await;
        let owner_token = app.stub.mint(&fx.owner.token_spec());
        let viewer_token = app.stub.mint(&fx.viewer.token_spec());
        DbWorld {
            app,
            fx,
            client,
            group_a,
            cluster_b,
            group_b,
            grantee,
            owner_token,
            viewer_token,
        }
    }

    async fn post(&self, body: &Value) -> HttpResponse {
        call(
            &self.app,
            Some(&self.owner_token),
            "POST",
            &rules_path(self.fx.cluster_id),
            body,
        )
        .await
    }

    async fn put(&self, rule: &str, body: &Value) -> HttpResponse {
        call(
            &self.app,
            Some(&self.owner_token),
            "PUT",
            &rule_path(self.fx.cluster_id, rule),
            body,
        )
        .await
    }

    async fn created(&self, extra: &[(&str, Value)]) -> String {
        let response = self.post(&rule_body(extra)).await;
        assert_eq!(
            response.status,
            StatusCode::CREATED,
            "{extra:?}: {}",
            response.text()
        );
        response.json()["id"].as_str().unwrap().to_string()
    }

    async fn count(&self, sql: &str) -> i64 {
        self.client.query_one(sql, &[]).await.unwrap().get(0)
    }

    async fn rules(&self) -> i64 {
        self.count("SELECT count(*) FROM alert_rules").await
    }

    /// `(group_id, target_user_id)` as stored, as text.
    async fn stored(&self, rule: &str) -> (Option<String>, Option<String>) {
        let row = self
            .client
            .query_one(
                "SELECT group_id::text, target_user_id::text FROM alert_rules WHERE id::text = $1",
                &[&rule],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1))
    }
}

/// The two refusals of a group, for a group of another cluster and for one that does not exist,
/// are one answer; nothing is stored; the text never carries an id.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_a_foreign_and_an_unknown_group_get_one_refusal_and_create_nothing() {
    let w = DbWorld::new().await;
    let unknown = Uuid::new_v4();
    let before = w.rules().await;

    let foreign = w
        .post(&rule_body(&[("groupId", json!(w.group_b.to_string()))]))
        .await;
    let missing = w
        .post(&rule_body(&[("groupId", json!(unknown.to_string()))]))
        .await;
    assert_refused(
        &foreign,
        GROUP_REFUSAL,
        "create: a group of another cluster",
    );
    assert_refused(
        &missing,
        GROUP_REFUSAL,
        "create: a group that does not exist",
    );
    assert_eq!(
        foreign.text(),
        missing.text(),
        "the same bytes for a foreign and an unknown group"
    );
    for id in [w.group_b.to_string(), unknown.to_string()] {
        assert!(!foreign.text().contains(&id) && !missing.text().contains(&id));
    }
    assert_eq!(w.rules().await, before, "a refusal creates no row");

    // the update path: same code, same bytes, the stored rule is untouched
    let rule = w.created(&[]).await;
    let stored = w.stored(&rule).await;
    let foreign_put = w
        .put(
            &rule,
            &json!({"groupId": w.group_b.to_string(), "metricKey": "mem.used"}),
        )
        .await;
    let missing_put = w
        .put(
            &rule,
            &json!({"groupId": unknown.to_string(), "metricKey": "mem.used"}),
        )
        .await;
    assert_refused(
        &foreign_put,
        GROUP_REFUSAL,
        "update: a group of another cluster",
    );
    assert_refused(
        &missing_put,
        GROUP_REFUSAL,
        "update: a group that does not exist",
    );
    assert_eq!(foreign_put.text(), missing_put.text());
    assert_eq!(
        foreign_put.text(),
        foreign.text(),
        "create and update refuse with the same bytes"
    );
    assert_eq!(
        w.stored(&rule).await,
        stored,
        "nothing of a refused update is applied"
    );
    let metric: String = w
        .client
        .query_one(
            "SELECT metric_key FROM alert_rules WHERE id::text = $1",
            &[&rule],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        metric, "cpu.total",
        "the other fields of the refused update were not applied"
    );
}

/// An update is checked against the cluster of the STORED rule. The path names that cluster
/// (VEZHA-121: another path answers like an unknown rule and checks and stores nothing), so the
/// group of B is foreign to the rule of A.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_an_update_is_checked_against_the_cluster_of_the_stored_rule() {
    let w = DbWorld::new().await;
    let rule = w.created(&[]).await;
    let body = json!({"groupId": w.group_b.to_string()});
    let response = call(
        &w.app,
        Some(&w.owner_token),
        "PUT",
        &rule_path(w.fx.cluster_id, &rule),
        &body,
    )
    .await;
    assert_refused(
        &response,
        GROUP_REFUSAL,
        "the path names cluster A, the rule is A's",
    );
    // the path of cluster B is no way around it: the rule is not B's, so it is not found
    let via_b = call(
        &w.app,
        Some(&w.owner_token),
        "PUT",
        &rule_path(w.cluster_b, &rule),
        &body,
    )
    .await;
    assert_eq!(via_b.status, StatusCode::NOT_FOUND, "{}", via_b.text());
    assert_eq!(code_of(&via_b), "0X00050005");
    assert_eq!(w.stored(&rule).await.0, None);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_a_group_of_the_rules_cluster_is_accepted_on_create_and_update() {
    let w = DbWorld::new().await;
    let group = w.group_a.to_string();

    let created = w.post(&rule_body(&[("groupId", json!(group))])).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    assert_eq!(created.json()["groupId"], json!(group));
    let id = created.json()["id"].as_str().unwrap().to_string();
    assert_eq!(w.stored(&id).await.0.as_deref(), Some(group.as_str()));

    let plain = w.created(&[]).await;
    let updated = w.put(&plain, &json!({"groupId": group})).await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.text());
    assert_eq!(updated.json()["groupId"], json!(group));
    assert_eq!(w.stored(&plain).await.0.as_deref(), Some(group.as_str()));
}

/// Owner, member, access-grant holder and platform admin are targets; a user of no relation to
/// the cluster, and an id that is no user, are not.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_a_target_must_be_a_member_by_the_dispatch_definition() {
    let w = DbWorld::new().await;
    let accepted = [
        ("the owner", w.fx.owner.id),
        ("a cluster admin", w.fx.cluster_admin.id),
        ("a manager", w.fx.manager.id),
        ("a viewer", w.fx.viewer.id),
        ("an access-grant holder", w.grantee.id),
        ("a platform admin", w.fx.platform_admin.id),
    ];
    for (who, id) in accepted {
        let created = w
            .post(&rule_body(&[("targetUserId", json!(id.to_string()))]))
            .await;
        assert_eq!(
            created.status,
            StatusCode::CREATED,
            "{who}: {}",
            created.text()
        );
        assert_eq!(
            created.json()["targetUserId"],
            json!(id.to_string()),
            "{who}"
        );
        let plain = w.created(&[]).await;
        let updated = w
            .put(&plain, &json!({"targetUserId": id.to_string()}))
            .await;
        assert_eq!(updated.status, StatusCode::OK, "{who}: {}", updated.text());
    }

    let refused = [
        ("a user of another cluster", w.fx.outsider.id),
        ("an id that is no user", Uuid::new_v4()),
    ];
    let rule = w.created(&[]).await;
    let stored = w.stored(&rule).await;
    let before = w.rules().await;
    let mut bodies = Vec::new();
    for (who, id) in refused {
        let created = w
            .post(&rule_body(&[("targetUserId", json!(id.to_string()))]))
            .await;
        assert_refused(&created, TARGET_REFUSAL, who);
        assert!(
            !created.text().contains(&id.to_string()),
            "{who}: the id is echoed"
        );
        let updated = w
            .put(
                &rule,
                &json!({"targetUserId": id.to_string(), "metricKey": "mem.used"}),
            )
            .await;
        assert_refused(&updated, TARGET_REFUSAL, who);
        assert_eq!(created.text(), updated.text(), "{who}");
        bodies.push(created.text());
    }
    assert_eq!(bodies[0], bodies[1], "one refusal for every non-member");
    assert_eq!(w.rules().await, before, "a refusal creates no row");
    assert_eq!(w.stored(&rule).await, stored);
}

/// The group is checked first, then the target; each is refused alone.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_a_bad_group_is_reported_before_a_bad_target() {
    let w = DbWorld::new().await;
    let both = w
        .post(&rule_body(&[
            ("groupId", json!(w.group_b.to_string())),
            ("targetUserId", json!(w.fx.outsider.id.to_string())),
        ]))
        .await;
    assert_refused(&both, GROUP_REFUSAL, "both are bad");
    let valid_group = w
        .post(&rule_body(&[
            ("groupId", json!(w.group_a.to_string())),
            ("targetUserId", json!(w.fx.outsider.id.to_string())),
        ]))
        .await;
    assert_refused(&valid_group, TARGET_REFUSAL, "only the target is bad");
}

/// Absent and `null` values are what they were; a value that is no uuid is the old
/// `invalid uuid` 400; a valid reference stores what it stored.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_empty_and_absent_references_behave_as_before() {
    let w = DbWorld::new().await;
    let absent = w.post(&rule_body(&[])).await;
    assert_eq!(absent.status, StatusCode::CREATED, "{}", absent.text());
    assert_eq!(absent.json()["groupId"], Value::Null);
    assert_eq!(absent.json()["targetUserId"], Value::Null);
    let nulls = w
        .post(&rule_body(&[
            ("groupId", Value::Null),
            ("targetUserId", Value::Null),
        ]))
        .await;
    assert_eq!(nulls.status, StatusCode::CREATED, "{}", nulls.text());
    assert_eq!(nulls.json()["groupId"], Value::Null);

    let before = w.rules().await;
    for field in ["groupId", "targetUserId"] {
        for bad in ["", "nope"] {
            let response = w.post(&rule_body(&[(field, json!(bad))])).await;
            assert_refused(&response, INVALID_UUID, &format!("create {field}={bad:?}"));
        }
    }
    assert_eq!(w.rules().await, before);

    let rule = w
        .created(&[("groupId", json!(w.group_a.to_string()))])
        .await;
    let stored = w.stored(&rule).await;
    // (an explicit `null` is no longer "keep": since VEZHA-119 it clears, see
    // alert_rule_clear_tests.rs)
    for body in [json!({}), json!({"metricKey": "mem.used"})] {
        let response = w.put(&rule, &body).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{body}: {}",
            response.text()
        );
        assert_eq!(
            w.stored(&rule).await,
            stored,
            "{body}: the references are as they were"
        );
    }
    let response = w.put(&rule, &json!({"groupId": "nope"})).await;
    assert_refused(&response, INVALID_UUID, "update groupId=nope");
    let response = w.put(&rule, &json!({"targetUserId": "nope"})).await;
    assert_refused(&response, INVALID_UUID, "update targetUserId=nope");
}

/// A rule that is stored with a dangling group stays as it is: an update that does not name the
/// group is not blocked by it, and one that names a good group repairs it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_a_stored_dangling_rule_is_untouched_by_an_update_that_leaves_it_alone() {
    let w = DbWorld::new().await;
    let rule = w.created(&[]).await;
    let dangling = Uuid::new_v4();
    w.client
        .execute(
            "UPDATE alert_rules SET group_id = $1 WHERE id::text = $2",
            &[&dangling, &rule],
        )
        .await
        .unwrap();
    let renamed = w.put(&rule, &json!({"metricKey": "mem.used"})).await;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.text());
    assert_eq!(w.stored(&rule).await.0, Some(dangling.to_string()));
    let repaired = w
        .put(&rule, &json!({"groupId": w.group_a.to_string()}))
        .await;
    assert_eq!(repaired.status, StatusCode::OK, "{}", repaired.text());
    assert_eq!(w.stored(&rule).await.0, Some(w.group_a.to_string()));
}

/// A rule stored with a foreign or a dangling group stays editable: the edit form re-sends the
/// stored `groupId`, and a groupId that equals the stored one is not checked (VEZHA-108). Any
/// OTHER foreign or unknown group is still refused, and the target is still checked.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_an_unchanged_stored_group_is_not_checked_again_on_update() {
    let w = DbWorld::new().await;
    let rule = w.created(&[]).await;
    let dangling = Uuid::new_v4();

    for (stored, other_bad) in [(w.group_b, dangling), (dangling, w.group_b)] {
        w.client
            .execute(
                "UPDATE alert_rules SET group_id = $1 WHERE id::text = $2",
                &[&stored, &rule],
            )
            .await
            .unwrap();
        // The form re-sends the stored group (upper-case spelling too) with an edit.
        for spelling in [stored.to_string(), stored.to_string().to_uppercase()] {
            let edited = w
                .put(
                    &rule,
                    &json!({"groupId": spelling, "metricKey": "mem.used"}),
                )
                .await;
            assert_eq!(edited.status, StatusCode::OK, "{}", edited.text());
            assert_eq!(w.stored(&rule).await.0, Some(stored.to_string()));
        }
        // Changing to another foreign or unknown group is refused and nothing is applied.
        let refused = w
            .put(
                &rule,
                &json!({"groupId": other_bad.to_string(), "metricKey": "disk.used"}),
            )
            .await;
        assert_refused(&refused, GROUP_REFUSAL, "a changed bad group");
        assert_eq!(w.stored(&rule).await.0, Some(stored.to_string()));
        // The unchanged group does not excuse a target who is not a member.
        let target = w
            .put(
                &rule,
                &json!({
                    "groupId": stored.to_string(),
                    "targetUserId": w.fx.outsider.id.to_string(),
                    "metricKey": "disk.used",
                }),
            )
            .await;
        assert_refused(&target, TARGET_REFUSAL, "an unchanged group, a bad target");
        assert_eq!(
            w.count(&format!(
                "SELECT count(*) FROM alert_rules WHERE id::text = '{rule}' AND metric_key = 'mem.used'"
            ))
            .await,
            1
        );
    }
    // Moving to a good group of the rule's cluster works from a foreign one.
    let moved = w
        .put(&rule, &json!({"groupId": w.group_a.to_string()}))
        .await;
    assert_eq!(moved.status, StatusCode::OK, "{}", moved.text());
    assert_eq!(w.stored(&rule).await.0, Some(w.group_a.to_string()));
}

/// The 401, 404 and 403 gates and the older body checks come first: a caller who may not touch
/// the cluster or the rule never learns anything about a group or a target.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_the_gates_and_the_older_checks_come_before_the_references() {
    let w = DbWorld::new().await;
    let bad = rule_body(&[
        ("groupId", json!(w.group_b.to_string())),
        ("targetUserId", json!(w.fx.outsider.id.to_string())),
    ]);
    let outsider_token = w.app.stub.mint(&w.fx.outsider.token_spec());

    let anonymous = call(&w.app, None, "POST", &rules_path(w.fx.cluster_id), &bad).await;
    assert_eq!(
        anonymous.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        anonymous.text()
    );
    let denied = call(
        &w.app,
        Some(&outsider_token),
        "POST",
        &rules_path(w.fx.cluster_id),
        &bad,
    )
    .await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN, "{}", denied.text());
    assert_eq!(code_of(&denied), "0X00050002");
    let no_cluster = call(
        &w.app,
        Some(&w.owner_token),
        "POST",
        &rules_path(Uuid::new_v4()),
        &bad,
    )
    .await;
    assert_eq!(
        no_cluster.status,
        StatusCode::NOT_FOUND,
        "{}",
        no_cluster.text()
    );
    assert_eq!(code_of(&no_cluster), "0X00050001");
    let mut worse = bad.clone();
    worse["comparator"] = json!("<>");
    let comparator = w.post(&worse).await;
    assert_refused(
        &comparator,
        "0X00050020",
        "the comparator is checked before the references",
    );
    // a cluster member who may create (a Manager, VEZHA-105) is told about the group
    let manager_token = w.app.stub.mint(&w.fx.manager.token_spec());
    let manager = call(
        &w.app,
        Some(&manager_token),
        "POST",
        &rules_path(w.fx.cluster_id),
        &bad,
    )
    .await;
    assert_refused(&manager, GROUP_REFUSAL, "a member of the cluster");
    // a Viewer may not create: the role gate answers before the references are looked at
    let viewer = call(
        &w.app,
        Some(&w.viewer_token),
        "POST",
        &rules_path(w.fx.cluster_id),
        &bad,
    )
    .await;
    assert_eq!(viewer.status, StatusCode::FORBIDDEN, "{}", viewer.text());
    assert_eq!(code_of(&viewer), "0X00050002", "{}", viewer.text());

    let rule = w.created(&[]).await;
    let update =
        json!({"groupId": w.group_b.to_string(), "targetUserId": w.fx.outsider.id.to_string()});
    let someone_elses = call(
        &w.app,
        Some(&w.viewer_token),
        "PUT",
        &rule_path(w.fx.cluster_id, &rule),
        &update,
    )
    .await;
    assert_eq!(
        someone_elses.status,
        StatusCode::FORBIDDEN,
        "{}",
        someone_elses.text()
    );
    assert_eq!(code_of(&someone_elses), "0X00050006");
    let missing = w.put(&Uuid::new_v4().to_string(), &update).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND, "{}", missing.text());
    assert_eq!(code_of(&missing), "0X00050005");
    let mut worse = update.clone();
    worse["cooldownSeconds"] = json!(0);
    let cooldown = w.put(&rule, &worse).await;
    assert_refused(
        &cooldown,
        "0X00050021",
        "the cooldown is checked before the references",
    );
}

// ---------------------------------------------------------------------------------------------
// the in-memory store
// ---------------------------------------------------------------------------------------------

struct MemoryWorld {
    app: TestApp,
    owner: Uuid,
    owner_token: String,
    cluster: String,
}

impl MemoryWorld {
    async fn new() -> MemoryWorld {
        let app = TestApp::in_memory().await;
        let owner = Uuid::new_v4();
        let owner_token = app
            .stub
            .mint(&TokenSpec::user("owner@references.test").sub(owner));
        let created = call(
            &app,
            Some(&owner_token),
            "POST",
            "/api/clusters",
            &json!({"name": "references", "offlineThresholdSeconds": 300}),
        )
        .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
        let cluster = created.json()["id"].as_str().unwrap().to_string();
        MemoryWorld {
            app,
            owner,
            owner_token,
            cluster,
        }
    }

    async fn post(&self, body: &Value) -> HttpResponse {
        call(
            &self.app,
            Some(&self.owner_token),
            "POST",
            &rules_path(&self.cluster),
            body,
        )
        .await
    }

    async fn put(&self, rule: &str, body: &Value) -> HttpResponse {
        call(
            &self.app,
            Some(&self.owner_token),
            "PUT",
            &rule_path(&self.cluster, rule),
            body,
        )
        .await
    }

    async fn rules(&self) -> usize {
        self.app.state.store.read().await.alert_rules.len()
    }
}

/// The store has no rule groups (the group routes need the database), so every group id is
/// unknown there.
#[tokio::test]
async fn in_memory_every_group_id_is_refused_alike_and_nothing_is_stored() {
    let w = MemoryWorld::new().await;
    let first = w.post(&rule_body(&[])).await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.text());
    let id = first.json()["id"].as_str().unwrap().to_string();
    let before = w.rules().await;
    let (a, b) = (Uuid::new_v4().to_string(), Uuid::new_v4().to_string());

    let one = w.post(&rule_body(&[("groupId", json!(a))])).await;
    let two = w.post(&rule_body(&[("groupId", json!(b))])).await;
    assert_refused(&one, GROUP_REFUSAL, "create");
    assert_eq!(one.text(), two.text());
    assert!(!one.text().contains(&a));
    assert_eq!(w.rules().await, before);

    let put = w
        .put(&id, &json!({"groupId": a, "metricKey": "mem.used"}))
        .await;
    assert_refused(&put, GROUP_REFUSAL, "update");
    assert_eq!(put.text(), one.text());
    let stored = w
        .app
        .state
        .store
        .read()
        .await
        .alert_rules
        .values()
        .next()
        .unwrap()
        .clone();
    assert_eq!(stored.group_id, None);
    assert_eq!(stored.metric_key, "cpu.total");
}

#[tokio::test]
async fn in_memory_a_target_must_be_a_member() {
    let w = MemoryWorld::new().await;
    let cluster = Uuid::parse_str(&w.cluster).unwrap();

    // a listed member and a platform admin (provisioned by a request of theirs)
    let member = Uuid::new_v4();
    let admin = Uuid::new_v4();
    let outsider = Uuid::new_v4();
    for (id, email, spec_admin) in [
        (member, "member@references.test", false),
        (admin, "admin@references.test", true),
        (outsider, "outsider@references.test", false),
    ] {
        let mut spec = TokenSpec::user(email).sub(id);
        if spec_admin {
            spec = spec.admin();
        }
        let token = w.app.stub.mint(&spec);
        let me = call(&w.app, Some(&token), "GET", "/api/clusters", &json!({})).await;
        assert_eq!(me.status, StatusCode::OK, "{email}: {}", me.text());
    }
    w.app
        .state
        .store
        .write()
        .await
        .cluster_members
        .entry(cluster)
        .or_default()
        .insert(member, "Viewer".to_string());

    for (who, id) in [
        ("the owner", w.owner),
        ("a member", member),
        ("a platform admin", admin),
    ] {
        let created = w
            .post(&rule_body(&[("targetUserId", json!(id.to_string()))]))
            .await;
        assert_eq!(
            created.status,
            StatusCode::CREATED,
            "{who}: {}",
            created.text()
        );
    }
    let rule = w.post(&rule_body(&[])).await.json()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let before = w.rules().await;
    for (who, id) in [
        ("a user of no relation", outsider),
        ("an id that is no user", Uuid::new_v4()),
    ] {
        let created = w
            .post(&rule_body(&[("targetUserId", json!(id.to_string()))]))
            .await;
        assert_refused(&created, TARGET_REFUSAL, who);
        assert!(!created.text().contains(&id.to_string()));
        let updated = w
            .put(
                &rule,
                &json!({"targetUserId": id.to_string(), "metricKey": "mem.used"}),
            )
            .await;
        assert_refused(&updated, TARGET_REFUSAL, who);
    }
    assert_eq!(w.rules().await, before, "a refusal creates no row");
    let member_put = w
        .put(&rule, &json!({"targetUserId": member.to_string()}))
        .await;
    assert_eq!(member_put.status, StatusCode::OK, "{}", member_put.text());
}

#[tokio::test]
async fn in_memory_empty_and_absent_references_behave_as_before() {
    let w = MemoryWorld::new().await;
    let nulls = w
        .post(&rule_body(&[
            ("groupId", Value::Null),
            ("targetUserId", Value::Null),
        ]))
        .await;
    assert_eq!(nulls.status, StatusCode::CREATED, "{}", nulls.text());
    let id = nulls.json()["id"].as_str().unwrap().to_string();
    for body in [json!({}), json!({"groupId": null, "targetUserId": null})] {
        let response = w.put(&id, &body).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{body}: {}",
            response.text()
        );
    }
    let bad = w.post(&rule_body(&[("groupId", json!(""))])).await;
    assert_refused(&bad, INVALID_UUID, "an empty groupId is no uuid");
    let bad = w.put(&id, &json!({"targetUserId": ""})).await;
    assert_refused(&bad, INVALID_UUID, "an empty targetUserId is no uuid");
}

// ---------------------------------------------------------------------------------------------
// QA of VEZHA-108: more attacks on the database store
// ---------------------------------------------------------------------------------------------

/// The names of the response headers, sorted.
fn header_names(response: &HttpResponse) -> Vec<String> {
    let mut names: Vec<String> = response
        .headers
        .keys()
        .map(|k| k.as_str().to_ascii_lowercase())
        .collect();
    names.sort();
    names
}

/// The answers for a foreign and an unknown group are the same in status, headers and bytes (not
/// only the text), on create and on update, and neither carries the id of the group.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_the_group_refusals_are_identical_in_status_headers_and_bytes() {
    let w = DbWorld::new().await;
    let unknown = Uuid::new_v4().to_string();
    let foreign = w.group_b.to_string();
    let rule = w.created(&[]).await;

    let pairs = [
        (
            w.post(&rule_body(&[("groupId", json!(foreign))])).await,
            w.post(&rule_body(&[("groupId", json!(unknown))])).await,
        ),
        (
            w.put(&rule, &json!({ "groupId": foreign })).await,
            w.put(&rule, &json!({ "groupId": unknown })).await,
        ),
    ];
    for (a, b) in &pairs {
        assert_refused(a, GROUP_REFUSAL, "foreign");
        assert_refused(b, GROUP_REFUSAL, "unknown");
        assert_eq!(a.status, b.status);
        assert_eq!(a.body, b.body, "the same body bytes");
        assert!(
            a.header("content-type").is_some(),
            "a refusal has a content type"
        );
        assert_eq!(a.header("content-type"), b.header("content-type"));
        assert_eq!(
            header_names(a),
            header_names(b),
            "the same response headers"
        );
        for id in [&foreign, &unknown] {
            assert!(!a.text().contains(id) && !b.text().contains(id));
        }
    }
}

/// The group id is parsed to a uuid before it is compared: an upper-case spelling of a group of
/// the rule's cluster is accepted, one of a foreign group is refused like any foreign group.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_the_group_check_compares_uuids_not_spellings() {
    let w = DbWorld::new().await;
    let own = w.group_a.to_string().to_ascii_uppercase();
    let created = w.post(&rule_body(&[("groupId", json!(own))])).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let id = created.json()["id"].as_str().unwrap().to_string();
    assert_eq!(
        w.stored(&id).await.0.as_deref(),
        Some(w.group_a.to_string().as_str())
    );
    let foreign = w
        .post(&rule_body(&[(
            "groupId",
            json!(w.group_b.to_string().to_ascii_uppercase()),
        )]))
        .await;
    assert_refused(&foreign, GROUP_REFUSAL, "upper-case foreign group");
}

/// A platform admin may update another user's rule; the references are still those of the
/// STORED rule's cluster. The path names that cluster (VEZHA-121: through another cluster's path
/// the rule is not found, for an admin too).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_a_platform_admin_updating_someone_elses_rule_is_checked_like_anyone() {
    let w = DbWorld::new().await;
    let rule = w.created(&[]).await;
    let token = w.app.stub.mint(&w.fx.platform_admin.token_spec().admin());
    let put = |path_cluster: Uuid, group: Uuid| {
        let body = json!({ "groupId": group.to_string() });
        let path = rule_path(path_cluster, &rule);
        let (app, token) = (&w.app, token.clone());
        async move { call(app, Some(&token), "PUT", &path, &body).await }
    };
    let foreign = put(w.fx.cluster_id, w.group_b).await;
    assert_refused(&foreign, GROUP_REFUSAL, "admin: a group of another cluster");
    let via_b = put(w.cluster_b, w.group_b).await;
    assert_eq!(via_b.status, StatusCode::NOT_FOUND, "{}", via_b.text());
    assert_eq!(
        code_of(&via_b),
        "0X00050005",
        "admin: the path names the group's cluster"
    );
    let own = put(w.fx.cluster_id, w.group_a).await;
    assert_eq!(own.status, StatusCode::OK, "{}", own.text());
    assert_eq!(w.stored(&rule).await.0, Some(w.group_a.to_string()));
}

/// The target of an update is a member of the STORED rule's cluster (the path names it, VEZHA-121):
/// the owner of cluster B is no member of cluster A, and the path of cluster B finds no such rule.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_an_update_checks_the_target_against_the_stored_rules_cluster() {
    let w = DbWorld::new().await;
    let rule = w.created(&[]).await;
    let body = json!({"targetUserId": w.fx.outsider.id.to_string()});
    let response = call(
        &w.app,
        Some(&w.owner_token),
        "PUT",
        &rule_path(w.fx.cluster_id, &rule),
        &body,
    )
    .await;
    assert_refused(
        &response,
        TARGET_REFUSAL,
        "the path names cluster A, the target is the owner of B, the rule is A's",
    );
    let via_b = call(
        &w.app,
        Some(&w.owner_token),
        "PUT",
        &rule_path(w.cluster_b, &rule),
        &body,
    )
    .await;
    assert_eq!(via_b.status, StatusCode::NOT_FOUND, "{}", via_b.text());
    assert_eq!(code_of(&via_b), "0X00050005");
}

/// The route and the dispatch give one verdict for every kind of user: the route's answer is the
/// answer of `alert_eval::target_may_be_notified` that the dispatch asks when the rule fires.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_the_route_and_the_dispatch_agree_on_every_kind_of_target() {
    let w = DbWorld::new().await;
    let users = [
        w.fx.owner.id,
        w.fx.cluster_admin.id,
        w.fx.manager.id,
        w.fx.viewer.id,
        w.grantee.id,
        w.fx.platform_admin.id,
        w.fx.outsider.id,
        w.fx.blocked.id,
        w.fx.deleted.id,
        Uuid::new_v4(),
    ];
    let (mut accepted, mut refused) = (0, 0);
    for user in users {
        let dispatch = crate::alert_eval::target_may_be_notified(&w.client, w.fx.cluster_id, user)
            .await
            .unwrap();
        let route = w
            .post(&rule_body(&[("targetUserId", json!(user.to_string()))]))
            .await;
        match route.status {
            StatusCode::CREATED => {
                assert!(dispatch, "{user}: the route accepts, the dispatch does not");
                accepted += 1;
            }
            StatusCode::BAD_REQUEST => {
                assert_eq!(code_of(&route), TARGET_REFUSAL);
                assert!(
                    !dispatch,
                    "{user}: the route refuses, the dispatch notifies"
                );
                refused += 1;
            }
            other => panic!("{user}: {other} {}", route.text()),
        }
    }
    assert!(accepted >= 6 && refused >= 2, "both verdicts are covered");
}
