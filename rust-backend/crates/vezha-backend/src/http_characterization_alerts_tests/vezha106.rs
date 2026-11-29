//! VEZHA-106: every SUCCESSFUL write of an alert rule, a rule group or a process favourite leaves
//! exactly ONE `audit_log` row (action, the object's stored cluster, the actor, the target id, a
//! short bounded detail), written by the same statement as the write; a refused, unknown, invalid,
//! duplicate or failed write leaves none. Before the change only the acknowledge wrote a row
//! (`audit_log` 3 -> 3 on every route of this file).
//!
//! The world is the alerts suite's: cluster A with its owner, Admin, Manager and Viewer, the
//! outsider, cluster B with its own objects. Everything runs on the database tier through the real
//! router and the real SQL.

use axum::http::StatusCode;

use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of,
    run_sql, scalar, world_id,
};

const RULES: &str = "/api/clusters/{cluster_id}/alert-rules";
const GROUPS: &str = "/api/clusters/{cluster_id}/alert-rule-groups";
const FAVORITES: &str = "/api/clusters/{cluster_id}/process-favorites";
const UNKNOWN: &str = "00000000-0000-0000-0000-000000000000";

const RULE_BODY: &str = r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","dimensionFilterJson":"{\"core\":\"all\"}","comparator":"Above","warnEnabled":true,"warnThreshold":70,"critEnabled":true,"critThreshold":90,"cooldownSeconds":600,"channelsJson":"[\"email-secret-channel\"]"}"#;
const RULE_UPDATE_BODY: &str = r#"{"warnThreshold":65,"cooldownSeconds":900}"#;
const GROUP_BODY: &str = r#"{"clusterId":"{cluster_id}","name":"disk and load","cooldownSeconds":120,"channelsJson":"[\"email-secret-channel\"]"}"#;
const GROUP_UPDATE_BODY: &str = r#"{"name":"renamed group","cooldownSeconds":45}"#;
const FAVORITE_BODY: &str = r#"{"clusterId":"{cluster_id}","cmdlinePattern":"redis-server --requirepass hunter2","displayName":"redis"}"#;

/// The expected rows of the audit trail, as `action|resource type|cluster|actor|target|detail`.
async fn rows_of(built: &Built, action: &str) -> Vec<String> {
    let count = scalar(
        built,
        &format!("SELECT count(*)::text FROM audit_log WHERE action = '{action}'"),
    )
    .await;
    let mut rows = Vec::new();
    for index in 0..count.parse::<usize>().expect("a count") {
        rows.push(
            scalar(
                built,
                &format!(
                    "SELECT concat_ws('|', action, resource_type, cluster_id, actor_id, \
                            coalesce(resource_id::text, '-'), coalesce(metadata::text, '-'), \
                            coalesce(ip, '-')) \
                     FROM audit_log WHERE action = '{action}' \
                     ORDER BY created_at, id OFFSET {index} LIMIT 1"
                ),
            )
            .await,
        );
    }
    rows
}

async fn total_rows(built: &Built) -> String {
    scalar(built, "SELECT count(*)::text FROM audit_log").await
}

/// The whole write footprint of the three kinds of object, over the WHOLE database: a refused or
/// failed call changes none of it.
async fn footprint(built: &Built) -> String {
    scalar(
        built,
        "SELECT (SELECT count(*) FROM alert_rules)::text || ' rules ' \
         || (SELECT coalesce(sum(warn_threshold + cooldown_seconds), 0) FROM alert_rules)::text || ' sum, ' \
         || (SELECT count(*) FROM alert_rule_groups)::text || ' groups ' \
         || (SELECT coalesce(string_agg(name || cooldown_seconds::text, ',' ORDER BY id), '-') FROM alert_rule_groups) || ', ' \
         || (SELECT count(*) FROM alert_rules WHERE group_id IS NOT NULL)::text || ' grouped rules, ' \
         || (SELECT count(*) FROM process_favorites)::text || ' favourites, ' \
         || (SELECT count(*) FROM audit_log)::text || ' audit'",
    )
    .await
}

fn id_of(response: &crate::http_harness::HttpResponse) -> String {
    response.json()["id"]
        .as_str()
        .unwrap_or_else(|| panic!("an id in {}", response.text()))
        .to_string()
}

/// One successful write by `who`: the answer is `expected`, and the audit table gained exactly
/// the one row `(action, resource type)` of the object `id`, under `cluster` and `actor`.
#[allow(clippy::too_many_arguments)]
async fn expect_one_row(
    built: &Built,
    who: Who,
    method: &str,
    path: &str,
    body: Option<&str>,
    expected: StatusCode,
    action: &str,
    resource_type: &str,
    cluster: &str,
    actor: &str,
    detail: &str,
) -> String {
    let before = total_rows(built).await;
    let response = call(built, Some(who), method, path, body).await;
    assert_eq!(
        response.status,
        expected,
        "{method} {path}: {}",
        response.text()
    );
    let after = total_rows(built).await;
    assert_eq!(
        after.parse::<u32>().unwrap(),
        before.parse::<u32>().unwrap() + 1,
        "{action}: exactly one row ({before} -> {after})"
    );
    let id = if expected == StatusCode::NO_CONTENT {
        path.rsplit('/').next().unwrap().to_string()
    } else {
        id_of(&response)
    };
    let rows = rows_of(built, action).await;
    let row = rows
        .iter()
        .find(|row| row.contains(&format!("|{id}|")))
        .unwrap_or_else(|| panic!("{action} row of {id} in {rows:?}"));
    let parts: Vec<&str> = row.split('|').collect();
    assert_eq!(parts[0], action, "{row}");
    assert_eq!(parts[1], resource_type, "{row}");
    assert_eq!(parts[2], cluster, "{action}: the object's cluster: {row}");
    assert_eq!(parts[3], actor, "{action}: the actor: {row}");
    assert_eq!(parts[4], id, "{action}: the target: {row}");
    assert_eq!(parts[5], detail, "{action}: the detail: {row}");

    id
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_successful_write_of_a_rule_a_group_and_a_favourite_writes_one_audit_row() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    assert_eq!(total_rows(&built).await, "3", "the fixture's three rows");
    let cluster = world_id(&built, "cluster_id");
    let owner = world_id(&built, "owner_user_id");

    // rule: create, update, delete
    let rule = expect_one_row(
        &built,
        Who::Owner,
        "POST",
        RULES,
        Some(RULE_BODY),
        StatusCode::CREATED,
        "CreateAlertRule",
        "AlertRule",
        &cluster,
        &owner,
        r#"{"metric": "cpu.total"}"#,
    )
    .await;
    let rule_path = format!("{RULES}/{rule}");
    expect_one_row(
        &built,
        Who::Owner,
        "PUT",
        &rule_path,
        Some(RULE_UPDATE_BODY),
        StatusCode::OK,
        "UpdateAlertRule",
        "AlertRule",
        &cluster,
        &owner,
        r#"{"metric": "cpu.total"}"#,
    )
    .await;
    expect_one_row(
        &built,
        Who::Owner,
        "DELETE",
        &rule_path,
        None,
        StatusCode::NO_CONTENT,
        "DeleteAlertRule",
        "AlertRule",
        &cluster,
        &owner,
        r#"{"metric": "cpu.total"}"#,
    )
    .await;

    // group: create, update, delete
    let group = expect_one_row(
        &built,
        Who::Owner,
        "POST",
        GROUPS,
        Some(GROUP_BODY),
        StatusCode::CREATED,
        "CreateAlertRuleGroup",
        "AlertRuleGroup",
        &cluster,
        &owner,
        r#"{"name": "disk and load"}"#,
    )
    .await;
    let group_path = format!("{GROUPS}/{group}");
    expect_one_row(
        &built,
        Who::Owner,
        "PUT",
        &group_path,
        Some(GROUP_UPDATE_BODY),
        StatusCode::OK,
        "UpdateAlertRuleGroup",
        "AlertRuleGroup",
        &cluster,
        &owner,
        r#"{"name": "renamed group"}"#,
    )
    .await;
    expect_one_row(
        &built,
        Who::Owner,
        "DELETE",
        &group_path,
        None,
        StatusCode::NO_CONTENT,
        "DeleteAlertRuleGroup",
        "AlertRuleGroup",
        &cluster,
        &owner,
        r#"{"name": "renamed group"}"#,
    )
    .await;

    // favourite: create, delete
    let favorite = expect_one_row(
        &built,
        Who::Owner,
        "POST",
        FAVORITES,
        Some(FAVORITE_BODY),
        StatusCode::CREATED,
        "CreateProcessFavorite",
        "ProcessFavorite",
        &cluster,
        &owner,
        r#"{"name": "redis"}"#,
    )
    .await;
    expect_one_row(
        &built,
        Who::Owner,
        "DELETE",
        &format!("{FAVORITES}/{favorite}"),
        None,
        StatusCode::NO_CONTENT,
        "DeleteProcessFavorite",
        "ProcessFavorite",
        &cluster,
        &owner,
        r#"{"name": "redis"}"#,
    )
    .await;
    assert_eq!(total_rows(&built).await, "11", "3 + the eight writes");

    // no secret travels in any row: not the channel config, not the command line, no threshold
    let leaked = scalar(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE metadata::text ~* \
         '(secret|hunter2|requirepass|email|threshold|65|600)'",
    )
    .await;
    assert_eq!(leaked, "0", "no body content in the rows");
}

/// The actor and the cluster are the stored ones: a platform admin writing through the path of
/// cluster B leaves the rows of cluster B under the platform admin; a Manager editing their own
/// rule leaves the Manager's id; the detail of a long name is cut to 64 characters.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_row_carries_the_cluster_of_the_object_the_actor_and_a_bounded_detail() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let cluster_a = world_id(&built, "cluster_id");
    let cluster_b = world_id(&built, "other_cluster_id");
    let admin = world_id(&built, "platform_admin_user_id");
    let manager = world_id(&built, "manager_user_id");

    // a platform admin acts in cluster B on the objects of cluster B
    let foreign_rule = world_id(&built, "foreign_rule_id");
    expect_one_row(
        &built,
        Who::Admin,
        "PUT",
        &format!("/api/clusters/{{other_cluster_id}}/alert-rules/{foreign_rule}"),
        Some(RULE_UPDATE_BODY),
        StatusCode::OK,
        "UpdateAlertRule",
        "AlertRule",
        &cluster_b,
        &admin,
        r#"{"metric": "cpu.total"}"#,
    )
    .await;
    let foreign_group = world_id(&built, "foreign_group_id");
    expect_one_row(
        &built,
        Who::Admin,
        "DELETE",
        &format!("/api/clusters/{{other_cluster_id}}/alert-rule-groups/{foreign_group}"),
        None,
        StatusCode::NO_CONTENT,
        "DeleteAlertRuleGroup",
        "AlertRuleGroup",
        &cluster_b,
        &admin,
        r#"{"name": "foreign group"}"#,
    )
    .await;
    let foreign_favorite = world_id(&built, "foreign_favorite_id");
    expect_one_row(
        &built,
        Who::Admin,
        "DELETE",
        &format!("/api/clusters/{{other_cluster_id}}/process-favorites/{foreign_favorite}"),
        None,
        StatusCode::NO_CONTENT,
        "DeleteProcessFavorite",
        "ProcessFavorite",
        &cluster_b,
        &admin,
        r#"{"name": "redis"}"#,
    )
    .await;

    // the Manager edits and deletes their own rule of cluster A
    let manager_rule = world_id(&built, "manager_rule_id");
    expect_one_row(
        &built,
        Who::Manager,
        "PUT",
        &format!("{RULES}/{manager_rule}"),
        Some(RULE_UPDATE_BODY),
        StatusCode::OK,
        "UpdateAlertRule",
        "AlertRule",
        &cluster_a,
        &manager,
        r#"{"metric": "mem.used_pct"}"#,
    )
    .await;

    // a long group name is cut in the row, whole in the group
    let long_name = "n".repeat(200);
    let body =
        format!(r#"{{"clusterId":"{{cluster_id}}","name":"{long_name}","cooldownSeconds":60}}"#);
    let before = total_rows(&built).await;
    let created = call(&built, Some(Who::Manager), "POST", GROUPS, Some(&body)).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    assert_eq!(created.json()["name"].as_str().unwrap().len(), 200);
    assert_eq!(
        total_rows(&built).await.parse::<u32>().unwrap(),
        before.parse::<u32>().unwrap() + 1
    );
    let cut = scalar(
        &built,
        "SELECT length(metadata->>'name')::text FROM audit_log WHERE action = 'CreateAlertRuleGroup'",
    )
    .await;
    assert_eq!(cut, "64");
}

/// Refused, unknown, invalid, duplicate and foreign-cluster writes leave no row and change nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_refused_unknown_invalid_or_duplicate_write_leaves_no_audit_row() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let before = footprint(&built).await;
    assert!(before.ends_with(" 3 audit"), "{before}");

    let rule = world_id(&built, "rule_id");
    let viewer_rule = world_id(&built, "viewer_rule_id");
    let group = world_id(&built, "group_id");
    let favorite = world_id(&built, "favorite_id");
    let viewer_favorite = world_id(&built, "viewer_favorite_id");
    let foreign_rule = world_id(&built, "foreign_rule_id");
    let foreign_group = world_id(&built, "foreign_group_id");
    let foreign_favorite = world_id(&built, "foreign_favorite_id");
    let bad_rule = r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","comparator":"Sideways","warnEnabled":true,"warnThreshold":70,"critEnabled":false}"#;
    let foreign_group_rule = r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":70,"critEnabled":false,"groupId":"{foreign_group_id}"}"#;

    // (label, caller, method, path, body, the expected status)
    type Refused<'a> = (
        &'a str,
        Option<Who>,
        &'a str,
        String,
        Option<&'a str>,
        StatusCode,
    );
    let refused: Vec<Refused> = vec![
        (
            "anonymous POST rule",
            None,
            "POST",
            RULES.into(),
            Some(RULE_BODY),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "outsider POST rule",
            Some(Who::Outsider),
            "POST",
            RULES.into(),
            Some(RULE_BODY),
            StatusCode::FORBIDDEN,
        ),
        (
            "outsider POST group",
            Some(Who::Outsider),
            "POST",
            GROUPS.into(),
            Some(GROUP_BODY),
            StatusCode::FORBIDDEN,
        ),
        (
            "outsider POST favourite",
            Some(Who::Outsider),
            "POST",
            FAVORITES.into(),
            Some(FAVORITE_BODY),
            StatusCode::FORBIDDEN,
        ),
        (
            "unknown cluster POST rule",
            Some(Who::Owner),
            "POST",
            format!("/api/clusters/{UNKNOWN}/alert-rules"),
            Some(RULE_BODY),
            StatusCode::NOT_FOUND,
        ),
        (
            "unknown cluster POST group",
            Some(Who::Owner),
            "POST",
            format!("/api/clusters/{UNKNOWN}/alert-rule-groups"),
            Some(GROUP_BODY),
            StatusCode::NOT_FOUND,
        ),
        (
            "unknown cluster POST favourite",
            Some(Who::Owner),
            "POST",
            format!("/api/clusters/{UNKNOWN}/process-favorites"),
            Some(FAVORITE_BODY),
            StatusCode::NOT_FOUND,
        ),
        (
            "invalid comparator POST rule",
            Some(Who::Owner),
            "POST",
            RULES.into(),
            Some(bad_rule),
            StatusCode::BAD_REQUEST,
        ),
        (
            "group of another cluster POST rule",
            Some(Who::Owner),
            "POST",
            RULES.into(),
            Some(foreign_group_rule),
            StatusCode::BAD_REQUEST,
        ),
        (
            "invalid comparator PUT rule",
            Some(Who::Owner),
            "PUT",
            format!("{RULES}/{rule}"),
            Some(r#"{"comparator":"Sideways"}"#),
            StatusCode::BAD_REQUEST,
        ),
        (
            "another user's rule PUT",
            Some(Who::Manager),
            "PUT",
            format!("{RULES}/{rule}"),
            Some(RULE_UPDATE_BODY),
            StatusCode::FORBIDDEN,
        ),
        (
            "another user's rule DELETE",
            Some(Who::Manager),
            "DELETE",
            format!("{RULES}/{viewer_rule}"),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "unknown rule PUT",
            Some(Who::Owner),
            "PUT",
            format!("{RULES}/{UNKNOWN}"),
            Some(RULE_UPDATE_BODY),
            StatusCode::NOT_FOUND,
        ),
        (
            "unknown rule DELETE",
            Some(Who::Owner),
            "DELETE",
            format!("{RULES}/{UNKNOWN}"),
            None,
            StatusCode::NOT_FOUND,
        ),
        (
            "rule of cluster B through the path of A PUT",
            Some(Who::Owner),
            "PUT",
            format!("{RULES}/{foreign_rule}"),
            Some(RULE_UPDATE_BODY),
            StatusCode::NOT_FOUND,
        ),
        (
            "rule of cluster B through the path of A DELETE",
            Some(Who::Admin),
            "DELETE",
            format!("{RULES}/{foreign_rule}"),
            None,
            StatusCode::NOT_FOUND,
        ),
        (
            "group of the Manager PUT by a Viewer who is not its creator (VEZHA-125)",
            Some(Who::Viewer),
            "PUT",
            format!("{GROUPS}/{group}"),
            Some(GROUP_UPDATE_BODY),
            StatusCode::FORBIDDEN,
        ),
        (
            "group of the Manager DELETE by a Viewer who is not its creator (VEZHA-125)",
            Some(Who::Viewer),
            "DELETE",
            format!("{GROUPS}/{group}"),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "unknown group PUT",
            Some(Who::Owner),
            "PUT",
            format!("{GROUPS}/{UNKNOWN}"),
            Some(GROUP_UPDATE_BODY),
            StatusCode::NOT_FOUND,
        ),
        (
            "unknown group DELETE",
            Some(Who::Owner),
            "DELETE",
            format!("{GROUPS}/{UNKNOWN}"),
            None,
            StatusCode::NOT_FOUND,
        ),
        (
            "group of cluster B through the path of A PUT",
            Some(Who::Owner),
            "PUT",
            format!("{GROUPS}/{foreign_group}"),
            Some(GROUP_UPDATE_BODY),
            StatusCode::NOT_FOUND,
        ),
        (
            "group of cluster B through the path of A DELETE",
            Some(Who::Admin),
            "DELETE",
            format!("{GROUPS}/{foreign_group}"),
            None,
            StatusCode::NOT_FOUND,
        ),
        (
            "favourite of another member DELETE by the Manager",
            Some(Who::Manager),
            "DELETE",
            format!("{FAVORITES}/{viewer_favorite}"),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "unknown favourite DELETE",
            Some(Who::Owner),
            "DELETE",
            format!("{FAVORITES}/{UNKNOWN}"),
            None,
            StatusCode::NOT_FOUND,
        ),
        (
            "favourite of cluster B through the path of A DELETE",
            Some(Who::Owner),
            "DELETE",
            format!("{FAVORITES}/{foreign_favorite}"),
            None,
            StatusCode::NOT_FOUND,
        ),
    ];
    for (label, who, method, path, body, expected) in &refused {
        let response = call(&built, *who, method, path, *body).await;
        assert_eq!(response.status, *expected, "{label}: {}", response.text());
        assert_eq!(
            footprint(&built).await,
            before,
            "{label}: a refused call changes nothing and writes no audit row"
        );
    }
    // the favourite the Owner made is the same pattern again: a conflict, no row
    let created = call(
        &built,
        Some(Who::Owner),
        "POST",
        FAVORITES,
        Some(FAVORITE_BODY),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let after_create = footprint(&built).await;
    let duplicate = call(
        &built,
        Some(Who::Owner),
        "POST",
        FAVORITES,
        Some(FAVORITE_BODY),
    )
    .await;
    assert_eq!(
        duplicate.status,
        StatusCode::CONFLICT,
        "{}",
        duplicate.text()
    );
    assert_eq!(code_of(&duplicate).as_deref(), Some("0x000F0006"));
    assert_eq!(
        footprint(&built).await,
        after_create,
        "a duplicate writes no row"
    );
    let _ = favorite;
}

/// A call that changes nothing (an update with no field) writes no row either.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_update_that_changes_nothing_writes_no_audit_row() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let rule = world_id(&built, "rule_id");
    let group = world_id(&built, "owner_group_id");
    let before = footprint(&built).await;
    for (path, body) in [
        (format!("{RULES}/{rule}"), "{}"),
        (format!("{GROUPS}/{group}"), "{}"),
    ] {
        let response = call(&built, Some(Who::Owner), "PUT", &path, Some(body)).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{path}: {}",
            response.text()
        );
        assert_eq!(footprint(&built).await, before, "{path}");
    }
}

/// A write that FAILS leaves no row, and an audit row that fails fails the write: nothing is
/// written by either (the policy of the acknowledge, VEZHA-124: the audit row and the write are
/// one statement). With the trigger gone the same calls succeed.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failed_write_leaves_no_row_and_a_failed_audit_row_fails_the_write() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let rule = world_id(&built, "rule_id");
    let group = world_id(&built, "owner_group_id");
    let favorite = world_id(&built, "favorite_id");
    let before = footprint(&built).await;
    let calls: Vec<(&str, String, Option<&str>)> = vec![
        ("POST", RULES.into(), Some(RULE_BODY)),
        ("PUT", format!("{RULES}/{rule}"), Some(RULE_UPDATE_BODY)),
        ("DELETE", format!("{RULES}/{rule}"), None),
        ("POST", GROUPS.into(), Some(GROUP_BODY)),
        ("PUT", format!("{GROUPS}/{group}"), Some(GROUP_UPDATE_BODY)),
        ("DELETE", format!("{GROUPS}/{group}"), None),
        ("POST", FAVORITES.into(), Some(FAVORITE_BODY)),
        ("DELETE", format!("{FAVORITES}/{favorite}"), None),
    ];

    // (a) the audit insert fails: every write answers 500 and writes nothing
    run_sql(
        &built,
        "CREATE FUNCTION vezha106_fail() RETURNS trigger LANGUAGE plpgsql AS \
         $f$ BEGIN RAISE EXCEPTION 'planted failure'; END $f$; \
         CREATE TRIGGER vezha106_fail_audit BEFORE INSERT ON audit_log \
         FOR EACH ROW EXECUTE FUNCTION vezha106_fail();",
    )
    .await;
    for (method, path, body) in &calls {
        let response = call(&built, Some(Who::Owner), method, path, *body).await;
        assert_eq!(
            response.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{method} {path}: {}",
            response.text()
        );
        assert!(!response.text().contains("planted"), "{}", response.text());
        assert_eq!(
            footprint(&built).await,
            before,
            "{method} {path}: nothing written"
        );
    }
    run_sql(&built, "DROP TRIGGER vezha106_fail_audit ON audit_log").await;

    // (b) the write itself fails: 500 and no audit row
    run_sql(
        &built,
        "CREATE TRIGGER vezha106_fail_rules BEFORE INSERT OR UPDATE OR DELETE ON alert_rules \
         FOR EACH ROW EXECUTE FUNCTION vezha106_fail(); \
         CREATE TRIGGER vezha106_fail_groups BEFORE INSERT OR UPDATE OR DELETE ON alert_rule_groups \
         FOR EACH ROW EXECUTE FUNCTION vezha106_fail(); \
         CREATE TRIGGER vezha106_fail_favorites BEFORE INSERT OR DELETE ON process_favorites \
         FOR EACH ROW EXECUTE FUNCTION vezha106_fail();",
    )
    .await;
    for (method, path, body) in &calls {
        let response = call(&built, Some(Who::Owner), method, path, *body).await;
        // the group delete detaches its rules first, which the rule trigger also refuses
        assert_eq!(
            response.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{method} {path}: {}",
            response.text()
        );
        assert_eq!(footprint(&built).await, before, "{method} {path}: no row");
    }
    run_sql(
        &built,
        "DROP TRIGGER vezha106_fail_rules ON alert_rules; \
         DROP TRIGGER vezha106_fail_groups ON alert_rule_groups; \
         DROP TRIGGER vezha106_fail_favorites ON process_favorites;",
    )
    .await;

    // (c) with nothing planted the same eight calls write eight rows (the delete of the rule
    // first, so the group's own detach has nothing left to change)
    for (method, path, body) in &calls {
        let response = call(&built, Some(Who::Owner), method, path, *body).await;
        assert!(
            response.status.is_success(),
            "{method} {path}: {}",
            response.text()
        );
    }
    assert_eq!(total_rows(&built).await, "11");
}

/// Two parallel deletes of one object: one row (the statement that finds nothing writes nothing).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn parallel_deletes_of_one_object_leave_one_row() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let rule = world_id(&built, "rule_id");
    let favorite = world_id(&built, "favorite_id");
    for (path, action) in [
        (format!("{RULES}/{rule}"), "DeleteAlertRule"),
        (format!("{FAVORITES}/{favorite}"), "DeleteProcessFavorite"),
    ] {
        let calls: Vec<_> = (0..6)
            .map(|_| call(&built, Some(Who::Owner), "DELETE", &path, None))
            .collect();
        let answers = futures_util::future::join_all(calls).await;
        let deleted = answers
            .iter()
            .filter(|a| a.status == StatusCode::NO_CONTENT)
            .count();
        assert!(deleted >= 1, "{path}");
        assert_eq!(
            rows_of(&built, action).await.len(),
            1,
            "{action}: one row for one delete"
        );
    }
}

/// The audit list shows the new actions next to the old rows (the fixture's, readable as
/// before), newest first, with the detail as the row's metadata.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_audit_list_shows_the_new_actions_and_keeps_the_old_rows_readable() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let rule = id_of(&call(&built, Some(Who::Owner), "POST", RULES, Some(RULE_BODY)).await);
    let group = id_of(&call(&built, Some(Who::Owner), "POST", GROUPS, Some(GROUP_BODY)).await);
    let favorite = id_of(
        &call(
            &built,
            Some(Who::Owner),
            "POST",
            FAVORITES,
            Some(FAVORITE_BODY),
        )
        .await,
    );
    let deleted = call(
        &built,
        Some(Who::Owner),
        "DELETE",
        &format!("{RULES}/{rule}"),
        None,
    )
    .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);

    let listed = call(
        &built,
        Some(Who::Owner),
        "GET",
        "/api/clusters/{cluster_id}/audit?pageSize=100",
        None,
    )
    .await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text());
    let body = listed.json();
    assert_eq!(
        body["total"], 6,
        "the fixture's two rows of cluster A + three creates + one delete"
    );
    let items = body["items"].as_array().unwrap();
    let find = |action: &str, id: &str| {
        items
            .iter()
            .find(|item| item["action"] == action && item["resourceId"] == id)
            .unwrap_or_else(|| panic!("{action} {id} in {}", listed.text()))
    };
    let created_rule = find("CreateAlertRule", &rule);
    assert_eq!(created_rule["resourceType"], "AlertRule");
    assert_eq!(created_rule["metadata"]["metric"], "cpu.total");
    assert_eq!(created_rule["actorId"], "owner@vezha.test");
    find("DeleteAlertRule", &rule);
    assert_eq!(
        find("CreateAlertRuleGroup", &group)["metadata"]["name"],
        "disk and load"
    );
    assert_eq!(
        find("CreateProcessFavorite", &favorite)["metadata"]["name"],
        "redis"
    );
    // the old rows: the fixture's own CreateAlertRule (no target, its own metadata) and the
    // acknowledge
    assert!(items.iter().any(|item| item["action"] == "CreateAlertRule"
        && item["resourceId"].is_null()
        && item["metadata"]["rule"] == "cpu"));
    assert!(
        items
            .iter()
            .any(|item| item["action"] == "AcknowledgeIncident")
    );
}

/// Source guard (plain tier), VEZHA-35 PG1: the process favourite routes keep no SQL. They call the port (create and delete write
/// the audit row inside the repository, not by a second call from the handler), run no statement of their own and name no
/// database driver type except the in-tree client the access gates still read through.
#[test]
fn the_favourite_routes_call_the_port_and_hold_no_sql() {
    let source = crate::source_corpus::MAIN;
    for (handler, call) in [
        ("async fn list_process_favorites(", ".list(cluster_id)"),
        ("async fn create_process_favorite(", ".create(new, "),
        ("async fn delete_process_favorite(", ".delete(favorite_id, "),
    ] {
        let start = source.find(handler).unwrap_or_else(|| panic!("{handler}"));
        let body = &source[start..];
        let body = &body[..body.find("\n}\n").unwrap()];
        assert!(
            body.contains(call),
            "{handler}: the repository call `{call}`"
        );
        for forbidden in [
            "INSERT INTO",
            "SELECT ",
            "DELETE FROM",
            "UPDATE ",
            "audit_log",
            "write_audit_log",
            ".query(",
            ".query_one(",
            ".query_opt(",
            ".execute(",
            "_SQL",
        ] {
            assert!(!body.contains(forbidden), "{handler}: `{forbidden}`");
        }
    }
    // and the file as a whole holds no SQL text at all
    let file = include_str!("../http/favorites.rs");
    for forbidden in [
        "INSERT INTO",
        "SELECT ",
        "DELETE FROM",
        "process_favorites (",
        "FROM clusters",
        "_SQL",
    ] {
        assert!(
            !file.contains(forbidden),
            "http/favorites.rs: `{forbidden}`"
        );
    }
}

/// Source guard (plain tier): the six statements each write their audit row from the write's
/// own RETURNING, the handlers run no second write for the audit, and the answer of the
/// favourite create is the statement's count.
#[test]
fn the_eight_write_statements_are_one_statement_with_their_audit_row() {
    let update = crate::alert_rule_update_sql("metric_key = $2", 3, 4);
    // VEZHA-35 PG1: the favourite create and delete (the other two of the eight) are `ProcessFavorites` port calls now: the
    // repository writes the row and its audit row in ONE TRANSACTION (diesel has no data-modifying CTE), which the guard below
    // this one pins at the source (`the_favourite_routes_call_the_port_and_hold_no_sql`) and the adapter's tests at the
    // database (`a_write_and_its_audit_row_are_both_or_neither`)
    let statements: [(&str, &str, &str, &str); 6] = [
        (
            crate::CREATE_ALERT_RULE_SQL,
            "CreateAlertRule",
            "AlertRule",
            "FROM ins",
        ),
        (update.as_str(), "UpdateAlertRule", "AlertRule", "FROM upd"),
        (
            crate::DELETE_ALERT_RULE_SQL,
            "DeleteAlertRule",
            "AlertRule",
            "FROM del",
        ),
        (
            crate::CREATE_ALERT_RULE_GROUP_SQL,
            "CreateAlertRuleGroup",
            "AlertRuleGroup",
            "FROM ins",
        ),
        (
            crate::UPDATE_ALERT_RULE_GROUP_SQL,
            "UpdateAlertRuleGroup",
            "AlertRuleGroup",
            "FROM upd",
        ),
        (
            crate::DELETE_ALERT_RULE_GROUP_SQL,
            "DeleteAlertRuleGroup",
            "AlertRuleGroup",
            "FROM del",
        ),
    ];
    for (sql, action, resource, source) in statements {
        assert!(sql.starts_with("WITH "), "{action}: {sql}");
        assert!(!sql.contains(';'), "{action}: one statement only");
        assert!(!sql.to_uppercase().contains("BEGIN"), "{action}");
        assert_eq!(sql.matches("INSERT INTO audit_log").count(), 1, "{action}");
        assert_eq!(sql.matches(&format!("'{action}'")).count(), 1, "{action}");
        assert_eq!(sql.matches(&format!("'{resource}'")).count(), 1, "{action}");
        assert!(
            sql.contains(source),
            "{action}: the row reads from the write: {sql}"
        );
        assert!(sql.contains("left("), "{action}: a bounded detail");
        for secret in [
            "channels_json,",
            "cmdline_pattern,",
            "left(ins.channels",
            "dimension_filter",
        ] {
            // the audit CTE only (the update of a group answers its own row after it)
            let audit = &sql[sql.find("INSERT INTO audit_log").unwrap()..];
            let audit = &audit[..audit.find("RETURNING id").unwrap()];
            assert!(!audit.contains(secret), "{action}: {secret}");
        }
    }
    let source = crate::source_corpus::MAIN;
    for handler in [
        "async fn create_alert_rule(",
        "async fn update_alert_rule(",
        "async fn delete_alert_rule(",
        "async fn create_alert_rule_group(",
        "async fn update_alert_rule_group(",
        "async fn delete_alert_rule_group(",
    ] {
        let start = source.find(handler).unwrap_or_else(|| panic!("{handler}"));
        let body = &source[start..];
        let body = &body[..body.find("\n}\n").unwrap()];
        assert!(
            body.contains("_SQL,") || body.contains("alert_rule_update_sql("),
            "{handler}: the statement with the audit row"
        );
        assert!(
            !body.contains("write_audit_log"),
            "{handler}: no second statement for the row"
        );
        assert!(!body.contains("INSERT INTO audit_log"), "{handler}");
    }
}
