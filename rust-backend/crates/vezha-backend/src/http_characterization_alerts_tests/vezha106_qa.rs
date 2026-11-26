//! VEZHA-106 QA: what the dev's matrix leaves open. Hostile and multibyte text in the detail,
//! a creator who has left the cluster (the VEZHA-121 access check runs BEFORE the audited
//! statement), the group delete whose detach statement is not audited, and a group update whose
//! keys are all `null`. Everything runs on the database tier through the real router.

use axum::http::StatusCode;

use super::{
    Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, run_sql, scalar,
    world_id,
};

const RULES: &str = "/api/clusters/{cluster_id}/alert-rules";
const GROUPS: &str = "/api/clusters/{cluster_id}/alert-rule-groups";
const FAVORITES: &str = "/api/clusters/{cluster_id}/process-favorites";

fn json_string(text: &str) -> String {
    serde_json::to_string(text).expect("a json string")
}

/// The whole write footprint over the whole database (rules, groups, grouped rules, favourites,
/// audit rows); a refused or failed call changes none of it.
async fn footprint(built: &super::Built) -> String {
    scalar(
        built,
        "SELECT (SELECT count(*) FROM alert_rules)::text || ' rules, ' \
         || (SELECT count(*) FROM alert_rule_groups)::text || ' groups, ' \
         || (SELECT count(*) FROM alert_rules WHERE group_id IS NOT NULL)::text || ' grouped, ' \
         || (SELECT count(*) FROM process_favorites)::text || ' favourites, ' \
         || (SELECT count(*) FROM audit_log)::text || ' audit'",
    )
    .await
}

/// The number of rules that point at `group`.
async fn grouped(built: &super::Built, group: &str) -> String {
    scalar(
        built,
        &format!("SELECT count(*)::text FROM alert_rules WHERE group_id = '{group}'"),
    )
    .await
}

/// The detail is cut by CHARACTERS (a multibyte name is never cut inside a character: `left()` of
/// the database counts characters, a byte cut would split or panic), quotes, backslashes, line
/// breaks and markup come back through the audit list as the exact text, and a NUL (which no
/// Postgres text can hold) fails the write whole.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn hostile_and_multibyte_names_are_cut_by_characters_and_escaped_in_the_row() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let names = [
        // 100 two-byte characters: 200 bytes, 64 characters
        "é".repeat(100),
        // 70 four-byte characters (astral plane): a byte cut at 64 would split one
        "😀".repeat(70),
        // quotes, a backslash, a line break, a tab, markup, a format string, SQL
        "q\"uote \\ back\nline\ttab </script><b>x</b> %s %1$s {} '); DROP TABLE audit_log;--"
            .to_string(),
        // a long hostile text: the cut falls inside an escape-worthy run
        "\"\\\n".repeat(60),
    ];
    for (index, name) in names.iter().enumerate() {
        let body = format!(
            r#"{{"clusterId":"{{cluster_id}}","name":{},"cooldownSeconds":60}}"#,
            json_string(name)
        );
        let created = call(&built, Some(Who::Owner), "POST", GROUPS, Some(&body)).await;
        assert_eq!(
            created.status,
            StatusCode::CREATED,
            "{index}: {}",
            created.text()
        );
        let id = created.json()["id"].as_str().unwrap().to_string();
        // the stored name is whole, the row's detail is its first 64 characters
        let expected: String = name.chars().take(64).collect();
        let same = scalar(
            &built,
            &format!(
                "SELECT (a.metadata->>'name' = left(g.name, 64) AND g.name <> '')::text \
                 FROM audit_log a JOIN alert_rule_groups g ON g.id = a.resource_id \
                 WHERE a.action = 'CreateAlertRuleGroup' AND a.resource_id = '{id}'"
            ),
        )
        .await;
        assert_eq!(same, "true", "{index}: the detail is left(name, 64)");
        let chars = scalar(
            &built,
            &format!(
                "SELECT char_length(metadata->>'name')::text FROM audit_log \
                 WHERE action = 'CreateAlertRuleGroup' AND resource_id = '{id}'"
            ),
        )
        .await;
        assert_eq!(
            chars,
            name.chars().count().min(64).to_string(),
            "{index}: cut by characters"
        );

        // through the audit list the text is the same one, as valid JSON
        let listed = call(
            &built,
            Some(Who::Owner),
            "GET",
            "/api/clusters/{cluster_id}/audit?pageSize=100",
            None,
        )
        .await;
        assert_eq!(listed.status, StatusCode::OK, "{}", listed.text());
        let item = listed.json()["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| {
                item["resourceId"] == id.as_str() && item["action"] == "CreateAlertRuleGroup"
            })
            .cloned()
            .unwrap_or_else(|| panic!("{index}: the row in {}", listed.text()));
        assert_eq!(item["metadata"]["name"], expected.as_str(), "{index}");

        // the same name on a favourite
        let favorite = format!(
            r#"{{"clusterId":"{{cluster_id}}","cmdlinePattern":"proc-{index}","displayName":{}}}"#,
            json_string(name)
        );
        let created = call(&built, Some(Who::Owner), "POST", FAVORITES, Some(&favorite)).await;
        assert_eq!(
            created.status,
            StatusCode::CREATED,
            "{index}: {}",
            created.text()
        );
        let fav_id = created.json()["id"].as_str().unwrap().to_string();
        let same = scalar(
            &built,
            &format!(
                "SELECT (a.metadata->>'name' = left(f.display_name, 64))::text \
                 FROM audit_log a JOIN process_favorites f ON f.id = a.resource_id \
                 WHERE a.action = 'CreateProcessFavorite' AND a.resource_id = '{fav_id}'"
            ),
        )
        .await;
        assert_eq!(same, "true", "{index}: the favourite's detail");
    }

    // a NUL cannot be stored: the write fails whole, with no group and no row
    let before = footprint(&built).await;
    let body = r#"{"clusterId":"{cluster_id}","name":"a\u0000b","cooldownSeconds":60}"#;
    let refused = call(&built, Some(Who::Owner), "POST", GROUPS, Some(body)).await;
    assert!(
        !refused.status.is_success(),
        "a NUL in a name: {} {}",
        refused.status,
        refused.text()
    );
    assert_eq!(footprint(&built).await, before, "a NUL leaves nothing");
}

/// A creator who has left the cluster no longer updates or deletes their own objects (VEZHA-121
/// runs before the statement): the call is refused and writes no audit row.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_creator_who_left_the_cluster_is_refused_and_leaves_no_row() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let outsider = world_id(&built, "outsider_user_id");
    let rule = world_id(&built, "rule_id");
    let group = world_id(&built, "owner_group_id");
    let favorite = world_id(&built, "favorite_id");
    // the outsider is the creator of the three objects but has no access to the cluster
    run_sql(
        &built,
        &format!(
            "UPDATE alert_rules SET user_id = '{outsider}' WHERE id = '{rule}'; \
             UPDATE alert_rule_groups SET user_id = '{outsider}' WHERE id = '{group}'; \
             UPDATE process_favorites SET user_id = '{outsider}' WHERE id = '{favorite}';"
        ),
    )
    .await;
    let before = footprint(&built).await;
    let calls = [
        (
            "PUT",
            format!("{RULES}/{rule}"),
            Some(r#"{"cooldownSeconds":900}"#),
        ),
        ("DELETE", format!("{RULES}/{rule}"), None),
        (
            "PUT",
            format!("{GROUPS}/{group}"),
            Some(r#"{"name":"mine"}"#),
        ),
        ("DELETE", format!("{GROUPS}/{group}"), None),
        ("DELETE", format!("{FAVORITES}/{favorite}"), None),
    ];
    for (method, path, body) in &calls {
        let response = call(&built, Some(Who::Outsider), method, path, *body).await;
        assert!(
            response.status == StatusCode::FORBIDDEN || response.status == StatusCode::NOT_FOUND,
            "{method} {path}: {} {}",
            response.status,
            response.text()
        );
        assert_eq!(
            footprint(&built).await,
            before,
            "{method} {path}: no row, no write"
        );
    }
}

/// The group delete is two statements: the detach of its rules (not audited: the rules are
/// changed by the group's own delete, whose row stands for both) and the audited delete. One row
/// for the delete and none for the detached rules; and when the audit insert of the second
/// statement fails, NOTHING changes: the group, its rules' attachment and the audit log stay as
/// they were (a retry completes the delete with one row).
///
/// FLIPPED by VEZHA-33 D1 (owner-approved, 2026-11-25): this test used to be named
/// `the_group_delete_audits_once_and_a_failed_audit_leaves_the_detach_behind` and pinned that the
/// rules stayed DETACHED after the failure (two autocommits). The two statements are now one
/// transaction (a defect fixed: all-or-nothing).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_group_delete_audits_once_and_a_failed_audit_rolls_the_detach_back() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let group_body = r#"{"clusterId":"{cluster_id}","name":"two rules","cooldownSeconds":60}"#;
    let created = call(&built, Some(Who::Owner), "POST", GROUPS, Some(group_body)).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let group = created.json()["id"].as_str().unwrap().to_string();
    for metric in ["cpu.total", "mem.used_pct"] {
        let body = format!(
            r#"{{"clusterId":"{{cluster_id}}","metricKey":"{metric}","comparator":"Above","warnEnabled":true,"warnThreshold":70,"critEnabled":false,"groupId":"{group}"}}"#
        );
        let made = call(&built, Some(Who::Owner), "POST", RULES, Some(&body)).await;
        assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
    }
    assert_eq!(grouped(&built, &group).await, "2");
    let rows_before = scalar(&built, "SELECT count(*)::text FROM audit_log").await;

    // the audit insert fails: 500, the group stays, its rules stay attached, no row
    run_sql(
        &built,
        "CREATE FUNCTION vezha106qa_fail() RETURNS trigger LANGUAGE plpgsql AS \
         $f$ BEGIN RAISE EXCEPTION 'planted failure'; END $f$; \
         CREATE TRIGGER vezha106qa_fail_audit BEFORE INSERT ON audit_log \
         FOR EACH ROW EXECUTE FUNCTION vezha106qa_fail();",
    )
    .await;
    let failed = call(
        &built,
        Some(Who::Owner),
        "DELETE",
        &format!("{GROUPS}/{group}"),
        None,
    )
    .await;
    assert_eq!(
        failed.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        failed.text()
    );
    assert_eq!(
        scalar(
            &built,
            &format!("SELECT count(*)::text FROM alert_rule_groups WHERE id = '{group}'")
        )
        .await,
        "1",
        "the group stays"
    );
    assert_eq!(
        grouped(&built, &group).await,
        "2",
        "the detach of the first statement is rolled back with the failed delete"
    );
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM audit_log").await,
        rows_before,
        "no row"
    );
    run_sql(&built, "DROP TRIGGER vezha106qa_fail_audit ON audit_log").await;

    // the retry deletes the group with exactly one row, and none for the rules
    let retried = call(
        &built,
        Some(Who::Owner),
        "DELETE",
        &format!("{GROUPS}/{group}"),
        None,
    )
    .await;
    assert_eq!(retried.status, StatusCode::NO_CONTENT, "{}", retried.text());
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM audit_log WHERE action = 'DeleteAlertRuleGroup'"
        )
        .await,
        "1"
    );
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM audit_log").await,
        (rows_before.parse::<u32>().unwrap() + 1).to_string(),
        "one row for the delete, none for the detached rules"
    );
}

/// A group update whose keys are all `null` (the same as no key) changes nothing and writes no row.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_update_with_only_null_keys_writes_no_row() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let group = world_id(&built, "owner_group_id");
    let before = footprint(&built).await;
    for body in [
        r#"{"name":null}"#,
        r#"{"cooldownSeconds":null}"#,
        r#"{"name":null,"cooldownSeconds":null}"#,
        r#"{"unknownKey":"x"}"#,
    ] {
        let response = call(
            &built,
            Some(Who::Owner),
            "PUT",
            &format!("{GROUPS}/{group}"),
            Some(body),
        )
        .await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{body}: {}",
            response.text()
        );
        assert_eq!(footprint(&built).await, before, "{body}: no row");
    }
}

/// Parallel creates of one favourite pattern: the unique index and `ON CONFLICT DO NOTHING` let
/// exactly one insert through, and the audit row (read from that insert's `RETURNING`) exists
/// exactly once; the callers that lost answer 409 and write nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn parallel_creates_of_one_favourite_leave_one_row() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let body =
        r#"{"clusterId":"{cluster_id}","cmdlinePattern":"parallel-proc","displayName":"parallel"}"#;
    let calls: Vec<_> = (0..8)
        .map(|_| call(&built, Some(Who::Owner), "POST", FAVORITES, Some(body)))
        .collect();
    let answers = futures_util::future::join_all(calls).await;
    let created = answers
        .iter()
        .filter(|a| a.status == StatusCode::CREATED)
        .count();
    let conflicts = answers
        .iter()
        .filter(|a| a.status == StatusCode::CONFLICT)
        .count();
    assert_eq!(created, 1, "exactly one create wins");
    assert_eq!(conflicts, 7, "the others are duplicates");
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM audit_log WHERE action = 'CreateProcessFavorite'"
        )
        .await,
        "1",
        "one row for one insert"
    );
}
