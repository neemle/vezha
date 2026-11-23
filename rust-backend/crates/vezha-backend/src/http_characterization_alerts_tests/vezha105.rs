//! VEZHA-105: a cluster Viewer is read-only for alert rules, rule groups and process favorites.
//!
//! POST alert-rules, POST alert-rule-groups and POST process-favorites need the cluster role
//! Manager or higher (Manager, Admin, Owner) or a platform admin. A Viewer is refused with the
//! family's own 403 (`0x00050002`, `0x00050018`, `0x000F0005`, the text `cluster access denied`:
//! the answer an outsider already got, so the two are the same bytes), nothing is written and no
//! audit row either. Reads stay open to every member. The decision is an orchestrator default
//! pending the owner's veto (TESTING.md); the one line that reverts it is
//! `CLUSTER_OBJECT_CREATE_MIN_ROLE`. Update and delete are NOT changed here (VEZHA-125).

use axum::http::StatusCode;

use super::{
    Env, FAVORITES, GROUPS, RULES, SUITE, TestDirs, Who, assert_clean_environment,
    build_database_app, call, code_of, scalar,
};

/// `(label, path, the code of the refusal)` of the three create routes.
const CREATES: [(&str, &str, &str); 3] = [
    ("rule", RULES, "0x00050002"),
    ("group", GROUPS, "0x00050018"),
    ("favorite", FAVORITES, "0x000F0005"),
];

/// The body of a create, with a name of its own per caller so that no two creates collide (the
/// favorite is unique per cluster and pattern).
fn body_of(label: &str, tag: &str) -> String {
    match label {
        "rule" => r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":71,"critEnabled":false}"#.to_string(),
        "group" => format!(r#"{{"clusterId":"{{cluster_id}}","name":"group of {tag}"}}"#),
        _ => format!(
            r#"{{"clusterId":"{{cluster_id}}","cmdlinePattern":"pattern of {tag}","displayName":"{tag}"}}"#
        ),
    }
}

/// Everything the three creates write, over the whole database.
async fn footprint(built: &super::Built) -> String {
    scalar(
        built,
        "SELECT (SELECT count(*) FROM alert_rules)::text || ' rules, ' \
         || (SELECT count(*) FROM alert_rule_groups)::text || ' groups, ' \
         || (SELECT count(*) FROM process_favorites)::text || ' favourites, ' \
         || (SELECT count(*) FROM audit_log)::text || ' audit'",
    )
    .await
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_viewer_is_refused_the_three_creates_with_the_answer_of_an_outsider_and_nothing_is_written()
 {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let before = footprint(&built).await;
    for (label, path, code) in CREATES {
        let body = body_of(label, "viewer");
        let viewer = call(&built, Some(Who::Viewer), "POST", path, Some(&body)).await;
        let outsider = call(&built, Some(Who::Outsider), "POST", path, Some(&body)).await;
        assert_eq!(
            viewer.status,
            StatusCode::FORBIDDEN,
            "{label}: {}",
            viewer.text()
        );
        assert_eq!(code_of(&viewer).as_deref(), Some(code), "{label}");
        assert_eq!(
            viewer.json()["error"],
            "cluster access denied",
            "{label}: fixed text, nothing about the role or the resource"
        );
        // the same bytes as the outsider's answer (one answer for every caller below Manager)
        assert_eq!(viewer.status, outsider.status, "{label}");
        assert_eq!(viewer.text(), outsider.text(), "{label}");
    }
    assert_eq!(
        footprint(&built).await,
        before,
        "a refused create writes no object and no audit row"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn manager_admin_owner_and_a_platform_admin_still_create_all_three() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let mut created = 0;
    for (who, tag) in [
        (Who::Manager, "manager"),
        (Who::ClusterAdmin, "cluster-admin"),
        (Who::Owner, "owner"),
        (Who::Admin, "platform-admin"),
    ] {
        for (label, path, _) in CREATES {
            let body = body_of(label, tag);
            let response = call(&built, Some(who), "POST", path, Some(&body)).await;
            assert_eq!(
                response.status,
                StatusCode::CREATED,
                "{tag} creates a {label}: {}",
                response.text()
            );
            created += 1;
        }
    }
    assert_eq!(created, 12);
    // and each of them left its audit row (VEZHA-106), so nothing was refused silently
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM audit_log WHERE action IN \
             ('CreateAlertRule', 'CreateAlertRuleGroup', 'CreateProcessFavorite') \
             AND created_at > now() - interval '10 minutes'"
        )
        .await,
        "12"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_viewer_still_reads_rules_groups_and_favorites_and_its_own_rules_stay_editable() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for (label, path, _) in CREATES {
        let read = call(&built, Some(Who::Viewer), "GET", path, None).await;
        assert_eq!(
            read.status,
            StatusCode::OK,
            "a Viewer reads the {label}s: {}",
            read.text()
        );
    }
    // update and delete are decided by ownership (VEZHA-121, VEZHA-125) and are not changed: the
    // Viewer who created a rule in the fixture still changes and deletes it
    let rule = built.fixture.as_ref().unwrap().id("viewer_rule_id");
    let path = format!("{RULES}/{rule}");
    let put = call(
        &built,
        Some(Who::Viewer),
        "PUT",
        &path,
        Some(r#"{"warnThreshold":65}"#),
    )
    .await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.text());
    let delete = call(&built, Some(Who::Viewer), "DELETE", &path, None).await;
    assert_eq!(delete.status, StatusCode::NO_CONTENT, "{}", delete.text());
}

/// The gate is one comparison, one constant and one call in each of the three handlers (and the
/// in-memory twin of the rule's), refusing through the helper that logs the refusal.
#[test]
fn the_ladder_of_the_gate_and_its_three_handlers_are_pinned() {
    use crate::{CLUSTER_OBJECT_CREATE_MIN_ROLE, caller_may_create_cluster_objects};
    assert_eq!(CLUSTER_OBJECT_CREATE_MIN_ROLE, "Manager");
    // Owner = 1, Admin = 2, Manager = 3, Viewer = 4, no role = None
    assert!(caller_may_create_cluster_objects(Some(1)));
    assert!(caller_may_create_cluster_objects(Some(2)));
    assert!(caller_may_create_cluster_objects(Some(3)));
    assert!(!caller_may_create_cluster_objects(Some(4)));
    assert!(!caller_may_create_cluster_objects(None));
    assert!(!caller_may_create_cluster_objects(Some(u8::MAX)));

    let source = include_str!("../main.rs").replace("\r\n", "\n");
    let body_of = |name: &str| {
        let start = source
            .find(&format!("\nasync fn {name}("))
            .unwrap_or_else(|| panic!("no handler {name}"));
        let end = start
            + source[start + 1..]
                .find("\n}\n")
                .expect("the end of the handler");
        source[start..end].to_string()
    };
    for (handler, gates, codes) in [
        (
            "create_alert_rule",
            2,
            ["0x00050002", "0x00050004"].as_slice(),
        ),
        ("create_alert_rule_group", 1, ["0x00050018"].as_slice()),
        ("create_process_favorite", 1, ["0x000F0005"].as_slice()),
    ] {
        let body = body_of(handler);
        assert_eq!(
            body.matches("caller_may_create_cluster_objects(").count(),
            gates,
            "{handler}: one gate per storage path"
        );
        assert_eq!(
            body.matches("CLUSTER_OBJECT_CREATE_MIN_ROLE").count(),
            gates,
            "{handler}: the gate names the one constant"
        );
        for code in codes {
            assert!(
                body.contains(&format!("{code},\n")) && body.contains("refuse_role("),
                "{handler}: the refusal {code} is built by refuse_role"
            );
        }
        assert!(
            !body.contains("has_cluster_access"),
            "{handler}: a bare membership check is no gate"
        );
    }
}
