//! VEZHA-105 QA: what the dev's tests leave open. (The ladder run on the in-memory twin of the rule
//! create, `0x00050004`, is gone with the twin, VEZHA-33 D1.) A member whose role text no rung of the
//! ladder knows (refused, as an outsider is), a legacy access-grant holder (ranked as Owner: still
//! creates), and the order of the answers (the 400 of a malformed body and the 404 of an unknown
//! cluster come before the 403 of a Viewer).

use axum::http::StatusCode;

use super::{
    Env, FAVORITES, GROUPS, RULES, SUITE, TestDirs, Who, assert_clean_environment,
    build_database_app, call, code_of, run_sql, scalar,
};

const RULE_BODY: &str = r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":71,"critEnabled":false}"#;

fn group_body(tag: &str) -> String {
    format!(r#"{{"clusterId":"{{cluster_id}}","name":"qa group of {tag}"}}"#)
}

fn favorite_body(tag: &str) -> String {
    format!(
        r#"{{"clusterId":"{{cluster_id}}","cmdlinePattern":"qa pattern of {tag}","displayName":"{tag}"}}"#
    )
}

/// `(label, path, body, refusal code)` of the three creates for a caller `tag`.
fn creates(tag: &str) -> [(&'static str, &'static str, String, &'static str); 3] {
    [
        ("rule", RULES, RULE_BODY.to_string(), "0x00050002"),
        ("group", GROUPS, group_body(tag), "0x00050018"),
        ("favorite", FAVORITES, favorite_body(tag), "0x000F0005"),
    ]
}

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

/// A member whose stored role is not a rung of the ladder (`Superuser`, a lower-case `manager`, an
/// empty text) ranks as no role: refused with the outsider's exact bytes, nothing written. A
/// legacy access-grant holder is ranked as Owner, so it still creates all three (as before: it
/// passed the old membership check). Only the Manager text itself lets a member in.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_unrecognised_member_role_is_refused_and_a_legacy_grant_holder_still_creates() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for role in ["Superuser", "manager", "MANAGER", "Manager ", ""] {
        run_sql(
            &built,
            &format!(
                "UPDATE cluster_members SET role = '{role}' \
                 WHERE cluster_id = '{{cluster_id}}' AND user_id = '{{user_id}}'"
            ),
        )
        .await;
        let before = footprint(&built).await;
        for (label, path, body, code) in creates("odd-role") {
            let odd = call(&built, Some(Who::Viewer), "POST", path, Some(&body)).await;
            let outsider = call(&built, Some(Who::Outsider), "POST", path, Some(&body)).await;
            assert_eq!(
                odd.status,
                StatusCode::FORBIDDEN,
                "role {role:?} creates a {label}: {}",
                odd.text()
            );
            assert_eq!(code_of(&odd).as_deref(), Some(code), "{label} {role:?}");
            assert_eq!(odd.text(), outsider.text(), "{label} {role:?}");
        }
        assert_eq!(footprint(&built).await, before, "role {role:?} wrote");
    }
    // the positive control: the very same member with the text `Manager` creates
    run_sql(
        &built,
        "UPDATE cluster_members SET role = 'Manager' \
         WHERE cluster_id = '{cluster_id}' AND user_id = '{user_id}'",
    )
    .await;
    for (label, path, body, _) in creates("now-manager") {
        let response = call(&built, Some(Who::Viewer), "POST", path, Some(&body)).await;
        assert_eq!(
            response.status,
            StatusCode::CREATED,
            "a Manager creates a {label}: {}",
            response.text()
        );
    }

    // a legacy access-grant holder (no member row): ranked as Owner
    run_sql(
        &built,
        "CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL); \
         INSERT INTO cluster_access_grants (cluster_id, user_id) \
         VALUES ('{cluster_id}', '{outsider_user_id}')",
    )
    .await;
    for (label, path, body, _) in creates("grant-holder") {
        let response = call(&built, Some(Who::Outsider), "POST", path, Some(&body)).await;
        assert_eq!(
            response.status,
            StatusCode::CREATED,
            "a grant holder creates a {label}: {}",
            response.text()
        );
    }
}

/// The order of the answers: the 400 of a body the handler rejects before any lookup, and the 404
/// of an unknown cluster, both come before the Viewer's 403; the Viewer and the outsider get the
/// same 400 and the same 404 (no new difference between them), and none of them writes.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_400_and_the_404_come_before_the_viewers_403() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let before = footprint(&built).await;
    let unknown = "00000000-0000-4000-8000-0000000000aa";

    let malformed = r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":71,"critEnabled":false,"dimensionFilterJson":"{not json"}"#;
    let invalid = r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","comparator":"Sideways","warnEnabled":true,"warnThreshold":71,"critEnabled":false}"#;
    for (label, body) in [
        ("malformed filter", malformed),
        ("invalid comparator", invalid),
    ] {
        let viewer = call(&built, Some(Who::Viewer), "POST", RULES, Some(body)).await;
        let outsider = call(&built, Some(Who::Outsider), "POST", RULES, Some(body)).await;
        assert_eq!(
            viewer.status,
            StatusCode::BAD_REQUEST,
            "{label}: {}",
            viewer.text()
        );
        assert_eq!(viewer.text(), outsider.text(), "{label}");
    }

    for (label, tail, body, code) in [
        ("rule", "alert-rules", RULE_BODY.to_string(), "0x00050001"),
        ("group", "alert-rule-groups", group_body("x"), "0x00050017"),
        (
            "favorite",
            "process-favorites",
            favorite_body("x"),
            "0x000F0004",
        ),
    ] {
        let path = format!("/api/clusters/{unknown}/{tail}");
        let viewer = call(&built, Some(Who::Viewer), "POST", &path, Some(&body)).await;
        let outsider = call(&built, Some(Who::Outsider), "POST", &path, Some(&body)).await;
        assert_eq!(
            viewer.status,
            StatusCode::NOT_FOUND,
            "{label}: {}",
            viewer.text()
        );
        assert_eq!(code_of(&viewer).as_deref(), Some(code), "{label}");
        assert_eq!(viewer.text(), outsider.text(), "{label}");
    }
    assert_eq!(footprint(&built).await, before, "a refused create wrote");
}
