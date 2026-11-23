//! VEZHA-105 QA: what the dev's tests leave open. The ladder run on the in-memory twin of the rule
//! create (`0x00050004`, a RUN and not only a source scan), a member whose role text no rung of the
//! ladder knows (refused, as an outsider is), a legacy access-grant holder (ranked as Owner: still
//! creates), and the order of the answers (the 400 of a malformed body and the 404 of an unknown
//! cluster come before the 403 of a Viewer).

use axum::http::StatusCode;
use uuid::Uuid;

use super::{
    Env, FAVORITES, GROUPS, RULES, SUITE, TestDirs, Who, assert_clean_environment,
    build_database_app, call, code_of, run_sql, scalar,
};
use crate::http_harness::{HttpResponse, TestApp, TestRequest, next_client_ip};
use crate::oidc_stub::TokenSpec;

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

// ---------------------------------------------------------------------------------------------
// the in-memory twin of the rule create (no database): a RUN of the ladder on 0x00050004
// ---------------------------------------------------------------------------------------------

async fn memory_call(app: &TestApp, token: &str, path: &str, body: &str) -> HttpResponse {
    app.fetch(
        TestRequest::new("POST", path)
            .client_ip(&next_client_ip())
            .json_body(body)
            .bearer(token),
    )
    .await
}

fn memory_code(response: &HttpResponse) -> String {
    response.json()["code"]
        .as_str()
        .unwrap_or_default()
        .to_ascii_lowercase()
}

#[tokio::test]
async fn in_memory_the_rule_create_needs_manager_and_answers_0x00050004() {
    let app = TestApp::in_memory().await;
    let owner = Uuid::new_v4();
    let owner_token = app
        .stub
        .mint(&TokenSpec::user("owner@vezha105.test").sub(owner));
    let created = memory_call(
        &app,
        &owner_token,
        "/api/clusters",
        r#"{"name":"vezha105","offlineThresholdSeconds":300}"#,
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let cluster = created.json()["id"].as_str().unwrap().to_string();
    let cluster_id = Uuid::parse_str(&cluster).unwrap();
    let path = format!("/api/clusters/{cluster}/alert-rules");
    let body = r#"{"clusterId":"x","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":71,"critEnabled":false}"#;

    // each caller: (label, token, platform admin, the stored member role if any, creates)
    let mut tokens = Vec::new();
    for (label, role, admin, creates) in [
        ("viewer", Some("Viewer"), false, false),
        ("manager", Some("Manager"), false, true),
        ("admin member", Some("Admin"), false, true),
        ("unrecognised", Some("Superuser"), false, false),
        ("lower-case", Some("manager"), false, false),
        ("outsider", None, false, false),
        ("platform admin", None, true, true),
    ] {
        let id = Uuid::new_v4();
        let mut spec =
            TokenSpec::user(&format!("{}@vezha105.test", label.replace(' ', "-"))).sub(id);
        if admin {
            spec = spec.admin();
        }
        let token = app.stub.mint(&spec);
        // provisioned by a request of their own
        let me = app
            .fetch(
                TestRequest::new("GET", "/api/clusters")
                    .client_ip(&next_client_ip())
                    .bearer(&token),
            )
            .await;
        assert_eq!(me.status, StatusCode::OK, "{label}: {}", me.text());
        if let Some(role) = role {
            app.state
                .store
                .write()
                .await
                .cluster_members
                .entry(cluster_id)
                .or_default()
                .insert(id, role.to_string());
        }
        tokens.push((label, token, creates));
    }

    let mut refusals: Vec<(String, String)> = Vec::new();
    for (label, token, creates) in &tokens {
        let before = app.state.store.read().await.alert_rules.len();
        let response = memory_call(&app, token, &path, body).await;
        let after = app.state.store.read().await.alert_rules.len();
        if *creates {
            assert_eq!(
                response.status,
                StatusCode::CREATED,
                "{label}: {}",
                response.text()
            );
            assert_eq!(after, before + 1, "{label}");
        } else {
            assert_eq!(
                response.status,
                StatusCode::FORBIDDEN,
                "{label}: {}",
                response.text()
            );
            assert_eq!(memory_code(&response), "0x00050004", "{label}");
            assert_eq!(response.json()["error"], "cluster access denied", "{label}");
            assert_eq!(after, before, "{label}: a refusal stores nothing");
            refusals.push(((*label).to_string(), response.text()));
        }
    }
    // the owner of the cluster creates too, and every refusal is the same bytes
    let owner_response = memory_call(&app, &owner_token, &path, body).await;
    assert_eq!(
        owner_response.status,
        StatusCode::CREATED,
        "{}",
        owner_response.text()
    );
    assert!(refusals.len() >= 4);
    assert!(
        refusals.windows(2).all(|w| w[0].1 == w[1].1),
        "{refusals:?}"
    );

    // the 400 of a malformed filter and the 404 of an unknown cluster come first
    let viewer_token = &tokens[0].1;
    let malformed = r#"{"clusterId":"x","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":71,"critEnabled":false,"dimensionFilterJson":"{not json"}"#;
    let response = memory_call(&app, viewer_token, &path, malformed).await;
    assert_eq!(
        response.status,
        StatusCode::BAD_REQUEST,
        "{}",
        response.text()
    );
    let unknown = format!("/api/clusters/{}/alert-rules", Uuid::new_v4());
    let response = memory_call(&app, viewer_token, &unknown, body).await;
    assert_eq!(
        response.status,
        StatusCode::NOT_FOUND,
        "{}",
        response.text()
    );
    assert_eq!(memory_code(&response), "0x00050003");
}
