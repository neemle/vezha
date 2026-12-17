//! VEZHA-82 (slice A): every SUCCESSFUL server-scoped write of a platform admin leaves exactly ONE
//! `audit_log` row under the server's own cluster (actor, action, target; ids and fixed values
//! only), written by the same statement as the write; a refused, unknown, invalid or failed call
//! leaves none. Before the change these writes left no row (`audit_log` 3 -> 3 in the cases that
//! probe it).
//!
//! The routes and their actions: `PUT servers/{id}/block` `ServerBlock`, `PUT servers/{id}/unblock`
//! `ServerUnblock`, `PUT servers/{id}/ip-stick-mode` `ServerIpStickModeSet`,
//! `POST servers/{id}/issue-license` `LicenseIssue`, `POST clusters/{c}/servers/{id}/license-assignments`
//! `LicenseAssign` (every successful attach, VEZHA-194: owner, cluster Admin and platform admin;
//! VEZHA-82 audited the platform admin only) and, since VEZHA-90,
//! `POST servers/{id}/clear-metrics` `ServerMetricsClear` (proved in the parent module).
//!
//! The world is the platform-admin suite's: cluster A (server web and db) and cluster B (server b)
//! with their own owners. The platform admin belongs to neither cluster, so a row under the
//! server's cluster is not the admin's cluster by accident.

use axum::http::StatusCode;

use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of,
    connect_postgres, scalar,
};

const BLOCK_B: &str = "/api/platform-admin/servers/{other_server_id}/block";
const UNBLOCK_B: &str = "/api/platform-admin/servers/{other_server_id}/unblock";
const STICK_B: &str = "/api/platform-admin/servers/{other_server_id}/ip-stick-mode";
const ISSUE_B: &str = "/api/platform-admin/servers/{other_server_id}/issue-license";
const ASSIGN_A: &str = "/api/clusters/{cluster_id}/servers/{server_id}/license-assignments";
const ASSIGN_B: &str =
    "/api/clusters/{other_cluster_id}/servers/{other_server_id}/license-assignments";
const UNKNOWN_SERVER: &str = "00000000-0000-4000-8000-00000000dead";
const ISSUE_BODY: &str = r#"{"level":"Level720","startDate":"2020-01-01","endDate":"2120-01-01"}"#;

const SERVER_ACTIONS: &str =
    "('ServerBlock','ServerUnblock','ServerIpStickModeSet','LicenseIssue','LicenseAssign')";

async fn total_rows(built: &Built) -> i64 {
    scalar(built, "SELECT count(*)::text FROM audit_log")
        .await
        .parse()
        .expect("a count")
}

async fn rows_of(built: &Built, action: &str) -> i64 {
    scalar(
        built,
        &format!("SELECT count(*)::text FROM audit_log WHERE action = '{action}'"),
    )
    .await
    .parse()
    .expect("a count")
}

/// The one row of `action`, as `actor|actor type|resource type|resource|cluster|metadata`, with
/// the client address checked separately (it is non-empty: the caller's).
async fn the_row_of(built: &Built, action: &str) -> String {
    assert_eq!(rows_of(built, action).await, 1, "{action}: exactly one row");
    assert_eq!(
        scalar(
            built,
            &format!(
                "SELECT (ip IS NOT NULL AND ip <> '')::text FROM audit_log WHERE action = '{action}'"
            )
        )
        .await,
        "true",
        "{action}: the caller's address is recorded"
    );
    scalar(
        built,
        &format!(
            "SELECT concat_ws('|', actor_id, actor_type, resource_type, resource_id, cluster_id, \
                    metadata::text) FROM audit_log WHERE action = '{action}'"
        ),
    )
    .await
}

/// What the writes below change, as one text, so "nothing happened" is byte for byte.
async fn state_of(built: &Built) -> String {
    scalar(
        built,
        "SELECT (SELECT coalesce(string_agg(id::text || platform_paused::text || ip_stick_mode::text \
                                            || ingest_mode, ',' ORDER BY id), '') FROM servers) \
         || ' | ' || (SELECT count(*) FROM licenses)::text \
         || ' | ' || (SELECT coalesce(string_agg(id::text || coalesce(deactivated_at::text, '-'), ',' \
                                                 ORDER BY id), '') FROM server_license_assignments) \
         || ' | audit ' || (SELECT count(*) FROM audit_log)::text",
    )
    .await
}

async fn fixture_id(built: &Built, name: &str) -> String {
    built
        .fixture
        .as_ref()
        .expect("a database app")
        .id(name)
        .to_string()
}

async fn database_app() -> Built {
    assert_clean_environment();
    build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn block_and_unblock_write_one_row_each_under_the_servers_cluster() {
    let built = database_app().await;
    let (admin, server, cluster) = (
        fixture_id(&built, "platform_admin_user_id").await,
        fixture_id(&built, "other_server_id").await,
        fixture_id(&built, "other_cluster_id").await,
    );
    let before = total_rows(&built).await;

    let blocked = call(&built, Some(Who::Admin), "PUT", BLOCK_B, None).await;
    assert_eq!(blocked.status, StatusCode::NO_CONTENT, "{}", blocked.text());
    assert_eq!(total_rows(&built).await, before + 1, "exactly one row");
    assert_eq!(
        the_row_of(&built, "ServerBlock").await,
        format!("{admin}|User|Server|{server}|{cluster}|{{}}"),
        "actor, target server, the server's cluster (not the admin's: there is none), no data"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT platform_paused::text FROM servers WHERE id = '{other_server_id}'"
        )
        .await,
        "true"
    );

    // the cluster's audit list shows it
    let listed = call(
        &built,
        Some(Who::Admin),
        "GET",
        "/api/clusters/{other_cluster_id}/audit",
        None,
    )
    .await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text());
    let body = listed.json();
    let items: Vec<&serde_json::Value> = body["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter(|row| row["action"] == "ServerBlock")
        .collect();
    assert_eq!(items.len(), 1, "{}", listed.text());
    assert_eq!(items[0]["resourceType"], "Server");
    assert_eq!(items[0]["resourceId"], server.as_str());
    assert_eq!(items[0]["metadata"], serde_json::json!({}));

    let unblocked = call(&built, Some(Who::Admin), "PUT", UNBLOCK_B, None).await;
    assert_eq!(
        unblocked.status,
        StatusCode::NO_CONTENT,
        "{}",
        unblocked.text()
    );
    assert_eq!(total_rows(&built).await, before + 2);
    assert_eq!(
        the_row_of(&built, "ServerUnblock").await,
        format!("{admin}|User|Server|{server}|{cluster}|{{}}")
    );

    // a repeated block is still a successful write of the server's state: one more row each
    for _ in 0..2 {
        let again = call(&built, Some(Who::Admin), "PUT", BLOCK_B, None).await;
        assert_eq!(again.status, StatusCode::NO_CONTENT, "{}", again.text());
    }
    assert_eq!(rows_of(&built, "ServerBlock").await, 3);
    // no other cluster got a row
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM audit_log WHERE action IN ('ServerBlock','ServerUnblock') \
             AND cluster_id <> '{other_cluster_id}'"
        )
        .await,
        "0"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_ip_stick_mode_write_leaves_one_row_with_the_new_value_only() {
    let built = database_app().await;
    let (admin, server, cluster) = (
        fixture_id(&built, "platform_admin_user_id").await,
        fixture_id(&built, "other_server_id").await,
        fixture_id(&built, "other_cluster_id").await,
    );
    let before = total_rows(&built).await;
    let off = call(
        &built,
        Some(Who::Admin),
        "PUT",
        STICK_B,
        Some(r#"{"enabled":false}"#),
    )
    .await;
    assert_eq!(off.status, StatusCode::NO_CONTENT, "{}", off.text());
    assert_eq!(total_rows(&built).await, before + 1);
    assert_eq!(
        the_row_of(&built, "ServerIpStickModeSet").await,
        format!("{admin}|User|Server|{server}|{cluster}|{{\"enabled\": false}}")
    );
    let on = call(
        &built,
        Some(Who::Admin),
        "PUT",
        STICK_B,
        Some(r#"{"enabled":true}"#),
    )
    .await;
    assert_eq!(on.status, StatusCode::NO_CONTENT, "{}", on.text());
    assert_eq!(rows_of(&built, "ServerIpStickModeSet").await, 2);
    assert_eq!(total_rows(&built).await, before + 2);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_issue_leaves_one_row_naming_the_licence_its_level_and_the_assignment() {
    let built = database_app().await;
    let (admin, server, cluster) = (
        fixture_id(&built, "platform_admin_user_id").await,
        fixture_id(&built, "other_server_id").await,
        fixture_id(&built, "other_cluster_id").await,
    );
    let before = total_rows(&built).await;
    let issued = call(&built, Some(Who::Admin), "POST", ISSUE_B, Some(ISSUE_BODY)).await;
    assert_eq!(issued.status, StatusCode::CREATED, "{}", issued.text());
    let licence = issued.json()["id"]
        .as_str()
        .expect("licence id")
        .to_string();
    let assignment = scalar(
        &built,
        &format!("SELECT id::text FROM server_license_assignments WHERE license_id = '{licence}'"),
    )
    .await;
    assert_eq!(total_rows(&built).await, before + 1, "exactly one row");
    assert_eq!(
        scalar(
            &built,
            "SELECT concat_ws('|', actor_id, resource_type, resource_id, cluster_id, \
                    metadata->>'license_id', metadata->>'level', metadata->>'assignment_id', \
                    (SELECT count(*) FROM jsonb_object_keys(metadata))) \
             FROM audit_log WHERE action = 'LicenseIssue'"
        )
        .await,
        format!("{admin}|Server|{server}|{cluster}|{licence}|Level720|{assignment}|3"),
        "licence, level and assignment ids only"
    );
    assert_eq!(rows_of(&built, "LicenseIssue").await, 1);
    // the issue is for the server's cluster owner (not the admin); nothing of the licence's
    // dates or the caller's text is in the row. Asserted on the STRUCTURE of the metadata (its
    // exact key set, and the one non-id value), not on a substring: the ids in the row are random
    // UUIDs and a UUID can contain "2020" (the old `NOT LIKE '%2020%'` failed on about 1 run in 50)
    assert_eq!(
        scalar(
            &built,
            "SELECT string_agg(key, ',' ORDER BY key) \
             FROM audit_log, jsonb_object_keys(metadata) AS key WHERE action = 'LicenseIssue'"
        )
        .await,
        "assignment_id,level,license_id",
        "no key for a date or for text of the caller"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_successful_attach_leaves_one_row() {
    // VEZHA-82 audited only the platform admin's attach (the owner and the cluster Admin left
    // none); VEZHA-194 flips that DELIBERATELY: every successful attach leaves exactly one row,
    // the caller as the actor.
    let built = database_app().await;
    let (web, cluster, spare) = (
        fixture_id(&built, "server_id").await,
        fixture_id(&built, "cluster_id").await,
        fixture_id(&built, "spare_license_id").await,
    );
    let body = format!(r#"{{"licenseId":"{spare}"}}"#);

    // the owner, the cluster Admin and the platform admin: one row per attach, the caller as the
    // actor, under the server's cluster, ids only
    let mut seen = 0;
    for (who, actor_fixture) in [
        (Who::Owner, "owner_user_id"),
        (Who::ClusterAdmin, "admin_user_id"),
        (Who::Admin, "platform_admin_user_id"),
    ] {
        let actor = fixture_id(&built, actor_fixture).await;
        let before = total_rows(&built).await;
        let attached = call(&built, Some(who), "POST", ASSIGN_A, Some(&body)).await;
        assert_eq!(
            attached.status,
            StatusCode::CREATED,
            "{who:?}: {}",
            attached.text()
        );
        let assignment = attached.json()["id"]
            .as_str()
            .expect("assignment id")
            .to_string();
        seen += 1;
        assert_eq!(
            total_rows(&built).await,
            before + 1,
            "{who:?}: exactly one row"
        );
        assert_eq!(rows_of(&built, "LicenseAssign").await, seen, "{who:?}");
        assert_eq!(
            scalar(
                &built,
                &format!(
                    "SELECT concat_ws('|', actor_id, actor_type, resource_type, resource_id, \
                            cluster_id, metadata::text, (ip IS NOT NULL AND ip <> '')::text) \
                     FROM audit_log WHERE action = 'LicenseAssign' \
                     AND metadata->>'assignment_id' = '{assignment}'"
                )
            )
            .await,
            format!(
                "{actor}|User|Server|{web}|{cluster}|{{\"license_id\": \"{spare}\", \"assignment_id\": \"{assignment}\"}}|true"
            ),
            "{who:?}: the caller is the actor"
        );
    }

    // a server of the other cluster: the row is under THAT cluster
    let other = fixture_id(&built, "other_server_id").await;
    let other_cluster = fixture_id(&built, "other_cluster_id").await;
    let foreign = fixture_id(&built, "foreign_license_id").await;
    let attached = call(
        &built,
        Some(Who::Admin),
        "POST",
        ASSIGN_B,
        Some(&format!(r#"{{"licenseId":"{foreign}"}}"#)),
    )
    .await;
    assert_eq!(attached.status, StatusCode::CREATED, "{}", attached.text());
    assert_eq!(rows_of(&built, "LicenseAssign").await, 4);
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT count(*)::text FROM audit_log WHERE action = 'LicenseAssign' \
                 AND resource_id = '{other}' AND cluster_id = '{other_cluster}'"
            )
        )
        .await,
        "1"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn refused_unknown_invalid_and_failed_calls_leave_no_row() {
    let built = database_app().await;
    let spare = fixture_id(&built, "spare_license_id").await;
    let unknown_licence = r#"{"licenseId":"00000000-0000-4000-8000-00000000dead"}"#;
    let foreign = fixture_id(&built, "foreign_license_id").await;
    let foreign_body = format!(r#"{{"licenseId":"{foreign}"}}"#);
    let spare_body = format!(r#"{{"licenseId":"{spare}"}}"#);
    let before = state_of(&built).await;

    // not a platform admin (or no token): every route, every kind of caller
    let routes: [(&str, &str, Option<&str>); 4] = [
        ("PUT", BLOCK_B, None),
        ("PUT", UNBLOCK_B, None),
        ("PUT", STICK_B, Some(r#"{"enabled":false}"#)),
        ("POST", ISSUE_B, Some(ISSUE_BODY)),
    ];
    for (method, path, body) in routes {
        for who in [
            None,
            Some(Who::User),
            Some(Who::Owner),
            Some(Who::ClusterAdmin),
            Some(Who::Manager),
            Some(Who::Viewer),
            Some(Who::Outsider),
            Some(Who::Blocked),
            Some(Who::Deleted),
        ] {
            let denied = call(&built, who, method, path, body).await;
            assert!(
                matches!(
                    denied.status,
                    StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
                ),
                "{who:?} {method} {path}: {} {}",
                denied.status,
                denied.text()
            );
        }
    }
    // the attach: refused for a Viewer, an outsider and the owner of another cluster; the foreign
    // and the unknown licence are the 404 for an owner and for the admin
    for who in [Who::Viewer, Who::Outsider, Who::Manager] {
        let denied = call(&built, Some(who), "POST", ASSIGN_A, Some(&spare_body)).await;
        assert_eq!(
            denied.status,
            StatusCode::FORBIDDEN,
            "{who:?}: {}",
            denied.text()
        );
    }
    let denied = call(
        &built,
        Some(Who::Owner),
        "POST",
        ASSIGN_A,
        Some(&foreign_body),
    )
    .await;
    assert_eq!(denied.status, StatusCode::NOT_FOUND, "{}", denied.text());
    let unknown = call(
        &built,
        Some(Who::Admin),
        "POST",
        ASSIGN_A,
        Some(unknown_licence),
    )
    .await;
    assert_eq!(
        (unknown.status, code_of(&unknown).as_deref()),
        (StatusCode::NOT_FOUND, Some("0x00080039")),
        "{}",
        unknown.text()
    );
    // VEZHA-194: the same for the callers whose successful attach now leaves a row: an unknown
    // server (404), a malformed licence id (400) and a malformed server id (400) leave none
    let unknown_server = "/api/clusters/{cluster_id}/servers/00000000-0000-4000-8000-00000000dead/license-assignments";
    let malformed_server = "/api/clusters/{cluster_id}/servers/not-a-uuid/license-assignments";
    for who in [Who::Owner, Who::ClusterAdmin, Who::Admin] {
        let refused = call(&built, Some(who), "POST", unknown_server, Some(&spare_body)).await;
        assert_eq!(
            refused.status,
            StatusCode::NOT_FOUND,
            "{who:?}: {}",
            refused.text()
        );
        let refused = call(
            &built,
            Some(who),
            "POST",
            ASSIGN_A,
            Some(r#"{"licenseId":"not-a-uuid"}"#),
        )
        .await;
        assert_eq!(
            refused.status,
            StatusCode::BAD_REQUEST,
            "{who:?}: {}",
            refused.text()
        );
        let refused = call(
            &built,
            Some(who),
            "POST",
            malformed_server,
            Some(&spare_body),
        )
        .await;
        assert_eq!(
            refused.status,
            StatusCode::BAD_REQUEST,
            "{who:?}: {}",
            refused.text()
        );
    }
    let unknown = call(
        &built,
        Some(Who::Owner),
        "POST",
        ASSIGN_A,
        Some(unknown_licence),
    )
    .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND, "{}", unknown.text());

    // a platform admin, but the call fails or is refused on its own terms
    for (method, path, body, expected) in [
        (
            "PUT",
            "/api/platform-admin/servers/{u}/block",
            None,
            StatusCode::NOT_FOUND,
        ),
        (
            "PUT",
            "/api/platform-admin/servers/{u}/unblock",
            None,
            StatusCode::NOT_FOUND,
        ),
        (
            "PUT",
            "/api/platform-admin/servers/{u}/ip-stick-mode",
            Some(r#"{"enabled":true}"#),
            StatusCode::NOT_FOUND,
        ),
        (
            "POST",
            "/api/platform-admin/servers/{u}/issue-license",
            Some(ISSUE_BODY),
            StatusCode::NOT_FOUND,
        ),
        (
            "PUT",
            "/api/platform-admin/servers/not-a-uuid/block",
            None,
            StatusCode::BAD_REQUEST,
        ),
        (
            "PUT",
            "/api/platform-admin/servers/not-a-uuid/unblock",
            None,
            StatusCode::BAD_REQUEST,
        ),
        (
            "PUT",
            "/api/platform-admin/servers/not-a-uuid/ip-stick-mode",
            Some(r#"{"enabled":true}"#),
            StatusCode::BAD_REQUEST,
        ),
        ("PUT", STICK_B, Some("{}"), StatusCode::UNPROCESSABLE_ENTITY),
        (
            "POST",
            ISSUE_B,
            Some(r#"{"level":"Gold","startDate":"2020-01-01","endDate":"2120-01-01"}"#),
            StatusCode::BAD_REQUEST,
        ),
        (
            "POST",
            ISSUE_B,
            Some(r#"{"level":"Total","startDate":"2021-01-01","endDate":"2020-01-01"}"#),
            StatusCode::BAD_REQUEST,
        ),
        (
            "POST",
            ISSUE_B,
            Some(r#"{"level":"Total","startDate":"nope","endDate":"2120-01-01"}"#),
            StatusCode::BAD_REQUEST,
        ),
        (
            "POST",
            "/api/platform-admin/servers/not-a-uuid/issue-license",
            Some(ISSUE_BODY),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let path = path.replace("{u}", UNKNOWN_SERVER);
        let refused = call(&built, Some(Who::Admin), method, &path, body).await;
        assert_eq!(
            refused.status,
            expected,
            "{method} {path}: {}",
            refused.text()
        );
    }
    assert_eq!(
        state_of(&built).await,
        before,
        "no write, no audit row, for any of them"
    );
    assert_eq!(
        scalar(
            &built,
            &format!("SELECT count(*)::text FROM audit_log WHERE action IN {SERVER_ACTIONS}")
        )
        .await,
        "0"
    );
}

/// VEZHA-194 QA: the answers the swagger entry documents that no other test reaches for the
/// attach (no token 401 `0x00010023`, a blocked or deleted account 403 `0x00010017` /
/// `0x00010016`, a body the parser refuses: 400 without a code, 422 without a code, a path cluster
/// that is not the server's 404 `0x00FF0003`) leave no row and change nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_attach_answers_the_documented_refusals_and_leaves_no_row() {
    let built = database_app().await;
    let spare = fixture_id(&built, "spare_license_id").await;
    let spare_body = format!(r#"{{"licenseId":"{spare}"}}"#);
    let before = state_of(&built).await;

    for (who, status, code) in [
        (None, StatusCode::UNAUTHORIZED, "0x00010023"),
        (Some(Who::Blocked), StatusCode::FORBIDDEN, "0x00010017"),
        (Some(Who::Deleted), StatusCode::FORBIDDEN, "0x00010016"),
    ] {
        let refused = call(&built, who, "POST", ASSIGN_A, Some(&spare_body)).await;
        assert_eq!(
            (refused.status, code_of(&refused).as_deref()),
            (status, Some(code)),
            "{who:?}: {}",
            refused.text()
        );
    }
    // a body the extractor refuses, for every kind of caller that could attach: the envelope of
    // VEZHA-64 (6) with the code of its status (the framework text is dropped)
    for who in [Who::Owner, Who::ClusterAdmin, Who::Admin] {
        for (body, status, code) in [
            (r#"{"licenseId":"#, StatusCode::BAD_REQUEST, "0x00FF0011"),
            ("{}", StatusCode::UNPROCESSABLE_ENTITY, "0x00FF0013"),
            (
                r#"{"licenseId":5}"#,
                StatusCode::UNPROCESSABLE_ENTITY,
                "0x00FF0013",
            ),
            (
                r#"{"licenseId":null}"#,
                StatusCode::UNPROCESSABLE_ENTITY,
                "0x00FF0013",
            ),
        ] {
            let refused = call(&built, Some(who), "POST", ASSIGN_A, Some(body)).await;
            assert_eq!(refused.status, status, "{who:?} {body}: {}", refused.text());
            assert_eq!(code_of(&refused).as_deref(), Some(code), "{who:?} {body}");
        }
        // no body (so no content type): the extractor's 415, the same envelope
        let refused = call(&built, Some(who), "POST", ASSIGN_A, None).await;
        assert_eq!(
            (refused.status, code_of(&refused).as_deref()),
            (StatusCode::UNSUPPORTED_MEDIA_TYPE, Some("0x00FF0012")),
            "{who:?}: {}",
            refused.text()
        );
    }
    // the server of cluster A through the path of cluster B, or of a cluster that is no uuid
    for path in [
        "/api/clusters/{other_cluster_id}/servers/{server_id}/license-assignments",
        "/api/clusters/not-a-uuid/servers/{server_id}/license-assignments",
    ] {
        for who in [Who::Owner, Who::ClusterAdmin, Who::Admin] {
            let refused = call(&built, Some(who), "POST", path, Some(&spare_body)).await;
            assert_eq!(
                (refused.status, code_of(&refused).as_deref()),
                (StatusCode::NOT_FOUND, Some("0x00FF0003")),
                "{who:?} {path}: {}",
                refused.text()
            );
        }
    }
    assert_eq!(state_of(&built).await, before, "nothing changed, no row");
    assert_eq!(rows_of(&built, "LicenseAssign").await, 0);
}

/// VEZHA-194 QA: the audit rows survive concurrency. Twelve parallel attaches to one server
/// (owner, cluster Admin and platform admin, valid and unknown licences) leave ONE row per created
/// assignment (none for the unknown ids), each row names an assignment that exists, on this server
/// and for that licence, the actors are the callers that were answered 201, and one assignment is
/// still the only active one (the audit CTE neither disturbs the close of the VEZHA-67 statement
/// nor writes a row for an attach that inserted nothing).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn parallel_attaches_leave_one_audit_row_per_created_assignment() {
    let built = database_app().await;
    let web = fixture_id(&built, "server_id").await;
    let callers = [
        (Who::Owner, "owner_user_id"),
        (Who::ClusterAdmin, "admin_user_id"),
        (Who::Admin, "platform_admin_user_id"),
    ];
    let mut totals = [0_i64; 3];
    for round in 0..3 {
        let rows_before = rows_of(&built, "LicenseAssign").await;
        let answers = futures_util::future::join_all((0..12).map(|n| {
            let who = callers[n % 3].0;
            let body = if n % 4 == 3 {
                r#"{"licenseId":"00000000-0000-4000-8000-00000000dead"}"#
            } else {
                r#"{"licenseId":"{spare_license_id}"}"#
            };
            let built = &built;
            async move {
                (
                    n % 3,
                    call(built, Some(who), "POST", ASSIGN_A, Some(body)).await,
                )
            }
        }))
        .await;
        let mut created = [0_i64; 3];
        let mut missing = 0;
        for (caller, answer) in &answers {
            match answer.status {
                StatusCode::CREATED => created[*caller] += 1,
                StatusCode::NOT_FOUND => {
                    assert_eq!(code_of(answer).as_deref(), Some("0x00080039"));
                    missing += 1;
                }
                other => panic!("round {round}: {other}: {}", answer.text()),
            }
        }
        let created_total: i64 = created.iter().sum();
        assert_eq!((created_total, missing), (9, 3), "round {round}");
        for (total, round_count) in totals.iter_mut().zip(created) {
            *total += round_count;
        }
        assert_eq!(
            rows_of(&built, "LicenseAssign").await,
            rows_before + created_total,
            "round {round}: one row per created assignment, none for the unknown ids"
        );
    }
    // every row names an assignment that exists, of this server and of the licence it names
    let rows = rows_of(&built, "LicenseAssign").await;
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT count(*)::text FROM audit_log a JOIN server_license_assignments s \
                 ON s.id = (a.metadata->>'assignment_id')::uuid AND s.server_id = a.resource_id \
                 AND s.license_id::text = a.metadata->>'license_id' \
                 WHERE a.action = 'LicenseAssign' AND a.resource_id = '{web}'"
            )
        )
        .await,
        rows.to_string(),
        "every row matches exactly one assignment"
    );
    // and every assignment (but the fixture's own) has its row: the same statement wrote both
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT count(*)::text FROM server_license_assignments s WHERE s.server_id = '{web}' \
                 AND NOT EXISTS (SELECT 1 FROM audit_log a WHERE a.action = 'LicenseAssign' \
                                 AND a.metadata->>'assignment_id' = s.id::text)"
            )
        )
        .await,
        scalar(
            &built,
            &format!(
                "SELECT (count(*) - {rows})::text FROM server_license_assignments WHERE server_id = '{web}'"
            )
        )
        .await,
        "the assignments without a row are the fixture's own"
    );
    for ((who, actor_fixture), expected) in callers.into_iter().zip(totals) {
        let actor = fixture_id(&built, actor_fixture).await;
        assert_eq!(
            rows_of_actor(&built, &actor).await,
            expected,
            "{who:?}: one row per attach that was answered 201, the caller as the actor"
        );
    }
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT count(*)::text FROM server_license_assignments \
                 WHERE server_id = '{web}' AND deactivated_at IS NULL"
            )
        )
        .await,
        "1",
        "one active assignment"
    );
}

async fn rows_of_actor(built: &Built, actor: &str) -> i64 {
    scalar(
        built,
        &format!(
            "SELECT count(*)::text FROM audit_log WHERE action = 'LicenseAssign' AND actor_id = '{actor}'"
        ),
    )
    .await
    .parse()
    .expect("a count")
}

/// VEZHA-33 S1 (D3), the deterministic half of the licence race tests (`four_concurrent_issues_...`
/// and `parallel_assignments_to_one_server_...` are timing tests: without the lock they go red
/// only when the two statements really overlap). Runs `route` while ANOTHER session holds the
/// advisory lock named `lock_name` (the name the handlers hash with `hashtextextended`), and
/// reports the state of the data while the route was waiting. The route must be seen waiting in
/// `pg_stat_activity` on that lock, which is only true when it takes a lock of exactly that name
/// (a lock that is gone, or keyed on something else, is not waited for).
async fn while_another_session_holds_the_lock<F: std::future::Future>(
    built: &Built,
    lock_name: &str,
    route: F,
) -> (F::Output, String) {
    let url = built.app.db.as_ref().unwrap().url().to_string();
    let holder = connect_postgres(&url, "vezha33-licence-lock-holder")
        .await
        .unwrap();
    holder.batch_execute("BEGIN").await.unwrap();
    holder
        .execute(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
            &[&lock_name],
        )
        .await
        .unwrap();
    let probe = connect_postgres(&url, "vezha33-licence-lock-probe")
        .await
        .unwrap();
    let release = async {
        let waited = crate::pg_test_harness::wait_for_a_queued_statement(
            &probe,
            "SELECT pg_advisory_xact_lock(",
        )
        .await;
        let during = state_of(built).await;
        holder.batch_execute("COMMIT").await.unwrap();
        (waited, during)
    };
    let (out, (waited, during)) = futures_util::future::join(route, release).await;
    assert!(
        waited.is_ok(),
        "the route must wait for the advisory lock `{lock_name}`: {}",
        waited.unwrap_err()
    );
    (out, during)
}

/// VEZHA-33 S1 (D3): the issue waits for the advisory lock of its SERVER (and writes nothing while
/// it waits), and goes on when the other session lets go.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_licence_issue_waits_for_the_advisory_lock_of_its_server() {
    let built = database_app().await;
    let server = fixture_id(&built, "other_server_id").await;
    let before = state_of(&built).await;
    let (answer, during) = while_another_session_holds_the_lock(
        &built,
        &format!("vezha:license-server:{server}"),
        call(&built, Some(Who::Admin), "POST", ISSUE_B, Some(ISSUE_BODY)),
    )
    .await;
    assert_eq!(during, before, "nothing is written while the lock is held");
    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text());
    assert_ne!(
        state_of(&built).await,
        before,
        "the issue ran after the release"
    );
    assert_eq!(rows_of(&built, "LicenseIssue").await, 1);
}

/// VEZHA-33 S1 (D3): the attach waits for the advisory lock of its SERVER, and, separately, for the
/// advisory lock of its LICENCE (a trial is bound to one server: two attaches of one licence to two
/// servers must not both pass its "held elsewhere" check), writing nothing while it waits.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_licence_attach_waits_for_the_advisory_locks_of_its_server_and_of_its_licence() {
    let built = database_app().await;
    let server = fixture_id(&built, "server_id").await;
    let spare = fixture_id(&built, "spare_license_id").await;
    let other_spare = fixture_id(&built, "license_id").await;
    let body = |license: &str| format!(r#"{{"licenseId":"{license}"}}"#);
    let attach = |license: String| {
        let built = &built;
        async move {
            call(
                built,
                Some(Who::Admin),
                "POST",
                ASSIGN_A,
                Some(&body(&license)),
            )
            .await
        }
    };

    let before = state_of(&built).await;
    let (answer, during) = while_another_session_holds_the_lock(
        &built,
        &format!("vezha:license-server:{server}"),
        attach(spare.clone()),
    )
    .await;
    assert_eq!(during, before, "server lock held: nothing is written");
    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text());

    let before = state_of(&built).await;
    let (answer, during) = while_another_session_holds_the_lock(
        &built,
        &format!("vezha:license:{other_spare}"),
        attach(other_spare.clone()),
    )
    .await;
    assert_eq!(during, before, "licence lock held: nothing is written");
    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text());
}

/// The write and its row are one statement: when the audit insert fails the write is not done and
/// the answer is the 500 of the write (nothing is half done, a retry is safe).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_audit_insert_fails_the_write_and_nothing_is_written() {
    let built = database_app().await;
    let spare = fixture_id(&built, "spare_license_id").await;
    let probe = connect_postgres(built.app.db.as_ref().unwrap().url(), "vezha82-audit-fault")
        .await
        .expect("connect");
    probe
        .batch_execute(
            "CREATE FUNCTION vezha82_fail_audit() RETURNS trigger LANGUAGE plpgsql AS \
             $f$ BEGIN RAISE EXCEPTION 'planted audit failure'; END $f$; \
             CREATE TRIGGER vezha82_fail_audit BEFORE INSERT ON audit_log \
             FOR EACH ROW EXECUTE FUNCTION vezha82_fail_audit();",
        )
        .await
        .expect("plant the failing audit table");
    let before = state_of(&built).await;
    let spare_body = format!(r#"{{"licenseId":"{spare}"}}"#);
    for (method, path, body) in [
        ("PUT", BLOCK_B, None),
        ("PUT", UNBLOCK_B, None),
        ("PUT", STICK_B, Some(r#"{"enabled":false}"#)),
        ("POST", ISSUE_B, Some(ISSUE_BODY)),
    ] {
        let failed = call(&built, Some(Who::Admin), method, path, body).await;
        assert_eq!(
            failed.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{method} {path}: {}",
            failed.text()
        );
        assert!(!failed.text().contains("planted"), "{}", failed.text());
    }
    let failed = call(
        &built,
        Some(Who::Admin),
        "POST",
        ASSIGN_A,
        Some(&spare_body),
    )
    .await;
    assert_eq!(
        failed.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        failed.text()
    );
    assert_eq!(state_of(&built).await, before, "nothing was written");

    // VEZHA-194: the owner's and the cluster Admin's attach write a row too, so the planted
    // failure fails them the same way and nothing changes
    for who in [Who::Owner, Who::ClusterAdmin] {
        let failed = call(&built, Some(who), "POST", ASSIGN_A, Some(&spare_body)).await;
        assert_eq!(
            failed.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{who:?}: {}",
            failed.text()
        );
        assert!(!failed.text().contains("planted"), "{}", failed.text());
        assert_eq!(state_of(&built).await, before, "{who:?}: nothing written");
    }
}

/// The plain tier, no database: each write is ONE statement with its audit row as a CTE (no
/// `BEGIN`, no second statement), the handlers run it once and leave the row to it.
///
/// VEZHA-29 S-RAW-11 (701.1): the two LICENCE writes of this scan (`ISSUE_LICENSE_SQL`, `ASSIGN_LICENSE_SQL`) are no longer statements of
/// the backend: they are units of the `Licences` port, scanned below
/// (`the_licence_writes_are_one_unit_with_their_audit_row_behind_the_port`). The two server-flag writes keep this scan as it was.
#[test]
fn each_server_write_is_one_statement_with_its_audit_row_in_it() {
    for (name, sql, action) in [
        (
            "SET_SERVER_PLATFORM_PAUSED_SQL",
            crate::SET_SERVER_PLATFORM_PAUSED_SQL,
            "'ServerBlock'",
        ),
        (
            "SET_SERVER_IP_STICK_MODE_SQL",
            crate::SET_SERVER_IP_STICK_MODE_SQL,
            "'ServerIpStickModeSet'",
        ),
    ] {
        assert!(sql.starts_with("WITH "), "{name}");
        assert!(!sql.contains(';'), "{name}: one statement only");
        assert!(!sql.to_uppercase().contains("BEGIN"), "{name}");
        assert_eq!(sql.matches("INSERT INTO audit_log").count(), 1, "{name}");
        assert!(sql.contains(action), "{name}: {action}");
        assert!(sql.contains("gen_random_uuid()"), "{name}");
    }
    assert!(
        crate::SET_SERVER_PLATFORM_PAUSED_SQL.contains("'ServerUnblock'"),
        "the same statement writes the unblock row"
    );

    let source = crate::source_corpus::MAIN;
    for (handler, statement) in [
        (
            "async fn set_server_platform_paused(",
            "SET_SERVER_PLATFORM_PAUSED_SQL",
        ),
        (
            "async fn admin_set_ip_stick_mode(",
            "SET_SERVER_IP_STICK_MODE_SQL",
        ),
    ] {
        let start = source.find(handler).expect(handler);
        let body = &source[start..];
        let body = &body[..body.find("\n}\n").unwrap()];
        assert_eq!(body.matches(statement).count(), 1, "{handler}");
        assert!(
            !body.contains("audit_server_write"),
            "{handler}: no second, best-effort write of the row"
        );
        assert!(
            !body.contains("BEGIN") && !body.contains("transaction"),
            "{handler}"
        );
    }
}

/// The body of `function` in `source`: from its `async fn` line to the closing brace at column 0.
fn body_of<'a>(source: &'a str, function: &str) -> &'a str {
    let start = source
        .find(function)
        .unwrap_or_else(|| panic!("{function}"));
    let body = &source[start..];
    &body[..body.find("\n}\n").expect("the end of the function")]
}

/// VEZHA-29 S-RAW-11, plain tier (the licence half of the scan above, re-pointed): the issue and the attach are ONE unit of the `Licences`
/// port. The adapter's unit is ONE transaction whose steps are the old statement's, in its order, with the audit row INSIDE it (written
/// from the same data, once, under the server's cluster, so a row that cannot be written fails the whole unit: the database tier of the
/// adapter plants that); the handlers call the unit once, after their refusals, and hold no SQL, no transaction and no second write.
#[test]
fn the_licence_writes_are_one_unit_with_their_audit_row_behind_the_port() {
    let adapter =
        &include_str!("../../../vezha-adapter-postgres/src/licences.rs").replace("\r\n", "\n");
    for (function, action, steps) in [
        (
            "async fn issue(",
            "\"LicenseIssue\"",
            // the order of the old CTE: the activation (`locked`), `released`, `new_license`, `new_assignment`, `audit`
            &[
                "lock_server(tx, request.server_id)",
                "set(servers::ingest_mode.eq(\"Active\"))",
                "set(server_license_assignments::deactivated_at.eq(today.nullable()))",
                "diesel::insert_into(licenses::table)",
                "diesel::insert_into(server_license_assignments::table)",
                "audit(",
            ][..],
        ),
        (
            "async fn assign(",
            "\"LicenseAssign\"",
            // `new_assignment`, `released`, `audit`, after the two locks and the row lock of the server
            &[
                "lock_server(tx, request.server_id)",
                "lock_licence(tx, request.licence_id)",
                ".for_key_share()",
                "diesel::insert_into(server_license_assignments::table)",
                "diesel::update(",
                "audit(",
            ][..],
        ),
    ] {
        let body = body_of(adapter, function);
        assert_eq!(
            // (VEZHA-29 S-RAW-11b, 701.1: a unit is `unit!(conn, progress, ..)`, whose ONE `conn.transaction` is the macro's:
            // `the_licence_units_are_one_transaction_each_by_the_unit_macro` pins that)
            body.matches("unit!(conn, progress,").count(),
            1,
            "{function}: ONE transaction"
        );
        assert_eq!(
            body.matches(action).count(),
            1,
            "{function}: ONE audit row ({action})"
        );
        let mut at = 0;
        for step in steps {
            let found = body[at..]
                .find(step)
                .unwrap_or_else(|| panic!("{function}: `{step}` after byte {at}"));
            at += found + step.len();
        }
    }

    let source = crate::source_corpus::MAIN;
    for (handler, call) in [
        ("async fn issue_license_to_server(", ".issue("),
        ("async fn assign_license_to_server(", ".assign("),
    ] {
        let body = body_of(source, handler);
        assert_eq!(
            body.matches(call).count(),
            1,
            "{handler}: the unit is called once"
        );
        for forbidden in [
            ".begin()",
            ".commit()",
            ".execute(",
            ".query(",
            ".query_opt(",
            "business_db",
            "tokio_postgres",
            "lock_server_licenses",
        ] {
            assert!(!body.contains(forbidden), "{handler}: `{forbidden}`");
        }
    }
    let issue = body_of(source, "async fn issue_license_to_server(");
    let run = issue.find(".issue(").unwrap();
    for refusal in [
        "is_valid_license_level(&payload.level)",
        "0x00080041",
        "0x00080035",
        "0x00080036",
    ] {
        assert!(
            issue.find(refusal).expect(refusal) < run,
            "{refusal} comes before the write"
        );
    }
}

/// VEZHA-194, plain tier: the attach writes its audit row for EVERY caller. The platform-admin-only gate of VEZHA-82 (a NULL actor for
/// owners and Admins) is gone: the handler always hands the unit the caller, and the unit writes it as the actor.
///
/// VEZHA-29 S-RAW-11 (701.1): this scan read `ASSIGN_LICENSE_SQL` (`$4::uuid, 'LicenseAssign'`); the statement is the port's now.
#[test]
fn the_attach_statement_audits_every_caller_not_only_a_platform_admin() {
    let adapter =
        &include_str!("../../../vezha-adapter-postgres/src/licences.rs").replace("\r\n", "\n");
    let unit = body_of(adapter, "async fn assign(");
    assert!(
        // (VEZHA-29 S-RAW-11b, 701.1: whitespace-free, the layout is rustfmt's and the unit is a `unit!` block now)
        crate::source_corpus::squashed(unit).contains("request.caller,\"LicenseAssign\""),
        "the actor of the audit row is the caller the handler bound"
    );
    assert!(
        !unit.contains("is_admin"),
        "the unit does not pick the actor by the caller's kind"
    );
    let source = crate::source_corpus::MAIN;
    let body = body_of(source, "async fn assign_license_to_server(");
    assert!(
        !body.contains("is_admin"),
        "the handler no longer picks the actor by the caller's kind"
    );
    assert!(
        body.contains("caller: auth.user_id"),
        "the caller is bound as the actor"
    );
}

/// VEZHA-194, plain tier: swagger.json documents the route where it is routed (it listed
/// `/api/servers/{server_id}/license-assignments`, a path no router serves) and the answers the
/// handler gives. The route inventory is the oracle for the path, the handler source for the codes.
#[test]
fn swagger_documents_the_routed_license_assignments_path_and_its_answers() {
    const ROUTED: &str = "/api/clusters/{cluster_id}/servers/{server_id}/license-assignments";
    let inventory = include_str!("../route_inventory.snap");
    assert!(
        inventory.contains(&format!(
            "route {ROUTED} => get:list_server_license_assignments,post:assign_license_to_server"
        )),
        "the route moved: update this test"
    );
    let spec: serde_json::Value =
        serde_json::from_str(include_str!("../swagger.json")).expect("swagger json");
    let paths = spec["paths"].as_object().expect("paths");
    assert!(
        !paths.contains_key("/api/servers/{server_id}/license-assignments"),
        "the unrouted path is gone"
    );
    let entry = &paths[ROUTED];
    assert!(entry["get"].is_object());
    let post = &entry["post"];
    let statuses: Vec<&str> = post["responses"]
        .as_object()
        .expect("responses")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        statuses,
        ["201", "400", "401", "403", "404", "422", "500"],
        "the documented statuses"
    );
    let source = crate::source_corpus::MAIN;
    let start = source
        .find("async fn assign_license_to_server(")
        .expect("handler");
    let body = &source[start..];
    let body = &body[..body.find("\n}\n").unwrap()];
    let describe = |status: &str| {
        post["responses"][status]["description"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    };
    // the codes the handler itself answers with, each under its status
    assert!(
        body.contains("0x00080039"),
        "the handler answers 0x00080039"
    );
    assert!(
        describe("404").contains("0x00080039"),
        "404 documents 0x00080039"
    );
    // VEZHA-33 D3: the 400 "license assignments require a database" (0x00080037) is gone: without
    // a business database the route answers the pool's 503 like every converted route
    assert!(
        !body.contains("0x00080037"),
        "the handler no longer answers 0x00080037"
    );
    assert!(
        !describe("400").contains("0x00080037"),
        "the 400 no longer documents 0x00080037"
    );
    // the role gate and the uuid parse (helpers): 403 for a member below Admin or a non-member,
    // 404 for an unknown server, 400 for a malformed id
    for (status, code) in [
        ("403", "0x00FF0004"),
        ("403", "0x00FF0005"),
        ("404", "0x00FF0003"),
        ("400", "0x00FF0006"),
    ] {
        assert!(describe(status).contains(code), "{status} documents {code}");
    }
    assert!(
        post["description"]
            .as_str()
            .unwrap_or_default()
            .contains("LicenseAssign"),
        "the audit row of every successful attach is documented"
    );
    for (name, schema) in [
        (
            "AssignLicenseRequest",
            &spec["components"]["schemas"]["AssignLicenseRequest"],
        ),
        (
            "ServerLicenseAssignmentResponse",
            &spec["components"]["schemas"]["ServerLicenseAssignmentResponse"],
        ),
    ] {
        assert!(schema.is_object(), "{name}");
    }
}

// ---- VEZHA-82 QA ------------------------------------------------------------------------

/// The premise of the audit CTEs: a server always has a cluster, so `INSERT ... SELECT
/// upd.cluster_id` can never meet a NULL for the NOT NULL column (which would fail the write with
/// a 500). Pinned from the live schema, with the attempt to break it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_always_has_a_cluster_so_the_audit_row_never_meets_a_null() {
    let built = database_app().await;
    assert_eq!(
        scalar(
            &built,
            "SELECT string_agg(table_name || '.' || column_name || '=' || is_nullable, ',' \
                    ORDER BY table_name, column_name) \
             FROM information_schema.columns \
             WHERE (table_name = 'servers' AND column_name = 'cluster_id') \
                OR (table_name = 'audit_log' AND column_name IN ('cluster_id', 'actor_id'))"
        )
        .await,
        "audit_log.actor_id=NO,audit_log.cluster_id=NO,servers.cluster_id=NO"
    );
    let probe = connect_postgres(built.app.db.as_ref().unwrap().url(), "vezha82-null-cluster")
        .await
        .expect("connect");
    let server = fixture_id(&built, "other_server_id").await;
    let refused = probe
        .batch_execute(&format!(
            "UPDATE servers SET cluster_id = NULL WHERE id = '{server}'"
        ))
        .await;
    assert!(refused.is_err(), "a server without a cluster cannot exist");
}

/// The audit list takes no action filter: `?action=` is ignored (the query struct reads page,
/// pageSize, from, to), so the new actions are listed with the rest, verbatim, and no row is
/// hidden by such a parameter.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_audit_list_returns_the_new_actions_and_ignores_an_action_filter() {
    let built = database_app().await;
    for (method, path, body) in [
        ("PUT", BLOCK_B, None),
        ("PUT", STICK_B, Some(r#"{"enabled":false}"#)),
        ("POST", ISSUE_B, Some(ISSUE_BODY)),
    ] {
        let done = call(&built, Some(Who::Admin), method, path, body).await;
        assert!(done.status.is_success(), "{method} {path}: {}", done.text());
    }
    for query in [
        "",
        "?action=ServerBlock",
        "?action=LicenseIssue&pageSize=50",
    ] {
        let listed = call(
            &built,
            Some(Who::Admin),
            "GET",
            &format!("/api/clusters/{{other_cluster_id}}/audit{query}"),
            None,
        )
        .await;
        assert_eq!(listed.status, StatusCode::OK, "{query}: {}", listed.text());
        let body = listed.json();
        let mut actions: Vec<String> = body["items"]
            .as_array()
            .expect("items")
            .iter()
            .map(|row| row["action"].as_str().expect("action").to_string())
            .collect();
        actions.sort();
        assert_eq!(
            actions,
            ["LicenseIssue", "ServerBlock", "ServerIpStickModeSet"],
            "{query}: every action listed, none filtered out"
        );
        for row in body["items"].as_array().unwrap() {
            assert_eq!(row["actorType"], "User");
            assert_eq!(row["resourceType"], "Server");
            assert!(row["ip"].as_str().is_some_and(|ip| !ip.is_empty()), "{row}");
        }
    }
}

/// Criterion 2: the existing route of an owner or Admin that writes the same column
/// (`PUT /api/clusters/{c}/servers/{id}/pause`) is not changed by the audit of `block`: it still
/// writes no row, for the owner, the Admin and (owner note: the cluster routes are unaudited for
/// every caller, a platform admin who passes their gate included) for a platform admin.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_cluster_pause_route_writes_no_row_for_anyone() {
    let built = database_app().await;
    let before = total_rows(&built).await;
    for (who, paused) in [
        (Who::Owner, true),
        (Who::ClusterAdmin, false),
        (Who::Admin, true),
    ] {
        let done = call(
            &built,
            Some(who),
            "PUT",
            "/api/clusters/{cluster_id}/servers/{server_id}/pause",
            Some(&format!(r#"{{"platformPaused":{paused}}}"#)),
        )
        .await;
        assert_eq!(done.status, StatusCode::OK, "{who:?}: {}", done.text());
    }
    assert_eq!(total_rows(&built).await, before, "no audit row, as before");
}

/// Concurrent writes of one server are each a write of their own: one row per write, none lost
/// and none doubled (the row is written by the statement, not by a second step that could be
/// skipped or repeated).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn concurrent_writes_leave_one_row_each() {
    let built = database_app().await;
    let before = total_rows(&built).await;
    let calls = (0..6).map(|i| {
        let built = &built;
        async move {
            if i % 2 == 0 {
                call(built, Some(Who::Admin), "PUT", BLOCK_B, None).await
            } else {
                call(built, Some(Who::Admin), "PUT", UNBLOCK_B, None).await
            }
        }
    });
    for done in futures_util::future::join_all(calls).await {
        assert_eq!(done.status, StatusCode::NO_CONTENT, "{}", done.text());
    }
    assert_eq!(rows_of(&built, "ServerBlock").await, 3);
    assert_eq!(rows_of(&built, "ServerUnblock").await, 3);
    assert_eq!(total_rows(&built).await, before + 6);
}
