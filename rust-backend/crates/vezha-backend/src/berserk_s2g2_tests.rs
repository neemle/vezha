//! BERSERK RUN 1, STAGE 2, group 2: the tests the run owed for VEZHA-76 (licence assignment on
//! the database's today), VEZHA-164 (a trial is bound to one server) and VEZHA-81 (a deleted
//! owner's cluster is refused to its members). Every test names the debt item it pays in
//! `rust-backend/TESTING.md` ("BERSERK stage 2" under the ticket) and fails when the behaviour
//! it names is removed (the planted failures are recorded there).
//!
//! Everything here runs on the database tier (the real router, real SQL, the cluster fixture of
//! the clusters suite); dates are the DATABASE's (`CURRENT_DATE`), never the test's clock.

use axum::http::StatusCode;

use crate::characterization::{
    Built, Env, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of, scalar,
};
use crate::http_characterization_clusters_tests::SUITE;
use crate::licence_resolver::Level;

const ASSIGNMENTS: &str = "/api/clusters/{cluster_id}/servers/{server_id}/license-assignments";
const DB_ASSIGNMENTS: &str =
    "/api/clusters/{cluster_id}/servers/{db_server_id}/license-assignments";

/// Runs statements (templates: `{name}` ids resolved) on a probe connection.
async fn sql(built: &Built, statements: &str) {
    built.exec_sql("berserk-s2g2-probe", statements).await;
}

/// The licence the resolver finds for `server` on the database's own day.
async fn licence_of(built: &Built, server: uuid::Uuid) -> Option<(Level, String)> {
    let probe = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "berserk-s2g2-resolver",
    )
    .await
    .expect("connect the probe");
    crate::grpc_modes::load_licence_of_server(&probe, server)
        .await
        .expect("load the licence of the server")
        .licence
        .map(|l| (l.level, crate::datetime::day_to_string(l.expires_on)))
}

// ---------------------------------------------------------------------------------------------
// VEZHA-76: the new assignment starts on the database's today, whatever the licence's own dates
// ---------------------------------------------------------------------------------------------

/// VEZHA-76 debt: the expiry side. The assignment is written on the database's today
/// (`activates_at = CURRENT_DATE`, the old one closed with the same date) and the RESOLVER then
/// applies the licence's own dates: a licence whose last valid day is today licenses the server
/// at once (and its expiry says today), a licence that ended yesterday or starts tomorrow is
/// assigned (201: assigning does not look at the licence's dates) but licenses nothing, and a
/// licence that starts today licenses at once. Before VEZHA-76 (`CURRENT_DATE + 1`) the first and
/// the last case were a gap day: the server was unlicensed until tomorrow.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_licence_assigned_today_licenses_from_today_by_its_own_start_and_end_dates() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let server = fixture.id("server_id");
    let (total, spare) = (
        fixture.id("license_id").to_string(),
        fixture.id("spare_license_id").to_string(),
    );
    // (what the licence's dates are, the SET of the licence, what the resolver finds). Since the
    // BERSERK fix batch 1 a licence that is NOT in force today (ended, or starts tomorrow) does
    // not release the previous assignment: the server keeps its Total licence (it used to have
    // none, the original VEZHA-76 gap).
    let cases: [(&str, &str, Option<Level>); 4] = [
        (
            "its last valid day is today",
            "start_date = CURRENT_DATE - 30, end_date = CURRENT_DATE",
            Some(Level::L360),
        ),
        (
            "it ended yesterday",
            "start_date = CURRENT_DATE - 60, end_date = CURRENT_DATE - 1",
            Some(Level::Total),
        ),
        (
            "it starts tomorrow",
            "start_date = CURRENT_DATE + 1, end_date = CURRENT_DATE + 31",
            Some(Level::Total),
        ),
        (
            "it starts today",
            "start_date = CURRENT_DATE, end_date = CURRENT_DATE + 30",
            Some(Level::L360),
        ),
    ];
    for (label, set, expected) in cases {
        let released = expected == Some(Level::L360);
        sql(
            &built,
            &format!("UPDATE licenses SET {set} WHERE id = '{spare}'"),
        )
        .await;
        let body = format!(r#"{{"licenseId":"{spare}"}}"#);
        let assigned = call(&built, Some(Who::Owner), "POST", ASSIGNMENTS, Some(&body)).await;
        assert_eq!(
            assigned.status,
            StatusCode::CREATED,
            "{label}: {}",
            assigned.text()
        );
        // the row is written with the database's today and the one before it is closed today
        assert_eq!(
            scalar(
                &built,
                &format!(
                    "SELECT (activates_at = CURRENT_DATE AND deactivated_at IS NULL)::text \
                     FROM server_license_assignments \
                     WHERE server_id = '{{server_id}}' AND license_id = '{spare}' \
                       AND deactivated_at IS NULL"
                )
            )
            .await,
            "true",
            "{label}: the new assignment starts on the database's today"
        );
        assert_eq!(
            scalar(
                &built,
                &format!(
                    "SELECT count(*)::text FROM server_license_assignments \
                     WHERE server_id = '{{server_id}}' AND deactivated_at IS NULL \
                       AND license_id <> '{spare}'"
                )
            )
            .await,
            if released { "0" } else { "1" },
            "{label}: the previous assignment is closed only when the new licence is in force today"
        );
        let found = licence_of(&built, server).await;
        assert_eq!(
            found.as_ref().map(|(level, _)| *level),
            expected,
            "{label}: what the resolver finds today"
        );
        if released {
            let (_, expires) = found.expect("a licence");
            let today = scalar(&built, "SELECT CURRENT_DATE::text").await;
            let end = scalar(
                &built,
                &format!("SELECT end_date::text FROM licenses WHERE id = '{spare}'"),
            )
            .await;
            assert_eq!(expires, end, "{label}: the expiry is the licence's own end");
            if label == "its last valid day is today" {
                assert_eq!(expires, today, "{label}: the last valid day is today");
            }
        }
        // back to the long Total licence: licensed at once again
        let body = format!(r#"{{"licenseId":"{total}"}}"#);
        let back = call(&built, Some(Who::Owner), "POST", ASSIGNMENTS, Some(&body)).await;
        assert_eq!(back.status, StatusCode::CREATED, "{label}: {}", back.text());
        assert_eq!(
            licence_of(&built, server).await.map(|(level, _)| level),
            Some(Level::Total),
            "{label}: and Total again from the same day"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// VEZHA-164: a trial licence is bound to one server (the route, not only the statement)
// ---------------------------------------------------------------------------------------------

/// VEZHA-164 debt: "attach refusal only tested by calling ASSIGN_LICENSE_SQL, no HTTP route
/// test". The fixture's Total licence A is marked as the customer's trial and web holds it:
/// attaching it to db-01 through the route (owner, cluster Admin, platform admin alike) is the
/// answer of an unknown licence (404 0x00080039) and writes nothing; the same licence on web
/// again is fine; once web's assignment is closed nobody holds the trial and db-01 may take it;
/// and an unmarked licence is never held back (the control).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_trial_licence_is_refused_to_a_second_server_over_the_route_while_the_first_holds_it() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let total = fixture.id("license_id").to_string();
    let body = format!(r#"{{"licenseId":"{total}"}}"#);
    let rows = "SELECT coalesce(string_agg(server_id::text || '/' || license_id::text || '/' || \
                coalesce(deactivated_at::text, 'active') || '/' || activates_at::text, ',' \
                ORDER BY id::text), '') FROM server_license_assignments";
    let audit = "SELECT count(*)::text FROM audit_log WHERE action = 'LicenseAssign'";
    sql(
        &built,
        &format!("UPDATE licenses SET is_trial = TRUE WHERE id = '{total}'"),
    )
    .await;
    // web holds A (the fixture): attaching A to db-01 is refused, whoever asks, and changes nothing
    let (rows_before, audit_before) = (scalar(&built, rows).await, scalar(&built, audit).await);
    for who in [Who::Owner, Who::ClusterAdmin, Who::Admin] {
        let refused = call(&built, Some(who), "POST", DB_ASSIGNMENTS, Some(&body)).await;
        assert_eq!(
            (refused.status, code_of(&refused).as_deref()),
            (StatusCode::NOT_FOUND, Some("0x00080039")),
            "{who:?}: {}",
            refused.text()
        );
    }
    assert_eq!(
        scalar(&built, rows).await,
        rows_before,
        "a refused attach changes no assignment"
    );
    assert_eq!(
        scalar(&built, audit).await,
        audit_before,
        "a refused attach writes no audit row"
    );
    // the same server may take it again (it is the holder)
    let again = call(&built, Some(Who::Owner), "POST", ASSIGNMENTS, Some(&body)).await;
    assert_eq!(again.status, StatusCode::CREATED, "{}", again.text());
    // an unmarked licence held by web is attachable to another server: the clause is the trial's
    sql(
        &built,
        &format!("UPDATE licenses SET is_trial = FALSE WHERE id = '{total}'"),
    )
    .await;
    let control = call(
        &built,
        Some(Who::Owner),
        "POST",
        DB_ASSIGNMENTS,
        Some(&body),
    )
    .await;
    assert_eq!(control.status, StatusCode::CREATED, "{}", control.text());
    // marked again, and now BOTH hold it (web from the fixture, db-01 from the control): a server
    // is refused while ANOTHER server holds the trial, so web is refused because db-01 holds it
    sql(
        &built,
        &format!("UPDATE licenses SET is_trial = TRUE WHERE id = '{total}'"),
    )
    .await;
    let refused = call(&built, Some(Who::Owner), "POST", ASSIGNMENTS, Some(&body)).await;
    assert_eq!(
        refused.status,
        StatusCode::NOT_FOUND,
        "db-01 holds the trial and web asks: {}",
        refused.text()
    );
    // db-01 lets go: web, the only holder left, may take it again
    sql(
        &built,
        "UPDATE server_license_assignments SET deactivated_at = CURRENT_DATE \
         WHERE server_id = '{db_server_id}' AND deactivated_at IS NULL",
    )
    .await;
    let web_again = call(&built, Some(Who::Owner), "POST", ASSIGNMENTS, Some(&body)).await;
    assert_eq!(
        web_again.status,
        StatusCode::CREATED,
        "{}",
        web_again.text()
    );
    let refused = call(
        &built,
        Some(Who::Owner),
        "POST",
        DB_ASSIGNMENTS,
        Some(&body),
    )
    .await;
    assert_eq!(
        refused.status,
        StatusCode::NOT_FOUND,
        "web holds the trial and db-01 asks: {}",
        refused.text()
    );
    // web lets go: nobody holds the trial, db-01 may take it
    sql(
        &built,
        "UPDATE server_license_assignments SET deactivated_at = CURRENT_DATE \
         WHERE server_id = '{server_id}' AND deactivated_at IS NULL",
    )
    .await;
    let free = call(
        &built,
        Some(Who::Owner),
        "POST",
        DB_ASSIGNMENTS,
        Some(&body),
    )
    .await;
    assert_eq!(
        free.status,
        StatusCode::CREATED,
        "nobody holds the trial: {}",
        free.text()
    );
}

// ---------------------------------------------------------------------------------------------
// VEZHA-81: a deleted owner's cluster, the routes the first run did not ask
// ---------------------------------------------------------------------------------------------

/// The counts a refused call must not move.
const SIDE_EFFECTS: &str = "SELECT (SELECT count(*) FROM cluster_members) || '/' || \
    (SELECT count(*) FROM cluster_join_otps) || '/' || (SELECT count(*) FROM otps) || '/' || \
    (SELECT count(*) FROM alert_rules) || '/' || (SELECT count(*) FROM alert_rule_groups) || '/' || \
    (SELECT count(*) FROM process_favorites) || '/' || (SELECT count(*) FROM servers) || '/' || \
    (SELECT count(*) FROM audit_log) || '/' || (SELECT count(*) FROM cluster_invitations)";

/// The rule routes and the write routes a member uses, with the bodies a member would send.
const WRITE_ROUTES: &[(&str, &str, Option<&str>)] = &[
    (
        "POST",
        "/api/clusters/{cluster_id}/members",
        Some(r#"{"email":"outsider@vezha.test","role":"Viewer"}"#),
    ),
    (
        "PUT",
        "/api/clusters/{cluster_id}/members/{user_id}",
        Some(r#"{"role":"Manager"}"#),
    ),
    (
        "DELETE",
        "/api/clusters/{cluster_id}/members/{user_id}",
        None,
    ),
    (
        "POST",
        "/api/clusters/{cluster_id}/invitations",
        Some(r#"{"email":"someone@vezha.test","role":"Viewer"}"#),
    ),
    (
        "POST",
        "/api/clusters/{cluster_id}/servers/generate-otp",
        None,
    ),
    (
        "PUT",
        "/api/clusters/{cluster_id}/servers/{server_id}",
        Some(r#"{"name":"web-renamed"}"#),
    ),
    (
        "PUT",
        "/api/clusters/{cluster_id}/servers/{server_id}/pause",
        Some(r#"{"platformPaused":true}"#),
    ),
    (
        "POST",
        "/api/clusters/{cluster_id}/servers/{server_id}/reconnect-otp",
        None,
    ),
    (
        "POST",
        "/api/clusters/{cluster_id}/alert-rules",
        Some(
            r#"{"clusterId":"{cluster_id}","metricKey":"cpu.total","dimensionFilterJson":"{\"core\":\"all\"}","comparator":"Above","warnEnabled":true,"warnThreshold":70,"critEnabled":true,"critThreshold":90,"cooldownSeconds":600,"channelsJson":"[\"email\"]"}"#,
        ),
    ),
    (
        "POST",
        "/api/clusters/{cluster_id}/alert-rule-groups",
        Some(
            r#"{"clusterId":"{cluster_id}","name":"disk and load","cooldownSeconds":120,"channelsJson":"[\"email\"]"}"#,
        ),
    ),
    (
        "POST",
        "/api/clusters/{cluster_id}/process-favorites",
        Some(
            r#"{"clusterId":"{cluster_id}","cmdlinePattern":"redis-server","displayName":"redis"}"#,
        ),
    ),
    (
        "POST",
        "/api/clusters/{cluster_id}/servers/{server_id}/license-assignments",
        Some(r#"{"licenseId":"{spare_license_id}"}"#),
    ),
];

/// VEZHA-81 debt: "missing tests: write routes beyond PUT cluster (member add/remove, rule/favorite
/// writes, OTP mint)". After the owner is deleted every WRITE route a member uses answers a
/// Cluster Admin and a Manager exactly as it answers an outsider (status, body, content type)
/// and writes nothing (no member, OTP, rule, group, favorite, invitation, server or audit row);
/// before the delete the Cluster Admin's own writes do work on most of them (the control that
/// the list is real). A platform admin keeps the access.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_deleted_owners_cluster_refuses_the_write_routes_of_its_members_and_writes_nothing() {
    assert_clean_environment();
    // control: with an active owner a cluster Admin's writes work (a fresh database for it)
    let control = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let mut worked = 0;
    for (method, path, body) in WRITE_ROUTES {
        let answer = call(&control, Some(Who::ClusterAdmin), method, path, *body).await;
        if answer.status.is_success() {
            worked += 1;
        }
    }
    assert!(
        worked >= 8,
        "before the delete the cluster Admin's writes work ({worked} of {})",
        WRITE_ROUTES.len()
    );

    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    sql(
        &built,
        "UPDATE app_users SET deleted_at = NOW() WHERE id = '{owner_user_id}'",
    )
    .await;
    let before = scalar(&built, SIDE_EFFECTS).await;
    for member in [Who::ClusterAdmin, Who::Manager] {
        for (method, path, body) in WRITE_ROUTES {
            let stranger = call(&built, Some(Who::Outsider), method, path, *body).await;
            let answer = call(&built, Some(member), method, path, *body).await;
            assert_ne!(
                answer.status,
                StatusCode::OK,
                "{member:?} {method} {path} after the delete"
            );
            assert!(
                !answer.status.is_success(),
                "{member:?} {method} {path}: {}",
                answer.text()
            );
            assert_eq!(
                (answer.status, answer.text(), answer.header("content-type")),
                (
                    stranger.status,
                    stranger.text(),
                    stranger.header("content-type")
                ),
                "{member:?} {method} {path} reads as the outsider's answer"
            );
        }
    }
    assert_eq!(
        scalar(&built, SIDE_EFFECTS).await,
        before,
        "the refused writes changed nothing"
    );
    // a platform admin is not refused (the exemption): the same cluster Admin routes work
    let admin = call(
        &built,
        Some(Who::Admin),
        "PUT",
        "/api/clusters/{cluster_id}/servers/{server_id}",
        Some(r#"{"name":"web-by-admin"}"#),
    )
    .await;
    assert_eq!(admin.status, StatusCode::OK, "{}", admin.text());
}

/// VEZHA-81 debt: "HTTP-level grant holder". `cluster_access_grants` is a table of older
/// deployments (the schema never creates it): a grant holder ranks as an Owner on the gates, so
/// without the rule a deleted owner's cluster would stay open to every holder. The holder reads
/// and writes while the owner is active (the control), and once the owner is deleted every route
/// answers the holder exactly as it answered the same person before the grant (an outsider).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_grant_holder_of_a_deleted_owners_cluster_is_refused_like_an_outsider_over_http() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    const ROUTES: &[(&str, &str, Option<&str>)] = &[
        ("GET", "/api/clusters/{cluster_id}", None),
        ("GET", "/api/clusters/{cluster_id}/my-role", None),
        ("GET", "/api/clusters/{cluster_id}/members", None),
        ("GET", "/api/clusters/{cluster_id}/servers", None),
        (
            "GET",
            "/api/clusters/{cluster_id}/servers/{server_id}",
            None,
        ),
        ("GET", "/api/clusters/{cluster_id}/alert-rules", None),
        ("GET", "/api/clusters/{cluster_id}/stats", None),
        (
            "PUT",
            "/api/clusters/{cluster_id}",
            Some(r#"{"name":"fixture-cluster"}"#),
        ),
        (
            "PUT",
            "/api/clusters/{cluster_id}/servers/{server_id}",
            Some(r#"{"name":"web-by-holder"}"#),
        ),
        (
            "POST",
            "/api/clusters/{cluster_id}/servers/generate-otp",
            None,
        ),
    ];
    // the answers of the same person with no grant (an outsider), owner active
    let mut outsider = Vec::new();
    for (method, path, body) in ROUTES {
        let answer = call(&built, Some(Who::Outsider), method, path, *body).await;
        assert!(
            !answer.status.is_success(),
            "an outsider {method} {path}: {}",
            answer.text()
        );
        outsider.push((answer.status, answer.text()));
    }
    sql(
        &built,
        "CREATE TABLE IF NOT EXISTS cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL); \
         INSERT INTO cluster_access_grants (cluster_id, user_id) VALUES ('{cluster_id}', '{outsider_user_id}')",
    )
    .await;
    // the control: the grant opens the cluster while the owner is active
    let opened = call(
        &built,
        Some(Who::Outsider),
        "GET",
        "/api/clusters/{cluster_id}",
        None,
    )
    .await;
    assert_eq!(
        opened.status,
        StatusCode::OK,
        "the holder reads the cluster of an active owner: {}",
        opened.text()
    );
    let role = call(
        &built,
        Some(Who::Outsider),
        "GET",
        "/api/clusters/{cluster_id}/servers",
        None,
    )
    .await;
    assert_eq!(role.status, StatusCode::OK, "{}", role.text());
    // the owner is deleted: the holder gets the outsider's answers, route by route
    sql(
        &built,
        "UPDATE app_users SET deleted_at = NOW() WHERE id = '{owner_user_id}'",
    )
    .await;
    let before = scalar(&built, SIDE_EFFECTS).await;
    for ((method, path, body), (status, text)) in ROUTES.iter().zip(&outsider) {
        let answer = call(&built, Some(Who::Outsider), method, path, *body).await;
        assert_eq!(
            (answer.status, answer.text()),
            (*status, text.clone()),
            "the grant holder {method} {path} after the owner's delete"
        );
    }
    assert_eq!(
        scalar(&built, SIDE_EFFECTS).await,
        before,
        "the holder's refused calls changed nothing"
    );
    let listed = call(&built, Some(Who::Outsider), "GET", "/api/clusters", None).await;
    assert!(
        !listed.text().contains("fixture-cluster"),
        "the holder's list does not show the cluster: {}",
        listed.text()
    );
    // clearing the mark gives the holder the cluster back at once
    sql(
        &built,
        "UPDATE app_users SET deleted_at = NULL WHERE id = '{owner_user_id}'",
    )
    .await;
    let restored = call(
        &built,
        Some(Who::Outsider),
        "GET",
        "/api/clusters/{cluster_id}",
        None,
    )
    .await;
    assert_eq!(restored.status, StatusCode::OK, "{}", restored.text());
}

// ---------------------------------------------------------------------------------------------
// In-memory twins (no database): VEZHA-125 rule routes, VEZHA-81 my-role
// ---------------------------------------------------------------------------------------------

async fn mem_call(
    built: &Built,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> crate::http_harness::HttpResponse {
    let mut request = crate::http_harness::TestRequest::new(method, path)
        .client_ip(&crate::http_harness::next_client_ip())
        .bearer(token);
    if let Some(body) = body {
        request = request.json_body(body);
    }
    built.app.fetch(request).await
}

pub(crate) const MEM_RULE: &str = r#"{"clusterId":"{c}","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":70,"critEnabled":false}"#;

/// VEZHA-125 debt "in-memory twins (0x00050008, 0x0005000C) only source-scanned" and VEZHA-81 debt
/// "in-memory HTTP path": the in-memory store has no member roles beyond a row per member; the
/// ownership rule of the rule routes and the deleted-owner rule of `my-role` hold there too.
#[tokio::test]
async fn in_memory_the_rule_routes_and_my_role_follow_the_ownership_and_deleted_owner_rules() {
    use crate::oidc_stub::TokenSpec;
    assert_clean_environment();
    let built = crate::characterization::build_memory_app(Env::Plain, &TestDirs::create()).await;
    let owner = built.app.stub.mint(&TokenSpec::user("owner@vezha.test"));
    let other = built.app.stub.mint(&TokenSpec::user("other@vezha.test"));
    let admin = built
        .app
        .stub
        .mint(&crate::characterization::token_spec(Who::Admin, None));
    let created = mem_call(
        &built,
        &owner,
        "POST",
        "/api/clusters",
        Some(r#"{"name":"in-memory"}"#),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let cluster = created.json()["id"].as_str().expect("an id").to_string();
    let cluster_id = uuid::Uuid::parse_str(&cluster).expect("a uuid");
    // provision the other user (the first request creates it) and find it in the store
    let provisioned = mem_call(&built, &other, "GET", "/api/clusters", None).await;
    assert_eq!(provisioned.status, StatusCode::OK, "{}", provisioned.text());
    let other_id = {
        let store = built.app.state.store.read().await;
        store
            .users
            .values()
            .find(|u| u.email == "other@vezha.test")
            .expect("the other user was provisioned")
            .id
    };
    let rule_body = MEM_RULE.replace("{c}", &cluster);
    let new_rule = || async {
        let made = mem_call(
            &built,
            &owner,
            "POST",
            &format!("/api/clusters/{cluster}/alert-rules"),
            Some(&rule_body),
        )
        .await;
        assert!(made.status.is_success(), "{}", made.text());
        made.json()["id"].as_str().expect("a rule id").to_string()
    };
    let update = r#"{"warnThreshold":65}"#;
    // a non-member is refused with the route's own 403, a platform admin and the owner may
    let id = new_rule().await;
    let path = format!("/api/clusters/{cluster}/alert-rules/{id}");
    let refused = mem_call(&built, &other, "PUT", &path, Some(update)).await;
    assert_eq!(
        (refused.status, code_of(&refused).as_deref()),
        (StatusCode::FORBIDDEN, Some("0x00050008")),
        "{}",
        refused.text()
    );
    let refused = mem_call(&built, &other, "DELETE", &path, None).await;
    assert_eq!(
        (refused.status, code_of(&refused).as_deref()),
        (StatusCode::FORBIDDEN, Some("0x0005000C")),
        "{}",
        refused.text()
    );
    // as a member (Viewer) who is not the creator: still refused
    {
        let mut store = built.app.state.store.write().await;
        store
            .cluster_members
            .entry(cluster_id)
            .or_default()
            .insert(other_id, "Viewer".to_string());
    }
    let refused = mem_call(&built, &other, "PUT", &path, Some(update)).await;
    assert_eq!(
        (refused.status, code_of(&refused).as_deref()),
        (StatusCode::FORBIDDEN, Some("0x00050008")),
        "{}",
        refused.text()
    );
    let refused = mem_call(&built, &other, "DELETE", &path, None).await;
    assert_eq!(
        (refused.status, code_of(&refused).as_deref()),
        (StatusCode::FORBIDDEN, Some("0x0005000C")),
        "{}",
        refused.text()
    );
    for (who, token) in [("the platform admin", &admin), ("the owner", &owner)] {
        let updated = mem_call(&built, token, "PUT", &path, Some(update)).await;
        assert!(updated.status.is_success(), "{who}: {}", updated.text());
    }
    let deleted = mem_call(&built, &admin, "DELETE", &path, None).await;
    assert!(deleted.status.is_success(), "{}", deleted.text());
    let id = new_rule().await;
    let path = format!("/api/clusters/{cluster}/alert-rules/{id}");
    let deleted = mem_call(&built, &owner, "DELETE", &path, None).await;
    assert!(deleted.status.is_success(), "{}", deleted.text());

    // my-role: the member reads its role while the owner is active ...
    let my_role = format!("/api/clusters/{cluster}/my-role");
    let role = mem_call(&built, &other, "GET", &my_role, None).await;
    assert_eq!(role.status, StatusCode::OK, "{}", role.text());
    assert_eq!(role.json()["role"], "Viewer", "{}", role.text());
    let listed = mem_call(&built, &other, "GET", "/api/clusters", None).await;
    assert!(listed.text().contains("in-memory"), "{}", listed.text());
    // ... and has none once the owner is deleted; a platform admin still has the cluster
    let shared_store = &built.app.state.store;
    let set_deleted = |deleted: bool| async move {
        let mut store = shared_store.write().await;
        let owner = store
            .clusters
            .get(&cluster_id)
            .expect("the cluster")
            .owner_id;
        store.users.get_mut(&owner).expect("the owner").deleted_at =
            deleted.then(crate::datetime::now);
    };
    set_deleted(true).await;
    let role = mem_call(&built, &other, "GET", &my_role, None).await;
    assert_eq!(
        (role.status, code_of(&role).as_deref()),
        (StatusCode::FORBIDDEN, Some("0x00020038")),
        "{}",
        role.text()
    );
    let listed = mem_call(&built, &other, "GET", "/api/clusters", None).await;
    assert!(
        !listed.text().contains("in-memory"),
        "the cluster is gone from the member's list: {}",
        listed.text()
    );
    let by_admin = mem_call(&built, &admin, "GET", &my_role, None).await;
    assert_eq!(by_admin.status, StatusCode::OK, "{}", by_admin.text());
    set_deleted(false).await;
    let role = mem_call(&built, &other, "GET", &my_role, None).await;
    assert_eq!(role.status, StatusCode::OK, "restored: {}", role.text());
}

/// VEZHA-81 debt "get_prometheus_user_metrics SQL macro (needs metrics-DB stand-in)": the scrape
/// of a user lists the servers of the clusters the user can see; a member loses the servers of a
/// deleted owner's cluster (the scrape says so like it says it for no servers at all), and a
/// platform admin (the exemption, `$2` = the caller's admin flag) still sees them.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_deleted_owners_servers_leave_the_prometheus_scrape_of_a_member() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Metrics, &TestDirs::create()).await;
    let scrape = "/api/prometheus/user/{user_id}";
    let before = call(&built, Some(Who::Viewer), "GET", scrape, None).await;
    assert_eq!(before.status, StatusCode::OK, "{}", before.text());
    assert!(
        !before.text().contains("No servers found"),
        "the member's scrape lists the cluster's servers: {}",
        before.text()
    );
    sql(
        &built,
        "UPDATE app_users SET deleted_at = NOW() WHERE id = '{owner_user_id}'",
    )
    .await;
    let after = call(&built, Some(Who::Viewer), "GET", scrape, None).await;
    assert_eq!(after.status, StatusCode::OK, "{}", after.text());
    assert!(
        after.text().contains("No servers found"),
        "a deleted owner's servers are gone from the member's scrape: {}",
        after.text()
    );
    let by_admin = call(&built, Some(Who::Admin), "GET", scrape, None).await;
    assert_eq!(by_admin.status, StatusCode::OK, "{}", by_admin.text());
    assert!(
        !by_admin.text().contains("No servers found"),
        "the platform admin still sees them: {}",
        by_admin.text()
    );
}

/// VEZHA-76 debt "issue_license_to_server STILL activates the new assignment on the licence's
/// start date (a future start date still leaves a gap)". BERSERK fix batch 5 (orchestrator
/// decision, OWNER DECISION to confirm): the ISSUE route keeps the VEZHA-85 owner decision, so
/// this pins what it does: the old assignments are ALL closed today whatever the new licence's
/// dates are (in force or pending), and the new one begins on the licence's own start day. A
/// licence issued with a start day in the future (or already over) leaves the server unlicensed
/// until then, and one that starts today leaves no gap. The ASSIGN route differs on purpose
/// (VEZHA-76 keeps the old assignment until the new licence is in force). If the owner wants the
/// two routes equal, this test and `ISSUE_LICENSE_SQL` change together.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn issuing_a_licence_that_starts_later_still_leaves_the_server_unlicensed_until_its_start_day()
 {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let server = built
        .fixture
        .as_ref()
        .expect("a database app")
        .id("server_id");
    let route = "/api/platform-admin/servers/{server_id}/issue-license";
    let open_rows = "SELECT count(*)::text FROM server_license_assignments \
                     WHERE server_id = '{server_id}' AND deactivated_at IS NULL";
    // (label, level, start day offset, end day offset, resolver today, open rows afterwards)
    for (label, level, start_days, end_days, expected, open) in [
        // in force today: replaces the fixture's Total, which is closed
        ("starts today", "Level720", 0, 30, Some(Level::L720), "1"),
        // starts in five days: the 720 above is closed today too (VEZHA-85), the new row waits
        // alone: no licence until its start day
        ("starts in five days", "Total", 5, 35, None, "1"),
        // already over: every assignment is closed again, only the new row is open, no licence
        ("ended yesterday", "Total", -40, -1, None, "1"),
    ] {
        let day = |n: i32| format!("SELECT (CURRENT_DATE + {n})::text");
        let (start, end) = (
            scalar(&built, &day(start_days)).await,
            scalar(&built, &day(end_days)).await,
        );
        let body = format!(r#"{{"level":"{level}","startDate":"{start}","endDate":"{end}"}}"#);
        let issued = call(&built, Some(Who::Admin), "POST", route, Some(&body)).await;
        assert_eq!(
            issued.status,
            StatusCode::CREATED,
            "{label}: {}",
            issued.text()
        );
        assert_eq!(
            scalar(
                &built,
                &format!(
                    "SELECT (count(*) = 1)::text FROM server_license_assignments \
                     WHERE server_id = '{{server_id}}' AND activates_at = '{start}' \
                     AND deactivated_at IS NULL"
                )
            )
            .await,
            "true",
            "{label}: the new assignment begins on the licence's start day"
        );
        assert_eq!(
            scalar(&built, open_rows).await,
            open,
            "{label}: every previous assignment is closed today, whatever the new licence's dates"
        );
        assert_eq!(
            licence_of(&built, server).await.map(|(level, _)| level),
            expected,
            "{label}: what the resolver finds today"
        );
    }
}

/// VEZHA-75: the online count reads the cluster's servers in a statement of its own, so a failing
/// read is a 500 with the fixed database message (the stats are not answered with a made-up
/// count, and the SQL text is not leaked).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn stats_are_a_500_and_never_a_made_up_count_when_the_server_list_cannot_be_read() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let route = "/api/clusters/{cluster_id}/stats";
    let before = call(&built, Some(Who::Viewer), "GET", route, None).await;
    assert_eq!(before.status, StatusCode::OK, "{}", before.text());
    sql(
        &built,
        "ALTER TABLE servers RENAME COLUMN platform_paused TO platform_paused_renamed",
    )
    .await;
    let failed = call(&built, Some(Who::Viewer), "GET", route, None).await;
    assert_eq!(
        failed.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        failed.text()
    );
    assert!(
        failed.json().get("onlineServers").is_none() && !failed.text().contains("platform_paused"),
        "no count and no SQL in the answer: {}",
        failed.text()
    );
}

// ---------------------------------------------------------------------------------------------
// BERSERK fix batch 1, VEZHA-76 TL: the previous assignment is released only when the new
// licence is in force today
// ---------------------------------------------------------------------------------------------

/// The licence the DEFAULT create route makes (`POST /api/platform-admin/licenses` with no
/// `startDate`: it starts TOMORROW) is assigned to web, which holds the fixture's Total licence:
/// the answer is 201, the server keeps its Total licence today (the resolver finds it, the old
/// row is still open) and the new row waits next to it. Before the fix the old row was closed
/// and the server had no licence today (the original VEZHA-76 gap, through the real create route).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_licence_from_the_default_create_route_starts_tomorrow_and_the_server_keeps_its_licence_today()
 {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let (server, owner, total) = (
        fixture.id("server_id"),
        fixture.id("owner_user_id"),
        fixture.id("license_id").to_string(),
    );
    let created = call(
        &built,
        Some(Who::Admin),
        "POST",
        "/api/platform-admin/licenses",
        Some(&format!(
            r#"{{"customerId":"{owner}","level":"Level360","durationMonths":12}}"#
        )),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let new_id = created.json()["id"].as_str().expect("an id").to_string();
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT (start_date = CURRENT_DATE + 1)::text FROM licenses WHERE id = '{new_id}'"
            )
        )
        .await,
        "true",
        "the default create route starts the licence tomorrow"
    );
    assert_eq!(
        licence_of(&built, server).await.map(|(level, _)| level),
        Some(Level::Total)
    );
    let body = format!(r#"{{"licenseId":"{new_id}"}}"#);
    let assigned = call(&built, Some(Who::Owner), "POST", ASSIGNMENTS, Some(&body)).await;
    assert_eq!(assigned.status, StatusCode::CREATED, "{}", assigned.text());
    // the server still has a licence today: the old Total one
    assert_eq!(
        licence_of(&built, server).await.map(|(level, _)| level),
        Some(Level::Total),
        "the server keeps its licence today"
    );
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT (count(*) = 1)::text FROM server_license_assignments \
                 WHERE server_id = '{{server_id}}' AND license_id = '{total}' \
                 AND deactivated_at IS NULL"
            )
        )
        .await,
        "true",
        "the previous assignment is still open"
    );
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT (count(*) = 1)::text FROM server_license_assignments \
                 WHERE server_id = '{{server_id}}' AND license_id = '{new_id}' \
                 AND deactivated_at IS NULL"
            )
        )
        .await,
        "true",
        "the new assignment is stored and waits for the licence's start day"
    );
}

/// A licence that is paused, cancelled or deleted does not license the server today, so
/// assigning it keeps the previous assignment (201, nothing closed, the resolver still finds
/// Total). Each case re-assigns the long Total licence afterwards (in force: it releases every
/// other open row) and resets the spare licence.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_paused_cancelled_or_deleted_licence_does_not_release_the_previous_assignment() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let server = fixture.id("server_id");
    let (total, spare) = (
        fixture.id("license_id").to_string(),
        fixture.id("spare_license_id").to_string(),
    );
    for (label, set) in [
        ("paused", "paused_at = NOW(), pause_reason = 'qa'"),
        ("cancelled", "is_active = FALSE, cancelled_at = NOW()"),
        ("deleted", "deleted_at = NOW()"),
    ] {
        sql(
            &built,
            &format!("UPDATE licenses SET {set} WHERE id = '{spare}'"),
        )
        .await;
        let body = format!(r#"{{"licenseId":"{spare}"}}"#);
        let assigned = call(&built, Some(Who::Owner), "POST", ASSIGNMENTS, Some(&body)).await;
        assert_eq!(
            assigned.status,
            StatusCode::CREATED,
            "{label}: {}",
            assigned.text()
        );
        assert_eq!(
            licence_of(&built, server).await.map(|(level, _)| level),
            Some(Level::Total),
            "{label}: the server keeps its licence today"
        );
        assert_eq!(
            scalar(
                &built,
                &format!(
                    "SELECT count(*)::text FROM server_license_assignments \
                     WHERE server_id = '{{server_id}}' AND license_id = '{total}' \
                     AND deactivated_at IS NULL"
                )
            )
            .await,
            "1",
            "{label}: the previous assignment is still open"
        );
        // reset: the spare licence is in force again, the Total one is assigned again
        sql(
            &built,
            &format!(
                "UPDATE licenses SET paused_at = NULL, pause_reason = NULL, is_active = TRUE, \
                 cancelled_at = NULL, deleted_at = NULL WHERE id = '{spare}'"
            ),
        )
        .await;
        let body = format!(r#"{{"licenseId":"{total}"}}"#);
        let back = call(&built, Some(Who::Owner), "POST", ASSIGNMENTS, Some(&body)).await;
        assert_eq!(back.status, StatusCode::CREATED, "{label}: {}", back.text());
    }
}

/// VEZHA-125 batch 3, "the in-memory twins only source-scanned" and "a creator keeps the right
/// after a demotion": the WHOLE table of the ownership rule through the in-memory HTTP routes
/// of a rule (`0x00050008` update, `0x0005000C` delete; the in-memory store has no group or
/// favorite routes, so rules are the only family there): who may update and delete a rule they
/// did NOT create (Owner, Admin, platform admin yes; Manager, Viewer, outsider no) and one they
/// DID create (any member, a Viewer demoted from Manager included; a creator who has left the
/// cluster, no).
#[tokio::test]
async fn in_memory_the_ownership_table_of_rule_update_and_delete_is_complete() {
    use crate::oidc_stub::TokenSpec;
    assert_clean_environment();
    let built = crate::characterization::build_memory_app(Env::Plain, &TestDirs::create()).await;
    let owner = built.app.stub.mint(&TokenSpec::user("owner@vezha.test"));
    let actor = built.app.stub.mint(&TokenSpec::user("actor@vezha.test"));
    let admin = built
        .app
        .stub
        .mint(&crate::characterization::token_spec(Who::Admin, None));
    let created = mem_call(
        &built,
        &owner,
        "POST",
        "/api/clusters",
        Some(r#"{"name":"in-memory-table"}"#),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let cluster = created.json()["id"].as_str().expect("an id").to_string();
    let cluster_id = uuid::Uuid::parse_str(&cluster).expect("a uuid");
    let provisioned = mem_call(&built, &actor, "GET", "/api/clusters", None).await;
    assert_eq!(provisioned.status, StatusCode::OK, "{}", provisioned.text());
    // the platform admin is provisioned by its first request too
    let seen = mem_call(&built, &admin, "GET", "/api/clusters", None).await;
    assert_eq!(seen.status, StatusCode::OK, "{}", seen.text());
    let (actor_id, owner_id, admin_id) = {
        let store = built.app.state.store.read().await;
        let find = |email: &str| {
            store
                .users
                .values()
                .find(|u| u.email == email)
                .map(|u| u.id)
                .unwrap_or_else(|| panic!("{email} was provisioned"))
        };
        (
            find("actor@vezha.test"),
            store.clusters.get(&cluster_id).expect("cluster").owner_id,
            find("admin@vezha.test"),
        )
    };
    let rule_body = MEM_RULE.replace("{c}", &cluster);
    // (label, who asks, the actor's role in the cluster, the rule is the asker's own, allowed)
    let cases: [(&str, &str, Option<&str>, bool, bool); 12] = [
        (
            "Admin member, not the creator",
            "actor",
            Some("Admin"),
            false,
            true,
        ),
        (
            "Manager member, not the creator",
            "actor",
            Some("Manager"),
            false,
            false,
        ),
        (
            "Viewer member, not the creator",
            "actor",
            Some("Viewer"),
            false,
            false,
        ),
        ("outsider, not the creator", "actor", None, false, false),
        (
            "Admin member, the creator",
            "actor",
            Some("Admin"),
            true,
            true,
        ),
        (
            "Manager member, the creator",
            "actor",
            Some("Manager"),
            true,
            true,
        ),
        // VEZHA-125 owner decision: a creator keeps the right after a demotion to Viewer
        (
            "Viewer member, the creator (demoted)",
            "actor",
            Some("Viewer"),
            true,
            true,
        ),
        // a creator who left is a non-member (VEZHA-121)
        ("creator who left the cluster", "actor", None, true, false),
        (
            "the cluster owner, not the creator",
            "owner",
            None,
            false,
            true,
        ),
        (
            "a platform admin, not the creator",
            "admin",
            None,
            false,
            true,
        ),
        ("the cluster owner, the creator", "owner", None, true, true),
        ("a platform admin, the creator", "admin", None, true, true),
    ];
    for (label, who, role, own_rule, allowed) in cases {
        for (verb, refusal) in [("PUT", "0x00050008"), ("DELETE", "0x0005000C")] {
            // a fresh rule per cell, made by the owner and handed to the asker when it is theirs
            let made = mem_call(
                &built,
                &owner,
                "POST",
                &format!("/api/clusters/{cluster}/alert-rules"),
                Some(&rule_body),
            )
            .await;
            assert!(made.status.is_success(), "{}", made.text());
            let id = made.json()["id"].as_str().expect("a rule id").to_string();
            let rule_uuid = uuid::Uuid::parse_str(&id).expect("a uuid");
            {
                let mut store = built.app.state.store.write().await;
                let members = store.cluster_members.entry(cluster_id).or_default();
                match role {
                    Some(role) => {
                        members.insert(actor_id, role.to_string());
                    }
                    None => {
                        members.remove(&actor_id);
                    }
                }
                let creator = match who {
                    "actor" => actor_id,
                    "owner" => owner_id,
                    _ => admin_id,
                };
                // a rule that is NOT the asker's is the owner's, or the actor's when the owner asks
                let not_asker = if who == "owner" { actor_id } else { owner_id };
                store
                    .alert_rules
                    .get_mut(&rule_uuid)
                    .expect("the rule")
                    .user_id = if own_rule { creator } else { not_asker };
            }
            let token = match who {
                "actor" => &actor,
                "owner" => &owner,
                _ => &admin,
            };
            let path = format!("/api/clusters/{cluster}/alert-rules/{id}");
            let body = (verb == "PUT").then_some(r#"{"warnThreshold":65}"#);
            let answer = mem_call(&built, token, verb, &path, body).await;
            if allowed {
                assert!(
                    answer.status.is_success(),
                    "{label}, {verb}: {} {}",
                    answer.status,
                    answer.text()
                );
            } else {
                assert_eq!(
                    (answer.status, code_of(&answer).as_deref()),
                    (StatusCode::FORBIDDEN, Some(refusal)),
                    "{label}, {verb}: {}",
                    answer.text()
                );
                // a refused call changed nothing
                let store = built.app.state.store.read().await;
                let rule = store.alert_rules.get(&rule_uuid).expect("still there");
                assert_eq!(rule.warn_threshold, 70, "{label}, {verb}: untouched");
            }
        }
    }
}
