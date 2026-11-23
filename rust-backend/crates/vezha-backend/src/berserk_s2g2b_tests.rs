//! BERSERK RUN 1, STAGE 2, group 2, round 2: what round 1 left owing for VEZHA-81 (a deleted
//! owner's cluster), VEZHA-125 (an access-grant holder ranks as an Owner) and VEZHA-76 (the
//! assignment dates). Three kinds of test:
//!
//! * a SECOND, independent test for each helper that round 1 found guarded by one test only
//!   (`my-role`, the Admin-member branch of the cluster update, the platform-admin exemption,
//!   the in-memory arm, the grant holder's rank, the closing date of the replaced assignment);
//! * fault tests: a statement that reads the owner's standing or the membership fails, and the
//!   route answers 500 with the statement's fixed text (it never lets the caller in, never
//!   reports "no access" for a read that did not happen). The fault is planted in the test's
//!   own disposable database (a renamed column, a generated column that raises for the owner's
//!   row), on the one statement the case names, and taken out again: the route works afterwards;
//! * routes the first tests did not ask (in-memory twin routes).
//!
//! Every test fails when the behaviour it names is removed (planted failures in TESTING.md,
//! "round 2" under the tickets).

use axum::http::StatusCode;

use crate::characterization::{
    Built, Env, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of, scalar,
};
use crate::http_characterization_clusters_tests::SUITE;

async fn sql(built: &Built, statements: &str) {
    let fixture = built.fixture.as_ref().expect("a database app");
    let client = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "berserk-s2g2b-probe",
    )
    .await
    .expect("connect the probe");
    client
        .batch_execute(fixture.resolve(statements).as_str())
        .await
        .unwrap_or_else(|e| panic!("`{statements}`: {e}"));
}

const CLUSTER: &str = "/api/clusters/{cluster_id}";
const MY_ROLE: &str = "/api/clusters/{cluster_id}/my-role";

// ---------------------------------------------------------------------------------------------
// VEZHA-81: my-role, the cluster update and the platform-admin exemption, a second test
// ---------------------------------------------------------------------------------------------

/// VEZHA-81 round 2 (single points `81_my_role`, `81_update`, `81_admin_exempt`): once the owner
/// is deleted, a Viewer, a Manager and a cluster Admin read `my-role` and a Manager and a cluster
/// Admin call `PUT /api/clusters/{id}` exactly as an outsider does (status, body, content type);
/// the cluster is not renamed; a platform admin still reads its `my-role` (no role, the flag set)
/// and still updates the cluster; clearing the mark gives the members their answers back at once.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_deleted_owners_cluster_answers_my_role_and_the_cluster_update_of_members_like_an_outsider()
 {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let rename = |name: &str| format!(r#"{{"name":"{name}"}}"#);
    // the control: members work while the owner is active
    for who in [Who::Viewer, Who::Manager, Who::ClusterAdmin] {
        let role = call(&built, Some(who), "GET", MY_ROLE, None).await;
        assert_eq!(role.status, StatusCode::OK, "{who:?}: {}", role.text());
        assert!(role.json()["role"].is_string(), "{who:?}: {}", role.text());
    }
    let own = call(
        &built,
        Some(Who::ClusterAdmin),
        "PUT",
        CLUSTER,
        Some(&rename("by-cluster-admin")),
    )
    .await;
    assert_eq!(own.status, StatusCode::OK, "{}", own.text());

    sql(
        &built,
        "UPDATE app_users SET deleted_at = NOW() WHERE id = '{owner_user_id}'",
    )
    .await;
    let name_before = scalar(
        &built,
        "SELECT name FROM clusters WHERE id = '{cluster_id}'",
    )
    .await;
    let stranger_role = call(&built, Some(Who::Outsider), "GET", MY_ROLE, None).await;
    assert!(
        !stranger_role.status.is_success(),
        "{}",
        stranger_role.text()
    );
    let stranger_put = call(
        &built,
        Some(Who::Outsider),
        "PUT",
        CLUSTER,
        Some(&rename("by-outsider")),
    )
    .await;
    assert!(!stranger_put.status.is_success(), "{}", stranger_put.text());
    for who in [Who::Viewer, Who::Manager, Who::ClusterAdmin] {
        let role = call(&built, Some(who), "GET", MY_ROLE, None).await;
        assert_eq!(
            (role.status, role.text(), role.header("content-type")),
            (
                stranger_role.status,
                stranger_role.text(),
                stranger_role.header("content-type")
            ),
            "{who:?} my-role reads as the outsider's"
        );
    }
    for who in [Who::Manager, Who::ClusterAdmin] {
        let put = call(
            &built,
            Some(who),
            "PUT",
            CLUSTER,
            Some(&rename("by-member")),
        )
        .await;
        assert_eq!(
            (put.status, code_of(&put)),
            (stranger_put.status, code_of(&stranger_put)),
            "{who:?} PUT cluster reads as the outsider's: {}",
            put.text()
        );
        assert!(!put.status.is_success(), "{who:?}: {}", put.text());
    }
    assert_eq!(
        scalar(
            &built,
            "SELECT name FROM clusters WHERE id = '{cluster_id}'"
        )
        .await,
        name_before,
        "no refused update renamed the cluster"
    );
    // the exemption: a platform admin keeps both
    let admin_role = call(&built, Some(Who::Admin), "GET", MY_ROLE, None).await;
    assert_eq!(admin_role.status, StatusCode::OK, "{}", admin_role.text());
    assert_eq!(
        admin_role.json()["isPlatformAdmin"],
        true,
        "{}",
        admin_role.text()
    );
    let admin_put = call(
        &built,
        Some(Who::Admin),
        "PUT",
        CLUSTER,
        Some(&rename("by-platform-admin")),
    )
    .await;
    assert_eq!(admin_put.status, StatusCode::OK, "{}", admin_put.text());
    // restore: the members' answers come back with the next request
    sql(
        &built,
        "UPDATE app_users SET deleted_at = NULL WHERE id = '{owner_user_id}'",
    )
    .await;
    for who in [Who::Viewer, Who::Manager, Who::ClusterAdmin] {
        let role = call(&built, Some(who), "GET", MY_ROLE, None).await;
        assert_eq!(role.status, StatusCode::OK, "{who:?} restored");
    }
    let back = call(
        &built,
        Some(Who::ClusterAdmin),
        "PUT",
        CLUSTER,
        Some(&rename("restored")),
    )
    .await;
    assert_eq!(back.status, StatusCode::OK, "{}", back.text());
}

// ---------------------------------------------------------------------------------------------
// VEZHA-125 / VEZHA-81: a grant holder ranks as an Owner on the gates, a second test
// ---------------------------------------------------------------------------------------------

/// VEZHA-125 round 2 (single point `125_grant`): a holder of an access grant (a user who is not a
/// member) mints a join code, a route that needs the Admin rank, through `get_caller_cluster_role_db`;
/// the same user without the grant is refused; with the grant and a deleted owner it is refused
/// again (VEZHA-81) and works again when the mark is cleared. No code is minted by a refused call.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_grant_holder_mints_a_join_code_as_an_owner_until_the_grant_or_the_owner_goes() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let route = "/api/clusters/{cluster_id}/servers/generate-otp";
    // the content of both code tables (a mint replaces the cluster's code: the count may not move)
    let codes = "SELECT md5(coalesce((SELECT string_agg(t::text, ',' ORDER BY t::text) FROM cluster_join_otps t), '') \
        || coalesce((SELECT string_agg(t::text, ',' ORDER BY t::text) FROM otps t), ''))";
    let nobody = call(&built, Some(Who::Outsider), "POST", route, None).await;
    assert!(!nobody.status.is_success(), "no grant: {}", nobody.text());
    sql(
        &built,
        "CREATE TABLE IF NOT EXISTS cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL); \
         INSERT INTO cluster_access_grants (cluster_id, user_id) VALUES ('{cluster_id}', '{outsider_user_id}')",
    )
    .await;
    let before = scalar(&built, codes).await;
    let holder = call(&built, Some(Who::Outsider), "POST", route, None).await;
    assert!(
        holder.status.is_success(),
        "the holder ranks as an Owner and mints a code: {} {}",
        holder.status,
        holder.text()
    );
    assert_ne!(scalar(&built, codes).await, before, "a code was minted");
    // the owner is deleted: refused like the same person without the grant, nothing minted
    sql(
        &built,
        "UPDATE app_users SET deleted_at = NOW() WHERE id = '{owner_user_id}'",
    )
    .await;
    let minted = scalar(&built, codes).await;
    let refused = call(&built, Some(Who::Outsider), "POST", route, None).await;
    assert_eq!(
        (refused.status, refused.text()),
        (nobody.status, nobody.text()),
        "the holder of a deleted owner's cluster reads as an outsider"
    );
    assert_eq!(scalar(&built, codes).await, minted, "nothing minted");
    sql(
        &built,
        "UPDATE app_users SET deleted_at = NULL WHERE id = '{owner_user_id}'",
    )
    .await;
    let again = call(&built, Some(Who::Outsider), "POST", route, None).await;
    assert!(again.status.is_success(), "restored: {}", again.text());
    // the grant is withdrawn: an outsider again
    sql(&built, "DELETE FROM cluster_access_grants").await;
    let gone = call(&built, Some(Who::Outsider), "POST", route, None).await;
    assert_eq!(
        (gone.status, gone.text()),
        (nobody.status, nobody.text()),
        "without the grant the same person is an outsider"
    );
}

// ---------------------------------------------------------------------------------------------
// VEZHA-81: the statements that read the owner's standing and the membership fail closed
// ---------------------------------------------------------------------------------------------

/// The fault planted on the READ OF THE OWNER'S ROW: `app_users.platform_paused` becomes a
/// generated column that raises (a division by zero) for the owner's row only. The sign-in reads
/// the CALLER's row (a member's, never the owner's), so only the statements that join the
/// cluster's owner fail.
const OWNER_ROW_FAULT: &str = "ALTER TABLE app_users DROP COLUMN platform_paused; \
     ALTER TABLE app_users ADD COLUMN platform_paused BOOLEAN GENERATED ALWAYS AS ( \
       CASE WHEN id = '{owner_user_id}'::uuid THEN (1 / (length(id::text) - 36)) = 0 ELSE FALSE END)";
const OWNER_ROW_UNDO: &str = "ALTER TABLE app_users DROP COLUMN platform_paused; \
     ALTER TABLE app_users ADD COLUMN platform_paused BOOLEAN NOT NULL DEFAULT FALSE";
/// (case, who, method, path, body, fault, undo, the statement's text)
type FaultCase = (
    &'static str,
    Who,
    &'static str,
    &'static str,
    Option<&'static str>,
    &'static str,
    &'static str,
    &'static str,
);
const MEMBER_ROLE_FAULT: &str = "ALTER TABLE cluster_members RENAME COLUMN role TO role_gone";
const MEMBER_ROLE_UNDO: &str = "ALTER TABLE cluster_members RENAME COLUMN role_gone TO role";
const MEMBER_USER_FAULT: &str = "ALTER TABLE cluster_members RENAME COLUMN user_id TO user_gone";
const MEMBER_USER_UNDO: &str = "ALTER TABLE cluster_members RENAME COLUMN user_gone TO user_id";
const GRANT_FAULT: &str = "ALTER TABLE cluster_access_grants RENAME COLUMN user_id TO user_gone";
const GRANT_UNDO: &str = "ALTER TABLE cluster_access_grants RENAME COLUMN user_gone TO user_id";

/// VEZHA-81 round 2, the `map_err` closures of the statements that read the owner's standing and
/// the membership (`update_cluster`, `get_cluster_my_role`, `has_cluster_access_db`,
/// `get_member_role_db`, `get_caller_cluster_role_db`): each case plants a fault on that one
/// statement and sends a request of a member (or of a grant holder) that reaches it. The answer
/// is a 500 carrying the statement's own fixed text (no SQL, no column name), never an access
/// grant and never an outsider's refusal for a read that did not happen; with the fault taken out
/// the same request works.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_read_of_the_owners_standing_or_the_membership_is_a_500_on_every_gate() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    sql(
        &built,
        "CREATE TABLE IF NOT EXISTS cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL); \
         INSERT INTO cluster_access_grants (cluster_id, user_id) VALUES ('{cluster_id}', '{outsider_user_id}')",
    )
    .await;
    let cases: &[FaultCase] = &[
        (
            "update_cluster: the owner's standing",
            Who::ClusterAdmin,
            "PUT",
            CLUSTER,
            Some(r#"{"name":"fixture-cluster"}"#),
            OWNER_ROW_FAULT,
            OWNER_ROW_UNDO,
            "failed to check cluster owner standing",
        ),
        (
            "update_cluster: the Admin membership",
            Who::ClusterAdmin,
            "PUT",
            CLUSTER,
            Some(r#"{"name":"fixture-cluster"}"#),
            MEMBER_ROLE_FAULT,
            MEMBER_ROLE_UNDO,
            "failed to check cluster membership",
        ),
        (
            "my-role: the owner's standing",
            Who::Viewer,
            "GET",
            MY_ROLE,
            None,
            OWNER_ROW_FAULT,
            OWNER_ROW_UNDO,
            "failed to check cluster owner standing",
        ),
        (
            "my-role: the member's role",
            Who::Viewer,
            "GET",
            MY_ROLE,
            None,
            MEMBER_ROLE_FAULT,
            MEMBER_ROLE_UNDO,
            "failed to load member role",
        ),
        (
            "has_cluster_access_db: the owner's standing",
            Who::Viewer,
            "GET",
            "/api/clusters/{cluster_id}/servers",
            None,
            OWNER_ROW_FAULT,
            OWNER_ROW_UNDO,
            "failed to check cluster owner standing",
        ),
        (
            "has_cluster_access_db: the membership",
            Who::Viewer,
            "GET",
            "/api/clusters/{cluster_id}/servers",
            None,
            MEMBER_USER_FAULT,
            MEMBER_USER_UNDO,
            "failed to check cluster access",
        ),
        (
            "has_cluster_access_db: the grants",
            Who::Outsider,
            "GET",
            "/api/clusters/{cluster_id}/servers",
            None,
            GRANT_FAULT,
            GRANT_UNDO,
            "failed to check legacy cluster access grants",
        ),
        (
            "get_member_role_db: the owner's standing",
            Who::Viewer,
            "GET",
            "/api/clusters/{cluster_id}/incidents",
            None,
            OWNER_ROW_FAULT,
            OWNER_ROW_UNDO,
            "failed to check cluster owner standing",
        ),
        (
            "get_member_role_db: the member's role",
            Who::Viewer,
            "GET",
            "/api/clusters/{cluster_id}/incidents",
            None,
            MEMBER_ROLE_FAULT,
            MEMBER_ROLE_UNDO,
            "failed to get member role",
        ),
        (
            "get_caller_cluster_role_db: the cluster and its owner",
            Who::ClusterAdmin,
            "GET",
            "/api/clusters/{cluster_id}/invitations",
            None,
            OWNER_ROW_FAULT,
            OWNER_ROW_UNDO,
            "failed to load cluster for role check",
        ),
        (
            "get_caller_cluster_role_db: the member's role",
            Who::ClusterAdmin,
            "GET",
            "/api/clusters/{cluster_id}/invitations",
            None,
            MEMBER_ROLE_FAULT,
            MEMBER_ROLE_UNDO,
            "failed to load member role",
        ),
        (
            "get_caller_cluster_role_db: the grants",
            Who::Outsider,
            "GET",
            "/api/clusters/{cluster_id}/invitations",
            None,
            GRANT_FAULT,
            GRANT_UNDO,
            "failed to load access grant",
        ),
    ];
    let side_effects = "SELECT (SELECT count(*) FROM cluster_members) || '/' || \
        (SELECT count(*) FROM audit_log) || '/' || (SELECT name FROM clusters WHERE id = '{cluster_id}')";
    for (case, who, method, path, body, fault, undo, message) in cases {
        let control = call(&built, Some(*who), method, path, *body).await;
        assert!(
            control.status.is_success(),
            "{case}: the control works first: {} {}",
            control.status,
            control.text()
        );
        let before = scalar(&built, side_effects).await;
        sql(&built, fault).await;
        let failed = call(&built, Some(*who), method, path, *body).await;
        sql(&built, undo).await;
        assert_eq!(
            failed.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{case}: {}",
            failed.text()
        );
        assert!(
            failed.text().contains(message),
            "{case}: the answer names its statement ({message}): {}",
            failed.text()
        );
        for leak in [
            "platform_paused",
            "role_gone",
            "user_gone",
            "division",
            "SELECT",
        ] {
            assert!(
                !failed.text().contains(leak),
                "{case}: no SQL or column in the answer: {}",
                failed.text()
            );
        }
        assert_eq!(
            scalar(&built, side_effects).await,
            before,
            "{case}: the failed call wrote nothing"
        );
        let after = call(&built, Some(*who), method, path, *body).await;
        assert!(
            after.status.is_success(),
            "{case}: with the fault out the request works: {} {}",
            after.status,
            after.text()
        );
    }
}

// ---------------------------------------------------------------------------------------------
// VEZHA-81: the streaming and WebSocket routes (the wiring of the helpers, not the helpers)
// ---------------------------------------------------------------------------------------------

// (in `http_characterization_streaming_tests/berserk_s2g2b.rs`: the sockets need that suite's
// served-router harness)

// ---------------------------------------------------------------------------------------------
// VEZHA-81: the in-memory twin, routes the first in-memory test did not ask
// ---------------------------------------------------------------------------------------------

/// VEZHA-81 round 2 (single point `81_mem`): without a database a member of a deleted owner's
/// cluster is refused on the cluster read, the server list and a rule create (a Manager's write)
/// exactly as a non-member is, and a platform admin is not; clearing the mark restores the access.
#[tokio::test]
async fn in_memory_a_deleted_owners_cluster_refuses_its_members_the_reads_and_the_writes() {
    use crate::oidc_stub::TokenSpec;
    assert_clean_environment();
    let built = crate::characterization::build_memory_app(Env::Plain, &TestDirs::create()).await;
    let owner = built.app.stub.mint(&TokenSpec::user("owner@vezha.test"));
    let member = built.app.stub.mint(&TokenSpec::user("member@vezha.test"));
    let stranger = built.app.stub.mint(&TokenSpec::user("stranger@vezha.test"));
    let admin = built
        .app
        .stub
        .mint(&crate::characterization::token_spec(Who::Admin, None));
    let request = |token: String, method: &'static str, path: String, body: Option<String>| {
        let built = &built;
        async move {
            let mut r = crate::http_harness::TestRequest::new(method, &path)
                .client_ip(&crate::http_harness::next_client_ip())
                .bearer(&token);
            if let Some(body) = body {
                r = r.json_body(&body);
            }
            built.app.fetch(r).await
        }
    };
    let created = request(
        owner.clone(),
        "POST",
        "/api/clusters".into(),
        Some(r#"{"name":"in-memory-two"}"#.into()),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let cluster = created.json()["id"].as_str().expect("an id").to_string();
    let cluster_id = uuid::Uuid::parse_str(&cluster).expect("a uuid");
    // provision the member and the stranger; make the member a Manager
    for token in [&member, &stranger] {
        let listed = request(token.clone(), "GET", "/api/clusters".into(), None).await;
        assert_eq!(listed.status, StatusCode::OK, "{}", listed.text());
    }
    {
        let mut store = built.app.state.store.write().await;
        let member_id = store
            .users
            .values()
            .find(|u| u.email == "member@vezha.test")
            .expect("the member was provisioned")
            .id;
        store
            .cluster_members
            .entry(cluster_id)
            .or_default()
            .insert(member_id, "Manager".to_string());
    }
    let paths = (
        format!("/api/clusters/{cluster}"),
        format!("/api/clusters/{cluster}/servers"),
        format!("/api/clusters/{cluster}/alert-rules"),
    );
    let rule = crate::berserk_s2g2_tests::MEM_RULE.replace("{c}", &cluster);
    // active owner: the member reads and writes
    let read = request(member.clone(), "GET", paths.0.clone(), None).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.text());
    let servers = request(member.clone(), "GET", paths.1.clone(), None).await;
    assert_eq!(servers.status, StatusCode::OK, "{}", servers.text());
    let made = request(member.clone(), "POST", paths.2.clone(), Some(rule.clone())).await;
    assert!(made.status.is_success(), "{}", made.text());
    // VEZHA-125 (single point `125_mem`): the in-memory ownership rule of the rule the Manager
    // made: a non-member may neither change nor delete it, its creator may change it
    let rule_path = format!(
        "/api/clusters/{cluster}/alert-rules/{}",
        made.json()["id"].as_str().expect("a rule id")
    );
    let update = r#"{"warnThreshold":65}"#;
    let refused = request(
        stranger.clone(),
        "PUT",
        rule_path.clone(),
        Some(update.into()),
    )
    .await;
    assert_eq!(
        (refused.status, code_of(&refused).as_deref()),
        (StatusCode::FORBIDDEN, Some("0x00050008")),
        "{}",
        refused.text()
    );
    let refused = request(stranger.clone(), "DELETE", rule_path.clone(), None).await;
    assert_eq!(
        (refused.status, code_of(&refused).as_deref()),
        (StatusCode::FORBIDDEN, Some("0x0005000C")),
        "{}",
        refused.text()
    );
    let own = request(
        member.clone(),
        "PUT",
        rule_path.clone(),
        Some(update.into()),
    )
    .await;
    assert!(own.status.is_success(), "{}", own.text());
    // the owner is deleted
    let set_deleted = |deleted: bool| {
        let store = &built.app.state.store;
        async move {
            let mut store = store.write().await;
            let owner = store
                .clusters
                .get(&cluster_id)
                .expect("the cluster")
                .owner_id;
            store.users.get_mut(&owner).expect("the owner").deleted_at =
                deleted.then(crate::datetime::now);
        }
    };
    set_deleted(true).await;
    let rules_before = built.app.state.store.read().await.alert_rules.len();
    for (method, path, body) in [
        ("GET", paths.0.clone(), None),
        ("GET", paths.1.clone(), None),
        ("POST", paths.2.clone(), Some(rule.clone())),
    ] {
        let stranger_answer = request(stranger.clone(), method, path.clone(), body.clone()).await;
        assert!(
            !stranger_answer.status.is_success(),
            "the stranger {method} {path}: {}",
            stranger_answer.text()
        );
        let member_answer = request(member.clone(), method, path.clone(), body.clone()).await;
        assert_eq!(
            (member_answer.status, code_of(&member_answer)),
            (stranger_answer.status, code_of(&stranger_answer)),
            "the member {method} {path} after the delete reads as the stranger's: {}",
            member_answer.text()
        );
    }
    assert_eq!(
        built.app.state.store.read().await.alert_rules.len(),
        rules_before,
        "the refused rule create wrote nothing"
    );
    let by_admin = request(admin.clone(), "GET", paths.0.clone(), None).await;
    assert_eq!(by_admin.status, StatusCode::OK, "{}", by_admin.text());
    set_deleted(false).await;
    let back = request(member.clone(), "GET", paths.0.clone(), None).await;
    assert_eq!(back.status, StatusCode::OK, "restored: {}", back.text());
}

// ---------------------------------------------------------------------------------------------
// VEZHA-76: the replaced assignment is closed with the database's today, a second test
// ---------------------------------------------------------------------------------------------

/// VEZHA-76 round 2 (single point `76_closetomorrow`): the assignment the route replaces is
/// closed with the database's today (the day the new one starts: no gap, no overlap), whichever
/// licence replaces it; no assignment of the server is closed in the future.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_replaced_assignment_is_closed_on_the_day_the_new_one_starts() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let route = "/api/clusters/{cluster_id}/servers/{server_id}/license-assignments";
    let fixture = built.fixture.as_ref().expect("a database app");
    let (total, spare) = (
        fixture.id("license_id").to_string(),
        fixture.id("spare_license_id").to_string(),
    );
    // today, read before and after the calls: a run over the database's midnight is skipped
    // from the comparison by its own two readings
    let day = scalar(&built, "SELECT CURRENT_DATE::text").await;
    for (from, to) in [(&total, &spare), (&spare, &total)] {
        let body = format!(r#"{{"licenseId":"{to}"}}"#);
        let assigned = call(&built, Some(Who::Owner), "POST", route, Some(&body)).await;
        assert_eq!(assigned.status, StatusCode::CREATED, "{}", assigned.text());
        if scalar(&built, "SELECT CURRENT_DATE::text").await != day {
            return; // midnight passed between the readings: nothing sound to compare
        }
        assert_eq!(
            scalar(
                &built,
                &format!(
                    "SELECT (count(*) >= 1 AND bool_and(deactivated_at = CURRENT_DATE))::text \
                     FROM server_license_assignments \
                     WHERE server_id = '{{server_id}}' AND license_id = '{from}' \
                       AND deactivated_at IS NOT NULL"
                )
            )
            .await,
            "true",
            "the assignment of {from} that {to} replaced is closed today"
        );
    }
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM server_license_assignments \
             WHERE server_id = '{server_id}' AND deactivated_at > CURRENT_DATE"
        )
        .await,
        "0",
        "nothing is closed in the future"
    );
}
