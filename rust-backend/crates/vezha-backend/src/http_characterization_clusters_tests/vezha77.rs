//! VEZHA-77: the test-only remainder of the cross-cluster characterization matrix.
//!
//! The ticket's first goal (every server, rule, group and favourite route through another
//! cluster's path) was delivered by VEZHA-145 and VEZHA-121, and its acceptance text (403 for the
//! cluster actors, 2xx for the platform admin) is STALE: every such request is answered like an
//! unknown object (404), for everyone including the platform admin (see TESTING.md, "Cross-cluster
//! matrix (VEZHA-77)"). What this file adds, pinned as the code behaves TODAY and with no
//! production change:
//!
//! 1. the effective licence level of a server (`effectiveLicenseLevel` of `GET .../servers/{id}`
//!    and of the server list) for an expired licence, for one licence assigned to servers of two
//!    clusters, and for a licence of ANOTHER customer attached by direct SQL, seen by the owner,
//!    a cluster Admin, a Viewer and the platform admin (and by the owner of the other cluster);
//! 2. every member and invitation route called with the id of ANOTHER cluster in the path, for
//!    the owner, an Admin, a Manager, a Viewer, an outsider and the platform admin: these routes
//!    take the cluster from the path only, so "another cluster" is the cluster that is acted on,
//!    and an object of cluster A (a member who belongs to A alone, an invitation of A) is
//!    answered "not found" through the path of B or C, never touched;
//! 3. the eight server routes of the ticket's text through the path of the wrong cluster for the
//!    owner, an Admin, a Viewer and the platform admin, in both directions (the stale text).
//!
//! The world is the cluster fixture's (cluster A with its roles, B of `other-owner`, C whose
//! members mirror A's), on the database tier through the real router and the real SQL.

use axum::http::StatusCode;

use super::{
    ASSIGN_SPARE, ASSIGNMENTS, HISTORICAL, LICENSE_LOG, METRICS_RANGE, PAUSE, PAUSE_ON,
    RECONNECT_OTP, RENAME_SERVER, SERVER, SERVERS, SUITE, denial_of,
};
use crate::characterization::{
    Built, Env, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of, scalar,
};
use crate::http_harness::{HttpResponse, TestRequest, next_client_ip};
use crate::oidc_stub::{SeedUser, TokenSpec};

/// Runs statements (templates: `{name}` ids resolved) on a probe connection.
async fn sql(built: &Built, statements: &str) {
    let fixture = built.fixture.as_ref().expect("a database app");
    let client = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "vezha77-probe",
    )
    .await
    .expect("connect the probe");
    client
        .batch_execute(fixture.resolve(statements).as_str())
        .await
        .expect("probe statement");
}

/// The token of `other-owner` (owner of cluster B), who is not one of the fixture's `Who`s.
fn other_owner(built: &Built) -> TokenSpec {
    let fixture = built.fixture.as_ref().expect("a database app");
    TokenSpec::user("other-owner@vezha.test").sub(fixture.id("other_owner_user_id"))
}

async fn call_with(
    built: &Built,
    spec: &TokenSpec,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> HttpResponse {
    let fixture = built.fixture.as_ref().expect("a database app");
    let mut request = TestRequest::new(method, &fixture.resolve(path)).client_ip(&next_client_ip());
    request = request.bearer(&built.app.stub.mint(spec));
    if let Some(body) = body {
        request = request.json_body(&fixture.resolve(body));
    }
    built.app.fetch(request).await
}

// ---- 1. the effective licence level -----------------------------------------------------------

/// The viewers of a server of cluster A: the owner, a cluster Admin, a Viewer and the platform
/// admin.
const VIEWERS: [Who; 4] = [Who::Owner, Who::ClusterAdmin, Who::Viewer, Who::Admin];

fn level_of(body: &serde_json::Value) -> String {
    body["effectiveLicenseLevel"]
        .as_str()
        .unwrap_or("none")
        .to_string()
}

/// `effectiveLicenseLevel` of `GET {path}` for `who` (the answer must be a 200).
async fn level_through_get(built: &Built, who: Who, path: &str) -> String {
    let response = call(built, Some(who), "GET", path, None).await;
    assert_eq!(
        response.status,
        StatusCode::OK,
        "{} on {path}: {}",
        who.label(),
        response.text()
    );
    level_of(&response.json())
}

/// The level the server LIST of cluster A shows for `server` (a template id name), for `who`.
async fn level_in_list(built: &Built, who: Who, server: &str) -> String {
    let response = call(built, Some(who), "GET", SERVERS, None).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let id = built
        .fixture
        .as_ref()
        .expect("a database app")
        .id(server)
        .to_string();
    let listed = response.json();
    let row = listed
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["id"] == id.as_str()))
        .unwrap_or_else(|| panic!("{server} is not in the list: {listed}"));
    level_of(row)
}

/// Every viewer of A, through the server's own GET and through the list, sees `expected`.
async fn assert_level_for_everyone(built: &Built, server: &str, expected: &str, cell: &str) {
    let path = format!("/api/clusters/{{cluster_id}}/servers/{{{server}}}");
    for who in VIEWERS {
        assert_eq!(
            level_through_get(built, who, &path).await,
            expected,
            "{cell}: GET server as {}",
            who.label()
        );
        assert_eq!(
            level_in_list(built, who, server).await,
            expected,
            "{cell}: the server list as {}",
            who.label()
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_expired_licence_gives_no_level_to_any_viewer_and_the_other_licence_of_the_server_counts()
 {
    // VEZHA-77 / VEZHA-73: GET server and the server list tell the level the one resolver of the
    // agent handshake tells (`load_licence_of_server`): a licence whose end date has passed does
    // not count, whoever asks (the write answers are pinned by VEZHA-71 for one state at a time).
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;

    assert_level_for_everyone(&built, "server_id", "Total", "held").await;

    sql(
        &built,
        "UPDATE licenses SET end_date = CURRENT_DATE - 1 WHERE id = '{license_id}'",
    )
    .await;
    assert_level_for_everyone(&built, "server_id", "none", "Total expired yesterday").await;

    // the second licence of the server (Level360, valid) is the level while the Total is expired
    sql(
        &built,
        "INSERT INTO server_license_assignments (id, server_id, license_id, activates_at) \
         VALUES (gen_random_uuid(), '{server_id}', '{spare_license_id}', '2020-01-01')",
    )
    .await;
    assert_level_for_everyone(&built, "server_id", "360", "Total expired, 360 valid").await;

    // the Total valid again: the highest level of the licences in force wins
    sql(
        &built,
        "UPDATE licenses SET end_date = '2099-12-31' WHERE id = '{license_id}'",
    )
    .await;
    assert_level_for_everyone(&built, "server_id", "Total", "Total and 360 valid").await;

    // the 360 expires, the Total is untouched
    sql(
        &built,
        "UPDATE licenses SET end_date = CURRENT_DATE - 1 WHERE id = '{spare_license_id}'",
    )
    .await;
    assert_level_for_everyone(&built, "server_id", "Total", "360 expired").await;

    // both expired: nothing licenses the server, and the other server of A is untouched all along
    sql(
        &built,
        "UPDATE licenses SET end_date = CURRENT_DATE - 1 WHERE id = '{license_id}'",
    )
    .await;
    assert_level_for_everyone(&built, "server_id", "none", "both expired").await;
    assert_level_for_everyone(&built, "db_server_id", "none", "a server with no licence").await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn one_licence_on_servers_of_two_clusters_is_the_level_of_both_and_each_assignment_stands_alone()
 {
    // VEZHA-77: the licence of the owner of A (Level360) is assigned by SQL to db-01 of A AND to
    // b-01 of cluster B (the owner of B is somebody else). The resolver never asks whose licence
    // or whose cluster it is: both servers show 360, to the people who may see them. Expiring
    // or pausing the one licence takes both; deactivating one ASSIGNMENT takes that server only.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    sql(
        &built,
        "INSERT INTO server_license_assignments (id, server_id, license_id, activates_at) VALUES \
         (gen_random_uuid(), '{db_server_id}', '{spare_license_id}', '2020-01-01'), \
         (gen_random_uuid(), '{other_server_id}', '{spare_license_id}', '2020-01-01')",
    )
    .await;
    const A_DB: &str = "/api/clusters/{cluster_id}/servers/{db_server_id}";
    const B_SERVER: &str = "/api/clusters/{other_cluster_id}/servers/{other_server_id}";

    let b_owner = other_owner(&built);
    // db-01 as an Admin of A sees it, b-01 as the platform admin and as its own owner
    async fn views(built: &Built, b_owner: &TokenSpec) -> (String, String, String) {
        let b_view = call_with(built, b_owner, "GET", B_SERVER, None).await;
        assert_eq!(b_view.status, StatusCode::OK, "{}", b_view.text());
        (
            level_through_get(built, Who::ClusterAdmin, A_DB).await,
            level_through_get(built, Who::Admin, B_SERVER).await,
            level_of(&b_view.json()),
        )
    }
    let both = |level: &str| (level.to_string(), level.to_string(), level.to_string());

    assert_level_for_everyone(&built, "db_server_id", "360", "shared licence").await;
    assert_eq!(views(&built, &b_owner).await, both("360"), "shared licence");

    // the other customer of cluster B is not a member of A, and the A actors are no members of B:
    // each through its own cluster's path only. Through the path of the other cluster the server
    // is an unknown one for everybody (VEZHA-145), whatever its licence
    for (who, path) in [
        (
            Who::Owner,
            "/api/clusters/{other_cluster_id}/servers/{db_server_id}",
        ),
        (
            Who::Admin,
            "/api/clusters/{other_cluster_id}/servers/{db_server_id}",
        ),
        (
            Who::Owner,
            "/api/clusters/{cluster_id}/servers/{other_server_id}",
        ),
        (
            Who::Admin,
            "/api/clusters/{cluster_id}/servers/{other_server_id}",
        ),
    ] {
        let refused = call(&built, Some(who), "GET", path, None).await;
        assert_eq!(
            (refused.status, code_of(&refused).as_deref()),
            (StatusCode::NOT_FOUND, Some("0x00030005")),
            "{} on {path}: {}",
            who.label(),
            refused.text()
        );
        assert!(
            !refused.text().contains("effectiveLicenseLevel"),
            "{path}: {}",
            refused.text()
        );
    }
    // the owner of A (and Admin and Viewer: not members of B) get no view of b-01 at all, and the
    // owner of B none of db-01
    for who in [Who::Owner, Who::ClusterAdmin, Who::Viewer] {
        let refused = call(&built, Some(who), "GET", B_SERVER, None).await;
        assert_eq!(
            (refused.status, code_of(&refused).as_deref()),
            (StatusCode::FORBIDDEN, Some("0x00030007")),
            "{} on {B_SERVER}: {}",
            who.label(),
            refused.text()
        );
    }
    let refused = call_with(&built, &b_owner, "GET", A_DB, None).await;
    assert_eq!(
        (refused.status, code_of(&refused).as_deref()),
        (StatusCode::FORBIDDEN, Some("0x00030007")),
        "{}",
        refused.text()
    );

    // one assignment deactivated: that server only
    sql(
        &built,
        "UPDATE server_license_assignments SET deactivated_at = now() \
         WHERE server_id = '{other_server_id}'",
    )
    .await;
    assert_eq!(
        views(&built, &b_owner).await,
        ("360".to_string(), "none".to_string(), "none".to_string()),
        "b-01's assignment deactivated"
    );
    sql(
        &built,
        "UPDATE server_license_assignments SET deactivated_at = NULL \
         WHERE server_id = '{other_server_id}'",
    )
    .await;
    assert_eq!(views(&built, &b_owner).await, both("360"), "reactivated");

    // the one licence paused, then expired: both servers lose it at once
    for (state, break_it, mend_it) in [
        (
            "paused",
            "UPDATE licenses SET paused_at = now() WHERE id = '{spare_license_id}'",
            "UPDATE licenses SET paused_at = NULL WHERE id = '{spare_license_id}'",
        ),
        (
            "expired",
            "UPDATE licenses SET end_date = CURRENT_DATE - 1 WHERE id = '{spare_license_id}'",
            "UPDATE licenses SET end_date = '2099-12-31' WHERE id = '{spare_license_id}'",
        ),
    ] {
        sql(&built, break_it).await;
        assert_eq!(
            views(&built, &b_owner).await,
            both("none"),
            "the licence {state}"
        );
        assert_level_for_everyone(&built, "db_server_id", "none", state).await;
        sql(&built, mend_it).await;
        assert_eq!(
            views(&built, &b_owner).await,
            both("360"),
            "the licence mended"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_licence_of_another_customer_attached_by_sql_is_honoured_by_every_reader_today() {
    // VEZHA-77 / VEZHA-73 (pinned; OWNER NOTE in TESTING.md, VEZHA-195 owns the production-data
    // question): the licence-ownership rule of VEZHA-73 lives in the ASSIGN ROUTE only (the owner
    // of the cluster is refused a licence of another customer, 404 0x00080039, nothing written).
    // A row put there by direct SQL is not looked at again: the readers (the resolver behind
    // GET server, the server list, the agent handshake) never compare the licence's customer with
    // the cluster's owner, so the server is licensed at that level for everyone who sees it.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let assignments_of_db = "SELECT count(*)::text FROM server_license_assignments \
                             WHERE server_id = '{db_server_id}'";

    let refused = call(
        &built,
        Some(Who::Owner),
        "POST",
        "/api/clusters/{cluster_id}/servers/{db_server_id}/license-assignments",
        Some(r#"{"licenseId":"{foreign_license_id}"}"#),
    )
    .await;
    assert_eq!(
        (refused.status, code_of(&refused).as_deref()),
        (StatusCode::NOT_FOUND, Some("0x00080039")),
        "{}",
        refused.text()
    );
    assert_eq!(scalar(&built, assignments_of_db).await, "0");
    assert_level_for_everyone(&built, "db_server_id", "none", "refused by the route").await;

    // the same row, by SQL: Level720 of `other-owner` on a server of the owner of A
    sql(
        &built,
        "INSERT INTO server_license_assignments (id, server_id, license_id, activates_at) \
         VALUES (gen_random_uuid(), '{db_server_id}', '{foreign_license_id}', '2020-01-01')",
    )
    .await;
    assert_level_for_everyone(&built, "db_server_id", "720", "foreign licence by SQL").await;

    // it competes like any other licence: the highest level in force wins, so on the server that
    // holds A's own Total the foreign Level720 changes nothing, and when the Total is gone the
    // foreign one is the level
    sql(
        &built,
        "INSERT INTO server_license_assignments (id, server_id, license_id, activates_at) \
         VALUES (gen_random_uuid(), '{server_id}', '{foreign_license_id}', '2020-01-01')",
    )
    .await;
    assert_level_for_everyone(&built, "server_id", "Total", "own Total and a foreign 720").await;
    sql(
        &built,
        "UPDATE server_license_assignments SET deactivated_at = now() WHERE id = '{assignment_id}'",
    )
    .await;
    assert_level_for_everyone(&built, "server_id", "720", "own Total gone").await;

    // the platform admin's list shows it as the active licence too
    let listed = call(
        &built,
        Some(Who::Admin),
        "GET",
        "/api/platform-admin/servers",
        None,
    )
    .await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text());
    let db_id = built
        .fixture
        .as_ref()
        .expect("a database app")
        .id("db_server_id")
        .to_string();
    let listed = listed.json();
    let rows = listed.as_array().cloned().unwrap_or_else(|| {
        listed["items"]
            .as_array()
            .cloned()
            .unwrap_or_else(|| panic!("a list of servers: {listed}"))
    });
    let row = rows
        .iter()
        .find(|row| row["id"] == db_id.as_str())
        .unwrap_or_else(|| panic!("db-01 is listed: {listed}"));
    // the platform admin list tells the level as the row stores it (`Level720`), not in the bare form
    // of the server views (`720`, BUG-002): pinned as it is
    assert_eq!(row["activeLicenseLevel"], "Level720", "{row}");

    // a licence that was never switched on, deleted or paused is no licence, whoever owns it
    sql(
        &built,
        "UPDATE licenses SET is_active = FALSE WHERE id = '{foreign_license_id}'",
    )
    .await;
    assert_level_for_everyone(
        &built,
        "db_server_id",
        "none",
        "foreign licence switched off",
    )
    .await;
}

// ---- 2. member and invitation routes through the path of another cluster ----------------------

/// What a caller is to the cluster whose id is in the path.
#[derive(Clone, Copy, Debug)]
enum Standing {
    /// No relation: not the owner, not a member, not a platform admin.
    None,
    /// A member below Admin (Manager, Viewer).
    Low,
    /// The owner, an Admin member or the platform admin.
    Full,
}

/// `(label of the path's cluster, template id, caller, the caller's standing there)`: through B
/// only the platform admin has any (the owner, the Admin, the Manager and the Viewer of A are not
/// members of B); through C (whose members mirror A's) every role of A has the same role.
fn paths_and_callers() -> Vec<(&'static str, &'static str, Who, Standing)> {
    let mut all = Vec::new();
    for who in [
        Who::Owner,
        Who::ClusterAdmin,
        Who::Manager,
        Who::Viewer,
        Who::Outsider,
        Who::Admin,
    ] {
        all.push((
            "B",
            "{other_cluster_id}",
            who,
            if matches!(who, Who::Admin) {
                Standing::Full
            } else {
                Standing::None
            },
        ));
        all.push((
            "C",
            "{empty_cluster_id}",
            who,
            match who {
                Who::Owner | Who::ClusterAdmin | Who::Admin => Standing::Full,
                Who::Manager | Who::Viewer => Standing::Low,
                _ => Standing::None,
            },
        ));
    }
    all
}

/// Every member and invitation row of the database, ordered, as one text.
const FOOTPRINT: &str = "SELECT coalesce(string_agg(x, ';' ORDER BY x), '') FROM ( \
        SELECT 'm|' || cluster_id || '|' || user_id || '|' || role AS x FROM cluster_members \
        UNION ALL \
        SELECT 'i|' || id || '|' || cluster_id || '|' || email || '|' || role \
          FROM cluster_invitations) t";

/// The same, for cluster A only.
const FOOTPRINT_OF_A: &str = "SELECT coalesce(string_agg(x, ';' ORDER BY x), '') FROM ( \
        SELECT 'm|' || user_id || '|' || role AS x FROM cluster_members \
          WHERE cluster_id = '{cluster_id}' \
        UNION ALL \
        SELECT 'i|' || id || '|' || email || '|' || role FROM cluster_invitations \
          WHERE cluster_id = '{cluster_id}') t";

/// The world of the member and invitation tests: the fixture, a user who is a member of A ALONE
/// (a Viewer there; the other members of A are also members of C), and A's pending invitation
/// (`{invitation_id}`, `pending@vezha.test`). Returns the app and the id of the A-only member.
async fn world() -> (Built, String) {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let a_only = SeedUser::new("a-only@vezha.test");
    let client = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "vezha77-seed",
    )
    .await
    .expect("connect the probe");
    a_only.insert(&client).await;
    sql(
        &built,
        &format!(
            "INSERT INTO cluster_members (cluster_id, user_id, role) \
             VALUES ('{{cluster_id}}', '{}', 'Viewer')",
            a_only.id
        ),
    )
    .await;
    (built, a_only.id.to_string())
}

/// One cell: the status and code (`None` for a 2xx answer) of the call, and the footprints.
struct Cell {
    status: StatusCode,
    code: Option<String>,
    text: String,
}

async fn run_cell(
    built: &Built,
    who: Who,
    method: &str,
    path: &str,
    body: Option<&str>,
    what: &str,
) -> Cell {
    let before_all = scalar(built, FOOTPRINT).await;
    let before_a = scalar(built, FOOTPRINT_OF_A).await;
    let response = call(built, Some(who), method, path, body).await;
    // cluster A is never the cluster of these paths: nothing of it moves, whatever the answer
    assert_eq!(
        scalar(built, FOOTPRINT_OF_A).await,
        before_a,
        "{what}: A's members or invitations changed: {}",
        response.text()
    );
    let after_all = scalar(built, FOOTPRINT).await;
    let refused = !response.status.is_success();
    if refused {
        assert_eq!(
            after_all,
            before_all,
            "{what}: a refusal wrote: {}",
            response.text()
        );
    }
    Cell {
        status: response.status,
        code: if refused { code_of(&response) } else { None },
        text: response.text(),
    }
}

/// The refusal a cell must be, as `(status, code)`.
fn assert_refusal(cell: &Cell, status: StatusCode, code: &str, what: &str) {
    assert_eq!(
        (cell.status, cell.code.as_deref()),
        (status, Some(code)),
        "{what}: {}",
        cell.text
    );
}

/// The answers of one route by standing: `(no relation, below Admin, full)`; a `None` code is a
/// success the caller checks itself.
type Answers = [(StatusCode, Option<&'static str>); 3];

fn answer_for(answers: &Answers, standing: Standing) -> (StatusCode, Option<&'static str>) {
    match standing {
        Standing::None => answers[0],
        Standing::Low => answers[1],
        Standing::Full => answers[2],
    }
}

const NOT_FOUND: StatusCode = StatusCode::NOT_FOUND;
const FORBIDDEN: StatusCode = StatusCode::FORBIDDEN;

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_member_of_one_cluster_is_not_reachable_through_the_path_of_another() {
    // VEZHA-77: PUT and DELETE `.../members/{user_id}` and GET and POST `.../members` take the
    // cluster from the path and nothing else. The target of the PUT and DELETE is a member of A
    // ALONE: through the path of B or C every caller gets the answer for "no such member of THAT
    // cluster" (404 0x0002002C / 0x0002001F, the platform admin and the owner and Admin of C
    // too), or the role refusal / unknown-cluster answer of its own standing there, and A's
    // members never move. Positive controls at the end: through A's own path the same calls work.
    let (built, a_only) = world().await;
    let member_path = |cluster: &str| format!("/api/clusters/{cluster}/members/{a_only}");

    for (name, cluster, who, standing) in paths_and_callers() {
        let what = format!("{} through the path of {name}", who.label());
        // PUT: the role of a member that is not in this cluster
        let answers: Answers = [
            (NOT_FOUND, Some("0x00020028")),
            (FORBIDDEN, Some("0x00020029")),
            (NOT_FOUND, Some("0x0002002C")),
        ];
        let (status, code) = answer_for(&answers, standing);
        let cell = run_cell(
            &built,
            who,
            "PUT",
            &member_path(cluster),
            Some(r#"{"role":"Manager"}"#),
            &format!("PUT member, {what}"),
        )
        .await;
        assert_refusal(&cell, status, code.unwrap(), &format!("PUT member, {what}"));

        // DELETE: the removal of a member that is not in this cluster
        let answers: Answers = [
            (NOT_FOUND, Some("0x0002001C")),
            (FORBIDDEN, Some("0x0002001D")),
            (NOT_FOUND, Some("0x0002001F")),
        ];
        let (status, code) = answer_for(&answers, standing);
        let cell = run_cell(
            &built,
            who,
            "DELETE",
            &member_path(cluster),
            None,
            &format!("DELETE member, {what}"),
        )
        .await;
        assert_refusal(
            &cell,
            status,
            code.unwrap(),
            &format!("DELETE member, {what}"),
        );

        // GET: the list is the path cluster's own members, never A's
        let list_path = format!("/api/clusters/{cluster}/members");
        let cell = run_cell(
            &built,
            who,
            "GET",
            &list_path,
            None,
            &format!("GET members, {what}"),
        )
        .await;
        match standing {
            Standing::None => assert_refusal(
                &cell,
                FORBIDDEN,
                "0x0002003A",
                &format!("GET members, {what}"),
            ),
            Standing::Low | Standing::Full => {
                assert_eq!(
                    cell.status,
                    StatusCode::OK,
                    "GET members, {what}: {}",
                    cell.text
                );
                assert!(
                    !cell.text.contains(&a_only) && !cell.text.contains("a-only@vezha.test"),
                    "GET members, {what}: the member of A alone is listed: {}",
                    cell.text
                );
                let listed: serde_json::Value =
                    serde_json::from_str(&cell.text).expect("a JSON list");
                let rows = scalar(
                    &built,
                    &format!(
                        "SELECT (count(*) + 1)::text FROM cluster_members WHERE cluster_id = '{cluster}'"
                    ),
                )
                .await;
                assert_eq!(
                    listed
                        .as_array()
                        .map(Vec::len)
                        .unwrap_or_default()
                        .to_string(),
                    rows,
                    "GET members, {what}: the owner and the members of that cluster only"
                );
            }
        }
    }

    // POST: an invitation for an unknown address lands in the cluster of the PATH, nowhere else
    for (index, (name, cluster, who, standing)) in paths_and_callers().into_iter().enumerate() {
        let what = format!("POST member, {} through the path of {name}", who.label());
        let email = format!("invited-{index}@vezha.test");
        let body = format!(r#"{{"email":"{email}","role":"Viewer"}}"#);
        let path = format!("/api/clusters/{cluster}/members");
        let cell = run_cell(&built, who, "POST", &path, Some(&body), &what).await;
        let invited_here = scalar(
            &built,
            &format!(
                "SELECT count(*)::text FROM cluster_invitations \
                 WHERE email = '{email}' AND cluster_id = '{cluster}'"
            ),
        )
        .await;
        let invited_anywhere = scalar(
            &built,
            &format!("SELECT count(*)::text FROM cluster_invitations WHERE email = '{email}'"),
        )
        .await;
        match standing {
            Standing::None => {
                assert_refusal(&cell, NOT_FOUND, "0x00020012", &what);
                assert_eq!(
                    (invited_here.as_str(), invited_anywhere.as_str()),
                    ("0", "0"),
                    "{what}"
                );
            }
            Standing::Low => {
                assert_refusal(&cell, FORBIDDEN, "0x00020013", &what);
                assert_eq!(
                    (invited_here.as_str(), invited_anywhere.as_str()),
                    ("0", "0"),
                    "{what}"
                );
            }
            Standing::Full => {
                assert_eq!(cell.status, StatusCode::OK, "{what}: {}", cell.text);
                assert_eq!(
                    (invited_here.as_str(), invited_anywhere.as_str()),
                    ("1", "1"),
                    "{what}: the invitation belongs to the path's cluster alone"
                );
            }
        }
    }

    // positive controls: the same calls through the member's own cluster work
    let own = member_path("{cluster_id}");
    let changed = call(
        &built,
        Some(Who::Owner),
        "PUT",
        &own,
        Some(r#"{"role":"Manager"}"#),
    )
    .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.text());
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT role FROM cluster_members WHERE cluster_id = '{{cluster_id}}' AND user_id = '{a_only}'"
            )
        )
        .await,
        "Manager"
    );
    let removed = call(&built, Some(Who::Owner), "DELETE", &own, None).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.text());
    assert_eq!(
        scalar(
            &built,
            &format!("SELECT count(*)::text FROM cluster_members WHERE user_id = '{a_only}'")
        )
        .await,
        "0"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_invitation_of_one_cluster_is_not_reachable_through_the_path_of_another() {
    // VEZHA-77: the invitation of cluster A through the path of B or C. The list shows the path
    // cluster's own invitations; the role change and the cancel find "no such invitation in THAT
    // cluster" (404 0x00020044 / 0x00020048) for the platform admin and the owner and Admin of C,
    // the role refusal for the Manager and the Viewer of C, and "no such cluster" for the callers
    // with no standing there. The invitation of A stays as it was.
    let (built, _a_only) = world().await;
    let invitation =
        |cluster: &str| format!("/api/clusters/{cluster}/invitations/{{invitation_id}}");

    for (name, cluster, who, standing) in paths_and_callers() {
        let what = format!("{} through the path of {name}", who.label());

        // GET list
        let cell = run_cell(
            &built,
            who,
            "GET",
            &format!("/api/clusters/{cluster}/invitations"),
            None,
            &format!("GET invitations, {what}"),
        )
        .await;
        match standing {
            Standing::None => assert_refusal(
                &cell,
                NOT_FOUND,
                "0x0002003D",
                &format!("GET invitations, {what}"),
            ),
            Standing::Low => assert_refusal(
                &cell,
                FORBIDDEN,
                "0x0002003E",
                &format!("GET invitations, {what}"),
            ),
            Standing::Full => {
                assert_eq!(
                    cell.status,
                    StatusCode::OK,
                    "GET invitations, {what}: {}",
                    cell.text
                );
                assert!(
                    !cell.text.contains("pending@vezha.test"),
                    "GET invitations, {what}: the invitation of A is listed: {}",
                    cell.text
                );
                let listed: serde_json::Value =
                    serde_json::from_str(&cell.text).expect("a JSON list");
                let expected = if name == "C" { 1 } else { 0 };
                assert_eq!(
                    listed.as_array().map(Vec::len),
                    Some(expected),
                    "GET invitations, {what}: {}",
                    cell.text
                );
            }
        }

        // PUT: the role of an invitation that is not of this cluster
        let answers: Answers = [
            (NOT_FOUND, Some("0x00020041")),
            (FORBIDDEN, Some("0x00020042")),
            (NOT_FOUND, Some("0x00020044")),
        ];
        let (status, code) = answer_for(&answers, standing);
        let cell = run_cell(
            &built,
            who,
            "PUT",
            &invitation(cluster),
            Some(r#"{"role":"Manager"}"#),
            &format!("PUT invitation, {what}"),
        )
        .await;
        assert_refusal(
            &cell,
            status,
            code.unwrap(),
            &format!("PUT invitation, {what}"),
        );

        // DELETE: the cancel of an invitation that is not of this cluster
        let answers: Answers = [
            (NOT_FOUND, Some("0x00020046")),
            (FORBIDDEN, Some("0x00020047")),
            (NOT_FOUND, Some("0x00020048")),
        ];
        let (status, code) = answer_for(&answers, standing);
        let cell = run_cell(
            &built,
            who,
            "DELETE",
            &invitation(cluster),
            None,
            &format!("DELETE invitation, {what}"),
        )
        .await;
        assert_refusal(
            &cell,
            status,
            code.unwrap(),
            &format!("DELETE invitation, {what}"),
        );
    }

    // C's own invitation is not reachable through A's path either (the same answer, mirrored)
    for who in [Who::Owner, Who::ClusterAdmin, Who::Admin] {
        let what = format!(
            "{} through the path of A with the invitation of C",
            who.label()
        );
        let cell = run_cell(
            &built,
            who,
            "DELETE",
            "/api/clusters/{cluster_id}/invitations/{empty_invitation_id}",
            None,
            &what,
        )
        .await;
        assert_refusal(&cell, NOT_FOUND, "0x00020048", &what);
    }
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM cluster_invitations \
             WHERE id IN ('{invitation_id}', '{empty_invitation_id}')"
        )
        .await,
        "2"
    );

    // positive controls: through its own cluster the invitation is reachable
    let changed = call(
        &built,
        Some(Who::ClusterAdmin),
        "PUT",
        &invitation("{cluster_id}"),
        Some(r#"{"role":"Manager"}"#),
    )
    .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.text());
    assert_eq!(
        changed.json()["clusterId"],
        built
            .fixture
            .as_ref()
            .expect("a database app")
            .id("cluster_id")
            .to_string()
            .as_str()
    );
    let cancelled = call(
        &built,
        Some(Who::Owner),
        "DELETE",
        &invitation("{cluster_id}"),
        None,
    )
    .await;
    assert_eq!(
        cancelled.status,
        StatusCode::NO_CONTENT,
        "{}",
        cancelled.text()
    );
}

// ---- 3. the stale acceptance text: the server routes of the ticket through the wrong path -----

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_ticket_text_is_stale_every_server_route_through_the_wrong_path_is_an_unknown_server_for_everyone()
 {
    // VEZHA-77's original text expected 403 for the cluster actors and 2xx for the platform admin
    // on `/clusters/{A}/servers/{server of B}` and the reverse. Since VEZHA-145 every such
    // request, for the owner, an Admin, a Viewer AND the platform admin, answers exactly like an
    // unknown server id of the same route (404, the route's own unknown-server code and text), before
    // membership and role, and writes, mints and audits nothing. The eight routes of the text.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Metrics, &TestDirs::create()).await;
    let state_of_the_world = "SELECT (SELECT count(*) FROM servers)::text || '/' \
        || (SELECT name FROM servers WHERE id = '{server_id}') || '/' \
        || (SELECT name FROM servers WHERE id = '{other_server_id}') || '/' \
        || (SELECT platform_paused::text FROM servers WHERE id = '{server_id}') || '/' \
        || (SELECT platform_paused::text FROM servers WHERE id = '{other_server_id}') || '/' \
        || (SELECT count(*) FROM server_license_assignments)::text || '/' \
        || (SELECT count(*) FROM otps)::text || '/' \
        || (SELECT count(*) FROM server_reconnect_otps)::text || '/' \
        || (SELECT count(*) FROM audit_log)::text";
    let before = scalar(&built, state_of_the_world).await;

    let routes: [(&str, &str, Option<&str>); 10] = [
        ("GET", SERVER, None),
        ("PUT", SERVER, Some(RENAME_SERVER)),
        ("DELETE", SERVER, None),
        ("PUT", PAUSE, Some(PAUSE_ON)),
        ("POST", RECONNECT_OTP, None),
        ("GET", ASSIGNMENTS, None),
        ("POST", ASSIGNMENTS, Some(ASSIGN_SPARE)),
        ("GET", LICENSE_LOG, None),
        ("GET", METRICS_RANGE, None),
        ("GET", HISTORICAL, None),
    ];
    for (method, route, body) in routes {
        for who in VIEWERS {
            // the unknown server of the same route, asked by the same caller through ITS OWN path
            let unknown = call(
                &built,
                Some(who),
                method,
                &route.replace("{server_id}", "00000000-0000-4000-8000-00000000dead"),
                body,
            )
            .await;
            assert_eq!(
                unknown.status,
                NOT_FOUND,
                "{method} {route} unknown, {}: {}",
                who.label(),
                unknown.text()
            );
            // b-01 through A's path, and A's web-01 through B's path
            for path in [
                route.replace("{server_id}", "{other_server_id}"),
                route.replace("{cluster_id}", "{other_cluster_id}"),
            ] {
                let got = call(&built, Some(who), method, &path, body).await;
                assert_eq!(
                    denial_of(&got),
                    denial_of(&unknown),
                    "{method} {path} as {}: {}",
                    who.label(),
                    got.text()
                );
                assert_eq!(
                    got.text(),
                    unknown.text(),
                    "{method} {path} as {}",
                    who.label()
                );
            }
        }
    }
    // not one of the calls changed, minted or audited anything
    assert_eq!(scalar(&built, state_of_the_world).await, before);
    // the owner of the OTHER cluster (b-01 is his): A web-01 through HIS path is an unknown server too
    let b_owner = other_owner(&built);
    let unknown = call_with(
        &built,
        &b_owner,
        "GET",
        "/api/clusters/{other_cluster_id}/servers/00000000-0000-4000-8000-00000000dead",
        None,
    )
    .await;
    let through_a = call_with(
        &built,
        &b_owner,
        "GET",
        "/api/clusters/{other_cluster_id}/servers/{server_id}",
        None,
    )
    .await;
    assert_eq!(through_a.status, NOT_FOUND, "{}", through_a.text());
    assert_eq!(
        denial_of(&through_a),
        denial_of(&unknown),
        "{}",
        through_a.text()
    );
    // (on the RIGHT path the same caller, a non-member of A, is told the server exists: 403
    // 0x00030007, the pinned VEZHA-145 behaviour: access is decided by the server's own cluster)
    let on_a = call_with(
        &built,
        &b_owner,
        "GET",
        "/api/clusters/{cluster_id}/servers/{server_id}",
        None,
    )
    .await;
    assert_eq!(
        (on_a.status, code_of(&on_a).as_deref()),
        (StatusCode::FORBIDDEN, Some("0x00030007")),
        "{}",
        on_a.text()
    );
    // and a caller's own cluster still serves the server (the control for every refusal above)
    for who in VIEWERS {
        let served = call(&built, Some(who), "GET", SERVER, None).await;
        assert_eq!(
            served.status,
            StatusCode::OK,
            "{}: {}",
            who.label(),
            served.text()
        );
    }
}

// ---- 2b. a member of two clusters, and a holder of an access grant (VEZHA-77 QA) ---------------

/// The role of `user` in `cluster` (a template id name), `none` when not a member.
async fn role_in(built: &Built, cluster: &str, user: &str) -> String {
    scalar(
        built,
        &format!(
            "SELECT coalesce((SELECT role FROM cluster_members \
             WHERE cluster_id = '{cluster}' AND user_id = '{user}'), 'none')"
        ),
    )
    .await
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_member_of_two_clusters_is_changed_in_the_path_cluster_only_and_a_grant_is_an_owner_of_that_cluster_alone()
 {
    // VEZHA-77 QA: the member tests above use a user of cluster A ALONE, so a path-cluster filter
    // missing from a write would only show as a wrong 404. Here the target is a member of A AND
    // of C: a role change or a removal through C's path touches C's row and never A's, a refusal
    // through B's path touches neither, and an add of an EXISTING user (the member branch of
    // `add_member`, not the invitation branch) lands in the path's cluster only. The holder of an
    // access grant on B is an owner-equivalent of B alone.
    let (built, a_only) = world().await;
    let shared = SeedUser::new("shared@vezha.test");
    let client = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "vezha77-seed-shared",
    )
    .await
    .expect("connect the probe");
    shared.insert(&client).await;
    let shared = shared.id.to_string();
    sql(
        &built,
        &format!(
            "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES \
             ('{{cluster_id}}', '{shared}', 'Viewer'), ('{{empty_cluster_id}}', '{shared}', 'Viewer')"
        ),
    )
    .await;
    assert_eq!(role_in(&built, "{cluster_id}", &shared).await, "Viewer");
    assert_eq!(
        role_in(&built, "{empty_cluster_id}", &shared).await,
        "Viewer"
    );

    // no standing in B: refused, nothing moves
    for method in ["PUT", "DELETE"] {
        let cell = run_cell(
            &built,
            Who::ClusterAdmin,
            method,
            &format!("/api/clusters/{{other_cluster_id}}/members/{shared}"),
            (method == "PUT").then_some(r#"{"role":"Manager"}"#),
            method,
        )
        .await;
        assert_eq!(cell.status, NOT_FOUND, "{method}: {}", cell.text);
    }
    assert_eq!(role_in(&built, "{cluster_id}", &shared).await, "Viewer");
    assert_eq!(
        role_in(&built, "{empty_cluster_id}", &shared).await,
        "Viewer"
    );

    // the owner (of C too) changes the role through C's path: C's row only
    let changed = call(
        &built,
        Some(Who::Owner),
        "PUT",
        &format!("/api/clusters/{{empty_cluster_id}}/members/{shared}"),
        Some(r#"{"role":"Manager"}"#),
    )
    .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.text());
    assert_eq!(
        role_in(&built, "{empty_cluster_id}", &shared).await,
        "Manager"
    );
    assert_eq!(role_in(&built, "{cluster_id}", &shared).await, "Viewer");

    // ... and removes the member through C's path: C's row only
    let removed = call(
        &built,
        Some(Who::Owner),
        "DELETE",
        &format!("/api/clusters/{{empty_cluster_id}}/members/{shared}"),
        None,
    )
    .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.text());
    assert_eq!(role_in(&built, "{empty_cluster_id}", &shared).await, "none");
    assert_eq!(role_in(&built, "{cluster_id}", &shared).await, "Viewer");

    // the add of an EXISTING user: a member of the path's cluster, no invitation, no other cluster
    let added = call(
        &built,
        Some(Who::Owner),
        "POST",
        "/api/clusters/{empty_cluster_id}/members",
        Some(r#"{"email":"shared@vezha.test","role":"Viewer"}"#),
    )
    .await;
    assert_eq!(added.status, StatusCode::OK, "{}", added.text());
    assert_eq!(
        role_in(&built, "{empty_cluster_id}", &shared).await,
        "Viewer"
    );
    assert_eq!(role_in(&built, "{cluster_id}", &shared).await, "Viewer");
    assert_eq!(role_in(&built, "{other_cluster_id}", &shared).await, "none");
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM cluster_invitations WHERE email = 'shared@vezha.test'"
        )
        .await,
        "0"
    );
    // the platform admin adds the member of A alone to B (an Owner-equivalent of every cluster):
    // B gets a row, A's row is as it was
    let added = call(
        &built,
        Some(Who::Admin),
        "POST",
        "/api/clusters/{other_cluster_id}/members",
        Some(r#"{"email":"a-only@vezha.test","role":"Viewer"}"#),
    )
    .await;
    assert_eq!(added.status, StatusCode::OK, "{}", added.text());
    assert_eq!(
        role_in(&built, "{other_cluster_id}", &a_only).await,
        "Viewer"
    );
    assert_eq!(role_in(&built, "{cluster_id}", &a_only).await, "Viewer");
    assert_eq!(role_in(&built, "{empty_cluster_id}", &a_only).await, "none");

    // a grant on B makes the outsider an owner-equivalent of B and of nothing else
    sql(
        &built,
        "CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL); \
         INSERT INTO cluster_access_grants (cluster_id, user_id) \
         VALUES ('{other_cluster_id}', '{outsider_user_id}')",
    )
    .await;
    let before = scalar(&built, FOOTPRINT).await;
    // through B: the list works, and a user who is no member of B is "member not found" (as for
    // the owner of a cluster)
    let listed = call(
        &built,
        Some(Who::Outsider),
        "GET",
        "/api/clusters/{other_cluster_id}/members",
        None,
    )
    .await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text());
    let not_a_member = call(
        &built,
        Some(Who::Outsider),
        "DELETE",
        &format!("/api/clusters/{{other_cluster_id}}/members/{shared}"),
        None,
    )
    .await;
    assert_eq!(
        (not_a_member.status, code_of(&not_a_member).as_deref()),
        (NOT_FOUND, Some("0x0002001F")),
        "{}",
        not_a_member.text()
    );
    // through C and through A the grant means nothing: no standing
    for cluster in ["{empty_cluster_id}", "{cluster_id}"] {
        let listed = call(
            &built,
            Some(Who::Outsider),
            "GET",
            &format!("/api/clusters/{cluster}/members"),
            None,
        )
        .await;
        assert_eq!(listed.status, FORBIDDEN, "{cluster}: {}", listed.text());
        let refused = call(
            &built,
            Some(Who::Outsider),
            "DELETE",
            &format!("/api/clusters/{cluster}/members/{shared}"),
            None,
        )
        .await;
        assert_eq!(
            (refused.status, code_of(&refused).as_deref()),
            (NOT_FOUND, Some("0x0002001C")),
            "{cluster}: {}",
            refused.text()
        );
    }
    assert_eq!(scalar(&built, FOOTPRINT).await, before);
    // through B the grant removes B's row of the member of A alone, and A's row stays
    let removed = call(
        &built,
        Some(Who::Outsider),
        "DELETE",
        &format!("/api/clusters/{{other_cluster_id}}/members/{a_only}"),
        None,
    )
    .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.text());
    assert_eq!(role_in(&built, "{other_cluster_id}", &a_only).await, "none");
    assert_eq!(role_in(&built, "{cluster_id}", &a_only).await, "Viewer");
}
