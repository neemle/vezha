//! VEZHA-33 wave B, slice D3 (platform admin, licences, geo blocks): what moved with it.
//!
//! * the licence writes of one licence's own rows (cancel, delete, pause, unpause) run in a
//!   transaction under the licence's advisory lock, the lock the attach takes (`lock_license`,
//!   QA note N9 of the S1 completion); the cancel and the release of its assignments are ONE
//!   transaction now (handoff item 3: before, the second statement could fail with the licence
//!   already cancelled);
//! * the routes of the slice have no in-memory twin: without a business database they answer the
//!   pool's 503 (the plain tests of that are in the parent module and in `auth_tests`);
//! * the geo block routes read and write the database only (the maps are gone from the store): a
//!   row written by SQL is what the next request shows.
//!
//! The lock tests are deterministic (no timing): another session plays an attach that is in
//! flight, holding the licence's lock and an assignment it has not committed; the route must be
//! SEEN waiting for exactly that lock, must have written nothing while it waits, and must then see
//! the assignment the attach committed (a cancel or a delete that did not wait would leave it
//! active).

use std::future::Future;
use std::time::Duration;

use axum::http::StatusCode;

use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of,
    connect_postgres, scalar,
};
use crate::tx_fault_harness::assert_atomic_under_planted_failure;

const CANCEL_FIRST: &str = "/api/platform-admin/licenses/{license_id}/cancel";
const CANCEL_SPARE: &str = "/api/platform-admin/licenses/{spare_license_id}/cancel";
const DELETE_SPARE: &str = "/api/platform-admin/licenses/{spare_license_id}";
const PAUSE_SPARE: &str = "/api/platform-admin/licenses/{spare_license_id}/pause";
const UNPAUSE_PAUSED: &str = "/api/platform-admin/licenses/{paused_license_id}/unpause";
const CANCEL_BODY: &str = r#"{"reason":"too expensive","comment":"d3"}"#;
const PAUSE_BODY: &str = r#"{"reason":"invoice overdue"}"#;

/// The spare licence as a text: how many of its flags are set and how many of its assignments are
/// still active (not deactivated), read on a connection of its own (committed rows only).
const SPARE_STATE: &str = "SELECT 'cancelled ' || (SELECT count(*) FROM licenses \
        WHERE id = '{spare_license_id}' AND cancelled_at IS NOT NULL)::text \
     || ' | deleted ' || (SELECT count(*) FROM licenses \
        WHERE id = '{spare_license_id}' AND deleted_at IS NOT NULL)::text \
     || ' | paused ' || (SELECT count(*) FROM licenses \
        WHERE id = '{spare_license_id}' AND paused_at IS NOT NULL)::text \
     || ' | active ' || (SELECT count(*) FROM server_license_assignments \
        WHERE license_id = '{spare_license_id}' AND deactivated_at IS NULL)::text";

const FIRST_STATE: &str = "SELECT 'cancelled ' || (SELECT count(*) FROM licenses \
        WHERE id = '{license_id}' AND cancelled_at IS NOT NULL)::text \
     || ' | active ' || (SELECT count(*) FROM server_license_assignments \
        WHERE license_id = '{license_id}' AND deactivated_at IS NULL)::text";

/// Rows of the test's own database that hold an advisory lock, and sessions idle in a transaction.
const ADVISORY_LOCKS: &str = "SELECT count(*)::text FROM pg_locks \
     WHERE locktype = 'advisory' \
       AND database = (SELECT oid FROM pg_database WHERE datname = current_database())";
const IDLE_IN_TX: &str = "SELECT count(*)::text FROM pg_stat_activity \
     WHERE datname = current_database() AND state LIKE 'idle in transaction%' \
       AND pid <> pg_backend_pid()";

async fn database_app() -> Built {
    assert_clean_environment();
    build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await
}

fn fixture_id(built: &Built, name: &str) -> String {
    built
        .fixture
        .as_ref()
        .expect("a database app")
        .id(name)
        .to_string()
}

/// Cancel and the release of the assignments are one transaction: a failure of the second
/// statement (a trigger on the assignments' UPDATE) leaves the licence NOT cancelled and its
/// assignment active; with the failure removed the same call cancels and deactivates. (Handoff
/// item 3: before D3 the licence stayed cancelled with its assignment active.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_deactivation_leaves_the_licence_not_cancelled() {
    let built = database_app().await;
    let admin = connect_postgres(built.app.db.as_ref().unwrap().url(), "vezha33-d3-fault")
        .await
        .expect("connect");
    let (before, after) = assert_atomic_under_planted_failure(
        &admin,
        "server_license_assignments",
        "UPDATE",
        "the licence cancel",
        || scalar(&built, FIRST_STATE),
        || async {
            let answer = call(
                &built,
                Some(Who::Admin),
                "PUT",
                CANCEL_FIRST,
                Some(CANCEL_BODY),
            )
            .await;
            answer.status == StatusCode::OK
        },
    )
    .await;
    assert_eq!(before, "cancelled 0 | active 1");
    assert_eq!(after, "cancelled 1 | active 0");
    assert_eq!(scalar(&built, ADVISORY_LOCKS).await, "0", "no lock is left");
    assert_eq!(
        scalar(&built, IDLE_IN_TX).await,
        "0",
        "no transaction is left"
    );
}

/// Runs `route` while another session plays an attach that is in flight: it holds the advisory lock
/// of the spare licence (the name the handlers hash) and has inserted an assignment of it that is
/// not committed. The route must be seen waiting for that lock in `pg_stat_activity`, and the
/// committed state read while it waits must be what it was before (`SPARE_STATE`). Returns the
/// answer and that state.
async fn while_an_attach_is_in_flight<F: Future>(built: &Built, route: F) -> (F::Output, String) {
    let url = built.app.db.as_ref().unwrap().url().to_string();
    let spare = fixture_id(built, "spare_license_id");
    let server = fixture_id(built, "server_id");
    let holder = connect_postgres(&url, "vezha33-d3-attach-in-flight")
        .await
        .unwrap();
    holder.batch_execute("BEGIN").await.unwrap();
    holder
        .execute(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
            &[&format!("vezha:license:{spare}")],
        )
        .await
        .unwrap();
    holder
        .batch_execute(&format!(
            "INSERT INTO server_license_assignments (id, server_id, license_id, activates_at) \
             VALUES (gen_random_uuid(), '{server}', '{spare}', CURRENT_DATE)"
        ))
        .await
        .unwrap();
    let probe = connect_postgres(&url, "vezha33-d3-attach-probe")
        .await
        .unwrap();
    let release = async {
        let waited = crate::pg_test_harness::wait_for_a_queued_statement(
            &probe,
            "SELECT pg_advisory_xact_lock(",
        )
        .await;
        let during = scalar(built, SPARE_STATE).await;
        holder.batch_execute("COMMIT").await.unwrap();
        (waited, during)
    };
    let (out, (waited, during)) = futures_util::future::join(route, release).await;
    assert!(
        waited.is_ok(),
        "the route must wait for the licence's advisory lock: {}",
        waited.unwrap_err()
    );
    (out, during)
}

/// The cancel waits for the licence's advisory lock, writes nothing while it waits, and then
/// deactivates the assignment the in-flight attach committed meanwhile (a cancel that did not wait
/// would run first and leave that assignment active under a cancelled licence).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_cancel_waits_for_an_attach_in_flight_and_releases_its_assignment() {
    let built = database_app().await;
    let before = scalar(&built, SPARE_STATE).await;
    assert_eq!(before, "cancelled 0 | deleted 0 | paused 0 | active 1");
    let (answer, during) = while_an_attach_is_in_flight(
        &built,
        call(
            &built,
            Some(Who::Admin),
            "PUT",
            CANCEL_SPARE,
            Some(CANCEL_BODY),
        ),
    )
    .await;
    assert_eq!(during, before, "nothing is written while the lock is held");
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text());
    assert_eq!(
        scalar(&built, SPARE_STATE).await,
        "cancelled 1 | deleted 0 | paused 0 | active 0",
        "the cancel saw the assignment the attach committed and released it with the others"
    );
    assert_eq!(scalar(&built, ADVISORY_LOCKS).await, "0");
}

/// The same for the delete.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_delete_waits_for_an_attach_in_flight_and_releases_its_assignment() {
    let built = database_app().await;
    let before = scalar(&built, SPARE_STATE).await;
    let (answer, during) = while_an_attach_is_in_flight(
        &built,
        call(&built, Some(Who::Admin), "DELETE", DELETE_SPARE, None),
    )
    .await;
    assert_eq!(during, before, "nothing is written while the lock is held");
    assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.text());
    assert_eq!(
        scalar(&built, SPARE_STATE).await,
        "cancelled 0 | deleted 1 | paused 0 | active 0"
    );
    assert_eq!(scalar(&built, ADVISORY_LOCKS).await, "0");
}

/// The pause and the unpause wait for the licence's lock too, and write nothing while they wait.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_pause_waits_for_the_licences_advisory_lock() {
    let built = database_app().await;
    let before = scalar(&built, SPARE_STATE).await;
    let (answer, during) = while_an_attach_is_in_flight(
        &built,
        call(
            &built,
            Some(Who::Admin),
            "PUT",
            PAUSE_SPARE,
            Some(PAUSE_BODY),
        ),
    )
    .await;
    assert_eq!(during, before, "nothing is written while the lock is held");
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text());
    assert_eq!(
        scalar(&built, SPARE_STATE).await,
        "cancelled 0 | deleted 0 | paused 1 | active 2",
        "a pause releases no assignment (VEZHA-86): the in-flight one is there too"
    );
}

/// The unpause of the fixture's paused licence: the lock named by ITS id.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_unpause_waits_for_the_licences_advisory_lock() {
    let built = database_app().await;
    let url = built.app.db.as_ref().unwrap().url().to_string();
    let paused = fixture_id(&built, "paused_license_id");
    let holder = connect_postgres(&url, "vezha33-d3-unpause-holder")
        .await
        .unwrap();
    holder.batch_execute("BEGIN").await.unwrap();
    holder
        .execute(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
            &[&format!("vezha:license:{paused}")],
        )
        .await
        .unwrap();
    let probe = connect_postgres(&url, "vezha33-d3-unpause-probe")
        .await
        .unwrap();
    let state = "SELECT count(*)::text FROM licenses \
                 WHERE id = '{paused_license_id}' AND paused_at IS NOT NULL";
    assert_eq!(scalar(&built, state).await, "1");
    let release = async {
        let waited = crate::pg_test_harness::wait_for_a_queued_statement(
            &probe,
            "SELECT pg_advisory_xact_lock(",
        )
        .await;
        let during = scalar(&built, state).await;
        holder.batch_execute("COMMIT").await.unwrap();
        (waited, during)
    };
    let (answer, (waited, during)) = futures_util::future::join(
        call(&built, Some(Who::Admin), "PUT", UNPAUSE_PAUSED, None),
        release,
    )
    .await;
    assert!(waited.is_ok(), "{}", waited.unwrap_err());
    assert_eq!(during, "1", "still paused while the lock is held");
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text());
    assert_eq!(scalar(&built, state).await, "0");
}

/// A refusal ends its transaction at once (a rollback, not a drop): the 404 of an unknown licence
/// and the 409 of one that is already cancelled leave no lock and no open transaction behind, and
/// the answers are the ones they were.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_refusals_of_the_licence_writes_leave_no_lock_and_no_open_transaction() {
    let built = database_app().await;
    let unknown = "00000000-0000-4000-8000-00000000dead";
    let refusals = [
        (
            "PUT",
            format!("/api/platform-admin/licenses/{unknown}/cancel"),
            Some(CANCEL_BODY),
            "0x00080008",
        ),
        (
            "PUT",
            "/api/platform-admin/licenses/{cancelled_license_id}/cancel".to_string(),
            Some(CANCEL_BODY),
            "0x00080009",
        ),
        (
            "DELETE",
            format!("/api/platform-admin/licenses/{unknown}"),
            None,
            "0x00080032",
        ),
        (
            "PUT",
            format!("/api/platform-admin/licenses/{unknown}/pause"),
            Some(PAUSE_BODY),
            "0x0008002E",
        ),
        (
            "PUT",
            "/api/platform-admin/licenses/{cancelled_license_id}/pause".to_string(),
            Some(PAUSE_BODY),
            "0x00080095",
        ),
        (
            "PUT",
            format!("/api/platform-admin/licenses/{unknown}/unpause"),
            None,
            "0x00080030",
        ),
    ];
    // QA F6: a refusal that DROPPED its transaction (instead of rolling it back) would be answered
    // the same and leave no lock either, but the pool closes such a connection and opens another
    // one for the next request: the pool's newest connection id (`generation`) moves and the
    // number of open connections changes. The requests below run one after the other, so the one
    // connection the first refusal used must serve all the others.
    let pool = built.app.state.business_db.clone();
    let mut pool_after_the_first = None;
    for (method, path, body, code) in refusals {
        let answer = call(&built, Some(Who::Admin), method, &path, body).await;
        assert_eq!(
            code_of(&answer).as_deref(),
            Some(code),
            "{method} {path}: {} {}",
            answer.status,
            answer.text()
        );
        assert_eq!(scalar(&built, ADVISORY_LOCKS).await, "0", "{method} {path}");
        assert_eq!(scalar(&built, IDLE_IN_TX).await, "0", "{method} {path}");
        let now = (pool.generation(), pool.open_connections());
        let first = *pool_after_the_first.get_or_insert(now);
        assert_eq!(
            now, first,
            "{method} {path}: the refusal handed its connection back clean (the pool opened no \
             new one): (generation, open connections)"
        );
    }
}

/// The lock order, shown under load: attaches, a cancel, a delete, a pause, an unpause and an issue
/// all at once on the licences and the server of the world (the places of the test pool are fewer
/// than the requests, so some wait for a connection as well as for a lock). Every request is
/// answered with one of its own statuses (never a 5xx: a deadlock would end one of them with a
/// 500), the private database counted no deadlock, and no advisory lock and no open transaction
/// outlives the storm. The attach takes the server's lock and then the licence's; the licence
/// writers take the licence's alone, so there is no order to invert.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_storm_of_licence_writes_on_one_licence_and_server_never_deadlocks() {
    let built = database_app().await;
    let admin = connect_postgres(built.app.db.as_ref().unwrap().url(), "vezha33-d3-storm")
        .await
        .expect("connect");
    let owner = fixture_id(&built, "owner_user_id");
    let admin_user = fixture_id(&built, "platform_admin_user_id");
    for round in 0..8 {
        let licence = uuid::Uuid::new_v4();
        admin
            .batch_execute(&format!(
                "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, \
                                       end_date, created_by_user_id) \
                 VALUES ('{licence}', '{owner}', 'Level360', '2020-01-01', 12, '2099-12-31', \
                         '{admin_user}')"
            ))
            .await
            .expect("a licence for the round");
        let attach_body = format!(r#"{{"licenseId":"{licence}"}}"#);
        let cancel = format!("/api/platform-admin/licenses/{licence}/cancel");
        let pause = format!("/api/platform-admin/licenses/{licence}/pause");
        let unpause = format!("/api/platform-admin/licenses/{licence}/unpause");
        let delete = format!("/api/platform-admin/licenses/{licence}");
        let attach = "/api/clusters/{cluster_id}/servers/{server_id}/license-assignments";
        let issue = "/api/platform-admin/servers/{server_id}/issue-license";
        let issue_body = r#"{"level":"Level720","startDate":"2020-01-01","endDate":"2120-01-01"}"#;
        let (a1, a2, c, p, u, d, i) = tokio::join!(
            call(&built, Some(Who::Admin), "POST", attach, Some(&attach_body)),
            call(&built, Some(Who::Owner), "POST", attach, Some(&attach_body)),
            call(&built, Some(Who::Admin), "PUT", &cancel, Some(CANCEL_BODY)),
            call(&built, Some(Who::Admin), "PUT", &pause, Some(PAUSE_BODY)),
            call(&built, Some(Who::Admin), "PUT", &unpause, None),
            call(&built, Some(Who::Admin), "DELETE", &delete, None),
            call(&built, Some(Who::Admin), "POST", issue, Some(issue_body)),
        );
        for (what, answer, allowed) in [
            ("attach", &a1, &[201u16, 404][..]),
            ("attach", &a2, &[201, 404]),
            ("cancel", &c, &[200, 404, 409]),
            ("pause", &p, &[200, 404, 409]),
            ("unpause", &u, &[200, 404]),
            ("delete", &d, &[204, 404]),
            ("issue", &i, &[201]),
        ] {
            assert!(
                allowed.contains(&answer.status.as_u16()),
                "round {round}: {what} answered {} {}",
                answer.status,
                answer.text()
            );
        }
    }
    // the statistics of a database are flushed by the server some time after the fact
    tokio::time::sleep(Duration::from_millis(2000)).await;
    let deadlocks: i64 = admin
        .query_one(
            "SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(deadlocks, 0, "the private database counted a deadlock");
    assert_eq!(
        scalar(&built, ADVISORY_LOCKS).await,
        "0",
        "no lock outlives the storm"
    );
    assert_eq!(scalar(&built, IDLE_IN_TX).await, "0");
}

/// A row written by SQL is what the geo block routes show next, and the delete answers from the
/// database only: the in-memory maps that used to mirror them are gone (VEZHA-33 D3), so a row
/// another replica (here: SQL) wrote or removed is seen at once and a delete of a row that SQL had
/// removed is the 404.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_geo_block_routes_follow_the_database_and_no_mirror() {
    let built = database_app().await;
    let admin = connect_postgres(built.app.db.as_ref().unwrap().url(), "vezha33-d3-geo")
        .await
        .expect("connect");
    let owner = fixture_id(&built, "owner_user_id");
    let by_user = "/api/platform-admin/geo-blocks/user/{owner_user_id}";
    let global = "/api/platform-admin/global-geo-blocks";
    let listed = |answer: crate::http_harness::HttpResponse| {
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.text());
        answer.json().as_array().expect("a list").len()
    };
    let user_before = listed(call(&built, Some(Who::Admin), "GET", by_user, None).await);
    let global_before = listed(call(&built, Some(Who::Admin), "GET", global, None).await);

    // rows written by SQL are listed at once
    let (user_block, global_block) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    admin
        .batch_execute(&format!(
            "INSERT INTO geo_blocks (id, customer_id, level, code) \
               VALUES ('{user_block}', '{owner}', 'Country', 'D3'); \
             INSERT INTO global_geo_blocks (id, level, code, block_type) \
               VALUES ('{global_block}', 'Country', 'D3', 'Ingress')"
        ))
        .await
        .expect("rows written by SQL");
    assert_eq!(
        listed(call(&built, Some(Who::Admin), "GET", by_user, None).await),
        user_before + 1
    );
    assert_eq!(
        listed(call(&built, Some(Who::Admin), "GET", global, None).await),
        global_before + 1
    );

    // rows removed by SQL are gone from the next list and their delete is the 404
    admin
        .batch_execute(&format!(
            "DELETE FROM geo_blocks WHERE id = '{user_block}'; \
             DELETE FROM global_geo_blocks WHERE id = '{global_block}'"
        ))
        .await
        .expect("rows removed by SQL");
    assert_eq!(
        listed(call(&built, Some(Who::Admin), "GET", by_user, None).await),
        user_before
    );
    assert_eq!(
        listed(call(&built, Some(Who::Admin), "GET", global, None).await),
        global_before
    );
    for (path, code) in [
        (
            format!("/api/platform-admin/geo-blocks/{user_block}"),
            "0x0008000F",
        ),
        (
            format!("/api/platform-admin/global-geo-blocks/{global_block}"),
            "0x00080013",
        ),
    ] {
        let answer = call(&built, Some(Who::Admin), "DELETE", &path, None).await;
        assert_eq!(
            answer.status,
            StatusCode::NOT_FOUND,
            "{path}: {}",
            answer.text()
        );
        assert_eq!(code_of(&answer).as_deref(), Some(code), "{path}");
    }
}

/// The plain tier: the handlers of the slice have no in-memory half left, and the four licence
/// writers take the licence lock inside one transaction, before their first statement.
#[test]
fn the_d3_handlers_have_no_store_and_the_licence_writers_hold_the_licence_lock() {
    let source = crate::source_corpus::MAIN;
    let body_of = |name: &str| -> &str {
        let head = format!("async fn {name}(");
        let start = source.find(&head).unwrap_or_else(|| panic!("`{name}`"));
        let rest = &source[start..];
        let end = rest.find("\n}\n").expect("the end of the handler");
        &rest[..end]
    };
    for name in [
        "list_admin_users",
        "list_admin_clusters",
        "list_admin_servers",
        "list_admin_customers",
        "list_customer_licenses",
        "build_admin_dashboard_snapshot",
        "get_geo_blocks_by_user",
        "create_geo_block_by_user",
        "delete_geo_block",
        "list_global_geo_blocks",
        "create_global_geo_block",
        "delete_global_geo_block",
        "update_user_license",
        "update_user_pause",
        "update_user_ip_policy",
        "admin_list_server_license_assignments",
        "create_license",
        "cancel_license",
        "pause_license",
        "unpause_license",
        "delete_license",
        "issue_license_to_server",
        "list_server_license_assignments",
        "assign_license_to_server",
        "get_server_license_log",
    ] {
        let body = body_of(name);
        assert!(
            !body.contains("state.store"),
            "`{name}` reads or writes the store"
        );
        // VEZHA-29 S-RAW-9 (701.1): the nine read handlers of the platform admin left the in-tree pool for the `PlatformAdminRead` port
        // (a handler that takes the pool of the state still must not hold an Option of it; one that takes the port holds the port of the state)
        let moved_to_the_port = [
            "list_admin_users",
            "list_admin_clusters",
            "list_admin_servers",
            "list_admin_customers",
            "list_customer_licenses",
            "build_admin_dashboard_snapshot",
            "get_geo_blocks_by_user",
            "list_global_geo_blocks",
            "admin_list_server_license_assignments",
        ]
        .contains(&name);
        // VEZHA-29 S-RAW-11 (701.1): the nine licence handlers left the in-tree pool for the `Licences` port (their units are the adapter's)
        let moved_to_the_licences_port = [
            "create_license",
            "cancel_license",
            "pause_license",
            "unpause_license",
            "delete_license",
            "issue_license_to_server",
            "list_server_license_assignments",
            "assign_license_to_server",
            "get_server_license_log",
        ]
        .contains(&name);
        if moved_to_the_licences_port {
            assert!(
                body.contains(".licences") && !body.contains("business_db"),
                "`{name}` goes through the licences port, not the in-tree pool (VEZHA-29 S-RAW-11)"
            );
        } else if moved_to_the_port {
            assert!(
                body.contains("platform_admin_read") && !body.contains("business_db"),
                "`{name}` reads through the platform-admin read port, not the in-tree pool (VEZHA-29 S-RAW-9)"
            );
        } else {
            assert!(
                body.contains("business_db") && !body.contains("business_db.as_ref()"),
                "`{name}` takes the pool of the state (no Option left, VEZHA-33 F2)"
            );
        }
        // the comments say what the old answers were; the code must not answer them again
        let code_only: String = body
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !code_only.contains("DB required") && !code_only.contains("require database"),
            "`{name}` has a no-database answer of its own again"
        );
    }
    // VEZHA-29 S-RAW-11 (701.1): the four handlers' own `begin / lock_license / query_opt / commit` is the adapter's unit now: each of the four
    // units is ONE transaction whose first statements are the timeouts, the database's zone and the licence's advisory lock, BEFORE its first
    // write (scanned in the adapter's source), and each handler calls its unit once.
    let adapter_text =
        &include_str!("../../../vezha-adapter-postgres/src/licences.rs").replace("\r\n", "\n");
    for (name, unit, call) in [
        ("cancel_license", "async fn cancel(", ".cancel("),
        ("delete_license", "async fn delete(", ".delete("),
        ("pause_license", "async fn pause(", ".pause("),
        ("unpause_license", "async fn unpause(", ".unpause("),
    ] {
        let body = body_of(name);
        assert_eq!(
            body.matches(call).count(),
            1,
            "`{name}` calls its unit once"
        );
        assert!(
            !body.contains(".begin()") && !body.contains("lock_license"),
            "`{name}`"
        );
        let start = adapter_text
            .find(unit)
            .unwrap_or_else(|| panic!("`{unit}`"));
        let text = &adapter_text[start..];
        let text = crate::source_corpus::squashed(&text[..text.find("\n}\n").unwrap()]);
        assert_eq!(
            // (VEZHA-29 S-RAW-11b, 701.1: a unit is `unit!(conn, progress, ..)`, whose ONE `conn.transaction` is the macro's)
            text.matches("unit!(conn,progress,").count(),
            1,
            "`{name}`: one transaction"
        );
        let open = text
            .find("open(tx).await?")
            .unwrap_or_else(|| panic!("`{name}` opens"));
        let lock = text
            .find("lock_licence(tx,id).await?")
            .unwrap_or_else(|| panic!("`{name}` takes the licence lock"));
        let first_write = lock
            + text[lock..]
                .find("diesel::update(")
                .unwrap_or_else(|| panic!("`{name}` writes"));
        assert!(
            open < lock && lock < first_write,
            "`{name}`: the timeouts and the zone, then the licence lock, then the statement"
        );
    }
    // the licence lock is the transaction-scoped one the attach takes, keyed on the licence
    let adapter = crate::source_corpus::squashed(adapter_text);
    assert!(adapter.contains(
        "pg_advisory_xact_lock(hashtextextended(format!(\"vezha:{family}:{id}\"),0_i64,))"
    ));
    assert!(adapter.contains("lock(tx,\"license\",id)"));
}
