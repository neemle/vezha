//! VEZHA-33 wave C, slice F1: users, authentication and sessions leave the in-memory `Store`
//! (`users`, `users_by_email`); the database is the only user store.
//!
//! * plain tier: a source pin (no user map, no mirror write, no `_in_memory` user twin left in
//!   `main.rs`);
//! * database tier: what the stale-Store class (D3 QA F5) could break, now with nothing to go
//!   stale: a user blocked, deleted, paused or renamed out of band in SQL is seen by the VERY NEXT
//!   request; a first sign-in that races itself ends in one row (the VEZHA-233 retry); a role
//!   change is visible at once to the peer-admin guard; and the latency of the authenticated hot
//!   path is measured (`f1_bench_*`, printed with `--nocapture`).

use super::http_harness::{TestRequest, next_client_ip};
use super::oidc_stub::*;
use super::*;
use futures_util::future::join_all;

const ME: &str = "/api/auth/me";
/// An ordinary authenticated route that needs the user only (it lists the caller's clusters).
const CLUSTERS: &str = "/api/clusters";
const ERR_DELETED: &str = "0x00010016";
const ERR_BLOCKED: &str = "0x00010017";
const ERR_PAUSED: &str = "0x00010029";
const ERR_PEER_ADMIN: &str = "0x00080042";

/// `(status, code)` of `GET route` with `token`.
async fn get(app: &TestApp, route: &str, token: &str) -> (StatusCode, Option<String>) {
    let (status, body) = app.request("GET", route, Some(token)).await;
    (status, body["code"].as_str().map(String::from))
}

async fn sql(app: &TestApp, statement: &str) {
    let db = app.db.as_ref().expect("database-backed app");
    let client = connect_postgres(db.url(), "f1-probe").await.unwrap();
    client.batch_execute(statement).await.unwrap();
}

async fn user_id(app: &TestApp, email: &str) -> Uuid {
    let db = app.db.as_ref().expect("database-backed app");
    let client = connect_postgres(db.url(), "f1-probe").await.unwrap();
    client
        .query_one("SELECT id FROM app_users WHERE email = $1", &[&email])
        .await
        .unwrap()
        .get(0)
}

// ---------------------------------------------------------------------------
// plain tier
// ---------------------------------------------------------------------------

/// VEZHA-33 F2 (definition of done): `main.rs` has no `Store`, nothing reads or writes an
/// in-memory copy of a row, no `_in_memory` / `_mem` twin is left, and the state's business pool is
/// not optional (a source pin on the code with its comments removed; the structs `User`, `Cluster`
/// and `Server` stay, they are the DTOs of the database path).
#[test]
fn main_has_no_store_no_in_memory_twin_and_a_business_pool_that_is_not_optional() {
    let main = crate::source_corpus::MAIN;
    let code: String = main
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    // the inline tests module of main.rs is the LAST `#[cfg(test)] mod tests {` (the declarations of
    // the test files near the top are `#[cfg(test)] mod name;`, so the first `#[cfg(test)]` is not
    // its start); only production code is scanned
    let marker = "\n#[cfg(test)]\nmod tests {";
    let production = &code[..code.rfind(marker).expect("the tests module of main.rs")];
    assert!(
        production.len() > main.len() / 2,
        "the scan covers the production code, not a prefix of it"
    );
    for gone in [
        "struct Store",
        "Store::default",
        "RwLock<Store>",
        "store.read()",
        "store.write()",
        "state.store",
        "users_by_email",
        "_in_memory",
        "_mem(",
        "_mem_",
        "ok_in_memory",
        "in-memory persistence",
        "hydrate_store_from_business_db",
        "refresh_store_user",
        "get_caller_cluster_role_mem",
        "business_db: Option",
        "business_db.as_ref()",
        "business_db.is_none()",
        "business_db.is_some()",
    ] {
        assert!(
            !production.contains(gone),
            "production code mentions `{gone}` again"
        );
    }
}

// ---------------------------------------------------------------------------
// database tier: nothing to go stale
// ---------------------------------------------------------------------------

/// Blocked, deleted, paused in SQL, between two requests of the same token: the next request is
/// refused with the account's own code, and restoring the row restores the access. The answer
/// never comes from anything but the row (the stale-Store class: D3 QA F5).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_user_changed_in_sql_is_refused_on_the_very_next_request() {
    let app = TestApp::on_database().await;
    let token = app.stub.mint(&TokenSpec::user("oob@vezha.test"));
    assert_eq!(get(&app, ME, &token).await.0, StatusCode::OK, "provisioned");
    assert_eq!(get(&app, CLUSTERS, &token).await.0, StatusCode::OK);

    // (SQL to apply, `me` answer, ordinary route answer)
    type Answer<'a> = (StatusCode, Option<&'a str>);
    let steps: [(&str, Answer, Answer); 7] = [
        (
            "UPDATE app_users SET blocked_at = NOW() WHERE email = 'oob@vezha.test'",
            (StatusCode::FORBIDDEN, Some(ERR_BLOCKED)),
            (StatusCode::FORBIDDEN, Some(ERR_BLOCKED)),
        ),
        (
            "UPDATE app_users SET blocked_at = NULL WHERE email = 'oob@vezha.test'",
            (StatusCode::OK, None),
            (StatusCode::OK, None),
        ),
        (
            "UPDATE app_users SET platform_paused = TRUE WHERE email = 'oob@vezha.test'",
            // `/api/auth/me` is the one route a paused user may read (VEZHA-91)
            (StatusCode::OK, None),
            (StatusCode::FORBIDDEN, Some(ERR_PAUSED)),
        ),
        (
            "UPDATE app_users SET platform_paused = FALSE WHERE email = 'oob@vezha.test'",
            (StatusCode::OK, None),
            (StatusCode::OK, None),
        ),
        (
            "UPDATE app_users SET deleted_at = NOW() WHERE email = 'oob@vezha.test'",
            (StatusCode::FORBIDDEN, Some(ERR_DELETED)),
            (StatusCode::FORBIDDEN, Some(ERR_DELETED)),
        ),
        (
            // blocked AND deleted: the deleted refusal is the stronger one
            "UPDATE app_users SET blocked_at = NOW() WHERE email = 'oob@vezha.test'",
            (StatusCode::FORBIDDEN, Some(ERR_DELETED)),
            (StatusCode::FORBIDDEN, Some(ERR_DELETED)),
        ),
        (
            "UPDATE app_users SET deleted_at = NULL, blocked_at = NULL WHERE email = 'oob@vezha.test'",
            (StatusCode::OK, None),
            (StatusCode::OK, None),
        ),
    ];
    for (statement, me, route) in steps {
        sql(&app, statement).await;
        let got_me = get(&app, ME, &token).await;
        assert_eq!(
            (got_me.0, got_me.1.as_deref()),
            me,
            "{statement}: /api/auth/me"
        );
        let got_route = get(&app, CLUSTERS, &token).await;
        assert_eq!(
            (got_route.0, got_route.1.as_deref()),
            route,
            "{statement}: an ordinary route"
        );
    }
}

/// `/api/auth/me` names the identity from the row the request read: a rename in SQL shows on the
/// next call (the Store entry, written at the previous request, would have said the old name until
/// the next provisioning write), and the admin claim of the answer is the request's own.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_auth_me_answers_the_row_and_sees_a_change_made_in_sql() {
    let app = TestApp::on_database().await;
    let token = app.stub.mint(&TokenSpec::user("me@vezha.test"));
    let (status, first) = app.request("GET", ME, Some(&token)).await;
    assert_eq!(status, StatusCode::OK);
    let id = user_id(&app, "me@vezha.test").await;
    assert_eq!(first["id"], id.to_string());
    assert_eq!(first["isPlatformAdmin"], false);

    sql(
        &app,
        "UPDATE app_users SET name = 'Renamed In SQL' WHERE email = 'me@vezha.test'",
    )
    .await;
    let (status, second) = app.request("GET", ME, Some(&token)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(second["name"], "Renamed In SQL");
    assert_eq!(second["email"], "me@vezha.test");

    // a token of an e-mail that has no row is provisioned by its first request, and only then
    let other = app.stub.mint(&TokenSpec::user("fresh@vezha.test"));
    assert_eq!(app.stored_user_emails().await, vec!["me@vezha.test"]);
    assert_eq!(get(&app, ME, &other).await.0, StatusCode::OK);
    assert_eq!(
        app.stored_user_emails().await,
        vec!["fresh@vezha.test", "me@vezha.test"]
    );
}

/// The first sign-in of one new person made by many requests at once (two tabs, a retry): every
/// request is answered, and exactly one `app_users` row exists afterwards (the provisioning upsert
/// loses the primary-key race with a 23505 and retries once: VEZHA-233). Which request wins is not
/// asserted: only the outcome every legitimate interleaving shares.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_first_sign_in_that_races_itself_ends_in_one_row_and_no_failure() {
    for round in 0..3 {
        let app = TestApp::on_database().await;
        let email = format!("racer{round}@vezha.test");
        let token = app.stub.mint(&TokenSpec::user(&email));
        let answers = join_all((0..12).map(|_| get(&app, ME, &token))).await;
        for (status, code) in &answers {
            assert_eq!(*status, StatusCode::OK, "round {round}: {code:?}");
        }
        assert_eq!(app.stored_user_emails().await, vec![email.clone()]);
        // and the user is a normal one afterwards
        assert_eq!(get(&app, CLUSTERS, &token).await.0, StatusCode::OK);
    }
}

/// A token of a user deleted before its first request in this process (the row was written by
/// another replica, or by the legacy sync): refused, with nothing written for it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_token_for_a_user_deleted_elsewhere_is_refused_and_writes_nothing() {
    let app = TestApp::on_database().await;
    sql(
        &app,
        "INSERT INTO app_users (id, email, password, name, deleted_at) \
         VALUES (gen_random_uuid(), 'gone@vezha.test', 'x', 'Gone', NOW())",
    )
    .await;
    let token = app.stub.mint(&TokenSpec::user("gone@vezha.test"));
    for route in [ME, CLUSTERS] {
        let (status, code) = get(&app, route, &token).await;
        assert_eq!(
            (status, code.as_deref()),
            (StatusCode::FORBIDDEN, Some(ERR_DELETED)),
            "{route}"
        );
    }
    assert_eq!(app.stored_user_emails().await, vec!["gone@vezha.test"]);
}

/// A role change is read by the peer-admin guard at once, with no cache between: the user promoted
/// through `PUT .../role` cannot be blocked by the next call (403 `0x00080042`), and one demoted in
/// SQL right after can (the stale-Store class: the guard used to fall through to the mirror).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_role_change_is_visible_to_the_peer_admin_guard_at_once() {
    let app = TestApp::on_database().await;
    let admin = app.stub.mint(&TokenSpec::user("root@vezha.test").admin());
    let plain = app.stub.mint(&TokenSpec::user("plain@vezha.test"));
    assert_eq!(get(&app, ME, &admin).await.0, StatusCode::OK);
    assert_eq!(get(&app, ME, &plain).await.0, StatusCode::OK);
    let plain_id = user_id(&app, "plain@vezha.test").await;

    let put = app
        .fetch(
            TestRequest::new("PUT", &format!("/api/platform-admin/users/{plain_id}/role"))
                .bearer(&admin)
                .json_body(r#"{"isPlatformAdmin":true}"#)
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.text());
    assert_eq!(put.json()["isPlatformAdmin"], true);

    async fn block(app: &TestApp, admin: &str, id: Uuid) -> super::http_harness::HttpResponse {
        app.fetch(
            TestRequest::new("POST", &format!("/api/platform-admin/customers/{id}/block"))
                .bearer(admin)
                .client_ip(&next_client_ip()),
        )
        .await
    }
    let refused = block(&app, &admin, plain_id).await;
    assert_eq!(
        (refused.status, refused.json()["code"].as_str()),
        (StatusCode::FORBIDDEN, Some(ERR_PEER_ADMIN)),
        "{}",
        refused.text()
    );

    sql(
        &app,
        "UPDATE app_users SET is_admin = FALSE WHERE email = 'plain@vezha.test'",
    )
    .await;
    let allowed = block(&app, &admin, plain_id).await;
    assert_eq!(allowed.status, StatusCode::NO_CONTENT, "{}", allowed.text());
}

// ---------------------------------------------------------------------------
// the latency of the authenticated hot path (printed with `--nocapture`)
// ---------------------------------------------------------------------------

fn percentile(sorted: &[StdDuration], pct: f64) -> StdDuration {
    sorted[((sorted.len() as f64 - 1.0) * pct).round() as usize]
}

/// `sequential` requests one after the other, then `parallel` at once, against a seeded database
/// (the pool of a test app is 4: the parallel run is bounded by it, no connection is held across
/// the identity-provider call). Prints p50 / p99 / max; asserts only that every request is served.
async fn measure(app: &TestApp, route: &str, token: &str, sequential: usize, parallel: usize) {
    for _ in 0..20 {
        assert_eq!(get(app, route, token).await.0, StatusCode::OK, "warm-up");
    }
    let mut seq = Vec::with_capacity(sequential);
    let started = Instant::now();
    for _ in 0..sequential {
        let at = Instant::now();
        assert_eq!(get(app, route, token).await.0, StatusCode::OK, "{route}");
        seq.push(at.elapsed());
    }
    let seq_total = started.elapsed();
    seq.sort();
    let started = Instant::now();
    let mut par = join_all((0..parallel).map(|_| async {
        let at = Instant::now();
        assert_eq!(get(app, route, token).await.0, StatusCode::OK, "{route}");
        at.elapsed()
    }))
    .await;
    let par_total = started.elapsed();
    par.sort();
    eprintln!(
        "F1-BENCH {route}: sequential x{sequential}: p50 {:?} p99 {:?} max {:?} total {:?}; \
         parallel x{parallel}: p50 {:?} p99 {:?} max {:?} total {:?}",
        percentile(&seq, 0.50),
        percentile(&seq, 0.99),
        seq.last().unwrap(),
        seq_total,
        percentile(&par, 0.50),
        percentile(&par, 0.99),
        par.last().unwrap(),
        par_total,
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn f1_bench_authenticated_request_latency_with_a_seeded_database() {
    let db = super::pg_test_harness::TestDb::create()
        .await
        .expect("create the test database");
    let fixture = AuthFixture::seed(&db).await;
    let app = TestApp::with_database(db).await;
    let admin = app.stub.mint(&fixture.platform_admin.token_spec().admin());
    let viewer = app.stub.mint(&fixture.viewer.token_spec());
    measure(&app, ME, &viewer, 1000, 200).await;
    measure(
        &app,
        "/api/platform-admin/servers/disk-usage",
        &admin,
        1000,
        200,
    )
    .await;
}
