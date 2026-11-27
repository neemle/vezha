//! VEZHA-33 wave C, slice F1: independent QA tests (database tier).
//!
//! * the provisioning upsert of a first sign-in is retried ONCE and only on SQLSTATE 23505
//!   (VEZHA-233): forced deterministically by a trigger that fails the first INSERT of one e-mail,
//!   not by a race (the dev's 12-parallel test and `vezha70` pass with the retry removed on a quiet
//!   host: see `## VEZHA-33 F1 QA`);
//! * every route class refuses a user changed in SQL on the very next request, and the role the
//!   identity provider says is the one the request gets;
//! * e-mail spellings (case, plus-addressing, an e-mail changed at the identity provider) and a
//!   token whose `sub` is another account's;
//! * no pooled connection is held while the identity provider is slow (a JWKS fetch parked while
//!   more requests than the pool has connections wait for it);
//! * a database outage in the middle of a burst of authenticated requests answers 503 to all of
//!   them and recovers on the same pool.

use super::db_fault_harness::FaultyPostgres;
use super::http_harness::{HttpResponse, TestRequest, next_client_ip};
use super::oidc_stub::*;
use super::pg_test_harness::TestDb;
use super::*;
use futures_util::future::join_all;

const ME: &str = "/api/auth/me";
const ERR_DELETED: &str = "0x00010016";
const ERR_BLOCKED: &str = "0x00010017";
const ERR_PAUSED: &str = "0x00010029";
const ERR_NOT_ADMIN: &str = "0x00080038";
const ERR_UPSERT_FAILED: &str = "0x00FF0002";

async fn sql(app: &TestApp, statement: &str) {
    let db = app.db.as_ref().expect("database-backed app");
    let client = connect_postgres(db.url(), "f1qa-probe").await.unwrap();
    client.batch_execute(statement).await.unwrap();
}

async fn scalar(app: &TestApp, query: &str) -> String {
    let db = app.db.as_ref().expect("database-backed app");
    let client = connect_postgres(db.url(), "f1qa-probe").await.unwrap();
    client.query_one(query, &[]).await.unwrap().get(0)
}

/// `(status, code)` of an authenticated GET, without reading a body to its end (the stream
/// routes answer 200 with a body that never ends when they let the caller in).
async fn status_of(app: &TestApp, route: &str, token: &str) -> (StatusCode, Option<String>) {
    let response = app
        .open(
            TestRequest::new("GET", route)
                .bearer(token)
                .client_ip(&next_client_ip()),
        )
        .await;
    let status = response.status();
    if status == StatusCode::OK {
        return (status, None);
    }
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap_or_default();
    let code = serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .and_then(|body| body["code"].as_str().map(String::from));
    (status, code)
}

// ---------------------------------------------------------------------------
// without a business database nothing is skipped (plain tier)
// ---------------------------------------------------------------------------

/// The helpers that used to answer from the in-memory store, or to skip their check, when there was
/// no business database now fail closed with the pool's 503 `0x00090001`: the licence gate of the
/// remote tunnels (it used to let the request through), the peer-admin guard and the role change.
/// (Mutant of this QA: putting the "skip the licence check without a database" line back survived
/// every other test, because the router answers 503 at the first user lookup before the gate.)
#[tokio::test]
async fn without_a_business_database_the_licence_gate_and_the_peer_guard_fail_closed() {
    let app = TestApp::in_memory().await;
    assert!(app.state.business_db.is_none());
    let pool_503 =
        |err: &ApiError| (err.status, err.code) == (StatusCode::SERVICE_UNAVAILABLE, 0x0009_0001);

    let err = require_total_license_or_refuse(&app.state, Uuid::new_v4(), "refusal")
        .await
        .expect_err("a licence that cannot be read is not a licence that passes");
    assert!(pool_503(&err), "{} {:#x}", err.status, err.code);
    let err = target_is_platform_admin(&app.state, Uuid::new_v4())
        .await
        .expect_err("an unreadable role is not 'not an admin'");
    assert!(pool_503(&err), "{} {:#x}", err.status, err.code);
    let err = refuse_if_target_is_platform_admin(&app.state, Uuid::new_v4())
        .await
        .expect_err("the guard fails closed");
    assert!(pool_503(&err), "{} {:#x}", err.status, err.code);
    let err = change_user_role(&app.state, Uuid::new_v4(), Uuid::new_v4(), true)
        .await
        .err()
        .expect("a role change needs the database");
    assert!(pool_503(&err), "{} {:#x}", err.status, err.code);
}

// ---------------------------------------------------------------------------
// the retry of the provisioning upsert, forced
// ---------------------------------------------------------------------------

/// A trigger that fails the INSERT of `email` with SQLSTATE `state` for the first `failures`
/// attempts (counted by a sequence, which a failed statement does not roll back). This is the
/// loser of the first-sign-in race, made to happen exactly when and as often as the test says.
async fn plant_failing_insert(app: &TestApp, email: &str, tag: &str, failures: u32, state: &str) {
    sql(
        app,
        &format!(
            "CREATE SEQUENCE f1qa_seq_{tag}; \
             CREATE OR REPLACE FUNCTION f1qa_fail_{tag}() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN IF nextval('f1qa_seq_{tag}') <= {failures} THEN \
                 RAISE EXCEPTION 'planted failure' USING ERRCODE = '{state}'; \
             END IF; RETURN NEW; END $$; \
             CREATE TRIGGER f1qa_fail_{tag} BEFORE INSERT ON app_users FOR EACH ROW \
             WHEN (NEW.email = '{email}') EXECUTE FUNCTION f1qa_fail_{tag}()"
        ),
    )
    .await;
}

/// How many times the planted trigger ran (every attempt to insert the e-mail, failed or not).
async fn attempts(app: &TestApp, tag: &str) -> i64 {
    scalar(
        app,
        &format!("SELECT CASE WHEN is_called THEN last_value ELSE 0 END::text FROM f1qa_seq_{tag}"),
    )
    .await
    .parse()
    .unwrap()
}

/// The loser of the first-sign-in race (a unique violation on the primary key) is run once more
/// and then succeeds: ONE retry, whose statement finds the winner's row. Without the retry of
/// `ensure_oidc_user_db` this request is a 500. Deterministic: no second request, no timing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_first_sign_in_whose_upsert_hits_one_unique_violation_is_retried_and_succeeds() {
    let app = TestApp::on_database().await;
    plant_failing_insert(&app, "loser@vezha.test", "once", 1, "23505").await;
    let token = app.stub.mint(&TokenSpec::user("loser@vezha.test"));
    let (status, code) = status_of(&app, ME, &token).await;
    assert_eq!((status, code), (StatusCode::OK, None));
    assert_eq!(attempts(&app, "once").await, 2, "one failure, one retry");
    assert_eq!(app.stored_user_emails().await, vec!["loser@vezha.test"]);
    // the user is ordinary afterwards (nothing was left half-written)
    assert_eq!(
        status_of(&app, "/api/clusters", &token).await.0,
        StatusCode::OK
    );
}

/// Only ONE retry: a unique violation that is not a race (it repeats) is the 500 of any other
/// failed upsert, after exactly two attempts, and nothing is stored.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_unique_violation_that_repeats_is_retried_once_and_then_refused() {
    let app = TestApp::on_database().await;
    plant_failing_insert(&app, "repeat@vezha.test", "twice", 1000, "23505").await;
    let token = app.stub.mint(&TokenSpec::user("repeat@vezha.test"));
    let (status, code) = status_of(&app, ME, &token).await;
    assert_eq!(
        (status, code.as_deref()),
        (StatusCode::INTERNAL_SERVER_ERROR, Some(ERR_UPSERT_FAILED))
    );
    assert_eq!(attempts(&app, "twice").await, 2, "exactly one retry");
    assert!(app.stored_user_emails().await.is_empty());
}

/// ONLY SQLSTATE 23505 is retried: a serialization failure (or any other error) is one attempt and
/// a 500, and the next request, when the database is well again, provisions the user.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_no_other_error_of_the_first_sign_in_upsert_is_retried() {
    let app = TestApp::on_database().await;
    plant_failing_insert(&app, "other@vezha.test", "other", 1, "40001").await;
    let token = app.stub.mint(&TokenSpec::user("other@vezha.test"));
    let (status, code) = status_of(&app, ME, &token).await;
    assert_eq!(
        (status, code.as_deref()),
        (StatusCode::INTERNAL_SERVER_ERROR, Some(ERR_UPSERT_FAILED))
    );
    assert_eq!(
        attempts(&app, "other").await,
        1,
        "no retry for another SQLSTATE"
    );
    assert!(app.stored_user_emails().await.is_empty());
    let (status, _) = status_of(&app, ME, &token).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the next request provisions the user"
    );
    assert_eq!(attempts(&app, "other").await, 2);
}

// ---------------------------------------------------------------------------
// every route class, the very next request
// ---------------------------------------------------------------------------

/// One route of each class a user can reach, asked with the same token before and after each change
/// made in SQL: the answer of the NEXT request is the account's own refusal, on `/api/auth/me`,
/// an ordinary route, a cluster-scoped route, the SSE live-telemetry stream of a server and the
/// platform-admin routes; restoring the row restores the answer. A platform-paused user keeps
/// `/api/auth/me` only, and a platform admin is not stopped by the pause.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_every_route_class_refuses_a_user_changed_in_sql_on_the_next_request() {
    let db = TestDb::create().await.expect("create the test database");
    let fx = AuthFixture::seed(&db).await;
    let app = TestApp::with_database(db).await;
    let cluster = fx.cluster_id;
    let ghost_server = Uuid::new_v4();
    let stream = format!("/api/clusters/{cluster}/servers/{ghost_server}/live-telemetry");
    let cluster_route = format!("/api/clusters/{cluster}");
    let member_routes: Vec<(&str, String)> = vec![
        ("me", ME.to_string()),
        ("ordinary", "/api/clusters".to_string()),
        ("cluster-scoped", cluster_route.clone()),
        ("sse stream", stream.clone()),
    ];
    let viewer = app.stub.mint(&fx.viewer.token_spec());
    // the healthy answers: the controls
    let mut healthy = Vec::new();
    for (name, route) in &member_routes {
        let answer = status_of(&app, route, &viewer).await;
        assert!(
            answer.0 != StatusCode::FORBIDDEN && answer.0 != StatusCode::UNAUTHORIZED,
            "{name}: the healthy member is not refused: {answer:?}"
        );
        healthy.push(answer);
    }

    let email = &fx.viewer.email;
    for (statement, code, me_passes) in [
        (
            format!("UPDATE app_users SET blocked_at = NOW() WHERE email = '{email}'"),
            ERR_BLOCKED,
            false,
        ),
        (
            format!("UPDATE app_users SET blocked_at = NULL WHERE email = '{email}'"),
            "",
            true,
        ),
        (
            format!("UPDATE app_users SET platform_paused = TRUE WHERE email = '{email}'"),
            ERR_PAUSED,
            true,
        ),
        (
            format!("UPDATE app_users SET platform_paused = FALSE WHERE email = '{email}'"),
            "",
            true,
        ),
        (
            format!("UPDATE app_users SET deleted_at = NOW() WHERE email = '{email}'"),
            ERR_DELETED,
            false,
        ),
        (
            format!("UPDATE app_users SET deleted_at = NULL WHERE email = '{email}'"),
            "",
            true,
        ),
    ] {
        sql(&app, &statement).await;
        for (index, (name, route)) in member_routes.iter().enumerate() {
            let answer = status_of(&app, route, &viewer).await;
            if code.is_empty() || (*name == "me" && me_passes) {
                assert_eq!(answer, healthy[index], "{name} after `{statement}`");
            } else {
                assert_eq!(
                    (answer.0, answer.1.as_deref()),
                    (StatusCode::FORBIDDEN, Some(code)),
                    "{name} after `{statement}`"
                );
            }
        }
    }

    // removed from the cluster: the cluster-scoped routes lose it at once, the others do not
    sql(
        &app,
        &format!(
            "DELETE FROM cluster_members WHERE cluster_id = '{cluster}' AND user_id = '{}'",
            fx.viewer.id
        ),
    )
    .await;
    let removed = status_of(&app, &cluster_route, &viewer).await;
    assert!(
        removed.0 == StatusCode::NOT_FOUND || removed.0 == StatusCode::FORBIDDEN,
        "a removed member: {removed:?}"
    );
    assert_eq!(
        status_of(&app, "/api/clusters", &viewer).await.0,
        StatusCode::OK
    );

    // the platform-admin routes: the same changes to an admin (the pause is no reason to refuse one)
    let admin = app.stub.mint(&fx.platform_admin.token_spec().admin());
    let admin_route = "/api/platform-admin/servers/disk-usage";
    assert_eq!(status_of(&app, admin_route, &admin).await.0, StatusCode::OK);
    let root = &fx.platform_admin.email;
    sql(
        &app,
        &format!("UPDATE app_users SET platform_paused = TRUE WHERE email = '{root}'"),
    )
    .await;
    assert_eq!(
        status_of(&app, admin_route, &admin).await.0,
        StatusCode::OK,
        "a platform admin is not refused for a pause"
    );
    sql(
        &app,
        &format!("UPDATE app_users SET platform_paused = FALSE WHERE email = '{root}'"),
    )
    .await;
    for (statement, code) in [
        (
            format!("UPDATE app_users SET blocked_at = NOW() WHERE email = '{root}'"),
            ERR_BLOCKED,
        ),
        (
            format!(
                "UPDATE app_users SET blocked_at = NULL, deleted_at = NOW() WHERE email = '{root}'"
            ),
            ERR_DELETED,
        ),
    ] {
        sql(&app, &statement).await;
        for route in [admin_route, ME, "/api/platform-admin/users"] {
            let answer = status_of(&app, route, &admin).await;
            assert_eq!(
                (answer.0, answer.1.as_deref()),
                (StatusCode::FORBIDDEN, Some(code)),
                "{route} after `{statement}`"
            );
        }
    }
    sql(
        &app,
        &format!("UPDATE app_users SET deleted_at = NULL WHERE email = '{root}'"),
    )
    .await;
    assert_eq!(status_of(&app, admin_route, &admin).await.0, StatusCode::OK);
}

/// The role is the identity provider's, read from the token of THIS request: the same e-mail with
/// a token without the admin role is refused on an admin route by the very next request, and the
/// stored flag follows; a token that says nothing about roles neither demotes nor elevates; the
/// admin token restores the access.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_role_of_the_token_of_the_request_decides_and_the_flag_follows() {
    let db = TestDb::create().await.expect("create the test database");
    let fx = AuthFixture::seed(&db).await;
    let app = TestApp::with_database(db).await;
    let id = fx.platform_admin.id;
    let admin_route = "/api/platform-admin/servers/disk-usage";
    async fn flag(app: &TestApp, id: Uuid) -> String {
        scalar(
            app,
            &format!("SELECT is_admin::text FROM app_users WHERE id = '{id}'"),
        )
        .await
    }
    let as_admin = app.stub.mint(&fx.platform_admin.token_spec().admin());
    let as_plain = app.stub.mint(&fx.platform_admin.token_spec());
    let silent = app
        .stub
        .mint(&fx.platform_admin.token_spec().no_realm_access());

    assert_eq!(
        status_of(&app, admin_route, &as_admin).await.0,
        StatusCode::OK
    );
    assert_eq!(flag(&app, id).await, "true");
    // the same user, a token that says "not an admin": refused at once, the flag is lowered
    let answer = status_of(&app, admin_route, &as_plain).await;
    assert_eq!(
        (answer.0, answer.1.as_deref()),
        (StatusCode::FORBIDDEN, Some(ERR_NOT_ADMIN))
    );
    assert_eq!(flag(&app, id).await, "false");
    // and the admin token gets it back, on the very next request
    assert_eq!(
        status_of(&app, admin_route, &as_admin).await.0,
        StatusCode::OK
    );
    assert_eq!(flag(&app, id).await, "true");
    // a token with no role list at all (a narrower client): not elevated, nothing written
    let answer = status_of(&app, admin_route, &silent).await;
    assert_eq!(
        (answer.0, answer.1.as_deref()),
        (StatusCode::FORBIDDEN, Some(ERR_NOT_ADMIN))
    );
    assert_eq!(
        flag(&app, id).await,
        "true",
        "a silent token does not demote"
    );
    let (status, me) = app.request("GET", ME, Some(&silent)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        me["isPlatformAdmin"], false,
        "the answer claims no elevation the request lacks"
    );
}

// ---------------------------------------------------------------------------
// what the eleven deleted memory-tier sign-in cases pinned, on the database
// ---------------------------------------------------------------------------

/// The sign-in routes of a person the database has never seen (what the memory-tier `login_ok`,
/// `refresh_ok`, `refresh_cookie_ok`, `oidc_exchange_ok` cases did with an empty store): each
/// provisions the row, answers 200 with the documented shape and the three cookies, the row is
/// what `/api/auth/me` names afterwards, and a platform-paused person still signs in (the pause
/// refuses the product routes, not the sign-in), a blocked or deleted one does not.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_sign_in_routes_provision_a_first_time_person_and_answer_with_its_row() {
    let app = TestApp::on_database().await;
    let post = |route: &str, body: &str| {
        app.fetch(
            TestRequest::new("POST", route)
                .json_body(body)
                .client_ip(&next_client_ip()),
        )
    };
    app.stub
        .set_token_mode(TokenMode::Issue(TokenSpec::verified(
            "first.login@vezha.test",
        )));
    let login = post(
        "/api/auth/login",
        r#"{"email":"First.Login@Vezha.Test","password":"correct horse"}"#,
    )
    .await;
    assert_eq!(login.status, StatusCode::OK, "{}", login.text());
    let body = login.json();
    for key in ["accessToken", "expiresAt", "refreshToken"] {
        assert!(body[key].is_string(), "login answers {key}: {body}");
    }
    assert_eq!(
        login.header_all("set-cookie").len(),
        3,
        "auth, refresh and csrf cookies"
    );
    assert_eq!(
        app.stored_user_emails().await,
        vec!["first.login@vezha.test"]
    );

    app.stub
        .set_token_mode(TokenMode::Issue(TokenSpec::verified(
            "refreshed@vezha.test",
        )));
    let refresh = post(
        "/api/auth/refresh",
        r#"{"refresh_token":"refresh-token-1"}"#,
    )
    .await;
    assert_eq!(refresh.status, StatusCode::OK, "{}", refresh.text());
    assert!(refresh.json()["accessToken"].is_string());
    assert_eq!(refresh.header_all("set-cookie").len(), 3);

    app.stub
        .set_token_mode(TokenMode::Issue(TokenSpec::verified(
            "cookie.refreshed@vezha.test",
        )));
    let by_cookie = app
        .fetch(
            TestRequest::new("POST", "/api/auth/refresh-cookie")
                .cookie("auth_refresh_token", "refresh-token-1")
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(by_cookie.status, StatusCode::OK, "{}", by_cookie.text());
    assert_eq!(
        by_cookie.json()["user"]["email"],
        "cookie.refreshed@vezha.test"
    );
    assert_eq!(by_cookie.json()["user"]["isPlatformAdmin"], false);

    app.stub.set_token_mode(TokenMode::Issue(
        TokenSpec::verified("exchanged@vezha.test").admin(),
    ));
    let exchange = post(
        "/api/auth/oidc-exchange",
        r#"{"code":"auth-code-1","code_verifier":"verifier-1","redirect_uri":"https://app.vezha.test/callback"}"#,
    )
    .await;
    assert_eq!(exchange.status, StatusCode::OK, "{}", exchange.text());
    let user = &exchange.json()["user"];
    assert_eq!(user["email"], "exchanged@vezha.test");
    assert_eq!(
        user["isPlatformAdmin"], true,
        "an admin token provisions an admin"
    );
    let id = scalar(
        &app,
        "SELECT id::text FROM app_users WHERE email = 'exchanged@vezha.test'",
    )
    .await;
    assert_eq!(user["id"], id.as_str());
    assert_eq!(app.stored_user_emails().await.len(), 4);

    // paused: signs in (the pause is for the product routes); blocked and deleted: refused
    for (mark, expected) in [
        ("platform_paused = TRUE", StatusCode::OK),
        ("blocked_at = NOW()", StatusCode::FORBIDDEN),
        (
            "platform_paused = FALSE, blocked_at = NULL, deleted_at = NOW()",
            StatusCode::FORBIDDEN,
        ),
    ] {
        sql(
            &app,
            &format!("UPDATE app_users SET {mark} WHERE email = 'first.login@vezha.test'"),
        )
        .await;
        app.stub
            .set_token_mode(TokenMode::Issue(TokenSpec::verified(
                "first.login@vezha.test",
            )));
        for route in ["/api/auth/login", "/api/auth/refresh"] {
            let body = if route.ends_with("login") {
                r#"{"email":"first.login@vezha.test","password":"correct horse"}"#
            } else {
                r#"{"refreshToken":"refresh-token-1"}"#
            };
            let answer = post(route, body).await;
            assert_eq!(
                answer.status,
                expected,
                "{route} with `{mark}`: {}",
                answer.text()
            );
        }
    }
}

/// The twin of the deleted `pagination_route_tests` (its extractor half: the in-memory fallbacks it
/// also drove are gone with the Store): the page parameters the query extractor refuses never reach
/// the window, on the incident, audit and customer lists, with a real signed-in user (the
/// authentication runs before the extractor's refusal, so a user store is needed to see the 400).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_page_parameters_the_extractor_refuses_never_reach_the_window() {
    let db = TestDb::create().await.expect("create the test database");
    let fx = AuthFixture::seed(&db).await;
    let app = TestApp::with_database(db).await;
    let owner = app.stub.mint(&fx.owner.token_spec());
    let admin = app.stub.mint(&fx.platform_admin.token_spec().admin());
    let incidents = format!("/api/clusters/{}/incidents", fx.cluster_id);
    let audit = format!("/api/clusters/{}/audit", fx.cluster_id);
    let customers = "/api/platform-admin/customers".to_string();
    let everywhere = [
        "page=abc",
        "page=",
        "page=%20",
        "page=+1",
        "page=1.5",
        "page=1e3",
        "page=0x10",
        "page=1&page=2",
        "pageSize=abc",
        "pageSize=1.5",
        "pageSize=5&pageSize=6",
        "page=18446744073709551615",
        "page=9223372036854775808",
        "pageSize=18446744073709551616",
    ];
    for (route, token) in [(&incidents, &owner), (&audit, &owner), (&customers, &admin)] {
        for query in everywhere {
            let answer = status_of(&app, &format!("{route}?{query}"), token).await;
            assert_eq!(answer.0, StatusCode::BAD_REQUEST, "{route}?{query}");
        }
        // and what the extractor accepts is served
        assert_eq!(
            status_of(&app, route, token).await.0,
            StatusCode::OK,
            "{route}"
        );
    }
    for (route, token) in [(&audit, &owner), (&customers, &admin)] {
        for query in [
            "page=-1",
            "pageSize=-1",
            "page=-9223372036854775808",
            "page=4294967296",
            "pageSize=4294967296",
            "page=9223372036854775807&pageSize=2",
        ] {
            let answer = status_of(&app, &format!("{route}?{query}"), token).await;
            assert_eq!(answer.0, StatusCode::BAD_REQUEST, "{route}?{query}");
        }
    }
}

// ---------------------------------------------------------------------------
// e-mail spellings and the `sub` of another account
// ---------------------------------------------------------------------------

/// One person, however the identity provider spells the e-mail: case is folded (one row); a
/// plus-address is another person (another row, another id); an e-mail that differs from a stored
/// legacy spelling only in case is looked up exactly (recorded as it is: a second row).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_email_spellings_map_to_one_row_by_case_and_to_another_by_plus_address() {
    let app = TestApp::on_database().await;
    let upper = app.stub.mint(&TokenSpec::user("Mixed.Case@Vezha.Test"));
    let lower = app.stub.mint(&TokenSpec::user("mixed.case@vezha.test"));
    let (_, first) = app.request("GET", ME, Some(&upper)).await;
    let (_, second) = app.request("GET", ME, Some(&lower)).await;
    assert_eq!(first["id"], second["id"], "one person");
    assert_eq!(first["email"], "mixed.case@vezha.test");
    assert_eq!(
        app.stored_user_emails().await,
        vec!["mixed.case@vezha.test"]
    );

    let plus = app.stub.mint(&TokenSpec::user("mixed.case+tag@vezha.test"));
    let (status, third) = app.request("GET", ME, Some(&plus)).await;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(
        third["id"], first["id"],
        "a plus-address is another account"
    );
    assert_eq!(app.stored_user_emails().await.len(), 2);

    // a blocked person stays blocked under every spelling of the address
    sql(
        &app,
        "UPDATE app_users SET blocked_at = NOW() WHERE email = 'mixed.case@vezha.test'",
    )
    .await;
    for token in [&upper, &lower] {
        let answer = status_of(&app, ME, token).await;
        assert_eq!(
            (answer.0, answer.1.as_deref()),
            (StatusCode::FORBIDDEN, Some(ERR_BLOCKED))
        );
    }
    let (status, _) = app.request("GET", ME, Some(&plus)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the plus-address is not the blocked account"
    );

    // a row whose stored spelling is not lower case (a legacy import): the token's lower-cased
    // e-mail does not find it, and the sign-in creates the person again under the lower-case address
    sql(&app, "INSERT INTO app_users (id, email, password, name) VALUES (gen_random_uuid(), 'Legacy.Spelling@Vezha.Test', 'x', 'Legacy')").await;
    let legacy = app
        .stub
        .mint(&TokenSpec::user("legacy.spelling@vezha.test"));
    let (status, _) = app.request("GET", ME, Some(&legacy)).await;
    eprintln!(
        "QA-F1 a mixed-case stored e-mail and its lower-case token: {status}, rows: {:?}",
        app.stored_user_emails().await
    );
}

/// A person whose e-mail changed at the identity provider keeps the `sub` of the old account: the
/// new address is not that account (nothing is found by it) and the provisioning insert collides
/// with the old row's primary key; the answer is the same 500 as before (recorded by VEZHA-233), the
/// old account is not touched, is not renamed to the new address and gains no access through it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_token_with_the_sub_of_another_account_does_not_touch_that_account() {
    let app = TestApp::on_database().await;
    let old = app.stub.mint(&TokenSpec::user("old-address@vezha.test"));
    let (status, me) = app.request("GET", ME, Some(&old)).await;
    assert_eq!(status, StatusCode::OK);
    let id: Uuid = me["id"].as_str().unwrap().parse().unwrap();
    sql(&app, "UPDATE app_users SET name = 'Old Name', is_admin = FALSE WHERE email = 'old-address@vezha.test'").await;

    // the new address, the same `sub`
    let moved = app
        .stub
        .mint(&TokenSpec::user("new-address@vezha.test").sub(id));
    let (status, code) = status_of(&app, ME, &moved).await;
    assert_eq!(
        (status, code.as_deref()),
        (StatusCode::INTERNAL_SERVER_ERROR, Some(ERR_UPSERT_FAILED))
    );
    assert_eq!(
        app.stored_user_emails().await,
        vec!["old-address@vezha.test"]
    );
    assert_eq!(
        scalar(&app, "SELECT name || is_admin::text FROM app_users").await,
        "Old Namefalse"
    );

    // an admin claim on the other address does not reach the old account either
    let moved_admin = app
        .stub
        .mint(&TokenSpec::user("new-address@vezha.test").sub(id).admin());
    let (status, _) = status_of(&app, ME, &moved_admin).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        scalar(&app, "SELECT is_admin::text FROM app_users").await,
        "false"
    );

    // a deleted account's `sub` under a new address: the same, and the account stays deleted
    sql(
        &app,
        "UPDATE app_users SET deleted_at = NOW() WHERE email = 'old-address@vezha.test'",
    )
    .await;
    let (status, _) = status_of(&app, ME, &moved).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    let answer = status_of(&app, ME, &old).await;
    assert_eq!(
        (answer.0, answer.1.as_deref()),
        (StatusCode::FORBIDDEN, Some(ERR_DELETED))
    );
    assert_eq!(
        app.stored_user_emails().await,
        vec!["old-address@vezha.test"]
    );
}

// ---------------------------------------------------------------------------
// the pool: nothing is held while the identity provider is slow
// ---------------------------------------------------------------------------

/// More requests than the pool has connections wait for the identity provider's key set (one of
/// them is parked inside the fetch, the others behind it): while they wait the pool is entirely
/// free (every connection can be taken, and the health route, which reads the database, answers),
/// and once the key set arrives all of them are served.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_requests_waiting_for_the_identity_provider_hold_no_pooled_connection() {
    let app = Arc::new(TestApp::on_database().await);
    const WAITING: usize = 12; // the pool of a test app has 4 connections
    let tokens: Vec<String> = (0..WAITING)
        .map(|i| {
            app.stub
                .mint(&TokenSpec::user(&format!("slow{i}@vezha.test")))
        })
        .collect();
    // every user is known to the database already, so each request only LOOKS the row up
    for token in &tokens {
        assert_eq!(status_of(&app, ME, token).await.0, StatusCode::OK);
    }
    let park = Arc::new(tokio::sync::Semaphore::new(0));
    let entered = Arc::new(tokio::sync::Semaphore::new(0));
    {
        let (park, entered) = (park.clone(), entered.clone());
        app.stub.on_jwks_request(move || {
            let (park, entered) = (park.clone(), entered.clone());
            async move {
                entered.add_permits(1);
                let _ = park.acquire().await.map(|permit| permit.forget());
            }
        });
    }
    // a cold key cache: every request now needs the identity provider's key set
    app.state.oidc.jwks_cache.write().await.fetched_at = None;
    let waiting: Vec<_> = tokens
        .iter()
        .map(|token| {
            let (app, token) = (app.clone(), token.clone());
            tokio::spawn(async move { status_of(&app, ME, &token).await })
        })
        .collect();
    tokio::time::timeout(StdDuration::from_secs(30), entered.acquire())
        .await
        .expect("a fetch of the key set starts")
        .expect("semaphore")
        .forget();

    let pool = app.state.business_db.clone().expect("a pool");
    // every connection of the pool can be taken at once while the others wait for the provider
    let held = tokio::time::timeout(StdDuration::from_secs(10), async {
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(pool.get().await.expect("a free connection"));
        }
        held
    })
    .await
    .expect("the pool is free while requests wait for the identity provider");
    assert_eq!(held.len(), 4);
    drop(held);
    let health = tokio::time::timeout(
        StdDuration::from_secs(10),
        app.fetch(TestRequest::new("GET", "/api/health").client_ip(&next_client_ip())),
    )
    .await
    .expect("health answers");
    assert_eq!(health.status, StatusCode::OK, "{}", health.text());
    assert!(
        waiting.iter().all(|task| !task.is_finished()),
        "they are still waiting"
    );

    park.add_permits(10_000);
    for task in waiting {
        assert_eq!(task.await.unwrap().0, StatusCode::OK);
    }
}

// ---------------------------------------------------------------------------
// an outage in the middle of a burst
// ---------------------------------------------------------------------------

async fn burst(app: &TestApp, tokens: &[String]) -> Vec<HttpResponse> {
    join_all(tokens.iter().map(|token| {
        app.fetch(
            TestRequest::new("GET", "/api/clusters")
                .bearer(token)
                .client_ip(&next_client_ip()),
        )
    }))
    .await
}

/// 60 users' requests at once while the database is gone: every one is a 503 (never a 401 or a 403,
/// which would log users out), and after the database is back the same pool serves the same burst
/// without a restart. Which request meets the outage first is not asserted; the polling for
/// recovery is bounded and accepts 503 until the pool has reconnected.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_burst_during_an_outage_is_all_503_and_the_same_pool_recovers() {
    let db = TestDb::create().await.expect("create the test database");
    let fx = AuthFixture::seed(&db).await;
    let endpoint = FaultyPostgres::forwarding(db.url()).await;
    let app = TestApp::builder()
        .database_through(db, endpoint.url())
        .build()
        .await;
    let users = [
        &fx.viewer,
        &fx.manager,
        &fx.cluster_admin,
        &fx.owner,
        &fx.outsider,
    ];
    let tokens: Vec<String> = (0..60)
        .map(|i| app.stub.mint(&users[i % users.len()].token_spec()))
        .collect();
    for response in burst(&app, &tokens).await {
        assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    }

    endpoint.cut();
    // the pool notices a dead connection asynchronously: wait (bounded) until a probe is refused
    let mut refused = false;
    for _ in 0..200 {
        if status_of(&app, ME, &tokens[0]).await.0 == StatusCode::SERVICE_UNAVAILABLE {
            refused = true;
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(50)).await;
    }
    assert!(refused, "the outage was never noticed");
    for response in burst(&app, &tokens).await {
        assert_eq!(
            response.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "an outage is a 503, never a refusal of the user: {}",
            response.text()
        );
    }

    endpoint.restore();
    let mut recovered = false;
    for _ in 0..200 {
        let answer = status_of(&app, ME, &tokens[0]).await;
        match answer.0 {
            StatusCode::OK => {
                recovered = true;
                break;
            }
            StatusCode::SERVICE_UNAVAILABLE => {
                tokio::time::sleep(StdDuration::from_millis(100)).await;
            }
            other => panic!("while the pool reconnects only 503 is legitimate, got {other}"),
        }
    }
    assert!(recovered, "the pool did not recover within 20 s");
    for response in burst(&app, &tokens).await {
        assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    }
}
