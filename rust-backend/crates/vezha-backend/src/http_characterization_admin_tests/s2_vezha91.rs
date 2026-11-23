//! BERSERK RUN 1, stage 2 (VEZHA-91): the tests the run owed for "a paused user is refused".
//!
//! Owed (debt comment of the ticket): the table of `PausedRule` on the database path, `GET
//! /api/auth/me` of a deleted user, the watchdog cutting a user paused mid-session, the sign-in
//! family letting a paused user in, the refusal on every authenticated route. (The in-memory
//! decision table and the router in the in-memory mode were already pinned by
//! `auth_db_outage_tests`; the socket upgrades are in the streaming suite's `berserk_s2_g1`.)
//! Every test here fails when the behaviour it names is removed: see the planted failures of
//! TESTING.md "BERSERK stage 2 (VEZHA-91)".

use axum::http::StatusCode;
use uuid::Uuid;

use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of,
    connect_postgres,
};
use crate::characterization::{inventory_routes, token_spec};
use crate::http_harness::{TestApp, TestRequest, next_client_ip};
use crate::oidc_stub::{AuthFixture, TokenMode};
use crate::pg_test_harness::TestDb;
use crate::{
    AccountRow, AuthContext, PausedRule, SessionRecheck, SessionVerdict, read_account_standing,
    reject_if_blocked_deleted_or_paused, reject_if_blocked_or_deleted, session_tick,
};

/// Runs `statement` (with `{name}` ids resolved) on a probe connection of the test's own database.
pub(super) async fn sql(built: &Built, statement: &str) {
    let fixture = built.fixture.as_ref().expect("a database app");
    let client = connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "berserk-s2-probe",
    )
    .await
    .expect("connect the probe");
    client
        .batch_execute(&fixture.resolve(statement))
        .await
        .unwrap_or_else(|e| panic!("{statement}: {e}"));
}

/// The standing of the fixture's outsider, as the four columns the decision reads.
async fn set_standing(built: &Built, blocked: bool, deleted: bool, paused: bool, admin: bool) {
    sql(
        built,
        &format!(
            "UPDATE app_users SET blocked_at = {}, deleted_at = {}, platform_paused = {paused}, \
             is_admin = {admin} WHERE id = '{{outsider_user_id}}'",
            if blocked { "NOW()" } else { "NULL" },
            if deleted { "NOW()" } else { "NULL" },
        ),
    )
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_database_standing_follows_the_decision_table_of_the_paused_rule() {
    // VEZHA-91: the table `auth_db_outage_tests` pins for the in-memory store, on the database
    // path (`read_account_standing` reads the row by id; the STORED `is_admin` exempts).
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let state = &built.app.state;
    let user: Uuid = built.fixture.as_ref().unwrap().id("outsider_user_id");
    let ok = None;
    // (blocked, deleted, paused, admin) -> (allow-paused rule, refuse-paused rule)
    let table = [
        ("active", (false, false, false, false), ok, ok),
        (
            "blocked",
            (true, false, false, false),
            Some(0x0001_0017),
            Some(0x0001_0017),
        ),
        (
            "deleted",
            (false, true, false, false),
            Some(0x0001_0016),
            Some(0x0001_0016),
        ),
        (
            "blocked and deleted",
            (true, true, false, false),
            Some(0x0001_0016),
            Some(0x0001_0016),
        ),
        ("paused", (false, false, true, false), ok, Some(0x0001_0029)),
        ("paused admin", (false, false, true, true), ok, ok),
        (
            "blocked and paused",
            (true, false, true, false),
            Some(0x0001_0017),
            Some(0x0001_0017),
        ),
        (
            "deleted and paused",
            (false, true, true, false),
            Some(0x0001_0016),
            Some(0x0001_0016),
        ),
        (
            "blocked admin",
            (true, false, false, true),
            Some(0x0001_0017),
            Some(0x0001_0017),
        ),
    ];
    for (label, (blocked, deleted, paused, admin), allow, refuse) in table {
        set_standing(&built, blocked, deleted, paused, admin).await;
        for (rule, want) in [(PausedRule::Allow, allow), (PausedRule::Refuse, refuse)] {
            match (want, read_account_standing(state, &user, rule).await) {
                (None, got) => assert_eq!(
                    got.expect(label),
                    AccountRow::Stored { is_admin: admin },
                    "{label} {rule:?}"
                ),
                (Some(code), got) => {
                    let err = got.expect_err(label);
                    assert_eq!(
                        (err.status, err.code),
                        (StatusCode::FORBIDDEN, code),
                        "{label} {rule:?}"
                    );
                    if code == 0x0001_0029 {
                        assert_eq!(err.message, "account has been paused", "{label}");
                    }
                }
            }
        }
        // the two wrappers the request path and the sign-in family call
        assert_eq!(
            reject_if_blocked_or_deleted(state, &user)
                .await
                .err()
                .map(|e| e.code),
            allow,
            "{label}: reject_if_blocked_or_deleted"
        );
        assert_eq!(
            reject_if_blocked_deleted_or_paused(state, &user)
                .await
                .err()
                .map(|e| e.code),
            refuse,
            "{label}: reject_if_blocked_deleted_or_paused"
        );
    }
    // a row the database does not hold is no verdict under either rule (the first login
    // provisions it) and the database mode lets the request pass, as before
    let unknown = Uuid::new_v4();
    for rule in [PausedRule::Allow, PausedRule::Refuse] {
        assert_eq!(
            read_account_standing(state, &unknown, rule).await.unwrap(),
            AccountRow::Missing,
            "{rule:?}"
        );
    }
    assert!(
        reject_if_blocked_deleted_or_paused(state, &unknown)
            .await
            .is_ok()
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_standing_that_cannot_be_read_refuses_with_the_fixed_503_under_either_rule() {
    // VEZHA-91: the paused flag is part of the one statement that reads the standing. When that
    // statement fails (here: the column is gone from this test's own database) the answer is the
    // uniform 503 `0x00010028`, for either rule and either wrapper, never a pass.
    assert_clean_environment();
    crate::enrolment_otp_tests::capture_warnings();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let state = &built.app.state;
    let user = built.fixture.as_ref().unwrap().id("outsider_user_id");
    sql(
        &built,
        "ALTER TABLE app_users RENAME COLUMN platform_paused TO platform_paused_unreadable",
    )
    .await;
    for rule in [PausedRule::Allow, PausedRule::Refuse] {
        let err = read_account_standing(state, &user, rule)
            .await
            .expect_err("a failed read is no verdict");
        assert_eq!(
            (err.status, err.code, err.message.as_str()),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                0x0001_0028,
                "account status temporarily unavailable"
            ),
            "{rule:?}"
        );
    }
    assert_eq!(
        reject_if_blocked_deleted_or_paused(state, &user)
            .await
            .err()
            .map(|e| e.code),
        Some(0x0001_0028)
    );
    assert_eq!(
        reject_if_blocked_or_deleted(state, &user)
            .await
            .err()
            .map(|e| e.code),
        Some(0x0001_0028)
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_identity_read_refuses_a_deleted_user_and_deleted_wins_over_paused() {
    // VEZHA-91: `/api/auth/me` lets a PAUSED user in and nobody else (a deleted user was untested)
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    set_standing(&built, false, true, false, false).await;
    let me = call(&built, Some(Who::Outsider), "GET", "/api/auth/me", None).await;
    assert_eq!(
        (me.status, code_of(&me).as_deref()),
        (StatusCode::FORBIDDEN, Some("0x00010016")),
        "{}",
        me.text()
    );
    // paused as well: the deleted refusal still wins on the route that lets paused users in and
    // on the one that refuses them
    set_standing(&built, false, true, true, false).await;
    for path in ["/api/auth/me", "/api/clusters"] {
        let answer = call(&built, Some(Who::Outsider), "GET", path, None).await;
        assert_eq!(
            (answer.status, code_of(&answer).as_deref()),
            (StatusCode::FORBIDDEN, Some("0x00010016")),
            "{path}: {}",
            answer.text()
        );
    }
    // the paused-only user reads its identity; the answer names the user
    set_standing(&built, false, false, true, false).await;
    let me = call(&built, Some(Who::Outsider), "GET", "/api/auth/me", None).await;
    assert_eq!(me.status, StatusCode::OK, "{}", me.text());
    assert_eq!(me.json()["isPlatformAdmin"], false);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_watchdog_ends_the_session_of_a_user_paused_mid_session_and_keeps_an_admin() {
    // VEZHA-91: an open socket / stream is cut at the next tick (`ask_the_session_gates` asks
    // `PausedRule::Refuse`); an unpause keeps the next one; a platform admin is never cut by the
    // flag. (Tick by tick, as `ws_session_recheck_tests` pins its table.)
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let state = &built.app.state;
    let fixture = built.fixture.as_ref().unwrap();
    let (owner, admin, server) = (
        fixture.id("owner_user_id"),
        fixture.id("platform_admin_user_id"),
        fixture.id("server_id"),
    );
    let tunnel = |user: Uuid, is_admin: bool| SessionRecheck::RemoteControl {
        server_id: server,
        auth: AuthContext {
            user_id: user,
            is_admin,
        },
    };
    let stream = |user: Uuid| SessionRecheck::ServerAccess {
        server_id: server,
        auth: AuthContext {
            user_id: user,
            is_admin: false,
        },
        full_command_lines: None,
    };
    assert_eq!(
        session_tick(state, owner, &tunnel(owner, false)).await,
        SessionVerdict::Keep
    );
    assert_eq!(
        session_tick(state, owner, &stream(owner)).await,
        SessionVerdict::Keep
    );
    sql(
        &built,
        "UPDATE app_users SET platform_paused = TRUE WHERE id = '{owner_user_id}'",
    )
    .await;
    assert_eq!(
        session_tick(state, owner, &tunnel(owner, false)).await,
        SessionVerdict::End,
        "a terminal / VNC / exec session of a paused owner"
    );
    assert_eq!(
        session_tick(state, owner, &stream(owner)).await,
        SessionVerdict::End,
        "a live-telemetry stream of a paused owner"
    );
    // unpaused: the next tick keeps it again
    sql(
        &built,
        "UPDATE app_users SET platform_paused = FALSE WHERE id = '{owner_user_id}'",
    )
    .await;
    assert_eq!(
        session_tick(state, owner, &tunnel(owner, false)).await,
        SessionVerdict::Keep
    );
    // a platform admin with the flag keeps its dashboard socket and its tunnel
    sql(
        &built,
        "UPDATE app_users SET platform_paused = TRUE WHERE id = '{platform_admin_user_id}'",
    )
    .await;
    assert_eq!(
        session_tick(state, admin, &SessionRecheck::PlatformAdmin).await,
        SessionVerdict::Keep
    );
    assert_eq!(
        session_tick(state, admin, &tunnel(admin, true)).await,
        SessionVerdict::Keep
    );
}

/// The four routes that hand out tokens (login, code exchange, refresh and its cookie form).
fn token_routes() -> Vec<(&'static str, TestRequest)> {
    vec![
        (
            "login",
            TestRequest::new("POST", "/api/auth/login")
                .json_body(r#"{"email":"someone@vezha.test","password":"correct horse"}"#),
        ),
        (
            "oidc-exchange",
            TestRequest::new("POST", "/api/auth/oidc-exchange").json_body(
                r#"{"code":"c","code_verifier":"v","redirect_uri":"http://vezha.test/cb"}"#,
            ),
        ),
        (
            "refresh",
            TestRequest::new("POST", "/api/auth/refresh")
                .json_body(r#"{"refreshToken":"the-old-refresh-token"}"#),
        ),
        (
            "refresh-cookie",
            TestRequest::new("POST", "/api/auth/refresh-cookie")
                .cookie("auth_refresh_token", "the-old-refresh-token"),
        ),
    ]
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_sign_in_family_lets_a_paused_user_in_and_the_next_request_is_refused() {
    // VEZHA-91: login, code exchange and both refresh forms pass `PausedRule::Allow`: a paused
    // user must be able to sign in to reach `/api/auth/me`; every other route then refuses it.
    assert_clean_environment();
    let db = TestDb::create().await.expect("create the test database");
    let fx = AuthFixture::seed(&db).await;
    let app = TestApp::with_database(db).await;
    let client = connect_postgres(app.db.as_ref().unwrap().url(), "berserk-s2-probe")
        .await
        .unwrap();
    client
        .execute(
            "UPDATE app_users SET platform_paused = TRUE WHERE id = $1",
            &[&fx.outsider.id],
        )
        .await
        .unwrap();
    app.stub
        .set_token_mode(TokenMode::Issue(fx.outsider.token_spec()));
    for (name, request) in token_routes() {
        let response = app.fetch(request.client_ip(&next_client_ip())).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{name}: {}",
            response.text()
        );
        let cookies = response.header_all("set-cookie").join("; ");
        assert!(cookies.contains("auth_token="), "{name}: {cookies}");
    }
    let token = app.stub.mint(&fx.outsider.token_spec());
    let get = |path: &str| {
        TestRequest::new("GET", path)
            .bearer(&token)
            .client_ip(&next_client_ip())
    };
    let me = app.fetch(get("/api/auth/me")).await;
    assert_eq!(me.status, StatusCode::OK, "{}", me.text());
    let clusters = app.fetch(get("/api/clusters")).await;
    assert_eq!(
        (clusters.status, code_of(&clusters).as_deref()),
        (StatusCode::FORBIDDEN, Some("0x00010029")),
        "{}",
        clusters.text()
    );
    // an unpaused user of the same fixture is not touched by any of it
    client
        .execute(
            "UPDATE app_users SET platform_paused = FALSE WHERE id = $1",
            &[&fx.outsider.id],
        )
        .await
        .unwrap();
    let clusters = app.fetch(get("/api/clusters")).await;
    assert_eq!(clusters.status, StatusCode::OK, "{}", clusters.text());
}

/// `{param}` segments of a router path resolved: the fixture's ids where it knows the name, a
/// fresh UUID otherwise (a malformed one would be refused by the path extractor first).
fn resolved(built: &Built, template: &str) -> String {
    let fixture = built.fixture.as_ref().unwrap();
    let mut path = fixture.resolve(template);
    while let Some(start) = path.find('{') {
        let end = start + path[start..].find('}').expect("a closed placeholder");
        path.replace_range(start..=end, &Uuid::new_v4().to_string());
    }
    path
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_paused_user_is_refused_on_every_authenticated_route_but_the_identity_read() {
    // VEZHA-91: "refusal text on all routes". Every route of the router inventory is called as
    // the paused cluster owner. A route is AUTHENTICATED when an anonymous call to it answers 401;
    // each of those answers the fixed 403 `0x00010029` (a write whose BODY the extractor refuses
    // first answers 400 / 415 / 422, as it does for a blocked user: the layer only answers for a
    // missing credential), except `GET /api/auth/me`.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    set_standing(&built, false, false, false, false).await;
    sql(
        &built,
        "UPDATE app_users SET platform_paused = TRUE WHERE id = '{owner_user_id}'",
    )
    .await;
    let fixture = built.fixture.as_ref().unwrap();
    let token = built.app.stub.mint(&token_spec(Who::Owner, Some(fixture)));
    let send = |method: &str, path: &str, bearer: Option<&str>| {
        let mut request = TestRequest::new(method, path).client_ip(&next_client_ip());
        if let Some(bearer) = bearer {
            request = request.bearer(bearer);
        }
        if matches!(method, "POST" | "PUT" | "PATCH") {
            request = request.json_body("{}");
        }
        built.app.fetch(request)
    };
    let (mut refused, mut identity, mut other) = (0usize, 0usize, 0usize);
    for (method, template) in inventory_routes() {
        if method == "FALLBACK" || method == "ANY" {
            continue;
        }
        let path = resolved(&built, &template);
        let anonymous = send(&method, &path, None).await;
        if anonymous.status != StatusCode::UNAUTHORIZED {
            other += 1; // public, a socket upgrade (the streaming suite owns those) or a fallback
            continue;
        }
        let answer = send(&method, &path, Some(&token)).await;
        if method == "GET" && template == "/api/auth/me" {
            assert_eq!(answer.status, StatusCode::OK, "{}", answer.text());
            identity += 1;
            continue;
        }
        let code = code_of(&answer);
        if answer.status == StatusCode::UNAUTHORIZED {
            // does not look at the bearer at all (refresh by cookie, a login form ...)
            other += 1;
        } else if code.as_deref() == Some("0x00010029") {
            assert_eq!(answer.status, StatusCode::FORBIDDEN, "{method} {template}");
            assert!(
                answer.text().contains("account has been paused"),
                "{method} {template}: {}",
                answer.text()
            );
            refused += 1;
        } else {
            assert!(
                matches!(answer.status.as_u16(), 400 | 415 | 422),
                "{method} {template}: a paused user got {} {}",
                answer.status,
                answer.text()
            );
            other += 1;
        }
    }
    assert_eq!(identity, 1, "GET /api/auth/me is the one exception");
    assert!(
        refused >= 60,
        "only {refused} authenticated routes refused the paused user ({other} others)"
    );
}
