//! BERSERK RUN 1, stage 2, round 2 (VEZHA-91, 88, 84, 146, 80): the arms the first round left
//! owing, all of them "the database cannot answer" arms of the functions the run wrote.
//!
//! Two kinds of fault, both on the pool the application really uses, none of them a mutation of
//! the database from outside a test's own schema:
//!
//! * plain tier: the function is called against a pool whose connection is dead (the pool's own
//!   503 `0x00090001`) or whose every statement fails (the fixed 500 of `db_error`, or the 503 of
//!   the gate), with the log captured;
//! * database tier: the router runs over a `FaultyPostgres::forwarding` endpoint. A request is
//!   PARKED where it holds no connection (behind the per-target lock, or inside the identity
//!   provider's token call), the endpoint is cut, the request is let go and meets a dead database
//!   exactly where the handler asks for its next connection. The admin's own sign-in is already
//!   behind it, so it is never what fails.
//!
//! Every test fails when the behaviour it names is removed (planted failures in TESTING.md
//! "BERSERK stage 2 (...)", round 2).

use axum::http::StatusCode;
use uuid::Uuid;

use super::s2_vezha88::kc;
use super::s2_vezha91::sql;
use super::{
    Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of, scalar,
};
use crate::auth_db_outage_tests::capture_warnings;
use crate::characterization::build_database_app_behind_faults;
use crate::db_fault_harness::FaultyPostgres;
use crate::http_harness::TestApp;
use crate::oidc_stub::AdminHoldPoint;
use crate::{
    AuthContext, ERR_REMOTE_SESSION_GATE_UNAVAILABLE, PgPool, ROLE_CHANGE_LOCK, SessionRecheck,
    SessionVerdict, customer_is_actionable, lock_customer_action, require_remote_session_allowed,
    session_tick, session_tick_outcome_within, target_is_platform_admin,
};

/// The pool's own code when it cannot hand out a connection.
const POOL_UNAVAILABLE: u64 = 0x0009_0001;

/// A state of an in-memory app whose business pool is `pool`.
fn state_with_pool(app: &TestApp, pool: PgPool) -> std::sync::Arc<crate::AppState> {
    let mut state = (*app.state).clone();
    state.business_db = pool;
    std::sync::Arc::new(state)
}

async fn wait_until_closed(pool: &PgPool) {
    for _ in 0..500 {
        if pool.all_connections_closed() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("the pool's connection did not close");
}

#[tokio::test]
async fn a_pool_that_cannot_connect_is_the_pools_503_for_every_lookup_the_run_wrote() {
    // The three lookups that ask the pool for a connection FIRST (the peer-admin check, the
    // actionable-customer read, the remote-session gate). A dead pool is an error, never an
    // answer: the peer check does not say "not an admin", the read does not say "not
    // actionable", the gate does not open a session.
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::new(fake.url(), "round2").await.unwrap();
    fake.cut();
    wait_until_closed(&pool).await;
    assert!(pool.get().await.is_err(), "premise: no connection");
    let app = TestApp::unconnected().await;
    let state = state_with_pool(&app, pool.clone());
    let id = Uuid::new_v4();

    let peer = target_is_platform_admin(&state, id).await.unwrap_err();
    // (VEZHA-35 PG2c-3: both reads of a target user go through the access port, whose pool in this state is the one that cannot be
    // reached: the answer is the same 503, from the port's `Unavailable`)
    let customers = customer_is_actionable(&state, id, true, "w")
        .await
        .unwrap_err();
    let everyone = customer_is_actionable(&state, id, false, "w")
        .await
        .unwrap_err();
    let gate = require_remote_session_allowed(&state, id)
        .await
        .unwrap_err();
    for (what, err) in [
        ("target_is_platform_admin", peer),
        ("customer_is_actionable (customers only)", customers),
        ("customer_is_actionable (any user)", everyone),
        ("require_remote_session_allowed", gate),
    ] {
        assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE, "{what}");
        assert_eq!(err.code, POOL_UNAVAILABLE, "{what}");
        assert_eq!(err.message, "database temporarily unavailable", "{what}");
    }
}

#[tokio::test]
async fn a_statement_that_fails_is_a_fixed_error_and_its_cause_goes_to_the_log_only() {
    // A live connection whose every statement fails: the readers answer an error with a FIXED
    // text (never the database's), log the cause, and never a verdict ("not an admin", "not
    // actionable", an open session).
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::new(fake.url(), "round2").await.unwrap();
    {
        let guard = pool.get().await.unwrap();
        assert!(
            guard.query_opt("SELECT 1", &[]).await.is_err(),
            "premise: statements fail"
        );
    }
    let app = TestApp::unconnected().await;
    let state = state_with_pool(&app, pool.clone());
    let id = Uuid::new_v4();
    let (log, _guard) = capture_warnings();

    // VEZHA-35 PG2c-3: the peer-admin check and the actionable-customer read ask the account through the access port (the directory
    // pool), no longer on the in-tree pool whose every statement fails above; the failing statement is the port's (the same `Internal`
    // class, whose text is the fault endpoint's own secret), and what the helpers do with it is what they did: the fixed 500 with the
    // route's text, the cause in the log only.
    struct FailingStanding;
    #[tonic::async_trait]
    impl vezha_application::ClusterAccess for FailingStanding {
        async fn owner(
            &self,
            _c: Uuid,
        ) -> Result<Option<vezha_application::ClusterOwner>, vezha_application::RepoError> {
            unreachable!("a read of an account asks nothing else")
        }
        async fn member_role(
            &self,
            _c: Uuid,
            _u: Uuid,
        ) -> Result<Option<String>, vezha_application::RepoError> {
            unreachable!("a read of an account asks nothing else")
        }
        async fn holds_grant(
            &self,
            _c: Uuid,
            _u: Uuid,
        ) -> Result<bool, vezha_application::RepoError> {
            unreachable!("a read of an account asks nothing else")
        }
        async fn server_cluster(
            &self,
            _s: Uuid,
        ) -> Result<Option<Uuid>, vezha_application::RepoError> {
            unreachable!("a read of an account asks nothing else")
        }
        async fn server_paused(
            &self,
            _s: Uuid,
        ) -> Result<Option<bool>, vezha_application::RepoError> {
            unreachable!("a read of an account asks nothing else")
        }
        async fn server_licences(
            &self,
            _s: Uuid,
        ) -> Result<Option<vezha_domain::policy::LicenceFacts>, vezha_application::RepoError>
        {
            unreachable!("a read of an account asks nothing else")
        }
        async fn licence_of_server_owner(
            &self,
            _s: Uuid,
            _l: Uuid,
        ) -> Result<Option<bool>, vezha_application::RepoError> {
            unreachable!("a read of an account asks nothing else")
        }
        async fn account_standing(
            &self,
            _u: Uuid,
        ) -> Result<Option<vezha_domain::access::OwnerStanding>, vezha_application::RepoError>
        {
            Err(vezha_application::RepoError::Internal(
                "sqlstate XX000 fault-endpoint-secret".into(),
            ))
        }
    }
    let mut standing_state = (*state).clone();
    standing_state.ports = std::sync::Arc::new(vezha_application::Ports {
        cluster_access: std::sync::Arc::new(FailingStanding),
        ..(*standing_state.ports).clone()
    });

    let peer = target_is_platform_admin(&standing_state, id)
        .await
        .unwrap_err();
    assert_eq!(
        (peer.status, peer.code, peer.message.as_str()),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            0x00FF_0002,
            "failed to read user role"
        )
    );
    for (customers_only, what) in [
        (true, "failed to read customer for block"),
        (false, "failed to read customer for unblock"),
    ] {
        let err = customer_is_actionable(&standing_state, id, customers_only, what)
            .await
            .unwrap_err();
        assert_eq!(
            (err.status, err.code, err.message.as_str()),
            (StatusCode::INTERNAL_SERVER_ERROR, 0x00FF_0002, what)
        );
    }
    // VEZHA-35 PG2c-2: the gate reads the pause and the licence through the access port (the directory pool), no longer on the in-tree
    // pool whose every statement fails above; the failing statement is the port's (the same `Internal` class, whose text is the
    // fault endpoint's own secret), and what the gate does with it is what it did: the fixed 503, the cause in the log only.
    struct FailingPause;
    #[tonic::async_trait]
    impl vezha_application::ClusterAccess for FailingPause {
        async fn owner(
            &self,
            _c: Uuid,
        ) -> Result<Option<vezha_application::ClusterOwner>, vezha_application::RepoError> {
            unreachable!("the remote-session gate does not read the owner")
        }
        async fn member_role(
            &self,
            _c: Uuid,
            _u: Uuid,
        ) -> Result<Option<String>, vezha_application::RepoError> {
            unreachable!("the remote-session gate does not read a member row")
        }
        async fn holds_grant(
            &self,
            _c: Uuid,
            _u: Uuid,
        ) -> Result<bool, vezha_application::RepoError> {
            unreachable!("the remote-session gate does not read a grant")
        }
        async fn server_cluster(
            &self,
            _s: Uuid,
        ) -> Result<Option<Uuid>, vezha_application::RepoError> {
            unreachable!("the remote-session gate does not read the cluster")
        }
        async fn server_paused(
            &self,
            _s: Uuid,
        ) -> Result<Option<bool>, vezha_application::RepoError> {
            Err(vezha_application::RepoError::Internal(
                "sqlstate XX000 fault-endpoint-secret".into(),
            ))
        }
        async fn server_licences(
            &self,
            _s: Uuid,
        ) -> Result<Option<vezha_domain::policy::LicenceFacts>, vezha_application::RepoError>
        {
            unreachable!("a failed pause read stops the gate")
        }
        async fn licence_of_server_owner(
            &self,
            _s: Uuid,
            _l: Uuid,
        ) -> Result<Option<bool>, vezha_application::RepoError> {
            unreachable!("the remote-session gate does not read licence ownership")
        }
        async fn account_standing(
            &self,
            _u: Uuid,
        ) -> Result<Option<vezha_domain::access::OwnerStanding>, vezha_application::RepoError>
        {
            unreachable!("the remote-session gate does not read an account")
        }
    }
    let mut gate_state = (*state).clone();
    gate_state.ports = std::sync::Arc::new(vezha_application::Ports {
        cluster_access: std::sync::Arc::new(FailingPause),
        ..(*gate_state.ports).clone()
    });
    let gate = require_remote_session_allowed(&gate_state, id)
        .await
        .unwrap_err();
    assert_eq!(
        (gate.status, gate.code, gate.message.as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            ERR_REMOTE_SESSION_GATE_UNAVAILABLE,
            "remote-control availability temporarily unavailable"
        )
    );
    let log = log.text();
    for line in [
        "failed to read user role",
        "failed to read customer for block",
        "failed to read customer for unblock",
        "paused lookup failed; answering 503",
    ] {
        assert!(log.contains(line), "the log lacks {line:?}: {log}");
    }
    assert!(
        log.contains(&id.to_string()),
        "the gate names the server: {log}"
    );
    assert!(
        log.contains("fault-endpoint-secret"),
        "the database's own text is in the log: {log}"
    );
    for err_text in [peer.message, gate.message] {
        assert!(
            !err_text.contains("fault-endpoint-secret"),
            "and never in the answer"
        );
    }
}

/// `(what, method, route, the probe that is "true" while the row is as the fixture left it)`.
const ACTIONS: [(&str, &str, &str, &str); 3] = [
    (
        "block",
        "POST",
        "/api/platform-admin/customers/{outsider_user_id}/block",
        "SELECT (blocked_at IS NULL)::text FROM app_users WHERE id = '{outsider_user_id}'",
    ),
    (
        "unblock",
        "POST",
        "/api/platform-admin/customers/{blocked_user_id}/unblock",
        "SELECT (blocked_at IS NOT NULL)::text FROM app_users WHERE id = '{blocked_user_id}'",
    ),
    (
        "delete",
        "DELETE",
        "/api/platform-admin/customers/{outsider_user_id}",
        "SELECT (deleted_at IS NULL)::text FROM app_users WHERE id = '{outsider_user_id}'",
    ),
];

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_customer_action_that_meets_a_dead_database_after_its_sign_in_is_503_and_changes_nothing()
{
    // VEZHA-80 / VEZHA-88: the request is parked behind the per-target lock (it holds no
    // connection there), the database goes away, the request is let go. Its first database
    // question (the peer-admin check for block and delete, the actionable read for unblock) is
    // the pool's 503, NOT a verdict: no Keycloak call, the row as it was, and when the database
    // is back the same request completes.
    assert_clean_environment();
    for (what, method, route, unchanged) in ACTIONS {
        let (built, endpoint) =
            build_database_app_behind_faults(&SUITE, Env::Plain, &TestDirs::create()).await;
        let fixture = built.fixture.as_ref().unwrap();
        let customer: Uuid = fixture.id(if what == "unblock" {
            "blocked_user_id"
        } else {
            "outsider_user_id"
        });
        let held = lock_customer_action(customer).await;
        let request = call(&built, Some(Who::Admin), method, route, None);
        tokio::pin!(request);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(1500), &mut request)
                .await
                .is_err(),
            "{what}: the request must be parked behind the lock"
        );
        endpoint.cut();
        wait_until_closed(&built.app.state.business_db).await;
        drop(held);
        let refused = request.await;
        assert_eq!(
            (refused.status, code_of(&refused).as_deref()),
            (StatusCode::SERVICE_UNAVAILABLE, Some("0x00090001")),
            "{what}: {}",
            refused.text()
        );
        assert!(
            kc(&built).is_empty(),
            "{what}: no Keycloak call on a refusal: {:?}",
            kc(&built)
        );
        assert_eq!(
            scalar(&built, unchanged).await,
            "true",
            "{what}: row as it was"
        );

        endpoint.restore();
        let retry = call(&built, Some(Who::Admin), method, route, None).await;
        assert_eq!(
            retry.status,
            StatusCode::NO_CONTENT,
            "{what} retry: {}",
            retry.text()
        );
        assert_eq!(
            scalar(&built, unchanged).await,
            "false",
            "{what}: the retry wrote"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_customer_action_whose_database_dies_while_keycloak_is_parked_is_503_with_keycloak_ahead()
{
    // VEZHA-80, the documented residue: Keycloak answered, then the pool cannot hand out the
    // connection of the write. The answer is the pool's 503 (not a 204, not a 404), the row is
    // NOT written, Keycloak IS ahead of the database, and the retry brings the database along.
    assert_clean_environment();
    for (what, method, route, unchanged) in ACTIONS {
        let (built, endpoint) =
            build_database_app_behind_faults(&SUITE, Env::Plain, &TestDirs::create()).await;
        let hold = built.app.stub.hold_admin_call(AdminHoldPoint::Token);
        let request = call(&built, Some(Who::Admin), method, route, None);
        let outage = async {
            hold.reached().await;
            endpoint.cut();
            hold.release();
        };
        let (refused, ()) = tokio::join!(request, outage);
        assert_eq!(
            (refused.status, code_of(&refused).as_deref()),
            (StatusCode::SERVICE_UNAVAILABLE, Some("0x00090001")),
            "{what}: {}",
            refused.text()
        );
        assert!(
            kc(&built)
                .iter()
                .any(|c| c.starts_with("PUT ") || c.starts_with("DELETE ")),
            "{what}: Keycloak was asked before the write: {:?}",
            kc(&built)
        );
        assert_eq!(
            scalar(&built, unchanged).await,
            "true",
            "{what}: row not written"
        );

        endpoint.restore();
        let retry = call(&built, Some(Who::Admin), method, route, None).await;
        assert_eq!(
            retry.status,
            StatusCode::NO_CONTENT,
            "{what} retry: {}",
            retry.text()
        );
        assert_eq!(
            scalar(&built, unchanged).await,
            "false",
            "{what}: the retry wrote"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_role_change_that_meets_a_dead_database_after_its_sign_in_is_503_and_changes_nothing() {
    // VEZHA-84 / VEZHA-88: parked behind the role-change lock, the database goes away. The role
    // change of ANOTHER user meets it at the peer-admin check, the re-promotion of the caller
    // itself (no check) at the user read: both the pool's 503, no Keycloak call, nothing stored.
    assert_clean_environment();
    for (what, target_key, body) in [
        (
            "another user",
            "outsider_user_id",
            r#"{"isPlatformAdmin":true}"#,
        ),
        (
            "the caller itself",
            "platform_admin_user_id",
            r#"{"isPlatformAdmin":true}"#,
        ),
    ] {
        let (built, endpoint) =
            build_database_app_behind_faults(&SUITE, Env::Plain, &TestDirs::create()).await;
        let target: Uuid = built.fixture.as_ref().unwrap().id(target_key);
        let route = format!("/api/platform-admin/users/{target}/role");
        let held = ROLE_CHANGE_LOCK.lock().await;
        let request = call(&built, Some(Who::Admin), "PUT", &route, Some(body));
        tokio::pin!(request);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(1500), &mut request)
                .await
                .is_err(),
            "{what}: the request must be parked behind the role lock"
        );
        endpoint.cut();
        wait_until_closed(&built.app.state.business_db).await;
        drop(held);
        let refused = request.await;
        assert_eq!(
            (refused.status, code_of(&refused).as_deref()),
            (StatusCode::SERVICE_UNAVAILABLE, Some("0x00090001")),
            "{what}: {}",
            refused.text()
        );
        assert!(
            kc(&built).is_empty(),
            "{what}: no Keycloak call: {:?}",
            kc(&built)
        );
        endpoint.restore();
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_role_change_with_a_malformed_user_id_is_a_400_and_asks_nobody() {
    // VEZHA-84: the id is parsed before the lock, the guard, the store and Keycloak.
    let app = TestApp::on_database().await;
    let (root, _) = super::s2_vezha88::memory_user(&app, "root@vezha.test", true).await;
    let response = super::s2_vezha88::memory_call(
        &app,
        &root,
        "PUT",
        "/api/platform-admin/users/not-a-uuid/role",
        Some(r#"{"isPlatformAdmin":true}"#),
    )
    .await;
    assert_eq!(
        response.status,
        StatusCode::BAD_REQUEST,
        "{}",
        response.text()
    );
    assert!(app.stub.admin_calls().is_empty(), "no Keycloak call");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_role_write_that_fails_after_keycloak_answered_is_a_fixed_500_and_the_row_stays() {
    // VEZHA-84, the write arm of the database path (the round-1 test of VEZHA-80 does the same
    // for block, unblock and delete): Keycloak was asked first, then the UPDATE is refused by a
    // constraint on THIS target only (in the test's own database; the admin's own sign-in writes
    // its own row and is not touched). The answer is the fixed 500 `0x00FF0002`, the row is not
    // promoted, and once the constraint is gone the retry promotes.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    sql(
        &built,
        "ALTER TABLE app_users ADD CONSTRAINT s2_refuse_promotion \
         CHECK (id <> '{outsider_user_id}' OR is_admin = FALSE) NOT VALID",
    )
    .await;
    let route = "/api/platform-admin/users/{outsider_user_id}/role";
    let body = Some(r#"{"isPlatformAdmin":true}"#);
    let failed = call(&built, Some(Who::Admin), "PUT", route, body).await;
    assert_eq!(
        (failed.status, code_of(&failed).as_deref()),
        (StatusCode::INTERNAL_SERVER_ERROR, Some("0x00FF0002")),
        "{}",
        failed.text()
    );
    assert!(failed.text().contains("failed to update user role"));
    assert!(
        !kc(&built).is_empty(),
        "Keycloak was asked before the write: {:?}",
        kc(&built)
    );
    let probe = "SELECT is_admin::text FROM app_users WHERE id = '{outsider_user_id}'";
    assert_eq!(scalar(&built, probe).await, "false", "row not promoted");
    sql(
        &built,
        "ALTER TABLE app_users DROP CONSTRAINT s2_refuse_promotion",
    )
    .await;
    let retry = call(&built, Some(Who::Admin), "PUT", route, body).await;
    assert_eq!(retry.status, StatusCode::OK, "{}", retry.text());
    assert_eq!(scalar(&built, probe).await, "true", "the retry promoted");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_open_tunnel_ends_at_the_next_tick_when_its_server_is_paused_or_loses_its_licence() {
    // VEZHA-146, debt "an OPEN session ends when its server is paused later". BERSERK fix batch
    // 2: it does. The watchdog's `session_tick` asks the caller's role gate, the caller's
    // standing AND the gate of the upgrade (`require_remote_session_allowed`, the same function),
    // so a server paused, or whose licence lapsed, after the open ends the tunnel at the next
    // tick (it was pinned as a documented gap before: the `Keep` below was the gap). A lookup
    // that FAILS keeps the session and is not an answer (the unanswered-tick limit decides).
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let state = &built.app.state;
    let fixture = built.fixture.as_ref().unwrap();
    let (owner, server) = (fixture.id("owner_user_id"), fixture.id("server_id"));
    let tunnel = SessionRecheck::RemoteControl {
        server_id: server,
        auth: AuthContext {
            user_id: owner,
            is_admin: false,
        },
    };
    assert_eq!(
        session_tick(state, owner, &tunnel).await,
        SessionVerdict::Keep,
        "premise: an open tunnel on a licensed, unpaused server"
    );
    assert!(require_remote_session_allowed(state, server).await.is_ok());

    sql(
        &built,
        "UPDATE servers SET platform_paused = TRUE WHERE id = '{server_id}'",
    )
    .await;
    let refused = require_remote_session_allowed(state, server)
        .await
        .expect_err("a NEW session on the paused server is refused");
    assert_eq!(refused.code, 0x000B_000F);
    assert_eq!(
        session_tick(state, owner, &tunnel).await,
        SessionVerdict::End,
        "the tunnel that was open before the pause ends at the next tick"
    );
    // the historical-metrics stream never had the server gate (its route does not ask it at the
    // start): the same server, paused, does not cut it
    let history = SessionRecheck::AdminHistory {
        server_id: server,
        auth: AuthContext {
            user_id: owner,
            is_admin: false,
        },
    };
    assert_eq!(
        session_tick(state, owner, &history).await,
        SessionVerdict::Keep,
        "a history stream is not ended by the server's pause (it never asked that gate)"
    );
    // the server is running again: the same tunnel is kept (the End above was the pause's)
    sql(
        &built,
        "UPDATE servers SET platform_paused = FALSE WHERE id = '{server_id}'",
    )
    .await;
    assert_eq!(
        session_tick(state, owner, &tunnel).await,
        SessionVerdict::Keep,
        "an unpaused, licensed server keeps its tunnel"
    );
    sql(
        &built,
        "UPDATE server_license_assignments SET deactivated_at = CURRENT_DATE \
         WHERE server_id = '{server_id}'",
    )
    .await;
    assert_eq!(
        session_tick(state, owner, &tunnel).await,
        SessionVerdict::End,
        "a licence that lapsed ends it too"
    );
    sql(
        &built,
        "UPDATE server_license_assignments SET deactivated_at = NULL \
         WHERE server_id = '{server_id}'",
    )
    .await;
    assert_eq!(
        session_tick(state, owner, &tunnel).await,
        SessionVerdict::Keep,
        "premise restored"
    );
    // a lookup that fails is not an answer: the tick keeps the session and says it was unanswered
    sql(
        &built,
        "ALTER TABLE server_license_assignments RENAME TO s2_unreadable_assignments",
    )
    .await;
    let outcome =
        session_tick_outcome_within(state, owner, &tunnel, std::time::Duration::from_secs(10))
            .await;
    assert_eq!(outcome.verdict, SessionVerdict::Keep);
    assert!(
        !outcome.answered,
        "a failed licence lookup is an unanswered tick, never an End"
    );
    sql(
        &built,
        "ALTER TABLE s2_unreadable_assignments RENAME TO server_license_assignments",
    )
    .await;
    // what DOES end it is the caller's standing (VEZHA-91): the control of the premise
    sql(
        &built,
        "UPDATE app_users SET platform_paused = TRUE WHERE id = '{owner_user_id}'",
    )
    .await;
    assert_eq!(
        session_tick(state, owner, &tunnel).await,
        SessionVerdict::End
    );
}
