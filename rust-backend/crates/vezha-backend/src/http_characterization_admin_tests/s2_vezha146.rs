//! BERSERK RUN 1, stage 2 (VEZHA-146): the tests the run owed for the remote-session gate
//! `require_remote_session_allowed` (403 `0x000B000F` paused, 403 `0x000B0010` no licence, 503
//! `0x000B0011` when it cannot tell).
//!
//! Owed (debt comment of the ticket): a unit test of the gate, the in-memory paused branch, the
//! 503 paths (fault injection), the call-site ordering and the success on VNC / exec (the latter
//! two are in the streaming suite's `berserk_s2_g1`). The gate is called directly here: the
//! decision is the function's, the routes only call it. Every test fails when the behaviour it
//! names is removed (planted failures in TESTING.md "BERSERK stage 2 (VEZHA-146)").

use axum::http::StatusCode;
use uuid::Uuid;

use super::s2_vezha91::sql;
use super::{Env, SUITE, TestDirs, assert_clean_environment, build_database_app};
use crate::http_harness::TestApp;
use crate::{ERR_REMOTE_SESSION_GATE_UNAVAILABLE, require_remote_session_allowed};

const PAUSED_TEXT: &str = "Remote-control sessions are not available on a paused server";
const UNLICENSED_TEXT: &str =
    "An active license is required for remote-control sessions on this server";

fn verdict(result: Result<(), crate::ApiError>) -> Result<(), (StatusCode, u64, String)> {
    result.map_err(|e| (e.status, e.code, e.message))
}

#[test]
fn the_unavailable_code_is_the_documented_one() {
    assert_eq!(ERR_REMOTE_SESSION_GATE_UNAVAILABLE, 0x000B_0011);
}

#[tokio::test]
async fn in_memory_a_paused_server_is_refused_an_unpaused_one_passes_and_an_unknown_one_is_404() {
    // VEZHA-146, no business database: the licence is not enforced (as `require_total_license`),
    // the in-memory paused flag still is.
    let app = TestApp::in_memory().await;
    let state = &app.state;
    let (paused, open) = (Uuid::new_v4(), Uuid::new_v4());
    {
        let mut store = state.store.write().await;
        for (id, platform_paused) in [(paused, true), (open, false)] {
            store.servers.insert(
                id,
                crate::Server {
                    id,
                    cluster_id: Uuid::new_v4(),
                    name: "s".into(),
                    hostname: None,
                    os: None,
                    pinned_ip: None,
                    platform_paused,
                    ingest_mode: "Active".into(),
                    alias: None,
                    ip_stick_mode: false,
                    created_at: crate::datetime::now(),
                    agent_version: None,
                    arch: None,
                    last_ip: None,
                    last_seen_at: None,
                    has_gui: None,
                },
            );
        }
    }
    assert_eq!(
        verdict(require_remote_session_allowed(state, paused).await),
        Err((StatusCode::FORBIDDEN, 0x000B_000F, PAUSED_TEXT.into()))
    );
    assert_eq!(
        verdict(require_remote_session_allowed(state, open).await),
        Ok(())
    );
    assert_eq!(
        verdict(require_remote_session_allowed(state, Uuid::new_v4()).await),
        Err((
            StatusCode::NOT_FOUND,
            0x0003_0025,
            "Server not found".into()
        ))
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_gate_decides_paused_first_then_licence_and_an_unknown_server_is_404() {
    // VEZHA-146: db-01 is paused and holds no licence; web-01 is unpaused and licensed.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let state = &built.app.state;
    let fixture = built.fixture.as_ref().unwrap();
    let (web, db) = (fixture.id("server_id"), fixture.id("db_server_id"));
    let paused = Err((StatusCode::FORBIDDEN, 0x000B_000F, PAUSED_TEXT.to_string()));
    let unlicensed = Err((
        StatusCode::FORBIDDEN,
        0x000B_0010,
        UNLICENSED_TEXT.to_string(),
    ));

    assert_eq!(
        verdict(require_remote_session_allowed(state, web).await),
        Ok(())
    );
    // paused AND unlicensed: the paused refusal is the one answered
    assert_eq!(
        verdict(require_remote_session_allowed(state, db).await),
        paused
    );
    sql(
        &built,
        "UPDATE servers SET platform_paused = FALSE WHERE id = '{db_server_id}'",
    )
    .await;
    assert_eq!(
        verdict(require_remote_session_allowed(state, db).await),
        unlicensed
    );
    // licensed: passes
    sql(
        &built,
        "INSERT INTO server_license_assignments (id, server_id, license_id, activates_at) \
         VALUES (gen_random_uuid(), '{db_server_id}', '{spare_license_id}', DATE '2020-01-01')",
    )
    .await;
    assert_eq!(
        verdict(require_remote_session_allowed(state, db).await),
        Ok(())
    );
    // licensed but paused: paused
    sql(
        &built,
        "UPDATE servers SET platform_paused = TRUE WHERE id = '{db_server_id}'",
    )
    .await;
    assert_eq!(
        verdict(require_remote_session_allowed(state, db).await),
        paused
    );
    // a licence that has ended is no licence in force
    sql(
        &built,
        "UPDATE servers SET platform_paused = FALSE WHERE id = '{db_server_id}'; \
         UPDATE licenses SET end_date = DATE '2020-06-01' WHERE id = '{spare_license_id}'",
    )
    .await;
    assert_eq!(
        verdict(require_remote_session_allowed(state, db).await),
        unlicensed
    );
    // a server the table does not hold
    assert_eq!(
        verdict(require_remote_session_allowed(state, Uuid::new_v4()).await),
        Err((
            StatusCode::NOT_FOUND,
            0x0003_0024,
            "Server not found".into()
        ))
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_gate_that_cannot_read_the_flag_or_the_licence_answers_503_and_never_passes() {
    // VEZHA-146, fault injection in this test's own database: the paused lookup and the licence
    // lookup each fail (a missing column / table); both answer the fixed 503, for a server that
    // would otherwise pass, and the text names no cause.
    assert_clean_environment();
    crate::enrolment_otp_tests::capture_warnings();
    let unavailable = |_: ()| {
        Err((
            StatusCode::SERVICE_UNAVAILABLE,
            0x000B_0011,
            "remote-control availability temporarily unavailable".to_string(),
        ))
    };
    let web = |built: &super::Built| built.fixture.as_ref().unwrap().id("server_id");

    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    assert_eq!(
        verdict(require_remote_session_allowed(&built.app.state, web(&built)).await),
        Ok(())
    );
    sql(
        &built,
        "ALTER TABLE server_license_assignments RENAME TO server_license_assignments_gone",
    )
    .await;
    assert_eq!(
        verdict(require_remote_session_allowed(&built.app.state, web(&built)).await),
        unavailable(()),
        "the licence lookup failed"
    );

    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    sql(
        &built,
        "ALTER TABLE servers RENAME COLUMN platform_paused TO platform_paused_gone",
    )
    .await;
    assert_eq!(
        verdict(require_remote_session_allowed(&built.app.state, web(&built)).await),
        unavailable(()),
        "the paused lookup failed"
    );
}
