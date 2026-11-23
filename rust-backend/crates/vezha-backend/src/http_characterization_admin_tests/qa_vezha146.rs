//! BERSERK QA 1 (VEZHA-146, independent): the remote-session gate and the watchdog's recheck of it,
//! on the cases the developers' tick test does not name.
//!
//! * a licence whose END DATE passes while the tunnel is open (not a deactivated assignment: the
//!   date the resolver judges on), a licence that is paused, cancelled or deleted;
//! * a platform admin's tunnel is gated by the tick like anybody's (no exemption at the upgrade,
//!   none at the tick);
//! * a grant holder (an Owner-equivalent with no member row) is refused on a paused server at the
//!   upgrade, and its open tunnel ends at the tick;
//! * a server that is deleted while a tunnel is open ends it (a missing server is a refusal, not
//!   a "keep");
//! * the refusals of the gate carry the fixed texts only.

use axum::http::StatusCode;

use super::s2_vezha91::sql;
use super::{Env, SUITE, TestDirs, assert_clean_environment, build_database_app, scalar};
use crate::{
    AuthContext, SessionRecheck, SessionVerdict, require_remote_session_allowed, session_tick,
};

fn tunnel(server: uuid::Uuid, user: uuid::Uuid, is_admin: bool) -> SessionRecheck {
    SessionRecheck::RemoteControl {
        server_id: server,
        auth: AuthContext {
            user_id: user,
            is_admin,
        },
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_licence_that_ends_paused_cancelled_or_deleted_while_the_tunnel_is_open_ends_it() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let state = &built.app.state;
    let fixture = built.fixture.as_ref().unwrap();
    let (owner, server) = (fixture.id("owner_user_id"), fixture.id("server_id"));
    let open = tunnel(server, owner, false);
    assert_eq!(
        session_tick(state, owner, &open).await,
        SessionVerdict::Keep,
        "premise"
    );
    for (what, set, restore) in [
        (
            "its end date passed yesterday",
            "start_date = CURRENT_DATE - 30, end_date = CURRENT_DATE - 1",
            "start_date = CURRENT_DATE - 30, end_date = CURRENT_DATE + 30",
        ),
        (
            "it was paused",
            "paused_at = NOW(), pause_reason = 'qa'",
            "paused_at = NULL, pause_reason = NULL",
        ),
        (
            "it was cancelled",
            "is_active = FALSE, cancelled_at = NOW()",
            "is_active = TRUE, cancelled_at = NULL",
        ),
        ("it was deleted", "deleted_at = NOW()", "deleted_at = NULL"),
    ] {
        sql(
            &built,
            &format!("UPDATE licenses SET {set} WHERE id = '{{license_id}}'"),
        )
        .await;
        assert_eq!(
            session_tick(state, owner, &open).await,
            SessionVerdict::End,
            "{what}: the tunnel must end at the next tick"
        );
        assert!(
            require_remote_session_allowed(state, server).await.is_err(),
            "{what}: and a new one is refused"
        );
        sql(
            &built,
            &format!("UPDATE licenses SET {restore} WHERE id = '{{license_id}}'"),
        )
        .await;
        assert_eq!(
            session_tick(state, owner, &open).await,
            SessionVerdict::Keep,
            "{what}: restored, the tunnel is kept again (the End was the licence's)"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_tick_gates_a_platform_admins_tunnel_and_a_grant_holders_like_anybodys() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let state = &built.app.state;
    let fixture = built.fixture.as_ref().unwrap();
    let (admin, outsider, server, cluster) = (
        fixture.id("platform_admin_user_id"),
        fixture.id("outsider_user_id"),
        fixture.id("server_id"),
        fixture.id("cluster_id"),
    );
    // the legacy grant table: the outsider holds a grant (an Owner-equivalent, no member row)
    sql(
        &built,
        &format!(
            "CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL); \
             INSERT INTO cluster_access_grants (cluster_id, user_id) VALUES ('{cluster}', '{outsider}')"
        ),
    )
    .await;
    let as_admin = tunnel(server, admin, true);
    let as_grant = tunnel(server, outsider, false);
    assert_eq!(
        session_tick(state, admin, &as_admin).await,
        SessionVerdict::Keep,
        "premise: a platform admin's tunnel on a licensed, unpaused server"
    );
    assert_eq!(
        session_tick(state, outsider, &as_grant).await,
        SessionVerdict::Keep,
        "premise: a grant holder's tunnel on a licensed, unpaused server"
    );
    sql(
        &built,
        "UPDATE servers SET platform_paused = TRUE WHERE id = '{server_id}'",
    )
    .await;
    assert_eq!(
        session_tick(state, admin, &as_admin).await,
        SessionVerdict::End,
        "a platform admin's tunnel ends when its server is paused"
    );
    assert_eq!(
        session_tick(state, outsider, &as_grant).await,
        SessionVerdict::End,
        "a grant holder's tunnel ends when its server is paused"
    );
    let refused = require_remote_session_allowed(state, server)
        .await
        .expect_err("a new session on the paused server");
    assert_eq!(refused.code, 0x000B_000F);
    sql(
        &built,
        "UPDATE servers SET platform_paused = FALSE WHERE id = '{server_id}'",
    )
    .await;
    // the licence goes instead
    sql(
        &built,
        "UPDATE licenses SET deleted_at = NOW() WHERE id = '{license_id}'",
    )
    .await;
    assert_eq!(
        session_tick(state, admin, &as_admin).await,
        SessionVerdict::End,
        "a platform admin's tunnel ends when the licence is gone"
    );
    assert_eq!(
        session_tick(state, outsider, &as_grant).await,
        SessionVerdict::End,
        "a grant holder's tunnel ends when the licence is gone"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_deleted_while_the_tunnel_is_open_ends_it_and_the_gate_says_not_found() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let state = &built.app.state;
    let fixture = built.fixture.as_ref().unwrap();
    let (owner, server) = (fixture.id("owner_user_id"), fixture.id("server_id"));
    let open = tunnel(server, owner, false);
    assert_eq!(
        session_tick(state, owner, &open).await,
        SessionVerdict::Keep
    );
    // the rows that reference the server go first (the test database enforces the keys)
    sql(
        &built,
        "DELETE FROM server_license_assignments WHERE server_id = '{server_id}'",
    )
    .await;
    sql(&built, "DELETE FROM servers WHERE id = '{server_id}'").await;
    assert_eq!(
        scalar(
            &built,
            "SELECT COUNT(*)::text FROM servers WHERE id = '{server_id}'"
        )
        .await,
        "0",
        "premise"
    );
    assert_eq!(
        session_tick(state, owner, &open).await,
        SessionVerdict::End,
        "a missing server is a refusal, not a keep"
    );
    let gone = require_remote_session_allowed(state, server)
        .await
        .expect_err("no server");
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    assert!(
        !gone.message.contains(&server.to_string()),
        "the 404 names the server: {}",
        gone.message
    );
}
