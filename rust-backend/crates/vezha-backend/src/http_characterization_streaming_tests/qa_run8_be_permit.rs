//! Run 8 QA of the VEZHA-22 fix batch (database tier): every streaming route that takes a
//! `STREAM_MAX_PER_USER` permit takes it for the VERIFIED USER of the request (not for any other
//! key) and gives it back when the client leaves.
//!
//! The dev's tests pin `AbuseLimits::acquire_stream` and `hold_permit` in isolation; nothing ran a
//! route. A route that took the permit under another key, or took none, left the cap unenforced for
//! that route and every plain test green (QA mutants M36 to M41 of run 8).

use super::*;

/// The permits the app holds now, as `(users holding, streams held by `who`)`.
fn held(built: &Built, who: Who) -> (usize, u32) {
    let user = uuid::Uuid::parse_str(&token_spec(who, built.fixture.as_ref()).sub)
        .expect("the subject of a fixture token is the user id");
    let counts = built.app.state.abuse.stream_counts();
    (counts.users_holding(), counts.held_by(user))
}

/// Waits (bounded) until no permit is held any more: the client left, the server saw it.
async fn nothing_held(built: &Built, what: &str) {
    let until = Instant::now() + Duration::from_secs(30);
    while built.app.state.abuse.stream_counts().users_holding()
        + built.app.state.abuse.dashboard_counts().users_holding()
        != 0
    {
        assert!(
            Instant::now() < until,
            "{what}: the permit was not released within 30 s of the client leaving"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_open_stream_holds_one_permit_of_its_own_user_and_releases_it_when_the_client_leaves()
{
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    assert_eq!(
        held(&built, Who::Owner),
        (0, 0),
        "nothing is held at the start"
    );

    // the live-telemetry SSE stream (any member: a Viewer)
    let sse = open_sse(&built, Who::Viewer, LIVE).await;
    assert_eq!(held(&built, Who::Viewer), (1, 1), "live-telemetry");
    drop(sse);
    nothing_held(&built, "live-telemetry").await;

    // the three tunnels (cluster Owner) and the dashboard (platform admin)
    let (terminal, _) = open_tunnel(&built, Who::Owner, TERMINAL, 8).await;
    assert_eq!(held(&built, Who::Owner), (1, 1), "terminal");
    drop(terminal);
    nothing_held(&built, "terminal").await;

    let (vnc, _) = open_tunnel(&built, Who::Owner, VNC, 3).await;
    assert_eq!(held(&built, Who::Owner), (1, 1), "vnc");
    drop(vnc);
    nothing_held(&built, "vnc").await;

    let (exec, _) = open_tunnel(&built, Who::Owner, CONTAINER_EXEC, 16).await;
    assert_eq!(held(&built, Who::Owner), (1, 1), "docker exec");
    drop(exec);
    nothing_held(&built, "docker exec").await;

    let addr = built.socket().await.addr();
    let WsOutcome::Open(dashboard, _) = ws_connect(
        addr,
        "/api/platform-admin/dashboard",
        &auth(&built, Who::Admin),
    )
    .await
    else {
        panic!("the dashboard handshake was refused");
    };
    // (VEZHA-22 fix batch 2: the dashboard has its OWN counter; the five other streams none)
    let admin = uuid::Uuid::parse_str(&token_spec(Who::Admin, built.fixture.as_ref()).sub).unwrap();
    let dashboards = built.app.state.abuse.dashboard_counts();
    assert_eq!(
        (dashboards.users_holding(), dashboards.held_by(admin)),
        (1, 1),
        "dashboard"
    );
    assert_eq!(
        held(&built, Who::Admin),
        (0, 0),
        "the dashboard takes no slot of the other streams"
    );
    drop(dashboard);
    nothing_held(&built, "dashboard").await;

    // two streams of one user count twice, one of another user counts for that user only
    let first = open_sse(&built, Who::Viewer, LIVE).await;
    let second = open_sse(&built, Who::Viewer, LIVE).await;
    assert_eq!(held(&built, Who::Viewer), (1, 2), "two streams of one user");
    let (terminal, _) = open_tunnel(&built, Who::Owner, TERMINAL, 8).await;
    assert_eq!(held(&built, Who::Owner), (2, 1), "another user");
    assert_eq!(
        held(&built, Who::Viewer),
        (2, 2),
        "the first user is unchanged"
    );
    drop((first, second, terminal));
    nothing_held(&built, "all of them").await;
}
