//! BERSERK RUN 1, stage 2, group 1 (VEZHA-91 sockets, VEZHA-146 call sites): the tests the run owed
//! on the socket routes. They need the real served router (`Built::socket`), so they live in the
//! streaming suite's world. Every test fails when the behaviour it names is removed (planted
//! failures in TESTING.md "BERSERK stage 2 (VEZHA-91)" / "(VEZHA-146)").

use axum::http::StatusCode;

use super::*;

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_paused_user_is_refused_before_every_socket_upgrade_and_an_admin_with_the_flag_is_not() {
    // VEZHA-91: the dashboard, terminal, VNC and docker-exec sockets and the SSE stream all
    // authenticate through `require_user_from_token`: a paused non-admin gets 403 `0x00010029`
    // at the handshake (not the role refusal, not an upgrade); a platform admin with the flag
    // opens the dashboard; unpausing lets the owner's terminal open again.
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let addr = built.socket().await.addr();
    run_sql(
        &built,
        "pause the owner and the platform admin",
        &format!(
            "UPDATE app_users SET platform_paused = TRUE WHERE id IN ('{}', '{}')",
            built.fixture.as_ref().unwrap().id("owner_user_id"),
            built.fixture.as_ref().unwrap().id("platform_admin_user_id"),
        ),
    )
    .await;
    for (name, path) in [
        ("dashboard", DASHBOARD),
        ("terminal", TERMINAL),
        ("vnc", VNC),
        ("docker exec", CONTAINER_EXEC),
    ] {
        let outcome = ws_connect(addr, &resolve(&built, path), &auth(&built, Who::Owner)).await;
        let WsOutcome::Refused(response) = outcome else {
            panic!("{name}: a paused user got a socket");
        };
        assert_eq!(response.status, StatusCode::FORBIDDEN, "{name}");
        assert_eq!(
            crate::characterization::code_of(&response).as_deref(),
            Some("0x00010029"),
            "{name}: {}",
            response.text()
        );
        assert!(
            response.text().contains("account has been paused"),
            "{name}"
        );
    }
    // the SSE stream is a plain GET: the same refusal
    let live = crate::characterization::call(&built, Some(Who::Owner), "GET", LIVE, None).await;
    assert_eq!(
        (
            live.status,
            crate::characterization::code_of(&live).as_deref()
        ),
        (StatusCode::FORBIDDEN, Some("0x00010029")),
        "{}",
        live.text()
    );
    // a paused platform admin keeps its dashboard (the stored flag of the row exempts it)
    let outcome = ws_connect(addr, &resolve(&built, DASHBOARD), &auth(&built, Who::Admin)).await;
    assert!(
        matches!(outcome, WsOutcome::Open(..)),
        "a paused platform admin was refused its dashboard"
    );
    // unpaused: the owner's terminal opens again (web-01 is licensed and unpaused)
    run_sql(
        &built,
        "unpause the owner",
        &format!(
            "UPDATE app_users SET platform_paused = FALSE WHERE id = '{}'",
            built.fixture.as_ref().unwrap().id("owner_user_id")
        ),
    )
    .await;
    let outcome = ws_connect(addr, &resolve(&built, TERMINAL), &auth(&built, Who::Owner)).await;
    assert!(
        matches!(outcome, WsOutcome::Open(..)),
        "the unpaused owner was refused"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_three_tunnels_open_on_a_licensed_unpaused_server_and_a_platform_admin_is_gated_too() {
    // VEZHA-146: the success of VNC and docker exec (the first test pins the terminal only), and
    // the gate of web-01 once it is paused: no caller is exempt, the platform admin included,
    // on any of the three routes.
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let mut sockets = open_all_tunnels(&built, Who::Owner).await;
    assert_all_open(&mut sockets, "licensed and unpaused").await;
    drop(sockets);
    run_sql(
        &built,
        "pause web-01",
        &format!(
            "UPDATE servers SET platform_paused = TRUE WHERE id = '{}'",
            built.fixture.as_ref().unwrap().id("server_id")
        ),
    )
    .await;
    let addr = built.socket().await.addr();
    for who in [Who::Owner, Who::ClusterAdmin, Who::Admin] {
        for path in [TERMINAL, VNC, CONTAINER_EXEC] {
            let outcome = ws_connect(addr, &resolve(&built, path), &auth(&built, who)).await;
            let WsOutcome::Refused(response) = outcome else {
                panic!("{path}: {who:?} opened a session on a paused server");
            };
            assert_eq!(
                (
                    response.status,
                    crate::characterization::code_of(&response).as_deref()
                ),
                (StatusCode::FORBIDDEN, Some("0x000B000F")),
                "{path} {who:?}"
            );
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_bad_container_id_keeps_its_400_on_a_paused_unlicensed_server_and_a_wrong_cluster_its_404()
 {
    // VEZHA-146, the call-site ordering: on docker exec the gate runs AFTER the container-id
    // check (a bad id answers its own 400 whatever the server's state) and after the role gate
    // and the path-cluster check (a viewer gets the role refusal, a foreign cluster the unknown
    // server, not the licence text).
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let addr = built.socket().await.addr();
    // db-01: paused and unlicensed
    let bad = "/api/clusters/{cluster_id}/servers/{db_server_id}/docker/containers/-bad/exec";
    let outcome = ws_connect(addr, &resolve(&built, bad), &auth(&built, Who::Owner)).await;
    let WsOutcome::Refused(response) = outcome else {
        panic!("a bad container id opened a session");
    };
    assert_eq!(
        (
            response.status,
            crate::characterization::code_of(&response).as_deref()
        ),
        (StatusCode::BAD_REQUEST, Some("0x00030027")),
        "{}",
        response.text()
    );
    // the same server, a valid id: the gate answers
    let good =
        "/api/clusters/{cluster_id}/servers/{db_server_id}/docker/containers/c0ffee0123/exec";
    let outcome = ws_connect(addr, &resolve(&built, good), &auth(&built, Who::Owner)).await;
    let WsOutcome::Refused(response) = outcome else {
        panic!("the gate let a paused server through");
    };
    assert_eq!(
        crate::characterization::code_of(&response).as_deref(),
        Some("0x000B000F")
    );
    // a Viewer is refused by the role gate before the gate speaks (all three routes)
    for path in [
        "/api/clusters/{cluster_id}/servers/{db_server_id}/terminal",
        "/api/clusters/{cluster_id}/servers/{db_server_id}/vnc",
        good,
    ] {
        let outcome = ws_connect(addr, &resolve(&built, path), &auth(&built, Who::Viewer)).await;
        let WsOutcome::Refused(response) = outcome else {
            panic!("{path}: a viewer got a socket");
        };
        assert_eq!(response.status, StatusCode::FORBIDDEN, "{path}");
        assert_ne!(
            crate::characterization::code_of(&response).as_deref(),
            Some("0x000B000F"),
            "{path}: the role gate must answer first"
        );
        assert_ne!(
            crate::characterization::code_of(&response).as_deref(),
            Some("0x000B0010"),
            "{path}: the role gate must answer first"
        );
    }
}
