//! BERSERK RUN 1, stage 2, group 2, round 2 (VEZHA-81): the streaming and WebSocket routes of a
//! deleted owner's cluster, tested at the ROUTE (the served router, a new socket / stream), not at
//! the level of the helpers. A member's NEW terminal, VNC, docker-exec socket and live / history
//! SSE stream are refused like an outsider's once the owner is deleted, a platform admin still
//! gets them, and clearing the mark brings them back. Every test fails when the behaviour it names
//! is removed (planted failures in TESTING.md, "round 2" under VEZHA-81).

use axum::http::StatusCode;

use super::*;

/// The status of a socket handshake as `who` (101 as `None` when it opened).
async fn socket_status(built: &Built, who: Who, template: &str) -> Option<StatusCode> {
    let addr = built.socket().await.addr();
    match ws_connect(addr, &resolve(built, template), &auth(built, who)).await {
        WsOutcome::Open(..) => None,
        WsOutcome::Refused(response) => Some(response.status),
    }
}

/// The status of an SSE open as `who`.
async fn stream_status(built: &Built, who: Who, template: &str) -> StatusCode {
    let addr = built.socket().await.addr();
    sse_open(addr, &resolve(built, template), &auth(built, who))
        .await
        .head
        .status
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_deleted_owners_cluster_refuses_new_sockets_and_streams_of_its_members_like_an_outsiders()
{
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let sockets = [TERMINAL, VNC, CONTAINER_EXEC];
    // (route, the members that open it: the history stream needs the Admin gate)
    let streams: [(&str, &[Who], StatusCode); 2] = [
        (
            LIVE,
            &[Who::Viewer, Who::Manager, Who::ClusterAdmin],
            StatusCode::OK,
        ),
        // no metrics database in this world: the route answers 500 once the gate lets the caller in
        (
            HISTORY,
            &[Who::ClusterAdmin],
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    ];
    // the control: the cluster Admin opens the three sockets and the Viewer the two streams
    for path in sockets {
        assert_eq!(
            socket_status(&built, Who::ClusterAdmin, path).await,
            None,
            "{path}: the cluster Admin opens it while the owner is active"
        );
    }
    for (path, members, open) in streams {
        for who in members {
            assert_eq!(
                stream_status(&built, *who, path).await,
                open,
                "{path}: {who:?} opens it while the owner is active"
            );
        }
    }
    run_sql(
        &built,
        "delete the owner",
        &format!(
            "UPDATE app_users SET deleted_at = NOW() WHERE id = '{}'",
            built.fixture.as_ref().unwrap().id("owner_user_id")
        ),
    )
    .await;
    for path in sockets {
        let stranger = socket_status(&built, Who::Outsider, path).await;
        assert!(stranger.is_some(), "{path}: an outsider is refused");
        for who in [Who::ClusterAdmin, Who::Owner] {
            // the owner himself is deleted: his own token is refused at sign-in (the account
            // check), a cluster Admin member by the cluster gate; neither opens a socket
            let answer = socket_status(&built, who, path).await;
            assert!(
                answer.is_some(),
                "{path}: {who:?} must not open a socket of a deleted owner's cluster"
            );
        }
        assert_eq!(
            socket_status(&built, Who::ClusterAdmin, path).await,
            stranger,
            "{path}: the cluster Admin's refusal is the outsider's"
        );
    }
    for (path, members, open) in streams {
        let stranger = stream_status(&built, Who::Outsider, path).await;
        assert_ne!(stranger, open, "{path}: an outsider is refused");
        for who in members {
            assert_eq!(
                stream_status(&built, *who, path).await,
                stranger,
                "{path}: {who:?} reads as the outsider's"
            );
        }
        assert_eq!(
            stream_status(&built, Who::Admin, path).await,
            open,
            "{path}: a platform admin is not refused"
        );
    }
    // restored: the members get them again
    run_sql(
        &built,
        "restore the owner",
        &format!(
            "UPDATE app_users SET deleted_at = NULL WHERE id = '{}'",
            built.fixture.as_ref().unwrap().id("owner_user_id")
        ),
    )
    .await;
    assert_eq!(
        socket_status(&built, Who::ClusterAdmin, TERMINAL).await,
        None,
        "restored: the terminal opens"
    );
    assert_eq!(
        stream_status(&built, Who::Viewer, LIVE).await,
        StatusCode::OK,
        "restored: the stream opens"
    );
}
