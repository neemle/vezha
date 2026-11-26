//! VEZHA-33 wave A, slice D2, independent QA (plain tier): the remote-session gate fails CLOSED on
//! every route that relies on it when there is no business database. The three upgrade routes that
//! call `require_remote_session_allowed` (terminal, VNC, container exec) are driven over a real
//! socket with a server that exists only in the in-memory store and a caller who owns its cluster, so
//! the request passes the path, role and origin checks and reaches the gate: the answer must be the
//! pool's 503 (`0x00090001`), never a 101 (an open session) and never a 404 that hides the gate.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use uuid::Uuid;

use crate::http_harness::{TestApp, next_client_ip};
use crate::oidc_stub::TokenSpec;
use crate::socket_harness::{SocketServer, within};

async fn handshake(addr: std::net::SocketAddr, path: &str, token: &str) -> String {
    let mut stream = within(
        "the connect",
        Duration::from_secs(10),
        TcpStream::connect(addr),
    )
    .await
    .expect("connect");
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Authorization: Bearer {token}\r\nX-Forwarded-For: {}\r\n\r\n",
        next_client_ip()
    );
    stream
        .write_all(request.as_bytes())
        .await
        .expect("send the handshake");
    let mut raw = Vec::new();
    within("the answer", Duration::from_secs(10), async {
        let mut chunk = [0u8; 4096];
        loop {
            let n = stream.read(&mut chunk).await.expect("read");
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&chunk[..n]);
            if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                // the body follows the head: read until the JSON object closes
                if raw[at + 4..].contains(&b'}') {
                    break;
                }
            }
        }
    })
    .await;
    String::from_utf8_lossy(&raw).into_owned()
}

#[tokio::test]
async fn without_a_business_database_every_route_of_the_remote_gate_answers_the_pools_503() {
    let app = TestApp::in_memory().await;
    assert!(app.state.business_db.is_none());
    let token = app.stub.mint(&TokenSpec::user("owner@gate.test").admin());
    let cluster = crate::cluster_fixture::seed_memory_cluster(&app, &token, "gate").await;
    let cluster_id: Uuid = cluster.parse().unwrap();
    let server = Uuid::new_v4();
    app.state.store.write().await.servers.insert(
        server,
        crate::cluster_fixture::in_memory_server(server, cluster_id),
    );
    let socket = SocketServer::start(app.router.clone()).await;
    for route in ["terminal", "vnc", "docker/containers/abc123/exec"] {
        let path = format!("/api/clusters/{cluster}/servers/{server}/{route}");
        let answer = handshake(socket.addr(), &path, &token).await;
        assert!(
            answer.starts_with("HTTP/1.1 503"),
            "{route}: the gate fails closed, not open (101) and not 404: {answer}"
        );
        assert!(
            answer.contains("0x00090001"),
            "{route}: the pool's code: {answer}"
        );
        assert!(
            !answer.contains("101 Switching"),
            "{route}: no session was opened"
        );
    }
}

/// The platform-admin server writes of D2 (block, unblock, ip-stick mode, clear metrics) have no
/// in-memory answer any more: with no business database an authenticated platform admin gets the pool's
/// 503 on every one of them (and not a 204 that changed nothing). A non-admin still gets the 403 of the
/// role gate first.
#[tokio::test]
async fn without_a_business_database_the_admin_server_writes_answer_the_pools_503() {
    let app = TestApp::in_memory().await;
    let admin = app.stub.mint(&TokenSpec::user("admin@gate.test").admin());
    let plain = app.stub.mint(&TokenSpec::user("plain@gate.test"));
    let server = Uuid::new_v4();
    for (method, route, body) in [
        ("PUT", "block", None),
        ("PUT", "unblock", None),
        ("PUT", "ip-stick-mode", Some(r#"{"enabled":true}"#)),
    ] {
        let path = format!("/api/platform-admin/servers/{server}/{route}");
        let mut request = crate::http_harness::TestRequest::new(method, &path)
            .client_ip(&next_client_ip())
            .bearer(&admin);
        if let Some(body) = body {
            request = request.json_body(body);
        }
        let answer = app.fetch(request).await;
        assert_eq!(
            (
                answer.status.as_u16(),
                answer.json()["code"].as_str().map(str::to_string)
            ),
            (503, Some("0x00090001".to_string())),
            "{route}: {}",
            answer.text()
        );
        let mut request = crate::http_harness::TestRequest::new(method, &path)
            .client_ip(&next_client_ip())
            .bearer(&plain);
        if let Some(body) = body {
            request = request.json_body(body);
        }
        let refused = app.fetch(request).await;
        assert_eq!(refused.status.as_u16(), 403, "{route}: {}", refused.text());
    }
}

/// Source pin (VEZHA-33 S1 step (f), kept by D2): `delete_cluster` gives the pooled connection back
/// BEFORE it publishes the rule-cache announcement to NATS; a publish that waits must not hold a place of
/// the pool. (A planted failure that removed the `drop` survived the dev's suite and the whole tier.)
#[test]
fn delete_cluster_gives_the_connection_back_before_the_nats_publish() {
    let source = include_str!("../main.rs");
    let start = source
        .find("async fn delete_cluster(")
        .expect("the handler is in main.rs");
    let body = &source[start..];
    let body = &body[..body.find("\n}\n").expect("the end of the handler")];
    let dropped = body
        .find("drop(_pool_guard)")
        .expect("the guard is dropped");
    let published = body
        .find("announce_rules_changed")
        .expect("the announcement is published");
    assert!(
        dropped < published,
        "the connection goes back before the publish"
    );
}
