//! VEZHA-33 F2 QA: a side-by-side dump of the HTTP behaviour of the database mode. The one test
//! here writes, for a matrix of (caller, route), the status, the content type and the body (UUIDs
//! and timestamps replaced by their order of appearance) to the file named by `QA_F2_DUMP`, and
//! does nothing when the variable is unset. The same file compiles on main (f2b8813c, where it is
//! `qa_side_tests.rs`) and on the branch; the QA runs both trees and diffs the two dumps. It
//! uses only items both trees have (`crate::` paths, no `super::*`).

use crate::http_harness::{TestApp, TestRequest, next_client_ip};
use crate::oidc_stub::*;
use crate::pg_test_harness::TestDb;
use crate::socket_harness::{SocketServer, WsOutcome, sse_open, ws_connect};
use axum::http::StatusCode;
use std::collections::HashMap;
use std::time::Duration;
use uuid::Uuid;

/// Replaces every UUID and ISO timestamp of `text` by a placeholder numbered in order of first
/// appearance, so two runs with different random ids compare equal when the behaviour is equal.
fn normalise(text: &str, seen: &mut HashMap<String, usize>) -> String {
    let bytes: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    let is_hex = |c: char| c.is_ascii_hexdigit();
    while i < bytes.len() {
        // UUID 8-4-4-4-12
        if i + 36 <= bytes.len() {
            let slice: String = bytes[i..i + 36].iter().collect();
            let ok = slice.chars().enumerate().all(|(n, c)| match n {
                8 | 13 | 18 | 23 => c == '-',
                _ => is_hex(c),
            });
            if ok {
                let next = seen.len() + 1;
                let id = *seen.entry(slice.to_lowercase()).or_insert(next);
                out.push_str(&format!("<U{id}>"));
                i += 36;
                continue;
            }
        }
        // timestamp YYYY-MM-DDTHH:MM:SS(.fraction)(Z|+hh:mm)
        if i + 19 <= bytes.len() {
            let slice: String = bytes[i..i + 19].iter().collect();
            let ok = slice.chars().enumerate().all(|(n, c)| match n {
                4 | 7 => c == '-',
                10 => c == 'T' || c == ' ',
                13 | 16 => c == ':',
                _ => c.is_ascii_digit(),
            });
            if ok {
                i += 19;
                while i < bytes.len() && (bytes[i].is_ascii_digit() || ".Z+:-".contains(bytes[i])) {
                    i += 1;
                }
                out.push_str("<T>");
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_side_by_side_dump_of_the_database_mode() {
    let Ok(path) = std::env::var("QA_F2_DUMP") else {
        return;
    };
    let db = TestDb::create().await.expect("create the test database");
    let fixture = AuthFixture::seed(&db).await;
    let sql = crate::connect_postgres(db.url(), "qa-side").await.unwrap();
    let server = Uuid::new_v4();
    sql.execute(
        "INSERT INTO servers (id, cluster_id, name) VALUES ($1, $2, 'web-01')",
        &[&server, &fixture.cluster_id],
    )
    .await
    .unwrap();
    let app = TestApp::with_database(db).await;
    let cluster = fixture.cluster_id;
    let callers: Vec<(&str, Option<String>)> = vec![
        ("anonymous", None),
        (
            "platform_admin",
            Some(app.stub.mint(&fixture.platform_admin.token_spec().admin())),
        ),
        ("owner", Some(app.stub.mint(&fixture.owner.token_spec()))),
        (
            "cluster_admin",
            Some(app.stub.mint(&fixture.cluster_admin.token_spec())),
        ),
        (
            "manager",
            Some(app.stub.mint(&fixture.manager.token_spec())),
        ),
        ("viewer", Some(app.stub.mint(&fixture.viewer.token_spec()))),
        (
            "outsider",
            Some(app.stub.mint(&fixture.outsider.token_spec())),
        ),
        (
            "blocked",
            Some(app.stub.mint(&fixture.blocked.token_spec())),
        ),
    ];
    let unknown = Uuid::new_v4();
    let other_cluster = Uuid::new_v4();
    let base = format!("/api/clusters/{cluster}/servers/{server}");
    let mut routes: Vec<(String, String)> = vec![
        ("GET".into(), "/api/health".into()),
        ("GET".into(), "/healthz".into()),
        ("GET".into(), "/api/auth/me".into()),
        ("GET".into(), "/api/clusters".into()),
        ("GET".into(), format!("/api/clusters/{cluster}")),
        ("GET".into(), format!("/api/clusters/{cluster}/members")),
        ("GET".into(), format!("/api/clusters/{cluster}/my-role")),
        ("GET".into(), format!("/api/clusters/{cluster}/servers")),
        ("GET".into(), format!("/api/clusters/{cluster}/stats")),
        ("GET".into(), format!("/api/clusters/{cluster}/audit")),
        ("GET".into(), format!("/api/clusters/{cluster}/invitations")),
        ("GET".into(), format!("/api/clusters/{unknown}")),
        ("GET".into(), format!("/api/clusters/{unknown}/members")),
        ("GET".into(), base.clone()),
        ("GET".into(), format!("{base}/services")),
        ("GET".into(), format!("{base}/docker/containers")),
        ("GET".into(), format!("{base}/docker/containers/abc/logs")),
        ("POST".into(), format!("{base}/docker/containers/abc/exec")),
        (
            "POST".into(),
            format!("{base}/docker/containers/abc/restart"),
        ),
        ("POST".into(), format!("{base}/docker/images/prune")),
        ("GET".into(), format!("{base}/integrity/watches")),
        (
            "GET".into(),
            format!("{base}/web-stats/forensic-report/{unknown}"),
        ),
        ("GET".into(), format!("{base}/metrics-range")),
        ("GET".into(), format!("{base}/historical-metrics")),
        ("GET".into(), format!("{base}/live-telemetry")),
        ("PUT".into(), format!("{base}/pause")),
        (
            "GET".into(),
            format!("/api/clusters/{other_cluster}/servers/{server}/services"),
        ),
        (
            "GET".into(),
            format!("/api/clusters/{cluster}/servers/{unknown}/services"),
        ),
        (
            "GET".into(),
            format!("/api/clusters/{cluster}/servers/{unknown}/integrity/watches"),
        ),
        ("GET".into(), "/api/platform-admin/servers".into()),
        ("GET".into(), "/api/platform-admin/clusters".into()),
    ];
    routes.sort();
    let mut lines: Vec<String> = Vec::new();
    for (who, token) in &callers {
        for (method, route) in &routes {
            let mut seen: HashMap<String, usize> = HashMap::new();
            for (n, id) in [
                cluster,
                server,
                unknown,
                other_cluster,
                fixture.owner.id,
                fixture.manager.id,
                fixture.viewer.id,
                fixture.outsider.id,
                fixture.cluster_admin.id,
                fixture.platform_admin.id,
            ]
            .iter()
            .enumerate()
            {
                seen.insert(id.to_string(), n + 1);
            }
            let mut request = TestRequest::new(method, route).client_ip(&next_client_ip());
            if let Some(token) = token {
                request = request.bearer(token);
            }
            if method != "GET" {
                request = request.json_body("{}");
            }
            let Ok(response) =
                tokio::time::timeout(Duration::from_secs(3), app.fetch(request)).await
            else {
                lines.push(format!(
                    "{who} {method} {} -> TIMEOUT(3s)",
                    normalise(route, &mut seen)
                ));
                continue;
            };
            let ctype = response.header("content-type").unwrap_or("").to_string();
            let body = normalise(&response.text(), &mut seen);
            lines.push(format!(
                "{who} {method} {} -> {} [{ctype}] {body}",
                normalise(route, &mut seen),
                response.status.as_u16()
            ));
        }
    }
    // the sockets: handshake of the three remote-control routes for every caller, and the
    // dashboard socket
    let socket = SocketServer::start(app.router.clone()).await;
    for (who, token) in &callers {
        let Some(token) = token else { continue };
        for what in ["terminal", "vnc", "live-telemetry"] {
            let headers = vec![
                ("authorization".to_string(), format!("Bearer {token}")),
                ("x-forwarded-for".to_string(), next_client_ip()),
            ];
            let route = format!("{base}/{what}");
            let outcome = if what == "live-telemetry" {
                let mut stream = sse_open(socket.addr(), &route, &headers).await;
                let head = stream.head.status.as_u16();
                let first = stream.next_event(Duration::from_millis(1500)).await;
                let shape = first.map(|e| e.len()).unwrap_or(0);
                format!("sse head {head} first-event-lines>0 {}", shape > 0)
            } else {
                match ws_connect(socket.addr(), &route, &headers).await {
                    WsOutcome::Open(_, head) => format!("open {}", head.status.as_u16()),
                    WsOutcome::Refused(response) => {
                        let mut seen = HashMap::new();
                        format!(
                            "refused {} {}",
                            response.status.as_u16(),
                            normalise(&String::from_utf8_lossy(&response.body), &mut seen)
                        )
                    }
                }
            };
            lines.push(format!("{who} WS/SSE {what} -> {outcome}"));
        }
    }
    let _ = StatusCode::OK;
    std::fs::write(&path, lines.join("\n")).expect("write the dump");
}

/// The statements of a request, counted from the server log (`log_statement=all`) between two
/// marker statements: 20 sequential requests of each route by a Manager (after a warm-up).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_side_statement_count_marks() {
    if std::env::var("QA_F2_MARK").is_err() {
        return;
    }
    let db = TestDb::create().await.expect("create the test database");
    let fixture = AuthFixture::seed(&db).await;
    let sql = crate::connect_postgres(db.url(), "qa-mark").await.unwrap();
    let server = Uuid::new_v4();
    sql.execute(
        "INSERT INTO servers (id, cluster_id, name) VALUES ($1, $2, 'web-01')",
        &[&server, &fixture.cluster_id],
    )
    .await
    .unwrap();
    let app = TestApp::with_database(db).await;
    let cluster = fixture.cluster_id;
    let token = app.stub.mint(&fixture.manager.token_spec());
    let routes = [
        ("me", "/api/auth/me".to_string()),
        (
            "services",
            format!("/api/clusters/{cluster}/servers/{server}/services"),
        ),
        (
            "integrity",
            format!("/api/clusters/{cluster}/servers/{server}/integrity/watches"),
        ),
        ("members", format!("/api/clusters/{cluster}/members")),
        ("health", "/api/health".to_string()),
    ];
    for (_, route) in &routes {
        for _ in 0..3 {
            let _ = app
                .fetch(
                    TestRequest::new("GET", route)
                        .bearer(&token)
                        .client_ip(&next_client_ip()),
                )
                .await;
        }
    }
    for (name, route) in &routes {
        sql.simple_query(&format!("SELECT 'QA_MARK_START_{name}'"))
            .await
            .unwrap();
        for _ in 0..20 {
            let _ = app
                .fetch(
                    TestRequest::new("GET", route)
                        .bearer(&token)
                        .client_ip(&next_client_ip()),
                )
                .await;
        }
        sql.simple_query(&format!("SELECT 'QA_MARK_END_{name}'"))
            .await
            .unwrap();
    }
}
