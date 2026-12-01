//! VEZHA-35 PG2c-1: the WebSocket differential the PG2b QA handover demands BEFORE the membership helper moves (`has_cluster_membership_with`
//! and the server-to-cluster lookups). The PG2b differentials (`qa_pg2b_diff`, the golden) run every route over `Router::oneshot`; a
//! WebSocket upgrade, the live-telemetry stream and the re-check of an open session (`session_tick`, the watchdog) are not among them,
//! and they are the callers of the helper being moved (`verify_server_access_with`, `server_role_rank_with`, `has_cluster_membership_with`
//! under `LookupFailure::Deny` at the upgrade and `Surface` in the tick).
//!
//! Over the REAL router served on a loopback port, against a real Postgres, with a real WebSocket client, for 9 callers (anonymous,
//! platform admin, owner, cluster Admin, Manager, Viewer, outsider, blocked, deleted) in 15 situations (the fixture; a server nobody has;
//! the path of ANOTHER cluster with a real server; a cluster nobody has; a server moved to another cluster; a deleted server; the maker
//! deleted, blocked, replaced; the legacy `cluster_access_grants` table present (grant holders: an outsider, a Viewer) and empty; a
//! member removed; a member whose role text is odd):
//!
//! * the HANDSHAKE of the three tunnels (terminal, VNC, docker exec: the remote-control gate) and of the live-telemetry stream (the
//!   membership gate): the status and the error code and text of a refusal, or `101` and what the server did with the socket next (the
//!   frames and the close code: there is no agent in this world, so an opened session ends by the server's own close);
//! * the TICK of the session watchdog (`session_tick`: what the watchdog asks again every 60 s) for the four kinds of session, as
//!   `Keep` / `End`: the same gates under `Surface`, the account status first.
//!
//! It uses nothing of the repository's ports (only the router, the database and `session_tick`), so the SAME file compiles and runs on
//! the tree before the move (`7a5f20c2`) and on the tree under review; the committed `pg2c1_ws_matrix.txt` is the transcript recorded on
//! `7a5f20c2` (twice, `cmp` identical) and this test compares the run with it. `PG2C1_WS_MATRIX_OUT=<file>` writes the transcript
//! instead of comparing (how the file was made).

use std::fmt::Write as _;
use std::time::Duration;

use axum::http::StatusCode;
use uuid::Uuid;

use super::{Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app};
use crate::characterization::token_spec;
use crate::http::auth_support::AuthContext;
use crate::http::ws_session::{SessionRecheck, session_tick};
use crate::socket_harness::{WsEvent, WsOutcome, sse_open, ws_connect};

const MATRIX_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/http_characterization_alerts_tests/pg2c1_ws_matrix.txt"
);

const CALLERS: [(&str, Option<Who>, &str); 9] = [
    ("anonymous", None, ""),
    ("platform-admin", Some(Who::Admin), "platform_admin_user_id"),
    ("owner", Some(Who::Owner), "owner_user_id"),
    ("cluster-admin", Some(Who::ClusterAdmin), "admin_user_id"),
    ("manager", Some(Who::Manager), "manager_user_id"),
    ("viewer", Some(Who::Viewer), "user_id"),
    ("outsider", Some(Who::Outsider), "outsider_user_id"),
    ("blocked", Some(Who::Blocked), "blocked_user_id"),
    ("deleted", Some(Who::Deleted), "deleted_user_id"),
];

/// `(label, path template)`: `{c}` the cluster of the path, `{s}` the server.
const ROUTES: [(&str, &str); 4] = [
    ("terminal", "/api/clusters/{c}/servers/{s}/terminal"),
    ("vnc", "/api/clusters/{c}/servers/{s}/vnc"),
    (
        "exec",
        "/api/clusters/{c}/servers/{s}/docker/containers/abc/exec",
    ),
    (
        "live-telemetry",
        "/api/clusters/{c}/servers/{s}/live-telemetry",
    ),
];

fn id(built: &Built, key: &str) -> String {
    built
        .fixture
        .as_ref()
        .expect("a database app")
        .id(key)
        .to_string()
}

/// A situation: the rows it changes, the undo, and which cluster and server the paths name.
struct Situation {
    label: &'static str,
    /// SQL run before the requests (`{c}` the fixture cluster, `{s}` its server, `{o}` / `{v}` / `{m}` / `{x}` the maker, the Viewer,
    /// the Manager and the outsider, `{b}` the other cluster).
    set: &'static str,
    undo: &'static str,
    /// The cluster of the path: `c`, `b` (the other cluster), or `nobody`.
    path_cluster: &'static str,
    /// The server of the path: `s`, `unknown`.
    path_server: &'static str,
}

const SITUATIONS: [Situation; 15] = [
    Situation {
        label: "fixture",
        set: "",
        undo: "",
        path_cluster: "c",
        path_server: "s",
    },
    Situation {
        label: "unknown-server",
        set: "",
        undo: "",
        path_cluster: "c",
        path_server: "unknown",
    },
    Situation {
        label: "path-of-another-cluster",
        set: "",
        undo: "",
        path_cluster: "b",
        path_server: "s",
    },
    Situation {
        label: "cluster-nobody-has",
        set: "",
        undo: "",
        path_cluster: "nobody",
        path_server: "s",
    },
    Situation {
        label: "server-moved-to-the-other-cluster",
        set: "UPDATE servers SET cluster_id = '{b}' WHERE id = '{s}'",
        undo: "UPDATE servers SET cluster_id = '{c}' WHERE id = '{s}'",
        path_cluster: "b",
        path_server: "s",
    },
    Situation {
        label: "maker-deleted",
        set: "UPDATE app_users SET deleted_at = NOW() WHERE id = '{o}'",
        undo: "UPDATE app_users SET deleted_at = NULL WHERE id = '{o}'",
        path_cluster: "c",
        path_server: "s",
    },
    Situation {
        label: "maker-blocked",
        set: "UPDATE app_users SET blocked_at = NOW() WHERE id = '{o}'",
        undo: "UPDATE app_users SET blocked_at = NULL WHERE id = '{o}'",
        path_cluster: "c",
        path_server: "s",
    },
    Situation {
        label: "maker-replaced-by-the-manager",
        set: "UPDATE clusters SET owner_id = '{m}' WHERE id = '{c}'",
        undo: "UPDATE clusters SET owner_id = '{o}' WHERE id = '{c}'",
        path_cluster: "c",
        path_server: "s",
    },
    Situation {
        label: "legacy-grants-for-an-outsider-and-a-viewer",
        set: "CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL); \
              INSERT INTO cluster_access_grants VALUES ('{c}', '{x}'), ('{c}', '{v}')",
        undo: "DROP TABLE cluster_access_grants",
        path_cluster: "c",
        path_server: "s",
    },
    Situation {
        label: "legacy-grants-table-empty",
        set: "CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL)",
        undo: "DROP TABLE cluster_access_grants",
        path_cluster: "c",
        path_server: "s",
    },
    Situation {
        label: "viewer-removed",
        set: "CREATE TEMP TABLE pg2c1_saved_member AS SELECT * FROM cluster_members WHERE cluster_id = '{c}' AND user_id = '{v}'; \
              DELETE FROM cluster_members WHERE cluster_id = '{c}' AND user_id = '{v}'",
        undo: "INSERT INTO cluster_members SELECT * FROM pg2c1_saved_member; DROP TABLE pg2c1_saved_member",
        path_cluster: "c",
        path_server: "s",
    },
    Situation {
        label: "viewer-role-is-admin-with-a-leading-space",
        set: "UPDATE cluster_members SET role = ' Admin' WHERE cluster_id = '{c}' AND user_id = '{v}'",
        undo: "UPDATE cluster_members SET role = 'Viewer' WHERE cluster_id = '{c}' AND user_id = '{v}'",
        path_cluster: "c",
        path_server: "s",
    },
    Situation {
        label: "viewer-role-is-lower-case-admin",
        set: "UPDATE cluster_members SET role = 'admin' WHERE cluster_id = '{c}' AND user_id = '{v}'",
        undo: "UPDATE cluster_members SET role = 'Viewer' WHERE cluster_id = '{c}' AND user_id = '{v}'",
        path_cluster: "c",
        path_server: "s",
    },
    Situation {
        label: "viewer-promoted-to-admin",
        set: "UPDATE cluster_members SET role = 'Admin' WHERE cluster_id = '{c}' AND user_id = '{v}'",
        undo: "UPDATE cluster_members SET role = 'Viewer' WHERE cluster_id = '{c}' AND user_id = '{v}'",
        path_cluster: "c",
        path_server: "s",
    },
    // LAST: nothing puts a deleted server back
    Situation {
        label: "server-deleted",
        set: "DELETE FROM servers WHERE id = '{s}'",
        undo: "",
        path_cluster: "c",
        path_server: "s",
    },
];

/// The code and the text of a refusal, or the first bytes of a body that is not the API's error.
fn refusal(body: &[u8]) -> String {
    match serde_json::from_slice::<serde_json::Value>(body) {
        Ok(value) => format!(
            "{} {:?}",
            value.get("code").and_then(|c| c.as_str()).unwrap_or("-"),
            value.get("error").and_then(|c| c.as_str()).unwrap_or("-")
        ),
        Err(_) => format!(
            "body {:?}",
            String::from_utf8_lossy(&body[..body.len().min(60)])
        ),
    }
}

fn short(event: &WsEvent) -> String {
    match event {
        WsEvent::Text(t) => format!("text {:?}", &t[..t.len().min(80)]),
        WsEvent::Binary(b) => format!("binary {} bytes", b.len()),
        WsEvent::Close(Some((code, reason))) => format!("close {code} {reason:?}"),
        WsEvent::Close(None) => "close (no body)".to_string(),
        WsEvent::Ended => "ended".to_string(),
        WsEvent::Error(_) => "error".to_string(),
        WsEvent::Ping(_) => "ping".to_string(),
        WsEvent::Pong(_) => "pong".to_string(),
    }
}

/// The handshake of one route as one caller, and what the server did with the socket: the transcript text.
async fn handshake(built: &Built, who: Option<Who>, path: &str, sse: bool) -> String {
    let addr = built.socket().await.addr();
    let mut headers = Vec::new();
    if let Some(who) = who {
        let token = built
            .app
            .stub
            .mint(&token_spec(who, built.fixture.as_ref()));
        headers.push(("authorization".to_string(), format!("Bearer {token}")));
    }
    // a fresh client address per request: the abuse limits of the harness count per address and per user
    headers.push((
        "x-forwarded-for".to_string(),
        crate::http_harness::next_client_ip(),
    ));
    if sse {
        let stream = sse_open(addr, path, &headers).await;
        let status = stream.head.status;
        if status == StatusCode::OK {
            return "200 stream open".to_string();
        }
        return format!("{} {}", status.as_u16(), refusal(&stream.head.body));
    }
    match ws_connect(addr, path, &headers).await {
        WsOutcome::Refused(response) => {
            format!("{} {}", response.status.as_u16(), refusal(&response.body))
        }
        WsOutcome::Open(mut socket, _) => {
            let mut seen = Vec::new();
            for _ in 0..4 {
                match socket.next_event(Duration::from_millis(1500)).await {
                    None => {
                        seen.push("quiet".to_string());
                        break;
                    }
                    Some(event) => {
                        let over = matches!(
                            event,
                            WsEvent::Close(_) | WsEvent::Ended | WsEvent::Error(_)
                        );
                        seen.push(short(&event));
                        if over {
                            break;
                        }
                    }
                }
            }
            format!("101 then {}", seen.join(" / "))
        }
    }
}

fn expand(template: &str, subs: &[(&str, &str)]) -> String {
    let mut out = template.to_string();
    for (key, value) in subs {
        out = out.replace(&format!("{{{key}}}"), value);
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_websocket_gates_and_the_session_recheck_decide_the_same_before_and_after_the_membership_reader_moves()
 {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let probe = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "pg2c1-ws-diff",
    )
    .await
    .expect("a probe");
    let state = built.app.state.clone();
    let c = id(&built, "cluster_id");
    let b = id(&built, "other_cluster_id");
    let s = id(&built, "server_id");
    let o = id(&built, "owner_user_id");
    let v = id(&built, "user_id");
    let m = id(&built, "manager_user_id");
    let x = id(&built, "outsider_user_id");
    let unknown = Uuid::new_v4().to_string();
    let nobody = Uuid::new_v4().to_string();
    let sql_subs = [
        ("c", c.as_str()),
        ("b", b.as_str()),
        ("s", s.as_str()),
        ("o", o.as_str()),
        ("v", v.as_str()),
        ("m", m.as_str()),
        ("x", x.as_str()),
    ];
    // every id of the world, by a label, so two runs on two databases print the same
    let mut names: Vec<(String, String)> = vec![
        (c.clone(), "cluster-A".into()),
        (b.clone(), "cluster-B".into()),
        (s.clone(), "server-A".into()),
        (unknown.clone(), "unknown-server".into()),
        (nobody.clone(), "cluster-nobody".into()),
    ];
    for (label, _, key) in CALLERS {
        if !key.is_empty() {
            names.push((id(&built, key), label.to_string()));
        }
    }
    let show = |text: &str| -> String {
        let mut shown = text.to_string();
        for (uuid, name) in &names {
            shown = shown.replace(uuid, &format!("<{name}>"));
        }
        shown
    };

    let mut out = String::new();
    let mut requests = 0;
    for situation in &SITUATIONS {
        if !situation.set.is_empty() {
            probe
                .batch_execute(&expand(situation.set, &sql_subs))
                .await
                .unwrap_or_else(|e| panic!("{}: {e}", situation.label));
        }
        let path_cluster = match situation.path_cluster {
            "c" => &c,
            "b" => &b,
            _ => &nobody,
        };
        let path_server = match situation.path_server {
            "s" => &s,
            _ => &unknown,
        };
        let subs = [("c", path_cluster.as_str()), ("s", path_server.as_str())];
        // 1. the handshakes
        for (route, template) in ROUTES {
            let path = expand(template, &subs);
            for (caller, who, _) in CALLERS {
                requests += 1;
                let result = handshake(&built, who, &path, route == "live-telemetry").await;
                let _ = writeln!(
                    out,
                    "{} | {route} | {caller} | {}",
                    situation.label,
                    show(&result)
                );
            }
        }
        // 2. the tick of the watchdog, for the sessions of the SERVER of the fixture in the cluster the server is in NOW
        for (caller, who, key) in CALLERS {
            if who.is_none() {
                continue;
            }
            let auth = AuthContext {
                user_id: id(&built, key).parse().expect("a uuid"),
                is_admin: who == Some(Who::Admin),
            };
            let server: Uuid = path_server.parse().expect("a uuid");
            let kinds = [
                (
                    "remote-control",
                    SessionRecheck::RemoteControl {
                        server_id: server,
                        auth: auth.clone(),
                    },
                ),
                (
                    "admin-history",
                    SessionRecheck::AdminHistory {
                        server_id: server,
                        auth: auth.clone(),
                    },
                ),
                (
                    "server-access",
                    SessionRecheck::ServerAccess {
                        server_id: server,
                        auth: auth.clone(),
                        full_command_lines: None,
                    },
                ),
            ];
            for (kind, recheck) in kinds {
                requests += 1;
                let verdict = session_tick(&state, auth.user_id, &recheck).await;
                let _ = writeln!(
                    out,
                    "{} | tick {kind} | {caller} | {verdict:?}",
                    situation.label
                );
            }
        }
        if !situation.undo.is_empty() {
            probe
                .batch_execute(&expand(situation.undo, &sql_subs))
                .await
                .unwrap_or_else(|e| panic!("undo {}: {e}", situation.label));
        }
    }
    eprintln!(
        "pg2c1 ws differential: {requests} requests and ticks, {} lines",
        out.lines().count()
    );

    if let Ok(path) = std::env::var("PG2C1_WS_MATRIX_OUT") {
        std::fs::write(&path, &out).expect("write the transcript");
        return;
    }
    let recorded = std::fs::read_to_string(MATRIX_FILE).expect("the committed transcript");
    let (recorded, now): (Vec<_>, Vec<_>) = (recorded.lines().collect(), out.lines().collect());
    let different: Vec<_> = recorded
        .iter()
        .zip(now.iter())
        .filter(|(a, b)| a != b)
        .take(12)
        .collect();
    assert!(
        different.is_empty() && recorded.len() == now.len(),
        "the WebSocket transcript differs from the one recorded before the move ({} lines recorded, {} now); first differences (recorded, now): {different:#?}",
        recorded.len(),
        now.len()
    );
}
