//! VEZHA-35 PG2c-1 QA: my OWN differential (the author's is `pg2c1_ws_differential`), with the situations the author's world cannot
//! hold: reads that FAIL (a legacy grants table with the wrong columns or the wrong type, `cluster_members` / `servers` / `clusters`
//! missing), an owner mark beyond the domain's range (`infinity`) for the platform admin as well as for a member, a grant holder who
//! is no member, a member whose role text is odd with a malformed grants table, and the owner's account deleted while the caller is a
//! member. For 9 callers it records, per situation: the REST gates of the server routes and the cluster reads (status, code, text of a
//! refusal, `Retry-After`), the WebSocket handshakes of the three tunnels and the live-telemetry stream, and the watchdog's tick for
//! the three kinds of session. It uses nothing of the repository's ports, so the SAME file compiles and runs on `7a5f20c2` and on the
//! tip; `QA_PG2C1_OUT=<file>` names the transcript, the two transcripts are compared with `diff`.

use std::fmt::Write as _;
use std::time::Duration;

use axum::http::StatusCode;
use futures_util::FutureExt;
use uuid::Uuid;

use super::{Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call};
use crate::characterization::token_spec;
use crate::http::auth_support::AuthContext;
use crate::http::ws_session::{SessionRecheck, session_tick};
use crate::socket_harness::{WsEvent, WsOutcome, sse_open, ws_connect};

const MATRIX_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/http_characterization_alerts_tests/qa_pg2c1_xdiff_matrix.txt"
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

const WS_ROUTES: [(&str, &str); 4] = [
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

/// `(label, method, path under /api/clusters/{c}, body)`: the gates of the server routes (every helper this slice moved) and the
/// cluster reads that share the owner read.
const REST_ROUTES: [(&str, &str, &str, Option<&str>); 14] = [
    ("my-role", "GET", "my-role", None),
    ("members", "GET", "members", None),
    ("cluster", "GET", "", None),
    ("stats", "GET", "stats", None),
    ("servers", "GET", "servers", None),
    ("server", "GET", "servers/{s}", None),
    (
        "server-update",
        "PUT",
        "servers/{s}",
        Some(r#"{"name":"qa-same"}"#),
    ),
    (
        "server-pause",
        "PUT",
        "servers/{s}/pause",
        Some(r#"{"platformPaused":false}"#),
    ),
    ("reconnect-otp", "POST", "servers/{s}/reconnect-otp", None),
    (
        "licence-list",
        "GET",
        "servers/{s}/license-assignments",
        None,
    ),
    ("licence-log", "GET", "servers/{s}/license-log", None),
    ("metrics-range", "GET", "servers/{s}/metrics-range", None),
    ("upgrade", "POST", "servers/{s}/upgrade", None),
    ("audit", "GET", "audit", None),
];

struct Situation {
    label: &'static str,
    set: &'static str,
    undo: &'static str,
    path_cluster: &'static str,
    path_server: &'static str,
}

const BAD_COL: &str = "CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL, uid UUID NOT NULL); \
    INSERT INTO cluster_access_grants VALUES ('{c}', '{x}'), ('{c}', '{v}')";
const BAD_TYPE: &str = "CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL, user_id TEXT NOT NULL); \
    INSERT INTO cluster_access_grants VALUES ('{c}', '{x}'), ('{c}', '{v}')";
const DROP_GRANTS: &str = "DROP TABLE cluster_access_grants";

const SITUATIONS: [Situation; 16] = [
    Situation {
        label: "fixture",
        set: "",
        undo: "",
        path_cluster: "c",
        path_server: "s",
    },
    Situation {
        label: "grants-wrong-column",
        set: BAD_COL,
        undo: DROP_GRANTS,
        path_cluster: "c",
        path_server: "s",
    },
    Situation {
        label: "grants-wrong-type",
        set: BAD_TYPE,
        undo: DROP_GRANTS,
        path_cluster: "c",
        path_server: "s",
    },
    Situation {
        label: "grants-wrong-column-and-viewer-removed",
        set: "CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL, uid UUID NOT NULL); \
              CREATE TEMP TABLE qa_saved_member AS SELECT * FROM cluster_members WHERE cluster_id = '{c}' AND user_id = '{v}'; \
              DELETE FROM cluster_members WHERE cluster_id = '{c}' AND user_id = '{v}'",
        undo: "INSERT INTO cluster_members SELECT * FROM qa_saved_member; DROP TABLE qa_saved_member; DROP TABLE cluster_access_grants",
        path_cluster: "c",
        path_server: "s",
    },
    Situation {
        label: "grants-wrong-column-and-maker-deleted",
        set: "CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL, uid UUID NOT NULL); \
              UPDATE app_users SET deleted_at = NOW() WHERE id = '{o}'",
        undo: "UPDATE app_users SET deleted_at = NULL WHERE id = '{o}'; DROP TABLE cluster_access_grants",
        path_cluster: "c",
        path_server: "s",
    },
    Situation {
        label: "grants-wrong-column-and-viewer-role-empty",
        set: "CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL, uid UUID NOT NULL); \
              UPDATE cluster_members SET role = '' WHERE cluster_id = '{c}' AND user_id = '{v}'",
        undo: "UPDATE cluster_members SET role = 'Viewer' WHERE cluster_id = '{c}' AND user_id = '{v}'; DROP TABLE cluster_access_grants",
        path_cluster: "c",
        path_server: "s",
    },
    Situation {
        label: "grant-holder-who-is-no-member",
        set: "CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL); \
              INSERT INTO cluster_access_grants VALUES ('{c}', '{x}')",
        undo: DROP_GRANTS,
        path_cluster: "c",
        path_server: "s",
    },
    Situation {
        label: "grant-holder-and-maker-deleted",
        set: "CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL); \
              INSERT INTO cluster_access_grants VALUES ('{c}', '{x}'); UPDATE app_users SET deleted_at = NOW() WHERE id = '{o}'",
        undo: "UPDATE app_users SET deleted_at = NULL WHERE id = '{o}'; DROP TABLE cluster_access_grants",
        path_cluster: "c",
        path_server: "s",
    },
    Situation {
        label: "members-table-missing",
        set: "ALTER TABLE cluster_members RENAME TO qa_cm_gone",
        undo: "ALTER TABLE qa_cm_gone RENAME TO cluster_members",
        path_cluster: "c",
        path_server: "s",
    },
    Situation {
        label: "servers-table-missing",
        set: "ALTER TABLE servers RENAME TO qa_servers_gone",
        undo: "ALTER TABLE qa_servers_gone RENAME TO servers",
        path_cluster: "c",
        path_server: "s",
    },
    Situation {
        label: "clusters-table-missing",
        set: "ALTER TABLE clusters RENAME TO qa_clusters_gone",
        undo: "ALTER TABLE qa_clusters_gone RENAME TO clusters",
        path_cluster: "c",
        path_server: "s",
    },
    Situation {
        label: "maker-deleted-at-infinity",
        set: "UPDATE app_users SET deleted_at = 'infinity'::timestamptz WHERE id = '{o}'",
        undo: "UPDATE app_users SET deleted_at = NULL WHERE id = '{o}'",
        path_cluster: "c",
        path_server: "s",
    },
    Situation {
        label: "maker-blocked-at-infinity",
        set: "UPDATE app_users SET blocked_at = 'infinity'::timestamptz WHERE id = '{o}'",
        undo: "UPDATE app_users SET blocked_at = NULL WHERE id = '{o}'",
        path_cluster: "c",
        path_server: "s",
    },
    Situation {
        label: "maker-deleted-and-the-viewer-is-the-maker",
        set: "UPDATE clusters SET owner_id = '{v}' WHERE id = '{c}'; UPDATE app_users SET deleted_at = NOW() WHERE id = '{v}'",
        undo: "UPDATE app_users SET deleted_at = NULL WHERE id = '{v}'; UPDATE clusters SET owner_id = '{o}' WHERE id = '{c}'",
        path_cluster: "c",
        path_server: "s",
    },
    Situation {
        label: "viewer-removed-and-grants-empty",
        set: "CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL); \
              CREATE TEMP TABLE qa_saved_member AS SELECT * FROM cluster_members WHERE cluster_id = '{c}' AND user_id = '{v}'; \
              DELETE FROM cluster_members WHERE cluster_id = '{c}' AND user_id = '{v}'",
        undo: "INSERT INTO cluster_members SELECT * FROM qa_saved_member; DROP TABLE qa_saved_member; DROP TABLE cluster_access_grants",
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

fn id(built: &Built, key: &str) -> String {
    built
        .fixture
        .as_ref()
        .expect("a database app")
        .id(key)
        .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pg2c1_the_gates_answer_the_same_when_reads_fail_and_for_the_odd_owners() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let probe = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "qa-pg2c1-xdiff",
    )
    .await
    .expect("a probe");
    let state = built.app.state.clone();
    let c = id(&built, "cluster_id");
    let s = id(&built, "server_id");
    let o = id(&built, "owner_user_id");
    let v = id(&built, "user_id");
    let x = id(&built, "outsider_user_id");
    let unknown = Uuid::new_v4().to_string();
    let sql_subs = [
        ("c", c.as_str()),
        ("s", s.as_str()),
        ("o", o.as_str()),
        ("v", v.as_str()),
        ("x", x.as_str()),
    ];
    let mut names: Vec<(String, String)> = vec![
        (c.clone(), "cluster-A".into()),
        (s.clone(), "server-A".into()),
        (unknown.clone(), "unknown-server".into()),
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
        let path_server = match situation.path_server {
            "s" => &s,
            _ => &unknown,
        };
        let subs = [("c", c.as_str()), ("s", path_server.as_str())];
        // 1. REST
        for (route, method, path, body) in REST_ROUTES {
            let url = format!("/api/clusters/{c}/{path}")
                .trim_end_matches('/')
                .replace("{s}", path_server);
            for (caller, who, _) in CALLERS {
                requests += 1;
                // (the old helpers read the owner's marks with `Row::get`, which PANICS on a mark the domain cannot hold)
                let outcome = std::panic::AssertUnwindSafe(call(&built, who, method, &url, body))
                    .catch_unwind()
                    .await;
                let line = match outcome {
                    Ok(response) => {
                        let status = response.status;
                        let detail = if status.is_success() {
                            "ok".to_string()
                        } else {
                            show(&format!(
                                "{} retry-after={}",
                                refusal(response.text().as_bytes()),
                                response.header("retry-after").unwrap_or("-")
                            ))
                        };
                        format!("{} {detail}", status.as_u16())
                    }
                    Err(_) => "PANIC".to_string(),
                };
                let _ = writeln!(
                    out,
                    "{} | rest {route} | {caller} | {line}",
                    situation.label
                );
            }
        }
        // 2. the handshakes
        for (route, template) in WS_ROUTES {
            let path = expand(template, &subs);
            for (caller, who, _) in CALLERS {
                requests += 1;
                // (a server task that panicked ends the connection without an answer, and the harness's client panics on that)
                let result = match std::panic::AssertUnwindSafe(handshake(
                    &built,
                    who,
                    &path,
                    route == "live-telemetry",
                ))
                .catch_unwind()
                .await
                {
                    Ok(result) => result,
                    Err(_) => "NO-HTTP-ANSWER".to_string(),
                };
                let _ = writeln!(
                    out,
                    "{} | ws {route} | {caller} | {}",
                    situation.label,
                    show(&result)
                );
            }
        }
        // 3. the ticks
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
                let verdict =
                    std::panic::AssertUnwindSafe(session_tick(&state, auth.user_id, &recheck))
                        .catch_unwind()
                        .await;
                let verdict = match verdict {
                    Ok(verdict) => format!("{verdict:?}"),
                    Err(_) => "PANIC".to_string(),
                };
                let _ = writeln!(
                    out,
                    "{} | tick {kind} | {caller} | {verdict}",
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
        "qa pg2c1 xdiff: {requests} requests, ticks and handshakes, {} lines",
        out.lines().count()
    );
    if let Ok(path) = std::env::var("QA_PG2C1_OUT") {
        std::fs::write(&path, &out).expect("write the transcript");
        return;
    }
    // The committed transcript is the TIP's (PG2c-1 QA): the next slice that moves a reader runs this file and sees what it changed.
    // Against `7a5f20c2` it differs in the 150 lines the QA lists (D2, the owner marks beyond the domain's range, one message text).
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
        "the transcript differs from the committed one ({} lines recorded, {} now); first differences (recorded, now): {different:#?}",
        recorded.len(),
        now.len()
    );
}
