//! VEZHA-35 PG2c-2: the differential of the readers this slice moves, recorded on the code BEFORE the move (`6be09e6d`, batch 4) and
//! committed as `qa_pg2c2_xdiff_matrix.txt`; the tip runs the SAME file against that transcript, so a line that changes is a
//! line this slice owns (TESTING.md `## VEZHA-35 PG2c-2` lists every one). It uses nothing of the repository's ports: only HTTP, the
//! tick of the session watchdog and the database of a probe connection, so the identical file compiles on both trees.
//!
//! What it covers, for the nine callers of `qa_pg2c1_xdiff` (anonymous, platform admin, owner, cluster Admin, Manager, Viewer,
//! outsider, blocked, deleted):
//!
//! * the LICENCE gates: the Total gate of the forensic and integrity routes (`require_total_license`, `require_integrity_license`),
//!   the paused / licence gate of the three tunnels and of the watchdog's tick (`require_remote_session_allowed`), the licence
//!   ownership gate of the attach (`require_license_of_cluster_owner_db`) and the licence level of the server list and detail;
//! * the SERVER-OWNER reads: the issue of a licence to a server (the customer is the owner of the server's cluster), the cluster row
//!   every cluster read loads before its access check (the alert rules, groups and incidents of a cluster, the audit, the invitations,
//!   the server list and detail, the stats), and the join / reconnect OTP gates;
//! * the 38 handlers that hold a connection of the in-tree pool while they ask the directory pool (PG2c-1b QA F-1): every one of
//!   their answers is in the transcript, so that taking the gate read BEFORE the connection changes no answer.
//!
//! Situations (set and undo SQL on a probe connection): the licence paused, deactivated, expired, of an unknown level, without an
//! assignment, a server paused, a licence of someone else's customer, a cluster changed hands, and the READS THAT FAIL: the
//! `licenses` table, the `server_license_assignments` table, a column of `licenses`, the `platform_paused` column of `servers` (a gate
//! read that fails LATE, after the role gate let the caller in: plant a12 of PG2c-1b), `servers`, `clusters`, `cluster_members` missing.
//! `QA_PG2C2_OUT=<file>` names the transcript to write instead of comparing.

use std::fmt::Write as _;
use std::time::Duration;

use axum::http::StatusCode;
use futures_util::FutureExt;
use uuid::Uuid;

use super::{Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call};
use crate::characterization::token_spec;
use crate::http::auth_support::AuthContext;
use crate::http::ws_session::{SessionRecheck, session_tick};
use crate::socket_harness::{WsEvent, WsOutcome, ws_connect};

const MATRIX_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/http_characterization_alerts_tests/qa_pg2c2_xdiff_matrix.txt"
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

const WS_ROUTES: [(&str, &str); 3] = [
    ("terminal", "/api/clusters/{c}/servers/{s}/terminal"),
    ("vnc", "/api/clusters/{c}/servers/{s}/vnc"),
    (
        "exec",
        "/api/clusters/{c}/servers/{s}/docker/containers/abc/exec",
    ),
];

/// `(label, method, path with {c} {s} {spare} {foreign} {incident} {unknown}, body, writes)`. A route that writes is followed by the
/// restore of the licence tables (the transcript of the next caller must not depend on what the previous one did).
type Route = (
    &'static str,
    &'static str,
    &'static str,
    Option<&'static str>,
    bool,
);

const REST_ROUTES: &[Route] = &[
    // -- the Total gate (forensics: a platform admin is not exempt; integrity: exempt) --
    (
        "forensic-status",
        "GET",
        "/api/clusters/{c}/servers/{s}/web-stats/forensic-report/rep1",
        None,
        false,
    ),
    (
        "forensic-start",
        "POST",
        "/api/clusters/{c}/servers/{s}/web-stats/forensic-report",
        Some(r#"{"days":14}"#),
        false,
    ),
    (
        "integrity-list",
        "GET",
        "/api/clusters/{c}/servers/{s}/integrity/watches",
        None,
        false,
    ),
    (
        "integrity-create",
        "POST",
        "/api/clusters/{c}/servers/{s}/integrity/watches",
        Some(
            r#"{"path":"/etc/nginx","name":"nginx config","includes":["**/*.conf"],"excludes":["*.bak"]}"#,
        ),
        false,
    ),
    (
        "integrity-update",
        "PUT",
        "/api/clusters/{c}/servers/{s}/integrity/watches/w1",
        Some(r#"{"name":"renamed"}"#),
        false,
    ),
    (
        "integrity-diff-status",
        "GET",
        "/api/clusters/{c}/servers/{s}/integrity/watches/w1/diff/r1",
        None,
        false,
    ),
    // -- the licence ownership gate of the attach, and the attach itself --
    (
        "assign-own-licence",
        "POST",
        "/api/clusters/{c}/servers/{s}/license-assignments",
        Some(r#"{"licenseId":"{spare}"}"#),
        true,
    ),
    (
        "assign-foreign-licence",
        "POST",
        "/api/clusters/{c}/servers/{s}/license-assignments",
        Some(r#"{"licenseId":"{foreign}"}"#),
        true,
    ),
    (
        "assign-unknown-licence",
        "POST",
        "/api/clusters/{c}/servers/{s}/license-assignments",
        Some(r#"{"licenseId":"{unknown}"}"#),
        true,
    ),
    (
        "licence-list",
        "GET",
        "/api/clusters/{c}/servers/{s}/license-assignments",
        None,
        false,
    ),
    (
        "licence-log",
        "GET",
        "/api/clusters/{c}/servers/{s}/license-log",
        None,
        false,
    ),
    // -- the issue of a licence to a server: the server's owner is the customer (platform admin only) --
    (
        "issue-licence",
        "POST",
        "/api/platform-admin/servers/{s}/issue-license",
        Some(r#"{"level":"Total","startDate":"2020-01-01","endDate":"2099-12-31"}"#),
        true,
    ),
    (
        "issue-licence-unknown-server",
        "POST",
        "/api/platform-admin/servers/{unknown}/issue-license",
        Some(r#"{"level":"Total","startDate":"2020-01-01","endDate":"2099-12-31"}"#),
        true,
    ),
    // -- the servers and their licence level --
    ("servers", "GET", "/api/clusters/{c}/servers", None, false),
    (
        "server",
        "GET",
        "/api/clusters/{c}/servers/{s}",
        None,
        false,
    ),
    (
        "server-update",
        "PUT",
        "/api/clusters/{c}/servers/{s}",
        Some(r#"{"name":"qa-same"}"#),
        false,
    ),
    (
        "server-pause",
        "PUT",
        "/api/clusters/{c}/servers/{s}/pause",
        Some(r#"{"platformPaused":false}"#),
        false,
    ),
    (
        "upgrade",
        "POST",
        "/api/clusters/{c}/servers/{s}/upgrade",
        None,
        false,
    ),
    (
        "metrics-range",
        "GET",
        "/api/clusters/{c}/servers/{s}/metrics-range",
        None,
        false,
    ),
    // -- the cluster row every cluster read loads before its access check --
    (
        "alert-rules",
        "GET",
        "/api/clusters/{c}/alert-rules",
        None,
        false,
    ),
    (
        "alert-rule-create",
        "POST",
        "/api/clusters/{c}/alert-rules",
        Some(
            r#"{"clusterId":"{c}","metricKey":"load.1m","comparator":"Above","warnEnabled":true,"warnThreshold":0,"critEnabled":false}"#,
        ),
        false,
    ),
    (
        "alert-groups",
        "GET",
        "/api/clusters/{c}/alert-rule-groups",
        None,
        false,
    ),
    (
        "incidents",
        "GET",
        "/api/clusters/{c}/incidents",
        None,
        false,
    ),
    (
        "incident",
        "GET",
        "/api/clusters/{c}/incidents/{incident}",
        None,
        false,
    ),
    (
        "incident-events",
        "GET",
        "/api/clusters/{c}/incidents/{incident}/events",
        None,
        false,
    ),
    (
        "incident-metrics",
        "GET",
        "/api/clusters/{c}/incidents/{incident}/metrics",
        None,
        false,
    ),
    (
        "incident-ack",
        "POST",
        "/api/clusters/{c}/incidents/{incident}/acknowledge",
        None,
        false,
    ),
    ("audit", "GET", "/api/clusters/{c}/audit", None, false),
    (
        "invitations",
        "GET",
        "/api/clusters/{c}/invitations",
        None,
        false,
    ),
    ("members", "GET", "/api/clusters/{c}/members", None, false),
    ("stats", "GET", "/api/clusters/{c}/stats", None, false),
    (
        "join-otp",
        "POST",
        "/api/clusters/{c}/servers/generate-otp",
        None,
        false,
    ),
    (
        "reconnect-otp",
        "POST",
        "/api/clusters/{c}/servers/{s}/reconnect-otp",
        None,
        false,
    ),
    (
        "cluster-update",
        "PUT",
        "/api/clusters/{c}",
        Some(r#"{"name":"qa-same-cluster"}"#),
        false,
    ),
    (
        "alert-rule-delete-unknown",
        "DELETE",
        "/api/clusters/{c}/alert-rules/{unknown}",
        None,
        false,
    ),
];

struct Situation {
    label: &'static str,
    set: &'static str,
    undo: &'static str,
}

const SITUATIONS: &[Situation] = &[
    Situation {
        label: "fixture",
        set: "",
        undo: "",
    },
    Situation {
        label: "licence-paused",
        set: "UPDATE licenses SET paused_at = NOW() WHERE id = '{lic}'",
        undo: "UPDATE licenses SET paused_at = NULL WHERE id = '{lic}'",
    },
    Situation {
        label: "licence-cancelled",
        set: "UPDATE licenses SET is_active = FALSE WHERE id = '{lic}'",
        undo: "UPDATE licenses SET is_active = TRUE WHERE id = '{lic}'",
    },
    Situation {
        label: "licence-expired",
        set: "UPDATE licenses SET end_date = '2020-01-02' WHERE id = '{lic}'",
        undo: "UPDATE licenses SET end_date = '2099-12-31' WHERE id = '{lic}'",
    },
    Situation {
        label: "licence-of-an-unknown-level",
        set: "UPDATE licenses SET level = 'Level9999' WHERE id = '{lic}'",
        undo: "UPDATE licenses SET level = 'Total' WHERE id = '{lic}'",
    },
    Situation {
        label: "licence-level-360",
        set: "UPDATE licenses SET level = 'Level360' WHERE id = '{lic}'",
        undo: "UPDATE licenses SET level = 'Total' WHERE id = '{lic}'",
    },
    Situation {
        label: "assignment-deactivated",
        set: "UPDATE server_license_assignments SET deactivated_at = CURRENT_DATE WHERE server_id = '{s}'",
        undo: "UPDATE server_license_assignments SET deactivated_at = NULL WHERE server_id = '{s}'",
    },
    Situation {
        label: "assignment-not-yet-active",
        set: "UPDATE server_license_assignments SET activates_at = '2098-01-01' WHERE server_id = '{s}'",
        undo: "UPDATE server_license_assignments SET activates_at = '2020-01-01' WHERE server_id = '{s}'",
    },
    Situation {
        label: "no-assignment",
        set: "CREATE TEMP TABLE qa_sla_x AS SELECT * FROM server_license_assignments WHERE server_id = '{s}'; \
              DELETE FROM server_license_assignments WHERE server_id = '{s}'",
        undo: "INSERT INTO server_license_assignments SELECT * FROM qa_sla_x; DROP TABLE qa_sla_x",
    },
    Situation {
        label: "server-paused",
        set: "UPDATE servers SET platform_paused = TRUE WHERE id = '{s}'",
        undo: "UPDATE servers SET platform_paused = FALSE WHERE id = '{s}'",
    },
    Situation {
        label: "spare-licence-of-the-outsider",
        set: "UPDATE licenses SET customer_id = '{x}' WHERE id = '{spare}'",
        undo: "UPDATE licenses SET customer_id = '{o}' WHERE id = '{spare}'",
    },
    Situation {
        label: "cluster-changed-hands",
        set: "UPDATE clusters SET owner_id = '{other}' WHERE id = '{c}'",
        undo: "UPDATE clusters SET owner_id = '{o}' WHERE id = '{c}'",
    },
    Situation {
        label: "licences-table-missing",
        set: "ALTER TABLE licenses RENAME TO qa_licenses_gone",
        undo: "ALTER TABLE qa_licenses_gone RENAME TO licenses",
    },
    Situation {
        label: "assignments-table-missing",
        set: "ALTER TABLE server_license_assignments RENAME TO qa_sla_gone",
        undo: "ALTER TABLE qa_sla_gone RENAME TO server_license_assignments",
    },
    Situation {
        label: "licences-column-missing",
        set: "ALTER TABLE licenses RENAME COLUMN level TO qa_lvl",
        undo: "ALTER TABLE licenses RENAME COLUMN qa_lvl TO level",
    },
    Situation {
        label: "servers-paused-column-missing",
        set: "ALTER TABLE servers RENAME COLUMN platform_paused TO qa_pp",
        undo: "ALTER TABLE servers RENAME COLUMN qa_pp TO platform_paused",
    },
    Situation {
        label: "members-table-missing",
        set: "ALTER TABLE cluster_members RENAME TO qa_cm_gone",
        undo: "ALTER TABLE qa_cm_gone RENAME TO cluster_members",
    },
    Situation {
        label: "servers-table-missing",
        set: "ALTER TABLE servers RENAME TO qa_servers_gone",
        undo: "ALTER TABLE qa_servers_gone RENAME TO servers",
    },
    Situation {
        label: "clusters-table-missing",
        set: "ALTER TABLE clusters RENAME TO qa_clusters_gone",
        undo: "ALTER TABLE qa_clusters_gone RENAME TO clusters",
    },
    Situation {
        label: "maker-deleted",
        set: "UPDATE app_users SET deleted_at = NOW() WHERE id = '{o}'",
        undo: "UPDATE app_users SET deleted_at = NULL WHERE id = '{o}'",
    },
    // LAST: nothing puts a deleted server back
    Situation {
        label: "server-deleted",
        set: "DELETE FROM servers WHERE id = '{s}'",
        undo: "",
    },
];

/// After a request that writes: the licence tables as the fixture made them (errors ignored: a situation may have renamed them).
const RESTORE: &str = "DELETE FROM server_license_assignments WHERE id NOT IN (SELECT id FROM qa_sla); \
    UPDATE server_license_assignments a SET deactivated_at = q.deactivated_at FROM qa_sla q WHERE q.id = a.id; \
    DELETE FROM licenses WHERE id NOT IN (SELECT id FROM qa_lic)";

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

async fn handshake(built: &Built, who: Option<Who>, path: &str) -> String {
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
    match ws_connect(addr, path, &headers).await {
        WsOutcome::Refused(response) => {
            format!("{} {}", response.status.as_u16(), refusal(&response.body))
        }
        WsOutcome::Open(mut socket, _) => {
            let mut seen = Vec::new();
            for _ in 0..3 {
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
async fn qa_pg2c2_the_licence_gates_and_the_owner_reads_answer_the_same_before_and_after_the_move()
{
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let probe = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "qa-pg2c2-xdiff",
    )
    .await
    .expect("a probe");
    probe
        .batch_execute(
            "CREATE TEMP TABLE qa_sla AS SELECT * FROM server_license_assignments; \
             CREATE TEMP TABLE qa_lic AS SELECT id FROM licenses",
        )
        .await
        .expect("save the licence tables");
    let state = built.app.state.clone();
    let c = id(&built, "cluster_id");
    let s = id(&built, "server_id");
    let o = id(&built, "owner_user_id");
    let x = id(&built, "outsider_user_id");
    let lic = id(&built, "license_id");
    let spare = id(&built, "spare_license_id");
    let foreign = id(&built, "foreign_license_id");
    let incident = id(&built, "incident_id");
    let other = id(&built, "other_owner_user_id");
    let unknown = Uuid::new_v4().to_string();
    let unknown_server = Uuid::new_v4().to_string();
    let sql_subs = [
        ("c", c.as_str()),
        ("s", s.as_str()),
        ("o", o.as_str()),
        ("x", x.as_str()),
        ("lic", lic.as_str()),
        ("spare", spare.as_str()),
        ("other", other.as_str()),
    ];
    let mut names: Vec<(String, String)> = vec![
        (c.clone(), "cluster-A".into()),
        (s.clone(), "server-A".into()),
        (lic.clone(), "licence-total".into()),
        (spare.clone(), "licence-spare".into()),
        (foreign.clone(), "licence-foreign".into()),
        (incident.clone(), "incident".into()),
        (unknown.clone(), "unknown-id".into()),
        (unknown_server.clone(), "unknown-server".into()),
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
    for situation in SITUATIONS {
        if !situation.set.is_empty() {
            probe
                .batch_execute(&expand(situation.set, &sql_subs))
                .await
                .unwrap_or_else(|e| panic!("{}: {e}", situation.label));
        }
        let path_server = &s;
        let subs = [
            ("c", c.as_str()),
            ("s", path_server.as_str()),
            ("spare", spare.as_str()),
            ("foreign", foreign.as_str()),
            ("incident", incident.as_str()),
            ("unknown", unknown.as_str()),
        ];
        // 1. REST
        for &(route, method, path, body, writes) in REST_ROUTES {
            let mut url = expand(path, &subs);
            if route == "issue-licence-unknown-server" {
                url = url.replace(&unknown, &unknown_server);
            }
            let body = body.map(|b| expand(b, &subs));
            for (caller, who, _) in CALLERS {
                requests += 1;
                let outcome =
                    std::panic::AssertUnwindSafe(call(&built, who, method, &url, body.as_deref()))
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
                if writes {
                    let _ = probe.batch_execute(RESTORE).await;
                }
            }
        }
        // 2. the handshakes of the tunnels (the paused / licence gate, then the upgrade)
        for (route, template) in WS_ROUTES {
            let path = expand(template, &subs);
            for (caller, who, _) in CALLERS {
                requests += 1;
                let result = match std::panic::AssertUnwindSafe(handshake(&built, who, &path))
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
        // 3. the watchdog's tick (the paused / licence gate is asked again at every tick of a remote-control session)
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
        let _ = StatusCode::OK;
    }
    eprintln!(
        "qa pg2c2 xdiff: {requests} requests, ticks and handshakes, {} lines",
        out.lines().count()
    );
    if let Ok(path) = std::env::var("QA_PG2C2_OUT") {
        std::fs::write(&path, &out).expect("write the transcript");
        return;
    }
    // The committed transcript is the one of the code BEFORE PG2c-2 (`6be09e6d`): a line that differs is a line this slice owns.
    //
    // VEZHA-29 S-RAW-11 (701.1): ONE line of the matrix is the move's, edited by hand (`licences-column-missing | rest assign-unknown-licence |
    // platform-admin`, 500 "failed to create license assignment" -> 404 "license not found"). The attach was ONE statement whose final SELECT
    // named `licenses.level`, so with that column gone it failed in the parse even for a licence id that does not exist; the attach is the
    // licence port's unit now (the insert reads the licence row for what it needs, the read-back of the row runs only for an assignment that
    // was made), so an unknown licence is the 404 it is. The same request for a licence that exists is still the 500, and nothing is written
    // (the unit rolls back).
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
