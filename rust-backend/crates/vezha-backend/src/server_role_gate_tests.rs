//! The six server role gates (`verify_server_admin_access` for the remote-control routes,
//! `verify_server_container_logs_access` for the container logs read: VEZHA-141,
//! `verify_server_manager_access` for service / container control and image prune: VEZHA-137,
//! `verify_server_forensics_write_access` for the integrity and forensic write routes: VEZHA-104,
//! `verify_server_integrity_admin_access` for the three of them that can blind the monitoring:
//! VEZHA-211,
//! `verify_server_forensics_read_access` for their seven read routes: VEZHA-216)
//! against the documented ladder Owner > Admin > Manager > Viewer, on the database (VEZHA-33 F2: the
//! in-memory path is gone with the Store). The HTTP characterization suites only reach these gates
//! through the database tier, so the platform-admin / grant-holder combinations are pinned here,
//! by calling the gates directly. Both gates share
//! `server_role_allows_with`; a change of the ladder, of the membership-first order or of the
//! platform-admin / grant rules shows up in both tables below.

use super::*;
use crate::http_harness::TestApp;
use crate::pg_test_harness::TestDb;

/// What a caller gets from the two gates.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Expect {
    /// Every gate passes (Owner, Admin, platform admin, owner-equivalent grant).
    Both,
    /// Only the manager-level gates pass (Manager): 0x000B0009 from the admin gate, 0x000B000C
    /// from the container logs gate and 0x000B000E from the integrity admin gate, which are
    /// Admin-level too.
    ManagerOnly,
    /// A member whose role is too low for all of them (Viewer, an unknown role): 0x000B0009,
    /// 0x000B000C, 0x000B000E, 0x000B000A, 0x000B000B and 0x000B000D.
    Neither,
    /// No access to the cluster at all: 0x00030022 from both.
    Outsider,
}

struct Case {
    label: &'static str,
    auth: AuthContext,
    expect: Expect,
}

fn code_of(result: Result<Uuid, ApiError>) -> Result<Uuid, (StatusCode, u64)> {
    result.map_err(|e| (e.status, e.code))
}

/// VEZHA-25 A4: the gate of the MCP administration (`mcp::admin::admin_gate`) for the same callers, by
/// label. Three levels: `Manage` (the ordinary ladder: Owner and Admin, a platform admin and a legacy grant
/// holder rank Owner), `Grant` (an EXPLICIT Admin or Owner: `clusters.owner_id` or a member row, decision
/// Q3) and `GrantFull` (the explicit Owner). Refusals: 0x00100017 below Admin or an outsider, 0x00100018
/// no explicit membership, 0x00100019 an Admin asking for `full`.
async fn assert_mcp_admin_gate(state: &AppState, cluster: Uuid, case: &Case) {
    use crate::mcp::admin::{Need, admin_gate};
    let explicit_owner = ["member Owner", "cluster owner"];
    let explicit_admin = ["member Admin"];
    let derived_owner = [
        "platform admin, not a member",
        "platform admin who is a Viewer member",
        "grant holder without a member row",
    ];
    for need in [Need::Manage, Need::Grant, Need::GrantFull] {
        let label = case.label;
        let ladder = explicit_owner.contains(&label)
            || explicit_admin.contains(&label)
            || derived_owner.contains(&label);
        let want = if !ladder {
            Err((StatusCode::FORBIDDEN, 0x00100017))
        } else if need == Need::Manage {
            Ok(())
        } else if derived_owner.contains(&label) {
            Err((StatusCode::FORBIDDEN, 0x00100018))
        } else if need == Need::GrantFull && explicit_admin.contains(&label) {
            Err((StatusCode::FORBIDDEN, 0x00100019))
        } else {
            Ok(())
        };
        let got = admin_gate(state, &case.auth, cluster, need)
            .await
            .map_err(|e| (e.status, e.code));
        assert_eq!(got, want, "MCP administration gate {need:?} for {label}");
    }
}

async fn assert_gates(state: &AppState, server: Uuid, cluster: Uuid, cases: &[Case]) {
    let forbidden = |code: u64| Err((StatusCode::FORBIDDEN, code));
    for case in cases {
        let admin = code_of(verify_server_admin_access(state, server, &case.auth).await);
        let logs = code_of(verify_server_container_logs_access(state, server, &case.auth).await);
        let manager = code_of(verify_server_manager_access(state, server, &case.auth).await);
        let forensics =
            code_of(verify_server_forensics_write_access(state, server, &case.auth).await);
        let forensics_read =
            code_of(verify_server_forensics_read_access(state, server, &case.auth).await);
        let integrity_admin =
            code_of(verify_server_integrity_admin_access(state, server, &case.auth).await);
        let (want_admin, want_logs, want_manager, want_forensics, want_forensics_read) =
            match case.expect {
                Expect::Both => (
                    Ok(cluster),
                    Ok(cluster),
                    Ok(cluster),
                    Ok(cluster),
                    Ok(cluster),
                ),
                Expect::ManagerOnly => (
                    forbidden(0x000B0009),
                    forbidden(0x000B000C),
                    Ok(cluster),
                    Ok(cluster),
                    Ok(cluster),
                ),
                Expect::Neither => (
                    forbidden(0x000B0009),
                    forbidden(0x000B000C),
                    forbidden(0x000B000A),
                    forbidden(0x000B000B),
                    forbidden(0x000B000D),
                ),
                Expect::Outsider => (
                    forbidden(0x00030022),
                    forbidden(0x00030022),
                    forbidden(0x00030022),
                    forbidden(0x00030022),
                    forbidden(0x00030022),
                ),
            };
        let want_integrity_admin = match case.expect {
            Expect::Both => Ok(cluster),
            Expect::ManagerOnly | Expect::Neither => forbidden(0x000B000E),
            Expect::Outsider => forbidden(0x00030022),
        };
        assert_eq!(
            integrity_admin, want_integrity_admin,
            "integrity admin gate (watch update / delete, baseline reset) for {}",
            case.label
        );
        // VEZHA-215: the live-telemetry stream asks the same ladder as the container-logs
        // gate whether the caller reads full process command lines, and answers a caller
        // below it with `false` (redacted) where the gate refuses; an outsider is refused
        // with the membership answer in both
        let command_lines = caller_sees_full_command_lines(state, server, &case.auth)
            .await
            .map_err(|e| (e.status, e.code));
        let want_command_lines = match case.expect {
            Expect::Both => Ok(true),
            Expect::ManagerOnly | Expect::Neither => Ok(false),
            Expect::Outsider => Err((StatusCode::FORBIDDEN, 0x00030022)),
        };
        assert_eq!(
            command_lines, want_command_lines,
            "full command lines for {}",
            case.label
        );
        assert_eq!(
            command_lines == Ok(true),
            logs.is_ok(),
            "command lines and container logs must share one level for {}",
            case.label
        );
        assert_eq!(admin, want_admin, "admin gate for {}", case.label);
        assert_eq!(logs, want_logs, "container logs gate for {}", case.label);
        assert_eq!(manager, want_manager, "manager gate for {}", case.label);
        assert_eq!(
            forensics, want_forensics,
            "integrity / forensic write gate for {}",
            case.label
        );
        assert_eq!(
            forensics_read, want_forensics_read,
            "integrity / forensic read gate for {}",
            case.label
        );
        assert_mcp_admin_gate(state, cluster, case).await;
    }
    // An unknown server is a 404 for everyone, from both gates, before any role is looked at.
    for case in cases {
        let unknown = Uuid::new_v4();
        let admin = code_of(verify_server_admin_access(state, unknown, &case.auth).await);
        let logs = code_of(verify_server_container_logs_access(state, unknown, &case.auth).await);
        let manager = code_of(verify_server_manager_access(state, unknown, &case.auth).await);
        let forensics =
            code_of(verify_server_forensics_write_access(state, unknown, &case.auth).await);
        let forensics_read =
            code_of(verify_server_forensics_read_access(state, unknown, &case.auth).await);
        let integrity_admin =
            code_of(verify_server_integrity_admin_access(state, unknown, &case.auth).await);
        assert_eq!(admin, integrity_admin, "unknown server, {}", case.label);
        assert_eq!(admin, logs, "unknown server, {}", case.label);
        assert_eq!(admin, manager, "unknown server, {}", case.label);
        assert_eq!(admin, forensics, "unknown server, {}", case.label);
        assert_eq!(admin, forensics_read, "unknown server, {}", case.label);
        let command_lines = caller_sees_full_command_lines(state, unknown, &case.auth)
            .await
            .map_err(|e| (e.status, e.code));
        assert_eq!(
            command_lines.map(|_| Uuid::nil()),
            admin,
            "unknown server, command lines, {}",
            case.label
        );
        assert_eq!(
            admin.unwrap_err().0,
            StatusCode::NOT_FOUND,
            "unknown server, {}",
            case.label
        );
    }
}

fn caller(user_id: Uuid, is_admin: bool) -> AuthContext {
    AuthContext { user_id, is_admin }
}

const MEMBER_ROLES: [(&str, &str, Expect); 7] = [
    ("member Owner", "Owner", Expect::Both),
    ("member Admin", "Admin", Expect::Both),
    ("member Manager", "Manager", Expect::ManagerOnly),
    ("member Viewer", "Viewer", Expect::Neither),
    ("member with an unknown role", "Superuser", Expect::Neither),
    ("member with a lower-case role", "manager", Expect::Neither),
    ("member with an empty role", "", Expect::Neither),
];

/// A disposable database with one cluster (owner `owner`), one server of it and a member row per
/// `(user, role)`; the users exist as `app_users` rows (the foreign keys).
async fn small_world(members: &[(Uuid, &str)]) -> (TestApp, Uuid, Uuid, Uuid) {
    let db = TestDb::create().await.expect("a test database");
    let client = connect_postgres(db.url(), "server-role-gates")
        .await
        .expect("connect to the test database");
    let (owner, cluster, server) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let user = |id: Uuid| {
        format!(
            "INSERT INTO app_users (id, email, password, name, is_admin) \
             VALUES ('{id}', '{id}@gate.test', 'x', 'u', false)"
        )
    };
    client.batch_execute(&user(owner)).await.unwrap();
    client
        .batch_execute(&format!(
            "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
             VALUES ('{cluster}', '{owner}', 'c', 300)"
        ))
        .await
        .unwrap();
    client
        .batch_execute(&format!(
            "INSERT INTO servers (id, cluster_id, name) VALUES ('{server}', '{cluster}', 's')"
        ))
        .await
        .unwrap();
    for (id, role) in members {
        client.batch_execute(&user(*id)).await.unwrap();
        client
            .batch_execute(&format!(
                "INSERT INTO cluster_members (cluster_id, user_id, role) \
                 VALUES ('{cluster}', '{id}', '{role}')"
            ))
            .await
            .unwrap();
    }
    (TestApp::with_database(db).await, owner, cluster, server)
}

/// The refusal of the integrity / forensic READ gate (VEZHA-216) is a 403 with a code and a text of
/// its own: 0x000B000B says "change integrity watches or run forensic scans", which is not what a
/// Viewer did on a read route, and no other gate may share the code.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_forensics_read_gate_refuses_a_viewer_with_its_own_code_and_text() {
    let (viewer, manager) = (Uuid::new_v4(), Uuid::new_v4());
    let (app, _owner, cluster, server) = small_world(&[(viewer, "Viewer")]).await;
    let state = app.state.clone();
    let denied = verify_server_forensics_read_access(&state, server, &caller(viewer, false))
        .await
        .unwrap_err();
    assert_eq!(
        (denied.status, denied.code, denied.message.as_str()),
        (
            StatusCode::FORBIDDEN,
            0x000B000D,
            "Manager, Admin or Owner role required to read integrity watches, snapshots, diffs and forensic reports on a server"
        )
    );
    let write = verify_server_forensics_write_access(&state, server, &caller(viewer, false))
        .await
        .unwrap_err();
    assert_ne!(denied.code, write.code);
    assert_ne!(denied.message, write.message);
    // the lowest role that passes is Manager, not Admin: a member row added in SQL after the
    // refusal is seen by the very next call (there is no map to go stale)
    let probe = connect_postgres(app.db.as_ref().unwrap().url(), "server-role-gates-add")
        .await
        .unwrap();
    probe
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name, is_admin) \
             VALUES ('{manager}', '{manager}@gate.test', 'x', 'u', false); \
             INSERT INTO cluster_members (cluster_id, user_id, role) \
             VALUES ('{cluster}', '{manager}', 'Manager')"
        ))
        .await
        .unwrap();
    assert_eq!(
        verify_server_forensics_read_access(&state, server, &caller(manager, false))
            .await
            .unwrap(),
        cluster
    );
}

/// The gate of the three operations that can blind the monitoring (VEZHA-211) has a code and a text
/// of its own: a Manager keeps the other write gate but is refused here, Admin and Owner pass, and
/// neither of the two codes it could be confused with (0x000B000B, 0x000B0009) is used.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_integrity_admin_gate_refuses_a_manager_with_its_own_code_and_text() {
    let (manager, admin, viewer) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let (app, owner, cluster, server) =
        small_world(&[(manager, "Manager"), (admin, "Admin"), (viewer, "Viewer")]).await;
    let state = app.state.clone();
    let denied = verify_server_integrity_admin_access(&state, server, &caller(manager, false))
        .await
        .unwrap_err();
    assert_eq!(
        (denied.status, denied.code, denied.message.as_str()),
        (
            StatusCode::FORBIDDEN,
            0x000B000E,
            "Admin or Owner role required to change or delete integrity watches or reset the baseline"
        )
    );
    // the same Manager still passes the write gate of create / snapshot / diff / forensic scan
    assert_eq!(
        verify_server_forensics_write_access(&state, server, &caller(manager, false))
            .await
            .unwrap(),
        cluster
    );
    let write = verify_server_forensics_write_access(&state, server, &caller(viewer, false))
        .await
        .unwrap_err();
    assert_eq!(write.code, 0x000B000B);
    let remote = verify_server_admin_access(&state, server, &caller(manager, false))
        .await
        .unwrap_err();
    for other in [&write, &remote] {
        assert_ne!(denied.code, other.code);
        assert_ne!(denied.message, other.message);
    }
    // the lowest role that passes is Admin
    for (who, is_admin) in [(admin, false), (owner, false), (Uuid::new_v4(), true)] {
        assert_eq!(
            verify_server_integrity_admin_access(&state, server, &caller(who, is_admin))
                .await
                .unwrap(),
            cluster
        );
    }
}

/// The swagger entries of the nine integrity / forensic WRITE routes (VEZHA-211) say what the code
/// does: each is registered in main.rs with that method and handler, the handler calls the gate
/// the spec names, and the 403 describes the code of THAT gate (and not the other write gate's).
#[test]
fn the_swagger_entries_of_the_nine_integrity_writes_match_the_router_and_the_gates() {
    let full = crate::source_corpus::MAIN.replace("\r\n", "\n");
    let source = &full[..full
        .rfind("\n#[cfg(test)]\nmod tests {")
        .expect("the tests module of main.rs")];
    let spec: serde_json::Value =
        serde_json::from_str(include_str!("swagger.json")).expect("swagger.json is JSON");
    let body_of = |name: &str| -> String {
        let at = source
            .find(&format!("async fn {name}("))
            .unwrap_or_else(|| panic!("no async fn {name}"));
        source[at..].split("\n}\n").next().unwrap().to_string()
    };
    let code_of_gate = |gate: &str| -> String {
        let body = body_of(gate);
        let at = body
            .find("0x000B")
            .unwrap_or_else(|| panic!("{gate} has no 0x000B code"));
        body[at..at + 10].to_string()
    };
    const WRITE_GATE: &str = "verify_server_forensics_write_access";
    const ADMIN_GATE: &str = "verify_server_integrity_admin_access";
    let servers = "/api/clusters/{cluster_id}/servers/{server_id}";
    let routes: [(&str, String, &str, &str); 9] = [
        (
            "post",
            format!("{servers}/integrity/watches"),
            "integrity_watch_create",
            WRITE_GATE,
        ),
        (
            "put",
            format!("{servers}/integrity/watches/{{watch_id}}"),
            "integrity_watch_update",
            ADMIN_GATE,
        ),
        (
            "delete",
            format!("{servers}/integrity/watches/{{watch_id}}"),
            "integrity_watch_delete",
            ADMIN_GATE,
        ),
        (
            "post",
            format!("{servers}/integrity/watches/{{watch_id}}/reset-baseline"),
            "integrity_reset_baseline",
            ADMIN_GATE,
        ),
        (
            "post",
            format!("{servers}/integrity/watches/{{watch_id}}/snapshots/run-now"),
            "integrity_snapshot_run_now",
            WRITE_GATE,
        ),
        (
            "post",
            format!("{servers}/integrity/watches/{{watch_id}}/diff"),
            "integrity_diff_start",
            WRITE_GATE,
        ),
        (
            "delete",
            format!("{servers}/integrity/watches/{{watch_id}}/diff/{{report_id}}"),
            "integrity_diff_delete",
            WRITE_GATE,
        ),
        (
            "post",
            format!("{servers}/web-stats/forensic-report"),
            "forensic_start",
            WRITE_GATE,
        ),
        (
            "delete",
            format!("{servers}/web-stats/forensic-report/{{report_id}}"),
            "forensic_delete",
            WRITE_GATE,
        ),
    ];
    assert_eq!(code_of_gate(WRITE_GATE), "0x000B000B");
    assert_eq!(code_of_gate(ADMIN_GATE), "0x000B000E");
    for (method, path, handler, gate) in &routes {
        // the router: the path literal is followed by this method on this handler
        let at = source
            .find(&format!("\"{path}\","))
            .unwrap_or_else(|| panic!("{path} is not routed"));
        let registration = &source[at..at + 220];
        assert!(
            registration.contains(&format!("{method}({handler})")),
            "{path}: the router does not send {method} to {handler}: {registration}"
        );
        // the handler: its gate is the one this table says
        let body = body_of(handler);
        for other in [WRITE_GATE, ADMIN_GATE] {
            assert_eq!(
                body.contains(&format!("{other}(&state")),
                other == *gate,
                "{handler} and {other}"
            );
        }
        // the spec: the operation exists and its 403 names the code of that gate, not the other's
        let operation = &spec["paths"][path.as_str()][method];
        assert!(
            operation.is_object(),
            "{method} {path} is not in swagger.json"
        );
        let forbidden = operation["responses"]["403"]["description"]
            .as_str()
            .unwrap_or_else(|| panic!("{method} {path} documents no 403"));
        let (own, foreign) = if *gate == ADMIN_GATE {
            ("0x000B000E", "0x000B000B")
        } else {
            ("0x000B000B", "0x000B000E")
        };
        assert_eq!(code_of_gate(gate), own);
        assert!(forbidden.contains(own), "{method} {path}: {forbidden}");
        assert!(!forbidden.contains(foreign), "{method} {path}: {forbidden}");
        assert!(forbidden.contains("0x00030022") && forbidden.contains("0x000D0032"));
    }
}

/// The join and reconnect OTP routes (VEZHA-197) are cluster-level, not server-level, so they do
/// not go through the four gates above; they share ONE minimum role, `OTP_MINT_MIN_ROLE`, and the
/// one comparison `caller_may_mint_otp` on the same ladder. The HTTP tests of both routes are in
/// `http_characterization_clusters_tests`; this pins the ladder itself, the fail-closed cases and
/// the refusal text, so that a change of the constant is a visible, deliberate edit.
#[test]
fn the_otp_minimum_role_is_admin_on_the_ladder_and_unknown_roles_are_refused() {
    assert_eq!(
        OTP_MINT_MIN_ROLE, "Admin",
        "the working decision of VEZHA-197"
    );
    for (role, allowed) in [
        ("Owner", true),
        ("Admin", true),
        ("Manager", false),
        ("Viewer", false),
        ("Superuser", false),
        ("admin", false),
        ("", false),
    ] {
        assert_eq!(
            caller_may_mint_otp(Some(cluster_role_rank(role))),
            allowed,
            "role {role:?}"
        );
    }
    assert!(!caller_may_mint_otp(None), "no role at all");
    assert!(!caller_may_mint_otp(Some(u8::MAX)));
    let denied = otp_role_denied(
        &caller(Uuid::new_v4(), false),
        GateResource::Cluster(Uuid::new_v4()),
        Some(cluster_role_rank("Viewer")),
        0x0003002A,
        "generate a server join OTP",
    );
    assert_eq!(
        (denied.status, denied.code, denied.message.as_str()),
        (
            StatusCode::FORBIDDEN,
            0x0003002A,
            "Admin role or higher required to generate a server join OTP"
        )
    );
}

/// The audit row of an integrity / forensic write follows what the agent REPORTED: the agent
/// answers `success: true` to every command and puts a refusal in the output (VEZHA-104 tech
/// lead review; `agent/src/integrity.rs`, `agent/src/grpc/stream.rs`).
#[test]
fn the_agent_reply_of_a_refused_integrity_write_is_not_accepted() {
    use serde_json::json;
    let accepted = [
        json!({"ok": true, "watchId": "w1", "baselineBuilding": true}),
        json!({"ok": true}),
        json!({"ok": true, "note": "watch did not exist"}),
        json!({"reportId": "r1"}),
        json!({"stub": true, "commandType": 25}),
        json!({"error": null}),
        json!({}),
    ];
    for reply in accepted {
        assert!(agent_reply_accepted(&reply), "{reply} must be accepted");
    }
    let refused = [
        json!({"ok": false, "error": "path must be absolute"}),
        json!({"ok": false}),
        json!({"error": "from snapshot not found: baseline"}),
        json!({"ok": true, "error": "partial"}),
    ];
    for reply in refused {
        assert!(!agent_reply_accepted(&reply), "{reply} must be refused");
    }
}

/// No-op replies (VEZHA-211): the two accepted replies of the real agent that say nothing changed
/// leave no audit row, and nothing else is read as a no-op.
#[test]
fn the_agent_replies_that_changed_nothing_are_the_two_the_agent_sends() {
    use serde_json::json;
    for reply in [
        json!({"ok": true, "note": "watch did not exist"}),
        json!({"ok": true, "started": false, "busy": true}),
        // the forensic delete of a report that is gone (agent/src/metrics/webstats.rs)
        json!({"ok": true, "note": "report not found"}),
    ] {
        assert!(agent_reply_accepted(&reply), "{reply} is an accepted reply");
        assert!(
            agent_reply_changed_nothing(&reply),
            "{reply} changed nothing"
        );
    }
    for reply in [
        json!({"ok": true}),
        json!({"ok": true, "started": true}),
        json!({"ok": true, "baselineBuilding": true}),
        json!({"ok": true, "watchId": "w1", "baselineBuilding": true}),
        json!({"reportId": "r1"}),
        json!({"ok": true, "note": "something else"}),
        json!({"started": "no"}),
        json!({}),
    ] {
        assert!(
            !agent_reply_changed_nothing(&reply),
            "{reply} did something"
        );
    }
}

/// Which failed calls leave an outcome-unknown row (VEZHA-211): exactly those that ended after the
/// command was sent, with no usable answer.
#[test]
fn only_a_timeout_or_an_unparsable_reply_is_an_unknown_outcome() {
    let error = |code: u64| ApiError {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        code,
        message: "irrelevant".into(),
        retry_after: None,
    };
    for (code, reason) in [
        (0x000D0013, "timeout"),
        (0x000D0015, "timeout"),
        (0x000D0034, "unparsable_reply"),
        (0x00FF000D, "unparsable_reply"),
    ] {
        assert_eq!(
            unknown_outcome_reason(&error(code)),
            Some(reason),
            "{code:#x}"
        );
    }
    // the command never left (no agent, a failed subscribe, flush or publish), the agent said
    // `success: false`, the hub failed to send: not recorded
    for code in [
        0x000D0011, 0x000D0012, 0x000D0009, 0x000D000A, 0x000D000B, 0x000D0033, 0x000B000E,
        0x00030022,
    ] {
        assert_eq!(unknown_outcome_reason(&error(code)), None, "{code:#x}");
    }
    // 0x000D0008 is shared: the hub lost the waiter AFTER sending (unknown), or failed to send
    // (the command never left): told apart by the hub's text, which is not changed
    let hub_error = |message: &str| ApiError {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        code: 0x000D0008,
        message: message.into(),
        retry_after: None,
    };
    assert_eq!(
        unknown_outcome_reason(&hub_error(crate::grpc_modes::COMMAND_WAITER_DROPPED)),
        Some("reply_lost")
    );
    assert_eq!(
        unknown_outcome_reason(&hub_error("Command waiter dropped")),
        Some("reply_lost"),
        "the client-visible text is part of the contract with the audit"
    );
    for message in ["Send to agent failed", "irrelevant", ""] {
        assert_eq!(
            unknown_outcome_reason(&hub_error(message)),
            None,
            "{message}"
        );
    }
    // the relay's reply subscription closed after the publish
    assert_eq!(
        unknown_outcome_reason(&error(0x000D0014)),
        Some("reply_lost")
    );
}

/// `with_grants_table`: `cluster_access_grants` is a table of older deployments that the business
/// schema never creates (the handlers fall back on "undefined table"); a grant holder acts as the
/// owner only where the table exists, and a member row wins over a grant (a Viewer who also holds
/// a grant stays a Viewer).
async fn database_world(with_grants_table: bool) {
    let db = TestDb::create().await.expect("a test database");
    let client = connect_postgres(db.url(), "server-role-gates")
        .await
        .expect("connect to the test database");
    let user = |id: Uuid| {
        format!(
            "INSERT INTO app_users (id, email, password, name, is_admin) \
             VALUES ('{id}', '{id}@gate.test', 'x', 'u', false)"
        )
    };
    let (owner, cluster, server) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    client.batch_execute(&user(owner)).await.unwrap();
    client
        .batch_execute(&format!(
            "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
             VALUES ('{cluster}', '{owner}', 'c', 300)"
        ))
        .await
        .unwrap();
    client
        .batch_execute(&format!(
            "INSERT INTO servers (id, cluster_id, name) VALUES ('{server}', '{cluster}', 's')"
        ))
        .await
        .unwrap();
    let mut cases = vec![
        Case {
            label: "cluster owner",
            auth: caller(owner, false),
            expect: Expect::Both,
        },
        Case {
            label: "platform admin, not a member",
            auth: caller(Uuid::new_v4(), true),
            expect: Expect::Both,
        },
        Case {
            label: "outsider",
            auth: caller(Uuid::new_v4(), false),
            expect: Expect::Outsider,
        },
    ];
    for (label, role, expect) in MEMBER_ROLES {
        let id = Uuid::new_v4();
        client.batch_execute(&user(id)).await.unwrap();
        client
            .batch_execute(&format!(
                "INSERT INTO cluster_members (cluster_id, user_id, role) \
                 VALUES ('{cluster}', '{id}', '{role}')"
            ))
            .await
            .unwrap();
        cases.push(Case {
            label,
            auth: caller(id, false),
            expect,
        });
    }
    let platform_viewer = Uuid::new_v4();
    client.batch_execute(&user(platform_viewer)).await.unwrap();
    client
        .batch_execute(&format!(
            "INSERT INTO cluster_members (cluster_id, user_id, role) \
             VALUES ('{cluster}', '{platform_viewer}', 'Viewer')"
        ))
        .await
        .unwrap();
    cases.push(Case {
        label: "platform admin who is a Viewer member",
        auth: caller(platform_viewer, true),
        expect: Expect::Both,
    });
    let (grant_only, grant_and_viewer) = (Uuid::new_v4(), Uuid::new_v4());
    client.batch_execute(&user(grant_only)).await.unwrap();
    client.batch_execute(&user(grant_and_viewer)).await.unwrap();
    client
        .batch_execute(&format!(
            "INSERT INTO cluster_members (cluster_id, user_id, role) \
             VALUES ('{cluster}', '{grant_and_viewer}', 'Viewer')"
        ))
        .await
        .unwrap();
    if with_grants_table {
        client
            .batch_execute(
                "CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL)",
            )
            .await
            .unwrap();
        client
            .batch_execute(&format!(
                "INSERT INTO cluster_access_grants (cluster_id, user_id) \
                 VALUES ('{cluster}', '{grant_only}'), ('{cluster}', '{grant_and_viewer}')"
            ))
            .await
            .unwrap();
        cases.push(Case {
            label: "grant holder without a member row",
            auth: caller(grant_only, false),
            expect: Expect::Both,
        });
        cases.push(Case {
            label: "grant holder who is also a Viewer member",
            auth: caller(grant_and_viewer, false),
            expect: Expect::Neither,
        });
    } else {
        cases.push(Case {
            label: "would-be grant holder, grants table absent",
            auth: caller(grant_only, false),
            expect: Expect::Outsider,
        });
        cases.push(Case {
            label: "Viewer member, grants table absent",
            auth: caller(grant_and_viewer, false),
            expect: Expect::Neither,
        });
    }
    let app = TestApp::with_database(db).await;
    assert_gates(&app.state, server, cluster, &cases).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn role_gates_follow_the_ladder_on_the_database_with_the_grants_table() {
    database_world(true).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn role_gates_follow_the_ladder_on_the_database_without_the_grants_table() {
    database_world(false).await;
}

/// Every handler that sends a command to an agent must call the gate of its command first. The
/// QA of VEZHA-216 found no sibling of the seven read routes, and this keeps it that way: every
/// handler of main.rs that reaches `execute_agent_command` / `run_agent_json_command` is
/// classified by the command it sends; a handler that sends a command nobody classified, sends
/// before it calls its gate, or sends without calling it, fails here, and so does a second way
/// to put a command on the wire.
#[test]
fn every_handler_that_sends_an_agent_command_calls_the_gate_of_its_command_first() {
    let full = crate::source_corpus::MAIN.replace("\r\n", "\n");
    let source = &full[..full
        .rfind("\n#[cfg(test)]\nmod tests {")
        .expect("the tests module of main.rs (this scan reads main.rs only: when the handlers move to other files, point it at those files)")];
    // (gate, command numbers): the seven reads of VEZHA-216, the writes of VEZHA-104 that stay at
    // Manager, the delete (26) and the baseline reset (27) at Admin (VEZHA-211), the container logs
    // (VEZHA-141) and the image prune (VEZHA-137). Command 25 is sent by two handlers (create and
    // update) that differ in their gate: it is classified for the create and the update is listed
    // as an override below.
    let classes: [(&str, &[i32]); 6] = [
        (
            "verify_server_forensics_read_access",
            &[21, 22, 24, 28, 30, 31, 34],
        ),
        (
            "verify_server_forensics_write_access",
            &[20, 23, 25, 29, 32, 33],
        ),
        ("verify_server_integrity_admin_access", &[26, 27]),
        ("verify_server_container_logs_access", &[15]),
        ("verify_server_manager_access", &[18]),
        // VEZHA-25 A4: the probe of the MCP administration (`MCP_PROBE`), after the gate of that administration
        ("admin_gate", &[38]),
    ];
    let overrides: [(&str, &str); 1] = [(
        "integrity_watch_update",
        "verify_server_integrity_admin_access",
    )];
    let mut overridden: Vec<String> = Vec::new();
    let mut seen: Vec<i32> = Vec::new();
    let mut variable_senders: Vec<String> = Vec::new();
    for item in source.split("\n}\n") {
        let Some(at) = item.find("async fn ") else {
            continue;
        };
        let signature = &item[at..];
        let name: String = signature["async fn ".len()..]
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if name.starts_with("execute_agent_command")
            || name == "run_agent_json_command"
            || name == "run_agent_json_command_audited"
            // VEZHA-25 A5: the sender of the MCP file tools, reached only through `mcp::tools::performed` after
            // `mcp::authz::authorize` (the token's grant and the minting user's CURRENT role, at every call)
            || name == "ask_mcp_agent"
        {
            continue; // the senders themselves
        }
        // `run_agent_json_command_audited(state, server_id, command, params, audit)` is the same
        // send with an audit row (VEZHA-211): the command is the third argument of all three
        for marker in [
            "run_agent_json_command(",
            "run_agent_json_command_audited(",
            "execute_agent_command(",
        ] {
            let mut from = 0;
            while let Some(found) = signature[from..].find(marker) {
                let call = from + found;
                from = call + marker.len();
                let command = signature[from..]
                    .split(',')
                    .nth(2)
                    .map(str::trim)
                    .unwrap_or_default()
                    .to_string();
                let gate_of = |needle: &str| signature.find(needle);
                match command.parse::<i32>() {
                    Ok(number) => {
                        seen.push(number);
                        let (class_gate, _) = classes
                            .iter()
                            .find(|(_, numbers)| numbers.contains(&number))
                            .unwrap_or_else(|| {
                                panic!("{name} sends command {number}, which no gate classifies")
                            });
                        let gate = match overrides.iter().find(|(handler, _)| *handler == name) {
                            Some((_, gate)) => {
                                overridden.push(name.clone());
                                gate
                            }
                            None => class_gate,
                        };
                        // a handler calls ITS gate and no other one of the classes
                        for (other, _) in &classes {
                            if other != gate {
                                assert!(
                                    gate_of(&format!("{other}(&state")).is_none(),
                                    "{name} (command {number}) calls {other}, its gate is {gate}"
                                );
                            }
                        }
                        let gate_at = gate_of(&format!("{gate}(&state"))
                            .unwrap_or_else(|| panic!("{name} sends {number} without {gate}"));
                        assert!(
                            gate_at < call,
                            "{name} calls {gate} AFTER sending command {number}"
                        );
                        assert!(
                            signature.find("require_user(").is_some_and(|u| u < gate_at),
                            "{name}: require_user comes before {gate}"
                        );
                    }
                    Err(_) => {
                        // the service and container control routes build the number from the action
                        variable_senders.push(name.clone());
                        let gate_at = gate_of("verify_server_manager_access(&state")
                            .unwrap_or_else(|| panic!("{name} sends {command} without the gate"));
                        assert!(gate_at < call, "{name}: the gate comes after the send");
                    }
                }
            }
        }
    }
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(
        seen,
        vec![
            15, 18, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 38
        ],
        "the command numbers the handlers send (a handler that moved out of main.rs or a new command: classify it above and add its gate)"
    );
    variable_senders.sort();
    variable_senders.dedup();
    assert_eq!(variable_senders, ["control_container", "control_service"]);
    overridden.sort();
    overridden.dedup();
    assert_eq!(
        overridden,
        ["integrity_watch_update"],
        "a handler named in `overrides` no longer sends a command (renamed or moved?)"
    );
    // exactly one way to put a command on the local stream, and the two NATS publishers
    // (the relay of execute_agent_command and the upgrade) are the only ones
    assert_eq!(
        source.matches(".send_command(").count(),
        1,
        "a second way to send a command to a connected agent"
    );
    // every integrity / forensic write goes through the audited sender: the nine routes, once each
    assert_eq!(
        source.matches("run_agent_json_command_audited(").count(),
        9 + 1, // the nine handlers and the definition
        "an integrity / forensic write that sends without the audit row, or a new one"
    );
    // (O1b: the subject is the registry's: the upgrade publishes through `nats_calls::publish_cmd`, the relay asks the bus with
    // `Subjects::cmd(server_id)`; nothing else builds a `cmd` subject in these files)
    // (VEZHA-36 O5b: the two publishers moved into the relay client, `agent_relay/client.rs`, which the corpus does not hold: the
    // handlers' files build no `cmd` subject any more, and the relay client has exactly the two it had)
    assert_eq!(
        source.matches("nats_calls::publish_cmd(").count()
            + source.matches("Subjects::cmd(server_id)").count(),
        0,
        "a handler publishes on vezha.cmd.* itself: it goes through the agent gateway"
    );
    let relay = include_str!("agent_relay/client.rs");
    assert_eq!(
        relay.matches("nats_calls::publish_cmd(").count()
            + relay.matches("Subjects::cmd(server)").count(),
        2,
        "a second publisher on vezha.cmd.*"
    );
}

/// VEZHA-217: the swagger documents the container, terminal and VNC routes at the path the router
/// serves (`/api/clusters/{cluster_id}/servers/{server_id}/...`, not the old `/api/servers/...`)
/// and the 403 each gate answers: its code AND its text, both checked against this source, so a
/// code or a text that changes in only one place fails here (the digest snapshot of the spec only
/// says "changed").
#[test]
fn swagger_documents_the_gated_server_routes_at_their_real_paths_with_their_403_codes() {
    let source = crate::source_corpus::MAIN;
    let spec: serde_json::Value = serde_json::from_str(SWAGGER_SPEC_JSON).expect("swagger JSON");
    let base = "/api/clusters/{cluster_id}/servers/{server_id}";
    let admin = (
        "0x000B0009",
        "Admin or Owner role required for remote-control sessions",
    );
    let logs = (
        "0x000B000C",
        "Admin or Owner role required to read container logs on a server",
    );
    let manager = (
        "0x000B000A",
        "Manager, Admin or Owner role required to control services and docker on a server",
    );
    let routes = [
        ("docker/containers/{container_id}/{action}", "post", manager),
        ("docker/containers/{container_id}/logs", "get", logs),
        ("docker/containers/{container_id}/exec", "get", admin),
        ("docker/images/prune", "post", manager),
        // VEZHA-198: the service-control route (stale `/api/servers/...` path before)
        ("services/{service_name}/{action}", "post", manager),
        ("terminal", "get", admin),
        ("vnc", "get", admin),
    ];
    for (tail, method, (code, text)) in routes {
        let path = format!("{base}/{tail}");
        assert!(
            source.contains(&format!("\"{path}\"")),
            "{path} is not a route of this backend"
        );
        let denial = &spec["paths"][path.as_str()][method]["responses"]["403"]["description"];
        let denial = denial.as_str().unwrap_or_else(|| panic!("{path}: no 403"));
        assert!(denial.contains(code), "{path}: {denial}");
        assert!(denial.contains(text), "{path}: {denial}");
        // the code and the text are the ones a gate of this backend really answers
        assert!(source.contains(code), "{code} is not used by this backend");
        assert!(
            source.contains(&format!("\"{text}\"")),
            "{text} is not a gate text"
        );
    }
    // the container list has no gate of its own: only its path was wrong
    assert!(spec["paths"][format!("{base}/docker/containers").as_str()]["get"].is_object());
    for stale in [
        "/api/servers/{server_id}/docker/containers",
        "/api/servers/{server_id}/docker/containers/{container_id}/logs",
        "/api/servers/{server_id}/terminal",
        "/api/servers/{server_id}/vnc",
        "/api/servers/{server_id}/services",
        "/api/servers/{server_id}/services/{service_name}/{action}",
    ] {
        assert!(spec["paths"].get(stale).is_none(), "{stale} is back");
    }
    // VEZHA-198: the service-control route documents its fixed 501, with the code and the text
    // the handler answers (both checked against this source and `codes.rs`)
    let control = &spec["paths"][format!("{base}/services/{{service_name}}/{{action}}").as_str()]["post"]
        ["responses"]["501"]["description"];
    let control = control
        .as_str()
        .expect("the service-control route documents a 501");
    assert!(control.contains("0x00030030"), "{control}");
    assert!(
        control.contains("service control is not implemented by the agent"),
        "{control}"
    );
    assert!(
        include_str!("codes.rs").contains("ERR_SERVICE_CONTROL_NOT_IMPLEMENTED: u64 = 0x00030030")
    );
    assert!(source.contains("\"service control is not implemented by the agent\""));
}

/// VEZHA-129: the twelve integrity handlers call the integrity licence gate (own refusal text, a
/// platform admin exempt) and the four forensic handlers keep the forensics gate; the gate comes
/// right after the role gate and before anything is validated or sent. A handler that goes back
/// to the shared gate, or a forensic one that moves to the integrity gate, fails here. The two
/// texts are fixed and name their own feature, over the one code `0x000D0032`.
#[test]
fn the_integrity_handlers_use_the_integrity_licence_gate_and_the_forensic_ones_keep_theirs() {
    let full = crate::source_corpus::MAIN.replace("\r\n", "\n");
    let source = &full[..full
        .rfind("\n#[cfg(test)]\nmod tests {")
        .expect("the tests module of main.rs")];
    let handler = |name: &str| -> String {
        let at = source
            .find(&format!("async fn {name}("))
            .unwrap_or_else(|| panic!("no async fn {name}"));
        source[at..].split("\n}\n").next().unwrap().to_string()
    };
    const INTEGRITY: [&str; 12] = [
        "integrity_watch_list",
        "integrity_watch_create",
        "integrity_watch_get",
        "integrity_watch_update",
        "integrity_watch_delete",
        "integrity_reset_baseline",
        "integrity_snapshot_list",
        "integrity_snapshot_run_now",
        "integrity_diff_start",
        "integrity_diff_status",
        "integrity_diff_fetch",
        "integrity_diff_delete",
    ];
    const FORENSIC: [&str; 4] = [
        "forensic_start",
        "forensic_status",
        "forensic_fetch",
        "forensic_delete",
    ];
    for name in INTEGRITY {
        let body = handler(name);
        let gate = body
            .find("require_integrity_license(&state, server_id, &auth)")
            .unwrap_or_else(|| panic!("{name} does not call require_integrity_license"));
        assert!(
            !body.contains("require_total_license("),
            "{name} calls the forensics licence gate"
        );
        let role = body
            .find("verify_server_")
            .unwrap_or_else(|| panic!("{name} has no role gate"));
        assert!(
            role < gate,
            "{name}: the licence gate comes before the role gate"
        );
        for later in ["validate_", "run_agent_json_command"] {
            if let Some(at) = body.find(later) {
                assert!(gate < at, "{name}: {later} comes before the licence gate");
            }
        }
    }
    for name in FORENSIC {
        let body = handler(name);
        assert!(
            body.contains("require_total_license(&state, server_id)"),
            "{name} lost the forensics licence gate"
        );
        assert!(
            !body.contains("require_integrity_license("),
            "{name} calls the integrity licence gate"
        );
    }
    // every call of the shared gate in main.rs is one of the four forensic handlers
    assert_eq!(
        source
            .matches("require_total_license(&state, server_id)")
            .count(),
        FORENSIC.len()
    );
    assert_eq!(
        source
            .matches("require_integrity_license(&state, server_id, &auth)")
            .count(),
        INTEGRITY.len()
    );
    // the texts: one per feature, the code shared
    assert_eq!(
        INTEGRITY_LICENSE_REFUSAL,
        "Directory integrity monitoring requires the Total license"
    );
    assert!(!INTEGRITY_LICENSE_REFUSAL.contains("forensics"));
    assert!(source.contains("\"Web log forensics requires the Total license\""));
    assert_eq!(
        source
            .matches("ApiError::forbidden(0x000D0032, refusal)")
            .count(),
        1,
        "one place builds the licence refusal, for both gates"
    );
}

/// VEZHA-129 QA: the platform-admin exemption lives in ONE place and is exactly the request's
/// `auth.is_admin` (the verified token claim, as `require_license_of_cluster_owner_db`): the
/// integrity gate returns early on it and otherwise goes through the shared check with the
/// integrity text; the forensics gate and the shared check never look at the caller. A change
/// that widens the exemption (any other test of `auth`, the stored flag, `true`), moves it
/// after the licence read, or lets the forensics gate or the shared check read `auth`, fails here.
#[test]
fn the_platform_admin_exemption_is_only_the_request_claim_and_only_on_the_integrity_gate() {
    let full = crate::source_corpus::MAIN.replace("\r\n", "\n");
    let source = &full[..full
        .rfind("\n#[cfg(test)]\nmod tests {")
        .expect("the tests module of main.rs")];
    let function = |name: &str| -> String {
        let at = source
            .find(&format!("async fn {name}("))
            .unwrap_or_else(|| panic!("no async fn {name}"));
        source[at..].split("\n}\n").next().unwrap().to_string()
    };
    let integrity = function("require_integrity_license");
    let compact: String = integrity.split_whitespace().collect();
    assert!(
        compact.contains("{ifauth.is_admin{returnOk(());}require_total_license_or_refuse(state,server_id,INTEGRITY_LICENSE_REFUSAL).await"),
        "the integrity gate is `if auth.is_admin {{ return Ok(()) }}`, then the shared check with the \
         integrity text, and nothing else: {integrity}"
    );
    assert_eq!(
        integrity.matches("auth").count(),
        2,
        "the exemption reads `auth` once (plus the parameter): {integrity}"
    );
    for name in ["require_total_license", "require_total_license_or_refuse"] {
        let body = function(name);
        for caller_test in ["auth", "is_admin", "is_platform_admin", "user_id"] {
            assert!(
                !body.contains(caller_test),
                "{name} looks at the caller ({caller_test}): the forensics gate has no exemption"
            );
        }
    }
}
