//! VEZHA-198 (BERSERK run 2, stage 2, group C): the tests the service-control 501 and the VEZHA-104
//! route table owed.
//!
//! * `control_service` answers the fixed 501 `0x00030030` AFTER every gate (401, 404, 403 role, name
//!   400, the agent's own service 403, action 400) and BEFORE anything is sent or written: no audit
//!   row, nothing on the agent's stream, nothing on the NATS relay; a Viewer never reaches it.
//! * The 501 is one switch (`SERVICE_CONTROL_NOT_IMPLEMENTED`). The code behind it (the agent round
//!   trip and the VEZHA-142 audit of `ServiceStart` / `ServiceStop` / `ServiceRestart`) is DORMANT
//!   while the switch is on: a test cannot flip a `const` of the production binary, and a run-time
//!   switch would race every other service-control test of the process. DECISION (stage 2): it is
//!   recorded as intentionally dormant (TESTING.md), kept readable by `the_501_is_one_switch_...`
//!   (the order of the gates, the flag and the dormant agent call / audit write in the source) and
//!   its old assertions are in `git log -p` (the five audit tests of VEZHA-142); flipping the
//!   switch makes them red-then-restorable exactly as TESTING.md says.
//! * The VEZHA-104 table: the 16 integrity and forensic routes and the role each one needs, as a
//!   test: read from the handlers' source (plain) and run as a role matrix (database tier).

use std::collections::BTreeMap;

use axum::http::StatusCode;

use super::*;
use crate::http_harness::TestRequest;

const BASE: &str = "/api/clusters/{cluster_id}/servers/{server_id}/services";
const SERVICE_AUDIT_ACTIONS: &str = "SELECT count(*)::text FROM audit_log WHERE action IN \
    ('ServiceStart', 'ServiceStop', 'ServiceRestart')";

fn service(name: &str, action: &str) -> String {
    format!("{BASE}/{name}/{action}")
}

async fn total_rows(built: &Built) -> usize {
    scalar(built, "SELECT count(*)::text FROM audit_log")
        .await
        .parse()
        .unwrap()
}

fn text_of(response: &crate::http_harness::HttpResponse) -> (StatusCode, String, String) {
    let json = response.json();
    (
        response.status,
        json["code"].as_str().unwrap_or("-").to_string(),
        json["error"].as_str().unwrap_or("-").to_string(),
    )
}

/// What every call below must answer, as `(who, path, status, code)`; `None` is anonymous.
fn gate_cells() -> Vec<(&'static str, Option<Who>, String, StatusCode, &'static str)> {
    use StatusCode as S;
    let ok = service("nginx.service", "restart");
    vec![
        // 401: before anything
        ("anonymous", None, ok.clone(), S::UNAUTHORIZED, "*"),
        // 403 role: a Viewer is refused whatever it asks for (it never reaches the name, the
        // agent-service or the action check, let alone the 501)
        ("viewer", Some(Who::Viewer), ok.clone(), S::FORBIDDEN, "0x000B000A"),
        ("viewer bad name", Some(Who::Viewer), service("a%3Bb", "restart"), S::FORBIDDEN, "0x000B000A"),
        ("viewer agent service", Some(Who::Viewer), service("vezha-agent.service", "stop"), S::FORBIDDEN, "0x000B000A"),
        ("viewer bad action", Some(Who::Viewer), service("nginx.service", "reload"), S::FORBIDDEN, "0x000B000A"),
        // 404: an unknown server (the path names none)
        (
            "unknown server",
            Some(Who::Owner),
            "/api/clusters/{cluster_id}/servers/00000000-0000-4000-8000-00000000dead/services/nginx.service/restart".to_string(),
            S::NOT_FOUND,
            "*",
        ),
        // 400 name, 403 agent service, 400 action: each decided before the 501
        ("name", Some(Who::Owner), service("a%3Bb", "restart"), S::BAD_REQUEST, "0x00030028"),
        ("agent service", Some(Who::Owner), service("vezha-agent.service", "stop"), S::FORBIDDEN, "0x0003001F"),
        ("action", Some(Who::Owner), service("nginx.service", "reload"), S::BAD_REQUEST, "0x00030020"),
        // everything accepted: the fixed 501 (every role that may control, every action)
        ("manager", Some(Who::Manager), ok.clone(), S::NOT_IMPLEMENTED, "0x00030030"),
        ("cluster admin", Some(Who::ClusterAdmin), service("nginx.service", "start"), S::NOT_IMPLEMENTED, "0x00030030"),
        ("owner", Some(Who::Owner), service("nginx.service", "stop"), S::NOT_IMPLEMENTED, "0x00030030"),
        ("platform admin", Some(Who::Admin), ok, S::NOT_IMPLEMENTED, "0x00030030"),
    ]
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_501_comes_after_every_gate_and_before_the_agent_and_the_audit_row() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let agent = built.agent.as_ref().unwrap();
    let mark = agent.mark();
    let seeded = total_rows(&built).await;
    for (label, who, path, status, code) in gate_cells() {
        let response = call(&built, who, "POST", &path, None).await;
        let (got, got_code, text) = text_of(&response);
        assert_eq!(got, status, "{label}: {path}: {text}");
        if code != "*" {
            assert_eq!(got_code, code, "{label}: {text}");
        }
        if status == StatusCode::NOT_IMPLEMENTED {
            assert_eq!(
                text, "service control is not implemented by the agent",
                "{label}"
            );
            assert_eq!(response.status.as_u16(), 501);
        }
    }
    // nothing was written, by any cell, and nothing reached the agent's stream
    assert_eq!(scalar(&built, SERVICE_AUDIT_ACTIONS).await, "0");
    assert_eq!(total_rows(&built).await, seeded, "no audit row at all");
    let commands: Vec<_> = sent_since(agent, mark)
        .into_iter()
        .filter(|received| matches!(received, Received::Command { .. }))
        .collect();
    assert!(commands.is_empty(), "the agent was sent {commands:?}");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_501_publishes_nothing_on_the_nats_relay_and_a_viewer_never_reaches_it() {
    let dirs = TestDirs::create();
    let built = build_database_app(
        &SUITE,
        Env::Nats(crate::characterization::AgentReply::Json),
        &dirs,
    )
    .await;
    let nats = built.nats.as_ref().unwrap();
    let seeded = total_rows(&built).await;
    for action in ["start", "stop", "restart"] {
        for who in [Who::Manager, Who::ClusterAdmin, Who::Owner, Who::Admin] {
            let response = call(
                &built,
                Some(who),
                "POST",
                &service("nginx.service", action),
                None,
            )
            .await;
            assert_eq!(
                (response.status, code_of(&response).as_deref()),
                (StatusCode::NOT_IMPLEMENTED, Some("0x00030030")),
                "{who:?} {action}: {}",
                response.text()
            );
        }
        // the exact denial of each caller (BERSERK fix batch: it was "a client error and not 501",
        // which a 400 or a 404 in place of the 403 would pass): 403 and the code of its gate
        for (who, code) in CONTROL_DENIED {
            let response = call(
                &built,
                Some(who),
                "POST",
                &service("nginx.service", action),
                None,
            )
            .await;
            assert_eq!(
                (response.status, code_of(&response).as_deref()),
                (StatusCode::FORBIDDEN, Some(code)),
                "{who:?} {action}: {}",
                response.text()
            );
        }
    }
    assert!(
        nats.published_on("vezha.cmd.").is_empty(),
        "nothing was published to the relay: {:?}",
        nats.published_on("vezha.cmd.")
    );
    assert_eq!(total_rows(&built).await, seeded, "no audit row at all");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn head_and_options_on_the_service_control_route_are_not_the_501_and_send_nothing() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let agent = built.agent.as_ref().unwrap();
    let mark = agent.mark();
    let seeded = total_rows(&built).await;
    let path = built
        .fixture
        .as_ref()
        .unwrap()
        .resolve(&service("nginx.service", "restart"));
    let token = built
        .app
        .stub
        .mint(&token_spec(Who::Owner, built.fixture.as_ref()));
    for method in ["HEAD", "OPTIONS", "GET", "PUT", "DELETE"] {
        let response = built
            .app
            .fetch(
                TestRequest::new(method, &path)
                    .client_ip(&next_client_ip())
                    .bearer(&token),
            )
            .await;
        assert_ne!(
            response.status,
            StatusCode::NOT_IMPLEMENTED,
            "{method} reached the handler of the POST route"
        );
        assert!(
            response.status.is_client_error(),
            "{method}: {}",
            response.status
        );
    }
    assert_eq!(total_rows(&built).await, seeded);
    assert!(
        sent_since(agent, mark)
            .iter()
            .all(|received| !matches!(received, Received::Command { .. }))
    );
}

/// The function of `main.rs` named `name`, from its signature to the closing brace at column 0.
fn function<'a>(source: &'a str, name: &str) -> &'a str {
    let at = source
        .find(&format!("async fn {name}("))
        .unwrap_or_else(|| panic!("no async fn {name}"));
    source[at..].split("\n}\n").next().unwrap()
}

#[test]
fn the_501_is_one_switch_placed_after_the_gates_and_before_the_agent_call_and_the_audit_write() {
    let source = include_str!("../main.rs").replace("\r\n", "\n");
    let handler = function(&source, "control_service");
    // the order of the calls of the handler: the 501 is the LAST decision before the dormant code
    let marks = [
        "require_user(",
        "require_server_in_path_cluster(",
        "verify_server_manager_access(",
        "validate_service_name(",
        "is_agent_service(",
        "\"Invalid action; use start, stop, or restart\"",
        "if SERVICE_CONTROL_NOT_IMPLEMENTED {",
        "ERR_SERVICE_CONTROL_NOT_IMPLEMENTED",
        "execute_agent_command(",
        "audit_server_write(",
    ];
    let mut last = 0;
    for mark in marks {
        let at = handler
            .find(mark)
            .unwrap_or_else(|| panic!("control_service lost {mark}"));
        assert!(at >= last, "{mark} moved before the call above it");
        last = at;
    }
    // exactly one switch use in the handler, one definition, and it is ON: the dormant agent round
    // trip and the VEZHA-142 audit write are behind it and nothing else decides the 501
    assert_eq!(
        handler
            .matches("if SERVICE_CONTROL_NOT_IMPLEMENTED {")
            .count(),
        1
    );
    assert!(source.contains("const SERVICE_CONTROL_NOT_IMPLEMENTED: bool = true;"));
    assert_eq!(
        source.matches("if SERVICE_CONTROL_NOT_IMPLEMENTED").count(),
        1
    );
    // the dormant audit keeps its three actions (the tests that come back with the flag name them)
    for action in ["ServiceStart", "ServiceStop", "ServiceRestart"] {
        assert!(handler.contains(&format!("\"{action}\"")), "{action}");
    }
}

// ---- VEZHA-104: the role each of the 16 integrity and forensic routes needs ----------------------

#[derive(Clone, Copy, Debug, PartialEq)]
enum Needs {
    /// `verify_server_forensics_write_access`: Manager or higher, `0x000B000B`.
    ManagerWrite,
    /// `verify_server_forensics_read_access`: Manager or higher, `0x000B000D`.
    ManagerRead,
    /// `verify_server_integrity_admin_access`: Admin or higher, `0x000B000E`.
    AdminWrite,
}

/// The table of TESTING.md ("VEZHA-104 routes: the role each one needs today"), by handler.
const ROLE_TABLE: [(&str, Needs); 16] = [
    ("forensic_start", Needs::ManagerWrite),
    ("forensic_status", Needs::ManagerRead),
    ("forensic_delete", Needs::ManagerWrite),
    ("forensic_fetch", Needs::ManagerRead),
    ("integrity_watch_list", Needs::ManagerRead),
    ("integrity_watch_create", Needs::ManagerWrite),
    ("integrity_watch_get", Needs::ManagerRead),
    ("integrity_watch_update", Needs::AdminWrite),
    ("integrity_watch_delete", Needs::AdminWrite),
    ("integrity_reset_baseline", Needs::AdminWrite),
    ("integrity_snapshot_list", Needs::ManagerRead),
    ("integrity_snapshot_run_now", Needs::ManagerWrite),
    ("integrity_diff_start", Needs::ManagerWrite),
    ("integrity_diff_status", Needs::ManagerRead),
    ("integrity_diff_delete", Needs::ManagerWrite),
    ("integrity_diff_fetch", Needs::ManagerRead),
];

impl Needs {
    fn gate(self) -> &'static str {
        match self {
            Needs::ManagerWrite => "verify_server_forensics_write_access",
            Needs::ManagerRead => "verify_server_forensics_read_access",
            Needs::AdminWrite => "verify_server_integrity_admin_access",
        }
    }
    fn rank(self) -> &'static str {
        match self {
            Needs::ManagerWrite | Needs::ManagerRead => "Manager",
            Needs::AdminWrite => "Admin",
        }
    }
    fn code(self) -> &'static str {
        match self {
            Needs::ManagerWrite => "0x000B000B",
            Needs::ManagerRead => "0x000B000D",
            Needs::AdminWrite => "0x000B000E",
        }
    }
}

#[test]
fn each_of_the_16_integrity_and_forensic_handlers_uses_the_gate_of_the_vezha_104_table() {
    let source = include_str!("../main.rs").replace("\r\n", "\n");
    let all_gates = [Needs::ManagerWrite, Needs::ManagerRead, Needs::AdminWrite];
    for (handler, needs) in ROLE_TABLE {
        let body = function(&source, handler);
        for gate in all_gates {
            let calls = body.matches(&format!("{}(", gate.gate())).count();
            assert_eq!(
                calls,
                usize::from(gate == needs),
                "{handler}: expected the gate {} only, found {calls} call(s) of {}",
                needs.gate(),
                gate.gate()
            );
        }
        // the gate is the first decision after the sign-in (nothing is validated or sent before it)
        let gate_at = body.find(&format!("{}(", needs.gate())).unwrap();
        for later in ["execute_agent_command(", "run_agent_json_command"] {
            if let Some(at) = body.find(later) {
                assert!(gate_at < at, "{handler}: {later} before the role gate");
            }
        }
    }
    // each gate asks for the rank and answers the code the table names
    for needs in all_gates {
        let gate = function(&source, needs.gate());
        assert!(
            gate.contains(&format!("cluster_role_rank(\"{}\")", needs.rank())),
            "{}",
            needs.gate()
        );
        assert!(gate.contains(needs.code()), "{}", needs.gate());
    }
    // and the table is the router's: all 16 handlers are routes of the inventory
    let inventory = include_str!("../route_inventory.snap");
    for (handler, _) in ROLE_TABLE {
        assert!(
            inventory.contains(&format!(":{handler}")),
            "{handler} is not in the route inventory"
        );
    }
}

/// Who may call a route that needs `needs`: Viewer and the outsider never; a Manager only on the
/// Manager-level routes; Admin, Owner and the platform admin always.
fn allowed(needs: Needs, who: Who) -> bool {
    match who {
        Who::Viewer | Who::Outsider => false,
        Who::Manager => needs != Needs::AdminWrite,
        Who::ClusterAdmin | Who::Owner | Who::Admin => true,
        other => panic!("{other:?} is not in the matrix"),
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_role_matrix_over_the_16_integrity_and_forensic_routes_is_the_vezha_104_table() {
    let table: BTreeMap<&str, Needs> = ROLE_TABLE.into_iter().collect();
    let (built, _dirs) = agent_app(AgentScript::Json).await;
    let mut routes: Vec<(String, &str, &str, Option<&str>)> = Vec::new();
    for write in &INTEGRITY_WRITES {
        routes.push((
            super::qa151::inventory_handler(write.method, write.path),
            write.method,
            write.path,
            write.body,
        ));
    }
    for read in &INTEGRITY_READS {
        routes.push((
            super::qa151::inventory_handler("GET", read.path),
            "GET",
            read.path,
            None,
        ));
    }
    assert_eq!(routes.len(), 16);
    let handlers: std::collections::BTreeSet<&str> = routes
        .iter()
        .map(|(handler, ..)| handler.as_str())
        .collect();
    assert_eq!(handlers, table.keys().copied().collect());
    for (handler, method, path, body) in &routes {
        let needs = table[handler.as_str()];
        for who in [
            Who::Viewer,
            Who::Manager,
            Who::ClusterAdmin,
            Who::Owner,
            Who::Outsider,
            Who::Admin,
        ] {
            let response = call(&built, Some(who), method, path, *body).await;
            if allowed(needs, who) {
                assert_eq!(
                    response.status,
                    StatusCode::OK,
                    "{handler} as {who:?}: {}",
                    response.text()
                );
            } else {
                let want = if who == Who::Outsider {
                    "0x00030022"
                } else {
                    needs.code()
                };
                assert_eq!(
                    (response.status, code_of(&response).as_deref()),
                    (StatusCode::FORBIDDEN, Some(want)),
                    "{handler} as {who:?}: {}",
                    response.text()
                );
            }
        }
    }
}
