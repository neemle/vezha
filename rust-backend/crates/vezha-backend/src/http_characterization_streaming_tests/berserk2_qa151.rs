//! BERSERK run 2, independent QA of VEZHA-198 (database tier): the service-control 501 on a server whose
//! agent is NOT connected anywhere.
//!
//! DECISION (gate order, pinned): the 501 comes after the role gate and the input checks and BEFORE
//! anything is sent to the agent, so with no agent connected a caller who may control still gets the 501
//! (not the 502 `0x000D0011` of a command to an absent agent): the route reaches no agent. A Viewer and
//! an outsider are refused first (403), whatever the state of the agent; nothing is written.

use axum::http::StatusCode;

use super::*;
use crate::characterization::{audit_log_rows, status_code_text};

const SERVICE: &str = "/api/clusters/{cluster_id}/servers/{server_id}/services/nginx.service";

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_501_is_the_answer_for_a_server_with_no_agent_and_the_gates_still_come_first() {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::AgentOffline, &dirs).await;
    let before = audit_log_rows(&built).await;
    // (who, status, code): the roles that may control reach the 501 even though no agent is here
    let cells = [
        (Who::Owner, StatusCode::NOT_IMPLEMENTED, "0x00030030"),
        (Who::ClusterAdmin, StatusCode::NOT_IMPLEMENTED, "0x00030030"),
        (Who::Manager, StatusCode::NOT_IMPLEMENTED, "0x00030030"),
        (Who::Admin, StatusCode::NOT_IMPLEMENTED, "0x00030030"),
        (Who::Viewer, StatusCode::FORBIDDEN, "0x000B000A"),
        (Who::Outsider, StatusCode::FORBIDDEN, "*"),
    ];
    for action in ["start", "stop", "restart"] {
        for (who, status, code) in cells {
            let path = format!("{SERVICE}/{action}");
            let response = call(&built, Some(who), "POST", &path, None).await;
            let (got, got_code, text) = status_code_text(&response);
            assert_eq!(got, status, "{} {action}: {text}", who.label());
            if code != "*" {
                assert_eq!(got_code, code, "{} {action}: {text}", who.label());
            }
            assert_ne!(
                got_code,
                "0x000D0011",
                "{} {action}: the route reaches no agent",
                who.label()
            );
        }
    }
    assert_eq!(audit_log_rows(&built).await, before, "no audit row");
}
