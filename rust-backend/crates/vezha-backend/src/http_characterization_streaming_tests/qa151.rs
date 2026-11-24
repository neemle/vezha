//! VEZHA-151 (BERSERK run 2, stage 2, group C): the transport failures of the agent-command routes
//! are ONE answer. The ticket wrote the alignment (a NATS subscribe / publish error and a hub send
//! failure or dropped waiter answer 502, the upgrade route uses the shared transport codes) and no
//! test that drives it across the routes. This file is the matrix.
//!
//! The route list is DERIVED, not typed: the handlers that reach an agent are the two tables of
//! `remote_action_audit_tests` (the audited ones and the allowed-without-a-row ones: a new handler
//! that reaches an agent is red there until it is in one of them), and the method and path of each
//! row of the matrix are looked up in the route inventory (`route_inventory.snap`: the router as
//! the code builds it). `the_matrix_covers_every_handler_that_reaches_an_agent` fails when a handler
//! is in the tables and not in the matrix (or the other way round), so a new agent-command route is
//! picked up as a red test, not as a silent gap.
//!
//! Cells (each on EVERY row; the owner is the caller, every gate passes):
//! * no agent anywhere: 502 `0x000D0011` "Agent not connected", no audit row, nothing sent;
//! * the hub lists an agent whose channel is closed: 502 `0x000D0008` "Send to agent failed", no
//!   audit row (the command never left);
//! * the hub lists an agent that stopped reading (full channel, bounded wait): 502 `0x000D0012`;
//! * the NATS relay cannot publish: 502 `0x000D000B`, nothing published, no audit row;
//! * the 30 s wait ends (local stream `0x000D0013`, relay `0x000D0015`): 504, and an audit row
//!   `unknown` / `timeout` for the nine audited writes only (VEZHA-211);
//! * the upgrade (fire and forget) never waits: 202 where the others time out.
//!
//! Not testable with the real client (and said so in TESTING.md): the flush failure `0x000D000A`
//! (`nats_command_error_tests`), a NATS subscribe failure through a route (the app's client
//! reconnects; `nats_command_error_tests` drives the arm with a closed client), and the dropped
//! waiter on every route (one route is driven by
//! `an_agent_that_disconnects_mid_command_answers_at_once_with_the_waiter_dropped_502`; the arm is
//! the hub's, shared by all routes, and `hub_command_error` is unit tested).

use std::collections::BTreeSet;
use std::future::Future;

use axum::http::StatusCode;
use tokio::sync::mpsc;

use super::*;
use crate::grpc_modes::AGENT_STUCK_ERROR;
use crate::http_harness::HttpResponse;
use crate::remote_action_audit_tests::{ALLOWED_WITHOUT_ROW, AUDITED, Writer};

const UPGRADE_PATH: &str = "/api/clusters/{cluster_id}/servers/{server_id}/upgrade";
const INVENTORY: &str = include_str!("../route_inventory.snap");

/// One agent-command route of the matrix.
struct Row {
    /// The handler's name, from the route inventory.
    handler: String,
    method: &'static str,
    path: &'static str,
    body: Option<&'static str>,
    /// The audit action of an audited write (VEZHA-104 / 211): the rows it leaves on an unknown
    /// outcome.
    audit: Option<&'static str>,
    /// Whether the route waits for the agent's answer (the upgrade is fire and forget).
    waits: bool,
}

/// The handler the router names for `method` and `path` (a template with `{..}` or an example with
/// literal ids), from the route inventory.
pub(super) fn inventory_handler(method: &str, path: &str) -> String {
    let path = path.split('?').next().unwrap();
    let segments: Vec<&str> = path.split('/').collect();
    let mut found = Vec::new();
    for line in INVENTORY.lines() {
        let Some(rest) = line.strip_prefix("route ") else {
            continue;
        };
        let Some((template, handlers)) = rest.split_once(" => ") else {
            continue;
        };
        let template: Vec<&str> = template.split('/').collect();
        let matches = template.len() == segments.len()
            && template
                .iter()
                .zip(&segments)
                .all(|(t, s)| (t.starts_with('{') && t.ends_with('}')) || t == s);
        if !matches {
            continue;
        }
        for handler in handlers.split(',') {
            if let Some((verb, name)) = handler.split_once(':')
                && verb.eq_ignore_ascii_case(method)
            {
                found.push(name.to_string());
            }
        }
    }
    assert_eq!(found.len(), 1, "{method} {path}: {found:?}");
    found.remove(0)
}

/// Every route that sends a command to an agent and answers with the result (or, for the upgrade,
/// with the dispatch): the four docker / upgrade routes of this file, the nine writes and the seven
/// reads of `INTEGRITY_WRITES` / `INTEGRITY_READS` (the forensic and integrity routes).
fn rows() -> Vec<Row> {
    let mut rows = vec![
        ("POST", CONTAINER_RESTART, None, None, true),
        ("GET", CONTAINER_LOGS, None, None, true),
        ("POST", PRUNE, None, None, true),
        ("POST", UPGRADE_PATH, None, None, false),
    ]
    .into_iter()
    .map(|(method, path, body, audit, waits)| Row {
        handler: inventory_handler(method, path),
        method,
        path,
        body,
        audit,
        waits,
    })
    .collect::<Vec<_>>();
    for write in &INTEGRITY_WRITES {
        rows.push(Row {
            handler: inventory_handler(write.method, write.path),
            method: write.method,
            path: write.path,
            body: write.body,
            audit: Some(write.action),
            waits: true,
        });
    }
    for read in &INTEGRITY_READS {
        rows.push(Row {
            handler: inventory_handler("GET", read.path),
            method: "GET",
            path: read.path,
            body: None,
            audit: None,
            waits: true,
        });
    }
    rows
}

/// The handlers the audit inventory knows reach an agent through a command (the sessions and the
/// terminal are WebSockets, not command routes; service control is the 501 of VEZHA-198 and
/// reaches no agent).
fn command_handlers() -> BTreeSet<String> {
    let audited = AUDITED
        .iter()
        .filter(|(_, writer, _)| !matches!(writer, Writer::Session | Writer::Terminal))
        .map(|(handler, _, _)| *handler);
    let others = ALLOWED_WITHOUT_ROW.iter().map(|(handler, _)| *handler);
    audited
        .chain(others)
        .filter(|handler| *handler != "control_service")
        .map(str::to_string)
        .collect()
}

#[test]
fn the_matrix_covers_every_handler_that_reaches_an_agent() {
    let in_matrix: BTreeSet<String> = rows().into_iter().map(|row| row.handler).collect();
    let expected = command_handlers();
    assert_eq!(
        in_matrix, expected,
        "the matrix and the audit inventory of remote actions name different handlers: a new \
         route that sends a command to an agent needs a row in `rows()` (and one in the audit \
         inventory), a removed one must leave both"
    );
    assert_eq!(
        rows().len(),
        4 + 9 + 7,
        "the forensic and integrity routes are the 16 of VEZHA-104"
    );
    // the method of each row is the router's (a row cannot name a route the router does not have)
    for row in rows() {
        assert_eq!(inventory_handler(row.method, row.path), row.handler);
    }
}

#[test]
fn the_service_control_route_is_not_in_the_matrix_because_it_reaches_no_agent() {
    assert_eq!(
        inventory_handler(
            "POST",
            "/api/clusters/{cluster_id}/servers/{server_id}/services/nginx.service/restart"
        ),
        "control_service"
    );
    assert!(
        AUDITED
            .iter()
            .any(|(handler, _, _)| *handler == "control_service"),
        "the audit inventory still lists it (dormant behind the 501, see qa198)"
    );
    assert!(!command_handlers().contains("control_service"));
}

/// `(status, code, error text)` of an answer.
fn answer(response: &HttpResponse) -> (StatusCode, String, String) {
    let json = response.json();
    (
        response.status,
        json["code"].as_str().unwrap_or("-").to_string(),
        json["error"].as_str().unwrap_or("-").to_string(),
    )
}

async fn audit_rows(built: &Built) -> usize {
    scalar(built, "SELECT count(*)::text FROM audit_log")
        .await
        .parse()
        .unwrap()
}

async fn ask(built: &Built, row: &Row) -> HttpResponse {
    call(built, Some(Who::Owner), row.method, row.path, row.body).await
}

/// Every row answers `want` and leaves the audit table as it was.
async fn every_row_answers(built: &Built, want: impl Fn(&str, &str) -> bool, status: StatusCode) {
    for row in rows() {
        let before = audit_rows(built).await;
        let response = ask(built, &row).await;
        let (got_status, code, text) = answer(&response);
        assert_eq!(got_status, status, "{} {}: {}", row.method, row.path, text);
        assert!(
            want(&code, &text),
            "{} {} ({}): {code} {text}",
            row.method,
            row.path,
            row.handler
        );
        assert_eq!(
            audit_rows(built).await,
            before,
            "{} {}: a command that never left must leave no audit row",
            row.method,
            row.path
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn no_agent_anywhere_is_the_same_502_on_every_agent_command_route() {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::AgentOffline, &dirs).await;
    every_row_answers(
        &built,
        |code, text| code == "0x000D0011" && text == "Agent not connected",
        StatusCode::BAD_GATEWAY,
    )
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_hub_that_cannot_send_is_the_same_502_on_every_agent_command_route() {
    // the hub lists the agent (`is_online`) but the receiving half of its channel is gone: the
    // send fails with `Send to agent failed`, a transport failure of the hub (a 500 before
    // VEZHA-151; the upgrade had its own 500 `0x000D000F`)
    let dirs = TestDirs::create();
    let mut built = build_database_app(&SUITE, Env::AgentOnline, &dirs).await;
    drop(built.agent_rx.take());
    every_row_answers(
        &built,
        |code, text| code == "0x000D0008" && text == "Send to agent failed",
        StatusCode::BAD_GATEWAY,
    )
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_agent_that_stopped_reading_is_the_same_502_on_every_agent_command_route() {
    // a full channel nobody reads: the bounded send ends in the hub's own "not connected"
    // (`0x000D0012`, a 502) and drops that registration. The agent is registered again for every
    // route, so each route meets the hub's error, not the plain no-agent one.
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::AgentOffline, &dirs).await;
    let hub = built.app.state.agent_hub.clone();
    let server = built.fixture.as_ref().unwrap().id("server_id");
    hub.set_agent_send_timeout(Duration::from_millis(250));
    for row in rows() {
        let (tx, _rx) = mpsc::channel(1);
        tx.try_send(Ok(crate::proto::v1::ServerToAgent::default()))
            .expect("fill the channel");
        hub.register(server, tx).await;
        let before = audit_rows(&built).await;
        let response = ask(&built, &row).await;
        let (status, code, text) = answer(&response);
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{}: {text}", row.path);
        assert_eq!(code, "0x000D0012", "{}: {text}", row.path);
        assert_eq!(text, AGENT_STUCK_ERROR, "{}", row.path);
        assert!(
            !hub.is_online(server).await,
            "{}: the stuck stream is still registered",
            row.path
        );
        assert_eq!(audit_rows(&built).await, before, "{}", row.path);
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_relay_that_cannot_publish_is_the_same_502_on_every_agent_command_route() {
    // the NATS server announces a 16 byte limit: the client refuses every publish. The command
    // routes fail in `execute_command_via_nats` (500 before VEZHA-151), the upgrade in its own
    // publish (a 500 `0x000D0007` before); both are the transport 502 `0x000D000B` now.
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::NatsPayloadCap, &dirs).await;
    every_row_answers(
        &built,
        |code, text| code == "0x000D000B" && text.starts_with("NATS publish"),
        StatusCode::BAD_GATEWAY,
    )
    .await;
    assert!(
        built
            .nats
            .as_ref()
            .unwrap()
            .published_on("vezha.cmd.")
            .is_empty(),
        "nothing reached the relay"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_ingress_that_reports_a_hub_error_is_the_same_transport_answer_on_every_route() {
    // BERSERK fix batch (TL review of VEZHA-151): in production the agent hangs off the ingress
    // node and the business node reaches it through NATS. The ingress node's hub errors came back
    // as `success: false` (a 200 for container / logs / prune, a 500 `0x000D0033` for the
    // forensic and integrity proxies). They travel as `transport_error` now and answer as the
    // local hub's errors do, with the relay's own timeout code; the VEZHA-211 audit classifies
    // them like the local ones. A stub plays the ingress node (the handler itself is driven in
    // `nats_command_error_tests`).
    use crate::grpc_modes::{COMMAND_WAITER_DROPPED, HUB_COMMAND_TIMED_OUT, HUB_NOT_CONNECTED};
    use crate::grpc_modes::HUB_SEND_FAILED;
    // (the word, the hub's text, status, code, the audit reason of the nine writes)
    let cases = [
        (
            "not_connected",
            HUB_NOT_CONNECTED,
            StatusCode::BAD_GATEWAY,
            "0x000D0012",
            None,
        ),
        (
            "send_failed",
            HUB_SEND_FAILED,
            StatusCode::BAD_GATEWAY,
            "0x000D0008",
            None,
        ),
        (
            "timeout",
            HUB_COMMAND_TIMED_OUT,
            StatusCode::GATEWAY_TIMEOUT,
            "0x000D0015",
            Some("timeout"),
        ),
        (
            "waiter_dropped",
            COMMAND_WAITER_DROPPED,
            StatusCode::BAD_GATEWAY,
            "0x000D0008",
            Some("reply_lost"),
        ),
    ];
    for (word, hub_text, want_status, want_code, reason) in cases {
        let dirs = TestDirs::create();
        let built = build_database_app(&SUITE, Env::NatsAgentBinary, &dirs).await;
        let nats = built.nats.as_ref().unwrap();
        nats.respond("vezha.cmd.", move |_| {
            Some(
                serde_json::json!({
                    "success": false, "output": "", "error": hub_text, "transport_error": word,
                })
                .to_string()
                .into_bytes(),
            )
        });
        for row in rows() {
            let before = audit_rows(&built).await;
            let response = ask(&built, &row).await;
            if !row.waits {
                // fire and forget: nothing is answered to the upgrade's publish
                assert_eq!(response.status, StatusCode::ACCEPTED, "{}", response.text());
                assert_eq!(audit_rows(&built).await, before, "{}", row.path);
                continue;
            }
            let (status, code, text) = answer(&response);
            assert_eq!(status, want_status, "{word} {}: {text}", row.path);
            assert_eq!(code, want_code, "{word} {}: {text}", row.path);
            assert_eq!(text, hub_text, "{word} {}", row.path);
            assert_unknown_audit(&built, &row, before, reason).await;
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_agent_that_no_node_holds_is_the_same_502_at_once_on_every_agent_command_route() {
    // BERSERK fix batch (TL review of VEZHA-151): the app has a NATS client and NOBODY is
    // subscribed to `vezha.cmd.{id}` (an offline agent): the server answers the request with
    // "no responders" (503, no payload). That was a 500 `0x00FF000D` (no key) or a 30 s wait and a
    // 504 (with a key); it is the 502 `0x000D0011` of every route that finds no agent, at once.
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::NatsAgentBinary, &dirs).await;
    built.nats.as_ref().unwrap().answer_no_responders();
    for row in rows() {
        let before = audit_rows(&built).await;
        let response = tokio::time::timeout(Duration::from_secs(20), ask(&built, &row))
            .await
            .expect("the answer is at once, not after the 30 s wait");
        if !row.waits {
            // fire and forget: a publish with no inbox is not answered, the upgrade is accepted
            assert_eq!(response.status, StatusCode::ACCEPTED, "{}", response.text());
        } else {
            let (status, code, text) = answer(&response);
            assert_eq!(status, StatusCode::BAD_GATEWAY, "{}: {text}", row.path);
            assert_eq!(code, "0x000D0011", "{}: {text}", row.path);
            assert_eq!(text, "Agent not connected", "{}", row.path);
        }
        assert_eq!(
            audit_rows(&built).await,
            before,
            "{}: a command that went nowhere must leave no audit row",
            row.path
        );
    }
}

/// Calls `row` as the owner and lets the 30 s wait pass: once `command_is_out` says the command has
/// left, the handler only waits on the timer, so 29 s must not end it and 31 s must. The clock is
/// resumed before the request is awaited (the audit row is real database I/O).
async fn through_the_timeout(
    built: &Built,
    row: &Row,
    command_is_out: impl Future<Output = ()>,
) -> HttpResponse {
    let request = ask(built, row);
    tokio::pin!(request);
    tokio::select! {
        response = &mut request => panic!(
            "{}: the route answered before the command was sent: {}",
            row.path,
            response.status
        ),
        _ = command_is_out => {}
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(29)).await;
    assert!(
        futures_util::poll!(&mut request).is_pending(),
        "{}: the wait ended after 29 s",
        row.path
    );
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::time::resume();
    request.await
}

/// The nine audited writes leave one `unknown` / `timeout` row on a timeout, the rest none.
async fn assert_timeout_audit(built: &Built, row: &Row, before: usize) {
    assert_unknown_audit(built, row, before, Some("timeout")).await;
}

/// The nine audited writes leave one `unknown` row with `reason` (none when `reason` is `None`:
/// the command never left), the rest none.
async fn assert_unknown_audit(built: &Built, row: &Row, before: usize, reason: Option<&str>) {
    let expected = usize::from(row.audit.is_some() && reason.is_some());
    assert_eq!(
        audit_rows(built).await,
        before + expected,
        "{}: audit rows ({reason:?})",
        row.path
    );
    if let (Some(action), Some(reason)) = (row.audit, reason) {
        let (rows, metadata) = integrity_audit(built, action, "owner_user_id").await;
        assert_eq!(rows, "1", "{}", row.path);
        assert_eq!(metadata["outcome"], "unknown", "{}: {metadata}", row.path);
        assert_eq!(metadata["reason"], reason, "{}: {metadata}", row.path);
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_silent_local_agent_is_the_same_504_on_every_waiting_route_and_the_upgrade_does_not_wait()
{
    let dirs = TestDirs::create();
    let mut built = build_database_app(&SUITE, Env::AgentOnline, &dirs).await;
    let mut rx = built.agent_rx.take().expect("the held end of the agent");
    for row in rows() {
        let before = audit_rows(&built).await;
        if !row.waits {
            // fire and forget: accepted at once, the command is in the agent's channel
            let response = ask(&built, &row).await;
            assert_eq!(response.status, StatusCode::ACCEPTED, "{}", response.text());
            assert_eq!(audit_rows(&built).await, before, "{}", row.path);
            continue;
        }
        let command_is_out = within("the command at the silent agent", STEP, async {
            loop {
                let message = rx.recv().await.expect("the channel is open");
                // the command of THIS route (the upgrade's command 19 of the row before may still
                // be in the channel: it is not this route's)
                if let Ok(message) = message
                    && let Some(crate::proto::v1::server_to_agent::Payload::Command(command)) =
                        message.payload
                    && command.command_type != 19
                {
                    break;
                }
            }
        });
        let response = through_the_timeout(&built, &row, command_is_out).await;
        let (status, code, text) = answer(&response);
        assert_eq!(status, StatusCode::GATEWAY_TIMEOUT, "{}: {text}", row.path);
        assert_eq!(code, "0x000D0013", "{}: {text}", row.path);
        assert_eq!(text, "Command timed out", "{}", row.path);
        assert_timeout_audit(&built, &row, before).await;
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_silent_relay_is_the_same_504_on_every_waiting_route_and_the_upgrade_publishes_once() {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::NatsAgentBinary, &dirs).await;
    let nats = built.nats.as_ref().unwrap();
    for row in rows() {
        let before = audit_rows(&built).await;
        let published = nats.published_on("vezha.cmd.").len();
        if !row.waits {
            let response = ask(&built, &row).await;
            assert_eq!(response.status, StatusCode::ACCEPTED, "{}", response.text());
            eventually("the upgrade command on the relay", || {
                nats.published_on("vezha.cmd.").len() == published + 1
            })
            .await;
            assert!(
                nats.published_on("vezha.cmd.")[published].reply.is_none(),
                "fire and forget: no inbox"
            );
            assert_eq!(audit_rows(&built).await, before, "{}", row.path);
            continue;
        }
        let command_is_out = eventually("the command on the relay", || {
            nats.published_on("vezha.cmd.").len() > published
        });
        let response = through_the_timeout(&built, &row, command_is_out).await;
        let (status, code, text) = answer(&response);
        assert_eq!(status, StatusCode::GATEWAY_TIMEOUT, "{}: {text}", row.path);
        assert_eq!(code, "0x000D0015", "{}: {text}", row.path);
        assert_eq!(text, "Command timed out", "{}", row.path);
        assert_timeout_audit(&built, &row, before).await;
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_upgrade_dispatch_goes_to_the_hub_when_the_agent_is_here_and_to_the_relay_when_not() {
    // the two successful ends of the route whose failures the cells above drive: a connected
    // agent gets command 19 on its stream (and the relay nothing), an agent on another node gets
    // one publish (and the hub nothing)
    let dirs = TestDirs::create();
    let mut here = build_database_app(&SUITE, Env::AgentOnline, &dirs).await;
    let response = call(&here, Some(Who::Owner), "POST", UPGRADE_PATH, None).await;
    assert_eq!(response.status, StatusCode::ACCEPTED, "{}", response.text());
    let mut rx = here.agent_rx.take().unwrap();
    let sent = rx
        .try_recv()
        .expect("a message at the agent")
        .expect("not an error");
    let Some(crate::proto::v1::server_to_agent::Payload::Command(command)) = sent.payload else {
        panic!("the upgrade is a command");
    };
    assert_eq!(command.command_type, 19);

    let dirs = TestDirs::create();
    let there = build_database_app(&SUITE, Env::NatsAgentBinary, &dirs).await;
    let response = call(&there, Some(Who::Owner), "POST", UPGRADE_PATH, None).await;
    assert_eq!(response.status, StatusCode::ACCEPTED, "{}", response.text());
    let nats = there.nats.as_ref().unwrap();
    eventually("the upgrade on the relay", || {
        !nats.published_on("vezha.cmd.").is_empty()
    })
    .await;
    assert_eq!(
        nats.published_on("vezha.cmd.")[0].json()["command_type"],
        19
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_three_remote_sockets_with_no_agent_open_and_end_at_once_and_leave_no_session_row() {
    // the websocket rows of the table of TESTING.md: the HTTP upgrade succeeds (the gates are
    // about the caller, not the agent) and the socket ends at once when no agent can be reached;
    // there is no 502 on these routes
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::AgentOffline, &dirs).await;
    let seeded = audit_rows(&built).await;
    let addr = built.socket().await.addr();
    for (name, path) in [
        ("terminal", TERMINAL),
        ("vnc", VNC),
        ("docker exec", CONTAINER_EXEC),
    ] {
        match ws_connect(addr, &resolve(&built, path), &auth(&built, Who::Owner)).await {
            WsOutcome::Open(mut ws, response) => {
                assert_eq!(response.status, StatusCode::SWITCHING_PROTOCOLS, "{name}");
                let end = ws
                    .expect_end("the socket of an offline agent to end", STEP)
                    .await;
                assert!(
                    matches!(end, WsEvent::Ended | WsEvent::Error(_) | WsEvent::Close(_)),
                    "{name}: {end:?}"
                );
            }
            WsOutcome::Refused(response) => {
                panic!(
                    "{name}: refused with {}: {}",
                    response.status,
                    response.text()
                )
            }
        }
    }
    tokio::time::sleep(Duration::from_millis(400)).await;
    // VNC and docker exec write their rows only when an agent can be reached (VEZHA-217); the
    // terminal records the attempt itself (VEZHA-138): its open and close, and nothing else
    let remote = scalar(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action IN \
         ('VncOpen', 'VncClose', 'DockerExecOpen', 'DockerExecClose')",
    )
    .await;
    assert_eq!(remote, "0", "a session that reached no agent left a row");
    let terminal = scalar(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action IN ('TerminalOpen', 'TerminalClose')",
    )
    .await
    .parse::<usize>()
    .unwrap();
    assert_eq!(
        audit_rows(&built).await,
        seeded + terminal,
        "no row beyond the terminal's own"
    );
}
