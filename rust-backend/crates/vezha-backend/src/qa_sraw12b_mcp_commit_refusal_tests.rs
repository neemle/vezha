//! VEZHA-29 S-RAW-12b QA: the fix of the write-ahead audit row, END TO END through the `/mcp` endpoint.
//!
//! The defect (found by the S-RAW-12 QA on main): `McpStore::insert_audit_row` read an autocommit `INSERT .. RETURNING id` with
//! `get_result`, which takes the first row and DROPS the stream, so a COMMIT the server refused afterwards was answered `Ok(id)` and the
//! call ran with no audit row. A DEFERRED CONSTRAINT TRIGGER that raises fires at the COMMIT, after the row went out, and shows it every
//! time. This test drives the real HTTP stack (`POST /mcp`, a `read_file` tool call): with the trigger planted on `audit_log` the call
//! must be REFUSED (503 `ERR_MCP_AUDIT_UNAVAILABLE`, "not performed"): no `started` row, the executor never ran (the outcome counter of
//! the module stays where it was) and no row is stored. On the tree before the fix the same test is red at the status line: the call
//! was performed (the executor ran, the counter moved) with no audit row behind it.

use serde_json::json;

use crate::http_harness::TestRequest;
use crate::mcp_store_tests::World;

const PLANT: &str = "CREATE OR REPLACE FUNCTION qa_raise() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'qa: planted after the row' USING ERRCODE = 'P0001'; END $$; \
CREATE CONSTRAINT TRIGGER qa_deferred_audit AFTER INSERT OR UPDATE OR DELETE ON audit_log DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION qa_raise();";

async fn read_file(world: &World, plain: &str) -> (u16, String) {
    let body = json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read_file","arguments":{"server_id": world.server, "path":"/var/log/app.log"}}});
    let response = world
        .app
        .fetch(
            TestRequest::new("POST", "/mcp")
                .bearer(plain)
                .client_ip(&crate::http_harness::next_client_ip())
                .json_body(&body.to_string()),
        )
        .await;
    (response.status.as_u16(), response.text())
}

/// The differential of the S-RAW-3 harness, in its own words: the three ways the write-ahead row can be refused (the audit table gone
/// (the harness's own "the audit table missing" situation), a trigger that raises at the statement, a trigger that raises at the
/// COMMIT) must be ANSWERED the same, and none of them performs the call or stores a row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw12b_a_commit_refusal_is_answered_like_a_refused_statement() {
    let modes: [(&str, &str); 3] = [
        (
            "table missing",
            "ALTER TABLE audit_log RENAME TO qa_gone_audit_log",
        ),
        (
            "statement refused",
            "CREATE OR REPLACE FUNCTION qa_raise() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'qa: refused' USING ERRCODE = 'P0001'; END $$; \
             CREATE TRIGGER qa_now BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION qa_raise();",
        ),
        ("commit refused", PLANT),
    ];
    let mut answers: Vec<(&str, u16, String)> = Vec::new();
    for (name, plant) in modes {
        let world = World::create().await;
        let (token, _) = world.mint(&world.owner, &[world.server]).await;
        let metrics = world.app.state.mcp.metrics.clone();
        world.exec(plant).await;
        let (status, text) = read_file(&world, token.expose()).await;
        assert_eq!(
            metrics.calls_of("error") + metrics.calls_of("ok"),
            0,
            "{name}: the executor ran"
        );
        assert_eq!(metrics.audit_rows_of("started"), 0, "{name}");
        if name != "table missing" {
            assert_eq!(
                world
                    .scalar("SELECT count(*)::text FROM audit_log WHERE action = 'McpCall'")
                    .await,
                "0",
                "{name}: a row is stored"
            );
        }
        eprintln!("{name}: {status} {text}");
        answers.push((name, status, text));
    }
    assert!(
        answers
            .iter()
            .all(|(_, s, t)| *s == answers[0].1 && *t == answers[0].2),
        "the three refusals are answered differently: {answers:?}"
    );
    assert_eq!(answers[0].1, 503);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw12b_a_call_whose_audit_row_the_commit_refuses_is_not_performed() {
    let world = World::create().await;
    let (token, _) = world.mint(&world.owner, &[world.server]).await;
    let metrics = world.app.state.mcp.metrics.clone();

    // the control: no trigger. The call is performed (its executor asks an agent that is not connected: an `error` outcome),
    // its intent row is written and finished.
    let (status, text) = read_file(&world, token.expose()).await;
    eprintln!("control: {status} {text}");
    let control_rows = world
        .scalar("SELECT count(*)::text FROM audit_log WHERE action = 'McpCall'")
        .await;
    assert_eq!(control_rows, "1", "the control call writes its one row");
    assert_eq!(metrics.audit_rows_of("started"), 1);
    let performed_before = metrics.calls_of("error") + metrics.calls_of("ok");
    assert_eq!(
        performed_before, 1,
        "the control call ran its executor once"
    );

    // the trigger: the row is sent, the COMMIT is refused
    world.exec(PLANT).await;
    let (status, text) = read_file(&world, token.expose()).await;
    eprintln!("planted: {status} {text}");
    assert_eq!(
        status, 503,
        "a call whose audit row the server rolled back at its COMMIT was ANSWERED {status}: {text}"
    );
    assert!(
        text.contains("was not performed"),
        "the refusal must say the call was not performed: {text}"
    );
    assert!(
        text.contains(&format!("{}", crate::codes::ERR_MCP_AUDIT_UNAVAILABLE))
            || text.contains(&format!("{:x}", crate::codes::ERR_MCP_AUDIT_UNAVAILABLE))
            || text.contains("audit"),
        "the refusal names the audit step: {text}"
    );
    assert_eq!(
        metrics.calls_of("error") + metrics.calls_of("ok"),
        performed_before,
        "the executor of a call whose audit row was refused RAN"
    );
    assert_eq!(
        metrics.audit_rows_of("started"),
        1,
        "a `started` row was counted for the refused call"
    );
    let rows = world
        .scalar("SELECT count(*)::text FROM audit_log WHERE action = 'McpCall'")
        .await;
    assert_eq!(rows, control_rows, "a row of the refused call is stored");

    // and it recovers: the trigger gone, the next call is performed and recorded again
    world
        .exec("DROP TRIGGER qa_deferred_audit ON audit_log;")
        .await;
    let (_, _) = read_file(&world, token.expose()).await;
    assert_eq!(
        world
            .scalar("SELECT count(*)::text FROM audit_log WHERE action = 'McpCall'")
            .await,
        "2"
    );
}
