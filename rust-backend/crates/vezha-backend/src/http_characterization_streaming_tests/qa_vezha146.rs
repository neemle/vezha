//! BERSERK QA 1 (VEZHA-146 / VEZHA-91, independent): the refusals of the three tunnels over a real
//! socket, for a caller the developers' tests do not use (a grant holder: an Owner-equivalent with
//! no member row), and what the refusal bodies contain.

use axum::http::StatusCode;

use super::*;

const SECRET_BITS: [&str; 9] = [
    "server_license_assignments",
    "platform_paused",
    "relation",
    "SQLSTATE",
    "tokio_postgres",
    "postgres",
    "SELECT",
    "licenses",
    "127.0.0.1",
];

fn assert_fixed(what: &str, response: &crate::http_harness::HttpResponse) {
    let text = response.text();
    for bit in SECRET_BITS {
        assert!(
            !text.contains(bit),
            "{what}: the refusal leaks `{bit}`: {text}"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_grant_holder_is_refused_on_a_paused_or_unlicensed_server_and_the_bodies_are_fixed() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let fixture = built.fixture.as_ref().unwrap();
    let (cluster, outsider, server) = (
        fixture.id("cluster_id"),
        fixture.id("outsider_user_id"),
        fixture.id("server_id"),
    );
    run_sql(
        &built,
        "the legacy grant table",
        &format!(
            "CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL); \
             INSERT INTO cluster_access_grants (cluster_id, user_id) VALUES ('{cluster}', '{outsider}')"
        ),
    )
    .await;
    let addr = built.socket().await.addr();
    // premise: the grant holder opens a terminal on the licensed, unpaused server
    let outcome = ws_connect(
        addr,
        &resolve(&built, TERMINAL),
        &auth(&built, Who::Outsider),
    )
    .await;
    assert!(
        matches!(outcome, WsOutcome::Open(..)),
        "premise: a grant holder is an Owner-equivalent and opens its terminal"
    );
    let mut cases: Vec<(&str, String, &str)> = vec![(
        "paused",
        format!("UPDATE servers SET platform_paused = TRUE WHERE id = '{server}'"),
        "0x000B000F",
    )];
    cases.push((
        "unlicensed",
        format!(
            "UPDATE servers SET platform_paused = FALSE WHERE id = '{server}'; \
             UPDATE server_license_assignments SET deactivated_at = CURRENT_DATE \
             WHERE server_id = '{server}'"
        ),
        "0x000B0010",
    ));
    for (what, statement, code) in cases {
        run_sql(&built, what, &statement).await;
        for path in [TERMINAL, VNC, CONTAINER_EXEC] {
            let outcome =
                ws_connect(addr, &resolve(&built, path), &auth(&built, Who::Outsider)).await;
            let WsOutcome::Refused(response) = outcome else {
                panic!("{what}, {path}: a grant holder got a session");
            };
            assert_eq!(
                (
                    response.status,
                    crate::characterization::code_of(&response).as_deref()
                ),
                (StatusCode::FORBIDDEN, Some(code)),
                "{what}, {path}: {}",
                response.text()
            );
            assert_fixed(&format!("{what}, {path}"), &response);
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_unreadable_licence_table_refuses_the_upgrade_with_the_fixed_503_and_no_detail() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    run_sql(
        &built,
        "make the licence unreadable",
        "ALTER TABLE server_license_assignments RENAME TO qa1_unreadable_assignments",
    )
    .await;
    let addr = built.socket().await.addr();
    for path in [TERMINAL, VNC, CONTAINER_EXEC] {
        let outcome = ws_connect(addr, &resolve(&built, path), &auth(&built, Who::Owner)).await;
        let WsOutcome::Refused(response) = outcome else {
            panic!("{path}: a session opened although the licence could not be read");
        };
        assert_eq!(
            (
                response.status,
                crate::characterization::code_of(&response).as_deref()
            ),
            (StatusCode::SERVICE_UNAVAILABLE, Some("0x000B0011")),
            "{path}: {}",
            response.text()
        );
        assert_fixed(path, &response);
        assert!(
            !response.text().contains("qa1_unreadable_assignments"),
            "{path}: {}",
            response.text()
        );
    }
}
