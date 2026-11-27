//! VEZHA-189 QA (independent), database tier: {anonymous, bad token, valid user outside the
//! cluster, Viewer member, cluster Owner, platform admin} x {valid id, malformed id, unknown id}
//! on the three streaming routes of the ticket and three other converted routes.
//!
//! What the matrix pins (VEZHA-94 interplay): a caller without a valid credential gets the 401 of
//! the route whatever the id; a valid caller gets the fixed JSON 400 for a malformed id BEFORE
//! membership is looked at (as before the ticket, with axum's text), and the 403 / 404 of the
//! route for an unknown id or a forbidden cluster: the mark of an extractor refusal never turns
//! any of those into something else.

use axum::http::StatusCode;

use super::*;
use crate::http_harness::{HttpResponse, TestRequest, next_client_ip};

const INTEGRITY: &str = "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches";
const UNKNOWN: &str = "00000000-0000-4000-8000-00000000dead";
const MALFORMED: &str = "not-a-uuid";

/// `(name, method, template, streams)`: `streams` routes never end for a valid caller, so the
/// cells that would open the stream are not driven in process.
const ROUTES: &[(&str, &str, &str, bool)] = &[
    ("live-telemetry", "GET", LIVE, true),
    ("services", "GET", SERVICES, false),
    ("terminal", "GET", TERMINAL, true),
    ("containers", "GET", CONTAINERS, false),
    ("prune", "POST", PRUNE, false),
    ("integrity-watches", "GET", INTEGRITY, false),
];

#[derive(Clone, Copy)]
enum Caller {
    Anonymous,
    BadToken,
    Valid(Who),
}

impl Caller {
    fn label(self) -> String {
        match self {
            Caller::Anonymous => "anonymous".into(),
            Caller::BadToken => "bad token".into(),
            Caller::Valid(who) => who.short().into(),
        }
    }
}

async fn ask(
    built: &Built,
    caller: Caller,
    method: &str,
    template: &str,
    server: &str,
) -> HttpResponse {
    let fixture = built.fixture.as_ref().expect("a fixture");
    let path = fixture
        .resolve(template)
        .replace(&fixture.resolve("{server_id}"), server);
    let mut request = TestRequest::new(method, &path).client_ip(&next_client_ip());
    match caller {
        Caller::Anonymous => {}
        Caller::BadToken => request = request.bearer("not-a-jwt"),
        Caller::Valid(who) => {
            let token = built
                .app
                .stub
                .mint(&token_spec(who, built.fixture.as_ref()));
            request = request.bearer(&token);
        }
    }
    built.app.fetch(request).await
}

fn is_fixed_400(answer: &HttpResponse) -> bool {
    answer.status == StatusCode::BAD_REQUEST
        && answer
            .header("content-type")
            .is_some_and(|v| v.starts_with("application/json"))
        && answer.json() == serde_json::json!({"code": "0x00FF0006", "error": "invalid uuid"})
}

/// The refusal of a request that is no WebSocket handshake (the upgrade extractor runs before the
/// handler body on the tunnel routes, so an in-process GET is refused with its fixed text).
fn is_upgrade_refusal(answer: &HttpResponse) -> bool {
    answer.status == StatusCode::BAD_REQUEST
        && answer
            .header("content-type")
            .is_some_and(|v| v.starts_with("text/plain"))
        && answer.text().contains("upgrade")
}

fn cell(answer: &HttpResponse) -> String {
    let code = answer.json()["code"].as_str().unwrap_or("-").to_string();
    format!("{} {}", answer.status.as_u16(), code)
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_matrix_of_callers_and_ids_on_converted_routes() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let callers = [
        Caller::Anonymous,
        Caller::BadToken,
        Caller::Valid(Who::Outsider),
        Caller::Valid(Who::Viewer),
        Caller::Valid(Who::Owner),
        Caller::Valid(Who::Admin),
    ];
    let valid_id = built.fixture.as_ref().unwrap().id("server_id").to_string();
    let mut table = Vec::new();
    for (name, method, template, streams) in ROUTES {
        for caller in callers {
            let mut row = format!("MATRIX {name:18} {:14}", caller.label());
            let mut answers = Vec::new();
            for (kind, id) in [
                ("valid", valid_id.as_str()),
                ("malformed", MALFORMED),
                ("unknown", UNKNOWN),
            ] {
                // a valid caller who may open the stream would be handed an endless body
                let opens = *streams
                    && kind == "valid"
                    && matches!(caller, Caller::Valid(Who::Owner | Who::Admin | Who::Viewer));
                if opens {
                    row.push_str(&format!(" | {kind}: (opens the stream)"));
                    answers.push(None);
                    continue;
                }
                let answer = ask(&built, caller, method, template, id).await;
                row.push_str(&format!(" | {kind}: {}", cell(&answer)));
                answers.push(Some(answer));
            }
            let [valid, malformed, unknown] = &answers[..] else {
                unreachable!()
            };
            let malformed = malformed.as_ref().unwrap();
            let unknown = unknown.as_ref().unwrap();
            match caller {
                Caller::Anonymous | Caller::BadToken => {
                    // the tunnel route refuses a well-formed GET that is no handshake with the
                    // upgrade extractor's text before any credential is looked at (VEZHA-94 leaves
                    // it alone): only the malformed id is the 401 of the route there
                    if *name == "terminal" {
                        assert_eq!(malformed.status, StatusCode::UNAUTHORIZED);
                        assert!(is_upgrade_refusal(valid.as_ref().unwrap()));
                        assert!(is_upgrade_refusal(unknown));
                        table.push(row);
                        continue;
                    }
                    let valid = valid.as_ref().unwrap();
                    for other in [malformed, unknown] {
                        assert_eq!(
                            (
                                valid.status,
                                valid.body.clone(),
                                valid.header("content-type")
                            ),
                            (
                                other.status,
                                other.body.clone(),
                                other.header("content-type")
                            ),
                            "{name} {}: the id changes the answer of a caller without credential",
                            caller.label()
                        );
                    }
                    assert_eq!(
                        valid.status,
                        StatusCode::UNAUTHORIZED,
                        "{name} {}",
                        caller.label()
                    );
                }
                Caller::Valid(_) => {
                    assert!(
                        is_fixed_400(malformed),
                        "{name} {}: {}",
                        caller.label(),
                        malformed.text()
                    );
                    assert!(
                        !is_fixed_400(unknown),
                        "{name} {}: {}",
                        caller.label(),
                        unknown.text()
                    );
                    assert!(
                        matches!(
                            unknown.status,
                            StatusCode::NOT_FOUND | StatusCode::FORBIDDEN
                        ) || (*name == "terminal" && is_upgrade_refusal(unknown)),
                        "{name} {}: unknown id {} {}",
                        caller.label(),
                        unknown.status,
                        unknown.text()
                    );
                    if let Some(valid) = valid {
                        assert!(
                            !is_fixed_400(valid),
                            "{name} {}: {}",
                            caller.label(),
                            valid.text()
                        );
                        // (the fake agent of the integrity proxy answers no JSON, a 500 of its own)
                        assert!(
                            !valid.status.is_server_error() || *name == "integrity-watches",
                            "{name} {}: {} {}",
                            caller.label(),
                            valid.status,
                            valid.text()
                        );
                    }
                    // a caller outside the cluster is told what an unknown id is told
                    if matches!(caller, Caller::Valid(Who::Outsider)) {
                        let valid = valid.as_ref().unwrap();
                        assert!(
                            matches!(valid.status, StatusCode::NOT_FOUND | StatusCode::FORBIDDEN)
                                || (*name == "terminal" && is_upgrade_refusal(valid)),
                            "{name}: outsider {} {}",
                            valid.status,
                            valid.text()
                        );
                    }
                }
            }
            table.push(row);
        }
    }
    for row in table {
        eprintln!("{row}");
    }
}

/// The three streaming routes and the same three over a REAL upgrade / SSE are covered by the
/// snapshots; here: a platform admin and an owner, malformed id, on EVERY converted route listed
/// by the router inventory (DB tier twin of the plain test), through the real authorization stack.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_cluster_owner_and_a_platform_admin_get_the_fixed_400_for_a_malformed_server_id_everywhere()
 {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let fixture = built.fixture.as_ref().unwrap();
    let source = crate::source_corpus::MAIN;
    let mut driven = 0;
    for line in crate::route_inventory_tests::inventory().lines() {
        let Some(rest) = line.strip_prefix("route ") else {
            continue;
        };
        let (path, handlers) = rest.split_once(" => ").unwrap();
        if !path.contains("{server_id}") {
            continue;
        }
        for part in handlers.split(',') {
            let Some((method, handler)) = part.split_once(':') else {
                continue;
            };
            let Some(at) = source.find(&format!("async fn {}(", handler.trim())) else {
                continue;
            };
            let end = source[at..].find(") ->").unwrap();
            if !source[at..at + end].contains("ApiPath<") {
                continue;
            }
            let template = path
                .replace("{server_id}", MALFORMED)
                .replace("{container_id}", "c0ffee0123")
                .replace("{service_name}", "nginx.service")
                .replace("{action}", "restart")
                .replace("{report_id}", "r1")
                .replace("{watch_id}", "w1");
            for who in [Who::Owner, Who::Admin] {
                let answer = call(
                    &built,
                    Some(who),
                    &method.to_ascii_uppercase(),
                    &template,
                    None,
                )
                .await;
                assert!(
                    is_fixed_400(&answer),
                    "{method} {template} ({who:?}): {} {}",
                    answer.status,
                    answer.text()
                );
                driven += 1;
            }
        }
    }
    let _ = fixture;
    assert!(driven >= 54, "{driven}");
}
