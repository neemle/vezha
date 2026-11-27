//! VEZHA-94: an anonymous request answers the 401 of its route, whatever its body, query or
//! path, on EVERY authenticated route of the router inventory; an authenticated caller keeps
//! the extractor's own 4xx; the public routes are unchanged. Plain tier (in-memory app, the
//! OIDC stub): no database. The mechanism is `auth_first.rs`.
//!
//! The expected 401 of each route family is written out here, by hand, from the handlers and
//! cross-checked with the anonymous rows the characterization suites already pinned for the
//! well-formed requests (`terminal_anonymous`, `dashboard_anonymous`,
//! `historical_stream_anonymous`, `live_telemetry_anonymous`, the `matrix_memory_anonymous_*`
//! matrices): the test does not read `auth_first::Gate`, so a wrong table there is caught.

use axum::http::StatusCode;

use crate::auth_first::{Gate, is_extractor_refusal};
use crate::characterization::inventory_routes;
use crate::http_harness::{HttpResponse, TestApp, TestRequest, next_client_ip};
use crate::oidc_stub::TokenSpec;

const VALID_ID: &str = "00000000-0000-4000-8000-0000000000aa";
const BAD_ID: &str = "not-a-uuid";

/// Public routes of the inventory, decided HERE (not by the layer): everything else needs a
/// credential. A new route is therefore tested as an authenticated one until it is listed.
fn is_public(method: &str, path: &str) -> bool {
    method == "FALLBACK"
        || matches!(path, "/healthz" | "/api/health" | "/metrics")
        || path.starts_with("/api/downloads/")
        || path.starts_with("/swagger")
        || (path.starts_with("/api/auth/") && path != "/api/auth/me")
        // (VEZHA-25 A3) `/mcp` is outside `/api`: `Gate::of` is `None` for it and the endpoint
        // authenticates itself with its own bearer token (header only), so the layer has nothing to answer
        || path == "/mcp"
}

/// The 401 (code, text) a well-formed request without a credential gets on a route.
fn expected_missing(path: &str) -> (&'static str, &'static str) {
    if path.starts_with("/api/prometheus/") {
        ("0x000A0001", "missing bearer token")
    } else if path == "/api/platform-admin/dashboard" {
        ("0x0008000A", "missing bearer token")
    } else if path.ends_with("/historical-metrics-stream") {
        ("0x000E0001", "missing token")
    } else if path.ends_with("/live-telemetry") {
        ("0x000E0004", "missing token")
    } else if path.ends_with("/terminal") {
        ("0x000B0001", "missing token")
    } else if path.ends_with("/vnc") {
        ("0x000B0002", "missing token")
    } else if path.ends_with("/exec") {
        ("0x000B0003", "missing token")
    } else {
        ("0x00010023", "missing bearer token")
    }
}

/// The routes behind the four upgrade handlers, which look at the `Origin` before the credential.
fn is_origin_first(path: &str) -> bool {
    path == "/api/platform-admin/dashboard"
        || path.ends_with("/terminal")
        || path.ends_with("/vnc")
        || path.ends_with("/exec")
}

fn concrete(template: &str, id: &str) -> String {
    template
        .split('/')
        .map(|segment| {
            if segment.starts_with('{') && segment.ends_with('}') {
                id
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// One malformed way to call a route. `body` is `(content type, bytes)`; `None` content type
/// sends the bytes without one.
struct Input {
    label: &'static str,
    query: &'static str,
    body: Option<(Option<&'static str>, &'static str)>,
    origin: Option<&'static str>,
}

fn inputs(method: &str) -> Vec<Input> {
    let mut all = vec![Input {
        label: "as is",
        query: "",
        body: None,
        origin: None,
    }];
    for query in [
        "?page=abc",
        "?page=-1&pageSize=abc",
        "?pageSize=-5&limit=abc&offset=-1",
        "?intervalMinutes=abc&minutes=abc&hours=abc&days=-1",
        "?from=%FF&to=x&sortField=1&sortOrder=2&includeDeleted=maybe",
    ] {
        all.push(Input {
            label: "bad query",
            query,
            body: None,
            origin: None,
        });
    }
    if method != "GET" {
        for body in [
            (Some("application/json"), "{\"a\":"),
            (Some("application/json"), "{}"),
            (Some("application/json"), "[]"),
            (Some("application/json"), "{\"name\":5,\"enabled\":\"yes\"}"),
            (Some("text/plain"), "x"),
            (None, "{}"),
        ] {
            all.push(Input {
                label: "bad body",
                query: "",
                body: Some(body),
                origin: None,
            });
        }
    }
    all
}

fn request(method: &str, path: &str, input: &Input) -> TestRequest {
    let mut request =
        TestRequest::new(method, &format!("{path}{}", input.query)).client_ip(&next_client_ip());
    if let Some((content_type, body)) = input.body {
        request = match content_type {
            Some(content_type) => request.body(content_type, body.as_bytes().to_vec()),
            None => request.body_without_content_type(body.as_bytes().to_vec()),
        };
    }
    if let Some(origin) = input.origin {
        request = request.header("origin", origin);
    }
    request
}

fn authenticated_routes() -> Vec<(String, String)> {
    inventory_routes()
        .into_iter()
        .filter(|(method, path)| !is_public(method, path))
        .collect()
}

fn envelope(code: &str, text: &str) -> serde_json::Value {
    serde_json::json!({"code": code, "error": text})
}

fn assert_refusal(answer: &HttpResponse, expected: &serde_json::Value, what: &str) {
    assert_eq!(
        answer.status,
        StatusCode::UNAUTHORIZED,
        "{what}: {}",
        answer.text()
    );
    assert_eq!(
        answer.header("content-type"),
        Some("application/json"),
        "{what}"
    );
    assert_eq!(&answer.json(), expected, "{what}");
}

#[test]
fn the_inventory_has_the_authenticated_routes_this_test_drives() {
    let routes = authenticated_routes();
    assert!(routes.len() >= 110, "{} authenticated routes", routes.len());
    // every route the test calls authenticated has a gate in the layer, every public one has none
    // (a public route the layer gated would answer its malformed login with a 401)
    for (method, path) in inventory_routes() {
        let layer_gate = Gate::of(&concrete(&path, VALID_ID));
        if is_public(&method, &path) {
            assert_eq!(layer_gate, None, "{method} {path}");
        } else {
            assert!(layer_gate.is_some(), "{method} {path} has no gate");
        }
    }
}

#[test]
fn the_gates_of_the_layer_are_the_ones_of_the_handlers() {
    let s = format!("/api/clusters/{VALID_ID}/servers/{VALID_ID}");
    for (path, gate) in [
        ("/api/auth/me".to_string(), Some(Gate::User)),
        ("/api/auth/login".to_string(), None),
        ("/api/auth/refresh-cookie".to_string(), None),
        ("/api/health".to_string(), None),
        ("/healthz".to_string(), None),
        ("/metrics".to_string(), None),
        ("/swagger/v1/swagger.json".to_string(), None),
        ("/dashboard".to_string(), None),
        ("/api/downloads/vezha-agent".to_string(), None),
        ("/api/clusters".to_string(), Some(Gate::User)),
        ("/api/platform-admin/users".to_string(), Some(Gate::User)),
        (
            "/api/platform-admin/dashboard".to_string(),
            Some(Gate::Dashboard),
        ),
        (
            format!("/api/prometheus/user/{VALID_ID}"),
            Some(Gate::Prometheus),
        ),
        (
            format!("{s}/historical-metrics-stream"),
            Some(Gate::HistoricalStream),
        ),
        (format!("{s}/live-telemetry"), Some(Gate::LiveTelemetry)),
        (format!("{s}/terminal"), Some(Gate::Terminal)),
        (format!("{s}/vnc"), Some(Gate::Vnc)),
        (format!("{s}/docker/containers/c1/exec"), Some(Gate::Exec)),
        (format!("{s}/docker/containers/c1/logs"), Some(Gate::User)),
    ] {
        assert_eq!(Gate::of(&path), gate, "{path}");
    }
}

#[test]
fn only_the_refusal_of_an_extractor_is_recognised() {
    use axum::response::IntoResponse;
    let text = |status: StatusCode| (status, "Failed to deserialize").into_response();
    for status in [
        StatusCode::BAD_REQUEST,
        StatusCode::PAYLOAD_TOO_LARGE,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        StatusCode::UNPROCESSABLE_ENTITY,
        StatusCode::UPGRADE_REQUIRED,
    ] {
        assert!(is_extractor_refusal(&text(status)), "{status}");
    }
    for status in [
        StatusCode::OK,
        StatusCode::UNAUTHORIZED,
        StatusCode::FORBIDDEN,
        StatusCode::NOT_FOUND,
        StatusCode::METHOD_NOT_ALLOWED,
        StatusCode::INTERNAL_SERVER_ERROR,
    ] {
        assert!(!is_extractor_refusal(&text(status)), "{status}");
    }
    // an ApiError-shaped (JSON) 400 / 422 is a handler's own answer, not an extractor's
    let json = (
        StatusCode::UNPROCESSABLE_ENTITY,
        axum::Json(serde_json::json!({"code": "0x1", "error": "x"})),
    )
        .into_response();
    assert!(!is_extractor_refusal(&json));
    // ... unless it is the 400 of `ApiPath` (VEZHA-189), which carries the mark of an extractor's
    let mut marked = (
        StatusCode::BAD_REQUEST,
        axum::Json(serde_json::json!({"code": "0x00FF0006", "error": "invalid uuid"})),
    )
        .into_response();
    marked
        .extensions_mut()
        .insert(crate::path_rejection::ExtractorRefusal);
    assert!(is_extractor_refusal(&marked));
    // the mark does not turn a status outside the refusal statuses into one
    *marked.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
    assert!(!is_extractor_refusal(&marked));
}

/// Acceptance 1: no credential at all.
#[tokio::test]
async fn an_anonymous_request_gets_the_401_of_its_route_whatever_it_sends() {
    let app = TestApp::unconnected().await;
    let mut calls = 0usize;
    for (method, template) in authenticated_routes() {
        let (code, text) = expected_missing(&template);
        let expected = envelope(code, text);
        for id in [VALID_ID, BAD_ID] {
            let path = concrete(&template, id);
            for input in inputs(&method) {
                let answer = app.fetch(request(&method, &path, &input)).await;
                let what = format!("{method} {path}{} ({})", input.query, input.label);
                if is_plain_get_of_an_upgrade_route(&template, id) {
                    assert_upgrade_refusal(&answer, &what);
                } else {
                    assert_refusal(&answer, &expected, &what);
                }
                calls += 1;
            }
        }
    }
    assert!(calls >= 2000, "{calls} requests");
}

/// The upgrade routes keep the refusal of the upgrade extractor for a request that is no
/// handshake (nothing of the API in it; pinned by VEZHA-48 / VEZHA-144 before this ticket). A
/// path that does not fit is refused by the `Path` extractor first, and that one is a 401 here.
fn is_plain_get_of_an_upgrade_route(template: &str, id: &str) -> bool {
    is_origin_first(template) && (!template.contains('{') || id == VALID_ID)
}

fn assert_upgrade_refusal(answer: &HttpResponse, what: &str) {
    assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{what}");
    assert_eq!(
        answer.text(),
        "Connection header did not include 'upgrade'",
        "{what}"
    );
}

/// The four upgrade handlers read the `Origin` before the credential (VEZHA-144): an anonymous
/// request from a foreign origin still gets that refusal, malformed or not.
#[tokio::test]
async fn an_anonymous_upgrade_from_a_foreign_origin_gets_the_origin_refusal() {
    let app = TestApp::unconnected().await;
    let mut seen = 0;
    for (method, template) in authenticated_routes() {
        if !is_origin_first(&template) {
            continue;
        }
        for id in [VALID_ID, BAD_ID] {
            let path = concrete(&template, id);
            let input = Input {
                label: "foreign origin",
                query: "?token=x&page=abc",
                body: None,
                origin: Some("https://evil.example"),
            };
            let answer = app.fetch(request(&method, &path, &input)).await;
            if is_plain_get_of_an_upgrade_route(&template, id) {
                // a plain GET: the upgrade extractor answers first, whatever the Origin
                // (ws_origin_tests: "the origin of a request that is no upgrade changes nothing")
                assert_upgrade_refusal(&answer, &path);
            } else {
                assert_eq!(
                    answer.status,
                    StatusCode::FORBIDDEN,
                    "{path}: {}",
                    answer.text()
                );
                assert_eq!(
                    answer.json(),
                    envelope("0x000B0004", "WebSocket origin is not allowed"),
                    "{path}"
                );
            }
            seen += 1;
        }
    }
    assert_eq!(seen, 8, "four upgrade routes, two path variants each");
}

/// A token that is not one: the answer is the one the credential check gives a well-formed
/// request (`GET /api/auth/me` with the same token), also for a malformed body or query.
#[tokio::test]
async fn a_request_with_an_invalid_token_gets_the_401_of_its_route_whatever_it_sends() {
    let app = TestApp::unconnected().await;
    for token in ["not-a-token", "a.b.c"] {
        let reference = app
            .fetch(
                TestRequest::new("GET", "/api/auth/me")
                    .bearer(token)
                    .client_ip(&next_client_ip()),
            )
            .await;
        assert_eq!(reference.status, StatusCode::UNAUTHORIZED);
        let expected = reference.json();
        assert!(expected["code"].as_str().is_some(), "{expected}");
        for (method, template) in authenticated_routes() {
            if is_origin_first(&template) && method != "GET" {
                continue;
            }
            let path = concrete(&template, BAD_ID);
            for input in inputs(&method) {
                let answer = app
                    .fetch(request(&method, &path, &input).bearer(token))
                    .await;
                let what = format!(
                    "{method} {path}{} ({}) with {token}",
                    input.query, input.label
                );
                if is_plain_get_of_an_upgrade_route(&template, BAD_ID) {
                    assert_upgrade_refusal(&answer, &what);
                    continue;
                }
                assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{what}");
                // the Prometheus route reads the same credential through its own gate: the
                // same invalid-token answer as every other route
                assert_eq!(answer.json(), expected, "{what}");
            }
        }
    }
}

/// An expired token and a token of a rogue key are credentials that are not valid either.
#[tokio::test]
async fn an_expired_token_is_no_credential_for_a_malformed_request_either() {
    let app = TestApp::unconnected().await;
    let expired = app
        .stub
        .mint(&TokenSpec::user("expired@vezha.test").expired());
    let me = app
        .fetch(TestRequest::new("GET", "/api/auth/me").bearer_fresh(&expired))
        .await;
    let answer = app
        .fetch(
            TestRequest::new("POST", "/api/clusters")
                .bearer(&expired)
                .json_body("{}")
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(
        me.status,
        answer.status,
        "{} / {}",
        me.text(),
        answer.text()
    );
    assert_eq!(me.json(), answer.json());
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

/// Stage 1 of run 2 (VEZHA-64 x VEZHA-189): the two extractor mappings compose. The marked 400 of
/// `ApiPath` (a path id that is no uuid) passes through the envelope layer of VEZHA-64 untouched
/// (still `0x00FF0006` `invalid uuid`, never the envelope `0x00FF0011`, never wrapped twice); an
/// anonymous caller still gets the 401 of the route; the text/plain refusal of a body stays
/// converted to the envelope beside it.
#[tokio::test]
async fn the_marked_path_400_passes_the_envelope_layer_untouched() {
    let app = TestApp::unconnected().await;
    let user = app.stub.mint(&TokenSpec::user("user@vezha.test"));
    let uri = format!("/api/clusters/{VALID_ID}/servers/{BAD_ID}/services");
    let answer = app
        .fetch(TestRequest::new("GET", &uri).bearer_fresh(&user))
        .await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.text());
    assert_eq!(answer.header("content-type"), Some("application/json"));
    assert_eq!(
        answer.json(),
        serde_json::json!({"code": "0x00FF0006", "error": "invalid uuid"}),
        "{}",
        answer.text()
    );
    let anonymous = app
        .fetch(TestRequest::new("GET", &uri).client_ip(&next_client_ip()))
        .await;
    assert_eq!(
        anonymous.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        anonymous.text()
    );
    // the framework text of a body refusal, on the same router, is the envelope
    let body = app
        .fetch(
            TestRequest::new("POST", "/api/clusters")
                .bearer(&user)
                .json_body("{")
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(body.status, StatusCode::BAD_REQUEST, "{}", body.text());
    assert_eq!(body.json()["code"], "0x00FF0011", "{}", body.text());
}

/// Acceptance 2: a caller with a valid credential keeps the extractor's own answer.
#[tokio::test]
async fn an_authenticated_caller_keeps_the_answer_of_the_extractor() {
    let app = TestApp::unconnected().await;
    let user = app.stub.mint(&TokenSpec::user("user@vezha.test"));
    let admin = app.stub.mint(&TokenSpec::user("admin@vezha.test").admin());

    // exact answers, as the characterization snapshots pin them (the same texts)
    let post = |token: &str, path: &str, body: &str| {
        TestRequest::new("POST", path)
            .bearer(token)
            .json_body(body)
            .client_ip(&next_client_ip())
    };
    let answer = app
        .fetch(post(
            &user,
            "/api/clusters",
            r#"{"offlineThresholdSeconds":5}"#,
        ))
        .await;
    // VEZHA-64 (6): the extractor's refusal is the JSON envelope with a fixed code and text
    assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(answer.header("content-type"), Some("application/json"));
    assert_eq!(answer.json()["code"], "0x00FF0013");
    assert_eq!(
        answer.json()["error"],
        "the request body does not fit the route"
    );
    let answer = app
        .fetch(
            TestRequest::new("GET", "/api/platform-admin/customers?page=-1").bearer_fresh(&admin),
        )
        .await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert_eq!(answer.header("content-type"), Some("application/json"));
    assert_eq!(answer.json()["code"], "0x00FF0011");
    // a plain user on an admin route: authenticated, so the extractor answers (the role gate
    // is the handler's, behind the body): unchanged, see TESTING.md "owner notes" of VEZHA-94
    let answer = app
        .fetch(post(&user, "/api/platform-admin/licenses", "{}"))
        .await;
    assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(answer.json()["code"], "0x00FF0013", "{}", answer.text());

    // and the whole matrix: a valid token is never turned into a 401 by the layer, and the
    // extractor refusals (text/plain 4xx) are still there to be seen
    let mut refusals = 0usize;
    for token in [&user, &admin] {
        for (method, template) in authenticated_routes() {
            if is_origin_first(&template) {
                continue;
            }
            let path = concrete(&template, BAD_ID);
            for input in inputs(&method) {
                let answer = app
                    .fetch(request(&method, &path, &input).bearer(token))
                    .await;
                let what = format!("{method} {path}{} ({})", input.query, input.label);
                assert_ne!(answer.status, StatusCode::UNAUTHORIZED, "{what}");
                if answer.status.is_client_error()
                    && (answer
                        .header("content-type")
                        .is_some_and(|value| value.starts_with("text/plain"))
                        || answer.text().contains("\"0x00FF00"))
                {
                    refusals += 1;
                }
            }
        }
    }
    assert!(
        refusals >= 300,
        "{refusals} extractor refusals for valid tokens"
    );
}

/// Acceptance 3: the public routes keep their own answers (their extractors are THEIR gate).
#[tokio::test]
async fn the_public_routes_are_unchanged() {
    let app = TestApp::unconnected().await;
    for (path, body, text) in [
        ("/api/auth/login", "{}", "0x00FF0013"),
        ("/api/auth/register", "{}", "0x00FF0013"),
        ("/api/auth/refresh", "{}", "0x00FF0013"),
        ("/api/auth/oidc-exchange", "{}", "0x00FF0013"),
    ] {
        let answer = app
            .fetch(
                TestRequest::new("POST", path)
                    .json_body(body)
                    .client_ip(&next_client_ip()),
            )
            .await;
        assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY, "{path}");
        assert_eq!(
            answer.header("content-type"),
            Some("application/json"),
            "{path}"
        );
        assert!(answer.text().contains(text), "{path}: {}", answer.text());
    }
    for (method, template) in inventory_routes() {
        if !is_public(&method, &template) || method == "FALLBACK" {
            continue;
        }
        let path = concrete(&template, BAD_ID);
        let answer = app
            .fetch(
                TestRequest::new(&method, &path)
                    .json_body("{\"a\":")
                    .client_ip(&next_client_ip()),
            )
            .await;
        // never the credential's 401 of the layer: a public route has no credential to ask for
        assert_ne!(
            answer.json()["code"].as_str(),
            Some("0x00010023"),
            "{method} {path}: {}",
            answer.text()
        );
    }
}
