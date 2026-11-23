//! VEZHA-94 QA: the adversarial half of `auth_first_tests`. Plain tier (in-memory app, the
//! OIDC stub), no database. What the developer's matrix does not drive:
//!
//! * credential SHAPES (`Bearer` with nothing, lower-case `bearer`, `Basic`, two `Authorization`
//!   headers, the `auth_token` cookie, a token only in the query string), each compared with the
//!   answer the HANDLER gives the same request with a well-formed body: the layer must say what
//!   the handler says, never more and never less;
//! * the second query refusal of the streaming routes (`?token=a&token=b`), which the "bad
//!   query" inputs of the matrix never trigger (they carry no `token` and unknown keys are
//!   ignored), so on those routes only the `Path` refusal was driven;
//! * every method (HEAD, OPTIONS, TRACE, PATCH, ...), odd paths (trailing slash, double slash,
//!   percent-encoded, upper case) and big or chunked bodies: no anonymous answer names a field;
//! * the cost: how many times the identity provider is asked;
//! * the opposite direction: a valid token is never answered by the layer, also when the
//!   identity provider or its key set is failing, also for an extractor text longer than the
//!   limit the layer reads on the upgrade routes.

use axum::body::Body;
use axum::http::{Request, StatusCode};

use crate::characterization::inventory_routes;
use crate::http_harness::{HttpResponse, TestApp, TestRequest, next_client_ip};
use crate::oidc_stub::{JwksMode, TokenSpec, UserinfoMode};

const ID: &str = "00000000-0000-4000-8000-0000000000aa";
const BAD_ID: &str = "not-a-uuid";

/// The refusals of the upgrade extractor (axum 0.8): protocol answers that name nothing.
const UPGRADE_TEXTS: [&str; 6] = [
    "Request method must be `GET`",
    "Connection header did not include 'upgrade'",
    "`Upgrade` header did not include 'websocket'",
    "`Sec-WebSocket-Version` header did not include '13'",
    "`Sec-WebSocket-Key` header missing",
    "WebSocket request couldn't be upgraded since no upgrade state was present",
];

fn is_public(method: &str, path: &str) -> bool {
    method == "FALLBACK"
        || matches!(path, "/healthz" | "/api/health" | "/metrics")
        || path.starts_with("/api/downloads/")
        || path.starts_with("/swagger")
        || (path.starts_with("/api/auth/") && path != "/api/auth/me")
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

fn authenticated_paths() -> Vec<String> {
    let mut paths: Vec<String> = inventory_routes()
        .into_iter()
        .filter(|(method, path)| !is_public(method, path))
        .map(|(_, path)| path)
        .collect();
    paths.sort();
    paths.dedup();
    paths
}

/// An answer that tells an anonymous caller something about the API: a client or server error
/// whose body is plain text and is not a fixed upgrade refusal.
fn leaks(answer: &HttpResponse) -> bool {
    (answer.status.is_client_error() || answer.status.is_server_error())
        && !answer.body.is_empty()
        && answer
            .header("content-type")
            .is_some_and(|value| value.starts_with("text/plain"))
        && !UPGRADE_TEXTS.contains(&answer.text().as_str())
}

/// An extractor's refusal as a caller with a credential sees it: the framework's text (the 413
/// and the upgrade refusals stay as they are) or, since VEZHA-64 (6), the JSON envelope with
/// one of the three fixed codes.
fn is_text_refusal(answer: &HttpResponse) -> bool {
    answer.status.is_client_error()
        && (answer
            .header("content-type")
            .is_some_and(|value| value.starts_with("text/plain"))
            || ["0x00FF0011", "0x00FF0012", "0x00FF0013"]
                .iter()
                .any(|code| answer.text().contains(code)))
}

/// (VEZHA-189) The refusal of a path parameter that is no uuid, for a valid caller: the fixed JSON
/// 400 of `ApiPath` (it replaced axum's text; the anonymous caller still gets the 401).
fn is_invalid_uuid_refusal(answer: &HttpResponse) -> bool {
    answer.status == StatusCode::BAD_REQUEST
        && answer.json() == serde_json::json!({"code": "0x00FF0006", "error": "invalid uuid"})
}

/// Every method, every authenticated path, a body or query that fits nothing, no credential: no
/// plain-text answer (the extractor's), whichever the method.
#[tokio::test]
async fn no_method_gets_a_plain_text_refusal_without_a_credential() {
    let app = TestApp::in_memory().await;
    let mut calls = 0usize;
    for template in authenticated_paths() {
        for id in [ID, BAD_ID] {
            let path = concrete(&template, id);
            for method in [
                "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE",
            ] {
                for (query, body) in [
                    ("", None),
                    ("?page=abc&token=a&token=b&includeProcesses=maybe", None),
                    ("", Some(("application/json", "{\"a\":"))),
                    ("", Some(("application/json", "{}"))),
                    ("", Some(("application/json", "\u{0}\u{1}"))),
                    ("", Some(("text/plain", "x"))),
                    ("", Some(("application/x-www-form-urlencoded", "a=b"))),
                    ("", Some(("multipart/form-data; boundary=x", "--x--"))),
                ] {
                    let mut request = TestRequest::new(method, &format!("{path}{query}"))
                        .client_ip(&next_client_ip());
                    if let Some((content_type, body)) = body {
                        request = request.body(content_type, body.as_bytes().to_vec());
                    }
                    let answer = app.fetch(request).await;
                    assert!(
                        !leaks(&answer),
                        "{method} {path}{query} {body:?}: {} {}",
                        answer.status,
                        answer.text()
                    );
                    calls += 1;
                }
            }
        }
    }
    assert!(calls >= 8000, "{calls} requests");
}

/// Odd spellings of an authenticated path (trailing slash, double slash, upper case, percent
/// encoding, dot segments, a query on the slash): none of them is answered with a field name.
#[tokio::test]
async fn odd_paths_leak_nothing_to_an_anonymous_caller() {
    let app = TestApp::in_memory().await;
    let paths = [
        "/api/clusters/",
        "//api/clusters",
        "/api//clusters",
        "/API/clusters",
        "/api/Clusters",
        "/api/%63lusters",
        "/api/clusters%2F",
        "/api/clusters%00",
        "/api/clusters/./",
        "/api/clusters/../clusters",
        "/api/clusters;x=1",
        "/api/platform-admin/users/",
        "/api/platform-admin/licenses/",
        "/api/platform-admin/%75sers",
        "/api/platform-admin/customers/%2e%2e/customers",
        "/api/auth/me/",
        "/api/auth/%6de",
        "/api/alert-rules/",
        "/api/notifications/channels/",
        "/api/prometheus/user/%2f",
        "/api/prometheus/user/",
        "/api/clusters/%00/servers/%00/terminal",
        "/api/clusters/a%2Fb/servers/c/terminal",
        "/api/clusters/x/servers/y/live-telemetry/",
        "/api/",
        "/api",
    ];
    for path in paths {
        for method in ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "TRACE"] {
            for body in [
                None,
                Some(("application/json", "{\"a\":")),
                Some(("application/json", "{}")),
            ] {
                // the request URI itself may be refused by the HTTP types: then there is no request
                let mut builder = Request::builder().method(method).uri(path);
                builder = builder.header("x-forwarded-for", next_client_ip());
                let request = match body {
                    Some((content_type, text)) => builder
                        .header("content-type", content_type)
                        .body(Body::from(text)),
                    None => builder.body(Body::empty()),
                };
                let Ok(request) = request else { continue };
                let answer = app.send(request).await;
                assert!(
                    !leaks(&answer),
                    "{method} {path} {body:?}: {} {}",
                    answer.status,
                    answer.text()
                );
            }
        }
    }
}

/// How a caller presents a credential.
struct Shape {
    label: &'static str,
    /// Is the credential, as the handler reads it, a valid one?
    valid: bool,
    apply: fn(TestRequest, &str) -> TestRequest,
}

fn shapes() -> Vec<Shape> {
    vec![
        Shape {
            label: "no header",
            valid: false,
            apply: |request, _| request,
        },
        Shape {
            label: "Bearer with a token",
            valid: false,
            apply: |request, _| request.bearer("garbage"),
        },
        Shape {
            label: "Authorization: Bearer (nothing)",
            valid: false,
            apply: |request, _| request.header("authorization", "Bearer"),
        },
        Shape {
            label: "Authorization: Bearer<space> (empty token)",
            valid: false,
            apply: |request, _| request.header("authorization", "Bearer "),
        },
        Shape {
            label: "lower-case bearer with a VALID token",
            valid: false,
            apply: |request, token| request.header("authorization", &format!("bearer {token}")),
        },
        Shape {
            label: "Basic",
            valid: false,
            apply: |request, _| request.header("authorization", "Basic dXNlcjpwYXNz"),
        },
        Shape {
            label: "two Authorization headers, the garbage first",
            valid: false,
            apply: |request, token| {
                request
                    .header("authorization", "Bearer garbage")
                    .header("authorization", &format!("Bearer {token}"))
            },
        },
        Shape {
            label: "two Authorization headers, the valid first",
            valid: true,
            apply: |request, token| {
                request
                    .header("authorization", &format!("Bearer {token}"))
                    .header("authorization", "Bearer garbage")
            },
        },
        Shape {
            label: "valid Bearer",
            valid: true,
            apply: |request, token| request.bearer(token),
        },
        Shape {
            label: "garbage Bearer beats a valid cookie",
            valid: false,
            apply: |request, token| request.bearer("garbage").cookie("auth_token", token),
        },
        Shape {
            label: "Basic falls through to a valid cookie",
            valid: true,
            apply: |request, token| {
                request
                    .header("authorization", "Basic x")
                    .cookie("auth_token", token)
            },
        },
        Shape {
            label: "valid cookie",
            valid: true,
            apply: |request, token| request.cookie("auth_token", token),
        },
        Shape {
            label: "garbage cookie",
            valid: false,
            apply: |request, _| request.cookie("auth_token", "garbage"),
        },
        Shape {
            label: "empty cookie",
            valid: false,
            apply: |request, _| request.cookie("auth_token", ""),
        },
        Shape {
            label: "other cookie only",
            valid: false,
            apply: |request, token| request.cookie("session", token),
        },
        Shape {
            label: "valid token only in a custom header",
            valid: false,
            apply: |request, token| request.header("x-auth-token", token),
        },
    ]
}

/// A route, a request that fits its extractors and one that does not.
struct Route {
    method: &'static str,
    good: String,
    bad: String,
    body_good: Option<&'static str>,
    body_bad: Option<&'static str>,
}

fn routes() -> Vec<Route> {
    let s = format!("/api/clusters/{ID}/servers/{ID}");
    vec![
        Route {
            method: "GET",
            good: "/api/platform-admin/customers?page=1".into(),
            bad: "/api/platform-admin/customers?page=-1".into(),
            body_good: None,
            body_bad: None,
        },
        Route {
            method: "GET",
            good: format!("/api/prometheus/user/{ID}?minutes=5"),
            bad: format!("/api/prometheus/user/{ID}?minutes=abc"),
            body_good: None,
            body_bad: None,
        },
        Route {
            method: "GET",
            good: format!("{s}/historical-metrics-stream"),
            bad: format!("{s}/historical-metrics-stream?intervalMinutes=abc"),
            body_good: None,
            body_bad: None,
        },
        Route {
            method: "GET",
            good: format!("{s}/live-telemetry"),
            bad: format!("{s}/live-telemetry?includeProcesses=maybe"),
            body_good: None,
            body_bad: None,
        },
        Route {
            method: "POST",
            good: "/api/clusters".into(),
            bad: "/api/clusters".into(),
            body_good: Some("{\"name\":\"c\"}"),
            body_bad: Some("{\"offlineThresholdSeconds\":5}"),
        },
        Route {
            method: "PUT",
            good: format!("/api/platform-admin/users/{ID}/role"),
            bad: format!("/api/platform-admin/users/{ID}/role"),
            body_good: Some("{\"isAdmin\":false}"),
            body_bad: Some("[]"),
        },
    ]
}

fn build(route: &Route, shape: &Shape, token: &str, good: bool) -> TestRequest {
    let path = if good { &route.good } else { &route.bad };
    let mut request = TestRequest::new(route.method, path).client_ip(&next_client_ip());
    let body = if good {
        route.body_good
    } else {
        route.body_bad
    };
    if let Some(body) = body {
        request = request.json_body(body);
    }
    // a cookie-authenticated unsafe request needs its CSRF pair to reach the handler at all
    if route.method != "GET" && shape.label.contains("cookie") {
        request = request.csrf("t");
    }
    (shape.apply)(request, token)
}

/// The layer says what the handler says: for every presentation of a credential that is not a
/// valid one, the answer to a request that fits no extractor is the answer to one that does
/// (status and body, to the byte); for a valid one it is the extractor's own text, never a 401.
#[tokio::test]
async fn the_layer_reads_the_credential_as_the_handler_does() {
    let app = TestApp::in_memory().await;
    let token = app.stub.mint(&TokenSpec::user("shapes@vezha.test").admin());
    for route in routes() {
        for shape in shapes() {
            let what = format!("{} {} / {}", route.method, route.bad, shape.label);
            let bad = app.fetch(build(&route, &shape, &token, false)).await;
            if shape.valid {
                assert!(
                    is_text_refusal(&bad),
                    "{what}: {} {}",
                    bad.status,
                    bad.text()
                );
                assert_ne!(bad.status, StatusCode::UNAUTHORIZED, "{what}");
                continue;
            }
            let good = app.fetch(build(&route, &shape, &token, true)).await;
            assert_eq!(
                good.status,
                StatusCode::UNAUTHORIZED,
                "{what}: {}",
                good.text()
            );
            assert_eq!(bad.status, good.status, "{what}: {}", bad.text());
            assert_eq!(
                bad.header("content-type"),
                good.header("content-type"),
                "{what}"
            );
            assert_eq!(bad.body, good.body, "{what}");
        }
    }
}

/// A token valid for the token's user, but sent only in the query string, is no credential on
/// the routes that take one (VEZHA-143): the layer ignores it exactly as the handler does.
#[tokio::test]
async fn a_token_in_the_query_string_is_no_credential_for_the_layer_either() {
    let app = TestApp::in_memory().await;
    let token = app.stub.mint(&TokenSpec::user("query@vezha.test").admin());
    let s = format!("/api/clusters/{ID}/servers/{ID}");
    for (path, code) in [
        (format!("{s}/historical-metrics-stream"), "0x000E0001"),
        (format!("{s}/live-telemetry"), "0x000E0004"),
    ] {
        let good = app
            .fetch(
                TestRequest::new("GET", &format!("{path}?token={token}"))
                    .client_ip(&next_client_ip()),
            )
            .await;
        assert_eq!(good.json()["code"], code, "{path}");
        // and a request that ALSO fails its extractor says the same
        let bad = app
            .fetch(
                TestRequest::new("GET", &format!("{path}?token={token}&token={token}"))
                    .client_ip(&next_client_ip()),
            )
            .await;
        assert_eq!(
            bad.status,
            StatusCode::UNAUTHORIZED,
            "{path}: {}",
            bad.text()
        );
        assert_eq!(bad.body, good.body, "{path}");
    }
}

/// The matrix of `auth_first_tests` sends no `token` key, and unknown keys are ignored, so it
/// never makes the QUERY extractor of the four streaming routes refuse (only the path one). A
/// repeated `token` does. Anonymous: the 401 (or the Origin refusal) of the route. With a valid
/// token: the extractor's own text.
#[tokio::test]
async fn the_query_refusal_of_the_streaming_routes_is_answered_first_too() {
    let app = TestApp::in_memory().await;
    let token = app.stub.mint(&TokenSpec::user("stream@vezha.test").admin());
    let s = format!("/api/clusters/{ID}/servers/{ID}");
    for (path, code) in [
        (format!("{s}/historical-metrics-stream"), "0x000E0001"),
        (format!("{s}/live-telemetry"), "0x000E0004"),
        (format!("{s}/terminal"), "0x000B0001"),
        (format!("{s}/vnc"), "0x000B0002"),
        (format!("{s}/docker/containers/c1/exec"), "0x000B0003"),
    ] {
        let uri = format!("{path}?token=a&token=b");
        let answer = app
            .fetch(TestRequest::new("GET", &uri).client_ip(&next_client_ip()))
            .await;
        assert_eq!(
            answer.status,
            StatusCode::UNAUTHORIZED,
            "{uri}: {}",
            answer.text()
        );
        assert_eq!(answer.json()["code"], code, "{uri}");

        let foreign = app
            .fetch(
                TestRequest::new("GET", &uri)
                    .header("origin", "https://evil.example")
                    .client_ip(&next_client_ip()),
            )
            .await;
        let expect_origin = !path.ends_with("-stream") && !path.ends_with("live-telemetry");
        if expect_origin {
            assert_eq!(
                foreign.status,
                StatusCode::FORBIDDEN,
                "{uri}: {}",
                foreign.text()
            );
            assert_eq!(foreign.json()["code"], "0x000B0004", "{uri}");
        } else {
            assert_eq!(foreign.status, StatusCode::UNAUTHORIZED, "{uri}");
        }

        let authenticated = app
            .fetch(
                TestRequest::new("GET", &uri)
                    .bearer(&token)
                    .client_ip(&next_client_ip()),
            )
            .await;
        assert!(
            is_text_refusal(&authenticated),
            "{uri}: {} {}",
            authenticated.status,
            authenticated.text()
        );
        assert_ne!(authenticated.status, StatusCode::UNAUTHORIZED, "{uri}");
    }
}

/// A body bigger than the extractor's limit (413), with every content type or none, sized or
/// chunked: anonymous gets the 401; a valid token keeps the 413 text.
#[tokio::test]
async fn an_oversized_body_is_answered_like_any_other_malformed_one() {
    let app = TestApp::in_memory().await;
    let token = app.stub.mint(&TokenSpec::user("big@vezha.test"));
    let big = vec![b'a'; 3 * 1024 * 1024];
    for content_type in [
        Some("application/json"),
        Some("text/plain"),
        Some("application/octet-stream"),
        None,
    ] {
        let mut anonymous = TestRequest::new("POST", "/api/clusters").client_ip(&next_client_ip());
        anonymous = match content_type {
            Some(content_type) => anonymous.body(content_type, big.clone()),
            None => anonymous.body_without_content_type(big.clone()),
        };
        let answer = app.fetch(anonymous).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{content_type:?}");
        assert_eq!(answer.json()["code"], "0x00010023", "{content_type:?}");
    }
    let sized = app
        .fetch(
            TestRequest::new("POST", "/api/clusters")
                .bearer(&token)
                .body("application/json", big.clone())
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(
        sized.status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        sized.text()
    );
    assert!(is_text_refusal(&sized));

    // chunked: no length is known up front
    for authenticated in [false, true] {
        let chunks: Vec<Result<axum::body::Bytes, std::io::Error>> = (0..3)
            .map(|_| Ok(axum::body::Bytes::from(vec![b'a'; 1024 * 1024])))
            .collect();
        let mut builder = Request::builder()
            .method("POST")
            .uri("/api/clusters")
            .header("content-type", "application/json")
            .header("x-forwarded-for", next_client_ip());
        if authenticated {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        let request = builder
            .body(Body::from_stream(futures_util::stream::iter(chunks)))
            .expect("request");
        let answer = app.send(request).await;
        if authenticated {
            assert_eq!(
                answer.status,
                StatusCode::PAYLOAD_TOO_LARGE,
                "{}",
                answer.text()
            );
        } else {
            assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.text());
            assert_eq!(answer.json()["code"], "0x00010023");
        }
    }
}

/// The cost of the layer, in questions to the identity provider. A request with no credential
/// at all never reaches it; a request with a token that fits no extractor asks exactly once (the
/// question a well-formed request asks, which the handler did not ask for it before VEZHA-94); a
/// request an extractor does not refuse asks once (the handler's), not twice.
#[tokio::test]
async fn the_layer_asks_the_identity_provider_once_and_only_for_a_refusal() {
    let app = TestApp::in_memory().await;
    let valid = app.stub.mint(&TokenSpec::user("cost@vezha.test"));
    let hits = || app.stub.userinfo_hits();

    let start = hits();
    for _ in 0..10 {
        let answer = app
            .fetch(
                TestRequest::new("POST", "/api/clusters")
                    .json_body("{}")
                    .client_ip(&next_client_ip()),
            )
            .await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(hits(), start, "no credential: no question");

    // public routes never ask, token or not
    for _ in 0..5 {
        app.fetch(
            TestRequest::new("POST", "/api/auth/login")
                .bearer("garbage")
                .json_body("{}")
                .client_ip(&next_client_ip()),
        )
        .await;
    }
    assert_eq!(hits(), start, "public route");

    // a garbage token: one question, malformed or not (the control is the handler's own)
    let before = hits();
    for _ in 0..5 {
        app.fetch(
            TestRequest::new("POST", "/api/clusters")
                .bearer("garbage")
                .json_body("{}")
                .client_ip(&next_client_ip()),
        )
        .await;
    }
    let malformed = hits() - before;
    let before = hits();
    for _ in 0..5 {
        app.fetch(
            TestRequest::new("POST", "/api/clusters")
                .bearer("garbage")
                .json_body("{\"name\":\"c\"}")
                .client_ip(&next_client_ip()),
        )
        .await;
    }
    let well_formed = hits() - before;
    assert_eq!(malformed, 5, "one question per malformed request");
    assert_eq!(well_formed, 5, "the control: one per well-formed request");

    // a valid token: one question with a malformed body, and ONE with a good one (no second)
    let before = hits();
    app.fetch(
        TestRequest::new("POST", "/api/clusters")
            .bearer(&valid)
            .json_body("{}")
            .client_ip(&next_client_ip()),
    )
    .await;
    assert_eq!(hits() - before, 1, "valid token, malformed body");
    let before = hits();
    let created = app
        .fetch(
            TestRequest::new("POST", "/api/clusters")
                .bearer(&valid)
                .json_body("{\"name\":\"cost\"}")
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_ne!(
        created.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        created.text()
    );
    assert_eq!(
        hits() - before,
        1,
        "valid token, good body: the layer asks nothing"
    );
}

/// The identity provider fails: the request has a token the layer cannot check. It answers what
/// the handler answers a well-formed request in that state (a 401 of the userinfo family), and a
/// key set that cannot be used (the user is still known) changes nothing for a valid token.
#[tokio::test]
async fn an_identity_provider_that_fails_is_answered_as_the_handler_answers_it() {
    let app = TestApp::in_memory().await;
    let valid = app.stub.mint(&TokenSpec::user("idp@vezha.test"));
    for status in [500u16, 502, 503] {
        app.stub
            .set_userinfo_mode(UserinfoMode::Fixed { status, body: "{}" });
        let good = app
            .fetch(
                TestRequest::new("POST", "/api/clusters")
                    .bearer(&valid)
                    .json_body("{\"name\":\"c\"}")
                    .client_ip(&next_client_ip()),
            )
            .await;
        let bad = app
            .fetch(
                TestRequest::new("POST", "/api/clusters")
                    .bearer(&valid)
                    .json_body("{}")
                    .client_ip(&next_client_ip()),
            )
            .await;
        assert_eq!(
            good.status,
            StatusCode::UNAUTHORIZED,
            "{status}: {}",
            good.text()
        );
        assert_eq!(bad.status, good.status, "{status}: {}", bad.text());
        assert_eq!(bad.body, good.body, "{status}");
    }
    app.stub.set_userinfo_mode(UserinfoMode::Strict);
    // the key set is unusable: userinfo still vouches, the request is not elevated, and the
    // caller still has a credential: the extractor's text stays
    app.stub.set_jwks_mode(JwksMode::Status(500));
    let bad = app
        .fetch(
            TestRequest::new("POST", "/api/clusters")
                .bearer(&valid)
                .json_body("{}")
                .client_ip(&next_client_ip()),
        )
        .await;
    assert!(is_text_refusal(&bad), "{} {}", bad.status, bad.text());
    assert_ne!(bad.status, StatusCode::UNAUTHORIZED);
}

/// The layer reads at most 256 bytes of an answer on the four upgrade routes, to tell the
/// upgrade extractor's fixed texts from the others. An answer of another extractor, for a valid
/// credential, must come out whole: an extractor text longer than that limit used to come out
/// as an EMPTY body (the read failed, `unwrap_or_default`, and that was put back).
#[tokio::test]
async fn a_long_extractor_text_on_an_upgrade_route_is_not_cut_for_a_valid_token() {
    let app = TestApp::in_memory().await;
    let token = app.stub.mint(&TokenSpec::user("long@vezha.test"));
    let long = "x".repeat(2000);
    for path in [
        format!("/api/clusters/{ID}/servers/{ID}/terminal?token={long}&token={long}"),
        format!("/api/clusters/{ID}/servers/{ID}/terminal?{long}=%FF&token=a&token={long}"),
        format!("/api/clusters/{long}/servers/{ID}/terminal"),
        format!("/api/clusters/{ID}/servers/{long}/terminal"),
        format!("/api/clusters/{ID}/servers/{long}/vnc"),
        format!(
            "/api/clusters/{ID}/servers/{ID}/docker/containers/{long}/exec?token=a&token={long}"
        ),
    ] {
        let answer = app
            .fetch(
                TestRequest::new("GET", &path)
                    .bearer(&token)
                    .client_ip(&next_client_ip()),
            )
            .await;
        // whatever the extractor said, a valid caller gets all of it
        if path.contains(&format!("/servers/{long}/")) {
            // (VEZHA-189) a server id that is no uuid is the fixed JSON answer of `ApiPath`, never
            // a text that repeats the segment (and the long segment is not echoed)
            assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", &path[..60]);
            assert_eq!(
                answer.json(),
                serde_json::json!({"code": "0x00FF0006", "error": "invalid uuid"}),
                "{}",
                &path[..60]
            );
        } else {
            assert!(
                is_text_refusal(&answer),
                "{}: {} {}",
                &path[..60],
                answer.status,
                answer.text()
            );
        }
        assert!(
            !answer.body.is_empty(),
            "{}: the extractor's text was cut to nothing",
            &path[..60]
        );
        // and the anonymous caller still gets the 401 / Origin answer, not the long text
        let anonymous = app
            .fetch(TestRequest::new("GET", &path).client_ip(&next_client_ip()))
            .await;
        assert!(!leaks(&anonymous), "{}: {}", &path[..60], anonymous.text());
    }
}

/// A valid token with a foreign `Origin` on an upgrade route: the Origin refusal comes before
/// the credential in the handler, so a malformed request gets it too (the same answer as a good
/// one); an allowed or absent origin leaves the extractor's text.
#[tokio::test]
async fn the_origin_of_an_upgrade_is_read_as_the_handler_reads_it() {
    let app = TestApp::in_memory().await;
    let token = app.stub.mint(&TokenSpec::user("origin@vezha.test"));
    let path = format!("/api/clusters/{ID}/servers/{BAD_ID}/terminal");
    for (origins, refused) in [
        (vec!["https://evil.example"], true),
        (vec!["null"], true),
        (vec!["https://evil.example", "https://evil.example"], true),
        (vec!["https://evil.example/"], true),
        (vec![], false),
    ] {
        for credential in [None, Some(token.as_str())] {
            let mut request = TestRequest::new("GET", &path).client_ip(&next_client_ip());
            for origin in &origins {
                request = request.header("origin", origin);
            }
            if let Some(credential) = credential {
                request = request.bearer(credential);
            }
            let answer = app.fetch(request).await;
            if refused {
                assert_eq!(
                    answer.status,
                    StatusCode::FORBIDDEN,
                    "{origins:?} {}",
                    answer.text()
                );
                assert_eq!(answer.json()["code"], "0x000B0004", "{origins:?}");
            } else if credential.is_some() {
                assert!(
                    is_invalid_uuid_refusal(&answer),
                    "{origins:?}: {}",
                    answer.text()
                );
            } else {
                assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{origins:?}");
                assert_eq!(answer.json()["code"], "0x000B0001", "{origins:?}");
            }
        }
    }
}

/// (VEZHA-94 TL) With no `PUBLIC_BASE_URL` the Origin of an upgrade is compared with the `Host`
/// of the request. The layer must hand the origin check that `Host` too: without it every
/// SAME-origin handshake was refused as a foreign one (403 `0x000B0004`) instead of the 401 of
/// the route (anonymous) or the extractor's own text (valid token).
#[tokio::test]
async fn a_same_origin_upgrade_is_not_taken_for_a_foreign_one_by_the_layer() {
    let app = TestApp::in_memory().await;
    let token = app.stub.mint(&TokenSpec::user("sameorigin@vezha.test"));
    for (route, code) in [
        ("terminal", "0x000B0001"),
        ("vnc", "0x000B0002"),
        ("docker/containers/c1/exec", "0x000B0003"),
    ] {
        let path = format!("/api/clusters/{ID}/servers/{BAD_ID}/{route}");
        let same_origin = |request: TestRequest| {
            request
                .header("host", "app.vezha.test")
                .header("origin", "https://app.vezha.test")
        };
        let anonymous = app
            .fetch(same_origin(
                TestRequest::new("GET", &path).client_ip(&next_client_ip()),
            ))
            .await;
        assert_eq!(
            anonymous.status,
            StatusCode::UNAUTHORIZED,
            "{route}: {}",
            anonymous.text()
        );
        assert_eq!(anonymous.json()["code"], code, "{route}");
        let valid = app
            .fetch(same_origin(
                TestRequest::new("GET", &path)
                    .bearer(&token)
                    .client_ip(&next_client_ip()),
            ))
            .await;
        assert!(
            is_invalid_uuid_refusal(&valid),
            "{route}: {} {}",
            valid.status,
            valid.text()
        );
        // a foreign origin is still the 403, whatever the Host says
        let foreign = app
            .fetch(
                TestRequest::new("GET", &path)
                    .header("host", "app.vezha.test")
                    .header("origin", "https://evil.example")
                    .client_ip(&next_client_ip()),
            )
            .await;
        assert_eq!(foreign.status, StatusCode::FORBIDDEN, "{route}");
        assert_eq!(foreign.json()["code"], "0x000B0004", "{route}");
    }
}

// ---------------------------------------------------------------------------
// database tier: the accounts the credential check refuses for another reason
// ---------------------------------------------------------------------------

async fn seeded_app() -> (TestApp, crate::oidc_stub::AuthFixture) {
    let db = crate::pg_test_harness::TestDb::create()
        .await
        .expect("create the test database");
    let fixture = crate::oidc_stub::AuthFixture::seed(&db).await;
    (TestApp::with_database(db).await, fixture)
}

/// A blocked or a deleted account has a valid CREDENTIAL; the gate refuses it for another reason
/// (403). The layer only answers for a missing or invalid credential, so such a caller keeps the
/// extractor's text for a malformed request (as before VEZHA-94) and gets its own 403 for a good
/// one. An anonymous caller still gets the 401 whatever it sends, a plain user gets the text.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_blocked_or_deleted_account_keeps_the_text_of_the_extractor() {
    let (app, fx) = seeded_app().await;
    assert!(app.state.business_db.is_some(), "database-backed mode");
    for (user, code) in [(&fx.blocked, "0x00010017"), (&fx.deleted, "0x00010016")] {
        let token = app.stub.mint(&user.token_spec());
        let post = |body: &str| {
            TestRequest::new("POST", "/api/clusters")
                .bearer(&token)
                .json_body(body)
                .client_ip(&next_client_ip())
        };
        let good = app.fetch(post("{\"name\":\"c\"}")).await;
        assert_eq!(good.status, StatusCode::FORBIDDEN, "{}", good.text());
        assert_eq!(good.json()["code"], code);
        let bad = app.fetch(post("{}")).await;
        assert!(is_text_refusal(&bad), "{} {}", bad.status, bad.text());
        assert_ne!(bad.status, StatusCode::UNAUTHORIZED);
        assert_ne!(bad.status, StatusCode::FORBIDDEN);
        let query = app
            .fetch(
                TestRequest::new("GET", "/api/platform-admin/customers?page=-1")
                    .bearer(&token)
                    .client_ip(&next_client_ip()),
            )
            .await;
        assert!(is_text_refusal(&query), "{} {}", query.status, query.text());
    }
    let anonymous = app
        .fetch(
            TestRequest::new("POST", "/api/clusters")
                .json_body("{}")
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    // a token the identity provider refuses is no credential whoever it says it belongs to
    let garbage = app
        .fetch(
            TestRequest::new("POST", "/api/clusters")
                .bearer("garbage")
                .json_body("{}")
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(
        garbage.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        garbage.text()
    );
}

/// The layer authenticates a caller whose request an extractor refused, and authenticating an
/// identity provider's user the store has not seen provisions its row (`ensure_oidc_user_db`), as
/// any request of that user does. Before VEZHA-94 a first request with a malformed body left no
/// row. Pinned so that the change is a decision, not a surprise: the user is who the identity
/// provider says (a valid token), and a refused token provisions nobody.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_valid_token_of_a_new_user_is_provisioned_by_a_malformed_request_too() {
    let (app, _fx) = seeded_app().await;
    let newcomer = crate::oidc_stub::SeedUser::new("newcomer@vezha.test");
    let token = app.stub.mint(&newcomer.token_spec());
    let db = app.db.as_ref().expect("database-backed app");
    let client = crate::connect_postgres(db.url(), "probe").await.unwrap();
    let rows = || async {
        let count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM app_users WHERE email = $1",
                &[&newcomer.email],
            )
            .await
            .unwrap()
            .get(0);
        count
    };
    assert_eq!(rows().await, 0);
    for _ in 0..3 {
        let refused = app
            .fetch(
                TestRequest::new("POST", "/api/clusters")
                    .bearer("garbage")
                    .json_body("{}")
                    .client_ip(&next_client_ip()),
            )
            .await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(rows().await, 0, "a refused token provisions nobody");
    let bad = app
        .fetch(
            TestRequest::new("POST", "/api/clusters")
                .bearer(&token)
                .json_body("{}")
                .client_ip(&next_client_ip()),
        )
        .await;
    assert!(is_text_refusal(&bad), "{} {}", bad.status, bad.text());
    assert_eq!(
        rows().await,
        1,
        "the valid user exists after its first request"
    );
}
