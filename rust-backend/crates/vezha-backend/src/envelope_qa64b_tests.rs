//! BERSERK run 2, stage 2 (group B), VEZHA-64 item (6): the JSON envelope of the framework
//! extractor rejections (`auth_first::envelope_extractor_refusals`). Plain tier.
//!
//! Two kinds of test. The LAYER is driven alone, on a one-route router whose handler answers any
//! response a test hands it, so every branch of the layer is reached deterministically (the
//! three converted statuses and their fixed code and text, every status that must pass, the
//! mark of VEZHA-189, the upgrade refusals, a body that cannot be read). The WIRING is driven on
//! the real router (`build_router`): the order of the layers (an anonymous caller still gets the
//! 401 of the route), the exact bytes a valid caller sees, HEAD, and the answers that stay text.

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use axum::middleware::from_fn;
use axum::response::{IntoResponse, Response};
use tower::ServiceExt;

use crate::auth_first::envelope_extractor_refusals;
use crate::http_harness::{HttpResponse, TestApp, TestRequest, next_client_ip};
use crate::oidc_stub::TokenSpec;
use crate::path_rejection::ExtractorRefusal;

const VALID_ID: &str = "00000000-0000-4000-8000-0000000000aa";

/// The five upgrade-extractor texts that go with a 400, and the one that goes with a 426.
const UPGRADE_400: [&str; 5] = [
    "Request method must be `GET`",
    "Connection header did not include 'upgrade'",
    "`Upgrade` header did not include 'websocket'",
    "`Sec-WebSocket-Version` header did not include '13'",
    "`Sec-WebSocket-Key` header missing",
];
const UPGRADE_426: &str =
    "WebSocket request couldn't be upgraded since no upgrade state was present";

// ---------------------------------------------------------------------------
// The layer alone
// ---------------------------------------------------------------------------

type Answer = (StatusCode, Option<String>, String);

/// What the layer made of a response the handler produced.
async fn through_the_layer(make: impl Fn() -> Response + Clone + Send + Sync + 'static) -> Answer {
    let app = Router::new()
        .route(
            "/",
            axum::routing::get(move || {
                let make = make.clone();
                async move { make() }
            }),
        )
        .layer(from_fn(envelope_extractor_refusals));
    let response = app
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let body = String::from_utf8(
        to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    (status, content_type, body)
}

fn text(status: StatusCode, content_type: &'static str, body: &'static str) -> Response {
    let mut response = (status, body).into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, content_type.parse().unwrap());
    response
}

fn envelope(code: &str, error: &str) -> String {
    serde_json::json!({"code": code, "error": error}).to_string()
}

#[tokio::test]
async fn a_framework_400_becomes_the_envelope_with_its_own_code_and_a_fixed_text() {
    let (status, content_type, body) = through_the_layer(|| {
        text(
            StatusCode::BAD_REQUEST,
            "text/plain; charset=utf-8",
            "Failed to deserialize the JSON body into the target type: missing field `secretColumn`",
        )
    })
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(content_type.as_deref(), Some("application/json"));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"code": "0x00FF0011", "error": "the request could not be read"})
    );
    assert!(
        !body.contains("secretColumn"),
        "the framework text is dropped: {body}"
    );
}

#[tokio::test]
async fn a_framework_415_becomes_the_envelope_with_its_own_code_and_a_fixed_text() {
    let (status, content_type, body) = through_the_layer(|| {
        text(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "text/plain; charset=utf-8",
            "Expected request with `Content-Type: application/json`",
        )
    })
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(content_type.as_deref(), Some("application/json"));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"code": "0x00FF0012", "error": "unsupported content type"})
    );
}

#[tokio::test]
async fn a_framework_422_becomes_the_envelope_with_its_own_code_and_a_fixed_text() {
    let (status, content_type, body) = through_the_layer(|| {
        text(
            StatusCode::UNPROCESSABLE_ENTITY,
            "text/plain; charset=utf-8",
            "Failed to deserialize the JSON body: missing field `name` at line 1 column 2",
        )
    })
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(content_type.as_deref(), Some("application/json"));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"code": "0x00FF0013", "error": "the request body does not fit the route"})
    );
}

#[tokio::test]
async fn the_three_codes_are_distinct_and_in_the_shared_ff_family() {
    use crate::codes::{
        ERR_REQUEST_REJECTED_BAD_REQUEST, ERR_REQUEST_REJECTED_MEDIA_TYPE,
        ERR_REQUEST_REJECTED_UNPROCESSABLE,
    };
    assert_eq!(ERR_REQUEST_REJECTED_BAD_REQUEST, 0x00FF0011);
    assert_eq!(ERR_REQUEST_REJECTED_MEDIA_TYPE, 0x00FF0012);
    assert_eq!(ERR_REQUEST_REJECTED_UNPROCESSABLE, 0x00FF0013);
}

#[tokio::test]
async fn the_framework_content_type_spelling_is_matched_by_prefix() {
    // `text/plain` with or without parameters is the shape of every axum rejection
    let (status, _, body) =
        through_the_layer(|| text(StatusCode::BAD_REQUEST, "text/plain", "x")).await;
    assert_eq!(
        (status, body),
        (
            StatusCode::BAD_REQUEST,
            envelope("0x00FF0011", "the request could not be read")
        )
    );
}

#[tokio::test]
async fn a_413_a_426_and_every_other_status_stay_as_they_are() {
    for (status, body) in [
        (StatusCode::PAYLOAD_TOO_LARGE, "length limit exceeded"),
        (StatusCode::UPGRADE_REQUIRED, "Upgrade required"),
        (StatusCode::NOT_FOUND, "no such thing"),
        (StatusCode::METHOD_NOT_ALLOWED, "wrong method"),
        (StatusCode::UNAUTHORIZED, "who are you"),
        (StatusCode::FORBIDDEN, "not you"),
        (StatusCode::INTERNAL_SERVER_ERROR, "boom"),
        (StatusCode::OK, "fine"),
    ] {
        let answer =
            through_the_layer(move || text(status, "text/plain; charset=utf-8", body)).await;
        assert_eq!(
            answer,
            (
                status,
                Some("text/plain; charset=utf-8".to_string()),
                body.to_string()
            )
        );
    }
}

#[tokio::test]
async fn a_400_that_is_not_the_framework_text_passes_untouched() {
    // the JSON `{code, error}` of an `ApiError` (what every handler answers), not wrapped again
    let json = r#"{"code":"0x00010014","error":"invalid json"}"#;
    let answer =
        through_the_layer(move || text(StatusCode::BAD_REQUEST, "application/json", json)).await;
    assert_eq!(
        answer,
        (
            StatusCode::BAD_REQUEST,
            Some("application/json".to_string()),
            json.to_string()
        )
    );
    // another content type, and none at all: not a framework text refusal
    let answer =
        through_the_layer(|| text(StatusCode::BAD_REQUEST, "text/html", "<p>nope</p>")).await;
    assert_eq!(
        answer,
        (
            StatusCode::BAD_REQUEST,
            Some("text/html".to_string()),
            "<p>nope</p>".to_string()
        )
    );
    let answer = through_the_layer(|| {
        let mut response = Response::new(Body::from("bare"));
        *response.status_mut() = StatusCode::UNPROCESSABLE_ENTITY;
        response
    })
    .await;
    assert_eq!(answer.0, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(answer.2, "bare");
}

/// VEZHA-189: the marked JSON 400 of `ApiPath` is the envelope of `parse_uuid`; it is NOT wrapped
/// a second time, with the mark or without it.
#[tokio::test]
async fn the_marked_json_400_of_the_path_extractor_is_not_wrapped_again() {
    let json = r#"{"code":"0x00FF0006","error":"invalid uuid"}"#;
    let answer = through_the_layer(move || {
        let mut response = text(StatusCode::BAD_REQUEST, "application/json", json);
        response.extensions_mut().insert(ExtractorRefusal);
        response
    })
    .await;
    assert_eq!(
        answer,
        (
            StatusCode::BAD_REQUEST,
            Some("application/json".to_string()),
            json.to_string()
        )
    );
}

#[tokio::test]
async fn the_upgrade_extractors_own_refusals_stay_text() {
    for body in UPGRADE_400 {
        let answer = through_the_layer(move || {
            text(StatusCode::BAD_REQUEST, "text/plain; charset=utf-8", body)
        })
        .await;
        assert_eq!(
            answer,
            (
                StatusCode::BAD_REQUEST,
                Some("text/plain; charset=utf-8".to_string()),
                body.to_string()
            ),
            "{body}"
        );
    }
    // the 426 is not a converted status at all
    let answer = through_the_layer(|| {
        text(
            StatusCode::UPGRADE_REQUIRED,
            "text/plain; charset=utf-8",
            UPGRADE_426,
        )
    })
    .await;
    assert_eq!(answer.0, StatusCode::UPGRADE_REQUIRED);
    assert_eq!(answer.2, UPGRADE_426);
}

#[tokio::test]
async fn an_upgrade_text_with_anything_added_is_a_framework_text_and_is_converted() {
    // the exemption is the EXACT text, not a prefix or a substring of it
    let (status, _, body) = through_the_layer(|| {
        text(
            StatusCode::BAD_REQUEST,
            "text/plain; charset=utf-8",
            "Connection header did not include 'upgrade' (and more)",
        )
    })
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body,
        envelope("0x00FF0011", "the request could not be read")
    );
}

#[tokio::test]
async fn a_body_that_cannot_be_read_is_converted_by_its_status_alone() {
    // a text/plain 422 whose body stream fails: the text cannot be compared with an upgrade
    // refusal, so it is converted (nothing of it is put back)
    let (status, content_type, body) = through_the_layer(|| {
        let failing =
            futures_util::stream::iter(vec![Err::<bytes::Bytes, StreamFailure>(StreamFailure)]);
        let mut response = Response::new(Body::from_stream(failing));
        *response.status_mut() = StatusCode::UNPROCESSABLE_ENTITY;
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            "text/plain; charset=utf-8".parse().unwrap(),
        );
        response
    })
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(content_type.as_deref(), Some("application/json"));
    assert_eq!(
        body,
        envelope("0x00FF0013", "the request body does not fit the route")
    );
}

/// An error type for a body stream that fails.
#[derive(Debug)]
struct StreamFailure;

impl std::fmt::Display for StreamFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the stream failed")
    }
}

impl std::error::Error for StreamFailure {}

// ---------------------------------------------------------------------------
// The wiring on the real router
// ---------------------------------------------------------------------------

fn json_of(answer: &HttpResponse) -> serde_json::Value {
    serde_json::from_slice(&answer.body).unwrap_or_else(|_| panic!("not JSON: {}", answer.text()))
}

async fn as_user(app: &TestApp, request: TestRequest) -> HttpResponse {
    let user = app.stub.mint(&TokenSpec::user("user@vezha.test"));
    app.fetch(request.bearer(&user).client_ip(&next_client_ip()))
        .await
}

#[tokio::test]
async fn a_valid_caller_gets_the_exact_envelope_of_each_refusal_on_the_real_router() {
    let app = TestApp::in_memory().await;
    // 400: a body that is no JSON
    let r = as_user(
        &app,
        TestRequest::new("POST", "/api/clusters").json_body("{"),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text());
    assert_eq!(r.header("content-type"), Some("application/json"));
    assert_eq!(
        json_of(&r),
        serde_json::json!({"code": "0x00FF0011", "error": "the request could not be read"})
    );
    // 415: a body that is not declared JSON
    let r = as_user(
        &app,
        TestRequest::new("POST", "/api/clusters").body("text/plain", "x"),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{}", r.text());
    assert_eq!(r.header("content-type"), Some("application/json"));
    assert_eq!(
        json_of(&r),
        serde_json::json!({"code": "0x00FF0012", "error": "unsupported content type"})
    );
    // 422: JSON that does not fit
    let r = as_user(
        &app,
        TestRequest::new("POST", "/api/clusters").json_body("{}"),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    assert_eq!(r.header("content-type"), Some("application/json"));
    assert_eq!(
        json_of(&r),
        serde_json::json!({"code": "0x00FF0013", "error": "the request body does not fit the route"})
    );
}

#[tokio::test]
async fn the_envelope_is_given_to_query_refusals_too() {
    let app = TestApp::in_memory().await;
    let admin = app.stub.mint(&TokenSpec::user("admin@vezha.test").admin());
    let r = app
        .fetch(
            TestRequest::new("GET", "/api/platform-admin/customers?page=-1")
                .bearer(&admin)
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text());
    assert_eq!(
        json_of(&r),
        serde_json::json!({"code": "0x00FF0011", "error": "the request could not be read"})
    );
}

/// The layer sits OUTSIDE the VEZHA-94 layer in the sense that matters: the 401 of the route is
/// decided first. If the envelope layer ran inside it, the 94 layer would see JSON, not a
/// framework text, and an anonymous caller would be told the 400 / 415 / 422 of the route.
#[tokio::test]
async fn an_anonymous_caller_still_gets_the_401_of_the_route_not_the_envelope() {
    let app = TestApp::in_memory().await;
    for (label, request) in [
        (
            "400",
            TestRequest::new("POST", "/api/clusters").json_body("{"),
        ),
        (
            "415",
            TestRequest::new("POST", "/api/clusters").body("text/plain", "x"),
        ),
        (
            "422",
            TestRequest::new("POST", "/api/clusters").json_body("{}"),
        ),
        (
            "query",
            TestRequest::new("GET", "/api/platform-admin/customers?page=-1"),
        ),
    ] {
        let r = app.fetch(request.client_ip(&next_client_ip())).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{label}: {}", r.text());
        assert_eq!(
            json_of(&r),
            serde_json::json!({"code": "0x00010023", "error": "missing bearer token"}),
            "{label}"
        );
    }
    // and a bad token is the same 401
    let r = app
        .fetch(
            TestRequest::new("POST", "/api/clusters")
                .bearer("garbage")
                .json_body("{")
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());
}

#[tokio::test]
async fn the_public_routes_answer_the_envelope_too() {
    // login is public: no 401 to give first; its extractor refusal is the envelope
    let app = TestApp::in_memory().await;
    let r = app
        .fetch(
            TestRequest::new("POST", "/api/auth/login")
                .body("text/plain", "x")
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(
        json_of(&r),
        serde_json::json!({"code": "0x00FF0012", "error": "unsupported content type"})
    );
}

#[tokio::test]
async fn the_marked_uuid_400_of_a_valid_caller_is_not_the_generic_envelope() {
    let app = TestApp::in_memory().await;
    let r = as_user(
        &app,
        TestRequest::new(
            "GET",
            &format!("/api/clusters/{VALID_ID}/servers/not-a-uuid/services"),
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text());
    assert_eq!(
        json_of(&r),
        serde_json::json!({"code": "0x00FF0006", "error": "invalid uuid"})
    );
}

#[tokio::test]
async fn a_head_request_gets_the_envelope_status_and_type_and_no_body() {
    let app = TestApp::in_memory().await;
    let admin = app.stub.mint(&TokenSpec::user("admin@vezha.test").admin());
    let r = app
        .fetch(
            TestRequest::new("HEAD", "/api/platform-admin/customers?page=-1")
                .bearer(&admin)
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.header("content-type"), Some("application/json"));
    assert!(r.body.is_empty(), "a HEAD answer has no body: {}", r.text());
}

#[tokio::test]
async fn a_413_stays_the_frameworks_text() {
    let app = TestApp::in_memory().await;
    // past the default 2 MiB body limit
    let big = "a".repeat(3 * 1024 * 1024);
    let r = as_user(
        &app,
        TestRequest::new("POST", "/api/clusters").body("application/json", big.into_bytes()),
    )
    .await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(
        r.header("content-type")
            .is_some_and(|v| v.starts_with("text/plain")),
        "{:?}",
        r.header("content-type")
    );
    assert!(
        !r.text().contains("0x00FF"),
        "not the envelope: {}",
        r.text()
    );
}

fn handshake(path: &str, drop: Option<&str>) -> TestRequest {
    let mut request = TestRequest::new("GET", path);
    for (name, value) in [
        ("connection", "upgrade"),
        ("upgrade", "websocket"),
        ("sec-websocket-version", "13"),
        ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
    ] {
        if Some(name) != drop {
            request = request.header(name, value);
        }
    }
    request
}

#[tokio::test]
async fn the_upgrade_refusals_on_a_streaming_route_stay_text_for_a_valid_caller() {
    let app = TestApp::in_memory().await;
    let admin = app.stub.mint(&TokenSpec::user("admin@vezha.test").admin());
    let path = format!("/api/clusters/{VALID_ID}/servers/{VALID_ID}/terminal");
    // not a handshake at all: 400 with the upgrade extractor's text
    let r = app
        .fetch(
            TestRequest::new("GET", &path)
                .bearer(&admin)
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(
        r.header("content-type")
            .is_some_and(|v| v.starts_with("text/plain")),
        "{:?}",
        r.header("content-type")
    );
    assert_eq!(r.text(), "Connection header did not include 'upgrade'");
    // a handshake missing its key: 400 with that text
    let r = app
        .fetch(
            handshake(&path, Some("sec-websocket-key"))
                .bearer(&admin)
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.text(), "`Sec-WebSocket-Key` header missing");
    // a whole handshake that no connection can be upgraded for (the in-process router has no
    // upgrade state): 426, the 426 is no converted status
    let r = app
        .fetch(
            handshake(&path, None)
                .bearer(&admin)
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(r.status, StatusCode::UPGRADE_REQUIRED, "{}", r.text());
    assert_eq!(r.text(), UPGRADE_426);
}
