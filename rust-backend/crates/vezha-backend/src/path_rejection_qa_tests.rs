//! VEZHA-189 QA (independent): what `ApiPath` answers on the REAL router, for every route that
//! takes a uuid out of the path, and what its spellings of an id accept compared with `parse_uuid`.
//! Plain tier (in-memory app, the OIDC stub), no database; the database matrix is
//! `http_characterization_streaming_tests::qa_vezha189`.
//!
//! The list of routes is derived from the router inventory and the handler signatures of
//! `main.rs`, so a new `ApiPath` route is picked up without an edit here.

use axum::http::StatusCode;
use uuid::Uuid;

use crate::http_harness::{HttpResponse, TestApp, TestRequest, next_client_ip};
use crate::oidc_stub::TokenSpec;

const ID: &str = "00000000-0000-4000-8000-0000000000aa";
const FIXED: &str = r#"{"code":"0x00FF0006","error":"invalid uuid"}"#;

/// Parser wording that must never reach a caller (axum's text and the uuid crate's).
const WORDING: [&str; 11] = [
    "UUID",
    "parsing",
    "invalid character",
    "invalid length",
    "Cannot parse",
    "Invalid URL",
    "server_id",
    "found `",
    " at 0",
    " at 1",
    "expected",
];

/// `(METHOD, template)` of every route whose handler extracts with `ApiPath<..>`, from the
/// inventory and the signatures of `main.rs`.
fn converted_routes() -> Vec<(String, String)> {
    let source = include_str!("main.rs");
    let mut routes = Vec::new();
    for line in crate::route_inventory_tests::inventory().lines() {
        let Some(rest) = line.strip_prefix("route ") else {
            continue;
        };
        let (path, handlers) = rest.split_once(" => ").expect("route line");
        for part in handlers.split(',') {
            let Some((method, handler)) = part.split_once(':') else {
                continue;
            };
            let handler = handler.trim();
            let Some(at) = source.find(&format!("async fn {handler}(")) else {
                continue;
            };
            let Some(end) = source[at..].find(") ->") else {
                continue;
            };
            if source[at..at + end].contains("ApiPath<") {
                routes.push((method.to_ascii_uppercase(), path.to_string()));
            }
        }
    }
    routes
}

/// The template with `{server_id}` replaced by `server`, `{cluster_id}` by a valid id and every
/// other parameter by a harmless segment.
fn concrete(template: &str, server: &str) -> String {
    template
        .split('/')
        .map(|segment| match segment {
            "{server_id}" => server,
            "{cluster_id}" => ID,
            s if s.starts_with('{') => "x1",
            s => s,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn is_fixed_400(answer: &HttpResponse) -> bool {
    answer.status == StatusCode::BAD_REQUEST
        && answer
            .header("content-type")
            .is_some_and(|value| value.starts_with("application/json"))
        && serde_json::from_slice::<serde_json::Value>(&answer.body).ok()
            == serde_json::from_str(FIXED).ok()
}

fn assert_no_wording(what: &str, answer: &HttpResponse) {
    let text = answer.text();
    for word in WORDING {
        assert!(!text.contains(word), "{what}: `{word}` in {text}");
    }
}

/// The inventory scan finds the 27 handlers and agrees with the signatures of `main.rs`.
#[test]
fn the_converted_routes_are_the_27_handlers_of_the_source() {
    let routes = converted_routes();
    let signatures = include_str!("main.rs").matches("ApiPath<").count();
    assert_eq!(routes.len(), signatures, "{routes:?}");
    assert!(routes.len() >= 27, "{}", routes.len());
    let mut seen = routes.clone();
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), routes.len(), "a route twice");
}

/// TL item 4: a VALID caller, a bad server id, EVERY route of the 27: the fixed 400, as JSON, with
/// no parser wording, whatever the method, and whether the body is missing or not.
#[tokio::test]
async fn a_valid_caller_gets_the_fixed_400_on_every_converted_route() {
    let app = TestApp::in_memory().await;
    let token = app.stub.mint(&TokenSpec::user("qa189@vezha.test"));
    let mut cells = 0;
    for (method, template) in converted_routes() {
        for bad in [
            "not-a-uuid",
            "n",
            "00000000-0000-4000-8000-00000000000",
            "00000000-0000-4000-8000-0000000000aab",
            "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz",
            "secret-looking-value",
        ] {
            let path = concrete(&template, bad);
            let answer = app
                .fetch(
                    TestRequest::new(&method, &path)
                        .bearer(&token)
                        .client_ip(&next_client_ip()),
                )
                .await;
            assert!(
                is_fixed_400(&answer),
                "{method} {path}: {} {}",
                answer.status,
                answer.text()
            );
            assert_no_wording(&format!("{method} {path}"), &answer);
            assert!(
                !answer.text().contains(bad) || bad.len() <= 4,
                "{path} echoed"
            );
            cells += 1;
        }
    }
    assert!(cells >= 27 * 6, "{cells}");
}

/// No credential, or a bad one: the answer to a malformed id is the answer to a well-formed one
/// (the 401 of the route), never the 400 (so the layer of VEZHA-94 still recognises the refusal).
#[tokio::test]
async fn anonymous_and_bad_token_callers_get_the_401_of_the_route_not_the_400() {
    let app = TestApp::in_memory().await;
    for (method, template) in converted_routes() {
        for credential in [None, Some("not-a-jwt"), Some("")] {
            let ask = |server: &str| {
                let mut request = TestRequest::new(&method, &concrete(&template, server))
                    .client_ip(&next_client_ip());
                if let Some(token) = credential {
                    request = request.bearer(token);
                }
                request
            };
            let valid = app.fetch(ask(ID)).await;
            let malformed = app.fetch(ask("not-a-uuid")).await;
            // the three tunnel routes refuse a request that is no handshake before anything else
            // (the layer leaves that text alone, VEZHA-94): their well-formed GET has no 401 to
            // compare; the malformed id is the 401 of the route all the same
            let tunnel = template.ends_with("/terminal")
                || template.ends_with("/vnc")
                || template.ends_with("/exec");
            assert_eq!(
                malformed.status,
                StatusCode::UNAUTHORIZED,
                "{method} {template} {credential:?}: {}",
                malformed.text()
            );
            if !tunnel {
                assert_eq!(
                    valid.status,
                    StatusCode::UNAUTHORIZED,
                    "{method} {template} {credential:?}"
                );
                assert_eq!(
                    (malformed.status, malformed.body.clone()),
                    (valid.status, valid.body.clone()),
                    "{method} {template} {credential:?}"
                );
                assert_eq!(
                    malformed.header("content-type"),
                    valid.header("content-type"),
                    "{method} {template}"
                );
            }
        }
    }
}

/// A well-formed id nobody owns: whatever the route says, it is not the invalid-id answer and
/// it is JSON (a 403 / 404 of the route, not a mapped refusal).
#[tokio::test]
async fn an_unknown_valid_id_is_not_taken_for_a_malformed_one() {
    let app = TestApp::in_memory().await;
    let token = app.stub.mint(&TokenSpec::user("qa189b@vezha.test"));
    for (method, template) in converted_routes() {
        let path = concrete(&template, "00000000-0000-4000-8000-00000000dead");
        let answer = app
            .fetch(
                TestRequest::new(&method, &path)
                    .bearer(&token)
                    .client_ip(&next_client_ip()),
            )
            .await;
        assert!(!is_fixed_400(&answer), "{method} {path}: {}", answer.text());
        assert_ne!(
            answer.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{method} {path}: {}",
            answer.text()
        );
        assert_no_wording(&format!("{method} {path}"), &answer);
    }
}

/// Every spelling `Uuid::parse_str` takes is taken by `ApiPath` and by the `parse_uuid` of the
/// sibling routes, every other one is refused by both: the two cannot drift apart. The route pair:
/// `GET .../servers/{id}/services` (`ApiPath`) against `GET .../servers/{id}` (`parse_uuid`).
#[tokio::test]
async fn apipath_and_parse_uuid_agree_on_every_spelling_of_an_id() {
    let app = TestApp::in_memory().await;
    let token = app.stub.mint(&TokenSpec::user("qa189c@vezha.test"));
    let raw = "0b0c0d0e-0000-4000-8000-000000000001";
    let spellings: Vec<(String, String)> = vec![
        ("hyphenated".into(), raw.into()),
        ("upper case".into(), raw.to_uppercase()),
        (
            "mixed case".into(),
            "0B0c0D0e-0000-4000-8000-000000000001".into(),
        ),
        ("simple (32 hex)".into(), raw.replace('-', "")),
        ("simple upper".into(), raw.replace('-', "").to_uppercase()),
        ("urn".into(), format!("urn:uuid:{raw}")),
        ("urn upper".into(), format!("URN:UUID:{raw}")),
        ("braced".into(), format!("%7B{raw}%7D")),
        (
            "braced simple".into(),
            format!("%7B{}%7D", raw.replace('-', "")),
        ),
        ("leading space".into(), format!("%20{raw}")),
        ("trailing space".into(), format!("{raw}%20")),
        ("trailing newline".into(), format!("{raw}%0A")),
        ("trailing tab".into(), format!("{raw}%09")),
        ("nul".into(), format!("{raw}%00")),
        ("plus".into(), format!("+{raw}")),
        (
            "one hyphen missing".into(),
            "0b0c0d0e0000-4000-8000-000000000001".into(),
        ),
        (
            "hyphens in the wrong place".into(),
            "0b0c0d0e00-00-4000-8000-000000000001".into(),
        ),
        ("31 hex".into(), raw.replace('-', "")[1..].into()),
        ("33 hex".into(), format!("{}0", raw.replace('-', ""))),
        ("37 chars".into(), format!("{raw}0")),
        ("35 chars".into(), raw[1..].into()),
        (
            "fullwidth digits".into(),
            "%EF%BC%90b0c0d0e-0000-4000-8000-000000000001".into(),
        ),
        ("encoded hyphen".into(), raw.replace('-', "%2D")),
        ("encoded hex digit".into(), format!("%30{}", &raw[1..])),
        ("double encoded".into(), format!("%2530{}", &raw[1..])),
        ("encoded slash".into(), raw.replace('-', "%2F")),
        ("empty-ish dash".into(), "-".into()),
        ("nil".into(), "00000000-0000-0000-0000-000000000000".into()),
        ("max".into(), "ffffffff-ffff-ffff-ffff-ffffffffffff".into()),
    ];
    let mut accepted = 0;
    for (what, spelling) in spellings {
        let decoded = percent_decode(&spelling);
        let by_parser = decoded
            .as_deref()
            .is_some_and(|text| Uuid::parse_str(text).is_ok());
        let fetch = |path: String| {
            let request = TestRequest::new("GET", &path)
                .bearer(&token)
                .client_ip(&next_client_ip());
            app.fetch(request)
        };
        let api_path = fetch(format!("/api/clusters/{ID}/servers/{spelling}/services")).await;
        let sibling = fetch(format!("/api/clusters/{ID}/servers/{spelling}")).await;
        let refused_by_apipath = is_fixed_400(&api_path);
        let refused_by_sibling = sibling.status == StatusCode::BAD_REQUEST
            && sibling.json() == serde_json::from_str::<serde_json::Value>(FIXED).unwrap();
        assert_eq!(
            refused_by_apipath,
            !by_parser,
            "{what}: ApiPath vs the crate ({spelling}): {} {}",
            api_path.status,
            api_path.text()
        );
        assert_eq!(
            refused_by_apipath,
            refused_by_sibling,
            "{what}: ApiPath vs parse_uuid ({spelling}): {} / {}",
            api_path.text(),
            sibling.text()
        );
        assert_no_wording(&what, &api_path);
        if by_parser {
            accepted += 1;
        }
    }
    // the premise: some spellings parse (hyphenated, upper, simple, urn, braced, nil, max, ...)
    assert!(accepted >= 8, "{accepted}");
}

/// A minimal percent decoder (`None` when the bytes are no UTF-8), to ask the crate the same
/// question axum asks it after decoding.
fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Shapes of the segment itself: 1000 and 20000 characters, bytes that are no UTF-8, an encoded
/// NUL, an empty segment, an extra segment, a trailing slash, a double slash.
#[tokio::test]
async fn odd_segments_are_the_fixed_400_or_a_route_miss_and_never_a_parser_text() {
    let app = TestApp::in_memory().await;
    let token = app.stub.mint(&TokenSpec::user("qa189d@vezha.test"));
    let long = "a".repeat(1000);
    let very_long = "b".repeat(20_000);
    for (what, server) in [
        ("1000 chars", long.as_str()),
        ("20000 chars", very_long.as_str()),
        ("lone 0xFF", "%FF"),
        ("broken utf-8", "%C3%28"),
        ("overlong utf-8", "%C0%AF"),
        ("surrogate", "%ED%A0%80"),
        ("nul", "%00"),
        ("percent sign alone", "%25"),
        ("bad escape", "%zz"),
        ("emoji", "%F0%9F%98%80"),
        ("dots", ".."),
        ("encoded dots", "%2E%2E"),
    ] {
        let path = format!("/api/clusters/{ID}/servers/{server}/services");
        let answer = app
            .fetch(
                TestRequest::new("GET", &path)
                    .bearer(&token)
                    .client_ip(&next_client_ip()),
            )
            .await;
        assert!(
            is_fixed_400(&answer) || answer.status == StatusCode::NOT_FOUND,
            "{what}: {} {}",
            answer.status,
            &answer.text()[..answer.text().len().min(200)]
        );
        assert_no_wording(what, &answer);
        // the anonymous caller of the same path: a 401 or the route miss, not the 400
        let anonymous = app
            .fetch(TestRequest::new("GET", &path).client_ip(&next_client_ip()))
            .await;
        assert!(
            anonymous.status == StatusCode::UNAUTHORIZED
                || anonymous.status == StatusCode::NOT_FOUND,
            "{what}: anonymous {} {}",
            anonymous.status,
            anonymous.text()
        );
    }
    // the shapes of the path around the id
    for (what, path) in [
        (
            "extra segment",
            format!("/api/clusters/{ID}/servers/{ID}/services/extra/more"),
        ),
        (
            "trailing slash",
            format!("/api/clusters/{ID}/servers/not-a-uuid/services/"),
        ),
        (
            "double slash before the id",
            format!("/api/clusters/{ID}/servers//services"),
        ),
        (
            "double slash in the middle",
            format!("/api/clusters/{ID}//servers/not-a-uuid/services"),
        ),
        (
            "empty segment instead of the id",
            format!("/api/clusters/{ID}/servers//terminal"),
        ),
    ] {
        for credential in [Some(token.as_str()), None] {
            let mut request = TestRequest::new("GET", &path).client_ip(&next_client_ip());
            if let Some(token) = credential {
                request = request.bearer(token);
            }
            let answer = app.fetch(request).await;
            assert_no_wording(what, &answer);
            assert!(
                !(answer.status.is_client_error()
                    && answer
                        .header("content-type")
                        .is_some_and(|v| v.starts_with("text/plain"))
                    && !answer.body.is_empty()),
                "{what} ({credential:?}): a plain-text refusal {} {}",
                answer.status,
                answer.text()
            );
        }
    }
}

/// TL optional item: invalid UTF-8 in a `String` segment of an `ApiPath` route (the cluster id, a
/// container id, a report id) is the same fixed 400 for a valid caller and the 401 of the route
/// for an anonymous one.
#[tokio::test]
async fn invalid_utf8_in_a_string_segment_of_a_converted_route_is_the_same_fixed_400() {
    let app = TestApp::in_memory().await;
    let token = app.stub.mint(&TokenSpec::user("qa189e@vezha.test"));
    for (method, template) in converted_routes() {
        let strings: Vec<&str> = template
            .split('/')
            .filter(|s| s.starts_with('{') && *s != "{server_id}")
            .collect();
        for parameter in strings {
            let path = template
                .split('/')
                .map(|segment| {
                    if segment == parameter {
                        "%FF"
                    } else if segment == "{server_id}" || segment == "{cluster_id}" {
                        ID
                    } else if segment.starts_with('{') {
                        "x1"
                    } else {
                        segment
                    }
                })
                .collect::<Vec<_>>()
                .join("/");
            let valid = app
                .fetch(
                    TestRequest::new(&method, &path)
                        .bearer(&token)
                        .client_ip(&next_client_ip()),
                )
                .await;
            assert!(
                is_fixed_400(&valid),
                "{method} {path}: {} {}",
                valid.status,
                valid.text()
            );
            let anonymous = app
                .fetch(TestRequest::new(&method, &path).client_ip(&next_client_ip()))
                .await;
            assert_eq!(
                anonymous.status,
                StatusCode::UNAUTHORIZED,
                "{method} {path}"
            );
        }
    }
}

/// The snapshots (every suite) name no parser: not the uuid crate's wording, not axum's.
#[test]
fn no_recorded_snapshot_contains_a_parser_text() {
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("read_dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "snap") {
                out.push(path);
            }
        }
    }
    let mut files = Vec::new();
    walk(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("snapshots"),
        &mut files,
    );
    assert!(files.len() > 500, "{} snapshots", files.len());
    for file in files {
        let text = std::fs::read_to_string(&file).expect("read");
        for word in ["UUID parsing failed", "invalid character", "Cannot parse `"] {
            assert!(!text.contains(word), "{}: {word}", file.display());
        }
    }
}

/// The 500 of an extractor that does not fit its route leaks nothing of axum's rejection (the
/// number of arguments, the type, the parameter names) and is not marked as the caller's refusal.
#[tokio::test]
async fn a_mismatched_extractor_is_a_fixed_500_without_the_rejection_text() {
    use crate::path_rejection::{ApiPath, ExtractorRefusal};
    use axum::Router;
    use axum::routing::get;
    use tower::ServiceExt;
    let app = Router::new()
        .route(
            "/wrong/{secret_param}",
            get(|ApiPath(_): ApiPath<(String, Uuid, String)>| async { "unreachable" }),
        )
        .route(
            "/two/{a}/{b}",
            get(|ApiPath(_): ApiPath<Uuid>| async { "unreachable" }),
        );
    for uri in ["/wrong/abc", "/two/1/2"] {
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri(uri)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "{uri}"
        );
        assert!(
            response.extensions().get::<ExtractorRefusal>().is_none(),
            "{uri}"
        );
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"code": "0x00FF000E", "error": "internal error"}),
            "{uri}"
        );
        let text = String::from_utf8(body.to_vec()).unwrap();
        for word in [
            "Wrong number",
            "secret_param",
            "Expected",
            "path",
            "Path",
            "argument",
        ] {
            assert!(!text.contains(word), "{uri}: {word} in {text}");
        }
    }
}

/// Every route of the router that has a path parameter and is NOT an `ApiPath` route (the ~80
/// handlers that take a `String` and call `parse_uuid`), one parameter at a time set to `bad`, all
/// the others a valid id, a valid caller: the paths whose answer is a plain-text refusal.
async fn text_refusals_of_the_other_routes(bad: &str) -> Vec<String> {
    let app = TestApp::in_memory().await;
    let token = app.stub.mint(&TokenSpec::user("qa189f@vezha.test"));
    let converted = converted_routes();
    let mut offenders = Vec::new();
    let mut driven = 0;
    for (method, template) in crate::characterization::inventory_routes() {
        if !template.contains('{')
            || template.starts_with("/api/downloads/")
            || converted.contains(&(method.clone(), template.clone()))
        {
            continue;
        }
        let parameters: Vec<&str> = template.split('/').filter(|s| s.starts_with('{')).collect();
        for parameter in parameters {
            let path = template
                .split('/')
                .map(|segment| {
                    if segment == parameter {
                        bad
                    } else if segment.starts_with('{') {
                        ID
                    } else {
                        segment
                    }
                })
                .collect::<Vec<_>>()
                .join("/");
            let answer = app
                .fetch(
                    TestRequest::new(&method, &path)
                        .bearer(&token)
                        .client_ip(&next_client_ip()),
                )
                .await;
            driven += 1;
            // a 400 of the path extractor (a missing or ill-typed JSON body is 415 / 422, the
            // `Json` extractor's refusal, which VEZHA-94 leaves to a valid caller on purpose)
            let text = answer.status == StatusCode::BAD_REQUEST
                && !answer.body.is_empty()
                && answer
                    .header("content-type")
                    .is_some_and(|v| v.starts_with("text/plain"));
            if text || WORDING.iter().any(|w| answer.text().contains(w)) {
                offenders.push(format!(
                    "{method} {path}: {} {}",
                    answer.status,
                    answer.text()
                ));
            }
        }
    }
    assert!(driven > 80, "{driven}");
    offenders
}

/// (b) of the QA brief: a route with a path parameter that is not an `ApiPath` route answers a
/// value that is no uuid with JSON (`parse_uuid`), never axum's text.
#[tokio::test]
async fn the_routes_that_parse_the_id_themselves_answer_json_to_a_malformed_id() {
    let offenders = text_refusals_of_the_other_routes("not-a-uuid").await;
    assert!(offenders.is_empty(), "{offenders:#?}");
}

/// FINDING (low, QA of VEZHA-189): a segment that is not UTF-8 (`%FF`) in a `String` path
/// parameter is refused by axum's own extractor with `400 text/plain` (the framework's wording)
/// on every route that did not move to `ApiPath` (the String routes).
///
/// CLOSED by the VEZHA-64 envelope layer at the stage-1 merge of run 2: the two tickets compose,
/// `auth_first::envelope_extractor_refusals` turns exactly that text into the JSON envelope
/// `0x00FF0011` (`the request could not be read`), so no String route answers axum's text any
/// more. The test used to PIN the gap (the offenders were the String routes, each answering
/// "Invalid UTF-8"); it now asserts that there is none and pins the envelope the caller gets
/// instead (an anonymous caller's 401 comes first, `auth_first_tests`).
#[tokio::test]
async fn the_routes_that_parse_the_id_themselves_answer_json_to_invalid_utf8() {
    let offenders = text_refusals_of_the_other_routes("%FF").await;
    assert!(offenders.is_empty(), "{offenders:#?}");

    let app = TestApp::in_memory().await;
    let token = app.stub.mint(&TokenSpec::user("qa189g@vezha.test"));
    let answer = app
        .fetch(
            TestRequest::new("GET", "/api/clusters/%FF/members")
                .bearer(&token)
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.text());
    assert_eq!(answer.header("content-type"), Some("application/json"));
    assert_eq!(
        answer.json(),
        serde_json::json!({"code": "0x00FF0011", "error": "the request could not be read"}),
        "{}",
        answer.text()
    );
}
