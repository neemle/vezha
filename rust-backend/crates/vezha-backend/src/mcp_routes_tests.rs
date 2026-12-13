//! The routes, the switch and the shape of the module (VEZHA-25 A3).
//!
//! * the route inventory gained exactly the MCP routes (the snapshot guard says the same; this names them);
//! * `MCP_ENABLED` unset: `POST /mcp` is a BARE 404 byte for byte like an unknown internal path, and no MCP
//!   route answers 200 whatever the switch says (plain tier, driven from the inventory);
//! * the admin routes (handlers since A4, `mcp_admin_tests`): anonymous 401 like every route under `/api`,
//!   then 404 (off) or no 501 (on) for a signed-in user (database tier);
//! * the credential of `/mcp` is read from the `Authorization` header only, never the cookie;
//! * the source of `mcp/`: no SQL and no database handle (VEZHA-29 S-RAW-3), no cookie reader, no `ApiError::forbidden` call.

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};

use crate::PgPool;
use crate::characterization::inventory_routes;
use crate::http_harness::{TestApp, TestRequest, next_client_ip};
use crate::mcp::token;
use crate::mcp_store_tests::World;

const VALID_ID: &str = "00000000-0000-4000-8000-0000000000aa";

fn concrete(template: &str) -> String {
    template
        .split('/')
        .map(|segment| {
            if segment.starts_with('{') && segment.ends_with('}') {
                VALID_ID
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn mcp_routes() -> Vec<(String, String)> {
    inventory_routes()
        .into_iter()
        .filter(|(_, path)| path == "/mcp" || path.contains("/mcp/") || path.ends_with("/mcp"))
        .collect()
}

async fn app_with_mcp(on: bool) -> TestApp {
    let builder = TestApp::builder().business_pool(PgPool::unconnected());
    if on {
        builder.config_value("MCP_ENABLED", "1").build().await
    } else {
        builder.build().await
    }
}

/// Credentials that cannot be a token (absent, not `vzm_`, wrong length, not base64url) are refused
/// BEFORE any query and count against the global brake like an unknown token does: with a pool that has
/// no database behind it (plain tier) the first three are `invalid_token`, then the process brakes and
/// only one lookup a second passes, so a flood of them is `rate_limited`.
#[tokio::test]
async fn a_flood_of_malformed_credentials_trips_the_brake_without_touching_the_database() {
    use crate::mcp::authz::{Denial, FS_READ, authorize_call};
    let app = TestApp::builder()
        .business_pool(PgPool::unconnected())
        .config_value("MCP_ENABLED", "1")
        .config_value("MCP_INVALID_TOKENS_PER_MIN", "3")
        .config_value("MCP_BRAKED_LOOKUPS_PER_SEC", "1")
        .build()
        .await;
    let server = uuid::Uuid::from_u128(1);
    let mut answers = Vec::new();
    for i in 0..12 {
        let credential = if i % 2 == 0 { Some("vzm_nope") } else { None };
        answers.push(
            authorize_call(&app.state, credential, server, FS_READ, None)
                .await
                .unwrap_err(),
        );
    }
    assert!(
        answers.iter().take(3).all(|a| *a == Denial::InvalidToken),
        "{answers:?}"
    );
    assert!(
        answers.iter().any(|a| matches!(a, Denial::RateLimited(_))),
        "the brake never tripped: {answers:?}"
    );
    // nothing was asked of the database: the pool has none, a lookup would have been `unavailable`
    assert!(!answers.contains(&Denial::Unavailable), "{answers:?}");
}

// ---------------------------------------------------------------------------
// the inventory
// ---------------------------------------------------------------------------

/// The diff of the route inventory is exactly these routes: six paths, eight (method, path) pairs.
#[test]
fn the_route_inventory_gained_exactly_the_mcp_routes() {
    let expected = [
        ("POST", "/api/clusters/{cluster_id}/mcp/tokens"),
        ("GET", "/api/clusters/{cluster_id}/mcp/tokens"),
        ("DELETE", "/api/clusters/{cluster_id}/mcp/tokens/{token_id}"),
        ("POST", "/api/clusters/{cluster_id}/mcp/revoke-all"),
        ("GET", "/api/clusters/{cluster_id}/servers/{server_id}/mcp"),
        ("PUT", "/api/clusters/{cluster_id}/servers/{server_id}/mcp"),
        (
            "GET",
            "/api/clusters/{cluster_id}/servers/{server_id}/mcp/probe",
        ),
        ("ANY", "/mcp"),
    ];
    let mut found = mcp_routes();
    found.sort();
    let mut want: Vec<(String, String)> = expected
        .iter()
        .map(|(m, p)| (m.to_string(), p.to_string()))
        .collect();
    want.sort();
    assert_eq!(found, want);
    // the handlers are the stubs of `mcp::admin` and `mcp::endpoint` (bare names, reachable through the
    // compat facade like every other handler, so the name-driven guards of the suites find them)
    let inventory = crate::route_inventory_tests::inventory();
    let handlers: Vec<&str> = inventory
        .lines()
        .filter(|l| l.contains("/mcp"))
        .flat_map(|l| l.split(" => ").nth(1).unwrap().split(','))
        .map(|h| h.split(':').nth(1).unwrap())
        .collect();
    let mut handlers = handlers;
    handlers.sort_unstable();
    assert_eq!(
        handlers,
        [
            "create_mcp_token",
            "get_server_mcp",
            "list_mcp_tokens",
            "mcp_endpoint",
            "probe_server_mcp",
            "put_server_mcp",
            "revoke_all_mcp_tokens",
            "revoke_mcp_token"
        ]
    );
    // every route is inline in `build_router`: no sub-router that the inventory could not see
    assert!(
        !inventory.contains("merge ") && !inventory.contains("nest "),
        "{inventory}"
    );
}

// ---------------------------------------------------------------------------
// the switch (plain tier)
// ---------------------------------------------------------------------------

/// `MCP_ENABLED` unset: `POST /mcp` answers a bare 404, byte for byte what an unknown path under an
/// internal root answers (`/mcp` is in `INTERNAL_PATH_ROOTS`, so the SPA fallback never serves the shell
/// for it either), with every credential and body a client can send.
#[tokio::test]
async fn with_mcp_off_post_mcp_is_a_bare_404_like_an_unknown_internal_path() {
    let app = app_with_mcp(false).await;
    assert!(!app.state.mcp.enabled());
    let unknown = app
        .fetch(TestRequest::new("POST", "/api/no-such-route").client_ip(&next_client_ip()))
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert!(unknown.body.is_empty());
    let probes = [
        TestRequest::new("POST", "/mcp"),
        TestRequest::new("POST", "/mcp")
            .json_body(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#),
        TestRequest::new("POST", "/mcp")
            .bearer("vzm_01234567890123456789012345678901234567890123456789"),
        TestRequest::new("POST", "/mcp")
            .cookie("auth_token", "x")
            .csrf("y"),
        TestRequest::new("POST", "/mcp").header("origin", "https://evil.example"),
        TestRequest::new("POST", "/mcp").body("text/plain", b"not json".to_vec()),
    ];
    for probe in probes {
        let answer = app.fetch(probe.client_ip(&next_client_ip())).await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{}", answer.text());
        assert!(answer.body.is_empty(), "a bare 404: {}", answer.text());
        assert_eq!(
            answer.headers, unknown.headers,
            "the same bytes as an unknown internal path"
        );
    }
}

/// With MCP on (slice A5: the protocol answers; it was a 501 stub in A3) a request with no credential is a
/// 401 with the platform's envelope and `WWW-Authenticate`, and never a 200.
#[tokio::test]
async fn with_mcp_on_post_mcp_without_a_token_is_401_and_the_other_verbs_are_405() {
    let app = app_with_mcp(true).await;
    assert!(app.state.mcp.enabled());
    let answer = app
        .fetch(
            TestRequest::new("POST", "/mcp")
                .json_body("{}")
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.text());
    assert_eq!(answer.json()["code"], "0x00100001");
    assert!(answer.header("www-authenticate").is_some());
    // the verbs the protocol does not use are not allowed (the A5 conformance test pins 405 too)
    for method in ["GET", "DELETE", "PUT", "PATCH"] {
        let answer = app
            .fetch(TestRequest::new(method, "/mcp").client_ip(&next_client_ip()))
            .await;
        assert_eq!(answer.status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
    }
}

/// No MCP route answers 200 in slice A3, with the switch off or on, with or without a credential.
#[tokio::test]
async fn no_mcp_route_answers_200_whatever_the_switch() {
    let routes = mcp_routes();
    assert_eq!(routes.len(), 8);
    for on in [false, true] {
        let app = app_with_mcp(on).await;
        for (method, template) in &routes {
            for credential in [
                None,
                Some("not-a-token"),
                Some("vzm_01234567890123456789012345678901234567890123456789"),
            ] {
                // (`/mcp` is registered for any method, QA-A3-01: it is asked with POST here)
                let method = if method == "ANY" { "POST" } else { method };
                let mut request = TestRequest::new(method, &concrete(template))
                    .json_body("{}")
                    .client_ip(&next_client_ip());
                if let Some(credential) = credential {
                    request = request.bearer(credential);
                }
                let answer = app.fetch(request).await;
                assert!(
                    !answer.status.is_success(),
                    "{method} {template} (MCP on: {on}, credential {credential:?}) answered {}",
                    answer.status
                );
            }
        }
    }
}

/// `/mcp` is outside `/api`: `auth_first` does not gate it and the abuse limits of BR-026 do not apply
/// (the endpoint carries its own, `mcp::limits`).
#[test]
fn the_mcp_endpoint_is_outside_the_api_layers_and_authenticates_itself() {
    assert_eq!(crate::auth_first::Gate::of("/mcp"), None);
    // the admin routes are under /api: the platform's own gate, the Keycloak session
    assert_eq!(
        crate::auth_first::Gate::of(&concrete("/api/clusters/{cluster_id}/mcp/tokens")),
        Some(crate::auth_first::Gate::User)
    );
    assert!(crate::path_is_at_or_under("/mcp", "/mcp"));
    assert!(crate::INTERNAL_PATH_ROOTS.contains(&"/mcp"));
}

// ---------------------------------------------------------------------------
// the credential of /mcp
// ---------------------------------------------------------------------------

#[test]
fn the_mcp_credential_is_read_from_the_authorization_header_and_nowhere_else() {
    let plain = token::generate().unwrap();
    let mut with_header = HeaderMap::new();
    with_header.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", plain.expose())).unwrap(),
    );
    assert_eq!(
        token::bearer_from_headers(&with_header),
        Some(plain.expose())
    );

    // the cookie of the browser routes is NOT a credential here (the contrast: the general reader takes it)
    let mut with_cookie = HeaderMap::new();
    with_cookie.insert(
        header::COOKIE,
        HeaderValue::from_str(&format!("auth_token={}", plain.expose())).unwrap(),
    );
    assert_eq!(
        crate::extract_bearer_token(&with_cookie),
        Some(plain.expose())
    );
    assert_eq!(token::bearer_from_headers(&with_cookie), None);

    // QA-A3-02: the scheme is case-insensitive (RFC 7235) and one run of spaces may follow it
    for value in [
        format!("Bearer {}", plain.expose()),
        format!("bearer {}", plain.expose()),
        format!("BEARER {}", plain.expose()),
        format!("bEaReR   {}", plain.expose()),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&value).unwrap(),
        );
        assert_eq!(
            token::bearer_from_headers(&headers),
            Some(plain.expose()),
            "{value:?}"
        );
    }
    // another scheme, no space, an empty value: not a token
    for value in [
        format!("Basic {}", plain.expose()),
        format!("Bearer{}", plain.expose()),
        "Bearer".to_string(),
        String::new(),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&value).unwrap(),
        );
        let read = token::bearer_from_headers(&headers);
        assert!(
            read.is_none_or(|text| !token::looks_like_token(text)),
            "{value:?} -> {read:?}"
        );
    }
    // the header wins over a cookie: a stale cookie never overrides what the client chose to send
    let mut both = with_cookie.clone();
    both.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer vzm_header"),
    );
    assert_eq!(token::bearer_from_headers(&both), Some("vzm_header"));
}

#[test]
fn a_token_has_a_shape_a_garbage_credential_cannot_have() {
    let generated = token::generate().unwrap();
    let plain = generated.expose();
    assert_eq!(plain.len(), token::TOKEN_LEN);
    assert_eq!(token::TOKEN_LEN, 53);
    assert!(plain.starts_with("vzm_") && token::looks_like_token(plain));
    assert_eq!(generated.prefix, plain[..token::DISPLAY_PREFIX_LEN]);
    // QA-A3-17: `vzm_` and the 6 character public id; none of the 43 secret characters
    assert_eq!(generated.prefix.len(), 10);
    assert_eq!(token::DISPLAY_PREFIX_LEN, 4 + token::PUBLIC_ID_LEN);
    assert_eq!(generated.hash, token::hash(plain));
    assert_ne!(token::hash(plain), token::hash(&format!("{plain}x")));
    assert_ne!(
        token::generate().unwrap().expose(),
        plain,
        "two tokens are not equal"
    );
    let not_tokens: Vec<String> = vec![
        String::new(),
        "vzm_".to_string(),
        "vzm_short".to_string(),
        format!("vzm-{}", &plain[4..]),
        format!("VZM_{}", &plain[4..]),
        format!("{plain}="),
        format!("vzm_{}!", &plain[5..]),
        format!("vzm_{}", "é".repeat(20)),
        "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln".to_string(),
    ];
    for bad in &not_tokens {
        assert!(!token::looks_like_token(bad), "{bad:?}");
    }
    // the debug form of a minted token never prints it
    let shown = format!("{generated:?}");
    assert!(!shown.contains(&plain[4..]), "{shown}");
    assert!(shown.contains("<redacted>"));
}

#[test]
fn a_token_lives_at_most_30_days_and_at_least_a_minute_and_has_a_clean_name() {
    assert_eq!(token::clamp_ttl(None), 7 * 24 * 3600);
    assert_eq!(token::clamp_ttl(Some(3600)), 3600);
    assert_eq!(token::clamp_ttl(Some(10 * 365 * 24 * 3600)), 30 * 24 * 3600);
    assert_eq!(token::clamp_ttl(Some(0)), 60);
    assert_eq!(token::clamp_ttl(Some(-5)), 60);
    assert_eq!(token::valid_name("  ci bot "), Some("ci bot".to_string()));
    assert_eq!(
        token::valid_name(&"a".repeat(64)).map(|n| n.len()),
        Some(64)
    );
    let long = "a".repeat(65);
    for bad in [
        "",
        "   ",
        long.as_str(),
        "line\nbreak",
        "tab\there",
        "nul\0",
    ] {
        assert_eq!(token::valid_name(bad), None, "{bad:?}");
    }
    // 64 CHARACTERS, not bytes
    assert!(token::valid_name(&"é".repeat(64)).is_some());
    assert!(token::valid_name(&"é".repeat(65)).is_none());
}

// ---------------------------------------------------------------------------
// the stubs (database tier)
// ---------------------------------------------------------------------------

/// The administration routes authenticate first (VEZHA-25 A4 replaced the stubs of A3 by handlers, whose
/// behaviour is `mcp_admin_tests`): a signed-in user gets 404 with its code while MCP is off and no 501
/// ("not implemented") once it is on; an anonymous caller gets the 401 of every route under `/api`; an MCP
/// token is no credential here.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_admin_routes_authenticate_first_then_answer_404_when_off_and_are_no_stub_when_on() {
    for (on, status, code) in [
        (false, Some(StatusCode::NOT_FOUND), "0x0010000F"),
        (true, None, "0x00100016"),
    ] {
        let world = if on {
            World::create().await
        } else {
            World::create_with(&[]).await
        };
        let bearer = world.app.stub.mint(&world.owner.token_spec());
        let (mcp_token, _) = world.mint(&world.owner, &[world.server]).await;
        let mut answered = 0;
        for (method, template) in mcp_routes()
            .into_iter()
            .filter(|(_, path)| path.starts_with("/api/"))
        {
            let path = concrete(&template);
            let anonymous = world
                .app
                .fetch(TestRequest::new(&method, &path).client_ip(&next_client_ip()))
                .await;
            assert_eq!(
                anonymous.status,
                StatusCode::UNAUTHORIZED,
                "{method} {path}"
            );
            assert_eq!(anonymous.json()["code"], "0x00010023", "{method} {path}");
            // the two routes that take a body get one that fits (a body that does not is refused by the
            // request parser, like on every route, before the handler can say 404)
            let fitting =
                |request: TestRequest| match (method.as_str(), template.ends_with("/mcp/tokens")) {
                    ("POST", true) => {
                        request.json_body(&format!(r#"{{"name":"x","serverIds":["{VALID_ID}"]}}"#))
                    }
                    ("PUT", _) => request.json_body(r#"{"mode":"off"}"#),
                    _ => request,
                };
            let signed_in = world
                .app
                .fetch(fitting(
                    TestRequest::new(&method, &path).bearer_fresh(&bearer),
                ))
                .await;
            match status {
                Some(status) => {
                    assert_eq!(
                        signed_in.status,
                        status,
                        "{method} {path}: {}",
                        signed_in.text()
                    );
                    assert_eq!(signed_in.json()["code"], code, "{method} {path}");
                }
                None => {
                    // the stub's answer is gone (an unknown id or a missing body is the handler's own)
                    assert_ne!(
                        signed_in.status,
                        StatusCode::NOT_IMPLEMENTED,
                        "{method} {path}: {}",
                        signed_in.text()
                    );
                    assert_ne!(signed_in.json()["code"], code, "{method} {path}");
                }
            }
            // an MCP token on an administration route is no credential at all
            let with_mcp_token = world
                .app
                .fetch(TestRequest::new(&method, &path).bearer_fresh(mcp_token.expose()))
                .await;
            assert_eq!(
                with_mcp_token.status,
                StatusCode::UNAUTHORIZED,
                "{method} {path}"
            );
            answered += 1;
        }
        assert_eq!(answered, 7);
    }
}

// ---------------------------------------------------------------------------
// the source of mcp/
// ---------------------------------------------------------------------------

/// `(file, production text)` of every file of `mcp/`: the text before its `#[cfg(test)]` marker.
fn production_sources() -> Vec<(&'static str, &'static str)> {
    fn production(text: &'static str) -> &'static str {
        text.split("\n#[cfg(test)]").next().unwrap()
    }
    vec![
        ("admin.rs", production(include_str!("mcp/admin.rs"))),
        ("audit.rs", production(include_str!("mcp/audit.rs"))),
        ("authz.rs", production(include_str!("mcp/authz.rs"))),
        (
            "capabilities.rs",
            production(include_str!("mcp/capabilities.rs")),
        ),
        ("endpoint.rs", production(include_str!("mcp/endpoint.rs"))),
        ("limits.rs", production(include_str!("mcp/limits.rs"))),
        ("mod.rs", production(include_str!("mcp/mod.rs"))),
        ("protocol.rs", production(include_str!("mcp/protocol.rs"))),
        ("token.rs", production(include_str!("mcp/token.rs"))),
        ("tools/fs.rs", production(include_str!("mcp/tools/fs.rs"))),
        ("tools/mod.rs", production(include_str!("mcp/tools/mod.rs"))),
    ]
}

/// VEZHA-29 S-RAW-3 (was `only_repo_rs_holds_sql`, decision Q13: the SQL of the module was in `repo.rs` and nowhere else): the module
/// holds NO statement and no database handle at all. What `repo.rs` held is the `McpStore` port of the application crate and its Postgres
/// adapter; every file of `mcp/` talks to `state.ports.mcp_store`.
#[test]
fn the_module_holds_no_sql_and_no_database_handle() {
    let keywords = [
        "SELECT ",
        "INSERT INTO",
        "UPDATE ",
        "DELETE FROM",
        "CREATE TABLE",
        "ALTER TABLE",
    ];
    for (file, text) in production_sources() {
        // doc and line comments may name a statement
        let code: String = text
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !keywords.iter().any(|k| code.contains(k)),
            "{file} holds a statement"
        );
        for handle in [
            ".query(",
            ".execute(",
            "batch_execute",
            "business_db",
            "tokio_postgres",
            "GenericClient",
            "PgPool",
            "sql_query",
        ] {
            assert!(
                !code.contains(handle),
                "{file} touches the database: {handle}"
            );
        }
    }
}

/// The cookie never reaches `/mcp` (no reader of it anywhere in the module), and a refusal of a call is a
/// `Denial` (struct-built `ApiError`), not a `forbidden` call the role-refusal scans would classify.
#[test]
fn the_module_has_no_cookie_reader_and_no_role_refusal_call() {
    for (file, text) in production_sources() {
        for banned in [
            "extract_bearer_token",
            "extract_cookie_token",
            "auth_token",
            "ApiError::forbidden(",
        ] {
            let code: String = text
                .lines()
                .filter(|line| !line.trim_start().starts_with("//"))
                .collect::<Vec<_>>()
                .join("\n");
            assert!(!code.contains(banned), "{file} uses {banned}");
        }
    }
}
