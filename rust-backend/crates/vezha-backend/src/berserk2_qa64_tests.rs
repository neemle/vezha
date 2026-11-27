//! BERSERK run 2, independent QA of VEZHA-64 (the HTTP edge), on the tip that holds the TL fix batch.
//! Plain tier (in-memory app, the real router, the OIDC stub). Every test here exists because a
//! mutant of the production code survived the earlier tests (see "BERSERK QA (independent)
//! VEZHA-64" in `rust-backend/TESTING.md`) or because an exploratory probe found behaviour that
//! was not pinned. The limiter's map is process-global: every test uses its own addresses.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};

use crate::characterization::assert_clean_environment;
use crate::client_ip::{ClientIpPolicy, INDISTINCT_HEADER, RESOLVED_HEADER};
use crate::http_harness::{HttpResponse, TestApp, TestRequest, next_client_ip};
use crate::log_gate::IntervalGate;
use crate::oidc_stub::{TokenMode, TokenSpec};

const CSRF_REFUSED: &str = "0x00010027";

fn code(response: &HttpResponse) -> String {
    response.json()["code"].as_str().unwrap_or("").to_string()
}

/// A request as the server hands it to the router: the given header lines (a repeated name is
/// sent twice) and the peer as the `ConnectInfo` extension.
fn raw(
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
    peer: Option<&str>,
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let mut request = builder
        .body(Body::from(body.to_string()))
        .expect("build a request");
    if let Some(peer) = peer {
        let peer: SocketAddr = SocketAddr::new(peer.parse().expect("an address"), 40_000);
        request.extensions_mut().insert(ConnectInfo(peer));
    }
    request
}

async fn app_with_proxy_count(count: &str) -> TestApp {
    assert_clean_environment();
    TestApp::builder()
        .config_value("TRUSTED_PROXY_COUNT", count)
        .build()
        .await
}

// ---------------------------------------------------------------------------------------------
// F1: the internal marker `x-vezha-client-indistinct` is the server's, whatever a caller sends
// ---------------------------------------------------------------------------------------------

/// A caller that sends the marker (any value, any number of lines) changes nothing: the burst of
/// twenty on a cookie route still ends in a 429 for it, for a direct peer (count 0) and behind
/// one trusted proxy hop (count 1, the client entry the proxy wrote).
#[tokio::test]
async fn a_spoofed_marker_changes_nothing_whatever_its_value_or_its_number_of_lines() {
    let spoofs: [&[(&str, &str)]; 4] = [
        &[(INDISTINCT_HEADER, "forwarded-header-without-trust")],
        &[(INDISTINCT_HEADER, "client-entry-not-found")],
        &[(INDISTINCT_HEADER, ""), (INDISTINCT_HEADER, "anything")],
        &[
            (INDISTINCT_HEADER, "client-entry-not-found"),
            (INDISTINCT_HEADER, "forwarded-header-without-trust"),
            ("X-VEZHA-CLIENT-INDISTINCT", "client-entry-not-found"),
        ],
    ];
    for count in ["0", "1"] {
        let app = app_with_proxy_count(count).await;
        for spoof in spoofs {
            let client = next_client_ip();
            let mut headers: Vec<(&str, &str)> = vec![("content-type", "application/json")];
            headers.extend_from_slice(spoof);
            // count 1: the proxy (the TCP peer) wrote the client entry; count 0: the caller is
            // the TCP peer and there is no forwarding header
            let proxy = next_client_ip();
            let (peer, forwarded): (&str, Option<&str>) = if count == "1" {
                (proxy.as_str(), Some(client.as_str()))
            } else {
                (client.as_str(), None)
            };
            if let Some(entry) = forwarded {
                headers.push(("x-forwarded-for", entry));
            }
            for n in 1..=20 {
                let r = app
                    .send(raw(
                        "POST",
                        "/api/auth/refresh-cookie",
                        &headers,
                        "",
                        Some(peer),
                    ))
                    .await;
                assert_eq!(
                    r.status,
                    StatusCode::UNAUTHORIZED,
                    "count {count} {spoof:?} request {n}"
                );
            }
            let r = app
                .send(raw(
                    "POST",
                    "/api/auth/refresh-cookie",
                    &headers,
                    "",
                    Some(peer),
                ))
                .await;
            assert_eq!(
                r.status,
                StatusCode::TOO_MANY_REQUESTS,
                "count {count} {spoof:?}: the spoof must not disable the limit: {}",
                r.text()
            );
        }
    }
}

/// The resolved-address header is the layer's too: a caller who writes its own value (a different
/// one with every request) does not get a bucket of its own, whether the request has a TCP peer
/// or none (a request that did not come over a socket: the case where the layer resolves no
/// address and a surviving caller header would be taken for it).
#[tokio::test]
async fn a_caller_cannot_choose_its_bucket_by_writing_the_resolved_address_header() {
    let app = app_with_proxy_count("0").await;
    // no peer: everybody is the shared `unknown` bucket, whatever the header says
    let mut statuses = Vec::new();
    for n in 0..24 {
        let spoof = format!("203.0.113.{}", 100 + n);
        statuses.push(
            app.send(raw(
                "POST",
                "/api/auth/logout",
                &[(RESOLVED_HEADER, &spoof)],
                "",
                None,
            ))
            .await
            .status,
        );
    }
    let allowed = statuses
        .iter()
        .filter(|s| **s == StatusCode::NO_CONTENT)
        .count();
    assert!(allowed <= 20, "{statuses:?}");
    assert_eq!(statuses.last(), Some(&StatusCode::TOO_MANY_REQUESTS));
    // a peer: the same real caller, a different spoof every time, is limited at the twenty-first
    let client = next_client_ip();
    let mut last = StatusCode::OK;
    for n in 0..21 {
        let spoof = format!("203.0.113.{}", 150 + n);
        last = app
            .send(raw(
                "POST",
                "/api/auth/logout",
                &[(RESOLVED_HEADER, &spoof)],
                "",
                Some(&client),
            ))
            .await
            .status;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
}

/// The marker never reaches a handler or a log as the caller wrote it, and it does not make the
/// password routes unlimited either (their second request of a window is a 429).
#[tokio::test]
async fn a_spoofed_marker_does_not_unlimit_login_either() {
    let app = app_with_proxy_count("0").await;
    let client = next_client_ip();
    let headers = [
        ("content-type", "application/json"),
        (INDISTINCT_HEADER, "forwarded-header-without-trust"),
    ];
    let body = r#"{"email":"a@vezha.test","password":"x"}"#;
    let first = app
        .send(raw(
            "POST",
            "/api/auth/login",
            &headers,
            body,
            Some(&client),
        ))
        .await;
    assert_ne!(first.status, StatusCode::TOO_MANY_REQUESTS);
    let second = app
        .send(raw(
            "POST",
            "/api/auth/login",
            &headers,
            body,
            Some(&client),
        ))
        .await;
    assert_eq!(second.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(code(&second), "0x00010036");
}

/// Behind an untrusted proxy only the cookie routes are unlimited, and login is unlimited for
/// nobody: even with a proxy-shaped request (count 0 and a forwarding header) the second login of
/// the window is a 429.
#[tokio::test]
async fn behind_an_untrusted_proxy_login_keeps_its_limit() {
    let app = app_with_proxy_count("0").await;
    let proxy = next_client_ip();
    let headers = [
        ("content-type", "application/json"),
        ("x-forwarded-for", "203.0.113.99"),
    ];
    let body = r#"{"email":"a@vezha.test","password":"x"}"#;
    let first = app
        .send(raw("POST", "/api/auth/login", &headers, body, Some(&proxy)))
        .await;
    assert_ne!(first.status, StatusCode::TOO_MANY_REQUESTS);
    let second = app
        .send(raw("POST", "/api/auth/login", &headers, body, Some(&proxy)))
        .await;
    assert_eq!(second.status, StatusCode::TOO_MANY_REQUESTS);
}

// ---------------------------------------------------------------------------------------------
// F5, F6: the Authorization header, the scheme, and the one function that reads it
// ---------------------------------------------------------------------------------------------

/// Only `Authorization: Bearer <token>` (exactly that spelling, one space) is a credential on
/// `/metrics`; every other shape is refused with 401 whatever the cookie says, for GET and HEAD.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn metrics_takes_the_exact_bearer_spelling_and_the_first_authorization_line() {
    assert_clean_environment();
    let app = TestApp::on_database().await;
    let admin = app
        .stub
        .mint(&TokenSpec::user("qa64-metrics-admin@vezha.test").admin());
    let shapes: Vec<(String, Vec<String>)> = vec![
        ("bearer lower case".into(), vec![format!("bearer {admin}")]),
        ("BEARER upper case".into(), vec![format!("BEARER {admin}")]),
        ("two spaces".into(), vec![format!("Bearer  {admin}")]),
        ("a tab".into(), vec![format!("Bearer\t{admin}")]),
        ("Basic".into(), vec![format!("Basic {admin}")]),
        ("Digest".into(), vec![format!("Digest {admin}")]),
        ("the bare scheme".into(), vec!["Bearer".into()]),
        ("an empty token".into(), vec!["Bearer ".into()]),
        ("an empty header".into(), vec![String::new()]),
        (
            "junk first, the admin token second".into(),
            vec!["Bearer junk".into(), format!("Bearer {admin}")],
        ),
    ];
    for method in ["GET", "HEAD"] {
        for (name, lines) in &shapes {
            // with and without an admin session in the cookie: the cookie never rescues it
            for cookie in [false, true] {
                let mut request = TestRequest::new(method, "/metrics").client_ip(&next_client_ip());
                for line in lines {
                    request = request.header("authorization", line);
                }
                if cookie {
                    request = request.cookie("auth_token", &admin);
                }
                let r = app.fetch(request).await;
                assert_eq!(
                    r.status,
                    StatusCode::UNAUTHORIZED,
                    "{method} {name} (cookie {cookie}): {}",
                    r.text()
                );
                assert!(!r.text().contains("# EOF"), "{method} {name}");
            }
        }
        // a trailing blank (a wire parser strips it; the in-process router does not): the user
        // behind the token is known to the IdP but the admin role of the signature is not
        // verified, so the answer is never the exposition (found by this QA: 403, not 401)
        let r = app
            .fetch(
                TestRequest::new(method, "/metrics")
                    .client_ip(&next_client_ip())
                    .header("authorization", &format!("Bearer {admin} ")),
            )
            .await;
        assert!(
            r.status == StatusCode::UNAUTHORIZED || r.status == StatusCode::FORBIDDEN,
            "{method} trailing blank: {} {}",
            r.status,
            r.text()
        );
        assert!(!r.text().contains("# EOF"), "{method} trailing blank");
        // the first Authorization line is the one that counts: the admin token first, junk second
        let ok = app
            .fetch(
                TestRequest::new(method, "/metrics")
                    .client_ip(&next_client_ip())
                    .header("authorization", &format!("Bearer {admin}"))
                    .header("authorization", "Bearer junk"),
            )
            .await;
        assert_eq!(ok.status, StatusCode::OK, "{method}: {}", ok.text());
    }
}

/// F6, the divergence check: the CSRF guard skips its check only for a request that
/// AUTHENTICATES by the Authorization header. A valid session cookie next to an Authorization
/// header that authentication takes (and refuses) is a 401; the request is never authenticated
/// by the cookie behind a skipped CSRF check. And a header authentication ignores (another
/// scheme) leaves the cookie as the credential WITH the CSRF check.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_csrf_skip_and_the_authentication_read_the_authorization_header_the_same_way() {
    assert_clean_environment();
    let app = TestApp::on_database().await;
    let valid = app.stub.mint(&TokenSpec::user("qa64-diverge@vezha.test"));
    let post = |authorization: Option<String>, csrf: bool| {
        let mut request = TestRequest::new("POST", "/api/clusters")
            .client_ip(&next_client_ip())
            .cookie("auth_token", &valid)
            .json_body(r#"{"name":"qa64"}"#);
        if let Some(value) = authorization {
            request = request.header("authorization", &value);
        }
        if csrf {
            request = request.csrf("sync");
        }
        request
    };
    // a Bearer header the authentication takes and refuses: 401, never the cookie's session
    for value in [
        "Bearer junk".to_string(),
        "Bearer ".to_string(),
        format!("Bearer  {valid}"),
    ] {
        let r = app.fetch(post(Some(value.clone()), false)).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{value}: {}", r.text());
        assert_ne!(code(&r), CSRF_REFUSED, "{value}");
    }
    // a header authentication ignores: the cookie is the credential and CSRF applies
    for value in [
        format!("Basic {valid}"),
        format!("bearer {valid}"),
        format!("BEARER {valid}"),
        "Bearer".to_string(),
    ] {
        let refused = app.fetch(post(Some(value.clone()), false)).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{value}");
        assert_eq!(code(&refused), CSRF_REFUSED, "{value}");
        // (the request is authenticated by the cookie and reaches the handler, which has no business
        // database to write to in this app: the pool's 503, since VEZHA-33 D2 the in-memory twin of
        // the cluster create is gone)
        let passed = app.fetch(post(Some(value.clone()), true)).await;
        assert_eq!(
            (passed.status, code(&passed)),
            (StatusCode::CREATED, String::new()),
            "{value} with the synchroniser is cookie authentication: {}",
            passed.text()
        );
    }
    // the same lower-case scheme with no cookie at all is not a credential
    let r = app
        .fetch(
            TestRequest::new("GET", "/api/auth/me")
                .client_ip(&next_client_ip())
                .header("authorization", &format!("bearer {valid}")),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());
    // and the header wins over the cookie when both are good
    let r = app
        .fetch(
            TestRequest::new("GET", "/api/auth/me")
                .client_ip(&next_client_ip())
                .cookie("auth_token", "junk")
                .bearer(&valid),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
}

// ---------------------------------------------------------------------------------------------
// F7: the Cookie header lines, the pairs and the cookie name
// ---------------------------------------------------------------------------------------------

fn lines(values: &[&[u8]]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for value in values {
        headers.append(
            header::COOKIE,
            HeaderValue::from_bytes(value).expect("a header value"),
        );
    }
    headers
}

#[test]
fn the_cookie_reader_pins_which_line_wins_and_what_a_pair_is() {
    let read = |h: &HeaderMap, name: &str| crate::extract_cookie_token(h, name).map(str::to_owned);
    // the same name twice across lines: the FIRST non-empty one wins (pinned)
    let two = lines(&[b"auth_token=first", b"auth_token=second"]);
    assert_eq!(read(&two, "auth_token").as_deref(), Some("first"));
    // the same name twice in one line: the first wins too
    let one = lines(&[b"auth_token=a; auth_token=b"]);
    assert_eq!(read(&one, "auth_token").as_deref(), Some("a"));
    // an empty first value is skipped, in the line and across lines
    let empty = lines(&[b"auth_token=; auth_token=b"]);
    assert_eq!(read(&empty, "auth_token").as_deref(), Some("b"));
    let across = lines(&[b"auth_token=", b"", b"x=1", b"auth_token=c"]);
    assert_eq!(read(&across, "auth_token").as_deref(), Some("c"));
    // a first line that is not text is skipped, the second is read
    let binary = lines(&[b"auth_token=\xff\xfe", b"auth_token=ok"]);
    assert_eq!(read(&binary, "auth_token").as_deref(), Some("ok"));
    // crumbs: the two halves of the synchroniser in two lines
    let crumbs = lines(&[b"csrf_token=s", b"auth_token=t"]);
    assert_eq!(read(&crumbs, "csrf_token").as_deref(), Some("s"));
    assert_eq!(read(&crumbs, "auth_token").as_deref(), Some("t"));
    // what is NOT a pair of that name
    for raw in [
        &b"Auth_Token=t"[..],
        b"auth_token =t",
        b"auth_token",
        b"xauth_token=t",
        b"auth_token_x=t",
        b"x=auth_token=t",
        b"a=b;auth_token",
        b"",
        b";;;",
    ] {
        assert_eq!(
            read(&lines(&[raw]), "auth_token"),
            None,
            "{}",
            String::from_utf8_lossy(raw)
        );
    }
    // pairs separated without a blank, with tabs and several blanks, are pairs
    for raw in [
        &b"a=1;auth_token=t"[..],
        b"a=1;\tauth_token=t",
        b"a=1;    auth_token=t   ",
    ] {
        assert!(
            read(&lines(&[raw]), "auth_token").is_some_and(|v| v.starts_with('t')),
            "{}",
            String::from_utf8_lossy(raw)
        );
    }
    // a quoted value is taken verbatim, quotes included (pinned: the token is never quoted)
    let quoted = lines(&[b"auth_token=\"abc\""]);
    assert_eq!(read(&quoted, "auth_token").as_deref(), Some("\"abc\""));
    // an 8 KB cookie is read whole; the neighbour after it is still found
    let big = format!("junk={}; auth_token=tok", "x".repeat(8 * 1024));
    assert_eq!(
        read(&lines(&[big.as_bytes()]), "auth_token").as_deref(),
        Some("tok")
    );
    let big_value = format!("auth_token={}", "y".repeat(8 * 1024));
    assert_eq!(
        read(&lines(&[big_value.as_bytes()]), "auth_token")
            .map(|v| v.len())
            .unwrap_or(0),
        8 * 1024
    );
}

/// The CSRF synchroniser with the same cookie name twice (across lines the FIRST wins, as for the
/// session cookie), a quoted value, a different case of the name, and the Origin / Referer
/// headers (the guard does not read them: pinned).
#[tokio::test]
async fn the_csrf_guard_pins_duplicate_quoted_and_cased_cookies_and_ignores_origin() {
    assert_clean_environment();
    let app = TestApp::unconnected().await;
    let post = |extra: &[(&str, &str)]| {
        let mut request = TestRequest::new("POST", "/api/clusters").client_ip(&next_client_ip());
        for (name, value) in extra {
            request = request.header(name, value);
        }
        request.json_body(r#"{"name":"qa64"}"#)
    };
    // the session cookie with a synchroniser that is its own duplicate: the first line wins
    let passed = app
        .fetch(post(&[
            ("cookie", "auth_token=t; csrf_token=one"),
            ("cookie", "csrf_token=two"),
            ("x-csrf-token", "one"),
        ]))
        .await;
    assert_ne!(code(&passed), CSRF_REFUSED, "the first csrf cookie wins");
    let refused = app
        .fetch(post(&[
            ("cookie", "auth_token=t; csrf_token=one"),
            ("cookie", "csrf_token=two"),
            ("x-csrf-token", "two"),
        ]))
        .await;
    assert_eq!(code(&refused), CSRF_REFUSED, "the second csrf cookie loses");
    // a quoted cookie is not equal to the unquoted header
    let refused = app
        .fetch(post(&[
            ("cookie", "auth_token=t; csrf_token=\"s\""),
            ("x-csrf-token", "s"),
        ]))
        .await;
    assert_eq!(code(&refused), CSRF_REFUSED, "quotes are part of the value");
    // the name in another case is another cookie: no session cookie, no guard, and no session
    let r = app.fetch(post(&[("cookie", "AUTH_TOKEN=t")])).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());
    assert_ne!(code(&r), CSRF_REFUSED);
    // a synchroniser cookie in another case does not count as the cookie
    let refused = app
        .fetch(post(&[
            ("cookie", "auth_token=t; CSRF_TOKEN=s"),
            ("x-csrf-token", "s"),
        ]))
        .await;
    assert_eq!(code(&refused), CSRF_REFUSED);
    // Origin and Referer are not consulted: a foreign origin with a good pair passes the guard,
    // and a same-site origin without the pair does not
    let passed = app
        .fetch(post(&[
            ("cookie", "auth_token=t; csrf_token=s"),
            ("x-csrf-token", "s"),
            ("origin", "https://evil.example"),
            ("referer", "https://evil.example/x"),
        ]))
        .await;
    assert_ne!(code(&passed), CSRF_REFUSED);
    let refused = app
        .fetch(post(&[
            ("cookie", "auth_token=t"),
            ("origin", "https://vezha.test"),
        ]))
        .await;
    assert_eq!(code(&refused), CSRF_REFUSED);
}

// ---------------------------------------------------------------------------------------------
// (3) login: the identity comparison and the way the user is looked up are the same normalisation
// ---------------------------------------------------------------------------------------------

async fn login(app: &TestApp, typed: &str, idp_email: &str) -> HttpResponse {
    app.stub
        .set_token_mode(TokenMode::Issue(TokenSpec::verified(idp_email)));
    let body = serde_json::json!({"email": typed, "password": "correct horse"}).to_string();
    app.fetch(
        TestRequest::new("POST", "/api/auth/login")
            .client_ip(&next_client_ip())
            .json_body(&body),
    )
    .await
}

/// Both sides go through the same Unicode lower-casing (`login_oidc` lower-cases the typed e-mail,
/// `fetch_oidc_profile` the IdP's) before the ASCII comparison, and the user is stored and looked
/// up under that lower-cased text: so the comparison is consistent with the lookup (`WHERE email =
/// $1` on the lower-cased profile e-mail). Probes: Kelvin sign, dotted capital I, capital sharp S,
/// a capital umlaut, a trailing dot, plus addressing, a blank-only IdP e-mail.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_login_comparison_agrees_with_the_normalisation_the_user_is_stored_under() {
    assert_clean_environment();
    let app = TestApp::on_database().await;
    // (typed, the IdP's e-mail, accepted)
    let cases: [(&str, &str, bool); 16] = [
        // the Kelvin sign lower-cases to the ASCII k: the typed name IS k@..., the IdP is asked
        // for k@... and vouches for it
        ("\u{212A}elvin@vezha.test", "kelvin@vezha.test", true),
        ("kelvin@vezha.test", "\u{212A}elvin@vezha.test", true),
        // the capital dotted I lower-cases to i + a combining dot: not the ASCII i
        ("\u{130}van@vezha.test", "ivan@vezha.test", false),
        ("ivan@vezha.test", "\u{130}van@vezha.test", false),
        ("\u{130}van@vezha.test", "i\u{307}van@vezha.test", true),
        // the capital sharp S lower-cases to the sharp s; the sharp s stays
        ("STRA\u{1E9E}E@vezha.test", "stra\u{DF}e@vezha.test", true),
        ("stra\u{DF}e@vezha.test", "STRASSE@vezha.test", false),
        // a capital umlaut on either side
        ("\u{DC}nal@vezha.test", "\u{FC}nal@vezha.test", true),
        ("\u{FC}nal@vezha.test", "\u{DC}NAL@vezha.test", true),
        ("unal@vezha.test", "\u{FC}nal@vezha.test", false),
        // a trailing dot, plus addressing, a different domain case
        ("dot@vezha.test.", "dot@vezha.test", false),
        ("dot@vezha.test", "dot@vezha.test.", false),
        ("plus+tag@vezha.test", "plus@vezha.test", false),
        ("plus@vezha.test", "plus+tag@vezha.test", false),
        ("Case@VEZHA.TEST", "case@vezha.test", true),
        // a blank-only IdP e-mail never matches anything
        ("blank@vezha.test", "   ", false),
    ];
    for (typed, idp, accepted) in cases {
        let r = login(&app, typed, idp).await;
        if accepted {
            assert_eq!(
                r.status,
                StatusCode::OK,
                "{typed:?} vs {idp:?}: {}",
                r.text()
            );
            // what is stored is the lower-cased IdP identity: the lookup key of the next login
            let stored = app.stored_user_emails().await;
            let expected = idp.trim().to_lowercase();
            assert!(
                stored.contains(&expected),
                "{typed:?} vs {idp:?}: stored {stored:?}, expected {expected:?}"
            );
        } else {
            assert_eq!(
                r.status,
                StatusCode::UNAUTHORIZED,
                "{typed:?} vs {idp:?}: {}",
                r.text()
            );
            assert!(
                matches!(code(&r).as_str(), "0x00010019" | "0x00010021"),
                "{typed:?} vs {idp:?}: {}",
                r.text()
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------
// (2) the SPA fallback and the internal-path guard with unusual spellings
// ---------------------------------------------------------------------------------------------

/// The path is matched as written (no percent-decoding, no normalisation): an encoded or
/// doubled spelling of an internal root is an SPA route (the shell, or 404 without one), never the
/// internal route and never a file outside the web root.
#[tokio::test]
async fn unusual_spellings_of_internal_paths_are_spa_routes_and_never_leave_the_web_root() {
    assert_clean_environment();
    let base = std::env::temp_dir().join(format!("vezha-qa64-{}", uuid::Uuid::new_v4()));
    let root = base.join("web");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("index.html"), "<html>qa64-shell</html>").unwrap();
    std::fs::write(base.join("secret.txt"), "qa64-secret").unwrap();
    let app = TestApp::builder().web_root(&root).build().await;
    let mut seen = Vec::new();
    for path in [
        "/%68ealthz",
        "/healthz%2F",
        "/healthz/",
        "/healthz//",
        "/HEALTHZ",
        "/Healthz",
        "/api%2Fx",
        "/%61pi/x",
        "/api/../x",
        "/api/./x",
        "/metrics/",
        "/METRICS",
        "/swagger%2Fx",
        "/../secret.txt",
        "/%2e%2e/secret.txt",
        "/..%2fsecret.txt",
        "/assets/../../secret.txt",
        "/healthz;x=1",
    ] {
        let Ok(uri) = path.parse::<axum::http::Uri>() else {
            continue; // not a request the server could receive
        };
        let r = app
            .send(
                Request::builder()
                    .method("GET")
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        let text = r.text();
        assert!(!text.contains("qa64-secret"), "{path}: left the web root");
        assert!(!text.contains("# EOF"), "{path}: served the metrics");
        assert!(
            r.status == StatusCode::OK && text.contains("qa64-shell")
                || r.status == StatusCode::NOT_FOUND
                || r.status == StatusCode::UNAUTHORIZED,
            "{path}: {} {text}",
            r.status
        );
        seen.push((path, r.status.as_u16()));
    }
    // the internal roots under their own spelling are never the shell
    for path in [
        "/healthz/",
        "/healthz//",
        "/api/../x",
        "/api/./x",
        "/metrics/",
    ] {
        let r = app
            .send(
                Request::builder()
                    .method("GET")
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert!(!r.text().contains("qa64-shell"), "{path}: {seen:?}");
    }
    // the percent-encoded and the case variants are routes of the SPA (the shell)
    for path in ["/%68ealthz", "/HEALTHZ", "/api%2Fx", "/%61pi/x"] {
        let r = app
            .send(
                Request::builder()
                    .method("GET")
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{path}");
        assert!(r.text().contains("qa64-shell"), "{path}");
    }
    let _ = std::fs::remove_dir_all(&base);
}

// ---------------------------------------------------------------------------------------------
// (6) the extractor envelope: every framework rejection kind, authenticated and anonymous
// ---------------------------------------------------------------------------------------------

/// (name, method, path, content type, body, the status and code a caller with a token sees)
type RejectionKind = (
    &'static str,
    &'static str,
    &'static str,
    Option<&'static str>,
    &'static str,
    u16,
    &'static str,
);

/// Anonymous callers see the route's 401 for every kind of rejection; a caller with a credential
/// sees the envelope with the fixed code of the status; the refusals that are not an extractor's
/// (the uuid of a path, 413) are not turned into it.
#[tokio::test]
async fn every_rejection_kind_is_the_envelope_for_a_caller_and_the_routes_401_for_nobody() {
    assert_clean_environment();
    let app = TestApp::unconnected().await;
    let token = app.stub.mint(&TokenSpec::user("qa64-envelope@vezha.test"));
    let incidents = "/api/clusters/00000000-0000-0000-0000-000000000000/incidents?page=abc";
    let kinds: [RejectionKind; 6] = [
        (
            "json syntax",
            "POST",
            "/api/clusters",
            Some("application/json"),
            "{not json",
            400,
            "0x00FF0011",
        ),
        (
            "missing field",
            "POST",
            "/api/clusters",
            Some("application/json"),
            "{}",
            422,
            "0x00FF0013",
        ),
        (
            "wrong type",
            "POST",
            "/api/clusters",
            Some("application/json"),
            r#"{"name":5}"#,
            422,
            "0x00FF0013",
        ),
        (
            "wrong content type",
            "POST",
            "/api/clusters",
            Some("text/plain"),
            r#"{"name":"x"}"#,
            415,
            "0x00FF0012",
        ),
        (
            "no content type",
            "POST",
            "/api/clusters",
            None,
            r#"{"name":"x"}"#,
            415,
            "0x00FF0012",
        ),
        ("query", "GET", incidents, None, "", 400, "0x00FF0011"),
    ];
    for (name, method, path, content_type, body, status, expected) in kinds {
        let build = |token: Option<&str>| {
            let mut request = TestRequest::new(method, path).client_ip(&next_client_ip());
            request = match content_type {
                Some(ct) => request.body(ct, body.as_bytes().to_vec()),
                None => request.body_without_content_type(body.as_bytes().to_vec()),
            };
            match token {
                Some(token) => request.bearer(token),
                None => request,
            }
        };
        let anonymous = app.fetch(build(None)).await;
        assert_eq!(
            anonymous.status,
            StatusCode::UNAUTHORIZED,
            "{name}: {}",
            anonymous.text()
        );
        assert!(
            !anonymous.is_rejection_envelope(),
            "{name}: {}",
            anonymous.text()
        );
        let caller = app.fetch(build(Some(&token))).await;
        assert_eq!(caller.status.as_u16(), status, "{name}: {}", caller.text());
        assert_eq!(code(&caller), expected, "{name}");
    }
}

// ---------------------------------------------------------------------------------------------
// leak checks: nothing the caller sent reaches the logs of the new paths
// ---------------------------------------------------------------------------------------------

/// The warning of the skipped limiter names the route and the reason and nothing the caller sent;
/// it is logged once per interval however many requests arrive.
#[test]
fn the_skip_warning_carries_nothing_the_caller_sent() {
    let log = crate::enrolment_otp_tests::capture_warnings();
    let gate = IntervalGate::new(Duration::from_secs(600));
    let logged = std::sync::atomic::AtomicUsize::new(0);
    let now = Instant::now();
    let before = log.text().len();
    let mut lines = 0;
    for _ in 0..50 {
        if crate::note_cookie_route_unlimited(
            &gate,
            &logged,
            "refresh-cookie",
            crate::client_ip::IndistinctPeer::ForwardedHeaderWithoutTrust,
            now,
        ) {
            lines += 1;
        }
    }
    assert_eq!(lines, 1);
    let text = log.text();
    let mine: String = text[before..]
        .lines()
        .filter(|line| line.contains("NOT applied to this cookie route"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(mine.contains("refresh-cookie"), "{mine}");
    assert!(!mine.contains("203.0.113"), "{mine}");
}

/// Canary values in the places a caller controls: forwarding header, cookie, Authorization,
/// the typed e-mail and password of a refused login, the body of a rejected extractor. None of
/// them is in any warning the new paths wrote.
#[tokio::test]
async fn no_canary_a_caller_sends_reaches_a_warning() {
    let log = crate::enrolment_otp_tests::capture_warnings();
    let app = app_with_proxy_count("0").await;
    let id = uuid::Uuid::new_v4().simple().to_string();
    let canary = |what: &str| format!("canary-{what}-{id}");
    let (xff, cookie, bearer, typed, password, body) = (
        canary("xff"),
        canary("cookie"),
        canary("bearer"),
        canary("typed"),
        canary("password"),
        canary("body"),
    );
    let proxy = next_client_ip();
    // the limiter's skip path, with a forwarding header that is no address
    for path in ["/api/auth/refresh-cookie", "/api/auth/logout"] {
        let r = app
            .send(raw(
                "POST",
                path,
                &[
                    ("x-forwarded-for", &xff),
                    ("cookie", &format!("auth_token={cookie}")),
                    ("authorization", &format!("Bearer {bearer}")),
                    ("content-type", "application/json"),
                ],
                "",
                Some(&proxy),
            ))
            .await;
        assert_ne!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{path}");
    }
    // a login whose identity is not the typed one, and a 429 of the limiter
    app.stub
        .set_token_mode(TokenMode::Issue(TokenSpec::verified("someone@vezha.test")));
    let json = serde_json::json!({"email": format!("{typed}@vezha.test"), "password": password})
        .to_string();
    for _ in 0..2 {
        let r = app
            .send(raw(
                "POST",
                "/api/auth/login",
                &[
                    ("x-forwarded-for", &xff),
                    ("content-type", "application/json"),
                ],
                &json,
                Some(&proxy),
            ))
            .await;
        assert!(r.status.is_client_error(), "{}", r.text());
        assert!(!r.text().contains(&password), "{}", r.text());
        assert!(!r.text().contains(&typed), "{}", r.text());
    }
    // a rejected body, authenticated: the envelope drops the framework text, which names fields
    let token = app.stub.mint(&TokenSpec::user("qa64-leak@vezha.test"));
    let r = app
        .send(raw(
            "POST",
            "/api/clusters",
            &[
                ("content-type", "application/json"),
                ("authorization", &format!("Bearer {token}")),
                ("x-forwarded-for", &next_client_ip()),
            ],
            &format!("{{\"{body}\": 1"),
            None,
        ))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text());
    assert!(!r.text().contains(&body), "{}", r.text());
    let text = log.text();
    for needle in [&xff, &cookie, &bearer, &typed, &password, &body, &token] {
        assert!(
            !text.contains(needle.as_str()),
            "a caller's value reached a warning: {needle}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// the key of the limiter: X-Forwarded-For lists with blanks and ports
// ---------------------------------------------------------------------------------------------

#[test]
fn the_client_entry_may_carry_blanks_a_port_or_brackets_and_nothing_else_is_an_address() {
    let policy = ClientIpPolicy::new(1);
    let peer: Option<std::net::IpAddr> = Some("10.9.9.9".parse().unwrap());
    let resolve = |value: &str| {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_str(value).unwrap());
        policy.resolve(&headers, peer).map(|ip| ip.to_string())
    };
    assert_eq!(
        resolve("1.1.1.1, 198.51.100.5").as_deref(),
        Some("198.51.100.5")
    );
    assert_eq!(
        resolve("1.1.1.1,   198.51.100.5   ").as_deref(),
        Some("198.51.100.5")
    );
    assert_eq!(
        resolve("198.51.100.5:4444").as_deref(),
        Some("198.51.100.5")
    );
    assert_eq!(resolve("[2001:db8::1]:80").as_deref(), Some("2001:db8::1"));
    assert_eq!(resolve("[2001:db8::1]").as_deref(), Some("2001:db8::1"));
    assert_eq!(
        resolve("::ffff:198.51.100.5").as_deref(),
        Some("198.51.100.5")
    );
    // not an address: the peer (the proxy) is the answer, never a forged first entry
    for value in [
        "198.51.100.5, unknown",
        "198.51.100.5, ",
        "198.51.100.5,",
        "1.2.3",
        "-",
    ] {
        assert_eq!(resolve(value).as_deref(), Some("10.9.9.9"), "{value}");
    }
}

/// The refusals that are not an extractor's text keep their own answer: the uuid of a path is the
/// `0x00FF0006` envelope of `ApiPath` (VEZHA-189), not one of the three VEZHA-64 codes, and a body
/// over the limit is the framework's 413 (not wrapped); an anonymous caller sees the route's 401
/// for the path refusal.
#[tokio::test]
async fn the_path_uuid_and_the_body_limit_are_not_turned_into_the_envelope() {
    assert_clean_environment();
    let app = TestApp::unconnected().await;
    let token = app.stub.mint(&TokenSpec::user("qa64-limits@vezha.test"));
    let path = "/api/clusters/not-a-uuid/servers/not-a-uuid/live-telemetry";
    let anonymous = app
        .fetch(TestRequest::new("GET", path).client_ip(&next_client_ip()))
        .await;
    assert_eq!(
        anonymous.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        anonymous.text()
    );
    let caller = app
        .fetch(
            TestRequest::new("GET", path)
                .client_ip(&next_client_ip())
                .bearer(&token),
        )
        .await;
    assert_eq!(caller.status, StatusCode::BAD_REQUEST, "{}", caller.text());
    assert_eq!(code(&caller), "0x00FF0006", "{}", caller.text());

    // 413: a JSON body of 8 MB is over any default limit
    let huge = format!(r#"{{"name":"{}"}}"#, "x".repeat(8 * 1024 * 1024));
    let caller = app
        .fetch(
            TestRequest::new("POST", "/api/clusters")
                .client_ip(&next_client_ip())
                .bearer(&token)
                .json_body(&huge),
        )
        .await;
    assert_eq!(
        caller.status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        caller.status
    );
    assert!(!caller.is_rejection_envelope(), "{}", caller.text());
    let anonymous = app
        .fetch(
            TestRequest::new("POST", "/api/clusters")
                .client_ip(&next_client_ip())
                .json_body(&huge),
        )
        .await;
    assert!(
        anonymous.status == StatusCode::UNAUTHORIZED
            || anonymous.status == StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        anonymous.status
    );
    assert!(!anonymous.is_rejection_envelope(), "{}", anonymous.text());
}

/// `POST /api/auth/refresh`: neither spelling, a null, a wrong type and an unknown spelling are the
/// 422 envelope (the body does not fit the route); both spellings together are refused too (a
/// duplicate field), and none of them hands out a token.
#[tokio::test]
async fn refresh_without_a_usable_token_field_is_a_422_and_hands_out_nothing() {
    assert_clean_environment();
    let app = TestApp::unconnected().await;
    app.stub
        .set_token_mode(TokenMode::Issue(TokenSpec::verified(
            "qa64-refresh@vezha.test",
        )));
    for (name, body) in [
        ("neither", "{}"),
        ("null", r#"{"refreshToken":null}"#),
        ("a number", r#"{"refreshToken":5}"#),
        ("an unknown spelling", r#"{"refreshtoken":"t"}"#),
        ("a kebab spelling", r#"{"refresh-token":"t"}"#),
        ("both", r#"{"refreshToken":"a","refresh_token":"b"}"#),
    ] {
        let r = app
            .fetch(
                TestRequest::new("POST", "/api/auth/refresh")
                    .client_ip(&next_client_ip())
                    .json_body(body),
            )
            .await;
        assert_eq!(
            r.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{name}: {}",
            r.text()
        );
        assert_eq!(code(&r), "0x00FF0013", "{name}");
        assert!(!r.text().contains("accessToken"), "{name}");
    }
    // an empty string fits the route: whatever the answer is, it is a client error
    let r = app
        .fetch(
            TestRequest::new("POST", "/api/auth/refresh")
                .client_ip(&next_client_ip())
                .json_body(r#"{"refreshToken":""}"#),
        )
        .await;
    assert!(r.status.is_client_error(), "{} {}", r.status, r.text());
    assert!(!r.text().contains("accessToken"), "{}", r.text());
}
