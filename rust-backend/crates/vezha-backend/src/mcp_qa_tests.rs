//! VEZHA-25 A3 QA: an independent second reader's attacks on the MCP foundation. Nothing here is the
//! dev's test; none of the dev's tests was edited. Plain tier tests need no database; database tier tests
//! (`#[ignore]`) use the dev's `World` fixture (a real Postgres, the real router and state, MCP on).
//!
//! A test whose name ends in `_today` PINS a defect (or a documented gap) found by QA: it asserts the
//! behaviour as it is, with the finding id in its comment, and FLIPS when the defect is fixed (the same
//! convention as the A2 QA). The others assert what must hold, and hold.
//!
//! No test asserts the value or a delta of a process-global counter (the limiters read here are the ones
//! of the test's own `AppState`, or a limiter the test built).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use uuid::Uuid;

use crate::PgPool;
use crate::http_harness::{TestApp, TestRequest, next_client_ip};
use crate::mcp::audit::{self, CallRecord, Outcome};
use crate::mcp::authz::{self, Denial, FS_READ, Granted, Level, Requirement};
use crate::mcp::limits::{LimitSettings, TokenLimiter};
use crate::mcp::repo::Db;
use crate::mcp::token;
use crate::mcp_store_tests::World;
use crate::oidc_stub::SeedUser;

const FULL: Requirement = Requirement {
    level: Level::Full,
    capability: None,
};

async fn read_call(world: &World, plain: &str) -> Result<Granted, Denial> {
    authz::authorize_call(&world.app.state, Some(plain), world.server, FS_READ, None).await
}

async fn read_call_on(world: &World, plain: &str, server: Uuid) -> Result<Granted, Denial> {
    authz::authorize_call(&world.app.state, Some(plain), server, FS_READ, None).await
}

fn bearer_headers(value: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(value).expect("a header value"),
    );
    headers
}

// ===========================================================================
// (7) routes: MCP off must not tell that the endpoint exists
// ===========================================================================

/// QA-A3-01. With `MCP_ENABLED` unset the dev's test compares `POST /mcp` with an unknown path. The route
/// is registered with `post(..)` only, so every OTHER method on `/mcp` is answered by the method router:
/// 405 with an `Allow` header, while the same method on an unknown path under `/mcp` is a bare 404. A
/// scanner that sends `GET /mcp` learns that an MCP endpoint exists (and which method it takes) on a
/// deployment that switched it off, which the module comment of `endpoint.rs` says must not happen
/// ("nothing says that the endpoint exists"). FIXED: every method and every path variant under `/mcp`
/// answers the bare 404 of an unknown path while MCP is off (no 405, no `Allow` header).
#[tokio::test]
async fn qa_with_mcp_off_every_method_and_path_variant_on_mcp_answers_like_an_unknown_path() {
    let app = TestApp::builder()
        .business_pool(PgPool::unconnected())
        .build()
        .await;
    assert!(!app.state.mcp.enabled());
    let mut leaking = Vec::new();
    for method in ["GET", "HEAD", "OPTIONS", "POST", "PUT", "DELETE", "PATCH"] {
        let unknown = app
            .fetch(TestRequest::new(method, "/mcp/nope").client_ip(&next_client_ip()))
            .await;
        assert_eq!(unknown.status, StatusCode::NOT_FOUND, "{method} control");
        for path in ["/mcp", "/mcp/", "/mcp?x=1", "/mcp/x", "/mcp/x/y"] {
            let real = app
                .fetch(TestRequest::new(method, path).client_ip(&next_client_ip()))
                .await;
            if real.status != unknown.status
                || real.headers != unknown.headers
                || real.body != unknown.body
                || real.header("allow").is_some()
            {
                leaking.push((method, path, real.status));
            }
        }
    }
    assert!(leaking.is_empty(), "{leaking:?}");
    // with a body and a credential too: nothing is read, nothing differs
    let with_body = app
        .fetch(
            TestRequest::new("PUT", "/mcp")
                .bearer("vzm_x")
                .json_body("{}")
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(with_body.status, StatusCode::NOT_FOUND);
    assert!(with_body.header("allow").is_none());
}

/// The contrast: with MCP ON the verbs the protocol does not use are a 405 that names `POST` (the route is
/// `post` only), so the silence above is the switch's doing and not the router's.
#[tokio::test]
async fn qa_with_mcp_on_other_methods_on_mcp_are_405_with_allow_post() {
    let app = TestApp::builder()
        .business_pool(PgPool::unconnected())
        .config_value("MCP_ENABLED", "1")
        .build()
        .await;
    for method in ["GET", "PUT", "DELETE", "PATCH"] {
        let answer = app
            .fetch(TestRequest::new(method, "/mcp").client_ip(&next_client_ip()))
            .await;
        assert_eq!(answer.status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
        assert!(
            answer.header("allow").is_some_and(|a| a.contains("POST")),
            "{method}"
        );
    }
}

/// The paths around `/mcp` that a client can try: `/mcp/` (trailing slash), `/mcp/x`, `/MCP` and a query
/// string. With MCP off `POST` to each is the same bare 404 as an unknown internal path; `/MCP` is an SPA
/// path (the roots are case sensitive, as `/API` is) and answers like every other SPA path.
#[tokio::test]
async fn qa_with_mcp_off_post_to_the_variants_of_the_path_is_the_unknown_path_answer() {
    let app = TestApp::builder()
        .business_pool(PgPool::unconnected())
        .build()
        .await;
    let unknown = app
        .fetch(TestRequest::new("POST", "/mcp/nope").client_ip(&next_client_ip()))
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert!(unknown.body.is_empty());
    for path in ["/mcp/", "/mcp/x", "/mcp/x/y", "/mcp?x=1", "/mcp/?a=b"] {
        let answer = app
            .fetch(TestRequest::new("POST", path).client_ip(&next_client_ip()))
            .await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{path}");
        assert!(answer.body.is_empty(), "{path}: {}", answer.text());
        assert_eq!(answer.headers, unknown.headers, "{path}");
    }
}

/// With MCP ON, `/mcp` is outside `/api`: the cookie and the CSRF pair of the browser routes do nothing
/// for it (since A5 the protocol answers every one of them with the same 401 of a request with no token;
/// no 200, no answer that a cookie could turn into 200),
/// and a cookie-only request is not special-cased. A cross-origin `Origin` is the check A5 added: it is
/// refused with a 403 (never a 200) and nothing else changes.
#[tokio::test]
async fn qa_with_mcp_on_cookies_csrf_and_origin_change_nothing_for_the_stub() {
    let app = TestApp::builder()
        .business_pool(PgPool::unconnected())
        .config_value("MCP_ENABLED", "1")
        .build()
        .await;
    let plain = app
        .fetch(
            TestRequest::new("POST", "/mcp")
                .json_body("{}")
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(plain.status, StatusCode::UNAUTHORIZED);
    for request in [
        TestRequest::new("POST", "/mcp")
            .cookie("auth_token", "abc")
            .json_body("{}"),
        TestRequest::new("POST", "/mcp")
            .cookie("auth_token", "abc")
            .csrf("wrong")
            .json_body("{}"),
        TestRequest::new("POST", "/mcp")
            .bearer("vzm_x")
            .json_body("{}"),
    ] {
        let answer = app.fetch(request.client_ip(&next_client_ip())).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
        assert_eq!(answer.text(), plain.text());
    }
    // the one thing A5 added for a browser: an `Origin` that is not allowed is refused (403) before
    // anything else, never answered as a success
    let cross_origin = app
        .fetch(
            TestRequest::new("POST", "/mcp")
                .header("origin", "https://evil.example")
                .json_body("{}")
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(cross_origin.status, StatusCode::FORBIDDEN);
}

/// A large body is not read by the stub (no extractor), so a 20 MiB body costs no memory here and the
/// answer is the same whether MCP is off (404) or on (501). A5 must bound the body itself (64 KiB).
#[tokio::test]
async fn qa_a_huge_body_to_the_stub_is_not_buffered_and_answers_like_a_small_one() {
    for on in [false, true] {
        let builder = TestApp::builder().business_pool(PgPool::unconnected());
        let app = if on {
            builder.config_value("MCP_ENABLED", "1").build().await
        } else {
            builder.build().await
        };
        let small = app
            .fetch(
                TestRequest::new("POST", "/mcp")
                    .body("application/json", b"{}".to_vec())
                    .client_ip(&next_client_ip()),
            )
            .await;
        let big = app
            .fetch(
                TestRequest::new("POST", "/mcp")
                    .body("application/json", vec![b'a'; 20 * 1024 * 1024])
                    .client_ip(&next_client_ip()),
            )
            .await;
        assert_eq!(big.status, small.status, "MCP on: {on}");
        assert_eq!(big.body, small.body, "MCP on: {on}");
    }
}

// ===========================================================================
// (2) token handling, plain tier
// ===========================================================================

/// Every credential that cannot be a token is refused as `invalid_token` BEFORE any query and COUNTED by
/// the global brake: a megabyte of text is not hashed and not looked up (the pool has no database, so a
/// lookup would answer `unavailable`). Odd spellings of a real-looking token (padding, a space, a NUL, a
/// newline, a multi-byte character at the same byte length, a non-canonical alphabet) do not pass.
#[tokio::test]
async fn qa_credentials_that_are_not_tokens_are_refused_before_any_query_and_each_is_counted() {
    let app = TestApp::builder()
        .business_pool(PgPool::unconnected())
        .config_value("MCP_ENABLED", "1")
        .config_value("MCP_INVALID_TOKENS_PER_MIN", "100000")
        .build()
        .await;
    let real_shape = token::generate().unwrap();
    let plain = real_shape.expose().to_string();
    assert_eq!(plain.len(), 53);
    let multibyte: String = format!("vzm_{}", "é".repeat(24)) + "a"; // 4 + 48 + 1 = 53 bytes
    assert_eq!(multibyte.len(), 53);
    let cases: Vec<(&str, String)> = vec![
        ("empty", String::new()),
        ("prefix only", "vzm_".to_string()),
        ("one short", plain[..52].to_string()),
        ("one long", format!("{plain}a")),
        ("leading space", format!(" {plain}")),
        ("trailing space", format!("{plain} ")),
        ("trailing newline", format!("{plain}\n")),
        ("trailing NUL", format!("{}\0", &plain[..52])),
        ("padding", format!("{}=", &plain[..52])),
        ("standard base64 alphabet", format!("{}+", &plain[..52])),
        ("slash", format!("{}/", &plain[..52])),
        ("upper prefix", plain.replacen("vzm_", "VZM_", 1)),
        ("other prefix", plain.replacen("vzm_", "vzk_", 1)),
        ("multi-byte at 53 bytes", multibyte),
        ("8 KiB", "a".repeat(8 * 1024)),
        ("1 MiB", "vzm_".to_string() + &"A".repeat(1024 * 1024)),
    ];
    let mut expected_failures = 0u32;
    for (label, credential) in &cases {
        let answer = authz::authorize_call(
            &app.state,
            Some(credential.as_str()),
            Uuid::from_u128(1),
            FS_READ,
            None,
        )
        .await;
        assert_eq!(answer, Err(Denial::InvalidToken), "{label}");
        expected_failures += 1;
        assert_eq!(
            app.state.mcp.negative.failures(),
            expected_failures,
            "{label} is counted against the brake"
        );
    }
}

/// The header reader: only `Authorization: Bearer <one token>` gives a credential that has the shape of a
/// token. Another scheme, the scheme in another case, two spaces, a tab, a trailing space, a header that
/// is not text, a comma list and an empty value give nothing usable; a cookie and a query string are not
/// read at all. Two `Authorization` headers: the FIRST is the credential (`HeaderMap::get`), and the
/// second is never looked at (QA-A3-12, informational: a proxy that APPENDS a header cannot change which
/// token is read).
#[test]
fn qa_the_header_reader_takes_exactly_one_bearer_token_and_nothing_else() {
    let tok = token::generate().unwrap();
    let plain = tok.expose().to_string();
    let usable = |headers: &HeaderMap| {
        token::bearer_from_headers(headers).is_some_and(token::looks_like_token)
    };
    assert!(usable(&bearer_headers(&format!("Bearer {plain}"))));
    // QA-A3-02 (fixed): the scheme is case-insensitive and one run of spaces is allowed
    for good in [
        format!("bearer {plain}"),
        format!("BEARER {plain}"),
        format!("Bearer  {plain}"),
        format!("bEARer     {plain}"),
    ] {
        assert!(usable(&bearer_headers(&good)), "{good:?}");
    }
    for bad in [
        format!("Bearer\t{plain}"),
        format!("Bearer {plain} "),
        format!("Bearer {plain}, {plain}"),
        format!("Basic {plain}"),
        format!("Token {plain}"),
        format!("Bearer{plain}"),
        plain.clone(),
        "Bearer ".to_string(),
    ] {
        assert!(!usable(&bearer_headers(&bad)), "{bad:?}");
    }
    // a value that is not visible ASCII is not text: no credential
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_bytes(b"Bearer vzm_\xff\xfe").unwrap(),
    );
    assert_eq!(token::bearer_from_headers(&headers), None);
    // cookie, query-like headers and the sibling spellings: nothing
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        HeaderValue::from_str(&format!("auth_token={plain}; access_token={plain}")).unwrap(),
    );
    headers.insert("x-access-token", HeaderValue::from_str(&plain).unwrap());
    headers.insert(
        header::PROXY_AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {plain}")).unwrap(),
    );
    assert_eq!(token::bearer_from_headers(&headers), None);
    // two Authorization headers: the first one is the one read
    let other = token::generate().unwrap();
    let mut two = HeaderMap::new();
    two.append(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", other.expose())).unwrap(),
    );
    two.append(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {plain}")).unwrap(),
    );
    assert_eq!(token::bearer_from_headers(&two), Some(other.expose()));
}

/// Every log statement of the module is written without the credential, its hash or the lookup key: a
/// source scan (the dev's runtime scan proves it for the paths it drives; this one covers every
/// `tracing::` call of `mcp/`, including those no test reaches).
#[test]
fn qa_no_tracing_call_in_the_mcp_module_names_the_credential_or_its_hash() {
    let sources = [
        ("authz.rs", include_str!("mcp/authz.rs")),
        ("audit.rs", include_str!("mcp/audit.rs")),
        ("capabilities.rs", include_str!("mcp/capabilities.rs")),
        ("limits.rs", include_str!("mcp/limits.rs")),
        ("repo.rs", include_str!("mcp/repo.rs")),
        ("token.rs", include_str!("mcp/token.rs")),
        ("endpoint.rs", include_str!("mcp/endpoint.rs")),
        ("admin.rs", include_str!("mcp/admin.rs")),
    ];
    let mut scanned = 0;
    for (name, text) in sources {
        // the inline test module is not production code
        let production = text.split("#[cfg(test)]").next().unwrap();
        let mut rest = production;
        while let Some(at) = rest.find("tracing::") {
            let from = &rest[at..];
            // the statement ends at the first `);` after its opening
            let end = from.find(");").map_or(from.len(), |e| e + 2);
            let statement = &from[..end];
            for forbidden in [
                "plain",
                "bearer",
                "hash",
                "token.expose",
                "credential",
                "secret",
            ] {
                assert!(
                    !statement.contains(forbidden),
                    "{name}: a tracing call mentions `{forbidden}`: {statement}"
                );
            }
            scanned += 1;
            rest = &from[end..];
        }
    }
    assert!(
        scanned >= 4,
        "the scan found {scanned} calls: it proves nothing"
    );
}

/// The error text and the log of a refusal name no tenant data: no UUID, no e-mail, no path.
#[test]
fn qa_no_refusal_text_carries_an_identifier() {
    use crate::mcp::limits::Retry;
    let all = [
        Denial::Disabled,
        Denial::InvalidToken,
        Denial::TokenExpired,
        Denial::TokenRevoked,
        Denial::UserInactive,
        Denial::NotAMember,
        Denial::RoleTooLow,
        Denial::ServerNotFound,
        Denial::NotGranted,
        Denial::ApprovalRequired,
        Denial::ModeOff,
        Denial::ModeTooLow,
        Denial::FullExpired,
        Denial::ServerPaused,
        Denial::IdentityMissing,
        Denial::AgentIncapable,
        Denial::LicenceInsufficient,
        Denial::LicenceUnavailable,
        Denial::RateLimited(Retry { after_secs: 3 }),
        Denial::Unavailable,
    ];
    let mut texts = std::collections::HashSet::new();
    for denial in all {
        let text = denial.text();
        assert!(
            !text.contains('@') && !text.contains('/') && !text.contains("0x"),
            "{text}"
        );
        assert!(texts.insert(text), "two refusals share the text {text:?}");
    }
}

// ===========================================================================
// (8) limits
// ===========================================================================

/// QA-A3-05 (LOW). `TokenLimiter` forgets a token that was idle for ten minutes WHEN THE TABLE IS FULL, on
/// the stated ground that "its buckets would be full again". That is true of the calls bucket (a minute)
/// and false of the BYTES bucket, whose refill is an hour: a token that spent its whole hourly byte budget
/// and stayed quiet for eleven minutes while 10 000 other tokens were seen gets a FULL budget back (a
/// correct bucket would have refilled 11/60 of it). FIXED: only a token whose two buckets are full again
/// is forgotten; when none is, the fullest goes (the least that is handed back). (Reachable only on a
/// deployment that tracks 10 000 tokens at once; the keys are token ids, never an attacker's choice.)
#[test]
fn qa_an_idle_token_with_a_spent_byte_budget_keeps_it_when_the_table_is_full() {
    let settings = LimitSettings::default();
    let limiter = TokenLimiter::new(settings);
    let t0 = Instant::now();
    let spender = Uuid::from_u128(u128::MAX);
    limiter
        .try_read_bytes(spender, settings.read_bytes_per_hour, t0)
        .expect("the whole hourly budget is available once");
    assert!(
        limiter.try_read_bytes(spender, 1024 * 1024, t0).is_err(),
        "spent"
    );
    for i in 0..9_999u128 {
        limiter.try_call(Uuid::from_u128(i + 1), t0).unwrap();
    }
    assert_eq!(limiter.tracked(), 10_000, "the table is exactly full");
    // eleven minutes later one more token arrives: the table is full, the idle ones are forgotten
    let later = t0 + Duration::from_secs(11 * 60);
    limiter.try_call(Uuid::from_u128(999_999), later).unwrap();
    // a correct limiter allows about 11/60 of the budget (3.6 MiB) and refuses 15 MiB
    let asked = 15 * 1024 * 1024;
    assert!(
        limiter.try_read_bytes(spender, asked, later).is_err(),
        "the spent budget came back whole"
    );
    assert!(
        limiter
            .try_read_bytes(spender, 3 * 1024 * 1024, later)
            .is_ok(),
        "the refill of 11 minutes is credited"
    );
    // memory stays bounded all the same: tokens that are full again are forgotten, the table does not grow
    assert!(limiter.tracked() <= 10_000, "{}", limiter.tracked());
    // an hour later every bucket is full again: the whole table is forgettable
    let much_later = t0 + Duration::from_secs(2 * 3600);
    limiter
        .try_call(Uuid::from_u128(1_000_000), much_later)
        .unwrap();
    assert!(
        limiter.tracked() <= 10_000 && limiter.try_read_bytes(spender, asked, much_later).is_ok(),
        "after the full refill the budget is whole again"
    );
}

/// The table of the per-token limiter stays at its bound whatever the number of tokens (a hard cap with
/// eviction), and a token being limited stays limited while the table churns around it.
#[test]
fn qa_the_token_table_is_bounded_and_a_hot_token_stays_limited() {
    let settings = LimitSettings {
        calls_per_min: 5,
        ..LimitSettings::default()
    };
    let limiter = TokenLimiter::new(settings);
    let t0 = Instant::now();
    let hot = Uuid::from_u128(7);
    for _ in 0..5 {
        limiter.try_call(hot, t0).unwrap();
    }
    assert!(limiter.try_call(hot, t0).is_err());
    for i in 0..12_000u128 {
        // other tokens come and go, all within a minute; the hot one is touched in between
        let now = t0 + Duration::from_micros(i as u64);
        limiter.try_call(Uuid::from_u128(1_000 + i), now).unwrap();
        if i % 1000 == 0 {
            assert!(
                limiter.try_call(hot, now).is_err(),
                "the hot token was let go at step {i}"
            );
        }
    }
    assert!(limiter.tracked() <= 10_000, "{}", limiter.tracked());
}

/// QA-A3-06 (INFO). The coalescer of denied-call audit rows says it remembers "most 10 000 tokens; past
/// it the entries older than a window go", which is a soft bound: when every entry is younger than the
/// window nothing goes and the map grows with the number of distinct token ids seen in one minute. The
/// keys are token ids found in the database, so the growth is bounded by the number of tokens that exist;
/// A5 must call `on_denied` only with the id of a token that was FOUND (never with anything a client
/// chose). Pinned so that a change of the key to a client-chosen value is noticed.
#[test]
fn qa_the_denial_coalescer_bound_is_hard_within_one_window() {
    let coalescer = audit::DenialCoalescer::default();
    let now = Instant::now();
    for i in 0..12_000u128 {
        // (a distinct instant per id, so "the oldest" is well defined)
        let at = now + Duration::from_micros(i as u64);
        assert_eq!(coalescer.on_denied(Uuid::from_u128(i), at), Some(0));
    }
    // the Debug form lists every entry: count them
    let entries = format!("{coalescer:?}").matches("Instant").count();
    assert_eq!(
        entries, 10_000,
        "a hard cap: the oldest entry goes when every one is younger than the window"
    );
}

/// QA-A3-07 (LOW). The global brake is a FIXED window: 60 failures at the end of one minute and 60 at the
/// start of the next are 120 in a second, and a failure that comes while the process is braked is not
/// counted. Informational pin of the window edge: the budget is per window, not per rolling minute.
#[test]
fn qa_the_negative_limiter_window_is_fixed_so_a_burst_across_the_edge_gets_two_budgets() {
    use crate::mcp::limits::NegativeLimiter;
    let settings = LimitSettings {
        invalid_per_min: 60,
        braked_lookups_per_sec: 1,
        ..LimitSettings::default()
    };
    let t0 = Instant::now();
    let limiter = NegativeLimiter::new(settings, t0);
    let edge = t0 + Duration::from_secs(59);
    let mut passed = 0;
    for step in 0..2 {
        let now = edge + Duration::from_secs(step * 2);
        for _ in 0..60 {
            if limiter.check(now).is_ok() {
                passed += 1;
                limiter.record_failure(now);
            }
        }
    }
    assert!(passed >= 119, "two windows, two budgets: {passed}");
}

// ===========================================================================
// (6) audit text, plain tier
// ===========================================================================

/// QA-A3-08 (LOW). `valid_name` and `clean_text` refuse the C0 and C1 controls but not the characters that
/// reorder or hide text: the bidi overrides (U+202E), the line and paragraph separators (U+2028/2029) and
/// zero-width characters. A token name or a path with them is stored, and the audit read shows
/// `MCP token: <name>` with the characters in it, so a name can render as something else (or as a line
/// break) in a UI that does not strip them. FIXED in the QA-fix batch: the test asserts the fixed behaviour.
#[test]
fn qa_names_with_bidi_and_separator_characters_are_refused_and_paths_are_cleaned() {
    for tricky in [
        "\u{202E}cba",
        "a\u{2028}b",
        "a\u{2029}b",
        "a\u{200B}b",
        "a\u{200D}b",
        "a\u{2060}b",
        "a\u{061C}b",
        "a\u{2066}b\u{2069}",
        "x\u{FEFF}",
    ] {
        assert_eq!(token::valid_name(tricky), None, "{tricky:?}");
        let cleaned = audit::clean_text(tricky, 64);
        assert_ne!(cleaned, tricky, "{tricky:?}");
        assert!(
            !cleaned.chars().any(token::is_unsafe_char),
            "{tricky:?} -> {cleaned:?}"
        );
    }
    // ordinary names, accents, emoji and CJK are fine
    for fine in [
        "ci bot",
        "nightly-report_2",
        "Überwachung",
        "日本語",
        "bot 🤖",
    ] {
        assert_eq!(token::valid_name(fine).as_deref(), Some(fine), "{fine:?}");
    }
    // the controls are handled
    assert_eq!(audit::clean_text("a\nb\u{0085}c\0d", 64), "a?b?c?d");
    assert!(token::valid_name("a\u{0085}b").is_none());
    assert!(token::valid_name("   ").is_none());
    assert!(token::valid_name(&"x".repeat(65)).is_none());
    assert!(token::valid_name(&"é".repeat(64)).is_some());
}

// ===========================================================================
// (1) authorization derivation, database tier
// ===========================================================================

async fn set_role(world: &World, user: Uuid, role: &str) {
    world
        .client
        .execute(
            "UPDATE cluster_members SET role = $3 WHERE cluster_id = $1 AND user_id = $2",
            &[&world.cluster, &user, &role],
        )
        .await
        .unwrap();
}

/// Every spelling of a role other than the exact `Admin` or `Owner` is no role here: a token minted AFTER
/// the member's role was written (so the trigger's revocation is not what refuses it) is refused with
/// `role_too_low`, whatever the case, the blanks or the control characters. The control: the exact
/// spelling passes.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_role_spellings_other_than_the_exact_one_never_pass() {
    let world = World::create().await;
    for role in [
        "admin",
        "ADMIN",
        "Admin ",
        " Admin",
        "Admin\n",
        "Adm\u{0131}n",
        "owner",
        "OWNER",
        "Owner ",
        "",
        "Superuser",
        "Admin\0x",
    ] {
        // a NUL is not storable in TEXT: that spelling is refused by the database itself
        if role.contains('\0') {
            let stored = world
                .client
                .execute(
                    "UPDATE cluster_members SET role = $3 WHERE cluster_id = $1 AND user_id = $2",
                    &[&world.cluster, &world.admin.id, &role],
                )
                .await;
            assert!(stored.is_err(), "a NUL in a role is not storable");
            continue;
        }
        set_role(&world, world.admin.id, role).await;
        let (tok, _) = world.mint(&world.admin, &[world.server]).await;
        assert_eq!(
            read_call(&world, tok.expose()).await,
            Err(Denial::RoleTooLow),
            "role {role:?}"
        );
    }
    set_role(&world, world.admin.id, "Admin").await;
    let (tok, _) = world.mint(&world.admin, &[world.server]).await;
    assert!(read_call(&world, tok.expose()).await.is_ok(), "control");
}

/// A grant planted straight into the table (a script, a bug, a restore) on a server of ANOTHER cluster is
/// worth nothing: the live check compares the server's cluster with the token's. The refusal of the other
/// cluster's server, of a server that does not exist and of the nil UUID are the same status, code and
/// text, so the answer is no oracle for the existence of a server in another tenant, with or without a
/// planted grant and a planted mode.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_planted_grant_on_a_foreign_server_is_refused_like_an_unknown_server() {
    let world = World::create().await;
    let (tok, id) = world.mint(&world.owner, &[world.server]).await;
    world
        .exec(&format!(
            "INSERT INTO mcp_token_grants (token_id, server_id, level) VALUES ('{id}', '{}', 'full')",
            world.other_server
        ))
        .await;
    world
        .exec(&format!(
            "UPDATE server_mcp_settings SET mode = 'full', full_until = now() + interval '1 day' \
              WHERE server_id = '{}'",
            world.other_server
        ))
        .await;
    let foreign = read_call_on(&world, tok.expose(), world.other_server)
        .await
        .unwrap_err();
    let unknown = read_call_on(&world, tok.expose(), Uuid::new_v4())
        .await
        .unwrap_err();
    let nil = read_call_on(&world, tok.expose(), Uuid::nil())
        .await
        .unwrap_err();
    assert_eq!(foreign, Denial::ServerNotFound);
    for other in [unknown, nil] {
        let (a, b) = (foreign.into_api_error(), other.into_api_error());
        assert_eq!(
            (a.status, a.code, a.message.as_str()),
            (b.status, b.code, b.message.as_str())
        );
    }
    // and for a call that needs `full`
    let full = authz::authorize_call(
        &world.app.state,
        Some(tok.expose()),
        world.other_server,
        FULL,
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(full, Denial::ServerNotFound);
}

/// QA-A3-09 (INFO). Q5 refuses a server whose `identity_secret IS NULL`. A secret of ZERO bytes (`'\x'`) is
/// not NULL: the gate lets it through, while `verify_hello_identity` would then check a proof made with an
/// empty key (anyone can compute it). The product never stores an empty secret (a mint writes 32 bytes),
/// so this is defence in depth: the gate would be `length(identity_secret) > 0`. FIXED in the QA-fix batch.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_an_empty_identity_secret_is_read_like_no_secret() {
    let world = World::create().await;
    let (tok, _) = world.mint(&world.owner, &[world.server]).await;
    assert!(read_call(&world, tok.expose()).await.is_ok(), "control");
    world
        .exec(&format!(
            "UPDATE servers SET identity_secret = '\\x'::bytea WHERE id = '{}'",
            world.server
        ))
        .await;
    assert_eq!(
        world
            .scalar(&format!(
                "SELECT length(identity_secret)::text FROM servers WHERE id = '{}'",
                world.server
            ))
            .await,
        "0"
    );
    assert_eq!(
        read_call(&world, tok.expose()).await,
        Err(Denial::IdentityMissing),
        "an empty secret is no secret"
    );
    world
        .exec(&format!(
            "UPDATE servers SET identity_secret = '\\x00'::bytea WHERE id = '{}'",
            world.server
        ))
        .await;
    assert!(
        read_call(&world, tok.expose()).await.is_ok(),
        "a one-byte secret is a secret (the gate asks for presence, not for strength)"
    );
    world
        .exec(&format!(
            "UPDATE servers SET identity_secret = NULL WHERE id = '{}'",
            world.server
        ))
        .await;
    assert_eq!(
        read_call(&world, tok.expose()).await,
        Err(Denial::IdentityMissing)
    );
}

/// The token's expiry is decided by the database's clock with `<=`: a token whose `expires_at` is exactly
/// the statement's `now()` is expired, one second inside is live, and a `full` mode with no `full_until`
/// is not a time box that never ends: it is an ended one (a `full` call is refused as `full_expired`).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_expiry_is_inclusive_and_full_without_a_time_box_is_expired() {
    let world = World::create().await;
    let (tok, id) = world.mint(&world.owner, &[world.server]).await;
    world
        .exec(&format!(
            "UPDATE mcp_tokens SET expires_at = now() WHERE id = '{id}'"
        ))
        .await;
    assert_eq!(
        read_call(&world, tok.expose()).await,
        Err(Denial::TokenExpired)
    );
    world
        .exec(&format!(
            "UPDATE mcp_tokens SET expires_at = now() + interval '30 seconds' WHERE id = '{id}'"
        ))
        .await;
    assert!(read_call(&world, tok.expose()).await.is_ok());
    // `full` with no time box
    world
        .exec(&format!(
            "UPDATE mcp_token_grants SET level = 'full' WHERE token_id = '{id}'; \
             UPDATE server_mcp_settings SET mode = 'full', full_until = NULL WHERE server_id = '{}'",
            world.server
        ))
        .await;
    let full = authz::authorize_call(
        &world.app.state,
        Some(tok.expose()),
        world.server,
        FULL,
        None,
    )
    .await;
    assert_eq!(full, Err(Denial::FullExpired));
    // a read tool on that server still works (back to read)
    assert!(read_call(&world, tok.expose()).await.is_ok());
}

async fn licence_with(world: &World, level: &str, columns: &str, assignment: &str) {
    world
        .exec(&format!(
            "DELETE FROM server_license_assignments WHERE server_id = '{server}'; \
             DELETE FROM licenses WHERE created_by_user_id = '{owner}'; \
             WITH l AS (INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id {cols}) \
                        VALUES (gen_random_uuid(), '{owner}', '{level}', CURRENT_DATE - 30, 12, CURRENT_DATE + 300, '{owner}' {vals}) RETURNING id) \
             INSERT INTO server_license_assignments (id, server_id, license_id, activates_at {acols}) \
             SELECT gen_random_uuid(), '{server}', l.id, CURRENT_DATE - 30 {avals} FROM l",
            server = world.server,
            owner = world.owner.id,
            cols = columns.split('|').next().unwrap_or(""),
            vals = columns.split('|').nth(1).unwrap_or(""),
            acols = assignment.split('|').next().unwrap_or(""),
            avals = assignment.split('|').nth(1).unwrap_or(""),
        ))
        .await;
}

/// The licence gate reads the SAME resolver as the agent's Welcome: a licence that is paused, deleted,
/// inactive, expired, not yet active, deactivated on the assignment, of an unknown level or of level 360
/// licenses nothing here; `Level720` (the spelling of the row) and `Total` do. Each state starts from a
/// granted call and is undone.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_licence_states_pass_only_when_the_agent_resolver_says_active() {
    let world = World::create().await;
    let (tok, _) = world.mint(&world.owner, &[world.server]).await;
    assert!(
        read_call(&world, tok.expose()).await.is_ok(),
        "control: Total"
    );
    let cases: [(&str, &str, &str, bool); 14] = [
        ("Level720", "", "", true),
        ("720", "", "", true),
        ("Total", "", "", true),
        ("Level360", "", "", false),
        ("Level9999", "", "", false),
        ("total", "", "", false),
        ("Total", ", paused_at|, now()", "", false),
        ("Total", ", deleted_at|, now()", "", false),
        ("Total", ", is_active|, FALSE", "", false),
        // the cancel route writes `is_active = FALSE` together with `cancelled_at` (`platform_admin_ops`);
        // the shared resolver (the agent's Welcome, the terminal) reads `is_active`, not `cancelled_at`:
        // a row with only `cancelled_at` is not a state the product writes, and the gate agrees with
        // every other reader of a licence
        ("Total", ", cancelled_at|, now()", "", true),
        (
            "Total",
            ", cancelled_at, is_active|, now(), FALSE",
            "",
            false,
        ),
        ("Total", "", ", deactivated_at|, CURRENT_DATE - 1", false),
        // the resolver reads `deactivated_at IS NOT NULL`, whatever the date
        ("Total", "", ", deactivated_at|, CURRENT_DATE + 5", false),
        ("Total", ", is_trial|, TRUE", "", true),
    ];
    for (level, columns, assignment, passes) in cases {
        licence_with(&world, level, columns, assignment).await;
        let answer = read_call(&world, tok.expose()).await;
        assert_eq!(
            answer.is_ok(),
            passes,
            "level {level:?} {columns:?} {assignment:?}: {answer:?}"
        );
    }
    // expired and not yet active
    licence_with(&world, "Total", "", "").await;
    world
        .exec(&format!(
            "UPDATE licenses SET end_date = CURRENT_DATE - 1 WHERE created_by_user_id = '{}'",
            world.owner.id
        ))
        .await;
    assert_eq!(
        read_call(&world, tok.expose()).await,
        Err(Denial::LicenceInsufficient),
        "expired"
    );
    licence_with(&world, "Total", "", "").await;
    world
        .exec(&format!(
            "UPDATE server_license_assignments SET activates_at = CURRENT_DATE + 3 WHERE server_id = '{}'",
            world.server
        ))
        .await;
    assert_eq!(
        read_call(&world, tok.expose()).await,
        Err(Denial::LicenceInsufficient),
        "not yet active"
    );
    // 360 beside an active 720: the highest wins
    world.licence(world.server, Some("Level360")).await;
    let extra = Uuid::new_v4();
    world
        .exec(&format!(
            "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id) \
             VALUES ('{extra}', '{0}', 'Level720', CURRENT_DATE - 30, 12, CURRENT_DATE + 300, '{0}'); \
             INSERT INTO server_license_assignments (id, server_id, license_id, activates_at) \
             VALUES (gen_random_uuid(), '{1}', '{extra}', CURRENT_DATE - 30)",
            world.owner.id, world.server
        ))
        .await;
    assert!(
        read_call(&world, tok.expose()).await.is_ok(),
        "720 beside 360"
    );
}

/// A race: callers hammer the entry point while the member's row is deleted. Every call that STARTS after
/// the removal returned is refused (never served from a cache or an older snapshot), and the sequence
/// seen by each caller is granted... then refused, never granted again.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_calls_racing_a_member_removal_are_never_served_after_it_returned() {
    let world = World::create_with(&[
        ("MCP_ENABLED", "1"),
        ("MCP_CALLS_PER_MIN", "1000000"),
        ("MCP_INVALID_TOKENS_PER_MIN", "1000000"),
    ])
    .await;
    let (tok, _) = world.mint(&world.admin, &[world.server]).await;
    let plain = Arc::new(tok.expose().to_string());
    let removed = Arc::new(AtomicBool::new(false));
    let violations = Arc::new(AtomicUsize::new(0));
    let granted_after_denied = Arc::new(AtomicUsize::new(0));
    let served = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let (state, plain, removed, violations, flips, served) = (
            world.app.state.clone(),
            plain.clone(),
            removed.clone(),
            violations.clone(),
            granted_after_denied.clone(),
            served.clone(),
        );
        let server = world.server;
        tasks.push(tokio::spawn(async move {
            let mut denied = false;
            let mut after = 0;
            while after < 25 {
                let was_removed = removed.load(Ordering::SeqCst);
                let answer =
                    authz::authorize_call(&state, Some(&plain), server, FS_READ, None).await;
                match answer {
                    Ok(_) => {
                        served.fetch_add(1, Ordering::SeqCst);
                        if was_removed {
                            violations.fetch_add(1, Ordering::SeqCst);
                        }
                        if denied {
                            flips.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                    Err(Denial::Unavailable) => panic!("the database did not answer"),
                    Err(_) => denied = true,
                }
                if was_removed {
                    after += 1;
                }
            }
        }));
    }
    // the removal comes once the callers have been SERVED (progress, not a fixed `sleep(300 ms)` that a loaded
    // host could lose before a single call was through); the 60 s bound matters only on a failure
    tokio::time::timeout(Duration::from_secs(60), async {
        while served.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("nothing was served before the removal");
    world
        .exec(&format!(
            "DELETE FROM cluster_members WHERE cluster_id = '{}' AND user_id = '{}'",
            world.cluster, world.admin.id
        ))
        .await;
    removed.store(true, Ordering::SeqCst);
    for task in tasks {
        task.await.unwrap();
    }
    assert!(
        served.load(Ordering::SeqCst) > 0,
        "nothing was served before the removal"
    );
    assert_eq!(
        violations.load(Ordering::SeqCst),
        0,
        "a call started after the removal was served"
    );
    assert_eq!(
        granted_after_denied.load(Ordering::SeqCst),
        0,
        "a refused caller was served again"
    );
}

/// QA-A3-10 (LOW). A token that is REVOKED or EXPIRED is refused before the per-token limiter and before
/// the global brake: the lookup costs one database statement and a pool connection, and neither limiter
/// sees it. A leaked token that was revoked (the likeliest attacker holding a well-formed token) can
/// therefore repeat the lookup without limit, while the same token alive is limited at the configured
/// rate, and the brake that counts unknown tokens counts none of these. FIXED in the QA-fix batch.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_revoked_and_expired_tokens_are_counted_by_the_brake_like_unknown_ones() {
    let world = World::create_with(&[
        ("MCP_ENABLED", "1"),
        ("MCP_CALLS_PER_MIN", "5"),
        ("MCP_INVALID_TOKENS_PER_MIN", "5"),
        ("MCP_BRAKED_LOOKUPS_PER_SEC", "1"),
    ])
    .await;
    let (revoked, revoked_id) = world.mint(&world.owner, &[world.server]).await;
    let (expired, expired_id) = world.mint(&world.owner, &[world.server]).await;
    let (live, _) = world.mint(&world.owner, &[world.server]).await;
    world
        .exec(&format!(
            "UPDATE mcp_tokens SET revoked_at = now() WHERE id = '{revoked_id}'; \
             UPDATE mcp_tokens SET expires_at = now() - interval '1 minute' WHERE id = '{expired_id}'"
        ))
        .await;
    let _ = live;
    let mut answers = Vec::new();
    for _ in 0..60 {
        answers.push(read_call(&world, revoked.expose()).await);
        answers.push(read_call(&world, expired.expose()).await);
    }
    // the brake counts them like unknown tokens (budget 5 here): it trips, and past it only about one
    // lookup a second passes, so of 120 refusals most are `rate_limited`, a few are the real answer
    assert!(
        world.app.state.mcp.negative.failures() >= 5,
        "the brake counted {} of the 120 lookups",
        world.app.state.mcp.negative.failures()
    );
    let limited = answers
        .iter()
        .filter(|a| matches!(a, Err(Denial::RateLimited(_))))
        .count();
    assert!(limited >= 100, "{limited} of 120 were limited");
    assert!(
        answers.iter().all(|a| matches!(
            a,
            Err(Denial::TokenRevoked | Denial::TokenExpired | Denial::RateLimited(_))
        )),
        "never granted: {answers:?}"
    );
}

/// QA-A3-10, the other half: a revoked token is charged to its own bucket like a live one, so it is
/// limited at the configured rate (5 calls a minute here) even when the brake is far from tripping, and
/// its bucket is not forgotten (a forgotten bucket would be a full one at every call).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_revoked_token_is_limited_at_the_rate_of_a_live_one() {
    let world = World::create_with(&[
        ("MCP_ENABLED", "1"),
        ("MCP_CALLS_PER_MIN", "5"),
        ("MCP_INVALID_TOKENS_PER_MIN", "100000"),
    ])
    .await;
    let (revoked, revoked_id) = world.mint(&world.owner, &[world.server]).await;
    let (live, _) = world.mint(&world.owner, &[world.server]).await;
    world
        .exec(&format!(
            "UPDATE mcp_tokens SET revoked_at = now() WHERE id = '{revoked_id}'"
        ))
        .await;
    let mut revoked_answers = Vec::new();
    for _ in 0..8 {
        revoked_answers.push(read_call(&world, revoked.expose()).await);
    }
    let refused = revoked_answers
        .iter()
        .filter(|a| **a == Err(Denial::TokenRevoked))
        .count();
    assert_eq!(refused, 5, "{revoked_answers:?}");
    assert!(
        revoked_answers[5..]
            .iter()
            .all(|a| matches!(a, Err(Denial::RateLimited(_)))),
        "{revoked_answers:?}"
    );
    // the live token has its own bucket and is limited at the same rate
    let mut answers = Vec::new();
    for _ in 0..8 {
        answers.push(read_call(&world, live.expose()).await);
    }
    let ok = answers.iter().filter(|a| a.is_ok()).count();
    assert_eq!(ok, 5, "{answers:?}");
    assert!(
        answers
            .iter()
            .any(|a| matches!(a, Err(Denial::RateLimited(_))))
    );
}

/// The caller of a refused token is told apart by the code only for a token it HOLDS (the lookup is by the
/// hash of 256 random bits): an unknown token, a token of the wrong length and no token are
/// `invalid_token` with one status, code and text; a revoked and an expired one have their own codes. The
/// three "not a token" answers are byte-for-byte equal.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_unknown_malformed_and_missing_credentials_answer_one_way() {
    let world = World::create().await;
    let unknown = token::generate().unwrap();
    let answers = [
        authz::authorize_call(
            &world.app.state,
            Some(unknown.expose()),
            world.server,
            FS_READ,
            None,
        )
        .await,
        authz::authorize_call(
            &world.app.state,
            Some("vzm_short"),
            world.server,
            FS_READ,
            None,
        )
        .await,
        authz::authorize_call(&world.app.state, None, world.server, FS_READ, None).await,
    ];
    let wire: Vec<_> = answers
        .iter()
        .map(|a| {
            let e = a.clone().unwrap_err().into_api_error();
            (e.status, e.code, e.message)
        })
        .collect();
    assert!(wire.windows(2).all(|w| w[0] == w[1]), "{wire:?}");
    assert_eq!(wire[0].0, StatusCode::UNAUTHORIZED);
}

// ===========================================================================
// (3) the cluster_members trigger
// ===========================================================================

async fn revoked_reason(world: &World, id: Uuid) -> Option<String> {
    world
        .client
        .query_one(
            "SELECT revoked_reason FROM mcp_tokens WHERE id = $1",
            &[&id],
        )
        .await
        .unwrap()
        .get(0)
}

async fn is_revoked(world: &World, id: Uuid) -> bool {
    world
        .client
        .query_one(
            "SELECT revoked_at IS NOT NULL FROM mcp_tokens WHERE id = $1",
            &[&id],
        )
        .await
        .unwrap()
        .get(0)
}

/// The trigger's scope is ONE user in ONE cluster, and a bulk statement fires it per row: demoting one
/// member revokes only the tokens he minted in THAT cluster (his token in a second cluster and another
/// member's token stay), a bulk demotion revokes every demoted member's tokens, and a bulk statement that
/// writes the same role changes nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_trigger_is_scoped_per_cluster_and_per_user_and_bulk_updates_fire_per_row() {
    let world = World::create().await;
    let second = SeedUser::new("second-admin@mcp.test");
    second.insert(&world.client).await;
    world.licence(world.other_server, Some("Total")).await;
    world
        .exec(&format!(
            "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES \
               ('{0}', '{1}', 'Admin'), ('{2}', '{3}', 'Admin'), ('{2}', '{1}', 'Admin')",
            world.cluster, second.id, world.other_cluster, world.admin.id
        ))
        .await;
    let (a_here, a_here_id) = world.mint(&world.admin, &[world.server]).await;
    let (a_there, a_there_id) = world
        .mint_in(world.other_cluster, &world.admin, &[world.other_server])
        .await;
    let (s_here, s_here_id) = world.mint(&second, &[world.server]).await;
    let (s_there, s_there_id) = world
        .mint_in(world.other_cluster, &second, &[world.other_server])
        .await;

    // the same role everywhere: nothing
    world.exec("UPDATE cluster_members SET role = role").await;
    world
        .exec("UPDATE cluster_members SET role = 'Admin' WHERE role = 'Admin'")
        .await;
    for id in [a_here_id, a_there_id, s_here_id, s_there_id] {
        assert!(!is_revoked(&world, id).await);
    }
    // one member, one cluster
    set_role(&world, world.admin.id, "Manager").await;
    assert!(is_revoked(&world, a_here_id).await);
    assert_eq!(
        revoked_reason(&world, a_here_id).await.as_deref(),
        Some("member_role_changed")
    );
    for id in [a_there_id, s_here_id, s_there_id] {
        assert!(
            !is_revoked(&world, id).await,
            "another cluster or another member"
        );
    }
    assert_eq!(
        read_call(&world, a_here.expose()).await,
        Err(Denial::TokenRevoked)
    );
    let there = authz::authorize_call(
        &world.app.state,
        Some(a_there.expose()),
        world.other_server,
        FS_READ,
        None,
    )
    .await;
    assert!(
        there.is_ok(),
        "his token in the other cluster still works: {there:?}"
    );
    // a bulk statement over a whole cluster
    world
        .exec(&format!(
            "UPDATE cluster_members SET role = 'Viewer' WHERE cluster_id = '{}'",
            world.cluster
        ))
        .await;
    assert!(is_revoked(&world, s_here_id).await);
    assert!(!is_revoked(&world, s_there_id).await);
    assert!(read_call(&world, s_here.expose()).await.is_err());
    let there = authz::authorize_call(
        &world.app.state,
        Some(s_there.expose()),
        world.other_server,
        FS_READ,
        None,
    )
    .await;
    assert!(there.is_ok(), "{there:?}");
}

/// A membership written through `INSERT .. ON CONFLICT DO UPDATE` (the shape of a sync or an import): the
/// same role changes nothing, another role revokes, and a plain re-insert after a delete revives nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_an_upsert_of_a_membership_follows_the_same_rule() {
    let world = World::create().await;
    let (tok, id) = world.mint(&world.admin, &[world.server]).await;
    let upsert = |role: &'static str| {
        let sql = format!(
            "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ('{}', '{}', '{role}') \
             ON CONFLICT (cluster_id, user_id) DO UPDATE SET role = EXCLUDED.role",
            world.cluster, world.admin.id
        );
        let client = &world.client;
        async move { client.batch_execute(&sql).await.unwrap() }
    };
    upsert("Admin").await;
    assert!(!is_revoked(&world, id).await, "an upsert of the same role");
    assert!(read_call(&world, tok.expose()).await.is_ok());
    upsert("Owner").await;
    assert!(is_revoked(&world, id).await, "a promotion also revokes");
    assert_eq!(
        read_call(&world, tok.expose()).await,
        Err(Denial::TokenRevoked)
    );
}

/// Deleting the account or the cluster of a member who has tokens and grants raises no error from the
/// trigger (the cascade of the foreign keys and the trigger's own UPDATE meet on the same rows) and leaves
/// no token, grant or setting of that member or cluster behind.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_deleting_a_member_or_a_cluster_with_tokens_runs_through_the_cascade_and_the_trigger() {
    let world = World::create().await;
    let (_, admin_token) = world.mint(&world.admin, &[world.server]).await;
    let (_, viewer_token) = world.mint(&world.viewer, &[world.server]).await;
    // the account of a member, the membership row still there: the cascade deletes both
    world
        .client
        .batch_execute(&format!(
            "DELETE FROM app_users WHERE id = '{}'",
            world.admin.id
        ))
        .await
        .expect("deleting an account that is a member with tokens");
    for (table, column, id) in [("mcp_tokens", "id", admin_token)] {
        let left: i64 = world
            .client
            .query_one(
                &format!("SELECT count(*) FROM {table} WHERE {column} = $1"),
                &[&id],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(left, 0);
    }
    assert_eq!(
        world
            .scalar(&format!(
                "SELECT count(*)::text FROM mcp_token_grants WHERE token_id = '{admin_token}'"
            ))
            .await,
        "0"
    );
    // the cluster, with a member's live token in it
    world
        .client
        .batch_execute(&format!(
            "DELETE FROM clusters WHERE id = '{}'",
            world.cluster
        ))
        .await
        .expect("deleting a cluster whose members have tokens");
    assert_eq!(
        world
            .scalar(&format!(
                "SELECT count(*)::text FROM mcp_tokens WHERE id = '{viewer_token}'"
            ))
            .await,
        "0"
    );
    // and the owner of a cluster (clusters.owner_id cascades to the cluster and its members)
    let (_, other_token) = world
        .mint_in(
            world.other_cluster,
            &world.other_owner,
            &[world.other_server],
        )
        .await;
    world
        .client
        .batch_execute(&format!(
            "DELETE FROM app_users WHERE id = '{}'",
            world.other_owner.id
        ))
        .await
        .expect("deleting the owner of a cluster");
    assert_eq!(
        world
            .scalar(&format!(
                "SELECT count(*)::text FROM mcp_tokens WHERE id = '{other_token}'"
            ))
            .await,
        "0"
    );
}

/// QA-A3-11 (LOW, latent). The trigger watches `cluster_members` only. The OWNER's role is
/// `clusters.owner_id`, and a change of it is not a demotion the trigger sees: the old owner's token is
/// not revoked when ownership moves away, and works again, unrevoked, if ownership comes back. (No
/// production statement changes `owner_id` today; the rule must be kept when a transfer route is built:
/// revoke the old owner's tokens in that statement.) FIXED in the QA-fix batch.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_transfer_of_the_cluster_owner_revokes_the_tokens_of_both_owners() {
    let world = World::create().await;
    let (tok, id) = world.mint(&world.owner, &[world.server]).await;
    let (admin_tok, admin_id) = world.mint(&world.admin, &[world.server]).await;
    let (viewer_tok, viewer_id) = world.mint(&world.viewer, &[world.server]).await;
    assert!(read_call(&world, tok.expose()).await.is_ok());
    // an update that names the owner but does not change it revokes nothing
    world
        .exec(&format!(
            "UPDATE clusters SET owner_id = owner_id, name = name || '' WHERE id = '{}'",
            world.cluster
        ))
        .await;
    assert!(!is_revoked(&world, id).await);
    world
        .exec(&format!(
            "UPDATE clusters SET owner_id = '{}' WHERE id = '{}'",
            world.admin.id, world.cluster
        ))
        .await;
    assert_eq!(
        read_call(&world, tok.expose()).await,
        Err(Denial::TokenRevoked),
        "the old owner's token is revoked, not only refused by the live check"
    );
    assert_eq!(
        revoked_reason(&world, id).await.as_deref(),
        Some("owner_changed")
    );
    // the new owner's token minted as an Admin is revoked too: his role changed
    assert!(is_revoked(&world, admin_id).await);
    assert_eq!(
        revoked_reason(&world, admin_id).await.as_deref(),
        Some("owner_changed")
    );
    let _ = admin_tok;
    // a third member is not touched
    assert!(!is_revoked(&world, viewer_id).await);
    let _ = viewer_tok;
    // and ownership coming back does not revive the old token
    world
        .exec(&format!(
            "UPDATE clusters SET owner_id = '{}' WHERE id = '{}'",
            world.owner.id, world.cluster
        ))
        .await;
    assert_eq!(
        read_call(&world, tok.expose()).await,
        Err(Denial::TokenRevoked),
        "the old token stays revoked"
    );
    // a token minted after the transfer works
    let (fresh, _) = world.mint(&world.owner, &[world.server]).await;
    assert!(read_call(&world, fresh.expose()).await.is_ok());
}

/// Q3 at the primitive: who may create a grant. The explicit `Owner` row and `clusters.owner_id` may; a
/// platform admin, a grant holder, an Admin and a Viewer may not; a user who is an Owner of ANOTHER
/// cluster may not. QA-A3-13 (INFO): the primitive does not look at the user's own standing, so a
/// deleted or blocked explicit Owner (a member row, not `owner_id`) is still "may grant": the A4 handler
/// must call it after `require_user`, which refuses them.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_who_may_grant_is_the_explicit_owner_in_good_standing() {
    let world = World::create().await;
    let may = |user: Uuid, cluster: Uuid| {
        let client = &world.client;
        async move {
            authz::explicit_owner_may_grant(Db::new(client), cluster, user)
                .await
                .unwrap()
        }
    };
    assert!(may(world.owner.id, world.cluster).await);
    assert!(!may(world.admin.id, world.cluster).await);
    assert!(!may(world.viewer.id, world.cluster).await);
    assert!(!may(world.platform_admin.id, world.cluster).await);
    assert!(!may(world.grant_holder.id, world.cluster).await);
    assert!(
        !may(world.other_owner.id, world.cluster).await,
        "an owner of another cluster"
    );
    assert!(!may(Uuid::new_v4(), world.cluster).await);
    assert!(
        !may(world.owner.id, Uuid::new_v4()).await,
        "a cluster that does not exist"
    );
    // an explicit Owner by membership, then deleted: the primitive still says yes
    set_role(&world, world.admin.id, "Owner").await;
    assert!(may(world.admin.id, world.cluster).await);
    world
        .exec(&format!(
            "UPDATE app_users SET deleted_at = now() WHERE id = '{}'",
            world.admin.id
        ))
        .await;
    assert!(
        !may(world.admin.id, world.cluster).await,
        "a deleted user is no grantor, whoever asked first (QA-A3-13)"
    );
    // blocked and platform-paused are refused too, and a restored user is a grantor again
    world
        .exec(&format!(
            "UPDATE app_users SET deleted_at = NULL, blocked_at = now() WHERE id = '{}'",
            world.admin.id
        ))
        .await;
    assert!(!may(world.admin.id, world.cluster).await, "blocked");
    world
        .exec(&format!(
            "UPDATE app_users SET blocked_at = NULL, platform_paused = TRUE WHERE id = '{}'",
            world.admin.id
        ))
        .await;
    assert!(!may(world.admin.id, world.cluster).await, "paused");
    world
        .exec(&format!(
            "UPDATE app_users SET platform_paused = FALSE WHERE id = '{}'",
            world.admin.id
        ))
        .await;
    assert!(may(world.admin.id, world.cluster).await, "in good standing");
    world
        .exec(&format!(
            "UPDATE app_users SET deleted_at = now() WHERE id = '{}'",
            world.admin.id
        ))
        .await;
    // the cluster of a deleted owner is hidden from every explicit owner
    world
        .exec(&format!(
            "UPDATE app_users SET deleted_at = now() WHERE id = '{}'",
            world.owner.id
        ))
        .await;
    assert!(!may(world.admin.id, world.cluster).await);
}

// ===========================================================================
// (5) Hello.capabilities, end to end through the gate
// ===========================================================================

/// What the agent said at its last admitted Hello is what the gate reads: the exact capability grants, the
/// near-misses do not (case, blanks, NUL, a homoglyph, a version), a list whose 33rd entry is the
/// capability does not, a 65-byte entry before it does not hide it, and an agent that stops advertising it
/// is refused at the very next call after its Hello (`agent_incapable`, 409).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_gate_follows_the_last_hello_and_matches_the_capability_exactly() {
    use crate::mcp::capabilities::record_hello_capabilities;
    let world = World::create().await;
    let (tok, _) = world.mint(&world.owner, &[world.server]).await;
    let say = |list: Vec<String>| {
        let (client, server) = (&world.client, world.server);
        async move { record_hello_capabilities(Db::new(client), server, &list).await }
    };
    let strings = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    say(strings(&["mcp_fs_v1"])).await;
    assert!(read_call(&world, tok.expose()).await.is_ok());
    for near in [
        "MCP_FS_V1",
        "mcp_fs_v1 ",
        " mcp_fs_v1",
        "mcp_fs_v1\0",
        "mcp_fs_v1\n",
        "mcp_fs_v2",
        "mcp_fs",
        "mcp-fs-v1",
        "mcp_fs_v\u{0661}",
        "mcp_fs_v1\u{200b}",
        "\u{ff4d}cp_fs_v1",
    ] {
        say(strings(&[near])).await;
        assert_eq!(
            read_call(&world, tok.expose()).await,
            Err(Denial::AgentIncapable),
            "{near:?}"
        );
    }
    // the 33rd entry is not read; the 32nd is; empties and oversize entries count toward the 32
    let mut list: Vec<String> = (0..32).map(|i| format!("c{i}")).collect();
    list.push("mcp_fs_v1".into());
    say(list).await;
    assert_eq!(
        read_call(&world, tok.expose()).await,
        Err(Denial::AgentIncapable)
    );
    let mut list: Vec<String> = (0..31).map(|i| format!("c{i}")).collect();
    list.push("mcp_fs_v1".into());
    say(list).await;
    assert!(read_call(&world, tok.expose()).await.is_ok());
    say(vec!["x".repeat(65), "mcp_fs_v1".into()]).await;
    assert!(
        read_call(&world, tok.expose()).await.is_ok(),
        "an oversize entry hides nothing"
    );
    // duplicates of the capability collapse and keep it
    say(vec!["mcp_fs_v1".into(); 40]).await;
    assert!(read_call(&world, tok.expose()).await.is_ok());
    // the agent stops advertising it (a downgrade): refused at the next call
    say(Vec::new()).await;
    assert_eq!(
        read_call(&world, tok.expose()).await,
        Err(Denial::AgentIncapable)
    );
    let stored: Vec<String> = world
        .client
        .query_one(
            "SELECT agent_capabilities FROM servers WHERE id = $1",
            &[&world.server],
        )
        .await
        .unwrap()
        .get(0);
    assert!(stored.is_empty());
    // what is stored is what the gate reads, and nothing else shows it: the server API has no such field
    let bearer = world.app.stub.mint(&world.owner.token_spec());
    let answer = world
        .app
        .fetch(
            TestRequest::new(
                "GET",
                &format!("/api/clusters/{}/servers/{}", world.cluster, world.server),
            )
            .bearer_fresh(&bearer),
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text());
    assert!(
        !answer.text().to_lowercase().contains("capabilit"),
        "{}",
        answer.text()
    );
}

// ===========================================================================
// (6) the audit
// ===========================================================================

fn record<'a>(world: &World, token_id: Uuid, name: &'a str) -> CallRecord<'a> {
    CallRecord {
        cluster_id: world.cluster,
        minting_user: world.owner.id,
        token_id,
        token_name: name,
        server_id: Some(world.server),
        tool: "read_file",
        outcome: Outcome::Ok,
        reason: None,
        path: Some("/var/log/app.log"),
        offset: Some(0),
        length: Some(100),
        bytes: Some(42),
        sha256: Some("0f"),
        duration_ms: 3,
        coalesced: 0,
        ip: None,
    }
}

/// QA-A3-14 (MEDIUM), FIXED: the row of a performed call is written BEFORE the call (`started`, no bytes, no
/// digest) and finished AFTER it with what the call really did. The scenario of the finding: a call whose
/// caller would have "claimed" 42 bytes and a digest fails and returns nothing; the row says `error`, and
/// carries neither bytes nor digest. (The full matrix, including a finish that cannot be written, is
/// `mcp_store_tests::a_performed_call_has_one_row_started_before_and_finished_after`.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_audit_row_of_a_failed_call_says_error_and_claims_nothing_the_call_did_not_return() {
    let world = World::create().await;
    let (plain, _) = world.mint(&world.owner, &[world.server]).await;
    let granted = read_call(&world, plain.expose()).await.expect("granted");
    let request = audit::CallRequest {
        tool: "read_file",
        path: Some("/var/log/app.log"),
        offset: Some(0),
        length: Some(100),
        ip: None,
    };
    let outcome: Result<Result<u8, &str>, _> = audit::audited(
        Db::new(&world.client),
        &granted,
        &request,
        async |_permit| {
            (
                Err("the agent did not answer"),
                audit::CallOutcome::error("mcp_fs_timeout"),
            )
        },
    )
    .await;
    assert_eq!(outcome, Ok(Err("the agent did not answer")));
    let meta: serde_json::Value =
        serde_json::from_str(&world.scalar("SELECT metadata::text FROM audit_log").await).unwrap();
    assert_eq!(meta["status"], "error", "the row tells how the call ended");
    assert_eq!(meta["reason"], "mcp_fs_timeout");
    assert!(meta.get("bytes").is_none() && meta.get("sha256").is_none());
    assert_eq!(
        world.scalar("SELECT count(*)::text FROM audit_log").await,
        "1",
        "one row per call"
    );
}

/// Hostile text in the record never breaks the row: NUL, newlines, bidi controls and a megabyte of path
/// are cleaned or cut to their bounds, the row is written (a NUL would make the JSONB insert fail, and
/// the audit is fail closed: every such call would be refused).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_hostile_text_in_a_record_is_cleaned_and_bounded_so_the_row_is_written() {
    let world = World::create().await;
    let (_, id) = world.mint(&world.owner, &[world.server]).await;
    let long_path = "é".repeat(1_000_000);
    let long_sha = "f".repeat(500);
    let mut hostile = record(&world, id, "na\0me\nx");
    hostile.tool = "read\0_file\r\n";
    hostile.path = Some(&long_path);
    hostile.sha256 = Some(&long_sha);
    audit::write(Db::new(&world.client), &hostile)
        .await
        .expect("the row");
    let row = world
        .client
        .query_one(
            "SELECT metadata::text, length(metadata::text) FROM audit_log",
            &[],
        )
        .await
        .unwrap();
    let meta: serde_json::Value = serde_json::from_str(&row.get::<_, String>(0)).unwrap();
    assert_eq!(meta["tokenName"], "na?me?x");
    assert_eq!(meta["tool"], "read?_file??");
    assert_eq!(meta["path"].as_str().unwrap().chars().count(), 1024);
    assert_eq!(meta["sha256"].as_str().unwrap().len(), 64);
    assert!(row.get::<_, i32>(1) < 8 * 1024, "the metadata is bounded");
}

/// QA-A3-15 (LOW, for A5). The `ip` of a record is stored as given: a NUL makes the insert fail (so, the
/// audit being fail closed, EVERY call from that address is `unavailable`: a client that can choose the
/// text of the address, for instance through a forwarded-for header read without validation, can switch
/// its own access off, or the access of a shared address), and a megabyte is stored in full in every row.
/// A3 never validates it: the endpoint must pass an address that `client_ip` produced, which is a parsed
/// `IpAddr`. FIXED in the QA-fix batch: the row stores an address only when it parses (canonical form), and
/// NULL for any other text, so no text can fail the row or fill it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_ip_of_a_record_is_stored_only_when_it_is_an_address() {
    let world = World::create().await;
    let (_, id) = world.mint(&world.owner, &[world.server]).await;
    let big = "9".repeat(2 * 1024 * 1024);
    for (given, stored) in [
        ("203.0.113.9\0", None),
        ("203.0.113.9", Some("203.0.113.9")),
        ("2001:0db8:0:0:0:0:0:1", Some("2001:db8::1")),
        ("10.0.0.1, 10.0.0.2", None),
        ("'; DROP TABLE audit_log; --", None),
        (big.as_str(), None),
    ] {
        world.exec("DELETE FROM audit_log").await;
        let mut rec = record(&world, id, "ci bot");
        rec.ip = Some(given);
        audit::write(Db::new(&world.client), &rec)
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "the row must be written for {:?}: {e:?}",
                    &given[..given.len().min(30)]
                )
            });
        let row = world
            .client
            .query_one("SELECT ip FROM audit_log", &[])
            .await
            .unwrap();
        assert_eq!(
            row.get::<_, Option<String>>(0).as_deref(),
            stored,
            "{:?}",
            &given[..given.len().min(30)]
        );
    }
}

/// The audit read through the REAL route: an `McpToken` row shows the token's name, and neither the human's
/// e-mail nor his id appears anywhere in the row; an Admin of the cluster reads it, a Viewer is refused;
/// the rows of other actors keep the e-mail.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_audit_route_never_shows_the_human_behind_an_mcp_row() {
    let world = World::create().await;
    let (_, id) = world.mint(&world.owner, &[world.server]).await;
    audit::write(
        Db::new(&world.client),
        &record(&world, id, "nightly report"),
    )
    .await
    .unwrap();
    // a row whose metadata has no name, and one with a name that is not text
    world
        .exec(&format!(
            "INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type, metadata) VALUES \
               ('{0}', 'McpToken', '{1}', 'McpCall', 'Server', '{{}}'::jsonb), \
               ('{0}', 'McpToken', '{1}', 'McpCall', 'Server', '{{\"tokenName\": 7}}'::jsonb), \
               ('{0}', 'McpToken', '{1}', 'McpCall', 'Server', NULL)",
            world.cluster, world.owner.id
        ))
        .await;
    for (who, expected) in [
        (&world.owner, 200),
        (&world.admin, 200),
        (&world.viewer, 403),
    ] {
        let bearer = world.app.stub.mint(&who.token_spec());
        let answer = world
            .app
            .fetch(
                TestRequest::new("GET", &format!("/api/clusters/{}/audit", world.cluster))
                    .bearer_fresh(&bearer),
            )
            .await;
        assert_eq!(answer.status.as_u16(), expected, "{}", answer.text());
        if expected != 200 {
            continue;
        }
        let text = answer.text();
        assert!(
            !text.contains("owner@mcp.test"),
            "the human's e-mail is in the answer: {text}"
        );
        assert!(
            !text.contains(&world.owner.id.to_string()),
            "the human's id is in the answer"
        );
        let body = answer.json();
        let items = body["items"].as_array().unwrap();
        assert_eq!(items.len(), 4);
        let labels: Vec<&str> = items
            .iter()
            .map(|i| i["actorId"].as_str().unwrap())
            .collect();
        assert!(labels.contains(&"MCP token: nightly report"), "{labels:?}");
        assert_eq!(
            labels.iter().filter(|l| **l == "MCP token").count(),
            3,
            "{labels:?}"
        );
    }
}

// ===========================================================================
// (6) retention boundaries
// ===========================================================================

/// The 180-day rule at its edges, with hours: a row of `Mcp...` 1 hour inside 180 days stays, 1 hour past
/// it goes; every other action 1 hour inside the global setting stays, 1 hour past goes; a longer global
/// setting (365) wins for the Mcp rows too and a shorter one (7) does not shorten them; `count_due` and the
/// run agree on what is due; a dry-run style count changes nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_retention_edges_in_hours_and_the_global_setting_interplay() {
    use crate::audit_retention::RunLimits;
    use crate::audit_retention_test_support::{count_due, run_once};
    let world = World::create().await;
    let seed = |action: &'static str, hours: i32| {
        let (client, cluster, actor) = (&world.client, world.cluster, world.owner.id);
        async move {
            client
                .execute(
                    "INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type, created_at) \
                     VALUES ($1, 'User', $2, $3, 'Server', NOW() - make_interval(hours => $4))",
                    &[&cluster, &actor, &action, &hours],
                )
                .await
                .unwrap();
        }
    };
    let remaining = |action: &'static str| {
        let client = &world.client;
        async move {
            client
                .query_one(
                    "SELECT count(*) FROM audit_log WHERE action = $1",
                    &[&action],
                )
                .await
                .unwrap()
                .get::<_, i64>(0)
        }
    };
    let limits = RunLimits {
        batch_rows: 10,
        max_rows_per_run: 1000,
        pause: Duration::ZERO,
        statement_timeout: Duration::from_secs(30),
    };
    let day = 24;
    // global 30: Mcp edges at 180 days, others at 30
    for (action, hours) in [
        ("McpCall", 180 * day - 1),
        ("McpCall", 180 * day + 1),
        ("McpTokenCreate", 179 * day),
        ("McpTokenRevoke", 181 * day),
        ("TerminalOpen", 30 * day - 1),
        ("TerminalOpen", 30 * day + 1),
        ("XMcpCall", 31 * day),
        ("Mcp", 100 * day),
        ("", 31 * day),
    ] {
        seed(action, hours).await;
    }
    let due = count_due(&world.client, 30).await.unwrap();
    // due: McpCall(180d+1h), McpTokenRevoke(181d), TerminalOpen(30d+1h), XMcpCall, '' = 5
    assert_eq!(due.rows, 5, "{due:?}");
    let outcome = run_once(&world.client, 30, &limits).await;
    assert!(!outcome.failed);
    assert_eq!(outcome.deleted, 5, "{outcome:?}");
    assert_eq!(remaining("McpCall").await, 1);
    assert_eq!(remaining("McpTokenCreate").await, 1);
    assert_eq!(remaining("McpTokenRevoke").await, 0);
    assert_eq!(remaining("TerminalOpen").await, 1);
    assert_eq!(remaining("XMcpCall").await, 0);
    assert_eq!(
        remaining("Mcp").await,
        1,
        "the bare prefix is an Mcp action"
    );
    assert_eq!(count_due(&world.client, 30).await.unwrap().rows, 0);

    // global 7: nothing shortens the Mcp rows
    seed("TerminalOpen", 8 * day).await;
    seed("McpCall", 100 * day).await;
    assert_eq!(
        count_due(&world.client, 7).await.unwrap().rows,
        2,
        "TerminalOpen(30d-1h), TerminalOpen(8d)"
    );
    let outcome = run_once(&world.client, 7, &limits).await;
    assert_eq!(outcome.deleted, 2, "{outcome:?}");
    assert_eq!(remaining("McpCall").await, 2);

    // global 365: the Mcp rows go with everything else, not at 180
    seed("McpCall", 200 * day).await;
    seed("McpCall", 366 * day).await;
    seed("TerminalOpen", 364 * day).await;
    seed("TerminalOpen", 366 * day).await;
    let outcome = run_once(&world.client, 365, &limits).await;
    assert_eq!(outcome.deleted, 2, "{outcome:?}");
    assert_eq!(
        remaining("McpCall").await,
        3,
        "the 200-day row stays under a 365-day setting"
    );
    assert_eq!(remaining("TerminalOpen").await, 1);
    // 0 days is refused (retention off is the worker's switch, not a cutoff of "now")
    let zero = run_once(&world.client, 0, &limits).await;
    assert_eq!(zero.deleted, 0);
    assert_eq!(remaining("McpCall").await, 3);
}

// ===========================================================================
// (4) schema on a database that has data
// ===========================================================================

/// An existing database (users, clusters, members, servers, a licence, audit rows) that does not yet have
/// the A3 objects is migrated by the business schema script: the data is untouched, the objects appear,
/// the result is the same catalogue as a database created by the script from nothing, the trigger works
/// at once, a second and a third run change nothing, and the script run inside one transaction (as the
/// start-up does) is atomic.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_schema_script_upgrades_a_database_with_data_without_touching_it() {
    let world = World::create().await;
    world
        .exec(&format!(
            "INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type) \
               VALUES ('{}', 'User', '{}', 'CreateCluster', 'Cluster')",
            world.cluster, world.owner.id
        ))
        .await;
    let fresh = fingerprint(&world).await;
    let data_before = data_counts(&world).await;
    // the shape of the database before this slice: no A3 object at all
    world
        .exec(
            "DROP TRIGGER trg_mcp_owner_changed ON clusters; \
             DROP FUNCTION mcp_revoke_tokens_of_changed_owner(); \
             DROP TRIGGER trg_mcp_server_rehomed ON servers; \
             DROP FUNCTION mcp_reset_server_on_rehome(); \
             DROP TRIGGER trg_mcp_member_changed ON cluster_members; \
             DROP FUNCTION mcp_revoke_tokens_of_changed_member(); \
             DROP TABLE mcp_token_grants; DROP TABLE mcp_tokens; DROP TABLE server_mcp_settings; \
             ALTER TABLE servers DROP COLUMN agent_capabilities;",
        )
        .await;
    assert_ne!(fingerprint(&world).await, fresh, "the old shape differs");
    // upgrade
    world.exec(crate::BUSINESS_SCHEMA_SQL).await;
    assert_eq!(
        fingerprint(&world).await,
        fresh,
        "the same catalogue as a fresh database"
    );
    let mut after = data_counts(&world).await;
    after.retain(|(table, _)| !table.starts_with("mcp") && table != "server_mcp_settings");
    let mut before = data_before.clone();
    before.retain(|(table, _)| !table.starts_with("mcp") && table != "server_mcp_settings");
    assert_eq!(after, before, "no business row changed");
    // the servers keep every column they had and the new one is empty, NOT NULL
    assert_eq!(
        world
            .scalar(&format!(
                "SELECT cardinality(agent_capabilities)::text FROM servers WHERE id = '{}'",
                world.server
            ))
            .await,
        "0"
    );
    // it works at once: mint, grant, call, demote, refused
    world
        .exec(&format!(
            "INSERT INTO server_mcp_settings (server_id, mode) VALUES ('{}', 'read'); \
             UPDATE servers SET agent_capabilities = ARRAY['mcp_fs_v1'] WHERE id = '{0}'",
            world.server
        ))
        .await;
    let (tok, id) = world.mint(&world.admin, &[world.server]).await;
    assert!(read_call(&world, tok.expose()).await.is_ok());
    set_role(&world, world.admin.id, "Viewer").await;
    assert!(is_revoked(&world, id).await);
    // again, and inside a transaction
    world.exec(crate::BUSINESS_SCHEMA_SQL).await;
    world
        .exec(&format!("BEGIN; {} COMMIT;", crate::BUSINESS_SCHEMA_SQL))
        .await;
    assert_eq!(fingerprint(&world).await, fresh);
}

async fn fingerprint(world: &World) -> String {
    world
        .client
        .query_one(
            "SELECT md5(\
               (SELECT coalesce(string_agg(table_name || ':' || column_name || ':' || data_type || ':' \
                    || is_nullable || ':' || coalesce(column_default, ''), ',' ORDER BY table_name, column_name), '') \
                  FROM information_schema.columns WHERE table_schema = 'public') || '|' || \
               (SELECT coalesce(string_agg(indexdef, ',' ORDER BY indexname), '') \
                  FROM pg_indexes WHERE schemaname = 'public') || '|' || \
               (SELECT coalesce(string_agg(conname || ':' || contype::text || ':' || pg_get_constraintdef(oid), ',' ORDER BY conname), '') \
                  FROM pg_constraint WHERE connamespace = 'public'::regnamespace) || '|' || \
               (SELECT coalesce(string_agg(tgname || ':' || pg_get_triggerdef(oid), ',' ORDER BY tgname), '') \
                  FROM pg_trigger WHERE NOT tgisinternal) || '|' || \
               (SELECT coalesce(string_agg(proname || ':' || md5(prosrc), ',' ORDER BY proname), '') \
                  FROM pg_proc WHERE pronamespace = 'public'::regnamespace))",
            &[],
        )
        .await
        .unwrap()
        .get(0)
}

async fn data_counts(world: &World) -> Vec<(String, i64)> {
    let tables: Vec<String> = world
        .client
        .query(
            "SELECT table_name FROM information_schema.tables \
              WHERE table_schema = 'public' AND table_type = 'BASE TABLE' ORDER BY table_name",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    let mut counts = Vec::new();
    for table in tables {
        let n: i64 = world
            .client
            .query_one(&format!("SELECT count(*) FROM \"{table}\""), &[])
            .await
            .unwrap()
            .get(0);
        counts.push((table, n));
    }
    counts
}

/// The trigger's function is the same after the script ran again with a changed body elsewhere: the
/// script uses `CREATE OR REPLACE FUNCTION`, so a body edited by hand is restored, and the trigger is not
/// duplicated by a second run (`pg_trigger` has one row), also when the trigger was renamed away
/// (a DBA's rename leaves the function in place; the script then adds its own: two triggers fire, and the
/// revocation is idempotent).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_trigger_function_is_restored_and_a_renamed_trigger_is_harmless() {
    let world = World::create().await;
    world
        .exec(
            "CREATE OR REPLACE FUNCTION mcp_revoke_tokens_of_changed_member() RETURNS trigger AS $$ \
             BEGIN RETURN NULL; END $$ LANGUAGE plpgsql",
        )
        .await;
    let (tok, id) = world.mint(&world.admin, &[world.server]).await;
    set_role(&world, world.admin.id, "Viewer").await;
    assert!(
        !is_revoked(&world, id).await,
        "the edited function revokes nothing (control)"
    );
    set_role(&world, world.admin.id, "Admin").await;
    world.exec(crate::BUSINESS_SCHEMA_SQL).await;
    set_role(&world, world.admin.id, "Viewer").await;
    assert!(
        is_revoked(&world, id).await,
        "the script restored the function"
    );
    let _ = tok;
    world
        .exec("ALTER TRIGGER trg_mcp_member_changed ON cluster_members RENAME TO trg_renamed_by_a_dba")
        .await;
    world.exec(crate::BUSINESS_SCHEMA_SQL).await;
    assert_eq!(
        world
            .scalar("SELECT count(*)::text FROM pg_trigger WHERE tgrelid = 'cluster_members'::regclass AND NOT tgisinternal")
            .await,
        "2"
    );
    let (_, second) = world.mint(&world.admin, &[world.server]).await;
    set_role(&world, world.admin.id, "Admin").await;
    assert!(
        is_revoked(&world, second).await,
        "two triggers, one revocation, no error"
    );
}

/// QA-A3-16 (LOW, latent). A server that is RE-HOMED (its `cluster_id` changes; no production statement does
/// it today) keeps its `server_mcp_settings` row: the mode (`read`), the time box and the cloud ROOTS that
/// the old cluster's owner chose. The new cluster's owner mints a token and grants it, and the call is
/// granted with the OLD owner's mode and roots, though the new owner never switched MCP on for it. The
/// grants of the old cluster's tokens stay too (dead while the server is away, live again if it comes
/// back). A move should reset the settings to `off`/empty and drop the grants in the same statement.
/// FIXED in the QA-fix batch.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_rehomed_server_starts_again_for_its_new_owner() {
    let world = World::create().await;
    let (old, old_id) = world.mint(&world.owner, &[world.server]).await;
    assert!(read_call(&world, old.expose()).await.is_ok());
    world
        .exec(&format!(
            "UPDATE servers SET cluster_id = '{}' WHERE id = '{}'",
            world.other_cluster, world.server
        ))
        .await;
    assert_eq!(
        read_call(&world, old.expose()).await,
        Err(Denial::ServerNotFound)
    );
    // the other cluster's owner mints and grants; nobody set a mode for him
    let (fresh, _) = world
        .mint_in(world.other_cluster, &world.other_owner, &[world.server])
        .await;
    let granted = authz::authorize_call(
        &world.app.state,
        Some(fresh.expose()),
        world.server,
        FS_READ,
        None,
    )
    .await;
    assert_eq!(
        granted,
        Err(Denial::ModeOff),
        "the new owner never switched MCP on for this server"
    );
    // the settings were reset by the move: off, no time box, no roots; the old grant is gone
    let settings = world
        .client
        .query_one(
            "SELECT mode, full_until IS NULL AS no_box, roots::text AS roots \
               FROM server_mcp_settings WHERE server_id = $1",
            &[&world.server],
        )
        .await
        .unwrap();
    assert_eq!(settings.get::<_, String>("mode"), "off");
    assert!(settings.get::<_, bool>("no_box"));
    assert_eq!(settings.get::<_, String>("roots"), "[]");
    assert_eq!(
        world
            .scalar(&format!(
                "SELECT count(*)::text FROM mcp_token_grants WHERE token_id = '{old_id}'"
            ))
            .await,
        "0",
        "the grants of the previous cluster's tokens are dropped"
    );
    // the new owner chooses his own: switched on, the call is granted with HIS mode, and no roots
    world
        .exec(&format!(
            "UPDATE server_mcp_settings SET mode = 'read' WHERE server_id = '{}'",
            world.server
        ))
        .await;
    let granted = authz::authorize_call(
        &world.app.state,
        Some(fresh.expose()),
        world.server,
        FS_READ,
        None,
    )
    .await
    .expect("granted once the new owner switched it on");
    assert_eq!(granted.roots_json(), Some("[]"));
    // an update that does not move the server resets nothing
    world
        .exec(&format!(
            "UPDATE servers SET cluster_id = cluster_id, name = name || '' WHERE id = '{}'",
            world.server
        ))
        .await;
    assert_eq!(
        world
            .scalar(&format!(
                "SELECT mode FROM server_mcp_settings WHERE server_id = '{}'",
                world.server
            ))
            .await,
        "read"
    );
}

/// QA-A3-04 (LOW, the dev's residual 2 measured) and QA-3 of the A4/A5 QA (fixed). One anonymous sender of
/// five well-formed unknown tokens (the budget is set to 5 here; 60 by default) used to brake the whole
/// process: the next calls of a VALID token were limited to the braked rate (1 a second here; 10 by
/// default) for the rest of the minute, and the valid token was told `rate_limited` although it did nothing
/// wrong. The brake now applies to credentials that FAIL and only to those this process has not seen valid
/// (`KnownTokens`): the same five strangers (with no known source: the process count, at the plain
/// budget) brake the NEXT stranger, and the valid token is served every time (ten of ten), while a token
/// the process never saw is, as a documented residual, asked of the brake.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_five_unknown_tokens_no_longer_throttle_a_valid_token() {
    let world = World::create_with(&[
        ("MCP_ENABLED", "1"),
        ("MCP_INVALID_TOKENS_PER_MIN", "5"),
        ("MCP_BRAKED_LOOKUPS_PER_SEC", "1"),
    ])
    .await;
    let (live, _) = world.mint(&world.owner, &[world.server]).await;
    assert!(read_call(&world, live.expose()).await.is_ok(), "control");
    for _ in 0..5 {
        let stranger = token::generate().unwrap();
        assert_eq!(
            read_call(&world, stranger.expose()).await,
            Err(Denial::InvalidToken)
        );
    }
    // the brake is on: a sixth stranger, and a burst of them, are refused by it (429), not looked up
    let mut braked = 0;
    for _ in 0..6 {
        let stranger = token::generate().unwrap();
        if matches!(
            read_call(&world, stranger.expose()).await,
            Err(Denial::RateLimited(_))
        ) {
            braked += 1;
        }
    }
    assert!(braked >= 4, "the flood was not braked: {braked} of 6");
    // and the valid token is served every time
    let mut ok = 0;
    for _ in 0..10 {
        match read_call(&world, live.expose()).await {
            Ok(_) => ok += 1,
            other => panic!("the valid token was refused while strangers were braked: {other:?}"),
        }
    }
    assert_eq!(ok, 10);
}

/// QA-A3-03 (INFO). The rows of the MCP audit have the lifetime of the cluster, not 180 days: `audit_log`
/// is `ON DELETE CASCADE` from `clusters`, so the evidence of what an AI client read on a customer's host
/// is deleted with the cluster (a cluster Owner can delete it, or the owner's account). The retention
/// decision Q8 covers the time-based deletion only. Pins today's behaviour.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_mcp_audit_rows_die_with_their_cluster_today() {
    let world = World::create().await;
    let (_, id) = world.mint(&world.owner, &[world.server]).await;
    audit::write(Db::new(&world.client), &record(&world, id, "ci bot"))
        .await
        .unwrap();
    assert_eq!(
        world.scalar("SELECT count(*)::text FROM audit_log").await,
        "1"
    );
    world
        .exec(&format!(
            "DELETE FROM clusters WHERE id = '{}'",
            world.cluster
        ))
        .await;
    assert_eq!(
        world.scalar("SELECT count(*)::text FROM audit_log").await,
        "0"
    );
}

/// Timing, informational: the three refusals of a token that is not live (unknown, revoked, expired) each
/// cost one lookup; their medians over 150 calls are within a small factor of each other, so the answer's
/// TIME tells no more than its code does (the code differs by design, and only a holder of the token can
/// get past `invalid_token`: the lookup key is the SHA-256 of 256 random bits). The numbers go to stderr.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_unknown_revoked_and_expired_tokens_cost_about_the_same() {
    let world = World::create_with(&[
        ("MCP_ENABLED", "1"),
        ("MCP_INVALID_TOKENS_PER_MIN", "1000000"),
        // (a revoked token is charged to its own bucket since QA-A3-10: the budget is raised here so that
        // the timing of 150 refusals is the timing of the refusal, not of the limiter)
        ("MCP_CALLS_PER_MIN", "1000000"),
    ])
    .await;
    let (revoked, revoked_id) = world.mint(&world.owner, &[world.server]).await;
    let (expired, expired_id) = world.mint(&world.owner, &[world.server]).await;
    world
        .exec(&format!(
            "UPDATE mcp_tokens SET revoked_at = now() WHERE id = '{revoked_id}'; \
             UPDATE mcp_tokens SET expires_at = now() - interval '1 minute' WHERE id = '{expired_id}'"
        ))
        .await;
    let unknown = token::generate().unwrap();
    let mut medians = Vec::new();
    for (label, plain, expected) in [
        ("unknown", unknown.expose(), Denial::InvalidToken),
        ("revoked", revoked.expose(), Denial::TokenRevoked),
        ("expired", expired.expose(), Denial::TokenExpired),
    ] {
        let mut micros = Vec::new();
        for _ in 0..150 {
            let started = Instant::now();
            let answer = read_call(&world, plain).await;
            micros.push(started.elapsed().as_micros());
            assert_eq!(answer, Err(expected), "{label}");
        }
        micros.sort_unstable();
        medians.push((label, micros[micros.len() / 2]));
    }
    eprintln!("QA timing (median microseconds per refused call): {medians:?}");
    let (min, max) = (
        medians.iter().map(|m| m.1).min().unwrap().max(1),
        medians.iter().map(|m| m.1).max().unwrap(),
    );
    assert!(max < min * 6, "the refusals differ in cost: {medians:?}");
}

// ===========================================================================
// (2) token generation, plain tier
// ===========================================================================

/// 2000 generated tokens: each has the documented shape (`vzm_`, a 6 character public id and 43
/// base64url characters, no padding), all are different, the stored prefix is the first 10 characters
/// (`vzm_` and the public id: none of the secret), the hash is the SHA-256 of the whole text, and `Debug`
/// never prints the plain token. The lifetime is clamped whatever is asked.
#[test]
fn qa_generated_tokens_have_the_documented_shape_are_distinct_and_never_print_themselves() {
    use sha2::{Digest, Sha256};
    let mut seen = std::collections::HashSet::new();
    for _ in 0..2000 {
        let generated = token::generate().unwrap();
        let plain = generated.expose();
        assert!(token::looks_like_token(plain), "{plain}");
        assert_eq!(plain.len(), 53);
        assert!(!plain.contains('='));
        assert_eq!(generated.prefix, plain[..10]);
        // QA-A3-17: the prefix that the list shows is `vzm_` and the public id, none of the secret
        assert_eq!(generated.prefix.len(), 10);
        assert_eq!(
            generated.hash.to_vec(),
            Sha256::digest(plain.as_bytes()).to_vec()
        );
        assert!(
            seen.insert(plain.to_string()),
            "a token was generated twice"
        );
        assert!(!format!("{generated:?}").contains(&plain[4..]));
        assert!(!format!("{generated:#?}").contains(&plain[4..]));
    }
    for (asked, want) in [
        (None, token::TTL_DEFAULT_SECS),
        (Some(i64::MIN), 60),
        (Some(-1), 60),
        (Some(0), 60),
        (Some(59), 60),
        (Some(60), 60),
        (Some(3600), 3600),
        (Some(token::TTL_MAX_SECS), token::TTL_MAX_SECS),
        (Some(token::TTL_MAX_SECS + 1), token::TTL_MAX_SECS),
        (Some(i64::MAX), token::TTL_MAX_SECS),
    ] {
        assert_eq!(token::clamp_ttl(asked), want, "{asked:?}");
    }
}

// ===========================================================================
// (6) the error of a failed audit write
// ===========================================================================

/// A failed audit insert reports its cause and logs it (the pipeline's `audit row NOT written` line):
/// neither the error text nor the log may carry the row's content (the path, the token name, the digest)
/// nor a token, whatever made the insert fail (a missing cluster; a NUL in the address).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_failed_audit_insert_echoes_neither_the_row_nor_a_token_into_its_error_or_log() {
    use crate::auth_db_outage_tests::LogBuffer;
    let world = World::create().await;
    let (live, id) = world.mint(&world.owner, &[world.server]).await;
    let buffer = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    let mut missing_cluster = record(&world, id, "SECRET-NAME-8841");
    missing_cluster.cluster_id = Uuid::new_v4();
    missing_cluster.path = Some("/srv/SECRET-PATH-5531/key");
    missing_cluster.sha256 = Some("5ec2e7d1c0ffee");
    // (a NUL in the address no longer fails a row, QA-A3-15: the second cause is a refusal of the table, a
    // trigger that raises; the database's error text must not carry the row either)
    let mut refused = record(&world, id, "SECRET-NAME-8841");
    refused.path = Some("/srv/SECRET-PATH-5531/key");
    let mut causes = vec![
        audit::write(Db::new(&world.client), &missing_cluster)
            .await
            .unwrap_err()
            .cause,
    ];
    world
        .exec(
            "CREATE FUNCTION planted_refusal() RETURNS trigger AS $$ \
             BEGIN RAISE EXCEPTION 'planted refusal'; END $$ LANGUAGE plpgsql; \
             CREATE TRIGGER planted_refusal BEFORE INSERT ON audit_log \
               FOR EACH ROW EXECUTE FUNCTION planted_refusal()",
        )
        .await;
    causes.push(
        audit::write(Db::new(&world.client), &refused)
            .await
            .unwrap_err()
            .cause,
    );
    drop(guard);
    let logged = buffer.text();
    assert!(
        logged.contains("audit row NOT written"),
        "the failure is not logged: {logged}"
    );
    for text in causes.iter().map(String::as_str).chain([logged.as_str()]) {
        for secret in [
            "SECRET-NAME-8841",
            "SECRET-PATH-5531",
            "5ec2e7d1c0ffee",
            &live.expose()[4..],
        ] {
            assert!(!text.contains(secret), "`{secret}` leaked into: {text}");
        }
    }
}

/// QA-A3-15 (continued), FIXED. The address of a token use reaches `mcp_tokens.last_used_ip` through the
/// entry point only as a parsed address: a NUL, a list, a 2 MiB text are recorded as no address (the call
/// is served all the same), a real address is stored in its canonical form; and the table refuses a text
/// over 64 characters whoever writes it (defence in depth).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_address_of_a_token_use_is_stored_only_when_it_is_an_address() {
    let world = World::create().await;
    let (plain, id) = world.mint(&world.owner, &[world.server]).await;
    let big = "8".repeat(2 * 1024 * 1024);
    for (given, stored) in [
        ("1.2.3.4\0", None),
        (big.as_str(), None),
        ("10.0.0.1, 10.0.0.2", None),
        ("2001:0db8:0:0:0:0:0:1", Some("2001:db8::1")),
        ("203.0.113.9", Some("203.0.113.9")),
    ] {
        // (the use is recorded at most once a minute unless the address changes: reset it each time)
        world
            .exec(&format!(
                "UPDATE mcp_tokens SET last_used_at = NULL, last_used_ip = NULL WHERE id = '{id}'"
            ))
            .await;
        let granted = authz::authorize_call(
            &world.app.state,
            Some(plain.expose()),
            world.server,
            FS_READ,
            Some(given),
        )
        .await;
        assert!(
            granted.is_ok(),
            "the call is served whatever the address text"
        );
        let row = world
            .client
            .query_one(
                "SELECT last_used_ip, last_used_at IS NOT NULL AS used FROM mcp_tokens WHERE id = $1",
                &[&id],
            )
            .await
            .unwrap();
        assert!(row.get::<_, bool>("used"), "the use is recorded");
        assert_eq!(
            row.get::<_, Option<String>>("last_used_ip").as_deref(),
            stored,
            "{:?}",
            &given[..given.len().min(30)]
        );
    }
    assert!(
        crate::mcp::repo::touch_token(&world.client, id, Some(&"8".repeat(65)))
            .await
            .is_err(),
        "the table refuses an address text over 64 characters"
    );
}

/// TL-A3-04. An admitted Hello that says what the agent said before writes NO tuple (`xmin` of the server
/// row is unchanged), and one that changes the set writes one.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tl_a_hello_with_unchanged_capabilities_writes_no_row_version() {
    let world = World::create().await;
    async fn xmin(world: &World) -> String {
        let sql = format!(
            "SELECT xmin::text FROM servers WHERE id = '{}'",
            world.server
        );
        world.scalar(&sql).await
    }
    let same = vec!["mcp_fs_v1".to_string()];
    // the world's server already advertises exactly this set
    let before = xmin(&world).await;
    crate::mcp::capabilities::record_hello_capabilities(
        Db::new(&world.client),
        world.server,
        &same,
    )
    .await;
    crate::mcp::capabilities::record_hello_capabilities(
        Db::new(&world.client),
        world.server,
        &same,
    )
    .await;
    assert_eq!(
        xmin(&world).await,
        before,
        "an unchanged set wrote a new row version"
    );
    let none: Vec<String> = Vec::new();
    crate::mcp::capabilities::record_hello_capabilities(
        Db::new(&world.client),
        world.server,
        &none,
    )
    .await;
    assert_ne!(xmin(&world).await, before, "a changed set is written");
    assert_eq!(
        world
            .scalar(&format!(
                "SELECT cardinality(agent_capabilities)::text FROM servers WHERE id = '{}'",
                world.server
            ))
            .await,
        "0"
    );
}
