//! The admin role sync when the token cannot be verified (VEZHA-213).
//!
//! `verify_admin_role` checks the token's signature against the identity provider's
//! JWKS, and `ensure_oidc_user_db` writes the answer into `app_users.is_admin`. It used
//! to answer a plain bool, with `false` for "the token says this user is not an admin"
//! AND for "the JWKS could not be fetched or parsed": a stored admin whose request met
//! a cold JWKS cache (the hourly expiry, a key rotation) during a key-set outage was
//! DEMOTED in the database while the userinfo endpoint kept answering (found live by the
//! VEZHA-96 QA: the flag flipped t -> f with a healthy database; it healed on the next
//! request that reached the JWKS). The answer is now an `AdminVerdict`: `Unknown` denies
//! the elevation for the request and writes nothing; `NotAdmin` (a verified token without
//! the role, or a failed authentication) still demotes; `Admin` still promotes.
//!
//! * the plain tier tests the verifier's mapping (each error class), the cache, the
//!   warning and the in-memory store through the router;
//! * the `db_*` tests (`#[ignore]`, see `rust-backend/TESTING.md`) drive the router
//!   over a disposable Postgres and read the stored flag back.

use super::oidc_stub::*;
use super::pg_test_harness::TestDb;
use super::*;

/// A platform-admin-only route (`require_admin`).
const ADMIN_ROUTE: &str = "/api/platform-admin/users";
/// A route any authenticated user may call (`require_user`).
const USER_ROUTE: &str = "/api/clusters";
const ME_ROUTE: &str = "/api/auth/me";

const ERR_NOT_ADMIN: &str = "0x00080038";
const ERR_USERINFO_REJECTED: &str = "0x0001001E";
const ERR_USERINFO_FAILED: &str = "0x0001001F";

/// Every way the JWKS endpoint can fail while the identity provider otherwise works.
const JWKS_FAILURES: [(&str, JwksMode); 4] = [
    ("500", JwksMode::Status(500)),
    ("503", JwksMode::Status(503)),
    ("404", JwksMode::Status(404)),
    ("200 with a body that is not a key set", JwksMode::Garbage),
];

/// Forgets the JWKS the app has cached, so the next verification fetches again (the
/// state of a backend whose hourly cache has just expired).
async fn expire_jwks_cache(app: &TestApp) {
    app.state.oidc.jwks_cache.write().await.fetched_at = None;
}

fn assert_not_admin_but_authenticated(status: StatusCode, body: &serde_json::Value, what: &str) {
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::FORBIDDEN, Some(ERR_NOT_ADMIN)),
        "{what}: {body}"
    );
}

/// Collects what is logged at warn level or above on THIS thread (the tests run on a
/// current-thread runtime, so the whole call is on it).
#[derive(Clone, Default)]
struct LogBuffer(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for LogBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuffer {
    type Writer = LogBuffer;
    fn make_writer(&'a self) -> LogBuffer {
        self.clone()
    }
}

impl LogBuffer {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

fn capture_warnings() -> (LogBuffer, tracing::subscriber::DefaultGuard) {
    let buffer = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    (buffer, tracing::subscriber::set_default(subscriber))
}

// ---------------------------------------------------------------------------
// plain tier: the verifier's mapping
// ---------------------------------------------------------------------------

/// The verdict of every error class, with a JWKS that answers: only a verified token
/// with the role is `Admin`; a verified token without it AND every failed
/// authentication are `NotAdmin` (a decision, not "could not verify"). `decided` and
/// `is_admin` read the verdict the way the callers do.
#[tokio::test]
async fn verdict_of_each_error_class_with_a_working_jwks() {
    let stub = OidcStub::start().await;
    let mut real_key_unpublished_kid = TokenSpec::user("a@vezha.test").admin();
    real_key_unpublished_kid.kid = Some("kid-that-is-not-published".to_string());
    let cases: Vec<(&str, String, AdminVerdict)> = vec![
        (
            "valid token with the role",
            stub.mint(&TokenSpec::user("a@vezha.test").admin()),
            AdminVerdict::Admin,
        ),
        (
            "valid token without the role",
            stub.mint(&TokenSpec::user("a@vezha.test")),
            AdminVerdict::NotAdmin,
        ),
        (
            "valid token without realm_access",
            stub.mint(&TokenSpec::user("a@vezha.test").no_realm_access()),
            AdminVerdict::NotAdmin,
        ),
        (
            "bad signature (published kid, wrong key)",
            stub.mint(
                &TokenSpec::user("a@vezha.test")
                    .admin()
                    .signed_by_rogue_key(),
            ),
            AdminVerdict::NotAdmin,
        ),
        (
            "a kid the fetched key set does not publish",
            stub.mint(&real_key_unpublished_kid),
            AdminVerdict::NotAdmin,
        ),
        (
            "expired",
            stub.mint(&TokenSpec::user("a@vezha.test").admin().expired()),
            AdminVerdict::NotAdmin,
        ),
        (
            "wrong issuer",
            stub.mint(&TokenSpec::user("a@vezha.test").admin().wrong_issuer()),
            AdminVerdict::NotAdmin,
        ),
        (
            "no kid",
            stub.mint(&TokenSpec::user("a@vezha.test").admin().without_kid()),
            AdminVerdict::NotAdmin,
        ),
        (
            "algorithm confusion",
            stub.mint_hs256_confusion("a@vezha.test"),
            AdminVerdict::NotAdmin,
        ),
        ("not a jwt", "not-a-jwt".to_string(), AdminVerdict::NotAdmin),
        ("empty", String::new(), AdminVerdict::NotAdmin),
    ];
    for (label, token, expected) in cases {
        let oidc = stub.oidc_config(); // cold cache each time
        let verdict = verify_admin_role(&oidc, &token).await;
        assert_eq!(verdict, expected, "{label}");
        assert_eq!(
            verdict.is_admin(),
            expected == AdminVerdict::Admin,
            "{label}"
        );
        assert_eq!(
            verdict.decided(),
            Some(expected == AdminVerdict::Admin),
            "{label}: both are decisions the caller may write"
        );
    }
    assert_eq!(AdminVerdict::Unknown.decided(), None);
    assert!(!AdminVerdict::Unknown.is_admin());
}

/// With a JWKS that cannot be used, a token that needs no key to be refused (no `kid`,
/// not a jwt) is still a plain `NotAdmin`: a failed authentication is never turned into
/// "could not verify", and the endpoint is not even asked.
#[tokio::test]
async fn a_failed_authentication_is_not_unknown_even_when_the_jwks_is_down() {
    let stub = OidcStub::start().await;
    stub.set_jwks_mode(JwksMode::Status(500));
    let oidc = stub.oidc_config();
    let tokens = [
        (
            "no kid",
            stub.mint(&TokenSpec::user("a@vezha.test").admin().without_kid()),
        ),
        ("not a jwt", "not-a-jwt".to_string()),
        ("empty", String::new()),
    ];
    for (label, token) in tokens {
        assert_eq!(
            verify_admin_role(&oidc, &token).await,
            AdminVerdict::NotAdmin,
            "{label}"
        );
    }
    assert_eq!(
        stub.jwks_hits(),
        0,
        "nothing to look up: the JWKS is not asked"
    );
}

/// A JWKS endpoint that fails, in every way, is `Unknown` (the token was never checked),
/// whatever the token is: a valid admin token, one without the role, even one whose
/// signature would have failed.
#[tokio::test]
async fn verdict_is_unknown_when_the_jwks_cannot_be_used() {
    let stub = OidcStub::start().await;
    let tokens = [
        (
            "valid, with the role",
            stub.mint(&TokenSpec::user("a@vezha.test").admin()),
        ),
        (
            "valid, without the role",
            stub.mint(&TokenSpec::user("a@vezha.test")),
        ),
        (
            "bad signature (cannot be told without the key set)",
            stub.mint(
                &TokenSpec::user("a@vezha.test")
                    .admin()
                    .signed_by_rogue_key(),
            ),
        ),
    ];
    for (failure, mode) in JWKS_FAILURES {
        stub.set_jwks_mode(mode);
        for (label, token) in &tokens {
            let oidc = stub.oidc_config();
            assert_eq!(
                verify_admin_role(&oidc, token).await,
                AdminVerdict::Unknown,
                "{failure}: {label}"
            );
        }
    }
    // A transport failure: the connection is closed without an answer.
    stub.set_jwks_mode(JwksMode::Serve);
    stub.drop_connections();
    let oidc = stub.oidc_config();
    assert_eq!(
        verify_admin_role(&oidc, &tokens[0].1).await,
        AdminVerdict::Unknown,
        "transport error"
    );
}

/// A failed fetch neither empties nor marks fresh the cache, does not cache the failure
/// (the next call asks the endpoint again and recovers as soon as it answers), and a
/// key that is already cached keeps verifying through an outage (as before; tracked as
/// VEZHA-55), while a kid the cache lacks is `Unknown` and leaves the cache as it was.
#[tokio::test]
async fn an_unknown_verdict_does_not_poison_the_jwks_cache() {
    let stub = OidcStub::start().await;
    let oidc = stub.oidc_config();
    let admin = stub.mint(&TokenSpec::user("a@vezha.test").admin());
    let rotated = stub.mint(
        &TokenSpec::user("a@vezha.test")
            .admin()
            .rogue_key_with_its_own_kid(),
    );

    // Cold cache, endpoint failing: Unknown, the cache stays cold, nothing is remembered.
    stub.set_jwks_mode(JwksMode::Status(500));
    assert_eq!(
        verify_admin_role(&oidc, &admin).await,
        AdminVerdict::Unknown
    );
    {
        let cache = oidc.jwks_cache.read().await;
        assert!(cache.fetched_at.is_none(), "a failure is not a fetch");
        assert!(cache.keys.is_empty());
    }
    assert_eq!(stub.jwks_hits(), 1);
    assert_eq!(
        verify_admin_role(&oidc, &admin).await,
        AdminVerdict::Unknown
    );
    assert_eq!(
        stub.jwks_hits(),
        2,
        "the failure is not cached: asked again"
    );

    // The endpoint recovers: the very next call verifies and warms the cache.
    stub.set_jwks_mode(JwksMode::Serve);
    assert_eq!(verify_admin_role(&oidc, &admin).await, AdminVerdict::Admin);
    assert_eq!(stub.jwks_hits(), 3);
    let warmed = oidc.jwks_cache.read().await.fetched_at;
    assert!(warmed.is_some());

    // Warm cache, endpoint failing again: the cached key still verifies without a fetch.
    stub.set_jwks_mode(JwksMode::Garbage);
    assert_eq!(verify_admin_role(&oidc, &admin).await, AdminVerdict::Admin);
    assert_eq!(stub.jwks_hits(), 3, "no fetch while the cache is fresh");

    // A kid the cache lacks forces a refresh; it fails: Unknown, the cache is untouched.
    assert_eq!(
        verify_admin_role(&oidc, &rotated).await,
        AdminVerdict::Unknown
    );
    assert_eq!(stub.jwks_hits(), 4, "the missing kid was looked up");
    {
        let cache = oidc.jwks_cache.read().await;
        assert_eq!(
            cache.fetched_at, warmed,
            "a failed refresh keeps the fetch time"
        );
        assert!(cache.keys.contains_key(PRIMARY_KID), "and the keys");
    }
    assert_eq!(verify_admin_role(&oidc, &admin).await, AdminVerdict::Admin);
    assert_eq!(stub.jwks_hits(), 4);
}

// ---------------------------------------------------------------------------
// plain tier: the warning
// ---------------------------------------------------------------------------

/// An `Unknown` verdict logs ONE warning (the second in the window is held back), at
/// warn level, naming the consequence and the cause, with no token and no claim in it.
/// A verified answer logs nothing.
#[tokio::test]
async fn an_unknown_verdict_logs_one_warning_without_the_token() {
    let stub = OidcStub::start().await;
    let oidc = stub.oidc_config();
    let token = stub.mint(&TokenSpec::user("secret.person@vezha.test").admin());

    let (log, _guard) = capture_warnings();
    assert_eq!(
        verify_admin_role(&oidc, &token).await,
        AdminVerdict::Admin,
        "premise: a healthy lookup"
    );
    assert!(log.text().is_empty(), "a verified answer is silent");

    stub.set_jwks_mode(JwksMode::Status(500));
    let cold = stub.oidc_config();
    for _ in 0..3 {
        assert_eq!(
            verify_admin_role(&cold, &token).await,
            AdminVerdict::Unknown
        );
    }
    let text = log.text();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 1, "one warning for three lookups: {text}");
    let line = lines[0];
    assert!(line.contains("WARN"), "{line}");
    assert!(
        line.contains("could not verify the admin role")
            && line.contains("stored admin flag is left unchanged"),
        "{line}"
    );
    assert!(
        line.contains(&cold.jwks_url) && line.contains("500"),
        "the cause is in the line: {line}"
    );
    for secret in [
        token.as_str(),
        token.split('.').nth(1).unwrap(),
        "secret.person",
        "platform-admin",
    ] {
        assert!(!line.contains(secret), "{secret:?} in {line}");
    }
}

/// The throttle behind it: the first line goes out, the rest of the window is held back
/// and counted, the next window's line says how many were held back.
#[test]
fn the_warning_throttle_lets_one_line_through_per_window_and_counts_the_rest() {
    let throttle = WarnThrottle::new();
    let window = StdDuration::from_secs(60);
    let t0 = Instant::now();
    let at = |secs: u64| t0 + StdDuration::from_secs(secs);
    assert_eq!(throttle.admit(at(0), window), Some(0));
    assert_eq!(throttle.admit(at(1), window), None);
    assert_eq!(throttle.admit(at(59), window), None);
    assert_eq!(throttle.admit(at(60), window), Some(2), "a new window");
    assert_eq!(throttle.admit(at(61), window), None);
    assert_eq!(throttle.admit(at(121), window), Some(1));
    assert_eq!(throttle.admit(at(300), window), Some(0));
}

// ---------------------------------------------------------------------------
// plain tier: the router over the in-memory store
// ---------------------------------------------------------------------------

/// The stored flag of the in-memory store (there is no database in this mode: the
/// store IS the stored flag).
async fn in_memory_admin_flag(app: &TestApp, email: &str) -> Option<bool> {
    let store = app.state.store.read().await;
    let id = store.users_by_email.get(email)?;
    store.users.get(id).map(|user| user.is_admin)
}

/// The in-memory path of `ensure_oidc_user_in_memory`, end to end: a stored admin whose
/// request meets an unusable JWKS is not elevated for that request (403 on the admin
/// route, `/api/auth/me` says so too, the request is still authenticated) and the stored
/// flag stays; the next request that can verify the token is admin again.
#[tokio::test]
async fn app_in_memory_an_unknown_verdict_denies_the_request_and_keeps_the_stored_flag() {
    let app = TestApp::in_memory().await;
    assert!(app.state.business_db.is_none(), "in-memory mode");
    let token = app.stub.mint(&TokenSpec::user("root@vezha.test").admin());
    assert_eq!(
        app.request("GET", ADMIN_ROUTE, Some(&token)).await.0,
        StatusCode::OK
    );
    assert_eq!(
        in_memory_admin_flag(&app, "root@vezha.test").await,
        Some(true)
    );

    for (failure, mode) in JWKS_FAILURES {
        app.stub.set_jwks_mode(mode);
        expire_jwks_cache(&app).await;
        let (status, body) = app.request("GET", ADMIN_ROUTE, Some(&token)).await;
        assert_not_admin_but_authenticated(status, &body, failure);
        let (status, me) = app.request("GET", ME_ROUTE, Some(&token)).await;
        assert_eq!(
            (status, me["isPlatformAdmin"].clone()),
            (StatusCode::OK, serde_json::json!(false)),
            "{failure}: the answer does not claim an elevation the request lacks"
        );
        assert_eq!(
            app.request("GET", USER_ROUTE, Some(&token)).await.0,
            StatusCode::OK,
            "{failure}: still authenticated"
        );
        assert_eq!(
            in_memory_admin_flag(&app, "root@vezha.test").await,
            Some(true),
            "{failure}: the stored flag is left alone"
        );
    }

    app.stub.set_jwks_mode(JwksMode::Serve);
    expire_jwks_cache(&app).await;
    assert_eq!(
        app.request("GET", ADMIN_ROUTE, Some(&token)).await.0,
        StatusCode::OK
    );
    let (_, me) = app.request("GET", ME_ROUTE, Some(&token)).await;
    assert_eq!(me["isPlatformAdmin"], true);
}

/// No promotion on an unverifiable token (the stored flag was false), no promotion for a
/// first login either; the verified answers decide in memory as ever: the role promotes,
/// its absence demotes.
#[tokio::test]
async fn app_in_memory_only_verified_answers_change_the_stored_flag() {
    let app = TestApp::in_memory().await;
    let plain = app.stub.mint(&TokenSpec::user("user@vezha.test"));
    let claims_admin = app.stub.mint(&TokenSpec::user("user@vezha.test").admin());
    assert_eq!(
        app.request("GET", USER_ROUTE, Some(&plain)).await.0,
        StatusCode::OK
    );
    assert_eq!(
        in_memory_admin_flag(&app, "user@vezha.test").await,
        Some(false)
    );

    // unverifiable: not promoted
    app.stub.set_jwks_mode(JwksMode::Status(500));
    expire_jwks_cache(&app).await;
    let (status, body) = app.request("GET", ADMIN_ROUTE, Some(&claims_admin)).await;
    assert_not_admin_but_authenticated(status, &body, "claim without a key set");
    assert_eq!(
        in_memory_admin_flag(&app, "user@vezha.test").await,
        Some(false)
    );

    // a first login that cannot be verified is an ordinary user
    let newcomer = app.stub.mint(&TokenSpec::user("new@vezha.test").admin());
    expire_jwks_cache(&app).await;
    let (status, body) = app.request("GET", ADMIN_ROUTE, Some(&newcomer)).await;
    assert_not_admin_but_authenticated(status, &body, "first login");
    assert_eq!(
        in_memory_admin_flag(&app, "new@vezha.test").await,
        Some(false)
    );

    // verified: promoted ...
    app.stub.set_jwks_mode(JwksMode::Serve);
    expire_jwks_cache(&app).await;
    assert_eq!(
        app.request("GET", ADMIN_ROUTE, Some(&claims_admin)).await.0,
        StatusCode::OK
    );
    assert_eq!(
        in_memory_admin_flag(&app, "user@vezha.test").await,
        Some(true)
    );
    // ... and a verified token without the role demotes
    let (status, body) = app.request("GET", ADMIN_ROUTE, Some(&plain)).await;
    assert_not_admin_but_authenticated(status, &body, "verified non-admin");
    assert_eq!(
        in_memory_admin_flag(&app, "user@vezha.test").await,
        Some(false)
    );
}

/// A userinfo failure is not a verification outcome at all: the request is refused
/// before the verifier runs (no JWKS call), so there is nothing to write.
#[tokio::test]
async fn app_a_userinfo_failure_refuses_the_request_before_the_verifier() {
    let app = TestApp::in_memory().await;
    let token = app.stub.mint(&TokenSpec::user("root@vezha.test").admin());
    assert_eq!(
        app.request("GET", ADMIN_ROUTE, Some(&token)).await.0,
        StatusCode::OK
    );
    let hits = app.stub.jwks_hits();
    expire_jwks_cache(&app).await;
    for (status, code) in [(500, ERR_USERINFO_FAILED), (401, ERR_USERINFO_REJECTED)] {
        app.stub
            .set_userinfo_mode(UserinfoMode::Fixed { status, body: "{}" });
        let (got, body) = app.request("GET", ADMIN_ROUTE, Some(&token)).await;
        assert_eq!(
            (got, body["code"].as_str()),
            (StatusCode::UNAUTHORIZED, Some(code)),
            "userinfo {status}: {body}"
        );
    }
    assert_eq!(app.stub.jwks_hits(), hits, "the verifier never ran");
    assert_eq!(
        in_memory_admin_flag(&app, "root@vezha.test").await,
        Some(true)
    );
}

// ---------------------------------------------------------------------------
// database tier
// ---------------------------------------------------------------------------

async fn stored_admin_flag(app: &TestApp, id: Uuid) -> bool {
    let db = app.db.as_ref().expect("database-backed app");
    let client = connect_postgres(db.url(), "probe").await.unwrap();
    client
        .query_one("SELECT is_admin FROM app_users WHERE id = $1", &[&id])
        .await
        .unwrap()
        .get(0)
}

async fn seeded_app() -> (TestApp, AuthFixture) {
    let db = TestDb::create().await.expect("create the test database");
    let fixture = AuthFixture::seed(&db).await;
    (TestApp::with_database(db).await, fixture)
}

/// THE BUG. A stored admin, a healthy database, a cold JWKS cache and a JWKS endpoint that
/// fails (500, 503, 404, or a 200 with a body that is not a key set) while userinfo works.
/// Before the fix `verify_admin_role` answered `false` and `ensure_oidc_user_db` wrote
/// `is_admin = false`. Now the request is not elevated (403 on the admin route, the
/// request is still authenticated) and the stored flag is left alone.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_jwks_failure_never_demotes_a_stored_admin() {
    let (app, fx) = seeded_app().await;
    let admin = &fx.platform_admin;
    assert!(stored_admin_flag(&app, admin.id).await, "premise");
    let token = app.stub.mint(&admin.token_spec().admin());
    for (label, mode) in JWKS_FAILURES {
        app.stub.set_jwks_mode(mode);
        expire_jwks_cache(&app).await;
        let hits = app.stub.jwks_hits();
        let (status, body) = app.request("GET", ADMIN_ROUTE, Some(&token)).await;
        assert!(app.stub.jwks_hits() > hits, "{label}: the JWKS was asked");
        assert_not_admin_but_authenticated(status, &body, label);
        assert!(
            stored_admin_flag(&app, admin.id).await,
            "{label}: a failed JWKS lookup must not write is_admin"
        );
    }
}

/// The same with a token that does NOT carry the role, and for a stored non-admin with
/// a token that does: nothing could be checked, so nothing is decided either (the flag
/// was not cleared on the strength of an unread token, and nobody is promoted).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_jwks_failure_leaves_the_flag_whatever_the_token_claims() {
    let (app, fx) = seeded_app().await;
    app.stub.set_jwks_mode(JwksMode::Status(500));
    for (user, claims_admin) in [
        (&fx.platform_admin, false),
        (&fx.platform_admin, true),
        (&fx.outsider, false),
        (&fx.outsider, true),
    ] {
        let before = stored_admin_flag(&app, user.id).await;
        let spec = user.token_spec();
        let token = app
            .stub
            .mint(&if claims_admin { spec.admin() } else { spec });
        expire_jwks_cache(&app).await;
        let (status, body) = app.request("GET", ADMIN_ROUTE, Some(&token)).await;
        assert_not_admin_but_authenticated(status, &body, &user.email);
        assert_eq!(
            stored_admin_flag(&app, user.id).await,
            before,
            "{} (claim admin: {claims_admin}): the stored flag is untouched",
            user.email
        );
    }
}

/// The whole life of one flag: only a verified answer writes. An outage in between
/// keeps whatever was stored (and denies the request's elevation), a verified token
/// without the role demotes, a verified one with it promotes.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_stored_flag_follows_verified_answers_only() {
    let (app, fx) = seeded_app().await;
    let user = &fx.platform_admin;
    let with_role = app.stub.mint(&user.token_spec().admin());
    let without_role = app.stub.mint(&user.token_spec());
    // (label, JWKS, token claims the role, request elevated, flag stored afterwards)
    let steps = [
        (
            "outage, claims the role",
            JwksMode::Status(500),
            true,
            false,
            true,
        ),
        (
            "healthy, claims the role",
            JwksMode::Serve,
            true,
            true,
            true,
        ),
        ("outage again", JwksMode::Garbage, true, false, true),
        (
            "healthy, no role: demoted",
            JwksMode::Serve,
            false,
            false,
            false,
        ),
        (
            "outage: no promotion",
            JwksMode::Status(500),
            true,
            false,
            false,
        ),
        ("outage, no role", JwksMode::Garbage, false, false, false),
        (
            "healthy, claims the role: promoted",
            JwksMode::Serve,
            true,
            true,
            true,
        ),
    ];
    for (label, mode, claims_role, elevated, stored) in steps {
        app.stub.set_jwks_mode(mode);
        expire_jwks_cache(&app).await;
        let token = if claims_role {
            &with_role
        } else {
            &without_role
        };
        let (status, body) = app.request("GET", ADMIN_ROUTE, Some(token)).await;
        if elevated {
            assert_eq!(status, StatusCode::OK, "{label}: {body}");
        } else {
            assert_not_admin_but_authenticated(status, &body, label);
        }
        let (status, me) = app.request("GET", ME_ROUTE, Some(token)).await;
        assert_eq!(
            (status, me["isPlatformAdmin"].clone()),
            (StatusCode::OK, serde_json::json!(elevated)),
            "{label}"
        );
        assert_eq!(
            app.request("GET", USER_ROUTE, Some(token)).await.0,
            StatusCode::OK,
            "{label}: authenticated either way"
        );
        assert_eq!(stored_admin_flag(&app, user.id).await, stored, "{label}");
    }
}

/// A first login whose token cannot be verified creates an ordinary user (nothing to
/// preserve, and no elevation on an unread claim); the first request that can verify the
/// token syncs the role.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_an_unverifiable_first_login_is_an_ordinary_user_until_a_verified_request() {
    let (app, _fx) = seeded_app().await;
    let sub = Uuid::new_v4();
    let token = app
        .stub
        .mint(&TokenSpec::user("newcomer@vezha.test").sub(sub).admin());
    app.stub.set_jwks_mode(JwksMode::Status(500));
    let (status, body) = app.request("GET", ADMIN_ROUTE, Some(&token)).await;
    assert_not_admin_but_authenticated(status, &body, "first login, no key set");
    assert!(
        !stored_admin_flag(&app, sub).await,
        "created as an ordinary user"
    );

    app.stub.set_jwks_mode(JwksMode::Serve);
    expire_jwks_cache(&app).await;
    assert_eq!(
        app.request("GET", ADMIN_ROUTE, Some(&token)).await.0,
        StatusCode::OK
    );
    assert!(stored_admin_flag(&app, sub).await, "promoted once verified");
}

/// A userinfo failure is not a verification outcome: the request is refused before the
/// verifier runs (the JWKS is not even asked), and the stored flag stays.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_userinfo_failure_refuses_the_request_and_touches_nothing() {
    let (app, fx) = seeded_app().await;
    let admin = &fx.platform_admin;
    let token = app.stub.mint(&admin.token_spec().admin());
    for (status, code) in [(500, ERR_USERINFO_FAILED), (401, ERR_USERINFO_REJECTED)] {
        app.stub
            .set_userinfo_mode(UserinfoMode::Fixed { status, body: "{}" });
        expire_jwks_cache(&app).await;
        let (got, body) = app.request("GET", ADMIN_ROUTE, Some(&token)).await;
        assert_eq!(
            (got, body["code"].as_str()),
            (StatusCode::UNAUTHORIZED, Some(code)),
            "userinfo {status}: {body}"
        );
        assert!(stored_admin_flag(&app, admin.id).await, "userinfo {status}");
    }
    assert_eq!(app.stub.jwks_hits(), 0, "the verifier never ran");
}
