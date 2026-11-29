//! The admin role sync when the token cannot be verified (VEZHA-213).
//!
//! `verify_admin_role` checks the token's signature against the identity provider's
//! JWKS, and `ensure_oidc_user_db` writes the answer into `app_users.is_admin`. It used
//! to answer a plain bool, with `false` for "the token says this user is not an admin"
//! AND for "the JWKS could not be fetched or parsed": a stored admin whose request met
//! a cold JWKS cache (the cache lifetime running out, 5 minutes by default since VEZHA-55 and an hour before it; or a key rotation) during a key-set outage was
//! DEMOTED in the database while the userinfo endpoint kept answering (found live by the
//! VEZHA-96 QA: the flag flipped t -> f with a healthy database; it healed on the next
//! request that reached the JWKS). The answer is now an `AdminVerdict`: `Unknown` denies
//! the elevation for the request and writes nothing; `NotAdmin` (a verified token without
//! the role, or a failed authentication) still demotes; `Admin` still promotes.
//!
//! * the plain tier tests the verifier's mapping (each error class), the cache, the
//!   warning (the router tests over the in-memory store moved to the database tier or were
//!   dropped for their `db_*` twins in VEZHA-33 F1);
//! * the `db_*` tests (`#[ignore]`, see `rust-backend/TESTING.md`) drive the router
//!   over a disposable Postgres and read the stored flag back.

use super::cluster_fixture;
use super::enrolment_otp_tests::capture_warnings;
use super::http_harness::{TestRequest, next_client_ip};
use super::oidc_stub::*;
use super::pg_test_harness::TestDb;
use super::socket_harness::{SocketServer, WsOutcome, sse_open, ws_connect};
use super::*;
use futures_util::future::join_all;
// VEZHA-36 O3b: the key-set cache is the identity adapter's. The tests move ITS clock (`MovableClock`, handed to
// `KeycloakIdentity::with_cache_clock` by `build_oidc_with_clock`) and read its observable behaviour (the stub's `jwks_hits`, the
// adapter's `jwks_fetches`, the verdicts); none of them reaches into the cache.
use vezha_adapter_keycloak::{JWKS_CACHE_TTL, JWKS_FAILURE_BACKOFF};

/// A platform-admin-only route (`require_admin`) that answers 200 without a business database (it
/// has no database part: the metrics database is absent too), since the list routes answer the
/// pool's 503 there from VEZHA-33 D3.
const ADMIN_ROUTE: &str = "/api/platform-admin/servers/disk-usage";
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

/// Key sets that answer (200) but cannot verify any token (the TL review of VEZHA-213): what
/// a broken proxy or a half-started identity provider serves. All are "could not verify".
const UNUSABLE_KEY_SETS: [(&str, &str); 7] = [
    ("an empty key set", r#"{"keys":[]}"#),
    ("no keys member at all", r#"{}"#),
    (
        "only a non-RSA key",
        r#"{"keys":[{"kid":"ec-1","kty":"EC","crv":"P-256","x":"AA","y":"AA"}]}"#,
    ),
    (
        "an RSA key without a kid",
        r#"{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB"}]}"#,
    ),
    (
        "an RSA key whose modulus does not decode",
        r#"{"keys":[{"kid":"bad-n","kty":"RSA","n":"!!!","e":"AQAB"}]}"#,
    ),
    // VEZHA-36 O3b N5: an entry whose modulus or exponent is EMPTY decodes to a key that verifies nothing; it is no key, so a set
    // holding nothing else is "could not verify" and not a statement about the token (which would demote every stored admin)
    (
        "an RSA key whose modulus is empty",
        r#"{"keys":[{"kid":"empty-n","kty":"RSA","n":"","e":"AQAB"}]}"#,
    ),
    (
        "an RSA key whose exponent is empty",
        r#"{"keys":[{"kid":"empty-e","kty":"RSA","n":"AQAB","e":""}]}"#,
    ),
];

/// VEZHA-36 O3b N5 / Q5: a key set whose only RSA key is published for ENCRYPTION (`use: enc`; a real Keycloak publishes an
/// RSA-OAEP key next to its signing keys). Its material is the stub's signing key, so nothing but the `use` member tells it apart.
fn enc_only_key_set() -> &'static str {
    Box::leak(
        format!(
            r#"{{"keys":[{{"kid":"{PRIMARY_KID}","kty":"RSA","alg":"RSA-OAEP","use":"enc","n":"{}","e":"AQAB"}}]}}"#,
            PRIMARY.public_modulus()
        )
        .into_boxed_str(),
    )
}

/// The key set of the stub's signing key plus the ROGUE key published for ENCRYPTION under `ROGUE_KID`.
fn signing_plus_enc_key_set() -> &'static str {
    Box::leak(
        format!(
            r#"{{"keys":[{{"kid":"{PRIMARY_KID}","kty":"RSA","alg":"RS256","use":"sig","n":"{}","e":"AQAB"}},{{"kid":"{ROGUE_KID}","kty":"RSA","alg":"RSA-OAEP","use":"enc","n":"{}","e":"AQAB"}}]}}"#,
            PRIMARY.public_modulus(),
            ROGUE.public_modulus()
        )
        .into_boxed_str(),
    )
}

/// Forgets the JWKS the app has cached, so the next verification fetches again (the
/// state of a backend whose cache (five minutes by default) has just expired).
async fn expire_jwks_cache(app: &TestApp) {
    // the clock of the adapter's cache moves past the cache's lifetime AND past the negative-cache window (VEZHA-55 batch 4): a
    // fetch that failed earlier is outside it, so the next verification asks the endpoint again
    app.clock.expire_key_set();
}

fn assert_not_admin_but_authenticated(status: StatusCode, body: &serde_json::Value, what: &str) {
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::FORBIDDEN, Some(ERR_NOT_ADMIN)),
        "{what}: {body}"
    );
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
            "valid token without realm_access (VEZHA-219: silent, no decision)",
            stub.mint(&TokenSpec::user("a@vezha.test").no_realm_access()),
            AdminVerdict::NoClaim,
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
        let oidc = stub.rig(); // cold cache each time
        let verdict = verify_admin_role(&oidc, &token).await;
        assert_eq!(verdict, expected, "{label}");
        assert_eq!(
            verdict.is_admin(),
            expected == AdminVerdict::Admin,
            "{label}"
        );
        assert_eq!(
            verdict.decided(),
            if expected == AdminVerdict::NoClaim {
                None
            } else {
                Some(expected == AdminVerdict::Admin)
            },
            "{label}: Admin and NotAdmin are decisions the caller may write, NoClaim is not"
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
    let oidc = stub.rig();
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
            let oidc = stub.rig();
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
    let oidc = stub.rig();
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
    let oidc = stub.rig();
    let (admin, rotated) = stub.admin_and_rogue_tokens("a@vezha.test");

    // Cold cache, endpoint failing: Unknown, the cache stays cold, nothing is remembered.
    stub.set_jwks_mode(JwksMode::Status(500));
    assert_eq!(
        verify_admin_role(&oidc, &admin).await,
        AdminVerdict::Unknown
    );
    // (a failure is not a fetch and caches nothing: it is not an answer the next call is served from. Observed, not read from the
    // cache: the failure is remembered only as a failure, the very next call after the window asks the endpoint again below, and
    // the adapter counts it as one attempt)
    assert_eq!(oidc.jwks_fetches(), 1, "the one attempt, which failed");
    assert_eq!(stub.jwks_hits(), 1);
    assert_eq!(
        verify_admin_role(&oidc, &admin).await,
        AdminVerdict::Unknown
    );
    assert_eq!(
        stub.jwks_hits(),
        1,
        "the failure is remembered for the backoff window (VEZHA-55 batch 4): not asked again"
    );
    oidc.clock.advance(JWKS_FAILURE_BACKOFF);
    assert_eq!(
        verify_admin_role(&oidc, &admin).await,
        AdminVerdict::Unknown
    );
    assert_eq!(
        stub.jwks_hits(),
        2,
        "the window passed: asked again (a failure leaves the cache as it was)"
    );

    // The endpoint recovers: the first call after the window verifies and warms the cache.
    stub.set_jwks_mode(JwksMode::Serve);
    oidc.clock.advance(JWKS_FAILURE_BACKOFF);
    assert_eq!(verify_admin_role(&oidc, &admin).await, AdminVerdict::Admin);
    assert_eq!(stub.jwks_hits(), 3);
    assert_eq!(oidc.jwks_fetches(), 3);

    // Warm cache, endpoint failing again: the cached key still verifies without a fetch (the cache is warm: that is what a warm
    // cache IS, observed by the absence of a request).
    stub.set_jwks_mode(JwksMode::Garbage);
    assert_eq!(verify_admin_role(&oidc, &admin).await, AdminVerdict::Admin);
    assert_eq!(stub.jwks_hits(), 3, "no fetch while the cache is fresh");

    // A kid the cache lacks forces a refresh; it fails: Unknown, the cache is untouched.
    assert_eq!(
        verify_admin_role(&oidc, &rotated).await,
        AdminVerdict::Unknown
    );
    assert_eq!(stub.jwks_hits(), 4, "the missing kid was looked up");
    // The keys are kept: the cached key still verifies, with no fetch.
    assert_eq!(verify_admin_role(&oidc, &admin).await, AdminVerdict::Admin);
    assert_eq!(stub.jwks_hits(), 4);
    // And the fetch time is kept: a failed refresh did not make the cache any fresher. The clock has not moved since the warm-up,
    // so the cache's age is what it was: one second before its lifetime ends it still answers without a fetch, one second after it
    // does not (the stale cache is not trusted when its refresh fails, below).
    stub.set_jwks_mode(JwksMode::Status(500));
    oidc.clock
        .advance(JWKS_CACHE_TTL - StdDuration::from_secs(1));
    assert_eq!(verify_admin_role(&oidc, &admin).await, AdminVerdict::Admin);
    assert_eq!(
        stub.jwks_hits(),
        4,
        "one second before the end of its lifetime"
    );
    oidc.clock.advance(StdDuration::from_secs(2));
    assert_eq!(
        verify_admin_role(&oidc, &admin).await,
        AdminVerdict::Unknown,
        "the failed refresh did NOT extend the cache's life: it is stale now, and its refresh fails"
    );
    assert_eq!(stub.jwks_hits(), 5);
}

// ---------------------------------------------------------------------------
// plain tier: the warning
// ---------------------------------------------------------------------------

/// An `Unknown` verdict logs ONE warning (the second in the window is held back), at
/// warn level, naming the consequence and the cause, with no token and no claim in it.
/// A verified answer logs nothing.
///
/// The capture is the process-wide one of `enrolment_otp_tests` (a capture scoped to the
/// thread loses events when other tests reach the same `warn!` call site at the same time:
/// the flake class of VEZHA-165), so the test reads only the lines that name ITS subject:
/// a JWKS URL with a path nobody else uses (the stub serves the key set under `certs/{tag}`; O3b: the
/// adapter's line names the URL by scheme, host, port and PATH, so the tag is in the path, not in a query).
/// The warning is the adapter's now (O3b), once a minute as before.
#[tokio::test]
async fn an_unknown_verdict_logs_one_warning_without_the_token() {
    let log = capture_warnings();
    let stub = OidcStub::start().await;
    let subject = Uuid::new_v4();
    let jwks_url = format!("{}/protocol/openid-connect/certs/{subject}", stub.issuer());
    let config = || stub.rig_with(&[("OIDC_JWKS_URL", jwks_url.as_str())]);
    let lines_about_us = || -> Vec<String> {
        log.text()
            .lines()
            .filter(|line| line.contains(&subject.to_string()))
            .map(str::to_string)
            .collect()
    };
    let token = stub.mint(&TokenSpec::user("secret.person@vezha.test").admin());

    assert_eq!(
        verify_admin_role(&config(), &token).await,
        AdminVerdict::Admin,
        "premise: a healthy lookup"
    );
    assert!(lines_about_us().is_empty(), "a verified answer is silent");

    stub.set_jwks_mode(JwksMode::Status(500));
    let cold = config();
    for _ in 0..3 {
        assert_eq!(
            verify_admin_role(&cold, &token).await,
            AdminVerdict::Unknown
        );
    }
    let lines = lines_about_us();
    assert_eq!(lines.len(), 1, "one warning for three lookups: {lines:?}");
    let line = &lines[0];
    assert!(line.contains("WARN"), "{line}");
    assert!(
        line.contains("could not verify the admin role")
            && line.contains("stored admin flag is left unchanged"),
        "{line}"
    );
    assert!(
        line.contains(cold.identity.config().jwks_url()) && line.contains("500"),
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
    let throttle = LogGate::new();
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
// database helpers of the router tests below (VEZHA-33 F1: the in-memory store they ran on is gone)
// ---------------------------------------------------------------------------

/// A router over a disposable database with the schema and no users (a first request provisions
/// its user, as the in-memory world did).
async fn db_app() -> TestApp {
    let db = TestDb::create().await.expect("create the test database");
    TestApp::with_database(db).await
}

/// The stored flag of the user with `email` (`None` = no row).
async fn stored_admin_flag_of(app: &TestApp, email: &str) -> Option<bool> {
    let db = app.db.as_ref().expect("database-backed app");
    let client = connect_postgres(db.url(), "probe").await.unwrap();
    client
        .query_opt("SELECT is_admin FROM app_users WHERE email = $1", &[&email])
        .await
        .unwrap()
        .map(|row| row.get(0))
}

// ---------------------------------------------------------------------------
// plain tier: what the QA of VEZHA-213 added (the stored flag is never a way in)
// ---------------------------------------------------------------------------

const DASHBOARD_ROUTE: &str = "/api/platform-admin/dashboard";
const ERR_DASHBOARD_NOT_ADMIN: &str = "0x0008000B";
const ERR_NO_SERVER_ACCESS: &str = "0x00030022";

fn bearer_header(token: &str) -> Vec<(String, String)> {
    vec![("authorization".to_string(), format!("Bearer {token}"))]
}

/// A key set that has been cached for longer than `JWKS_CACHE_TTL` (the expiry of the cache lifetime, 5 minutes by default
/// with the keys STILL in the cache, as in production) is not trusted when its refresh
/// fails: the verdict is `Unknown` (not `Admin` from the stale keys, not `NotAdmin`), the
/// stale keys stay where they were, and the first answer from the endpoint repairs it.
#[tokio::test]
async fn a_stale_cache_is_not_trusted_when_its_refresh_fails() {
    let stub = OidcStub::start().await;
    let oidc = stub.rig();
    let admin = stub.mint(&TokenSpec::user("a@vezha.test").admin());
    assert_eq!(verify_admin_role(&oidc, &admin).await, AdminVerdict::Admin);
    assert_eq!(stub.jwks_hits(), 1);

    // the clock of the cache moves one second past its lifetime: the cache is stale (with its keys still in it)
    oidc.clock
        .advance(JWKS_CACHE_TTL + StdDuration::from_secs(1));
    for mode in [JwksMode::Status(500), JwksMode::Garbage] {
        stub.set_jwks_mode(mode);
        assert_eq!(
            verify_admin_role(&oidc, &admin).await,
            AdminVerdict::Unknown,
            "{mode:?}: the stale keys are not used, the token is not checked"
        );
        // (still stale after the failed refresh, keys not dropped: observed below, the refresh that works replaces the stale
        // time, and every call outside the window asks the endpoint again)
        // the next call is outside the backoff window: it tries the endpoint again
        oidc.clock.advance(JWKS_FAILURE_BACKOFF);
    }
    assert_eq!(
        stub.jwks_hits(),
        3,
        "each call outside the window tried the endpoint"
    );

    stub.set_jwks_mode(JwksMode::Serve);
    assert_eq!(verify_admin_role(&oidc, &admin).await, AdminVerdict::Admin);
    assert_eq!(stub.jwks_hits(), 4);
    // the refresh replaced the stale time: the cache is fresh again and answers without a fetch
    stub.set_jwks_mode(JwksMode::Status(500));
    assert_eq!(verify_admin_role(&oidc, &admin).await, AdminVerdict::Admin);
    assert_eq!(
        stub.jwks_hits(),
        4,
        "fresh again after the refresh that worked"
    );
}

/// A key set that ANSWERS (200, parsed) but does not publish the token's `kid` is a
/// decision, `NotAdmin`, after exactly one refresh attempt per call (a key rotation is
/// looked for, not assumed); only a fetch or parse FAILURE, or a key set with no usable
/// key at all (see `a_key_set_without_a_usable_key_is_unknown_and_leaves_the_cache_alone`),
/// is `Unknown`.
#[tokio::test]
async fn a_key_set_that_answers_without_the_kid_is_a_decision_not_unknown() {
    let stub = OidcStub::start().await;
    let oidc = stub.rig();
    let (admin, rogue) = stub.admin_and_rogue_tokens("a@vezha.test");

    stub.publish_only(vec![(ROGUE_KID, &ROGUE)]);
    assert_eq!(
        verify_admin_role(&oidc, &admin).await,
        AdminVerdict::NotAdmin
    );
    assert_eq!(stub.jwks_hits(), 1);
    assert_eq!(oidc.jwks_fetches(), 1);
    // an answered fetch is a fetch: the key set it brought IS the cache now, fresh. Observed, not read: the endpoint goes down and
    // the key it published (the rogue one, under its own kid) still verifies, with no request
    stub.set_jwks_mode(JwksMode::Status(500));
    assert_eq!(
        verify_admin_role(&oidc, &rogue).await,
        AdminVerdict::Admin,
        "the answered key set is cached and fresh"
    );
    assert_eq!(
        stub.jwks_hits(),
        1,
        "no request: served from the fresh cache"
    );
    stub.set_jwks_mode(JwksMode::Serve);
    assert_eq!(
        verify_admin_role(&oidc, &admin).await,
        AdminVerdict::NotAdmin
    );
    assert_eq!(
        stub.jwks_hits(),
        2,
        "a fresh cache without the kid looks again"
    );

    stub.publish_only(vec![(PRIMARY_KID, &PRIMARY)]);
    assert_eq!(
        verify_admin_role(&oidc, &admin).await,
        AdminVerdict::Admin,
        "the very next call repairs it"
    );
    assert_eq!(stub.jwks_hits(), 3);
}

/// Key sets that ANSWER but hold no usable RSA key (VEZHA-213 TL review): `{"keys":[]}`
/// (what a broken proxy serves), only non-RSA keys, keys without a `kid`, a key whose
/// modulus does not decode. Nothing in them can verify any token, so they are `Unknown`
/// ("could not verify"), not `NotAdmin` (which would demote a stored admin): the cache keeps
/// the keys it had and its fetch time (an empty set must not wipe it nor mark itself
/// fresh), and the very next call after the endpoint is repaired verifies again. A
/// NON-empty set that merely lacks the token's kid stays a decision (the test above).
#[tokio::test]
async fn a_key_set_without_a_usable_key_is_unknown_and_leaves_the_cache_alone() {
    let stub = OidcStub::start().await;
    let (admin, rotated) = stub.admin_and_rogue_tokens("a@vezha.test");

    // cold cache: Unknown, nothing cached, the next healthy answer verifies at once
    for (label, body) in UNUSABLE_KEY_SETS {
        let oidc = stub.rig();
        stub.set_jwks_mode(JwksMode::Body(body));
        assert_eq!(
            verify_admin_role(&oidc, &admin).await,
            AdminVerdict::Unknown,
            "{label}"
        );
        // (an unusable key set is not a fetch and leaves the cache COLD: observed, not read from the cache. Past the window of the
        // failed fetch the same unusable answer is asked for again and is Unknown again; had it been cached as a fresh empty key
        // set, the second call would have answered NotAdmin from it, without a request)
        oidc.clock.advance(JWKS_FAILURE_BACKOFF);
        assert_eq!(
            verify_admin_role(&oidc, &admin).await,
            AdminVerdict::Unknown,
            "{label}: asked again, nothing cached"
        );
        stub.set_jwks_mode(JwksMode::Serve);
        // past the negative-cache window of the failed fetch
        oidc.clock.advance(JWKS_FAILURE_BACKOFF);
        assert_eq!(
            verify_admin_role(&oidc, &admin).await,
            AdminVerdict::Admin,
            "{label}: repaired"
        );
    }

    // warm cache, a kid it lacks forces a refresh that comes back unusable: Unknown, and the
    // keys it holds (and their fetch time) are what they were: they keep verifying
    let oidc = stub.rig();
    assert_eq!(verify_admin_role(&oidc, &admin).await, AdminVerdict::Admin);
    let mut since_warmed = StdDuration::ZERO;
    for (label, body) in UNUSABLE_KEY_SETS {
        stub.set_jwks_mode(JwksMode::Body(body));
        assert_eq!(
            verify_admin_role(&oidc, &rotated).await,
            AdminVerdict::Unknown,
            "{label}: the unknown kid cannot be looked up"
        );
        // (the keys it holds are what they were: they keep verifying, with no request)
        assert_eq!(
            verify_admin_role(&oidc, &admin).await,
            AdminVerdict::Admin,
            "{label}: the cached key still verifies"
        );
        // the next kind of unusable answer is asked for outside the negative-cache window
        oidc.clock.advance(JWKS_FAILURE_BACKOFF);
        since_warmed += JWKS_FAILURE_BACKOFF;
    }
    // ...and so is the fetch time (an unusable answer must not mark the cache fresh): the cache is `since_warmed` old, so one
    // second before its lifetime ends it still answers, one second after it does not, however many refreshes failed in between
    let left = JWKS_CACHE_TTL - since_warmed;
    oidc.clock.advance(left - StdDuration::from_secs(1));
    let hits = stub.jwks_hits();
    assert_eq!(verify_admin_role(&oidc, &admin).await, AdminVerdict::Admin);
    assert_eq!(
        stub.jwks_hits(),
        hits,
        "one second before the end of its lifetime"
    );

    // a stale cache is not trusted either when the refresh yields nothing usable
    oidc.clock.advance(StdDuration::from_secs(2));
    stub.set_jwks_mode(JwksMode::Body(r#"{"keys":[]}"#));
    assert_eq!(
        verify_admin_role(&oidc, &admin).await,
        AdminVerdict::Unknown,
        "stale, and its refresh yields nothing usable: not checked"
    );
    assert_eq!(
        stub.jwks_hits(),
        hits + 1,
        "the stale cache was refreshed, which is why the answer was Unknown and not Admin from the old keys"
    );
}

/// VEZHA-36 O3b N5 / Q5: a key published for encryption is not a verification key. Only such a key in the set: nothing can
/// verify (`Unknown`, the token was not checked), although its material is the signing key's; next to the signing key it is
/// not a way to a verdict either: a token signed by the other key under its `kid` is a failed authentication (`NotAdmin`).
#[tokio::test]
async fn a_key_published_for_encryption_is_not_a_verification_key() {
    let stub = OidcStub::start().await;
    let admin = stub.mint(&TokenSpec::user("a@vezha.test").admin());
    stub.set_jwks_mode(JwksMode::Body(enc_only_key_set()));
    assert_eq!(
        verify_admin_role(&stub.rig(), &admin).await,
        AdminVerdict::Unknown,
        "the only key is for encryption: nothing to verify with"
    );
    stub.set_jwks_mode(JwksMode::Body(signing_plus_enc_key_set()));
    let oidc = stub.rig();
    assert_eq!(verify_admin_role(&oidc, &admin).await, AdminVerdict::Admin);
    let rogue_under_enc_kid = stub.mint(
        &TokenSpec::user("a@vezha.test")
            .admin()
            .rogue_key_with_its_own_kid(),
    );
    assert_eq!(
        verify_admin_role(&oidc, &rogue_under_enc_kid).await,
        AdminVerdict::NotAdmin,
        "signed by the encryption key's material under its kid: not a verification key"
    );
}

/// Many requests meeting a dead key-set endpoint at once (a cold cache, every
/// authenticated request ends in the verifier): each is `Unknown`, none is `Admin`, and
/// (VEZHA-55 batch 4: the negative cache) the endpoint sees ONE fetch for all of them, not one
/// per request in turn: the first failure is remembered for `JWKS_FAILURE_BACKOFF` and the
/// callers queued behind it are answered from it. After the window the first answer that works
/// warms the cache for everybody queued behind it: ONE fetch for all of them.
#[tokio::test]
async fn concurrent_verifications_during_an_outage_are_all_unknown_and_recovery_is_one_fetch() {
    const CALLERS: usize = 16;
    let stub = OidcStub::start().await;
    let oidc = stub.rig();
    let admin = stub.mint(&TokenSpec::user("a@vezha.test").admin());

    stub.set_jwks_mode(JwksMode::Status(503));
    let verdicts = join_all((0..CALLERS).map(|_| verify_admin_role(&oidc, &admin))).await;
    assert!(
        verdicts.iter().all(|v| *v == AdminVerdict::Unknown),
        "{verdicts:?}"
    );
    assert_eq!(
        stub.jwks_hits(),
        1,
        "one fetch for all the callers (negative cache)"
    );
    assert_eq!(
        oidc.jwks_fetches(),
        1,
        "the one fetch, which failed, cached nothing"
    );

    stub.set_jwks_mode(JwksMode::Serve);
    oidc.clock.advance(JWKS_FAILURE_BACKOFF);
    let verdicts = join_all((0..CALLERS).map(|_| verify_admin_role(&oidc, &admin))).await;
    assert!(
        verdicts.iter().all(|v| *v == AdminVerdict::Admin),
        "{verdicts:?}"
    );
    assert_eq!(
        stub.jwks_hits(),
        2,
        "the callers queued behind the first fetch use its keys"
    );
}

/// VEZHA-55 batch 4, the negative cache with the injectable clock: a failing endpoint is asked
/// ONCE per `JWKS_FAILURE_BACKOFF`, not once per request; within the window the verdict is
/// `Unknown` at once even when the endpoint has recovered; the first request after the window asks
/// again and recovers; a failure after the recovery opens a new window; a success forgets it.
#[tokio::test]
async fn a_failing_jwks_endpoint_is_asked_once_per_backoff_window_and_recovery_follows_it() {
    let stub = OidcStub::start().await;
    let oidc = stub.rig();
    let admin = stub.mint(&TokenSpec::user("a@vezha.test").admin());

    stub.set_jwks_mode(JwksMode::Status(500));
    for _ in 0..25 {
        assert_eq!(
            verify_admin_role(&oidc, &admin).await,
            AdminVerdict::Unknown
        );
    }
    assert_eq!(stub.jwks_hits(), 1, "25 requests, one fetch");

    // the endpoint recovers, but the window has not passed: still no call
    stub.set_jwks_mode(JwksMode::Serve);
    oidc.clock
        .advance(JWKS_FAILURE_BACKOFF - StdDuration::from_secs(1));
    assert_eq!(
        verify_admin_role(&oidc, &admin).await,
        AdminVerdict::Unknown
    );
    assert_eq!(stub.jwks_hits(), 1, "inside the window: no fetch");

    // past the window: asked again, and the answer repairs it
    oidc.clock.advance(StdDuration::from_secs(2));
    assert_eq!(verify_admin_role(&oidc, &admin).await, AdminVerdict::Admin);
    assert_eq!(stub.jwks_hits(), 2);
    // (a success forgets the failure window: not observable apart from the cache state, which the adapter's own tests pin)

    // a second outage: a stale cache whose refresh fails opens a new window of its own
    oidc.clock.advance(JWKS_CACHE_TTL);
    stub.set_jwks_mode(JwksMode::Status(500));
    for _ in 0..5 {
        assert_eq!(
            verify_admin_role(&oidc, &admin).await,
            AdminVerdict::Unknown
        );
    }
    assert_eq!(stub.jwks_hits(), 3, "one more fetch for the new window");
    oidc.clock.advance(JWKS_FAILURE_BACKOFF);
    assert_eq!(
        verify_admin_role(&oidc, &admin).await,
        AdminVerdict::Unknown
    );
    assert_eq!(stub.jwks_hits(), 4, "after the window it is asked again");
}

/// VEZHA-55 batch 4: the write lock of the cache is NOT held across the fetch. While the key
/// set is being fetched (the stub parks the request: a slow or blackholed identity provider) a
/// request whose key is in the fresh cache is answered at once; before, it queued behind the write
/// guard for the whole fetch (up to the client's 10 s). The parked request finishes when released.
#[tokio::test]
async fn a_slow_jwks_fetch_does_not_block_requests_the_fresh_cache_can_answer() {
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    let stub = OidcStub::start().await;
    let oidc = stub.rig();
    let (admin, rotated) = stub.admin_and_rogue_tokens("a@vezha.test");
    assert_eq!(verify_admin_role(&oidc, &admin).await, AdminVerdict::Admin);
    assert_eq!(stub.jwks_hits(), 1);

    let release = Arc::new(tokio::sync::Notify::new());
    let entered = Arc::new(AtomicUsize::new(0));
    {
        let (release, entered) = (release.clone(), entered.clone());
        stub.on_jwks_request(move || {
            let (release, entered) = (release.clone(), entered.clone());
            async move {
                entered.fetch_add(1, AtomicOrdering::SeqCst);
                release.notified().await;
            }
        });
    }
    // a kid the fresh cache lacks forces a fetch, which the stub now parks
    let parked = {
        let oidc = oidc.clone();
        tokio::spawn(async move { verify_admin_role(&oidc, &rotated).await })
    };
    let deadline = Instant::now() + StdDuration::from_secs(5);
    while entered.load(AtomicOrdering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "the fetch never started");
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    // meanwhile the cached key still verifies, without waiting for the fetch
    let verdict = tokio::time::timeout(StdDuration::from_secs(2), verify_admin_role(&oidc, &admin))
        .await
        .expect("a request the fresh cache answers was queued behind the slow fetch");
    assert_eq!(verdict, AdminVerdict::Admin);
    assert!(!parked.is_finished(), "the fetch is still parked");
    release.notify_one();
    let verdict = tokio::time::timeout(StdDuration::from_secs(5), parked)
        .await
        .expect("the parked request finishes when released")
        .expect("the task");
    assert_eq!(verdict, AdminVerdict::NotAdmin);
    stub.clear_jwks_hook();
}

/// The platform-admin dashboard socket (`stream_admin_dashboard`, the most privileged
/// upgrade, which takes no `?token=` since VEZHA-143): a verified admin gets the upgrade; the
/// same admin whose role cannot be verified is refused before the upgrade (403) by the bearer
/// form (the query form is a missing credential, 401), and the stored flag stays.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_dashboard_socket_refuses_an_unverified_admin() {
    let app = db_app().await;
    let token = app.stub.mint(&TokenSpec::user("root@vezha.test").admin());
    assert_eq!(
        app.request("GET", ADMIN_ROUTE, Some(&token)).await.0,
        StatusCode::OK,
        "premise: a verified admin, stored as one"
    );
    let server = SocketServer::start(app.router.clone()).await;

    expire_jwks_cache(&app).await;
    let WsOutcome::Open(mut socket, _) =
        ws_connect(server.addr(), DASHBOARD_ROUTE, &bearer_header(&token)).await
    else {
        panic!("a verified admin must get the dashboard upgrade");
    };
    socket.send_close(1000, "premise done").await;

    app.stub.set_jwks_mode(JwksMode::Status(500));
    expire_jwks_cache(&app).await;
    let WsOutcome::Refused(response) =
        ws_connect(server.addr(), DASHBOARD_ROUTE, &bearer_header(&token)).await
    else {
        panic!("an admin whose role could not be verified got the dashboard socket");
    };
    assert_eq!(
        (
            response.status,
            response.json()["code"].as_str().map(String::from)
        ),
        (
            StatusCode::FORBIDDEN,
            Some(ERR_DASHBOARD_NOT_ADMIN.to_string())
        ),
        "bearer"
    );
    // VEZHA-143: the query form is no credential at all, so it is the missing-credential 401
    // (the gate is never reached), whether or not the role could be verified
    for verifiable in [false, true] {
        if verifiable {
            app.stub.set_jwks_mode(JwksMode::Serve);
        }
        expire_jwks_cache(&app).await;
        let by_query = format!("{DASHBOARD_ROUTE}?token={token}");
        let WsOutcome::Refused(response) = ws_connect(server.addr(), &by_query, &[]).await else {
            panic!(
                "a token in the query string got the dashboard socket (verifiable: {verifiable})"
            );
        };
        assert_eq!(
            (
                response.status,
                response.json()["code"].as_str().map(String::from)
            ),
            (StatusCode::UNAUTHORIZED, Some("0x0008000A".to_string())),
            "?token= (verifiable: {verifiable})"
        );
    }
    assert_eq!(
        stored_admin_flag_of(&app, "root@vezha.test").await,
        Some(true),
        "the stored flag is untouched"
    );
}

/// EVERY platform-admin route that needs no request body (the others fail on their
/// extractor, before and after alike): a verified admin gets past the admin gate; the
/// same stored admin whose role cannot be verified is answered by the gate itself, 403
/// `0x00080038`, whatever the route does (a read, a block, a delete, a vacuum).
/// The route list is the inventory's `/api/platform-admin/*` routes minus the bodied ones
/// and the dashboard socket (own test), so a new bodiless admin route that skips
/// `require_admin` is caught by `every_platform_admin_route_is_in_the_sweep`.
const BODYLESS_ADMIN_ROUTES: [(&str, &str); 20] = [
    ("GET", "/api/platform-admin/users"),
    ("GET", "/api/platform-admin/clusters"),
    ("GET", "/api/platform-admin/servers"),
    ("GET", "/api/platform-admin/customers"),
    ("GET", "/api/platform-admin/customers/{id}/licenses"),
    ("POST", "/api/platform-admin/customers/{id}/block"),
    ("POST", "/api/platform-admin/customers/{id}/unblock"),
    ("DELETE", "/api/platform-admin/customers/{id}"),
    ("GET", "/api/platform-admin/geo-blocks/user/{id}"),
    ("DELETE", "/api/platform-admin/geo-blocks/{id}"),
    ("GET", "/api/platform-admin/global-geo-blocks"),
    ("DELETE", "/api/platform-admin/global-geo-blocks/{id}"),
    ("PUT", "/api/platform-admin/licenses/{id}/unpause"),
    ("DELETE", "/api/platform-admin/licenses/{id}"),
    ("PUT", "/api/platform-admin/servers/{id}/block"),
    ("PUT", "/api/platform-admin/servers/{id}/unblock"),
    (
        "GET",
        "/api/platform-admin/servers/{id}/license-assignments",
    ),
    ("GET", "/api/platform-admin/servers/disk-usage"),
    ("POST", "/api/platform-admin/servers/{id}/clear-metrics"),
    ("POST", "/api/platform-admin/vacuum-metrics"),
];

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_every_bodyless_platform_admin_route_refuses_an_unverified_admin() {
    let app = db_app().await;
    let token = app.stub.mint(&TokenSpec::user("root@vezha.test").admin());
    let send = |method: &'static str, template: &'static str| {
        let path = template.replace("{id}", &Uuid::new_v4().to_string());
        let token = token.clone();
        let app = &app;
        async move {
            let response = app
                .fetch(
                    TestRequest::new(method, &path)
                        .bearer(&token)
                        .client_ip(&next_client_ip()),
                )
                .await;
            (
                response.status,
                response.json()["code"].as_str().map(String::from),
            )
        }
    };
    // verified: past the gate (whatever the route then says about its random ids)
    for (method, template) in BODYLESS_ADMIN_ROUTES {
        expire_jwks_cache(&app).await;
        let (status, code) = send(method, template).await;
        assert_ne!(
            code.as_deref(),
            Some(ERR_NOT_ADMIN),
            "{method} {template}: a verified admin must pass the gate ({status})"
        );
    }
    // not verified: the gate answers
    app.stub.set_jwks_mode(JwksMode::Status(500));
    for (method, template) in BODYLESS_ADMIN_ROUTES {
        expire_jwks_cache(&app).await;
        let (status, code) = send(method, template).await;
        assert_eq!(
            (status, code.as_deref()),
            (StatusCode::FORBIDDEN, Some(ERR_NOT_ADMIN)),
            "{method} {template}"
        );
    }
    assert_eq!(
        stored_admin_flag_of(&app, "root@vezha.test").await,
        Some(true)
    );
}

/// The sweep above is only as good as its list: every `/api/platform-admin/*` route of the
/// inventory is either in it, the dashboard socket, or one of the eleven routes that read a
/// JSON body (their extractor answers before the handler; the characterization suite covers
/// them with a body).
#[test]
fn every_platform_admin_route_is_in_the_sweep() {
    const BODIED_OR_SOCKET: [&str; 12] = [
        "get:stream_admin_dashboard",
        "post:create_geo_block_by_user",
        "post:create_global_geo_block",
        "post:create_license",
        "put:pause_license",
        "put:cancel_license",
        "post:issue_license_to_server",
        "put:admin_set_ip_stick_mode",
        "put:update_user_license",
        "put:update_user_pause",
        "put:update_user_ip_policy",
        "put:update_user_role",
    ];
    let inventory = include_str!("route_inventory.snap");
    let mut admin_routes = 0;
    for line in inventory.lines() {
        let Some(rest) = line.strip_prefix("route /api/platform-admin/") else {
            continue;
        };
        let (path, handlers) = rest.split_once(" => ").expect("a route line");
        for handler in handlers.split(',') {
            admin_routes += 1;
            let (method, _) = handler.split_once(':').expect("method:handler");
            let in_sweep = BODYLESS_ADMIN_ROUTES.iter().any(|(m, template)| {
                m.eq_ignore_ascii_case(method)
                    && template
                        .strip_prefix("/api/platform-admin/")
                        .map(|t| {
                            // the inventory names its parameters ({customer_id}, ...)
                            let strip = |s: &str| -> String {
                                s.split('/')
                                    .map(|seg| if seg.starts_with('{') { "{}" } else { seg })
                                    .collect::<Vec<_>>()
                                    .join("/")
                            };
                            strip(t) == strip(path)
                        })
                        .unwrap_or(false)
            });
            assert!(
                in_sweep || BODIED_OR_SOCKET.contains(&handler),
                "/api/platform-admin/{path} {handler} is neither in BODYLESS_ADMIN_ROUTES nor a known bodied route or socket"
            );
        }
    }
    assert_eq!(admin_routes, 32, "the inventory's platform-admin routes");
}

/// The answers that CARRY the admin flag to the browser (`/api/auth/oidc-exchange`, the
/// `refresh-cookie` answer): a stored admin whose role cannot be verified is not told it
/// is one (the SPA caches this profile), and the stored flag stays; a verified request is.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_exchange_and_refresh_answers_claim_no_unverified_elevation() {
    let app = db_app().await;
    let spec = TokenSpec::user("root@vezha.test").admin();
    let token = app.stub.mint(&spec);
    assert_eq!(
        app.request("GET", ADMIN_ROUTE, Some(&token)).await.0,
        StatusCode::OK
    );
    app.stub.set_token_mode(TokenMode::Issue(spec));
    let exchange = || {
        TestRequest::new("POST", "/api/auth/oidc-exchange")
            .json_body(r#"{"code":"c","code_verifier":"v","redirect_uri":"http://vezha.test/cb"}"#)
            .client_ip(&next_client_ip())
    };
    let refresh = || {
        TestRequest::new("POST", "/api/auth/refresh-cookie")
            .cookie("auth_refresh_token", "the-refresh-token")
            .client_ip(&next_client_ip())
    };
    for (jwks, claimed) in [(JwksMode::Serve, true), (JwksMode::Status(500), false)] {
        app.stub.set_jwks_mode(jwks);
        for (route, request) in [("oidc-exchange", exchange()), ("refresh-cookie", refresh())] {
            expire_jwks_cache(&app).await;
            let response = app.fetch(request).await;
            assert_eq!(response.status, StatusCode::OK, "{route} {jwks:?}");
            assert_eq!(
                response.json()["user"]["isPlatformAdmin"],
                serde_json::json!(claimed),
                "{route} {jwks:?}: {}",
                response.text()
            );
        }
        assert_eq!(
            stored_admin_flag_of(&app, "root@vezha.test").await,
            Some(true),
            "{jwks:?}"
        );
    }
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

/// VEZHA-219 (the TL decision on the stored flag): a valid token with NO `realm_access.roles`
/// claim (a narrower-scope client of the same user) is silent. The request is not elevated
/// (403 on the admin route, still authenticated), the stored flag is not written either way (a
/// stored admin stays one, a stored non-admin is not promoted by a claim that is not there), a
/// first login through such a token creates an ordinary user, and a token of the same user that
/// DOES carry a role list without the role still demotes (the decision is only the claim's).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_token_without_the_realm_role_claim_neither_demotes_nor_promotes() {
    let (app, fx) = seeded_app().await;
    let (admin, outsider) = (&fx.platform_admin, &fx.outsider);
    assert!(stored_admin_flag(&app, admin.id).await, "premise");
    assert!(!stored_admin_flag(&app, outsider.id).await, "premise");
    let silent_admin = app.stub.mint(&admin.token_spec().no_realm_access());
    let (status, body) = app.request("GET", ADMIN_ROUTE, Some(&silent_admin)).await;
    assert_not_admin_but_authenticated(status, &body, "a silent token of a stored admin");
    assert!(
        stored_admin_flag(&app, admin.id).await,
        "a token that says nothing must not demote a stored admin"
    );
    let silent_outsider = app.stub.mint(&outsider.token_spec().no_realm_access());
    let (status, body) = app
        .request("GET", ADMIN_ROUTE, Some(&silent_outsider))
        .await;
    assert_not_admin_but_authenticated(status, &body, "a silent token of a non-admin");
    assert!(!stored_admin_flag(&app, outsider.id).await);

    // a first login through a silent token: an ordinary user
    let newcomer = SeedUser::new("newcomer@vezha.test");
    let token = app.stub.mint(&newcomer.token_spec().no_realm_access());
    assert_eq!(
        app.request("GET", USER_ROUTE, Some(&token)).await.0,
        StatusCode::OK
    );
    // (the row of a first login takes the token's `sub` as its id)
    assert!(!stored_admin_flag(&app, newcomer.id).await);

    // a role list that is there and lacks the role is still a decision
    let withdrawn = app.stub.mint(&admin.token_spec());
    let (status, body) = app.request("GET", ADMIN_ROUTE, Some(&withdrawn)).await;
    assert_not_admin_but_authenticated(status, &body, "a role list without the role");
    assert!(
        !stored_admin_flag(&app, admin.id).await,
        "a verified role list without the role demotes"
    );
}

/// A key set that answers but holds no usable key (`{"keys":[]}` from a broken proxy, only
/// non-RSA keys, ...) is "could not verify" (the TL review of VEZHA-213), so it never
/// demotes a stored admin (the request is not elevated, the flag stays, nobody is
/// promoted), and it does not leave an empty key set cached: the next request after the
/// endpoint is repaired is admin again with no cache expiry in between.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_key_set_without_a_usable_key_never_demotes_a_stored_admin() {
    let (app, fx) = seeded_app().await;
    let (admin, outsider) = (&fx.platform_admin, &fx.outsider);
    let admin_token = app.stub.mint(&admin.token_spec().admin());
    let outsider_token = app.stub.mint(&outsider.token_spec().admin());
    for (label, body) in UNUSABLE_KEY_SETS {
        app.stub.set_jwks_mode(JwksMode::Body(body));
        expire_jwks_cache(&app).await;
        let (status, answer) = app.request("GET", ADMIN_ROUTE, Some(&admin_token)).await;
        assert_not_admin_but_authenticated(status, &answer, label);
        assert!(
            stored_admin_flag(&app, admin.id).await,
            "{label}: a key set that cannot verify anything must not demote"
        );
        let (status, answer) = app.request("GET", ADMIN_ROUTE, Some(&outsider_token)).await;
        assert_not_admin_but_authenticated(status, &answer, label);
        assert!(
            !stored_admin_flag(&app, outsider.id).await,
            "{label}: and nobody is promoted on a claim that was not checked"
        );
        // (nothing was cached: an empty key set ACCEPTED would have answered NotAdmin and demoted the stored admin, which the
        // assertions above rule out; the cache itself is pinned by the adapter's own tests, `attacks_jwt.rs`)
    }
    app.stub.set_jwks_mode(JwksMode::Serve);
    // no cache expiry: the failures above left the cache cold, not "fresh and empty" (only the
    // negative-cache window of the last failure has to pass, VEZHA-55 batch 4)
    app.clock.advance(JWKS_FAILURE_BACKOFF);
    assert_eq!(
        app.request("GET", ADMIN_ROUTE, Some(&admin_token)).await.0,
        StatusCode::OK
    );
    assert!(stored_admin_flag(&app, admin.id).await);
}

/// VEZHA-36 O3b N5 / Q5, through the router: a key set whose only key is published for encryption cannot verify the token, so
/// it never demotes a stored admin (nothing is written, the request is not elevated), and next to the signing key the admin
/// verifies as before.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_key_set_with_only_an_encryption_key_never_demotes_a_stored_admin() {
    let (app, fx) = seeded_app().await;
    let admin = &fx.platform_admin;
    let token = app.stub.mint(&admin.token_spec().admin());
    app.stub.set_jwks_mode(JwksMode::Body(enc_only_key_set()));
    expire_jwks_cache(&app).await;
    let (status, answer) = app.request("GET", ADMIN_ROUTE, Some(&token)).await;
    assert_not_admin_but_authenticated(status, &answer, "an encryption key only");
    assert!(
        stored_admin_flag(&app, admin.id).await,
        "a key set without a verification key must not demote"
    );
    app.stub
        .set_jwks_mode(JwksMode::Body(signing_plus_enc_key_set()));
    expire_jwks_cache(&app).await;
    assert_eq!(
        app.request("GET", ADMIN_ROUTE, Some(&token)).await.0,
        StatusCode::OK,
        "the signing key next to it verifies"
    );
    assert!(stored_admin_flag(&app, admin.id).await);
}

/// The other side of it: a key set that is NOT empty but does not publish the token's `kid`
/// is the identity provider's answer about this token, a failed authentication, and the
/// old demotion write stays (a stored admin whose token cannot be matched to a published
/// key is demoted until a verified request promotes it again). Pins the boundary of
/// `db_a_key_set_without_a_usable_key_never_demotes_a_stored_admin`. A real identity
/// provider's userinfo endpoint verifies the token against ITS keys, so a token whose `kid`
/// the key set lacks only gets this far when the two answers disagree (a lagging node or
/// proxy in front of the key set): the stub's lenient userinfo stands for that.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_key_set_that_lacks_the_kid_is_a_decision_and_still_demotes() {
    let (app, fx) = seeded_app().await;
    let admin = &fx.platform_admin;
    let token = app.stub.mint(&admin.token_spec().admin());
    app.stub.set_userinfo_mode(UserinfoMode::Lenient);
    app.stub.publish_only(vec![(ROGUE_KID, &ROGUE)]);
    let (status, answer) = app.request("GET", ADMIN_ROUTE, Some(&token)).await;
    assert_not_admin_but_authenticated(status, &answer, "unpublished kid");
    assert!(
        !stored_admin_flag(&app, admin.id).await,
        "a non-empty key set without the kid is a decision against the token"
    );
    app.stub.publish_only(vec![(PRIMARY_KID, &PRIMARY)]);
    assert_eq!(
        app.request("GET", ADMIN_ROUTE, Some(&token)).await.0,
        StatusCode::OK,
        "the next verified request promotes again"
    );
    assert!(stored_admin_flag(&app, admin.id).await);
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

/// Opens an event stream that must be REFUSED and returns the refusal. A stream that opens
/// is an elevation, and it never ends: fail on the head instead of reading a body that
/// keeps coming (a hang would only be stopped by the tier's time bound).
async fn refused_event_stream(
    addr: std::net::SocketAddr,
    path: &str,
    headers: &[(String, String)],
) -> super::http_harness::HttpResponse {
    let stream = sse_open(addr, path, headers).await;
    let opened = stream
        .head
        .header("content-type")
        .is_some_and(|c| c.starts_with("text/event-stream"));
    assert!(
        !opened,
        "{path}: an event stream was opened where the request must be refused ({})",
        stream.head.status
    );
    stream.read_body().await
}

/// The stored flag is `true` and the request is not verified: every place a platform admin
/// is let past the cluster / server membership checks (`has_cluster_access_db`,
/// `verify_server_access`, `get_cluster_my_role`, the live-telemetry stream, the terminal
/// tunnel) treats it exactly like a user with no membership: the answer is the outsider's
/// answer, to the byte. With the role verified the same routes let the admin in.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_an_unverified_stored_admin_gets_no_shortcut_past_cluster_and_server_access() {
    let db = TestDb::create().await.expect("create the test database");
    let fx = cluster_fixture::seed(&db).await;
    let app = TestApp::with_database(db).await;
    let (admin, outsider) = (&fx.auth.platform_admin, &fx.auth.outsider);
    let cluster = fx.id("cluster_id");
    let server = fx.id("server_id");
    assert!(stored_admin_flag(&app, admin.id).await, "premise");
    let admin_token = app.stub.mint(&admin.token_spec().admin());
    let outsider_token = app.stub.mint(&outsider.token_spec());
    let socket = SocketServer::start(app.router.clone()).await;

    let cluster_path = format!("/api/clusters/{cluster}");
    let my_role = format!("{cluster_path}/my-role");
    let server_path = format!("{cluster_path}/servers/{server}");
    let live = format!("{server_path}/live-telemetry");
    let terminal = format!("{server_path}/terminal");
    let plain_routes = [
        cluster_path.as_str(),
        my_role.as_str(),
        server_path.as_str(),
        "/api/clusters",
    ];

    // the yardstick: what a user outside the cluster is answered
    let mut outsider_answers = Vec::new();
    for path in plain_routes {
        expire_jwks_cache(&app).await;
        outsider_answers.push(app.request("GET", path, Some(&outsider_token)).await);
    }
    expire_jwks_cache(&app).await;
    let outsider_live =
        refused_event_stream(socket.addr(), &live, &bearer_header(&outsider_token)).await;
    assert_eq!(
        (outsider_live.status, outsider_live.json()["code"].as_str()),
        (StatusCode::FORBIDDEN, Some(ERR_NO_SERVER_ACCESS)),
        "the yardstick: {}",
        outsider_live.text()
    );

    // premise: a VERIFIED admin is let in where the outsider is not
    for (path, outsider_answer) in plain_routes.iter().zip(&outsider_answers).take(3) {
        expire_jwks_cache(&app).await;
        let answer = app.request("GET", path, Some(&admin_token)).await;
        assert_eq!(
            answer.0,
            StatusCode::OK,
            "verified admin: {path}: {}",
            answer.1
        );
        assert_ne!(answer, *outsider_answer, "verified admin: {path}");
    }
    expire_jwks_cache(&app).await;
    let admin_live = sse_open(socket.addr(), &live, &bearer_header(&admin_token)).await;
    assert_eq!(
        admin_live.head.status,
        StatusCode::OK,
        "verified admin: live"
    );
    drop(admin_live);

    // the role cannot be verified: the outsider's answers, byte for byte
    for (label, mode) in JWKS_FAILURES {
        app.stub.set_jwks_mode(mode);
        for (path, outsider_answer) in plain_routes.iter().zip(&outsider_answers) {
            expire_jwks_cache(&app).await;
            let answer = app.request("GET", path, Some(&admin_token)).await;
            assert_eq!(answer, *outsider_answer, "{label}: {path}");
        }
        expire_jwks_cache(&app).await;
        let live_answer =
            refused_event_stream(socket.addr(), &live, &bearer_header(&admin_token)).await;
        assert_eq!(
            (live_answer.status, live_answer.json()["code"].as_str()),
            (StatusCode::FORBIDDEN, Some(ERR_NO_SERVER_ACCESS)),
            "{label}: live telemetry: {}",
            live_answer.text()
        );
        expire_jwks_cache(&app).await;
        let WsOutcome::Refused(refused) =
            ws_connect(socket.addr(), &terminal, &bearer_header(&admin_token)).await
        else {
            panic!("{label}: an admin whose role could not be verified got the terminal tunnel");
        };
        assert_eq!(
            (refused.status, refused.json()["code"].as_str()),
            (StatusCode::FORBIDDEN, Some(ERR_NO_SERVER_ACCESS)),
            "{label}: terminal: {}",
            refused.text()
        );
        assert!(
            stored_admin_flag(&app, admin.id).await,
            "{label}: the stored flag is untouched"
        );
    }
}

/// A burst of requests of a stored admin while the key set is down (a cold cache: each one
/// ends in the verifier) all get the unelevated answer and none of them writes the flag;
/// when the endpoint is back the same burst is all admin again.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_burst_of_requests_during_an_outage_never_writes_the_flag() {
    const BURST: usize = 12;
    let (app, fx) = seeded_app().await;
    let admin = &fx.platform_admin;
    let token = app.stub.mint(&admin.token_spec().admin());
    for (label, mode) in JWKS_FAILURES {
        app.stub.set_jwks_mode(mode);
        expire_jwks_cache(&app).await;
        let answers =
            join_all((0..BURST).map(|_| app.request("GET", ADMIN_ROUTE, Some(&token)))).await;
        for (status, body) in &answers {
            assert_not_admin_but_authenticated(*status, body, label);
        }
        assert!(stored_admin_flag(&app, admin.id).await, "{label}");
    }
    app.stub.set_jwks_mode(JwksMode::Serve);
    expire_jwks_cache(&app).await;
    let answers = join_all((0..BURST).map(|_| app.request("GET", ADMIN_ROUTE, Some(&token)))).await;
    assert!(
        answers.iter().all(|(status, _)| *status == StatusCode::OK),
        "{answers:?}"
    );
    assert!(stored_admin_flag(&app, admin.id).await);
}

/// VEZHA-239 (QA): the 5-minute Keycloak reconciliation warns about a Vezha user the identity
/// provider no longer knows. The line names the account by id and by the DOMAIN of its address
/// (the tenant), never by the address: before, `%email` wrote every such user's mailbox into the
/// log. The identity provider is the stub answering 404 for every user.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_keycloak_sync_warning_names_the_id_and_the_domain_never_the_address() {
    let logs = capture_warnings();
    let (app, fx) = seeded_app().await;
    app.stub.set_admin_mode(AdminMode::UsersStatus(404));
    sync_keycloak_users_once(&app.state)
        .await
        .expect("the sync runs");
    let text = logs.text();
    for user in [
        &fx.platform_admin,
        &fx.owner,
        &fx.viewer,
        &fx.outsider,
        &fx.blocked,
    ] {
        let id = user.id.to_string();
        let ours: Vec<&str> = text.lines().filter(|line| line.contains(&id)).collect();
        assert_eq!(ours.len(), 1, "one warning for {}: {ours:?}", user.email);
        let line = ours[0];
        assert!(line.contains("WARN"), "{line}");
        assert!(
            line.contains("not in Keycloak"),
            "the message is kept: {line}"
        );
        assert!(
            line.contains("email_domain=vezha.test"),
            "the domain is kept: {line}"
        );
        let local = user.email.split('@').next().unwrap();
        assert!(
            !line.contains(&user.email) && !line.contains(&format!("{local}@")),
            "the address reached the log: {line}"
        );
    }
    // the soft-deleted user is not checked at all
    assert!(!text.contains(&fx.deleted.id.to_string()), "{text}");
}
