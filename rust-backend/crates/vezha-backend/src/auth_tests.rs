//! Authentication tests against the real verifier (VEZHA-43).
//!
//! Three layers, all using the production `build_oidc_with_clock` (through the stub's `rig`),
//! `verify_admin_role`, `build_app_state_from` and `build_router` with the
//! test-only OIDC stub from `oidc_stub` (read its module comment first: it
//! lists which checks read the token claims and which read the database).
//!
//! 1. `verifier_*` - `verify_admin_role` against the stub's JWKS. No
//!    database, no router; runs in every plain `cargo test`.
//! 2. `app_*` - the full handler stack through `Router::oneshot`, with the
//!    in-memory store (no business database). Also runs in plain
//!    `cargo test`.
//! 3. `db_*` - the same stack over a disposable Postgres seeded with users:
//!    blocked / deleted accounts, cluster roles, claim-vs-stored-flag. These
//!    are `#[ignore]` (see `rust-backend/TESTING.md`).

use super::oidc_stub::*;
use super::pg_test_harness::TestDb;
use crate::{AdminVerdict, connect_postgres, verify_admin_role};
use axum::http::StatusCode;
use std::time::Duration as StdDuration;
use uuid::Uuid;

/// A platform-admin-only route (`require_admin`) that answers 200 without a business database (it
/// has no database part: the metrics database is absent too), since the list routes answer the
/// pool's 503 there from VEZHA-33 D3.
const ADMIN_ROUTE: &str = "/api/platform-admin/servers/disk-usage";
/// A route any authenticated user may call (`require_user`).
const USER_ROUTE: &str = "/api/clusters";
/// An authenticated route that answers from memory without a business database (the in-memory
/// tests): `/api/clusters` answers the pool's 503 there since VEZHA-33 D2 and `/api/alert-rules`
/// since VEZHA-33 D1, `/api/auth/me` in both worlds.
const MEMORY_USER_ROUTE: &str = "/api/auth/me";

const ERR_MISSING_TOKEN: &str = "0x00010023";
const ERR_IDP_REJECTED: &str = "0x0001001E";
const ERR_DELETED: &str = "0x00010016";
const ERR_BLOCKED: &str = "0x00010017";
const ERR_NOT_ADMIN: &str = "0x00080038";
const ERR_CLUSTER_DENIED: &str = "0x00020036";

fn assert_error(response: &(StatusCode, serde_json::Value), status: StatusCode, code: &str) {
    assert_eq!(
        (response.0, response.1["code"].as_str()),
        (status, Some(code)),
        "unexpected response: {:?}",
        response.1
    );
}

// ---------------------------------------------------------------------------
// 1. The verifier itself (no database, no router)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn verifier_accepts_a_valid_admin_token() {
    let stub = OidcStub::start().await;
    let oidc = stub.rig();
    let token = stub.mint(&TokenSpec::user("a@vezha.test").admin());
    assert_eq!(verify_admin_role(&oidc, &token).await, AdminVerdict::Admin);
    assert_eq!(stub.jwks_hits(), 1, "the JWKS was fetched from the stub");
}

#[tokio::test]
async fn verifier_denies_admin_without_the_platform_admin_role() {
    let stub = OidcStub::start().await;
    let oidc = stub.rig();
    let cases: [(&str, TokenSpec); 4] = [
        ("ordinary role list", TokenSpec::user("a@vezha.test")),
        (
            "empty role list",
            TokenSpec::user("a@vezha.test").roles(&[]),
        ),
        (
            "role name differs in case",
            TokenSpec::user("a@vezha.test").roles(&["Platform-Admin"]),
        ),
        (
            "role name merely contains the string",
            TokenSpec::user("a@vezha.test").roles(&["platform-admin-readonly"]),
        ),
    ];
    for (label, spec) in cases {
        let token = stub.mint(&spec);
        assert_eq!(
            verify_admin_role(&oidc, &token).await,
            AdminVerdict::NotAdmin,
            "{label}"
        );
    }
}

/// VEZHA-219: a valid token with no `realm_access` claim at all (a client whose scope leaves
/// the realm roles out) is silent, not a "no": it does not elevate, and it is no decision the
/// caller may write into the stored flag (a role list that is present and lacks the role, in
/// the test above, is `NotAdmin` and is).
#[tokio::test]
async fn verifier_is_silent_for_a_token_without_the_realm_role_claim() {
    let stub = OidcStub::start().await;
    let oidc = stub.rig();
    let token = stub.mint(&TokenSpec::user("a@vezha.test").no_realm_access());
    let verdict = verify_admin_role(&oidc, &token).await;
    assert_eq!(verdict, AdminVerdict::NoClaim);
    assert!(!verdict.is_admin(), "silent is not elevated");
    assert_eq!(verdict.decided(), None, "silent decides nothing");
}

#[tokio::test]
async fn verifier_rejects_a_token_signed_by_an_unknown_key() {
    let stub = OidcStub::start().await;
    // Same `kid` as the published key, different private key.
    let forged_kid = stub.mint(
        &TokenSpec::user("a@vezha.test")
            .admin()
            .signed_by_rogue_key(),
    );
    // A `kid` that is not in the JWKS at all.
    let unknown_kid = stub.mint(
        &TokenSpec::user("a@vezha.test")
            .admin()
            .rogue_key_unknown_kid(),
    );
    // The REAL key, but under a `kid` the JWKS does not publish: a verifier
    // that fell back to "any published key" for an unknown kid would accept
    // this (the signature is valid), so it pins the kid lookup itself.
    let mut real_key_spec = TokenSpec::user("a@vezha.test").admin();
    real_key_spec.kid = Some("kid-that-is-not-published".to_string());
    let real_key_unknown_kid = stub.mint(&real_key_spec);
    for (label, token) in [
        ("published kid, wrong key", forged_kid),
        ("unknown kid", unknown_kid),
        ("real key, unpublished kid", real_key_unknown_kid),
    ] {
        let oidc = stub.rig(); // cold cache each time
        assert_eq!(
            verify_admin_role(&oidc, &token).await,
            AdminVerdict::NotAdmin,
            "{label}"
        );
    }
}

/// The negative control for the test above: the very same forged token is
/// accepted once the stub publishes the rogue key. So the rejection comes
/// from the key set, not from a broken minter, a bad kid or the cache; and
/// a cache that is already warm with the primary key does not hide a
/// rotation either.
#[tokio::test]
async fn unknown_key_rejection_is_real_not_a_cache_artefact() {
    let stub = OidcStub::start().await;
    let oidc = stub.rig();
    let rogue = stub.mint(
        &TokenSpec::user("a@vezha.test")
            .admin()
            .rogue_key_with_its_own_kid(),
    );

    // Warm the cache with a legitimate token: one JWKS fetch, key cached.
    let valid = stub.mint(&TokenSpec::user("a@vezha.test").admin());
    assert_eq!(verify_admin_role(&oidc, &valid).await, AdminVerdict::Admin);
    assert_eq!(stub.jwks_hits(), 1);

    // Cache fresh, `kid` missing -> the verifier must go back to the JWKS
    // (fetch #2) and still say no: a real lookup, not a stale-cache miss.
    assert_eq!(
        verify_admin_role(&oidc, &rogue).await,
        AdminVerdict::NotAdmin
    );
    assert_eq!(stub.jwks_hits(), 2, "an unknown kid forces a JWKS refresh");

    // Control: publish the rogue key too; the same token now verifies.
    stub.publish_only(vec![(PRIMARY_KID, &PRIMARY), (ROGUE_KID, &ROGUE)]);
    assert_eq!(verify_admin_role(&oidc, &rogue).await, AdminVerdict::Admin);
    assert_eq!(stub.jwks_hits(), 3);

    // Withdraw it again: a cold config rejects the very same token.
    stub.publish_only(vec![(PRIMARY_KID, &PRIMARY)]);
    let cold = stub.rig();
    assert_eq!(
        verify_admin_role(&cold, &rogue).await,
        AdminVerdict::NotAdmin
    );
}

/// VEZHA-55 (the pin `verifier_keeps_trusting_a_cached_key_after_it_is_withdrawn` flipped
/// on purpose): a key already in the cache keeps verifying after the IdP withdraws it only
/// until the cache lifetime (default 300 s, was 1 h) is over; then the key set is fetched
/// again and the withdrawn key stops verifying. The clock is the cache's injectable one:
/// nothing sleeps.
#[tokio::test]
async fn verifier_stops_trusting_a_withdrawn_key_once_the_cache_lifetime_is_over() {
    let stub = OidcStub::start().await;
    let oidc = stub.rig();
    // (the default lifetime, 300 s, is what the two advances below observe: fresh at 299 s, stale at 301 s)
    let token = stub.mint(&TokenSpec::user("a@vezha.test").admin());
    assert_eq!(verify_admin_role(&oidc, &token).await, AdminVerdict::Admin);
    stub.publish_only(vec![(ROGUE_KID, &ROGUE)]);

    oidc.clock.advance(StdDuration::from_secs(299));
    assert_eq!(
        verify_admin_role(&oidc, &token).await,
        AdminVerdict::Admin,
        "cache hit: no refetch while the cache is fresh and the kid is present"
    );
    assert_eq!(stub.jwks_hits(), 1);

    oidc.clock.advance(StdDuration::from_secs(2));
    assert_eq!(
        verify_admin_role(&oidc, &token).await,
        AdminVerdict::NotAdmin,
        "past the lifetime the key set is fetched again and the key is gone"
    );
    assert_eq!(stub.jwks_hits(), 2);
    assert_eq!(
        verify_admin_role(&stub.rig(), &token).await,
        AdminVerdict::NotAdmin
    );
}

/// `OIDC_JWKS_TTL_SECONDS`: configurable, clamped to 60..=3600 s, an unusable value is the
/// default.
#[tokio::test]
async fn jwks_ttl_setting_is_clamped_and_defaults() {
    let stub = OidcStub::start().await;
    for (raw, want) in [
        (None, 300),
        (Some("120"), 120),
        (Some(" 900 "), 900),
        (Some("1"), 60),
        (Some("0"), 60),
        (Some("60"), 60),
        (Some("3600"), 3600),
        (Some("99999"), 3600),
        (Some("abc"), 300),
        (Some("-5"), 300),
        (Some("1.5"), 300),
    ] {
        let extra: Vec<(&str, &str)> = raw
            .map(|v| ("OIDC_JWKS_TTL_SECONDS", v))
            .into_iter()
            .collect();
        // the settings the composition root hands the adapter (`OidcSettings::from_lookup` reads the variable with the adapter's own
        // `jwks_ttl_from_setting`); the cache obeys it, observed next (`jwks_cache_obeys_the_configured_lifetime`)
        let settings = stub.settings(&extra);
        assert_eq!(settings.jwks_ttl, StdDuration::from_secs(want), "{raw:?}");
        // and it reaches the adapter's configuration whole: the building of the rig keeps it (a refusal would panic)
        let _ = IdentityRig::build(settings);
    }
}

/// The configured lifetime is the one the cache obeys (a clock, not a sleep).
#[tokio::test]
async fn jwks_cache_obeys_the_configured_lifetime() {
    let stub = OidcStub::start().await;
    let oidc = stub.rig_with(&[("OIDC_JWKS_TTL_SECONDS", "60")]);
    let token = stub.mint(&TokenSpec::user("a@vezha.test").admin());
    assert_eq!(verify_admin_role(&oidc, &token).await, AdminVerdict::Admin);
    oidc.clock.advance(StdDuration::from_secs(59));
    assert_eq!(verify_admin_role(&oidc, &token).await, AdminVerdict::Admin);
    assert_eq!(stub.jwks_hits(), 1, "still fresh at 59 s");
    oidc.clock.advance(StdDuration::from_secs(2));
    assert_eq!(verify_admin_role(&oidc, &token).await, AdminVerdict::Admin);
    assert_eq!(stub.jwks_hits(), 2, "stale at 61 s: fetched again");
}

/// A flood of tokens with made-up kids reaches the IdP only `JWKS_UNKNOWN_KID_BURST`
/// times per window; past that the token is "could not verify" (not elevated, nothing
/// written) without a call. The next window allows a refetch again (a rotation still works).
#[tokio::test]
async fn unknown_kid_flood_is_rate_limited_and_a_rotation_still_works_later() {
    // the line of the `Unknown` verdict is read from the process-wide capture by the tag in its key-set path (the adapter's
    // warning names the URL by scheme, host, port and path); the cause the adapter gives for a spent budget is its own text
    let log = crate::enrolment_otp_tests::capture_warnings();
    let stub = OidcStub::start().await;
    let tag = Uuid::new_v4();
    let jwks_url = format!("{}/protocol/openid-connect/certs/{tag}", stub.issuer());
    let oidc = stub.rig_with(&[("OIDC_JWKS_URL", jwks_url.as_str())]);
    let (valid, rogue) = stub.admin_and_rogue_tokens("a@vezha.test");
    assert_eq!(verify_admin_role(&oidc, &valid).await, AdminVerdict::Admin);
    assert_eq!(stub.jwks_hits(), 1);

    let burst = vezha_adapter_keycloak::JWKS_UNKNOWN_KID_BURST as usize;
    for _ in 0..burst {
        assert_eq!(
            verify_admin_role(&oidc, &rogue).await,
            AdminVerdict::NotAdmin
        );
    }
    assert_eq!(stub.jwks_hits(), 1 + burst, "each used one forced refetch");
    for _ in 0..50 {
        assert_eq!(
            verify_admin_role(&oidc, &rogue).await,
            AdminVerdict::Unknown,
            "budget used up: not elevated, no verdict against the user"
        );
    }
    assert_eq!(stub.jwks_hits(), 1 + burst, "the IdP was not called again");
    assert_eq!(oidc.jwks_fetches(), (1 + burst) as u64);
    // the cause of the `Unknown` is the budget's own (the one warning of the window names it)
    let lines: Vec<String> = log
        .text()
        .lines()
        .filter(|line| line.contains(&tag.to_string()))
        .map(str::to_string)
        .collect();
    assert_eq!(lines.len(), 1, "one warning for 50 verdicts: {lines:?}");
    assert!(
        lines[0].contains("forced refetch budget"),
        "the cause names the budget: {}",
        lines[0]
    );
    assert_eq!(
        verify_admin_role(&oidc, &valid).await,
        AdminVerdict::Admin,
        "a cached key still verifies"
    );

    // the next window: a rotation (the rogue kid is published now) is picked up
    stub.publish_only(vec![(PRIMARY_KID, &PRIMARY), (ROGUE_KID, &ROGUE)]);
    oidc.clock
        .advance(vezha_adapter_keycloak::JWKS_UNKNOWN_KID_WINDOW + StdDuration::from_secs(1));
    assert_eq!(verify_admin_role(&oidc, &rogue).await, AdminVerdict::Admin);
    assert_eq!(stub.jwks_hits(), 2 + burst);
}

/// BERSERK stage 2, round 2 (VEZHA-55): the forced refetch of an unknown kid spends the window's
/// budget WHETHER OR NOT the IdP answers. A flood of made-up kids is bounded even when some of the
/// refetches FAIL (`Unknown`, the cached keys untouched): the failed ones count against the same budget
/// as the answered ones, the ones past it are refused with NO call to the IdP, and the budget is not
/// given back when the IdP recovers inside the window.
///
/// (Rewritten for O3b, no assertion dropped: the test used to clear the cache's `last_failure` between
/// attempts to reach the budget with FAILING fetches alone. That cannot happen with the cache behind the
/// adapter, and could not in production either: a failed fetch is remembered for 10 s and the window is
/// 60 s, so at most six failures fit in one window. The same property is observed with a mix: two
/// failures, then answers that publish no such key, until the budget of `JWKS_UNKNOWN_KID_BURST` forced
/// refetches is spent; had the failures NOT counted against the budget the ninth attempt would still
/// have called the IdP. The cached keys and their time are observed by what they still do: verify.)
#[tokio::test]
async fn failed_forced_refetches_spend_the_unknown_kid_budget_and_keep_the_cache() {
    let stub = OidcStub::start().await;
    let oidc = stub.rig();
    let (valid, rogue) = stub.admin_and_rogue_tokens("a@vezha.test");
    assert_eq!(verify_admin_role(&oidc, &valid).await, AdminVerdict::Admin);
    assert_eq!(stub.jwks_hits(), 1);

    // two forced refetches fail (10 s apart: the second is outside the failure window of the first)
    stub.set_jwks_mode(JwksMode::Status(500));
    for n in 1..=2 {
        assert_eq!(
            verify_admin_role(&oidc, &rogue).await,
            AdminVerdict::Unknown,
            "refetch {n}: the IdP is down, no verdict against the user"
        );
        assert_eq!(
            verify_admin_role(&oidc, &valid).await,
            AdminVerdict::Admin,
            "a failed fetch changes nothing: the cached key still verifies"
        );
        oidc.clock
            .advance(vezha_adapter_keycloak::JWKS_FAILURE_BACKOFF);
    }
    assert_eq!(stub.jwks_hits(), 3, "each failed refetch tried the IdP");

    // the IdP recovers (inside the 60 s window); the rest of the budget is spent on answers that publish no such key
    stub.set_jwks_mode(JwksMode::Serve);
    let burst = vezha_adapter_keycloak::JWKS_UNKNOWN_KID_BURST as usize;
    for _ in 0..(burst - 2) {
        assert_eq!(
            verify_admin_role(&oidc, &rogue).await,
            AdminVerdict::NotAdmin
        );
    }
    assert_eq!(stub.jwks_hits(), 3 + burst - 2);

    // the budget is used up (the two failures counted): refused, and the IdP is not called
    for _ in 0..5 {
        assert_eq!(
            verify_admin_role(&oidc, &rogue).await,
            AdminVerdict::Unknown,
            "the budget of the window is spent"
        );
    }
    assert_eq!(stub.jwks_hits(), 3 + burst - 2, "the IdP was not called");
    assert_eq!(
        verify_admin_role(&oidc, &valid).await,
        AdminVerdict::Admin,
        "a cached key still verifies"
    );
    // the next window: the endpoint is asked again and, publishing no such key, decides
    oidc.clock
        .advance(vezha_adapter_keycloak::JWKS_UNKNOWN_KID_WINDOW + StdDuration::from_secs(1));
    assert_eq!(
        verify_admin_role(&oidc, &rogue).await,
        AdminVerdict::NotAdmin
    );
    assert_eq!(stub.jwks_hits(), 3 + burst - 2 + 1);
}

// ---------------------------------------------------------------------------
// OIDC_AUDIENCE (VEZHA-55): aud / azp
// ---------------------------------------------------------------------------

fn config_with_audience(stub: &OidcStub, audience: &str) -> std::sync::Arc<IdentityRig> {
    stub.rig_with(&[("OIDC_AUDIENCE", audience)])
}

/// Unset: nothing changes (any aud/azp, or none, still verifies as admin).
#[tokio::test]
async fn audience_unset_checks_nothing() {
    let stub = OidcStub::start().await;
    let oidc = stub.rig();
    assert!(stub.settings(&[]).audiences.is_empty());
    for spec in [
        TokenSpec::user("a@vezha.test").admin(),
        TokenSpec::user("a@vezha.test")
            .admin()
            .aud(serde_json::json!("somebody-else"))
            .azp(serde_json::json!("other-client")),
        TokenSpec::user("a@vezha.test")
            .admin()
            .aud(serde_json::Value::Null)
            .azp(serde_json::Value::Null),
    ] {
        let token = stub.mint(&spec);
        assert_eq!(verify_admin_role(&oidc, &token).await, AdminVerdict::Admin);
    }
}

/// Set: a right aud (string or list) or a right azp elevates; a wrong or missing one does
/// not (and says nothing about the stored flag: `NoClaim`), and a bad signature is still
/// `NotAdmin` whatever the audience.
#[tokio::test]
async fn audience_set_elevates_only_a_matching_aud_or_azp() {
    let stub = OidcStub::start().await;
    let oidc = config_with_audience(&stub, " vezha-backend , account2 ,,");
    assert_eq!(
        stub.settings(&[("OIDC_AUDIENCE", " vezha-backend , account2 ,,")])
            .audiences,
        vec!["vezha-backend", "account2"]
    );
    let admin = || TokenSpec::user("a@vezha.test").admin();
    let cases: Vec<(&str, TokenSpec, AdminVerdict)> = vec![
        (
            "aud string matches",
            admin().aud(serde_json::json!("vezha-backend")),
            AdminVerdict::Admin,
        ),
        (
            "aud list holds a match",
            admin().aud(serde_json::json!(["account", "account2"])),
            AdminVerdict::Admin,
        ),
        (
            "azp matches, aud does not",
            admin()
                .aud(serde_json::json!("account"))
                .azp(serde_json::json!("vezha-backend")),
            AdminVerdict::Admin,
        ),
        ("neither matches", admin(), AdminVerdict::NoClaim),
        (
            "aud list without a match, azp absent",
            admin()
                .aud(serde_json::json!(["a", "b"]))
                .azp(serde_json::Value::Null),
            AdminVerdict::NoClaim,
        ),
        (
            "no aud and no azp",
            admin()
                .aud(serde_json::Value::Null)
                .azp(serde_json::Value::Null),
            AdminVerdict::NoClaim,
        ),
        (
            "aud of a wrong type",
            admin()
                .aud(serde_json::json!(42))
                .azp(serde_json::Value::Null),
            AdminVerdict::NoClaim,
        ),
        (
            "a prefix of the audience is not the audience",
            admin()
                .aud(serde_json::json!("vezha-back"))
                .azp(serde_json::Value::Null),
            AdminVerdict::NoClaim,
        ),
        (
            "right audience, bad signature",
            admin()
                .aud(serde_json::json!("vezha-backend"))
                .signed_by_rogue_key(),
            AdminVerdict::NotAdmin,
        ),
        (
            "right audience, no admin role",
            TokenSpec::user("a@vezha.test").aud(serde_json::json!("vezha-backend")),
            AdminVerdict::NotAdmin,
        ),
    ];
    for (label, spec, want) in cases {
        let token = stub.mint(&spec);
        assert_eq!(verify_admin_role(&oidc, &token).await, want, "{label}");
    }
}

#[tokio::test]
async fn verifier_rejects_expired_and_malformed_tokens() {
    let stub = OidcStub::start().await;
    let oidc = stub.rig();
    let expired = stub.mint(&TokenSpec::user("a@vezha.test").admin().expired());
    assert_eq!(
        verify_admin_role(&oidc, &expired).await,
        AdminVerdict::NotAdmin,
        "expired"
    );

    let no_kid = stub.mint(&TokenSpec::user("a@vezha.test").admin().without_kid());
    assert_eq!(
        verify_admin_role(&oidc, &no_kid).await,
        AdminVerdict::NotAdmin,
        "no kid header"
    );

    let hs256 = stub.mint_hs256_confusion("a@vezha.test");
    assert_eq!(
        verify_admin_role(&oidc, &hs256).await,
        AdminVerdict::NotAdmin,
        "HS256 confusion"
    );

    for junk in ["", "not-a-jwt", "a.b.c"] {
        assert_eq!(
            verify_admin_role(&oidc, junk).await,
            AdminVerdict::NotAdmin,
            "junk {junk:?}"
        );
    }

    // Control: the same minter with no knob set is accepted, so the above
    // failures are the knobs' doing.
    let good = stub.mint(&TokenSpec::user("a@vezha.test").admin());
    assert_eq!(verify_admin_role(&oidc, &good).await, AdminVerdict::Admin);
}

#[tokio::test]
async fn verifier_checks_the_issuer_against_the_configured_urls() {
    let stub = OidcStub::start().await;
    let oidc = stub.rig();
    let wrong = stub.mint(&TokenSpec::user("a@vezha.test").admin().wrong_issuer());
    assert_eq!(
        verify_admin_role(&oidc, &wrong).await,
        AdminVerdict::NotAdmin,
        "wrong issuer"
    );

    // The external issuer URL is accepted as well as the internal one.
    let external = "https://auth.vezha.test/realms/vezha-test";
    let oidc = stub.rig_with(&[("OIDC_EXTERNAL_ISSUER_URL", external)]);
    let via_external = stub.mint(&TokenSpec::user("a@vezha.test").admin().issuer(external));
    assert_eq!(
        verify_admin_role(&oidc, &via_external).await,
        AdminVerdict::Admin,
        "external issuer"
    );
    let via_internal = stub.mint(&TokenSpec::user("a@vezha.test").admin());
    assert_eq!(
        verify_admin_role(&oidc, &via_internal).await,
        AdminVerdict::Admin,
        "internal issuer"
    );
    assert_eq!(
        verify_admin_role(&oidc, &wrong).await,
        AdminVerdict::NotAdmin,
        "wrong issuer still denied"
    );
}

/// Fails closed (no elevation) AND says so: the token could not be checked, which is
/// `Unknown`, not the decision "not an admin" (VEZHA-213).
#[tokio::test]
async fn verifier_fails_closed_when_the_jwks_endpoint_is_unreachable() {
    let stub = OidcStub::start().await;
    // Nothing listens on port 1.
    let oidc = stub.rig_with(&[("OIDC_JWKS_URL", "http://127.0.0.1:1/certs")]);
    let token = stub.mint(&TokenSpec::user("a@vezha.test").admin());
    let verdict = verify_admin_role(&oidc, &token).await;
    assert_eq!(verdict, AdminVerdict::Unknown);
    assert!(
        !verdict.is_admin(),
        "an unverified token never elevates the request"
    );
}

// ---------------------------------------------------------------------------
// 2. The handler stack, in-memory store (no database)
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn app_admin_token_reaches_the_admin_route() {
    let app = TestApp::on_database().await;
    let token = app.stub.mint(&TokenSpec::user("root@vezha.test").admin());
    let (status, body) = app.request("GET", ADMIN_ROUTE, Some(&token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // the route has no metrics database either: an empty list, past the admin gate
    assert_eq!(body, serde_json::json!([]));

    let (status, me) = app.request("GET", "/api/auth/me", Some(&token)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["isPlatformAdmin"], true);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn app_non_admin_token_is_forbidden_on_the_admin_route() {
    let app = TestApp::on_database().await;
    let token = app.stub.mint(&TokenSpec::user("user@vezha.test"));
    let response = app.request("GET", ADMIN_ROUTE, Some(&token)).await;
    assert_error(&response, StatusCode::FORBIDDEN, ERR_NOT_ADMIN);

    // ... but is authenticated, and not a platform admin.
    let (status, me) = app.request("GET", "/api/auth/me", Some(&token)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["isPlatformAdmin"], false);
    let (status, _) = app.request("GET", MEMORY_USER_ROUTE, Some(&token)).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn app_without_a_token_is_unauthorized() {
    let app = TestApp::unconnected().await;
    for route in [ADMIN_ROUTE, USER_ROUTE, "/api/auth/me"] {
        let response = app.request("GET", route, None).await;
        assert_error(&response, StatusCode::UNAUTHORIZED, ERR_MISSING_TOKEN);
    }
    // A non-Bearer scheme is "no token" too.
    let response = app
        .request_with_headers("GET", ADMIN_ROUTE, &[("authorization", "Basic dTpw")])
        .await;
    assert_error(&response, StatusCode::UNAUTHORIZED, ERR_MISSING_TOKEN);
    assert_eq!(app.stub.userinfo_hits(), 0, "the IdP is never asked");
}

/// Every bad token, with the stub behaving like Keycloak (userinfo verifies
/// the token), is rejected with 401 on both an admin and an ordinary route.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn app_rejects_bad_tokens_the_idp_refuses() {
    let app = TestApp::on_database().await;
    let stub = &app.stub;
    let tokens: Vec<(&str, String)> = vec![
        (
            "signed by an unknown key",
            stub.mint(
                &TokenSpec::user("x@vezha.test")
                    .admin()
                    .signed_by_rogue_key(),
            ),
        ),
        (
            "unknown kid",
            stub.mint(
                &TokenSpec::user("x@vezha.test")
                    .admin()
                    .rogue_key_unknown_kid(),
            ),
        ),
        (
            "expired",
            stub.mint(&TokenSpec::user("x@vezha.test").admin().expired()),
        ),
        (
            "wrong issuer",
            stub.mint(&TokenSpec::user("x@vezha.test").admin().wrong_issuer()),
        ),
        (
            "no kid",
            stub.mint(&TokenSpec::user("x@vezha.test").admin().without_kid()),
        ),
        ("HS256 confusion", stub.mint_hs256_confusion("x@vezha.test")),
        ("not a jwt", "not-a-jwt".to_string()),
    ];
    for (label, token) in &tokens {
        for route in [ADMIN_ROUTE, USER_ROUTE] {
            let response = app.request("GET", route, Some(token)).await;
            assert_eq!(
                (response.0, response.1["code"].as_str()),
                (StatusCode::UNAUTHORIZED, Some(ERR_IDP_REJECTED)),
                "{label} on {route}: {:?}",
                response.1
            );
        }
    }
    assert!(app.stub.userinfo_hits() >= tokens.len() * 2);

    // Control: a clean admin token is accepted by the same stub and app.
    let ok = app.stub.mint(&TokenSpec::user("x@vezha.test").admin());
    assert_eq!(
        app.request("GET", ADMIN_ROUTE, Some(&ok)).await.0,
        StatusCode::OK
    );
}

/// The production verifier on its own: an identity provider that vouches for
/// everything (`Lenient`) does not make a forged token an admin. The caller is
/// still authenticated as an ordinary user, because `fetch_oidc_profile`
/// trusts the IdP's answer - that is how production is built today (TASK-039-H
/// adds the local check only for the admin claim). Tracked as VEZHA-55: if
/// authentication moves to local validation, this test is meant to flip.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn app_verifier_denies_admin_even_if_the_idp_vouches_for_a_forged_token() {
    let app = TestApp::on_database().await;
    app.stub.set_userinfo_mode(UserinfoMode::Lenient);
    let stub = &app.stub;
    let forged: Vec<(&str, String)> = vec![
        (
            "signed by an unknown key",
            stub.mint(
                &TokenSpec::user("f@vezha.test")
                    .admin()
                    .signed_by_rogue_key(),
            ),
        ),
        (
            "unknown kid",
            stub.mint(
                &TokenSpec::user("f@vezha.test")
                    .admin()
                    .rogue_key_unknown_kid(),
            ),
        ),
        (
            "expired",
            stub.mint(&TokenSpec::user("f@vezha.test").admin().expired()),
        ),
        (
            "wrong issuer",
            stub.mint(&TokenSpec::user("f@vezha.test").admin().wrong_issuer()),
        ),
        (
            "no kid",
            stub.mint(&TokenSpec::user("f@vezha.test").admin().without_kid()),
        ),
        ("HS256 confusion", stub.mint_hs256_confusion("f@vezha.test")),
    ];
    for (label, token) in &forged {
        let response = app.request("GET", ADMIN_ROUTE, Some(token)).await;
        assert_error(&response, StatusCode::FORBIDDEN, ERR_NOT_ADMIN);
        let (status, me) = app.request("GET", "/api/auth/me", Some(token)).await;
        assert_eq!(
            (status, me["isPlatformAdmin"].clone()),
            (StatusCode::OK, serde_json::json!(false)),
            "{label}"
        );
    }

    // Control (same lenient stub, same app): a genuinely signed admin token
    // IS admin, so the 403s above are the verifier's doing.
    let genuine = app.stub.mint(&TokenSpec::user("f@vezha.test").admin());
    assert_eq!(
        app.request("GET", ADMIN_ROUTE, Some(&genuine)).await.0,
        StatusCode::OK
    );
}

// ---------------------------------------------------------------------------
// 3. The handler stack over a seeded disposable Postgres
// ---------------------------------------------------------------------------

async fn seeded_app() -> (TestApp, AuthFixture) {
    let db = TestDb::create().await.expect("create the test database");
    let fixture = AuthFixture::seed(&db).await;
    (TestApp::with_database(db).await, fixture)
}

async fn stored_admin_flag(app: &TestApp, id: Uuid) -> bool {
    let db = app.db.as_ref().expect("database-backed app");
    let client = connect_postgres(db.url(), "probe").await.unwrap();
    client
        .query_one("SELECT is_admin FROM app_users WHERE id = $1", &[&id])
        .await
        .unwrap()
        .get(0)
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_platform_admin_reaches_the_admin_route() {
    let (app, fx) = seeded_app().await;
    let token = app.stub.mint(&fx.platform_admin.token_spec().admin());
    let (status, body) = app
        .request("GET", "/api/platform-admin/users", Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut emails: Vec<String> = body
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["email"].as_str().unwrap().to_string())
        .collect();
    emails.sort();
    // The deleted user is filtered out by the handler; the blocked one is not.
    let mut expected: Vec<String> = [
        &fx.platform_admin,
        &fx.owner,
        &fx.cluster_admin,
        &fx.manager,
        &fx.viewer,
        &fx.outsider,
        &fx.blocked,
    ]
    .iter()
    .map(|u| u.email.clone())
    .collect();
    expected.sort();
    assert_eq!(emails, expected);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_cluster_roles_do_not_grant_platform_admin() {
    let (app, fx) = seeded_app().await;
    for user in [
        &fx.owner,
        &fx.cluster_admin,
        &fx.manager,
        &fx.viewer,
        &fx.outsider,
    ] {
        let token = app.stub.mint(&user.token_spec());
        let response = app.request("GET", ADMIN_ROUTE, Some(&token)).await;
        assert_error(&response, StatusCode::FORBIDDEN, ERR_NOT_ADMIN);
    }
    // Claiming cluster-ish role names in the token changes nothing.
    let token =
        app.stub.mint(
            &fx.outsider
                .token_spec()
                .roles(&["Owner", "Admin", "cluster-admin"]),
        );
    let response = app.request("GET", ADMIN_ROUTE, Some(&token)).await;
    assert_error(&response, StatusCode::FORBIDDEN, ERR_NOT_ADMIN);
}

/// Cluster roles are read from `clusters.owner_id` / `cluster_members.role`
/// in the database, never from the token.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_cluster_role_comes_from_the_database() {
    let (app, fx) = seeded_app().await;
    let path = format!("/api/clusters/{}/my-role", fx.cluster_id);
    for (user, role) in [
        (&fx.owner, "Owner"),
        (&fx.cluster_admin, "Admin"),
        (&fx.manager, "Manager"),
        (&fx.viewer, "Viewer"),
    ] {
        let token = app.stub.mint(&user.token_spec());
        let (status, body) = app.request("GET", &path, Some(&token)).await;
        assert_eq!(status, StatusCode::OK, "{}: {body}", user.email);
        assert_eq!(body["role"], role, "{}", user.email);
        assert_eq!(body["isPlatformAdmin"], false);
    }
    let token = app.stub.mint(&fx.outsider.token_spec());
    let response = app.request("GET", &path, Some(&token)).await;
    assert_error(&response, StatusCode::FORBIDDEN, ERR_CLUSTER_DENIED);

    // A platform admin who is not a member sees the cluster, with no role.
    let token = app.stub.mint(&fx.platform_admin.token_spec().admin());
    let (status, body) = app.request("GET", &path, Some(&token)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        (body["role"].clone(), body["isPlatformAdmin"].clone()),
        (serde_json::Value::Null, serde_json::json!(true))
    );

    // The list route is scoped to the caller's clusters.
    let token = app.stub.mint(&fx.viewer.token_spec());
    let (_, list) = app.request("GET", USER_ROUTE, Some(&token)).await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    let token = app.stub.mint(&fx.outsider.token_spec());
    let (_, list) = app.request("GET", USER_ROUTE, Some(&token)).await;
    assert!(list.as_array().unwrap().is_empty());
}

/// Blocked and deleted are DB decisions (step 6 in the `oidc_stub` module
/// comment): a perfectly valid, correctly signed token is still refused with
/// 403 on every authenticated route, admin claim or not.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_blocked_and_deleted_users_are_rejected() {
    let (app, fx) = seeded_app().await;
    for (user, code) in [(&fx.blocked, ERR_BLOCKED), (&fx.deleted, ERR_DELETED)] {
        for spec in [user.token_spec(), user.token_spec().admin()] {
            let token = app.stub.mint(&spec);
            for route in [USER_ROUTE, "/api/auth/me", ADMIN_ROUTE] {
                let response = app.request("GET", route, Some(&token)).await;
                assert_error(&response, StatusCode::FORBIDDEN, code);
            }
        }
    }
    // Control: an active user with the same shape of token passes.
    let token = app.stub.mint(&fx.outsider.token_spec());
    assert_eq!(
        app.request("GET", USER_ROUTE, Some(&token)).await.0,
        StatusCode::OK
    );
}

/// The block is live: flipping `blocked_at` in the database changes the very
/// next request, with the same token (there is no token-side state).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_block_and_unblock_take_effect_on_the_next_request() {
    let (app, fx) = seeded_app().await;
    let token = app.stub.mint(&fx.outsider.token_spec());
    assert_eq!(
        app.request("GET", USER_ROUTE, Some(&token)).await.0,
        StatusCode::OK
    );

    let url = app.db.as_ref().unwrap().url().to_string();
    let client = connect_postgres(&url, "flip").await.unwrap();
    client
        .execute(
            "UPDATE app_users SET blocked_at = NOW() WHERE id = $1",
            &[&fx.outsider.id],
        )
        .await
        .unwrap();
    let response = app.request("GET", USER_ROUTE, Some(&token)).await;
    assert_error(&response, StatusCode::FORBIDDEN, ERR_BLOCKED);

    client
        .execute(
            "UPDATE app_users SET blocked_at = NULL WHERE id = $1",
            &[&fx.outsider.id],
        )
        .await
        .unwrap();
    assert_eq!(
        app.request("GET", USER_ROUTE, Some(&token)).await.0,
        StatusCode::OK
    );
}

/// The token claim, not the stored `is_admin` flag, is authoritative - and
/// the flag is rewritten to match on each request.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_admin_claim_overrides_the_stored_flag() {
    let (app, fx) = seeded_app().await;

    // Stored admin, token without the role: demoted.
    assert!(stored_admin_flag(&app, fx.platform_admin.id).await);
    let token = app.stub.mint(&fx.platform_admin.token_spec());
    let response = app.request("GET", ADMIN_ROUTE, Some(&token)).await;
    assert_error(&response, StatusCode::FORBIDDEN, ERR_NOT_ADMIN);
    assert!(!stored_admin_flag(&app, fx.platform_admin.id).await);

    // Stored non-admin, token with the role: promoted.
    assert!(!stored_admin_flag(&app, fx.outsider.id).await);
    let token = app.stub.mint(&fx.outsider.token_spec().admin());
    assert_eq!(
        app.request("GET", ADMIN_ROUTE, Some(&token)).await.0,
        StatusCode::OK
    );
    assert!(stored_admin_flag(&app, fx.outsider.id).await);
}

/// A stored admin flag cannot be used to keep admin rights with a forged
/// token: the IdP (Keycloak-like stub) refuses it outright, and a vouching
/// IdP still gets the production verifier's denial plus a demotion.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_forged_tokens_do_not_keep_a_stored_admin_flag() {
    let (app, fx) = seeded_app().await;
    let admin = &fx.platform_admin;
    let forged = [
        app.stub
            .mint(&admin.token_spec().admin().signed_by_rogue_key()),
        app.stub
            .mint(&admin.token_spec().admin().rogue_key_unknown_kid()),
        app.stub.mint(&admin.token_spec().admin().expired()),
        app.stub.mint(&admin.token_spec().admin().wrong_issuer()),
    ];
    // Keycloak-like IdP: refused before any user lookup.
    for token in &forged {
        let response = app.request("GET", ADMIN_ROUTE, Some(token)).await;
        assert_error(&response, StatusCode::UNAUTHORIZED, ERR_IDP_REJECTED);
    }
    assert!(
        stored_admin_flag(&app, admin.id).await,
        "refused tokens touch nothing"
    );

    // Vouching IdP: authenticated, but not admin; the stored flag follows.
    app.stub.set_userinfo_mode(UserinfoMode::Lenient);
    let response = app.request("GET", ADMIN_ROUTE, Some(&forged[0])).await;
    assert_error(&response, StatusCode::FORBIDDEN, ERR_NOT_ADMIN);
    assert!(!stored_admin_flag(&app, admin.id).await);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_first_login_provisions_the_user_from_the_token() {
    let (app, _fx) = seeded_app().await;
    let sub = Uuid::new_v4();
    let token = app
        .stub
        .mint(&TokenSpec::user("newcomer@vezha.test").sub(sub).admin());
    let (status, _) = app.request("GET", USER_ROUTE, Some(&token)).await;
    assert_eq!(status, StatusCode::OK);
    let db = app.db.as_ref().unwrap();
    let client = connect_postgres(db.url(), "probe").await.unwrap();
    let row = client
        .query_one(
            "SELECT id, is_admin, blocked_at IS NULL AND deleted_at IS NULL AS active \
             FROM app_users WHERE email = 'newcomer@vezha.test'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        row.get::<_, Uuid>("id"),
        sub,
        "app_users.id is the Keycloak sub"
    );
    assert!(row.get::<_, bool>("is_admin"));
    assert!(row.get::<_, bool>("active"));
}
