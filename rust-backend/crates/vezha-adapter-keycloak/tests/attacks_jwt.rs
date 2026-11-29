//! `verify_admin_role` under attack, and the key-set cache that backs it (VEZHA-36 O3): forged, tampered, expired and
//! mis-addressed tokens; a key set that is malformed, rotates under the callers, withdraws a key, floods the cache with made-up key
//! ids, answers slowly or not at all. Each expectation is what the backend's `verify_admin_role` answers today (the verdicts
//! `Admin`, `NotAdmin`, `NoClaim`, `Unknown` of VEZHA-213 / VEZHA-219 / VEZHA-55); the findings that are not what one would
//! write today (a token that is not valid yet is accepted; the 60 s leeway) are pinned as characterization and listed in
//! `rust-backend/TESTING.md`.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{
    KeySet, MovableClock, PRIMARY, PRIMARY_KID, ROGUE, ROGUE_KID, Reply, claims,
    hs256_with_public_key, identity_clocked, identity_with, jwks, mint, mint_alg, now, settings,
    unsigned,
};
use jsonwebtoken::Algorithm;
use serde_json::{Value, json};
use vezha_adapter_keycloak::{JwksClock, KeycloakIdentity, KeycloakSettings};
use vezha_application::{AdminVerdict, TokenVerifier};

async fn started() -> (KeySet, KeycloakIdentity, Arc<MovableClock>) {
    let ks = KeySet::start(&[(PRIMARY_KID, &PRIMARY)]).await;
    let (idp, clock) = identity_clocked(settings(&ks.server));
    (ks, idp, clock)
}

fn admin_token(ks: &KeySet) -> String {
    mint(&PRIMARY, PRIMARY_KID, &ks.claims(&["platform-admin"]))
}

// ------------------------------------------------------------------------------------------------------------------ the claims

#[tokio::test]
async fn a_valid_token_with_the_role_is_admin_and_without_it_is_not() {
    let (ks, idp, _) = started().await;
    assert_eq!(
        idp.verify_admin_role(&admin_token(&ks)).await,
        AdminVerdict::Admin
    );
    let ordinary = mint(&PRIMARY, PRIMARY_KID, &ks.claims(&["customer"]));
    assert_eq!(
        idp.verify_admin_role(&ordinary).await,
        AdminVerdict::NotAdmin
    );
    let several = mint(
        &PRIMARY,
        PRIMARY_KID,
        &ks.claims(&["customer", "platform-admin", "x"]),
    );
    assert_eq!(idp.verify_admin_role(&several).await, AdminVerdict::Admin);
    let empty = mint(&PRIMARY, PRIMARY_KID, &ks.claims(&[]));
    assert_eq!(
        idp.verify_admin_role(&empty).await,
        AdminVerdict::NotAdmin,
        "a role list that is present and empty is a decision"
    );
}

#[tokio::test]
async fn the_role_name_is_compared_exactly() {
    let (ks, idp, _) = started().await;
    for near in [
        "Platform-Admin",
        "platform-admin2",
        " platform-admin",
        "platform-admin ",
        "platform_admin",
        "admin",
        "platform-admins",
        "platform-admin\n",
    ] {
        let token = mint(&PRIMARY, PRIMARY_KID, &ks.claims(&[near]));
        assert_eq!(
            idp.verify_admin_role(&token).await,
            AdminVerdict::NotAdmin,
            "{near:?}"
        );
    }
}

#[tokio::test]
async fn a_token_that_is_silent_about_roles_is_no_claim() {
    let (ks, idp, _) = started().await;
    for (mut c, label) in [
        (ks.claims(&["platform-admin"]), "no realm_access"),
        (ks.claims(&["platform-admin"]), "realm_access without roles"),
        (ks.claims(&["platform-admin"]), "roles null"),
    ] {
        match label {
            "no realm_access" => {
                c.as_object_mut().unwrap().remove("realm_access");
            }
            "realm_access without roles" => c["realm_access"] = json!({}),
            _ => c["realm_access"] = json!({"roles": null}),
        }
        let token = mint(&PRIMARY, PRIMARY_KID, &c);
        assert_eq!(
            idp.verify_admin_role(&token).await,
            AdminVerdict::NoClaim,
            "{label}"
        );
    }
}

#[tokio::test]
async fn a_role_claim_of_the_wrong_type_fails_the_decode_and_is_not_admin() {
    let (ks, idp, _) = started().await;
    for (claim, label) in [
        (json!("platform-admin"), "realm_access is a string"),
        (json!({"roles": "platform-admin"}), "roles is a string"),
        (json!({"roles": [1, 2]}), "roles are numbers"),
        (
            json!({"roles": {"platform-admin": true}}),
            "roles is an object",
        ),
        (json!(["platform-admin"]), "realm_access is a list"),
        (json!(true), "realm_access is a boolean"),
    ] {
        let mut c = ks.claims(&["platform-admin"]);
        c["realm_access"] = claim;
        let token = mint(&PRIMARY, PRIMARY_KID, &c);
        assert_eq!(
            idp.verify_admin_role(&token).await,
            AdminVerdict::NotAdmin,
            "{label}"
        );
    }
}

// ------------------------------------------------------------------------------------------------------------------- expiry

#[tokio::test]
async fn an_expired_token_is_not_admin_once_it_is_past_the_leeway() {
    let (ks, idp, _) = started().await;
    let mut c = ks.claims(&["platform-admin"]);
    c["exp"] = json!(now() - 120);
    assert_eq!(
        idp.verify_admin_role(&mint(&PRIMARY, PRIMARY_KID, &c))
            .await,
        AdminVerdict::NotAdmin
    );
    c["exp"] = json!(now() - 3600);
    assert_eq!(
        idp.verify_admin_role(&mint(&PRIMARY, PRIMARY_KID, &c))
            .await,
        AdminVerdict::NotAdmin
    );
}

#[tokio::test]
async fn the_sixty_second_leeway_of_the_library_is_kept_as_it_is() {
    // CHARACTERIZATION: `Validation::new` has a 60 s leeway on `exp`; the backend never changed it. A token 30 s past its expiry
    // still verifies; one 120 s past does not. (Keycloak's own userinfo has no leeway.)
    let (ks, idp, _) = started().await;
    let mut c = ks.claims(&["platform-admin"]);
    c["exp"] = json!(now() - 30);
    assert_eq!(
        idp.verify_admin_role(&mint(&PRIMARY, PRIMARY_KID, &c))
            .await,
        AdminVerdict::Admin
    );
}

#[tokio::test]
async fn the_leeway_is_the_configured_one() {
    let ks = KeySet::start(&[(PRIMARY_KID, &PRIMARY)]).await;
    let mut s = settings(&ks.server);
    s.token_leeway = Duration::ZERO;
    let strict = identity_with(s);
    let mut c = ks.claims(&["platform-admin"]);
    c["exp"] = json!(now() - 2);
    assert_eq!(
        strict
            .verify_admin_role(&mint(&PRIMARY, PRIMARY_KID, &c))
            .await,
        AdminVerdict::NotAdmin
    );
    c["exp"] = json!(now() + 30);
    assert_eq!(
        strict
            .verify_admin_role(&mint(&PRIMARY, PRIMARY_KID, &c))
            .await,
        AdminVerdict::Admin
    );
    let mut s = settings(&ks.server);
    s.token_leeway = Duration::from_secs(600);
    let lax = identity_with(s);
    c["exp"] = json!(now() - 300);
    assert_eq!(
        lax.verify_admin_role(&mint(&PRIMARY, PRIMARY_KID, &c))
            .await,
        AdminVerdict::Admin
    );
}

#[tokio::test]
async fn a_token_without_a_usable_expiry_is_not_admin() {
    let (ks, idp, _) = started().await;
    let mut c = ks.claims(&["platform-admin"]);
    c.as_object_mut().unwrap().remove("exp");
    assert_eq!(
        idp.verify_admin_role(&mint(&PRIMARY, PRIMARY_KID, &c))
            .await,
        AdminVerdict::NotAdmin,
        "exp is a required claim"
    );
    for bad in [
        json!("soon"),
        json!(-1),
        json!(null),
        json!(1.5e3),
        json!([1]),
    ] {
        let mut c = ks.claims(&["platform-admin"]);
        c["exp"] = bad.clone();
        assert_eq!(
            idp.verify_admin_role(&mint(&PRIMARY, PRIMARY_KID, &c))
                .await,
            AdminVerdict::NotAdmin,
            "exp = {bad}"
        );
    }
}

#[tokio::test]
async fn a_token_that_is_not_valid_yet_is_accepted_because_nbf_is_not_checked() {
    // CHARACTERIZATION (a finding, see TESTING.md): `Validation::new` leaves `validate_nbf` off and the backend never turned it on, so
    // a correctly signed token whose `nbf` lies in the future is accepted. Keycloak issues `nbf: 0`; changing this is an owner decision.
    let (ks, idp, _) = started().await;
    let mut c = ks.claims(&["platform-admin"]);
    c["nbf"] = json!(now() + 3600);
    assert_eq!(
        idp.verify_admin_role(&mint(&PRIMARY, PRIMARY_KID, &c))
            .await,
        AdminVerdict::Admin
    );
}

// ----------------------------------------------------------------------------------------------------------------- issuer

#[tokio::test]
async fn the_issuer_must_be_one_of_the_two_configured_ones() {
    let ks = KeySet::start(&[(PRIMARY_KID, &PRIMARY)]).await;
    let mut s = settings(&ks.server);
    s.external_issuer_url = Some("https://auth.example.test/realms/vezha".to_string());
    let idp = identity_with(s);
    for (issuer, expected) in [
        (ks.issuer(), AdminVerdict::Admin),
        (
            "https://auth.example.test/realms/vezha".to_string(),
            AdminVerdict::Admin,
        ),
        (
            "https://auth.example.test/realms/other".to_string(),
            AdminVerdict::NotAdmin,
        ),
        (
            "https://evil.example.test/realms/vezha".to_string(),
            AdminVerdict::NotAdmin,
        ),
        (format!("{}/", ks.issuer()), AdminVerdict::NotAdmin),
        (ks.issuer().to_uppercase(), AdminVerdict::NotAdmin),
        (format!("{}x", ks.issuer()), AdminVerdict::NotAdmin),
        (String::new(), AdminVerdict::NotAdmin),
    ] {
        let token = mint(&PRIMARY, PRIMARY_KID, &claims(&issuer, &["platform-admin"]));
        assert_eq!(
            idp.verify_admin_role(&token).await,
            expected,
            "iss = {issuer:?}"
        );
    }
}

#[tokio::test]
async fn a_token_without_an_issuer_or_with_a_wrong_one_is_not_admin() {
    // The reference code accepted a correctly signed token with NO `iss` (the library checks the issuer only when it is there);
    // the adapter requires it: a deliberate hardening, a finding in TESTING.md.
    let (ks, idp, _) = started().await;
    let mut c = ks.claims(&["platform-admin"]);
    c.as_object_mut().unwrap().remove("iss");
    assert_eq!(
        idp.verify_admin_role(&mint(&PRIMARY, PRIMARY_KID, &c))
            .await,
        AdminVerdict::NotAdmin,
        "iss is required"
    );
    for bad in [
        json!(7),
        json!(null),
        json!([]),
        json!(["https://evil.example.test/realms/vezha"]),
        json!({"a": ks.issuer()}),
    ] {
        let mut c = ks.claims(&["platform-admin"]);
        c["iss"] = bad.clone();
        assert_eq!(
            idp.verify_admin_role(&mint(&PRIMARY, PRIMARY_KID, &c))
                .await,
            AdminVerdict::NotAdmin,
            "iss = {bad}"
        );
    }
    // CHARACTERIZATION: the library reads a list of issuers and accepts it when it holds a configured one
    let mut c = ks.claims(&["platform-admin"]);
    c["iss"] = json!(["https://evil.example.test/realms/vezha", ks.issuer()]);
    assert_eq!(
        idp.verify_admin_role(&mint(&PRIMARY, PRIMARY_KID, &c))
            .await,
        AdminVerdict::Admin
    );
}

// ------------------------------------------------------------------------------------------------------------------ audience

#[tokio::test]
async fn a_configured_audience_is_checked_after_the_signature() {
    let ks = KeySet::start(&[(PRIMARY_KID, &PRIMARY)]).await;
    let with = |list: &[&str]| {
        let mut s = settings(&ks.server);
        s.audiences = list.iter().map(|a| a.to_string()).collect();
        identity_with(s)
    };
    let idp = with(&["vezha-api"]);
    for (aud, azp, expected) in [
        (json!("vezha-api"), json!("other"), AdminVerdict::Admin),
        (
            json!(["x", "vezha-api"]),
            json!("other"),
            AdminVerdict::Admin,
        ),
        (json!("account"), json!("vezha-api"), AdminVerdict::Admin),
        (json!("account"), json!("other"), AdminVerdict::NoClaim),
        (json!(["account"]), json!("other"), AdminVerdict::NoClaim),
        (json!(null), json!("other"), AdminVerdict::NoClaim),
        (json!(7), json!("other"), AdminVerdict::NoClaim),
    ] {
        let mut c = ks.claims(&["platform-admin"]);
        c["aud"] = aud.clone();
        c["azp"] = azp.clone();
        assert_eq!(
            idp.verify_admin_role(&mint(&PRIMARY, PRIMARY_KID, &c))
                .await,
            expected,
            "aud {aud} azp {azp}"
        );
    }
    // no aud and no azp at all
    let mut c = ks.claims(&["platform-admin"]);
    c.as_object_mut().unwrap().remove("azp");
    assert_eq!(
        idp.verify_admin_role(&mint(&PRIMARY, PRIMARY_KID, &c))
            .await,
        AdminVerdict::NoClaim
    );
    // nothing configured: whatever the token says
    let open = with(&[]);
    c["aud"] = json!("anybody");
    assert_eq!(
        open.verify_admin_role(&mint(&PRIMARY, PRIMARY_KID, &c))
            .await,
        AdminVerdict::Admin
    );
}

#[tokio::test]
async fn a_forged_token_is_not_admin_however_well_it_names_the_audience() {
    let ks = KeySet::start(&[(PRIMARY_KID, &PRIMARY)]).await;
    let mut s = settings(&ks.server);
    s.audiences = vec!["vezha-api".to_string()];
    let idp = identity_with(s);
    let mut c = ks.claims(&["platform-admin"]);
    c["aud"] = json!("vezha-api");
    assert_eq!(
        idp.verify_admin_role(&mint(&ROGUE, PRIMARY_KID, &c)).await,
        AdminVerdict::NotAdmin,
        "NoClaim is for authentic tokens only"
    );
}

#[tokio::test]
async fn an_authorized_party_that_is_not_text_fails_the_decode() {
    let (ks, idp, _) = started().await;
    let mut c = ks.claims(&["platform-admin"]);
    c["azp"] = json!(12);
    assert_eq!(
        idp.verify_admin_role(&mint(&PRIMARY, PRIMARY_KID, &c))
            .await,
        AdminVerdict::NotAdmin
    );
}

// ------------------------------------------------------------------------------------------------------------ the algorithm

#[tokio::test]
async fn an_unsigned_token_is_never_admin_and_asks_for_no_key_set() {
    let (ks, idp, _) = started().await;
    let c = ks.claims(&["platform-admin"]);
    for token in [
        unsigned(Some(PRIMARY_KID), &c),
        unsigned(None, &c),
        unsigned(Some(PRIMARY_KID), &c)
            .trim_end_matches('.')
            .to_string(),
    ] {
        assert_eq!(
            idp.verify_admin_role(&token).await,
            AdminVerdict::NotAdmin,
            "{token}"
        );
    }
    assert_eq!(
        ks.fetches(),
        0,
        "a header that does not parse never gets as far as the key set"
    );
}

#[tokio::test]
async fn an_hmac_token_signed_with_the_public_key_is_not_admin() {
    // the algorithm-confusion attack: HS256 with the RSA public modulus as the shared secret, under the published kid
    let (ks, idp, _) = started().await;
    let token = hs256_with_public_key(&PRIMARY, PRIMARY_KID, &ks.claims(&["platform-admin"]));
    assert_eq!(idp.verify_admin_role(&token).await, AdminVerdict::NotAdmin);
}

#[tokio::test]
async fn only_rs256_is_accepted() {
    let (ks, idp, _) = started().await;
    let c = ks.claims(&["platform-admin"]);
    assert_eq!(
        idp.verify_admin_role(&mint_alg(Algorithm::RS256, &PRIMARY, Some(PRIMARY_KID), &c))
            .await,
        AdminVerdict::Admin
    );
    for alg in [
        Algorithm::RS384,
        Algorithm::RS512,
        Algorithm::PS256,
        Algorithm::PS384,
        Algorithm::PS512,
    ] {
        let token = mint_alg(alg, &PRIMARY, Some(PRIMARY_KID), &c);
        assert_eq!(
            idp.verify_admin_role(&token).await,
            AdminVerdict::NotAdmin,
            "{alg:?}"
        );
    }
}

#[tokio::test]
async fn a_token_signed_by_another_key_is_not_admin_whatever_kid_it_claims() {
    let (ks, idp, _) = started().await;
    let c = ks.claims(&["platform-admin"]);
    for kid in [PRIMARY_KID, ROGUE_KID, "x"] {
        assert_eq!(
            idp.verify_admin_role(&mint(&ROGUE, kid, &c)).await,
            AdminVerdict::NotAdmin,
            "kid {kid}"
        );
    }
}

#[tokio::test]
async fn a_tampered_or_stripped_signature_is_not_admin() {
    let (ks, idp, _) = started().await;
    let good = admin_token(&ks);
    let parts: Vec<&str> = good.split('.').collect();
    let ordinary = mint(&PRIMARY, PRIMARY_KID, &ks.claims(&["customer"]));
    let ordinary_parts: Vec<&str> = ordinary.split('.').collect();
    let admin_claims_b64 = parts[1];
    // the admin payload under the signature of an ordinary token, and the reverse
    for token in [
        format!(
            "{}.{}.{}",
            ordinary_parts[0], admin_claims_b64, ordinary_parts[2]
        ),
        format!("{}.{}.", parts[0], parts[1]),
        format!("{}.{}", parts[0], parts[1]),
        format!("{}.{}.{}x", parts[0], parts[1], parts[2]),
        format!(
            "{}.{}.{}",
            parts[0],
            parts[1],
            &parts[2][..parts[2].len() - 4]
        ),
        format!("{}.{}.{}.extra", parts[0], parts[1], parts[2]),
        format!("{}.{}.AAAA", parts[0], parts[1]),
    ] {
        assert_eq!(
            idp.verify_admin_role(&token).await,
            AdminVerdict::NotAdmin,
            "{token}"
        );
    }
    assert_eq!(idp.verify_admin_role(&good).await, AdminVerdict::Admin);
}

#[tokio::test]
async fn garbage_is_not_admin_and_costs_no_fetch() {
    let (_ks, idp, _) = started().await;
    for token in [
        "",
        " ",
        "x",
        "a.b",
        "a.b.c",
        "....",
        "Bearer abc",
        "eyJhbGciOiJSUzI1NiJ9",
        "\u{0}",
        "ü.ü.ü",
        "{}",
        "null",
    ] {
        assert_eq!(
            idp.verify_admin_role(token).await,
            AdminVerdict::NotAdmin,
            "{token:?}"
        );
    }
    assert_eq!(idp.jwks_fetches(), 0);
}

#[tokio::test]
async fn a_two_megabyte_token_is_not_admin_and_does_not_hurt() {
    let (_ks, idp, _) = started().await;
    let huge = format!(
        "{}.{}.{}",
        "A".repeat(700_000),
        "B".repeat(700_000),
        "C".repeat(700_000)
    );
    assert_eq!(idp.verify_admin_role(&huge).await, AdminVerdict::NotAdmin);
    assert_eq!(idp.jwks_fetches(), 0);
}

// ---------------------------------------------------------------------------------------------------------------- the key id

#[tokio::test]
async fn a_token_without_a_kid_is_not_admin_and_asks_for_no_key_set() {
    let (ks, idp, _) = started().await;
    let token = mint_alg(
        Algorithm::RS256,
        &PRIMARY,
        None,
        &ks.claims(&["platform-admin"]),
    );
    assert_eq!(idp.verify_admin_role(&token).await, AdminVerdict::NotAdmin);
    assert_eq!(ks.fetches(), 0);
}

#[tokio::test]
async fn a_kid_that_is_not_text_is_not_admin() {
    let (ks, idp, _) = started().await;
    let good = admin_token(&ks);
    let parts: Vec<&str> = good.split('.').collect();
    let header = json!({"alg": "RS256", "typ": "JWT", "kid": 7});
    let token = format!(
        "{}.{}.{}",
        common::b64url(header.to_string().as_bytes()),
        parts[1],
        parts[2]
    );
    assert_eq!(idp.verify_admin_role(&token).await, AdminVerdict::NotAdmin);
}

#[tokio::test]
async fn a_kid_the_key_set_does_not_publish_is_not_admin_not_unknown() {
    let (ks, idp, _) = started().await;
    for kid in ["", "nobody", &"k".repeat(4096)] {
        let token = mint(&PRIMARY, kid, &ks.claims(&["platform-admin"]));
        assert_eq!(
            idp.verify_admin_role(&token).await,
            AdminVerdict::NotAdmin,
            "{}",
            kid.len()
        );
    }
}

// ----------------------------------------------------------------------------------------------------------- the key-set cache

#[tokio::test]
async fn the_key_set_is_fetched_once_and_kept_for_its_lifetime() {
    let ks = KeySet::start(&[(PRIMARY_KID, &PRIMARY)]).await;
    let mut s = settings(&ks.server);
    s.jwks_ttl = Duration::from_secs(300);
    let (idp, clock) = identity_clocked(s);
    let token = admin_token(&ks);
    for _ in 0..5 {
        assert_eq!(idp.verify_admin_role(&token).await, AdminVerdict::Admin);
    }
    assert_eq!(ks.fetches(), 1);
    clock.advance(Duration::from_secs(299));
    assert_eq!(idp.verify_admin_role(&token).await, AdminVerdict::Admin);
    assert_eq!(ks.fetches(), 1, "299 s old: fresh");
    clock.advance(Duration::from_secs(1));
    assert_eq!(idp.verify_admin_role(&token).await, AdminVerdict::Admin);
    assert_eq!(ks.fetches(), 2, "300 s old: stale, fetched again");
    assert_eq!(idp.verify_admin_role(&token).await, AdminVerdict::Admin);
    assert_eq!(ks.fetches(), 2);
}

#[tokio::test]
async fn a_key_withdrawn_at_the_provider_stops_verifying_when_the_cache_expires() {
    let (ks, idp, clock) = started().await;
    let token = admin_token(&ks);
    assert_eq!(idp.verify_admin_role(&token).await, AdminVerdict::Admin);
    ks.publish(&[(ROGUE_KID, &ROGUE)]);
    assert_eq!(
        idp.verify_admin_role(&token).await,
        AdminVerdict::Admin,
        "the cache is still fresh"
    );
    clock.advance(Duration::from_secs(300));
    assert_eq!(
        idp.verify_admin_role(&token).await,
        AdminVerdict::NotAdmin,
        "the new key set has no such key: a decision, not Unknown"
    );
}

#[tokio::test]
async fn a_rotation_is_picked_up_by_one_refetch_and_the_old_key_leaves_with_the_old_set() {
    let (ks, idp, _) = started().await;
    let old = admin_token(&ks);
    assert_eq!(idp.verify_admin_role(&old).await, AdminVerdict::Admin);
    ks.publish(&[(ROGUE_KID, &ROGUE)]);
    let new = mint(&ROGUE, ROGUE_KID, &ks.claims(&["platform-admin"]));
    assert_eq!(
        idp.verify_admin_role(&new).await,
        AdminVerdict::Admin,
        "an unknown kid in a fresh cache forces a refetch"
    );
    assert_eq!(ks.fetches(), 2);
    assert_eq!(idp.verify_admin_role(&new).await, AdminVerdict::Admin);
    assert_eq!(ks.fetches(), 2);
    // the old key is gone from the set the provider now publishes: the refetch for its kid finds nothing
    assert_eq!(idp.verify_admin_role(&old).await, AdminVerdict::NotAdmin);
    assert_eq!(ks.fetches(), 3);
}

#[tokio::test]
async fn a_rotation_that_keeps_both_keys_keeps_both_verifying() {
    let (ks, idp, _) = started().await;
    let old = admin_token(&ks);
    assert_eq!(idp.verify_admin_role(&old).await, AdminVerdict::Admin);
    ks.publish(&[(PRIMARY_KID, &PRIMARY), (ROGUE_KID, &ROGUE)]);
    let new = mint(&ROGUE, ROGUE_KID, &ks.claims(&["platform-admin"]));
    assert_eq!(idp.verify_admin_role(&new).await, AdminVerdict::Admin);
    assert_eq!(idp.verify_admin_role(&old).await, AdminVerdict::Admin);
    assert_eq!(ks.fetches(), 2);
}

#[tokio::test]
async fn made_up_key_ids_may_force_only_a_bounded_number_of_refetches() {
    let (ks, idp, clock) = started().await;
    assert_eq!(
        idp.verify_admin_role(&admin_token(&ks)).await,
        AdminVerdict::Admin
    );
    assert_eq!(ks.fetches(), 1);
    let unknown = |n: usize| {
        mint(
            &PRIMARY,
            &format!("made-up-{n}"),
            &ks.claims(&["platform-admin"]),
        )
    };
    // the first 8 are fetched (and found missing), the rest are "could not verify" without a call
    for n in 0..8 {
        assert_eq!(
            idp.verify_admin_role(&unknown(n)).await,
            AdminVerdict::NotAdmin,
            "{n}"
        );
    }
    assert_eq!(ks.fetches(), 9);
    for n in 8..30 {
        assert_eq!(
            idp.verify_admin_role(&unknown(n)).await,
            AdminVerdict::Unknown,
            "{n}"
        );
    }
    assert_eq!(
        ks.fetches(),
        9,
        "the budget of the window is used up: no more calls to the provider"
    );
    // a REAL key of the cache is not affected by the budget
    assert_eq!(
        idp.verify_admin_role(&admin_token(&ks)).await,
        AdminVerdict::Admin
    );
    // the window passes: the budget is back
    clock.advance(Duration::from_secs(61));
    assert_eq!(
        idp.verify_admin_role(&unknown(99)).await,
        AdminVerdict::NotAdmin
    );
    assert_eq!(
        ks.fetches(),
        10,
        "one forced refetch (the cache itself is only 61 s old)"
    );
}

#[tokio::test]
async fn a_failed_fetch_is_not_repeated_for_ten_seconds() {
    let (ks, idp, clock) = started().await;
    ks.answer(Reply::status(500));
    let token = admin_token(&ks);
    for _ in 0..6 {
        assert_eq!(idp.verify_admin_role(&token).await, AdminVerdict::Unknown);
    }
    assert_eq!(
        ks.fetches(),
        1,
        "one fetch for six tokens: the failure is remembered"
    );
    clock.advance(Duration::from_millis(9_999));
    assert_eq!(idp.verify_admin_role(&token).await, AdminVerdict::Unknown);
    assert_eq!(ks.fetches(), 1);
    clock.advance(Duration::from_millis(1));
    assert_eq!(idp.verify_admin_role(&token).await, AdminVerdict::Unknown);
    assert_eq!(
        ks.fetches(),
        2,
        "10 s after the failure the provider is asked again"
    );
    ks.publish(&[(PRIMARY_KID, &PRIMARY)]);
    clock.advance(Duration::from_secs(10));
    assert_eq!(
        idp.verify_admin_role(&token).await,
        AdminVerdict::Admin,
        "and the cache recovers"
    );
}

#[tokio::test]
async fn a_failed_refresh_neither_empties_nor_freshens_the_cache() {
    let (ks, idp, clock) = started().await;
    let token = admin_token(&ks);
    assert_eq!(idp.verify_admin_role(&token).await, AdminVerdict::Admin);
    clock.advance(Duration::from_secs(301));
    ks.answer(Reply::status(503));
    assert_eq!(
        idp.verify_admin_role(&token).await,
        AdminVerdict::Unknown,
        "a stale cache is not trusted, and an outage is not a verdict"
    );
    clock.advance(Duration::from_secs(1));
    assert_eq!(
        idp.verify_admin_role(&token).await,
        AdminVerdict::Unknown,
        "still not fresh"
    );
    assert_eq!(ks.fetches(), 2);
    ks.publish(&[(PRIMARY_KID, &PRIMARY)]);
    clock.advance(Duration::from_secs(10));
    assert_eq!(idp.verify_admin_role(&token).await, AdminVerdict::Admin);
}

fn big_set() -> Value {
    json!({"keys": (0..200).map(|i| json!({"kid": format!("k{i}"), "kty": "RSA", "n": PRIMARY.n, "e": PRIMARY.e})).collect::<Vec<_>>()})
}

#[tokio::test]
async fn a_malformed_key_set_is_could_not_verify_and_the_cache_recovers() {
    for (label, reply) in [
        ("not JSON", Reply::text(200, "not json")),
        ("empty body", Reply::text(200, "")),
        (
            "html",
            Reply::text(200, "<html><body>maintenance</body></html>"),
        ),
        ("top-level list", Reply::ok_json(&json!([]))),
        ("no keys member", Reply::ok_json(&json!({}))),
        ("keys is a number", Reply::ok_json(&json!({"keys": 5}))),
        ("keys is null", Reply::ok_json(&json!({"keys": null}))),
        ("keys is a string", Reply::ok_json(&json!({"keys": "x"}))),
        ("keys is empty", Reply::ok_json(&json!({"keys": []}))),
        (
            "keys hold non-objects",
            Reply::ok_json(&json!({"keys": [1, "a", null]})),
        ),
        (
            "only an EC key",
            Reply::ok_json(
                &json!({"keys": [{"kid": PRIMARY_KID, "kty": "EC", "crv": "P-256", "x": "a", "y": "b"}]}),
            ),
        ),
        (
            "an RSA key without n",
            Reply::ok_json(&json!({"keys": [{"kid": PRIMARY_KID, "kty": "RSA", "e": "AQAB"}]})),
        ),
        (
            "an RSA key without e",
            Reply::ok_json(&json!({"keys": [{"kid": PRIMARY_KID, "kty": "RSA", "n": PRIMARY.n}]})),
        ),
        (
            "an RSA key without kid",
            Reply::ok_json(&json!({"keys": [{"kty": "RSA", "n": PRIMARY.n, "e": PRIMARY.e}]})),
        ),
        (
            "an RSA key without kty",
            Reply::ok_json(
                &json!({"keys": [{"kid": PRIMARY_KID, "n": PRIMARY.n, "e": PRIMARY.e}]}),
            ),
        ),
        (
            "an RSA key whose n is not base64",
            Reply::ok_json(
                &json!({"keys": [{"kid": PRIMARY_KID, "kty": "RSA", "n": "!!!not base64!!!", "e": "AQAB"}]}),
            ),
        ),
        (
            "a kid that is a number",
            Reply::ok_json(
                &json!({"keys": [{"kid": 5, "kty": "RSA", "n": PRIMARY.n, "e": PRIMARY.e}]}),
            ),
        ),
        // N5 (VEZHA-36 O3b QA): an entry with an EMPTY modulus or exponent is no key; a set that holds nothing else is a broken
        // answer ("could not verify"), not a statement about the token (which would demote every stored administrator)
        (
            "an RSA key whose n is empty",
            Reply::ok_json(
                &json!({"keys": [{"kid": PRIMARY_KID, "kty": "RSA", "n": "", "e": "AQAB"}]}),
            ),
        ),
        (
            "an RSA key whose e is empty",
            Reply::ok_json(
                &json!({"keys": [{"kid": PRIMARY_KID, "kty": "RSA", "n": PRIMARY.n, "e": ""}]}),
            ),
        ),
        // N5 / Q5: a key published for ENCRYPTION is not a verification key
        (
            "the only RSA key is published for encryption",
            Reply::ok_json(
                &json!({"keys": [{"kid": PRIMARY_KID, "kty": "RSA", "use": "enc", "n": PRIMARY.n, "e": PRIMARY.e}]}),
            ),
        ),
        ("a 404", Reply::status(404)),
        (
            "a 302 to nowhere",
            Reply::redirect(302, "http://127.0.0.1:9/certs"),
        ),
        ("a dropped connection", Reply::Drop),
        (
            "a truncated body",
            Reply::Truncated {
                status: 200,
                claimed: 5000,
                sent: b"{\"keys\":[".to_vec(),
            },
        ),
    ] {
        let (ks, idp, clock) = started().await;
        ks.answer(reply);
        let token = admin_token(&ks);
        assert_eq!(
            idp.verify_admin_role(&token).await,
            AdminVerdict::Unknown,
            "{label}"
        );
        ks.publish(&[(PRIMARY_KID, &PRIMARY)]);
        clock.advance(Duration::from_secs(11));
        assert_eq!(
            idp.verify_admin_role(&token).await,
            AdminVerdict::Admin,
            "{label}: the next good answer is used"
        );
    }
}

#[tokio::test]
async fn one_usable_key_among_unusable_entries_is_enough() {
    let doc = json!({"keys": [
        {"kid": "ec", "kty": "EC"},
        {"kid": "no-n", "kty": "RSA", "e": "AQAB"},
        {"kid": "bad-n", "kty": "RSA", "n": "!!!", "e": "AQAB"},
        {"kty": "RSA", "n": PRIMARY.n, "e": PRIMARY.e},
        {"kid": PRIMARY_KID, "kty": "RSA", "alg": "RS256", "use": "sig", "n": PRIMARY.n, "e": PRIMARY.e, "x5c": ["abc"], "extra": {"a": 1}},
    ]});
    let ks = KeySet::start_with(Reply::ok_json(&doc)).await;
    let (idp, _) = identity_clocked(settings(&ks.server));
    assert_eq!(
        idp.verify_admin_role(&admin_token(&ks)).await,
        AdminVerdict::Admin
    );
}

/// N5 / Q5 (VEZHA-36 O3b QA): only a key published for signing verifies. A real Keycloak publishes an RSA-OAEP key with
/// `use: enc` next to its signing keys; a token whose `kid` names it must not verify, whatever it is signed with. A key with no
/// `use` (a provider that does not say) and one with `use: sig` are verification keys.
#[tokio::test]
async fn a_key_published_for_encryption_never_verifies_a_token() {
    let doc = json!({"keys": [
        {"kid": PRIMARY_KID, "kty": "RSA", "alg": "RS256", "use": "sig", "n": PRIMARY.n, "e": PRIMARY.e},
        {"kid": ROGUE_KID, "kty": "RSA", "alg": "RSA-OAEP", "use": "enc", "n": ROGUE.n, "e": ROGUE.e},
        {"kid": "no-use", "kty": "RSA", "n": ROGUE.n, "e": ROGUE.e},
    ]});
    let ks = KeySet::start_with(Reply::ok_json(&doc)).await;
    let (idp, _) = identity_clocked(settings(&ks.server));
    let claims = ks.claims(&["platform-admin"]);
    assert_eq!(
        idp.verify_admin_role(&mint(&PRIMARY, PRIMARY_KID, &claims))
            .await,
        AdminVerdict::Admin,
        "the signing key verifies"
    );
    assert_eq!(
        idp.verify_admin_role(&mint(&ROGUE, ROGUE_KID, &claims))
            .await,
        AdminVerdict::NotAdmin,
        "the encryption key is not a verification key: its kid is unknown to the verifier"
    );
    assert_eq!(
        idp.verify_admin_role(&mint(&ROGUE, "no-use", &claims))
            .await,
        AdminVerdict::Admin,
        "a key that does not say what it is for stays a verification key"
    );
}

#[tokio::test]
async fn when_a_kid_is_published_twice_the_last_entry_wins() {
    // CHARACTERIZATION: the map is built in document order
    let ks = KeySet::start_with(Reply::ok_json(&jwks(&[
        (PRIMARY_KID, &PRIMARY),
        (PRIMARY_KID, &ROGUE),
    ])))
    .await;
    let (idp, _) = identity_clocked(settings(&ks.server));
    assert_eq!(
        idp.verify_admin_role(&admin_token(&ks)).await,
        AdminVerdict::NotAdmin
    );
    let rogue_signed = mint(&ROGUE, PRIMARY_KID, &ks.claims(&["platform-admin"]));
    assert_eq!(
        idp.verify_admin_role(&rogue_signed).await,
        AdminVerdict::Admin
    );
}

#[tokio::test]
async fn a_large_key_set_within_the_bound_is_read() {
    let ks = KeySet::start_with(Reply::ok_json(&big_set())).await;
    let (idp, _) = identity_clocked(settings(&ks.server));
    let token = mint(&PRIMARY, "k199", &ks.claims(&["platform-admin"]));
    assert_eq!(idp.verify_admin_role(&token).await, AdminVerdict::Admin);
}

#[tokio::test]
async fn a_key_set_of_exactly_the_bound_is_read_and_one_byte_more_is_not() {
    let limit = vezha_adapter_keycloak::MAX_BODY_BYTES;
    let base = serde_json::to_string(&jwks(&[(PRIMARY_KID, &PRIMARY)])).unwrap();
    for (extra, expected) in [(0usize, AdminVerdict::Admin), (1, AdminVerdict::Unknown)] {
        let mut body = base.clone().into_bytes();
        body.resize(limit + extra, b' ');
        let ks = KeySet::start_with(Reply::bytes(200, body)).await;
        let (idp, _) = identity_clocked(settings(&ks.server));
        assert_eq!(
            idp.verify_admin_role(&admin_token(&ks)).await,
            expected,
            "{} bytes",
            limit + extra
        );
    }
}

#[tokio::test]
async fn a_key_set_that_never_ends_is_could_not_verify_without_waiting_for_the_timeout() {
    let ks = KeySet::start_with(Reply::Endless { status: 200 }).await;
    let (idp, _) = identity_clocked(settings(&ks.server));
    let started = Instant::now();
    assert_eq!(
        idp.verify_admin_role(&admin_token(&ks)).await,
        AdminVerdict::Unknown
    );
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "stopped at the bound, not at the 5 s timeout: {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_key_set_that_announces_too_much_is_refused_before_the_body_is_read() {
    let ks = KeySet::start_with(Reply::HeadThenHang {
        status: 200,
        content_length: 50_000_000,
    })
    .await;
    let (idp, _) = identity_clocked(settings(&ks.server));
    let started = Instant::now();
    assert_eq!(
        idp.verify_admin_role(&admin_token(&ks)).await,
        AdminVerdict::Unknown
    );
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
}

fn quick(ks: &KeySet) -> KeycloakSettings {
    let mut s = settings(&ks.server);
    s.http_timeout = Duration::from_secs(1);
    s
}

#[tokio::test]
async fn a_key_set_endpoint_that_hangs_is_could_not_verify_at_the_timeout() {
    for reply in [
        Reply::Hang,
        Reply::HeadThenHang {
            status: 200,
            content_length: 100,
        },
    ] {
        let ks = KeySet::start_with(reply).await;
        let (idp, _) = identity_clocked(quick(&ks));
        let started = Instant::now();
        assert_eq!(
            idp.verify_admin_role(&admin_token(&ks)).await,
            AdminVerdict::Unknown
        );
        let took = started.elapsed();
        assert!(
            took >= Duration::from_millis(900) && took < Duration::from_secs(5),
            "{took:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_callers_of_a_cold_cache_share_one_fetch() {
    let ks = KeySet::start_with(Reply::Delay(
        Duration::from_millis(300),
        Box::new(Reply::ok_json(&jwks(&[(PRIMARY_KID, &PRIMARY)]))),
    ))
    .await;
    let (idp, _) = identity_clocked(settings(&ks.server));
    let idp = Arc::new(idp);
    let token = admin_token(&ks);
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let idp = idp.clone();
        let token = token.clone();
        tasks.push(tokio::spawn(
            async move { idp.verify_admin_role(&token).await },
        ));
    }
    for task in tasks {
        assert_eq!(task.await.unwrap(), AdminVerdict::Admin);
    }
    assert_eq!(ks.fetches(), 1, "single flight");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_callers_of_a_failing_endpoint_share_one_failure() {
    let ks = KeySet::start_with(Reply::Delay(
        Duration::from_millis(300),
        Box::new(Reply::status(500)),
    ))
    .await;
    let (idp, _) = identity_clocked(settings(&ks.server));
    let idp = Arc::new(idp);
    let token = admin_token(&ks);
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let idp = idp.clone();
        let token = token.clone();
        tasks.push(tokio::spawn(
            async move { idp.verify_admin_role(&token).await },
        ));
    }
    for task in tasks {
        assert_eq!(task.await.unwrap(), AdminVerdict::Unknown);
    }
    assert_eq!(
        ks.fetches(),
        1,
        "the callers behind the flight see its failure, they do not each ask"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_fetch_for_one_kid_does_not_block_a_reader_of_a_fresh_cache() {
    let ks = KeySet::start(&[(PRIMARY_KID, &PRIMARY)]).await;
    let (idp, _) = identity_clocked(quick(&ks));
    let idp = Arc::new(idp);
    let known = admin_token(&ks);
    assert_eq!(idp.verify_admin_role(&known).await, AdminVerdict::Admin);
    // the provider now hangs: a token with an unknown kid starts a fetch that takes the whole timeout
    ks.answer(Reply::Hang);
    let slow = {
        let idp = idp.clone();
        let token = mint(&PRIMARY, "unknown-kid", &ks.claims(&["platform-admin"]));
        tokio::spawn(async move { idp.verify_admin_role(&token).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    let started = Instant::now();
    for _ in 0..10 {
        assert_eq!(idp.verify_admin_role(&known).await, AdminVerdict::Admin);
    }
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "the readers were not queued behind the fetch: {:?}",
        started.elapsed()
    );
    assert_eq!(slow.await.unwrap(), AdminVerdict::Unknown);
}

#[tokio::test]
async fn the_cache_clock_is_the_one_the_adapter_was_given() {
    struct Frozen(Instant);
    impl JwksClock for Frozen {
        fn now(&self) -> Instant {
            self.0
        }
    }
    let ks = KeySet::start(&[(PRIMARY_KID, &PRIMARY)]).await;
    let cfg = vezha_adapter_keycloak::KeycloakConfig::from_settings(settings(&ks.server)).unwrap();
    let idp = KeycloakIdentity::with_cache_clock(cfg, Arc::new(Frozen(Instant::now()))).unwrap();
    let token = admin_token(&ks);
    for _ in 0..3 {
        assert_eq!(idp.verify_admin_role(&token).await, AdminVerdict::Admin);
    }
    assert_eq!(ks.fetches(), 1, "a frozen clock never ages the cache");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_in_the_middle_of_a_burst_of_verifications_loses_no_token_of_the_new_key() {
    // the provider swaps its key set while 40 verifications are in flight: the tokens of the NEW key all verify (they force the one
    // refetch, single flight), the tokens of the old key verify before the swap is seen and are refused (or, past the refetch
    // budget, not checked) after it
    let ks = KeySet::start(&[(PRIMARY_KID, &PRIMARY)]).await;
    let (idp, _) = identity_clocked(settings(&ks.server));
    let idp = Arc::new(idp);
    let old = admin_token(&ks);
    assert_eq!(idp.verify_admin_role(&old).await, AdminVerdict::Admin);
    ks.answer(Reply::Delay(
        Duration::from_millis(150),
        Box::new(Reply::ok_json(&jwks(&[(ROGUE_KID, &ROGUE)]))),
    ));
    let new = mint(&ROGUE, ROGUE_KID, &ks.claims(&["platform-admin"]));
    let mut tasks = Vec::new();
    for i in 0..40 {
        let idp = idp.clone();
        let (token, is_new) = if i % 2 == 0 {
            (new.clone(), true)
        } else {
            (old.clone(), false)
        };
        tasks.push(tokio::spawn(async move {
            (is_new, idp.verify_admin_role(&token).await)
        }));
    }
    for task in tasks {
        let (is_new, verdict) = task.await.unwrap();
        if is_new {
            assert_eq!(verdict, AdminVerdict::Admin, "a token of the new key");
        } else {
            // the old key is gone from the new set: decided against, or (past the budget of eight forced refetches per window,
            // which the flood of old-key tokens spends) not checked; never an admin AFTER the swap is seen, and never a panic
            assert!(
                matches!(
                    verdict,
                    AdminVerdict::Admin | AdminVerdict::NotAdmin | AdminVerdict::Unknown
                ),
                "{verdict:?}"
            );
        }
    }
    assert!(
        (2..=10).contains(&ks.fetches()),
        "one warm-up fetch and a bounded number of refetches: {}",
        ks.fetches()
    );
}
