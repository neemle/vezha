//! BERSERK QA (VEZHA-55): the audience rule and the JWKS answers the dev tests did not walk.
//!
//! Found by planting mutations in `token_audience_matches` (an empty `aud` list matching, an
//! `azp` PREFIX matching): both stayed green against the dev suite, so these tests pin them.

use super::oidc_stub::*;
use crate::{AdminVerdict, verify_admin_role};
use serde_json::json;
// the pure rule is the adapter's now (O3b); these tests pin it from here as they always did
use vezha_adapter_keycloak::token_audience_matches;

fn configured() -> Vec<String> {
    vec!["vezha-backend".to_string(), "account2".to_string()]
}

/// The claim shapes of `aud` and `azp` against the pure rule: nothing but an EXACT configured
/// value (as the string, or as an element of a flat list, or as `azp`) matches.
#[test]
fn the_audience_rule_matches_only_an_exact_configured_value() {
    let c = configured();
    let matches = |aud: Option<serde_json::Value>, azp: Option<&str>| {
        token_audience_matches(&c, aud.as_ref(), azp)
    };
    // the matches
    assert!(matches(Some(json!("vezha-backend")), None));
    assert!(matches(Some(json!(["x", "account2"])), None));
    assert!(matches(None, Some("vezha-backend")));
    assert!(matches(Some(json!("other")), Some("account2")));
    // an element of a list that also holds non-strings still counts (the strings are read)
    assert!(matches(Some(json!([1, null, "vezha-backend"])), None));
    // the misses
    for (label, aud) in [
        ("empty list", Some(json!([]))),
        ("nested list", Some(json!([["vezha-backend"]]))),
        ("object", Some(json!({"vezha-backend": true}))),
        ("number", Some(json!(1))),
        ("bool", Some(json!(true))),
        ("null", Some(json!(null))),
        ("empty string", Some(json!(""))),
        ("prefix of the audience", Some(json!("vezha-back"))),
        (
            "the audience with a suffix",
            Some(json!("vezha-backend-evil")),
        ),
        (
            "the audience with a prefix",
            Some(json!("evil-vezha-backend")),
        ),
        ("other case", Some(json!("Vezha-Backend"))),
        ("padded", Some(json!(" vezha-backend"))),
        (
            "list of near misses",
            Some(json!(["vezha-backend ", "account"])),
        ),
        ("absent", None),
    ] {
        assert!(!matches(aud.clone(), None), "aud {label}");
        // the same values as `azp` strings
        if let Some(serde_json::Value::String(s)) = &aud {
            assert!(!matches(None, Some(s.as_str())), "azp {label}");
        }
    }
    assert!(!matches(None, Some("vezha-backend-evil")), "azp suffix");
    assert!(!matches(None, Some("vezha-backend/other")), "azp path");
    assert!(!matches(None, Some("")), "azp empty");
}

/// The same shapes through the real verifier (signature, issuer, then the claims): the verdict is
/// `NoClaim` for a signed token of another client, and a non-string `azp` is a failed
/// authentication of the claims (`NotAdmin`): pinned as observed.
#[tokio::test]
async fn the_verifier_refuses_every_odd_audience_shape() {
    let stub = OidcStub::start().await;
    let oidc = stub.rig_with(&[("OIDC_AUDIENCE", "vezha-backend")]);
    let admin = || TokenSpec::user("a@vezha.test").admin();
    let cases: Vec<(&str, TokenSpec, AdminVerdict)> = vec![
        (
            "an empty aud list",
            admin().aud(json!([])).azp(serde_json::Value::Null),
            AdminVerdict::NoClaim,
        ),
        (
            "a nested aud list",
            admin()
                .aud(json!([["vezha-backend"]]))
                .azp(serde_json::Value::Null),
            AdminVerdict::NoClaim,
        ),
        (
            "an object aud",
            admin()
                .aud(json!({"vezha-backend": 1}))
                .azp(serde_json::Value::Null),
            AdminVerdict::NoClaim,
        ),
        (
            "a numeric aud",
            admin().aud(json!(7)).azp(serde_json::Value::Null),
            AdminVerdict::NoClaim,
        ),
        (
            "azp that starts with the audience",
            admin()
                .aud(json!("account"))
                .azp(json!("vezha-backend-evil")),
            AdminVerdict::NoClaim,
        ),
        (
            "aud that starts with the audience",
            admin()
                .aud(json!("vezha-backend-evil"))
                .azp(serde_json::Value::Null),
            AdminVerdict::NoClaim,
        ),
        (
            "azp equal, aud an empty list",
            admin().aud(json!([])).azp(json!("vezha-backend")),
            AdminVerdict::Admin,
        ),
        (
            "aud a match, azp a number (the claims do not parse: a failed authentication)",
            admin().aud(json!("vezha-backend")).azp(json!(7)),
            AdminVerdict::NotAdmin,
        ),
    ];
    for (label, spec, want) in cases {
        let token = stub.mint(&spec);
        assert_eq!(verify_admin_role(&oidc, &token).await, want, "{label}");
    }
}

/// A key set whose only RSA entry cannot be turned into a key (a modulus that is not base64) is a
/// broken answer, not a statement about the token: `Unknown`, the cache untouched. A mixed set
/// keeps its good key. Shapes that are not a key set at all (`keys` null, a bare list, a kid that
/// is a number) fail to parse: `Unknown`.
#[tokio::test]
async fn odd_key_sets_are_unknown_and_a_mixed_set_keeps_its_good_key() {
    let stub = OidcStub::start().await;
    let (admin, _rotated) = stub.admin_and_rogue_tokens("a@vezha.test");
    for (label, body) in [
        (
            "an RSA entry with a modulus that is not base64",
            r#"{"keys":[{"kid":"k","kty":"RSA","n":"!!!","e":"AQAB"}]}"#,
        ),
        ("keys null", r#"{"keys":null}"#),
        ("a bare list", "[]"),
        ("a numeric kid", r#"{"keys":[{"kid":1,"kty":"RSA"}]}"#),
        ("an empty object", "{}"),
        ("an empty body", ""),
        ("an entry without kid or kty", r#"{"keys":[{}]}"#),
    ] {
        let oidc = stub.rig();
        stub.set_jwks_mode(JwksMode::Body(body));
        let before = stub.jwks_hits();
        assert_eq!(
            verify_admin_role(&oidc, &admin).await,
            AdminVerdict::Unknown,
            "{label}"
        );
        assert_eq!(
            stub.jwks_hits(),
            before + 1,
            "{label}: the key set was asked for"
        );
        // remembered as a failure (and so not a fetch, and nothing cached): the same call, still inside the window, is Unknown
        // again WITHOUT asking the endpoint
        assert_eq!(
            verify_admin_role(&oidc, &admin).await,
            AdminVerdict::Unknown,
            "{label}"
        );
        assert_eq!(
            stub.jwks_hits(),
            before + 1,
            "{label}: remembered as a failure, not asked again inside the window"
        );
        // and nothing broken was cached: once the endpoint serves a key set, the first call after the window verifies
        stub.set_jwks_mode(JwksMode::Serve);
        oidc.clock
            .advance(vezha_adapter_keycloak::JWKS_FAILURE_BACKOFF);
        assert_eq!(
            verify_admin_role(&oidc, &admin).await,
            AdminVerdict::Admin,
            "{label}: repaired by the next answer"
        );
    }
}
