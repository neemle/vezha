//! The pure functions of the exchanges: the name split and the registration payload of `create_keycloak_user`, the audience rule of
//! `token_audience_matches`, the form of each token grant. Each expectation is the backend's behaviour today.

use serde_json::json;
use vezha_application::TokenGrant;

use crate::admin::{registration_payload, split_name};
use crate::oidc::grant_form;
use crate::verify::token_audience_matches;

#[test]
fn a_display_name_is_split_at_the_first_space() {
    assert_eq!(split_name("Ada Lovelace"), ("Ada", "Lovelace"));
    assert_eq!(split_name("Ada van Lovelace"), ("Ada", "van Lovelace"));
    assert_eq!(split_name("Ada  Lovelace"), ("Ada", " Lovelace"));
}

#[test]
fn a_missing_or_empty_last_name_is_the_first_name_again() {
    assert_eq!(split_name("Ada"), ("Ada", "Ada"));
    assert_eq!(split_name("Ada "), ("Ada", "Ada"));
    assert_eq!(split_name(""), ("", ""));
}

#[test]
fn a_leading_space_gives_an_empty_first_name_as_the_backend_does() {
    // the caller trims; the function itself is the backend's, byte for byte
    assert_eq!(split_name(" Ada"), ("", "Ada"));
    assert_eq!(split_name(" "), ("", ""));
}

#[test]
fn the_registration_payload_never_vouches_for_the_address() {
    let payload = registration_payload("a@b.test", "Ada", "Lovelace");
    assert_eq!(
        payload,
        json!({
            "username": "a@b.test",
            "email": "a@b.test",
            "emailVerified": false,
            "enabled": true,
            "firstName": "Ada",
            "lastName": "Lovelace",
        })
    );
    assert_eq!(payload["emailVerified"], json!(false));
}

fn configured(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[test]
fn an_audience_matches_as_a_string_or_in_a_list() {
    let wanted = configured(&["vezha-api", "vezha-cli"]);
    assert!(token_audience_matches(
        &wanted,
        Some(&json!("vezha-api")),
        None
    ));
    assert!(token_audience_matches(
        &wanted,
        Some(&json!(["x", "vezha-cli"])),
        None
    ));
    assert!(!token_audience_matches(
        &wanted,
        Some(&json!("other")),
        None
    ));
    assert!(!token_audience_matches(
        &wanted,
        Some(&json!(["x", "y"])),
        None
    ));
    assert!(!token_audience_matches(&wanted, Some(&json!([])), None));
}

#[test]
fn the_authorized_party_matches_when_the_audience_does_not() {
    let wanted = configured(&["vezha-api"]);
    assert!(token_audience_matches(&wanted, None, Some("vezha-api")));
    assert!(token_audience_matches(
        &wanted,
        Some(&json!("account")),
        Some("vezha-api")
    ));
    assert!(!token_audience_matches(
        &wanted,
        Some(&json!("account")),
        Some("other")
    ));
}

#[test]
fn a_missing_or_malformed_claim_matches_nothing() {
    let wanted = configured(&["vezha-api"]);
    assert!(!token_audience_matches(&wanted, None, None));
    assert!(!token_audience_matches(&wanted, Some(&json!(7)), None));
    assert!(!token_audience_matches(&wanted, Some(&json!(null)), None));
    assert!(!token_audience_matches(
        &wanted,
        Some(&json!({"vezha-api": true})),
        None
    ));
    assert!(!token_audience_matches(
        &wanted,
        Some(&json!([7, null, ["vezha-api"]])),
        None
    ));
    assert!(
        !token_audience_matches(&[], Some(&json!("vezha-api")), Some("vezha-api")),
        "nothing configured matches nothing"
    );
}

#[test]
fn an_audience_is_compared_exactly() {
    let wanted = configured(&["vezha-api"]);
    for near in [
        "Vezha-Api",
        "vezha-api ",
        " vezha-api",
        "vezha-api2",
        "vezha",
    ] {
        assert!(
            !token_audience_matches(&wanted, Some(&json!(near)), None),
            "{near:?}"
        );
        assert!(
            !token_audience_matches(&wanted, None, Some(near)),
            "{near:?}"
        );
    }
}

#[test]
fn each_grant_is_the_form_the_backend_builds_in_its_order() {
    let password = TokenGrant::Password {
        username: "a@b.test".to_string(),
        password: "pw".to_string(),
        scope: "openid profile email".to_string(),
    };
    assert_eq!(
        grant_form(&password),
        vec![
            ("grant_type", "password"),
            ("username", "a@b.test"),
            ("password", "pw"),
            ("scope", "openid profile email"),
        ]
    );
    let code = TokenGrant::AuthorizationCode {
        code: "c".to_string(),
        code_verifier: "v".to_string(),
        redirect_uri: "https://app.test/cb".to_string(),
    };
    assert_eq!(
        grant_form(&code),
        vec![
            ("grant_type", "authorization_code"),
            ("code", "c"),
            ("code_verifier", "v"),
            ("redirect_uri", "https://app.test/cb"),
        ]
    );
    let refresh = TokenGrant::RefreshToken {
        refresh_token: "r".to_string(),
    };
    assert_eq!(
        grant_form(&refresh),
        vec![("grant_type", "refresh_token"), ("refresh_token", "r")]
    );
}
