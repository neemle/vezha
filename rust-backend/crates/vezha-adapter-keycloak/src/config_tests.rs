//! The URLs the adapter calls and the settings it derives them from, pinned against the literals of the backend's
//! `build_oidc_config_from`, `parse_keycloak_base_and_realm`, `keycloak_admin_request` and `request_keycloak_admin_token`
//! (VEZHA-36 O3: a URL builder that moves one character would call another endpoint).

use std::time::Duration;

use crate::config::*;

fn settings(issuer: &str) -> KeycloakSettings {
    let mut s = KeycloakSettings::new(issuer, "vezha-api");
    s.service_client_id = Some("svc".to_string());
    s.service_client_secret = Some("svc-secret-value".to_string());
    s
}

fn config(issuer: &str) -> KeycloakConfig {
    KeycloakConfig::from_settings(settings(issuer)).unwrap()
}

#[test]
fn the_three_endpoints_default_to_the_issuers_openid_connect_paths() {
    let c = config("http://keycloak:8080/realms/vezha");
    assert_eq!(c.issuer_url(), "http://keycloak:8080/realms/vezha");
    assert_eq!(
        c.token_url(),
        "http://keycloak:8080/realms/vezha/protocol/openid-connect/token"
    );
    assert_eq!(
        c.userinfo_url(),
        "http://keycloak:8080/realms/vezha/protocol/openid-connect/userinfo"
    );
    assert_eq!(
        c.jwks_url(),
        "http://keycloak:8080/realms/vezha/protocol/openid-connect/certs"
    );
}

#[test]
fn trailing_slashes_of_the_issuer_are_dropped_before_anything_is_derived() {
    for issuer in [
        "http://keycloak:8080/realms/vezha/",
        "http://keycloak:8080/realms/vezha//",
    ] {
        let c = config(issuer);
        assert_eq!(c.issuer_url(), "http://keycloak:8080/realms/vezha");
        assert_eq!(c.realm(), "vezha");
        assert_eq!(
            c.token_url(),
            "http://keycloak:8080/realms/vezha/protocol/openid-connect/token"
        );
        assert_eq!(c.external_issuer_url(), "http://keycloak:8080/realms/vezha");
    }
}

#[test]
fn an_explicit_url_wins_over_the_derived_one() {
    let mut s = settings("http://keycloak:8080/realms/vezha");
    s.token_url = Some("http://other/token".to_string());
    s.userinfo_url = Some("http://other/userinfo".to_string());
    s.jwks_url = Some("http://other/certs".to_string());
    s.external_issuer_url = Some("https://auth.example.test/realms/vezha".to_string());
    let c = KeycloakConfig::from_settings(s).unwrap();
    assert_eq!(c.token_url(), "http://other/token");
    assert_eq!(c.userinfo_url(), "http://other/userinfo");
    assert_eq!(c.jwks_url(), "http://other/certs");
    assert_eq!(
        c.external_issuer_url(),
        "https://auth.example.test/realms/vezha"
    );
    // the admin base and the realm still come from the ISSUER, not from the overrides
    assert_eq!(c.admin_base_url(), "http://keycloak:8080");
    assert_eq!(c.realm(), "vezha");
}

#[test]
fn an_explicit_external_issuer_is_kept_as_given_the_backend_does_not_trim_it() {
    let mut s = settings("http://keycloak:8080/realms/vezha");
    s.external_issuer_url = Some("https://auth.example.test/realms/vezha/".to_string());
    let c = KeycloakConfig::from_settings(s).unwrap();
    assert_eq!(
        c.external_issuer_url(),
        "https://auth.example.test/realms/vezha/",
        "build_oidc_config_from trims the issuer only (a token's iss has no trailing slash: such a value never matches)"
    );
}

#[test]
fn the_admin_base_and_the_realm_are_split_off_the_issuer() {
    for (issuer, base, realm) in [
        (
            "http://keycloak:8080/realms/vezha",
            "http://keycloak:8080",
            "vezha",
        ),
        (
            "https://auth.example.test/auth/realms/prod",
            "https://auth.example.test/auth",
            "prod",
        ),
        // no `/realms/` part: the issuer is its own base and the realm is `vezha`
        ("http://keycloak:8080", "http://keycloak:8080", "vezha"),
        ("http://keycloak:8080/", "http://keycloak:8080/", "vezha"),
        // the FIRST `/realms/`: what follows, whatever it holds, is the realm
        ("http://kc/realms/a/realms/b", "http://kc", "a/realms/b"),
        ("http://kc/realms/", "http://kc", ""),
    ] {
        assert_eq!(
            parse_keycloak_base_and_realm(issuer),
            (base.to_string(), realm.to_string()),
            "{issuer}"
        );
    }
}

#[test]
fn an_admin_url_is_the_base_the_realm_and_the_path() {
    let c = config("http://keycloak:8080/realms/vezha");
    assert_eq!(
        c.admin_url("/users"),
        "http://keycloak:8080/admin/realms/vezha/users"
    );
    assert_eq!(
        c.admin_url("/users/abc/role-mappings/realm"),
        "http://keycloak:8080/admin/realms/vezha/users/abc/role-mappings/realm"
    );
    assert_eq!(
        c.admin_url("/roles/platform-admin"),
        "http://keycloak:8080/admin/realms/vezha/roles/platform-admin"
    );
}

#[test]
fn a_complete_service_account_asks_for_client_credentials_in_the_realm() {
    let c = config("http://keycloak:8080/realms/vezha");
    assert!(c.uses_service_account());
    let (url, form) = c.admin_token_request();
    assert_eq!(
        url,
        "http://keycloak:8080/realms/vezha/protocol/openid-connect/token"
    );
    assert_eq!(c.admin_token_url(), url);
    assert_eq!(
        form,
        vec![
            ("grant_type", "client_credentials"),
            ("client_id", "svc"),
            ("client_secret", "svc-secret-value"),
        ]
    );
}

#[test]
fn without_a_complete_service_account_the_admin_user_logs_in_to_the_master_realm() {
    for (id, secret) in [
        (None, None),
        (Some("svc".to_string()), None),
        (None, Some("only-a-secret".to_string())),
    ] {
        let mut s = KeycloakSettings::new("http://keycloak:8080/realms/vezha", "vezha-api");
        s.service_client_id = id;
        s.service_client_secret = secret;
        s.admin_username = "root".to_string();
        s.admin_password = "root-password-value".to_string();
        let c = KeycloakConfig::from_settings(s).unwrap();
        assert!(!c.uses_service_account());
        let (url, form) = c.admin_token_request();
        assert_eq!(
            url,
            "http://keycloak:8080/realms/master/protocol/openid-connect/token"
        );
        assert_eq!(
            form,
            vec![
                ("grant_type", "password"),
                ("client_id", "admin-cli"),
                ("username", "root"),
                ("password", "root-password-value"),
            ]
        );
    }
}

#[test]
fn a_service_client_without_its_secret_and_without_an_admin_user_is_still_accepted() {
    // the backend checks `service_client_id.is_none() && admin_username.is_empty()` only
    let mut s = KeycloakSettings::new("http://keycloak:8080/realms/vezha", "vezha-api");
    s.service_client_id = Some("svc".to_string());
    assert!(KeycloakConfig::from_settings(s).is_ok());
}

#[test]
fn no_admin_credential_at_all_is_refused_with_the_backends_message() {
    let s = KeycloakSettings::new("http://keycloak:8080/realms/vezha", "vezha-api");
    let err = KeycloakConfig::from_settings(s).unwrap_err();
    assert_eq!(err, ConfigError::MissingAdminCredentials);
    assert_eq!(
        err.to_string(),
        "missing KEYCLOAK_SERVICE_CLIENT_ID or KEYCLOAK_ADMIN"
    );
}

#[test]
fn an_admin_user_alone_is_enough() {
    let mut s = KeycloakSettings::new("http://keycloak:8080/realms/vezha", "vezha-api");
    s.admin_username = "root".to_string();
    assert!(KeycloakConfig::from_settings(s).is_ok());
}

#[test]
fn the_defaults_are_the_backends_numbers() {
    let s = KeycloakSettings::new("i", "c");
    assert_eq!(s.http_timeout, Duration::from_secs(10), "OIDC_HTTP_TIMEOUT");
    assert_eq!(
        s.token_leeway,
        Duration::from_secs(60),
        "jsonwebtoken's leeway"
    );
    assert_eq!(s.jwks_ttl, Duration::from_secs(300), "JWKS_CACHE_TTL");
    assert_eq!(JWKS_TTL_MIN, Duration::from_secs(60));
    assert_eq!(JWKS_TTL_MAX, Duration::from_secs(3600));
    assert_eq!(JWKS_FAILURE_BACKOFF, Duration::from_secs(10));
    assert_eq!(JWKS_UNKNOWN_KID_BURST, 8);
    assert_eq!(JWKS_UNKNOWN_KID_WINDOW, Duration::from_secs(60));
    assert_eq!(ADMIN_UNVERIFIED_WARN_WINDOW, Duration::from_secs(60));
    assert_eq!(PLATFORM_ADMIN_REALM_ROLE, "platform-admin");
    assert_eq!(MAX_BODY_BYTES, 1_048_576);
    assert!(s.audiences.is_empty());
    assert!(s.client_secret.is_none());
}

#[test]
fn the_jwks_lifetime_setting_is_clamped_and_falls_back_to_the_default() {
    let secs = Duration::from_secs;
    assert_eq!(jwks_ttl_from_setting(None), secs(300));
    assert_eq!(jwks_ttl_from_setting(Some("120")), secs(120));
    assert_eq!(jwks_ttl_from_setting(Some(" 120 ")), secs(120));
    assert_eq!(jwks_ttl_from_setting(Some("0")), secs(60));
    assert_eq!(jwks_ttl_from_setting(Some("59")), secs(60));
    assert_eq!(jwks_ttl_from_setting(Some("60")), secs(60));
    assert_eq!(jwks_ttl_from_setting(Some("3600")), secs(3600));
    assert_eq!(jwks_ttl_from_setting(Some("3601")), secs(3600));
    assert_eq!(jwks_ttl_from_setting(Some("99999999")), secs(3600));
    for unparsable in ["", "abc", "-5", "1.5", "12s", "٣٠٠"] {
        assert_eq!(
            jwks_ttl_from_setting(Some(unparsable)),
            secs(300),
            "{unparsable:?}"
        );
    }
}

#[test]
fn the_audience_setting_is_a_comma_list_without_blanks() {
    assert!(audiences_from_setting(None).is_empty());
    assert!(audiences_from_setting(Some("")).is_empty());
    assert!(audiences_from_setting(Some(" , ,, ")).is_empty());
    assert_eq!(audiences_from_setting(Some("a")), vec!["a"]);
    assert_eq!(
        audiences_from_setting(Some("a, b,,c , d")),
        vec!["a", "b", "c", "d"]
    );
    assert_eq!(audiences_from_setting(Some("a,a")), vec!["a", "a"]);
}

#[test]
fn a_url_in_a_log_line_has_no_credentials_query_or_fragment() {
    for (url, shown) in [
        (
            "http://kc:8080/realms/vezha/protocol/openid-connect/certs",
            "http://kc:8080/realms/vezha/protocol/openid-connect/certs",
        ),
        (
            "https://kc/realms/vezha/certs",
            "https://kc/realms/vezha/certs",
        ),
        ("http://user:pass@kc:8080/certs", "http://kc:8080/certs"),
        ("http://user@kc/certs?token=abc#frag", "http://kc/certs"),
        ("http://kc/certs?client_secret=s", "http://kc/certs"),
        ("not a url", "<not a URL>"),
        ("", "<not a URL>"),
    ] {
        assert_eq!(loggable_url(url), shown, "{url}");
    }
}

#[test]
fn no_secret_is_in_the_debug_of_the_settings_or_the_config() {
    let mut s = settings("http://keycloak:8080/realms/vezha");
    s.client_secret = Some("client-secret-value-123".to_string());
    s.admin_username = "root-user".to_string();
    s.admin_password = "admin-password-value-456".to_string();
    let c = KeycloakConfig::from_settings(s.clone()).unwrap();
    for text in [format!("{s:?}"), format!("{c:#?}"), format!("{c:?}")] {
        for secret in [
            "client-secret-value-123",
            "admin-password-value-456",
            "svc-secret-value",
        ] {
            assert!(!text.contains(secret), "{secret} leaked in: {text}");
        }
        assert!(
            text.contains("<set>"),
            "a set secret says that it is set: {text}"
        );
        // what is NOT secret stays readable: an operator needs it
        assert!(text.contains("http://keycloak:8080/realms/vezha"));
        assert!(text.contains("root-user"));
    }
    let unset = KeycloakSettings::new("i", "c");
    assert!(format!("{unset:?}").contains("<unset>"));
}
