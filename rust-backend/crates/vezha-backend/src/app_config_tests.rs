//! Tests for the explicit `AppConfig` / `OidcSettings` construction seam
//! (VEZHA-41). None of the pure tests reads or writes the process
//! environment: configuration is supplied through a lookup closure over a
//! plain map. The database test is `#[ignore]` unless
//! `VEZHA_TEST_DATABASE_URL` points at a disposable Postgres server; it
//! uses that URL only to find the server, never as `AppState` input.

use crate::{
    AGENT_BINARY_FILENAMES, AppConfig, ERR_UPGRADE_BASE_URL_UNSET, OidcSettings, OidcWiring,
    build_app_state_from, build_oidc_with_clock, compute_agent_binary_checksums_in, grpc_modes,
    pg_test_harness, upgrade_download_base,
};
use anyhow::{Result, anyhow};
use axum::http::StatusCode;
use std::collections::HashMap as Map;
use std::path::PathBuf;

fn lookup_from<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    let map: Map<&str, &str> = pairs.iter().copied().collect();
    move |key: &str| map.get(key).map(|v| (*v).to_string())
}

const MIN_OIDC: &[(&str, &str)] = &[
    ("OIDC_ISSUER_URL", "http://idp.test/realms/vz/"),
    ("OIDC_CLIENT_ID", "vezha"),
    ("KEYCLOAK_ADMIN", "admin"),
];

/// The identity provider as the composition root builds it from the settings (O3b: the adapter and the handlers' view of the
/// configuration), with the system clock for the key-set cache.
fn build_oidc(settings: OidcSettings) -> Result<OidcWiring> {
    build_oidc_with_clock(
        settings,
        std::sync::Arc::new(vezha_adapter_keycloak::SystemJwksClock),
    )
}

fn err_text<T>(r: Result<T>) -> String {
    match r {
        Ok(_) => panic!("expected an error"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn minimal_lookup_yields_documented_defaults() {
    let cfg = AppConfig::from_lookup(&lookup_from(MIN_OIDC)).unwrap();
    assert_eq!(cfg.oidc.scope, "openid profile email");
    assert_eq!(cfg.oidc.issuer_url, "http://idp.test/realms/vz/");
    assert!(cfg.oidc.token_url.is_none() && cfg.oidc.jwks_url.is_none());
    assert!(cfg.business_db_url.is_none() && cfg.metrics_db_url.is_none());
    assert!(cfg.redis_addr.is_none() && cfg.nats_url.is_none());
    assert!(cfg.smtp.is_none() && cfg.geoip_path.is_none());
    assert_eq!(cfg.agent_binary_dir, PathBuf::from("/app/downloads"));
}

#[test]
fn missing_oidc_variables_fail_in_the_original_order() {
    let none = lookup_from(&[]);
    assert_eq!(
        err_text(AppConfig::from_lookup(&none)),
        "missing OIDC_ISSUER_URL (Keycloak issuer URL)"
    );
    let issuer_only = lookup_from(&[("OIDC_ISSUER_URL", "http://idp.test/realms/vz")]);
    assert_eq!(
        err_text(AppConfig::from_lookup(&issuer_only)),
        "missing OIDC_CLIENT_ID"
    );
}

#[test]
fn blank_values_count_as_absent_and_values_are_trimmed() {
    let l = lookup_from(&[
        ("OIDC_ISSUER_URL", "  http://idp.test/realms/vz  "),
        ("OIDC_CLIENT_ID", "vezha"),
        ("OIDC_CLIENT_SECRET", "   "),
        ("KEYCLOAK_ADMIN", "admin"),
        ("ConnectionStrings__BusinessDb", "  "),
        ("BUSINESS_DB_CONNECTION", " host=db "),
    ]);
    let cfg = AppConfig::from_lookup(&l).unwrap();
    assert_eq!(cfg.oidc.issuer_url, "http://idp.test/realms/vz");
    assert!(cfg.oidc.client_secret.is_none());
    // A blank first key falls through to the second one.
    assert_eq!(cfg.business_db_url.as_deref(), Some("host=db"));
}

#[test]
fn smtp_needs_host_and_from_and_defaults_the_port() {
    let mut pairs: Vec<(&str, &str)> = MIN_OIDC.to_vec();
    pairs.push(("SMTP_HOST", "mail.test"));
    assert!(
        AppConfig::from_lookup(&lookup_from(&pairs))
            .unwrap()
            .smtp
            .is_none()
    );

    pairs.push(("SMTP_FROM", "\"Vezha <v@test>\""));
    let smtp = AppConfig::from_lookup(&lookup_from(&pairs))
        .unwrap()
        .smtp
        .unwrap();
    assert_eq!(smtp.host(), "mail.test");
    assert_eq!(
        smtp.sender(),
        "Vezha <v@test>",
        "surrounding quotes are stripped"
    );
    assert_eq!(smtp.port(), 587);
    // (the user and the password have no getter: they are the adapter's secret. That they are EMPTY when unset is pinned through the relay:
    // `the_smtp_user_and_password_reach_the_relay_as_the_environment_says`)

    pairs.push(("SMTP_PORT", "not-a-port"));
    assert_eq!(
        AppConfig::from_lookup(&lookup_from(&pairs))
            .unwrap()
            .smtp
            .unwrap()
            .port(),
        587
    );
    pairs.push(("SMTP_PORT", "2525"));
    // The map keeps the last duplicate key.
    assert_eq!(
        AppConfig::from_lookup(&lookup_from(&pairs))
            .unwrap()
            .smtp
            .unwrap()
            .port(),
        2525
    );
}

#[test]
fn oidc_urls_default_from_the_issuer_and_overrides_win() {
    let cfg = AppConfig::from_lookup(&lookup_from(MIN_OIDC)).unwrap();
    let wiring = build_oidc(cfg.oidc).unwrap();
    // what the handlers read
    assert_eq!(wiring.oidc.issuer_url, "http://idp.test/realms/vz");
    assert_eq!(wiring.oidc.external_issuer_url, "http://idp.test/realms/vz");
    // what the adapter calls (its `KeycloakConfig`, the derivation the backend's own `build_oidc_config_from` had, verbatim)
    let adapter = wiring.identity.config();
    assert_eq!(adapter.issuer_url(), "http://idp.test/realms/vz");
    assert_eq!(adapter.external_issuer_url(), "http://idp.test/realms/vz");
    assert_eq!(
        adapter.token_url(),
        "http://idp.test/realms/vz/protocol/openid-connect/token"
    );
    assert_eq!(
        adapter.jwks_url(),
        "http://idp.test/realms/vz/protocol/openid-connect/certs"
    );
    assert_eq!(adapter.realm(), "vz");
    assert_eq!(adapter.admin_base_url(), "http://idp.test");

    let mut pairs: Vec<(&str, &str)> = MIN_OIDC.to_vec();
    pairs.push(("OIDC_TOKEN_URL", "http://internal/token"));
    pairs.push(("OIDC_EXTERNAL_ISSUER_URL", "https://public.test/realms/vz"));
    let wiring = build_oidc(AppConfig::from_lookup(&lookup_from(&pairs)).unwrap().oidc).unwrap();
    assert_eq!(
        wiring.identity.config().token_url(),
        "http://internal/token"
    );
    assert_eq!(
        wiring.oidc.external_issuer_url,
        "https://public.test/realms/vz"
    );
    assert_eq!(
        wiring.identity.config().external_issuer_url(),
        "https://public.test/realms/vz"
    );
}

#[test]
fn oidc_requires_a_service_client_or_an_admin_account() {
    let l = lookup_from(&[
        ("OIDC_ISSUER_URL", "http://idp.test/realms/vz"),
        ("OIDC_CLIENT_ID", "vezha"),
    ]);
    // Reading settings succeeds; building the config enforces the rule.
    let cfg = AppConfig::from_lookup(&l).unwrap();
    assert_eq!(
        err_text(build_oidc(cfg.oidc)),
        "missing KEYCLOAK_SERVICE_CLIENT_ID or KEYCLOAK_ADMIN"
    );
    let l = lookup_from(&[
        ("OIDC_ISSUER_URL", "http://idp.test/realms/vz"),
        ("OIDC_CLIENT_ID", "vezha"),
        ("KEYCLOAK_SERVICE_CLIENT_ID", "svc"),
    ]);
    let cfg = AppConfig::from_lookup(&l).unwrap();
    assert!(build_oidc(cfg.oidc).is_ok());
}

#[test]
fn agent_binary_checksums_read_the_supplied_directory() {
    let dir = std::env::temp_dir().join(format!("vezha-41-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let missing = compute_agent_binary_checksums_in(&dir);
    assert!(missing.is_empty(), "no agent binaries in an empty dir");
    let name = AGENT_BINARY_FILENAMES[0];
    std::fs::write(dir.join(name), b"abc").unwrap();
    let found = compute_agent_binary_checksums_in(&dir);
    let (sha, size) = found.get(name).expect("binary hashed");
    assert_eq!(*size, 3);
    assert_eq!(
        sha,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Redis, NATS and GeoIP values were read with a plain `env::var` before the
/// seam (no trimming, no blank filtering); that must not change silently.
#[test]
fn redis_nats_and_geoip_values_stay_raw() {
    let mut pairs: Vec<(&str, &str)> = MIN_OIDC.to_vec();
    pairs.extend([
        ("REDIS_CONNECTION", "  redis.test  "),
        ("NATS_URL", "   "),
        ("GEOIP_DB_PATH", ""),
    ]);
    let cfg = AppConfig::from_lookup(&lookup_from(&pairs)).unwrap();
    assert_eq!(cfg.redis_addr.as_deref(), Some("  redis.test  "));
    assert_eq!(cfg.nats_url.as_deref(), Some("   "));
    assert_eq!(cfg.geoip_path.as_deref(), Some(""));
}

fn with(extra: &[(&'static str, &'static str)]) -> Result<AppConfig> {
    let mut pairs: Vec<(&str, &str)> = MIN_OIDC.to_vec();
    pairs.extend_from_slice(extra);
    AppConfig::from_lookup(&lookup_from(&pairs))
}

/// The agent download base of an upgrade (VEZHA-225): `PUBLIC_BASE_URL`, nothing else.
#[test]
fn the_public_base_url_and_the_dev_flag_default_to_unset() {
    let cfg = with(&[]).unwrap();
    assert_eq!(cfg.public_base_url, None);
    assert!(!cfg.dev_upgrade_url_from_headers);
    let blank = with(&[("PUBLIC_BASE_URL", "   ")]).unwrap();
    assert_eq!(blank.public_base_url, None, "a blank value is unset");
}

#[test]
fn a_public_base_url_is_normalised_to_scheme_and_authority() {
    for (given, expected) in [
        ("https://app.vezha.io", "https://app.vezha.io"),
        ("https://app.vezha.io/", "https://app.vezha.io"),
        ("  https://app.vezha.io  ", "https://app.vezha.io"),
        ("HTTPS://App.Vezha.IO", "https://app.vezha.io"),
        ("http://127.0.0.1:18080", "http://127.0.0.1:18080"),
        ("https://app.vezha.io:443", "https://app.vezha.io"),
        ("https://app.vezha.io:8443/", "https://app.vezha.io:8443"),
        ("http://[::1]:8080", "http://[::1]:8080"),
    ] {
        let cfg = with(&[("PUBLIC_BASE_URL", given)]).unwrap();
        assert_eq!(cfg.public_base_url.as_deref(), Some(expected), "{given:?}");
    }
}

#[test]
fn a_public_base_url_that_is_not_scheme_and_host_stops_the_start_up_with_its_reason() {
    for (given, why) in [
        ("app.vezha.io", "not a URL"),
        ("ftp://app.vezha.io", "scheme must be http or https"),
        ("file:///etc/passwd", "scheme must be http or https"),
        ("https://", "not a URL"),
        ("https://user:pw@app.vezha.io", "user info"),
        ("https://user@app.vezha.io", "user info"),
        ("https://app.vezha.io/vezha", "no path"),
        ("https://app.vezha.io/?x=1", "no path"),
        ("https://app.vezha.io#frag", "no path"),
        ("https://app vezha.io", "whitespace"),
        ("https://app.vezha.io\u{7}x", "control"),
    ] {
        let text = err_text(with(&[("PUBLIC_BASE_URL", given)]));
        assert!(
            text.starts_with("invalid PUBLIC_BASE_URL"),
            "{given:?}: {text}"
        );
        assert!(text.contains(why), "{given:?}: {text}");
    }
}

#[test]
fn the_dev_flag_is_a_truthy_switch_and_is_dropped_under_production() {
    for (value, on) in [
        ("1", true),
        ("true", true),
        ("YES", true),
        (" on ", true),
        ("0", false),
        ("false", false),
        ("", false),
        ("maybe", false),
    ] {
        let cfg = with(&[("INSECURE_DEV_UPGRADE_URL_FROM_HEADERS", value)]).unwrap();
        assert_eq!(cfg.dev_upgrade_url_from_headers, on, "{value:?}");
    }
    // the production stack sets PRODUCTION (the code also reads the older spellings)
    for key in ["PRODUCTION", "production", "PRODUNCTION", "produnction"] {
        let cfg = with(&[
            ("INSECURE_DEV_UPGRADE_URL_FROM_HEADERS", "1"),
            (key, "true"),
        ])
        .unwrap();
        assert!(
            !cfg.dev_upgrade_url_from_headers,
            "{key}=true must switch the flag off"
        );
    }
    let cfg = with(&[
        ("INSECURE_DEV_UPGRADE_URL_FROM_HEADERS", "1"),
        ("PRODUCTION", "false"),
    ])
    .unwrap();
    assert!(
        cfg.dev_upgrade_url_from_headers,
        "PRODUCTION=false is not production"
    );
}

/// The decision itself, on a real `AppState` built from a configuration: the base is the
/// configured one whatever the request carries; unset, the answer is a refusal and the headers
/// are not looked at; only the dev flag brings the header-built URL back.
#[tokio::test]
async fn the_download_base_is_decided_by_the_configuration_and_never_by_the_headers() {
    use axum::http::HeaderMap;
    let forged = {
        let mut h = HeaderMap::new();
        h.insert("host", "attacker.example".parse().unwrap());
        h.insert("x-forwarded-host", "attacker.example:9999".parse().unwrap());
        h.insert("x-forwarded-proto", "http".parse().unwrap());
        h
    };

    let configured = crate::http_harness::TestApp::builder()
        .config_value("PUBLIC_BASE_URL", "https://app.vezha.io/")
        .build()
        .await;
    for headers in [HeaderMap::new(), forged.clone()] {
        assert_eq!(
            upgrade_download_base(&configured.state, &headers).unwrap(),
            "https://app.vezha.io"
        );
    }

    let unset = crate::http_harness::TestApp::builder().build().await;
    for headers in [HeaderMap::new(), forged.clone()] {
        let refusal = upgrade_download_base(&unset.state, &headers).unwrap_err();
        assert_eq!(refusal.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(refusal.code, ERR_UPGRADE_BASE_URL_UNSET);
        assert!(
            refusal.message.contains("PUBLIC_BASE_URL"),
            "{}",
            refusal.message
        );
    }

    let dev = crate::http_harness::TestApp::builder()
        .config_value("INSECURE_DEV_UPGRADE_URL_FROM_HEADERS", "1")
        .build()
        .await;
    assert_eq!(
        upgrade_download_base(&dev.state, &forged).unwrap(),
        "http://attacker.example:9999",
        "development only: the old header-built URL"
    );

    // the configured base wins over the dev flag
    let both = crate::http_harness::TestApp::builder()
        .config_value("PUBLIC_BASE_URL", "https://app.vezha.io")
        .config_value("INSECURE_DEV_UPGRADE_URL_FROM_HEADERS", "1")
        .build()
        .await;
    assert_eq!(
        upgrade_download_base(&both.state, &forged).unwrap(),
        "https://app.vezha.io"
    );

    // PRODUCTION switches the dev flag off: refused again
    let production = crate::http_harness::TestApp::builder()
        .config_value("INSECURE_DEV_UPGRADE_URL_FROM_HEADERS", "1")
        .config_value("PRODUCTION", "true")
        .build()
        .await;
    assert!(upgrade_download_base(&production.state, &forged).is_err());
}

/// The QA round of VEZHA-225. `PRODUCTION` is read under four spellings (`should_expose_swagger_ui`
/// reads the same four); any one of them that is true is production, however the others read.
#[test]
fn another_spelling_of_the_production_flag_never_shadows_a_true_one() {
    let pairs: [[(&'static str, &'static str); 2]; 6] = [
        [("produnction", "false"), ("PRODUCTION", "true")],
        [("production", "0"), ("PRODUNCTION", "yes")],
        [("PRODUNCTION", "no"), ("produnction", "on")],
        [("PRODUCTION", "false"), ("production", "1")],
        [("PRODUNCTION", "  "), ("PRODUCTION", "TRUE")],
        [("production", "maybe"), ("PRODUCTION", " Yes ")],
    ];
    for pair in pairs {
        let cfg = with(&[
            ("INSECURE_DEV_UPGRADE_URL_FROM_HEADERS", "1"),
            pair[0],
            pair[1],
        ])
        .unwrap();
        assert!(
            !cfg.dev_upgrade_url_from_headers,
            "{pair:?}: one spelling says production, the flag must be off"
        );
    }
    // and with nothing true, the flag stays on (no false positives from the new rule)
    let cfg = with(&[
        ("INSECURE_DEV_UPGRADE_URL_FROM_HEADERS", "1"),
        ("production", "false"),
        ("PRODUCTION", "0"),
    ])
    .unwrap();
    assert!(cfg.dev_upgrade_url_from_headers);
}

#[test]
fn public_base_url_forms_that_are_the_same_host_in_another_spelling_are_normalised() {
    for (given, expected) in [
        // a trailing dot is part of the name and is kept (a redirect to the dotless name is another host)
        ("https://app.vezha.io.", "https://app.vezha.io."),
        ("HTTP://APP.VEZHA.IO:80", "http://app.vezha.io"),
        ("HTTPS://app.vezha.io:443/", "https://app.vezha.io"),
        ("https://[2001:DB8::1]:8443", "https://[2001:db8::1]:8443"),
        ("https://[::1]", "https://[::1]"),
        // an internationalised name goes out as punycode, which is what the agent resolves
        (
            "https://B\u{fc}cher.example",
            "https://xn--bcher-kva.example",
        ),
        // a path that normalises to the root is the root
        ("https://app.vezha.io/./", "https://app.vezha.io"),
        ("https://app.vezha.io/x/..", "https://app.vezha.io"),
        // a numeric host is written the way the agent will connect to it
        ("http://2130706433", "http://127.0.0.1"),
        ("https://app.vezha.io:8443", "https://app.vezha.io:8443"),
    ] {
        let cfg = with(&[("PUBLIC_BASE_URL", given)]).unwrap();
        assert_eq!(cfg.public_base_url.as_deref(), Some(expected), "{given:?}");
    }
}

#[test]
fn public_base_url_forms_that_hide_another_host_or_more_than_a_host_are_refused() {
    for given in [
        // another authority behind user info, a backslash, a port that is not one
        "https://app.vezha.io@evil.example",
        "https://app.vezha.io:443@evil.example",
        "https://:pw@app.vezha.io",
        "https://app.vezha.io\\@evil.example",
        "https://evil.example\\@app.vezha.io",
        "https://app.vezha.io:65536",
        "https://app.vezha.io:port",
        // more than a host
        "https://app.vezha.io//",
        "https://app.vezha.io/..%2fx",
        "https://app.vezha.io?",
        "https://app.vezha.io#",
        "https://app.vezha.io/api/downloads",
        // not an http(s) base at all
        "//app.vezha.io",
        "javascript:alert(1)",
        "data:text/plain,x",
        "ws://app.vezha.io",
        "app.vezha.io:8443",
        "http://",
        "http://:80",
        // characters that must not be in a configuration value
        "https://app.vezha.io\t.evil.example",
        "https://app\u{a0}vezha.io",
        "https://app.vezha.io/\u{0}",
        "https://app.vezha.io\r\nHost: evil.example",
    ] {
        let text = err_text(with(&[("PUBLIC_BASE_URL", given)]));
        assert!(
            text.starts_with("invalid PUBLIC_BASE_URL"),
            "{given:?} was accepted or failed another way: {text}"
        );
    }
}

/// The agent download URL is never read from a header anywhere in the production code: the three
/// header names that could carry a host appear once, in the function only the development flag
/// reaches, and that function has one caller. The one deliberate exception is a SECOND read of
/// `Host` in `ws_origin_allowed` (VEZHA-144): it is not a base URL, it is the same-origin
/// comparison of a WebSocket handshake's `Origin` against the request's own `Host`, used only when
/// no `PUBLIC_BASE_URL` is configured (a browser of another site cannot forge `Host`; nothing is
/// built from it and nothing but a yes/no leaves the function). `X-Forwarded-*` is not read there.
#[test]
fn no_production_code_but_the_dev_flag_path_reads_a_host_from_a_request_header() {
    fn walk(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            if path.is_dir() {
                walk(&path, out);
                continue;
            }
            let support = [
                "test",
                "harness",
                "stub",
                "fake",
                "characterization",
                "fixture",
                "snapshot",
            ]
            .iter()
            .any(|word| name.contains(word));
            if name.ends_with(".rs") && !support {
                out.push((name, std::fs::read_to_string(&path).unwrap()));
            }
        }
    }
    let mut sources = Vec::new();
    walk(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut sources,
    );
    assert!(
        sources.iter().any(|(name, _)| name == "main.rs")
            && sources.iter().any(|(name, _)| name == "grpc_modes.rs"),
        "the scan found the production files: {:?}",
        sources.iter().map(|(n, _)| n).collect::<Vec<_>>()
    );
    let count = |needle: &str| -> usize {
        sources
            .iter()
            .map(|(_, text)| text.matches(needle).count())
            .sum()
    };
    assert_eq!(count("x-forwarded-host"), 1, "X-Forwarded-Host");
    assert_eq!(count("x-forwarded-proto"), 1, "X-Forwarded-Proto");
    assert_eq!(
        count("header::HOST"),
        2,
        "Host: the dev-flag function and the same-origin comparison of ws_origin_allowed (VEZHA-144)"
    );
    assert_eq!(
        count("external_base_url_from_headers("),
        2,
        "its definition and one call"
    );
    assert_eq!(
        count("upgrade_download_base("),
        2,
        "its definition and the upgrade route"
    );

    // VEZHA-37 H9b: `upgrade_agent` and its helpers left main.rs: the scan reads the source corpus of the business
    // API (main.rs and the modules of the split), in which a moved item still starts at the beginning of a line
    let main: &str = crate::source_corpus::MAIN;
    let call = main
        .find("Ok(external_base_url_from_headers(")
        .expect("the call");
    let enclosing = main[..call].rfind("\nfn ").expect("inside a function");
    assert!(
        main[enclosing..].starts_with("\nfn upgrade_download_base("),
        "the header-built URL is reachable only from upgrade_download_base"
    );
    // the second Host read is the one of `ws_origin_allowed`; the dev-flag function holds the other
    let ws_host = main
        .find("headers.get_all(header::HOST)")
        .expect("the Host read of ws_origin_allowed");
    let ws_host_fn = main[..ws_host].rfind("\nfn ").expect("inside a function");
    assert!(
        main[ws_host_fn..].starts_with("\nfn ws_origin_allowed("),
        "the second Host read is in ws_origin_allowed"
    );
    assert_eq!(
        main.matches("headers.get(header::HOST)").count(),
        1,
        "the dev-flag function reads the Host once"
    );
    let route = main
        .find("let base = upgrade_download_base(&state, &headers)?;")
        .expect("the upgrade route asks the decision");
    let route_fn = main[..route]
        .rfind("\nasync fn ")
        .expect("inside a handler");
    assert!(
        main[route_fn..].starts_with("\nasync fn upgrade_agent("),
        "the decision is asked by the upgrade route"
    );
}

/// Every configuration key is wired to the field it belongs to. Each key
/// gets a distinct value, so a swapped or renamed key shows up here.
#[test]
fn every_environment_key_reaches_its_own_field() {
    let l = lookup_from(&[
        ("OIDC_ISSUER_URL", "http://idp.test/realms/vz"),
        ("OIDC_CLIENT_ID", "cid"),
        ("OIDC_CLIENT_SECRET", "csecret"),
        ("OIDC_SCOPE", "openid custom"),
        ("OIDC_EXTERNAL_ISSUER_URL", "https://ext.test/realms/vz"),
        ("OIDC_TOKEN_URL", "http://t.test/token"),
        ("OIDC_USERINFO_URL", "http://t.test/userinfo"),
        ("OIDC_JWKS_URL", "http://t.test/jwks"),
        ("KEYCLOAK_SERVICE_CLIENT_ID", "svc-id"),
        ("KEYCLOAK_SERVICE_CLIENT_SECRET", "svc-secret"),
        ("KEYCLOAK_ADMIN", "kc-admin"),
        ("KEYCLOAK_ADMIN_PASSWORD", "kc-pass"),
        ("ConnectionStrings__BusinessDb", "business-primary"),
        ("BUSINESS_DB_CONNECTION", "business-secondary"),
        ("ConnectionStrings__MetricsDb", "metrics-primary"),
        ("METRICS_DB_CONNECTION", "metrics-secondary"),
        ("REDIS_CONNECTION", "redis.test:6379"),
        ("NATS_URL", "nats://nats.test:4222"),
        ("SMTP_HOST", "smtp.test"),
        ("SMTP_FROM", "from@test"),
        ("SMTP_PORT", "2525"),
        ("SMTP_USER", "smtp-user"),
        ("SMTP_PASS", "smtp-pass"),
        ("GEOIP_DB_PATH", "/geo/db.mmdb"),
    ]);
    let cfg = AppConfig::from_lookup(&l).unwrap();
    let o = &cfg.oidc;
    assert_eq!(o.issuer_url, "http://idp.test/realms/vz");
    assert_eq!(o.client_id, "cid");
    assert_eq!(o.client_secret.as_deref(), Some("csecret"));
    assert_eq!(o.scope, "openid custom");
    assert_eq!(
        o.external_issuer_url.as_deref(),
        Some("https://ext.test/realms/vz")
    );
    assert_eq!(o.token_url.as_deref(), Some("http://t.test/token"));
    assert_eq!(o.userinfo_url.as_deref(), Some("http://t.test/userinfo"));
    assert_eq!(o.jwks_url.as_deref(), Some("http://t.test/jwks"));
    assert_eq!(o.service_client_id.as_deref(), Some("svc-id"));
    assert_eq!(o.service_client_secret.as_deref(), Some("svc-secret"));
    assert_eq!(o.admin_username, "kc-admin");
    assert_eq!(o.admin_password, "kc-pass");
    // The first key of each pair wins when both are set.
    assert_eq!(cfg.business_db_url.as_deref(), Some("business-primary"));
    assert_eq!(cfg.metrics_db_url.as_deref(), Some("metrics-primary"));
    assert_eq!(cfg.redis_addr.as_deref(), Some("redis.test:6379"));
    assert_eq!(cfg.nats_url.as_deref(), Some("nats://nats.test:4222"));
    assert_eq!(cfg.geoip_path.as_deref(), Some("/geo/db.mmdb"));
    let smtp = cfg.smtp.unwrap();
    assert_eq!(
        (smtp.host(), smtp.sender(), smtp.port()),
        ("smtp.test", "from@test", 2525)
    );
    // (the user and the password: `the_smtp_user_and_password_reach_the_relay_as_the_environment_says`, through a relay)

    // Second keys alone are honoured too.
    let l = lookup_from(&[
        ("OIDC_ISSUER_URL", "http://idp.test/realms/vz"),
        ("OIDC_CLIENT_ID", "cid"),
        ("KEYCLOAK_ADMIN", "a"),
        ("BUSINESS_DB_CONNECTION", "business-secondary"),
        ("METRICS_DB_CONNECTION", "metrics-secondary"),
    ]);
    let cfg = AppConfig::from_lookup(&l).unwrap();
    assert_eq!(cfg.business_db_url.as_deref(), Some("business-secondary"));
    assert_eq!(cfg.metrics_db_url.as_deref(), Some("metrics-secondary"));
}

/// Builds the real `AppState` against a supplied Postgres and no other
/// service, with no environment access. Run with a disposable server
/// (`scripts/test-db.ps1 start`, see `rust-backend/TESTING.md`):
/// `VEZHA_TEST_DATABASE_URL=postgres://postgres@127.0.0.1:54330/postgres
///  cargo test app_state_from_explicit_config -- --ignored`.
///
/// The database comes from the shared harness (`pg_test_harness`) and is
/// *empty* on purpose: this test proves that `build_app_state_from` applies
/// the production schema itself, which a database cloned from the schema
/// template would make trivially true.
#[test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
fn app_state_from_explicit_config_builds_against_a_supplied_database() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        // Removed when dropped - on success, on an error and on a panic.
        let db = pg_test_harness::TestDb::create_empty().await.unwrap();

        let mut cfg = AppConfig::from_lookup(&lookup_from(MIN_OIDC)).unwrap();
        cfg.business_db_url = Some(db.url().to_string());
        let result =
            build_app_state_from(cfg, PathBuf::from("."), grpc_modes::AgentHub::new()).await;

        let checks = async {
            let state = result?;
            anyhow::ensure!(state.metrics_db.is_none(), "metrics DB must be unset");
            // no `REDIS_CONNECTION`: the process cache is the disabled one (VEZHA-36 O2b; it was `redis_conn: None`)
            let cache_answer = state.ports.cache.latest_telemetry(uuid::Uuid::nil()).await;
            anyhow::ensure!(
                matches!(
                    cache_answer,
                    Err(vezha_application::CacheError::NotConfigured)
                ) && state.nats().is_none(),
                "Redis/NATS must be unset"
            );
            anyhow::ensure!(
                !state.ports.mailer.is_configured(),
                "SMTP must be unset: the mailer is the disabled one"
            );
            let pool = &state.business_db;
            let client = pool.get().await.map_err(|_| anyhow!("pool get failed"))?;
            let row = client
                .query_one(
                    "SELECT count(*)::bigint FROM information_schema.tables \
                     WHERE table_schema = 'public' AND table_name = 'app_users'",
                    &[],
                )
                .await?;
            anyhow::ensure!(
                row.get::<_, i64>(0) == 1,
                "production schema was not applied"
            );
            Ok::<(), anyhow::Error>(())
        }
        .await;

        checks.unwrap();
    });
}

/// VEZHA-35 PG1 QA F-2, counted on the SERVER (`pg_stat_activity`): after the start the repository pool holds NO connection of
/// its own (the server's count is the in-tree pool's, which the start opened and warmed), the first favourites call opens ONE and the
/// first call of the cluster directory another (PG2c-1: two pools), a sequential caller keeps using those, and 24 callers at once open
/// at most `REPOSITORY_POOL_MAX_SIZE` + `FAVORITES_POOL_MAX_SIZE`. The old code took the favourites' connections from the in-tree pool
/// (no connection of its own); the repository pool used to add one at the start and keep up to four for as long as the process ran.
/// (The adapter has no idle timeout: the residual after use is PG2's P1.)
#[test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
fn the_repository_pool_holds_no_connection_of_its_own_until_a_favourites_call_uses_it() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let db = pg_test_harness::TestDb::create_empty().await.unwrap();
        let probe = crate::connect_postgres(db.url(), "f2-probe").await.unwrap();
        let server_side = || async {
            probe
                .query_one(
                    "SELECT count(*)::bigint FROM pg_stat_activity \
                     WHERE datname = current_database() AND backend_type = 'client backend' \
                       AND pid <> pg_backend_pid()",
                    &[],
                )
                .await
                .unwrap()
                .get::<_, i64>(0) as usize
        };

        let mut cfg = AppConfig::from_lookup(&lookup_from(MIN_OIDC)).unwrap();
        cfg.business_db_url = Some(db.url().to_string());
        let state = build_app_state_from(cfg, PathBuf::from("."), grpc_modes::AgentHub::new())
            .await
            .unwrap();
        let in_tree = state.business_db.open_connections();
        assert!(in_tree >= 1, "the start opened the in-tree pool");
        assert_eq!(
            server_side().await,
            in_tree,
            "after the start the server holds the in-tree pool's connections and none for the repository"
        );

        // the first call of a repository opens one connection of ITS pool; a sequential caller keeps it, whichever other repository it
        // calls next, as long as that one is on the same pool (PG2c-1: the cluster directory on the directory pool, the favourites on
        // their own: one connection EACH, two in all, not one per repository on a shared pool as at PG2a)
        for _ in 0..5 {
            let owner = state
                .ports
                .clusters
                .owner(uuid::Uuid::nil())
                .await
                .unwrap();
            assert!(owner.is_none());
            let listed = state
                .ports
                .favorites
                .list(uuid::Uuid::nil())
                .await
                .unwrap();
            assert!(listed.is_empty());
        }
        assert_eq!(
            server_side().await,
            in_tree + 2,
            "ten calls in sequence, five of each repository: one connection per pool (the favourites' and the directory's), two in all"
        );

        // a crowd of both kinds never goes over the two pools' sizes (4 + 2, not once per repository): sampled while it runs
        let mut jobs = Vec::new();
        for i in 0..24 {
            let state = state.clone();
            jobs.push(tokio::spawn(async move {
                for _ in 0..20 {
                    if i % 2 == 0 {
                        state.ports.clusters.owner(uuid::Uuid::nil()).await.unwrap();
                    } else {
                        state.ports.favorites.list(uuid::Uuid::nil()).await.unwrap();
                    }
                }
            }));
        }
        let mut peak = 0;
        while !jobs.iter().all(|job| job.is_finished()) {
            peak = peak.max(server_side().await);
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        for job in jobs {
            job.await.unwrap();
        }
        let after = server_side().await;
        peak = peak.max(after);
        // (PG2c-4: the directory pool is six and the account standing has two of the eight: the ceiling is the same number)
        let ceiling = in_tree
            + crate::bootstrap::config::REPOSITORY_POOL_MAX_SIZE
            + crate::bootstrap::config::ACCOUNT_POOL_MAX_SIZE
            + crate::bootstrap::config::FAVORITES_POOL_MAX_SIZE;
        assert!(
            after >= in_tree + 2 && after <= ceiling && peak <= ceiling,
            "{after} connections on the server after the crowd, peak {peak}, {in_tree} of them the in-tree pool's: at most {ceiling}"
        );
        eprintln!(
            "pg2a pool accounting: in-tree {in_tree}, after the start {in_tree}, after ten sequential calls {}, peak under the crowd {peak}, after it {after}",
            in_tree + 2
        );
    });
}

/// VEZHA-35 PG1 QA F-3: a metrics connection string that asks for TLS this build cannot give stops the start of the business API, naming
/// the key and no value, before any pool is opened (the business database here is a port nothing listens on: reaching its pool
/// would be another error). It used to be a warning and a lost prometheus endpoint. A string that asks for nothing is not stopped by
/// this check (the error is the business pool's).
#[tokio::test]
async fn a_metrics_string_that_asks_for_tls_stops_the_start_like_the_business_string() {
    let attempt = |metrics: String| async move {
        let mut cfg = AppConfig::from_lookup(&lookup_from(MIN_OIDC)).unwrap();
        cfg.business_db_url = Some("postgres://nobody@127.0.0.1:1/none".to_string());
        cfg.metrics_db_url = Some(metrics);
        match build_app_state_from(cfg, PathBuf::from("."), grpc_modes::AgentHub::new()).await {
            Ok(_) => panic!("nothing listens on the business port"),
            Err(e) => format!("{e:#}"),
        }
    };
    for (extra, key) in [
        ("SSL Mode=Require", "SSL Mode"),
        ("Encrypt=true", "Encrypt"),
        ("SSL=true", "SSL"),
        ("Channel Binding=Require", "Channel Binding"),
    ] {
        let shown = attempt(format!(
            "Host=ts;Port=5432;Database=m;Username=u;Password=S3cr3t;{extra}"
        ))
        .await;
        assert!(
            shown.contains("metrics database connection string") && shown.contains(key),
            "{extra}: {shown}"
        );
        assert!(!shown.contains("S3cr3t"), "{extra}: {shown}");
        assert!(
            !shown.contains(extra.split_once('=').unwrap().1),
            "{extra}: {shown}"
        );
    }
    // the URL form is the driver's to judge, as before; a metrics string that asks for nothing, or is malformed, is the pool's
    // business (it keeps its warning): this check is for the TLS refusal only
    for quiet in [
        "Host=ts;Port=5432;Database=m;Username=u;Password=S3cr3t",
        "Host=ts;Port=5432;Database=m;Username=u;Password=S3cr3t;nokeyvalue",
        "Host=ts;Port=5432;Database=m;Username=u;Password=S3cr3t;SSL Mode=Disable",
    ] {
        let shown = attempt(quiet.to_string()).await;
        assert!(
            !shown.contains("metrics database connection string"),
            "{quiet}: {shown}"
        );
    }
}

// ---------------------------------------------------------------------------
// the outbound ports of the application (VEZHA-36 O0)
// ---------------------------------------------------------------------------

/// The clock port is the backend's `datetime` facade, nothing else.
#[test]
fn the_clock_port_reads_the_backend_clock() {
    use vezha_application::Clock;
    let before = crate::datetime::now();
    let read = crate::app_state::BackendClock.now();
    let after = crate::datetime::now();
    assert!(before <= read && read <= after);
}

/// The placeholder `AppState::ports` carries until the adapter slices (O1..O5) replace it: every call fails with a typed
/// error that names the port and the operation, none succeeds and none degrades silently.
#[tokio::test]
async fn the_unwired_ports_fail_with_the_name_of_the_port() {
    use vezha_application::{BusError, CacheError, NotWired, Subject};
    let ports = crate::app_state::unwired_ports();
    let subject = Subject::new("t.s").unwrap();
    assert_eq!(
        ports.bus.publish(&subject, Default::default()).await,
        Err(BusError::NotWired(NotWired {
            port: "event_bus",
            operation: "publish"
        }))
    );
    assert!(matches!(
        ports.cache.latest_telemetry(uuid::Uuid::nil()).await,
        Err(CacheError::NotWired(_))
    ));
}

/// The real assembly (`build_app_state_from`, the only place an `AppState` is built; the harness goes through it) carries the
/// ports, so a state without them cannot exist.
#[tokio::test]
async fn the_app_state_of_the_test_harness_carries_the_agent_gateway_of_the_composition_root() {
    use vezha_application::{Command, GatewayErrorKind, Route};
    let app = crate::http_harness::TestApp::unconnected().await;
    // (VEZHA-36 O5b: the agent gateway is wired: the routing gateway over the hub of the process, and no relay without a bus, so an
    // agent that is not on this node is `NoResponders` via `Unrouted`, 502 `0x000D0011`; the tunnels stay not wired until O5c)
    let err = app
        .state
        .ports
        .agents
        .send_command(
            uuid::Uuid::nil(),
            Command {
                kind: 1,
                params: Default::default(),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(
        (err.kind, err.route, err.message.as_str()),
        (
            GatewayErrorKind::NoResponders,
            Route::Unrouted,
            "Agent not connected"
        )
    );
}
