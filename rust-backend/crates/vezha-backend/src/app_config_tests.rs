//! Tests for the explicit `AppConfig` / `OidcSettings` construction seam
//! (VEZHA-41). None of the pure tests reads or writes the process
//! environment: configuration is supplied through a lookup closure over a
//! plain map. The database test is `#[ignore]` unless
//! `VEZHA_TEST_DATABASE_URL` points at a disposable Postgres server; it
//! uses that URL only to find the server, never as `AppState` input.

use super::*;
use std::collections::HashMap as Map;

fn lookup_from<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    let map: Map<&str, &str> = pairs.iter().copied().collect();
    move |key: &str| map.get(key).map(|v| (*v).to_string())
}

const MIN_OIDC: &[(&str, &str)] = &[
    ("OIDC_ISSUER_URL", "http://idp.test/realms/vz/"),
    ("OIDC_CLIENT_ID", "vezha"),
    ("KEYCLOAK_ADMIN", "admin"),
];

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
    assert!(AppConfig::from_lookup(&lookup_from(&pairs))
        .unwrap()
        .smtp
        .is_none());

    pairs.push(("SMTP_FROM", "\"Vezha <v@test>\""));
    let smtp = AppConfig::from_lookup(&lookup_from(&pairs))
        .unwrap()
        .smtp
        .unwrap();
    assert_eq!(smtp.host, "mail.test");
    assert_eq!(
        smtp.from, "Vezha <v@test>",
        "surrounding quotes are stripped"
    );
    assert_eq!(smtp.port, 587);
    assert!(smtp.user.is_empty() && smtp.pass.is_empty());

    pairs.push(("SMTP_PORT", "not-a-port"));
    assert_eq!(
        AppConfig::from_lookup(&lookup_from(&pairs))
            .unwrap()
            .smtp
            .unwrap()
            .port,
        587
    );
    pairs.push(("SMTP_PORT", "2525"));
    // The map keeps the last duplicate key.
    assert_eq!(
        AppConfig::from_lookup(&lookup_from(&pairs))
            .unwrap()
            .smtp
            .unwrap()
            .port,
        2525
    );
}

#[test]
fn oidc_urls_default_from_the_issuer_and_overrides_win() {
    let cfg = AppConfig::from_lookup(&lookup_from(MIN_OIDC)).unwrap();
    let oidc = build_oidc_config_from(cfg.oidc).unwrap();
    assert_eq!(oidc.issuer_url, "http://idp.test/realms/vz");
    assert_eq!(oidc.external_issuer_url, "http://idp.test/realms/vz");
    assert_eq!(
        oidc.token_url,
        "http://idp.test/realms/vz/protocol/openid-connect/token"
    );
    assert_eq!(
        oidc.jwks_url,
        "http://idp.test/realms/vz/protocol/openid-connect/certs"
    );
    assert_eq!(oidc.realm, "vz");
    assert_eq!(oidc.admin_base_url, "http://idp.test");

    let mut pairs: Vec<(&str, &str)> = MIN_OIDC.to_vec();
    pairs.push(("OIDC_TOKEN_URL", "http://internal/token"));
    pairs.push(("OIDC_EXTERNAL_ISSUER_URL", "https://public.test/realms/vz"));
    let oidc =
        build_oidc_config_from(AppConfig::from_lookup(&lookup_from(&pairs)).unwrap().oidc).unwrap();
    assert_eq!(oidc.token_url, "http://internal/token");
    assert_eq!(oidc.external_issuer_url, "https://public.test/realms/vz");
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
        err_text(build_oidc_config_from(cfg.oidc)),
        "missing KEYCLOAK_SERVICE_CLIENT_ID or KEYCLOAK_ADMIN"
    );
    let l = lookup_from(&[
        ("OIDC_ISSUER_URL", "http://idp.test/realms/vz"),
        ("OIDC_CLIENT_ID", "vezha"),
        ("KEYCLOAK_SERVICE_CLIENT_ID", "svc"),
    ]);
    let cfg = AppConfig::from_lookup(&l).unwrap();
    assert!(build_oidc_config_from(cfg.oidc).is_ok());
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

/// Builds the real `AppState` against a supplied Postgres and no other
/// service, with no environment access. Run with a disposable server:
/// `VEZHA_TEST_DATABASE_URL=postgres://postgres@127.0.0.1:54329/postgres
///  cargo test app_state_from_explicit_config -- --ignored`.
#[test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres)"]
fn app_state_from_explicit_config_builds_against_a_supplied_database() {
    let admin_url = std::env::var("VEZHA_TEST_DATABASE_URL")
        .expect("set VEZHA_TEST_DATABASE_URL to a disposable Postgres admin URL");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let db_name = format!("vezha_41_{}", uuid::Uuid::new_v4().simple());
        let admin = connect_postgres(&admin_url, "test-admin").await.unwrap();
        admin
            .batch_execute(&format!("CREATE DATABASE {db_name}"))
            .await
            .unwrap();

        // Same server, fresh database: swap the path segment of the URL.
        let base = admin_url.rsplit_once('/').expect("URL with database").0;
        let db_url = format!("{base}/{db_name}");

        let mut cfg = AppConfig::from_lookup(&lookup_from(MIN_OIDC)).unwrap();
        cfg.business_db_url = Some(db_url.clone());
        let result =
            build_app_state_from(cfg, PathBuf::from("."), grpc_modes::AgentHub::new()).await;

        let checks = async {
            let state = result?;
            // `ensure!` (not `assert!`) so a failed check still reaches the
            // DROP DATABASE below instead of unwinding past it.
            anyhow::ensure!(state.metrics_db.is_none(), "metrics DB must be unset");
            anyhow::ensure!(
                state.redis_conn.is_none() && state.nats_client.is_none(),
                "Redis/NATS must be unset"
            );
            anyhow::ensure!(state.smtp_config.is_none(), "SMTP must be unset");
            let pool = state.business_db.as_ref().expect("business DB attached");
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

        // Always drop the scratch database, whether the checks passed or not.
        let _ = admin
            .batch_execute(&format!("DROP DATABASE IF EXISTS {db_name} WITH (FORCE)"))
            .await;
        checks.unwrap();
    });
}
