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
        (smtp.host.as_str(), smtp.from.as_str(), smtp.port),
        ("smtp.test", "from@test", 2525)
    );
    assert_eq!(
        (smtp.user.as_str(), smtp.pass.as_str()),
        ("smtp-user", "smtp-pass")
    );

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
        // From here on the scratch database is removed when this guard is
        // dropped - on success, on an error and on a panic (unwinding).
        let _scratch = ScratchDatabase {
            admin_url: admin_url.clone(),
            name: db_name.clone(),
        };

        // Same server, fresh database: swap the path segment of the URL
        // (any `?query` part is kept after the new database name).
        let (without_query, query) = match admin_url.split_once('?') {
            Some((head, q)) => (head, format!("?{q}")),
            None => (admin_url.as_str(), String::new()),
        };
        let base = without_query.rsplit_once('/').expect("URL with database").0;
        let db_url = format!("{base}/{db_name}{query}");

        let mut cfg = AppConfig::from_lookup(&lookup_from(MIN_OIDC)).unwrap();
        cfg.business_db_url = Some(db_url.clone());
        let result =
            build_app_state_from(cfg, PathBuf::from("."), grpc_modes::AgentHub::new()).await;

        let checks = async {
            let state = result?;
            anyhow::ensure!(state.metrics_db.is_none(), "metrics DB must be unset");
            anyhow::ensure!(
                state.redis_conn.is_none() && state.nats_client.is_none(),
                "Redis/NATS must be unset"
            );
            anyhow::ensure!(state.smtp_config.is_none(), "SMTP must be unset");
            let pool = state
                .business_db
                .as_ref()
                .ok_or_else(|| anyhow!("business DB not attached"))?;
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

/// Removes a scratch database when dropped, including during a panic. The
/// removal runs on its own thread and runtime so it works even while the
/// test's runtime is unwinding.
struct ScratchDatabase {
    admin_url: String,
    name: String,
}

impl Drop for ScratchDatabase {
    fn drop(&mut self) {
        let admin_url = self.admin_url.clone();
        let name = self.name.clone();
        let _ = std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async {
                if let Ok(admin) = connect_postgres(&admin_url, "test-cleanup").await {
                    let _ = admin
                        .batch_execute(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
                        .await;
                }
            });
        })
        .join();
    }
}
