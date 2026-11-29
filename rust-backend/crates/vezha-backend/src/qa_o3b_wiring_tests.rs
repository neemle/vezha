//! VEZHA-36 O3b QA: the wiring of the identity adapter into the process, pinned where the developer's tests leave a hole.
//!
//! * the adapter is built ONCE per process, in the composition root, and nowhere else (a second construction would be a second key-set
//!   cache and a second HTTP client): a source scan of the production files;
//! * building it makes no request and is cheap (no prefetch of the key set, no connection at start: the process starts as fast as it did
//!   and a provider that is down at start is not a start failure);
//! * the backend's own HTTP client of the other outbound call sites (`notify.rs`, Telegram) is not the adapter's: the identity calls never
//!   go through it, and the adapter's calls never go through a client the handlers can configure;
//! * the two identity ports are ONE object, and both sides of it see the same key-set cache (an admin-side call does not reset it).

use std::path::{Path, PathBuf};

use crate::oidc_stub::{OidcStub, TokenSpec};
use crate::*;

/// The production `.rs` files of the backend crate (tests, the stub and the QA files are not production).
fn production_sources() -> Vec<(PathBuf, String)> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let mut files = Vec::new();
    walk(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    files
        .into_iter()
        .filter(|p| {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            let in_tests_dir = p.components().any(|c| {
                let c = c.as_os_str().to_string_lossy();
                c == "tests.rs" || c.ends_with("_tests") || c == "tests"
            });
            !(name.ends_with("_tests.rs")
                || name == "tests.rs"
                || in_tests_dir
                || name.starts_with("qa_")
                || name.starts_with("identity_")
                || name == "oidc_stub.rs"
                || name == "http_harness.rs"
                || name == "socket_harness.rs"
                || name == "pg_test_harness.rs")
        })
        .map(|p| {
            let text = std::fs::read_to_string(&p).unwrap();
            (p, text)
        })
        .collect()
}

#[test]
fn qa_the_identity_adapter_is_constructed_in_one_place_of_the_production_code() {
    let mut sites = Vec::new();
    for (path, text) in production_sources() {
        let text = text.as_str();
        for needle in [
            "KeycloakIdentity::new(",
            "KeycloakIdentity::with_cache_clock(",
        ] {
            for (n, line) in text.lines().enumerate() {
                let code = line.split("//").next().unwrap_or("");
                if code.contains(needle) {
                    sites.push(format!("{}:{}", path.display(), n + 1));
                }
            }
        }
    }
    assert_eq!(
        sites.len(),
        1,
        "the adapter is built once, in the composition root (a second one is a second key-set cache and HTTP client): {sites:?}"
    );
    assert!(sites[0].contains("config.rs"), "{sites:?}");
}

#[test]
fn qa_no_production_file_but_the_notifier_builds_an_http_client() {
    let mut builders = Vec::new();
    for (path, text) in production_sources() {
        let text = text.as_str();
        for (n, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if code.contains("Client::builder()") || code.contains("Client::new()") {
                builders.push(format!(
                    "{}:{}",
                    path.file_name().unwrap().to_string_lossy(),
                    n + 1
                ));
            }
        }
    }
    assert!(
        builders.iter().all(|b| b.starts_with("notify.rs")),
        "an HTTP client is built outside the notifier (the identity provider's is the adapter's): {builders:?}"
    );
}

#[tokio::test]
async fn qa_building_the_adapter_makes_no_request_and_is_quick() {
    let stub = OidcStub::start().await;
    let started = std::time::Instant::now();
    let rig = stub.rig();
    let took = started.elapsed();
    assert_eq!(stub.jwks_hits(), 0, "no key-set prefetch at start");
    assert_eq!(stub.userinfo_hits(), 0);
    assert_eq!(stub.token_hits(), 0);
    assert!(stub.admin_calls().is_empty());
    assert_eq!(rig.jwks_fetches(), 0);
    assert!(
        took < std::time::Duration::from_secs(2),
        "building the adapter took {took:?}"
    );
    // a provider that is down at the start is not a failure of the start: nothing was asked
    let dead = handle_for_dead_provider();
    assert_eq!(dead.jwks_fetches(), 0);
}

fn handle_for_dead_provider() -> Arc<crate::oidc_stub::IdentityRig> {
    crate::oidc_stub::IdentityRig::build(OidcSettings {
        issuer_url: "http://127.0.0.1:9/realms/vezha".to_string(),
        client_id: "vezha-api".to_string(),
        client_secret: None,
        scope: "openid".to_string(),
        external_issuer_url: None,
        token_url: None,
        userinfo_url: None,
        jwks_url: None,
        service_client_id: Some("svc".to_string()),
        service_client_secret: Some("secret".to_string()),
        admin_username: String::new(),
        admin_password: String::new(),
        audiences: Vec::new(),
        jwks_ttl: StdDuration::from_secs(300),
    })
}

/// An outage costs the watchdog ONE warning, whichever way the provider is down, and the adapter writes no error line of its own
/// for the lookups (the QA's Q1 of the O3 review, settled by O3b): 80 users with open sessions, 80 lookups, every line of the thread
/// counted at every level.
#[test]
fn qa_an_outage_costs_one_warning_for_eighty_lookups_whichever_way_the_provider_is_down() {
    use crate::idp_standing::IdpStanding;
    use crate::oidc_stub::AdminMode;
    use crate::qa_o3b_diff_tests::trace::Everything;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for how in ["a 500", "a 403", "no answer"] {
        let sub = Everything::default();
        let lines = sub.lines.clone();
        let guard = tracing::subscriber::set_default(sub);
        let lookups = rt.block_on(async {
            let stub = OidcStub::start().await;
            let rig = stub.rig();
            match how {
                "a 500" => stub.set_admin_mode(AdminMode::UsersStatus(500)),
                "a 403" => stub.set_admin_mode(AdminMode::UsersStatus(403)),
                _ => stub.set_admin_mode(AdminMode::Ok),
            }
            let state = IdpStanding::new();
            // warm: the admin token is had and cached while the provider is still up
            let _ = state.account(&rig, Uuid::from_u128(1)).await;
            if how == "no answer" {
                stub.drop_connections();
            }
            let before = lines.lock().unwrap().len();
            for n in 2..82u128 {
                let _ = state.account(&rig, Uuid::from_u128(n)).await;
            }
            (before, lines.lock().unwrap().len())
        });
        drop(guard);
        let all = lines.lock().unwrap().clone();
        let loud: Vec<&(String, String)> = all
            .iter()
            .skip(lookups.0)
            .filter(|(_, l)| l.starts_with("WARN") || l.starts_with("ERROR"))
            .collect();
        let warnings = loud.iter().filter(|(_, l)| l.starts_with("WARN")).count();
        let errors = loud.iter().filter(|(_, l)| l.starts_with("ERROR")).count();
        assert!(
            warnings <= 1,
            "{how}: {warnings} warnings for 80 lookups (one per five minutes is the rule): {loud:?}"
        );
        assert_eq!(
            errors, 0,
            "{how}: an error line of the adapter or the watchdog for a lookup: {loud:?}"
        );
        assert!(
            loud.iter()
                .all(|(target, _)| !target.contains("vezha_adapter_keycloak")),
            "{how}: the adapter wrote a line of its own for a lookup: {loud:?}"
        );
    }
}

#[tokio::test]
async fn qa_both_identity_ports_see_one_key_set_cache() {
    let stub = OidcStub::start().await;
    let rig = stub.rig();
    let token = stub.mint(&TokenSpec::user("qa@example.test").admin());
    // the verifier port fetches once; the admin port is another face of the same object, its calls do not touch the key set
    assert_eq!(
        rig.token_verifier.verify_admin_role(&token).await,
        AdminVerdict::Admin
    );
    let _ = rig.identity_admin.admin_token().await;
    assert_eq!(
        rig.token_verifier.verify_admin_role(&token).await,
        AdminVerdict::Admin
    );
    assert_eq!(stub.jwks_hits(), 1, "one fetch for both calls: one cache");
    // the facade of the handlers reads the same cache: no new fetch
    assert_eq!(verify_admin_role(&rig, &token).await, AdminVerdict::Admin);
    assert_eq!(stub.jwks_hits(), 1);
    assert_eq!(rig.jwks_fetches(), 1);
}
