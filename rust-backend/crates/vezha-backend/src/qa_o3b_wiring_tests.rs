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

/// The REAL router (`TestApp::unconnected`: no database, so every path that fails before the first database access answers as in
/// production) over the OIDC stub in every failing mode, with secrets planted in the request (the password, a refresh token, an
/// authorization code, a bearer token) and in the PROVIDER's answers (a body that echoes them): no response body and no `tracing`
/// event of the thread, at TRACE, holds a planted value, and every failure is one of the fixed answers of the identity table.
#[test]
fn qa_the_router_login_refresh_and_exchange_paths_leave_no_planted_secret_in_a_body_or_a_log_line()
{
    use crate::http_harness::{TestApp, TestRequest};
    use crate::oidc_stub::{TokenMode, UserinfoMode};
    use crate::qa_o3b_diff_tests::trace::Everything;

    const PW: &str = "QAB-ROUTER-PASSWORD-1d2c3b";
    const REFRESH: &str = "QAB-ROUTER-REFRESH-4f5a6b";
    const CODE: &str = "QAB-ROUTER-CODE-7c8d9e";
    const BEARER: &str = "QAB-ROUTER-BEARER-2a3b4c";
    const UPSTREAM: &str = "QAB-UPSTREAM-BODY-SECRET-9e8d7c";
    let planted = [PW, REFRESH, CODE, BEARER, UPSTREAM];

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let sub = Everything::default();
    let lines = sub.lines.clone();
    let _guard = tracing::subscriber::set_default(sub);
    let outcomes: Vec<(String, u16, String)> = rt.block_on(async {
        let app = TestApp::unconnected().await;
        let echo = |status: u16| TokenMode::Fixed {
            status,
            body: format!(
                r#"{{"error":"{UPSTREAM}","error_description":"{PW} {REFRESH} {CODE}"}}"#
            ),
        };
        let mut out = Vec::new();
        let modes: Vec<(&str, TokenMode)> = vec![
            ("token 400 echo", echo(400)),
            ("token 401 echo", echo(401)),
            ("token 403 echo", echo(403)),
            ("token 500 echo", echo(500)),
            ("token 502 echo", echo(502)),
            (
                "token 200 not a token, echoing",
                TokenMode::Fixed {
                    status: 200,
                    body: format!("<html>{UPSTREAM} {PW}</html>"),
                },
            ),
            (
                "token 200 incomplete",
                TokenMode::Fixed {
                    status: 200,
                    body: format!(r#"{{"access_token":"{UPSTREAM}","refresh_token":""}}"#),
                },
            ),
        ];
        let login = format!(r#"{{"email":"qa@example.test","password":"{PW}"}}"#);
        let refresh = format!(r#"{{"refreshToken":"{REFRESH}"}}"#);
        let exchange = format!(
            r#"{{"code":"{CODE}","code_verifier":"{BEARER}","redirect_uri":"http://localhost/cb"}}"#
        );
        for (name, mode) in modes {
            app.stub.set_token_mode(mode);
            for (route, body) in [
                ("/api/auth/login", &login),
                ("/api/auth/refresh", &refresh),
                ("/api/auth/oidc-exchange", &exchange),
            ] {
                let r = app
                    .fetch(TestRequest::new("POST", route).json_body(body))
                    .await;
                out.push((format!("{name} {route}"), r.status.as_u16(), r.text()));
            }
        }
        // the token endpoint issues a token; userinfo is the failing side
        app.stub
            .set_token_mode(TokenMode::Issue(crate::oidc_stub::TokenSpec::user(
                "qa@example.test",
            )));
        for (name, mode) in [
            (
                "userinfo 500 echo",
                UserinfoMode::Fixed {
                    status: 500,
                    body: "{\"e\":\"QAB-UPSTREAM-BODY-SECRET-9e8d7c\"}",
                },
            ),
            (
                "userinfo not JSON",
                UserinfoMode::Fixed {
                    status: 200,
                    body: "QAB-UPSTREAM-BODY-SECRET-9e8d7c",
                },
            ),
            (
                "userinfo no email",
                UserinfoMode::Fixed {
                    status: 200,
                    body: "{\"sub\":\"s\"}",
                },
            ),
        ] {
            app.stub.set_userinfo_mode(mode);
            let r = app
                .fetch(TestRequest::new("POST", "/api/auth/login").json_body(&login))
                .await;
            out.push((format!("{name} login"), r.status.as_u16(), r.text()));
            let r = app
                .fetch(TestRequest::new("GET", "/api/auth/me").bearer(BEARER))
                .await;
            out.push((
                format!("{name} /me with a bearer token"),
                r.status.as_u16(),
                r.text(),
            ));
        }
        // the provider is gone
        app.stub.drop_connections();
        for route in [
            "/api/auth/login",
            "/api/auth/refresh",
            "/api/auth/oidc-exchange",
        ] {
            let body = match route {
                "/api/auth/login" => &login,
                "/api/auth/refresh" => &refresh,
                _ => &exchange,
            };
            let r = app
                .fetch(TestRequest::new("POST", route).json_body(body))
                .await;
            out.push((format!("gone {route}"), r.status.as_u16(), r.text()));
        }
        let r = app
            .fetch(TestRequest::new("GET", "/api/auth/me").bearer(BEARER))
            .await;
        out.push(("gone /me".to_string(), r.status.as_u16(), r.text()));
        out
    });
    let captured = lines.lock().unwrap().clone();
    assert!(
        captured.len() > 20,
        "the capture saw {} events: it is not seeing the router",
        captured.len()
    );
    assert!(outcomes.len() >= 30, "{} outcomes", outcomes.len());
    for (what, status, body) in &outcomes {
        assert!(
            (400..600).contains(status),
            "{what}: a failing provider must not give a success ({status}): {body}"
        );
        for secret in planted {
            assert!(
                !body.contains(secret),
                "{what}: the body holds a planted value: {body}"
            );
        }
    }
    let leaks: Vec<String> = captured
        .iter()
        .filter(|(target, line)| {
            planted
                .iter()
                .any(|s| line.contains(s) || target.contains(s))
        })
        .map(|(target, line)| format!("{target}: {line}"))
        .collect();
    assert!(
        leaks.is_empty(),
        "planted values reached the log:\n{}",
        leaks.join("\n")
    );
}

/// The REGISTRATION handler, end to end. It reads the process-wide `ALLOW_SELF_SERVE_REGISTRATION`, which a test must not set (the
/// tests run in one process, in parallel): so the test RE-EXECUTES THE TEST BINARY as a child process with the variable set (and a
/// marker variable that makes the child run the scenario instead of spawning again). The scenario drives `POST /api/auth/register`
/// through the real router over the OIDC stub: the admin token, the create-user call, the password reset (each recorded by the stub:
/// the payload has `emailVerified: false`), then the login, which stops at the database (`TestApp::unconnected`: the pool's 503); and
/// the failure rows of the two Keycloak calls (an admin token refused: 500 `0x00010002`; an existing address: 409 `0x00010006`).
#[test]
fn qa_the_registration_handler_is_driven_end_to_end_in_a_child_process_with_the_switch_set() {
    const MARKER: &str = "QA_O3B_REGISTER_CHILD";
    const NAME: &str = "qa_o3b_wiring_tests::qa_the_registration_handler_is_driven_end_to_end_in_a_child_process_with_the_switch_set";
    if std::env::var(MARKER).is_ok() {
        registration_scenario();
        return;
    }
    let exe = std::env::current_exe().expect("the test binary");
    let out = std::process::Command::new(exe)
        .args(["--exact", NAME, "--test-threads", "1", "--nocapture"])
        .env(MARKER, "1")
        .env("ALLOW_SELF_SERVE_REGISTRATION", "1")
        .output()
        .expect("run the child");
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "the child failed:\n{text}");
    assert!(
        text.contains("1 passed"),
        "the child did not run the scenario:\n{text}"
    );
}

fn registration_scenario() {
    use crate::http_harness::{TestApp, TestRequest};
    use crate::oidc_stub::{AdminMode, TokenMode, TokenSpec};

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let register = |email: &str| {
            TestRequest::new("POST", "/api/auth/register").json_body(&format!(
                r#"{{"email":"{email}","password":"a-long-enough-password","name":"Reg Istrant"}}"#
            ))
        };
        // the happy path up to the database
        let app = TestApp::unconnected().await;
        let email = "qa.register@example.test";
        app.stub
            .set_token_mode(TokenMode::Issue(TokenSpec::user(email)));
        let r = app.fetch(register(email)).await;
        let calls = app.stub.admin_calls();
        let kinds: Vec<(String, String)> = calls
            .iter()
            .map(|c| (c.method.clone(), c.path.clone()))
            .collect();
        assert_eq!(
            kinds.len(),
            3,
            "the admin token, the create-user call, the password reset: {kinds:?}"
        );
        assert_eq!(kinds[0].1, "/realms/master/protocol/openid-connect/token");
        assert_eq!(
            (kinds[1].0.as_str(), kinds[1].1.as_str()),
            ("POST", "/admin/realms/vezha-test/users")
        );
        assert!(
            kinds[2].0 == "PUT"
                && kinds[2].1.starts_with("/admin/realms/vezha-test/users/")
                && kinds[2].1.ends_with("/reset-password"),
            "{kinds:?}"
        );
        let create: serde_json::Value = serde_json::from_str(&calls[1].body).unwrap();
        assert_eq!(
            create["emailVerified"], false,
            "a registrant is never verified"
        );
        assert_eq!(create["username"], email);
        assert_eq!(create["firstName"], "Reg");
        assert_eq!(create["lastName"], "Istrant");
        let reset: serde_json::Value = serde_json::from_str(&calls[2].body).unwrap();
        assert_eq!(reset["type"], "password");
        assert_eq!(reset["temporary"], false);
        for c in &calls[1..] {
            assert_eq!(
                c.authorization.as_deref(),
                Some(&*format!("Bearer {}", crate::oidc_stub::ADMIN_ACCESS_TOKEN))
            );
        }
        assert_eq!(
            app.stub.token_hits(),
            1,
            "the login follows the registration"
        );
        assert_eq!(
            r.status.as_u16(),
            503,
            "the login stops at the database: {}",
            r.text()
        );
        // the admin token is refused
        let app = TestApp::unconnected().await;
        app.stub.set_admin_mode(AdminMode::TokenStatus(401));
        let r = app.fetch(register(email)).await;
        assert_eq!(r.status.as_u16(), 500);
        assert_eq!(r.json()["code"], "0x00010002", "{}", r.text());
        assert_eq!(
            app.stub.token_hits(),
            0,
            "no login after a failed registration"
        );
        // an address the realm already has
        let app = TestApp::unconnected().await;
        app.stub.set_admin_mode(AdminMode::UsersStatus(409));
        let r = app.fetch(register(email)).await;
        assert_eq!(r.status.as_u16(), 409, "{}", r.text());
        assert_eq!(r.json()["code"], "0x00010006");
        assert_eq!(app.stub.token_hits(), 0);
        // the validation before any call
        let app = TestApp::unconnected().await;
        let r = app
            .fetch(
                TestRequest::new("POST", "/api/auth/register")
                    .json_body(r#"{"email":"a@example.test","password":"short","name":"X"}"#),
            )
            .await;
        assert_eq!(r.status.as_u16(), 400);
        assert!(app.stub.admin_calls().is_empty());
    });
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
