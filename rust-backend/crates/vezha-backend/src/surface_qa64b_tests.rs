//! BERSERK run 2, stage 2 (group B), VEZHA-64 items (8), (9) and (10): the agent download from the
//! directory of the state, the production spellings that switch the Swagger UI off, and the router
//! of the auxiliary modes. Plain tier (no database).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use axum::http::StatusCode;

use crate::http_harness::{TestApp, TestRequest, next_client_ip};
use crate::{
    AGENT_BINARY_FILENAMES, AuxModeCheck, AuxModeState, PRODUCTION_KEYS, ServiceMode,
    aux_mode_profile, build_aux_router, production_by, should_expose_swagger_ui,
    swagger_exposed_by,
};

fn scratch_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vezha-64b-{label}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

// ---------------------------------------------------------------------------
// Item (8): /api/downloads/{file} serves from `state.agent_binary_dir`
// ---------------------------------------------------------------------------

async fn download(app: &TestApp, name: &str) -> crate::http_harness::HttpResponse {
    app.fetch(
        TestRequest::new("GET", &format!("/api/downloads/{name}")).client_ip(&next_client_ip()),
    )
    .await
}

#[tokio::test]
async fn the_download_route_serves_the_file_of_the_directory_the_state_holds() {
    let dir = scratch_dir("served");
    let name = AGENT_BINARY_FILENAMES[0];
    std::fs::write(dir.join(name), b"the raw agent").unwrap();
    let app = TestApp::builder().agent_binary_dir(&dir).build().await;

    let r = download(&app, name).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(&r.body[..], b"the raw agent");
    assert_eq!(r.header("content-length"), Some("13"));
    assert_eq!(r.header("content-type"), Some("application/octet-stream"));
    assert_eq!(
        r.header("content-disposition"),
        Some(format!("attachment; filename=\"{name}\"").as_str())
    );
    // unauthenticated by design: no token was sent, and the answer is the file
    // the self-extracting variant is preferred, under its `.sh` name
    std::fs::write(dir.join(format!("{name}.sfx")), b"sfx!").unwrap();
    let r = download(&app, name).await;
    assert_eq!(&r.body[..], b"sfx!");
    assert_eq!(
        r.header("content-disposition"),
        Some(format!("attachment; filename=\"{name}.sh\"").as_str())
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn two_states_with_two_directories_serve_two_different_files() {
    // the literal /app/downloads of the image is not what the route reads: each app serves ITS dir
    let (one, two) = (scratch_dir("one"), scratch_dir("two"));
    let name = AGENT_BINARY_FILENAMES[1];
    std::fs::write(one.join(name), b"from one").unwrap();
    std::fs::write(two.join(name), b"from two, longer").unwrap();
    let app_one = TestApp::builder().agent_binary_dir(&one).build().await;
    let app_two = TestApp::builder().agent_binary_dir(&two).build().await;
    assert_eq!(&download(&app_one, name).await.body[..], b"from one");
    assert_eq!(
        &download(&app_two, name).await.body[..],
        b"from two, longer"
    );
    std::fs::remove_dir_all(&one).unwrap();
    std::fs::remove_dir_all(&two).unwrap();
}

#[tokio::test]
async fn the_download_route_is_not_found_for_a_missing_file_a_directory_and_an_unknown_name() {
    let dir = scratch_dir("missing");
    std::fs::create_dir(dir.join(AGENT_BINARY_FILENAMES[3])).unwrap();
    // a file that exists, with a name that is not an agent binary: never served
    std::fs::write(dir.join("notes.txt"), b"private").unwrap();
    let app = TestApp::builder().agent_binary_dir(&dir).build().await;
    for (what, name) in [
        ("a known name, no file", AGENT_BINARY_FILENAMES[0]),
        ("a directory in the way", AGENT_BINARY_FILENAMES[3]),
        ("an existing file that is no agent binary", "notes.txt"),
        ("an unknown name", "evil.exe"),
        ("the name in another case", "VEZHA-AGENT-LINUX-MUSL-X86_64"),
    ] {
        let r = download(&app, name).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{what}: {}", r.text());
        assert!(r.body.is_empty(), "{what}: {}", r.text());
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Path traversal: only the four agent file names are served, whatever the spelling of a path
/// that climbs out of the directory. A secret sits next to the served directory and inside it
/// under a name that is not an agent binary.
#[tokio::test]
async fn path_traversal_spellings_never_leave_the_agent_directory() {
    let parent = scratch_dir("traversal");
    let dir = parent.join("downloads");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(parent.join("secret.txt"), b"TOP SECRET").unwrap();
    std::fs::write(dir.join("inside.txt"), b"TOP SECRET").unwrap();
    // an agent binary name that exists OUTSIDE the directory: reachable only by climbing
    let linux = AGENT_BINARY_FILENAMES[0];
    std::fs::write(parent.join(linux), b"TOP SECRET").unwrap();
    let app = TestApp::builder().agent_binary_dir(&dir).build().await;

    for name in [
        "..%2Fsecret.txt",
        "%2e%2e%2fsecret.txt",
        "..%2f..%2fsecret.txt",
        "..%5Csecret.txt",
        "inside.txt",
        &format!("..%2F{linux}"),
        &format!("%2e%2e%2f{linux}"),
        &format!("{linux}%2F..%2F..%2F{linux}"),
        &format!("{linux}%00"),
        &format!("{linux}%2F"),
        &format!("{linux}.sfx"),
        &format!("%2F{linux}"),
        "..",
        ".",
    ] {
        let r = download(&app, name).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{name}: {}", r.text());
        assert!(!r.text().contains("TOP SECRET"), "{name}: leaked");
    }
    // raw (unencoded) climbs are not this route at all
    for path in [
        format!("/api/downloads/../{linux}"),
        format!("/api/downloads/x/../{linux}"),
        "/api/downloads/".to_string(),
        "/api/downloads".to_string(),
    ] {
        let r = app
            .fetch(TestRequest::new("GET", &path).client_ip(&next_client_ip()))
            .await;
        assert!(!r.text().contains("TOP SECRET"), "{path}: leaked");
    }
    std::fs::remove_dir_all(&parent).unwrap();
}

#[tokio::test]
async fn the_function_refuses_names_with_separators_before_it_touches_the_disk() {
    let dir = scratch_dir("function");
    let linux = AGENT_BINARY_FILENAMES[0];
    std::fs::write(dir.join(linux), b"x").unwrap();
    for name in [
        "../x",
        "..\\x",
        "a/b",
        "/etc/passwd",
        "C:\\Windows\\win.ini",
        "nul\0byte",
        &format!("{linux}/"),
        &format!("{linux}\0"),
        &format!(" {linux}"),
        &format!("{linux} "),
    ] {
        let r = crate::agent_download_response(&dir, name).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{name:?}");
    }
    assert_eq!(
        crate::agent_download_response(&dir, linux).await.status(),
        StatusCode::OK
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_default_directory_of_the_configuration_is_the_one_of_the_image() {
    let config =
        crate::AppConfig::from_lookup(&lookup_of(MIN_OIDC)).expect("the minimal environment");
    assert_eq!(config.agent_binary_dir, PathBuf::from("/app/downloads"));
}

// ---------------------------------------------------------------------------
// Item (9): the spellings of the production flag and the Swagger UI
// ---------------------------------------------------------------------------

const MIN_OIDC: &[(&str, &str)] = &[
    ("OIDC_ISSUER_URL", "http://idp.test/realms/vz/"),
    ("OIDC_CLIENT_ID", "vezha"),
    ("KEYCLOAK_ADMIN", "admin"),
];

fn lookup_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
    let map: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    move |key| map.get(key).cloned()
}

#[test]
fn the_four_spellings_are_the_real_key_and_the_legacy_typo_in_both_cases() {
    let mut keys = PRODUCTION_KEYS.to_vec();
    keys.sort();
    assert_eq!(
        keys,
        ["PRODUCTION", "PRODUNCTION", "production", "produnction"]
    );
}

#[test]
fn the_swagger_ui_is_exposed_when_nothing_says_production() {
    assert!(swagger_exposed_by(&lookup_of(&[])));
    // a key that is set but says no, or says nothing
    for value in ["false", "0", "no", "off", "", "  ", "maybe", "truee", "2"] {
        for key in PRODUCTION_KEYS {
            assert!(
                swagger_exposed_by(&lookup_of(&[(key, value)])),
                "{key}={value:?} is not production"
            );
        }
    }
    // an unrelated key never counts
    assert!(swagger_exposed_by(&lookup_of(&[
        ("PRODUCTION_MODE", "true"),
        ("PROD", "1")
    ])));
}

#[test]
fn every_spelling_with_every_true_value_switches_the_swagger_ui_off() {
    for key in PRODUCTION_KEYS {
        for value in [
            "true", "TRUE", "True", " true ", "1", "yes", "YES", "on", "On", "\ttrue\n",
        ] {
            assert!(
                !swagger_exposed_by(&lookup_of(&[(key, value)])),
                "{key}={value:?} is production"
            );
            assert!(
                production_by(&lookup_of(&[(key, value)])),
                "{key}={value:?}"
            );
        }
    }
}

/// The defect this stage fixed: the first present spelling used to win, so a false one listed
/// before a true one hid it and the UI stayed on in production. ANY true spelling is production.
#[test]
fn a_false_spelling_never_shadows_a_true_one_whatever_the_order() {
    let falses = ["false", "0", "no", "off", "maybe"];
    for (i, true_key) in PRODUCTION_KEYS.iter().enumerate() {
        for (j, false_key) in PRODUCTION_KEYS.iter().enumerate() {
            if i == j {
                continue;
            }
            for falsy in falses {
                let lookup = lookup_of(&[(false_key, falsy), (true_key, "true")]);
                assert!(
                    !swagger_exposed_by(&lookup),
                    "{false_key}={falsy} next to {true_key}=true"
                );
            }
        }
    }
    // the exact pair that docker-compose can produce: the typo key set false, PRODUCTION true
    assert!(!swagger_exposed_by(&lookup_of(&[
        ("produnction", "false"),
        ("PRODUCTION", "true")
    ])));
    // and all four at once, three of them false
    assert!(!swagger_exposed_by(&lookup_of(&[
        ("produnction", "0"),
        ("production", "no"),
        ("PRODUNCTION", "off"),
        ("PRODUCTION", "yes"),
    ])));
}

#[test]
fn the_swagger_ui_and_the_application_config_agree_on_what_production_is() {
    // `AppConfig` turns the dev upgrade-url flag off in production; it must be off exactly when
    // the Swagger UI is switched off, for every combination of two spellings and a few values
    let values = ["", "true", "false", "1", "no", "TRUE"];
    for a in PRODUCTION_KEYS {
        for b in PRODUCTION_KEYS {
            for va in values {
                for vb in values {
                    let mut pairs = MIN_OIDC.to_vec();
                    pairs.extend([
                        ("INSECURE_DEV_UPGRADE_URL_FROM_HEADERS", "1"),
                        (*a, va),
                        (*b, vb),
                    ]);
                    let lookup = lookup_of(&pairs);
                    let config = crate::AppConfig::from_lookup(&lookup).expect("config");
                    assert_eq!(
                        config.dev_upgrade_url_from_headers,
                        swagger_exposed_by(&lookup),
                        "{a}={va:?} {b}={vb:?}"
                    );
                }
            }
        }
    }
}

/// `should_expose_swagger_ui` reads the PROCESS environment, which a parallel test must not
/// change: the child run is this test binary again, started with the environment under test.
#[test]
fn the_process_environment_decides_the_swagger_ui() {
    // the cases: (variables set, whether the UI is exposed)
    let cases: [(&[(&str, &str)], bool); 7] = [
        (&[], true),
        (&[("PRODUCTION", "true")], false),
        (&[("PRODUCTION", "false")], true),
        (&[("production", "1")], false),
        (&[("produnction", "yes")], false),
        (&[("PRODUNCTION", "ON")], false),
        (&[("produnction", "false"), ("PRODUCTION", "true")], false),
    ];
    let exe = std::env::current_exe().unwrap();
    for (vars, exposed) in cases {
        let mut command = std::process::Command::new(&exe);
        command
            .args([
                "--exact",
                "surface_qa64b_tests::child_reads_the_process_environment",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("QA64B_CHILD", if exposed { "exposed" } else { "hidden" });
        for key in PRODUCTION_KEYS {
            command.env_remove(key);
        }
        for (key, value) in vars {
            command.env(key, value);
        }
        let output = command.output().expect("start the child test run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("QA64B-CHILD-CHECKED"),
            "{vars:?} (expected exposed={exposed}): {} {stdout} {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// The child half of the test above: does nothing unless started by it.
#[test]
fn child_reads_the_process_environment() {
    let Ok(expected) = std::env::var("QA64B_CHILD") else {
        return;
    };
    assert_eq!(should_expose_swagger_ui(), expected == "exposed");
    println!("QA64B-CHILD-CHECKED");
}

// ---------------------------------------------------------------------------
// Item (10): the aux router under every real mode
// ---------------------------------------------------------------------------

const AUX_MODES: [(ServiceMode, &str, &str); 6] = [
    (
        ServiceMode::Enrollment,
        "enrollment",
        "OTP enrollment and reconnect gateway",
    ),
    (
        ServiceMode::Ingress,
        "ingress",
        "Agent ingress and telemetry forwarder",
    ),
    (
        ServiceMode::LiveView,
        "live-view",
        "Live-view stream aggregator",
    ),
    (
        ServiceMode::AlertEvaluator,
        "alert-evaluator",
        "Alert evaluation worker",
    ),
    (
        ServiceMode::Notifications,
        "notifications",
        "Notification dispatch worker",
    ),
    (
        ServiceMode::AuditExport,
        "audit-export",
        "Audit export worker",
    ),
];

/// The state a mode starts with, minus the checks that need its environment and databases
/// (`build_aux_mode_state` adds one entry per required variable and database).
fn state_of(mode: ServiceMode) -> Arc<AuxModeState> {
    let profile = aux_mode_profile(mode).expect("an auxiliary mode has a profile");
    Arc::new(AuxModeState {
        mode: mode.as_env_value(),
        description: profile.description,
        startup_checks: Vec::new(),
    })
}

#[tokio::test]
async fn each_of_the_six_modes_serves_its_own_name_and_description_on_the_root() {
    for (mode, name, description) in AUX_MODES {
        let state = state_of(mode);
        let app = build_aux_router(state);
        let response = tower::ServiceExt::oneshot(
            app,
            axum::http::Request::builder()
                .uri("/")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{name}");
        assert_eq!(
            response
                .headers()
                .get("content-type")
                .map(|v| v.to_str().unwrap()),
            Some("application/json")
        );
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let info: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            info,
            serde_json::json!({"mode": name, "description": description, "startupChecks": []}),
            "{name}"
        );
    }
}

#[test]
fn the_other_two_modes_are_not_auxiliary_modes() {
    for mode in [ServiceMode::BusinessApi, ServiceMode::DbMigrator] {
        let error = aux_mode_profile(mode).err().expect("no aux profile");
        assert!(
            error.to_string().contains("unsupported auxiliary mode"),
            "{error}"
        );
    }
}

async fn aux_send(
    app: axum::Router,
    method: &str,
    path: &str,
) -> (StatusCode, Option<String>, Option<String>, Vec<u8>) {
    let response = tower::ServiceExt::oneshot(
        app,
        axum::http::Request::builder()
            .method(method)
            .uri(path)
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    let status = response.status();
    let content_type = response
        .headers()
        .get("content-type")
        .map(|v| v.to_str().unwrap().to_string());
    let allow = response
        .headers()
        .get("allow")
        .map(|v| v.to_str().unwrap().to_string());
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, content_type, allow, body.to_vec())
}

#[tokio::test]
async fn the_aux_router_answers_head_with_the_get_status_and_no_body() {
    let state = Arc::new(AuxModeState {
        mode: "ingress",
        description: "d",
        startup_checks: vec![AuxModeCheck {
            name: "n".into(),
            status: "s".into(),
        }],
    });
    for path in ["/healthz", "/api/health", "/readyz", "/metrics", "/"] {
        let (status, _, _, body) = aux_send(build_aux_router(state.clone()), "HEAD", path).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert!(body.is_empty(), "{path}");
    }
    // the content types of the plain answers
    let (_, content_type, _, body) =
        aux_send(build_aux_router(state.clone()), "GET", "/readyz").await;
    assert_eq!(content_type.as_deref(), Some("text/plain; charset=utf-8"));
    assert_eq!(body, b"ready");
    // no state-changing method is routed anywhere
    for method in ["POST", "PUT", "DELETE", "PATCH"] {
        for path in ["/healthz", "/readyz", "/metrics", "/", "/api/health"] {
            let (status, _, allow, _) =
                aux_send(build_aux_router(state.clone()), method, path).await;
            assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{method} {path}");
            assert_eq!(allow.as_deref(), Some("GET,HEAD"), "{method} {path}");
        }
    }
}

#[tokio::test]
async fn the_aux_router_serves_over_a_real_socket_without_any_credential() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = build_aux_router(state_of(ServiceMode::Notifications));
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    for (path, body) in [
        ("/healthz", "ok"),
        ("/api/health", "ok"),
        ("/readyz", "ready"),
        ("/metrics", ""),
    ] {
        let r = client
            .get(format!("http://{address}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 200, "{path}");
        assert_eq!(r.text().await.unwrap(), body, "{path}");
    }
    let info: serde_json::Value = client
        .get(format!("http://{address}/"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info["mode"], "notifications");
    // nothing of the business API is here: no route, no SPA fallback, no Swagger, no downloads
    for path in [
        "/api/auth/login",
        "/api/clusters",
        "/swagger",
        "/api/downloads/x",
        "/index.html",
    ] {
        let r = client
            .get(format!("http://{address}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 404, "{path}");
    }
    server.abort();
}
