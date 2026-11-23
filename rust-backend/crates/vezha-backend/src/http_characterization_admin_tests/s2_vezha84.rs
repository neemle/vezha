//! BERSERK RUN 1, stage 2 (VEZHA-84): the tests the run owed for "the platform-admin role is driven
//! in Keycloak".
//!
//! Owed (debt comment of the ticket): the six role-call error codes `0x00010030..35` (only 31 and
//! 35 had a snapshot), the grant / remove requests themselves, the service-account grant of the
//! admin token (the stub only serves the password grant), an in-memory success, the role lock.
//! The role calls are driven against a purpose-built one-shot HTTP server (the stub of the
//! identity provider cannot answer a malformed body or drop a connection at a chosen call), the
//! rest through the router. Every test fails when the behaviour it names is removed (planted
//! failures in TESTING.md "BERSERK stage 2 (VEZHA-84)").

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::s2_vezha88::{memory_call, memory_user};
use crate::http_harness::TestApp;
use crate::oidc_stub::{AdminHoldPoint, AdminMode};
use crate::{OidcConfig, get_keycloak_admin_token, keycloak_set_platform_admin_role};

/// One request the one-shot server saw: `(METHOD path, authorization, body)`.
type Seen = (String, Option<String>, String);

/// The scripted answers of `one_shot`: (status, body), or `None` for no answer.
type Script = Vec<Option<(u16, &'static str)>>;

/// A server that answers the scripted responses in order, one connection each (`None`: the
/// connection is accepted and closed without an answer), then stops listening.
async fn one_shot(script: Script) -> (String, Arc<Mutex<Vec<Seen>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen: Arc<Mutex<Vec<Seen>>> = Default::default();
    let record = seen.clone();
    tokio::spawn(async move {
        for step in script {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut data = Vec::new();
            let mut chunk = [0u8; 4096];
            let (head, mut body) = loop {
                let n = stream.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    break (String::from_utf8_lossy(&data).to_string(), Vec::new());
                }
                data.extend_from_slice(&chunk[..n]);
                if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                    break (
                        String::from_utf8_lossy(&data[..at]).to_string(),
                        data[at + 4..].to_vec(),
                    );
                }
            };
            let length = head
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                })
                .unwrap_or(0);
            while body.len() < length {
                let n = stream.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..n]);
            }
            let request_line = head.lines().next().unwrap_or_default();
            let mut parts = request_line.split(' ');
            let line = format!(
                "{} {}",
                parts.next().unwrap_or_default(),
                parts.next().unwrap_or_default()
            );
            let authorization = head.lines().find_map(|l| {
                let lower = l.to_ascii_lowercase();
                lower
                    .starts_with("authorization:")
                    .then(|| l["authorization:".len()..].trim().to_string())
            });
            record.lock().unwrap().push((
                line,
                authorization,
                String::from_utf8_lossy(&body).to_string(),
            ));
            if let Some((status, text)) = step {
                let response = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}",
                    text.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            }
            let _ = stream.shutdown().await;
        }
    });
    (base, seen)
}

async fn config_for(base: &str) -> OidcConfig {
    let app = TestApp::in_memory().await;
    let mut config = OidcConfig::clone(&app.state.oidc);
    config.admin_base_url = base.to_string();
    config
}

#[tokio::test]
async fn every_failure_of_the_role_calls_has_its_own_code_and_text() {
    // (the failures are logged: with the capture on, the log arguments are evaluated too)
    crate::enrolment_otp_tests::capture_warnings();
    // VEZHA-84: 0x00010030..35, by what failed: the lookup's transport (30), its status (31), its
    // body (32 not JSON, 33 no id), the mapping's transport (34) and status (35). Always a 500;
    // the text names the identity provider, never the cause.
    let unavailable = "identity provider unavailable";
    let failed = "failed to update user in identity provider";
    let role = r#"{"id":"role-1","name":"platform-admin"}"#;
    let cases: Vec<(&str, Script, u64, &str)> = vec![
        ("lookup: no answer", vec![None], 0x0001_0030, unavailable),
        ("lookup: 404", vec![Some((404, "{}"))], 0x0001_0031, failed),
        (
            "lookup: 500",
            vec![Some((500, "boom"))],
            0x0001_0031,
            failed,
        ),
        (
            "lookup: not JSON",
            vec![Some((200, "<html>"))],
            0x0001_0032,
            unavailable,
        ),
        (
            "lookup: no id",
            vec![Some((200, r#"{"name":"platform-admin"}"#))],
            0x0001_0033,
            failed,
        ),
        (
            "lookup: id is not a string",
            vec![Some((200, r#"{"id":7}"#))],
            0x0001_0033,
            failed,
        ),
        (
            "mapping: no answer",
            vec![Some((200, role)), None],
            0x0001_0034,
            unavailable,
        ),
        (
            "mapping: 500",
            vec![Some((200, role)), Some((500, "boom"))],
            0x0001_0035,
            failed,
        ),
        (
            "mapping: 404",
            vec![Some((200, role)), Some((404, "{}"))],
            0x0001_0035,
            failed,
        ),
    ];
    for grant in [true, false] {
        for (what, script, code, text) in &cases {
            let (base, _seen) = one_shot(script.clone()).await;
            let config = config_for(&base).await;
            let err = keycloak_set_platform_admin_role(&config, "tok", "user-1", grant)
                .await
                .expect_err(what);
            assert_eq!(
                (err.status, err.code, err.message.as_str()),
                (StatusCode::INTERNAL_SERVER_ERROR, *code, *text),
                "{what} (grant {grant})"
            );
        }
    }
    // the failures are logged by what failed, and a response body (here "boom") is never in the log
    let log = crate::enrolment_otp_tests::capture_warnings().text();
    for line in [
        "failed to read the platform-admin role in Keycloak",
        "Keycloak platform-admin role lookup failed",
        "failed to parse the Keycloak platform-admin role",
        "Keycloak platform-admin role has no id",
        "failed to change the platform-admin role in Keycloak",
        "Keycloak platform-admin role mapping failed",
    ] {
        assert!(log.contains(line), "{line} is not in the log");
    }
    assert!(!log.contains("boom"), "a response body reached the log");
}

#[tokio::test]
async fn the_role_is_granted_with_a_post_and_removed_with_a_delete_of_the_looked_up_mapping() {
    // VEZHA-84: two calls, both with the admin bearer; the second carries the role representation
    // (id from the lookup, the fixed name) and is a POST to grant, a DELETE to remove.
    let role = r#"{"id":"role-1","name":"platform-admin"}"#;
    for (grant, verb) in [(true, "POST"), (false, "DELETE")] {
        let (base, seen) = one_shot(vec![Some((200, role)), Some((204, ""))]).await;
        let config = config_for(&base).await;
        keycloak_set_platform_admin_role(&config, "admin-tok", "user-1", grant)
            .await
            .expect("both calls succeed");
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert_eq!(
            seen[0].0,
            format!("GET /admin/realms/{}/roles/platform-admin", config.realm)
        );
        assert_eq!(
            seen[1].0,
            format!(
                "{verb} /admin/realms/{}/users/user-1/role-mappings/realm",
                config.realm
            )
        );
        for call in &seen {
            assert_eq!(call.1.as_deref(), Some("Bearer admin-tok"), "{call:?}");
        }
        let body: serde_json::Value = serde_json::from_str(&seen[1].2).unwrap();
        assert_eq!(
            body,
            serde_json::json!([{"id": "role-1", "name": "platform-admin"}])
        );
    }
}

#[tokio::test]
async fn the_admin_token_uses_the_service_account_grant_when_one_is_configured() {
    // VEZHA-84 debt: "the real service-account grant path of the admin token untested". The
    // client-credentials grant goes to the realm's token endpoint; without service credentials
    // the admin user's password grant goes to the master realm.
    let token = r#"{"access_token":"granted-token","expires_in":60}"#;
    let (base, seen) = one_shot(vec![Some((200, token))]).await;
    let mut config = config_for(&base).await;
    config.service_client_id = Some("vezha-service".to_string());
    config.service_client_secret = Some("service-secret".to_string());
    let got = get_keycloak_admin_token(&config).await.expect("a token");
    assert_eq!(got, "granted-token");
    {
        let seen = seen.lock().unwrap();
        assert_eq!(
            seen[0].0,
            format!(
                "POST /realms/{}/protocol/openid-connect/token",
                config.realm
            )
        );
        for part in [
            "grant_type=client_credentials",
            "client_id=vezha-service",
            "client_secret=service-secret",
        ] {
            assert!(seen[0].2.contains(part), "{part} in {}", seen[0].2);
        }
        assert!(!seen[0].2.contains("password"), "{}", seen[0].2);
    }
    let (base, seen) = one_shot(vec![Some((200, token))]).await;
    let mut config = config_for(&base).await;
    config.service_client_id = None;
    config.service_client_secret = None;
    get_keycloak_admin_token(&config).await.expect("a token");
    let seen = seen.lock().unwrap();
    assert_eq!(
        seen[0].0,
        "POST /realms/master/protocol/openid-connect/token"
    );
    assert!(seen[0].2.contains("grant_type=password"), "{}", seen[0].2);
    assert!(seen[0].2.contains("client_id=admin-cli"), "{}", seen[0].2);
}

#[tokio::test]
async fn in_memory_the_role_is_changed_in_keycloak_first_and_a_failure_stores_nothing() {
    // VEZHA-84, the in-memory path (no business database): promote, demote, a Keycloak failure,
    // an unknown user. The flag moves in the store only after Keycloak accepted.
    let app = TestApp::in_memory().await;
    let (root, _) = memory_user(&app, "root@vezha.test", true).await;
    let (_, user) = memory_user(&app, "someone@vezha.test", false).await;
    let route = format!("/api/platform-admin/users/{user}/role");
    let calls = |app: &TestApp| -> Vec<String> {
        app.stub
            .admin_calls()
            .iter()
            .map(|c| format!("{} {}", c.method, c.path))
            .collect()
    };
    let flag = |app: &TestApp| {
        let state = app.state.clone();
        async move { state.store.read().await.users[&user].is_admin }
    };

    // a failing role call: 500, flag untouched
    app.stub.set_admin_mode(AdminMode::RoleMappingStatus(500));
    app.stub.clear_admin_calls();
    let failed = memory_call(
        &app,
        &root,
        "PUT",
        &route,
        Some(r#"{"isPlatformAdmin":true}"#),
    )
    .await;
    assert_eq!(
        failed.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        failed.text()
    );
    assert_eq!(failed.json()["code"], "0x00010035");
    assert!(!flag(&app).await, "nothing stored after a Keycloak failure");

    // promote
    app.stub.set_admin_mode(AdminMode::Ok);
    app.stub.clear_admin_calls();
    let promoted = memory_call(
        &app,
        &root,
        "PUT",
        &route,
        Some(r#"{"isPlatformAdmin":true}"#),
    )
    .await;
    assert_eq!(promoted.status, StatusCode::OK, "{}", promoted.text());
    assert_eq!(promoted.json()["isPlatformAdmin"], true);
    assert!(flag(&app).await);
    let made = calls(&app);
    assert_eq!(made.len(), 3, "{made:?}");
    assert!(
        made[0].starts_with("POST ") && made[0].contains("/token"),
        "{made:?}"
    );
    assert!(
        made[1].starts_with("GET ") && made[1].ends_with("/roles/platform-admin"),
        "{made:?}"
    );
    assert!(
        made[2].starts_with("POST ")
            && made[2].ends_with(&format!("/users/{user}/role-mappings/realm")),
        "{made:?}"
    );

    // the user is a peer admin now: the role route refuses it (VEZHA-88), so the removal is
    // proved on a second plain user
    let (_, other) = memory_user(&app, "other@vezha.test", false).await;
    app.stub.clear_admin_calls();
    let kept = memory_call(
        &app,
        &root,
        "PUT",
        &format!("/api/platform-admin/users/{other}/role"),
        Some(r#"{"isPlatformAdmin":false}"#),
    )
    .await;
    assert_eq!(kept.status, StatusCode::OK, "{}", kept.text());
    let made = calls(&app);
    assert!(made[2].starts_with("DELETE "), "{made:?}");

    // an unknown user: 404 before any Keycloak call
    app.stub.clear_admin_calls();
    let unknown = memory_call(
        &app,
        &root,
        "PUT",
        &format!("/api/platform-admin/users/{}/role", uuid::Uuid::new_v4()),
        Some(r#"{"isPlatformAdmin":true}"#),
    )
    .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND, "{}", unknown.text());
    assert_eq!(unknown.json()["code"], "0x0008001F");
    assert!(calls(&app).is_empty(), "{:?}", calls(&app));
}

#[tokio::test]
async fn role_changes_are_serialised_one_after_the_other() {
    // VEZHA-84: `ROLE_CHANGE_LOCK`. While the first change is parked in its Keycloak token call,
    // a second change on ANOTHER user makes no Keycloak call at all; after the release both
    // complete, one after the other.
    let app = TestApp::in_memory().await;
    let (root, _) = memory_user(&app, "root@vezha.test", true).await;
    let (_, first) = memory_user(&app, "first@vezha.test", false).await;
    let (_, second) = memory_user(&app, "second@vezha.test", false).await;
    app.stub.clear_admin_calls();
    let hold = app.stub.hold_admin_call(AdminHoldPoint::Token);
    let first_route = format!("/api/platform-admin/users/{first}/role");
    let second_route = format!("/api/platform-admin/users/{second}/role");
    let one = memory_call(
        &app,
        &root,
        "PUT",
        &first_route,
        Some(r#"{"isPlatformAdmin":true}"#),
    );
    let two = async {
        hold.reached().await;
        let other = memory_call(
            &app,
            &root,
            "PUT",
            &second_route,
            Some(r#"{"isPlatformAdmin":true}"#),
        );
        tokio::pin!(other);
        // the second change waits for the lock: it neither finishes nor reaches Keycloak
        let early = tokio::time::timeout(std::time::Duration::from_millis(400), &mut other).await;
        assert!(
            early.is_err(),
            "the second role change ran while the first was in flight"
        );
        assert_eq!(
            app.stub.admin_calls().len(),
            1,
            "only the parked token call of the first change: {:?}",
            app.stub.admin_calls()
        );
        hold.release();
        other.await
    };
    let (one, two) = tokio::join!(one, two);
    assert_eq!(one.status, StatusCode::OK, "{}", one.text());
    assert_eq!(two.status, StatusCode::OK, "{}", two.text());
    assert_eq!(
        app.stub.admin_calls().len(),
        6,
        "{:?}",
        app.stub.admin_calls()
    );
}

#[tokio::test]
async fn a_request_dropped_after_the_keycloak_call_started_still_stores_the_role() {
    // BERSERK fix batch 2 (VEZHA-84): the Keycloak call and the store are two steps with the
    // identity provider ahead after the first. A client that disconnects in between drops the
    // request future (axum drops the handler future of a closed connection); the change now
    // runs as a spawned task, so it still reaches Keycloak's role mapping and the store, and
    // the lock is released. Here the request is dropped while its Keycloak token call is parked.
    let app = TestApp::in_memory().await;
    let (root, _) = memory_user(&app, "root@vezha.test", true).await;
    let (_, target) = memory_user(&app, "target@vezha.test", false).await;
    app.stub.clear_admin_calls();
    let hold = app.stub.hold_admin_call(AdminHoldPoint::Token);
    let route = format!("/api/platform-admin/users/{target}/role");
    let mut request = Some(Box::pin(memory_call(
        &app,
        &root,
        "PUT",
        &route,
        Some(r#"{"isPlatformAdmin":true}"#),
    )));
    tokio::select! {
        _ = request.as_mut().unwrap() => panic!("the request finished while Keycloak was parked"),
        () = hold.reached() => {}
    }
    // the client goes away
    drop(request.take());
    hold.release();

    let stored = async {
        loop {
            if app.state.store.read().await.users[&target].is_admin {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), stored)
        .await
        .expect(
            "the role was granted in Keycloak but never stored: the work died with the request",
        );
    let made: Vec<String> = app
        .stub
        .admin_calls()
        .iter()
        .map(|c| format!("{} {}", c.method, c.path))
        .collect();
    assert!(
        made.iter()
            .any(|c| c.starts_with("POST ") && c.contains("role-mappings")),
        "{made:?}"
    );
    // the role lock was let go: the next change is served
    let (_, other) = memory_user(&app, "other@vezha.test", false).await;
    let next = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        memory_call(
            &app,
            &root,
            "PUT",
            &format!("/api/platform-admin/users/{other}/role"),
            Some(r#"{"isPlatformAdmin":true}"#),
        ),
    )
    .await
    .expect("the role lock was never released");
    assert_eq!(next.status, StatusCode::OK, "{}", next.text());
}
