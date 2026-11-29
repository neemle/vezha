//! The WIRE of `KeycloakIdentity`, one exchange at a time, against a hand-written HTTP server that records what it received: the
//! method, the path, the headers and the body of every request (the golden tests: each one is what the backend's reference function
//! sends today), and how every answer the server can give is read (the statuses that count as a result, the (step, kind) the backend
//! maps to its `ApiError` codes, the body shapes). Nothing here needs a Keycloak; `real_keycloak.rs` checks the same exchanges on one.

mod common;

use common::{
    ADMIN_PASSWORD, ADMIN_USER, CLIENT_ID, CLIENT_SECRET, Reply, SERVICE_ID, SERVICE_SECRET,
    Server, identity, identity_with, settings,
};
use serde_json::{Value, json};
use vezha_application::{
    AdminToken, IdentityAccount, IdentityAdmin, IdentityError, IdentityErrorKind, IdentityStep,
    IdentityUserId, NewIdentityUser, TokenGrant, TokenVerifier,
};

const BEARER: &str = "admin-token-xyz";

fn admin() -> AdminToken {
    AdminToken {
        token: BEARER.to_string(),
        expires_in: Some(20),
    }
}

fn uid(id: &str) -> IdentityUserId {
    IdentityUserId(id.to_string())
}

fn user(email: &str, name: &str) -> NewIdentityUser {
    NewIdentityUser {
        email: email.to_string(),
        password: "pw-Secret-1".to_string(),
        name: name.to_string(),
    }
}

async fn once(reply: Reply) -> (Server, vezha_adapter_keycloak::KeycloakIdentity) {
    let server = Server::start(move |_| reply.clone()).await;
    let idp = identity(&server);
    (server, idp)
}

fn kind(err: IdentityError) -> (IdentityStep, IdentityErrorKind) {
    (err.step, err.kind)
}

const USERS: &str = "/admin/realms/vezha/users";

// ------------------------------------------------------------------------------------------------------------- the admin token

#[tokio::test]
async fn the_service_account_token_request_is_the_client_credentials_form() {
    let (server, idp) = once(Reply::ok_json(
        &json!({"access_token": "t", "expires_in": 20}),
    ))
    .await;
    idp.admin_token().await.unwrap();
    let req = server.only();
    assert_eq!(req.method, "POST");
    assert_eq!(req.path(), "/realms/vezha/protocol/openid-connect/token");
    assert_eq!(
        req.header("content-type"),
        Some("application/x-www-form-urlencoded")
    );
    assert_eq!(
        req.header("authorization"),
        None,
        "a token request carries no bearer"
    );
    assert_eq!(
        req.form(),
        vec![
            ("grant_type".into(), "client_credentials".into()),
            ("client_id".into(), SERVICE_ID.into()),
            ("client_secret".into(), SERVICE_SECRET.into()),
        ]
    );
    assert_eq!(
        req.body_text(),
        format!(
            "grant_type=client_credentials&client_id={SERVICE_ID}&client_secret={SERVICE_SECRET}"
        )
    );
}

#[tokio::test]
async fn the_admin_user_token_request_is_the_admin_cli_password_grant_in_the_master_realm() {
    let server = Server::start(|_| Reply::ok_json(&json!({"access_token": "t"}))).await;
    let mut s = settings(&server);
    s.service_client_id = None;
    s.service_client_secret = None;
    s.admin_username = ADMIN_USER.to_string();
    s.admin_password = ADMIN_PASSWORD.to_string();
    identity_with(s).admin_token().await.unwrap();
    let req = server.only();
    assert_eq!(req.method, "POST");
    assert_eq!(req.path(), "/realms/master/protocol/openid-connect/token");
    assert_eq!(
        req.body_text(),
        format!(
            "grant_type=password&client_id=admin-cli&username={ADMIN_USER}&password={ADMIN_PASSWORD}"
        )
    );
}

#[tokio::test]
async fn an_incomplete_service_account_falls_back_to_the_admin_user() {
    let server = Server::start(|_| Reply::ok_json(&json!({"access_token": "t"}))).await;
    let mut s = settings(&server);
    s.service_client_secret = None;
    s.admin_username = ADMIN_USER.to_string();
    s.admin_password = ADMIN_PASSWORD.to_string();
    identity_with(s).admin_token().await.unwrap();
    assert_eq!(
        server.only().path(),
        "/realms/master/protocol/openid-connect/token"
    );
}

#[tokio::test]
async fn form_values_are_percent_encoded_on_the_wire() {
    let server = Server::start(|_| Reply::ok_json(&json!({"access_token": "t"}))).await;
    let mut s = settings(&server);
    s.service_client_secret = Some("s&c=r+et %".to_string());
    identity_with(s).admin_token().await.unwrap();
    let req = server.only();
    assert!(
        req.body_text().contains("client_secret=s%26c%3Dr%2Bet+%25"),
        "{}",
        req.body_text()
    );
    assert_eq!(req.form_map()["client_secret"], "s&c=r+et %");
}

#[tokio::test]
async fn the_admin_token_and_its_lifetime_are_read_from_the_answer() {
    let (_, idp) = once(Reply::ok_json(&json!({"access_token": "the-token", "expires_in": 60, "token_type": "Bearer", "extra": [1]}))).await;
    let token = idp.admin_token().await.unwrap();
    assert_eq!(token.token, "the-token");
    assert_eq!(token.expires_in, Some(60));
}

#[tokio::test]
async fn an_unreadable_lifetime_is_none_not_an_error() {
    for (body, expected) in [
        (json!({"access_token": "t"}), None),
        (json!({"access_token": "t", "expires_in": null}), None),
        (json!({"access_token": "t", "expires_in": -5}), None),
        (json!({"access_token": "t", "expires_in": 1.5}), None),
        (json!({"access_token": "t", "expires_in": "60"}), None),
        (json!({"access_token": "t", "expires_in": 0}), Some(0)),
        (
            json!({"access_token": "t", "expires_in": 18446744073709551615u64}),
            Some(u64::MAX),
        ),
    ] {
        let (_, idp) = once(Reply::ok_json(&body)).await;
        assert_eq!(
            idp.admin_token().await.unwrap().expires_in,
            expected,
            "{body}"
        );
    }
}

#[tokio::test]
async fn an_answer_without_an_access_token_string_is_a_missing_field() {
    for body in [
        json!({}),
        json!({"access_token": 7}),
        json!({"access_token": null}),
        json!({"access_token": ["t"]}),
        json!([{"access_token": "t"}]),
        json!("access_token"),
        json!(null),
    ] {
        let (_, idp) = once(Reply::ok_json(&body)).await;
        let err = idp.admin_token().await.unwrap_err();
        assert_eq!(
            kind(err),
            (IdentityStep::AdminToken, IdentityErrorKind::MissingField),
            "{body}"
        );
    }
}

#[tokio::test]
async fn an_answer_that_is_not_json_is_unparsable() {
    for body in [
        "",
        "not json",
        "{\"access_token\": ",
        "<html>",
        "\u{feff}{\"access_token\":\"t\"}",
    ] {
        let (_, idp) = once(Reply::text(200, body)).await;
        let err = idp.admin_token().await.unwrap_err();
        assert_eq!(
            kind(err),
            (IdentityStep::AdminToken, IdentityErrorKind::Unparsable),
            "{body:?}"
        );
    }
}

#[tokio::test]
async fn a_status_that_is_not_a_success_is_refused_with_that_status() {
    for status in [301u16, 302, 400, 401, 403, 404, 500, 502, 503] {
        let (server, idp) = once(Reply::status(status)).await;
        let err = idp.admin_token().await.unwrap_err();
        assert_eq!(
            kind(err),
            (
                IdentityStep::AdminToken,
                IdentityErrorKind::Refused { status }
            ),
            "status {status}"
        );
        assert_eq!(server.count(), 1, "no retry");
    }
}

#[tokio::test]
async fn no_answer_is_unavailable_whatever_the_way_it_fails() {
    // nothing listens: the port of a server that was dropped
    let gone = Server::start(|_| Reply::Drop).await;
    let closed = gone.origin();
    let _ = closed;
    let (_, dropper) = once(Reply::Drop).await;
    let (_, garbage) = once(Reply::Raw(b"this is not http at all\r\n\r\n".to_vec())).await;
    let (_, cut) = once(Reply::Raw(b"HTTP/1.1 200 OK\r\nco".to_vec())).await;
    for idp in [dropper, garbage, cut] {
        let err = idp.admin_token().await.unwrap_err();
        assert_eq!(
            kind(err),
            (IdentityStep::AdminToken, IdentityErrorKind::Unavailable)
        );
    }
    // a port nobody listens on
    let mut s = settings(&gone);
    s.issuer_url = "http://127.0.0.1:1/realms/vezha".to_string();
    let err = identity_with(s).admin_token().await.unwrap_err();
    assert_eq!(
        kind(err),
        (IdentityStep::AdminToken, IdentityErrorKind::Unavailable)
    );
}

// ---------------------------------------------------------------------------------------------------------------- create user

fn created_server(
    location: Option<&'static str>,
) -> impl Fn(&common::Request) -> Reply + Send + Sync + 'static {
    move |req| match (req.method.as_str(), req.path()) {
        ("POST", USERS) => match location {
            Some(l) => Reply::created(l),
            None => Reply::status(201),
        },
        _ => Reply::status(204),
    }
}

#[tokio::test]
async fn creating_a_user_is_a_post_then_a_password_reset_with_the_backends_bodies() {
    let server = Server::start(created_server(Some(
        "http://kc:8080/admin/realms/vezha/users/0b7c5f4e-1d2a-4c3b-9e8f-112233445566",
    )))
    .await;
    let idp = identity(&server);
    let id = idp
        .create_user(&admin(), &user("ada@example.test", "Ada Lovelace"))
        .await
        .unwrap();
    assert_eq!(id.0, "0b7c5f4e-1d2a-4c3b-9e8f-112233445566");
    let reqs = server.requests();
    assert_eq!(reqs.len(), 2);
    assert_eq!((reqs[0].method.as_str(), reqs[0].path()), ("POST", USERS));
    assert_eq!(
        reqs[0].header("authorization"),
        Some("Bearer admin-token-xyz")
    );
    assert_eq!(reqs[0].header("content-type"), Some("application/json"));
    assert_eq!(
        reqs[0].json(),
        json!({"username": "ada@example.test", "email": "ada@example.test", "emailVerified": false, "enabled": true, "firstName": "Ada", "lastName": "Lovelace"})
    );
    assert_eq!(
        (reqs[1].method.as_str(), reqs[1].path()),
        (
            "PUT",
            "/admin/realms/vezha/users/0b7c5f4e-1d2a-4c3b-9e8f-112233445566/reset-password"
        )
    );
    assert_eq!(
        reqs[1].header("authorization"),
        Some("Bearer admin-token-xyz")
    );
    assert_eq!(
        reqs[1].json(),
        json!({"type": "password", "value": "pw-Secret-1", "temporary": false})
    );
}

#[tokio::test]
async fn the_display_name_becomes_the_first_and_the_last_name_on_the_wire() {
    for (name, first, last) in [
        ("Plato", "Plato", "Plato"),
        ("Ada van Lovelace", "Ada", "van Lovelace"),
        ("Ada ", "Ada", "Ada"),
    ] {
        let server = Server::start(created_server(Some("http://kc/x/users/u1"))).await;
        identity(&server)
            .create_user(&admin(), &user("a@b.test", name))
            .await
            .unwrap();
        let body = server.requests()[0].json();
        assert_eq!(
            (body["firstName"].as_str(), body["lastName"].as_str()),
            (Some(first), Some(last)),
            "{name:?}"
        );
    }
}

#[tokio::test]
async fn an_existing_address_is_a_conflict_and_nothing_else_is_sent() {
    let (server, idp) = once(Reply::json(
        409,
        &json!({"errorMessage": "User exists with same username"}),
    ))
    .await;
    let err = idp
        .create_user(&admin(), &user("a@b.test", "A B"))
        .await
        .unwrap_err();
    assert_eq!(
        kind(err),
        (IdentityStep::CreateUser, IdentityErrorKind::Conflict)
    );
    assert_eq!(server.count(), 1);
}

#[tokio::test]
async fn a_failed_creation_is_refused_at_its_step_with_the_status() {
    for status in [400u16, 401, 403, 404, 500, 503] {
        let (server, idp) = once(Reply::status(status)).await;
        let err = idp
            .create_user(&admin(), &user("a@b.test", "A B"))
            .await
            .unwrap_err();
        assert_eq!(
            kind(err),
            (
                IdentityStep::CreateUser,
                IdentityErrorKind::Refused { status }
            )
        );
        assert_eq!(server.count(), 1);
    }
    let (_, idp) = once(Reply::Drop).await;
    let err = idp
        .create_user(&admin(), &user("a@b.test", "A B"))
        .await
        .unwrap_err();
    assert_eq!(
        kind(err),
        (IdentityStep::CreateUser, IdentityErrorKind::Unavailable)
    );
}

#[tokio::test]
async fn a_creation_without_a_usable_location_is_a_missing_field_and_the_password_is_never_sent() {
    for location in [
        None,
        Some(""),
        Some("http://kc/admin/realms/vezha/users/"),
        Some("http://kc/x/users/.."),
        Some("http://kc/x/users/."),
        Some("/"),
    ] {
        let server = Server::start(created_server(location)).await;
        let err = identity(&server)
            .create_user(&admin(), &user("a@b.test", "A B"))
            .await
            .unwrap_err();
        assert_eq!(
            kind(err),
            (IdentityStep::CreateUser, IdentityErrorKind::MissingField),
            "{location:?}"
        );
        assert_eq!(
            server.count(),
            1,
            "{location:?}: the reset-password call must not be made"
        );
    }
}

#[tokio::test]
async fn a_location_that_is_not_text_is_a_missing_field() {
    let raw = b"HTTP/1.1 201 Created\r\nlocation: http://kc/users/\xff\xfe\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec();
    let (_, idp) = once(Reply::Raw(raw)).await;
    let err = idp
        .create_user(&admin(), &user("a@b.test", "A B"))
        .await
        .unwrap_err();
    assert_eq!(
        kind(err),
        (IdentityStep::CreateUser, IdentityErrorKind::MissingField)
    );
}

#[tokio::test]
async fn an_id_from_the_location_is_one_encoded_segment_in_the_second_call() {
    // a hostile or broken server cannot steer the password call to another resource through its Location header
    for (location, expected_path) in [
        (
            "http://kc/x/users/abc?evil=1",
            "/admin/realms/vezha/users/abc%3Fevil%3D1/reset-password",
        ),
        (
            "http://kc/x/users/a#b",
            "/admin/realms/vezha/users/a%23b/reset-password",
        ),
        (
            "http://kc/x/users/a%2Fb",
            "/admin/realms/vezha/users/a%252Fb/reset-password",
        ),
        ("abc", "/admin/realms/vezha/users/abc/reset-password"),
        (
            "http://kc/x/users/..%5C..",
            "/admin/realms/vezha/users/..%255C../reset-password",
        ),
    ] {
        let server = Server::start(created_server(Some(location))).await;
        identity(&server)
            .create_user(&admin(), &user("a@b.test", "A B"))
            .await
            .unwrap();
        assert_eq!(server.requests()[1].path(), expected_path, "{location}");
    }
}

#[tokio::test]
async fn a_failed_password_reset_is_refused_at_its_own_step_and_leaves_the_user_created() {
    for status in [400u16, 401, 404, 500] {
        let server = Server::start(move |req| match req.method.as_str() {
            "POST" => Reply::created("http://kc/x/users/u1"),
            _ => Reply::status(status),
        })
        .await;
        let err = identity(&server)
            .create_user(&admin(), &user("a@b.test", "A B"))
            .await
            .unwrap_err();
        assert_eq!(
            kind(err),
            (
                IdentityStep::SetPassword,
                IdentityErrorKind::Refused { status }
            )
        );
        assert_eq!(server.count(), 2);
    }
    let server = Server::start(|req| match req.method.as_str() {
        "POST" => Reply::created("http://kc/x/users/u1"),
        _ => Reply::Drop,
    })
    .await;
    let err = identity(&server)
        .create_user(&admin(), &user("a@b.test", "A B"))
        .await
        .unwrap_err();
    assert_eq!(
        kind(err),
        (IdentityStep::SetPassword, IdentityErrorKind::Unavailable)
    );
}

// --------------------------------------------------------------------------------------- block, unblock, delete, the id as a path

#[tokio::test]
async fn blocking_and_unblocking_is_a_put_of_the_enabled_flag() {
    for enabled in [false, true] {
        let (server, idp) = once(Reply::status(204)).await;
        idp.set_user_enabled(&admin(), &uid("u-1"), enabled)
            .await
            .unwrap();
        let req = server.only();
        assert_eq!(
            (req.method.as_str(), req.path()),
            ("PUT", "/admin/realms/vezha/users/u-1")
        );
        assert_eq!(req.json(), json!({ "enabled": enabled }));
        assert_eq!(req.header("authorization"), Some("Bearer admin-token-xyz"));
        assert_eq!(req.header("content-type"), Some("application/json"));
    }
}

#[tokio::test]
async fn a_user_the_provider_does_not_know_is_a_success_for_block_and_delete() {
    let (_, idp) = once(Reply::status(404)).await;
    idp.set_user_enabled(&admin(), &uid("u-1"), false)
        .await
        .unwrap();
    idp.delete_user(&admin(), &uid("u-1")).await.unwrap();
}

#[tokio::test]
async fn any_other_failure_of_block_or_delete_is_refused_at_its_step() {
    for status in [400u16, 401, 403, 409, 500, 503] {
        let (_, idp) = once(Reply::status(status)).await;
        let err = idp
            .set_user_enabled(&admin(), &uid("u-1"), true)
            .await
            .unwrap_err();
        assert_eq!(
            kind(err),
            (
                IdentityStep::SetUserEnabled,
                IdentityErrorKind::Refused { status }
            )
        );
        let err = idp.delete_user(&admin(), &uid("u-1")).await.unwrap_err();
        assert_eq!(
            kind(err),
            (
                IdentityStep::DeleteUser,
                IdentityErrorKind::Refused { status }
            )
        );
    }
    let (_, idp) = once(Reply::Drop).await;
    assert_eq!(
        kind(
            idp.set_user_enabled(&admin(), &uid("u"), true)
                .await
                .unwrap_err()
        ),
        (IdentityStep::SetUserEnabled, IdentityErrorKind::Unavailable)
    );
    assert_eq!(
        kind(idp.delete_user(&admin(), &uid("u")).await.unwrap_err()),
        (IdentityStep::DeleteUser, IdentityErrorKind::Unavailable)
    );
}

#[tokio::test]
async fn deleting_is_a_delete_with_no_body() {
    let (server, idp) = once(Reply::status(204)).await;
    idp.delete_user(&admin(), &uid("u-1")).await.unwrap();
    let req = server.only();
    assert_eq!(
        (req.method.as_str(), req.path()),
        ("DELETE", "/admin/realms/vezha/users/u-1")
    );
    assert!(req.body.is_empty());
    assert_eq!(req.header("authorization"), Some("Bearer admin-token-xyz"));
    assert_eq!(req.header("content-type"), None);
}

#[tokio::test]
async fn a_success_status_of_any_kind_counts() {
    for status in [200u16, 201, 202, 204] {
        let (_, idp) = once(Reply::status(status)).await;
        idp.delete_user(&admin(), &uid("u-1")).await.unwrap();
    }
}

#[tokio::test]
async fn a_user_id_is_one_percent_encoded_path_segment() {
    for (id, segment) in [
        (
            "0b7c5f4e-1d2a-4c3b-9e8f-112233445566",
            "0b7c5f4e-1d2a-4c3b-9e8f-112233445566",
        ),
        ("a/b", "a%2Fb"),
        ("../../master", "..%2F..%2Fmaster"),
        ("a?x=1#y", "a%3Fx%3D1%23y"),
        ("a b", "a%20b"),
        ("a\\b", "a%5Cb"),
        ("%2e%2e", "%252e%252e"),
        ("ünï", "%C3%BCn%C3%AF"),
        ("a\r\nHost: evil", "a%0D%0AHost%3A%20evil"),
    ] {
        let (server, idp) = once(Reply::status(204)).await;
        idp.delete_user(&admin(), &uid(id)).await.unwrap();
        assert_eq!(
            server.only().path(),
            format!("/admin/realms/vezha/users/{segment}"),
            "{id:?}"
        );
        assert_eq!(
            server.requests()[0]
                .header("host")
                .map(|h| h.starts_with("127.0.0.1")),
            Some(true),
            "{id:?}: no header injection"
        );
    }
}

#[tokio::test]
async fn an_id_that_cannot_be_a_segment_is_refused_before_anything_is_sent() {
    for id in ["", ".", ".."] {
        let (server, idp) = once(Reply::status(204)).await;
        let a = admin();
        let nobody = uid(id);
        let errs = [
            (
                IdentityStep::SetUserEnabled,
                idp.set_user_enabled(&a, &nobody, true).await.unwrap_err(),
            ),
            (
                IdentityStep::DeleteUser,
                idp.delete_user(&a, &nobody).await.unwrap_err(),
            ),
            (
                IdentityStep::RoleMapping,
                idp.set_platform_admin_role(&a, &nobody, true)
                    .await
                    .unwrap_err(),
            ),
            (
                IdentityStep::UserLookup,
                idp.user_exists(&a, &nobody).await.unwrap_err(),
            ),
            (
                IdentityStep::UserLookup,
                idp.user_account(&a, &nobody).await.map(|_| ()).unwrap_err(),
            ),
        ];
        for (step, err) in errs {
            assert_eq!(kind(err), (step, IdentityErrorKind::InvalidInput), "{id:?}");
        }
        assert_eq!(server.count(), 0, "{id:?}: nothing reached the server");
    }
}

// ------------------------------------------------------------------------------------------------------------------ the role

async fn role_server_async(lookup: Reply, mapping: Reply) -> Server {
    Server::start(move |req| {
        if req.method == "GET" {
            lookup.clone()
        } else {
            mapping.clone()
        }
    })
    .await
}

#[tokio::test]
async fn granting_and_removing_the_role_is_a_lookup_then_a_mapping() {
    for grant in [true, false] {
        let server = role_server_async(
            Reply::ok_json(
                &json!({"id": "role-id-1", "name": "platform-admin", "composite": false}),
            ),
            Reply::status(204),
        )
        .await;
        let idp = identity(&server);
        idp.set_platform_admin_role(&admin(), &uid("u-1"), grant)
            .await
            .unwrap();
        let reqs = server.requests();
        assert_eq!(reqs.len(), 2);
        assert_eq!(
            (reqs[0].method.as_str(), reqs[0].path()),
            ("GET", "/admin/realms/vezha/roles/platform-admin")
        );
        assert!(reqs[0].body.is_empty());
        assert_eq!(reqs[1].method, if grant { "POST" } else { "DELETE" });
        assert_eq!(
            reqs[1].path(),
            "/admin/realms/vezha/users/u-1/role-mappings/realm"
        );
        assert_eq!(
            reqs[1].json(),
            json!([{"id": "role-id-1", "name": "platform-admin"}])
        );
        assert_eq!(
            reqs[1].header("authorization"),
            Some("Bearer admin-token-xyz")
        );
        assert_eq!(reqs[1].header("content-type"), Some("application/json"));
    }
}

#[tokio::test]
async fn the_role_lookup_fails_at_its_own_step() {
    for status in [401u16, 403, 404, 500] {
        let server = role_server_async(Reply::status(status), Reply::status(204)).await;
        let err = identity(&server)
            .set_platform_admin_role(&admin(), &uid("u"), true)
            .await
            .unwrap_err();
        assert_eq!(
            kind(err),
            (
                IdentityStep::RoleLookup,
                IdentityErrorKind::Refused { status }
            )
        );
        assert_eq!(server.count(), 1, "the mapping is not attempted");
    }
    let server = role_server_async(Reply::text(200, "nope"), Reply::status(204)).await;
    let err = identity(&server)
        .set_platform_admin_role(&admin(), &uid("u"), true)
        .await
        .unwrap_err();
    assert_eq!(
        kind(err),
        (IdentityStep::RoleLookup, IdentityErrorKind::Unparsable)
    );
    for body in [
        json!({}),
        json!({"id": 7}),
        json!({"id": null}),
        json!({"name": "platform-admin"}),
        json!([{"id": "x"}]),
    ] {
        let server = role_server_async(Reply::ok_json(&body), Reply::status(204)).await;
        let err = identity(&server)
            .set_platform_admin_role(&admin(), &uid("u"), true)
            .await
            .unwrap_err();
        assert_eq!(
            kind(err),
            (IdentityStep::RoleLookup, IdentityErrorKind::MissingField),
            "{body}"
        );
        assert_eq!(server.count(), 1);
    }
}

#[tokio::test]
async fn the_role_mapping_fails_at_its_own_step_and_a_404_is_not_a_success_here() {
    for status in [400u16, 401, 404, 409, 500] {
        let server =
            role_server_async(Reply::ok_json(&json!({"id": "r"})), Reply::status(status)).await;
        let err = identity(&server)
            .set_platform_admin_role(&admin(), &uid("u"), false)
            .await
            .unwrap_err();
        assert_eq!(
            kind(err),
            (
                IdentityStep::RoleMapping,
                IdentityErrorKind::Refused { status }
            )
        );
    }
    let server = role_server_async(Reply::ok_json(&json!({"id": "r"})), Reply::Drop).await;
    let err = identity(&server)
        .set_platform_admin_role(&admin(), &uid("u"), true)
        .await
        .unwrap_err();
    assert_eq!(
        kind(err),
        (IdentityStep::RoleMapping, IdentityErrorKind::Unavailable)
    );
}

// ------------------------------------------------------------------------------------------------------------------- lookups

#[tokio::test]
async fn a_user_exists_when_the_provider_answers_a_success_whatever_the_body() {
    for reply in [
        Reply::ok_json(&json!({"id": "u"})),
        Reply::text(200, "not json"),
        Reply::status(204),
        Reply::status(200),
    ] {
        let (server, idp) = once(reply).await;
        assert!(idp.user_exists(&admin(), &uid("u-1")).await.unwrap());
        let req = server.only();
        assert_eq!(
            (req.method.as_str(), req.path()),
            ("GET", "/admin/realms/vezha/users/u-1")
        );
        assert_eq!(req.header("authorization"), Some("Bearer admin-token-xyz"));
        assert!(req.body.is_empty());
    }
}

#[tokio::test]
async fn a_404_is_gone_and_every_other_failure_is_an_error_not_gone() {
    let (_, idp) = once(Reply::status(404)).await;
    assert!(!idp.user_exists(&admin(), &uid("u")).await.unwrap());
    for status in [400u16, 401, 403, 500, 502, 503] {
        let (_, idp) = once(Reply::status(status)).await;
        let err = idp.user_exists(&admin(), &uid("u")).await.unwrap_err();
        assert_eq!(
            kind(err),
            (
                IdentityStep::UserLookup,
                IdentityErrorKind::Refused { status }
            )
        );
    }
    let (_, idp) = once(Reply::Drop).await;
    assert_eq!(
        kind(idp.user_exists(&admin(), &uid("u")).await.unwrap_err()),
        (IdentityStep::UserLookup, IdentityErrorKind::Unavailable)
    );
}

#[tokio::test]
async fn the_account_is_the_explicit_enabled_boolean_and_nothing_else() {
    for (body, expected) in [
        (
            json!({"id": "u", "enabled": true}),
            IdentityAccount::Enabled,
        ),
        (
            json!({"id": "u", "enabled": false}),
            IdentityAccount::Disabled,
        ),
        (json!({"id": "u"}), IdentityAccount::Undecided),
        (json!({"enabled": "true"}), IdentityAccount::Undecided),
        (json!({"enabled": 1}), IdentityAccount::Undecided),
        (json!({"enabled": null}), IdentityAccount::Undecided),
        (json!([{"enabled": true}]), IdentityAccount::Undecided),
        (json!("enabled"), IdentityAccount::Undecided),
        (json!(null), IdentityAccount::Undecided),
    ] {
        let (_, idp) = once(Reply::ok_json(&body)).await;
        assert_eq!(
            idp.user_account(&admin(), &uid("u")).await.unwrap(),
            expected,
            "{body}"
        );
    }
}

#[tokio::test]
async fn the_account_of_a_user_the_provider_does_not_know_is_missing() {
    let (server, idp) = once(Reply::status(404)).await;
    assert_eq!(
        idp.user_account(&admin(), &uid("u-1")).await.unwrap(),
        IdentityAccount::Missing
    );
    let req = server.only();
    assert_eq!(
        (req.method.as_str(), req.path()),
        ("GET", "/admin/realms/vezha/users/u-1")
    );
}

#[tokio::test]
async fn an_account_lookup_that_fails_says_how() {
    for status in [401u16, 403, 500, 503] {
        let (_, idp) = once(Reply::status(status)).await;
        let err = idp
            .user_account(&admin(), &uid("u"))
            .await
            .map(|_| ())
            .unwrap_err();
        assert_eq!(
            kind(err),
            (
                IdentityStep::UserLookup,
                IdentityErrorKind::Refused { status }
            ),
            "the watchdog reads 401 / 403 as a refused token"
        );
    }
    for body in ["", "<html>", "{\"enabled\":"] {
        let (_, idp) = once(Reply::text(200, body)).await;
        let err = idp
            .user_account(&admin(), &uid("u"))
            .await
            .map(|_| ())
            .unwrap_err();
        assert_eq!(
            kind(err),
            (IdentityStep::UserLookup, IdentityErrorKind::Unparsable),
            "{body:?}"
        );
    }
    let (_, idp) = once(Reply::Drop).await;
    let err = idp
        .user_account(&admin(), &uid("u"))
        .await
        .map(|_| ())
        .unwrap_err();
    assert_eq!(
        kind(err),
        (IdentityStep::UserLookup, IdentityErrorKind::Unavailable)
    );
}

// ------------------------------------------------------------------------------------------------------------- the token endpoint

fn grants() -> Vec<(TokenGrant, String)> {
    vec![
        (
            TokenGrant::Password { username: "a@b.test".into(), password: "p w&d".into(), scope: "openid profile email".into() },
            "grant_type=password&username=a%40b.test&password=p+w%26d&scope=openid+profile+email".into(),
        ),
        (
            TokenGrant::AuthorizationCode { code: "the-code".into(), code_verifier: "ver".into(), redirect_uri: "https://app.test/cb?x=1".into() },
            "grant_type=authorization_code&code=the-code&code_verifier=ver&redirect_uri=https%3A%2F%2Fapp.test%2Fcb%3Fx%3D1".into(),
        ),
        (TokenGrant::RefreshToken { refresh_token: "rt-1".into() }, "grant_type=refresh_token&refresh_token=rt-1".into()),
    ]
}

#[tokio::test]
async fn each_grant_is_posted_to_the_token_url_with_the_client_id() {
    for (grant, form) in grants() {
        let (server, idp) = once(Reply::ok_json(
            &json!({"access_token": "a", "refresh_token": "r", "expires_in": 300}),
        ))
        .await;
        let tokens = idp.exchange_token(&grant).await.unwrap();
        assert_eq!(
            (
                tokens.access_token.as_str(),
                tokens.refresh_token.as_str(),
                tokens.expires_in
            ),
            ("a", "r", 300)
        );
        let req = server.only();
        assert_eq!(req.method, "POST");
        assert_eq!(req.path(), "/realms/vezha/protocol/openid-connect/token");
        assert_eq!(
            req.header("content-type"),
            Some("application/x-www-form-urlencoded")
        );
        assert_eq!(req.header("authorization"), None);
        assert_eq!(
            req.body_text(),
            format!("{form}&client_id={CLIENT_ID}"),
            "a public client: no secret"
        );
    }
}

/// N1 (VEZHA-36 O3b QA), on the wire: no `scope=` and no `code_verifier=` field when the grant has none.
#[tokio::test]
async fn a_grant_without_a_scope_or_a_verifier_posts_no_such_field() {
    for (grant, form) in [
        (
            TokenGrant::Password {
                username: "a@b.test".into(),
                password: "pw".into(),
                scope: String::new(),
            },
            "grant_type=password&username=a%40b.test&password=pw",
        ),
        (
            TokenGrant::AuthorizationCode {
                code: "c".into(),
                code_verifier: String::new(),
                redirect_uri: "https://app.test/cb".into(),
            },
            "grant_type=authorization_code&code=c&redirect_uri=https%3A%2F%2Fapp.test%2Fcb",
        ),
    ] {
        let (server, idp) = once(Reply::ok_json(&json!({"access_token": "a"}))).await;
        idp.exchange_token(&grant).await.unwrap();
        assert_eq!(
            server.only().body_text(),
            format!("{form}&client_id={CLIENT_ID}")
        );
    }
}

#[tokio::test]
async fn a_confidential_client_adds_its_secret_last() {
    for (grant, form) in grants() {
        let server = Server::start(|_| Reply::ok_json(&json!({"access_token": "a"}))).await;
        let mut s = settings(&server);
        s.client_secret = Some(CLIENT_SECRET.to_string());
        identity_with(s).exchange_token(&grant).await.unwrap();
        assert_eq!(
            server.only().body_text(),
            format!("{form}&client_id={CLIENT_ID}&client_secret={CLIENT_SECRET}")
        );
    }
}

#[tokio::test]
async fn an_explicit_token_url_is_the_one_called() {
    let server = Server::start(|_| Reply::ok_json(&json!({"access_token": "a"}))).await;
    let mut s = settings(&server);
    s.token_url = Some(format!("{}/custom/token", server.origin()));
    identity_with(s)
        .exchange_token(&grants().remove(2).0)
        .await
        .unwrap();
    assert_eq!(server.only().path(), "/custom/token");
}

#[tokio::test]
async fn a_400_or_401_is_the_provider_refusing_the_credential() {
    for status in [400u16, 401] {
        let (_, idp) = once(Reply::json(
            status,
            &json!({"error": "invalid_grant", "error_description": "Invalid user credentials"}),
        ))
        .await;
        for (grant, _) in grants() {
            let err = idp.exchange_token(&grant).await.unwrap_err();
            assert_eq!(
                kind(err),
                (IdentityStep::TokenExchange, IdentityErrorKind::Rejected),
                "{status}"
            );
        }
    }
}

#[tokio::test]
async fn any_other_failed_status_is_refused_with_it() {
    for status in [403u16, 404, 429, 500, 502, 503] {
        let (_, idp) = once(Reply::status(status)).await;
        let err = idp.exchange_token(&grants().remove(0).0).await.unwrap_err();
        assert_eq!(
            kind(err),
            (
                IdentityStep::TokenExchange,
                IdentityErrorKind::Refused { status }
            )
        );
    }
    let (_, idp) = once(Reply::Drop).await;
    let err = idp.exchange_token(&grants().remove(0).0).await.unwrap_err();
    assert_eq!(
        kind(err),
        (IdentityStep::TokenExchange, IdentityErrorKind::Unavailable)
    );
}

#[tokio::test]
async fn the_token_response_defaults_what_is_absent_and_refuses_what_is_malformed() {
    let read = |body: Value| async move {
        let (_, idp) = once(Reply::ok_json(&body)).await;
        idp.exchange_token(&grants().remove(2).0).await
    };
    let tokens = read(json!({"access_token": "a"})).await.unwrap();
    assert_eq!(
        (tokens.refresh_token.as_str(), tokens.expires_in),
        ("", 0),
        "absent: empty refresh token, no lifetime"
    );
    let tokens = read(json!({"access_token": "", "refresh_token": "", "expires_in": -5}))
        .await
        .unwrap();
    assert_eq!(
        (tokens.access_token.as_str(), tokens.expires_in),
        ("", -5),
        "emptiness is the caller's check"
    );
    let tokens = read(json!({"access_token": "a", "refresh_token": "r", "expires_in": 300, "id_token": "x", "scope": "openid"})).await.unwrap();
    assert_eq!(tokens.expires_in, 300);
    for body in [
        json!({}),
        json!({"refresh_token": "r"}),
        json!({"access_token": null}),
        json!({"access_token": 7}),
        json!({"access_token": "a", "refresh_token": null}),
        json!({"access_token": "a", "refresh_token": 5}),
        json!({"access_token": "a", "expires_in": 1.5}),
        json!({"access_token": "a", "expires_in": "300"}),
        json!({"access_token": "a", "expires_in": null}),
        json!([]),
    ] {
        let err = read(body.clone()).await.unwrap_err();
        assert_eq!(
            kind(err),
            (IdentityStep::TokenExchange, IdentityErrorKind::Unparsable),
            "{body}"
        );
    }
    let (_, idp) = once(Reply::text(200, "<html>")).await;
    assert_eq!(
        kind(idp.exchange_token(&grants().remove(0).0).await.unwrap_err()),
        (IdentityStep::TokenExchange, IdentityErrorKind::Unparsable)
    );
}

// ---------------------------------------------------------------------------------------------------------------------- userinfo

#[tokio::test]
async fn userinfo_is_a_get_with_the_bearer_token() {
    let (server, idp) = once(Reply::ok_json(
        &json!({"sub": "s-1", "email": "A@B.test", "name": "Ada L", "email_verified": true}),
    ))
    .await;
    let profile = idp.userinfo("the.access.token").await.unwrap();
    let req = server.only();
    assert_eq!(req.method, "GET");
    assert_eq!(req.path(), "/realms/vezha/protocol/openid-connect/userinfo");
    assert_eq!(req.header("authorization"), Some("Bearer the.access.token"));
    assert!(req.body.is_empty());
    assert_eq!(
        (
            profile.sub.as_str(),
            profile.email.as_str(),
            profile.name.as_str(),
            profile.email_verified
        ),
        ("s-1", "A@B.test", "Ada L", true),
        "the e-mail is returned as sent: the caller trims and lower-cases it"
    );
}

#[tokio::test]
async fn an_explicit_userinfo_url_is_the_one_called() {
    let server = Server::start(|_| Reply::ok_json(&json!({"sub": "s"}))).await;
    let mut s = settings(&server);
    s.userinfo_url = Some(format!("{}/custom/userinfo", server.origin()));
    identity_with(s).userinfo("t").await.unwrap();
    assert_eq!(server.only().path(), "/custom/userinfo");
}

#[tokio::test]
async fn a_401_or_403_is_the_provider_not_accepting_the_token() {
    for status in [401u16, 403] {
        let (_, idp) = once(Reply::status(status)).await;
        let err = idp.userinfo("t").await.unwrap_err();
        assert_eq!(
            kind(err),
            (IdentityStep::Userinfo, IdentityErrorKind::Rejected)
        );
    }
}

#[tokio::test]
async fn any_other_failure_of_userinfo_is_refused_or_unavailable() {
    for status in [400u16, 404, 500, 503] {
        let (_, idp) = once(Reply::status(status)).await;
        let err = idp.userinfo("t").await.unwrap_err();
        assert_eq!(
            kind(err),
            (
                IdentityStep::Userinfo,
                IdentityErrorKind::Refused { status }
            )
        );
    }
    let (_, idp) = once(Reply::Drop).await;
    assert_eq!(
        kind(idp.userinfo("t").await.unwrap_err()),
        (IdentityStep::Userinfo, IdentityErrorKind::Unavailable)
    );
}

#[tokio::test]
async fn the_profile_defaults_what_is_absent_and_refuses_a_malformed_one() {
    let read = |body: Value| async move {
        let (_, idp) = once(Reply::ok_json(&body)).await;
        idp.userinfo("t").await
    };
    let p = read(json!({"sub": "s"})).await.unwrap();
    assert_eq!(
        (p.email.as_str(), p.name.as_str(), p.email_verified),
        ("", "", false)
    );
    for body in [
        json!({}),
        json!({"email": "a@b.test"}),
        json!({"sub": null}),
        json!({"sub": 7}),
        json!({"sub": "s", "email": null}),
        json!({"sub": "s", "name": 5}),
        json!([]),
        json!("s"),
    ] {
        let err = read(body.clone()).await.unwrap_err();
        assert_eq!(
            kind(err),
            (IdentityStep::Userinfo, IdentityErrorKind::Unparsable),
            "{body}"
        );
    }
    let (_, idp) = once(Reply::text(200, "not json")).await;
    assert_eq!(
        kind(idp.userinfo("t").await.unwrap_err()),
        (IdentityStep::Userinfo, IdentityErrorKind::Unparsable)
    );
}

#[tokio::test]
async fn the_email_verified_claim_is_true_only_when_asserted_true() {
    for (claim, expected) in [
        (json!(true), true),
        (json!("true"), true),
        (json!(" TRUE "), true),
        (json!("True"), true),
        (json!(false), false),
        (json!("false"), false),
        (json!("yes"), false),
        (json!("1"), false),
        (json!(1), false),
        (json!(null), false),
        (json!([true]), false),
        (json!({"v": true}), false),
        (json!(""), false),
    ] {
        let (_, idp) = once(Reply::ok_json(
            &json!({"sub": "s", "email_verified": claim}),
        ))
        .await;
        assert_eq!(
            idp.userinfo("t").await.unwrap().email_verified,
            expected,
            "{claim}"
        );
    }
}

#[tokio::test]
async fn a_token_that_cannot_be_a_header_value_is_never_sent() {
    for token in ["a\nb", "a\r\nX: y", "a\0b", "a\x7fb"] {
        let (server, idp) = once(Reply::ok_json(&json!({"sub": "s"}))).await;
        let err = idp.userinfo(token).await.unwrap_err();
        assert_eq!(
            kind(err),
            (IdentityStep::Userinfo, IdentityErrorKind::Unavailable),
            "{token:?}"
        );
        assert_eq!(server.count(), 0, "{token:?}");
    }
}

#[tokio::test]
async fn the_error_values_say_what_failed_and_nothing_else() {
    let (_, idp) = once(Reply::text(500, "ECHO-secret")).await;
    let err = idp.admin_token().await.unwrap_err();
    let shown = format!("{err} {err:?}");
    assert!(!shown.contains("ECHO"), "{shown}");
    assert!(
        shown.contains("AdminToken") && shown.contains("500"),
        "{shown}"
    );
}

#[tokio::test]
async fn no_secret_is_in_the_debug_of_the_adapter() {
    let server = Server::start(|_| Reply::status(204)).await;
    let mut s = settings(&server);
    s.client_secret = Some(CLIENT_SECRET.to_string());
    s.admin_password = ADMIN_PASSWORD.to_string();
    let idp = identity_with(s);
    let shown = format!("{idp:?} {:?}", idp.config());
    for secret in [CLIENT_SECRET, SERVICE_SECRET, ADMIN_PASSWORD] {
        assert!(!shown.contains(secret), "{secret} leaked: {shown}");
    }
}
