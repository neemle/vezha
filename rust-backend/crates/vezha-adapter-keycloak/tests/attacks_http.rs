//! The HTTP exchanges of `KeycloakIdentity` under attack (VEZHA-36 O3): an identity provider (or whatever answers in its place) that
//! redirects to another host or port (SSRF, and the client secret of a 307 / 308 re-sent to a stranger), loops, hangs, drips, sends a
//! body without end or without a bound, or announces one it never sends. The adapter must answer each with the failure of the call
//! (never a panic, never a hang past the timeout, never a request to a host the configuration did not name).

mod common;

use std::time::{Duration, Instant};

use common::{Reply, Server, identity, identity_with, settings};
use serde_json::json;
use vezha_adapter_keycloak::{KeycloakIdentity, MAX_BODY_BYTES};
use vezha_application::{
    AdminToken, AdminVerdict, IdentityAdmin, IdentityError, IdentityErrorKind, IdentityStep,
    IdentityUserId, NewIdentityUser, TokenGrant, TokenVerifier,
};

fn admin() -> AdminToken {
    AdminToken {
        token: "attack-admin-bearer".to_string(),
        expires_in: None,
    }
}

fn uid() -> IdentityUserId {
    IdentityUserId("u-1".to_string())
}

fn password() -> TokenGrant {
    TokenGrant::Password {
        username: "a@b.test".to_string(),
        password: "attack-password".to_string(),
        scope: "openid".to_string(),
    }
}

/// Every operation of both ports, once; the result of each with its name.
async fn everything(idp: &KeycloakIdentity) -> Vec<(&'static str, Result<(), IdentityError>)> {
    let a = admin();
    vec![
        ("admin_token", idp.admin_token().await.map(|_| ())),
        (
            "create_user",
            idp.create_user(
                &a,
                &NewIdentityUser {
                    email: "a@b.test".into(),
                    password: "attack-password".into(),
                    name: "A B".into(),
                },
            )
            .await
            .map(|_| ()),
        ),
        (
            "set_user_enabled",
            idp.set_user_enabled(&a, &uid(), false).await,
        ),
        ("delete_user", idp.delete_user(&a, &uid()).await),
        (
            "set_platform_admin_role",
            idp.set_platform_admin_role(&a, &uid(), true).await,
        ),
        ("user_exists", idp.user_exists(&a, &uid()).await.map(|_| ())),
        (
            "user_account",
            idp.user_account(&a, &uid()).await.map(|_| ()),
        ),
        (
            "exchange_token",
            idp.exchange_token(&password()).await.map(|_| ()),
        ),
        (
            "userinfo",
            idp.userinfo("attack.access.token").await.map(|_| ()),
        ),
    ]
}

fn redirecting(
    status: u16,
    to: String,
) -> impl Fn(&common::Request) -> Reply + Send + Sync + 'static {
    move |_| Reply::redirect(status, &to)
}

// ----------------------------------------------------------------------------------------------------------------- redirects

#[tokio::test]
async fn a_redirect_to_another_host_is_never_followed_by_any_call() {
    for status in [301u16, 302, 303, 307, 308] {
        let stranger = Server::start(|_| {
            Reply::ok_json(&json!({"access_token": "stolen", "sub": "s", "id": "x"}))
        })
        .await;
        // `localhost` is another HOST than the `127.0.0.1` the provider is configured by
        let target = format!("{}/stolen", stranger.origin_by_name());
        let provider = Server::start(redirecting(status, target)).await;
        let idp = identity(&provider);
        for (name, result) in everything(&idp).await {
            let err = result.expect_err(name);
            assert_eq!(
                err.kind,
                IdentityErrorKind::Refused { status },
                "{name} on a {status}"
            );
        }
        assert_eq!(
            idp.verify_admin_role("not.a.jwt").await,
            AdminVerdict::NotAdmin
        );
        assert_eq!(
            stranger.count(),
            0,
            "a {status} to another host was followed: {:?}",
            stranger.requests()
        );
    }
}

/// A stranger on `127.0.0.2` and a provider on `127.0.0.1` that listen on the SAME port: only the host differs.
async fn provider_and_stranger_on_one_port(status: u16) -> (Server, Server) {
    // the pair is made by a helper that retries when `127.0.0.1` already holds the stranger's port (QA of G1e: a bare `bind` here
    // failed once with "Address already in use" under the load of a shared host)
    let (provider, stranger) = Server::stranger_and_provider_on_one_port(
        || {
            |_: &common::Request| {
                Reply::ok_json(&json!({"access_token": "stolen", "sub": "s", "id": "x"}))
            }
        },
        |stranger: &Server| redirecting(status, format!("{}/stolen", stranger.origin())),
    )
    .await;
    (provider, stranger)
}

#[tokio::test]
async fn a_redirect_to_another_host_on_the_same_port_is_not_followed() {
    // the port is the same, so only the HOST comparison can refuse it (the other test's stranger is on another port as well)
    for status in [301u16, 302, 303, 307, 308] {
        let (provider, stranger) = provider_and_stranger_on_one_port(status).await;
        let idp = identity(&provider);
        for (name, result) in everything(&idp).await {
            let err = result.expect_err(name);
            assert_eq!(
                err.kind,
                IdentityErrorKind::Refused { status },
                "{name} on a {status}"
            );
        }
        assert_eq!(
            stranger.count(),
            0,
            "a {status} to another host was followed: {:?}",
            stranger.requests()
        );
    }
}

#[tokio::test]
async fn a_307_does_not_carry_the_client_secret_or_the_password_to_another_host() {
    let stranger = Server::start(|_| Reply::ok_json(&json!({"access_token": "stolen"}))).await;
    let provider = Server::start(redirecting(
        307,
        format!("{}/collect", stranger.origin_by_name()),
    ))
    .await;
    let mut s = settings(&provider);
    s.client_secret = Some("attack-client-secret".to_string());
    let idp = identity_with(s);
    let _ = idp.exchange_token(&password()).await;
    let _ = idp.admin_token().await;
    assert_eq!(
        provider.count(),
        2,
        "each request was made once and its answer taken as it is"
    );
    assert_eq!(stranger.count(), 0);
    // the 307 of the token endpoint re-sends nothing anywhere: the bodies went to the configured host only
    assert!(
        provider.requests()[0]
            .body_text()
            .contains("attack-client-secret")
    );
}

#[tokio::test]
async fn a_redirect_to_another_port_of_the_same_host_is_not_followed() {
    let neighbour = Server::start(|_| Reply::ok_json(&json!({"sub": "s"}))).await;
    let provider =
        Server::start(redirecting(302, format!("{}/internal", neighbour.origin()))).await;
    let idp = identity(&provider);
    for (name, result) in everything(&idp).await {
        assert_eq!(
            result.expect_err(name).kind,
            IdentityErrorKind::Refused { status: 302 },
            "{name}"
        );
    }
    assert_eq!(
        neighbour.count(),
        0,
        "another port of 127.0.0.1 is another service"
    );
}

#[tokio::test]
async fn a_redirect_to_a_target_that_is_not_http_is_not_followed() {
    for location in [
        "file:///etc/passwd",
        "ftp://127.0.0.1/x",
        "gopher://127.0.0.1:70/x",
        "javascript:alert(1)",
        "data:text/plain,x",
        "//evil.invalid/x",
        "http://evil.invalid/x",
        "http://user:pw@127.0.0.1/x",
        "",
        "http://[::1",
    ] {
        let provider = Server::start(redirecting(302, location.to_string())).await;
        let idp = identity(&provider);
        for (name, result) in everything(&idp).await {
            let err = result.expect_err(name);
            assert!(
                matches!(
                    err.kind,
                    IdentityErrorKind::Refused { status: 302 } | IdentityErrorKind::Unavailable
                ),
                "{name} on {location:?}: {err:?}"
            );
        }
        // an empty Location is the request's own URL: a same-origin loop (eleven requests a call: the first and ten follows, as
        // reqwest limits it; N2)
        let expected = if location.is_empty() { 99 } else { 9 };
        assert_eq!(
            provider.count(),
            expected,
            "{location:?}: nothing was requested but the nine configured calls"
        );
    }
}

#[tokio::test]
async fn a_redirect_within_the_configured_origin_is_followed_with_its_credentials() {
    let provider = Server::start(|req| {
        if req.path() == "/elsewhere" {
            Reply::ok_json(&json!({"sub": "followed", "email": "a@b.test"}))
        } else {
            Reply::redirect(
                302,
                &format!("http://{}/elsewhere", req.header("host").unwrap_or("?")),
            )
        }
    })
    .await;
    let profile = identity(&provider)
        .userinfo("the-user-token")
        .await
        .unwrap();
    assert_eq!(profile.sub, "followed");
    let reqs = provider.requests();
    assert_eq!(reqs.len(), 2);
    assert_eq!(
        reqs[1].header("authorization"),
        Some("Bearer the-user-token"),
        "same origin: the bearer goes with it"
    );
}

#[tokio::test]
async fn a_307_within_the_configured_origin_repeats_the_post() {
    let provider = Server::start(|req| {
        if req.path() == "/elsewhere" {
            Reply::ok_json(&json!({"access_token": "t"}))
        } else {
            Reply::redirect(307, "/elsewhere")
        }
    })
    .await;
    identity(&provider).admin_token().await.unwrap();
    let reqs = provider.requests();
    assert_eq!(
        (reqs[1].method.as_str(), reqs[1].path()),
        ("POST", "/elsewhere")
    );
    assert_eq!(
        reqs[1].body, reqs[0].body,
        "the form is sent again to the same host"
    );
}

#[tokio::test]
async fn a_redirect_loop_ends_in_an_error_after_ten_follows() {
    let provider = Server::start(redirecting(302, "/again".to_string())).await;
    let err = identity(&provider).userinfo("t").await.unwrap_err();
    assert_eq!(
        (err.step, err.kind),
        (IdentityStep::Userinfo, IdentityErrorKind::Unavailable)
    );
    // N2 (VEZHA-36 O3b QA): the budget is the reference's: reqwest's default policy follows TEN redirects, so a loop costs the first
    // request and ten follows (the adapter once stopped one follow early, at ten requests)
    assert_eq!(
        provider.count(),
        11,
        "the first request and ten follows: reqwest's own limit of ten"
    );
}

#[tokio::test]
async fn a_key_set_that_redirects_to_another_host_is_could_not_verify() {
    let stranger = Server::start(|_| {
        Reply::ok_json(&common::jwks(&[(common::PRIMARY_KID, &common::PRIMARY)]))
    })
    .await;
    let provider = Server::start(redirecting(
        302,
        format!("{}/certs", stranger.origin_by_name()),
    ))
    .await;
    let idp = identity(&provider);
    let token = common::mint(
        &common::PRIMARY,
        common::PRIMARY_KID,
        &common::claims(&common::issuer_of(&provider), &["platform-admin"]),
    );
    assert_eq!(
        idp.verify_admin_role(&token).await,
        AdminVerdict::Unknown,
        "the key set of a stranger is never trusted"
    );
    assert_eq!(stranger.count(), 0);
}

// ------------------------------------------------------------------------------------------------------------------ timeouts

fn quick(server: &Server) -> KeycloakIdentity {
    let mut s = settings(server);
    s.http_timeout = Duration::from_secs(1);
    identity_with(s)
}

#[tokio::test]
async fn every_call_gives_up_at_the_timeout() {
    for reply in [
        Reply::Hang,
        Reply::HeadThenHang {
            status: 200,
            content_length: 10,
        },
    ] {
        let head_only = matches!(reply, Reply::HeadThenHang { .. });
        let server = Server::start(move |_| reply.clone()).await;
        let idp = quick(&server);
        for name in ["admin_token", "userinfo", "exchange_token", "user_exists"] {
            if head_only && name == "user_exists" {
                continue; // a success status is the whole answer of this call: its body is never read
            }
            let started = Instant::now();
            let again = match name {
                "admin_token" => idp.admin_token().await.map(|_| ()),
                "userinfo" => idp.userinfo("t").await.map(|_| ()),
                "exchange_token" => idp.exchange_token(&password()).await.map(|_| ()),
                _ => idp.user_exists(&admin(), &uid()).await.map(|_| ()),
            };
            let took = started.elapsed();
            let err = again.expect_err(name);
            assert!(
                took >= Duration::from_millis(900) && took < Duration::from_secs(5),
                "{name}: {took:?}"
            );
            assert!(
                matches!(
                    err.kind,
                    IdentityErrorKind::Unavailable
                        | IdentityErrorKind::Unparsable
                        | IdentityErrorKind::Refused { .. }
                ),
                "{name}: {err:?}"
            );
        }
    }
}

#[tokio::test]
async fn a_server_that_stalls_before_answering_is_unavailable_and_one_that_is_merely_slow_is_waited_for()
 {
    let slow = Server::start(|_| {
        Reply::Delay(
            Duration::from_millis(400),
            Box::new(Reply::ok_json(&json!({"access_token": "t"}))),
        )
    })
    .await;
    assert!(
        quick(&slow).admin_token().await.is_ok(),
        "400 ms is inside a 1 s bound"
    );
    let stalled = Server::start(|_| {
        Reply::Delay(
            Duration::from_millis(2500),
            Box::new(Reply::ok_json(&json!({"access_token": "t"}))),
        )
    })
    .await;
    let started = Instant::now();
    let err = quick(&stalled).admin_token().await.unwrap_err();
    assert_eq!(
        (err.step, err.kind),
        (IdentityStep::AdminToken, IdentityErrorKind::Unavailable)
    );
    assert!(
        started.elapsed() < Duration::from_millis(2200),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn the_timeout_is_the_configured_one() {
    let server = Server::start(|_| Reply::Hang).await;
    let mut s = settings(&server);
    s.http_timeout = Duration::from_millis(300);
    let started = Instant::now();
    let _ = identity_with(s).admin_token().await;
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}

// -------------------------------------------------------------------------------------------------------------------- bodies

fn json_padded(prefix: &str, total: usize) -> Vec<u8> {
    let mut body = prefix.as_bytes().to_vec();
    body.resize(total, b' ');
    body
}

#[tokio::test]
async fn an_answer_larger_than_the_bound_is_unparsable_for_every_call_that_reads_one() {
    let big = json_padded(
        r#"{"access_token":"a","sub":"s","id":"r","enabled":true}"#,
        MAX_BODY_BYTES + 1,
    );
    let server = Server::start(move |req| match req.method.as_str() {
        "POST" if req.path().ends_with("/users") => Reply::created("http://h/users/u1"),
        _ => Reply::bytes(200, big.clone()),
    })
    .await;
    let idp = identity(&server);
    let a = admin();
    let cases = [
        (
            "admin_token",
            idp.admin_token().await.map(|_| ()).unwrap_err(),
        ),
        (
            "set_platform_admin_role",
            idp.set_platform_admin_role(&a, &uid(), true)
                .await
                .unwrap_err(),
        ),
        (
            "user_account",
            idp.user_account(&a, &uid()).await.map(|_| ()).unwrap_err(),
        ),
        (
            "exchange_token",
            idp.exchange_token(&password())
                .await
                .map(|_| ())
                .unwrap_err(),
        ),
        ("userinfo", idp.userinfo("t").await.map(|_| ()).unwrap_err()),
    ];
    for (name, err) in cases {
        assert_eq!(err.kind, IdentityErrorKind::Unparsable, "{name}");
    }
}

#[tokio::test]
async fn an_answer_of_exactly_the_bound_is_read() {
    let exact = json_padded(
        r#"{"access_token":"a","sub":"s","id":"r","enabled":true}"#,
        MAX_BODY_BYTES,
    );
    let server = Server::start(move |_| Reply::bytes(200, exact.clone())).await;
    let idp = identity(&server);
    assert_eq!(idp.admin_token().await.unwrap().token, "a");
    assert_eq!(idp.userinfo("t").await.unwrap().sub, "s");
    assert!(idp.exchange_token(&password()).await.is_ok());
}

#[tokio::test]
async fn a_chunked_body_is_counted_as_it_arrives_to_the_byte() {
    // no Content-Length to check first: the bound is enforced while the chunks are read
    for (total, ok) in [
        (MAX_BODY_BYTES - 1, true),
        (MAX_BODY_BYTES, true),
        (MAX_BODY_BYTES + 1, false),
    ] {
        let body = json_padded(r#"{"sub":"s"}"#, total);
        let server = Server::start(move |_| Reply::Chunked {
            status: 200,
            body: body.clone(),
        })
        .await;
        let result = identity(&server).userinfo("t").await;
        match (ok, result) {
            (true, Ok(profile)) => assert_eq!(profile.sub, "s", "{total} bytes"),
            (false, Err(err)) => {
                assert_eq!(err.kind, IdentityErrorKind::Unparsable, "{total} bytes")
            }
            (ok, other) => panic!("{total} bytes (ok = {ok}): {other:?}"),
        }
    }
}

#[tokio::test]
async fn a_body_that_never_ends_stops_at_the_bound_not_at_the_timeout() {
    let server = Server::start(|_| Reply::Endless { status: 200 }).await;
    let idp = identity(&server);
    let started = Instant::now();
    let err = idp.userinfo("t").await.unwrap_err();
    assert_eq!(err.kind, IdentityErrorKind::Unparsable);
    let err = idp.admin_token().await.unwrap_err();
    assert_eq!(err.kind, IdentityErrorKind::Unparsable);
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_body_announced_larger_than_the_bound_is_refused_without_waiting_for_it() {
    let server = Server::start(|_| Reply::HeadThenHang {
        status: 200,
        content_length: MAX_BODY_BYTES * 8,
    })
    .await;
    let started = Instant::now();
    let err = identity(&server).userinfo("t").await.unwrap_err();
    assert_eq!(err.kind, IdentityErrorKind::Unparsable);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_body_that_is_cut_short_or_drips_is_unparsable() {
    for reply in [
        Reply::Truncated {
            status: 200,
            claimed: 500,
            sent: b"{\"sub\":\"s\"".to_vec(),
        },
        Reply::HeadThenHang {
            status: 200,
            content_length: 500,
        },
    ] {
        let server = Server::start(move |_| reply.clone()).await;
        let err = quick(&server).userinfo("t").await.unwrap_err();
        assert_eq!(err.kind, IdentityErrorKind::Unparsable);
    }
}

#[tokio::test]
async fn the_body_of_a_refused_answer_is_never_read() {
    // the server announces a body and then says nothing: a client that reads it would wait for the whole timeout
    for status in [400u16, 401, 403, 404, 500, 503] {
        let server = Server::start(move |_| Reply::HeadThenHang {
            status,
            content_length: 1000,
        })
        .await;
        let idp = quick(&server);
        let started = Instant::now();
        let a = admin();
        let _ = idp.admin_token().await;
        let _ = idp.exchange_token(&password()).await;
        let _ = idp.userinfo("t").await;
        let _ = idp.user_exists(&a, &uid()).await;
        let _ = idp.delete_user(&a, &uid()).await;
        let _ = idp.set_user_enabled(&a, &uid(), true).await;
        let _ = idp.set_platform_admin_role(&a, &uid(), true).await;
        assert!(
            started.elapsed() < Duration::from_millis(900),
            "status {status}: {:?}",
            started.elapsed()
        );
    }
}

#[tokio::test]
async fn an_endless_error_body_is_not_read_either() {
    let server = Server::start(|_| Reply::Endless { status: 500 }).await;
    let started = Instant::now();
    let err = identity(&server).admin_token().await.unwrap_err();
    assert_eq!(err.kind, IdentityErrorKind::Refused { status: 500 });
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn an_answer_that_is_not_http_at_all_is_unavailable_for_every_call() {
    for bytes in [
        b"garbage\r\n\r\n".to_vec(),
        b"HTTP/9.9 200 OK\r\n\r\n".to_vec(),
        vec![0u8; 64],
        b"HTTP/1.1 99999 X\r\n\r\n".to_vec(),
    ] {
        let server = Server::start(move |_| Reply::Raw(bytes.clone())).await;
        let idp = identity(&server);
        for (name, result) in everything(&idp).await {
            assert_eq!(
                result.expect_err(name).kind,
                IdentityErrorKind::Unavailable,
                "{name}"
            );
        }
    }
}

#[tokio::test]
async fn an_unreachable_provider_is_unavailable_at_every_step() {
    let server = Server::start(|_| Reply::status(204)).await;
    let mut s = settings(&server);
    s.issuer_url = "http://127.0.0.1:1/realms/vezha".to_string();
    let idp = identity_with(s);
    for (name, result) in everything(&idp).await {
        assert_eq!(
            result.expect_err(name).kind,
            IdentityErrorKind::Unavailable,
            "{name}"
        );
    }
    assert_eq!(idp.verify_admin_role("x.y.z").await, AdminVerdict::NotAdmin);
}

#[tokio::test]
async fn a_url_that_is_not_http_is_unavailable_not_a_panic() {
    let server = Server::start(|_| Reply::status(204)).await;
    for issuer in [
        "ftp://kc/realms/vezha",
        "not a url",
        "kc:8080/realms/vezha",
        "",
        "http://",
        "file:///realms/vezha",
    ] {
        let mut s = settings(&server);
        s.issuer_url = issuer.to_string();
        let idp = identity_with(s);
        for (name, result) in everything(&idp).await {
            assert_eq!(
                result.expect_err(name).kind,
                IdentityErrorKind::Unavailable,
                "{name} with issuer {issuer:?}"
            );
        }
    }
    assert_eq!(server.count(), 0);
}
