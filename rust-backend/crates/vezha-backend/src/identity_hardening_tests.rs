//! VEZHA-36 O3b: what the migration onto the `vezha-adapter-keycloak` adapter changes ON PURPOSE, and the properties of the new
//! wiring, each pinned through the backend's own facades (`Ports` -> the adapter -> a scripted or stub identity provider).
//!
//! The golden of the unchanged behaviour is `identity_facade_golden_tests.rs` (recorded on the reference code before the migration).
//! Here is what could NOT be in it, because the reference answered otherwise:
//!
//! * a correctly signed token with NO `iss` is `NotAdmin` (the reference checked the issuer only when the token had one);
//! * a redirect to another host is a failed call, and nothing follows it (the reference followed ten redirects to ANY host, and a 307
//!   re-sent the client secret or the password);
//! * an answer is read up to 1 MiB (the reference read without a bound);
//! * a user id is ONE percent-encoded path segment, and `""`, `.`, `..` are refused before anything is sent;
//! * no transport log line names a URL (a URL can carry `user:password@`);
//!
//! and the wiring: ONE adapter behind both identity ports, the test timeout reaching it, the order userinfo-before-verifier, the
//! watchdog's lookup logging through the watchdog's own gate only (the QA's Q1 of the O3 review), and the (step, kind) -> ApiError mapping
//! for the combinations no scripted provider can produce.

use std::sync::Arc;

use serde_json::json;
use tokio::net::TcpListener;

use crate::auth_db_outage_tests::capture_warnings;
use crate::http_harness::TestApp;
use crate::identity_facade_golden_tests::{
    ADMIN, Idp, R, Req, err, settings_for, user, user_reply, with_service,
};
use crate::idp_standing::IdpStanding;
use crate::integration::keycloak::identity_api_error;
use crate::oidc_stub::{IdentityRig, OidcStub, TokenSpec};
use crate::*;
use vezha_application::{IdentityError, IdentityErrorKind as K, IdentityStep as S};

// ---- behaviour that changed on purpose ---------------------------------------------------------------------------------------

/// F1 of the O3 review: `Validation::set_issuer` checks the issuer only when the token HAS one, and the reference never required the
/// claim, so a correctly signed token with no `iss` was an administrator. Only the provider's own key can sign such a token (Keycloak always
/// sets `iss`), so this is hardening and not a reachable hole; it is still a change of the verdict, and it is pinned here.
#[tokio::test]
async fn a_correctly_signed_token_without_an_issuer_is_not_an_admin() {
    let stub = OidcStub::start().await;
    let rig = stub.rig();
    let with = stub.mint(&TokenSpec::user("a@vezha.test").admin());
    let without = stub.mint(&TokenSpec::user("a@vezha.test").admin().without_issuer());
    assert_eq!(verify_admin_role(&rig, &with).await, AdminVerdict::Admin);
    assert_eq!(
        verify_admin_role(&rig, &without).await,
        AdminVerdict::NotAdmin,
        "the signature is the provider's and valid, the issuer claim is missing: a failed authentication"
    );
    // the same token without the role is no different (the claim, not the role, is what is missing)
    let plain = stub.mint(&TokenSpec::user("a@vezha.test").without_issuer());
    assert_eq!(
        verify_admin_role(&rig, &plain).await,
        AdminVerdict::NotAdmin
    );
}

/// F4: the redirect rule. A provider that answers 307 to ANOTHER host (here `127.0.0.2`, which listens on the very port of the first,
/// so the port rule cannot be what refuses it) is a failed call for each exchange of the facades, and the other host sees ZERO requests:
/// neither the client secret, nor the password, nor the bearer token went there.
#[tokio::test]
async fn a_redirect_to_another_host_is_a_failed_call_and_nothing_follows_it() {
    let stranger_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = stranger_hits.clone();
    let stranger = Idp::start_on("127.0.0.2", move |_| {
        counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        R::Json(
            200,
            json!({"access_token": "stolen", "sub": "x", "email": "x@y"}),
        )
    })
    .await;
    let target = format!("http://{}/stolen", stranger.addr);
    for status in [301u16, 302, 303, 307, 308] {
        let location = target.clone();
        let provider = Idp::start(move |_| R::Redirect(status, location.clone())).await;
        let rig = with_service(&provider);
        // the admin token (the client secret is in the form)
        let token = get_keycloak_admin_token(&rig)
            .await
            .expect_err("a redirect");
        assert_eq!(
            err(&token),
            "500 0x00010002 failed to authenticate with identity provider admin",
            "{status}"
        );
        // the admin calls (the bearer token)
        let created = create_keycloak_user(&rig, "admin-bearer", "a@b.test", "pw", "A B").await;
        assert_eq!(
            err(&created.unwrap_err()),
            "500 0x00010007 failed to create user in identity provider",
            "{status}"
        );
        // userinfo (the user's token) and the token endpoint (the user's password)
        let profile = fetch_oidc_profile(&rig, "user-token")
            .await
            .err()
            .expect("a redirect");
        assert_eq!(
            (profile.status.as_u16(), profile.code),
            (401, 0x0001001F),
            "{status}"
        );
        let mut form = vec![
            ("grant_type".to_string(), "password".to_string()),
            ("username".to_string(), "a@b.test".to_string()),
            ("password".to_string(), "hunter2-not-sent".to_string()),
            ("scope".to_string(), "openid".to_string()),
        ];
        let exchange = exchange_oidc_token(&rig, &mut form, "invalid credentials").await;
        assert_eq!(
            err(&exchange.err().unwrap()),
            "500 0x0001001a identity provider token exchange failed",
            "{status}"
        );
    }
    assert_eq!(
        stranger_hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the other host was never asked, by any call, for any redirect status"
    );
    assert!(stranger.requests().is_empty());
}

/// F5: an answer is read up to 1 MiB (`MAX_BODY_BYTES`), one byte more is not read. The reference read without a bound.
#[tokio::test]
async fn a_body_is_read_up_to_a_mebibyte_and_one_byte_more_is_unparsable() {
    const BOUND: usize = 1 << 20;
    // a JSON object of exactly `size` bytes
    let sized = |size: usize, head: &str| -> Vec<u8> {
        let prefix = format!(r#"{{{head},"pad":""#);
        let suffix = r#""}"#;
        let fill = size - prefix.len() - suffix.len();
        let mut body = prefix.into_bytes();
        body.extend(std::iter::repeat_n(b'x', fill));
        body.extend_from_slice(suffix.as_bytes());
        assert_eq!(body.len(), size);
        body
    };
    for (size, readable) in [(BOUND, true), (BOUND + 1, false)] {
        let token_body = sized(size, r#""access_token":"t","expires_in":60"#);
        let idp = Idp::start(move |_| R::Body(200, token_body.clone())).await;
        let got = get_keycloak_admin_token(&with_service(&idp)).await;
        match (readable, got) {
            (true, Ok(token)) => assert_eq!(token, "t"),
            (false, Err(e)) => assert_eq!(err(&e), "500 0x00010003 identity provider unavailable"),
            (readable, got) => panic!("{size} bytes: readable {readable}, got {got:?}"),
        }
        let info_body = sized(size, r#""sub":"s","email":"a@b.test""#);
        let idp = Idp::start(move |_| R::Body(200, info_body.clone())).await;
        let got = fetch_oidc_profile(&with_service(&idp), "tok").await;
        match (readable, got) {
            (true, Ok(profile)) => assert_eq!(profile.sub, "s"),
            (false, Err(e)) => assert_eq!((e.status.as_u16(), e.code), (401, 0x00010020)),
            (readable, got) => panic!(
                "{size} bytes: readable {readable}, got {:?}",
                got.map(|p| p.sub)
            ),
        }
    }
}

/// F7: a user id is one percent-encoded path segment; the ids that would walk the path are refused before anything is sent.
#[tokio::test]
async fn a_user_id_is_one_path_segment_and_the_dot_names_are_refused_before_anything_is_sent() {
    let idp = Idp::start(|_| R::Status(204)).await;
    let rig = with_service(&idp);
    for id in ["", ".", ".."] {
        let refused = keycloak_user_exists(&rig, "tok", id).await.unwrap_err();
        assert_eq!(
            err(&refused),
            "500 0x00010010 failed to query user in identity provider",
            "{id:?}"
        );
        let refused = keycloak_set_user_enabled(&rig, "tok", id, false)
            .await
            .unwrap_err();
        assert_eq!(
            err(&refused),
            "500 0x0001000c failed to update user in identity provider",
            "{id:?}"
        );
        let refused = keycloak_delete_user(&rig, "tok", id).await.unwrap_err();
        assert_eq!(
            err(&refused),
            "500 0x0001000e failed to delete user in identity provider",
            "{id:?}"
        );
        let refused = keycloak_set_platform_admin_role(&rig, "tok", id, true)
            .await
            .unwrap_err();
        assert_eq!(
            err(&refused),
            "500 0x00010035 failed to update user in identity provider",
            "{id:?}"
        );
    }
    assert!(
        idp.requests().is_empty(),
        "nothing was sent for them: {:?}",
        idp.requests().len()
    );

    keycloak_set_user_enabled(&rig, "tok", "a/b?x#y", true)
        .await
        .expect("sent");
    keycloak_delete_user(&rig, "tok", "0f8fad5b-d9cb-469f-a165-70867728950e")
        .await
        .expect("sent");
    let paths: Vec<String> = idp.requests().iter().map(|r| r.path.clone()).collect();
    assert_eq!(
        paths,
        [
            format!("{ADMIN}/users/a%2Fb%3Fx%23y"),
            format!("{ADMIN}/users/0f8fad5b-d9cb-469f-a165-70867728950e"),
        ],
        "an odd id is ONE segment, a UUID is unchanged"
    );
}

/// F8: no transport error line names a URL (reqwest prints it, and a URL can carry `user:password@`). The URL here is the issuer with
/// credentials in it; the line says what failed and nothing of where.
#[tokio::test]
async fn a_transport_error_line_names_no_url_and_no_credentials() {
    let (log, _guard) = capture_warnings();
    let closed = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    };
    let rig = IdentityRig::build(settings_for(
        &format!("http://pw-user:pw-secret-9@{closed}"),
        |_| {},
    ));
    let _ = get_keycloak_admin_token(&rig)
        .await
        .expect_err("nothing listens");
    let _ = fetch_oidc_profile(&rig, "tok")
        .await
        .err()
        .expect("nothing listens");
    let text = log.text();
    assert!(
        text.contains("failed to obtain Keycloak admin token"),
        "{text}"
    );
    assert!(
        text.contains("failed to call OIDC userinfo endpoint"),
        "{text}"
    );
    // (the socket address of a refused connection is in reqwest's error chain; the URL, with its path and credentials, is not)
    for forbidden in [
        "pw-secret-9",
        "pw-user",
        "/realms/",
        "http://",
        "protocol/openid-connect",
    ] {
        assert!(
            !text.contains(forbidden),
            "{forbidden:?} in the log: {text}"
        );
    }
}

// ---- the wiring --------------------------------------------------------------------------------------------------------------

/// The composition root builds ONE adapter and puts the same `Arc` behind both identity ports of the state (so the key-set cache and the
/// HTTP client are shared by the admin side and the verifier); every other port is not wired.
#[tokio::test]
async fn one_adapter_is_behind_both_identity_ports_of_the_state() {
    let app = TestApp::unconnected().await;
    let ports = &app.state.ports;
    let admin = Arc::as_ptr(&ports.identity_admin) as *const ();
    let verifier = Arc::as_ptr(&ports.token_verifier) as *const ();
    assert_eq!(admin, verifier, "the same allocation behind both ports");
    // and it is the adapter, wired: a call reaches the stub (the unwired placeholder would fail with `NotWired`)
    let token = ports
        .identity_admin
        .admin_token()
        .await
        .expect("the adapter answers");
    assert!(!token.token.is_empty());
    // and the verifier side is the same adapter: it decides a token against the stub's key set
    let stub_token = app.stub.mint(&TokenSpec::user("one@vezha.test").admin());
    assert_eq!(
        ports.token_verifier.verify_admin_role(&stub_token).await,
        AdminVerdict::Admin
    );
}

/// The adapter is built from the settings in the composition root: the call bound is `OIDC_HTTP_TIMEOUT` (300 s in a test process, which
/// the cfg(test) constant must carry to the adapter), the leeway of the local check is the library's 60 s STATED, the lifetime and the
/// audiences are the settings'; the handlers' view of the configuration (what `AppState::oidc` holds) is the adapter's own.
#[tokio::test]
async fn the_settings_reach_the_adapter_whole() {
    let stub = OidcStub::start().await;
    let rig = stub.rig_with(&[("OIDC_AUDIENCE", "a, b"), ("OIDC_JWKS_TTL_SECONDS", "120")]);
    let config = rig.identity.config();
    assert_eq!(config.http_timeout(), OIDC_HTTP_TIMEOUT);
    assert_eq!(
        config.http_timeout(),
        StdDuration::from_secs(300),
        "the test profile's bound, not the production 10 s"
    );
    assert_eq!(
        config.token_leeway(),
        vezha_adapter_keycloak::DEFAULT_TOKEN_LEEWAY
    );
    assert_eq!(config.jwks_ttl(), StdDuration::from_secs(120));
    assert_eq!(config.audiences(), ["a".to_string(), "b".to_string()]);
    assert_eq!(rig.oidc.issuer_url, config.issuer_url());
    assert_eq!(rig.oidc.external_issuer_url, config.external_issuer_url());
    assert_eq!(rig.oidc.client_id, crate::oidc_stub::CLIENT_ID);
}

/// Q6 / Q8 of the O3 review: `fetch_oidc_profile` (userinfo, which the provider answers 401 for a token it did not sign) runs BEFORE
/// `verify_admin_role` on every path, so only a token the provider accepts reaches the key-set cache (an ID token is an `Admin` to the
/// local check, and the budget of forced refetches is reachable only through the provider's own acceptance). Behaviour: a request whose
/// token the provider refuses never makes the verifier fetch the key set.
#[tokio::test]
async fn a_token_the_provider_refuses_never_reaches_the_verifier() {
    let app = TestApp::unconnected().await;
    let (_admin, rogue) = app.stub.admin_and_rogue_tokens("order@vezha.test");
    for _ in 0..3 {
        let (status, body) = app.request("GET", "/api/auth/me", Some(&rogue)).await;
        assert_eq!(
            (status.as_u16(), body["code"].as_str()),
            (401, Some("0x0001001E")),
            "{body}"
        );
    }
    assert_eq!(
        app.stub.jwks_hits(),
        0,
        "the key set was never fetched: userinfo refused the token first"
    );
    assert!(app.stub.userinfo_hits() >= 3);
}

/// The same order as source: in the function that serves every authenticated request `fetch_oidc_profile` comes before the user sync
/// that calls the verifier; the login does the same; and `verify_admin_role` is called from exactly one place (the user sync), never from a
/// handler, never before the profile.
#[test]
fn the_order_is_userinfo_then_the_verifier_in_the_source() {
    // (read as LF: the end marker below is a line break)
    let support = &include_str!("http/auth_support.rs").replace("\r\n", "\n");
    let body_of = |text: &str, signature: &str| -> String {
        let start = text
            .find(signature)
            .unwrap_or_else(|| panic!("{signature}"));
        let rest = &text[start..];
        let end = rest.find("\n}\n").expect("the end of the function");
        rest[..end].to_owned()
    };
    let by_token = body_of(
        support,
        "pub(crate) async fn ensure_oidc_user_for_access_token(",
    );
    let profile = by_token.find("fetch_oidc_profile(").expect("userinfo");
    let sync = by_token
        .find("ensure_oidc_user_for_profile(")
        .expect("the sync");
    assert!(
        profile < sync,
        "userinfo before the sync (and so before the verifier)"
    );
    let login = body_of(
        &include_str!("http/auth.rs").replace("\r\n", "\n"),
        "pub(crate) async fn login_oidc(",
    );
    let (profile, sync) = (
        login.find("fetch_oidc_profile(").expect("userinfo"),
        login
            .find("ensure_oidc_user_for_profile(")
            .expect("the sync"),
    );
    assert!(
        profile < sync,
        "the login reads the profile before the sync"
    );
    // the verifier: two call sites, both inside `ensure_oidc_user_db`, nowhere else in the production source
    let db = support
        .find("pub(crate) async fn ensure_oidc_user_db(")
        .expect("ensure_oidc_user_db");
    let db_end = db
        + support[db..]
            .find("\n}\n")
            .expect("the end of ensure_oidc_user_db");
    // every spelling of a call (any argument), the facade's own definition and its one call of the PORT apart
    let calls: Vec<usize> = support
        .match_indices("verify_admin_role(")
        .map(|(at, _)| at)
        .filter(|at| {
            !support[..*at].ends_with("async fn ") && !support[..*at].ends_with("token_verifier.")
        })
        .collect();
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert!(
        calls.iter().all(|at| *at > db && *at < db_end),
        "the verifier is called only inside ensure_oidc_user_db: {calls:?} (it is {db}..{db_end})"
    );
    // and not from the function that serves every authenticated request, nor from the login, before the profile was read
    assert!(!by_token.contains("verify_admin_role"));
    assert!(!login.contains("verify_admin_role"));
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut stack = vec![src];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            let is_test_file = name.contains("test")
                || name == "oidc_stub.rs"
                || name.starts_with("qa")
                || name == "tests.rs";
            let in_test_dir = path
                .components()
                .any(|c| c.as_os_str().to_string_lossy().contains("tests"));
            if !name.ends_with(".rs") || is_test_file || in_test_dir || name == "auth_support.rs" {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(
                !text.contains("verify_admin_role("),
                "{} calls the verifier: only the user sync in auth_support.rs may",
                path.display()
            );
        }
    }
}

// ---- the watchdog: one warning, not one error per lookup (Q1) -------------------------------------------------------------

/// Q1 of the O3 review: the watchdog asks for EVERY user with an open session on EVERY tick; the adapter's `user_account` is QUIET (it
/// writes no log line of its own) and the watchdog logs through its own gate, one warning per 5 minutes. With the provider answering 500,
/// 401, unreachable or a body that is not a user, thirty lookups make ONE line each (the watchdog's), and no `error!` of the adapter.
#[tokio::test]
async fn an_outage_costs_the_watchdog_one_warning_and_no_error_line_per_lookup() {
    let cases: Vec<(&str, R, &str)> = vec![
        (
            "a 500",
            R::Status(500),
            "the identity provider answered a failure status",
        ),
        ("a 403", R::Status(403), "the admin token was refused"),
        ("no answer", R::Drop, "the identity provider is unreachable"),
    ];
    for (name, reply, what) in cases {
        let idp = Idp::start(user_reply(reply)).await;
        let standing = IdpStanding::new();
        // (the rig first: building it writes the startup warning about OIDC_AUDIENCE, which is not what is counted)
        let rig = with_service(&idp);
        let (log, _guard) = capture_warnings();
        for n in 0..30 {
            standing.account(&rig, user(1000 + n)).await;
        }
        let text = log.text();
        let ours = text
            .matches("could not say whether an open session's account is still enabled")
            .count();
        assert_eq!(ours, 1, "{name}: one warning for 30 lookups: {text}");
        assert!(
            text.contains(what),
            "{name}: the warning names what happened: {text}"
        );
        for noise in [
            "Keycloak user lookup failed",
            "failed to query Keycloak user",
            "failed to parse the Keycloak user",
        ] {
            assert!(
                !text.contains(noise),
                "{name}: the adapter wrote {noise:?} per lookup: {text}"
            );
        }
    }
    // a body that is not a user: no line at all, as before (the realm ANSWERED)
    let idp = Idp::start(user_reply(R::Text(200, "<html>"))).await;
    let standing = IdpStanding::new();
    let rig = with_service(&idp);
    let (log, _guard) = capture_warnings();
    for n in 0..30 {
        standing.account(&rig, user(2000 + n)).await;
    }
    assert_eq!(log.text(), "", "a 200 that is not a user is silent");
    // the admin token cannot be had: asked once per retry window, and the line is the adapter's one for that call
    let idp = Idp::start(|_| R::Status(401)).await;
    let standing = IdpStanding::new();
    let rig = with_service(&idp);
    let (log, _guard) = capture_warnings();
    for n in 0..30 {
        standing.account(&rig, user(3000 + n)).await;
    }
    assert_eq!(
        idp.requests().len(),
        1,
        "one token request in the retry window, not one per user"
    );
    assert_eq!(
        log.text()
            .matches("Keycloak admin token request failed")
            .count(),
        1,
        "{}",
        log.text()
    );
    assert_eq!(
        log.text()
            .matches("could not say whether an open session's account is still enabled")
            .count(),
        1
    );
}

/// N1 of the O3b QA: a field the handler's form does not hold is LEFT OUT of the token form, as the reference's form (the fields as
/// given) did. A real Keycloak refuses `scope=` (empty) with a 401 where it accepts the form without the field; the facade's empty
/// fields turned the second into the first. The three grants the handlers build are unchanged byte for byte (the golden).
#[tokio::test]
async fn a_scope_or_verifier_the_form_does_not_hold_is_left_out_of_the_token_form() {
    fn tokens(_: &Req) -> R {
        R::Json(
            200,
            json!({"access_token": "a", "refresh_token": "r", "expires_in": 300}),
        )
    }
    let form_of = |fields: &[(&str, &str)]| -> Vec<(String, String)> {
        fields
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    };
    for (name, fields, sent) in [
        (
            "a password grant without a scope",
            vec![
                ("grant_type", "password"),
                ("username", "ada@example.test"),
                ("password", "pw"),
            ],
            "grant_type=password&username=ada%40example.test&password=pw&client_id=vezha-api",
        ),
        (
            "a code grant without a verifier",
            vec![
                ("grant_type", "authorization_code"),
                ("code", "c"),
                ("redirect_uri", "http://x/cb"),
            ],
            "grant_type=authorization_code&code=c&redirect_uri=http%3A%2F%2Fx%2Fcb&client_id=vezha-api",
        ),
        (
            "a password grant with a scope (the handler's form)",
            vec![
                ("grant_type", "password"),
                ("username", "ada@example.test"),
                ("password", "pw"),
                ("scope", "openid profile email"),
            ],
            "grant_type=password&username=ada%40example.test&password=pw&scope=openid+profile+email&client_id=vezha-api",
        ),
        (
            "a code grant with a verifier (the handler's form)",
            vec![
                ("grant_type", "authorization_code"),
                ("code", "c"),
                ("code_verifier", "v"),
                ("redirect_uri", "http://x/cb"),
            ],
            "grant_type=authorization_code&code=c&code_verifier=v&redirect_uri=http%3A%2F%2Fx%2Fcb&client_id=vezha-api",
        ),
    ] {
        let idp = Idp::start(tokens).await;
        let mut form = form_of(&fields);
        exchange_oidc_token(&with_service(&idp), &mut form, "caller text")
            .await
            .unwrap_or_else(|e| panic!("{name}: {}", err(&e)));
        let requests = idp.requests();
        assert_eq!(requests.len(), 1, "{name}");
        assert_eq!(requests[0].body, sent, "{name}");
    }
}

/// N8 of the O3b QA: the one warning says WHICH failure it was. An outage of the identity provider is attributable from the log to
/// a 401 / 403 (the token), a 429 or a 5xx (the provider), or no status at all (no answer): the line carries the HTTP status of a
/// refused call, and never the URL, a body or a credential. The 5-minute gate stays: thirty lookups, one line.
#[tokio::test]
async fn the_watchdogs_warning_carries_the_status_of_a_refused_call_and_never_a_url_or_credential()
{
    let cases: Vec<(&str, R, Option<u16>)> = vec![
        ("a 500", R::Status(500), Some(500)),
        ("a 503", R::Status(503), Some(503)),
        ("a 429", R::Status(429), Some(429)),
        ("a 403", R::Status(403), Some(403)),
        ("a 401", R::Status(401), Some(401)),
        ("no answer", R::Drop, None),
    ];
    for (name, reply, status) in cases {
        let idp = Idp::start(user_reply(reply)).await;
        let standing = IdpStanding::new();
        let rig = with_service(&idp);
        let (log, _guard) = capture_warnings();
        for n in 0..30 {
            standing.account(&rig, user(4000 + n)).await;
        }
        let text = log.text();
        let ours: Vec<&str> = text
            .lines()
            .filter(|line| {
                line.contains("could not say whether an open session's account is still enabled")
            })
            .collect();
        assert_eq!(ours.len(), 1, "{name}: one warning for 30 lookups: {text}");
        match status {
            Some(status) => assert!(
                ours[0].contains(&format!("status={status}")),
                "{name}: the warning carries the status: {}",
                ours[0]
            ),
            None => assert!(
                !ours[0].contains("status="),
                "{name}: no answer, no status: {}",
                ours[0]
            ),
        }
        for secret in [idp.origin(), "http".to_string(), "127.0.0.1".to_string()] {
            assert!(
                !ours[0].contains(&secret),
                "{name}: the warning names no URL: {}",
                ours[0]
            );
        }
    }
    // the admin token refused: the status of THAT call
    let idp = Idp::start(|_| R::Status(401)).await;
    let standing = IdpStanding::new();
    let rig = with_service(&idp);
    let (log, _guard) = capture_warnings();
    standing.account(&rig, user(5000)).await;
    let text = log.text();
    let line = text
        .lines()
        .find(|line| {
            line.contains("could not say whether an open session's account is still enabled")
        })
        .unwrap_or_else(|| panic!("a warning: {text}"));
    assert!(line.contains("status=401"), "{line}");
}

/// The other calls of the port keep their one line per failure (the sync loop's `user_exists` is NOT quiet).
#[tokio::test]
async fn the_users_sync_calls_still_log_their_failures() {
    let (log, _guard) = capture_warnings();
    let idp = Idp::start(|_| R::Status(503)).await;
    let rig = with_service(&idp);
    let _ = keycloak_user_exists(&rig, "tok", "u-1").await;
    let _ = keycloak_set_user_enabled(&rig, "tok", "u-1", false).await;
    let text = log.text();
    assert!(text.contains("Keycloak user lookup failed"), "{text}");
    assert!(text.contains("Keycloak set user enabled failed"), "{text}");
}

// ---- the mapping for the combinations no scripted provider produces ------------------------------------------------------------

/// `identity_api_error` is total, and `InvalidInput` reads as the refused row of its step, a port that is not wired as the unavailable
/// row, a `Rejected` or a `Conflict` at a step that does not know it as the refused row.
#[test]
fn the_mapping_is_total_and_reads_the_odd_kinds_like_their_neighbours() {
    let steps = [
        S::AdminToken,
        S::CreateUser,
        S::SetPassword,
        S::SetUserEnabled,
        S::DeleteUser,
        S::RoleLookup,
        S::RoleMapping,
        S::UserLookup,
        S::TokenExchange,
        S::Userinfo,
    ];
    let wired = vezha_application::NotWired {
        port: "identity_admin",
        operation: "admin_token",
    };
    let refused = K::Refused { status: 500 };
    for step in steps {
        let of = |kind: K| {
            let e = identity_api_error(IdentityError::new(step, kind));
            (e.status.as_u16(), e.code, e.message)
        };
        assert_eq!(
            of(K::InvalidInput),
            of(refused),
            "{step:?}: InvalidInput is the refused row"
        );
        assert_eq!(
            of(K::NotWired(wired)),
            of(K::Unavailable),
            "{step:?}: a port not wired is the unavailable row"
        );
        if !matches!(step, S::TokenExchange | S::Userinfo | S::CreateUser) {
            assert_eq!(of(K::Rejected), of(refused), "{step:?}");
            assert_eq!(of(K::Conflict), of(refused), "{step:?}");
        }
    }
    // the rows the three special steps give
    let userinfo = |kind| {
        let e = identity_api_error(IdentityError::new(S::Userinfo, kind));
        (e.status.as_u16(), e.code)
    };
    assert_eq!(
        userinfo(K::Unavailable),
        (401, 0x0001001D),
        "no answer is a 401 to the caller's token, not a 500"
    );
    assert_eq!(userinfo(K::NotWired(wired)), (401, 0x0001001D));
    assert_eq!(userinfo(K::InvalidInput), (401, 0x0001001F));
    assert_eq!(
        userinfo(K::Rejected),
        (401, 0x0001001E),
        "the provider does not accept the token"
    );
    let created = identity_api_error(IdentityError::new(S::CreateUser, K::Conflict));
    assert_eq!(
        (created.status.as_u16(), created.code),
        (409, 0x00010006),
        "the 409 is the registration's conflict answer"
    );
    let token_rejected = identity_api_error(IdentityError::new(S::TokenExchange, K::Rejected));
    assert_eq!(
        (token_rejected.status.as_u16(), token_rejected.code),
        (401, codes::ERR_INVALID_CREDENTIALS)
    );
}

/// The 409 of a registration is the facade's answer (an existing address), not a refusal.
#[tokio::test]
async fn an_existing_address_is_a_conflict_answer() {
    let idp = Idp::start(|r| {
        if r.method == "POST" {
            R::Status(409)
        } else {
            R::Status(204)
        }
    })
    .await;
    let got = create_keycloak_user(&with_service(&idp), "tok", "a@b.test", "pw", "A B").await;
    assert_eq!(
        err(&got.unwrap_err()),
        "409 0x00010006 user with this email already exists"
    );
    assert_eq!(
        idp.requests().len(),
        1,
        "the password is never set for an address that exists"
    );
}

/// A grant the facade cannot map (not one the handlers build) sends nothing and fails as a refused exchange.
#[tokio::test]
async fn a_form_that_is_no_known_grant_sends_nothing() {
    let idp =
        Idp::start(|_| R::Json(200, json!({"access_token": "a", "refresh_token": "r"}))).await;
    let mut form = vec![("grant_type".to_string(), "client_credentials".to_string())];
    let got = exchange_oidc_token(&with_service(&idp), &mut form, "x").await;
    assert_eq!(
        err(&got.err().unwrap()),
        "500 0x0001001a identity provider token exchange failed"
    );
    assert!(idp.requests().is_empty());
}
