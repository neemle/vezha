//! VEZHA-36 O3 QA: the attacks the dev's suites do not make (the independent review, `## VEZHA-36 O3 QA and TL review` in
//! `rust-backend/TESTING.md`): token headers that name another key source (`jku`, `x5u`, `x5c`, `jwk`), the use / `key_ops` / `alg`
//! of a published key, an ES256 header over an RSA key, a sustained flood of made-up key ids before a rotation, the exotic
//! spellings of a redirect target, a protocol-relative `Location`, the compressed answers no call asks for, and a few more ids for the
//! path segment. Where the adapter behaves like the reference but not like one would write today, the test PINS it (`pinned:` in the
//! name) so that a change is a decision, not an accident.

mod common;

use std::time::Duration;

use common::{
    KeySet, PRIMARY, PRIMARY_KID, ROGUE, ROGUE_KID, Reply, Server, claims, identity,
    identity_clocked, identity_with, jwks, mint, now, settings,
};
use jsonwebtoken::{EncodingKey, Header};
use serde_json::{Value, json};
use vezha_adapter_keycloak::{JWKS_UNKNOWN_KID_BURST, JWKS_UNKNOWN_KID_WINDOW, redirect_allowed};
use vezha_application::{
    AdminToken, AdminVerdict, IdentityAdmin, IdentityErrorKind, IdentityStep, IdentityUserId,
    TokenGrant, TokenVerifier,
};

fn admin() -> AdminToken {
    AdminToken {
        token: "qa-admin-bearer".to_string(),
        expires_in: None,
    }
}

/// A token whose header is exactly `header` (a JSON object) and whose claims are `claims`, signed RS256 with `key`.
fn mint_with_header(header: Value, key: &common::TestKey, claims: &Value) -> String {
    let header: Header = serde_json::from_value(header).expect("a header jsonwebtoken reads");
    jsonwebtoken::encode(
        &header,
        claims,
        &EncodingKey::from_rsa_pem(key.private_pem.as_bytes()).expect("key"),
    )
    .expect("sign")
}

// ------------------------------------------------------------------------------------------------------- header injection

#[tokio::test]
async fn a_header_that_names_another_key_source_is_never_followed_and_never_trusted() {
    let ks = KeySet::start(&[(PRIMARY_KID, &PRIMARY)]).await;
    // a server the token's `jku` / `x5u` point at: it publishes the ROGUE key as the key of PRIMARY_KID
    let attacker = Server::start(|_| Reply::ok_json(&jwks(&[(PRIMARY_KID, &ROGUE)]))).await;
    let idp = identity_with(settings(&ks.server));
    let url = format!("{}/keys", attacker.origin());
    let rogue_jwk = json!({ "kty": "RSA", "n": ROGUE.n, "e": ROGUE.e, "kid": PRIMARY_KID });
    let headers = |kid: &str| {
        vec![
            json!({ "typ": "JWT", "alg": "RS256", "kid": kid, "jku": url }),
            json!({ "typ": "JWT", "alg": "RS256", "kid": kid, "x5u": url }),
            json!({ "typ": "JWT", "alg": "RS256", "kid": kid, "jwk": rogue_jwk }),
            json!({ "typ": "JWT", "alg": "RS256", "kid": kid, "x5c": ["MIIB", "MIIC"] }),
            json!({ "typ": "JWT", "alg": "RS256", "kid": kid, "jku": url, "x5u": url, "jwk": rogue_jwk }),
        ]
    };
    let admin_claims = ks.claims(&["platform-admin"]);
    // signed by the ROGUE key, naming the published kid or its own: never an admin, whatever the header carries
    for kid in [PRIMARY_KID, ROGUE_KID] {
        for header in headers(kid) {
            let token = mint_with_header(header.clone(), &ROGUE, &admin_claims);
            assert_eq!(
                idp.verify_admin_role(&token).await,
                AdminVerdict::NotAdmin,
                "{header}"
            );
        }
    }
    // signed by the REAL key with the same headers: the extra members change nothing (still an admin)
    for header in headers(PRIMARY_KID) {
        let token = mint_with_header(header.clone(), &PRIMARY, &admin_claims);
        assert_eq!(
            idp.verify_admin_role(&token).await,
            AdminVerdict::Admin,
            "{header}"
        );
    }
    assert_eq!(
        attacker.count(),
        0,
        "the verifier followed a header URL: {:?}",
        attacker.requests()
    );
}

// ------------------------------------------------------------------------------------------------------- the published key

async fn keyset_with(entry: Value) -> (Server, vezha_adapter_keycloak::KeycloakIdentity) {
    let doc = json!({ "keys": [entry] });
    let server = Server::start(move |req| {
        if req.path() == "/realms/vezha/protocol/openid-connect/certs" {
            Reply::ok_json(&doc)
        } else {
            Reply::status(404)
        }
    })
    .await;
    let idp = identity(&server);
    (server, idp)
}

#[tokio::test]
async fn pinned_a_published_rsa_key_verifies_whatever_its_use_key_ops_or_alg_say() {
    // (The name is the O3 QA's and is kept so the test list only grows: since N5 the `use` of the name is read, see below.)
    // Keycloak publishes an RSA-OAEP ENCRYPTION key next to its RS256 signing key (`use: enc`). The reference code and the adapter
    // kept every RSA key with a kid, n and e: the entry's `use`, `key_ops` and `alg` were not read. Since the N5 fix of the O3b
    // integration the adapter reads `use`: a key published for encryption is skipped (a set holding nothing else is "could not
    // verify"; `a_key_published_for_encryption_never_verifies_a_token` pins the rest). `key_ops` and `alg` are still not read
    // (Q5: nothing can sign with the encryption key but the realm itself); they are pinned so that a stricter reading is a decision.
    for (label, extra, expected) in [
        (
            "use enc",
            json!({ "use": "enc", "alg": "RSA-OAEP" }),
            AdminVerdict::Unknown,
        ),
        (
            "key_ops encrypt",
            json!({ "key_ops": ["encrypt"] }),
            AdminVerdict::Admin,
        ),
        (
            "alg RS512",
            json!({ "alg": "RS512", "use": "sig" }),
            AdminVerdict::Admin,
        ),
        ("no use, no alg", json!({}), AdminVerdict::Admin),
    ] {
        let mut entry = json!({ "kid": PRIMARY_KID, "kty": "RSA", "n": PRIMARY.n, "e": PRIMARY.e });
        for (k, v) in extra.as_object().unwrap() {
            entry[k] = v.clone();
        }
        let (server, idp) = keyset_with(entry).await;
        let token = mint(
            &PRIMARY,
            PRIMARY_KID,
            &claims(
                &format!("{}/realms/vezha", server.origin()),
                &["platform-admin"],
            ),
        );
        assert_eq!(idp.verify_admin_role(&token).await, expected, "{label}");
    }
}

#[tokio::test]
async fn an_ec_or_other_family_header_over_an_rsa_key_is_refused() {
    let ks = KeySet::start(&[(PRIMARY_KID, &PRIMARY)]).await;
    let idp = identity_with(settings(&ks.server));
    let admin_claims = ks.claims(&["platform-admin"]);
    // the algorithm of the header must be RS256: an ES / EdDSA / HMAC header is refused whatever the signature bytes are
    for alg in [
        "ES256", "ES384", "EdDSA", "HS256", "HS384", "HS512", "RS384", "PS256", "none", "RS256 ",
        "rs256", "",
    ] {
        let header = format!(r#"{{"typ":"JWT","alg":"{alg}","kid":"{PRIMARY_KID}"}}"#);
        let payload = admin_claims.to_string();
        let signed = mint(&PRIMARY, PRIMARY_KID, &admin_claims);
        let signature = signed.rsplit('.').next().unwrap();
        let token = format!(
            "{}.{}.{signature}",
            common::b64url(header.as_bytes()),
            common::b64url(payload.as_bytes())
        );
        assert_eq!(
            idp.verify_admin_role(&token).await,
            AdminVerdict::NotAdmin,
            "alg {alg:?}"
        );
    }
}

// ------------------------------------------------------------------------------------------------------- the kid budget

#[tokio::test]
async fn pinned_a_flood_of_made_up_kids_delays_the_pickup_of_a_rotated_key_by_at_most_one_window() {
    // The attacker (someone whose tokens reach `verify_admin_role` without a userinfo check in front of it) spends the budget of
    // the window BEFORE the provider rotates its key. The rotated key's tokens are `Unknown` (not elevated, nothing written) until
    // the window is over; the first lookup after it forces the refetch that picks the new key up. The delay is bounded by the
    // window (60 s), not by the key set's lifetime. (In the backend the userinfo call precedes the check, so only a token the
    // provider accepts gets here.)
    let ks = KeySet::start(&[(PRIMARY_KID, &PRIMARY)]).await;
    let (idp, clock) = identity_clocked(settings(&ks.server));
    let t = |kid: &str, key: &common::TestKey| mint(key, kid, &ks.claims(&["platform-admin"]));
    assert_eq!(
        idp.verify_admin_role(&t(PRIMARY_KID, &PRIMARY)).await,
        AdminVerdict::Admin
    );
    for n in 0..JWKS_UNKNOWN_KID_BURST {
        assert_eq!(
            idp.verify_admin_role(&t(&format!("junk-{n}"), &ROGUE))
                .await,
            AdminVerdict::NotAdmin
        );
    }
    let fetched = ks.fetches();
    ks.publish(&[("kid-new", &ROGUE)]);
    let rotated = t("kid-new", &ROGUE);
    clock.advance(Duration::from_secs(1));
    assert_eq!(
        idp.verify_admin_role(&rotated).await,
        AdminVerdict::Unknown,
        "the budget of the window is spent"
    );
    clock.advance(JWKS_UNKNOWN_KID_WINDOW - Duration::from_secs(3));
    assert_eq!(
        idp.verify_admin_role(&rotated).await,
        AdminVerdict::Unknown,
        "still inside the window"
    );
    assert_eq!(
        ks.fetches(),
        fetched,
        "no call to the provider in the window"
    );
    clock.advance(Duration::from_secs(3));
    assert_eq!(
        idp.verify_admin_role(&rotated).await,
        AdminVerdict::Admin,
        "the window is over: one refetch picks the rotated key up"
    );
    assert_eq!(ks.fetches(), fetched + 1);
}

// ------------------------------------------------------------------------------------------------------- redirect spellings

fn url(s: &str) -> reqwest::Url {
    reqwest::Url::parse(s).unwrap_or_else(|e| panic!("{s}: {e}"))
}

#[test]
fn redirect_allowed_over_the_exotic_spellings_of_a_host() {
    let from = url("http://kc.internal:8080/realms/vezha/protocol/openid-connect/token");
    // (target, allowed)
    for (to, allowed) in [
        // the same host, spelled the same way
        ("http://kc.internal:8080/x", true),
        ("http://KC.INTERNAL:8080/x", true),
        ("http://kc.internal:8080", true),
        // a userinfo part: the HOST is what follows the `@`, and a URL with credentials is refused outright
        ("http://kc.internal@evil.test:8080/x", false),
        ("http://evil.test@kc.internal:8080/x", false),
        ("http://:pw@kc.internal:8080/x", false),
        // another port, the default port spelled out, another scheme
        ("http://kc.internal:8081/x", false),
        ("http://kc.internal/x", false),
        ("http://kc.internal:80/x", false),
        ("ftp://kc.internal:8080/x", false),
        ("ws://kc.internal:8080/x", false),
        // a trailing dot is another name to this rule (conservative: refused)
        ("http://kc.internal.:8080/x", false),
        // an address is not the name it belongs to
        ("http://10.0.0.5:8080/x", false),
        ("http://localhost:8080/x", false),
        // a name that merely starts or ends like the host
        ("http://kc.internal.evil.test:8080/x", false),
        ("http://evil-kc.internal:8080/x", false),
        ("http://xkc.internal:8080/x", false),
    ] {
        assert_eq!(redirect_allowed(&from, &url(to)), allowed, "{to}");
    }
    // the address families normalise before the comparison: every spelling of one address is the same host (and so is allowed)
    let v4 = url("http://127.0.0.1:9000/a");
    for (to, allowed) in [
        ("http://127.0.0.1:9000/b", true),
        ("http://127.1:9000/b", true),
        ("http://2130706433:9000/b", true),
        ("http://0x7f.0.0.1:9000/b", true),
        ("http://127.0.0.1.:9000/b", true),
        ("http://127.0.0.2:9000/b", false),
        ("http://[::1]:9000/b", false),
        ("http://[::ffff:127.0.0.1]:9000/b", false),
    ] {
        assert_eq!(redirect_allowed(&v4, &url(to)), allowed, "{to}");
    }
    let v6 = url("http://[::1]:9000/a");
    for (to, allowed) in [
        ("http://[::1]:9000/b", true),
        ("http://[0:0:0:0:0:0:0:1]:9000/b", true),
        ("http://[0000::0001]:9000/b", true),
        ("http://[::2]:9000/b", false),
        ("http://127.0.0.1:9000/b", false),
    ] {
        assert_eq!(redirect_allowed(&v6, &url(to)), allowed, "{to}");
    }
}

#[test]
fn pinned_an_http_to_https_upgrade_of_the_same_host_may_name_any_port() {
    // The doc comment of `redirect_allowed` says "the default port of an http -> https upgrade"; the rule is "the same host, https,
    // whatever the port" (8443 is the usual shape of an upgrade). The stranger is still the same host, over TLS; pinned.
    let from = url("http://kc.internal:8080/a");
    for (to, allowed) in [
        ("https://kc.internal/b", true),
        ("https://kc.internal:443/b", true),
        ("https://kc.internal:8443/b", true),
        ("https://kc.internal:22/b", true),
        ("https://kc.internal:6379/b", true),
        ("https://other.internal:8443/b", false),
    ] {
        assert_eq!(redirect_allowed(&from, &url(to)), allowed, "{to}");
    }
    // and never back down, whatever the host and port
    let secure = url("https://kc.internal/a");
    for to in [
        "http://kc.internal/b",
        "http://kc.internal:443/b",
        "http://kc.internal:80/b",
        "https://kc.internal:8443/b",
        "https://kc.internal.:443/b",
    ] {
        assert!(!redirect_allowed(&secure, &url(to)), "{to}");
    }
}

#[tokio::test]
async fn a_protocol_relative_location_to_another_host_is_not_followed_and_a_relative_one_is() {
    // `//127.0.0.2:P/x` is resolved against the scheme of the request: another HOST on the very port of the provider
    // (the pair is made by a helper that retries when `127.0.0.1` already holds the stranger's port: QA of G1e)
    let (provider, stranger) = Server::stranger_and_provider_on_one_port(
        || {
            |_: &common::Request| {
                Reply::ok_json(&json!({"access_token": "stolen", "sub": "s", "id": "x"}))
            }
        },
        |stranger: &Server| {
            let port = stranger.addr.port();
            move |_: &common::Request| Reply::redirect(307, &format!("//127.0.0.2:{port}/stolen"))
        },
    )
    .await;
    let idp = identity(&provider);
    let err = idp.admin_token().await.expect_err("a 307 to another host");
    assert_eq!(
        (err.step, err.kind),
        (
            IdentityStep::AdminToken,
            IdentityErrorKind::Refused { status: 307 }
        )
    );
    assert_eq!(stranger.count(), 0, "{:?}", stranger.requests());

    // a relative `Location` stays on the provider and is followed (a GET with the bearer)
    let provider = Server::start(|req| match req.path() {
        "/admin/realms/vezha/users/u-1" => {
            Reply::redirect(302, "/admin/realms/vezha/users/u-1/moved")
        }
        "/admin/realms/vezha/users/u-1/moved" => Reply::ok_json(&json!({"id": "u-1"})),
        _ => Reply::status(404),
    })
    .await;
    let idp = identity(&provider);
    assert!(
        idp.user_exists(&admin(), &IdentityUserId("u-1".into()))
            .await
            .unwrap()
    );
    let seen = provider.requests();
    assert_eq!(seen.len(), 2);
    assert_eq!(
        seen[1].header("authorization"),
        Some("Bearer qa-admin-bearer")
    );
}

// ------------------------------------------------------------------------------------------------------- compression

#[tokio::test]
async fn no_call_asks_for_a_compressed_answer_and_none_is_inflated() {
    // reqwest is built with `json` + `rustls-tls` only (no gzip / brotli / deflate / zstd): the client sends no `Accept-Encoding`
    // and does not inflate. A server that answers `Content-Encoding: gzip` anyway gets its bytes read as they are (not JSON).
    let server = Server::start(|_| Reply::Http {
        status: 200,
        headers: vec![
            ("content-type".into(), "application/json".into()),
            ("content-encoding".into(), "gzip".into()),
        ],
        // the gzip magic and a stored block holding `{"access_token":"x"}`: valid JSON only after inflation
        body: vec![
            0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0x03, 0x01, 0x14, 0x00, 0xeb, 0xff, b'{', b'"',
            b'a', b'c', b'c', b'e', b's', b's', b'_', b't', b'o', b'k', b'e', b'n', b'"', b':',
            b'"', b'x', b'"', b'}', 0, 0, 0, 0, 0, 0, 0, 0,
        ],
    })
    .await;
    let idp = identity(&server);
    let err = idp.admin_token().await.expect_err("not inflated: not JSON");
    assert_eq!(
        (err.step, err.kind),
        (IdentityStep::AdminToken, IdentityErrorKind::Unparsable)
    );
    let _ = idp
        .exchange_token(&TokenGrant::RefreshToken {
            refresh_token: "r".into(),
        })
        .await;
    let _ = idp.userinfo("t").await;
    let _ = idp.verify_admin_role("a.b.c").await;
    let _ = idp.user_exists(&admin(), &IdentityUserId("u".into())).await;
    for request in server.requests() {
        assert_eq!(
            request.header("accept-encoding"),
            None,
            "{} asked for a compressed answer",
            request.path()
        );
    }
}

// ------------------------------------------------------------------------------------------------------- more ids

#[tokio::test]
async fn more_ids_are_one_segment_and_the_dot_names_are_the_only_refusals() {
    let long = "x".repeat(30_000);
    let cases: Vec<(String, Option<String>)> = vec![
        ("a\0b".into(), Some("a%00b".into())),
        ("...".into(), Some("...".into())),
        ("..;/x".into(), Some("..%3B%2Fx".into())),
        (".%2e".into(), Some(".%252e".into())),
        ("%2f".into(), Some("%252f".into())),
        (" ".into(), Some("%20".into())),
        ("\t".into(), Some("%09".into())),
        ("a;jsessionid=1".into(), Some("a%3Bjsessionid%3D1".into())),
        ("e\u{301}".into(), Some("e%CC%81".into())), // NFD: not normalised
        ("\u{e9}".into(), Some("%C3%A9".into())),    // NFC: another segment, as given
        ("\u{202e}abc".into(), Some("%E2%80%AEabc".into())),
        (".".into(), None),
        ("..".into(), None),
        (String::new(), None),
        (long.clone(), Some(long)),
    ];
    for (id, segment) in cases {
        let server = Server::start(|_| Reply::status(404)).await;
        let idp = identity(&server);
        let result = idp.user_exists(&admin(), &IdentityUserId(id.clone())).await;
        match segment {
            None => {
                let err = result.expect_err("refused");
                assert_eq!(err.kind, IdentityErrorKind::InvalidInput, "{id:?}");
                assert_eq!(server.count(), 0, "{id:?}: nothing was sent");
            }
            Some(segment) => {
                let exists = result.unwrap_or_else(|e| {
                    panic!("{:?}: {e:?}", id.chars().take(20).collect::<String>())
                });
                assert!(!exists, "{id:?}: the 404 reads as not existing");
                let path = server.only().path().to_string();
                assert_eq!(path, format!("/admin/realms/vezha/users/{segment}"));
            }
        }
    }
}

#[tokio::test]
async fn a_created_user_whose_location_id_is_a_dot_name_is_no_id() {
    // the Location of the created user is the provider's word: a hostile one must not steer the password reset
    for location in [
        "http://kc/admin/realms/vezha/users/.",
        "http://kc/admin/realms/vezha/users/..",
        "http://kc/admin/realms/vezha/users/",
        "",
    ] {
        let loc = location.to_string();
        let server = Server::start(move |req| {
            if req.path() == "/admin/realms/vezha/users" {
                Reply::created(&loc)
            } else {
                Reply::status(204)
            }
        })
        .await;
        let idp = identity(&server);
        let err = idp
            .create_user(
                &admin(),
                &vezha_application::NewIdentityUser {
                    email: "a@b.test".into(),
                    name: "A B".into(),
                    password: "qa-password-1".into(),
                },
            )
            .await
            .expect_err(location);
        assert_eq!(
            (err.step, err.kind),
            (IdentityStep::CreateUser, IdentityErrorKind::MissingField),
            "{location:?}"
        );
        assert_eq!(server.count(), 1, "{location:?}: the reset was never sent");
    }
    let _ = now();
}

#[tokio::test]
async fn pinned_an_id_longer_than_a_uri_can_be_is_unavailable_and_sends_nothing() {
    // `http::Uri` holds at most 65 534 bytes: a longer id never leaves the client. It is `Unavailable` (the call failed before an
    // answer), not `InvalidInput`; the backend only passes UUID texts, so no call site meets it.
    let server = Server::start(|_| Reply::status(404)).await;
    let idp = identity(&server);
    let id = IdentityUserId("x".repeat(70_000));
    let err = idp.user_exists(&admin(), &id).await.expect_err("too long");
    assert_eq!(
        (err.step, err.kind),
        (IdentityStep::UserLookup, IdentityErrorKind::Unavailable)
    );
    assert_eq!(server.count(), 0);
}
