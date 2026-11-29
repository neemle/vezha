//! TEST-ONLY OIDC stub and auth fixtures (VEZHA-43).
//!
//! Everything in this module is `#[cfg(test)]` (declared that way in
//! `main.rs`); the production auth code has no test branches, flags or
//! alternate constructors. The tests drive the REAL verifier: the stub is
//! only the identity provider on the other end of two HTTP URLs, and the
//! identity provider under test (the `Ports` pair and the `OidcConfig`) is built by the PRODUCTION
//! `build_oidc_with_clock` (through `OidcSettings::from_lookup`, exactly as
//! `main` does), pointing at the stub.
//!
//! # What the production auth path actually checks (read from the code)
//!
//! A request reaches a handler through `require_user` / `require_admin`
//! (`main.rs`). The chain is:
//!
//! 1. `extract_bearer_token` - `Authorization: Bearer <t>` or the
//!    `auth_token` cookie. Absent -> **401 0x00010023**. (header only)
//! 2. `fetch_oidc_profile` - `GET <userinfo_url>` with the bearer token. THE
//!    IDENTITY PROVIDER decides whether the token is valid here: 401/403 from
//!    it -> **401 0x0001001E**; any other non-2xx -> 401 0x0001001F; an
//!    unparsable body -> 401 0x00010020; an empty `email` -> 401 0x00010021.
//!    The backend itself does NOT verify signature, expiry or issuer at this
//!    step - it trusts the userinfo answer. (reads: the IdP's response)
//! 3. `ensure_oidc_user_db` - finds the
//!    `app_users` row by **email** (DB; created on first login with
//!    `id = sub` when it parses as a UUID) and calls `verify_admin_role`.
//!    (reads: DB row by email; and the token claims through step 4)
//! 4. `verify_admin_role` - the local, claim-based check, and the only place
//!    the JWT is verified by this code base: `decode_header` (needs `kid`),
//!    `get_jwks_key` (JWKS fetched from `jwks_url`, cached 1 h, refetched
//!    when the `kid` is missing), `Validation::new(RS256)` with `exp`
//!    checked (default leeway 60 s), `iss` must equal `issuer_url` OR
//!    `external_issuer_url`, `aud` NOT validated, then
//!    `realm_access.roles` must contain `platform-admin`. The answer is an
//!    `AdminVerdict` (VEZHA-213), never an error: **this check can only
//!    deny admin, it cannot reject the request**. `Admin` and `NotAdmin` are
//!    decisions (`NotAdmin` covers a verified token without the role AND every
//!    failed authentication: bad signature, expired, wrong issuer, no `kid`, a
//!    `kid` the fetched JWKS does not publish); `Unknown` means the JWKS could not
//!    be fetched or parsed, so the token was never checked; `NoClaim` (VEZHA-219)
//!    means a valid token with no `realm_access.roles` at all: not elevated and
//!    not a decision, nothing is written. (reads: claims only;
//!    the JWKS is the only other input)
//! 5. The result is written back: `app_users.is_admin` is overwritten with
//!    the claim result when it differs (DB) and the verdict is a decision - the
//!    token claim, not the stored flag, is authoritative; on `Unknown` and `NoClaim` nothing is
//!    written and the request is merely not elevated. Exception (read from the code, not
//!    reachable by these tests): a user found only in the legacy `users`
//!    table is returned by `ensure_oidc_user_db` with the legacy
//!    `is_platform_admin` flag before any claim sync, so on that first
//!    request the claim has not taken over yet. (writes DB)
//! 6. `reject_if_blocked_or_deleted` - the shared `owner_standing::read_user` (`SELECT .. blocked_at,
//!    deleted_at, platform_paused, is_admin FROM app_users WHERE id = $1`, VEZHA-163: the agent
//!    side asks the same question about a cluster owner; a platform-paused account is not
//!    refused here); deleted -> **403 0x00010016**, blocked ->
//!    **403 0x00010017**. (reads: DB only; NO claim is involved; the stored `is_admin`
//!    it also returns is only used by the session watchdog, VEZHA-219.
//!    When the pool cannot get a connection or the query fails the request is
//!    REFUSED: **503 0x00010028**, for every user (VEZHA-96; it used to pass,
//!    see `auth_db_outage_tests.rs`).)
//! 7. `require_admin` only: `AuthContext.is_admin` (the claim result from
//!    step 4) false -> **403 0x00080038**. Cluster roles
//!    (`Owner`/`Admin`/`Manager`/`Viewer`) are never read from the token;
//!    they come from `clusters.owner_id` and `cluster_members.role` (DB).
//!
//! Consequence for the test matrix, all of it exercised below:
//!
//! * "unknown signing key / expired / wrong issuer" are rejected by the IdP
//!   at step 2 in production (here: the stub's `Strict` userinfo mode, which
//!   mimics Keycloak). If the IdP were to accept them (`Lenient` mode) the
//!   production verifier still denies ADMIN at step 4 but the caller stays
//!   an authenticated ordinary user. Both layers are tested separately.
//! * "blocked / deleted" is a DB decision at step 6, independent of the
//!   token.
//!
//! # Keys
//!
//! `PRIMARY` and `ROGUE` below are fixed 2048-bit RSA keys generated once for
//! these tests. TEST ONLY: they protect nothing, were never used anywhere
//! else, and must not be reused. Embedding them avoids a slow debug-build
//! key generation and an extra dependency; `n`/`e` are the matching JWK
//! components. `PRIMARY` is what the stub publishes; `ROGUE` is the key a
//! token can be signed with to represent "a key that is not in the JWKS".

use super::pg_test_harness::TestDb;
use super::stub_net::{StubTask, bind_loopback, serve_http};
use crate::{
    OidcConfig, OidcSettings, OidcWiring, build_oidc_with_clock, connect_postgres, datetime,
    extract_bearer_token,
};
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use datetime::Timestamp;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration as StdDuration, Instant};
use uuid::Uuid;
use vezha_adapter_keycloak::{JwksClock, KeycloakIdentity};
use vezha_application::Ports;

/// Realm path segment of the stub issuer (`<origin>/realms/vezha-test`).
pub(crate) const REALM: &str = "vezha-test";
/// `kid` of the key the stub publishes.
pub(crate) const PRIMARY_KID: &str = "vezha-test-key-1";
/// `kid` of the rogue key when it impersonates the published key id.
pub(crate) const ROGUE_KID: &str = "vezha-test-rogue-key";
/// `client_id` the backend is configured with (also the `azp` claim).
pub(crate) const CLIENT_ID: &str = "vezha";

/// A monotonic clock a test moves (VEZHA-36 O3b): the identity adapter's key-set cache reads its ages from it
/// (`KeycloakIdentity::with_cache_clock`), so a test ages the cache past its lifetime or its failure back-off without sleeping.
/// (It replaces the backend's own `JwksClock`, which the tests used to poke through `OidcConfig::jwks_clock`.)
pub(crate) struct MovableClock {
    base: Instant,
    offset: Mutex<StdDuration>,
}

impl MovableClock {
    pub(crate) fn new() -> Arc<MovableClock> {
        Arc::new(MovableClock {
            base: Instant::now(),
            offset: Mutex::new(StdDuration::ZERO),
        })
    }

    /// Moves the clock forward by `by`.
    pub(crate) fn advance(&self, by: StdDuration) {
        *self.offset.lock().unwrap() += by;
    }

    /// Ages the key-set cache of the adapter past its lifetime AND its failure back-off: the next verification that needs the key
    /// set fetches it again (what the tests did with `fetched_at = None` and an advance of the back-off).
    pub(crate) fn expire_key_set(&self) {
        self.advance(
            vezha_adapter_keycloak::JWKS_CACHE_TTL + vezha_adapter_keycloak::JWKS_FAILURE_BACKOFF,
        );
    }
}

impl JwksClock for MovableClock {
    fn now(&self) -> Instant {
        self.base + *self.offset.lock().unwrap()
    }
}

/// The identity provider of a test, built exactly as the composition root builds it (`build_oidc_with_clock`): the adapter, the
/// `Ports` pair over it (the SAME `Arc` in both identity fields; every other port not wired), the handlers' view of the
/// configuration and the clock of the key-set cache. It dereferences to the `Ports`, so it is what the facades take
/// (`verify_admin_role(&rig, token)`).
pub(crate) struct IdentityRig {
    pub(crate) oidc: Arc<OidcConfig>,
    pub(crate) identity: Arc<KeycloakIdentity>,
    pub(crate) ports: Arc<Ports>,
    pub(crate) clock: Arc<MovableClock>,
}

impl IdentityRig {
    pub(crate) fn build(settings: OidcSettings) -> Arc<IdentityRig> {
        let clock = MovableClock::new();
        let OidcWiring { oidc, identity } =
            build_oidc_with_clock(settings, clock.clone()).expect("production OIDC config builds");
        let ports = Arc::new(Ports {
            identity_admin: identity.clone(),
            token_verifier: identity.clone(),
            ..Ports::unwired(Arc::new(crate::app_state::BackendClock))
        });
        Arc::new(IdentityRig {
            oidc,
            identity,
            ports,
            clock,
        })
    }

    /// How many times the adapter has fetched the key set (successes and failures): what the cache tests count next to the stub's
    /// own `jwks_hits`.
    pub(crate) fn jwks_fetches(&self) -> u64 {
        self.identity.jwks_fetches()
    }
}

impl std::ops::Deref for IdentityRig {
    type Target = Ports;

    fn deref(&self) -> &Ports {
        &self.ports
    }
}

/// A fixed, TEST ONLY RSA key pair plus its JWK public components.
pub(crate) struct TestKey {
    private_pem: &'static str,
    /// Base64url modulus, no padding (JWK `n`).
    n: &'static str,
    /// Base64url public exponent (JWK `e`).
    e: &'static str,
}

/// TEST ONLY - the key the stub publishes in its JWKS.
pub(crate) const PRIMARY: TestKey = TestKey {
    private_pem: "-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC3EkJwlsWtt+/o
m1Qub1k2YD0c5Mql0qcgTbuc3ie9LMzjVo0RxLCsF68GiKtfjx1Av3zW8gEc/0jO
OBXCb2VgZhCDBgkhgLynAnCjUZ4QhILBeMjoLJG+hbxjOYjbG7aUqVzGTCdCXDnq
lWA9cHICqBdJeqaumQV56mY+NE0/W7wrMoyLHyASMqcvX+lxuJxrAXSk8AZK33d+
KZllQpNPCWpbPohYLU+929EwGhJsbQytWeRgxEGZoq7dHGBf1CCQzPQHg3DNZeZp
qhAolCW20xYKzZJQYL6bjb/pOGElLeAa2NQcNIvhIaPjlW9zvc18d93dT8jjaHkm
KkNA7E89AgMBAAECggEAEvHiyj/wCQAl5Y5dcci4FLZ03I6YofxgqykgJyWeOydt
tID6bEJMfiKdTDHMekEXJ+IpCx1UHCoW4LBRICPi+8zUHJr9SuhFnYrVGTGTB+aO
mXLkZ5JlKrAwRJxpmzMM++li3mp3DZj5rVrz8Ke4RKocbtAwe5T+ShWFqx5CeDHb
N28/7akb8ZE9VqKytoTleClanxVqaULSrjccZkbF/tYm6y3HHIBpSB3DrXZuvYhS
QNTSiE0xWqGWDuK7FmQGiwmOw69Hgi5Sc2x8p1oVVlwpIYkQuFeA75XwLbQwPLTp
EnmHz4X29K9EdcYH+F/kMf/WzYySE0SRGzoi2ymswQKBgQDiUq2kV8rsh701YesI
/vQpLHIEIhfBqnv4ayz7/8BSRoR5mY6O1Zd6+MNk//bCWjVNNs+SymIftgyvRkY0
GOIdJ2n1etei7a1OAixMWe3jgUsuaFST/ZYlSDXbDDQUPZqSuyvdzA6oikQQk8l7
TqFCQ9cnVAaQWA35313i64Xj1QKBgQDPE7BXERdK6x8yPcpI9iRAn51NAy7g8u61
nfqg98WVmepDOKO70iyGdnd6LwBZ9lIHI4gnRLWQ8n+M+Lj1Mx+6N8iKizwt2NuG
ckBipxATPDF7w+i3AQXjkgu6wFCz2DTxcf93XjLHiHTlyYzGYVxj5JoKDkEoPmaj
OC5dQ8o5yQKBgCyyZWayi/oAqMZ1KyTgrTnAdFgKn6R41fjuubie/s2A7cLSJ8xf
tIXtwTEeOA6UIDi6nW4BGDXpD0JCX7UEQQu+7/cyJoof5H0mgrclf4zRyRZGNoXv
rAp641/6XgKtU+ysmHI6TZ7Nh7m6Zi07Dy/2E/TJbG5vZXs2uOUK3KttAoGBAKLe
n4G7hZB9YaoIg4PjZRwW7ofWCxcOu8XJHYlhl9xUlLaOY+mkIzUXFF3bffFEFbxb
rAkGt6/rq3rbXc4tibTTjz24yXpd6DvUvONa9v/KBjmMGwtlGJanFeaqwE7TrMCC
oyXlxxa9MwRRBBI8HYjMEoP6NjFK8ztJQt5EJVhRAoGAML81GBEVl2Wdyv/EpXEZ
vu11ox87oyAfKf6Y0AF9They1vrAAQLtMR4x2vqo1EAE8WTJvOBvV5a05AtyeBTU
XpX8NniPRo9TNPMJVqDPhbqsMFYUqNrRl0DnvCMzf/NfyzAMdO6nBrOcn6JxyH4i
tIh0A8vyqnbgAgT8QxVqTXg=
-----END PRIVATE KEY-----
",
    n: "txJCcJbFrbfv6JtULm9ZNmA9HOTKpdKnIE27nN4nvSzM41aNEcSwrBevBoirX48dQL981vIBHP9IzjgVwm9lYGYQgwYJIYC8pwJwo1GeEISCwXjI6CyRvoW8YzmI2xu2lKlcxkwnQlw56pVgPXByAqgXSXqmrpkFeepmPjRNP1u8KzKMix8gEjKnL1_pcbicawF0pPAGSt93fimZZUKTTwlqWz6IWC1PvdvRMBoSbG0MrVnkYMRBmaKu3RxgX9QgkMz0B4NwzWXmaaoQKJQlttMWCs2SUGC-m42_6ThhJS3gGtjUHDSL4SGj45Vvc73NfHfd3U_I42h5JipDQOxPPQ",
    e: "AQAB",
};

/// TEST ONLY - a second key that is never published unless a test says so.
pub(crate) const ROGUE: TestKey = TestKey {
    private_pem: "-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCsK+1Rz4zpbbw7
FhtQp5rL+Vp+gp7PJ/G1DxLN84rEdJWiaCFG4A0ErOqOoPYEyCNGHGKv6uIuqqHB
qvHLQcJX5iKrbjrPEFm4V2moYOCtxIhfOkSoPaYE+Kt6VkdqKiRHLpruA3CTraZT
qHRRsvWXa0VS5C9vUVaZZWONoerfcGoaCCn9YWIQEX9Mp+8FfJROfLy8/PhxU1ow
NEwRpyvJsHAotKQEmCqvpXPhqNyjQO7PqM0xBO576ibD6mD+Omm8IiakJZYvs32I
12f+LREmhI16PC41JsXkR6lBISQ/ocZ1YCV3BFmJWU6SoHmtC8hgPAove0jXWB+M
PJCwiFLHAgMBAAECggEAPZ1MxUnW/lSgl66eINuSSKvYaEzbg3wigm6+BolBIHQu
dpv4SLJ2xjURjfBpiqWLBhSzdoxC3HuA/ttrw5cpcyZvQtVkY2TRDujtbW4aCeW6
/gVOu7ywNLg/Ob01uncRW44AsOv3NkpfKzIuSmyWelVPzk3N8fL0YFoJ6g5HjSVJ
W4v71clL6MbC+GO5dB4nFQYtJNPk+CkjeKjJUwZyEkYqKnYGp94lJce3a6PTbQCt
PaZBhC1W7xK/daXnKaQRXvBw3T7qaYBjoqXvrjY+cghM46AX2xazjCl+2qQzbNly
kvWOt990BERbZpREXpEVCOmn/LjaFGZLkqOkEmK2KQKBgQDltRlagUSdAoEfedpv
8WbejmO8cxU0PJoJbOTzPae0WuN1blJ6RCi4Z97P0iPb+sU5rhM712zOky44yyhD
Ta8wlnTkLSNjO5UoSnhSBRmNohTHTr/KunFSNZGbOVoyCij4ENd4mIYkzBRZW7UC
vQQA4qjNspdA6XsWniYcOTw8SQKBgQC/4OjbhtzIWTy+pGv+FCYtyHeA04NWdrod
xlM/1Zat7hou8fCWyPIn69l3qLpv8jKxaTcjcKB9bRnWmRDqPB07AK/rbMcpkUGP
cth1naxMOSmg2f+gvS6Mm92VhmBsmyjQnW73zuuqPT2gYHB+jYQBFEpURf/4ezuy
iAcy2VF2jwKBgQCkfzAM1A2isqxtMgHvsFwOfMGHrpI8ujlFDqpWVozGZ2AENGD0
FeNjS18QTFhJrCeYysQTUo4k0NmE6leG+xa+IMDMtlZlNcH2/H11nxlRiASBRi+q
qiGE0b/X/RZOR2BXZRgo0HEf4NWhuD7EGz/GsopX49DVN15iMBbylzo/oQKBgQC6
nghb2mLJCOGnmUrfJsGrLZns1cqbQYXqh4VYRGf0aetVVUHlpTK/2Qb89kG9txXO
rsJN2bB9zKqgqOZmqmjTheuTUYyyxO+6kLwuSFfXGpF+PAf/UYAAiWeNkdAeURn1
K+lNYxaZ0E4ruSAwNXr5gb55EEvQZCq/jMVTk0FDyQKBgBzVtAHp8+MrxIXJ3N+1
g2Wielpz0iX0iOfW5aF6eWfP8lyR6LYKsljHBsrg4OvfqRezPslUsT/7K0rYgwwZ
Bqc6vGvwYzY/jx/hMDoV2SuyfkI1BquSqFSnZfTxwBIZUF6YTdtYwYma7BPQsWvb
Ftpb0uQO8CVTxL13M5iSN+4q
-----END PRIVATE KEY-----
",
    n: "rCvtUc-M6W28OxYbUKeay_lafoKezyfxtQ8SzfOKxHSVomghRuANBKzqjqD2BMgjRhxir-riLqqhwarxy0HCV-Yiq246zxBZuFdpqGDgrcSIXzpEqD2mBPirelZHaiokRy6a7gNwk62mU6h0UbL1l2tFUuQvb1FWmWVjjaHq33BqGggp_WFiEBF_TKfvBXyUTny8vPz4cVNaMDRMEacrybBwKLSkBJgqr6Vz4ajco0Duz6jNMQTue-omw-pg_jppvCImpCWWL7N9iNdn_i0RJoSNejwuNSbF5EepQSEkP6HGdWAldwRZiVlOkqB5rQvIYDwKL3tI11gfjDyQsIhSxw",
    e: "AQAB",
};

impl TestKey {
    /// The base64url modulus (JWK `n`): the public key material an algorithm-confusion probe
    /// (VEZHA-22 QA) uses as the HMAC secret of an `HS*` token.
    pub(crate) fn public_modulus(&self) -> &'static str {
        self.n
    }

    fn encoding_key(&self) -> jsonwebtoken::EncodingKey {
        jsonwebtoken::EncodingKey::from_rsa_pem(self.private_pem.as_bytes())
            .expect("embedded test key is valid PKCS#8 PEM")
    }

    fn decoding_key(&self) -> jsonwebtoken::DecodingKey {
        jsonwebtoken::DecodingKey::from_rsa_components(self.n, self.e)
            .expect("embedded test key has valid JWK components")
    }

    /// (QA of O3b) Signs `claims` under `header` with this key: the QA differential mints tokens the [`TokenSpec`] cannot express (an
    /// `nbf`, an `iss` that is a list, a header with another algorithm or a `kid` that is a number).
    pub(crate) fn qa_sign(
        &self,
        header: &jsonwebtoken::Header,
        claims: &serde_json::Value,
    ) -> String {
        jsonwebtoken::encode(header, claims, &self.encoding_key()).expect("sign the QA token")
    }

    fn jwk(&self, kid: &str) -> serde_json::Value {
        serde_json::json!({
            "kid": kid, "kty": "RSA", "alg": "RS256", "use": "sig",
            "n": self.n, "e": self.e,
        })
    }
}

/// Which key signs a minted token.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Signer {
    Primary,
    Rogue,
}

/// How the stub's `userinfo` endpoint behaves.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum UserinfoMode {
    /// Like Keycloak: the bearer token must verify (signature against the
    /// published keys, `exp`, `iss`), else 401.
    Strict,
    /// An identity provider that vouches for any decodable token without
    /// verifying it. Used to prove the production verifier denies admin on
    /// its own, whatever the IdP says.
    Lenient,
    /// (VEZHA-44) Ignores the token and answers `status` with `body`
    /// verbatim (JSON content type): a 5xx, an unparsable body, a profile
    /// without an email, ...
    Fixed { status: u16, body: &'static str },
}

/// (VEZHA-213) How the stub's JWKS endpoint answers. Everything but `Serve` is "the
/// identity provider's key set cannot be used" while userinfo keeps working: the
/// state of a backend whose hourly JWKS cache expired during a key-set outage.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum JwksMode {
    /// The published keys (the default).
    Serve,
    /// This status with a JSON error body (a 500 from a struggling Keycloak).
    Status(u16),
    /// 200 with a body that is not a key set.
    Garbage,
    /// 200 with exactly this body: a well-formed key set that cannot verify anything
    /// (`{"keys":[]}`, only non-RSA keys), as a broken proxy or a half-started identity
    /// provider answers (the TL review of VEZHA-213).
    Body(&'static str),
}

/// (VEZHA-44) How the stub's `/token` endpoint behaves. The login, refresh
/// and code-exchange routes of the backend POST a form here.
#[derive(Clone, Debug)]
pub(crate) enum TokenMode {
    /// 200 with a freshly minted access token for `spec`, an opaque refresh
    /// token and `expires_in = 300`.
    Issue(TokenSpec),
    /// Answers `status` with `body` verbatim (JSON content type), e.g. the
    /// 400 `invalid_grant` a real Keycloak sends for bad credentials.
    Fixed { status: u16, body: String },
}

/// (VEZHA-46) The access token the stub's Keycloak ADMIN token endpoint
/// issues; every admin call must carry it as a bearer token.
pub(crate) const ADMIN_ACCESS_TOKEN: &str = "stub-keycloak-admin-token";

/// (VEZHA-46) How the stub's Keycloak ADMIN API behaves. The backend's admin
/// client (customer block / unblock / delete) POSTs a form to the master
/// realm's token endpoint and then PUTs / DELETEs
/// `/admin/realms/<realm>/users/<id>`; both are served by the stub and every
/// call is recorded ([`OidcStub::admin_calls`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum AdminMode {
    /// The token endpoint issues [`ADMIN_ACCESS_TOKEN`]; user calls answer 204.
    Ok,
    /// The admin token endpoint answers this status (a Keycloak that refuses
    /// the admin credentials, or fails).
    TokenStatus(u16),
    /// The token endpoint works; PUT / DELETE / GET on a user answer this status.
    UsersStatus(u16),
    /// (VEZHA-84) The token endpoint and the role lookup
    /// (`GET /admin/realms/{realm}/roles/{role}`) work; the role-mapping calls
    /// (`POST|DELETE /admin/realms/{realm}/users/{id}/role-mappings/realm`) answer this status.
    RoleMappingStatus(u16),
    /// The identity provider becomes unreachable right after it has served the
    /// request's authentication (userinfo and the first JWKS fetch): every
    /// stub response carries `Connection: close` (so no pooled connection
    /// survives) and, once the JWKS has been served, new connections are
    /// accepted and closed at once. Assumes the app's JWKS cache is empty, i.e.
    /// the case sends the first request of a fresh app.
    Unreachable,
}

/// (VEZHA-46) One request the backend made to the stub's Keycloak admin API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AdminCall {
    pub(crate) method: String,
    pub(crate) path: String,
    /// The raw `Authorization` header, if any.
    pub(crate) authorization: Option<String>,
    /// The request body as text (a urlencoded form for the token call).
    pub(crate) body: String,
}

/// (VEZHA-97) Which Keycloak admin call a hold parks: the token call that comes first, or the
/// user call (`PUT` / `DELETE` of the user) that comes second.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum AdminHoldPoint {
    Token,
    User,
}

struct AdminHoldInner {
    point: AdminHoldPoint,
    /// One permit per call that arrived and is parked.
    reached: tokio::sync::Semaphore,
    release: tokio::sync::watch::Sender<bool>,
}

/// (VEZHA-97) A hold on the stub's Keycloak admin API, from [`OidcStub::hold_admin_call`]: the
/// call of its point is recorded and then parked, with no answer, until [`AdminHold::release`]
/// (or the drop of the hold, so a test that fails cannot leave the handler parked). A released
/// hold lets every later call through. Deterministic: the test waits for the call to ARRIVE
/// ([`AdminHold::reached`]) and releases it by hand; no timing decides anything.
pub(crate) struct AdminHold(Arc<AdminHoldInner>);

impl AdminHold {
    /// Waits until a call of the held point is parked in the stub. Panics after 10 s (the
    /// handler never got there).
    pub(crate) async fn reached(&self) {
        let permit =
            tokio::time::timeout(std::time::Duration::from_secs(10), self.0.reached.acquire())
                .await
                .expect("no Keycloak admin call reached the held point of the stub within 10 s")
                .expect("the hold's semaphore is never closed");
        permit.forget();
    }

    /// Lets the parked call (and every later one) answer.
    pub(crate) fn release(&self) {
        self.0.release.send_replace(true);
    }
}

impl Drop for AdminHold {
    fn drop(&mut self) {
        self.release();
    }
}

struct StubState {
    issuer: String,
    /// (VEZHA-97) See [`AdminHold`].
    admin_hold: Mutex<Option<Arc<AdminHoldInner>>>,
    /// (VEZHA-46) See [`AdminMode`].
    admin_mode: Mutex<AdminMode>,
    admin_calls: Mutex<Vec<AdminCall>>,
    /// (VEZHA-22) What `GET /admin/realms/{realm}/users/{id}` says about a user. See [`IdpUser`].
    idp_users: Mutex<HashMap<String, IdpUser>>,
    addr: std::net::SocketAddr,
    /// (VEZHA-45) When set, the listener accepts a connection and closes it
    /// at once, without reading a request. See [`OidcStub::drop_connections`].
    dropping: Arc<std::sync::atomic::AtomicBool>,
    /// Published JWKS entries: `(kid, key)`.
    published: Mutex<Vec<(String, &'static TestKey)>>,
    userinfo_mode: Mutex<UserinfoMode>,
    /// (VEZHA-213) See [`JwksMode`].
    jwks_mode: Mutex<JwksMode>,
    token_mode: Mutex<TokenMode>,
    /// Raw `application/x-www-form-urlencoded` body of the last `/token` call.
    last_token_form: Mutex<Option<String>>,
    jwks_hits: AtomicUsize,
    userinfo_hits: AtomicUsize,
    token_hits: AtomicUsize,
    /// (VEZHA-96) Runs inside every JWKS request, before the answer. See
    /// [`OidcStub::on_jwks_request`].
    jwks_hook: Mutex<Option<JwksHook>>,
}

/// (VEZHA-96) What a test runs in the middle of an authenticated request.
type JwksHook =
    Arc<dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync>;

/// The stub identity provider: serves the JWKS and `userinfo` on an
/// ephemeral loopback port and mints tokens. The server task stops when the
/// stub is dropped.
pub(crate) struct OidcStub {
    state: Arc<StubState>,
    // Aborts the server task when the stub is dropped. The listener closes new
    // connections while `StubState::dropping` is set (see `stub_net::serve_http`).
    task: StubTask,
}

/// (VEZHA-46) In [`AdminMode::Unreachable`] every response closes its
/// connection, so the backend's HTTP client cannot reuse one that predates
/// the switch to dropping.
async fn close_connections_when_unreachable(
    State(state): State<Arc<StubState>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let mut response = next.run(request).await;
    if *state.admin_mode.lock().unwrap() == AdminMode::Unreachable {
        response
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

/// (VEZHA-97) Parks the call of `point` while a hold on it is in place and not released.
async fn park_if_held(state: &StubState, point: AdminHoldPoint) {
    let hold = state.admin_hold.lock().unwrap().clone();
    if let Some(hold) = hold.filter(|h| h.point == point) {
        hold.reached.add_permits(1);
        let mut released = hold.release.subscribe();
        let _ = released.wait_for(|released| *released).await;
    }
}

/// (VEZHA-46) `POST /realms/master/protocol/openid-connect/token`: the
/// admin-cli / service-account token the admin client asks for first.
async fn serve_admin_token(
    State(state): State<Arc<StubState>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    body: String,
) -> Response {
    record_admin_call(&state, "POST", &uri, &headers, body);
    park_if_held(&state, AdminHoldPoint::Token).await;
    let mode = *state.admin_mode.lock().unwrap();
    match mode {
        AdminMode::TokenStatus(status) => {
            fixed_json_response(status, r#"{"error":"stub_admin_failure"}"#.to_string())
        }
        _ => Json(serde_json::json!({
            "access_token": ADMIN_ACCESS_TOKEN,
            "expires_in": 60,
            "token_type": "Bearer",
        }))
        .into_response(),
    }
}

/// (QA of O3b) `POST /admin/realms/{realm}/users`: the registration's first call. Answers 201 with a `Location` naming a new user id
/// (or, in [`AdminMode::UsersStatus`], that status), and records the call.
async fn serve_admin_create_user(
    State(state): State<Arc<StubState>>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    body: String,
) -> Response {
    record_admin_call(&state, "POST", &uri, &headers, body);
    let mode = *state.admin_mode.lock().unwrap();
    match mode {
        AdminMode::UsersStatus(status) => {
            fixed_json_response(status, r#"{"error":"stub_admin_failure"}"#.to_string())
        }
        _ => {
            let location = format!("http://{}{}/{}", state.addr, uri.path(), Uuid::new_v4());
            let mut response = StatusCode::CREATED.into_response();
            response.headers_mut().insert(
                header::LOCATION,
                HeaderValue::from_str(&location).expect("a location"),
            );
            response
        }
    }
}

/// (QA of O3b) `PUT /admin/realms/{realm}/users/{id}/reset-password`: the registration's second call (204, or the
/// [`AdminMode::UsersStatus`] status), recorded.
async fn serve_admin_reset_password(
    State(state): State<Arc<StubState>>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    body: String,
) -> Response {
    record_admin_call(&state, "PUT", &uri, &headers, body);
    let mode = *state.admin_mode.lock().unwrap();
    match mode {
        AdminMode::UsersStatus(status) => {
            fixed_json_response(status, r#"{"error":"stub_admin_failure"}"#.to_string())
        }
        _ => StatusCode::NO_CONTENT.into_response(),
    }
}

/// (VEZHA-46) `PUT|DELETE|GET /admin/realms/{realm}/users/{id}`.
async fn serve_admin_user(
    State(state): State<Arc<StubState>>,
    axum::extract::Path((_realm, id)): axum::extract::Path<(String, String)>,
    method: axum::http::Method,
    uri: axum::http::Uri,
    headers: HeaderMap,
    body: String,
) -> Response {
    record_admin_call(&state, method.as_str(), &uri, &headers, body);
    park_if_held(&state, AdminHoldPoint::User).await;
    let mode = *state.admin_mode.lock().unwrap();
    match mode {
        AdminMode::UsersStatus(status) => {
            fixed_json_response(status, r#"{"error":"stub_admin_failure"}"#.to_string())
        }
        _ => {
            // (VEZHA-22) a user the test registered answers the GET as Keycloak does
            let user = if method == axum::http::Method::GET {
                state.idp_users.lock().unwrap().get(&id).copied()
            } else {
                None
            };
            match user {
                Some(IdpUser::Enabled) => fixed_json_response(
                    200,
                    serde_json::json!({"id": id, "enabled": true}).to_string(),
                ),
                Some(IdpUser::Disabled) => fixed_json_response(
                    200,
                    serde_json::json!({"id": id, "enabled": false}).to_string(),
                ),
                Some(IdpUser::Missing) => {
                    fixed_json_response(404, r#"{"error":"User not found"}"#.to_string())
                }
                Some(IdpUser::NoEnabledField) => {
                    fixed_json_response(200, serde_json::json!({"id": id}).to_string())
                }
                Some(IdpUser::Raw(body)) => fixed_json_response(200, body.to_string()),
                None => StatusCode::NO_CONTENT.into_response(),
            }
        }
    }
}

/// (VEZHA-22) What the stub's `GET /admin/realms/{realm}/users/{id}` answers for a user the test
/// registered with [`OidcStub::set_idp_user`]; a user nobody registered keeps the old answer
/// (204, no body).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IdpUser {
    /// 200 `{"enabled": true}`.
    Enabled,
    /// 200 `{"enabled": false}`: disabled at the identity provider.
    Disabled,
    /// 404: deleted at the identity provider.
    Missing,
    /// 200 with a user that carries no `enabled` field.
    NoEnabledField,
    /// (VEZHA-36 O3b) 200 with exactly this body (a JSON text: `{"enabled": "false"}`, `[]`, ...): what the explicit-boolean rule of the
    /// account lookup is tested over.
    Raw(&'static str),
}

/// (VEZHA-84) `GET /admin/realms/{realm}/roles/{role}`: the role's representation. Answers
/// like a user call in [`AdminMode::UsersStatus`]; every other mode serves the role.
async fn serve_admin_role(
    State(state): State<Arc<StubState>>,
    axum::extract::Path((_realm, role)): axum::extract::Path<(String, String)>,
    uri: axum::http::Uri,
    headers: HeaderMap,
) -> Response {
    record_admin_call(&state, "GET", &uri, &headers, String::new());
    let mode = *state.admin_mode.lock().unwrap();
    match mode {
        AdminMode::UsersStatus(status) => {
            fixed_json_response(status, r#"{"error":"stub_admin_failure"}"#.to_string())
        }
        _ => Json(serde_json::json!({
            "id": format!("stub-role-id-{role}"),
            "name": role,
        }))
        .into_response(),
    }
}

/// (VEZHA-84) `POST|DELETE /admin/realms/{realm}/users/{id}/role-mappings/realm`.
async fn serve_admin_role_mapping(
    State(state): State<Arc<StubState>>,
    method: axum::http::Method,
    uri: axum::http::Uri,
    headers: HeaderMap,
    body: String,
) -> Response {
    record_admin_call(&state, method.as_str(), &uri, &headers, body);
    let mode = *state.admin_mode.lock().unwrap();
    match mode {
        AdminMode::UsersStatus(status) | AdminMode::RoleMappingStatus(status) => {
            fixed_json_response(status, r#"{"error":"stub_admin_failure"}"#.to_string())
        }
        _ => StatusCode::NO_CONTENT.into_response(),
    }
}

fn record_admin_call(
    state: &StubState,
    method: &str,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
    body: String,
) {
    state.admin_calls.lock().unwrap().push(AdminCall {
        method: method.to_string(),
        path: uri.path().to_string(),
        authorization: headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string),
        body,
    });
}

/// `serve_jwks` under a tagged path (see the route).
async fn serve_jwks_tagged(
    State(state): State<Arc<StubState>>,
    axum::extract::Path(_tag): axum::extract::Path<String>,
) -> Response {
    serve_jwks(State(state)).await
}

async fn serve_jwks(State(state): State<Arc<StubState>>) -> Response {
    state.jwks_hits.fetch_add(1, Ordering::SeqCst);
    let hook = state.jwks_hook.lock().unwrap().clone();
    if let Some(hook) = hook {
        hook().await;
    }
    let jwks_mode = *state.jwks_mode.lock().unwrap();
    match jwks_mode {
        JwksMode::Serve => {}
        JwksMode::Status(status) => {
            return fixed_json_response(status, r#"{"error":"stub_jwks_failure"}"#.to_string());
        }
        JwksMode::Garbage => {
            return fixed_json_response(200, "<html>this is not a key set</html>".to_string());
        }
        JwksMode::Body(body) => return fixed_json_response(200, body.to_string()),
    }
    if *state.admin_mode.lock().unwrap() == AdminMode::Unreachable {
        // From now on every NEW connection is dropped (see AdminMode).
        state.dropping.store(true, Ordering::SeqCst);
    }
    let keys: Vec<serde_json::Value> = state
        .published
        .lock()
        .unwrap()
        .iter()
        .map(|(kid, key)| key.jwk(kid))
        .collect();
    Json(serde_json::json!({ "keys": keys })).into_response()
}

/// Claims as the stub reads them back; superset of what the backend needs.
#[derive(serde::Deserialize)]
struct StubClaims {
    sub: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    preferred_username: String,
    /// VEZHA-70: echoed by userinfo only when the token carries it.
    #[serde(default)]
    email_verified: Option<serde_json::Value>,
}

/// `status` + `body` verbatim with a JSON content type.
fn fixed_json_response(status: u16, body: String) -> Response {
    let mut response = body.into_response();
    *response.status_mut() = StatusCode::from_u16(status).expect("valid status code");
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

/// `/token` (VEZHA-44): records the form, then answers per [`TokenMode`].
async fn serve_token(State(state): State<Arc<StubState>>, body: String) -> Response {
    state.token_hits.fetch_add(1, Ordering::SeqCst);
    *state.last_token_form.lock().unwrap() = Some(body);
    let mode = state.token_mode.lock().unwrap().clone();
    match mode {
        TokenMode::Fixed { status, body } => fixed_json_response(status, body),
        TokenMode::Issue(spec) => Json(serde_json::json!({
            "access_token": mint_token(&state.issuer, &spec),
            "refresh_token": format!("refresh-{}", Uuid::new_v4().simple()),
            "expires_in": 300,
            "token_type": "Bearer",
        }))
        .into_response(),
    }
}

async fn serve_userinfo(
    State(state): State<Arc<StubState>>,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    state.userinfo_hits.fetch_add(1, Ordering::SeqCst);
    let mode = *state.userinfo_mode.lock().unwrap();
    if let UserinfoMode::Fixed { status, body } = mode {
        return Ok(fixed_json_response(status, body.to_string()));
    }
    let token = extract_bearer_token(&headers).ok_or(StatusCode::UNAUTHORIZED)?;

    let claims: StubClaims = match mode {
        UserinfoMode::Fixed { .. } => unreachable!("answered above"),
        UserinfoMode::Lenient => {
            jsonwebtoken::dangerous::insecure_decode::<StubClaims>(token)
                .map_err(|_| StatusCode::UNAUTHORIZED)?
                .claims
        }
        UserinfoMode::Strict => {
            let kid = jsonwebtoken::decode_header(token)
                .ok()
                .and_then(|h| h.kid)
                .ok_or(StatusCode::UNAUTHORIZED)?;
            let key = state
                .published
                .lock()
                .unwrap()
                .iter()
                .find(|(k, _)| *k == kid)
                .map(|(_, key)| key.decoding_key())
                .ok_or(StatusCode::UNAUTHORIZED)?;
            let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
            validation.set_issuer(&[state.issuer.as_str()]);
            validation.validate_aud = false;
            jsonwebtoken::decode::<StubClaims>(token, &key, &validation)
                .map_err(|_| StatusCode::UNAUTHORIZED)?
                .claims
        }
    };
    let mut body = serde_json::json!({
        "sub": claims.sub,
        "email": claims.email,
        "name": claims.name,
        "preferred_username": claims.preferred_username,
    });
    if let Some(verified) = claims.email_verified {
        body["email_verified"] = verified;
    }
    Ok(Json(body).into_response())
}

impl OidcStub {
    /// Starts the stub on `127.0.0.1:0`, publishing `PRIMARY` as
    /// [`PRIMARY_KID`], in `Strict` userinfo mode.
    pub(crate) async fn start() -> OidcStub {
        let (listener, addr) = bind_loopback("OIDC").await;
        let port = addr.port();
        let issuer = format!("http://127.0.0.1:{port}/realms/{REALM}");
        let state = Arc::new(StubState {
            issuer,
            admin_mode: Mutex::new(AdminMode::Ok),
            admin_hold: Mutex::new(None),
            admin_calls: Mutex::new(Vec::new()),
            idp_users: Mutex::new(HashMap::new()),
            addr,
            dropping: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            published: Mutex::new(vec![(PRIMARY_KID.to_string(), &PRIMARY)]),
            userinfo_mode: Mutex::new(UserinfoMode::Strict),
            jwks_mode: Mutex::new(JwksMode::Serve),
            token_mode: Mutex::new(TokenMode::Fixed {
                status: 400,
                body: r#"{"error":"invalid_grant"}"#.to_string(),
            }),
            last_token_form: Mutex::new(None),
            jwks_hits: AtomicUsize::new(0),
            userinfo_hits: AtomicUsize::new(0),
            token_hits: AtomicUsize::new(0),
            jwks_hook: Mutex::new(None),
        });
        let router = Router::new()
            .route(
                &format!("/realms/{REALM}/protocol/openid-connect/certs"),
                get(serve_jwks),
            )
            // (VEZHA-36 O3b) the same key set under a path a test tags with its own name: the adapter's warning names the key-set URL by
            // scheme, host, port and PATH (a query is dropped from every line, like the credentials), so a test that reads the
            // process-wide log for its own line puts its tag in the path
            .route(
                &format!("/realms/{REALM}/protocol/openid-connect/certs/{{tag}}"),
                get(serve_jwks_tagged),
            )
            .route(
                &format!("/realms/{REALM}/protocol/openid-connect/userinfo"),
                get(serve_userinfo),
            )
            .route(
                &format!("/realms/{REALM}/protocol/openid-connect/token"),
                post(serve_token),
            )
            // (VEZHA-46) the Keycloak admin API the customer block / unblock /
            // delete routes call: the master realm's token endpoint and the
            // user resource of any realm.
            .route(
                "/realms/master/protocol/openid-connect/token",
                post(serve_admin_token),
            )
            .route(
                "/admin/realms/{realm}/users/{id}",
                // GET: the Keycloak reconciliation (`keycloak_user_exists`, VEZHA-239 QA)
                axum::routing::put(serve_admin_user)
                    .delete(serve_admin_user)
                    .get(serve_admin_user),
            )
            // (QA of O3b) the registration's two calls
            .route("/admin/realms/{realm}/users", post(serve_admin_create_user))
            .route(
                "/admin/realms/{realm}/users/{id}/reset-password",
                axum::routing::put(serve_admin_reset_password),
            )
            // (VEZHA-84) the role calls of the role endpoint
            .route("/admin/realms/{realm}/roles/{role}", get(serve_admin_role))
            .route(
                "/admin/realms/{realm}/users/{id}/role-mappings/realm",
                post(serve_admin_role_mapping).delete(serve_admin_role_mapping),
            )
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                close_connections_when_unreachable,
            ))
            .with_state(state.clone());
        let task = serve_http(listener, state.dropping.clone(), router);
        OidcStub { state, task }
    }

    /// The `iss` value of correctly minted tokens (also the configured issuer).
    pub(crate) fn issuer(&self) -> &str {
        &self.state.issuer
    }

    /// Number of times the JWKS endpoint was fetched.
    pub(crate) fn jwks_hits(&self) -> usize {
        self.state.jwks_hits.load(Ordering::SeqCst)
    }

    /// (VEZHA-96) Runs `hook` inside every JWKS request, before the stub answers.
    ///
    /// The JWKS is fetched by `verify_admin_role`, which `ensure_oidc_user_db`
    /// calls AFTER it has loaded the user row and BEFORE `require_user_from_token`
    /// asks for the blocked / deleted status. So the hook is the one place a test
    /// can break the database between those two lookups, deterministically. The
    /// verifier fetches the JWKS only when its cache is cold or lacks the `kid`:
    /// `MovableClock::expire_key_set` makes the next request fetch again.
    pub(crate) fn on_jwks_request<F, Fut>(&self, hook: F)
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        *self.state.jwks_hook.lock().unwrap() = Some(Arc::new(move || Box::pin(hook())));
    }

    /// (VEZHA-96) Removes the hook of [`OidcStub::on_jwks_request`].
    pub(crate) fn clear_jwks_hook(&self) {
        *self.state.jwks_hook.lock().unwrap() = None;
    }

    /// Number of times the userinfo endpoint was called.
    pub(crate) fn userinfo_hits(&self) -> usize {
        self.state.userinfo_hits.load(Ordering::SeqCst)
    }

    pub(crate) fn set_userinfo_mode(&self, mode: UserinfoMode) {
        *self.state.userinfo_mode.lock().unwrap() = mode;
    }

    /// (VEZHA-213) How the JWKS endpoint answers from now on. Userinfo is not
    /// affected, so `Status` / `Garbage` model a key-set outage with a working
    /// identity provider otherwise.
    pub(crate) fn set_jwks_mode(&self, mode: JwksMode) {
        *self.state.jwks_mode.lock().unwrap() = mode;
    }

    /// (VEZHA-44) Number of times the `/token` endpoint was called.
    pub(crate) fn token_hits(&self) -> usize {
        self.state.token_hits.load(Ordering::SeqCst)
    }

    /// (VEZHA-44) Raw urlencoded form of the last `/token` call.
    pub(crate) fn last_token_form(&self) -> Option<String> {
        self.state.last_token_form.lock().unwrap().clone()
    }

    pub(crate) fn set_token_mode(&self, mode: TokenMode) {
        *self.state.token_mode.lock().unwrap() = mode;
    }

    /// (VEZHA-46) How the Keycloak admin API behaves from now on.
    pub(crate) fn set_admin_mode(&self, mode: AdminMode) {
        let before = std::mem::replace(&mut *self.state.admin_mode.lock().unwrap(), mode);
        if before == AdminMode::Unreachable && mode != AdminMode::Unreachable {
            // (VEZHA-80) a provider that was unreachable and recovers accepts connections again,
            // so a retry after the failure can be made on the same app
            self.state
                .dropping
                .store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// (VEZHA-97) Parks the next Keycloak admin call of `point` (recorded, not answered) until
    /// the returned hold is released or dropped. See [`AdminHold`].
    pub(crate) fn hold_admin_call(&self, point: AdminHoldPoint) -> AdminHold {
        let (release, _) = tokio::sync::watch::channel(false);
        let inner = Arc::new(AdminHoldInner {
            point,
            reached: tokio::sync::Semaphore::new(0),
            release,
        });
        *self.state.admin_hold.lock().unwrap() = Some(inner.clone());
        AdminHold(inner)
    }

    /// (VEZHA-46) Every admin API request received so far, in order.
    pub(crate) fn admin_calls(&self) -> Vec<AdminCall> {
        self.state.admin_calls.lock().unwrap().clone()
    }

    /// (VEZHA-22) What the stub says about `user` on `GET /admin/realms/{realm}/users/{id}` from
    /// now on (the account standing the session watchdog asks for).
    pub(crate) fn set_idp_user(&self, user: Uuid, state: IdpUser) {
        self.state
            .idp_users
            .lock()
            .unwrap()
            .insert(user.to_string(), state);
    }

    /// (VEZHA-46) Forgets the recorded admin calls.
    pub(crate) fn clear_admin_calls(&self) {
        self.state.admin_calls.lock().unwrap().clear();
    }

    /// (VEZHA-45) "Identity provider unreachable", cheaply: from now on every
    /// NEW connection is accepted and closed at once, without a response, so
    /// the backend's HTTP client fails with a transport error (as it does for
    /// a refused connection). A refused connection is the more literal model
    /// but takes about 2 seconds per attempt on Windows (the stack retries a
    /// reset connect), which made two cases cost 4 seconds. Only new
    /// connections are affected: a keep-alive connection the client already
    /// holds keeps being served, so switch the mode before the first request
    /// of an app (the suites build a fresh app per case).
    pub(crate) fn drop_connections(&self) {
        self.state.dropping.store(true, Ordering::SeqCst);
    }

    /// (VEZHA-44) Stops serving: afterwards connections to the stub's port are
    /// refused, which is what "identity provider unreachable" looks like to
    /// the backend. Returns once the port refuses connections. Slow on
    /// Windows (see [`OidcStub::drop_connections`]).
    #[allow(dead_code)] // the suites use drop_connections; kept for a literal "refused" test
    pub(crate) async fn stop(&self) {
        self.task.abort();
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(self.state.addr)
                .await
                .is_err()
            {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("the OIDC stub still accepts connections after stop()");
    }

    /// Replaces the published key set (e.g. to model a key rotation).
    pub(crate) fn publish_only(&self, keys: Vec<(&str, &'static TestKey)>) {
        *self.state.published.lock().unwrap() = keys
            .into_iter()
            .map(|(kid, key)| (kid.to_string(), key))
            .collect();
    }

    /// Settings for the PRODUCTION `OidcSettings::from_lookup`, pointing the
    /// issuer (and therefore the derived JWKS and userinfo URLs) at the stub.
    /// `extra` entries override or add lookup keys.
    pub(crate) fn settings(&self, extra: &[(&str, &str)]) -> OidcSettings {
        let mut map: HashMap<String, String> = HashMap::from([
            ("OIDC_ISSUER_URL".to_string(), self.issuer().to_string()),
            ("OIDC_CLIENT_ID".to_string(), CLIENT_ID.to_string()),
            ("KEYCLOAK_ADMIN".to_string(), "stub-admin".to_string()),
        ]);
        for (key, value) in extra {
            map.insert((*key).to_string(), (*value).to_string());
        }
        OidcSettings::from_lookup(&move |key: &str| map.get(key).cloned())
            .expect("stub settings are complete")
    }

    /// A fresh production identity provider (the adapter with an EMPTY key-set cache, the `Ports` pair over it, the handlers' view of
    /// the configuration, a clock the test moves) pointed at the stub. Use one per test: the adapter caches the key set.
    pub(crate) fn rig(&self) -> Arc<IdentityRig> {
        self.rig_with(&[])
    }

    /// [`OidcStub::rig`] with `extra` settings (`OIDC_AUDIENCE`, `OIDC_EXTERNAL_ISSUER_URL`, ...) over the stub's own.
    pub(crate) fn rig_with(&self, extra: &[(&str, &str)]) -> Arc<IdentityRig> {
        IdentityRig::build(self.settings(extra))
    }

    /// Mints a token according to `spec`.
    pub(crate) fn mint(&self, spec: &TokenSpec) -> String {
        mint_token(self.issuer(), spec)
    }

    /// Two tokens of the same platform admin: one signed by the published key, one by the rogue
    /// key under its own kid (a key the key set lacks until a test publishes it). The pair the
    /// key-set tests of `auth_tests` and `auth_admin_sync_tests` start from.
    pub(crate) fn admin_and_rogue_tokens(&self, email: &str) -> (String, String) {
        (
            self.mint(&TokenSpec::user(email).admin()),
            self.mint(&TokenSpec::user(email).admin().rogue_key_with_its_own_kid()),
        )
    }

    /// A syntactically valid token whose header says HS256 and whose
    /// signature is an HMAC over a secret the attacker picked: the classic
    /// algorithm-confusion probe. Carries admin claims and the published kid.
    pub(crate) fn mint_hs256_confusion(&self, email: &str) -> String {
        let now = datetime::unix_now();
        let claims = serde_json::json!({
            "iss": self.issuer(), "sub": Uuid::new_v4().to_string(), "email": email,
            "iat": now, "exp": now + 3600,
            "realm_access": { "roles": ["platform-admin"] },
        });
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
        header.kid = Some(PRIMARY_KID.to_string());
        jsonwebtoken::encode(
            &header,
            &claims,
            &jsonwebtoken::EncodingKey::from_secret(b"attacker").expect("hs256 key"),
        )
        .expect("mint hs256 token")
    }
}

/// Mints a token according to `spec` for the issuer `default_issuer` (used
/// unless the spec overrides it). A free function so the stub's own `/token`
/// handler can mint without an `OidcStub` handle.
fn mint_token(default_issuer: &str, spec: &TokenSpec) -> String {
    let now = datetime::unix_now();
    let issuer = spec
        .issuer
        .clone()
        .unwrap_or_else(|| default_issuer.to_string());
    let mut claims = serde_json::json!({
        "iss": issuer,
        "aud": "account",
        "azp": CLIENT_ID,
        "sub": spec.sub,
        "email": spec.email,
        "name": spec.name,
        "preferred_username": spec.email,
        "iat": now + spec.issued_at_offset,
        "exp": now + spec.expires_in,
    });
    if let Some(roles) = &spec.realm_roles {
        claims["realm_access"] = serde_json::json!({ "roles": roles });
    }
    if let Some(verified) = &spec.email_verified {
        claims["email_verified"] = verified.clone();
    }
    for (name, over) in [("aud", &spec.aud), ("azp", &spec.azp)] {
        match over.as_deref() {
            Some(serde_json::Value::Null) => {
                claims.as_object_mut().expect("claims").remove(name);
            }
            Some(value) => claims[name] = value.clone(),
            None => {}
        }
    }
    if spec.omit_issuer {
        claims.as_object_mut().expect("claims").remove("iss");
    }
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = spec.kid.clone();
    let key = match spec.signer {
        Signer::Primary => PRIMARY.encoding_key(),
        Signer::Rogue => ROGUE.encoding_key(),
    };
    jsonwebtoken::encode(&header, &claims, &key).expect("mint token")
}

/// What to put in a minted token. Start from [`TokenSpec::user`] and adjust.
#[derive(Clone, Debug)]
pub(crate) struct TokenSpec {
    pub(crate) sub: String,
    pub(crate) email: String,
    pub(crate) name: String,
    /// `Some(roles)` -> `realm_access.roles`; `None` -> no `realm_access`.
    pub(crate) realm_roles: Option<Vec<String>>,
    /// Header `kid`; `None` omits it.
    pub(crate) kid: Option<String>,
    pub(crate) signer: Signer,
    /// `None` -> the stub's own issuer.
    pub(crate) issuer: Option<String>,
    /// Seconds from now; negative = already expired (mind the 60 s leeway).
    pub(crate) expires_in: i64,
    pub(crate) issued_at_offset: i64,
    /// VEZHA-70: the raw `email_verified` claim; `None` omits it (what a token without the
    /// claim looks like, the default: such a token accepts no invitation).
    pub(crate) email_verified: Option<serde_json::Value>,
    /// `Some(v)` replaces the `aud` claim (`"account"` otherwise); `Value::Null` omits it.
    pub(crate) aud: Option<Box<serde_json::Value>>,
    /// `Some(v)` replaces the `azp` claim (the stub's client id otherwise); `Value::Null` omits it.
    pub(crate) azp: Option<Box<serde_json::Value>>,
    /// (VEZHA-36 O3b) The token has no `iss` claim at all ([`TokenSpec::without_issuer`]).
    pub(crate) omit_issuer: bool,
}

impl TokenSpec {
    /// A valid token for `email` with an empty role list (a non-admin).
    pub(crate) fn user(email: &str) -> Self {
        Self {
            sub: Uuid::new_v4().to_string(),
            email: email.to_string(),
            name: email.to_string(),
            realm_roles: Some(vec!["default-roles-vezha".to_string()]),
            kid: Some(PRIMARY_KID.to_string()),
            signer: Signer::Primary,
            issuer: None,
            expires_in: 3600,
            issued_at_offset: 0,
            email_verified: None,
            aud: None,
            azp: None,
            omit_issuer: false,
        }
    }

    /// A valid token for `email` whose e-mail the identity provider asserts as verified
    /// (VEZHA-70: only such a token accepts an invitation).
    pub(crate) fn verified(email: &str) -> Self {
        Self::user(email).email_verified(true)
    }

    /// The identity provider asserts (`true`) or denies (`false`) the e-mail (VEZHA-70).
    pub(crate) fn email_verified(mut self, verified: bool) -> Self {
        self.email_verified = Some(serde_json::Value::Bool(verified));
        self
    }

    /// Any raw `email_verified` claim value (a string, a number, `null`, ...).
    pub(crate) fn email_verified_raw(mut self, value: serde_json::Value) -> Self {
        self.email_verified = Some(value);
        self
    }

    /// Sets the `aud` claim (a string or a list; `Value::Null` omits it).
    pub(crate) fn aud(mut self, aud: serde_json::Value) -> Self {
        self.aud = Some(Box::new(aud));
        self
    }

    /// Sets the `azp` claim (`Value::Null` omits it).
    pub(crate) fn azp(mut self, azp: serde_json::Value) -> Self {
        self.azp = Some(Box::new(azp));
        self
    }

    pub(crate) fn sub(mut self, sub: Uuid) -> Self {
        self.sub = sub.to_string();
        self
    }

    pub(crate) fn admin(self) -> Self {
        self.roles(&["default-roles-vezha", "platform-admin"])
    }

    pub(crate) fn roles(mut self, roles: &[&str]) -> Self {
        self.realm_roles = Some(roles.iter().map(|r| (*r).to_string()).collect());
        self
    }

    pub(crate) fn no_realm_access(mut self) -> Self {
        self.realm_roles = None;
        self
    }

    /// Expired one hour ago, well outside the verifier's 60 s leeway.
    pub(crate) fn expired(mut self) -> Self {
        self.expires_in = -3600;
        self.issued_at_offset = -7200;
        self
    }

    /// Signed by the rogue key while claiming the PUBLISHED `kid`.
    pub(crate) fn signed_by_rogue_key(mut self) -> Self {
        self.signer = Signer::Rogue;
        self
    }

    /// Signed by the rogue key under a `kid` the JWKS does not contain.
    pub(crate) fn rogue_key_unknown_kid(mut self) -> Self {
        self.signer = Signer::Rogue;
        self.kid = Some(ROGUE_KID.to_string());
        self
    }

    /// Signed by the rogue key under [`ROGUE_KID`], for tests that publish it.
    pub(crate) fn rogue_key_with_its_own_kid(self) -> Self {
        self.rogue_key_unknown_kid()
    }

    pub(crate) fn wrong_issuer(mut self) -> Self {
        self.issuer = Some("http://127.0.0.1:1/realms/some-other-realm".to_string());
        self
    }

    pub(crate) fn issuer(mut self, issuer: &str) -> Self {
        self.issuer = Some(issuer.to_string());
        self
    }

    /// (VEZHA-36 O3b) A correctly signed token with NO `iss` claim: the adapter's verifier requires it (the reference code checked the
    /// issuer only when the token had one, so such a token was an administrator).
    pub(crate) fn without_issuer(mut self) -> Self {
        self.issuer = Some(String::new());
        self.omit_issuer = true;
        self
    }

    pub(crate) fn without_kid(mut self) -> Self {
        self.kid = None;
        self
    }
}

/// `TestApp` moved to `http_harness` (VEZHA-44) and generalised there; it is
/// re-exported so `use super::oidc_stub::*` keeps working unchanged.
pub(crate) use super::http_harness::TestApp;

// ---------------------------------------------------------------------------
// Database fixtures
// ---------------------------------------------------------------------------

/// A row for `app_users` (columns from `BUSINESS_SCHEMA_SQL`; the license /
/// pause / ip-policy columns keep their schema defaults).
pub(crate) struct SeedUser {
    pub(crate) id: Uuid,
    pub(crate) email: String,
    pub(crate) name: String,
    /// The stored flag. The token claim overwrites it on every request.
    pub(crate) is_admin: bool,
    pub(crate) blocked: bool,
    pub(crate) deleted: bool,
}

impl SeedUser {
    pub(crate) fn new(email: &str) -> Self {
        Self {
            id: Uuid::new_v4(),
            email: email.to_string(),
            name: email.to_string(),
            is_admin: false,
            blocked: false,
            deleted: false,
        }
    }

    pub(crate) fn platform_admin(mut self) -> Self {
        self.is_admin = true;
        self
    }

    pub(crate) fn blocked(mut self) -> Self {
        self.blocked = true;
        self
    }

    pub(crate) fn deleted(mut self) -> Self {
        self.deleted = true;
        self
    }

    /// A token for this user with the matching `sub`.
    pub(crate) fn token_spec(&self) -> TokenSpec {
        TokenSpec::user(&self.email).sub(self.id)
    }

    pub(crate) async fn insert(&self, client: &tokio_postgres::Client) {
        let now = datetime::now();
        let blocked_at: Option<Timestamp> = self.blocked.then_some(now);
        let deleted_at: Option<Timestamp> = self.deleted.then_some(now);
        client
            .execute(
                "INSERT INTO app_users \
                 (id, email, password, name, is_admin, blocked_at, deleted_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
                &[
                    &self.id,
                    &self.email,
                    &format!("oidc:{}", self.id),
                    &self.name,
                    &self.is_admin,
                    &blocked_at,
                    &deleted_at,
                ],
            )
            .await
            .expect("seed app_users row");
    }
}

/// The standard cast, seeded into one disposable database.
pub(crate) struct AuthFixture {
    /// `app_users.is_admin = TRUE`.
    pub(crate) platform_admin: SeedUser,
    /// `clusters.owner_id` of `cluster_id`.
    pub(crate) owner: SeedUser,
    /// `cluster_members.role = 'Admin'`.
    pub(crate) cluster_admin: SeedUser,
    /// `cluster_members.role = 'Manager'`.
    pub(crate) manager: SeedUser,
    /// `cluster_members.role = 'Viewer'`.
    pub(crate) viewer: SeedUser,
    /// A plain user with no cluster membership.
    pub(crate) outsider: SeedUser,
    /// `blocked_at` set.
    pub(crate) blocked: SeedUser,
    /// `deleted_at` set.
    pub(crate) deleted: SeedUser,
    pub(crate) cluster_id: Uuid,
}

impl AuthFixture {
    /// Inserts the users and one cluster with its members into `db`.
    pub(crate) async fn seed(db: &TestDb) -> AuthFixture {
        let fixture = AuthFixture {
            platform_admin: SeedUser::new("root@vezha.test").platform_admin(),
            owner: SeedUser::new("owner@vezha.test"),
            cluster_admin: SeedUser::new("cluster-admin@vezha.test"),
            manager: SeedUser::new("manager@vezha.test"),
            viewer: SeedUser::new("viewer@vezha.test"),
            outsider: SeedUser::new("outsider@vezha.test"),
            blocked: SeedUser::new("blocked@vezha.test").blocked(),
            deleted: SeedUser::new("deleted@vezha.test").deleted(),
            cluster_id: Uuid::new_v4(),
        };
        let client = connect_postgres(db.url(), "auth-fixture")
            .await
            .expect("connect to the test database");
        for user in [
            &fixture.platform_admin,
            &fixture.owner,
            &fixture.cluster_admin,
            &fixture.manager,
            &fixture.viewer,
            &fixture.outsider,
            &fixture.blocked,
            &fixture.deleted,
        ] {
            user.insert(&client).await;
        }
        client
            .execute(
                "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
                 VALUES ($1, $2, 'fixture-cluster', 120)",
                &[&fixture.cluster_id, &fixture.owner.id],
            )
            .await
            .expect("seed cluster");
        for (user, role) in [
            (&fixture.cluster_admin, "Admin"),
            (&fixture.manager, "Manager"),
            (&fixture.viewer, "Viewer"),
        ] {
            client
                .execute(
                    "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ($1, $2, $3)",
                    &[&fixture.cluster_id, &user.id, &role],
                )
                .await
                .expect("seed cluster member");
        }
        fixture
    }
}

#[cfg(test)]
mod stub_tests {
    use super::*;

    /// (VEZHA-45) The drop mode makes the identity provider "unreachable"
    /// without the ~2 s a refused connect costs on Windows, and does not
    /// reach any handler.
    #[tokio::test]
    async fn drop_mode_fails_new_connections_fast_and_serves_nothing() {
        let stub = OidcStub::start().await;
        let url = format!("{}/protocol/openid-connect/certs", stub.issuer());

        let ok = reqwest::Client::new()
            .get(&url)
            .send()
            .await
            .expect("served before the drop");
        assert!(ok.status().is_success());
        assert_eq!(stub.jwks_hits(), 1);

        stub.drop_connections();
        let started = Instant::now();
        // a new client: no pooled connection from before the switch
        let failed = reqwest::Client::new().get(&url).send().await;
        assert!(
            failed.is_err(),
            "the connection must be dropped: {failed:?}"
        );
        assert!(
            started.elapsed() < StdDuration::from_secs(1),
            "dropping is meant to be fast: {:?}",
            started.elapsed()
        );
        assert_eq!(stub.jwks_hits(), 1, "no request reached a handler");
    }

    /// (VEZHA-97 QA) The hold of the stub's Keycloak admin API: the call of its point is recorded
    /// and then PARKED (no answer can have been given while the hold is in place), a call of the
    /// other point is not, and the call is answered once the hold is released by hand OR dropped
    /// (the drop is what frees a handler when a test fails and unwinds with the hold in scope).
    /// A released hold lets later calls through. No sleep decides anything: the test waits for
    /// the call to arrive and for its answer, each under a generous bound that only a hang hits.
    #[tokio::test]
    async fn a_held_admin_call_stays_parked_until_the_hold_is_released_or_dropped() {
        let stub = OidcStub::start().await;
        let base = stub
            .issuer()
            .split("/realms/")
            .next()
            .expect("the issuer has a realm")
            .to_string();
        let token_url = format!("{base}/realms/master/protocol/openid-connect/token");
        let user_url = format!("{base}/admin/realms/{REALM}/users/some-user");
        let client = reqwest::Client::new();
        let bound = StdDuration::from_secs(30);

        for release_by_drop in [false, true] {
            let hold = stub.hold_admin_call(AdminHoldPoint::Token);
            let calls_before = stub.admin_calls().len();
            let parked = tokio::spawn({
                let (client, url) = (client.clone(), token_url.clone());
                async move { client.post(&url).send().await.map(|r| r.status().as_u16()) }
            });
            tokio::time::timeout(bound, hold.reached())
                .await
                .expect("the held call arrives");
            assert_eq!(
                stub.admin_calls().len(),
                calls_before + 1,
                "the parked call is recorded"
            );
            assert!(!parked.is_finished(), "a parked call has no answer");

            // the other point is not held
            let user_call = client
                .put(&user_url)
                .json(&serde_json::json!({ "enabled": false }))
                .send();
            let user = tokio::time::timeout(bound, user_call)
                .await
                .expect("a call of the other point is answered at once")
                .expect("the user call");
            assert_eq!(user.status().as_u16(), 204);
            assert!(!parked.is_finished(), "still parked");

            let kept = if release_by_drop {
                drop(hold);
                None
            } else {
                hold.release();
                Some(hold)
            };
            let status = tokio::time::timeout(bound, parked)
                .await
                .expect("the parked call is answered once the hold is gone")
                .expect("the task")
                .expect("the answer");
            assert_eq!(status, 200, "release_by_drop = {release_by_drop}");

            // a released hold lets every later call through
            let again = tokio::time::timeout(bound, client.post(&token_url).send())
                .await
                .expect("a later call is not parked")
                .expect("the answer");
            assert_eq!(again.status().as_u16(), 200);
            drop(kept);
        }
    }

    /// (VEZHA-84) The role calls of the stub's Keycloak admin API: the role lookup serves a
    /// representation with an id, the mapping calls answer 204, and the modes fail exactly the
    /// calls they name (`UsersStatus` both, `RoleMappingStatus` the mapping only).
    #[tokio::test]
    async fn the_role_calls_of_the_stub_follow_the_admin_mode() {
        let stub = OidcStub::start().await;
        let base = stub.issuer().split("/realms/").next().unwrap().to_string();
        let role_url = format!("{base}/admin/realms/{REALM}/roles/platform-admin");
        let mapping_url =
            format!("{base}/admin/realms/{REALM}/users/some-user/role-mappings/realm");
        let client = reqwest::Client::new();
        let status = |response: reqwest::Response| response.status().as_u16();

        let role = client.get(&role_url).send().await.unwrap();
        assert_eq!(role.status().as_u16(), 200);
        let role: serde_json::Value = role.json().await.unwrap();
        assert_eq!(role["name"], "platform-admin");
        assert!(role["id"].as_str().is_some_and(|id| !id.is_empty()));
        assert_eq!(status(client.post(&mapping_url).send().await.unwrap()), 204);
        assert_eq!(
            status(client.delete(&mapping_url).send().await.unwrap()),
            204
        );

        stub.set_admin_mode(AdminMode::RoleMappingStatus(409));
        assert_eq!(status(client.get(&role_url).send().await.unwrap()), 200);
        assert_eq!(status(client.post(&mapping_url).send().await.unwrap()), 409);
        assert_eq!(
            status(client.delete(&mapping_url).send().await.unwrap()),
            409
        );

        stub.set_admin_mode(AdminMode::UsersStatus(500));
        assert_eq!(status(client.get(&role_url).send().await.unwrap()), 500);
        assert_eq!(status(client.post(&mapping_url).send().await.unwrap()), 500);
        assert_eq!(stub.admin_calls().len(), 8, "every call is recorded");
    }
}
