//! TEST ONLY: the shared pieces of the integration tests of `vezha-adapter-keycloak`: the hand-written HTTP server, the fixed RSA
//! keys, a token minter, the model of a Keycloak realm (`model`), a log capture and small builders.

#![allow(dead_code)]

pub mod keys;
pub mod model;
pub mod server;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};
use vezha_adapter_keycloak::{JwksClock, KeycloakConfig, KeycloakIdentity, KeycloakSettings};

#[allow(unused_imports)]
pub use keys::{PRIMARY, ROGUE, TestKey};
#[allow(unused_imports)]
pub use server::{Reply, Request, Server};

pub const PRIMARY_KID: &str = "kid-primary";
pub const ROGUE_KID: &str = "kid-rogue";
pub const REALM: &str = "vezha";
pub const CLIENT_ID: &str = "vezha-api";
pub const CLIENT_SECRET: &str = "test-only-client-secret";
pub const SERVICE_ID: &str = "vezha-service";
pub const SERVICE_SECRET: &str = "test-only-service-secret";
pub const ADMIN_USER: &str = "admin";
pub const ADMIN_PASSWORD: &str = "test-only-admin-password";

/// Seconds since the epoch, now.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs()
}

pub fn issuer_of(server: &Server) -> String {
    format!("{}/realms/{REALM}", server.origin())
}

/// Settings against `server` as the issuer's host, the service account complete (client credentials).
pub fn settings(server: &Server) -> KeycloakSettings {
    let mut s = KeycloakSettings::new(issuer_of(server), CLIENT_ID);
    s.service_client_id = Some(SERVICE_ID.to_string());
    s.service_client_secret = Some(SERVICE_SECRET.to_string());
    s.http_timeout = Duration::from_secs(5);
    s
}

pub fn identity_with(settings: KeycloakSettings) -> KeycloakIdentity {
    let cfg = KeycloakConfig::from_settings(settings).expect("valid settings");
    KeycloakIdentity::new(cfg).expect("client")
}

pub fn identity(server: &Server) -> KeycloakIdentity {
    identity_with(settings(server))
}

/// An adapter whose cache clock the test moves.
pub fn identity_clocked(settings: KeycloakSettings) -> (KeycloakIdentity, Arc<MovableClock>) {
    let clock = Arc::new(MovableClock::default());
    let cfg = KeycloakConfig::from_settings(settings).expect("valid settings");
    let idp = KeycloakIdentity::with_cache_clock(cfg, clock.clone()).expect("client");
    (idp, clock)
}

/// A monotonic clock a test advances.
pub struct MovableClock {
    base: Instant,
    offset: Mutex<Duration>,
}

impl Default for MovableClock {
    fn default() -> Self {
        MovableClock {
            base: Instant::now(),
            offset: Mutex::new(Duration::ZERO),
        }
    }
}

impl MovableClock {
    pub fn advance(&self, by: Duration) {
        *self.offset.lock().unwrap() += by;
    }
}

impl JwksClock for MovableClock {
    fn now(&self) -> Instant {
        self.base + *self.offset.lock().unwrap()
    }
}

pub fn b64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[n as usize & 63] as char);
        }
    }
    out
}

/// A JWT signed with `key` (RS256 unless `alg` says otherwise), with `kid` in the header when given.
pub fn mint_alg(alg: Algorithm, key: &TestKey, kid: Option<&str>, claims: &Value) -> String {
    let mut header = Header::new(alg);
    header.kid = kid.map(str::to_string);
    let encoding = EncodingKey::from_rsa_pem(key.private_pem.as_bytes()).expect("test key");
    jsonwebtoken::encode(&header, claims, &encoding).expect("sign")
}

pub fn mint(key: &TestKey, kid: &str, claims: &Value) -> String {
    mint_alg(Algorithm::RS256, key, Some(kid), claims)
}

/// The claims of a token this provider would issue to an admin or to an ordinary user.
pub fn claims(issuer: &str, roles: &[&str]) -> Value {
    json!({
        "iss": issuer,
        "exp": now() + 300,
        "iat": now(),
        "sub": "user-1",
        "azp": CLIENT_ID,
        "realm_access": { "roles": roles },
    })
}

/// The JWKS document of `(kid, key)` pairs.
pub fn jwks(keys: &[(&str, &TestKey)]) -> Value {
    json!({
        "keys": keys.iter().map(|(kid, key)| json!({
            "kid": kid, "kty": "RSA", "alg": "RS256", "use": "sig", "n": key.n, "e": key.e,
        })).collect::<Vec<_>>()
    })
}

/// An unsigned token (`alg: none`) with the given header kid and claims.
pub fn unsigned(kid: Option<&str>, claims: &Value) -> String {
    let mut header = json!({ "alg": "none", "typ": "JWT" });
    if let Some(kid) = kid {
        header["kid"] = json!(kid);
    }
    format!(
        "{}.{}.",
        b64url(header.to_string().as_bytes()),
        b64url(claims.to_string().as_bytes())
    )
}

/// An HS256 token whose secret is the public modulus of `key` (the algorithm-confusion attack on an RS256 verifier).
pub fn hs256_with_public_key(key: &TestKey, kid: &str, claims: &Value) -> String {
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some(kid.to_string());
    jsonwebtoken::encode(
        &header,
        claims,
        &EncodingKey::from_secret(key.n.as_bytes()).expect("hmac key"),
    )
    .expect("sign")
}

/// A provider that serves only a key set, which the test can swap; every request is recorded by the server.
pub struct KeySet {
    pub server: Server,
    certs: Arc<Mutex<Reply>>,
}

impl KeySet {
    pub async fn start(keys: &[(&str, &TestKey)]) -> KeySet {
        Self::start_with(Reply::ok_json(&jwks(keys))).await
    }

    pub async fn start_with(reply: Reply) -> KeySet {
        let certs = Arc::new(Mutex::new(reply));
        let shared = certs.clone();
        let server = Server::start(move |req| {
            if req.path() == "/realms/vezha/protocol/openid-connect/certs" {
                shared.lock().unwrap().clone()
            } else {
                Reply::status(404)
            }
        })
        .await;
        KeySet { server, certs }
    }

    pub fn publish(&self, keys: &[(&str, &TestKey)]) {
        *self.certs.lock().unwrap() = Reply::ok_json(&jwks(keys));
    }

    pub fn answer(&self, reply: Reply) {
        *self.certs.lock().unwrap() = reply;
    }

    pub fn issuer(&self) -> String {
        issuer_of(&self.server)
    }

    pub fn fetches(&self) -> usize {
        self.server.count()
    }

    pub fn claims(&self, roles: &[&str]) -> Value {
        claims(&self.issuer(), roles)
    }
}

// ------------------------------------------------------------------------------------------------------------------ log capture

/// A `tracing` subscriber that keeps every event as one line (`LEVEL target: fields`), so a test can assert that no secret was
/// logged. Installed per thread (`capture_logs`): use it in a current-thread `#[tokio::test]`.
#[derive(Clone, Default)]
pub struct LogCapture {
    lines: Arc<Mutex<Vec<String>>>,
}

impl LogCapture {
    pub fn lines(&self) -> Vec<String> {
        self.lines.lock().unwrap().clone()
    }

    pub fn text(&self) -> String {
        self.lines().join("\n")
    }
}

struct Fields(String);

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!(" {}={:?}", field.name(), value));
    }
}

impl Subscriber for LogCapture {
    /// The adapter's own events, at every level. (The dependencies log connection details at DEBUG / TRACE that a production filter
    /// drops: what is asserted here is what the ADAPTER writes.)
    fn enabled(&self, meta: &Metadata<'_>) -> bool {
        meta.target().starts_with("vezha_adapter_keycloak")
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, event: &Event<'_>) {
        let mut fields = Fields(String::new());
        event.record(&mut fields);
        self.lines.lock().unwrap().push(format!(
            "{} {}:{}",
            event.metadata().level(),
            event.metadata().target(),
            fields.0
        ));
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

/// The process-wide capture: installed as the GLOBAL subscriber on first use, before any event of the binary. (A thread-local
/// `set_default` is wrong for tests that run in parallel: a call site first hit by another test while no subscriber was set
/// caches "never interested" and stays silent for the rest of the process.) Every test of the binary writes into it, so a test
/// asserts on what is unique to it, and that no secret of any test is in any line.
pub fn global_logs() -> LogCapture {
    static CAPTURE: std::sync::OnceLock<LogCapture> = std::sync::OnceLock::new();
    CAPTURE
        .get_or_init(|| {
            let capture = LogCapture::default();
            let _ = tracing::subscriber::set_global_default(capture.clone());
            capture
        })
        .clone()
}
