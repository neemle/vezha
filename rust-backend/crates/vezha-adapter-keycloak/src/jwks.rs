//! The key-set cache of `verify_admin_role`: the provider's JWKS, fetched lazily, trusted for `OIDC_JWKS_TTL_SECONDS`, refetched
//! when a token names a `kid` the fresh cache lacks (a key rotation) within a bounded budget, and not asked again for a few
//! seconds after a failed fetch. The rules are the reference code's (`get_jwks_key`, `jwks_plan`, `refresh_jwks`) step for step:
//!
//! * the fast path reads the cache under the read lock; a fresh cache that has the kid answers at once;
//! * the slow path is SINGLE FLIGHT: the write lock is held only to decide and to swap, never across the network call; the flight
//!   mutex is what is held while the provider is asked, so a slow or blackholed endpoint blocks the callers that need a fetch (one
//!   at a time, each of them then sees its outcome) and nobody else;
//! * a failed fetch leaves the keys and their age as they were and is remembered for [`JWKS_FAILURE_BACKOFF`];
//! * a fresh key set without the kid is refetched at most [`JWKS_UNKNOWN_KID_BURST`] times per [`JWKS_UNKNOWN_KID_WINDOW`];
//! * only RSA keys with a `kid` and a non-empty `n` and `e` that are not published for encryption (`use` absent or `sig`) are
//!   kept; a key set with none usable is a failure, not an empty answer (it would overwrite the cache with nothing and every
//!   admin would be demoted on its strength).

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use jsonwebtoken::DecodingKey;
use serde::Deserialize;
use tokio::sync::{Mutex, RwLock};

use crate::config::{
    JWKS_FAILURE_BACKOFF, JWKS_UNKNOWN_KID_BURST, JWKS_UNKNOWN_KID_WINDOW, MAX_BODY_BYTES,
};
use crate::http::{BodyError, Http, read_body};

/// The clock the age of the cached key set is read from. The system clock in production; a test moves its own.
pub trait JwksClock: Send + Sync {
    /// Now, on a monotonic clock.
    fn now(&self) -> Instant;
}

/// The monotonic system clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemJwksClock;

impl JwksClock for SystemJwksClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// Why the key set could not be used: it could not be fetched or parsed. Carries the cause for the log only; it never holds a
/// token or a claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct JwksUnavailable(pub(crate) String);

struct Inner {
    /// kid -> decoding key. Empty until the first fetch.
    keys: HashMap<String, DecodingKey>,
    /// Instant of the last successful fetch; `None` means "never fetched".
    fetched_at: Option<Instant>,
    /// Start of the current window of forced refetches for unknown kids, and how many of them it has used.
    unknown_kid_window: Option<(Instant, u32)>,
    /// When the last fetch FAILED and why (the negative cache). Cleared by the next successful fetch.
    last_failure: Option<(Instant, String)>,
    /// Single flight: whoever holds it is the only one fetching.
    flight: Arc<Mutex<()>>,
}

pub(crate) struct JwksCache {
    clock: Arc<dyn JwksClock>,
    ttl: Duration,
    inner: RwLock<Inner>,
    fetches: AtomicU64,
}

/// What a lookup does next, decided under the cache's write lock.
enum Step {
    /// The answer is known without asking the provider.
    Done(Result<Option<DecodingKey>, JwksUnavailable>),
    /// The key set has to be fetched.
    Fetch,
}

impl JwksCache {
    pub(crate) fn new(clock: Arc<dyn JwksClock>, ttl: Duration) -> Self {
        JwksCache {
            clock,
            ttl,
            inner: RwLock::new(Inner {
                keys: HashMap::new(),
                fetched_at: None,
                unknown_kid_window: None,
                last_failure: None,
                flight: Arc::new(Mutex::new(())),
            }),
            fetches: AtomicU64::new(0),
        }
    }

    pub(crate) fn fetches(&self) -> u64 {
        self.fetches.load(Ordering::SeqCst)
    }

    /// Whether a key set fetched at `fetched_at` is still inside the configured lifetime.
    fn is_fresh(&self, fetched_at: Option<Instant>) -> bool {
        fetched_at.is_some_and(|t| self.clock.now().saturating_duration_since(t) < self.ttl)
    }

    /// The key for `kid`. On a cache miss or a stale cache, the key set is fetched once and looked at again. `Ok(None)`: the key
    /// set (fresh or just fetched) publishes no such key. `Err`: the endpoint could not be fetched or its body parsed; the cache is
    /// left exactly as it was.
    pub(crate) async fn key(
        &self,
        http: &Http,
        url: &str,
        kid: &str,
    ) -> Result<Option<DecodingKey>, JwksUnavailable> {
        {
            let cache = self.inner.read().await;
            // A fresh cache without the kid falls through to the refresh: the provider rotated its keys.
            if self.is_fresh(cache.fetched_at)
                && let Some(key) = cache.keys.get(kid)
            {
                return Ok(Some(key.clone()));
            }
        }
        let flight = self.inner.read().await.flight.clone();
        let _turn = flight.lock().await;
        {
            let mut cache = self.inner.write().await;
            match self.plan(&mut cache, kid) {
                Step::Done(answer) => return answer,
                Step::Fetch => {}
            }
        }
        self.fetches.fetch_add(1, Ordering::SeqCst);
        let fetched = fetch_keys(http, url).await;
        let mut cache = self.inner.write().await;
        match fetched {
            Ok(new_keys) => {
                cache.keys = new_keys;
                cache.fetched_at = Some(self.clock.now());
                cache.last_failure = None;
                Ok(cache.keys.get(kid).cloned())
            }
            // The keys are not touched: a failed fetch neither empties the cache nor marks it fresh.
            Err(cause) => {
                cache.last_failure = Some((self.clock.now(), cause.clone()));
                Err(JwksUnavailable(cause))
            }
        }
    }

    fn plan(&self, cache: &mut Inner, kid: &str) -> Step {
        let fresh = self.is_fresh(cache.fetched_at);
        if fresh && let Some(key) = cache.keys.get(kid) {
            // refreshed by the fetch that held the flight before this caller
            return Step::Done(Ok(Some(key.clone())));
        }
        // the negative cache: the last fetch failed a moment ago, do not ask again yet
        let now = self.clock.now();
        if let Some((failed_at, cause)) = &cache.last_failure
            && now.saturating_duration_since(*failed_at) < JWKS_FAILURE_BACKOFF
        {
            return Step::Done(Err(JwksUnavailable(format!(
                "{cause} (not asked again for {} s after this failure)",
                JWKS_FAILURE_BACKOFF.as_secs()
            ))));
        }
        if fresh {
            // A fresh key set without this kid (a rotation, or a flood of made-up kids): the refetch is allowed a bounded
            // number of times per window.
            let (started, used) = match cache.unknown_kid_window {
                Some((started, used))
                    if now.saturating_duration_since(started) < JWKS_UNKNOWN_KID_WINDOW =>
                {
                    (started, used)
                }
                _ => (now, 0),
            };
            if used >= JWKS_UNKNOWN_KID_BURST {
                cache.unknown_kid_window = Some((started, used));
                return Step::Done(Err(JwksUnavailable(
                    "unknown key id: the forced refetch budget of this window is used up".into(),
                )));
            }
            cache.unknown_kid_window = Some((started, used + 1));
        }
        Step::Fetch
    }
}

/// Fetches and parses the key-set endpoint. Only RSA keys are extracted (Keycloak ships HS, ES and EdDSA keys in its rotation
/// set, but the token algorithm pin is RS256). The `Err` text is for the log: it names the step, never the body.
async fn fetch_keys(http: &Http, url: &str) -> Result<HashMap<String, DecodingKey>, String> {
    #[derive(Deserialize)]
    struct Jwks {
        keys: Vec<JwkEntry>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct JwkEntry {
        kid: Option<String>,
        kty: Option<String>,
        // RSA modulus and exponent, base64url-encoded. Skipped for non-RSA.
        n: Option<String>,
        e: Option<String>,
        // What the key is for (`sig` or `enc`); a key that does not say is a verification key.
        #[serde(rename = "use")]
        key_use: Option<String>,
    }
    let response = http
        .client
        .get(url)
        .send()
        .await
        .map_err(|err| format!("fetch JWKS: {}", err.without_url()))?;
    if !response.status().is_success() {
        return Err(format!("JWKS HTTP {}", response.status()));
    }
    let bytes = read_body(response).await.map_err(|err| match err {
        BodyError::TooLarge => format!("parse JWKS body: larger than {MAX_BODY_BYTES} bytes"),
        BodyError::Transport => "parse JWKS body: the body could not be read".to_string(),
    })?;
    // The error text names the kind and the place of the failure, not the body (serde_json's own Display can quote a value).
    let jwks: Jwks = serde_json::from_slice(&bytes).map_err(|err| {
        format!(
            "parse JWKS body: {:?} at line {} column {}",
            err.classify(),
            err.line(),
            err.column()
        )
    })?;
    let mut out = HashMap::new();
    for jwk in jwks.keys {
        let (Some(kid), Some(kty)) = (jwk.kid, jwk.kty) else {
            continue;
        };
        if kty != "RSA" {
            continue;
        }
        // A key published for encryption (a real Keycloak ships an RSA-OAEP `enc` key next to its signing keys) is not a
        // verification key: only an entry that says `sig`, or says nothing, is kept.
        if jwk.key_use.as_deref().is_some_and(|usage| usage != "sig") {
            continue;
        }
        let (Some(n), Some(e)) = (jwk.n, jwk.e) else {
            continue;
        };
        // An empty modulus or exponent is no key: `from_rsa_components` would accept it, the set would count as usable and a
        // set holding nothing else would then answer every token with a DECISION (not an administrator) instead of "could not
        // verify", demoting every stored administrator.
        if n.is_empty() || e.is_empty() {
            continue;
        }
        if let Ok(key) = DecodingKey::from_rsa_components(&n, &e) {
            out.insert(kid, key);
        }
    }
    // A key set with no usable key (`{"keys":[]}`, only non-RSA keys, ...) cannot verify any token. A realm always publishes an
    // active RSA signing key, so this is a broken answer (a proxy, a half-started provider), not a statement about the token: it
    // is "could not verify", the same as a failed fetch.
    if out.is_empty() {
        return Err("JWKS has no usable RSA key".to_string());
    }
    Ok(out)
}
