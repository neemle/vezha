//! `KeycloakIdentity`: the one struct that implements both identity ports (`IdentityAdmin` in `admin.rs`, `TokenVerifier` in
//! `verify.rs`), with the shared pieces of an exchange: the checked send, the bounded JSON read, the log lines.
//!
//! What is logged (as in the reference code, and nothing more): the NAME of the failed call, the HTTP status, a transport error
//! without its URL. Never a request or response body (a refused answer can echo the password just sent or a client-secret hint),
//! never a token, never a secret.

use std::fmt;
use std::sync::Arc;

use reqwest::{RequestBuilder, Response, StatusCode};
use tracing::error;
use vezha_application::{IdentityError, IdentityErrorKind, IdentityStep};
use vezha_domain::log_gate::LogGate;

use crate::config::KeycloakConfig;
use crate::http::{BodyError, BuildError, Http, read_body};
use crate::jwks::{JwksCache, JwksClock};

/// The Keycloak adapter: the `IdentityAdmin` and `TokenVerifier` ports over one HTTP client, one configuration and one cached
/// key set. Share it (`Arc`) between the call sites: the key-set cache and its single-flight fetch are per instance.
pub struct KeycloakIdentity {
    pub(crate) cfg: KeycloakConfig,
    pub(crate) http: Http,
    pub(crate) jwks: JwksCache,
    /// Bounds the warning of a token that could not be verified (while the key set is down EVERY authenticated request ends there).
    pub(crate) unverified_warn: LogGate,
}

impl KeycloakIdentity {
    /// An adapter over `cfg` with the system clock for the key-set cache.
    pub fn new(cfg: KeycloakConfig) -> Result<Self, BuildError> {
        Self::with_cache_clock(cfg, Arc::new(crate::jwks::SystemJwksClock))
    }

    /// An adapter whose key-set cache reads its ages from `clock` (a test ages the cache without sleeping).
    pub fn with_cache_clock(
        cfg: KeycloakConfig,
        clock: Arc<dyn JwksClock>,
    ) -> Result<Self, BuildError> {
        let http = Http::new(cfg.http_timeout)?;
        let jwks = JwksCache::new(clock, cfg.jwks_ttl);
        Ok(KeycloakIdentity {
            cfg,
            http,
            jwks,
            unverified_warn: LogGate::new(),
        })
    }

    /// The resolved configuration.
    pub fn config(&self) -> &KeycloakConfig {
        &self.cfg
    }

    /// How many times the key set has been fetched since this adapter was built (successes and failures): what a test of the
    /// cache counts.
    pub fn jwks_fetches(&self) -> u64 {
        self.jwks.fetches()
    }

    /// Sends `request` and checks the answer: a transport failure (no answer, a timeout, a refused redirect) is
    /// `Unavailable`; a status that is neither a success nor one of `pass` is `Refused { status }`; a status in `pass` comes
    /// back as `Ok` for the caller to read (a 404 that means "already gone", a 409 that means "exists"). The body of a refused
    /// answer is not read: it can echo a secret, and only the status is of use.
    pub(crate) async fn exchange(
        &self,
        request: RequestBuilder,
        failure: &Failure,
        pass: &[StatusCode],
    ) -> Result<Response, IdentityError> {
        let response = request.send().await.map_err(|err| {
            error!(error = ?err.without_url(), "{}", failure.transport_log);
            IdentityError::new(failure.step, IdentityErrorKind::Unavailable)
        })?;
        let status = response.status();
        if !status.is_success() && !pass.contains(&status) {
            error!(status = %status.as_u16(), "{}", failure.status_log);
            return Err(IdentityError::new(
                failure.step,
                IdentityErrorKind::Refused {
                    status: status.as_u16(),
                },
            ));
        }
        Ok(response)
    }
}

impl fmt::Debug for KeycloakIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeycloakIdentity")
            .field("config", &self.cfg)
            .finish_non_exhaustive()
    }
}

/// One call of the provider: the step it is, and the two log lines of its two ways to fail.
pub(crate) struct Failure {
    pub(crate) step: IdentityStep,
    /// Logged when no answer came (connection, timeout).
    pub(crate) transport_log: &'static str,
    /// Logged, with the status, when the answer was not a success.
    pub(crate) status_log: &'static str,
}

/// The JSON value of the body of an answer that was a success: a body that is too large, cut off or not JSON is `Unparsable`
/// at `step`, logged by `log` (the reason, never the body).
pub(crate) async fn json_body(
    response: Response,
    step: IdentityStep,
    log: &'static str,
) -> Result<serde_json::Value, IdentityError> {
    let unparsable = || IdentityError::new(step, IdentityErrorKind::Unparsable);
    let bytes = match read_body(response).await {
        Ok(bytes) => bytes,
        Err(BodyError::TooLarge) => {
            error!(reason = "the body is larger than the limit", "{log}");
            return Err(unparsable());
        }
        Err(BodyError::Transport) => {
            error!(reason = "the body could not be read", "{log}");
            return Err(unparsable());
        }
    };
    serde_json::from_slice(&bytes).map_err(|_| {
        error!(reason = "the body is not JSON", "{log}");
        unparsable()
    })
}

/// Like [`json_body`], for a typed body: a body that does not have the shape of `T` is `Unparsable` too.
pub(crate) async fn typed_body<T: serde::de::DeserializeOwned>(
    response: Response,
    step: IdentityStep,
    log: &'static str,
) -> Result<T, IdentityError> {
    let value = json_body(response, step, log).await?;
    serde_json::from_value(value).map_err(|_| {
        error!(reason = "the body has not the expected shape", "{log}");
        IdentityError::new(step, IdentityErrorKind::Unparsable)
    })
}
