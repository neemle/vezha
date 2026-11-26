//! What the identity provider says about the account of an open session (VEZHA-22 fix batch,
//! finding E).
//!
//! The session watchdog (`session_watchdog`, every `WS_REAUTH_INTERVAL` = 60 s) used to ask only
//! OUR database: blocked, deleted, removed from the cluster, demoted. An account that was
//! disabled or deleted only in Keycloak kept its terminal, VNC, docker-exec, dashboard and
//! telemetry sessions for as long as the tab was open. Each tick now also asks the identity
//! provider, through the admin client the backend already has (the service account of
//! `KEYCLOAK_SERVICE_CLIENT_ID` or the admin user), `GET /admin/realms/{realm}/users/{id}`:
//!
//! * 404: the account is deleted at the identity provider: the session ends (`Gone`);
//! * 200 with `"enabled": false`: the account is disabled: the session ends (`Disabled`);
//! * 200 with `"enabled": true`: nothing changes (`Active`);
//! * anything else (the identity provider is unreachable, answers 5xx or 401/403, answers a body
//!   that is not a user, does not answer in [`LOOKUP_TIMEOUT`], the admin token cannot be had):
//!   [`IdpAccount::Unknown`], the session is KEPT, logged (rate limited), and the next tick asks
//!   again. The check fails OPEN on purpose: a Keycloak restart or a rotated service secret must
//!   not end every open terminal at once; the account-standing check of OUR database and the
//!   unanswered-tick limit keep their own rules, and an `Unknown` here never counts toward that
//!   limit (the IdP lookup is separate from the database tick and has its own bound).
//!
//! The user id is the Keycloak user id: `app_users.id` is the token's `sub` (the same invariant
//! the user sync loop and the block / delete routes rely on).
//!
//! The answers are cached per user for [`ACCOUNT_TTL`] (30 s, shorter than the 60 s tick, so every
//! tick asks again, while several sessions of one user in the same tick share ONE lookup) and the
//! admin token is cached for most of its `expires_in`, so a tick costs one HTTP call per user, not
//! per session, and the token request is not repeated per call.
//!
//! What this does NOT do (stated, owner decision, pinned by a test): the access token's own
//! expiry is NOT enforced. A terminal outlives the 5-minute token on purpose: the SPA refreshes
//! the cookie out of band and the session was authorised at its upgrade; killing it at token
//! expiry ended every terminal within minutes. The bound on a session's life is the maximum age
//! (`WS_MAX_SESSION_SECS`) of `session_watchdog`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

// the tokio clock: the same as the standard one in production, and the one a test with a paused
// clock moves (the cache and the token reuse follow it)
use tokio::time::Instant;
use uuid::Uuid;

use crate::log_gate::IntervalGate;
use crate::{OidcConfig, keycloak_admin_request, request_keycloak_admin_token};

/// How long one answer about an account is reused.
pub(crate) const ACCOUNT_TTL: Duration = Duration::from_secs(30);
/// The longest one lookup (admin token included) may take; shorter than the tick interval.
pub(crate) const LOOKUP_TIMEOUT: Duration = Duration::from_secs(8);
/// Cap on cached accounts (a stale entry is dropped first, then the oldest).
const MAX_CACHED_ACCOUNTS: usize = 10_000;
/// The admin token is reused for at most this long, and never past `expires_in` minus a margin.
const MAX_TOKEN_REUSE: Duration = Duration::from_secs(240);
const TOKEN_MARGIN: Duration = Duration::from_secs(15);
/// Without an `expires_in` the token is reused for this long.
const UNKNOWN_EXPIRY_REUSE: Duration = Duration::from_secs(20);

/// How long an `Unknown` answer is reused (so that the sessions of one tick share it).
pub(crate) const UNKNOWN_TTL: Duration = Duration::from_secs(5);

fn ttl_of(account: IdpAccount) -> Duration {
    match account {
        IdpAccount::Unknown => UNKNOWN_TTL,
        _ => ACCOUNT_TTL,
    }
}

/// A failed admin-token request is not retried for this long.
const TOKEN_RETRY_AFTER_FAILURE: Duration = Duration::from_secs(10);

#[derive(Default)]
struct TokenState {
    token: Option<(Instant, String)>,
    failed_at: Option<Instant>,
}

/// What the identity provider says about one account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IdpAccount {
    Active,
    /// `enabled: false`.
    Disabled,
    /// 404: no such user.
    Gone,
    /// No usable answer: the session is kept.
    Unknown,
}

impl IdpAccount {
    /// Does this answer withdraw the session's account?
    pub(crate) fn withdraws(self) -> bool {
        matches!(self, IdpAccount::Disabled | IdpAccount::Gone)
    }
}

/// The cache of the lookups of one process (a field of `AppState`).
pub(crate) struct IdpStanding {
    token: tokio::sync::Mutex<TokenState>,
    accounts: Mutex<HashMap<Uuid, (Instant, IdpAccount)>>,
    /// The lookups in flight, one lock per user (see `account`).
    flights: Mutex<HashMap<Uuid, Arc<tokio::sync::Mutex<()>>>>,
    failure_gate: IntervalGate,
}

impl IdpStanding {
    pub(crate) fn new() -> Self {
        Self {
            token: tokio::sync::Mutex::new(TokenState::default()),
            accounts: Mutex::new(HashMap::new()),
            flights: Mutex::new(HashMap::new()),
            failure_gate: IntervalGate::new(Duration::from_secs(300)),
        }
    }

    /// The identity provider's view of `user`, bounded by [`LOOKUP_TIMEOUT`]; `Unknown` for every
    /// way of not getting one (logged, rate limited, never with a body or a secret).
    pub(crate) async fn account(&self, oidc: &OidcConfig, user: Uuid) -> IdpAccount {
        if let Some(cached) = self.cached(user, Instant::now()) {
            return cached;
        }
        // Single flight per user: the sessions of one user that tick together wait for ONE lookup
        // and read its answer from the cache (an `Unknown` answer is cached for a few seconds for
        // the same reason: a dead identity provider is not asked once per session).
        let flight = self
            .flights
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(user)
            .or_default()
            .clone();
        let turn = flight.lock().await;
        let answer = match self.cached(user, Instant::now()) {
            Some(cached) => cached,
            None => {
                let answer =
                    match tokio::time::timeout(LOOKUP_TIMEOUT, self.lookup(oidc, user)).await {
                        Ok(answer) => answer,
                        Err(_elapsed) => {
                            self.note_failure("the lookup did not answer in time");
                            IdpAccount::Unknown
                        }
                    };
                self.remember(user, answer, Instant::now());
                answer
            }
        };
        drop(turn);
        {
            // nobody else waits for this user: forget the flight (the map stays bounded)
            let mut flights = self.flights.lock().unwrap_or_else(|e| e.into_inner());
            if Arc::strong_count(&flight) <= 2 {
                flights.remove(&user);
            }
        }
        answer
    }

    fn cached(&self, user: Uuid, now: Instant) -> Option<IdpAccount> {
        let accounts = self.accounts.lock().unwrap_or_else(|e| e.into_inner());
        accounts
            .get(&user)
            .filter(|(at, account)| now.saturating_duration_since(*at) < ttl_of(*account))
            .map(|(_, account)| *account)
    }

    fn remember(&self, user: Uuid, account: IdpAccount, now: Instant) {
        let mut accounts = self.accounts.lock().unwrap_or_else(|e| e.into_inner());
        if accounts.len() >= MAX_CACHED_ACCOUNTS && !accounts.contains_key(&user) {
            accounts.retain(|_, (at, _)| now.saturating_duration_since(*at) < ACCOUNT_TTL);
            while accounts.len() >= MAX_CACHED_ACCOUNTS {
                let Some(oldest) = accounts
                    .iter()
                    .min_by_key(|(_, (at, _))| *at)
                    .map(|(id, _)| *id)
                else {
                    break;
                };
                accounts.remove(&oldest);
            }
        }
        accounts.insert(user, (now, account));
    }

    /// Drops what is cached about `user` (the tests; a block or delete through our own routes
    /// could call it too, they already end the session through the database).
    #[cfg(test)]
    pub(crate) fn forget(&self, user: Uuid) {
        self.accounts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&user);
    }

    fn note_failure(&self, what: &'static str) {
        if self.failure_gate.due(std::time::Instant::now()).is_some() {
            tracing::warn!(
                what,
                "the identity provider could not say whether an open session's account is still \
                 enabled; the session is kept (fail open) and the next tick asks again. Logged at \
                 most once every 5 minutes"
            );
        }
    }

    async fn admin_token(&self, oidc: &OidcConfig) -> Option<String> {
        let mut state = self.token.lock().await;
        let now = Instant::now();
        if let Some((until, token)) = state.token.as_ref()
            && now < *until
        {
            return Some(token.clone());
        }
        state.token = None;
        // a failed token request is not repeated for every user of the tick (the request logs an
        // error line of its own): one try per `TOKEN_RETRY_AFTER_FAILURE`
        if state
            .failed_at
            .is_some_and(|at| now.saturating_duration_since(at) < TOKEN_RETRY_AFTER_FAILURE)
        {
            return None;
        }
        match request_keycloak_admin_token(oidc).await {
            Ok((token, expires_in)) => {
                let reuse = match expires_in {
                    Some(secs) => Duration::from_secs(secs)
                        .saturating_sub(TOKEN_MARGIN)
                        .min(MAX_TOKEN_REUSE),
                    None => UNKNOWN_EXPIRY_REUSE,
                };
                state.failed_at = None;
                state.token = Some((Instant::now() + reuse, token.clone()));
                Some(token)
            }
            Err(_) => {
                // (`keycloak_exchange` logged the status, never a body)
                state.failed_at = Some(now);
                drop(state);
                self.note_failure("the admin token could not be had");
                None
            }
        }
    }

    async fn lookup(&self, oidc: &OidcConfig, user: Uuid) -> IdpAccount {
        let Some(token) = self.admin_token(oidc).await else {
            return IdpAccount::Unknown;
        };
        let response = match keycloak_admin_request(
            oidc,
            reqwest::Method::GET,
            &format!("/users/{user}"),
            &token,
            None,
        )
        .send()
        .await
        {
            Ok(response) => response,
            Err(_) => {
                self.note_failure("the identity provider is unreachable");
                return IdpAccount::Unknown;
            }
        };
        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return IdpAccount::Gone;
        }
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            // the token was refused: do not reuse it
            self.token.lock().await.token = None;
            self.note_failure("the admin token was refused");
            return IdpAccount::Unknown;
        }
        if !status.is_success() {
            self.note_failure("the identity provider answered a failure status");
            return IdpAccount::Unknown;
        }
        match response.json::<serde_json::Value>().await {
            Ok(body) => account_of_body(&body),
            Err(_) => IdpAccount::Unknown,
        }
    }
}

/// The verdict of a user representation: only an explicit boolean `enabled` decides.
pub(crate) fn account_of_body(body: &serde_json::Value) -> IdpAccount {
    match body.get("enabled").and_then(serde_json::Value::as_bool) {
        Some(true) => IdpAccount::Active,
        Some(false) => IdpAccount::Disabled,
        None => IdpAccount::Unknown,
    }
}
