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
//! * 404: the account is deleted at the identity provider: the session ends (`Gone`), unless the
//!   404s look like a misconfiguration (see "A 404 is not always a deleted user" below);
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
//! The answers are cached per user for [`ACCOUNT_TTL`] (10 s: the MINIMUM INTERVAL between two
//! lookups of one user, far shorter than the 60 s tick, so every tick asks the identity provider
//! afresh, while several sessions of one user that tick together, in a burst, share ONE lookup) and
//! the admin token is cached for most of its `expires_in`, so a tick costs one HTTP call per user,
//! not per session, and the token request is not repeated per call.
//!
//! Why 10 s and not 30 s (VEZHA-22 TL notes, finding 3): with a 30 s cache shared per user, the
//! second session of a user ticked inside the cache window of the first one's lookup and read an
//! answer up to 30 s old, so an account disabled just after that lookup ended that session about
//! 90 s later, not 60 s. A tick never reads an answer older than 10 s now, so the bound is one tick
//! interval plus the 10 s of the cache: an account withdrawn at the identity provider ends every
//! open session within 70 s at the latest (the 60 s of the spec, UC-009, plus that window).
//!
//! # A 404 is not always a deleted user
//!
//! A wrong realm name (or a realm that was renamed or removed) answers 404 for EVERY user id, and
//! reading each of them as "deleted" would end every open session at the next tick (VEZHA-22 TL
//! notes, finding 4). A 404 therefore ends a session only when the realm has also been answering
//! other lookups with a user: when more than half of the lookups that got an answer (200 or 404) in
//! the last [`ANSWER_WINDOW`] were 404s, the 404 is read as a misconfiguration: the answer is
//! `Unknown` (fail open, the session is kept) and ONE ERROR line per minute says so. The window is
//! three ticks, so a deployment with a single session still counts its own earlier 200 answers.
//! Residual, stated: a deployment whose very first lookups, since the process started, are all for
//! deleted users (no healthy user has been looked up yet) is indistinguishable from a wrong realm
//! and fails open (with the ERROR line) until a lookup of an existing user succeeds; and a realm
//! purge that deletes most users at once fails open for the same reason.
//!
//! What this does NOT do (stated, owner decision, pinned by a test): the access token's own
//! expiry is NOT enforced. A terminal outlives the 5-minute token on purpose: the SPA refreshes
//! the cookie out of band and the session was authorised at its upgrade; killing it at token
//! expiry ended every terminal within minutes. The bound on a session's life is the maximum age
//! (`WS_MAX_SESSION_SECS`) of `session_watchdog`.

use std::collections::{HashMap, VecDeque};
#[cfg(test)]
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

// the tokio clock: the same as the standard one in production, and the one a test with a paused
// clock moves (the cache and the token reuse follow it)
use tokio::time::Instant;
use uuid::Uuid;

use crate::log_gate::IntervalGate;
use vezha_application::{AdminToken, IdentityAccount, IdentityErrorKind, IdentityUserId, Ports};

/// How long one answer about an account is reused: the minimum interval between two lookups of one
/// user (a burst of sessions shares one; a tick, a minute apart, never reads an older answer).
pub(crate) const ACCOUNT_TTL: Duration = Duration::from_secs(10);
/// The lookups that got an answer (200 or 404) in this long are weighed against each other to tell
/// a deleted user from a realm that answers 404 for everyone.
pub(crate) const ANSWER_WINDOW: Duration = Duration::from_secs(180);
/// The ERROR line about a realm that answers 404 for most users is written once per this.
const MISCONFIGURATION_LOG_INTERVAL: Duration = Duration::from_secs(60);
/// Cap on the answers remembered (a flood of sessions cannot grow the list).
const MAX_ANSWERS: usize = 10_000;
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
    /// The lookups that got an answer in the last [`ANSWER_WINDOW`]: `(when, was_404)`.
    answers: Mutex<VecDeque<(Instant, bool)>>,
    misconfiguration_gate: IntervalGate,
    /// ERROR lines about a misconfiguration written so far (for the tests).
    #[cfg(test)]
    misconfiguration_errors: AtomicU32,
}

impl IdpStanding {
    pub(crate) fn new() -> Self {
        Self {
            token: tokio::sync::Mutex::new(TokenState::default()),
            accounts: Mutex::new(HashMap::new()),
            flights: Mutex::new(HashMap::new()),
            failure_gate: IntervalGate::new(Duration::from_secs(300)),
            answers: Mutex::new(VecDeque::new()),
            misconfiguration_gate: IntervalGate::new(MISCONFIGURATION_LOG_INTERVAL),
            #[cfg(test)]
            misconfiguration_errors: AtomicU32::new(0),
        }
    }

    /// Records one lookup that got an answer (`not_found`: it was a 404) and says whether the 404
    /// answers now outnumber the rest: more than half of those of the last [`ANSWER_WINDOW`]
    /// (this one included). Only a 404 asks; a 200 is just remembered.
    fn note_answer(&self, not_found: bool, now: Instant) -> bool {
        let mut answers = self.answers.lock().unwrap_or_else(|e| e.into_inner());
        while let Some((at, _)) = answers.front() {
            if now.saturating_duration_since(*at) < ANSWER_WINDOW && answers.len() < MAX_ANSWERS {
                break;
            }
            answers.pop_front();
        }
        answers.push_back((now, not_found));
        let not_founds = answers.iter().filter(|(_, not_found)| *not_found).count();
        // more than half of the answers being 404 is a misconfiguration (a wrong realm)
        not_found && not_founds * 2 > answers.len()
    }

    /// The ERROR line of a realm that answers 404 for most users (once per minute).
    fn note_misconfiguration(&self) {
        if self
            .misconfiguration_gate
            .due(std::time::Instant::now())
            .is_some()
        {
            #[cfg(test)]
            self.misconfiguration_errors.fetch_add(1, Ordering::SeqCst);
            tracing::error!(
                "the identity provider answers 404 (user not found) for most of the accounts of \
                 open sessions: the realm name (KEYCLOAK_REALM / OIDC_ISSUER_URL) is probably wrong \
                 or the realm was removed. No session is ended for it (fail open) and the next \
                 tick asks again. Logged at most once a minute"
            );
        }
    }

    /// ERROR lines about a misconfiguration written so far (for the tests).
    #[cfg(test)]
    pub(crate) fn misconfiguration_errors(&self) -> u32 {
        self.misconfiguration_errors.load(Ordering::SeqCst)
    }

    /// The identity provider's view of `user`, bounded by [`LOOKUP_TIMEOUT`]; `Unknown` for every
    /// way of not getting one (logged, rate limited, never with a body or a secret).
    pub(crate) async fn account(&self, ports: &Ports, user: Uuid) -> IdpAccount {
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
                    match tokio::time::timeout(LOOKUP_TIMEOUT, self.lookup(ports, user)).await {
                        Ok(answer) => answer,
                        Err(_elapsed) => {
                            self.note_failure("the lookup did not answer in time", None);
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

    /// The one warning of a failed lookup (at most once every 5 minutes). `status` is the HTTP status the provider answered with, when
    /// it answered one (a refused call: 401, 403, 429, 5xx ...): the line says WHICH failure it was. Never a URL, a body or a
    /// credential (the adapter's error carries none).
    fn note_failure(&self, what: &'static str, status: Option<u16>) {
        if self.failure_gate.due(std::time::Instant::now()).is_some() {
            tracing::warn!(
                what,
                status,
                "the identity provider could not say whether an open session's account is still \
                 enabled; the session is kept (fail open) and the next tick asks again. Logged at \
                 most once every 5 minutes"
            );
        }
    }

    async fn admin_token(&self, ports: &Ports) -> Option<String> {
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
        match ports.identity_admin.admin_token().await {
            Ok(AdminToken { token, expires_in }) => {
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
            Err(error) => {
                // (the adapter logged the status, never a body)
                state.failed_at = Some(now);
                drop(state);
                self.note_failure("the admin token could not be had", status_of(&error));
                None
            }
        }
    }

    /// One lookup of the account at the identity provider: the `IdentityAdmin::user_account` port (`GET /users/{id}`) with the cached
    /// admin token. The adapter's call is QUIET (no log line of its own): everything that is logged is logged here, through the gates
    /// of this module (one warning per 5 minutes), so an outage costs one line and not one per user per tick.
    async fn lookup(&self, ports: &Ports, user: Uuid) -> IdpAccount {
        let Some(token) = self.admin_token(ports).await else {
            return IdpAccount::Unknown;
        };
        let admin = AdminToken {
            token,
            expires_in: None,
        };
        let account = ports
            .identity_admin
            .user_account(&admin, &IdentityUserId(user.to_string()))
            .await;
        match account {
            // a deleted user, or a realm that answers 404 for everyone (see the module comment)
            Ok(IdentityAccount::Missing) => {
                if self.note_answer(true, Instant::now()) {
                    self.note_misconfiguration();
                    return IdpAccount::Unknown;
                }
                IdpAccount::Gone
            }
            // a success status: the realm answered with a user (the flag decides), or with one that has no boolean `enabled`
            Ok(IdentityAccount::Enabled) => {
                self.note_answer(false, Instant::now());
                IdpAccount::Active
            }
            Ok(IdentityAccount::Disabled) => {
                self.note_answer(false, Instant::now());
                IdpAccount::Disabled
            }
            Ok(IdentityAccount::Undecided) => {
                self.note_answer(false, Instant::now());
                IdpAccount::Unknown
            }
            // a success status whose body is not a user (not JSON, too large): the realm still ANSWERED, so it counts as an answer
            // against the 404s, and the session is kept; nothing is logged, as before
            Err(error) if error.kind == IdentityErrorKind::Unparsable => {
                self.note_answer(false, Instant::now());
                IdpAccount::Unknown
            }
            // the token was refused: do not reuse it
            Err(error)
                if matches!(error.kind, IdentityErrorKind::Refused { status: 401 | 403 }) =>
            {
                self.token.lock().await.token = None;
                self.note_failure("the admin token was refused", status_of(&error));
                IdpAccount::Unknown
            }
            Err(error) if matches!(error.kind, IdentityErrorKind::Refused { .. }) => {
                self.note_failure(
                    "the identity provider answered a failure status",
                    status_of(&error),
                );
                IdpAccount::Unknown
            }
            // no answer (and a port that is not wired, which the watchdog cannot tell from it)
            Err(_) => {
                self.note_failure("the identity provider is unreachable", None);
                IdpAccount::Unknown
            }
        }
    }
}

/// The HTTP status of a refused call, for the log line; `None` for every other kind of failure.
fn status_of(error: &vezha_application::IdentityError) -> Option<u16> {
    match error.kind {
        IdentityErrorKind::Refused { status } => Some(status),
        _ => None,
    }
}
