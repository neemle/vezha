//! The abuse limits of the business API (VEZHA-22 fix batch, findings G and E).
//!
//! Four settings, one struct, parsed once at start-up (a typo stops the start, as for
//! `TRUSTED_PROXY_COUNT`):
//!
//! | variable | default | 0 means | what it bounds |
//! |---|---|---|---|
//! | `STATE_CHANGE_RATE_PER_MIN` | 240 | off | POST / PUT / PATCH / DELETE requests per minute, per USER (the verified account), per client ADDRESS when the caller has no credential |
//! | `STREAM_MAX_PER_USER` | 32 | off | concurrent WebSocket / SSE sessions of one user (the six streaming routes together) |
//! | `AGENT_DOWNLOAD_RATE_PER_MIN` | 30 | off | downloads of an agent binary per client address (the route is unauthenticated) |
//! | `WS_MAX_SESSION_SECS` | 28800 (8 h) | off | the age of a terminal, VNC or docker-exec session |
//!
//! The first three share the machinery of the auth limiter (`enforce_auth_rate_limit`): a fixed
//! window per key, a hard cap on the number of keys (the oldest is dropped), the client key of
//! `client_ip` (an IPv6 caller is its /64) and the same 429 envelope `{code, error}`; their codes
//! are in `codes.rs` (`0x00010038`, `0x00010039`, `0x0001003A`, family of `0x00010036`).
//!
//! # Who is "the user" of a state-changing request
//!
//! The limiter is a ROUTER LAYER ([`state_change_layer`]) but the identity it needs is the one
//! the handler authenticates (`require_user_with`: the identity provider vouches for the token),
//! not anything the caller wrote. A layer that keyed on the unverified claims of a token would let
//! a caller exhaust somebody else's bucket with a forged token. So the layer opens a SCOPE (a
//! task-local) for the request and `require_user_with` charges the verified user in it, once per
//! request ([`charge_user`]); a request that fails authentication never reaches a user bucket.
//! A request that carries NO credential (the login family, the anonymous probe of a gated route)
//! is charged to its client address by the layer itself. Residual, stated: a request that carries
//! an INVALID credential is rejected by the handler (401) and is charged to nobody; it costs one
//! failed identity-provider round trip, as it always did.
//!
//! The address bucket is skipped when the callers of a shared proxy cannot be told apart
//! (`TRUSTED_PROXY_COUNT` unset behind Traefik): one shared bucket would let a single caller lock
//! every browser's silent refresh out (the reason the cookie routes of the auth limiter are
//! skipped then too), and the login family has its own, strict limiter. A request with NO address
//! at all is counted in the one shared `unknown` bucket (fail closed, as `enforce_auth_rate_limit`
//! does). The agent download is the opposite case: an unauthenticated bandwidth lever, so it fails
//! CLOSED when the peers are indistinct (one shared bucket for the proxy), which is a limit on the
//! whole site's downloads instead of none.
//!
//! The windows live in process memory: single replica, as the auth limiter (a replica count N
//! multiplies the allowance by N).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use uuid::Uuid;

use crate::{ApiError, AppState, client_ip, codes, extract_bearer_token};

/// `STATE_CHANGE_RATE_PER_MIN` when unset.
pub(crate) const DEFAULT_STATE_CHANGE_RATE_PER_MIN: u32 = 240;
/// `STREAM_MAX_PER_USER` when unset.
pub(crate) const DEFAULT_STREAM_MAX_PER_USER: u32 = 32;
/// `AGENT_DOWNLOAD_RATE_PER_MIN` when unset.
pub(crate) const DEFAULT_AGENT_DOWNLOAD_RATE_PER_MIN: u32 = 30;
/// `WS_MAX_SESSION_SECS` when unset: 8 hours, a working day.
pub(crate) const DEFAULT_WS_MAX_SESSION_SECS: u64 = 28_800;
/// The largest value a per-minute or a per-user setting accepts (a typo such as 1e9 would be
/// "off" by another name).
pub(crate) const MAX_LIMIT_SETTING: u32 = 1_000_000;
/// The largest `WS_MAX_SESSION_SECS`: one year.
pub(crate) const MAX_WS_MAX_SESSION_SECS: u64 = 31_536_000;

/// The window of the per-minute limits.
pub(crate) const LIMIT_WINDOW: Duration = Duration::from_secs(60);
/// Hard cap on tracked keys of one limiter; past it the oldest window is dropped (as
/// `AUTH_RATE_LIMIT_MAX_ENTRIES`).
pub(crate) const LIMIT_MAX_KEYS: usize = 10_000;

/// The four settings (see the module comment).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AbuseSettings {
    /// 0 = off.
    pub(crate) state_change_per_min: u32,
    /// 0 = off.
    pub(crate) stream_max_per_user: u32,
    /// 0 = off.
    pub(crate) download_per_min: u32,
    /// `None` = off (`WS_MAX_SESSION_SECS=0`).
    pub(crate) ws_max_session: Option<Duration>,
}

impl Default for AbuseSettings {
    fn default() -> Self {
        Self {
            state_change_per_min: DEFAULT_STATE_CHANGE_RATE_PER_MIN,
            stream_max_per_user: DEFAULT_STREAM_MAX_PER_USER,
            download_per_min: DEFAULT_AGENT_DOWNLOAD_RATE_PER_MIN,
            ws_max_session: Some(Duration::from_secs(DEFAULT_WS_MAX_SESSION_SECS)),
        }
    }
}

fn parse_whole(name: &str, raw: Option<&str>, default: u64, max: u64) -> Result<u64, String> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(default);
    };
    match raw.parse::<u64>() {
        Ok(value) if value <= max => Ok(value),
        _ => Err(format!(
            "{name} must be a whole number from 0 (off) to {max}, got {raw:?}"
        )),
    }
}

impl AbuseSettings {
    /// Reads the four variables through `lookup` (the process environment in production).
    pub(crate) fn from_lookup(lookup: &dyn Fn(&str) -> Option<String>) -> Result<Self, String> {
        let per_min = |name: &str, default: u32| -> Result<u32, String> {
            parse_whole(
                name,
                lookup(name).as_deref(),
                u64::from(default),
                u64::from(MAX_LIMIT_SETTING),
            )
            .map(|value| value as u32)
        };
        let secs = parse_whole(
            "WS_MAX_SESSION_SECS",
            lookup("WS_MAX_SESSION_SECS").as_deref(),
            DEFAULT_WS_MAX_SESSION_SECS,
            MAX_WS_MAX_SESSION_SECS,
        )?;
        Ok(Self {
            state_change_per_min: per_min(
                "STATE_CHANGE_RATE_PER_MIN",
                DEFAULT_STATE_CHANGE_RATE_PER_MIN,
            )?,
            stream_max_per_user: per_min("STREAM_MAX_PER_USER", DEFAULT_STREAM_MAX_PER_USER)?,
            download_per_min: per_min(
                "AGENT_DOWNLOAD_RATE_PER_MIN",
                DEFAULT_AGENT_DOWNLOAD_RATE_PER_MIN,
            )?,
            ws_max_session: (secs > 0).then(|| Duration::from_secs(secs)),
        })
    }
}

/// A fixed-window counter per key, bounded in the number of keys.
pub(crate) struct KeyedWindows {
    window: Duration,
    max_keys: usize,
    map: Mutex<HashMap<String, (Instant, u32)>>,
}

impl KeyedWindows {
    pub(crate) fn new(window: Duration, max_keys: usize) -> Self {
        Self {
            window,
            max_keys,
            map: Mutex::new(HashMap::new()),
        }
    }

    /// Counts one request of `key` at `now`; `false` when the key already used its `allowance` in
    /// the current window (the request is then NOT counted). An allowance of 0 never admits;
    /// callers that mean "off" do not call.
    pub(crate) fn admit(&self, key: &str, allowance: u32, now: Instant) -> bool {
        let mut map = match self.map.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if map.len() >= self.max_keys && !map.contains_key(key) {
            // first drop what has expired, then (a rotating-key flood) the oldest window
            map.retain(|_, (opened, _)| now.duration_since(*opened) < self.window);
            while map.len() >= self.max_keys {
                let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, (opened, _))| *opened)
                    .map(|(key, _)| key.clone())
                else {
                    break;
                };
                map.remove(&oldest);
            }
        }
        match map.get_mut(key) {
            Some((opened, count)) if now.duration_since(*opened) < self.window => {
                if *count >= allowance {
                    return false;
                }
                *count += 1;
                true
            }
            _ => {
                if allowance == 0 {
                    return false;
                }
                map.insert(key.to_string(), (now, 1));
                true
            }
        }
    }

    /// The number of keys held (for the tests of the bound).
    #[cfg(test)]
    pub(crate) fn keys(&self) -> usize {
        self.map.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// Concurrent streams per user. Released by the drop of the [`StreamPermit`], whatever ends the
/// stream (the client leaving, the watchdog, a handler error after the permit was taken, the
/// response never polled).
pub(crate) struct StreamCounts {
    held: Mutex<HashMap<Uuid, u32>>,
}

impl StreamCounts {
    fn new() -> Self {
        Self {
            held: Mutex::new(HashMap::new()),
        }
    }

    /// The number of streams `user` holds now.
    #[cfg(test)]
    pub(crate) fn held_by(&self, user: Uuid) -> u32 {
        self.held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&user)
            .copied()
            .unwrap_or(0)
    }

    /// Users with at least one stream (0 when every permit was released: the leak check).
    #[cfg(test)]
    pub(crate) fn users_holding(&self) -> usize {
        self.held.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// One stream of one user, counted until this value is dropped.
#[must_use = "the permit is the count: dropping it releases the stream"]
pub(crate) struct StreamPermit {
    counts: Option<Arc<StreamCounts>>,
    user: Uuid,
}

impl Drop for StreamPermit {
    fn drop(&mut self) {
        let Some(counts) = self.counts.take() else {
            return;
        };
        let mut held = counts.held.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = held.get_mut(&self.user) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                held.remove(&self.user);
            }
        }
    }
}

/// The state of the limits of one running process (a field of `AppState`).
pub(crate) struct AbuseLimits {
    pub(crate) settings: AbuseSettings,
    state_change_users: KeyedWindows,
    state_change_addresses: KeyedWindows,
    downloads: KeyedWindows,
    streams: Arc<StreamCounts>,
    /// Bounds the "the address bucket is skipped" line (one per interval).
    indistinct_gate: crate::log_gate::IntervalGate,
}

impl AbuseLimits {
    pub(crate) fn new(settings: AbuseSettings) -> Self {
        Self {
            settings,
            state_change_users: KeyedWindows::new(LIMIT_WINDOW, LIMIT_MAX_KEYS),
            state_change_addresses: KeyedWindows::new(LIMIT_WINDOW, LIMIT_MAX_KEYS),
            downloads: KeyedWindows::new(LIMIT_WINDOW, LIMIT_MAX_KEYS),
            streams: Arc::new(StreamCounts::new()),
            indistinct_gate: crate::log_gate::IntervalGate::new(Duration::from_secs(600)),
        }
    }

    /// The live stream counts (for the tests).
    #[cfg(test)]
    pub(crate) fn stream_counts(&self) -> &StreamCounts {
        &self.streams
    }

    /// Takes one stream for `user`, or refuses with the 429 of the cap. With the cap off
    /// (`STREAM_MAX_PER_USER=0`) nothing is counted.
    pub(crate) fn acquire_stream(&self, user: Uuid) -> Result<StreamPermit, ApiError> {
        let max = self.settings.stream_max_per_user;
        if max == 0 {
            return Ok(StreamPermit { counts: None, user });
        }
        let mut held = self.streams.held.lock().unwrap_or_else(|e| e.into_inner());
        let count = held.entry(user).or_insert(0);
        if *count >= max {
            if *count == 0 {
                held.remove(&user);
            }
            return Err(ApiError::too_many_requests(
                codes::ERR_STREAM_LIMIT_REACHED,
                "too many open live sessions: close one and try again",
            ));
        }
        *count += 1;
        drop(held);
        Ok(StreamPermit {
            counts: Some(self.streams.clone()),
            user,
        })
    }

    /// Charges one state-changing request to a verified user.
    pub(crate) fn charge_user(&self, user: Uuid, now: Instant) -> Result<(), ApiError> {
        let allowance = self.settings.state_change_per_min;
        if allowance == 0
            || self
                .state_change_users
                .admit(&user.to_string(), allowance, now)
        {
            Ok(())
        } else {
            Err(state_change_refusal())
        }
    }

    /// Charges one state-changing request that carries no credential to its client address.
    /// `Ok` without counting when the callers cannot be told apart (see the module comment).
    pub(crate) fn charge_address(&self, headers: &HeaderMap, now: Instant) -> Result<(), ApiError> {
        let allowance = self.settings.state_change_per_min;
        if allowance == 0 {
            return Ok(());
        }
        if let Some(reason) = client_ip::indistinct_peer(headers) {
            if self.indistinct_gate.due(now).is_some() {
                tracing::warn!(
                    reason = reason.as_str(),
                    "the per-address limit on state-changing requests is NOT applied: the callers \
                     cannot be told apart (a reverse proxy is the TCP peer and TRUSTED_PROXY_COUNT \
                     does not name it); the per-user limit still applies. Logged at most once \
                     every 10 minutes"
                );
            }
            return Ok(());
        }
        let key = address_key(headers);
        if self.state_change_addresses.admit(&key, allowance, now) {
            Ok(())
        } else {
            Err(state_change_refusal())
        }
    }

    /// Charges one agent download to the client address (fails closed: see the module comment).
    pub(crate) fn charge_download(
        &self,
        headers: &HeaderMap,
        now: Instant,
    ) -> Result<(), ApiError> {
        let allowance = self.settings.download_per_min;
        if allowance == 0 {
            return Ok(());
        }
        let key = if client_ip::indistinct_peer(headers).is_some() {
            "indistinct".to_string()
        } else {
            address_key(headers)
        };
        if self.downloads.admit(&key, allowance, now) {
            Ok(())
        } else {
            Err(ApiError::too_many_requests(
                codes::ERR_DOWNLOAD_RATE_LIMITED,
                "rate limit: too many downloads, try again in a minute",
            ))
        }
    }
}

fn address_key(headers: &HeaderMap) -> String {
    match client_ip::extract_client_ip(headers) {
        Some(ip) => client_ip::throttle_key(&ip),
        None => client_ip::UNKNOWN_THROTTLE_KEY.to_string(),
    }
}

fn state_change_refusal() -> ApiError {
    ApiError::too_many_requests(
        codes::ERR_STATE_CHANGE_RATE_LIMITED,
        "rate limit: too many changes in a minute, try again shortly",
    )
}

/// The scope of one state-changing request: where `require_user_with` charges the verified user.
struct StateChangeScope {
    state: Arc<AppState>,
    charged: AtomicBool,
}

tokio::task_local! {
    static STATE_CHANGE_SCOPE: StateChangeScope;
}

/// Called by `require_user_with` once the identity provider has vouched for the token: charges
/// `user` when the request runs inside a state-changing scope (once per request); a request
/// outside one (a safe method, a task of no request) is not counted.
pub(crate) fn charge_user(user: Uuid) -> Result<(), ApiError> {
    STATE_CHANGE_SCOPE
        .try_with(|scope| {
            if scope.charged.swap(true, Ordering::SeqCst) {
                return Ok(());
            }
            scope.state.abuse.charge_user(user, Instant::now())
        })
        .unwrap_or(Ok(()))
}

/// Does the method change state?
pub(crate) fn is_state_changing(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

/// The router layer of the per-user / per-address limit on state-changing requests. Everything
/// outside `/api` (the SPA, `/metrics`, the Swagger UI) and `/api/health` is exempt; every route
/// under `/api` with a state-changing method is not, the login family included.
pub(crate) async fn state_change_layer(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path();
    let exempt = !crate::path_is_at_or_under(path, "/api") || path == "/api/health";
    if exempt
        || !is_state_changing(request.method())
        || state.abuse.settings.state_change_per_min == 0
    {
        return next.run(request).await;
    }
    if extract_bearer_token(request.headers()).is_none()
        && let Err(refusal) = state
            .abuse
            .charge_address(request.headers(), Instant::now())
    {
        return refusal.into_response();
    }
    STATE_CHANGE_SCOPE
        .scope(
            StateChangeScope {
                state: state.clone(),
                charged: AtomicBool::new(false),
            },
            next.run(request),
        )
        .await
}
