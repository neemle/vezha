//! The abuse limits of the business API (VEZHA-22 fix batches 1 and 2, findings G and E).
//!
//! Five settings, one struct, parsed once at start-up (a typo stops the start, as for
//! `TRUSTED_PROXY_COUNT`):
//!
//! | variable | default | 0 means | what it bounds |
//! |---|---|---|---|
//! | `STATE_CHANGE_RATE_PER_MIN` | 240 | off | POST / PUT / PATCH / DELETE requests per minute, per USER (the verified account), per client ADDRESS for a request nobody vouched for |
//! | `STREAM_MAX_PER_USER` | 32 | off | concurrent WebSocket / SSE sessions of one user (per class of stream, see below) |
//! | `AGENT_DOWNLOAD_RATE_PER_MIN` | 30 | off | downloads of an agent binary per client address (the route is unauthenticated) |
//! | `AGENT_DOWNLOAD_MAX_CONCURRENT` | 16 | off | downloads of an agent binary IN FLIGHT at the same time, for ALL callers together (the bandwidth bound; replaces the per-minute global ceiling) |
//! | `WS_MAX_SESSION_SECS` | 28800 (8 h) | off | the age of a terminal, VNC or docker-exec session |
//!
//! The first four share the machinery of the auth limiter (`enforce_auth_rate_limit`): a fixed
//! window per key, a hard cap on the number of keys (the oldest is dropped), the client key of
//! `client_ip` (an IPv6 caller is its /64) and the same 429 envelope `{code, error}`; their codes
//! are in `codes.rs` (`0x00010038`, `0x00010039`, `0x0001003A`, `0x0001003B`, family of
//! `0x00010036`).
//!
//! # Who is "the user" of a state-changing request
//!
//! The limiter is a ROUTER LAYER ([`state_change_layer`]) but the identity it needs is the one
//! the handler authenticates (`require_user_with`: the identity provider vouches for the token),
//! not anything the caller wrote. A layer that keyed on the unverified claims of a token would let
//! a caller exhaust somebody else's bucket with a forged token. So the layer opens a SCOPE (a
//! task-local) for the request and `require_user_with` charges the verified user in it, once per
//! request ([`charge_user`]); an identity nobody vouched for never reaches a USER bucket.
//!
//! The ADDRESS bucket is charged for every request that was not vouched for (VEZHA-22 fix batch 2,
//! finding 1: a bogus `Authorization: Bearer` header or `auth_token` cookie used to skip it, and
//! each such request costs the identity provider one userinfo call):
//!
//! * no credential at all: charged to the client address before the handler runs;
//! * a credential: the bucket is only LOOKED AT before the handler (a full bucket refuses at once,
//!   without the userinfo call); when the request ends and the identity provider did NOT vouch for
//!   the token (a forged, expired or unknown token, or a route that does not authenticate) the
//!   address is charged then. A request whose token was vouched for is charged to its USER and
//!   never to the address: a valid user is not limited by the address.
//!
//! Residual, stated: the address bucket counts the requests nobody vouched for, so a caller that
//! floods bogus credentials fills it and, until the window is over, a valid user BEHIND THE SAME
//! ADDRESS (one NAT, one trusted proxy hop that shows one address) is refused too (429, same
//! envelope); a refusal is not charged again.
//!
//! The address bucket is skipped when the callers of a shared proxy cannot be told apart
//! (`TRUSTED_PROXY_COUNT` unset behind Traefik): one shared bucket would let a single caller lock
//! every browser's silent refresh out (the reason the cookie routes of the auth limiter are
//! skipped then too), and the login family has its own, strict limiter. So with the committed
//! stack the bogus-credential bound of finding 1 is NOT in force until the owner sets
//! `TRUSTED_PROXY_COUNT`. A request with NO address at all is counted in the one shared `unknown`
//! bucket (fail closed, as `enforce_auth_rate_limit` does).
//!
//! # The agent download
//!
//! An unauthenticated bandwidth lever (about 190 MB per request), so two bounds: a bucket per
//! client address (`AGENT_DOWNLOAD_RATE_PER_MIN`) and a cap on the downloads IN FLIGHT at once, for
//! everybody (`AGENT_DOWNLOAD_MAX_CONCURRENT`, default 16, a [`DownloadPermit`] held by the response
//! body until the body is dropped: finished, the client left, a read error, the response never
//! polled). Bandwidth is what the route costs, and bandwidth is bounded by how many bodies are being
//! sent, not by how many requests were made in a minute.
//!
//! Neither bound is charged for a request that gets no file (VEZHA-22 TL notes, finding 1): the name
//! is looked up first (a whitelist and one file open), and a name that is not a known agent binary,
//! or whose file is absent, is answered 404 and costs nothing. An earlier per-minute global ceiling
//! was charged before the name was looked at, so one unauthenticated caller sending garbage names at
//! about 10 requests per second kept it full and every agent install and upgrade was refused (the
//! agent does not read `Retry-After`).
//!
//! When the callers cannot be told apart (`TRUSTED_PROXY_COUNT` unset behind a proxy) the
//! per-address bucket would degenerate into ONE bucket shared by the whole fleet, which anyone can
//! keep full and which a fleet upgrade of more than 30 agents exhausts: it is NOT applied then (a
//! start-up warning says so, [`download_startup_warning`]) and only the concurrency cap bounds the
//! route. Every refusal carries `Retry-After`: the seconds until the window of the refused bucket is
//! over, or [`DOWNLOAD_BUSY_RETRY_AFTER_SECS`] for the cap.
//!
//! Residual, stated: there is no total-time bound on one download (a slow reader keeps its body, and
//! its permit, for as long as it keeps reading; the server has no write timeout on the route). One
//! caller that opens `AGENT_DOWNLOAD_MAX_CONCURRENT` downloads of an existing file and reads them
//! slowly can therefore occupy every slot and refuse the others (429 `0x0001003B`) for as long as it
//! does so. With proxy information the per-address bucket limits how fast one address opens them (30
//! a minute by default); without it nothing limits one caller but the cap itself. A per-download
//! time bound would also cut off a legitimate slow link (the binary is about 190 MB); it is left to
//! the reverse proxy (a write timeout on `/api/downloads`) and to the owner.
//!
//! # The bounds of a stream
//!
//! * terminal, VNC, docker exec, live telemetry, historical metrics: one counter per user,
//!   `STREAM_MAX_PER_USER` (default 32) for the five together;
//! * the admin dashboard: its OWN counter per user with the same cap (an administrator's open
//!   dashboards do not take the slots of their terminals, and a flood of terminals does not refuse
//!   the dashboard); the route is platform-admin only;
//! * a terminal, VNC or docker-exec session that reaches `WS_MAX_SESSION_SECS` is closed with a
//!   close frame ([`SessionEnd::MaxAge`], [`MAX_AGE_CLOSE_CODE`]).
//!
//! The windows live in process memory: single replica, as the auth limiter (a replica count N
//! multiplies the allowance by N).
//!
//! # Eviction at the key cap (VEZHA-22 TL notes, finding 7)
//!
//! Each limiter holds at most [`LIMIT_MAX_KEYS`] windows. A new key at the cap evicts the OLDEST
//! window (the one that opened first, in order: a deterministic rule, pinned by
//! `a_rotating_key_flood_evicts_exactly_the_oldest_windows_in_the_order_they_opened`); activity of
//! a key does not move its window (a fixed window), so the evicted one is also the one closest to
//! expiring. Residual, stated: a caller with as many distinct keys as the table holds (a whole /48
//! of IPv6 /64s, a botnet of 10 000 addresses) can push the windows of other keys out within one
//! minute, which resets their counts (a limited key regains its allowance). That costs the caller
//! 10 000 distinct keys per minute against an allowance of 30 to 240 each; the limiters are a
//! bound on a single address, not a defence against a distributed flood (the reverse proxy and the
//! network are).

use std::collections::{HashMap, VecDeque};
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::ws::{CloseFrame, Message, WebSocket};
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
/// `AGENT_DOWNLOAD_MAX_CONCURRENT` when unset: 16 bodies of about 190 MB at a time. A fleet upgrade
/// of hundreds of agents still passes (each download is short; the refused ones are retried), a
/// caller cannot hold the uplink with more than this many.
pub(crate) const DEFAULT_AGENT_DOWNLOAD_MAX_CONCURRENT: u32 = 16;
/// `Retry-After` of a refusal by the concurrency cap: a slot frees when a download ends, which is
/// seconds away, not a window.
pub(crate) const DOWNLOAD_BUSY_RETRY_AFTER_SECS: u64 = 5;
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

/// The five settings (see the module comment).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AbuseSettings {
    /// 0 = off.
    pub(crate) state_change_per_min: u32,
    /// 0 = off.
    pub(crate) stream_max_per_user: u32,
    /// 0 = off.
    pub(crate) download_per_min: u32,
    /// Downloads in flight at once, all callers together; 0 = off.
    pub(crate) download_max_concurrent: u32,
    /// `None` = off (`WS_MAX_SESSION_SECS=0`).
    pub(crate) ws_max_session: Option<Duration>,
}

impl Default for AbuseSettings {
    fn default() -> Self {
        Self {
            state_change_per_min: DEFAULT_STATE_CHANGE_RATE_PER_MIN,
            stream_max_per_user: DEFAULT_STREAM_MAX_PER_USER,
            download_per_min: DEFAULT_AGENT_DOWNLOAD_RATE_PER_MIN,
            download_max_concurrent: DEFAULT_AGENT_DOWNLOAD_MAX_CONCURRENT,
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
    /// Reads the variables through `lookup` (the process environment in production).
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
            download_max_concurrent: per_min(
                "AGENT_DOWNLOAD_MAX_CONCURRENT",
                DEFAULT_AGENT_DOWNLOAD_MAX_CONCURRENT,
            )?,
            ws_max_session: (secs > 0).then(|| Duration::from_secs(secs)),
        })
    }
}

/// The start-up warning of the agent download limit: with `TRUSTED_PROXY_COUNT` unset (0) every
/// caller behind a reverse proxy looks like ONE address, so the per-address bucket would be one
/// bucket for the whole fleet and is not applied (the concurrency cap still is). `None` when the
/// per-address limit is off or the proxy count is set.
pub(crate) fn download_startup_warning(
    settings: &AbuseSettings,
    trusted_proxy_count: usize,
) -> Option<&'static str> {
    (settings.download_per_min != 0 && trusted_proxy_count == 0).then_some(
        "AGENT_DOWNLOAD_RATE_PER_MIN is on but TRUSTED_PROXY_COUNT is 0 (unset): behind a reverse \
         proxy every caller looks like ONE address, so the per-address download limit degenerates \
         into one bucket for the whole fleet and is NOT applied; only the cap on concurrent \
         downloads (AGENT_DOWNLOAD_MAX_CONCURRENT) bounds the download route. Set TRUSTED_PROXY_COUNT \
         to the number of proxy hops (stack/DEPLOY.md) to limit per address; leave it 0 only when \
         clients connect to this process directly",
    )
}

/// The time-ordered part of [`KeyedWindows`]: the windows by key and the keys by the time their
/// window opened, oldest first, so that what expires or must be evicted is found at the front
/// without scanning the table.
struct WindowTable {
    map: HashMap<String, (Instant, u32)>,
    /// `(opened, key)`, oldest first. An entry is STALE when the key's window was reopened or the
    /// key was evicted since (the map no longer says `opened`).
    order: VecDeque<(Instant, String)>,
}

/// A fixed-window counter per key, bounded in the number of keys.
///
/// Work per call is amortised constant (VEZHA-22 fix batch 2, finding 5): the table used to be
/// scanned whole, under the lock, for every new key once it was full (a rotating-key flood made
/// every request O(keys)). Now an expired or evicted window is taken from the front of a
/// time-ordered queue; every queue entry is pushed once and popped once.
pub(crate) struct KeyedWindows {
    window: Duration,
    max_keys: usize,
    table: Mutex<WindowTable>,
    /// Queue entries examined so far (the tests assert the work per call).
    #[cfg(test)]
    steps: AtomicUsize,
}

impl KeyedWindows {
    pub(crate) fn new(window: Duration, max_keys: usize) -> Self {
        Self {
            window,
            max_keys,
            table: Mutex::new(WindowTable {
                map: HashMap::new(),
                order: VecDeque::new(),
            }),
            #[cfg(test)]
            steps: AtomicUsize::new(0),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, WindowTable> {
        match self.table.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    #[cfg(test)]
    fn step(&self) {
        self.steps.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(not(test))]
    fn step(&self) {}

    /// Drops the windows that are over at `now` from the front of the queue (and the stale
    /// entries met on the way): amortised, each entry is popped once in its life.
    fn sweep(&self, table: &mut WindowTable, now: Instant) {
        while let Some((opened, key)) = table.order.front() {
            let stale = table.map.get(key).is_none_or(|(at, _)| at != opened);
            let expired = now.saturating_duration_since(*opened) >= self.window;
            if !(stale || expired) {
                break;
            }
            self.step();
            let (_, key) = table.order.pop_front().expect("the front was just read");
            if !stale {
                table.map.remove(&key);
            }
        }
    }

    /// Makes room for one more key: past the cap the oldest window goes (a rotating-key flood
    /// cannot grow the table), one pop per key evicted.
    fn make_room(&self, table: &mut WindowTable) {
        while table.map.len() >= self.max_keys {
            let Some((opened, key)) = table.order.pop_front() else {
                break;
            };
            self.step();
            if table.map.get(&key).is_some_and(|(at, _)| *at == opened) {
                table.map.remove(&key);
            }
        }
    }

    /// Counts one request of `key` at `now`; `Err(wait)` when the key already used its `allowance`
    /// in the current window (the request is then NOT counted), `wait` being the time until that
    /// window is over. An allowance of 0 never admits; callers that mean "off" do not call.
    pub(crate) fn admit_or_wait(
        &self,
        key: &str,
        allowance: u32,
        now: Instant,
    ) -> Result<(), Duration> {
        let mut table = self.lock();
        self.sweep(&mut table, now);
        if let Some((opened, count)) = table.map.get_mut(key) {
            // (a window that is over was swept; the check stays for a clock that went backwards)
            if now.saturating_duration_since(*opened) < self.window {
                if *count >= allowance {
                    return Err(self
                        .window
                        .saturating_sub(now.saturating_duration_since(*opened)));
                }
                *count += 1;
                return Ok(());
            }
        }
        if allowance == 0 {
            return Err(self.window);
        }
        if !table.map.contains_key(key) {
            self.make_room(&mut table);
        }
        table.map.insert(key.to_string(), (now, 1));
        table.order.push_back((now, key.to_string()));
        Ok(())
    }

    /// [`admit_or_wait`](Self::admit_or_wait) without the wait.
    pub(crate) fn admit(&self, key: &str, allowance: u32, now: Instant) -> bool {
        self.admit_or_wait(key, allowance, now).is_ok()
    }

    /// Has `key` used its `allowance` in the window that is open at `now`? Counts nothing.
    pub(crate) fn is_full(&self, key: &str, allowance: u32, now: Instant) -> bool {
        let table = self.lock();
        table.map.get(key).is_some_and(|(opened, count)| {
            now.saturating_duration_since(*opened) < self.window && *count >= allowance
        })
    }

    /// The number of keys held (for the tests of the bound).
    #[cfg(test)]
    pub(crate) fn keys(&self) -> usize {
        self.lock().map.len()
    }

    /// The length of the ordering queue (for the tests of the bound).
    #[cfg(test)]
    pub(crate) fn queued(&self) -> usize {
        self.lock().order.len()
    }

    /// Queue entries examined since the start (for the tests of the work per call).
    #[cfg(test)]
    pub(crate) fn steps(&self) -> usize {
        self.steps.load(Ordering::Relaxed)
    }

    /// The keys held, oldest window first (for the tests of the eviction order).
    #[cfg(test)]
    pub(crate) fn held_keys(&self) -> Vec<String> {
        let table = self.lock();
        let mut keys: Vec<_> = table
            .map
            .iter()
            .map(|(key, (opened, _))| (*opened, key.clone()))
            .collect();
        keys.sort();
        keys.into_iter().map(|(_, key)| key).collect()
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
    download_slots: Arc<DownloadSlots>,
    streams: Arc<StreamCounts>,
    dashboards: Arc<StreamCounts>,
    /// Bounds the "the address bucket is skipped" line (one per interval).
    indistinct_gate: crate::log_gate::IntervalGate,
}

/// The downloads in flight now (all callers together): a counter, released by the drop of the
/// [`DownloadPermit`].
pub(crate) struct DownloadSlots {
    active: AtomicU32,
}

impl DownloadSlots {
    /// The number of downloads in flight (0 when every permit was released: the leak check).
    #[cfg(test)]
    pub(crate) fn active(&self) -> u32 {
        self.active.load(Ordering::SeqCst)
    }
}

/// One download in flight, counted until this value is dropped. The response body of the download
/// owns it, so whatever ends the body (the last chunk, the client leaving, a read error, a response
/// that was never polled) releases the slot.
#[must_use = "the permit is the count: dropping it releases the slot"]
pub(crate) struct DownloadPermit {
    slots: Option<Arc<DownloadSlots>>,
}

impl Drop for DownloadPermit {
    fn drop(&mut self) {
        if let Some(slots) = self.slots.take() {
            slots.active.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl AbuseLimits {
    pub(crate) fn new(settings: AbuseSettings) -> Self {
        Self {
            settings,
            state_change_users: KeyedWindows::new(LIMIT_WINDOW, LIMIT_MAX_KEYS),
            state_change_addresses: KeyedWindows::new(LIMIT_WINDOW, LIMIT_MAX_KEYS),
            downloads: KeyedWindows::new(LIMIT_WINDOW, LIMIT_MAX_KEYS),
            download_slots: Arc::new(DownloadSlots {
                active: AtomicU32::new(0),
            }),
            streams: Arc::new(StreamCounts::new()),
            dashboards: Arc::new(StreamCounts::new()),
            indistinct_gate: crate::log_gate::IntervalGate::new(Duration::from_secs(600)),
        }
    }

    /// The live stream counts (for the tests).
    #[cfg(test)]
    pub(crate) fn stream_counts(&self) -> &StreamCounts {
        &self.streams
    }

    /// The live dashboard counts (for the tests).
    #[cfg(test)]
    pub(crate) fn dashboard_counts(&self) -> &StreamCounts {
        &self.dashboards
    }

    /// The downloads in flight (for the tests).
    #[cfg(test)]
    pub(crate) fn download_slots(&self) -> &DownloadSlots {
        &self.download_slots
    }

    /// The address windows of the state-change limiter (for the tests).
    #[cfg(test)]
    pub(crate) fn address_windows(&self) -> &KeyedWindows {
        &self.state_change_addresses
    }

    fn acquire(
        &self,
        counts: &Arc<StreamCounts>,
        user: Uuid,
        refusal: &'static str,
    ) -> Result<StreamPermit, ApiError> {
        let max = self.settings.stream_max_per_user;
        if max == 0 {
            return Ok(StreamPermit { counts: None, user });
        }
        let mut held = counts.held.lock().unwrap_or_else(|e| e.into_inner());
        let count = held.entry(user).or_insert(0);
        if *count >= max {
            if *count == 0 {
                held.remove(&user);
            }
            return Err(ApiError::too_many_requests(
                codes::ERR_STREAM_LIMIT_REACHED,
                refusal,
            ));
        }
        *count += 1;
        drop(held);
        Ok(StreamPermit {
            counts: Some(counts.clone()),
            user,
        })
    }

    /// Takes one stream for `user` (terminal, VNC, docker exec, live telemetry, historical
    /// metrics), or refuses with the 429 of the cap. With the cap off (`STREAM_MAX_PER_USER=0`)
    /// nothing is counted.
    pub(crate) fn acquire_stream(&self, user: Uuid) -> Result<StreamPermit, ApiError> {
        self.acquire(
            &self.streams,
            user,
            "too many open live sessions: close one and try again",
        )
    }

    /// Takes one admin-dashboard socket for `user`: its own counter, the same cap (see the module
    /// comment).
    pub(crate) fn acquire_dashboard(&self, user: Uuid) -> Result<StreamPermit, ApiError> {
        self.acquire(
            &self.dashboards,
            user,
            "too many open dashboards: close one and try again",
        )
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

    /// The address bucket of the state-change limiter for this request, or `None` when it is not
    /// applied: the limit is off, or the callers cannot be told apart (see the module comment).
    fn address_bucket(&self, headers: &HeaderMap, now: Instant) -> Option<(String, u32)> {
        let allowance = self.settings.state_change_per_min;
        if allowance == 0 {
            return None;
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
            return None;
        }
        Some((address_key(headers), allowance))
    }

    /// Charges one state-changing request that carries no credential to its client address.
    /// `Ok` without counting when the callers cannot be told apart (see the module comment).
    pub(crate) fn charge_address(&self, headers: &HeaderMap, now: Instant) -> Result<(), ApiError> {
        match self.address_bucket(headers, now) {
            Some((key, allowance)) if !self.state_change_addresses.admit(&key, allowance, now) => {
                Err(state_change_refusal())
            }
            _ => Ok(()),
        }
    }

    /// Before a request that carries a credential is authenticated: refuses when the address
    /// already used its allowance on requests nobody vouched for. Counts nothing (the credential
    /// may be a good one: a request that turns out to be vouched for is charged to its user).
    pub(crate) fn address_open(&self, headers: &HeaderMap, now: Instant) -> Result<(), ApiError> {
        match self.address_bucket(headers, now) {
            Some((key, allowance)) if self.state_change_addresses.is_full(&key, allowance, now) => {
                Err(state_change_refusal())
            }
            _ => Ok(()),
        }
    }

    /// After a request that carries a credential that the identity provider did NOT vouch for:
    /// charges its client address (the request is already answered; the next one meets the bucket).
    pub(crate) fn charge_unverified(&self, headers: &HeaderMap, now: Instant) {
        if let Some((key, allowance)) = self.address_bucket(headers, now) {
            let _ = self.state_change_addresses.admit(&key, allowance, now);
        }
    }

    /// Admits one agent download that HAS a file to serve (the caller looked the name up first, a
    /// name without a file costs nothing): the client address (when the callers can be told apart),
    /// then a slot among the downloads in flight (everybody). The permit is held by the response
    /// body. A refusal carries the `Retry-After` of the bound that refused.
    pub(crate) fn charge_download(
        &self,
        headers: &HeaderMap,
        now: Instant,
    ) -> Result<DownloadPermit, ApiError> {
        let per_address = self.settings.download_per_min;
        if per_address != 0
            && client_ip::indistinct_peer(headers).is_none()
            && let Err(wait) = self
                .downloads
                .admit_or_wait(&address_key(headers), per_address, now)
        {
            return Err(ApiError::too_many_requests(
                codes::ERR_DOWNLOAD_RATE_LIMITED,
                "rate limit: too many downloads, try again in a minute",
            )
            .with_retry_after(wait_secs(wait)));
        }
        let cap = self.settings.download_max_concurrent;
        if cap == 0 {
            return Ok(DownloadPermit { slots: None });
        }
        let taken =
            self.download_slots
                .active
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |active| {
                    (active < cap).then_some(active + 1)
                });
        match taken {
            Ok(_) => Ok(DownloadPermit {
                slots: Some(self.download_slots.clone()),
            }),
            Err(_) => Err(ApiError::too_many_requests(
                codes::ERR_DOWNLOAD_CONCURRENCY_LIMITED,
                "rate limit: the server is serving too many downloads at once, try again shortly",
            )
            .with_retry_after(DOWNLOAD_BUSY_RETRY_AFTER_SECS)),
        }
    }
}

/// A wait as whole seconds for `Retry-After`, rounded UP (never 0: the caller must not retry in
/// the same instant).
fn wait_secs(wait: Duration) -> u64 {
    (wait.as_millis().div_ceil(1000) as u64).max(1)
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
    /// Shared with the layer, which reads it when the request is over: was a user charged, i.e. did
    /// the identity provider vouch for the token?
    charged: Arc<AtomicBool>,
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
    let headers = request.headers().clone();
    let has_credential = extract_bearer_token(&headers).is_some();
    let admitted = if has_credential {
        state.abuse.address_open(&headers, Instant::now())
    } else {
        state.abuse.charge_address(&headers, Instant::now())
    };
    if let Err(refusal) = admitted {
        return refusal.into_response();
    }
    let charged = Arc::new(AtomicBool::new(false));
    let response = STATE_CHANGE_SCOPE
        .scope(
            StateChangeScope {
                state: state.clone(),
                charged: charged.clone(),
            },
            next.run(request),
        )
        .await;
    if has_credential && !charged.load(Ordering::SeqCst) {
        // the identity provider did not vouch for the token: charge the address, never a user
        state.abuse.charge_unverified(&headers, Instant::now());
    }
    response
}

// ---------------------------------------------------------------------------------------------
// the end of a remote-control session
// ---------------------------------------------------------------------------------------------

/// Why the watchdog of a session returned (VEZHA-22 fix batch 2, finding 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionEnd {
    /// The session itself ended (the client left, the agent ended it): the watchdog did not.
    SessionOver,
    /// A tick withdrew the session: the account or its access was withdrawn (our database or the
    /// identity provider). No close frame, as before.
    Withdrawn,
    /// The session reached `WS_MAX_SESSION_SECS`: the browser is told with a close frame.
    MaxAge,
}

/// The WebSocket close code of a session that reached its maximum age: 1008 ("policy violation",
/// RFC 6455 7.4.1), the generic code for an endpoint that ends a connection because of a policy.
/// A private 4xxx code would carry no more information and a proxy may treat it differently.
pub(crate) const MAX_AGE_CLOSE_CODE: u16 = 1008;
/// The reason of that close frame.
pub(crate) const MAX_AGE_CLOSE_REASON: &str = "max session age";
/// How long the close frame is waited for: a browser that does not read must not hold the end of
/// the session (the socket is dropped after this).
const MAX_AGE_CLOSE_WAIT: Duration = Duration::from_secs(1);

/// Tells the browser that its session ended at the maximum age: one close frame, bounded.
pub(crate) async fn tell_browser_max_age(socket: &mut WebSocket) {
    let frame = CloseFrame {
        code: MAX_AGE_CLOSE_CODE,
        reason: MAX_AGE_CLOSE_REASON.into(),
    };
    let _ =
        tokio::time::timeout(MAX_AGE_CLOSE_WAIT, socket.send(Message::Close(Some(frame)))).await;
}

/// The metadata of the close row of a session, with `ended_by` when the maximum age ended it (the
/// close rows `TerminalClose`, `VncClose` and `DockerExecClose` exist for every end; this is the
/// only thing that tells an age end from a withdrawal or a client leaving).
pub(crate) fn with_end_reason(
    mut metadata: serde_json::Value,
    end: SessionEnd,
) -> serde_json::Value {
    if end == SessionEnd::MaxAge
        && let Some(object) = metadata.as_object_mut()
    {
        object.insert("ended_by".into(), serde_json::json!("max_age"));
    }
    metadata
}
