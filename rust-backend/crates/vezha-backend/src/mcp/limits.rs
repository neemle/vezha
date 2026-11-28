//! The limits of `/mcp` (VEZHA-25 A3: the primitives; the endpoint that charges them is A5).
//!
//! `/mcp` is outside `/api`, where the BR-026 limits stop (`abuse_limits`: "everything outside `/api`
//! is exempt"), so it needs its own. Two limiters, both in process and per replica (the same stance as
//! BR-026: with several replicas the effective limit is multiplied, accepted and documented):
//!
//! * [`TokenLimiter`], per TOKEN (decision of the A2 QA, QA-I5: the agent's own bucket is per agent, so
//!   one hostile token could starve the others; the token is limited before the agent is asked):
//!   a token bucket of calls per minute and a bucket of file bytes per hour;
//! * [`NegativeLimiter`], for credentials that FAIL (QA-3 of the A4/A5 QA): the failures are counted per
//!   SOURCE (the resolved client address) when it is known and for the whole process always (a request
//!   with no known source is held to the process count alone; behind an unset `TRUSTED_PROXY_COUNT` every
//!   caller shares the proxy's address, so the source count is then the process count). Past the failure
//!   budget of a minute only a few lookups per second get through for the credentials the brake applies
//!   to, so a flood of garbage costs the database at most that rate per braked source (and the process
//!   total, at ten times the budget, stops an attacker who rotates addresses). The brake applies ONLY to
//!   a credential this process has not seen valid ([`KnownTokens`]): a token that exists is charged to
//!   its own bucket and nothing else, so a flood of garbage cannot lock the tenants out of `/mcp`.
//!   Residual: the FIRST use of a token after a restart (or after its entry was evicted) during a flood
//!   from its own source is braked like any unknown credential, and retries get through at the probe rate.
//!
//! Neither is a process-global static: they live in the `AppState` (`McpRuntime`), so a test owns its
//! own and a counter of one test cannot move the answer of another. The clock is a parameter (`Instant`),
//! so every rule is a plain-tier test.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use uuid::Uuid;

/// How long a refused caller should wait, for `Retry-After`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Retry {
    pub(crate) after_secs: u64,
}

/// The settings (`MCP_*` variables; unset = the default). A value that is not a whole number of at
/// least 1 stops the start: a typo must not become "no limit" (there is no off switch).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LimitSettings {
    /// `MCP_CALLS_PER_MIN`: calls per minute of one token (burst = the same number).
    pub(crate) calls_per_min: u32,
    /// `MCP_READ_BYTES_PER_HOUR`: file bytes per hour of one token (burst = the same number).
    pub(crate) read_bytes_per_hour: u64,
    /// `MCP_INVALID_TOKENS_PER_MIN`: credentials that are not tokens the whole process tolerates a
    /// minute before it brakes.
    pub(crate) invalid_per_min: u32,
    /// `MCP_BRAKED_LOOKUPS_PER_SEC`: lookups per second that still pass while braked.
    pub(crate) braked_lookups_per_sec: u32,
}

impl Default for LimitSettings {
    fn default() -> Self {
        Self {
            calls_per_min: 120,
            read_bytes_per_hour: 20 * 1024 * 1024,
            invalid_per_min: 60,
            braked_lookups_per_sec: 10,
        }
    }
}

pub(super) fn read_positive(
    lookup: &dyn Fn(&str) -> Option<String>,
    name: &str,
    default: u64,
) -> Result<u64, String> {
    let Some(raw) = lookup(name) else {
        return Ok(default);
    };
    let text = raw.trim();
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{name} is not a whole number (unset = {default})"));
    }
    match text.parse::<u64>() {
        Ok(value) if value >= 1 => Ok(value),
        _ => Err(format!("{name} must be at least 1 (unset = {default})")),
    }
}

impl LimitSettings {
    pub(crate) fn from_lookup(lookup: &dyn Fn(&str) -> Option<String>) -> Result<Self, String> {
        let default = Self::default();
        let small = |name: &str, value: u32| -> Result<u32, String> {
            let read = read_positive(lookup, name, u64::from(value))?;
            u32::try_from(read).map_err(|_| format!("{name} is too large"))
        };
        Ok(Self {
            calls_per_min: small("MCP_CALLS_PER_MIN", default.calls_per_min)?,
            read_bytes_per_hour: read_positive(
                lookup,
                "MCP_READ_BYTES_PER_HOUR",
                default.read_bytes_per_hour,
            )?,
            invalid_per_min: small("MCP_INVALID_TOKENS_PER_MIN", default.invalid_per_min)?,
            braked_lookups_per_sec: small(
                "MCP_BRAKED_LOOKUPS_PER_SEC",
                default.braked_lookups_per_sec,
            )?,
        })
    }
}

/// A token bucket: `capacity` units, refilled at `per_sec` units a second.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn full(capacity: f64, now: Instant) -> Self {
        Self {
            tokens: capacity,
            at: now,
        }
    }

    /// The units the bucket would hold at `now`, without changing it.
    fn level_at(&self, capacity: f64, per_sec: f64, now: Instant) -> f64 {
        let elapsed = now.saturating_duration_since(self.at).as_secs_f64();
        (self.tokens + elapsed * per_sec).min(capacity)
    }

    fn refill(&mut self, capacity: f64, per_sec: f64, now: Instant) {
        self.tokens = self.level_at(capacity, per_sec, now);
        self.at = now;
    }

    /// Takes `cost` units, or says in how many seconds they will be there (a cost over the capacity
    /// waits for the whole refill and is refused as such).
    fn take(&mut self, cost: f64, capacity: f64, per_sec: f64, now: Instant) -> Result<(), Retry> {
        self.refill(capacity, per_sec, now);
        if cost <= self.tokens {
            self.tokens -= cost;
            return Ok(());
        }
        let missing = (cost.min(capacity) - self.tokens).max(0.0);
        // (the small subtraction keeps a refill that is exactly due from rounding up by one)
        let secs = (missing / per_sec - 1e-9).ceil().max(1.0);
        Err(Retry {
            after_secs: secs as u64,
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct TokenState {
    calls: Bucket,
    bytes: Bucket,
}

impl TokenState {
    /// How full the emptier of the two buckets would be at `now`, from 0 (spent) to 1 (full again).
    fn fill_at(&self, settings: &LimitSettings, now: Instant) -> f64 {
        let calls_cap = f64::from(settings.calls_per_min);
        let bytes_cap = settings.read_bytes_per_hour as f64;
        let calls = self.calls.level_at(calls_cap, calls_cap / 60.0, now) / calls_cap;
        let bytes = self.bytes.level_at(bytes_cap, bytes_cap / 3600.0, now) / bytes_cap;
        calls.min(bytes)
    }
}

/// Most tokens tracked at once. When the table is full a new token makes room, and what goes NEVER
/// hands a spent budget back (QA-A3-05): first the tokens whose two buckets are full again (an entry
/// that is full is the same as no entry: forgetting it changes nothing, however long it was idle and
/// whatever the refill time of the bucket, a minute for calls and an hour for bytes); only when every
/// tracked token is still short of a full budget, the one that is FULLEST (the nearest to a full budget,
/// so the least that is handed back; the keys are ids of tokens that exist, never a caller's choice).
const MAX_TRACKED_TOKENS: usize = 10_000;

/// The per-token limits (calls per minute, file bytes per hour).
#[derive(Debug)]
pub(crate) struct TokenLimiter {
    settings: LimitSettings,
    tokens: Mutex<HashMap<Uuid, TokenState>>,
}

impl TokenLimiter {
    pub(crate) fn new(settings: LimitSettings) -> Self {
        Self {
            settings,
            tokens: Mutex::new(HashMap::new()),
        }
    }

    fn with<T>(
        &self,
        token: Uuid,
        now: Instant,
        f: impl FnOnce(&mut TokenState, &LimitSettings) -> T,
    ) -> T {
        let mut map = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
        if !map.contains_key(&token) && map.len() >= MAX_TRACKED_TOKENS {
            // ONE pass: the entries that are full again go, and the fullest of the others is noted
            let mut fullest: Option<(Uuid, f64)> = None;
            map.retain(|id, state| {
                let fill = state.fill_at(&self.settings, now);
                if fill >= 1.0 {
                    return false;
                }
                if fullest.is_none_or(|(_, best)| fill > best) {
                    fullest = Some((*id, fill));
                }
                true
            });
            if map.len() >= MAX_TRACKED_TOKENS
                && let Some((fullest, _)) = fullest
            {
                map.remove(&fullest);
            }
        }
        let calls_cap = f64::from(self.settings.calls_per_min);
        let bytes_cap = self.settings.read_bytes_per_hour as f64;
        let state = map.entry(token).or_insert_with(|| TokenState {
            calls: Bucket::full(calls_cap, now),
            bytes: Bucket::full(bytes_cap, now),
        });
        f(state, &self.settings)
    }

    /// Charges one call to `token`.
    pub(crate) fn try_call(&self, token: Uuid, now: Instant) -> Result<(), Retry> {
        self.with(token, now, |state, settings| {
            let cap = f64::from(settings.calls_per_min);
            state.calls.take(1.0, cap, cap / 60.0, now)
        })
    }

    /// Charges `bytes` of file content to `token` (after the agent answered, or before when the size
    /// is known). A request larger than the whole hourly budget can never pass and waits an hour.
    pub(crate) fn try_read_bytes(
        &self,
        token: Uuid,
        bytes: u64,
        now: Instant,
    ) -> Result<(), Retry> {
        self.with(token, now, |state, settings| {
            let cap = settings.read_bytes_per_hour as f64;
            state.bytes.take(bytes as f64, cap, cap / 3600.0, now)
        })
    }

    /// Gives `bytes` back to the byte bucket of `token` (TL-V25-05): a read RESERVES the length it asked for
    /// (`try_read_bytes`, so a read the budget cannot cover is refused before it is sent) and settles by the
    /// bytes the client was actually handed, so a small file costs its size and a call that was refused or
    /// that failed after the reservation costs nothing. The bucket never holds more than its capacity.
    /// A token that is no longer tracked has nothing to give back to (its bucket is full again).
    pub(crate) fn refund_read_bytes(&self, token: Uuid, bytes: u64, now: Instant) {
        if bytes == 0 {
            return;
        }
        let mut map = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(state) = map.get_mut(&token) {
            let cap = self.settings.read_bytes_per_hour as f64;
            state.bytes.refill(cap, cap / 3600.0, now);
            state.bytes.tokens = (state.bytes.tokens + bytes as f64).min(cap);
        }
    }

    /// The bytes `token` could still read right now, rounded down (tests).
    #[cfg(test)]
    pub(crate) fn read_bytes_left(&self, token: Uuid, now: Instant) -> u64 {
        let cap = self.settings.read_bytes_per_hour as f64;
        self.tokens
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&token)
            .map_or(cap, |state| state.bytes.level_at(cap, cap / 3600.0, now)) as u64
    }

    /// Forgets a token (it was revoked or expired): its buckets are of no use any more.
    pub(crate) fn forget(&self, token: Uuid) {
        self.tokens
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&token);
    }

    #[cfg(test)]
    pub(crate) fn tracked(&self) -> usize {
        self.tokens.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

#[derive(Debug)]
struct SourceState {
    window_start: Instant,
    failures: u32,
}

#[derive(Debug)]
struct NegativeState {
    window_start: Instant,
    /// The failures of the whole process in the window, whoever sent them.
    failures: u32,
    probes: Bucket,
    /// The failures of each known SOURCE (the resolved client address) in its own window.
    sources: HashMap<String, SourceState>,
}

const NEGATIVE_WINDOW: Duration = Duration::from_secs(60);

/// Most sources tracked at once (the keys are addresses a caller can choose, so the table is bounded):
/// when it is full the sources whose window has ended go; if none has, a new source is counted in the
/// process total only.
const MAX_TRACKED_SOURCES: usize = 4096;

/// How many times its own budget the process-wide failures may reach before the brake applies to
/// requests of ANY source (the ceiling that bounds an attacker who rotates addresses): a request with no
/// known source is held to the plain budget, because the process total is then the only count it has.
const PROCESS_BUDGET_FACTOR: u32 = 10;

/// The brake on credentials that FAIL (see the module comment, QA-3): the failures are counted per SOURCE
/// when the source is known and in the process total always; a request whose credential is not one this
/// process has seen valid (`KnownTokens`) is looked up freely while its source (and the process) is within
/// budget, and past it only a few lookups per second pass. A known token is never asked of this brake.
#[derive(Debug)]
pub(crate) struct NegativeLimiter {
    settings: LimitSettings,
    state: Mutex<NegativeState>,
}

impl NegativeLimiter {
    pub(crate) fn new(settings: LimitSettings, now: Instant) -> Self {
        Self {
            settings,
            state: Mutex::new(NegativeState {
                window_start: now,
                failures: 0,
                probes: Bucket::full(f64::from(settings.braked_lookups_per_sec), now),
                sources: HashMap::new(),
            }),
        }
    }

    fn roll(state: &mut NegativeState, now: Instant) {
        if now.saturating_duration_since(state.window_start) >= NEGATIVE_WINDOW {
            state.window_start = now;
            state.failures = 0;
        }
    }

    /// Is a request of `source` braked at `now`? The process total past its budget brakes everybody
    /// (ten times the budget when the source is known), the source past its own budget brakes itself.
    fn is_braked(&self, state: &mut NegativeState, source: Option<&str>, now: Instant) -> bool {
        Self::roll(state, now);
        let process_budget = match source {
            Some(_) => self
                .settings
                .invalid_per_min
                .saturating_mul(PROCESS_BUDGET_FACTOR),
            None => self.settings.invalid_per_min,
        };
        if state.failures >= process_budget {
            return true;
        }
        source
            .and_then(|key| state.sources.get(key))
            .is_some_and(|own| {
                now.saturating_duration_since(own.window_start) < NEGATIVE_WINDOW
                    && own.failures >= self.settings.invalid_per_min
            })
    }

    /// May this request look its credential up? Always, while it is within its failure budget; past it,
    /// only the few lookups per second of the braked state.
    #[cfg(test)]
    pub(crate) fn check(&self, now: Instant) -> Result<(), Retry> {
        self.check_for(None, now)
    }

    /// [`Self::check`] for a request of a known `source` (the resolved client address) or of none.
    pub(crate) fn check_for(&self, source: Option<&str>, now: Instant) -> Result<(), Retry> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !self.is_braked(&mut state, source, now) {
            return Ok(());
        }
        let cap = f64::from(self.settings.braked_lookups_per_sec);
        if state.probes.take(1.0, cap, cap, now).is_ok() {
            return Ok(());
        }
        let left = NEGATIVE_WINDOW
            .saturating_sub(now.saturating_duration_since(state.window_start))
            .as_secs()
            .max(1);
        Err(Retry {
            after_secs: left.min(5),
        })
    }

    /// Is the request braked right now? A read-only peek, which takes no probe: the endpoint asks it to
    /// tell a refusal by the brake (no token is known, nothing is looked up or audited, the brake must
    /// stay cheap) from a refusal by a TOKEN's own limit.
    #[cfg(test)]
    pub(crate) fn braked(&self, now: Instant) -> bool {
        self.braked_for(None, now)
    }

    /// [`Self::braked`] for a request of a known `source` or of none.
    pub(crate) fn braked_for(&self, source: Option<&str>, now: Instant) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.is_braked(&mut state, source, now)
    }

    /// A credential that is not a token (malformed, or unknown to the database) was presented.
    #[cfg(test)]
    pub(crate) fn record_failure(&self, now: Instant) {
        self.record_failure_for(None, now);
    }

    /// [`Self::record_failure`] for a request of a known `source` or of none.
    pub(crate) fn record_failure_for(&self, source: Option<&str>, now: Instant) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::roll(&mut state, now);
        state.failures = state.failures.saturating_add(1);
        let Some(key) = source else {
            return;
        };
        if !state.sources.contains_key(key) && state.sources.len() >= MAX_TRACKED_SOURCES {
            state
                .sources
                .retain(|_, own| now.saturating_duration_since(own.window_start) < NEGATIVE_WINDOW);
            if state.sources.len() >= MAX_TRACKED_SOURCES {
                return;
            }
        }
        let own = state.sources.entry(key.to_string()).or_insert(SourceState {
            window_start: now,
            failures: 0,
        });
        if now.saturating_duration_since(own.window_start) >= NEGATIVE_WINDOW {
            own.window_start = now;
            own.failures = 0;
        }
        own.failures = own.failures.saturating_add(1);
    }

    #[cfg(test)]
    pub(crate) fn failures(&self) -> u32 {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .failures
    }

    #[cfg(test)]
    pub(crate) fn tracked_sources(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sources
            .len()
    }
}

/// The tokens this process has seen EXIST (the SHA-256 of a token to its id), so that a token that is
/// valid is never asked of the brake on credentials that fail (QA-3): a flood of garbage cannot lock the
/// tenants out of `/mcp`. An entry is made only after the database found the token, so no caller can
/// plant one; what a hash stands for (revoked, expired, the account's standing, the grants) is still
/// read live at every call, the cache says nothing but "this hash is a token". A token that has gone
/// from the database is forgotten at its next lookup. Bounded; in process and per replica.
#[derive(Debug, Default)]
pub(crate) struct KnownTokens {
    map: Mutex<HashMap<[u8; 32], Uuid>>,
}

/// Most hashes remembered at once; when full, one entry makes room (an evicted token is only asked of the
/// brake again, never refused for it, unless a flood is on at that moment).
const MAX_KNOWN_TOKENS: usize = 10_000;

impl KnownTokens {
    pub(crate) fn get(&self, hash: &[u8; 32]) -> Option<Uuid> {
        self.map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(hash)
            .copied()
    }

    pub(crate) fn remember(&self, hash: [u8; 32], id: Uuid) {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if !map.contains_key(&hash)
            && map.len() >= MAX_KNOWN_TOKENS
            && let Some(victim) = map.keys().next().copied()
        {
            map.remove(&victim);
        }
        map.insert(hash, id);
    }

    pub(crate) fn forget(&self, hash: &[u8; 32]) {
        self.map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(hash);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.map.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// How many tool calls may be asking ONE server's agent at the same time (VEZHA-25 A5, TL-A3-06). The
/// next one is answered `busy` and is not sent. In process and per replica, like the other limits.
#[derive(Debug)]
pub(crate) struct ServerGate {
    cap: usize,
    in_flight: Mutex<HashMap<Uuid, usize>>,
}

/// A place at the gate (a `ReadSlot`; NOT the audit's `Permit`, which is the licence to perform a call); it is
/// given back when it is dropped.
#[derive(Debug)]
pub(crate) struct ReadSlot {
    gate: Arc<ServerGate>,
    server: Uuid,
}

impl ServerGate {
    pub(crate) fn new(cap: u32) -> Self {
        Self {
            cap: cap.max(1) as usize,
            in_flight: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn try_acquire(self: &Arc<Self>, server: Uuid) -> Option<ReadSlot> {
        let mut map = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        let count = map.entry(server).or_insert(0);
        if *count >= self.cap {
            return None;
        }
        *count += 1;
        Some(ReadSlot {
            gate: Arc::clone(self),
            server,
        })
    }

    #[cfg(test)]
    pub(crate) fn in_flight(&self, server: Uuid) -> usize {
        self.in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&server)
            .copied()
            .unwrap_or(0)
    }
}

impl Drop for ReadSlot {
    fn drop(&mut self) {
        let mut map = self
            .gate
            .in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(count) = map.get_mut(&self.server) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.server);
            }
        }
    }
}

/// A CEILING on the tool calls of one cluster per UTC day (VEZHA-25 A5, TL-A3-02: the audit volume). A
/// flood from valid tokens is held by the per-token limit, but many tokens of one cluster could still
/// write a row per call without end; this bounds what one cluster can write a day. In process and per
/// replica (the effective ceiling is the setting times the replicas, as for every limit here). The day
/// is a parameter (`unix_day`), so a test moves it without a clock.
#[derive(Debug)]
pub(crate) struct DailyLimiter {
    ceiling: u64,
    days: Mutex<HashMap<Uuid, (u64, u64)>>,
}

/// Most clusters tracked at once; past it the entries of earlier days go.
const MAX_TRACKED_CLUSTERS: usize = 10_000;

impl DailyLimiter {
    pub(crate) fn new(ceiling: u32) -> Self {
        Self {
            ceiling: u64::from(ceiling.max(1)),
            days: Mutex::new(HashMap::new()),
        }
    }

    /// Charges one call to `cluster` on the day `unix_day`, or says how long (seconds, `secs_left_today`)
    /// until the day ends.
    pub(crate) fn try_call(
        &self,
        cluster: Uuid,
        unix_day: u64,
        secs_left_today: u64,
    ) -> Result<(), Retry> {
        let mut days = self.days.lock().unwrap_or_else(|e| e.into_inner());
        if days.len() >= MAX_TRACKED_CLUSTERS && !days.contains_key(&cluster) {
            days.retain(|_, (day, _)| *day == unix_day);
        }
        let entry = days.entry(cluster).or_insert((unix_day, 0));
        if entry.0 != unix_day {
            *entry = (unix_day, 0);
        }
        if entry.1 >= self.ceiling {
            return Err(Retry {
                after_secs: secs_left_today.max(1),
            });
        }
        entry.1 += 1;
        Ok(())
    }
}

/// The UTC day number now and the seconds left in it.
pub(crate) fn utc_day_now() -> (u64, u64) {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    (secs / 86_400, 86_400 - secs % 86_400)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn small() -> LimitSettings {
        LimitSettings {
            calls_per_min: 6,
            read_bytes_per_hour: 3600,
            invalid_per_min: 3,
            braked_lookups_per_sec: 2,
        }
    }

    #[test]
    fn a_token_has_its_burst_then_waits_for_the_refill() {
        let t0 = Instant::now();
        let limiter = TokenLimiter::new(small());
        let token = Uuid::from_u128(1);
        for _ in 0..6 {
            assert_eq!(limiter.try_call(token, t0), Ok(()));
        }
        // 6 per minute: one token every 10 seconds
        assert_eq!(limiter.try_call(token, t0), Err(Retry { after_secs: 10 }));
        assert_eq!(
            limiter.try_call(token, t0 + Duration::from_secs(9)),
            Err(Retry { after_secs: 1 })
        );
        assert_eq!(
            limiter.try_call(token, t0 + Duration::from_secs(10)),
            Ok(())
        );
        assert_eq!(
            limiter.try_call(token, t0 + Duration::from_secs(10)),
            Err(Retry { after_secs: 10 })
        );
    }

    #[test]
    fn one_token_cannot_starve_another() {
        let t0 = Instant::now();
        let limiter = TokenLimiter::new(small());
        let hostile = Uuid::from_u128(1);
        let other = Uuid::from_u128(2);
        while limiter.try_call(hostile, t0).is_ok() {}
        assert_eq!(limiter.try_call(other, t0), Ok(()));
    }

    #[test]
    fn the_read_budget_is_in_bytes_per_hour_and_a_whole_hour_refills_it() {
        let t0 = Instant::now();
        let limiter = TokenLimiter::new(small());
        let token = Uuid::from_u128(3);
        assert_eq!(limiter.try_read_bytes(token, 3000, t0), Ok(()));
        assert_eq!(limiter.try_read_bytes(token, 600, t0), Ok(()));
        // 3600 per hour is 1 byte a second: 1 more byte is 1 second away
        assert_eq!(
            limiter.try_read_bytes(token, 1, t0),
            Err(Retry { after_secs: 1 })
        );
        assert_eq!(
            limiter.try_read_bytes(token, 100, t0 + Duration::from_secs(100)),
            Ok(())
        );
        // more than the whole budget can never pass: it waits for the full refill and still fails
        let huge = limiter.try_read_bytes(token, 10_000, t0 + Duration::from_secs(7200));
        assert!(huge.is_err(), "{huge:?}");
        // the calls and the bytes are separate buckets
        assert_eq!(limiter.try_call(token, t0), Ok(()));
    }

    /// TL-V25-05: a read RESERVES the length it asked for and gives back what the client was not handed.
    #[test]
    fn a_refund_gives_back_the_unused_part_of_a_reservation_and_never_more_than_the_capacity() {
        let t0 = Instant::now();
        let limiter = TokenLimiter::new(small());
        let token = Uuid::from_u128(30);
        let cap = small().read_bytes_per_hour;
        assert_eq!(limiter.read_bytes_left(token, t0), cap, "untracked: full");
        assert_eq!(limiter.try_read_bytes(token, 3000, t0), Ok(()));
        assert_eq!(limiter.read_bytes_left(token, t0), cap - 3000);
        // 100 bytes were handed over: 2900 go back
        limiter.refund_read_bytes(token, 2900, t0);
        assert_eq!(limiter.read_bytes_left(token, t0), cap - 100);
        // a refund of nothing changes nothing; a refund past the capacity stops at the capacity
        limiter.refund_read_bytes(token, 0, t0);
        assert_eq!(limiter.read_bytes_left(token, t0), cap - 100);
        limiter.refund_read_bytes(token, 1_000_000, t0);
        assert_eq!(limiter.read_bytes_left(token, t0), cap);
        // a token nobody tracks has nothing to give back to and gets no entry from the refund
        let stranger = Uuid::from_u128(31);
        limiter.refund_read_bytes(stranger, 500, t0);
        assert_eq!(limiter.tracked(), 1);
        // the reservation is what a refused-after-reserve call returns in full
        assert_eq!(limiter.try_read_bytes(token, cap, t0), Ok(()));
        assert!(limiter.try_read_bytes(token, 1, t0).is_err());
        limiter.refund_read_bytes(token, cap, t0);
        assert_eq!(limiter.try_read_bytes(token, cap, t0), Ok(()));
    }

    #[test]
    fn the_table_of_tokens_is_bounded_and_a_forgotten_token_starts_full() {
        let t0 = Instant::now();
        let limiter = TokenLimiter::new(small());
        for i in 0..(MAX_TRACKED_TOKENS as u128 + 50) {
            let _ = limiter.try_call(
                Uuid::from_u128(i + 10),
                t0 + Duration::from_millis(i as u64),
            );
        }
        assert_eq!(limiter.tracked(), MAX_TRACKED_TOKENS);
        let token = Uuid::from_u128(1);
        while limiter.try_call(token, t0).is_ok() {}
        limiter.forget(token);
        assert_eq!(limiter.try_call(token, t0), Ok(()));
    }

    #[test]
    fn the_negative_limiter_lets_everything_through_within_its_budget() {
        let t0 = Instant::now();
        let limiter = NegativeLimiter::new(small(), t0);
        for _ in 0..3 {
            assert_eq!(limiter.check(t0), Ok(()));
        }
        limiter.record_failure(t0);
        limiter.record_failure(t0);
        assert_eq!(limiter.check(t0), Ok(()));
        assert_eq!(limiter.failures(), 2);
    }

    #[test]
    fn past_the_budget_only_a_few_lookups_per_second_pass_and_the_minute_rolls_over() {
        let t0 = Instant::now();
        let limiter = NegativeLimiter::new(small(), t0);
        for _ in 0..3 {
            limiter.record_failure(t0);
        }
        // braked: 2 lookups of burst, then refused until the bucket refills at 2 a second
        assert_eq!(limiter.check(t0), Ok(()));
        assert_eq!(limiter.check(t0), Ok(()));
        assert!(limiter.check(t0).is_err());
        assert_eq!(limiter.check(t0 + Duration::from_millis(500)), Ok(()));
        // the window is a minute: past it the count starts again and nothing is braked
        let later = t0 + Duration::from_secs(61);
        assert_eq!(limiter.check(later), Ok(()));
        assert_eq!(limiter.check(later), Ok(()));
        assert_eq!(limiter.check(later), Ok(()));
        assert_eq!(limiter.failures(), 0);
    }

    /// QA-3: with a known source the failures are counted per source: the flooder is braked, another
    /// address is not, and a request with no known source is held to the process count alone.
    #[test]
    fn a_source_that_floods_is_braked_alone() {
        let t0 = Instant::now();
        let limiter = NegativeLimiter::new(small(), t0);
        let (flooder, other) = (Some("10.0.0.1"), Some("10.0.0.2"));
        for _ in 0..3 {
            assert_eq!(limiter.check_for(flooder, t0), Ok(()));
            limiter.record_failure_for(flooder, t0);
        }
        // the flooder is past its budget (3): two braked lookups of burst, then refused
        assert!(limiter.braked_for(flooder, t0));
        assert_eq!(limiter.check_for(flooder, t0), Ok(()));
        assert_eq!(limiter.check_for(flooder, t0), Ok(()));
        assert!(limiter.check_for(flooder, t0).is_err());
        // another source, within its own budget, is not braked at all (and takes no probe)
        assert!(!limiter.braked_for(other, t0));
        assert_eq!(limiter.check_for(other, t0), Ok(()));
        assert_eq!(limiter.check_for(other, t0), Ok(()));
        assert_eq!(limiter.check_for(other, t0), Ok(()));
        // a request with no known source is held to the process count (3 failures here = its budget)
        assert!(limiter.braked(t0));
        // the window is a minute for the source too
        let later = t0 + Duration::from_secs(61);
        assert!(!limiter.braked_for(flooder, later));
        assert_eq!(limiter.check_for(flooder, later), Ok(()));
        assert_eq!(limiter.failures(), 0);
    }

    /// An attacker who rotates addresses stays under every source's budget, but the process total stops
    /// him at ten times the budget (30 here): everybody is then braked, known source or not.
    #[test]
    fn rotating_addresses_are_stopped_by_the_process_ceiling() {
        let t0 = Instant::now();
        let limiter = NegativeLimiter::new(small(), t0);
        for i in 0..29 {
            limiter.record_failure_for(Some(&format!("10.1.{i}.1")), t0);
        }
        assert!(!limiter.braked_for(Some("10.9.9.9"), t0));
        assert_eq!(limiter.tracked_sources(), 29);
        limiter.record_failure_for(Some("10.1.99.1"), t0);
        assert!(limiter.braked_for(Some("10.9.9.9"), t0));
        assert!(limiter.braked_for(None, t0));
        // and it ends with the window
        assert!(!limiter.braked_for(Some("10.9.9.9"), t0 + Duration::from_secs(61)));
    }

    /// The table of sources is bounded: when it is full the sources whose window has ended go, and when
    /// none has a new source is counted in the process total only.
    #[test]
    fn the_table_of_sources_is_bounded() {
        let settings = LimitSettings {
            invalid_per_min: 1_000_000,
            ..small()
        };
        let t0 = Instant::now();
        let limiter = NegativeLimiter::new(settings, t0);
        for i in 0..(MAX_TRACKED_SOURCES + 100) {
            limiter.record_failure_for(Some(&format!("src-{i}")), t0);
        }
        assert_eq!(limiter.tracked_sources(), MAX_TRACKED_SOURCES);
        assert_eq!(limiter.failures() as usize, MAX_TRACKED_SOURCES + 100);
        // a minute later the old ones make room for new ones
        let later = t0 + Duration::from_secs(61);
        limiter.record_failure_for(Some("late"), later);
        assert!(limiter.tracked_sources() < MAX_TRACKED_SOURCES);
    }

    /// QA-3: the table of known tokens holds hashes the database found, forgets one on request and is
    /// bounded.
    #[test]
    fn the_known_tokens_are_remembered_forgotten_and_bounded() {
        let known = KnownTokens::default();
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert_eq!(known.get(&a), None);
        known.remember(a, Uuid::from_u128(1));
        known.remember(b, Uuid::from_u128(2));
        assert_eq!(known.get(&a), Some(Uuid::from_u128(1)));
        known.forget(&a);
        assert_eq!(known.get(&a), None);
        assert_eq!(known.get(&b), Some(Uuid::from_u128(2)));
        for i in 0..(MAX_KNOWN_TOKENS as u64 + 50) {
            let mut hash = [0u8; 32];
            hash[..8].copy_from_slice(&i.to_be_bytes());
            hash[31] = 9;
            known.remember(hash, Uuid::from_u128(u128::from(i)));
        }
        assert_eq!(known.len(), MAX_KNOWN_TOKENS);
    }

    #[test]
    fn the_settings_default_and_a_typo_stops_the_start() {
        let none = |_: &str| None;
        assert_eq!(
            LimitSettings::from_lookup(&none).unwrap(),
            LimitSettings::default()
        );
        let set = |key: &'static str, value: &'static str| {
            move |name: &str| (name == key).then(|| value.to_string())
        };
        assert_eq!(
            LimitSettings::from_lookup(&set("MCP_CALLS_PER_MIN", "30"))
                .unwrap()
                .calls_per_min,
            30
        );
        for bad in ["0", "", " ", "-1", "1.5", "ten", "99999999999999"] {
            let err = LimitSettings::from_lookup(&set("MCP_CALLS_PER_MIN", bad)).expect_err(bad);
            assert!(err.contains("MCP_CALLS_PER_MIN"), "{err}");
        }
        assert!(LimitSettings::from_lookup(&set("MCP_READ_BYTES_PER_HOUR", "0")).is_err());
    }
}
