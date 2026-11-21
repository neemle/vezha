//! Bounds on the verification mail the platform sends in total, per source and per target
//! domain (VEZHA-235).
//!
//! VEZHA-201 bounds ONE ACCOUNT: at most 30 verification mails a day on its behalf, and 3 an hour
//! and 10 a day to one address. Accounts are cheap where self-service registration is on, so N
//! accounts were N x 30 mails a day from the platform's own SMTP identity: a spam relay (and a
//! reputation risk for the sending domain). Three additive limits, checked before anything is
//! written or sent and cheapest first. All of them are refused with a 429 whose text is fixed (no
//! address, no count) and that carries `Retry-After` (see `ApiError::retry_after_secs`):
//!
//! 1. per SOURCE, in memory: at most `per_ip_per_hour` requests an hour from one client address.
//!    The address is the one `client_ip::ClientIpPolicy::limit_key` gives (the same decision as
//!    the enrolment-code limit of VEZHA-230 and the ingress stream limits of VEZHA-170: the TCP
//!    peer, or the `TRUSTED_PROXY_COUNT`th entry of `X-Forwarded-For` counted from the right; an
//!    IPv6 caller is its /64). A caller that cannot be told apart from the others (a proxy is in
//!    front and the count is not set, or the client entry is missing) is NOT limited per source:
//!    a shared bucket would let one caller use up everyone's allowance. A header value the caller
//!    wrote is never a key.
//! 2. per recipient DOMAIN, in memory: at most `per_domain_per_day` mails a day to the addresses
//!    of one domain, so a run toward one victim domain is bounded whoever sends it.
//! 3. GLOBAL, in the database (a counter row per UTC day, like the per-user and per-address logs
//!    of VEZHA-201, so every replica agrees): at most `daily_ceiling` verification mails a UTC day
//!    from the platform. The day rolls over at 00:00 UTC.
//!
//! A request counts when it is ATTEMPTED (after the cooldown and lock checks, before the code is
//! stored and the mail handed to SMTP), like the VEZHA-201 caps. A request that is refused by one
//! of the limits takes nothing from the others, and in particular nothing from the per-user
//! allowance, which is taken after these. What these limits took is given back when the existing
//! per-user or per-address cap then refuses the request (the mail was never sent, so it must not
//! use up the ceiling that other users share).
//!
//! The two tables of the in-memory limits are bounded: at most [`MAX_TRACKED_SOURCES`] entries
//! each (expired entries are purged first; when the table is still full the oldest windows go).
//! A request that is refused after it took a slot gives it back and the entry goes with it when
//! it is empty again, so only requests that are really let through add entries. With the default
//! ceiling (2000 a day) an attacker cannot churn a table of that size in a day, so a victim
//! domain's entry cannot be pushed out by one (with the ceiling off, the per-user cap of 30 a
//! day per account is the only bound on that). The in-memory limits are per
//! process: with R replicas an attacker can get R times the budget (the global ceiling in the
//! database is shared).
//!
//! Settings (`VerificationMailLimits::from_lookup`, parsed at start, a typo stops the start):
//! `VERIFICATION_MAIL_DAILY_CEILING` (default 2000), `VERIFICATION_MAIL_PER_IP_PER_HOUR`
//! (default 20) and `VERIFICATION_MAIL_PER_DOMAIN_PER_DAY` (default 50); 0 turns that limit off.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use axum::http::HeaderMap;
use tracing::warn;
use uuid::Uuid;

use crate::client_ip::{self, ClientIpPolicy};
use crate::datetime::{self, Timestamp};
use crate::{ApiError, db_error};

/// Default of `VERIFICATION_MAIL_DAILY_CEILING`: verification mails the platform sends in a UTC
/// day. A real deployment sends a few per new notification channel; this is generous for that and
/// finite for an attacker (2000 mails, not N x 30).
pub(crate) const DEFAULT_DAILY_CEILING: u32 = 2000;
/// Default of `VERIFICATION_MAIL_PER_IP_PER_HOUR`: requests an hour from one client address
/// (a fixed window that starts at the first request).
pub(crate) const DEFAULT_PER_IP_PER_HOUR: u32 = 20;
/// Default of `VERIFICATION_MAIL_PER_DOMAIN_PER_DAY`: mails a day to the addresses of one domain
/// (a fixed window that starts at the first mail). A large public provider's domain (gmail.com)
/// is one domain for the whole platform: raise it where many members use one, or turn it off.
pub(crate) const DEFAULT_PER_DOMAIN_PER_DAY: u32 = 50;
/// The largest value any of the three settings accepts (a typo such as 2000000000 would be
/// "no limit" by another name; 0 is the way to turn a limit off).
pub(crate) const MAX_LIMIT: u32 = 1_000_000;
/// Entries each in-memory table holds at most.
pub(crate) const MAX_TRACKED_SOURCES: usize = 10_000;

const HOUR_SECS: i64 = 60 * 60;
const DAY_SECS: i64 = 24 * 60 * 60;
/// The `Retry-After` of the three refusals, in seconds: a hint, not a promise (the ceiling lasts
/// until 00:00 UTC, a domain's window up to a day, a source's up to an hour; a shorter hint is
/// right for all three and never more than the longest wait).
pub(crate) const RETRY_AFTER_SECS: u64 = 3600;
/// At most one warning per this long about a caller that cannot be told apart.
const INDISTINCT_WARN_SECS: i64 = 600;

/// 429 codes of the three refusals (next to `0x0006001C`).
pub(crate) const CODE_PER_SOURCE: u64 = 0x0006_001D;
pub(crate) const CODE_PER_DOMAIN: u64 = 0x0006_001E;
pub(crate) const CODE_CEILING: u64 = 0x0006_001F;
/// Every code of this module (`ApiError::retry_after_secs` gives these a `Retry-After`).
pub(crate) const REFUSAL_CODES: [u64; 3] = [CODE_PER_SOURCE, CODE_PER_DOMAIN, CODE_CEILING];

/// The three limits. 0 = that limit is off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct VerificationMailLimits {
    pub(crate) daily_ceiling: u32,
    pub(crate) per_ip_per_hour: u32,
    pub(crate) per_domain_per_day: u32,
}

impl Default for VerificationMailLimits {
    fn default() -> Self {
        Self {
            daily_ceiling: DEFAULT_DAILY_CEILING,
            per_ip_per_hour: DEFAULT_PER_IP_PER_HOUR,
            per_domain_per_day: DEFAULT_PER_DOMAIN_PER_DAY,
        }
    }
}

/// One setting: unset or blank = `default`, otherwise a whole number from 0 (off) to
/// [`MAX_LIMIT`]; anything else is an error that stops the start (the rule of
/// `TRUSTED_PROXY_COUNT`): a typo that silently became the default, or "no limit", would change
/// who can use the platform's mail without anyone noticing.
pub(crate) fn parse_limit(name: &str, raw: Option<&str>, default: u32) -> Result<u32, String> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(default);
    };
    match raw.parse::<u32>() {
        Ok(limit) if limit <= MAX_LIMIT => Ok(limit),
        _ => Err(format!(
            "{name} must be a whole number from 0 (limit off) to {MAX_LIMIT}, got {raw:?}"
        )),
    }
}

impl VerificationMailLimits {
    pub(crate) fn from_lookup(lookup: &dyn Fn(&str) -> Option<String>) -> Result<Self, String> {
        let read = |name: &str, default: u32| parse_limit(name, lookup(name).as_deref(), default);
        Ok(Self {
            daily_ceiling: read("VERIFICATION_MAIL_DAILY_CEILING", DEFAULT_DAILY_CEILING)?,
            per_ip_per_hour: read("VERIFICATION_MAIL_PER_IP_PER_HOUR", DEFAULT_PER_IP_PER_HOUR)?,
            per_domain_per_day: read(
                "VERIFICATION_MAIL_PER_DOMAIN_PER_DAY",
                DEFAULT_PER_DOMAIN_PER_DAY,
            )?,
        })
    }
}

impl VerificationMailLimits {
    /// What to log (once, at start, as information) when the per-source budget is configured but
    /// `TRUSTED_PROXY_COUNT` is 0: behind a reverse proxy every request carries `X-Forwarded-For`,
    /// the callers cannot be told apart and the per-source budget skips them (see `source_key`),
    /// so an operator should see that it is inactive there. No secret, no address; whether a proxy
    /// is in front cannot be known here, so this is a note and not a warning.
    pub(crate) fn startup_note(&self, trusted_proxy_count: usize) -> Option<&'static str> {
        (self.per_ip_per_hour > 0 && trusted_proxy_count == 0).then_some(
            "VERIFICATION_MAIL_PER_IP_PER_HOUR is configured but TRUSTED_PROXY_COUNT is 0: behind a \
             reverse proxy the per-source verification-mail budget is INACTIVE (callers cannot be \
             told apart); the per-domain, per-user and global daily limits still apply. Set \
             TRUSTED_PROXY_COUNT to the number of proxy hops (stack/DEPLOY.md)",
        )
    }
}

/// Which limit refused a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    PerSource,
    PerDomain,
    Ceiling,
}

impl Refusal {
    pub(crate) fn code(self) -> u64 {
        match self {
            Refusal::PerSource => CODE_PER_SOURCE,
            Refusal::PerDomain => CODE_PER_DOMAIN,
            Refusal::Ceiling => CODE_CEILING,
        }
    }

    /// The fixed text of the answer: no digit, no address, nothing of the count.
    pub(crate) fn message(self) -> &'static str {
        match self {
            Refusal::PerSource => {
                "too many verification codes requested from this network, try again later"
            }
            Refusal::PerDomain => {
                "too many verification codes requested for this address domain, try again later"
            }
            Refusal::Ceiling => "verification codes cannot be sent right now, try again later",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Refusal::PerSource => "per-source",
            Refusal::PerDomain => "per-domain",
            Refusal::Ceiling => "daily-ceiling",
        }
    }

    fn window_secs(self) -> i64 {
        match self {
            Refusal::PerSource => HOUR_SECS,
            Refusal::PerDomain | Refusal::Ceiling => DAY_SECS,
        }
    }

    fn index(self) -> usize {
        match self {
            Refusal::PerSource => 0,
            Refusal::PerDomain => 1,
            Refusal::Ceiling => 2,
        }
    }

    pub(crate) fn into_api_error(self) -> ApiError {
        ApiError::too_many_requests(self.code(), self.message())
    }
}

/// One fixed window of one key: it starts at the first event and ends `window` seconds later.
#[derive(Clone, Copy, Debug)]
struct Window {
    start: i64,
    count: u32,
}

/// A bounded table of fixed windows (unix seconds; the caller supplies the clock).
#[derive(Debug)]
pub(crate) struct WindowTable {
    entries: HashMap<String, Window>,
    window_secs: i64,
    cap: usize,
}

impl WindowTable {
    pub(crate) fn new(window_secs: i64, cap: usize) -> Self {
        Self {
            entries: HashMap::new(),
            window_secs,
            cap: cap.max(1),
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    fn live(&self, window: &Window, now: i64) -> bool {
        // `now < start` (the clock moved back) is a live window: it is never trusted to expire
        // early, only to end `window_secs` after it started.
        now < window.start.saturating_add(self.window_secs)
    }

    /// Would one more event of `key` stay within `limit` now?
    pub(crate) fn admits(&self, key: &str, now: i64, limit: u32) -> bool {
        match self.entries.get(key) {
            Some(window) if self.live(window, now) => window.count < limit,
            _ => true,
        }
    }

    /// Records one event of `key`; the start of the window it belongs to (what `give_back` needs).
    /// Call [`Self::admits`] first: this does not check the limit.
    pub(crate) fn take(&mut self, key: &str, now: i64) -> i64 {
        if let Some(window) = self.entries.get_mut(key) {
            if now < window.start.saturating_add(self.window_secs) {
                window.count = window.count.saturating_add(1);
                return window.start;
            }
            *window = Window {
                start: now,
                count: 1,
            };
            return now;
        }
        if self.entries.len() >= self.cap {
            self.make_room(now);
        }
        self.entries.insert(
            key.to_string(),
            Window {
                start: now,
                count: 1,
            },
        );
        now
    }

    /// Gives back one event taken in the window that started at `start` (a no-op when that window
    /// is gone). A window that is empty again is DROPPED, not kept at zero: a request that a later
    /// check refuses takes and gives back an entry of its own key, and kept entries would let a
    /// caller whose requests are all refused (the per-user cap, the address cap, the ceiling) fill
    /// the table with keys at no cost and push a victim's window out (QA of VEZHA-235).
    pub(crate) fn give_back(&mut self, key: &str, start: i64) {
        let Some(window) = self.entries.get_mut(key) else {
            return;
        };
        if window.start != start {
            return;
        }
        window.count = window.count.saturating_sub(1);
        if window.count == 0 {
            self.entries.remove(key);
        }
    }

    /// The table is full: expired windows go first; when that frees nothing, the oldest eighth of
    /// the windows (so a flood of new keys costs one sort per cap/8 inserts, not one per insert).
    fn make_room(&mut self, now: i64) {
        let window_secs = self.window_secs;
        self.entries
            .retain(|_, w| now < w.start.saturating_add(window_secs));
        if self.entries.len() < self.cap {
            return;
        }
        let mut starts: Vec<i64> = self.entries.values().map(|w| w.start).collect();
        starts.sort_unstable();
        let drop_count = (self.cap / 8).max(1).min(starts.len());
        let cutoff = starts[drop_count - 1];
        let mut dropped = 0;
        self.entries.retain(|_, w| {
            if w.start <= cutoff && dropped < drop_count {
                dropped += 1;
                false
            } else {
                true
            }
        });
    }
}

#[derive(Debug)]
struct Sources {
    by_source: WindowTable,
    by_domain: WindowTable,
}

/// What a request took from the in-memory limits (so it can be given back).
#[derive(Debug, Default)]
pub(crate) struct SourcePermit {
    source: Option<(String, i64)>,
    domain: Option<(String, i64)>,
}

/// What a request took in total: the in-memory limits and the global day's slot.
#[derive(Debug, Default)]
pub(crate) struct Permit {
    sources: SourcePermit,
    day_start: Option<Timestamp>,
}

/// The state of the limits of one process.
pub(crate) struct VerificationMailGuard {
    limits: Mutex<VerificationMailLimits>,
    sources: Mutex<Sources>,
    /// Seconds added to the system clock (always 0 outside the tests: the clock is injectable).
    clock_skew_secs: AtomicI64,
    /// The window index each refusal was last warned about (one warning per window).
    last_warned: Mutex<[i64; 3]>,
    indistinct_warned_at: Mutex<Option<i64>>,
    refused: [AtomicU64; 3],
    indistinct: AtomicU64,
}

impl VerificationMailGuard {
    pub(crate) fn new(limits: VerificationMailLimits) -> Self {
        Self::with_table_cap(limits, MAX_TRACKED_SOURCES)
    }

    /// [`Self::new`] with another cap on the entries of each in-memory table, so a test can churn
    /// a table in a few requests.
    pub(crate) fn with_table_cap(limits: VerificationMailLimits, cap: usize) -> Self {
        Self {
            limits: Mutex::new(limits),
            sources: Mutex::new(Sources {
                by_source: WindowTable::new(HOUR_SECS, cap),
                by_domain: WindowTable::new(DAY_SECS, cap),
            }),
            clock_skew_secs: AtomicI64::new(0),
            last_warned: Mutex::new([i64::MIN; 3]),
            indistinct_warned_at: Mutex::new(None),
            refused: Default::default(),
            indistinct: AtomicU64::new(0),
        }
    }

    pub(crate) fn limits(&self) -> VerificationMailLimits {
        *lock(&self.limits)
    }

    /// The clock of every decision here (and of the per-user and per-address logs the handler
    /// writes at the same instant): the system clock.
    pub(crate) fn now(&self) -> Timestamp {
        let now = datetime::now();
        match self.clock_skew_secs.load(Ordering::Relaxed) {
            0 => now,
            skew => datetime::plus_seconds(now, skew),
        }
    }

    /// TEST ONLY: moves the clock of this guard `secs` forward (injectable clock).
    #[cfg(test)]
    pub(crate) fn advance_clock_for_test(&self, secs: i64) {
        self.clock_skew_secs.fetch_add(secs, Ordering::Relaxed);
    }

    /// TEST ONLY: replaces the limits.
    #[cfg(test)]
    pub(crate) fn set_limits_for_test(&self, limits: VerificationMailLimits) {
        *lock(&self.limits) = limits;
    }

    /// How many requests this process refused for `refusal` (a process counter, not in `/metrics`:
    /// like the audit-failure counter it would make recorded snapshots depend on other tests; its
    /// running value is in the log line of every refusal).
    #[cfg(test)]
    pub(crate) fn refused_count(&self, refusal: Refusal) -> u64 {
        self.refused[refusal.index()].load(Ordering::Relaxed)
    }

    /// How many requests had no per-source key (the caller could not be told apart).
    #[cfg(test)]
    pub(crate) fn indistinct_count(&self) -> u64 {
        self.indistinct.load(Ordering::Relaxed)
    }

    /// Entries held now: (per source, per domain).
    #[cfg(test)]
    pub(crate) fn tracked(&self) -> (usize, usize) {
        let sources = lock(&self.sources);
        (sources.by_source.len(), sources.by_domain.len())
    }

    /// The per-source key of a request: the decision of `ClientIpPolicy::limit_key` (never a
    /// header value as the caller wrote it), or `None` when this caller cannot be told apart from
    /// the others (or there is no address at all): the per-source limit is then not applied and,
    /// rate limited, that is logged.
    pub(crate) fn source_key(
        &self,
        policy: &ClientIpPolicy,
        headers: &HeaderMap,
        now: Timestamp,
    ) -> Option<String> {
        // The TCP peer is what the layer stamped when no proxy is trusted; with a trusted proxy
        // `limit_key` ignores the peer and reads the proxy's own entry.
        let peer = client_ip::extract_client_ip(headers).and_then(|ip| ip.parse::<IpAddr>().ok());
        match policy.limit_key(headers, peer) {
            Ok(key) => Some(key),
            Err(client_ip::IndistinctPeer::NoAddress) => None,
            Err(reason) => {
                let count = self.indistinct.fetch_add(1, Ordering::Relaxed) + 1;
                let at = datetime::unix_secs(now);
                let mut last = lock(&self.indistinct_warned_at);
                if last.is_none_or(|before| at.saturating_sub(before) >= INDISTINCT_WARN_SECS) {
                    *last = Some(at);
                    warn!(
                        reason = reason.as_str(),
                        occurrence = count,
                        "a verification-mail request could not be told apart from other callers \
                         (TRUSTED_PROXY_COUNT does not match the proxies in front): the per-source \
                         limit is NOT applied to it; the per-domain, per-user and global limits \
                         still are. Logged at most once every 10 minutes"
                    );
                }
                None
            }
        }
    }

    /// The in-memory limits, cheapest first: the source, then the domain. Both are checked before
    /// either is taken, so a refusal takes nothing. `user_id` is for the log line only.
    pub(crate) fn admit_sources(
        &self,
        source_key: Option<&str>,
        domain: Option<&str>,
        user_id: Uuid,
        now: Timestamp,
    ) -> Result<SourcePermit, Refusal> {
        let limits = self.limits();
        let at = datetime::unix_secs(now);
        let mut sources = lock(&self.sources);
        let source = source_key.filter(|_| limits.per_ip_per_hour > 0);
        let domain = domain.filter(|_| limits.per_domain_per_day > 0);
        if let Some(key) = source
            && !sources.by_source.admits(key, at, limits.per_ip_per_hour)
        {
            drop(sources);
            self.refused(Refusal::PerSource, user_id, None, at);
            return Err(Refusal::PerSource);
        }
        if let Some(key) = domain
            && !sources.by_domain.admits(key, at, limits.per_domain_per_day)
        {
            drop(sources);
            self.refused(Refusal::PerDomain, user_id, Some(key), at);
            return Err(Refusal::PerDomain);
        }
        Ok(SourcePermit {
            source: source.map(|key| (key.to_string(), sources.by_source.take(key, at))),
            domain: domain.map(|key| (key.to_string(), sources.by_domain.take(key, at))),
        })
    }

    /// Gives back what [`Self::admit_sources`] took.
    pub(crate) fn release_sources(&self, permit: SourcePermit) {
        let mut sources = lock(&self.sources);
        if let Some((key, start)) = &permit.source {
            sources.by_source.give_back(key, *start);
        }
        if let Some((key, start)) = &permit.domain {
            sources.by_domain.give_back(key, *start);
        }
    }

    /// The global ceiling: takes one slot of the UTC day of `now` in the database in ONE
    /// statement (concurrent requests, from any replica, are admitted one after the other and
    /// exactly `daily_ceiling` get through). `Ok(None)` when the ceiling is off.
    pub(crate) async fn take_day_slot(
        &self,
        client: &tokio_postgres::Client,
        user_id: Uuid,
        now: Timestamp,
    ) -> Result<Option<Timestamp>, ApiError> {
        let ceiling = i64::from(self.limits().daily_ceiling);
        if ceiling == 0 {
            return Ok(None);
        }
        let day_start = utc_day_start(now);
        let taken = client
            .query_opt(
                "INSERT INTO email_verification_daily_total AS d (day_start, sent) \
                 VALUES ($1, 1) \
                 ON CONFLICT (day_start) DO UPDATE SET sent = d.sent + 1 \
                 WHERE d.sent < $2::bigint \
                 RETURNING 1",
                &[&day_start, &ceiling],
            )
            .await
            .map_err(|e| db_error("failed to record verification mail", e))?;
        if taken.is_none() {
            self.refused(Refusal::Ceiling, user_id, None, datetime::unix_secs(now));
            return Err(Refusal::Ceiling.into_api_error());
        }
        // Housekeeping, not part of the decision: a week of rows at most.
        if let Err(e) = client
            .execute(
                "DELETE FROM email_verification_daily_total WHERE day_start < $1",
                &[&datetime::minus_seconds(day_start, 7 * DAY_SECS)],
            )
            .await
        {
            warn!(%e, "failed to purge old verification-mail day counters");
        }
        Ok(Some(day_start))
    }

    /// Gives back everything `permit` took (best effort for the database part: a failure keeps
    /// the slot, which only costs the day's ceiling one mail).
    pub(crate) async fn release(&self, client: &tokio_postgres::Client, permit: Permit) {
        self.release_sources(permit.sources);
        if let Some(day_start) = permit.day_start
            && let Err(e) = client
                .execute(
                    "UPDATE email_verification_daily_total SET sent = GREATEST(sent - 1, 0) \
                     WHERE day_start = $1",
                    &[&day_start],
                )
                .await
        {
            warn!(%e, "failed to give back a verification-mail day slot");
        }
    }

    /// The whole check of one request: source, domain, then the day's slot. On a refusal nothing
    /// stays taken.
    pub(crate) async fn admit(
        &self,
        client: &tokio_postgres::Client,
        source_key: Option<&str>,
        domain: Option<&str>,
        user_id: Uuid,
        now: Timestamp,
    ) -> Result<Permit, ApiError> {
        let sources = self
            .admit_sources(source_key, domain, user_id, now)
            .map_err(Refusal::into_api_error)?;
        match self.take_day_slot(client, user_id, now).await {
            Ok(day_start) => Ok(Permit { sources, day_start }),
            Err(e) => {
                self.release_sources(sources);
                Err(e)
            }
        }
    }

    /// Counts a refusal and logs it ONCE per window of its limit: the limit, the user id and, for
    /// the domain limit, the domain; never an address, never a count.
    fn refused(&self, refusal: Refusal, user_id: Uuid, domain: Option<&str>, at: i64) {
        let total = self.refused[refusal.index()].fetch_add(1, Ordering::Relaxed) + 1;
        let window = at.div_euclid(refusal.window_secs());
        let mut last = lock(&self.last_warned);
        if last[refusal.index()] == window {
            return;
        }
        last[refusal.index()] = window;
        drop(last);
        warn!(
            limit = refusal.label(),
            %user_id,
            domain = domain.unwrap_or("-"),
            refused_total = total,
            "verification mail refused by a platform-wide abuse limit (VEZHA-235); logged once \
             per window of the limit"
        );
    }
}

/// 00:00 UTC of the day `t` falls on.
pub(crate) fn utc_day_start(t: Timestamp) -> Timestamp {
    let day = datetime::unix_secs(t).div_euclid(DAY_SECS);
    datetime::from_unix(day * DAY_SECS, 0).expect("a UTC midnight of a valid instant")
}

/// The domain budget's key of a destination address: the domain of the MAILBOX the mail goes to
/// (the parser `send_email` uses, so `Name <a@x.test>` is `x.test`), lower case, `googlemail.com`
/// folded into `gmail.com`. `None` for text that is not a mailbox (it is never mailed).
pub(crate) fn recipient_domain_key(address: &str) -> Option<String> {
    let mailbox = address.trim().parse::<lettre::message::Mailbox>().ok()?;
    let domain = mailbox.email.domain().to_lowercase();
    Some(if domain == "googlemail.com" {
        "gmail.com".to_string()
    } else {
        domain
    })
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}
