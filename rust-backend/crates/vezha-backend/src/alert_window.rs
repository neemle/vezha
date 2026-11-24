//! The in-memory sliding window of the alert evaluator (VEZHA-21, TASK-041).
//!
//! Before: every metric of every telemetry message cost the evaluator a Redis hash round trip
//! (`HMGET`, `HSET`, `EXPIRE`: three commands) to keep a ring of the last ten samples of the
//! series and its running sum. Now the ring lives in this process: [`ClusterWindows`] holds one
//! shard per cluster, a shard holds one [`Series`] per `(server_id, metric_key, labels_hash)`,
//! and a message costs no Redis call at all (the evaluator needs Redis for nothing else; the live
//! view of BR-023 keeps its own use of it elsewhere).
//!
//! # What does NOT change (BR-004 / BR-005 / BR-006)
//!
//! The windowed value is exactly what the Redis ring gave:
//!
//! * the window is the last `window_size` (10) samples of ONE series, by COUNT, not by time (the
//!   evaluator's own `default_window`); the average is `sum / count` with the running sum kept by
//!   the same add-the-new-subtract-the-evicted arithmetic, so the floating point result is the
//!   same bit for bit (see "Known differences" for the one place it is more exact);
//! * a sample continues the window only when it is the direct successor of the stored one in the
//!   same agent session ([`window_continues`], VEZHA-115); otherwise the window starts over with
//!   that sample alone;
//! * the average is reported once the window holds `min(window_size, 3)` samples (the warm-up of
//!   the cold start, VEZHA-133: an indeterminate evaluation fires and resolves nothing);
//! * a series that has not been written for [`RETENTION_MS`] is gone, as the Redis key was (its
//!   `EXPIRE` of 600 s). Expiry is MODELLED, not run: the Redis stub of the tests never expires
//!   anything, so the test harness expires its keys itself, by the same rule as this module (see
//!   below).
//!
//! Cooldown (BR-005) and auto-resolution (BR-006) never read the window: they read the database
//! (`incidents`) and the CURRENT message's average, so they are decided by the same code on the
//! same averages. `alert_window/tests.rs` replays many generated sample sequences through the
//! old Redis logic (kept verbatim in `legacy`, test-only, run on the Redis stub) and through this
//! structure and compares every answer, and then the fire / resolve decisions made from them.
//!
//! # Which series get a window
//!
//! Only the metrics that some rule of the cluster names (`alert_eval::judge_message` asks for an
//! average only for those). The decisions are identical: the evaluator only ever judges a metric
//! against the rules that name it, so the window of any other metric was computed and thrown
//! away. What it buys is memory and cap pressure: a message of 30 metrics, of which three are
//! alerted on, now creates and maintains three series, and an agent that sends thousands of
//! UNREFERENCED metrics, or label sets of an unreferenced metric, costs nothing here.
//!
//! What is NOT free: the label sets of a REFERENCED metric. The window is keyed by
//! `(server, metric_key, labels_hash)`, and the evaluator hashes ALL the labels of a sample, not
//! only the ones a rule's dimension filter looks at, so an agent that invents label values for a
//! metric some rule names makes one series per distinct label set (decisions are unaffected: a
//! rule with a dimension filter just ignores the series it does not match, but the series was
//! windowed first). That flood is bounded by the per-server quota and the cluster cap below, not
//! prevented. (Windowing only the label sets a rule's filter can match would close it; it is a
//! follow-up, see TESTING.md `## VEZHA-21 integration`.)
//!
//! A metric that BECOMES referenced (a rule is created or edited; the rule cache lasts 30 s at
//! most and is dropped at once by the writers of this process) starts cold: its series is created
//! by its next sample and reports after three. That is the same cold start as after an evaluator
//! restart or an agent reconnect (VEZHA-133). Note that a window of 3 to 9 samples is a shorter
//! average than the steady one of 10, so it is NOISIER: a single spike weighs a third of a
//! 3-sample window and a tenth of a full one. This is a CHANGE for an evaluator restart: the old
//! windows lived in Redis and survived it (only an agent reconnect or a gap started cold), the
//! new ones do not, so for the first 3 to 10 seconds after a deploy (one sample a second) every
//! series reports a shorter, noisier average than before. The same goes for a rule created on a
//! metric that no rule named before (the old evaluator had windowed it all along).
//! The warm-up still keeps a series that has fewer than three samples from firing or resolving.
//!
//! # Retention, memory, the cap
//!
//! The ticket sized the buffer `2 x max(cooldown)` of the cluster, capped at one hour. The window
//! the evaluator averages is by count, so a horizon cannot trim samples (that would change the
//! averages), and nothing else could use it: cooldown and auto-resolution do not read the window.
//! It is therefore NOT implemented (it was, as an idle-retention length, before the review of the
//! first version; that made a cluster with a long cooldown keep a stalled agent's window longer
//! than the Redis hash lived, a difference with no benefit). The retention is the old `EXPIRE`:
//! 600 s, for every cluster.
//!
//! * Expiry is strict, as in Redis (`keyIsExpired` is `now > expire_at`): a series idle for
//!   exactly 600 000 ms is still alive, one idle for 600 001 ms is gone. It is dropped at its next
//!   sample (the same as the key expiring) and by a sweep of the shard, at most once per
//!   [`SWEEP_INTERVAL_MS`], triggered by a push, and by [`IdleSweeper`] once a minute from the
//!   evaluator loop (windows of servers that went silent get no push of their own).
//! * the hard memory cap is `max_series` per cluster ([`MAX_SERIES_PER_CLUSTER`], 20 000). AT THE
//!   CAP A NEW SERIES IS REFUSED: its sample is not windowed (the metric reports "warming up", so
//!   it fires and resolves nothing, never a false alert), the refusal is counted and logged, and
//!   every series that is already established goes on untouched. (The first version evicted the
//!   least recently written series to make room; one noisy agent could then evict the whole
//!   cluster's live windows and keep them cold. Refusing means the flood only costs the flooder:
//!   the cost to others is that THEIR new series are refused until idle ones expire.) Before
//!   refusing, idle series are reclaimed (a sweep, at most once per [`CAP_SWEEP_INTERVAL_MS`],
//!   so a flood cannot make every push scan the shard).
//! * the per-SERVER quota ([`server_quota`]: a quarter of the cap, 5 000 series at the default) is
//!   what keeps ONE server from taking the whole cap: a server at its quota has its NEW series
//!   refused (counted, logged with its `server_id`) while every other server's new series are
//!   still admitted and every established series, its own too, goes on. The quota is freed
//!   as the server's series expire or are swept. Residual: ONE server can still fill its own
//!   quota with invented label sets, and four such servers fill the cluster cap; a legitimate
//!   server that really has more than a quarter of the cap in referenced series is refused
//!   beyond that (none of the agent's real metrics comes near: a few hundred at most).
//! * the refusals are visible in ONE place: `warn` log lines from the shard, each at most once
//!   per minute per cluster and per reason (the cap of the cluster, the quota of a server), with
//!   the structured fields `cluster_id`, `server_id` (the server whose series was refused),
//!   `refused_total` (since the process started) and `max_series`, or `quota_refused_total` and
//!   `max_series_per_server`. There is NO scrape metric: the auxiliary modes serve an empty
//!   `/metrics` (`metrics_empty`), so the counters cannot be scraped; they can be alerted on from
//!   the log.
//! * memory is an ESTIMATE, not a measurement: a series is its three map entries (the keys are
//!   `String`s, the labels hash is 16 hex characters), a `Series` of about 100 bytes, a ring of
//!   `window_size` `f64` (80 bytes) and the session id, plus allocator and hash table overhead.
//!   With the 36-byte session id of the real agent (a UUID) that is about 350 to 450 bytes. The
//!   session id is the one variable part: the ingress accepts one of up to
//!   `MAX_SESSION_ID_BYTES` (256) bytes and the series keeps a copy, so up to about 220 bytes more
//!   per series: 570 to 670 bytes. At the cap that is about 7 to 9 MB per cluster with real
//!   agents and up to about 13 MB with 256-byte session ids, and the cap is PER CLUSTER, so the
//!   worst case is `clusters x 13 MB` (100 clusters, all flooded: 1.3 GB; with real session ids
//!   about 0.9 GB). The shard map itself never shrinks: a cluster that stops reporting leaves an
//!   empty shard (about 150 bytes) behind until the process restarts. Both are accepted; nothing
//!   here removes a shard because a push could be holding it. A process-wide cap is a follow-up
//!   (TESTING.md `## VEZHA-21 integration`).
//!
//! # One evaluator only
//!
//! The windows are PER PROCESS. The stack runs ONE `alert-evaluator` service
//! (`stack/stack.yml`) and its NATS subscription (`vezha.telemetry.accepted`) has no queue group,
//! so that one process sees every sample of every series, which is what the windows need.
//! Consequences for anyone who scales it out:
//!
//! * a second evaluator that subscribes the same way also sees every sample and keeps complete
//!   windows of its own (before this change both shared the Redis keys, and each sample, seen
//!   twice, restarted the window as a "repeat": the pair never reported an average). Incidents
//!   are still opened once, by the advisory lock of `lock_cooldown`; the second process is
//!   duplicate work. The stack file has no `update_config`, so a normal service update uses
//!   Swarm's default (`stop-first`: the old task stops before the new one starts) and the two do
//!   not overlap; an overlap needs `order: start-first` or a second service (not checked on the
//!   live stack);
//! * replicas put in a NATS QUEUE GROUP would each see only a part of the samples of a series.
//!   Its sequence numbers would then have gaps, every gap restarts the window, and the window
//!   would almost never reach its warm-up: alerts would silently stop firing. A queue group is
//!   NOT supported with these windows; the series would have to be routed by
//!   `server_id` (a subject per server, or a consistent hash) first.
//!
//! A second evaluator is detected with a presence beat on NATS ([`PresenceTracker`]): each
//! process publishes a random instance id every [`PRESENCE_INTERVAL`] on [`PRESENCE_SUBJECT`] and
//! logs an error when it hears another id. The subject is unauthenticated (VEZHA-210): a forged
//! beat can only produce that log line. Anyone who puts NATS permissions per service (VEZHA-210)
//! must allow the evaluator to publish AND subscribe `vezha.alert-evaluator.presence`.
//!
//! # Known differences from the Redis window
//!
//! 1. The Redis sum was written as `{sum:.17}` and the ring as JSON, so a sum below about 0.1
//!    lost digits below the 17th decimal and a ring value could come back one ulp off. The memory
//!    window keeps the exact `f64`. For such small values the averages differ by at most about
//!    1e-17 in absolute terms (`a_sum_below_a_tenth_is_more_exact_than_the_redis_text_form` pins
//!    it); that bound is for SMALL values only. For LARGE values the difference is relative, not
//!    absolute: the old window read its ring back from JSON with `serde_json`'s default float
//!    parser, which is not correctly rounded (a stored value could come back one ulp off, and the
//!    running sum then drifts by ulps of the large value), and QA measured a relative difference
//!    up to 8.7e-14 over twelve decades of range (and the asserted bound is 1e-9). The memory
//!    window is the more exact one (it is bit identical to an independent model of the specified
//!    arithmetic); the difference is far below anything a threshold comparison can see. The
//!    differential tests use two kinds of value that both windows hold exactly: multiples of
//!    1/1024, and decimal values of one sign with a magnitude of at least 0.1 (17 decimals are
//!    then at least 17 significant digits, which round-trips an `f64`).
//! 2. A non-finite value (`NaN`, infinity) was written to the ring as JSON `null`, which could
//!    not be read back, so the NEXT sample restarted the window. The same is done here
//!    (`last_was_finite`).
//! 3. Samples have no timestamp in the telemetry; the ring stores values only. The time a series
//!    was last written (its idle clock) is the time the evaluator RECEIVED the sample, on a
//!    monotonic clock (injectable for tests).
//! 4. A series whose agent stalls for exactly the retention: Redis expires its key by the
//!    SERVER's clock at millisecond resolution, the memory window by the evaluator's; they agree
//!    to within the latency of the three Redis commands (not measured).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};
use tracing::{error, warn};
use uuid::Uuid;

/// The number of samples the evaluator averages (its `default_window`).
pub(crate) const DEFAULT_WINDOW_SAMPLES: usize = 10;

/// How long an idle series is kept: the `EXPIRE` of the Redis hash it replaces, in seconds.
pub(crate) const RETENTION_SECS: i64 = 600;

/// [`RETENTION_SECS`] in milliseconds. A series idle for MORE than this is gone (strict, as in
/// Redis).
pub(crate) const RETENTION_MS: i64 = RETENTION_SECS * 1000;

/// The hard memory cap of one cluster shard: the most series it holds.
pub(crate) const MAX_SERIES_PER_CLUSTER: usize = 20_000;

/// The share of the cluster cap ONE server may hold: `max_series / SERVER_QUOTA_DIVISOR`. A flood
/// from one agent (it can invent label sets of a referenced metric) fills its own quota and no
/// more, so it cannot take the whole cap and starve the new series of the other servers.
pub(crate) const SERVER_QUOTA_DIVISOR: usize = 4;

/// The most series one server may hold in a shard whose cap is `max_series` (at least one).
pub(crate) fn server_quota(max_series: usize) -> usize {
    (max_series / SERVER_QUOTA_DIVISOR).max(1)
}

/// The most samples one series may be asked to hold (a bound on a caller's `window_size`).
pub(crate) const MAX_WINDOW_SAMPLES: usize = 1024;

/// How often a push may sweep the idle series of its shard, in milliseconds.
pub(crate) const SWEEP_INTERVAL_MS: i64 = 30_000;

/// How often a push at the memory cap may sweep the idle series to make room, in milliseconds.
pub(crate) const CAP_SWEEP_INTERVAL_MS: i64 = 1_000;

/// How often the evaluator loop sweeps the idle series of every shard, in milliseconds.
pub(crate) const RUN_SWEEP_INTERVAL_MS: i64 = 60_000;

/// How often a shard may log that the memory cap refused series, in milliseconds.
const REFUSAL_LOG_INTERVAL_MS: i64 = 60_000;

/// Whether a series last written at `last_ms` is gone at `now_ms` (a clock that went backwards
/// never expires anything). Strict: idle exactly [`RETENTION_MS`] is still alive.
pub(crate) fn is_expired(last_ms: i64, now_ms: i64) -> bool {
    now_ms.saturating_sub(last_ms) > RETENTION_MS
}

/// Whether the sample `(session_id, seq)` is the direct successor of the one a window last stored
/// (`stored_session`, `stored_seq`), so the window may go on; `false` means it starts over, and
/// the warm-up then makes the metric indeterminate for that message (VEZHA-133: an indeterminate
/// evaluation fires and resolves nothing).
///
/// The protocol (`TelemetrySample.seq`): a counter per session that goes up by one for every
/// tick of the agent, so the successor of `n` is `n + 1` and nothing else. Anything else is a
/// hole or a restart of the counter, and an average over the samples before it would mix two
/// runs:
///
/// * another session id: the agent reconnected;
/// * a gap (a sample lost on the way), a repeat or a step back;
/// * `seq == 0` (VEZHA-115): the counter starting over. It used to be invisible while the STORED
///   sequence was 0 (`stored_seq > 0 &&` guarded the comparison), so a stream that kept sending 0,
///   or a window whose last sample was 0 followed by 5, was never reset. Now 0 is a restart marker
///   in every position: the sample that carries it begins a window, the next one (1) continues
///   it, and a second 0 begins it again. The mock agent numbers its samples from 0, so its stream
///   (0, 1, 2, ...) keeps its window; the real agent starts at 1;
/// * no stored sequence at all: there is no history to continue;
/// * `stored_seq == u64::MAX`: the counter is a `u64` and does not wrap here (it would take
///   hundreds of billions of years at one sample a second), so there is no successor and the
///   window restarts. This is also what keeps the comparison from overflowing (`stored_seq + 1`
///   panicked in a debug build and wrapped to 0 in a release one).
pub(crate) fn window_continues(
    stored_session: &str,
    stored_seq: Option<u64>,
    session_id: &str,
    seq: u64,
) -> bool {
    stored_session == session_id
        && seq != 0
        && stored_seq.and_then(|stored| stored.checked_add(1)) == Some(seq)
}

/// The ring of one series: the last values, their running sum and the sample that was stored
/// last (`session`, `seq`).
struct Series {
    /// The size the ring was built for; a different `window_size` starts the window over (as a
    /// stored Redis ring of another size was discarded).
    window_size: usize,
    /// The values, oldest first, at most `window_size`.
    ring: VecDeque<f64>,
    sum: f64,
    last_session: String,
    last_seq: u64,
    /// Whether the newest value is a finite number (see "Known differences", 2).
    last_was_finite: bool,
    /// When the series was last written, in ms on the window clock (the idle clock).
    last_ms: i64,
}

impl Series {
    fn fresh(window_size: usize) -> Self {
        Series {
            window_size,
            ring: VecDeque::with_capacity(window_size),
            sum: 0.0,
            last_session: String::new(),
            last_seq: 0,
            last_was_finite: true,
            last_ms: 0,
        }
    }

    /// Stores a sample and answers the windowed average, or `None` while the window is warming
    /// up. `self` is a series that is alive (an expired one is replaced by a fresh one first).
    fn push(&mut self, now_ms: i64, value: f64, session_id: &str, seq: u64) -> Option<f64> {
        let continues = !self.ring.is_empty()
            && self.last_was_finite
            && window_continues(&self.last_session, Some(self.last_seq), session_id, seq);
        if !continues {
            self.ring.clear();
            self.sum = 0.0;
        }
        // the window is full: the oldest sample leaves the sum before the new one joins it
        if self.ring.len() >= self.window_size
            && let Some(oldest) = self.ring.pop_front()
        {
            self.sum -= oldest;
        }
        self.ring.push_back(value);
        self.sum += value;
        if self.last_session != session_id {
            self.last_session.clear();
            self.last_session.push_str(session_id);
        }
        self.last_seq = seq;
        self.last_was_finite = value.is_finite();
        self.last_ms = now_ms;

        let count = self.ring.len();
        let warmup = self.window_size.min(3);
        if count < warmup {
            return None;
        }
        Some(self.sum / count as f64)
    }
}

/// `server_id -> metric_key -> labels_hash -> series`: three levels so that a lookup by
/// `&str` allocates nothing.
type SeriesMap = HashMap<Uuid, HashMap<String, HashMap<String, Series>>>;

/// Why a new series was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// The shard holds `max_series` series.
    ClusterCap,
    /// The server holds its quota of series ([`server_quota`]).
    ServerQuota,
}

/// Gives back `n` series of `server` to its quota.
fn release(per_server: &mut HashMap<Uuid, usize>, server: Uuid, n: usize) {
    if let Some(held) = per_server.get_mut(&server) {
        *held = held.saturating_sub(n);
        if *held == 0 {
            per_server.remove(&server);
        }
    }
}

/// The windows of ONE cluster.
struct Shard {
    series: SeriesMap,
    series_count: usize,
    /// How many series each server holds (the quota counter): raised when a series is added,
    /// lowered when one is removed or swept; a server that holds none has no entry.
    per_server: HashMap<Uuid, usize>,
    max_series: usize,
    max_per_server: usize,
    last_sweep_ms: i64,
    /// Every refused sample, whatever the reason.
    refused_total: u64,
    /// The refused samples whose server was at its quota (a part of `refused_total`).
    quota_refused_total: u64,
    last_cap_log_ms: Option<i64>,
    last_quota_log_ms: Option<i64>,
}

impl Shard {
    fn new(max_series: usize, max_per_server: usize, now_ms: i64) -> Self {
        let max_series = max_series.max(1);
        Shard {
            series: HashMap::new(),
            series_count: 0,
            per_server: HashMap::new(),
            max_series,
            max_per_server: max_per_server.max(1),
            last_sweep_ms: now_ms,
            refused_total: 0,
            quota_refused_total: 0,
            last_cap_log_ms: None,
            last_quota_log_ms: None,
        }
    }

    /// Drops the series idle for the retention; returns how many. The quota counters of the
    /// servers go down with them.
    fn sweep(&mut self, now_ms: i64) -> usize {
        let Shard {
            series, per_server, ..
        } = self;
        let mut dropped = 0;
        series.retain(|server, by_metric| {
            let mut gone = 0;
            by_metric.retain(|_, by_dim| {
                let before = by_dim.len();
                by_dim.retain(|_, s| !is_expired(s.last_ms, now_ms));
                gone += before - by_dim.len();
                !by_dim.is_empty()
            });
            release(per_server, *server, gone);
            dropped += gone;
            !by_metric.is_empty()
        });
        self.series_count -= dropped;
        self.last_sweep_ms = now_ms;
        dropped
    }

    /// Why a new series of `server_id` cannot be added now, or `None` when it can. The cap of the
    /// cluster comes first: it is the larger bound and the one that needs the operator.
    fn refusal_for(&self, server_id: Uuid) -> Option<Refusal> {
        if self.series_count >= self.max_series {
            Some(Refusal::ClusterCap)
        } else if self.per_server.get(&server_id).copied().unwrap_or(0) >= self.max_per_server {
            Some(Refusal::ServerQuota)
        } else {
            None
        }
    }

    /// Whether a NEW series of `server_id` may be added now. Below the cap of the cluster and the
    /// quota of the server: yes. Otherwise the idle series are reclaimed first (a sweep, at most
    /// once per [`CAP_SWEEP_INTERVAL_MS`]); when that frees no room the series is REFUSED: counted,
    /// and logged at most once a minute per reason. An established series is never evicted.
    fn admit(&mut self, now_ms: i64, cluster_id: Uuid, server_id: Uuid) -> bool {
        let Some(mut refusal) = self.refusal_for(server_id) else {
            return true;
        };
        if now_ms.saturating_sub(self.last_sweep_ms) >= CAP_SWEEP_INTERVAL_MS {
            self.sweep(now_ms);
            match self.refusal_for(server_id) {
                None => return true,
                Some(still) => refusal = still,
            }
        }
        self.refused_total += 1;
        let log_due = |last: Option<i64>| {
            last.is_none_or(|at| now_ms.saturating_sub(at) >= REFUSAL_LOG_INTERVAL_MS)
        };
        match refusal {
            Refusal::ClusterCap => {
                if log_due(self.last_cap_log_ms) {
                    self.last_cap_log_ms = Some(now_ms);
                    warn!(
                        %cluster_id,
                        %server_id,
                        refused_total = self.refused_total,
                        max_series = self.max_series,
                        "alert window: the series cap of the cluster is reached, new series are refused (the established ones are kept; a refused series is not windowed, so the rules on it evaluate nothing until idle series expire; server_id is the server whose series was refused first in this minute)"
                    );
                }
            }
            Refusal::ServerQuota => {
                self.quota_refused_total += 1;
                if log_due(self.last_quota_log_ms) {
                    self.last_quota_log_ms = Some(now_ms);
                    warn!(
                        %cluster_id,
                        %server_id,
                        refused_total = self.refused_total,
                        quota_refused_total = self.quota_refused_total,
                        max_series_per_server = self.max_per_server,
                        "alert window: a server holds its series quota, its new series are refused (its established ones are kept, other servers are not affected; one agent is sending more distinct label sets of the metrics some rule names than its quota)"
                    );
                }
            }
        }
        false
    }

    fn push(
        &mut self,
        cluster_id: Uuid,
        now_ms: i64,
        key: &SeriesRef<'_>,
        sample: &Sample<'_>,
        window_size: usize,
    ) -> Option<f64> {
        if now_ms.saturating_sub(self.last_sweep_ms) >= SWEEP_INTERVAL_MS {
            self.sweep(now_ms);
        }
        // is there a live series?
        let alive = self
            .series
            .get(&key.server_id)
            .and_then(|m| m.get(key.metric_key))
            .and_then(|d| d.get(key.dim_hash))
            .is_some_and(|s| !is_expired(s.last_ms, now_ms));
        if !alive {
            // an expired one is dropped (the Redis key had vanished), a missing one is new
            self.remove(key);
            if !self.admit(now_ms, cluster_id, key.server_id) {
                return None;
            }
            self.series
                .entry(key.server_id)
                .or_default()
                .entry(key.metric_key.to_owned())
                .or_default()
                .insert(key.dim_hash.to_owned(), Series::fresh(window_size));
            self.series_count += 1;
            *self.per_server.entry(key.server_id).or_insert(0) += 1;
        }
        let series = self
            .series
            .get_mut(&key.server_id)
            .and_then(|m| m.get_mut(key.metric_key))
            .and_then(|d| d.get_mut(key.dim_hash))
            .expect("the series was just ensured");
        if series.window_size != window_size {
            *series = Series::fresh(window_size);
        }
        series.push(now_ms, sample.value, sample.session_id, sample.seq)
    }

    fn remove(&mut self, key: &SeriesRef<'_>) {
        if let Some(by_metric) = self.series.get_mut(&key.server_id) {
            if let Some(by_dim) = by_metric.get_mut(key.metric_key) {
                if by_dim.remove(key.dim_hash).is_some() {
                    self.series_count -= 1;
                    release(&mut self.per_server, key.server_id, 1);
                }
                if by_dim.is_empty() {
                    by_metric.remove(key.metric_key);
                }
            }
            if by_metric.is_empty() {
                self.series.remove(&key.server_id);
            }
        }
    }
}

/// One sample of a series: the value and the `(session, seq)` it carries.
pub(crate) struct Sample<'a> {
    pub(crate) value: f64,
    pub(crate) session_id: &'a str,
    pub(crate) seq: u64,
}

/// Which series a sample belongs to.
pub(crate) struct SeriesRef<'a> {
    pub(crate) server_id: Uuid,
    pub(crate) metric_key: &'a str,
    pub(crate) dim_hash: &'a str,
}

/// The time source of the windows: milliseconds on a monotonic clock. Injected by the tests.
pub(crate) type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

fn monotonic_clock() -> Clock {
    let start = Instant::now();
    Arc::new(move || i64::try_from(start.elapsed().as_millis()).unwrap_or(i64::MAX))
}

/// What the windows hold, for tests.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WindowStats {
    pub(crate) clusters: usize,
    pub(crate) series: usize,
    pub(crate) samples: usize,
    pub(crate) refused: u64,
}

/// The windows of every cluster: one shard (and one lock) per cluster, so a burst in one cluster
/// never waits for another.
pub(crate) struct ClusterWindows {
    shards: RwLock<HashMap<Uuid, Arc<Mutex<Shard>>>>,
    clock: Clock,
    max_series: usize,
    max_per_server: usize,
}

impl Default for ClusterWindows {
    fn default() -> Self {
        Self::new()
    }
}

impl ClusterWindows {
    pub(crate) fn new() -> Self {
        Self::with_clock_cap_and_quota(
            monotonic_clock(),
            MAX_SERIES_PER_CLUSTER,
            server_quota(MAX_SERIES_PER_CLUSTER),
        )
    }

    /// The cap of a cluster is `max_series`; the quota of a server is [`server_quota`] of it.
    #[cfg(test)]
    pub(crate) fn with_clock_and_cap(clock: Clock, max_series: usize) -> Self {
        Self::with_clock_cap_and_quota(clock, max_series, server_quota(max_series))
    }

    /// As [`Self::with_clock_and_cap`] with an explicit per-server quota (tests that need the cap
    /// and the quota to bind apart from each other).
    pub(crate) fn with_clock_cap_and_quota(
        clock: Clock,
        max_series: usize,
        max_per_server: usize,
    ) -> Self {
        ClusterWindows {
            shards: RwLock::new(HashMap::new()),
            clock,
            max_series,
            max_per_server,
        }
    }

    fn shard(&self, cluster_id: Uuid) -> Arc<Mutex<Shard>> {
        if let Some(shard) = self
            .shards
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&cluster_id)
        {
            return shard.clone();
        }
        let now = (self.clock)();
        self.shards
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(cluster_id)
            .or_insert_with(|| {
                Arc::new(Mutex::new(Shard::new(
                    self.max_series,
                    self.max_per_server,
                    now,
                )))
            })
            .clone()
    }

    /// Stores one sample of a series and answers its windowed average (`None` while warming up,
    /// and `None` for a NEW series the cluster's memory cap refuses).
    pub(crate) fn push(
        &self,
        cluster_id: Uuid,
        key: &SeriesRef<'_>,
        sample: &Sample<'_>,
        window_size: usize,
    ) -> Option<f64> {
        let window_size = window_size.clamp(1, MAX_WINDOW_SAMPLES);
        let now = (self.clock)();
        let shard = self.shard(cluster_id);
        let mut shard = shard.lock().unwrap_or_else(PoisonError::into_inner);
        shard.push(cluster_id, now, key, sample, window_size)
    }

    /// Drops the series that are idle for the retention, in every cluster; returns how many.
    pub(crate) fn sweep(&self) -> usize {
        let now = (self.clock)();
        let shards: Vec<_> = self
            .shards
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        shards
            .iter()
            .map(|s| s.lock().unwrap_or_else(PoisonError::into_inner).sweep(now))
            .sum()
    }

    #[cfg(test)]
    pub(crate) fn stats(&self) -> WindowStats {
        let shards = self.shards.read().unwrap_or_else(PoisonError::into_inner);
        let mut stats = WindowStats {
            clusters: shards.len(),
            series: 0,
            samples: 0,
            refused: 0,
        };
        for shard in shards.values() {
            let shard = shard.lock().unwrap_or_else(PoisonError::into_inner);
            stats.series += shard.series_count;
            stats.refused += shard.refused_total;
            for by_metric in shard.series.values() {
                for by_dim in by_metric.values() {
                    stats.samples += by_dim.values().map(|s| s.ring.len()).sum::<usize>();
                }
            }
        }
        stats
    }

    /// The series of one cluster as `(count, refused)`.
    #[cfg(test)]
    pub(crate) fn cluster_stats(&self, cluster_id: Uuid) -> (usize, u64) {
        let shard = self.shard(cluster_id);
        let shard = shard.lock().unwrap_or_else(PoisonError::into_inner);
        (shard.series_count, shard.refused_total)
    }

    /// How many series of one server a cluster holds.
    #[cfg(test)]
    pub(crate) fn series_of_server(&self, cluster_id: Uuid, server_id: Uuid) -> usize {
        let shard = self.shard(cluster_id);
        let shard = shard.lock().unwrap_or_else(PoisonError::into_inner);
        shard
            .series
            .get(&server_id)
            .map_or(0, |m| m.values().map(HashMap::len).sum())
    }

    /// The refused samples of one cluster whose server was at its quota (a part of `refused`).
    #[cfg(test)]
    pub(crate) fn quota_refused(&self, cluster_id: Uuid) -> u64 {
        let shard = self.shard(cluster_id);
        let shard = shard.lock().unwrap_or_else(PoisonError::into_inner);
        shard.quota_refused_total
    }

    /// Checks that every counter of every shard agrees with the maps: the series count, and the
    /// quota counter of each server against the series it really holds (and no counter of a
    /// server that holds none). Panics when they do not.
    #[cfg(test)]
    pub(crate) fn assert_consistent(&self) {
        let shards = self.shards.read().unwrap_or_else(PoisonError::into_inner);
        for (cluster, shard) in shards.iter() {
            let shard = shard.lock().unwrap_or_else(PoisonError::into_inner);
            let mut total = 0;
            for (server, by_metric) in &shard.series {
                let held: usize = by_metric.values().map(HashMap::len).sum();
                assert!(
                    held > 0,
                    "cluster {cluster}: an empty server entry {server}"
                );
                assert_eq!(
                    shard.per_server.get(server).copied(),
                    Some(held),
                    "cluster {cluster}: the quota counter of server {server}"
                );
                assert!(
                    held <= shard.max_per_server,
                    "cluster {cluster}: server {server} holds {held}, over its quota"
                );
                total += held;
            }
            assert_eq!(
                shard.per_server.len(),
                shard.series.len(),
                "cluster {cluster}: a quota counter for a server that holds nothing"
            );
            assert_eq!(shard.series_count, total, "cluster {cluster}: series_count");
            assert!(total <= shard.max_series, "cluster {cluster}: over the cap");
        }
    }

    /// The values a series holds, oldest first; empty when it has none.
    #[cfg(test)]
    pub(crate) fn samples_of(&self, cluster_id: Uuid, key: &SeriesRef<'_>) -> Vec<f64> {
        let shard = self.shard(cluster_id);
        let shard = shard.lock().unwrap_or_else(PoisonError::into_inner);
        shard
            .series
            .get(&key.server_id)
            .and_then(|m| m.get(key.metric_key))
            .and_then(|d| d.get(key.dim_hash))
            .map(|s| s.ring.iter().copied().collect())
            .unwrap_or_default()
    }
}

/// Sweeps the idle series of every shard from the evaluator loop, at most once per
/// [`RUN_SWEEP_INTERVAL_MS`]: a server that went silent gets no push of its own to sweep its
/// series, so the loop does it when ANY message arrives. The decision is pure ([`Self::due`]) so
/// that a test can pin it without a clock or a NATS connection.
pub(crate) struct IdleSweeper {
    started: Instant,
    last_ms: i64,
}

impl IdleSweeper {
    pub(crate) fn new() -> Self {
        IdleSweeper {
            started: Instant::now(),
            last_ms: 0,
        }
    }

    /// Whether a sweep is due `now_ms`, the last one having run at `last_ms`.
    pub(crate) fn due(last_ms: i64, now_ms: i64) -> bool {
        now_ms.saturating_sub(last_ms) >= RUN_SWEEP_INTERVAL_MS
    }

    /// Sweeps `windows` when [`Self::due`] at `now_ms`; returns how many series went.
    pub(crate) fn tick_at(&mut self, now_ms: i64, windows: &ClusterWindows) -> Option<usize> {
        if !Self::due(self.last_ms, now_ms) {
            return None;
        }
        self.last_ms = now_ms;
        Some(windows.sweep())
    }

    /// [`Self::tick_at`] on the real clock: called for every message of the evaluator loop.
    pub(crate) fn tick(&mut self, windows: &ClusterWindows) -> Option<usize> {
        let now_ms = i64::try_from(self.started.elapsed().as_millis()).unwrap_or(i64::MAX);
        self.tick_at(now_ms, windows)
    }
}

// ---------------------------------------------------------------------------
// One evaluator only: presence beat
// ---------------------------------------------------------------------------

/// The NATS subject the evaluators announce themselves on.
pub(crate) const PRESENCE_SUBJECT: &str = "vezha.alert-evaluator.presence";

/// How often an evaluator announces itself.
pub(crate) const PRESENCE_INTERVAL: Duration = Duration::from_secs(10);

/// How long a peer counts as alive after its last beat, in milliseconds (three beats).
const PEER_ALIVE_MS: i64 = 30_000;

/// How often the "another evaluator" error is repeated while the peer keeps beating, in ms.
const PEER_LOG_INTERVAL_MS: i64 = 60_000;

/// Aborts its task when dropped, so a background task ends with the evaluator (the presence beat
/// here, the rule-change watcher of `alert_eval`). It lives in this module, which `alert_eval`
/// imports, so that the dependency between the two goes one way only.
pub(crate) struct AbortOnDrop(pub(crate) tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Tracks the beats of other evaluators (pure: the caller supplies the time).
pub(crate) struct PresenceTracker {
    own: Uuid,
    peers: HashMap<Uuid, i64>,
    last_logged_ms: Option<i64>,
}

impl PresenceTracker {
    pub(crate) fn new(own: Uuid) -> Self {
        PresenceTracker {
            own,
            peers: HashMap::new(),
            last_logged_ms: None,
        }
    }

    /// A beat of `instance` was heard at `now_ms`. Returns the number of OTHER live evaluators
    /// when the caller should log the error now (the first sighting, then once a minute),
    /// otherwise `None`. A beat of our own id (the subject echoes it back) counts for nothing.
    pub(crate) fn heard(&mut self, instance: Uuid, now_ms: i64) -> Option<usize> {
        if instance == self.own {
            return None;
        }
        self.peers.insert(instance, now_ms);
        // a bound on what a forged stream of ids can make us hold
        self.peers
            .retain(|_, at| now_ms.saturating_sub(*at) < PEER_ALIVE_MS);
        if self.peers.len() > 64
            && let Some(oldest) = self
                .peers
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(k, _)| *k)
        {
            self.peers.remove(&oldest);
        }
        let due = self
            .last_logged_ms
            .is_none_or(|at| now_ms.saturating_sub(at) >= PEER_LOG_INTERVAL_MS);
        if due {
            self.last_logged_ms = Some(now_ms);
            Some(self.peers.len())
        } else {
            None
        }
    }
}

/// The text of the beat of `instance`.
pub(crate) fn presence_beat(instance: Uuid) -> Vec<u8> {
    format!("{{\"instance\":\"{instance}\"}}").into_bytes()
}

/// The instance id inside a beat, if the payload is one.
pub(crate) fn parse_presence_beat(payload: &[u8]) -> Option<Uuid> {
    let value: serde_json::Value = serde_json::from_slice(payload).ok()?;
    value.get("instance")?.as_str()?.parse().ok()
}

/// Announces this evaluator on NATS and listens for others: logs an error when another one is
/// alive. Runs until the returned handle is dropped (it aborts the task, as the rule-change
/// watcher's does: the beat ends with the evaluator). Best effort: a NATS error only skips a beat.
pub(crate) fn spawn_presence_watch(nats: async_nats::Client) -> AbortOnDrop {
    use futures_util::StreamExt;
    let own = Uuid::new_v4();
    AbortOnDrop(tokio::spawn(async move {
        let started = Instant::now();
        let mut tracker = PresenceTracker::new(own);
        let mut sub = nats.subscribe(PRESENCE_SUBJECT).await.ok();
        let mut beat = tokio::time::interval(PRESENCE_INTERVAL);
        loop {
            tokio::select! {
                _ = beat.tick() => {
                    let _ = nats.publish(PRESENCE_SUBJECT, presence_beat(own).into()).await;
                }
                msg = async {
                    match sub.as_mut() {
                        Some(s) => s.next().await,
                        None => std::future::pending().await,
                    }
                } => {
                    let Some(msg) = msg else {
                        sub = None;
                        continue;
                    };
                    let Some(instance) = parse_presence_beat(&msg.payload) else { continue };
                    let now_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
                    if let Some(others) = tracker.heard(instance, now_ms) {
                        error!(
                            others,
                            "alert_eval: another alert-evaluator is running; the sliding windows are per process, so this is only correct while every evaluator receives every sample (no NATS queue group); with a queue group alerts would silently stop firing. Run ONE alert-evaluator"
                        );
                    }
                }
            }
        }
    }))
}

#[cfg(test)]
pub(crate) mod harness;
#[cfg(test)]
pub(crate) mod legacy;
#[cfg(test)]
mod tests;
