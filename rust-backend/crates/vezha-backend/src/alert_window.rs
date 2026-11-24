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
//! * a series that has not been written for the retention time is gone, as the Redis key was
//!   (its `EXPIRE` of 600 s).
//!
//! Cooldown (BR-005) and auto-resolution (BR-006) never read the window: they read the database
//! (`incidents`) and the CURRENT message's average, so they are decided by the same code on the
//! same averages. `alert_window/tests.rs` replays many generated sample sequences through the
//! old Redis logic (kept verbatim in `legacy`, test-only, run on the Redis stub) and through this
//! structure and compares every answer, and then the fire / resolve decisions made from them.
//!
//! # Horizon, retention, memory
//!
//! The ticket sized the buffer `2 x max(cooldown)` of the cluster, capped at one hour: that is
//! the HORIZON, [`horizon_secs`]. The window the evaluator averages is by count, so the horizon
//! cannot trim samples (that would change the averages); it decides how long an idle series is
//! kept: `retention = max(horizon, 600 s)`. The floor is the old Redis `EXPIRE`, so a cluster whose
//! cooldowns are 300 s or less (horizon 600 s or less) keeps a series for exactly as long as before;
//! only a cluster with a longer cooldown keeps an idle series longer (see "Known differences").
//!
//! * a series idle for the retention is dropped at its next sample (the same as the key expiring)
//!   and by a sweep of the shard, at most once per [`SWEEP_INTERVAL_MS`], triggered by a push;
//! * [`ClusterWindows::set_horizon`] is called on every evaluation with the horizon of the rules
//!   just loaded (rules are cached for 30 s, so this is the rule reload): a LONGER horizon
//!   sweeps with the old retention first (so a series that had already expired cannot come back
//!   to life) and then applies the new one; a SHORTER horizon is not applied eagerly, idle
//!   series age out under the new retention at their next sample or sweep;
//! * the hard memory cap is `max_series` per cluster ([`MAX_SERIES_PER_CLUSTER`], 20 000). A
//!   series holds at most `window_size` samples of 16 bytes, so the cap bounds the shard. At the
//!   cap a new series evicts the least recently written ones (a batch of 1 %), which merely
//!   restarts their windows (a warm-up, indeterminate, never a false alert), counts them in
//!   [`ClusterWindows::trimmed_series`] and logs a warning (at most one per minute per shard).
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
//!   duplicate work;
//! * replicas put in a NATS QUEUE GROUP would each see only a part of the samples of a series.
//!   Its sequence numbers would then have gaps, every gap restarts the window, and the window
//!   would almost never reach its warm-up: alerts would silently stop firing. A queue group is
//!   NOT supported with these windows; the series would have to be routed by
//!   `server_id` (a subject per server, or a consistent hash) first.
//!
//! A second evaluator is detected with a presence beat on NATS ([`PresenceTracker`]): each
//! process publishes a random instance id every [`PRESENCE_INTERVAL`] on [`PRESENCE_SUBJECT`] and
//! logs an error when it hears another id. The subject is unauthenticated (VEZHA-210): a forged
//! beat can only produce that log line.
//!
//! # Known differences from the Redis window
//!
//! 1. The Redis sum was written as `{sum:.17}` and the ring as JSON, so a sum below about 0.1
//!    lost digits below the 17th decimal and a ring value could come back one ulp off. The memory
//!    window keeps the exact `f64`. The averages differ by at most about 1e-17 for such small
//!    values; `a_sum_below_a_tenth_is_more_exact_than_the_redis_text_form` pins it.
//! 2. A non-finite value (`NaN`, infinity) was written to the ring as JSON `null`, which could
//!    not be read back, so the NEXT sample restarted the window. The same is done here
//!    (`last_was_finite`).
//! 3. A cluster whose largest cooldown exceeds 300 s keeps an idle series for `2 x` that cooldown
//!    (up to an hour) instead of 600 s. It matters only to a series whose agent stalls for
//!    between 600 s and the horizon and then resumes with the next sequence number of the same
//!    session; before, that window restarted, now it continues.
//! 4. Samples have no timestamp in the telemetry, so the ring stores the time the evaluator
//!    RECEIVED each one (a monotonic clock, injectable for tests).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};
use tracing::{error, warn};
use uuid::Uuid;

/// The number of samples the evaluator averages (its `default_window`).
pub(crate) const DEFAULT_WINDOW_SAMPLES: usize = 10;

/// The shortest time an idle series is kept: the `EXPIRE` of the Redis hash it replaces.
pub(crate) const RETENTION_FLOOR_SECS: i64 = 600;

/// The longest horizon, whatever the cooldowns say (one hour).
pub(crate) const HORIZON_CAP_SECS: i64 = 3600;

/// The hard memory cap of one cluster shard: the most series it holds.
pub(crate) const MAX_SERIES_PER_CLUSTER: usize = 20_000;

/// The most samples one series may be asked to hold (a bound on a caller's `window_size`).
pub(crate) const MAX_WINDOW_SAMPLES: usize = 1024;

/// How often a push may sweep the idle series of its shard, in milliseconds.
pub(crate) const SWEEP_INTERVAL_MS: i64 = 30_000;

/// How often the evaluator loop sweeps the idle series of every shard (windows of servers that
/// went silent get no push of their own to sweep them).
pub(crate) const RUN_SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// How often a shard may log that the memory cap trimmed series, in milliseconds.
const TRIM_LOG_INTERVAL_MS: i64 = 60_000;

/// The horizon of a cluster, in seconds: `2 x` the largest cooldown of its rules (each at least
/// the 60 s the evaluator enforces, `effective_cooldown_secs`), at most [`HORIZON_CAP_SECS`].
/// `cooldowns` empty: the horizon of the shortest cooldown.
pub(crate) fn horizon_secs(effective_cooldowns: impl IntoIterator<Item = i32>) -> i64 {
    let largest = effective_cooldowns.into_iter().max().unwrap_or(0);
    // the evaluator's shortest cooldown, so that no rules means the shortest horizon
    let largest = i64::from(largest).max(i64::from(crate::alert_eval::MIN_COOLDOWN_SECS));
    (largest * 2).min(HORIZON_CAP_SECS)
}

/// How long an idle series is kept for a horizon, in milliseconds.
pub(crate) fn retention_ms(horizon_secs: i64) -> i64 {
    horizon_secs.max(RETENTION_FLOOR_SECS).saturating_mul(1000)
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

/// The ring of one series: the last samples, their running sum and the sample that was stored
/// last (`session`, `seq`).
struct Series {
    /// The size the ring was built for; a different `window_size` starts the window over (as a
    /// stored Redis ring of another size was discarded).
    window_size: usize,
    /// `(received at in ms on the window clock, value)`, oldest first, at most `window_size`.
    ring: VecDeque<(i64, f64)>,
    sum: f64,
    last_session: String,
    last_seq: u64,
    /// Whether the newest value is a finite number (see "Known differences", 2).
    last_was_finite: bool,
    /// When the series was last written, in ms on the window clock.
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
        if self.ring.len() >= self.window_size {
            if let Some((_, oldest)) = self.ring.pop_front() {
                self.sum -= oldest;
            }
        }
        self.ring.push_back((now_ms, value));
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

/// The windows of ONE cluster.
struct Shard {
    series: SeriesMap,
    series_count: usize,
    max_series: usize,
    retention_ms: i64,
    last_sweep_ms: i64,
    trimmed_total: u64,
    last_trim_log_ms: Option<i64>,
}

impl Shard {
    fn new(max_series: usize, retention_ms: i64, now_ms: i64) -> Self {
        Shard {
            series: HashMap::new(),
            series_count: 0,
            max_series: max_series.max(1),
            retention_ms,
            last_sweep_ms: now_ms,
            trimmed_total: 0,
            last_trim_log_ms: None,
        }
    }

    /// Whether a series last written at `last_ms` is gone at `now_ms` (a clock that went
    /// backwards never expires anything).
    fn is_expired(&self, last_ms: i64, now_ms: i64) -> bool {
        now_ms.saturating_sub(last_ms) >= self.retention_ms
    }

    /// Drops the series idle for the retention; returns how many.
    fn sweep(&mut self, now_ms: i64) -> usize {
        let retention = self.retention_ms;
        let mut dropped = 0;
        self.series.retain(|_, by_metric| {
            by_metric.retain(|_, by_dim| {
                let before = by_dim.len();
                by_dim.retain(|_, s| now_ms.saturating_sub(s.last_ms) < retention);
                dropped += before - by_dim.len();
                !by_dim.is_empty()
            });
            !by_metric.is_empty()
        });
        self.series_count -= dropped;
        self.last_sweep_ms = now_ms;
        dropped
    }

    /// Makes room for one new series at the memory cap: the idle ones go first, then the least
    /// recently written ones, a batch of 1 % of the cap so the scan is not repeated for every
    /// new series. Counts and logs what it trims.
    fn make_room(&mut self, now_ms: i64, cluster_id: Uuid) {
        if self.series_count < self.max_series {
            return;
        }
        self.sweep(now_ms);
        if self.series_count < self.max_series {
            return;
        }
        let batch = (self.max_series / 100).max(1);
        // the oldest `batch` series by write time (ties: the key, so the choice is repeatable)
        let mut all: Vec<(i64, Uuid, &str, &str)> = Vec::with_capacity(self.series_count);
        for (server, by_metric) in &self.series {
            for (metric, by_dim) in by_metric {
                for (dim, s) in by_dim {
                    all.push((s.last_ms, *server, metric.as_str(), dim.as_str()));
                }
            }
        }
        let k = batch.min(all.len());
        all.select_nth_unstable(k - 1);
        let victims: Vec<(Uuid, String, String)> = all[..k]
            .iter()
            .map(|(_, srv, m, d)| (*srv, (*m).to_owned(), (*d).to_owned()))
            .collect();
        for (srv, metric, dim) in victims {
            if let Some(by_metric) = self.series.get_mut(&srv) {
                if let Some(by_dim) = by_metric.get_mut(&metric) {
                    if by_dim.remove(&dim).is_some() {
                        self.series_count -= 1;
                    }
                    if by_dim.is_empty() {
                        by_metric.remove(&metric);
                    }
                }
                if by_metric.is_empty() {
                    self.series.remove(&srv);
                }
            }
        }
        self.trimmed_total += k as u64;
        let due = self
            .last_trim_log_ms
            .is_none_or(|at| now_ms.saturating_sub(at) >= TRIM_LOG_INTERVAL_MS);
        if due {
            self.last_trim_log_ms = Some(now_ms);
            warn!(
                %cluster_id,
                trimmed = k,
                trimmed_total = self.trimmed_total,
                max_series = self.max_series,
                "alert window: the memory cap of the cluster was reached, the least recently written series were dropped (their windows restart with a warm-up)"
            );
        }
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
            .is_some_and(|s| !self.is_expired(s.last_ms, now_ms));
        if !alive {
            // an expired one is dropped (the Redis key had vanished), a missing one is new
            self.remove(key);
            self.make_room(now_ms, cluster_id);
            self.series
                .entry(key.server_id)
                .or_default()
                .entry(key.metric_key.to_owned())
                .or_default()
                .insert(key.dim_hash.to_owned(), Series::fresh(window_size));
            self.series_count += 1;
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
    pub(crate) trimmed_series: u64,
}

/// The windows of every cluster: one shard (and one lock) per cluster, so a burst in one cluster
/// never waits for another.
pub(crate) struct ClusterWindows {
    shards: RwLock<HashMap<Uuid, Arc<Mutex<Shard>>>>,
    clock: Clock,
    max_series: usize,
}

impl Default for ClusterWindows {
    fn default() -> Self {
        Self::new()
    }
}

impl ClusterWindows {
    pub(crate) fn new() -> Self {
        Self::with_clock_and_cap(monotonic_clock(), MAX_SERIES_PER_CLUSTER)
    }

    pub(crate) fn with_clock_and_cap(clock: Clock, max_series: usize) -> Self {
        ClusterWindows {
            shards: RwLock::new(HashMap::new()),
            clock,
            max_series,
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
                    retention_ms(horizon_secs([])),
                    now,
                )))
            })
            .clone()
    }

    /// Applies the horizon of the cluster's rules (called with every evaluation; a no-op while
    /// it does not change). Longer: the idle series are swept with the OLD retention first, so
    /// none that had expired comes back. Shorter: nothing is dropped now, the series age out.
    pub(crate) fn set_horizon(&self, cluster_id: Uuid, horizon_secs: i64) {
        let shard = self.shard(cluster_id);
        let mut shard = shard.lock().unwrap_or_else(PoisonError::into_inner);
        let new = retention_ms(horizon_secs);
        if new == shard.retention_ms {
            return;
        }
        if new > shard.retention_ms {
            let now = (self.clock)();
            shard.sweep(now);
        }
        shard.retention_ms = new;
    }

    /// Stores one sample of a series and answers its windowed average (`None` while warming up).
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

    /// The retention of a cluster in milliseconds (its shard is created if need be).
    #[cfg(test)]
    pub(crate) fn retention_ms_of(&self, cluster_id: Uuid) -> i64 {
        let shard = self.shard(cluster_id);
        let shard = shard.lock().unwrap_or_else(PoisonError::into_inner);
        shard.retention_ms
    }

    #[cfg(test)]
    pub(crate) fn stats(&self) -> WindowStats {
        let shards = self.shards.read().unwrap_or_else(PoisonError::into_inner);
        let mut stats = WindowStats {
            clusters: shards.len(),
            series: 0,
            samples: 0,
            trimmed_series: 0,
        };
        for shard in shards.values() {
            let shard = shard.lock().unwrap_or_else(PoisonError::into_inner);
            stats.series += shard.series_count;
            stats.trimmed_series += shard.trimmed_total;
            for by_metric in shard.series.values() {
                for by_dim in by_metric.values() {
                    stats.samples += by_dim.values().map(|s| s.ring.len()).sum::<usize>();
                }
            }
        }
        stats
    }

    /// The series of one cluster as `(count, trimmed)`.
    #[cfg(test)]
    pub(crate) fn cluster_stats(&self, cluster_id: Uuid) -> (usize, u64) {
        let shard = self.shard(cluster_id);
        let shard = shard.lock().unwrap_or_else(PoisonError::into_inner);
        (shard.series_count, shard.trimmed_total)
    }

    /// The samples `(received at ms, value)` a series holds, oldest first; empty when it has none.
    #[cfg(test)]
    pub(crate) fn samples_of(&self, cluster_id: Uuid, key: &SeriesRef<'_>) -> Vec<(i64, f64)> {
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
        if self.peers.len() > 64 {
            if let Some(oldest) = self
                .peers
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(k, _)| *k)
            {
                self.peers.remove(&oldest);
            }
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
/// alive. Runs until the returned task is aborted. Best effort: a NATS error only skips a beat.
pub(crate) fn spawn_presence_watch(nats: async_nats::Client) -> tokio::task::JoinHandle<()> {
    use futures_util::StreamExt;
    let own = Uuid::new_v4();
    tokio::spawn(async move {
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
    })
}

#[cfg(test)]
pub(crate) mod harness;
#[cfg(test)]
pub(crate) mod legacy;
#[cfg(test)]
mod tests;
