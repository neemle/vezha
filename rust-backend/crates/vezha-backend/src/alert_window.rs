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

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};
use tracing::{error, warn};
use uuid::Uuid;
// the pure part of the window (the constants, the ring of a series, the shard with its cap, quota and sweeps and the two
// rate limits of its log lines, the presence tracker) lives in the domain crate (VEZHA-34 D3a2 step A, D3b-W step B); the
// cluster map with its locks, the clock, the sweeper, the log lines and the NATS watch stay here
use vezha_domain::alerting_window::{
    MAX_SERIES_PER_CLUSTER, MAX_WINDOW_SAMPLES, PresenceTracker, RefusalLog, Sample, Shard,
    SeriesRef, idle_sweep_due, parse_presence_beat, presence_beat, server_quota,
};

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

/// Logs a refusal line the shard decided is due: the two `warn!` lines the shard itself logged before VEZHA-34 D3b-W (same
/// level, same target `vezha_backend::alert_window`, same text, the same fields in the same order; the characterization of
/// `alert_window/tests/d34b.rs` pins them whole). The text and the level are the runner's; which line, when, and the counters
/// in it are the shard's decision.
fn log_refusal(cluster_id: Uuid, line: &RefusalLog) {
    match *line {
        RefusalLog::ClusterCap {
            server_id,
            refused_total,
            max_series,
        } => {
            warn!(
                %cluster_id,
                %server_id,
                refused_total,
                max_series,
                "alert window: the series cap of the cluster is reached, new series are refused (the established ones are kept; a refused series is not windowed, so the rules on it evaluate nothing until idle series expire; server_id is the server whose series was refused first in this minute)"
            );
        }
        RefusalLog::ServerQuota {
            server_id,
            refused_total,
            quota_refused_total,
            max_series_per_server,
        } => {
            warn!(
                %cluster_id,
                %server_id,
                refused_total,
                quota_refused_total,
                max_series_per_server,
                "alert window: a server holds its series quota, its new series are refused (its established ones are kept, other servers are not affected; one agent is sending more distinct label sets of the metrics some rule names than its quota)"
            );
        }
    }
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
        let pushed = shard
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(now, key, sample, window_size);
        // the shard decides when a refusal is to be logged (its rate limit is its state) and hands the line back; the line is
        // logged here, after the lock of the shard is released, with the id of the cluster (the shard is one cluster's windows
        // and does not carry it: removed from `Shard::push` and `admit` in the commit after the move)
        if let Some(line) = &pushed.log {
            log_refusal(cluster_id, line);
        }
        pushed.average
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
            stats.series += shard.series_count();
            stats.refused += shard.refused_total();
            stats.samples += shard.sample_count();
        }
        stats
    }

    /// The series of one cluster as `(count, refused)`.
    #[cfg(test)]
    pub(crate) fn cluster_stats(&self, cluster_id: Uuid) -> (usize, u64) {
        let shard = self.shard(cluster_id);
        let shard = shard.lock().unwrap_or_else(PoisonError::into_inner);
        (shard.series_count(), shard.refused_total())
    }

    /// How many series of one server a cluster holds.
    #[cfg(test)]
    pub(crate) fn series_of_server(&self, cluster_id: Uuid, server_id: Uuid) -> usize {
        let shard = self.shard(cluster_id);
        let shard = shard.lock().unwrap_or_else(PoisonError::into_inner);
        shard.series_of_server(server_id)
    }

    /// The refused samples of one cluster whose server was at its quota (a part of `refused`).
    #[cfg(test)]
    pub(crate) fn quota_refused(&self, cluster_id: Uuid) -> u64 {
        let shard = self.shard(cluster_id);
        let shard = shard.lock().unwrap_or_else(PoisonError::into_inner);
        shard.quota_refused_total()
    }

    /// Checks that every counter of every shard agrees with the maps: the series count, and the
    /// quota counter of each server against the series it really holds (and no counter of a
    /// server that holds none). Panics when they do not.
    #[cfg(test)]
    pub(crate) fn assert_consistent(&self) {
        let shards = self.shards.read().unwrap_or_else(PoisonError::into_inner);
        for (cluster, shard) in shards.iter() {
            let shard = shard.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(what) = shard.inconsistency() {
                panic!("cluster {cluster}: {what}");
            }
        }
    }

    /// The values a series holds, oldest first; empty when it has none.
    #[cfg(test)]
    pub(crate) fn samples_of(&self, cluster_id: Uuid, key: &SeriesRef<'_>) -> Vec<f64> {
        let shard = self.shard(cluster_id);
        let shard = shard.lock().unwrap_or_else(PoisonError::into_inner);
        shard.samples_of(key)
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

    /// Whether a sweep is due `now_ms`, the last one having run at `last_ms` (the rule is the domain's,
    /// `vezha_domain::alerting_window::idle_sweep_due`).
    pub(crate) fn due(last_ms: i64, now_ms: i64) -> bool {
        idle_sweep_due(last_ms, now_ms)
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

/// Aborts its task when dropped, so a background task ends with the evaluator (the presence beat
/// here, the rule-change watcher of `alert_eval`). It lives in this module, which `alert_eval`
/// imports, so that the dependency between the two goes one way only.
pub(crate) struct AbortOnDrop(pub(crate) tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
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
