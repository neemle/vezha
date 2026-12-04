//! The pure part of the evaluator's in-memory window (VEZHA-34 D3a2, step A of the split proposal of
//! `rust-backend/TESTING.md` `## VEZHA-34 D3a`): the constants, the expiry and quota arithmetic, the continuation rule of a
//! window (`window_continues`), the ring and running sum of one series (`Series`), the refusal reasons, the sample and
//! series keys, and the presence tracker of the "one evaluator only" watch. Moved out of
//! `vezha-backend/src/alert_window.rs`.
//!
//! Step B (VEZHA-34 D3b-W) moved the SHARD here too: the windows of ONE cluster, with the memory cap of the cluster, the quota
//! of a server, the idle sweeps and the two rate limits of the refusal log lines. It is a pure state machine: every method
//! takes the time as an argument (`now_ms`, milliseconds on a monotonic clock, a plain integer: the crate never reads a
//! clock) and nothing logs. What the shard used to log with `warn!` inside [`Shard::admit`] it now RETURNS, as a
//! [`RefusalLog`] (which line, and the counters as they were at that moment); the runner in the backend
//! (`vezha-backend/src/alert_window.rs`: the cluster map and its locks, the clock, the idle sweeper) turns it into the same
//! `warn!` line. The NATS presence watch stays in the backend (`alert_window/presence_watch.rs`: tokio and NATS).
use crate::alerting_cadence::{Cadence, CadencePolicy, forward_step};
use std::collections::{HashMap, VecDeque};
use uuid::Uuid;

/// The number of samples the evaluator averages (its `default_window`).
pub const DEFAULT_WINDOW_SAMPLES: usize = 10;

/// How long an idle series is kept: the `EXPIRE` of the Redis hash it replaces, in seconds.
pub const RETENTION_SECS: i64 = 600;

/// [`RETENTION_SECS`] in milliseconds. A series idle for MORE than this is gone (strict, as in
/// Redis).
pub const RETENTION_MS: i64 = RETENTION_SECS * 1000;

/// The hard memory cap of one cluster shard: the most series it holds.
pub const MAX_SERIES_PER_CLUSTER: usize = 20_000;

/// The share of the cluster cap ONE server may hold: `max_series / SERVER_QUOTA_DIVISOR`. A flood
/// from one agent (it can invent label sets of a referenced metric) fills its own quota and no
/// more, so it cannot take the whole cap and starve the new series of the other servers.
pub const SERVER_QUOTA_DIVISOR: usize = 4;

/// The most series one server may hold in a shard whose cap is `max_series` (at least one).
pub fn server_quota(max_series: usize) -> usize {
    (max_series / SERVER_QUOTA_DIVISOR).max(1)
}

/// The most samples one series may be asked to hold (a bound on a caller's `window_size`).
pub const MAX_WINDOW_SAMPLES: usize = 1024;

/// How often a push may sweep the idle series of its shard, in milliseconds.
pub const SWEEP_INTERVAL_MS: i64 = 30_000;

/// How often a push at the memory cap may sweep the idle series to make room, in milliseconds.
pub const CAP_SWEEP_INTERVAL_MS: i64 = 1_000;

/// How often the evaluator loop sweeps the idle series of every shard, in milliseconds.
pub const RUN_SWEEP_INTERVAL_MS: i64 = 60_000;

/// Whether a sweep of the evaluator loop is due `now_ms`, the last one having run at `last_ms`. The ONE signature edit of
/// this slice (VEZHA-34 D3a2): the body of `IdleSweeper::due`, a method of the backend's runner type (which owns an
/// `Instant` and the cluster map and so stays there), as a free function; `IdleSweeper::due` now calls it.
pub fn idle_sweep_due(last_ms: i64, now_ms: i64) -> bool {
    now_ms.saturating_sub(last_ms) >= RUN_SWEEP_INTERVAL_MS
}

/// How often a shard may log that the memory cap refused series, in milliseconds.
pub const REFUSAL_LOG_INTERVAL_MS: i64 = 60_000;

/// Whether a series last written at `last_ms` is gone at `now_ms` (a clock that went backwards
/// never expires anything). Strict: idle exactly [`RETENTION_MS`] is still alive.
pub fn is_expired(last_ms: i64, now_ms: i64) -> bool {
    now_ms.saturating_sub(last_ms) > RETENTION_MS
}

/// Whether the sample `(session_id, seq)` is the direct successor of the one a window last stored
/// (`stored_session`, `stored_seq`), so the window may go on; `false` means it starts over, and
/// the warm-up then makes the metric indeterminate for that message (VEZHA-133: an indeterminate
/// evaluation fires and resolves nothing).
///
/// This is the rule of a key the agent sends on EVERY tick (cadence 1), and it is the rule of [`Series::push`] and
/// [`Shard::push`]. A caller that knows a key is sent less often asks for [`CadencePolicy::Learn`]
/// ([`Series::push_with`], [`Shard::push_with`], VEZHA-208 S11a, `alerting_cadence`): the successor is then the step of
/// the series' learned cadence in place of 1, so a key sent every ten ticks continues at a step of 10.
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
pub fn window_continues(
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
///
/// The fields are private to the crate (VEZHA-34 D3b-W, the QA note Q5 of D3a2): the ring invariants (`sum` is the sum of
/// `ring`, `ring.len() <= window_size`, `last_was_finite` is the finiteness of the newest value, `last_ms` is the last write)
/// hold only because [`Series::push`] is the one writer, and the shard reads the series through [`Shard`]'s observers.
pub struct Series {
    /// The size the ring was built for; a different `window_size` starts the window over (as a
    /// stored Redis ring of another size was discarded).
    pub(crate) window_size: usize,
    /// The values, oldest first, at most `window_size`.
    pub(crate) ring: VecDeque<f64>,
    pub(crate) sum: f64,
    pub(crate) last_session: String,
    pub(crate) last_seq: u64,
    /// Whether the newest value is a finite number (see "Known differences", 2).
    pub(crate) last_was_finite: bool,
    /// When the series was last written, in ms on the window clock (the idle clock).
    pub(crate) last_ms: i64,
    /// How many ticks lie between two samples of the key, learned from the seq steps (VEZHA-208 S11a). Only a series
    /// pushed under [`CadencePolicy::Learn`] reads or writes it; under `Fixed` it stays at 1.
    pub(crate) cadence: Cadence,
}

impl Series {
    /// A series for `window_size` samples. The ring is allocated for that many up front: the caller bounds it (the shard does,
    /// at [`MAX_WINDOW_SAMPLES`], in [`Shard::push`]); a series cannot be obtained from a shard, so a caller that builds its own
    /// with an absurd size only hurts itself.
    pub fn fresh(window_size: usize) -> Self {
        Series {
            window_size,
            ring: VecDeque::with_capacity(window_size),
            sum: 0.0,
            last_session: String::new(),
            last_seq: 0,
            last_was_finite: true,
            last_ms: 0,
            cadence: Cadence::new(),
        }
    }

    /// Whether the sample continues the window under `policy` (VEZHA-208 S11a). `Fixed` is the rule that was always
    /// here, [`window_continues`]: the successor of a sample is `seq + 1`. `Learn` takes the step of the series'
    /// cadence in place of 1 (`alerting_cadence`).
    fn continues_with(&mut self, sample: &Sample<'_>, policy: CadencePolicy) -> bool {
        match policy {
            CadencePolicy::Fixed => {
                !self.ring.is_empty()
                    && self.last_was_finite
                    && window_continues(
                        &self.last_session,
                        Some(self.last_seq),
                        sample.session_id,
                        sample.seq,
                    )
            }
            CadencePolicy::Learn { start } => self.continues_learning(sample, start),
        }
    }

    /// The learning rule: a fresh series starts at `start` and has nothing to continue; a forward step of the same
    /// session is shown to the cadence (which may learn from it) whether or not the window can go on; another
    /// session drops what the cadence learned from the old one.
    fn continues_learning(&mut self, sample: &Sample<'_>, start: u16) -> bool {
        if self.ring.is_empty() {
            self.cadence = Cadence::starting_at(start);
            return false;
        }
        match forward_step(
            &self.last_session,
            self.last_seq,
            sample.session_id,
            sample.seq,
        ) {
            Some(step) => self.cadence.observe(step) && self.last_was_finite,
            None => {
                if self.last_session != sample.session_id {
                    self.cadence.new_session();
                }
                false
            }
        }
    }

    /// Stores a sample and answers the windowed average, or `None` while the window is warming
    /// up. `self` is a series that is alive (an expired one is replaced by a fresh one first). The successor of a
    /// sample is `seq + 1` ([`CadencePolicy::Fixed`]): what every caller of this method always got.
    pub fn push(&mut self, now_ms: i64, value: f64, session_id: &str, seq: u64) -> Option<f64> {
        let sample = Sample {
            value,
            session_id,
            seq,
        };
        self.push_with(now_ms, &sample, CadencePolicy::Fixed)
    }

    /// [`Series::push`] under a cadence policy (VEZHA-208 S11a): with [`CadencePolicy::Learn`] the series follows the
    /// rhythm of its key.
    pub fn push_with(
        &mut self,
        now_ms: i64,
        sample: &Sample<'_>,
        policy: CadencePolicy,
    ) -> Option<f64> {
        let (value, session_id, seq) = (sample.value, sample.session_id, sample.seq);
        let continues = self.continues_with(sample, policy);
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

    /// The average of the newest `window` samples a rule of its own window asks for (VEZHA-208 S11a), or `None` while
    /// that window warms up (fewer than `min(window, 3)` samples, as for [`Series::push`]). The ring holds the
    /// samples of the largest window any rule asked for; a smaller window averages its newest part. When the window
    /// covers every sample the ring holds, the answer is the running sum of [`Series::push`], so a rule with the
    /// default window gets the very number it always got.
    pub fn tail_average(&self, window: usize) -> Option<f64> {
        let count = self.ring.len();
        if count < window.min(3) {
            return None;
        }
        if window == 0 || count <= window {
            return (count > 0).then(|| self.sum / count as f64);
        }
        let tail: f64 = self.ring.iter().skip(count - window).sum();
        Some(tail / window as f64)
    }
}

/// Why a new series was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The shard holds `max_series` series.
    ClusterCap,
    /// The server holds its quota of series ([`server_quota`]).
    ServerQuota,
}

/// Gives back `n` series of `server` to its quota.
pub fn release(per_server: &mut HashMap<Uuid, usize>, server: Uuid, n: usize) {
    if let Some(held) = per_server.get_mut(&server) {
        *held = held.saturating_sub(n);
        if *held == 0 {
            per_server.remove(&server);
        }
    }
}

/// One sample of a series: the value and the `(session, seq)` it carries.
pub struct Sample<'a> {
    pub value: f64,
    pub session_id: &'a str,
    pub seq: u64,
}

/// How a series is kept: the size of its window and whether it learns the cadence of its key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowSpec {
    pub size: usize,
    pub cadence: CadencePolicy,
}

/// Which series a sample belongs to.
pub struct SeriesRef<'a> {
    pub server_id: Uuid,
    pub metric_key: &'a str,
    pub dim_hash: &'a str,
}

/// `server_id -> metric_key -> labels_hash -> series`: three levels so that a lookup by
/// `&str` allocates nothing.
type SeriesMap = HashMap<Uuid, HashMap<String, HashMap<String, Series>>>;

/// The windows of ONE cluster.
pub struct Shard {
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
    pub fn new(max_series: usize, max_per_server: usize, now_ms: i64) -> Self {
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
    pub fn sweep(&mut self, now_ms: i64) -> usize {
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
    pub fn admit(&mut self, now_ms: i64, server_id: Uuid) -> Admit {
        let Some(mut refusal) = self.refusal_for(server_id) else {
            return Admit::Admitted;
        };
        if now_ms.saturating_sub(self.last_sweep_ms) >= CAP_SWEEP_INTERVAL_MS {
            self.sweep(now_ms);
            match self.refusal_for(server_id) {
                None => return Admit::Admitted,
                Some(still) => refusal = still,
            }
        }
        self.refused_total += 1;
        let log_due = |last: Option<i64>| {
            last.is_none_or(|at| now_ms.saturating_sub(at) >= REFUSAL_LOG_INTERVAL_MS)
        };
        // the ONE edit of the body (VEZHA-34 D3b-W): where there was a `warn!` there is now the decision to log, with the
        // counters copied as they are at this moment; the rate limit (`last_*_log_ms`) is still decided and recorded here
        let mut log = None;
        match refusal {
            Refusal::ClusterCap => {
                if log_due(self.last_cap_log_ms) {
                    self.last_cap_log_ms = Some(now_ms);
                    log = Some(RefusalLog::ClusterCap {
                        server_id,
                        refused_total: self.refused_total,
                        max_series: self.max_series,
                    });
                }
            }
            Refusal::ServerQuota => {
                self.quota_refused_total += 1;
                if log_due(self.last_quota_log_ms) {
                    self.last_quota_log_ms = Some(now_ms);
                    log = Some(RefusalLog::ServerQuota {
                        server_id,
                        refused_total: self.refused_total,
                        quota_refused_total: self.quota_refused_total,
                        max_series_per_server: self.max_per_server,
                    });
                }
            }
        }
        Admit::Refused { refusal, log }
    }

    /// Stores one sample of a series: the windowed average (`None` while warming up, and for a NEW series the shard
    /// refuses) and, when the refusal is one the runner must log now, the line to log ([`Pushed`]).
    ///
    /// `window_size` is bounded at [`MAX_WINDOW_SAMPLES`] (VEZHA-34 D5, the F3 note of the D3b-W QA): a ring is allocated up
    /// front, so an unbounded size would allocate that much (and `usize::MAX` aborted the process). A size inside
    /// `0..=MAX_WINDOW_SAMPLES` is used as it is; the runner's own clamp (`1..=MAX_WINDOW_SAMPLES`) is in front of this one.
    pub fn push(
        &mut self,
        now_ms: i64,
        key: &SeriesRef<'_>,
        sample: &Sample<'_>,
        window_size: usize,
    ) -> Pushed {
        let spec = WindowSpec {
            size: window_size,
            cadence: CadencePolicy::Fixed,
        };
        self.push_with(now_ms, key, sample, spec)
    }

    /// [`Shard::push`] with a [`WindowSpec`]: the size of the window (bounded as there) and the cadence policy of the
    /// series (VEZHA-208 S11a). A NEW series under [`CadencePolicy::Learn`] starts at the cadence the policy names.
    pub fn push_with(
        &mut self,
        now_ms: i64,
        key: &SeriesRef<'_>,
        sample: &Sample<'_>,
        spec: WindowSpec,
    ) -> Pushed {
        let window_size = spec.size.min(MAX_WINDOW_SAMPLES);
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
            if let Admit::Refused { log, .. } = self.admit(now_ms, key.server_id) {
                return Pushed { average: None, log };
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
        Pushed {
            average: series.push_with(now_ms, sample, spec.cadence),
            log: None,
        }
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

/// The line the runner must log for a refused series: which of the two, and what the line carries, copied from the shard AT
/// THE MOMENT the decision was made (the counters of later refusals do not change a decision already returned). The text, the
/// level and the target of the line belong to the runner (`vezha-backend/src/alert_window.rs`), which logs it; so does the id of the cluster (a shard is the windows of ONE cluster and does not carry its id: the runner knows it).
#[must_use = "a refusal line that is dropped is a refusal nobody logs"]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalLog {
    /// The cap of the cluster: `server_id` is the server whose series was refused first in this minute.
    ClusterCap {
        server_id: Uuid,
        /// Every refused sample so far, this one included.
        refused_total: u64,
        max_series: usize,
    },
    /// The quota of one server.
    ServerQuota {
        server_id: Uuid,
        /// Every refused sample so far, this one included, whatever the reason.
        refused_total: u64,
        /// The refused samples whose server was at its quota so far, this one included.
        quota_refused_total: u64,
        max_series_per_server: usize,
    },
}

/// The answer of [`Shard::admit`].
#[must_use = "an admission that is not read is a series added or refused without anyone knowing, and its log line is lost"]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admit {
    /// The new series may be added.
    Admitted,
    /// The new series is refused (counted); `log` is the line to log now, if the rate limit of this reason lets one out.
    Refused {
        refusal: Refusal,
        log: Option<RefusalLog>,
    },
}

/// The answer of [`Shard::push`].
#[must_use = "a push whose answer is dropped loses the average and the refusal line"]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Pushed {
    /// The windowed average, `None` while warming up and for a refused series.
    pub average: Option<f64>,
    /// The line to log, when a refusal of this push is one the rate limit lets out.
    pub log: Option<RefusalLog>,
}

/// What a shard holds, for the runner's diagnostics and tests. Nothing here changes the shard.
impl Shard {
    /// How many series the shard holds.
    pub fn series_count(&self) -> usize {
        self.series_count
    }

    /// Every refused sample so far, whatever the reason.
    pub fn refused_total(&self) -> u64 {
        self.refused_total
    }

    /// The refused samples whose server was at its quota (a part of [`Self::refused_total`]).
    pub fn quota_refused_total(&self) -> u64 {
        self.quota_refused_total
    }

    /// How many series one server holds.
    pub fn series_of_server(&self, server_id: Uuid) -> usize {
        self.series
            .get(&server_id)
            .map_or(0, |m| m.values().map(HashMap::len).sum())
    }

    /// How many samples all the series hold together.
    pub fn sample_count(&self) -> usize {
        self.series
            .values()
            .flat_map(HashMap::values)
            .flat_map(HashMap::values)
            .map(|s| s.ring.len())
            .sum()
    }

    /// The values a series holds, oldest first; empty when it has none.
    pub fn samples_of(&self, key: &SeriesRef<'_>) -> Vec<f64> {
        self.series
            .get(&key.server_id)
            .and_then(|m| m.get(key.metric_key))
            .and_then(|d| d.get(key.dim_hash))
            .map(|s| s.ring.iter().copied().collect())
            .unwrap_or_default()
    }

    /// The cadence a series has learned, in ticks (1 for a key sent every tick); `None` when the series is not held.
    pub fn cadence_of(&self, key: &SeriesRef<'_>) -> Option<u64> {
        self.series
            .get(&key.server_id)
            .and_then(|m| m.get(key.metric_key))
            .and_then(|d| d.get(key.dim_hash))
            .map(|s| s.cadence.current())
    }

    /// What disagrees in the shard, or `None` when it is consistent: the series count, and the quota counter of each server
    /// against the series it really holds (and no counter of a server that holds none), no server over its quota and no shard
    /// over its cap. The first disagreement is described.
    pub fn inconsistency(&self) -> Option<String> {
        let mut total = 0;
        for (server, by_metric) in &self.series {
            let held: usize = by_metric.values().map(HashMap::len).sum();
            if held == 0 {
                return Some(format!("an empty server entry {server}"));
            }
            if self.per_server.get(server).copied() != Some(held) {
                return Some(format!("the quota counter of server {server}"));
            }
            if held > self.max_per_server {
                return Some(format!("server {server} holds {held}, over its quota"));
            }
            total += held;
        }
        if self.per_server.len() != self.series.len() {
            return Some("a quota counter for a server that holds nothing".to_owned());
        }
        if self.series_count != total {
            return Some("series_count".to_owned());
        }
        if total > self.max_series {
            return Some("over the cap".to_owned());
        }
        None
    }
}

/// How long a peer counts as alive after its last beat, in milliseconds (three beats).
pub const PEER_ALIVE_MS: i64 = 30_000;

/// How often the "another evaluator" error is repeated while the peer keeps beating, in ms.
pub const PEER_LOG_INTERVAL_MS: i64 = 60_000;

/// Tracks the beats of other evaluators (pure: the caller supplies the time).
pub struct PresenceTracker {
    own: Uuid,
    pub(crate) peers: HashMap<Uuid, i64>,
    last_logged_ms: Option<i64>,
}

impl PresenceTracker {
    pub fn new(own: Uuid) -> Self {
        PresenceTracker {
            own,
            peers: HashMap::new(),
            last_logged_ms: None,
        }
    }

    /// How many other evaluators are tracked (the beats of the last [`PEER_ALIVE_MS`], at most 65).
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// A beat of `instance` was heard at `now_ms`. Returns the number of OTHER live evaluators
    /// when the caller should log the error now (the first sighting, then once a minute),
    /// otherwise `None`. A beat of our own id (the subject echoes it back) counts for nothing.
    pub fn heard(&mut self, instance: Uuid, now_ms: i64) -> Option<usize> {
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
pub fn presence_beat(instance: Uuid) -> Vec<u8> {
    format!("{{\"instance\":\"{instance}\"}}").into_bytes()
}

/// The instance id inside a beat, if the payload is one.
pub fn parse_presence_beat(payload: &[u8]) -> Option<Uuid> {
    let value: serde_json::Value = serde_json::from_slice(payload).ok()?;
    value.get("instance")?.as_str()?.parse().ok()
}

// the tests of the shard are a child module (they read its private fields to corrupt a shard on purpose); at the END of the
// file, like every test module (VEZHA-34 comment 8b036787)
#[cfg(test)]
#[path = "alerting_window_shard_tests.rs"]
mod shard_tests;

// the QA differential against the shard of the base commit (VEZHA-34 D3b-W QA): a second child module, same reason
#[cfg(test)]
#[path = "alerting_window_qa_tests.rs"]
mod qa_tests;

// the bound on the window size a caller hands the public shard (VEZHA-34 D5, F3 of the D3b-W QA)
#[cfg(test)]
#[path = "alerting_window_clamp_tests.rs"]
mod clamp_tests;

// the QA of the bound (VEZHA-34 D5 QA): every window size 0..=2048 against a stand-alone series, and the huge sizes
#[cfg(test)]
#[path = "qa_d5_shard_tests.rs"]
mod qa_d5_tests;
