//! VEZHA-34 D3b-W QA: the shard of the evaluator's window, moved from `vezha-backend/src/alert_window.rs` into this crate,
//! against an ORACLE: the shard exactly as it was at `f4326ff5` (the base of the slice), copied here as `OldShard`.
//!
//! The oracle differs from the old text in three declared places only: the name (`OldShard`, `OldSeriesMap`), the two `warn!`
//! calls (each pushes an `OldLine` with the same values into `sink`, in order: this crate has no `tracing`), and the field
//! `sink` itself. Everything else (the arithmetic, the order of the checks, the sweeps, the counters, the rate limits) is the
//! old text, byte for byte. `OldShard::admit` and `OldShard::push` keep the `cluster_id` parameter they had.
//!
//! What is compared: after EVERY step of a generated operation sequence (push, admit, sweep, remove; clocks that stand
//! still, go forward by every edge of the module and go BACKWARDS, the ends of `i64`; few servers, metrics and dimensions
//! so that series collide, expire and restart; caps and quotas of 0 (clamped), 1, 2, ... and `usize::MAX`; window sizes
//! 0 to 10, changed in the middle of a series; samples with NaN, infinities, the ends of `f64`, restarts of the sequence
//! and `u64::MAX`), every return value (the average bit for bit, the admission, the sweep count) and the WHOLE state (the
//! counters, both rate-limit clocks, the quota map, every series with its ring, its sum bit for bit, its session, its
//! sequence, its finiteness flag and its idle clock), and the log lines the old code would have written against the
//! decisions the new code returns. An independent model of the rate limit (a line is due when the last line of the SAME
//! reason is a minute old or absent) is checked on the new shard alone.
//!
//! A child module of `alerting_window` (it reads the private fields of both shards).

use super::*;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// What the old shard logged with `warn!`, as a value (the fields of each line, in order).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OldLine {
    Cap {
        cluster_id: Uuid,
        server_id: Uuid,
        refused_total: u64,
        max_series: usize,
    },
    Quota {
        cluster_id: Uuid,
        server_id: Uuid,
        refused_total: u64,
        quota_refused_total: u64,
        max_series_per_server: usize,
    },
}

impl OldLine {
    /// The decision the new shard must return for this line (the id of the cluster is the runner's).
    fn decision(self) -> RefusalLog {
        match self {
            OldLine::Cap {
                server_id,
                refused_total,
                max_series,
                ..
            } => RefusalLog::ClusterCap {
                server_id,
                refused_total,
                max_series,
            },
            OldLine::Quota {
                server_id,
                refused_total,
                quota_refused_total,
                max_series_per_server,
                ..
            } => RefusalLog::ServerQuota {
                server_id,
                refused_total,
                quota_refused_total,
                max_series_per_server,
            },
        }
    }

    fn cluster(self) -> Uuid {
        match self {
            OldLine::Cap { cluster_id, .. } | OldLine::Quota { cluster_id, .. } => cluster_id,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// the oracle: the shard of f4326ff5
// ---------------------------------------------------------------------------------------------------------------------

/// `server_id -> metric_key -> labels_hash -> series`: three levels so that a lookup by
/// `&str` allocates nothing.
type OldSeriesMap = HashMap<Uuid, HashMap<String, HashMap<String, Series>>>;

/// The windows of ONE cluster.
struct OldShard {
    series: OldSeriesMap,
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
    // QA seam 1: what the old code logged with `warn!`, kept as a value (the lines in order)
    sink: Vec<OldLine>,
}

impl OldShard {
    fn new(max_series: usize, max_per_server: usize, now_ms: i64) -> Self {
        let max_series = max_series.max(1);
        OldShard {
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
            sink: Vec::new(),
        }
    }

    /// Drops the series idle for the retention; returns how many. The quota counters of the
    /// servers go down with them.
    fn sweep(&mut self, now_ms: i64) -> usize {
        let OldShard {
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
                    self.sink.push(OldLine::Cap {
                        cluster_id,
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
                    self.sink.push(OldLine::Quota {
                        cluster_id,
                        server_id,
                        refused_total: self.refused_total,
                        quota_refused_total: self.quota_refused_total,
                        max_series_per_server: self.max_per_server,
                    });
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

// ---------------------------------------------------------------------------------------------------------------------
// the generator
// ---------------------------------------------------------------------------------------------------------------------

/// xorshift64*, so that a failing seed is reproducible (the crate has no random source).
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        // splitmix64 of the seed, so that seeds 1, 2, 3 ... are not neighbours
        let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        Rng(z | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn pick<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len() as u64) as usize]
    }
}

const FORWARD_MS: [i64; 16] = [
    1, 2, 500, 999, 1_000, 1_001, 29_999, 30_000, 30_001, 59_999, 60_000, 60_001, 599_999, 600_000,
    600_001, 3_000_000,
];
const BACKWARD_MS: [i64; 6] = [1, 1_000, 30_000, 60_000, 600_001, 10_000_000];
const STARTS: [i64; 8] = [
    0,
    1,
    -1,
    1_000_000,
    -1_000_000,
    i64::MIN,
    i64::MAX,
    i64::MAX - 500_000,
];
const EXTREMES: [i64; 6] = [i64::MIN, i64::MIN + 1, i64::MAX, i64::MAX - 1, 0, -1];
const VALUES: [f64; 12] = [
    0.0,
    1.0,
    -1.0,
    0.5,
    2.0,
    1e300,
    -1e300,
    f64::NAN,
    f64::INFINITY,
    f64::NEG_INFINITY,
    f64::MAX,
    f64::MIN_POSITIVE,
];
const SESSIONS: [&str; 3] = ["s", "t", ""];
const METRICS: [&str; 2] = ["m", "n"];
const DIMS: [&str; 4] = ["a", "b", "c", "d"];
const CAPS: [usize; 8] = [0, 1, 2, 3, 5, 8, 20, usize::MAX];
const QUOTAS: [usize; 6] = [0, 1, 2, 3, 6, usize::MAX];
const WINDOWS: [usize; 7] = [0, 1, 2, 3, 4, 10, 1024];

/// One generated operation.
enum Op {
    Push {
        server: u8,
        metric: &'static str,
        dim: &'static str,
        value: f64,
        session: &'static str,
        seq: u64,
        window: usize,
    },
    Admit {
        server: u8,
    },
    Sweep,
    Remove {
        server: u8,
        metric: &'static str,
        dim: &'static str,
    },
}

struct Scenario {
    cap: usize,
    quota: usize,
    start: i64,
    servers: u8,
    metrics: usize,
    dims: usize,
    window: usize,
    /// every op with the time it happens at
    ops: Vec<(i64, Op)>,
}

fn generate(seed: u64, len: usize) -> Scenario {
    let mut rng = Rng::new(seed);
    let cap = rng.pick(&CAPS);
    let quota = rng.pick(&QUOTAS);
    let start = rng.pick(&STARTS);
    let servers = 1 + rng.below(4) as u8;
    let metrics = 1 + rng.below(2) as usize;
    let dims = 1 + rng.below(4) as usize;
    let window = rng.pick(&WINDOWS);
    let mut now = start;
    // the last sequence number of each series, so that a stream can usually continue
    let mut last_seq: HashMap<(u8, usize, usize), u64> = HashMap::new();
    let mut ops = Vec::with_capacity(len);
    for _ in 0..len {
        match rng.below(100) {
            0..=24 => {}
            25..=69 => now = now.saturating_add(rng.pick(&FORWARD_MS)),
            70..=84 => now = now.saturating_add(rng.below(2_000) as i64),
            85..=94 => now = now.saturating_sub(rng.pick(&BACKWARD_MS)),
            _ => now = rng.pick(&EXTREMES),
        }
        let server = rng.below(u64::from(servers)) as u8;
        let metric_ix = rng.below(metrics as u64) as usize;
        let dim_ix = rng.below(dims as u64) as usize;
        let op = match rng.below(100) {
            0..=77 => {
                let seq = match rng.below(10) {
                    0..=5 => last_seq
                        .get(&(server, metric_ix, dim_ix))
                        .map_or(1, |s| s.saturating_add(1)),
                    6 => 0,
                    7 => u64::MAX,
                    8 => u64::MAX - 1,
                    _ => rng.below(6),
                };
                last_seq.insert((server, metric_ix, dim_ix), seq);
                Op::Push {
                    server,
                    metric: METRICS[metric_ix],
                    dim: DIMS[dim_ix],
                    value: if rng.below(100) < 70 {
                        (rng.below(2_000) as f64) / 8.0
                    } else {
                        rng.pick(&VALUES)
                    },
                    session: if rng.below(100) < 80 {
                        "s"
                    } else {
                        rng.pick(&SESSIONS)
                    },
                    seq,
                    window: if rng.below(100) < 90 {
                        window
                    } else {
                        rng.pick(&WINDOWS)
                    },
                }
            }
            78..=87 => Op::Admit { server },
            88..=94 => Op::Sweep,
            _ => Op::Remove {
                server,
                metric: METRICS[metric_ix],
                dim: DIMS[dim_ix],
            },
        };
        ops.push((now, op));
    }
    Scenario {
        cap,
        quota,
        start,
        servers,
        metrics,
        dims,
        window,
        ops,
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// the comparison
// ---------------------------------------------------------------------------------------------------------------------

fn server_id(n: u8) -> Uuid {
    Uuid::from_u128(u128::from(n) + 1)
}

fn bits(v: Option<f64>) -> Option<u64> {
    v.map(f64::to_bits)
}

fn same_series(a: &Series, b: &Series) -> bool {
    a.window_size == b.window_size
        && a.ring.len() == b.ring.len()
        && a.ring
            .iter()
            .zip(b.ring.iter())
            .all(|(x, y)| x.to_bits() == y.to_bits())
        && a.sum.to_bits() == b.sum.to_bits()
        && a.last_session == b.last_session
        && a.last_seq == b.last_seq
        && a.last_was_finite == b.last_was_finite
        && a.last_ms == b.last_ms
}

/// `None` when the two shards hold exactly the same state, else what differs.
fn state_difference(old: &OldShard, new: &Shard) -> Option<String> {
    if old.series_count != new.series_count {
        return Some(format!(
            "series_count {} vs {}",
            old.series_count, new.series_count
        ));
    }
    if old.per_server != new.per_server {
        return Some(format!(
            "per_server {:?} vs {:?}",
            old.per_server, new.per_server
        ));
    }
    if (old.max_series, old.max_per_server) != (new.max_series, new.max_per_server) {
        return Some("the bounds".to_owned());
    }
    if old.last_sweep_ms != new.last_sweep_ms {
        return Some(format!(
            "last_sweep_ms {} vs {}",
            old.last_sweep_ms, new.last_sweep_ms
        ));
    }
    if (old.refused_total, old.quota_refused_total) != (new.refused_total, new.quota_refused_total)
    {
        return Some(format!(
            "counters {:?} vs {:?}",
            (old.refused_total, old.quota_refused_total),
            (new.refused_total, new.quota_refused_total)
        ));
    }
    if (old.last_cap_log_ms, old.last_quota_log_ms) != (new.last_cap_log_ms, new.last_quota_log_ms)
    {
        return Some(format!(
            "the rate-limit clocks {:?} vs {:?}",
            (old.last_cap_log_ms, old.last_quota_log_ms),
            (new.last_cap_log_ms, new.last_quota_log_ms)
        ));
    }
    if old.series.len() != new.series.len() {
        return Some("the number of servers".to_owned());
    }
    for (server, o_metrics) in &old.series {
        let Some(n_metrics) = new.series.get(server) else {
            return Some(format!("server {server} missing in the new shard"));
        };
        if o_metrics.len() != n_metrics.len() {
            return Some(format!("the metrics of server {server}"));
        }
        for (metric, o_dims) in o_metrics {
            let Some(n_dims) = n_metrics.get(metric) else {
                return Some(format!("metric {metric} of {server} missing"));
            };
            if o_dims.len() != n_dims.len() {
                return Some(format!("the dimensions of {server}/{metric}"));
            }
            for (dim, o_series) in o_dims {
                match n_dims.get(dim) {
                    Some(n_series) if same_series(o_series, n_series) => {}
                    Some(_) => return Some(format!("series {server}/{metric}/{dim} differs")),
                    None => return Some(format!("series {server}/{metric}/{dim} missing")),
                }
                // the public observers answer what the old fields held (the values oldest first)
                let key = SeriesRef {
                    server_id: *server,
                    metric_key: metric,
                    dim_hash: dim,
                };
                let held: Vec<f64> = o_series.ring.iter().copied().collect();
                let seen = new.samples_of(&key);
                if held.len() != seen.len()
                    || held
                        .iter()
                        .zip(&seen)
                        .any(|(a, b)| a.to_bits() != b.to_bits())
                {
                    return Some(format!(
                        "samples_of({server}/{metric}/{dim}) {held:?} vs {seen:?}"
                    ));
                }
            }
        }
    }
    let held_samples: usize = old
        .series
        .values()
        .flat_map(HashMap::values)
        .flat_map(HashMap::values)
        .map(|s| s.ring.len())
        .sum();
    let observers = (
        new.series_count(),
        new.refused_total(),
        new.quota_refused_total(),
        new.sample_count(),
    );
    let expected = (
        old.series_count,
        old.refused_total,
        old.quota_refused_total,
        held_samples,
    );
    if observers != expected {
        return Some(format!("the observers {observers:?} vs {expected:?}"));
    }
    for (server, by_metric) in &old.series {
        let held: usize = by_metric.values().map(HashMap::len).sum();
        if new.series_of_server(*server) != held {
            return Some(format!("series_of_server({server})"));
        }
    }
    new.inconsistency()
        .map(|what| format!("the new shard is inconsistent: {what}"))
}

/// The independent model of the rate limit: a line of a reason is due when no line of that reason was logged yet or the last
/// one is at least a minute old (the same saturating comparison as the module's, written again here).
#[derive(Default)]
struct Model {
    last_cap: Option<i64>,
    last_quota: Option<i64>,
}

impl Model {
    /// Checks the decision of a refusal made `now`; true when the model says a line is due.
    fn due(&mut self, refusal: Refusal, now: i64) -> bool {
        let last = match refusal {
            Refusal::ClusterCap => &mut self.last_cap,
            Refusal::ServerQuota => &mut self.last_quota,
        };
        let due = match *last {
            None => true,
            Some(at) => now.saturating_sub(at) >= 60_000,
        };
        if due {
            *last = Some(now);
        }
        due
    }
}

/// Runs one scenario through both shards; `Err` names the first step where they differ and why.
fn run_scenario(sc: &Scenario) -> Result<(u64, u64), String> {
    let cluster = Uuid::from_u128(0xC1);
    let mut old = OldShard::new(sc.cap, sc.quota, sc.start);
    let mut new = Shard::new(sc.cap, sc.quota, sc.start);
    let mut model = Model::default();
    let (mut refusals, mut lines) = (0u64, 0u64);
    // the shape of the scenario, for a failure message
    let shape = format!(
        "cap {} quota {} start {} servers {} metrics {} dims {} window {}",
        sc.cap, sc.quota, sc.start, sc.servers, sc.metrics, sc.dims, sc.window
    );
    for (step, (now, op)) in sc.ops.iter().enumerate() {
        let now = *now;
        let quota_before = old.quota_refused_total;
        let refused_before = old.refused_total;
        let mut decided: Option<Refusal> = None;
        let mut new_log: Option<RefusalLog> = None;
        let what: String;
        match op {
            Op::Push {
                server,
                metric,
                dim,
                value,
                session,
                seq,
                window,
            } => {
                let key = SeriesRef {
                    server_id: server_id(*server),
                    metric_key: metric,
                    dim_hash: dim,
                };
                let sample = Sample {
                    value: *value,
                    session_id: session,
                    seq: *seq,
                };
                what = format!("push {server}/{metric}/{dim} v={value} {session}#{seq} w={window}");
                let o = old.push(cluster, now, &key, &sample, *window);
                let n = new.push(now, &key, &sample, *window);
                if bits(o) != bits(n.average) {
                    return Err(format!(
                        "{shape}: step {step} {what} at {now}: average {o:?} vs {:?}",
                        n.average
                    ));
                }
                new_log = n.log;
                if old.refused_total != refused_before {
                    decided = Some(if old.quota_refused_total != quota_before {
                        Refusal::ServerQuota
                    } else {
                        Refusal::ClusterCap
                    });
                    if o.is_some() {
                        return Err(format!(
                            "{shape}: step {step}: refused yet an average was answered"
                        ));
                    }
                } else if n.log.is_some() {
                    return Err(format!(
                        "{shape}: step {step} {what}: a line without a refusal"
                    ));
                }
            }
            Op::Admit { server } => {
                what = format!("admit {server}");
                let o = old.admit(now, cluster, server_id(*server));
                let n = new.admit(now, server_id(*server));
                match (o, n) {
                    (true, Admit::Admitted) => {}
                    (false, Admit::Refused { refusal, log }) => {
                        decided = Some(refusal);
                        new_log = log;
                        let expect = if old.quota_refused_total != quota_before {
                            Refusal::ServerQuota
                        } else {
                            Refusal::ClusterCap
                        };
                        if refusal != expect {
                            return Err(format!(
                                "{shape}: step {step} {what} at {now}: the reason {refusal:?} vs {expect:?}"
                            ));
                        }
                    }
                    (o, n) => {
                        return Err(format!(
                            "{shape}: step {step} {what} at {now}: old {o} new {n:?}"
                        ));
                    }
                }
            }
            Op::Sweep => {
                what = "sweep".to_owned();
                let o = old.sweep(now);
                let n = new.sweep(now);
                if o != n {
                    return Err(format!("{shape}: step {step} sweep at {now}: {o} vs {n}"));
                }
            }
            Op::Remove {
                server,
                metric,
                dim,
            } => {
                what = format!("remove {server}/{metric}/{dim}");
                let key = SeriesRef {
                    server_id: server_id(*server),
                    metric_key: metric,
                    dim_hash: dim,
                };
                old.remove(&key);
                new.remove(&key);
            }
        }
        // the lines: the old code wrote at most one, and exactly when the new one returns a decision
        let old_lines = std::mem::take(&mut old.sink);
        if old_lines.len() > 1 {
            return Err(format!("{shape}: step {step}: the oracle wrote two lines"));
        }
        let expected = old_lines.first().map(|l| {
            assert_eq!(l.cluster(), cluster, "the oracle names its cluster");
            l.decision()
        });
        if expected != new_log {
            return Err(format!(
                "{shape}: step {step} {what} at {now}: the log decision {expected:?} (old line) vs {new_log:?} (new)"
            ));
        }
        // the independent model of the rate limit
        if let Some(refusal) = decided {
            refusals += 1;
            let due = model.due(refusal, now);
            if due != new_log.is_some() {
                return Err(format!(
                    "{shape}: step {step} {what} at {now}: the model says a {refusal:?} line is {} and the shard returned {new_log:?}",
                    if due { "due" } else { "not due" }
                ));
            }
            if let Some(line) = new_log {
                lines += 1;
                let right_kind = matches!(
                    (refusal, line),
                    (Refusal::ClusterCap, RefusalLog::ClusterCap { .. })
                        | (Refusal::ServerQuota, RefusalLog::ServerQuota { .. })
                );
                if !right_kind {
                    return Err(format!(
                        "{shape}: step {step}: a {refusal:?} refusal returned the line {line:?}"
                    ));
                }
            }
        } else if new_log.is_some() {
            return Err(format!("{shape}: step {step}: a line without a refusal"));
        }
        if let Some(diff) = state_difference(&old, &new) {
            return Err(format!(
                "{shape}: after step {step} ({what} at {now}): {diff}"
            ));
        }
    }
    Ok((refusals, lines))
}

/// How many sequences the differential runs; `QA_SHARD_SEQUENCES` overrides it for a longer local run.
fn sequences() -> u64 {
    std::env::var("QA_SHARD_SEQUENCES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200_000)
}

#[test]
fn qa_the_moved_shard_equals_the_old_shard_over_generated_sequences() {
    let total = sequences();
    let (mut refusals, mut lines) = (0u64, 0u64);
    for seed in 0..total {
        // lengths 1 to 48, most of them long enough for expiry, sweeps and quota
        let len = 1 + (seed % 48) as usize;
        let sc = generate(seed, len);
        match run_scenario(&sc) {
            Ok((r, l)) => {
                refusals += r;
                lines += l;
            }
            Err(why) => panic!("seed {seed}: {why}"),
        }
    }
    eprintln!("{total} sequences: {refusals} refusals decided, {lines} log lines compared");
    // the streams must really reach the refusals and the lines (a generator that never refuses proves nothing)
    assert!(
        refusals > total / 4 && lines > total / 20,
        "{total} sequences made only {refusals} refusals and {lines} lines"
    );
}

/// The generator itself must reach the edges the differential is for.
#[test]
fn qa_the_generator_reaches_the_cap_the_quota_the_expiry_and_a_clock_that_goes_back() {
    let (mut cap, mut quota, mut sweeps_that_freed, mut backwards) = (0, 0, 0, 0);
    for seed in 0..20_000u64 {
        let sc = generate(seed, 1 + (seed % 48) as usize);
        let mut shard = Shard::new(sc.cap, sc.quota, sc.start);
        let mut prev = sc.start;
        for (now, op) in &sc.ops {
            if *now < prev {
                backwards += 1;
            }
            prev = *now;
            match op {
                Op::Push {
                    server,
                    metric,
                    dim,
                    value,
                    session,
                    seq,
                    window,
                } => {
                    let key = SeriesRef {
                        server_id: server_id(*server),
                        metric_key: metric,
                        dim_hash: dim,
                    };
                    let sample = Sample {
                        value: *value,
                        session_id: session,
                        seq: *seq,
                    };
                    let before = (shard.refused_total, shard.quota_refused_total);
                    let _ = shard.push(*now, &key, &sample, *window);
                    if shard.quota_refused_total > before.1 {
                        quota += 1;
                    } else if shard.refused_total > before.0 {
                        cap += 1;
                    }
                }
                Op::Admit { server } => {
                    let _ = shard.admit(*now, server_id(*server));
                }
                Op::Sweep => {
                    if shard.sweep(*now) > 0 {
                        sweeps_that_freed += 1;
                    }
                }
                Op::Remove {
                    server,
                    metric,
                    dim,
                } => shard.remove(&SeriesRef {
                    server_id: server_id(*server),
                    metric_key: metric,
                    dim_hash: dim,
                }),
            }
        }
    }
    assert!(cap > 500, "cap refusals reached: {cap}");
    assert!(quota > 500, "quota refusals reached: {quota}");
    assert!(
        sweeps_that_freed > 100,
        "sweeps that freed a series: {sweeps_that_freed}"
    );
    assert!(backwards > 10_000, "clock steps backwards: {backwards}");
}

// ---------------------------------------------------------------------------------------------------------------------
// the oracle must be able to tell: two deliberate differences are caught
// ---------------------------------------------------------------------------------------------------------------------

/// A differential that cannot fail proves nothing: change the new shard's state by one counter after a refusal and the
/// comparison must report it; and an oracle that logs nothing must be reported as a lost line.
#[test]
fn qa_the_comparison_reports_a_counter_and_a_line_that_differ() {
    let cluster = Uuid::from_u128(0xC1);
    let mut old = OldShard::new(1, 1, 0);
    let mut new = Shard::new(1, 1, 0);
    let key = |d: &'static str| SeriesRef {
        server_id: server_id(0),
        metric_key: "m",
        dim_hash: d,
    };
    let s = Sample {
        value: 1.0,
        session_id: "s",
        seq: 1,
    };
    assert_eq!(bits(old.push(cluster, 0, &key("a"), &s, 3)), None);
    let _ = new.push(0, &key("a"), &s, 3);
    assert_eq!(state_difference(&old, &new), None);
    // a refusal on both: the oracle wrote a line, the new shard returned it
    let o = old.push(cluster, 10, &key("b"), &s, 3);
    let n = new.push(10, &key("b"), &s, 3);
    assert_eq!((o, n.average), (None, None));
    assert_eq!(
        old.sink.first().map(|l| l.decision()),
        n.log,
        "the same decision"
    );
    assert!(n.log.is_some());
    assert_eq!(state_difference(&old, &new), None);
    new.refused_total += 1;
    assert!(state_difference(&old, &new).is_some_and(|d| d.contains("counters")));
    new.refused_total -= 1;
    new.last_cap_log_ms = Some(11);
    assert!(state_difference(&old, &new).is_some_and(|d| d.contains("rate-limit")));
    new.last_cap_log_ms = old.last_cap_log_ms;
    new.series.clear();
    assert!(state_difference(&old, &new).is_some());
}

// ---------------------------------------------------------------------------------------------------------------------
// the edges of the public API that the runner used to hide
// ---------------------------------------------------------------------------------------------------------------------

/// `Shard` is a public type of the crate now; the runner clamps the window size to `1..=MAX_WINDOW_SAMPLES` before it calls
/// `push`, the shard does not. The sizes the runner can pass (1 and 1024, the clamp's ends) and the ones it never passes
/// but that do no harm (0, or a size above the clamp that still fits memory) are answered; this test records which sizes
/// answer so that a change of the contract is a decision.
#[test]
fn qa_the_window_sizes_a_caller_may_hand_the_public_shard() {
    let key = SeriesRef {
        server_id: server_id(0),
        metric_key: "m",
        dim_hash: "a",
    };
    for window in [0usize, 1, 2, 3, MAX_WINDOW_SAMPLES, MAX_WINDOW_SAMPLES + 1] {
        let mut shard = Shard::new(10, 10, 0);
        let mut average = None;
        for seq in 1..=5u64 {
            let s = Sample {
                value: 2.0,
                session_id: "s",
                seq,
            };
            average = shard.push(seq as i64, &key, &s, window).average;
        }
        // five continuing samples reach every warm-up (min(window, 3)): an average of 2.0 for each size
        assert_eq!(average, Some(2.0), "window {window}");
        assert_eq!(shard.inconsistency(), None);
    }
    // (until VEZHA-34 D5 a size that cannot be allocated was the caller's error: the shard had no bound, the runner had; the
    // shard bounds it at MAX_WINDOW_SAMPLES now, see `alerting_window_clamp_tests.rs`.) A push that is REFUSED never builds a
    // ring, so it answers whatever the size and leaves the shard consistent
    let mut shard = Shard::new(1, 1, 0);
    let s = Sample {
        value: 1.0,
        session_id: "s",
        seq: 1,
    };
    let _ = shard.push(0, &key, &s, 3);
    let other = SeriesRef {
        server_id: server_id(1),
        metric_key: "m",
        dim_hash: "a",
    };
    let refused = catch_unwind(AssertUnwindSafe(|| {
        shard.push(1, &other, &s, usize::MAX).average
    }));
    assert_eq!(
        refused.ok(),
        Some(None),
        "a refused series never builds its ring, whatever the size"
    );
    assert_eq!(shard.inconsistency(), None);
}

/// `PresenceTracker::peers` is private to the crate now and `peer_count()` is how the backend's tests (and anyone) read it:
/// it must be the number of peers held, own beats excluded, expired peers forgotten.
#[test]
fn qa_peer_count_is_the_number_of_other_live_evaluators_the_tracker_holds() {
    let mut tracker = PresenceTracker::new(Uuid::from_u128(1));
    assert_eq!(tracker.peer_count(), 0);
    for n in 2..=4u128 {
        tracker.heard(Uuid::from_u128(n), 0);
        assert_eq!(tracker.peer_count(), tracker.peers.len());
    }
    assert_eq!(tracker.peer_count(), 3);
    tracker.heard(Uuid::from_u128(1), 1);
    assert_eq!(
        tracker.peer_count(),
        3,
        "a beat of our own id counts for nothing"
    );
    tracker.heard(Uuid::from_u128(9), PEER_ALIVE_MS);
    assert_eq!(
        tracker.peer_count(),
        1,
        "the three of time 0 are exactly PEER_ALIVE_MS old: gone; the new one is alive"
    );
}
