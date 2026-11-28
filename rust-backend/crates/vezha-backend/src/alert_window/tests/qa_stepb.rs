//! VEZHA-34 D3b-W QA: the refusal log lines under CONCURRENCY, the new runner against the old one.
//!
//! Before the slice the shard logged inside its lock (`warn!` in `Shard::admit`, with the shard's mutex held); now the shard
//! returns the decision and `ClusterWindows::push` logs it after the guard is dropped. The shard still decides WHEN a line is
//! due (inside the lock), so the guarantee "at most one line per reason and per minute" must survive any number of racing
//! threads, and the counters in a line must be the values at the moment of the DECISION, not at the moment of logging.
//!
//! The oracle `OldWindows` is the old runner: one mutex around the old shard, the old shard's text copied from `f4326ff5`
//! (its `warn!` calls, with the target spelled out as `vezha_backend::alert_window`, which the module path gave them then).
//! The only other difference: a series is its window size and its idle clock (`Series` below): nothing here reads a value,
//! and the arithmetic of the ring is compared against the old one, over generated sequences, in the domain crate. Both
//! runners are driven by the SAME scripted threads against the same injected clock, each thread with a scoped subscriber
//! whose writer SLEEPS for every line (so that, in the new runner, the other threads go on refusing while a line is being
//! written, and, in the old one, they cannot). The lines are collected from the writers, whole, in the order they were written.
//!
//! A child module of the window tests.

use super::*;
use std::cell::Cell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Barrier, Mutex};
use std::time::Duration;
use tracing::warn;
use vezha_domain::alerting_window::{
    CAP_SWEEP_INTERVAL_MS, REFUSAL_LOG_INTERVAL_MS, Refusal, SWEEP_INTERVAL_MS, is_expired, release,
};

/// What the oracle needs of a series: the size it was built for and the idle clock (the old `Series` had a ring too).
struct Series {
    window_size: usize,
    last_ms: i64,
}

impl Series {
    fn fresh(window_size: usize) -> Self {
        Series {
            window_size,
            last_ms: 0,
        }
    }

    fn push(&mut self, now_ms: i64, _value: f64, _session: &str, _seq: u64) -> Option<f64> {
        self.last_ms = now_ms;
        None
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// the oracle: the shard of f4326ff5 (the text, with `Shard` renamed and `warn!` given its old target)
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
                    warn!(
                        target: "vezha_backend::alert_window",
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
                        target: "vezha_backend::alert_window",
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

/// The old runner for ONE cluster: the shard behind one mutex, the clock read before the lock, the log written inside it.
struct OldWindows {
    shard: Mutex<OldShard>,
    clock: Clock,
    cluster: Uuid,
}

impl OldWindows {
    fn new(clock: Clock, cap: usize, quota: usize, cluster: Uuid) -> Self {
        let now = clock();
        OldWindows {
            shard: Mutex::new(OldShard::new(cap, quota, now)),
            clock,
            cluster,
        }
    }
}

/// The two runners behind one face, so that one script drives both.
trait Runner: Sync {
    fn push(&self, server: u128, dim: &str, seq: u64) -> Option<f64>;
    /// `(series, refused, quota_refused)`
    fn counters(&self) -> (usize, u64, u64);
    fn consistent(&self) -> bool;
}

impl Runner for OldWindows {
    fn push(&self, server: u128, dim: &str, seq: u64) -> Option<f64> {
        let now = (self.clock)();
        self.shard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(
                self.cluster,
                now,
                &SeriesRef {
                    server_id: Uuid::from_u128(server),
                    metric_key: "m",
                    dim_hash: dim,
                },
                &Sample {
                    value: 1.0,
                    session_id: "s",
                    seq,
                },
                10,
            )
    }

    fn counters(&self) -> (usize, u64, u64) {
        let s = self.shard.lock().unwrap();
        (s.series_count, s.refused_total, s.quota_refused_total)
    }

    fn consistent(&self) -> bool {
        let s = self.shard.lock().unwrap();
        let held: usize = s
            .series
            .values()
            .map(|m| m.values().map(HashMap::len).sum::<usize>())
            .sum();
        held == s.series_count && held <= s.max_series
    }
}

struct NewWindows {
    windows: ClusterWindows,
    cluster: Uuid,
}

impl Runner for NewWindows {
    fn push(&self, server: u128, dim: &str, seq: u64) -> Option<f64> {
        self.windows.push(
            self.cluster,
            &SeriesRef {
                server_id: Uuid::from_u128(server),
                metric_key: "m",
                dim_hash: dim,
            },
            &Sample {
                value: 1.0,
                session_id: "s",
                seq,
            },
            10,
        )
    }

    fn counters(&self) -> (usize, u64, u64) {
        let (series, refused) = self.windows.cluster_stats(self.cluster);
        (series, refused, self.windows.quota_refused(self.cluster))
    }

    fn consistent(&self) -> bool {
        self.windows.assert_consistent();
        true
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// the scripted threads and the writers that sleep
// ---------------------------------------------------------------------------------------------------------------------

/// The lines of every thread, whole, in the order they were written; each write sleeps `delay`.
#[derive(Clone)]
struct Sink {
    lines: Arc<Mutex<Vec<String>>>,
    delay: Duration,
}

impl std::io::Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        std::thread::sleep(self.delay);
        self.lines
            .lock()
            .unwrap()
            .push(String::from_utf8_lossy(bytes).trim().to_owned());
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
    type Writer = Sink;
    fn make_writer(&'a self) -> Sink {
        self.clone()
    }
}

thread_local! {
    /// The clock of the thread, for the scenarios in which threads of one round do not agree on the time.
    static THREAD_NOW: Cell<Option<i64>> = const { Cell::new(None) };
}

/// The injected clock: the thread's own time when it has one, else the shared round time.
fn round_clock() -> (Clock, Arc<AtomicI64>) {
    let shared = Arc::new(AtomicI64::new(0));
    let reader = shared.clone();
    (
        Arc::new(move || {
            THREAD_NOW
                .with(Cell::get)
                .unwrap_or_else(|| reader.load(Ordering::SeqCst))
        }),
        shared,
    )
}

/// One scripted push: the server and the series (`dim`).
type Push = (u128, String);

/// A scenario: the shape of the shard and, per round, what each thread pushes at the round's time.
struct Scenario {
    cap: usize,
    quota: usize,
    /// `rounds[r][thread]`: the pushes of the thread in round `r` (round 0 establishes the series)
    rounds: Vec<Vec<Vec<Push>>>,
    /// the time of each round
    times: Vec<i64>,
    /// the time each thread sees in each round (`None`: the shared round time)
    thread_time: fn(round: usize, thread: usize, round_time: i64) -> Option<i64>,
}

struct Outcome {
    /// the lines each round wrote (indices of the sink before and after)
    lines: Vec<Vec<String>>,
    /// `(series, refused, quota_refused)` after each round
    after: Vec<(usize, u64, u64)>,
}

fn run(scenario: &Scenario, runner: &dyn Runner, clock: &Arc<AtomicI64>, delay_ms: u64) -> Outcome {
    let threads = scenario.rounds[0].len();
    let sink = Sink {
        lines: Arc::new(Mutex::new(Vec::new())),
        delay: Duration::from_millis(delay_ms),
    };
    let start = Barrier::new(threads + 1);
    let end = Barrier::new(threads + 1);
    let mut outcome = Outcome {
        lines: Vec::new(),
        after: Vec::new(),
    };
    std::thread::scope(|scope| {
        for t in 0..threads {
            let (start, end, sink) = (&start, &end, sink.clone());
            scope.spawn(move || {
                let subscriber = tracing_subscriber::fmt()
                    .with_writer(sink)
                    .with_ansi(false)
                    .without_time()
                    .with_max_level(tracing::Level::WARN)
                    .finish();
                tracing::subscriber::with_default(subscriber, || {
                    for (r, round) in scenario.rounds.iter().enumerate() {
                        start.wait();
                        THREAD_NOW.with(|c| {
                            c.set((scenario.thread_time)(r, t, scenario.times[r]));
                        });
                        for (n, (server, dim)) in round[t].iter().enumerate() {
                            let _ = runner.push(*server, dim, n as u64 + 1);
                        }
                        THREAD_NOW.with(|c| c.set(None));
                        end.wait();
                    }
                });
            });
        }
        let mut seen = 0;
        for &time in &scenario.times {
            clock.store(time, Ordering::SeqCst);
            start.wait();
            end.wait();
            let all = sink.lines.lock().unwrap();
            outcome.lines.push(all[seen..].to_vec());
            seen = all.len();
            drop(all);
            outcome.after.push(runner.counters());
        }
    });
    outcome
}

/// The line without its `server_id` (the server of the first refusal of a minute is whichever thread won the lock) and its
/// `cluster_id` (a new one per run).
fn without_server(line: &str) -> String {
    line.split(' ')
        .filter(|w| !w.starts_with("server_id=") && !w.starts_with("cluster_id="))
        .collect::<Vec<_>>()
        .join(" ")
}

fn server_of(line: &str) -> u128 {
    let id = line
        .split(' ')
        .find_map(|w| w.strip_prefix("server_id="))
        .expect("a server_id field");
    Uuid::parse_str(id).expect("a uuid").as_u128()
}

fn is_cap(line: &str) -> bool {
    line.contains("the series cap of the cluster is reached")
}

fn is_quota(line: &str) -> bool {
    line.contains("a server holds its series quota")
}

const THREADS: usize = 12;
const MINUTE: i64 = REFUSAL_LOG_INTERVAL_MS;

/// Round 0 establishes `held` series on each of `servers` servers; then `refusing_rounds` rounds in which every thread
/// pushes `per_thread` NEW series, spread over `servers` servers (so every push of those rounds is a refusal when the
/// shard is full: by the cap or by the quota, as the shape says). Rounds are `gap` ms apart.
fn flood(
    cap: usize,
    quota: usize,
    servers: u128,
    held: usize,
    refusing_rounds: usize,
    per_thread: usize,
    gap: i64,
) -> Scenario {
    let mut rounds: Vec<Vec<Vec<Push>>> = Vec::new();
    let mut establish: Vec<Vec<Push>> = vec![Vec::new(); THREADS];
    let mut n = 0;
    for server in 1..=servers {
        for d in 0..held {
            establish[n % THREADS].push((server, format!("e{d}")));
            n += 1;
        }
    }
    rounds.push(establish);
    for r in 0..refusing_rounds {
        let round = (0..THREADS)
            .map(|t| {
                (0..per_thread)
                    .map(|i| {
                        let server = 1 + ((t + i) as u128 % servers);
                        (server, format!("n{r}-{t}-{i}"))
                    })
                    .collect()
            })
            .collect();
        rounds.push(round);
    }
    Scenario {
        cap,
        quota,
        times: (0..rounds.len())
            .map(|r| 1_000_000 + r as i64 * gap)
            .collect(),
        rounds,
        thread_time: |_, _, _| None,
    }
}

/// Runs the scenario through the old runner and through the new one, `reps` times each, and hands every pair of outcomes
/// to `check`.
fn both(scenario: &Scenario, reps: usize, delay_ms: u64, mut check: impl FnMut(&str, &Outcome)) {
    for rep in 0..reps {
        let cluster = Uuid::new_v4();
        let (clk, time) = round_clock();
        time.store(scenario.times[0], Ordering::SeqCst);
        let old = OldWindows::new(clk.clone(), scenario.cap, scenario.quota, cluster);
        let outcome = run(scenario, &old, &time, delay_ms);
        assert!(old.consistent());
        check(&format!("old, run {rep}"), &outcome);
        let (clk, time) = round_clock();
        time.store(scenario.times[0], Ordering::SeqCst);
        let new = NewWindows {
            windows: ClusterWindows::with_clock_cap_and_quota(clk, scenario.cap, scenario.quota),
            cluster,
        };
        let outcome = run(scenario, &new, &time, delay_ms);
        assert!(new.consistent());
        check(&format!("new, run {rep}"), &outcome);
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// the tests
// ---------------------------------------------------------------------------------------------------------------------

/// The quota alone binds (the cluster is far from its cap): in every refusing round, whatever the interleaving of twelve
/// threads, exactly ONE quota line and no cap line, carrying the counters of the FIRST refusal of the round, although
/// hundreds of refusals follow before the line is written (the writer sleeps 5 ms). The old runner and the new one give the
/// same lines, text and target and fields included, and the same final counters.
#[test]
fn qa_stepb_the_quota_line_is_one_per_minute_with_the_counters_of_its_decision_under_twelve_racing_threads()
 {
    // 6 servers hold their quota of 2; the cap (100) is far; 12 threads x 40 new series per round
    let scenario = flood(100, 2, 6, 2, 4, 40, MINUTE + 1);
    let per_round = (THREADS * 40) as u64;
    let mut last: Option<Vec<Vec<String>>> = None;
    both(&scenario, 12, 5, |who, out| {
        assert_eq!(
            out.after[0],
            (12, 0, 0),
            "{who}: the establishing round refuses nothing"
        );
        assert!(out.lines[0].is_empty(), "{who}: and logs nothing");
        for r in 1..=4usize {
            let lines = &out.lines[r];
            assert_eq!(lines.len(), 1, "{who}: round {r} wrote {lines:?}");
            let before = (r as u64 - 1) * per_round;
            let line = &lines[0];
            assert!(is_quota(line) && !is_cap(line), "{who}: {line}");
            assert!(
                line.starts_with("WARN vezha_backend::alert_window: "),
                "{who}: {line}"
            );
            assert!(
                line.ends_with(&format!(
                    "refused_total={} quota_refused_total={} max_series_per_server=2",
                    before + 1,
                    before + 1
                )),
                "{who}: the counters are those of the first refusal of the round: {line}"
            );
            assert!((1..=6).contains(&server_of(line)), "{who}: {line}");
            assert_eq!(
                out.after[r],
                (12, before + per_round, before + per_round),
                "{who}: round {r}: every push refused and counted, by the quota"
            );
        }
        let shape: Vec<Vec<String>> = out
            .lines
            .iter()
            .map(|l| l.iter().map(|x| without_server(x)).collect())
            .collect();
        if let Some(previous) = &last {
            assert_eq!(
                &shape, previous,
                "{who}: the same lines as the other runs, old and new alike"
            );
        }
        last = Some(shape);
    });
}

/// The cap alone binds (quota as big as the cap): the same, for the cap line.
#[test]
fn qa_stepb_the_cap_line_is_one_per_minute_with_the_counters_of_its_decision_under_twelve_racing_threads()
 {
    let scenario = flood(8, 8, 4, 2, 4, 40, 2 * MINUTE);
    let per_round = (THREADS * 40) as u64;
    let mut last: Option<Vec<Vec<String>>> = None;
    both(&scenario, 12, 5, |who, out| {
        assert_eq!(out.after[0], (8, 0, 0), "{who}");
        for r in 1..=4usize {
            let lines = &out.lines[r];
            assert_eq!(lines.len(), 1, "{who}: round {r} wrote {lines:?}");
            let before = (r as u64 - 1) * per_round;
            let line = &lines[0];
            assert!(is_cap(line) && !is_quota(line), "{who}: {line}");
            assert!(
                line.ends_with(&format!("refused_total={} max_series=8", before + 1)),
                "{who}: {line}"
            );
            assert!((1..=4).contains(&server_of(line)), "{who}: {line}");
            assert_eq!(out.after[r], (8, before + per_round, 0), "{who}: round {r}");
        }
        let shape: Vec<Vec<String>> = out
            .lines
            .iter()
            .map(|l| l.iter().map(|x| without_server(x)).collect())
            .collect();
        if let Some(previous) = &last {
            assert_eq!(&shape, previous, "{who}");
        }
        last = Some(shape);
    });
}

/// ONE refused series of ONE server hammered by every thread (the same `(server, series)` key 40 times from each of twelve
/// threads, in each of four rounds): a refused series is never stored, so every push is a refusal and a decision. One line
/// per minute, with the counter of the first refusal, for the old runner and the new one; the cap alone binds.
#[test]
fn qa_stepb_one_refused_key_hammered_by_every_thread_logs_one_line_a_minute() {
    let mut scenario = flood(8, 8, 1, 8, 4, 40, 2 * MINUTE);
    for round in scenario.rounds.iter_mut().skip(1) {
        for pushes in round.iter_mut() {
            *pushes = vec![(1, "same".to_owned()); 40];
        }
    }
    let per_round = (THREADS * 40) as u64;
    both(&scenario, 20, 3, |who, out| {
        assert_eq!(out.after[0], (8, 0, 0), "{who}");
        for r in 1..=4usize {
            let before = (r as u64 - 1) * per_round;
            assert_eq!(
                out.lines[r].len(),
                1,
                "{who}: round {r}: {:?}",
                out.lines[r]
            );
            assert!(
                out.lines[r][0].ends_with(&format!("refused_total={} max_series=8", before + 1)),
                "{who}: {}",
                out.lines[r][0]
            );
            assert_eq!(server_of(&out.lines[r][0]), 1, "{who}");
            assert_eq!(out.after[r], (8, before + per_round, 0), "{who}");
        }
    });
}

/// Both reasons at once, the interleaving deciding which refusal is the first of each reason and which pushes are admitted:
/// every round starts from an EMPTY shard (the rounds are 700 s apart, the series are gone) and 12 threads push 60 new
/// series each over servers 1 to 5 (quota 3, cap 14). Per round: at most one line per reason, and one when a refusal of that
/// reason happened (no line lost, none doubled); the counters of each line lie between those of the round's first refusal
/// and those of its last; the shard ends the round full (14 series, no server over 3), consistent; and the lines the two
/// runners write have the same shape.
#[test]
fn qa_stepb_both_reasons_in_one_minute_log_one_line_each_whatever_wins_the_race() {
    let mut scenario = flood(14, 3, 5, 0, 5, 60, 700_000);
    // round 0 establishes nothing here (every round starts empty): make it a plain refusing round too
    scenario.rounds[0] = scenario.rounds[1].clone();
    both(&scenario, 15, 3, |who, out| {
        let mut prev = (0usize, 0u64, 0u64);
        for (r, round_lines) in out.lines.iter().enumerate() {
            let (series, refused, quota) = out.after[r];
            let d_refused = refused - prev.1;
            let d_quota = quota - prev.2;
            let d_cap = d_refused - d_quota;
            assert_eq!(series, 14, "{who}: round {r}: full");
            assert_eq!(
                d_refused + 14,
                (THREADS * 60) as u64,
                "{who}: round {r}: every push of a new series is admitted or refused"
            );
            let caps: Vec<&String> = round_lines.iter().filter(|l| is_cap(l)).collect();
            let quotas: Vec<&String> = round_lines.iter().filter(|l| is_quota(l)).collect();
            assert_eq!(
                round_lines.len(),
                caps.len() + quotas.len(),
                "{who}: {:?}",
                round_lines
            );
            assert_eq!(
                caps.len(),
                usize::from(d_cap > 0),
                "{who}: round {r}: {d_cap} cap refusals, lines {caps:?}"
            );
            assert_eq!(
                quotas.len(),
                usize::from(d_quota > 0),
                "{who}: round {r}: {d_quota} quota refusals, lines {quotas:?}"
            );
            let field = |line: &str, name: &str| -> u64 {
                line.split(' ')
                    .find_map(|w| w.strip_prefix(&format!("{name}=")))
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(|| panic!("{name} in {line}"))
            };
            for line in &caps {
                let at = field(line, "refused_total");
                assert!(
                    at > prev.1 && at <= refused,
                    "{who}: round {r}: the cap line says {at}, the round went from {} to {refused}: {line}",
                    prev.1
                );
            }
            for line in &quotas {
                let at = field(line, "refused_total");
                let q = field(line, "quota_refused_total");
                assert!(
                    at > prev.1 && at <= refused && q > prev.2 && q <= quota && q <= at,
                    "{who}: round {r}: {line}"
                );
            }
            prev = out.after[r];
        }
    });
}

/// Threads of one round that do NOT agree on the time (each reads its own clock, so the shard sees the time jump about
/// as the lock is won): a cap line is due again only when the shard's last line of that reason is a whole minute older than
/// the pushing clock. Thread clocks `T` and `T + 59_999`: whatever the order, ONE line per round; clocks `T` and
/// `T + 60_000`: one or two lines, two only when the earlier clock won the lock first; never more. Old and new runner alike.
#[test]
fn qa_stepb_threads_that_disagree_by_less_than_a_minute_never_make_a_second_line() {
    fn skew_less(_: usize, t: usize, base: i64) -> Option<i64> {
        Some(if t.is_multiple_of(2) {
            base
        } else {
            base + MINUTE - 1
        })
    }
    fn skew_equal(_: usize, t: usize, base: i64) -> Option<i64> {
        Some(if t.is_multiple_of(2) {
            base
        } else {
            base + MINUTE
        })
    }
    for (name, skew, most) in [
        (
            "59_999",
            skew_less as fn(usize, usize, i64) -> Option<i64>,
            1usize,
        ),
        ("60_000", skew_equal, 2),
    ] {
        let mut scenario = flood(8, 8, 4, 2, 4, 30, 2 * MINUTE);
        scenario.thread_time = skew;
        let (mut ones, mut twos) = (0, 0);
        both(&scenario, 25, 2, |who, out| {
            for (r, round_lines) in out.lines.iter().enumerate().skip(1) {
                let n = round_lines.len();
                assert!(
                    (1..=most).contains(&n),
                    "{who}: skew {name}, round {r}: {n} lines {:?}",
                    round_lines
                );
                twos += usize::from(n == 2);
                ones += usize::from(n == 1);
                // two lines are a minute apart on the pushing clocks, so their counters differ and the later has more
                if n == 2 {
                    let counters: Vec<u64> = round_lines
                        .iter()
                        .map(|l| {
                            l.split(' ')
                                .find_map(|w| w.strip_prefix("refused_total="))
                                .and_then(|v| v.parse().ok())
                                .unwrap()
                        })
                        .collect();
                    assert_ne!(counters[0], counters[1], "{who}: {:?}", round_lines);
                }
            }
        });
        eprintln!("skew {name}: {ones} rounds with one line, {twos} with two");
        if most == 1 {
            assert_eq!(twos, 0, "never a second line inside a minute");
        } else {
            // both orders of the lock were seen: the scenario really races (200 rounds, each a coin of the lock)
            assert!(
                ones > 0 && twos > 0,
                "{ones} rounds with one line, {twos} with two"
            );
        }
    }
}
