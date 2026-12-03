//! The `statsd` source (VEZHA-208 S2): a UDP listener for StatsD and DogStatsD lines, on the
//! loopback address only.
//!
//! The wire format is the public one: `name:value|type[|@sample_rate][|#tag1:v1,tag2]`, one or
//! several lines in a datagram, several values after one name (`name:1:2|ms`) for any type. Types:
//! `c` counter (scaled by `1/sample_rate`), `g` gauge (a leading `+` or `-` is a change, not a
//! value), `ms` / `h` / `d` timer, histogram, distribution (all read as timers), `s` set. A line that
//! does not parse is skipped; a datagram is read up to 8 KiB.
//!
//! BOUNDED MEMORY, DROP ON OVERFLOW. The listener keeps at most `max_series` distinct series (a name,
//! a type and a tag set; default 1000); a new series over the cap is dropped and counted (the `dropped_series`
//! point shows it), the ones it has go on. A timer keeps at most 512 values per interval (its count and
//! sum stay exact), a set at most 512 members. A series not seen for 10 runs is forgotten.
//!
//! A FLOOD HAS A BUDGET (S4a, S2 QA F-10). The listener is unauthenticated and any local process can
//! flood it; measured before this change, two senders pinned 56 % of a core (4.7 CPU s in 8.4 s) for
//! 3 499 datagrams parsed. Now a [`PacketBudget`] allows `max_packets_per_sec` datagrams a second to be
//! PARSED (default 20 000, `max_packets_per_sec` of the operator's table); the next as many are read and
//! DROPPED unparsed (counted: `dropped_series` of the run shows them), and past that the thread stops
//! reading until the second ends, so the kernel's socket buffer drops the rest at no cost to the agent.
//! The work of one second is therefore bounded, whatever is sent.
//!
//! A BIND THAT FAILED IS RETRIED (S4a, F-13): a port taken by another process when the collector is
//! switched on is tried again at a later run, after 1, 2, 4, ... 60 seconds (the backoff is measured on
//! the instant of the run, so a test moves it by hand), and the run fails with `bind` until it works.
//!
//! A metric of the definition names a stat in `expr`: `stat.name`, `prefix.*` (every stat under the
//! prefix, the rest of the name in the label `name`), optionally `:agg` for timers (`count`, `sum`,
//! `mean` (default), `min`, `max`, `p50`, `p90`, `p95`, `p99`). A counter is read as its total since the listener
//! started (`counter`), its change per second over the interval (`rate`) or its change over the
//! interval (`gauge`); a gauge as its last value; a timer as the statistic of the interval; a set
//! as the number of distinct members of the interval. `labels` is the allow-list of tags kept.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::{Source, SourceError};
use crate::adapters::declarative::binding::{
    Plan, DEFAULT_MAX_PACKETS_PER_SEC, DEFAULT_MAX_STATSD_SERIES,
};
use crate::adapters::declarative::definition::{Aggregate, MetricKind};
use crate::adapters::declarative::emit::{aggregate, pick_labels, Emitter, Groups};

pub const MAX_DATAGRAM: usize = 8192;
pub const MAX_VALUES_PER_LINE: usize = 64;
pub const MAX_NAME_BYTES: usize = 200;
/// The longest wait before a failed bind is tried again.
pub const MAX_BIND_BACKOFF: Duration = Duration::from_secs(60);
/// How long the listener's read waits before it looks at the stop flag: only a bound on how late a stop
/// that lost its wake-up datagram is noticed (a test sets it very long to prove the wake-up works).
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_millis(500);
pub const MAX_TAGS: usize = 32;
pub const TIMER_VALUES_CAP: usize = 512;
pub const SET_MEMBERS_CAP: usize = 512;
pub const IDLE_RUNS_BEFORE_FORGET: u64 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    Counter,
    Gauge,
    Timer,
    Set,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    pub name: String,
    pub kind: Kind,
    pub value: f64,
    /// A gauge change (`+3`, `-3`) rather than a value.
    pub delta: bool,
    /// The member of a set.
    pub member: Option<String>,
    pub tags: Vec<(String, String)>,
}

/// The lines of a datagram: the events they carry; lines that do not parse are counted in `bad`.
pub fn parse_packet(buf: &[u8], bad: &mut usize) -> Vec<Event> {
    let mut events = Vec::new();
    for line in buf.split(|b| *b == b'\n') {
        let line = String::from_utf8_lossy(line);
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if !parse_line(line, &mut events) {
            *bad += 1;
        }
    }
    events
}

fn parse_line(line: &str, out: &mut Vec<Event>) -> bool {
    let mut parts = line.split('|');
    let Some(head) = parts.next() else {
        return false;
    };
    let Some((name, values)) = head.split_once(':') else {
        return false;
    };
    if name.is_empty()
        || name.len() > MAX_NAME_BYTES
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    {
        return false;
    }
    let kind = match parts.next() {
        Some("c") => Kind::Counter,
        Some("g") => Kind::Gauge,
        Some("ms" | "h" | "d") => Kind::Timer,
        Some("s") => Kind::Set,
        _ => return false,
    };
    let mut rate = 1.0;
    let mut tags = Vec::new();
    for extra in parts {
        if let Some(r) = extra.strip_prefix('@') {
            match r.parse::<f64>() {
                Ok(r) if r > 0.0 && r <= 1.0 => rate = r,
                _ => return false,
            }
        } else if let Some(t) = extra.strip_prefix('#') {
            // MAX_TAGS tags a line, however many `|#` sections it has (QA round F-6)
            for tag in t.split(',').take(MAX_TAGS.saturating_sub(tags.len())) {
                let (k, v) = tag.split_once(':').unwrap_or((tag, "true"));
                if !k.is_empty() {
                    tags.push((k.to_string(), v.to_string()));
                }
            }
        }
        // anything else (a timestamp, a container id) is not read
    }
    tags.sort();
    let mut produced = 0;
    for value in values.split(':').take(MAX_VALUES_PER_LINE) {
        let event = if kind == Kind::Set {
            if value.is_empty() || value.len() > 128 {
                return false;
            }
            Event {
                name: name.to_string(),
                kind,
                value: 0.0,
                delta: false,
                member: Some(value.to_string()),
                tags: tags.clone(),
            }
        } else {
            let delta = kind == Kind::Gauge && value.starts_with(['+', '-']);
            let Ok(mut v) = value.parse::<f64>() else {
                return false;
            };
            if !v.is_finite() {
                return false;
            }
            if kind == Kind::Counter {
                v /= rate;
                // `@1e-308` scales a finite value to infinity: refused here, like an infinite value
                // (QA round F-7: it would have poisoned the series for as long as it lived)
                if !v.is_finite() {
                    return false;
                }
            }
            Event {
                name: name.to_string(),
                kind,
                value: v,
                delta,
                member: None,
                tags: tags.clone(),
            }
        };
        out.push(event);
        produced += 1;
    }
    produced > 0
}

// ── the definition's expression ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimerStat {
    Count,
    Sum,
    Mean,
    Min,
    Max,
    P50,
    P90,
    P95,
    P99,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatExpr {
    /// The stat name, or the prefix (with its trailing dot) of a wildcard.
    pub name: String,
    pub wildcard: bool,
    pub stat: Option<TimerStat>,
}

pub fn parse_expr(expr: &str) -> Result<StatExpr, String> {
    let (body, stat) =
        match expr.rsplit_once(':') {
            Some((body, agg)) => (
                body,
                Some(match agg {
                    "count" => TimerStat::Count,
                    "sum" => TimerStat::Sum,
                    "mean" => TimerStat::Mean,
                    "min" => TimerStat::Min,
                    "max" => TimerStat::Max,
                    "p50" => TimerStat::P50,
                    "p90" => TimerStat::P90,
                    "p95" => TimerStat::P95,
                    "p99" => TimerStat::P99,
                    _ => return Err(
                        "the statistic after : is count, sum, mean, min, max, p50, p90, p95 or p99"
                            .into(),
                    ),
                }),
            ),
            None => (expr, None),
        };
    let (name, wildcard) = match body.strip_suffix(".*") {
        Some(prefix) => (format!("{prefix}."), true),
        None => (body.to_string(), false),
    };
    let stem = if wildcard {
        &name[..name.len() - 1]
    } else {
        &name[..]
    };
    if stem.is_empty()
        || name.len() > MAX_NAME_BYTES
        || !stem
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    {
        return Err("a stat name is letters, digits, _ . - (a trailing .* is a prefix)".into());
    }
    Ok(StatExpr {
        name,
        wildcard,
        stat,
    })
}

impl StatExpr {
    /// The rest of the stat's name when it matches: `""` for an exact match.
    fn matches<'a>(&self, stat: &'a str) -> Option<&'a str> {
        if self.wildcard {
            stat.strip_prefix(self.name.as_str())
                .filter(|rest| !rest.is_empty())
        } else {
            (stat == self.name).then_some("")
        }
    }
}

// ── the aggregator ───────────────────────────────────────────────────────────────────────────────

type SeriesId = (String, Kind, Vec<(String, String)>);

#[derive(Default)]
struct Series {
    counter_total: f64,
    counter_interval: f64,
    gauge: f64,
    timer: Vec<f64>,
    timer_count: u64,
    timer_sum: f64,
    set: HashSet<u64>,
    last_seen: u64,
}

pub struct Aggregator {
    series: HashMap<SeriesId, Series>,
    max_series: usize,
    pub dropped_events: u64,
    pub bad_lines: u64,
    /// The number of drains so far.
    seq: u64,
}

/// One series as a drain reports it.
#[derive(Debug, Clone)]
pub struct View {
    pub name: String,
    pub kind: Kind,
    pub tags: Vec<(String, String)>,
    pub counter_total: f64,
    pub counter_interval: f64,
    pub gauge: f64,
    pub timer: Vec<f64>,
    pub timer_count: u64,
    pub timer_sum: f64,
    pub set_count: usize,
}

impl Aggregator {
    pub fn new(max_series: usize) -> Self {
        Self {
            series: HashMap::new(),
            max_series,
            dropped_events: 0,
            bad_lines: 0,
            seq: 0,
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.series.len()
    }

    /// The sum of every counter's total so far, without a drain (a drain ages series: a test that polls
    /// must not make the series it is counting forgettable).
    #[cfg(test)]
    pub fn counters_total(&self) -> f64 {
        self.series.values().map(|s| s.counter_total).sum()
    }

    pub fn ingest(&mut self, event: Event) {
        let id = (event.name, event.kind, event.tags);
        if !self.series.contains_key(&id) && self.series.len() >= self.max_series {
            self.dropped_events += 1;
            return;
        }
        let s = self.series.entry(id).or_default();
        s.last_seen = self.seq;
        match event.kind {
            Kind::Counter => {
                add_finite(&mut s.counter_total, event.value);
                add_finite(&mut s.counter_interval, event.value);
            }
            Kind::Gauge => {
                if event.delta {
                    add_finite(&mut s.gauge, event.value);
                } else {
                    s.gauge = event.value;
                }
            }
            Kind::Timer => {
                s.timer_count += 1;
                add_finite(&mut s.timer_sum, event.value);
                if s.timer.len() < TIMER_VALUES_CAP {
                    s.timer.push(event.value);
                }
            }
            Kind::Set => {
                if s.set.len() < SET_MEMBERS_CAP {
                    if let Some(member) = event.member {
                        let mut h = std::collections::hash_map::DefaultHasher::new();
                        member.hash(&mut h);
                        s.set.insert(h.finish());
                    }
                }
            }
        }
    }

    /// The end of an interval: every series as it stands, the interval parts reset, the series that
    /// have not been seen for [`IDLE_RUNS_BEFORE_FORGET`] drains forgotten.
    pub fn drain(&mut self) -> Vec<View> {
        self.seq += 1;
        let seq = self.seq;
        let mut views = Vec::with_capacity(self.series.len());
        for ((name, kind, tags), s) in &mut self.series {
            views.push(View {
                name: name.clone(),
                kind: *kind,
                tags: tags.clone(),
                counter_total: s.counter_total,
                counter_interval: s.counter_interval,
                gauge: s.gauge,
                timer: std::mem::take(&mut s.timer),
                timer_count: std::mem::take(&mut s.timer_count),
                timer_sum: std::mem::take(&mut s.timer_sum),
                set_count: s.set.len(),
            });
            s.counter_interval = 0.0;
            s.set.clear();
        }
        self.series
            .retain(|_, s| seq.saturating_sub(s.last_seen) <= IDLE_RUNS_BEFORE_FORGET);
        views
    }
}

/// `total += value`, unless the sum would not be a finite number: two values of 1e308 must not turn a
/// series into infinity for good (an infinite total is never emitted, and nothing brings it back).
fn add_finite(total: &mut f64, value: f64) {
    let sum = *total + value;
    if sum.is_finite() {
        *total = sum;
    }
}

fn timer_value(view: &View, stat: TimerStat) -> Option<f64> {
    if view.timer_count == 0 {
        return None;
    }
    let mut sorted = view.timer.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let percentile = |p: f64| -> f64 {
        let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
        sorted[rank.clamp(1, sorted.len()) - 1]
    };
    Some(match stat {
        TimerStat::Count => view.timer_count as f64,
        TimerStat::Sum => view.timer_sum,
        TimerStat::Mean => view.timer_sum / view.timer_count as f64,
        TimerStat::Min => sorted[0],
        TimerStat::Max => sorted[sorted.len() - 1],
        TimerStat::P50 => percentile(50.0),
        TimerStat::P90 => percentile(90.0),
        TimerStat::P95 => percentile(95.0),
        TimerStat::P99 => percentile(99.0),
    })
}

// ── the packet budget ────────────────────────────────────────────────────────────────────────────

/// What the listener does with the datagram it has just read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admit {
    /// Parse it.
    Parse,
    /// Drop it unparsed (counted).
    Drop,
    /// The second's allowance is used up: stop reading for this long (the kernel drops what arrives).
    Sleep(Duration),
}

/// The per-second datagram budget (see the module text). A pure bookkeeping on the instants it is given,
/// so the tests move the clock by hand.
#[derive(Debug, Clone)]
pub struct PacketBudget {
    per_sec: u32,
    window_start: Instant,
    parsed: u32,
    dropped: u32,
}

impl PacketBudget {
    pub fn new(per_sec: u32, now: Instant) -> Self {
        Self {
            per_sec: per_sec.max(1),
            window_start: now,
            parsed: 0,
            dropped: 0,
        }
    }

    /// The decision for one datagram read at `now`.
    pub fn admit(&mut self, now: Instant) -> Admit {
        let age = now.saturating_duration_since(self.window_start);
        if age >= Duration::from_secs(1) {
            self.window_start = now;
            self.parsed = 0;
            self.dropped = 0;
        }
        if self.parsed < self.per_sec {
            self.parsed += 1;
            return Admit::Parse;
        }
        // over the allowance: as many again are read and dropped unparsed (a read is cheap, a parse and a
        // lock are not), then the thread rests until the window ends
        if self.dropped < self.per_sec {
            self.dropped += 1;
            return Admit::Drop;
        }
        let left =
            Duration::from_secs(1).saturating_sub(now.saturating_duration_since(self.window_start));
        Admit::Sleep(left.max(Duration::from_millis(1)))
    }

    /// The window has datagrams over the allowance in it.
    pub fn over(&self) -> bool {
        self.parsed >= self.per_sec && self.dropped > 0
    }
}

/// The wait before the `failures`-th failed bind is tried again: 1, 2, 4, ... seconds, at most 60.
pub fn bind_backoff(failures: u32) -> Duration {
    let secs = 1u64 << failures.saturating_sub(1).min(6);
    Duration::from_secs(secs).min(MAX_BIND_BACKOFF)
}

#[derive(Default)]
struct BindRetry {
    failures: u32,
    next_try: Option<Instant>,
}

// ── the source ───────────────────────────────────────────────────────────────────────────────────

struct Metric {
    name: String,
    expr: StatExpr,
    kind: MetricKind,
    labels: Vec<String>,
    aggregate: Aggregate,
}

struct Worker {
    stop: Arc<AtomicBool>,
    handle: JoinHandle<()>,
    local: SocketAddr,
}

pub struct StatsdSource {
    listen: SocketAddr,
    metrics: Vec<Metric>,
    /// The names the definition reads: a line about any other stat is not kept (it would only take a
    /// series from the ones that are wanted).
    wanted: Arc<Vec<StatExpr>>,
    shared: Arc<Mutex<Aggregator>>,
    worker: Mutex<Option<Worker>>,
    bind_failed: AtomicBool,
    /// The collector is switched on (`start` was called and `stop` was not): a missing listener is then
    /// a bind to retry, not a collector that was never started.
    switched_on: AtomicBool,
    retry: Mutex<BindRetry>,
    last_drain: Mutex<Option<Instant>>,
    started_at: Mutex<Option<Instant>>,
    /// Datagrams taken by the listener (a counter for the tests and the probe).
    pub datagrams: Arc<AtomicU64>,
    /// Datagrams read and dropped unparsed by the packet budget, since the last run.
    pub budget_dropped: Arc<AtomicU64>,
    max_packets_per_sec: u32,
    read_timeout: Duration,
}

impl StatsdSource {
    pub fn new(plan: &Plan) -> Result<Self, String> {
        let listen: SocketAddr = plan
            .binding
            .listen
            .as_deref()
            .ok_or("a statsd collector needs listen = \"127.0.0.1:<port>\"")?
            .parse()
            .map_err(|_| "listen must be an IP address and a port, such as 127.0.0.1:8125")?;
        if !listen.ip().is_loopback() {
            return Err("listen must be a loopback address (127.0.0.1 or ::1): the listener is for this machine only".into());
        }
        let mut metrics = Vec::new();
        for (name, m) in &plan.definition.metrics {
            metrics.push(Metric {
                name: name.clone(),
                expr: parse_expr(&m.expr)?,
                kind: m.kind,
                labels: m.labels.names().to_vec(),
                aggregate: m.aggregate,
            });
        }
        let max_series = plan.binding.max_series.unwrap_or(DEFAULT_MAX_STATSD_SERIES);
        let wanted = Arc::new(metrics.iter().map(|m: &Metric| m.expr.clone()).collect());
        Ok(Self {
            listen,
            wanted,
            metrics,
            shared: Arc::new(Mutex::new(Aggregator::new(max_series))),
            worker: Mutex::new(None),
            bind_failed: AtomicBool::new(false),
            switched_on: AtomicBool::new(false),
            retry: Mutex::new(BindRetry::default()),
            last_drain: Mutex::new(None),
            started_at: Mutex::new(None),
            datagrams: Arc::new(AtomicU64::new(0)),
            budget_dropped: Arc::new(AtomicU64::new(0)),
            max_packets_per_sec: plan
                .binding
                .max_packets_per_sec
                .unwrap_or(DEFAULT_MAX_PACKETS_PER_SEC),
            read_timeout: DEFAULT_READ_TIMEOUT,
        })
    }

    /// The listener's read timeout, replaced (a test makes it an hour: only the wake-up of `stop` can end
    /// the read in time).
    #[cfg(test)]
    pub fn with_read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = timeout;
        self
    }

    /// Switch on, as `start` does, with the instant the backoff of a failed bind starts from.
    pub fn start_at(&self, now: Instant) {
        self.switched_on.store(true, Ordering::Release);
        let mut worker = self.worker.lock().unwrap_or_else(|e| e.into_inner());
        if worker.is_some() {
            return;
        }
        self.bind(&mut worker, now);
    }

    /// Try to bind and start the listener; on failure remember when to try again.
    fn bind(&self, worker: &mut Option<Worker>, now: Instant) {
        let fail = |this: &Self| {
            this.bind_failed.store(true, Ordering::Release);
            let mut retry = this.retry.lock().unwrap_or_else(|e| e.into_inner());
            retry.failures = retry.failures.saturating_add(1);
            retry.next_try = Some(now + bind_backoff(retry.failures));
        };
        let socket = match UdpSocket::bind(self.listen) {
            Ok(s) => s,
            Err(_) => {
                fail(self);
                tracing::warn!(
                    "statsd listener could not bind its address: it is tried again later"
                );
                return;
            }
        };
        let Ok(local) = socket.local_addr() else {
            fail(self);
            return;
        };
        let _ = socket.set_read_timeout(Some(self.read_timeout));
        let stop = Arc::new(AtomicBool::new(false));
        let shared = Arc::clone(&self.shared);
        let datagrams = Arc::clone(&self.datagrams);
        let dropped = Arc::clone(&self.budget_dropped);
        let flag = Arc::clone(&stop);
        let wanted = Arc::clone(&self.wanted);
        let per_sec = self.max_packets_per_sec;
        let handle = std::thread::Builder::new()
            .name("vezha-statsd".into())
            .spawn(move || listen_loop(socket, flag, shared, datagrams, dropped, wanted, per_sec));
        match handle {
            Ok(handle) => {
                self.bind_failed.store(false, Ordering::Release);
                *self.retry.lock().unwrap_or_else(|e| e.into_inner()) = BindRetry::default();
                *self.started_at.lock().unwrap_or_else(|e| e.into_inner()) = Some(now);
                *self.last_drain.lock().unwrap_or_else(|e| e.into_inner()) = None;
                *worker = Some(Worker {
                    stop,
                    handle,
                    local,
                });
            }
            Err(_) => fail(self),
        }
    }

    /// The address the listener is bound to (after `start`).
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.worker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|w| w.local)
    }

    #[cfg(test)]
    pub fn aggregator(&self) -> Arc<Mutex<Aggregator>> {
        Arc::clone(&self.shared)
    }

    /// The mapping of a drain into points.
    pub fn map(&self, views: &[View], elapsed: f64, em: &mut Emitter) {
        for metric in &self.metrics {
            let mut groups: Groups = BTreeMap::new();
            for view in views {
                let Some(rest) = metric.expr.matches(&view.name) else {
                    continue;
                };
                let value = match (view.kind, metric.expr.stat) {
                    (Kind::Counter, None) => match metric.kind {
                        MetricKind::Counter => Some(view.counter_total),
                        MetricKind::Rate if elapsed > 0.0 => Some(view.counter_interval / elapsed),
                        MetricKind::Rate => None,
                        MetricKind::Gauge => Some(view.counter_interval),
                    },
                    (Kind::Gauge, None) => Some(view.gauge),
                    (Kind::Set, None) => Some(view.set_count as f64),
                    (Kind::Timer, stat) => {
                        let stat = stat.unwrap_or(TimerStat::Mean);
                        timer_value(view, stat).map(|v| {
                            if metric.kind == MetricKind::Rate
                                && matches!(stat, TimerStat::Count | TimerStat::Sum)
                                && elapsed > 0.0
                            {
                                v / elapsed
                            } else {
                                v
                            }
                        })
                    }
                    _ => None,
                };
                let Some(value) = value else {
                    continue;
                };
                let mut labels = pick_labels(&view.tags, &metric.labels);
                if metric.expr.wildcard {
                    labels.push(("name".to_string(), rest.to_string()));
                    labels.sort();
                }
                groups.entry(labels).or_default().push(value);
            }
            for (labels, values) in groups {
                em.emit(&metric.name, &labels, aggregate(metric.aggregate, &values));
            }
        }
    }
}

impl Source for StatsdSource {
    fn run(&self, em: &mut Emitter, started: Instant) -> Result<(), SourceError> {
        // a listener that is switched on and is not there is a bind that failed: tried again when its
        // backoff is over (S4a F-13)
        if self.switched_on.load(Ordering::Acquire) && self.local_addr().is_none() {
            let due = self
                .retry
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .next_try
                .is_none_or(|t| started >= t);
            if due {
                let mut worker = self.worker.lock().unwrap_or_else(|e| e.into_inner());
                if worker.is_none() {
                    self.bind(&mut worker, started);
                }
            }
        }
        if self.bind_failed.load(Ordering::Acquire) {
            return Err(SourceError("bind"));
        }
        if self.local_addr().is_none() {
            return Err(SourceError("not_running"));
        }
        let elapsed = {
            let mut last = self.last_drain.lock().unwrap_or_else(|e| e.into_inner());
            let origin = last
                .or(*self.started_at.lock().unwrap_or_else(|e| e.into_inner()))
                .unwrap_or(started);
            *last = Some(started);
            started.saturating_duration_since(origin).as_secs_f64()
        };
        let (views, dropped) = {
            let mut agg = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            let views = agg.drain();
            let dropped = std::mem::take(&mut agg.dropped_events);
            (views, dropped)
        };
        self.map(&views, elapsed, em);
        em.dropped += dropped as usize + self.budget_dropped.swap(0, Ordering::AcqRel) as usize;
        Ok(())
    }

    fn start(&self) {
        self.start_at(Instant::now());
    }

    fn stop(&self) {
        self.switched_on.store(false, Ordering::Release);
        *self.retry.lock().unwrap_or_else(|e| e.into_inner()) = BindRetry::default();
        self.bind_failed.store(false, Ordering::Release);
        let worker = self.worker.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(worker) = worker {
            worker.stop.store(true, Ordering::Release);
            // wake the thread out of its read at once, so that the socket is closed when this returns
            if let Ok(waker) = UdpSocket::bind("127.0.0.1:0") {
                let _ = waker.send_to(b"", worker.local);
            }
            let _ = worker.handle.join();
        }
        let mut agg = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        let max = agg.max_series;
        *agg = Aggregator::new(max);
    }
}

/// Wait `total`, looking at the stop flag every 20 ms.
fn rest_unless_stopped(total: Duration, stop: &AtomicBool) {
    let end = Instant::now() + total;
    while !stop.load(Ordering::Acquire) {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        std::thread::sleep(left.min(Duration::from_millis(20)));
    }
}

fn listen_loop(
    socket: UdpSocket,
    stop: Arc<AtomicBool>,
    shared: Arc<Mutex<Aggregator>>,
    datagrams: Arc<AtomicU64>,
    budget_dropped: Arc<AtomicU64>,
    wanted: Arc<Vec<StatExpr>>,
    per_sec: u32,
) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    let mut budget = PacketBudget::new(per_sec, Instant::now());
    let mut warned = false;
    while !stop.load(Ordering::Acquire) {
        match socket.recv_from(&mut buf) {
            Ok((n, _)) => {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                datagrams.fetch_add(1, Ordering::Relaxed);
                match budget.admit(Instant::now()) {
                    Admit::Parse => {}
                    Admit::Drop => {
                        budget_dropped.fetch_add(1, Ordering::Relaxed);
                        if !warned {
                            warned = true;
                            tracing::warn!(
                                per_sec,
                                "statsd listener over its datagram budget: datagrams are dropped"
                            );
                        }
                        continue;
                    }
                    Admit::Sleep(left) => {
                        budget_dropped.fetch_add(1, Ordering::Relaxed);
                        rest_unless_stopped(left, &stop);
                        continue;
                    }
                }
                if warned && !budget.over() {
                    // a new window that is not over the budget: say it again if it recurs
                    warned = false;
                }
                let mut bad = 0;
                let events = parse_packet(&buf[..n], &mut bad);
                let mut agg = shared.lock().unwrap_or_else(|e| e.into_inner());
                agg.bad_lines += bad as u64;
                for event in events {
                    if wanted.iter().any(|w| w.matches(&event.name).is_some()) {
                        agg.ingest(event);
                    }
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}
