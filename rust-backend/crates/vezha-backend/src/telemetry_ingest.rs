//! Ingress validation of the telemetry an agent sends over its gRPC stream (VEZHA-172).
//!
//! The agent behind a stream is authenticated (or, for a legacy server, merely claims an id),
//! never trusted: what it reports is checked here BEFORE the sample is held by the hub, put in
//! Redis and published to NATS for the alert evaluator and the metrics database. Four rules,
//! each a small piece with no I/O, no lock and no clock of its own, so that each is a unit test:
//!
//! 1. [`filter_metrics`]: a metric whose value is not finite (NaN, +Inf, -Inf) is dropped, alone:
//!    the rest of the sample goes on. JSON has no NaN, so the evaluator could not read a sample
//!    that carried one and every valid metric of it was lost with it.
//! 2. [`filter_metrics`]: a metric in the reserved licence namespace is dropped (see
//!    [`is_reserved_metric_key`]). Only the backend computes `license.*` (the hub adds the cached
//!    `license.days_until_expiry` AFTER this filter, and the evaluator adds its own): an agent that
//!    reported one had it stored next to the real one and could feed alert rules with a licence
//!    state it made up.
//! 3. [`SequenceGuard`]: within ONE stream the sequence number must increase. A repeat or a lower
//!    number is a duplicate or a replay and the whole frame is dropped; a gap is accepted (the
//!    agent skips ticks while it is busy, and a restart is a new stream, not a gap).
//! 4. [`TokenBucket`]: a per-stream rate limit, so that one agent cannot make the ingress, NATS
//!    and the metrics database do the work of thousands of agents.
//!
//! 5. Shape and size ([`filter_metrics`], [`filter_lists`], the `MAX_*` constants and
//!    [`NATS_METRICS_BUDGET_BYTES`]): a metric key or label that is too long or has a control
//!    character (a NUL fails the whole `INSERT` of a sample in Postgres), too many metrics, or more
//!    JSON than one NATS message holds (the publish was dropped silently, so the whole sample
//!    was lost), too many entries in a list, a non-finite number in a list entry. The excess is
//!    dropped and counted like the rest; the limits are above what a real agent sends.
//!
//! [`StreamIngest`] ties the three per-stream pieces together and is what the stream's read loop
//! owns. Nothing here ever ends a stream: a frame (or a value) that fails a rule is dropped,
//! counted in [`TelemetryIngestCounters`] and written to the log without any value (a metric
//! name or value is agent-controlled text; only counts are logged), at most one line per
//! [`LOG_WINDOW`] per stream.
//!
//! # What the constants mean
//!
//! The real agent sends one sample per second (`agent/src/grpc/stream.rs`) and numbers them from
//! 1 for every stream. The limit is [`RATE_PER_SECOND`] sustained with a burst of [`BURST`]: five
//! times the real agent's rate, and a burst that covers an agent catching up after a stall (the
//! timer of the agent is `MissedTickBehavior::Delay`, so it does not even catch up), a slow
//! network that delivers a backlog at once, or a few hand-sent samples, but not 300 frames
//! back to back.
//!
//! # How a reconnect resets the expectation
//!
//! The [`SequenceGuard`] and the [`TokenBucket`] live in the state of one stream's read loop. A
//! reconnect (a new stream, whether the old one ended or was evicted) starts with new ones: the
//! first frame of a stream is accepted whatever its sequence number (the real agent starts again
//! at 1) and the bucket starts full. Nothing is remembered per server across streams, so an agent
//! that restarts is never locked out by its previous life. The price: an agent that reconnects
//! after every frame is not limited by this module (the connection side is limited by the
//! handshake and the flap breaker of the hub, not here).

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::time::Instant;

use crate::proto::v1 as grpc;

/// Samples per second one stream may send for ever (the real agent sends 1).
pub(crate) const RATE_PER_SECOND: u32 = 5;

/// How many samples one stream may send at once after being idle: the capacity of the bucket.
pub(crate) const BURST: u32 = 30;

/// The least time between two log lines of one stream about what it had dropped.
pub(crate) const LOG_WINDOW: Duration = Duration::from_secs(10);

/// The most metrics one sample may carry. The real agent sends tens (a 512-core host with every
/// collector on, a few thousand); web statistics add 7 per virtual host. Over the cap the first
/// [`MAX_METRICS_PER_SAMPLE`] (the system metrics come first, the web ones last) are kept and the
/// rest is dropped and counted. The bytes of the metrics are limited as well, see
/// [`NATS_METRICS_BUDGET_BYTES`], and that is the limit that binds first for metrics with labels.
pub(crate) const MAX_METRICS_PER_SAMPLE: usize = 10_000;

/// The most bytes (an estimate of their JSON) the metrics of one sample may take. The metrics are
/// published to NATS as one JSON message, and a NATS server takes a message of at most
/// `max_payload` bytes, 1 MiB by default (the stack does not change it): the client refuses a
/// bigger one and the publish was dropped without a trace, so a sample over it never reached the
/// evaluator or the metrics database. The budget leaves the rest of the megabyte to the envelope
/// (server id, session id, sequence) and to the backend's own licence metric. The metrics over
/// the budget (the last ones) are dropped and counted instead. The agent puts the system metrics
/// (cpu, memory, network, disk, filesystem, certificates) first and the web ones last
/// (`collect_telemetry_sample`), so what is cut is the tail of the web metrics of a host with
/// thousands of virtual hosts, never the system metrics; no reordering is done here.
/// The other publishers on NATS (tunnel frames, incident events, config relay) are not covered by
/// this budget: events and config are a few hundred bytes, a tunnel frame is whatever the agent
/// sends (a VNC JPEG frame, terminal output chunks), see the note in TESTING.md.
pub(crate) const NATS_METRICS_BUDGET_BYTES: usize = 900_000;

/// The longest session id in bytes (the agent sends a UUID); it is part of the NATS message, and the
/// evaluator keeps a copy of it in the in-memory window of every series it windows
/// (`alert_window`: up to this many bytes per series, which is the largest part of the per-series
/// memory when it is long). A frame with a longer one is dropped whole.
pub(crate) const MAX_SESSION_ID_BYTES: usize = 256;

/// The most entries of each list of a sample (process groups, process entries, services,
/// containers, web statistics, stream web): the agent caps process entries at 2 000 and keeps
/// `topn` (default 50) groups, a node with a thousand containers or units is the extreme real case.
pub(crate) const MAX_LIST_ENTRIES: usize = 5_000;

/// The most metrics of ONE process group (the agent sends under ten).
pub(crate) const MAX_METRICS_PER_GROUP: usize = 100;

/// The longest metric key in bytes. A key becomes a row of `metric_samples` and, when a rule names
/// it, the key of an evaluator window in memory (`alert_window`); the longest the agent sends is
/// about 40.
pub(crate) const MAX_METRIC_KEY_BYTES: usize = 256;

/// The most labels of one metric or process group (the agent sends at most seven: the
/// certificate metrics).
pub(crate) const MAX_LABELS: usize = 32;

/// The longest label name in bytes.
pub(crate) const MAX_LABEL_KEY_BYTES: usize = 128;

/// The longest label value in bytes: a path is at most 4 096 (`PATH_MAX`, the `path` label of the
/// certificate metrics and the mount point of a filesystem), a certificate subject is shorter.
pub(crate) const MAX_LABEL_VALUE_BYTES: usize = 4_096;

/// The longest process group id in bytes.
pub(crate) const MAX_GROUP_ID_BYTES: usize = 1_024;

/// The names a metric of an agent may not have: the licence namespace, in its two spellings
/// (the code and the metric use `license`, prose and some users write `licence`).
const RESERVED_PREFIXES: [&str; 2] = ["license.", "licence."];

/// Whether `key` is in the reserved licence namespace and so may only come from the backend.
///
/// Reserved: the key with surrounding whitespace removed, compared ASCII case-insensitively, is
/// `license` or `licence` or starts with `license.` or `licence.`. So `license.days_until_expiry`,
/// `LICENSE.x`, `Licence.Anything` and ` license.x ` are reserved, and `licensed.users`,
/// `license_total` and `my.license.x` are not (they are not in the namespace, and no alert rule
/// of the licence reads them: rules compare the key exactly). Whitespace and case are folded
/// so that a variant that a lenient consumer (a UI grouping by prefix, a future case-insensitive
/// rule) might still read as `license.*` cannot slip through.
pub(crate) fn is_reserved_metric_key(key: &str) -> bool {
    let key = key.trim();
    let head = |prefix: &str| {
        key.get(..prefix.len())
            .is_some_and(|h| h.eq_ignore_ascii_case(prefix))
    };
    RESERVED_PREFIXES.iter().any(|p| head(p))
        || key.eq_ignore_ascii_case("license")
        || key.eq_ignore_ascii_case("licence")
}

/// What [`filter_metrics`] removed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct FilterReport {
    /// Metrics dropped because their value was NaN or infinite.
    pub non_finite: u64,
    /// Metrics dropped because their name is in the reserved licence namespace.
    pub reserved: u64,
    /// Metrics, groups or entries dropped because a key, a label or a text is not acceptable (too
    /// long, too many labels, a control character in a metric key: a NUL makes the whole
    /// `INSERT` of the sample fail in Postgres, so it would take the valid metrics with it).
    pub malformed: u64,
    /// Metrics or entries dropped because the sample or its list was over its cap.
    pub over_limit: u64,
}

impl FilterReport {
    fn add(&mut self, other: FilterReport) {
        self.non_finite += other.non_finite;
        self.reserved += other.reserved;
        self.malformed += other.malformed;
        self.over_limit += other.over_limit;
    }
}

/// Whether a label set is acceptable: at most [`MAX_LABELS`] labels, names and values within
/// their lengths.
fn labels_ok(labels: &std::collections::HashMap<String, String>) -> bool {
    labels.len() <= MAX_LABELS
        && labels
            .iter()
            .all(|(k, v)| k.len() <= MAX_LABEL_KEY_BYTES && v.len() <= MAX_LABEL_VALUE_BYTES)
}

/// Whether a metric key is acceptable: within [`MAX_METRIC_KEY_BYTES`] and without a control
/// character (NUL, newline, ...: no real metric name has one).
fn metric_key_ok(key: &str) -> bool {
    key.len() <= MAX_METRIC_KEY_BYTES && !key.chars().any(char::is_control)
}

/// Whether a metric point is acceptable as to its text (key and labels).
fn point_text_ok(m: &grpc::MetricPoint) -> bool {
    metric_key_ok(&m.metric_key) && labels_ok(&m.labels)
}

/// Removes, in place and keeping the order of the rest, every metric with a non-finite value,
/// every metric with a reserved name and every metric with an unacceptable key or label set, then
/// keeps the first [`MAX_METRICS_PER_SAMPLE`] of what is left. A metric that is several of these
/// counts once, in the order reserved, malformed, non-finite.
pub(crate) fn filter_metrics(metrics: &mut Vec<grpc::MetricPoint>) -> FilterReport {
    let mut report = FilterReport::default();
    metrics.retain(|m| {
        if is_reserved_metric_key(&m.metric_key) {
            report.reserved += 1;
            false
        } else if !point_text_ok(m) {
            report.malformed += 1;
            false
        } else if !m.value.is_finite() {
            report.non_finite += 1;
            false
        } else {
            true
        }
    });
    if metrics.len() > MAX_METRICS_PER_SAMPLE {
        report.over_limit += (metrics.len() - MAX_METRICS_PER_SAMPLE) as u64;
        metrics.truncate(MAX_METRICS_PER_SAMPLE);
    }
    let mut used = 0usize;
    let keep = metrics
        .iter()
        .take_while(|m| {
            used = used.saturating_add(published_size(m));
            used <= NATS_METRICS_BUDGET_BYTES
        })
        .count();
    if keep < metrics.len() {
        report.over_limit += (metrics.len() - keep) as u64;
        metrics.truncate(keep);
    }
    report
}

/// The length of `text` as a JSON string body, counting an escape the way `serde_json` writes it
/// (`"` and `\` two bytes, a control character six, anything else as it is).
fn json_len(text: &str) -> usize {
    text.bytes()
        .map(|b| match b {
            b'"' | b'\\' => 2,
            0..=0x1f => 6,
            _ => 1,
        })
        .sum()
}

/// What one metric takes in the JSON message to NATS (`publish_telemetry_to_nats`): the fixed
/// text and the longest number (about 70 bytes), the key, and each label with its quotes, colon
/// and comma.
fn published_size(m: &grpc::MetricPoint) -> usize {
    let labels: usize = m
        .labels
        .iter()
        .map(|(k, v)| json_len(k) + json_len(v) + 6)
        .sum();
    70 + json_len(&m.metric_key) + labels
}

/// Keeps the first `max` of `list`, returning how many were cut off.
fn cap<T>(list: &mut Vec<T>, max: usize) -> u64 {
    let cut = list.len().saturating_sub(max);
    list.truncate(max);
    cut as u64
}

/// Applies the same policy to the lists of a sample that are not metrics (they are not published
/// to the evaluator, but the hub holds them, Redis stores them and the live stream shows them, and
/// a NaN in one is `null` in the live JSON): each list is cut to [`MAX_LIST_ENTRIES`], an entry
/// with a non-finite number is dropped whole (a number cannot be dropped alone from a fixed
/// record), a process group has its non-finite and malformed metrics dropped (at most
/// [`MAX_METRICS_PER_GROUP`] kept) and is itself dropped when its id or labels are unacceptable.
pub(crate) fn filter_lists(sample: &mut grpc::TelemetrySample) -> FilterReport {
    let mut report = FilterReport::default();

    report.over_limit += cap(&mut sample.process_groups, MAX_LIST_ENTRIES);
    sample.process_groups.retain_mut(|g| {
        if g.group_id.len() > MAX_GROUP_ID_BYTES || !labels_ok(&g.labels) {
            report.malformed += 1;
            return false;
        }
        g.metrics.retain(|m| {
            if !point_text_ok(m) {
                report.malformed += 1;
                false
            } else if !m.value.is_finite() {
                report.non_finite += 1;
                false
            } else {
                true
            }
        });
        report.over_limit += cap(&mut g.metrics, MAX_METRICS_PER_GROUP);
        true
    });

    report.over_limit += cap(&mut sample.process_entries, MAX_LIST_ENTRIES);
    sample.process_entries.retain(|p| {
        let ok = [
            p.cpu_pct,
            p.rss_mib,
            p.virt_mib,
            p.read_bytes_sec,
            p.write_bytes_sec,
        ]
        .iter()
        .all(|v| v.is_finite());
        report.non_finite += u64::from(!ok);
        ok
    });

    report.over_limit += cap(&mut sample.containers, MAX_LIST_ENTRIES);
    sample.containers.retain(|c| {
        let ok = [
            c.cpu_pct,
            c.memory_mib,
            c.memory_limit_mib,
            c.read_kib_s,
            c.write_kib_s,
        ]
        .iter()
        .all(|v| v.is_finite());
        report.non_finite += u64::from(!ok);
        ok
    });

    report.over_limit += cap(&mut sample.services, MAX_LIST_ENTRIES);

    report.over_limit += cap(&mut sample.web_stats, MAX_LIST_ENTRIES);
    sample.web_stats.retain(|w| {
        let ok = w.avg_response_time_ms.is_finite()
            && w.top_by_count
                .iter()
                .chain(&w.top_by_time)
                .all(|u| u.avg_time_ms.is_finite());
        report.non_finite += u64::from(!ok);
        ok
    });

    report.over_limit += cap(&mut sample.stream_web, MAX_LIST_ENTRIES);
    sample.stream_web.retain(|w| {
        let ok = w.error_rate_pct.is_finite()
            && w.worst_error_rate_pct.is_finite()
            && w.top_offenders.iter().all(|o| o.error_rate_pct.is_finite());
        report.non_finite += u64::from(!ok);
        ok
    });

    report
}

/// What the [`SequenceGuard`] says about a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SequenceVerdict {
    /// Higher than the last accepted number of the stream (or the first of the stream).
    Accept,
    /// Equal to the last accepted number: the same frame again.
    Duplicate,
    /// Lower than the last accepted number: an old frame again.
    Replay,
}

/// The ordering rule of the sequence numbers of one stream: strictly increasing, gaps allowed.
/// A new guard (a new stream) accepts any first number.
#[derive(Debug, Default)]
pub(crate) struct SequenceGuard {
    last: Option<u64>,
}

impl SequenceGuard {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Looks at the next frame's number; only an accepted number moves the expectation.
    pub(crate) fn observe(&mut self, seq: u64) -> SequenceVerdict {
        match self.last {
            Some(last) if seq == last => SequenceVerdict::Duplicate,
            Some(last) if seq < last => SequenceVerdict::Replay,
            _ => {
                self.last = Some(seq);
                SequenceVerdict::Accept
            }
        }
    }
}

/// A token bucket with whole-token and millisecond arithmetic (no floats: no drift, and the
/// same answer on every platform). The CLOCK IS INJECTED: every call takes `now`, so a test
/// builds its own timeline from one `Instant` plus durations, and the stream tests drive it
/// with the paused tokio clock. A `now` earlier than the previous one (it never happens with a
/// monotonic clock) counts as no time passed.
#[derive(Debug)]
pub(crate) struct TokenBucket {
    /// Thousandths of a token: a token is 1000, so a rate of N per second refills N per ms.
    millis: u64,
    capacity_millis: u64,
    per_second: u64,
    last: Instant,
}

impl TokenBucket {
    /// A full bucket of `burst` tokens that refills `per_second` tokens per second, as of `now`.
    pub(crate) fn new(per_second: u32, burst: u32, now: Instant) -> Self {
        let capacity_millis = u64::from(burst) * 1000;
        Self {
            millis: capacity_millis,
            capacity_millis,
            per_second: u64::from(per_second),
            last: now,
        }
    }

    /// The bucket of production: [`RATE_PER_SECOND`] sustained, [`BURST`] at once.
    pub(crate) fn standard(now: Instant) -> Self {
        Self::new(RATE_PER_SECOND, BURST, now)
    }

    /// Takes one token if there is one (refilling first); `false`: the frame is over the limit.
    pub(crate) fn try_take(&mut self, now: Instant) -> bool {
        let elapsed_ms =
            u64::try_from(now.saturating_duration_since(self.last).as_millis()).unwrap_or(u64::MAX);
        if now > self.last {
            self.last = now;
        }
        self.millis = self
            .millis
            .saturating_add(elapsed_ms.saturating_mul(self.per_second))
            .min(self.capacity_millis);
        if self.millis >= 1000 {
            self.millis -= 1000;
            true
        } else {
            false
        }
    }
}

/// Process-lifetime counters of what the ingress dropped, per hub (the counters of the other
/// ingress checks, `TunnelRelayCounters`, are the same kind). Values are COUNTS: of frames for
/// `rate_limited`, `duplicate` and `replayed`, of metrics for `non_finite` and `reserved`.
#[derive(Debug, Default)]
pub(crate) struct TelemetryIngestCounters {
    pub accepted: AtomicU64,
    pub rate_limited: AtomicU64,
    pub duplicate: AtomicU64,
    pub replayed: AtomicU64,
    pub non_finite: AtomicU64,
    pub reserved: AtomicU64,
    pub malformed: AtomicU64,
    pub over_limit: AtomicU64,
}

/// A reading of [`TelemetryIngestCounters`] (TEST ONLY: in production the counts are in the log
/// lines of the drops).
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct TelemetryIngestStats {
    pub accepted: u64,
    pub rate_limited: u64,
    pub duplicate: u64,
    pub replayed: u64,
    pub non_finite: u64,
    pub reserved: u64,
    pub malformed: u64,
    pub over_limit: u64,
}

#[cfg(test)]
impl TelemetryIngestCounters {
    pub(crate) fn stats(&self) -> TelemetryIngestStats {
        TelemetryIngestStats {
            accepted: self.accepted.load(Ordering::Relaxed),
            rate_limited: self.rate_limited.load(Ordering::Relaxed),
            duplicate: self.duplicate.load(Ordering::Relaxed),
            replayed: self.replayed.load(Ordering::Relaxed),
            non_finite: self.non_finite.load(Ordering::Relaxed),
            reserved: self.reserved.load(Ordering::Relaxed),
            malformed: self.malformed.load(Ordering::Relaxed),
            over_limit: self.over_limit.load(Ordering::Relaxed),
        }
    }
}

/// What the read loop must do with a telemetry frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Admission {
    /// Hold, publish and store it (its metrics were filtered in place).
    Accept,
    /// Over the stream's rate: drop the whole frame.
    RateLimited,
    /// A session id longer than [`MAX_SESSION_ID_BYTES`]: drop the whole frame.
    Malformed,
    /// The same sequence number as the last accepted frame: drop it.
    Duplicate,
    /// A lower sequence number than the last accepted frame: drop it.
    Replayed,
}

/// Drops since the last log line of one stream.
#[derive(Debug, Default, Clone, Copy)]
struct Pending {
    rate_limited: u64,
    duplicate: u64,
    replayed: u64,
    non_finite: u64,
    reserved: u64,
    malformed: u64,
    over_limit: u64,
}

impl Pending {
    fn any(&self) -> bool {
        self.rate_limited
            + self.duplicate
            + self.replayed
            + self.non_finite
            + self.reserved
            + self.malformed
            + self.over_limit
            > 0
    }
}

/// The ingest state of ONE agent stream: the rate bucket, the sequence guard and the log
/// window. Owned by the stream's read loop (`&mut`), so it needs no lock.
#[derive(Debug)]
pub(crate) struct StreamIngest {
    bucket: TokenBucket,
    sequence: SequenceGuard,
    pending: Pending,
    /// When the last log line of this stream was let through (`None` before the first).
    last_log: Option<Instant>,
}

/// One line of log, as numbers: what the stream dropped since its previous line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DropSummary {
    pub rate_limited: u64,
    pub duplicate: u64,
    pub replayed: u64,
    pub non_finite: u64,
    pub reserved: u64,
    pub malformed: u64,
    pub over_limit: u64,
}

impl StreamIngest {
    /// The state of a stream that has just been admitted, as of `now`.
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            bucket: TokenBucket::standard(now),
            sequence: SequenceGuard::new(),
            pending: Pending::default(),
            last_log: None,
        }
    }

    /// Runs the rules on one telemetry sample in the order rate, sequence, content: the cheapest
    /// and the one that protects the rest first. A frame over the rate or out of order is
    /// dropped whole; an accepted frame has its metrics filtered in place. Counts go to
    /// `counters`; the second value is `Some` when the log line of this stream is due.
    pub(crate) fn admit(
        &mut self,
        sample: &mut grpc::TelemetrySample,
        now: Instant,
        counters: &TelemetryIngestCounters,
    ) -> (Admission, Option<DropSummary>) {
        let admission = if !self.bucket.try_take(now) {
            counters.rate_limited.fetch_add(1, Ordering::Relaxed);
            self.pending.rate_limited += 1;
            Admission::RateLimited
        } else if sample.session_id.len() > MAX_SESSION_ID_BYTES {
            counters.malformed.fetch_add(1, Ordering::Relaxed);
            self.pending.malformed += 1;
            Admission::Malformed
        } else {
            match self.sequence.observe(sample.seq) {
                SequenceVerdict::Duplicate => {
                    counters.duplicate.fetch_add(1, Ordering::Relaxed);
                    self.pending.duplicate += 1;
                    Admission::Duplicate
                }
                SequenceVerdict::Replay => {
                    counters.replayed.fetch_add(1, Ordering::Relaxed);
                    self.pending.replayed += 1;
                    Admission::Replayed
                }
                SequenceVerdict::Accept => {
                    let mut report = filter_metrics(&mut sample.metrics);
                    report.add(filter_lists(sample));
                    counters
                        .non_finite
                        .fetch_add(report.non_finite, Ordering::Relaxed);
                    counters
                        .reserved
                        .fetch_add(report.reserved, Ordering::Relaxed);
                    counters
                        .malformed
                        .fetch_add(report.malformed, Ordering::Relaxed);
                    counters
                        .over_limit
                        .fetch_add(report.over_limit, Ordering::Relaxed);
                    self.pending.non_finite += report.non_finite;
                    self.pending.reserved += report.reserved;
                    self.pending.malformed += report.malformed;
                    self.pending.over_limit += report.over_limit;
                    counters.accepted.fetch_add(1, Ordering::Relaxed);
                    Admission::Accept
                }
            }
        };
        (admission, self.take_log_due(now))
    }

    /// `Some(counts)` when something was dropped and the window since the previous line has
    /// passed (the first drop of a stream is written at once); the counts then restart.
    fn take_log_due(&mut self, now: Instant) -> Option<DropSummary> {
        if !self.pending.any() {
            return None;
        }
        if self
            .last_log
            .is_some_and(|at| now.saturating_duration_since(at) < LOG_WINDOW)
        {
            return None;
        }
        self.last_log = Some(now);
        let p = std::mem::take(&mut self.pending);
        Some(DropSummary {
            rate_limited: p.rate_limited,
            duplicate: p.duplicate,
            replayed: p.replayed,
            non_finite: p.non_finite,
            reserved: p.reserved,
            malformed: p.malformed,
            over_limit: p.over_limit,
        })
    }
}

#[cfg(test)]
mod tests;
