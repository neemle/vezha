//! The pure part of the evaluator's in-memory window (VEZHA-34 D3a2, step A of the split proposal of
//! `rust-backend/TESTING.md` `## VEZHA-34 D3a`): the constants, the expiry and quota arithmetic, the continuation rule of a
//! window (`window_continues`), the ring and running sum of one series (`Series`), the refusal reasons, the sample and
//! series keys, and the presence tracker of the "one evaluator only" watch. Moved out of
//! `vezha-backend/src/alert_window.rs`; the shard with its cap and quota decision (it logs and reads the monotonic clock),
//! the cluster map, the clock, the idle sweeper and the NATS watch stayed there (step B).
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
