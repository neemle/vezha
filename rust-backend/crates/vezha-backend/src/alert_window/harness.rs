//! TEST-ONLY helpers of the VEZHA-21 equivalence proof: the old Redis window (`legacy`, on the
//! Redis stub) and the in-memory one fed the SAME samples at the SAME instants, and a seeded
//! generator of sample streams.

use super::ClusterWindows;
use super::legacy::update_window_and_get_avg;
use crate::redis_stub::RedisStub;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use uuid::Uuid;
use vezha_domain::alerting_window::{RETENTION_MS, RETENTION_SECS, Sample, SeriesRef};

/// A small deterministic generator (xorshift64*), so a failing seed is reproducible.
pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    pub(crate) fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    /// `0..n`
    pub(crate) fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    /// True `percent` times in a hundred.
    pub(crate) fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

/// One step of a generated stream: time passes, then a sample arrives.
#[derive(Clone, Debug)]
pub(crate) struct Step {
    pub(crate) dt_ms: i64,
    pub(crate) session: String,
    pub(crate) seq: u64,
    pub(crate) value: f64,
}

/// A value that both windows can hold EXACTLY: a multiple of 1/1024 (the Redis text form of
/// the sum is exact for these), now and then a special one.
fn value(rng: &mut Rng, specials: bool) -> f64 {
    if specials && rng.chance(4) {
        return match rng.below(6) {
            0 => f64::NAN,
            1 => f64::INFINITY,
            2 => f64::NEG_INFINITY,
            3 => 0.0,
            4 => 1e300,
            _ => -1e300,
        };
    }
    let units = rng.below(160 * 1024) as i64 - 20 * 1024;
    units as f64 / 1024.0
}

/// A generated stream of one series: mostly the direct successor a second later, with the
/// ways a real stream goes wrong: a gap, a repeat (duplicate), a step back (out of order), a
/// restart at 0, a new session, a pause that crosses the idle retention, and adjacent samples
/// delivered in swapped order.
pub(crate) fn stream(rng: &mut Rng, steps: usize, specials: bool) -> Vec<Step> {
    let mut out: Vec<Step> = Vec::with_capacity(steps);
    let mut session = format!("s{}", rng.below(3));
    let mut seq = 1 + rng.below(5);
    for _ in 0..steps {
        let mut dt = 1000;
        match rng.below(100) {
            0..=69 => seq = seq.saturating_add(1),
            70..=76 => seq = seq.saturating_add(2 + rng.below(4)),
            77..=81 => {}                                          // a repeat
            82..=86 => seq = seq.saturating_sub(1 + rng.below(4)), // a step back
            87..=89 => seq = 0,
            90..=92 => {
                session = format!("s{}", rng.below(4));
                seq = rng.below(3);
            }
            93..=94 => seq = u64::MAX - rng.below(2),
            95..=96 => {
                // a pause: just under, exactly at, one past, or well over the 600 s retention
                // (a Redis key is alive at exactly the retention and gone one ms later)
                dt = match rng.below(4) {
                    0 => RETENTION_SECS * 1000 - 1,
                    1 => RETENTION_SECS * 1000,
                    2 => RETENTION_SECS * 1000 + 1,
                    _ => RETENTION_SECS * 1000 + 2 + rng.below(100_000) as i64,
                };
                seq = seq.saturating_add(1);
            }
            97 => dt = 0, // the same instant
            _ => seq = seq.saturating_add(1),
        }
        out.push(Step {
            dt_ms: dt,
            session: session.clone(),
            seq,
            value: value(rng, specials),
        });
    }
    // out-of-order delivery: swap some adjacent samples (their sequence numbers cross)
    for i in 1..out.len() {
        if rng.chance(4) {
            let (a, b) = (out[i - 1].clone(), out[i].clone());
            out[i - 1].seq = b.seq;
            out[i - 1].session = b.session;
            out[i - 1].value = b.value;
            out[i].seq = a.seq;
            out[i].session = a.session;
            out[i].value = a.value;
        }
    }
    out
}

/// A stream like [`stream`] whose values are DECIMAL numbers (two or three decimal places, such as
/// 37.419) of ONE sign with a magnitude of at least 0.1. The Redis text form of the sum
/// (`{:.17}`) round-trips an `f64` only when it has at least 17 significant digits, which holds
/// for every magnitude of 0.1 or more; a sum of values of one sign never cancels towards zero, so
/// it stays that large. (Mixed signs could cancel to something like 1e-17 and the old window would
/// legitimately lose digits: that is the decided difference 1, pinned on its own.)
pub(crate) fn decimal_stream(rng: &mut Rng, steps: usize) -> Vec<Step> {
    let sign = if rng.chance(50) { 1.0 } else { -1.0 };
    let mut out = stream(rng, steps, false);
    for step in &mut out {
        // 0.100 ..= 999.999
        step.value = sign * (100 + rng.below(999_900)) as f64 / 1000.0;
    }
    out
}

/// Both answers are the same: both warming up, or the same number (NaNs are alike).
pub(crate) fn same(a: Option<f64>, b: Option<f64>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => (x.is_nan() && y.is_nan()) || x.to_bits() == y.to_bits(),
        _ => false,
    }
}

/// The two windows side by side. Series are told apart by an index; each index is one
/// `(server, metric, dimension)` of the in-memory window and one hash key of the Redis one.
pub(crate) struct Both {
    _stub: RedisStub,
    redis: redis::aio::ConnectionManager,
    pub(crate) windows: ClusterWindows,
    pub(crate) clock: Arc<AtomicI64>,
    pub(crate) cluster: Uuid,
    /// per series: (Redis key generation, time of the last write)
    state: HashMap<usize, (u64, i64)>,
    pub(crate) retention_ms: i64,
}

impl Both {
    pub(crate) async fn new() -> Both {
        Both::with_cap(super::MAX_SERIES_PER_CLUSTER).await
    }

    pub(crate) async fn with_cap(max_series: usize) -> Both {
        Both::with_cap_and_quota(max_series, super::server_quota(max_series)).await
    }

    pub(crate) async fn with_cap_and_quota(max_series: usize, max_per_server: usize) -> Both {
        let stub = RedisStub::start().await;
        // the oracle (`legacy.rs`) speaks the retired window's commands (`HMGET` / `HSET` / `EXPIRE`), which are not the port's: it
        // keeps the raw client (the dev-dependency `redis`, VEZHA-36 O2b)
        let redis = redis::aio::ConnectionManager::new(
            redis::Client::open(stub.url()).expect("the stub's URL"),
        )
        .await
        .expect("connect to the Redis stub");
        let clock = Arc::new(AtomicI64::new(1_000_000));
        let reader = clock.clone();
        Both {
            _stub: stub,
            redis,
            windows: ClusterWindows::with_clock_cap_and_quota(
                Arc::new(move || reader.load(Ordering::SeqCst)),
                max_series,
                max_per_server,
            ),
            clock,
            cluster: Uuid::from_u128(0xC1),
            state: HashMap::new(),
            retention_ms: RETENTION_MS,
        }
    }

    /// Another handle of the same Redis connection.
    pub(crate) fn redis_for_tests(&self) -> redis::aio::ConnectionManager {
        self.redis.clone()
    }

    pub(crate) fn stub(&self) -> &RedisStub {
        &self._stub
    }

    pub(crate) fn server(idx: usize) -> Uuid {
        Uuid::from_u128(0x5000 + (idx % 3) as u128)
    }
    pub(crate) fn metric(idx: usize) -> String {
        format!("metric.{}", idx % 2)
    }
    pub(crate) fn dim(idx: usize) -> String {
        format!("dim{}", idx / 6)
    }
    pub(crate) fn key(idx: usize) -> String {
        format!(
            "{}:{}:{}",
            Both::server(idx),
            Both::metric(idx),
            Both::dim(idx)
        )
    }

    /// The name of the Redis hash of series `idx` now: a key that expired is a new name.
    pub(crate) fn legacy_key(&self, idx: usize) -> String {
        let generation = self.state.get(&idx).map_or(0, |s| s.0);
        format!("win:{}:{}:{generation}", self.cluster, Both::key(idx))
    }

    /// Time passes (the Redis key of a series that was idle for the retention is gone).
    pub(crate) fn advance(&mut self, ms: i64) {
        self.clock.fetch_add(ms, Ordering::SeqCst);
    }

    pub(crate) fn now(&self) -> i64 {
        self.clock.load(Ordering::SeqCst)
    }

    /// Sends one sample to the Redis window only and returns its answer.
    pub(crate) async fn legacy_push(
        &mut self,
        idx: usize,
        value: f64,
        window_size: usize,
        session: &str,
        seq: u64,
    ) -> Option<f64> {
        let now = self.now();
        // Redis: a key not written for MORE than the retention has expired (EXPIRE is modelled
        // here, the stub never expires anything; Redis treats a key as expired when
        // `now > expire_at`, so one idle for exactly 600 000 ms is still there)
        if let Some((generation, last)) = self.state.get_mut(&idx)
            && now - *last > self.retention_ms
        {
            *generation += 1;
        }
        let key = self.legacy_key(idx);
        let legacy =
            update_window_and_get_avg(&mut self.redis, &key, value, window_size, session, seq)
                .await
                .expect("the stub answers");
        let generation = self.state.get(&idx).map_or(0, |s| s.0);
        self.state.insert(idx, (generation, now));
        legacy
    }

    /// Sends one sample to the memory window only and returns its answer.
    pub(crate) fn fresh_push(
        &self,
        idx: usize,
        value: f64,
        window_size: usize,
        session: &str,
        seq: u64,
    ) -> Option<f64> {
        let metric = Both::metric(idx);
        let dim = Both::dim(idx);
        self.windows.push(
            self.cluster,
            &SeriesRef {
                server_id: Both::server(idx),
                metric_key: &metric,
                dim_hash: &dim,
            },
            &Sample {
                value,
                session_id: session,
                seq,
            },
            window_size,
        )
    }

    /// Sends one sample to both windows, asserts they answer alike, and returns the answer.
    pub(crate) async fn push(
        &mut self,
        idx: usize,
        value: f64,
        window_size: usize,
        session: &str,
        seq: u64,
    ) -> Option<f64> {
        let legacy = self
            .legacy_push(idx, value, window_size, session, seq)
            .await;
        let fresh = self.fresh_push(idx, value, window_size, session, seq);
        let now = self.now();
        assert!(
            same(legacy, fresh),
            "series {idx} at {now} ms, sample ({session}, {seq}, {value}): Redis window {legacy:?}, memory window {fresh:?}"
        );
        fresh
    }

    /// The legacy hash of series `idx`, if it exists now.
    pub(crate) fn legacy_hash(&self, idx: usize) -> Option<HashMap<String, String>> {
        self._stub.hash(&self.legacy_key(idx))
    }

    /// How many samples the in-memory window of series `idx` holds.
    pub(crate) fn count(&self, idx: usize) -> usize {
        let metric = Both::metric(idx);
        let dim = Both::dim(idx);
        self.windows
            .samples_of(
                self.cluster,
                &SeriesRef {
                    server_id: Both::server(idx),
                    metric_key: &metric,
                    dim_hash: &dim,
                },
            )
            .len()
    }
}
