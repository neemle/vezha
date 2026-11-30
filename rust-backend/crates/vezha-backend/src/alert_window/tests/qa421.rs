//! VEZHA-21 QA (independent): tests written by the QA agent, in a file of their own. They use a
//! generator and clocks of their own (not the dev's `harness::stream`), and they were each run
//! against the mutants listed in `TESTING.md` (`## VEZHA-21 QA (independent)`).
//!
//! The Redis window kept as `legacy` is the oracle where one is used; it was diffed against
//! `git show 02254453:.../alert_eval.rs` (identical body, byte for byte).

use crate::alert_window::harness::Both;
use crate::alert_window::presence_watch::{PRESENCE_INTERVAL, spawn_presence_watch};
use crate::alert_window::*;
use crate::nats_stub::PRESENCE_SUBJECT;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::Instant;
use vezha_domain::alerting_window::{DEFAULT_WINDOW_SAMPLES, PresenceTracker};

/// splitmix64: a generator that shares nothing with the dev's xorshift.
struct Mix(u64);

impl Mix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    /// A uniform number in `[0, 1)` with a full 53-bit mantissa.
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}

fn fixed_clock(start: i64) -> (Clock, Arc<AtomicI64>) {
    let t = Arc::new(AtomicI64::new(start));
    let reader = t.clone();
    (Arc::new(move || reader.load(Ordering::SeqCst)), t)
}

fn series(n: u128) -> SeriesRef<'static> {
    SeriesRef {
        server_id: Uuid::from_u128(n),
        metric_key: "qa.metric",
        dim_hash: "qa-dim",
    }
}

fn push(
    w: &ClusterWindows,
    cluster: u128,
    n: u128,
    v: f64,
    session: &str,
    seq: u64,
) -> Option<f64> {
    w.push(
        Uuid::from_u128(cluster),
        &series(n),
        &Sample {
            value: v,
            session_id: session,
            seq,
        },
        DEFAULT_WINDOW_SAMPLES,
    )
}

// ---------------------------------------------------------------------------------------------
// 1. an independent differential check, with values that are NOT on a binary grid
// ---------------------------------------------------------------------------------------------

/// A model of one series written from the specification, not from the code: the window is the
/// last ten samples of the series, a sample continues it only as the direct successor
/// (`seq == previous + 1`, never 0, never past `u64::MAX`) of the same session, a series idle for
/// ten minutes starts over, the sum is kept by subtracting the evicted sample BEFORE adding the
/// new one, and the average is reported from the third sample.
struct Model {
    ring: std::collections::VecDeque<f64>,
    sum: f64,
    last: Option<(String, u64)>,
    last_ms: i64,
}

impl Model {
    fn new() -> Self {
        Model {
            ring: Default::default(),
            sum: 0.0,
            last: None,
            last_ms: 0,
        }
    }
    fn push(&mut self, now: i64, value: f64, session: &str, seq: u64) -> Option<f64> {
        // strict, as Redis' `keyIsExpired` (`now > expire_at`): idle for EXACTLY 600 000 ms is
        // still alive (integration: this model said `>=` before the fix branch made it strict)
        let expired = self.last.is_some() && now - self.last_ms > 600_000;
        let continues = !expired
            && match &self.last {
                Some((s, prev)) => s == session && seq != 0 && prev.checked_add(1) == Some(seq),
                None => false,
            };
        if !continues {
            self.ring.clear();
            self.sum = 0.0;
        }
        if self.ring.len() == 10 {
            let oldest = self.ring.pop_front().unwrap();
            self.sum -= oldest;
        }
        self.ring.push_back(value);
        self.sum += value;
        self.last = Some((session.to_string(), seq));
        self.last_ms = now;
        (self.ring.len() >= 3).then(|| self.sum / self.ring.len() as f64)
    }
}

/// Replays generated streams of arbitrary (non-grid) values through the memory window. `exact`:
/// every answer must be bit identical to the `Model`; otherwise the memory window and the Redis
/// window (oracle) are compared by relative difference. Returns `(compared, reported, largest
/// relative difference)`.
async fn replay(lo: f64, decades: u64, exact: bool) -> (usize, usize, f64) {
    let mut compared = 0usize;
    let mut reported = 0usize;
    let mut largest = 0f64;
    for seed in 1..=90u64 {
        let mut rng = Mix(seed.wrapping_mul(0x1234_5678_9ABC_DEF1));
        let mut both = Both::new().await;
        let mut models: Vec<Model> = (0..3).map(|_| Model::new()).collect();
        // every series has its own session and counter, as every agent has
        let mut state: Vec<(String, u64)> = (0..3)
            .map(|i| (format!("qa-a{i}"), 1 + rng.below(4)))
            .collect();
        for _step in 0..150 {
            let idx = rng.below(3) as usize; // three series of one shard
            let (session, seq) = &mut state[idx];
            // time and the sequence rule
            let mut dt = 1_000i64;
            match rng.below(100) {
                0..=79 => *seq += 1,
                80..=84 => *seq += 2 + rng.below(3),     // a gap
                85..=89 => {}                            // a repeat
                90..=92 => *seq = seq.saturating_sub(2), // a step back
                93..=94 => {
                    *session = format!("qa-{}", rng.below(5));
                    *seq = rng.below(3);
                }
                95 => *seq = 0,
                96 => {
                    dt = 599_999;
                    *seq += 1;
                }
                97 => {
                    dt = 600_000;
                    *seq += 1;
                }
                _ => {
                    dt = 0;
                    *seq += 1;
                }
            }
            both.advance(dt);
            let magnitude = 10f64.powi(rng.below(decades) as i32);
            let value = lo + rng.unit() * magnitude;
            let got = if exact {
                // an independent model of the running sum (subtract the evicted, THEN add the
                // new), of the sequence rule and of the idle expiry, bit for bit
                let now = both.now();
                let new = both.fresh_push(idx, value, DEFAULT_WINDOW_SAMPLES, session, *seq);
                let expected = models[idx].push(now, value, session, *seq);
                assert!(
                    crate::alert_window::harness::same(expected, new),
                    "series {idx} sample ({session}, {seq}, {value}): model {expected:?}, window {new:?}"
                );
                new
            } else {
                let old = both
                    .legacy_push(idx, value, DEFAULT_WINDOW_SAMPLES, session, *seq)
                    .await;
                let new = both.fresh_push(idx, value, DEFAULT_WINDOW_SAMPLES, session, *seq);
                match (old, new) {
                    (Some(a), Some(b)) => {
                        largest = largest.max((a - b).abs() / a.abs().max(b.abs()));
                    }
                    (None, None) => {}
                    other => panic!("one window reports and the other does not: {other:?}"),
                }
                new
            };
            compared += 1;
            reported += usize::from(got.is_some());
        }
    }
    (compared, reported, largest)
}

/// The dev's differential tests use values on a 1/1024 grid, for which a sum is exact in any
/// order: they cannot tell the "subtract the evicted, then add the new" running sum from a sum
/// taken in another order (the mutants 7 and 8 of the QA section survive them). These values
/// have full 53-bit mantissas (1 to 1e9), so every rounding differs with the order of the
/// operations. The oracle cannot be used for that comparison (see the next test), so the
/// reference is an independent model of the specified arithmetic.
#[tokio::test]
async fn qa_the_running_sum_is_bit_identical_to_an_independent_model_for_arbitrary_floats() {
    let (compared, reported, _) = replay(1.0, 10, true).await;
    assert!(compared > 13_000);
    assert!(
        reported > 4_000,
        "the generated streams reported only {reported} times in {compared}: the comparison would be thin"
    );
}

/// FINDING F-2 (documentation, not a defect of the memory window): the module documentation
/// bounds the difference to the Redis window by "about 1e-17" (for sums below 0.1). Against the
/// oracle, values that are NOT on a grid differ at once, and by much more: the old window read
/// its ring back from JSON with `serde_json`'s default float parser, which is not correctly
/// rounded (one ulp off for some decimal strings), e.g. a ring value 924572024.5031756 came back
/// as 924572024.5031757, and the running sum then lost 1.1e-7 on 1.3e8 (relative 1e-15). The
/// memory window keeps the exact `f64` and is the more exact one; the difference is harmless for
/// a threshold comparison. (The doc does say "a ring value could come back one ulp off"; what is
/// wrong is the 1e-17 bound for large values.) The bound asserted here is relative 1e-9.
#[tokio::test]
async fn qa_with_twelve_decades_of_range_the_windows_differ_by_ulps_of_the_large_value() {
    let (compared, _, largest) = replay(0.1, 13, false).await;
    eprintln!(
        "qa421 wide range: {compared} answers compared, largest relative difference {largest:e}"
    );
    assert!(largest < 1e-9, "{largest:e}");
}

// ---------------------------------------------------------------------------------------------
// 2. clocks: backwards, huge jumps, extremes (no panic in a debug build, no early expiry)
// ---------------------------------------------------------------------------------------------

#[test]
fn qa_a_clock_that_goes_backwards_never_expires_a_series_and_never_panics() {
    let (clk, t) = fixed_clock(10_000_000);
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    for seq in 1..=5u64 {
        push(&w, 1, 1, 1.0, "s", seq);
    }
    // an hour into the past: the series is written "in the future" and must stay alive
    t.store(10_000_000 - 3_600_000, Ordering::SeqCst);
    assert_eq!(push(&w, 1, 1, 1.0, "s", 6), Some(1.0));
    assert_eq!(w.sweep(), 0, "a clock that went back drops nothing");
    // a push is stored with the (smaller) time of the new clock: idle time counts from there
    t.store(10_000_000 - 3_600_000 + 599_999, Ordering::SeqCst);
    assert_eq!(push(&w, 1, 1, 1.0, "s", 7), Some(1.0));
    // idle for exactly the retention is still alive (the expiry is strict, as Redis' is) ...
    t.store(10_000_000 - 3_600_000 + 599_999 + 600_000, Ordering::SeqCst);
    assert_eq!(push(&w, 1, 1, 1.0, "s", 8), Some(1.0));
    // ... and one millisecond more restarts it (warm-up)
    t.store(
        10_000_000 - 3_600_000 + 599_999 + 600_000 + 600_001,
        Ordering::SeqCst,
    );
    assert_eq!(
        push(&w, 1, 1, 1.0, "s", 9),
        None,
        "ten minutes and a millisecond after the last write the series restarts (warm-up)"
    );
}

#[test]
fn qa_extreme_clock_values_do_not_overflow() {
    let (clk, t) = fixed_clock(i64::MIN);
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    let mut seq = 0u64;
    for now in [
        i64::MIN,
        0,
        i64::MAX,
        i64::MIN,
        i64::MAX,
        0,
        i64::MIN + 1,
        i64::MAX - 1,
    ] {
        t.store(now, Ordering::SeqCst);
        seq += 1;
        push(&w, 7, 1, 2.0, "s", seq);
        w.sweep();
        w.sweep();
    }
    assert_eq!(w.cluster_stats(Uuid::from_u128(7)).0, 1);
}

// ---------------------------------------------------------------------------------------------
// 3. sequence wrap, session change, restart
// ---------------------------------------------------------------------------------------------

#[test]
fn qa_the_counter_end_restarts_the_window_and_a_following_zero_or_one_does_not_join_it() {
    let (clk, _t) = fixed_clock(1_000_000);
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    let max = u64::MAX;
    assert_eq!(push(&w, 1, 1, 1.0, "s", max - 2), None);
    assert_eq!(push(&w, 1, 1, 1.0, "s", max - 1), None);
    assert_eq!(push(&w, 1, 1, 1.0, "s", max), Some(1.0), "third sample");
    // there is no successor of u64::MAX: 0 starts over, 1 follows it, 2 is the third
    assert_eq!(push(&w, 1, 1, 5.0, "s", 0), None);
    assert_eq!(push(&w, 1, 1, 5.0, "s", 1), None);
    assert_eq!(push(&w, 1, 1, 5.0, "s", 2), Some(5.0));
    // MAX again after the restart, then MAX once more (a repeat), then 1
    assert_eq!(push(&w, 1, 1, 9.0, "s", max), None);
    assert_eq!(
        push(&w, 1, 1, 9.0, "s", max),
        None,
        "a repeat of MAX restarts"
    );
    assert_eq!(
        push(&w, 1, 1, 9.0, "s", 1),
        None,
        "1 is not the successor of MAX"
    );
    assert_eq!(w.samples_of(Uuid::from_u128(1), &series(1)).len(), 1);
}

#[test]
fn qa_a_new_session_in_the_middle_of_a_full_window_leaves_none_of_the_old_samples() {
    let (clk, _t) = fixed_clock(1_000_000);
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    for seq in 1..=12u64 {
        push(&w, 1, 1, 100.0, "old", seq);
    }
    assert_eq!(push(&w, 1, 1, 1.0, "new", 13), None);
    assert_eq!(push(&w, 1, 1, 1.0, "new", 14), None);
    assert_eq!(
        push(&w, 1, 1, 1.0, "new", 15),
        Some(1.0),
        "no 100.0 in the average"
    );
    // and back to the old session: also a new window
    assert_eq!(push(&w, 1, 1, 7.0, "old", 16), None);
}

#[test]
fn qa_after_a_restart_a_series_needs_three_samples_and_the_old_ones_are_not_in_the_average() {
    // the evaluator process restarted: the windows are empty, the agent goes on with its
    // sequence (1000, 1001, ...) of the SAME session
    let (clk, _t) = fixed_clock(1_000_000);
    let before = ClusterWindows::with_clock_and_cap(clk.clone(), 100);
    for seq in 990..=999u64 {
        push(&before, 1, 1, 90.0, "agent-session", seq);
    }
    // ten samples of 90, the eleventh (10.0) pushes one of them out: (9 * 90 + 10) / 10
    assert_eq!(push(&before, 1, 1, 10.0, "agent-session", 1000), Some(82.0));
    let after = ClusterWindows::with_clock_and_cap(clk, 100);
    assert_eq!(push(&after, 1, 1, 10.0, "agent-session", 1001), None);
    assert_eq!(push(&after, 1, 1, 10.0, "agent-session", 1002), None);
    assert_eq!(
        push(&after, 1, 1, 10.0, "agent-session", 1003),
        Some(10.0),
        "the third sample after the restart reports, over those three only"
    );
}

// ---------------------------------------------------------------------------------------------
// 4. a poisoned lock does not stop the evaluator
// ---------------------------------------------------------------------------------------------

#[test]
fn qa_a_panic_while_a_shard_is_locked_does_not_stop_the_windows() {
    // FLIPPED (integration): the QA version poisoned the shard through the clock, which ran under
    // the shard lock in `set_horizon`. `set_horizon` is gone and the clock is no longer called
    // under a lock, so the poisoning is done directly: a thread panics while it holds the lock of
    // the shard, and another one while it holds the write lock of the shard map.
    let (clk, _t) = fixed_clock(5_000_000);
    let w = Arc::new(ClusterWindows::with_clock_and_cap(clk, 100));
    for seq in 1..=4u64 {
        push(&w, 1, 1, 2.0, "s", seq);
    }
    let shard = w.shard(Uuid::from_u128(1));
    let poisoner = std::thread::spawn(move || {
        let _held = shard.lock().unwrap();
        panic!("qa: a thread panics while it holds the shard lock");
    });
    assert!(poisoner.join().is_err());
    let map = w.clone();
    let poisoner = std::thread::spawn(move || {
        let _held = map.shards.write().unwrap();
        panic!("qa: a thread panics while it holds the write lock of the shard map");
    });
    assert!(poisoner.join().is_err());
    // both locks are poisoned now: the windows must go on (a poisoned lock is not a reason to
    // stop alerting for a whole cluster)
    assert_eq!(push(&w, 1, 1, 2.0, "s", 5), Some(2.0));
    assert_eq!(push(&w, 2, 1, 2.0, "s", 1), None, "a new cluster too");
    assert_eq!(w.sweep(), 0);
    assert_eq!(w.cluster_stats(Uuid::from_u128(1)).0, 1);
}

// ---------------------------------------------------------------------------------------------
// 5. memory: 100 000 distinct series over time, the cap, fairness, counters
// ---------------------------------------------------------------------------------------------

/// FLIPPED (integration). QA pinned the eviction model: 100 000 distinct series into a cap of
/// 20 000 left the NEWEST ~20 000 and counted the evicted ones. The decided behaviour is REFUSAL:
/// the first 20 000 (the established ones) stay untouched, every later new series is refused and
/// counted once, and the shard never exceeds the cap.
#[test]
fn qa_100_000_distinct_series_hold_at_the_cap_the_established_stay_and_the_rest_are_refused() {
    let (clk, t) = fixed_clock(1_000_000);
    let w = ClusterWindows::with_clock_and_cap(clk, MAX_SERIES_PER_CLUSTER);
    let cluster = Uuid::from_u128(1);
    let started = Instant::now();
    let total = 100_000u128;
    let mut peak = 0usize;
    for n in 1..=total {
        t.fetch_add(1, Ordering::SeqCst); // every series is written 1 ms after the last
        push(&w, 1, n, n as f64, "s", 1);
        if n.is_multiple_of(997) {
            peak = peak.max(w.cluster_stats(cluster).0);
        }
    }
    let (count, refused) = w.cluster_stats(cluster);
    peak = peak.max(count);
    assert!(peak <= MAX_SERIES_PER_CLUSTER, "peak {peak}");
    assert_eq!(
        count, MAX_SERIES_PER_CLUSTER,
        "the shard fills to the cap and stops there"
    );
    assert_eq!(
        refused,
        total as u64 - count as u64,
        "every refused series is counted once"
    );
    // the counter, the map and the rings agree (one sample per series here)
    let stats = w.stats();
    assert_eq!((stats.series, stats.samples), (count, count));
    // the established series are exactly the FIRST `count` and every one of them is intact; the
    // later ones were refused and hold nothing
    let last_established = count as u128;
    for n in 1..=last_established {
        assert_eq!(
            w.samples_of(cluster, &series(n)).len(),
            1,
            "established series {n} should be alive"
        );
    }
    for n in (last_established + 1..=total).step_by(113) {
        assert!(
            w.samples_of(cluster, &series(n)).is_empty(),
            "series {n} was refused"
        );
    }
    eprintln!(
        "qa421 memory: 100000 distinct series into a cap of {MAX_SERIES_PER_CLUSTER}: {count} held, {refused} refused, peak {peak}, {:?} (debug build)",
        started.elapsed()
    );
}

/// FLIPPED (integration), was `..._makes_the_whole_cluster_silent_lru_thrash`: QA characterised the
/// WORST CASE OF EVICTION (finding F-3): with the least-recently-written eviction and ONE series
/// more than the cap, a round-robin cluster evicted every series before its next sample, so NO
/// series ever reached its warm-up and the whole cluster went silent. The decided behaviour is
/// REFUSAL, and this is its characterisation: with one series more than the cap, the established
/// series keep their windows and report from their third round, and only the NEWCOMER is refused
/// (it never reports, and each of its samples is counted).
#[test]
fn qa_one_series_more_than_the_cap_costs_only_the_newcomer_refusal_model() {
    let cap = 1_000usize;
    let (clk, t) = fixed_clock(1_000_000);
    let w = ClusterWindows::with_clock_and_cap(clk, cap);
    // control: exactly at the cap every series reports from its third round
    let mut reports = 0;
    for round in 1..=5u64 {
        for n in 1..=cap as u128 {
            t.fetch_add(1, Ordering::SeqCst);
            reports += usize::from(push(&w, 1, n, 1.0, "s", round).is_some());
        }
    }
    assert_eq!(
        reports,
        3 * cap,
        "rounds 3, 4 and 5 report for every series"
    );
    assert_eq!(w.cluster_stats(Uuid::from_u128(1)), (cap, 0));
    // one more series than the cap, in another cluster. The newcomer is the LAST of each round
    let mut reports = 0;
    let mut newcomer_reports = 0;
    for round in 1..=8u64 {
        for n in 1..=(cap as u128 + 1) {
            t.fetch_add(1, Ordering::SeqCst);
            let got = push(&w, 2, n, 1.0, "s", round).is_some();
            if n == cap as u128 + 1 {
                newcomer_reports += usize::from(got);
            } else {
                reports += usize::from(got);
            }
        }
    }
    assert_eq!(
        reports,
        6 * cap,
        "the established series report in rounds 3 to 8: nothing is silenced"
    );
    assert_eq!(newcomer_reports, 0, "the newcomer is never windowed");
    assert_eq!(
        w.cluster_stats(Uuid::from_u128(2)),
        (cap, 8),
        "the cap holds, and each of the newcomer's 8 samples is counted as refused"
    );
}

#[test]
fn qa_the_refusal_warning_is_logged_once_a_minute_per_shard_and_names_the_cluster() {
    let log = crate::enrolment_otp_tests::capture_warnings();
    let (clk, t) = fixed_clock(1_000_000);
    let cluster = Uuid::new_v4();
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    let lines = || {
        log.text()
            .lines()
            .filter(|l| l.contains(&cluster.to_string()) && l.contains("series cap"))
            .count()
    };
    let key = |n: u128| SeriesRef {
        server_id: Uuid::from_u128(n),
        metric_key: "m",
        dim_hash: "d",
    };
    let put = |n: u128| {
        w.push(
            cluster,
            &key(n),
            &Sample {
                value: 1.0,
                session_id: "s",
                seq: 1,
            },
            DEFAULT_WINDOW_SAMPLES,
        )
    };
    for n in 1..=100u128 {
        t.fetch_add(1, Ordering::SeqCst);
        put(n);
    }
    assert_eq!(lines(), 0, "nothing refused yet");
    for n in 101..=400u128 {
        t.fetch_add(1, Ordering::SeqCst);
        put(n);
    }
    assert_eq!(
        w.cluster_stats(cluster).1,
        300,
        "every one of the 300 new series was refused"
    );
    assert_eq!(lines(), 1, "300 refusals within a minute: one warning");
    t.fetch_add(59_000, Ordering::SeqCst);
    for n in 401..=600u128 {
        put(n);
    }
    assert_eq!(lines(), 1, "59 s after the first warning: still one");
    t.fetch_add(1_500, Ordering::SeqCst);
    for n in 601..=800u128 {
        put(n);
    }
    assert_eq!(lines(), 2, "a minute after the first warning: the second");
}

// ---------------------------------------------------------------------------------------------
// 6. concurrency: many clusters x threads, a burst on one cluster, sweeps, no deadlock
// ---------------------------------------------------------------------------------------------

#[test]
fn qa_stress_many_clusters_a_burst_on_one_and_sweeps_finish_and_stay_exact() {
    let cap = 3_000usize;
    let w = Arc::new(ClusterWindows::with_clock_and_cap(monotonic_clock(), cap));
    let stop = Arc::new(AtomicBool::new(false));
    let hot = Uuid::from_u128(0xB0B);
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();

    // quiet clusters: 12 clusters x 2 threads, 40 series per thread, 300 samples per series;
    // each records the slowest push it saw (its cluster's lock may be taken by nobody else
    // than its own two threads, the reloader and the sweeper)
    let mut quiet = Vec::new();
    for cluster in 1..=12u128 {
        for half in 0..2u128 {
            let w = w.clone();
            let tx = done_tx.clone();
            quiet.push(std::thread::spawn(move || {
                let mut slowest = std::time::Duration::ZERO;
                let mut last = None;
                for seq in 1..=300u64 {
                    for s in 0..40u128 {
                        let n = half * 1_000 + s;
                        let t0 = Instant::now();
                        last = push(&w, cluster, n, cluster as f64 + (s as f64) * 0.5, "q", seq);
                        slowest = slowest.max(t0.elapsed());
                    }
                }
                let _ = tx.send(());
                (cluster, last, slowest)
            }));
        }
    }
    // the burst: 4 threads push new series into one cluster, far past its cap, until the quiet
    // ones are done
    let mut burst = Vec::new();
    for b in 0..4u128 {
        let w = w.clone();
        let stop = stop.clone();
        burst.push(std::thread::spawn(move || {
            let mut n = 1_000_000 * (b + 1);
            while !stop.load(Ordering::SeqCst) {
                n += 1;
                push(&w, 0xB0B, n, 1.0, "b", 1);
            }
            n - 1_000_000 * (b + 1)
        }));
    }
    // FLIPPED (integration): the reloader called `set_horizon` (a rule reload resized the
    // horizon), which no longer exists: rule reloads do not touch the windows now. It keeps what
    // still contends for the shard locks: sweeps of every cluster and reads of the statistics.
    let reload = {
        let w = w.clone();
        let stop = stop.clone();
        std::thread::spawn(move || {
            let mut i = 0u64;
            while !stop.load(Ordering::SeqCst) {
                i += 1;
                w.sweep();
                if i.is_multiple_of(5) {
                    let _ = w.stats();
                    for c in (1..=12u128).chain([0xB0B]) {
                        let _ = w.cluster_stats(Uuid::from_u128(c));
                    }
                }
            }
        })
    };
    // a watchdog: the quiet threads must all finish (no deadlock, no starvation)
    drop(done_tx);
    let deadline = Instant::now() + std::time::Duration::from_secs(240);
    let mut finished = 0;
    while finished < 24 {
        let left = deadline.saturating_duration_since(Instant::now());
        done_rx
            .recv_timeout(left)
            .expect("a quiet thread did not finish in 240 s: deadlock or starvation");
        finished += 1;
    }
    stop.store(true, Ordering::SeqCst);
    let mut worst = std::time::Duration::ZERO;
    for h in quiet {
        let (cluster, last, slowest) = h.join().unwrap();
        // series s of a thread has the constant value cluster + s * 0.5: the last answer is the
        // average of ten equal values, compared with the same arithmetic done by hand
        let s = 39u128;
        let v = cluster as f64 + (s as f64) * 0.5;
        let mut sum = 0.0;
        for _ in 0..10 {
            sum += v;
        }
        assert_eq!(
            last.map(f64::to_bits),
            Some((sum / 10.0).to_bits()),
            "cluster {cluster}"
        );
        worst = worst.max(slowest);
    }
    let bursts: u128 = burst.into_iter().map(|h| h.join().unwrap()).sum();
    reload.join().unwrap();
    // no quiet series was lost to the reloads or to the burst of the other cluster
    for c in 1..=12u128 {
        assert_eq!(
            w.cluster_stats(Uuid::from_u128(c)),
            (80, 0),
            "quiet cluster {c} keeps its 80 series and refused none"
        );
    }
    let (hot_count, hot_trimmed) = w.cluster_stats(hot);
    assert!(
        hot_count <= cap,
        "the hot cluster stays within its cap: {hot_count}"
    );
    assert!(
        hot_trimmed > 0,
        "the burst reached the cap and its new series were refused ({bursts} pushes)"
    );
    let stats = w.stats();
    assert_eq!(
        stats.series,
        12 * 80 + hot_count,
        "the counter and the maps agree"
    );
    eprintln!(
        "qa421 stress: slowest single push on a quiet cluster during the burst: {worst:?}; hot cluster: {hot_count} held, {hot_trimmed} refused after {bursts} new series (debug build)"
    );
    assert!(
        worst < std::time::Duration::from_secs(5),
        "a quiet cluster waited {worst:?} for a push"
    );
}

/// FLIPPED (integration), was `qa_set_horizon_during_pushes_never_drops_a_live_series`: QA raced
/// rule reloads (`set_horizon`, longer then shorter, again and again) against a series that is
/// written without a pause. The horizon and its setter are gone (the idle retention is the fixed
/// 600 s and a rule reload no longer touches the windows), so the race that remains is the
/// sweeps (the evaluator loop's and the shard's) against the pushes: a live series must never
/// lose its window, no `None` after the warm-up. The sweeper thread does not move the clock (the
/// pusher moves it 5 ms per sample), so a slow pusher thread cannot make the series idle.
#[test]
fn qa_sweeps_racing_the_pushes_never_drop_a_live_series() {
    let (clk, t) = fixed_clock(1_000_000);
    let w = Arc::new(ClusterWindows::with_clock_and_cap(clk, 1_000));
    let stop = Arc::new(AtomicBool::new(false));
    let sweeper = {
        let w = w.clone();
        let stop = stop.clone();
        std::thread::spawn(move || {
            let mut sweeps = 0u64;
            while !stop.load(Ordering::SeqCst) {
                w.sweep();
                sweeps += 1;
            }
            sweeps
        })
    };
    let mut gaps = 0;
    for seq in 1..=20_000u64 {
        t.fetch_add(5, Ordering::SeqCst);
        let r = push(&w, 1, 1, 4.0, "s", seq);
        if seq >= 3 && r != Some(4.0) {
            gaps += 1;
        }
    }
    stop.store(true, Ordering::SeqCst);
    let sweeps = sweeper.join().unwrap();
    assert!(sweeps > 0, "the sweeper ran");
    assert_eq!(gaps, 0, "a live series lost its window to a sweep");
}

// ---------------------------------------------------------------------------------------------
// 7. presence: the beat repeats (a second evaluator that starts later is heard)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn qa_a_watcher_beats_again_every_interval_not_only_once() {
    let nats = crate::nats_stub::NatsStub::start().await;
    let a = async_nats::connect(nats.url()).await.unwrap();
    let watch = spawn_presence_watch(crate::nats_stub::bus_of(&a));
    let started = Instant::now();
    loop {
        let beats = nats.published_on(PRESENCE_SUBJECT).len();
        if beats >= 2 {
            break;
        }
        assert!(
            started.elapsed() < PRESENCE_INTERVAL * 2,
            "only {beats} beat(s) in {:?}",
            started.elapsed()
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert!(
        started.elapsed() >= PRESENCE_INTERVAL / 2,
        "the beats are an interval apart"
    );
    drop(watch); // the handle is an `AbortOnDrop` (it had `.abort()` as a bare JoinHandle)
}

// ---------------------------------------------------------------------------------------------
// 8. the peer is forgotten at the exact time (kills `<=` vs `<` of the liveness window)
// ---------------------------------------------------------------------------------------------

#[test]
fn qa_a_peer_is_alive_for_less_than_three_beats_exactly() {
    let me = Uuid::from_u128(1);
    let (a, b) = (Uuid::from_u128(2), Uuid::from_u128(3));
    let mut t = PresenceTracker::new(me);
    assert_eq!(t.heard(a, 0), Some(1));
    assert_eq!(t.heard(b, 29_999), None);
    assert_eq!(t.peer_count(), 2, "A is 29 999 ms old: alive");
    let mut t = PresenceTracker::new(me);
    assert_eq!(t.heard(a, 0), Some(1));
    assert_eq!(t.heard(b, 30_000), None);
    assert_eq!(t.peer_count(), 1, "A is exactly 30 000 ms old: gone");
}

// ---------------------------------------------------------------------------------------------
// 9. the sweep of a push happens at exactly the interval (kills `>=` vs `>` of SWEEP_INTERVAL)
// ---------------------------------------------------------------------------------------------

#[test]
fn qa_a_push_sweeps_the_shard_exactly_when_the_interval_has_passed() {
    // FLIPPED (integration): the expiry is strict (idle EXACTLY 600 000 ms is still alive), so A
    // is written at 999_999: at 1_600_000 it is idle 600_001 ms, the first moment it is gone.
    let (clk, t) = fixed_clock(999_999);
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    let cluster = Uuid::from_u128(1);
    push(&w, 1, 1, 1.0, "s", 1); // A, written at 999_999; the shard's last sweep is that time
    t.store(1_570_000, Ordering::SeqCst);
    push(&w, 1, 2, 1.0, "s", 1); // B: a sweep (570 s since the last), A is 570 s idle: alive
    assert_eq!(w.cluster_stats(cluster).0, 2);
    t.store(1_599_999, Ordering::SeqCst);
    push(&w, 1, 3, 1.0, "s", 1); // C: 29 999 ms since the sweep: none
    assert_eq!(w.cluster_stats(cluster).0, 3, "no sweep 29 999 ms after");
    t.store(1_600_000, Ordering::SeqCst);
    push(&w, 1, 4, 1.0, "s", 1); // D: exactly 30 000 ms since the sweep, A is idle 600 001 ms
    assert!(
        w.samples_of(cluster, &series(1)).is_empty(),
        "the sweep is due at exactly the interval and dropped A"
    );
    assert_eq!(w.cluster_stats(cluster).0, 3);
}
