//! VEZHA-21: the in-memory window against the Redis window it replaces (differential tests on
//! generated sample streams), and the behaviour of the structure itself (retention, the memory
//! cap and its refusal policy, shards, the idle sweep, presence). Every test here is also in
//! every plain `cargo test` (the Redis stub is in process).

use super::harness::{Both, Rng, decimal_stream, stream};
use super::*;
use std::sync::atomic::{AtomicI64, Ordering};
// the domain names only the tests use (the constants and the continuation rule moved to the domain crate, VEZHA-34 D3a2);
// the children of this module take them with their `use super::*`
use super::presence_watch::{PRESENCE_INTERVAL, spawn_presence_watch};
use crate::nats_stub::PRESENCE_SUBJECT;
use std::time::Duration;
use vezha_domain::alerting_window::{
    CAP_SWEEP_INTERVAL_MS, DEFAULT_WINDOW_SAMPLES, PresenceTracker, RETENTION_MS, RETENTION_SECS,
    RUN_SWEEP_INTERVAL_MS, SWEEP_INTERVAL_MS, is_expired, parse_presence_beat, presence_beat,
    window_continues,
};

const WINDOW: usize = DEFAULT_WINDOW_SAMPLES;

fn clock() -> (Clock, Arc<AtomicI64>) {
    let t = Arc::new(AtomicI64::new(1_000_000));
    let reader = t.clone();
    (Arc::new(move || reader.load(Ordering::SeqCst)), t)
}

fn put(
    windows: &ClusterWindows,
    cluster: Uuid,
    series: u128,
    value: f64,
    session: &str,
    seq: u64,
) -> Option<f64> {
    windows.push(
        cluster,
        &SeriesRef {
            server_id: Uuid::from_u128(series),
            metric_key: "m",
            dim_hash: "default",
        },
        &Sample {
            value,
            session_id: session,
            seq,
        },
        WINDOW,
    )
}

/// One sample of the metric `m` of `server` with the label set `dim`.
fn put_dim(
    windows: &ClusterWindows,
    cluster: Uuid,
    server: u128,
    dim: &str,
    seq: u64,
) -> Option<f64> {
    windows.push(
        cluster,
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
        WINDOW,
    )
}

// ---------------------------------------------------------------------------------------------
// the differential tests: every answer of the Redis window, from the memory window
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn differential_single_series_streams_answer_alike() {
    let mut pushes = 0;
    for seed in 1..=150u64 {
        let mut both = Both::new().await;
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        for step in stream(&mut rng, 100, false) {
            both.advance(step.dt_ms);
            both.push(0, step.value, WINDOW, &step.session, step.seq)
                .await;
            pushes += 1;
        }
    }
    assert_eq!(pushes, 15_000);
}

#[tokio::test]
async fn differential_decimal_valued_streams_answer_alike() {
    // values such as 37.419, not multiples of 1/1024: the running sum of the memory window and the
    // `{:.17}` text of the Redis one still agree bit for bit while the magnitude is 0.1 or more
    // (see `harness::decimal_stream`); the average is NOT recomputed from the ring in either
    let mut pushes = 0;
    let mut reported = 0;
    for seed in 1..=120u64 {
        let mut both = Both::new().await;
        let mut rng = Rng(seed.wrapping_mul(0xB492_B66F_BE98_F273) | 1);
        for step in decimal_stream(&mut rng, 100) {
            both.advance(step.dt_ms);
            let answer = both
                .push(0, step.value, WINDOW, &step.session, step.seq)
                .await;
            pushes += 1;
            reported += usize::from(answer.is_some());
        }
    }
    assert_eq!(pushes, 12_000);
    // (the generated gaps restart the window often, so most answers are still warming up)
    assert!(reported > 3_000, "{reported} reported averages");
}

#[tokio::test]
async fn differential_streams_with_non_finite_values_answer_alike() {
    // NaN and infinities were written as JSON null and read back as a lost ring, so the NEXT
    // sample restarted the window; the memory window does the same
    let mut seen_nan_average = false;
    for seed in 1..=100u64 {
        let mut both = Both::new().await;
        let mut rng = Rng(seed.wrapping_mul(0xD6E8_FEB8_6659_FD93) | 1);
        for step in stream(&mut rng, 100, true) {
            both.advance(step.dt_ms);
            let answer = both
                .push(0, step.value, WINDOW, &step.session, step.seq)
                .await;
            seen_nan_average |= answer.is_some_and(f64::is_nan);
        }
    }
    assert!(
        seen_nan_average,
        "the generator reaches an average that is NaN"
    );
}

#[tokio::test]
async fn differential_interleaved_series_of_several_servers_metrics_and_label_sets() {
    // 12 series (3 servers x 2 metrics x 2 label sets) in ONE shard, their samples interleaved
    for seed in 1..=60u64 {
        let mut both = Both::new().await;
        let mut rng = Rng(seed.wrapping_mul(0xA24B_AED4_963E_E407) | 1);
        let mut streams: Vec<std::vec::IntoIter<_>> = (0..12)
            .map(|_| stream(&mut rng, 40, false).into_iter())
            .collect();
        let mut live = 12;
        while live > 0 {
            let idx = rng.below(12) as usize;
            match streams[idx].next() {
                Some(step) => {
                    both.advance(step.dt_ms.min(5_000));
                    both.push(idx, step.value, WINDOW, &step.session, step.seq)
                        .await;
                }
                None => {
                    live = streams.iter().filter(|s| s.len() > 0).count();
                }
            }
        }
        // the series never leaked into each other: 12 series, none more
        assert_eq!(both.windows.cluster_stats(both.cluster).0, 12);
    }
}

#[tokio::test]
async fn differential_windows_of_other_sizes_answer_alike() {
    // a stored ring of another size is discarded; the window size may differ per call
    for seed in 1..=60u64 {
        let mut both = Both::new().await;
        let mut rng = Rng(seed.wrapping_mul(0xC13F_A9A9_02A6_328F) | 1);
        for step in stream(&mut rng, 80, false) {
            both.advance(step.dt_ms);
            let size = [1usize, 2, 3, 4, 10, 10, 10][rng.below(7) as usize];
            both.push(0, step.value, size, &step.session, step.seq)
                .await;
        }
    }
}

#[tokio::test]
async fn differential_at_the_memory_cap_new_series_are_refused_and_the_established_ones_answer_alike()
 {
    // cap 5, eight series. The memory window REFUSES a series that is new (or expired and
    // returning) while 5 live ones exist: it answers `None`, counts it, and keeps every
    // established series untouched. The same for a server that holds its QUOTA of 2 (three
    // servers of eight series, so the quota and the cap both bind). The model mirrors that on the
    // Redis side by not sending the refused sample at all (the old window has no notion of a cap
    // or a quota); everything the two windows both hold must answer alike, and the counters must
    // match the model.
    const CAP: usize = 5;
    const QUOTA: usize = 2;
    let mut refusals_total = 0u64;
    let mut quota_refusals_seen = false;
    let mut seen_established_after_refusal = false;
    for seed in 1..=60u64 {
        let mut both = Both::with_cap_and_quota(CAP, QUOTA).await;
        let mut rng = Rng(seed.wrapping_mul(0xE703_7ED1_A0B4_28DB) | 1);
        let mut streams: Vec<Vec<_>> = (0..8).map(|_| stream(&mut rng, 30, false)).collect();
        let mut live: std::collections::HashMap<usize, i64> = std::collections::HashMap::new();
        let mut refused = 0u64;
        for round in 0..240 {
            let idx = rng.below(8) as usize;
            let Some(step) = streams[idx].pop() else {
                continue;
            };
            both.advance(1 + (step.dt_ms % 3_000));
            let now = both.now();
            // a series idle for MORE than the retention is gone (strict, as the Redis key)
            live.retain(|_, last| now - *last <= both.retention_ms);
            let server = Both::server(idx);
            let of_server = live.keys().filter(|i| Both::server(**i) == server).count();
            if !live.contains_key(&idx) && (live.len() >= CAP || of_server >= QUOTA) {
                quota_refusals_seen |= live.len() < CAP && of_server >= QUOTA;
                // the cap or the quota refuses it: nothing is stored on either side
                let answer = both.fresh_push(idx, step.value, WINDOW, &step.session, step.seq);
                assert_eq!(
                    answer, None,
                    "round {round}: a refused series reports nothing"
                );
                refused += 1;
                seen_established_after_refusal |= !live.is_empty();
            } else {
                live.insert(idx, now);
                both.push(idx, step.value, WINDOW, &step.session, step.seq)
                    .await;
            }
            let (count, counted) = both.windows.cluster_stats(both.cluster);
            assert!(count <= CAP, "round {round}: {count} series, cap {CAP}");
            assert_eq!(count, live.len(), "round {round}");
            assert_eq!(counted, refused, "round {round}");
            both.windows.assert_consistent();
        }
        refusals_total += refused;
    }
    assert!(
        refusals_total > 100,
        "the scenario really refuses ({refusals_total})"
    );
    assert!(quota_refusals_seen, "the quota refused below the cap too");
    assert!(seen_established_after_refusal);
}

// ---------------------------------------------------------------------------------------------
// the structure: window arithmetic, retention, the cap
// ---------------------------------------------------------------------------------------------

#[test]
fn the_window_reports_after_three_samples_and_keeps_the_last_ten() {
    let (clk, _) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    let c = Uuid::from_u128(1);
    assert_eq!(put(&w, c, 1, 10.0, "s", 1), None);
    assert_eq!(put(&w, c, 1, 20.0, "s", 2), None);
    assert_eq!(put(&w, c, 1, 60.0, "s", 3), Some(30.0));
    let mut last = None;
    for n in 4..=12u64 {
        last = put(&w, c, 1, n as f64, "s", n);
    }
    // the window holds samples 3..=12 now (the first two left it): 60 + (4 + .. + 12) = 132
    assert_eq!(last, Some(13.2));
    assert_eq!(w.stats().samples, 10);
}

#[test]
fn the_ring_holds_the_values_only_oldest_first() {
    // the ring has no timestamps (the idle clock is a field of the series, not of the samples)
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    let c = Uuid::from_u128(1);
    for n in 1..=12u64 {
        t.fetch_add(250, Ordering::SeqCst);
        put(&w, c, 1, n as f64, "s", n);
    }
    let key = SeriesRef {
        server_id: Uuid::from_u128(1),
        metric_key: "m",
        dim_hash: "default",
    };
    assert_eq!(
        w.samples_of(c, &key),
        [3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0]
    );
    assert_eq!(
        std::mem::size_of::<f64>(),
        8,
        "8 bytes a sample, not 16 (value and receive time)"
    );
}

#[test]
fn a_series_is_alive_for_exactly_the_retention_and_gone_one_millisecond_later() {
    // Redis: a key is expired when `now > expire_at`, so a key idle for exactly 600 s is there
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    let c = Uuid::from_u128(1);
    for n in 1..=3u64 {
        put(&w, c, 1, 100.0, "s", n);
    }
    t.fetch_add(599_999, Ordering::SeqCst);
    assert_eq!(put(&w, c, 1, 100.0, "s", 4), Some(100.0));
    // exactly 600 000 ms after that write it is alive: the successor goes on
    t.fetch_add(600_000, Ordering::SeqCst);
    assert_eq!(put(&w, c, 1, 100.0, "s", 5), Some(100.0));
    assert_eq!(w.stats().samples, 5);
    // one ms past the retention it has expired: the same successor starts over
    t.fetch_add(600_001, Ordering::SeqCst);
    assert_eq!(put(&w, c, 1, 100.0, "s", 6), None);
    assert_eq!(w.stats().samples, 1);
}

#[test]
fn the_lookup_and_the_sweep_each_decide_expiry_at_the_exact_millisecond() {
    // the lookup alone: a sweep ran 1 ms before, so the push below does not sweep and it is
    // `is_expired` that decides (a push after a long pause is decided by the sweep it triggers)
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    let c = Uuid::from_u128(1);
    for n in 1..=3u64 {
        put(&w, c, 1, 100.0, "s", n);
    }
    t.fetch_add(600_000, Ordering::SeqCst);
    assert_eq!(w.sweep(), 0, "idle 600 000 ms: alive");
    t.fetch_add(1, Ordering::SeqCst);
    assert_eq!(put(&w, c, 1, 100.0, "s", 4), None, "idle 600 001 ms: gone");
    // and one that is still alive at the exact boundary of the lookup
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    for n in 1..=3u64 {
        put(&w, c, 1, 100.0, "s", n);
    }
    t.fetch_add(599_999, Ordering::SeqCst);
    assert_eq!(w.sweep(), 0);
    t.fetch_add(1, Ordering::SeqCst);
    assert_eq!(put(&w, c, 1, 100.0, "s", 4), Some(100.0), "idle 600 000 ms");
    // the sweep alone
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    for n in 1..=3u64 {
        put(&w, c, 1, 100.0, "s", n);
    }
    t.fetch_add(600_000, Ordering::SeqCst);
    assert_eq!(w.sweep(), 0);
    t.fetch_add(1, Ordering::SeqCst);
    assert_eq!(w.sweep(), 1);
}

#[test]
fn the_retention_is_ten_minutes_whatever_the_cooldowns_are() {
    // the ticket's `2 x cooldown` horizon has no consumer (the window is by count, cooldown and
    // auto-resolve never read it), so there is no horizon: every cluster keeps an idle series
    // for exactly what the Redis EXPIRE did
    assert_eq!(RETENTION_SECS, 600);
    assert_eq!(RETENTION_MS, 600_000);
    assert!(!is_expired(0, 600_000));
    assert!(is_expired(0, 600_001));
    assert!(
        !is_expired(100, 50),
        "a clock that went backwards expires nothing"
    );
}

#[test]
fn a_push_sweeps_the_idle_series_of_its_shard_at_most_once_per_interval() {
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    let c = Uuid::from_u128(1);
    for series in 1..=3u128 {
        put(&w, c, series, 1.0, "s", 1);
    }
    t.fetch_add(RETENTION_MS - 1_000, Ordering::SeqCst);
    // this push is past the sweep interval, so the shard is swept (nothing is expired yet)
    put(&w, c, 4, 1.0, "s", 1);
    assert_eq!(w.stats().series, 4);
    // now series 1..=3 are expired, but the last sweep was 1.5 s ago: a push does not sweep
    t.fetch_add(1_500, Ordering::SeqCst);
    put(&w, c, 5, 1.0, "s", 1);
    assert_eq!(w.stats().series, 5);
    // past the interval it does: 1..=3 go, 4 and 5 and the new one stay
    t.fetch_add(SWEEP_INTERVAL_MS, Ordering::SeqCst);
    put(&w, c, 6, 1.0, "s", 1);
    assert_eq!(w.stats().series, 3);
}

fn series_key(n: u128) -> SeriesRef<'static> {
    SeriesRef {
        server_id: Uuid::from_u128(n),
        metric_key: "m",
        dim_hash: "default",
    }
}

#[test]
fn at_the_memory_cap_a_new_series_is_refused_and_counted_and_no_established_one_is_touched() {
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    let c = Uuid::from_u128(1);
    for series in 1..=100u128 {
        t.fetch_add(10, Ordering::SeqCst);
        for n in 1..=2u64 {
            put(&w, c, series, 5.0, "s", n);
        }
    }
    assert_eq!(w.cluster_stats(c), (100, 0));
    // a 101st series is refused: no window, no answer, a count; series 1, the oldest, stays
    t.fetch_add(10, Ordering::SeqCst);
    assert_eq!(put(&w, c, 101, 5.0, "s", 1), None);
    assert_eq!(w.cluster_stats(c), (100, 1));
    assert!(w.samples_of(c, &series_key(101)).is_empty());
    for kept in [1u128, 2, 50, 100] {
        assert_eq!(
            w.samples_of(c, &series_key(kept)).len(),
            2,
            "series {kept} was not touched"
        );
    }
    // the refused one is refused again by its next samples (each is counted), while every
    // established series goes on warming: the third sample reports
    for n in 2..=3u64 {
        assert_eq!(put(&w, c, 101, 5.0, "s", n), None);
    }
    assert_eq!(w.cluster_stats(c), (100, 3));
    for series in 1..=100u128 {
        assert_eq!(
            put(&w, c, series, 5.0, "s", 3),
            Some(5.0),
            "series {series}"
        );
    }
    assert_eq!(
        w.cluster_stats(c),
        (100, 3),
        "established series are never refused"
    );
}

#[test]
fn at_the_cap_idle_series_are_reclaimed_before_a_new_one_is_refused() {
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 10);
    let c = Uuid::from_u128(1);
    for series in 1..=10u128 {
        put(&w, c, series, 5.0, "s", 1);
    }
    // all ten idle past the retention except series 3: the cap, not the sweep interval, frees
    // them (a cap sweep needs CAP_SWEEP_INTERVAL_MS since the last sweep, which the push of
    // series 3 was)
    t.fetch_add(RETENTION_MS - 1, Ordering::SeqCst);
    put(&w, c, 3, 5.0, "s", 2); // keeps series 3 alive
    t.fetch_add(CAP_SWEEP_INTERVAL_MS + 1, Ordering::SeqCst);
    put(&w, c, 11, 5.0, "s", 1);
    let (count, refused) = w.cluster_stats(c);
    assert_eq!(
        refused, 0,
        "expired series made the room, nothing was refused"
    );
    assert_eq!(count, 2, "series 3 and the new one");
}

#[test]
fn a_flood_at_the_cap_does_not_sweep_the_shard_on_every_push() {
    // the cap sweep that makes room for a new series runs at most once per
    // CAP_SWEEP_INTERVAL_MS, so a flood of refused series cannot make every push scan the shard
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 10);
    let c = Uuid::from_u128(1);
    for series in 1..=10u128 {
        put(&w, c, series, 5.0, "s", 1);
    }
    // 599 900 ms on the ten are idle but alive: a new series is refused, after a sweep that
    // dropped nothing
    t.fetch_add(RETENTION_MS - 100, Ordering::SeqCst);
    assert_eq!(put(&w, c, 11, 5.0, "s", 1), None);
    // 101 ms later the ten have expired, but that sweep was 101 ms ago: no sweep, still refused
    t.fetch_add(101, Ordering::SeqCst);
    assert_eq!(put(&w, c, 12, 5.0, "s", 1), None);
    assert_eq!(w.cluster_stats(c), (10, 2));
    // a full interval after the sweep it runs again, reclaims the ten and admits the series
    t.fetch_add(CAP_SWEEP_INTERVAL_MS, Ordering::SeqCst);
    assert_eq!(put(&w, c, 12, 5.0, "s", 1), None, "admitted, warming up");
    assert_eq!(w.cluster_stats(c), (1, 2));
}

#[test]
fn the_cap_sweep_is_due_at_exactly_its_interval_not_a_millisecond_before() {
    // pins CAP_SWEEP_INTERVAL_MS: the sweep that makes room at the cap runs when the last sweep
    // is at least this old (`>=`)
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 10);
    let c = Uuid::from_u128(1);
    let t0 = t.load(Ordering::SeqCst);
    for series in 1..=10u128 {
        put(&w, c, series, 5.0, "s", 1);
    }
    // 599 999 ms on: the push of series 3 sweeps the shard (the last sweep was 30 s or more ago),
    // finds nothing expired and keeps series 3 alive; the sweep clock is now t1
    let t1 = t0 + RETENTION_MS - 1;
    t.store(t1, Ordering::SeqCst);
    put(&w, c, 3, 5.0, "s", 2);
    // the other nine are idle more than the retention from t0 + 600 001 on. 999 ms after t1 the
    // cap sweep is NOT due: the new series is refused although nine series are expired
    t.store(t1 + CAP_SWEEP_INTERVAL_MS - 1, Ordering::SeqCst);
    assert_eq!(put(&w, c, 11, 5.0, "s", 1), None);
    assert_eq!(
        w.cluster_stats(c),
        (10, 1),
        "no sweep one millisecond early"
    );
    // exactly one interval after the last sweep it is due: the nine are reclaimed, the new series
    // is admitted
    t.store(t1 + CAP_SWEEP_INTERVAL_MS, Ordering::SeqCst);
    assert_eq!(
        put(&w, c, 11, 5.0, "s", 1),
        None,
        "warming up, but admitted"
    );
    assert_eq!(w.cluster_stats(c), (2, 1), "series 3 and the new one");
    w.assert_consistent();
}

#[test]
fn a_shard_never_grows_past_its_cap_and_other_clusters_are_not_touched() {
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    let (busy, quiet) = (Uuid::from_u128(1), Uuid::from_u128(2));
    for n in 1..=3u64 {
        put(&w, quiet, 7, 9.0, "s", n);
    }
    for series in 1..=5_000u128 {
        t.fetch_add(1, Ordering::SeqCst);
        put(&w, busy, series, 1.0, "s", 1);
        assert!(w.cluster_stats(busy).0 <= 100);
    }
    let (count, refused) = w.cluster_stats(busy);
    assert_eq!(count, 100);
    assert_eq!(
        count + refused as usize,
        5_000,
        "every series is held or counted as refused"
    );
    assert_eq!(w.samples_of(quiet, &series_key(7)).len(), 3);
    assert_eq!(put(&w, quiet, 7, 9.0, "s", 4), Some(9.0));
    assert_eq!(w.stats().clusters, 2);
}

// ---------------------------------------------------------------------------------------------
// F1: a flood from one server must not cost the others their windows
// ---------------------------------------------------------------------------------------------

/// One sample of the metric `metric` of `server` with the label set `dim`.
fn put_series(
    windows: &ClusterWindows,
    cluster: Uuid,
    server: u128,
    metric: &str,
    dim: &str,
    seq: u64,
) -> Option<f64> {
    windows.push(
        cluster,
        &SeriesRef {
            server_id: Uuid::from_u128(server),
            metric_key: metric,
            dim_hash: dim,
        },
        &Sample {
            value: 1.0,
            session_id: "s",
            seq,
        },
        WINDOW,
    )
}

#[test]
fn several_flooding_servers_fill_the_cap_but_server_b_established_series_stay_intact_and_warming() {
    let (clk, t) = clock();
    let cap = 1_000; // the quota of a server is 250
    let w = ClusterWindows::with_clock_and_cap(clk, cap);
    let c = Uuid::from_u128(1);
    let b = 0xB_u128;
    // server B: 20 series (its dimensions), two samples each: warming up
    for dim in 0..20 {
        for seq in 1..=2u64 {
            assert_eq!(put_dim(&w, c, b, &format!("b{dim}"), seq), None);
        }
    }
    // four servers flood 12 500 distinct label sets each, one sample each (an agent can invent
    // them): 50 000 in all, and between them they can take the whole cap
    // (one after the other: A1 to A3 stop at their quota of 250, A4 at the cap, with 230)
    let flooders = [0xA1_u128, 0xA2, 0xA3, 0xA4];
    for a in flooders {
        for flood in 0..12_500u64 {
            t.fetch_add(1, Ordering::SeqCst);
            put_dim(&w, c, a, &format!("a{flood}"), 1);
        }
    }
    let (series, refused) = w.cluster_stats(c);
    assert_eq!(series, cap, "the shard stops at its cap");
    w.assert_consistent();
    assert_eq!(
        w.series_of_server(c, Uuid::from_u128(b)),
        20,
        "B lost nothing"
    );
    // 20 of B + 250 + 250 + 250 of the first three flooders + what is left of the cap
    assert_eq!(w.series_of_server(c, Uuid::from_u128(flooders[3])), 230);
    assert_eq!(refused, 50_000 - (cap as u64 - 20), "the rest was refused");
    // B's established windows were not reset by the flood: the third sample reports, over THREE
    // samples (the two before the flood and this one)
    for dim in 0..20 {
        assert_eq!(
            put_dim(&w, c, b, &format!("b{dim}"), 3),
            Some(1.0),
            "B series {dim} warmed up normally"
        );
        let key = SeriesRef {
            server_id: Uuid::from_u128(b),
            metric_key: "m",
            dim_hash: &format!("b{dim}"),
        };
        assert_eq!(w.samples_of(c, &key).len(), 3);
    }
    assert_eq!(
        w.cluster_stats(c).1,
        refused,
        "established series are never refused"
    );
    // the honest cost to B at the CLUSTER cap: a NEW series of B is refused until idle ones expire
    assert_eq!(put_dim(&w, c, b, "brand-new", 1), None);
    assert_eq!(w.cluster_stats(c).1, refused + 1);
    assert_eq!(
        w.quota_refused(c),
        3 * (12_500 - 250),
        "the quota refused every sample of the three flooders that stopped at it; A4 and B met the cap"
    );
    // ... which they do, 600 s after the flood stopped. B keeps reporting all that time (one
    // sample every 100 s, refreshing its idle clock), so only the flooders' series expire
    for step in 0..7u64 {
        t.fetch_add(100_000, Ordering::SeqCst);
        for dim in 0..20 {
            assert_eq!(
                put_dim(&w, c, b, &format!("b{dim}"), 4 + step),
                Some(1.0),
                "B series {dim} is alive after {} s",
                (step + 1) * 100
            );
        }
    }
    for seq in 1..=3u64 {
        let got = put_dim(&w, c, b, "brand-new", seq);
        assert_eq!(got.is_some(), seq == 3, "seq {seq}");
    }
    w.assert_consistent();
}

#[test]
fn one_server_cannot_take_more_than_its_quota_and_the_others_new_series_still_get_windows() {
    let (clk, t) = clock();
    let cap = 1_000;
    let w = ClusterWindows::with_clock_and_cap(clk, cap);
    let c = Uuid::from_u128(1);
    let (a, b, other) = (0xA_u128, 0xB_u128, 0xC_u128);
    assert_eq!(server_quota(cap), 250, "a quarter of the cap");
    // server B: 20 established series, two samples each
    for dim in 0..20 {
        for seq in 1..=2u64 {
            put_dim(&w, c, b, &format!("b{dim}"), seq);
        }
    }
    // server A floods 50 000 distinct label sets of the referenced metric, one sample each
    for flood in 0..50_000u64 {
        t.fetch_add(1, Ordering::SeqCst);
        put_dim(&w, c, a, &format!("a{flood}"), 1);
    }
    let a_id = Uuid::from_u128(a);
    assert_eq!(
        w.series_of_server(c, a_id),
        250,
        "A holds its quota, no more"
    );
    assert_eq!(w.cluster_stats(c), (270, 50_000 - 250));
    assert_eq!(
        w.quota_refused(c),
        50_000 - 250,
        "every refusal was the quota's: the cap was never reached"
    );
    w.assert_consistent();
    // the others' NEW series still get windows, at once
    for (server, dim) in [(b, "brand-new"), (other, "first")] {
        for seq in 1..=3u64 {
            assert_eq!(
                put_dim(&w, c, server, dim, seq).is_some(),
                seq == 3,
                "server {server:#x} {dim} seq {seq}"
            );
        }
    }
    assert_eq!(
        w.cluster_stats(c).1,
        50_000 - 250,
        "nobody else was refused"
    );
    // the established series are intact, A's own too: its first flood series warms up normally
    for dim in 0..20 {
        assert_eq!(put_dim(&w, c, b, &format!("b{dim}"), 3), Some(1.0));
    }
    for flood in 0..250u64 {
        assert_eq!(put_dim(&w, c, a, &format!("a{flood}"), 2), None);
        assert_eq!(put_dim(&w, c, a, &format!("a{flood}"), 3), Some(1.0));
    }
    assert_eq!(
        w.cluster_stats(c).1,
        50_000 - 250,
        "an established series is not a refusal"
    );
    // A's next NEW series is refused again, and counted
    assert_eq!(put_dim(&w, c, a, "one-more", 1), None);
    assert_eq!(w.cluster_stats(c).1, 50_000 - 250 + 1);
    assert_eq!(w.series_of_server(c, a_id), 250);
    // the quota is freed as A's series expire: A stops, 600 s pass (B and C keep reporting)
    t.fetch_add(RETENTION_MS + 1, Ordering::SeqCst);
    for dim in 0..20 {
        put_dim(&w, c, b, &format!("b{dim}"), 4);
    }
    // (B's series were idle too, so those samples restarted them: that is not under test here)
    for seq in 1..=3u64 {
        assert_eq!(put_dim(&w, c, a, "after-expiry", seq).is_some(), seq == 3);
    }
    assert_eq!(
        w.series_of_server(c, a_id),
        1,
        "A's 250 expired and its quota was freed"
    );
    w.assert_consistent();
}

#[test]
fn the_quota_is_freed_by_the_sweep_of_the_evaluator_loop_too() {
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 40); // quota 10
    let c = Uuid::from_u128(1);
    for dim in 0..10 {
        put_dim(&w, c, 0xA, &format!("a{dim}"), 1);
    }
    put_dim(&w, c, 0xB, "b0", 1);
    assert_eq!(put_dim(&w, c, 0xA, "a-over", 1), None, "at the quota");
    assert_eq!(w.cluster_stats(c), (11, 1));
    // the loop sweeper (not a push) removes the idle series: the quota counters go down with them
    t.fetch_add(RETENTION_MS + 1, Ordering::SeqCst);
    assert_eq!(w.sweep(), 11);
    assert_eq!(w.cluster_stats(c).0, 0);
    w.assert_consistent();
    for dim in 0..10 {
        put_dim(&w, c, 0xA, &format!("again{dim}"), 1);
    }
    assert_eq!(w.series_of_server(c, Uuid::from_u128(0xA)), 10);
    assert_eq!(
        w.cluster_stats(c),
        (10, 1),
        "no new refusal: the quota was free"
    );
    assert_eq!(put_dim(&w, c, 0xA, "over-again", 1), None);
    assert_eq!(w.cluster_stats(c), (10, 2));
    w.assert_consistent();
}

#[test]
fn an_expired_series_that_returns_gives_back_its_own_quota_slot_before_it_is_admitted_again() {
    // the path that is not the sweep's: a series that expired BETWEEN two sweeps is removed by its
    // own next sample (the Redis key had vanished) and then admitted as a new one. Its slot must
    // be given back first, or a server at its quota would refuse its own returning series.
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 40); // quota 10
    let c = Uuid::from_u128(1);
    let a = Uuid::from_u128(0xA);
    let t0 = t.load(Ordering::SeqCst);
    for dim in 0..10 {
        put_dim(&w, c, 0xA, &format!("a{dim}"), 1);
    }
    // a push 10 ms before the series expire sweeps the shard (nothing is expired yet): the next
    // sweep is 30 s away
    t.store(t0 + RETENTION_MS - 10, Ordering::SeqCst);
    put_dim(&w, c, 0xB, "b0", 1);
    t.store(t0 + RETENTION_MS + 1, Ordering::SeqCst);
    assert_eq!(put_dim(&w, c, 0xA, "a0", 2), None, "restarted: warming up");
    assert_eq!(
        w.series_of_server(c, a),
        10,
        "the returning series took its own slot, the other nine have not been swept yet"
    );
    assert_eq!(w.cluster_stats(c), (11, 0), "and nothing was refused");
    w.assert_consistent();
}

#[test]
fn the_quota_counts_every_metric_and_label_set_of_the_server_not_each_metric_alone() {
    let (clk, _) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 40); // quota 10
    let c = Uuid::from_u128(1);
    // 5 metrics x 3 label sets = 15 series of one server: 10 are admitted, 5 refused
    let mut admitted = 0;
    for metric in 0..5 {
        for dim in 0..3 {
            put_series(
                &w,
                c,
                0xA,
                &format!("metric.{metric}"),
                &format!("d{dim}"),
                1,
            );
            admitted = w.series_of_server(c, Uuid::from_u128(0xA));
        }
    }
    assert_eq!(admitted, 10);
    assert_eq!(w.cluster_stats(c), (10, 5));
    // another server has a quota of its own, and so has the same metric of another cluster
    assert_eq!(put_series(&w, c, 0xB, "metric.0", "d0", 1), None);
    assert_eq!(w.series_of_server(c, Uuid::from_u128(0xB)), 1);
    let other = Uuid::from_u128(2);
    put_series(&w, other, 0xA, "metric.0", "d0", 1);
    assert_eq!(w.cluster_stats(other), (1, 0));
    // an established series of the server at its quota is never refused
    for seq in 2..=3u64 {
        put_series(&w, c, 0xA, "metric.0", "d0", seq);
    }
    assert_eq!(w.cluster_stats(c).1, 5);
    w.assert_consistent();
}

#[test]
fn the_quota_of_a_tiny_cap_is_at_least_one_series_and_the_default_is_a_quarter() {
    assert_eq!(server_quota(0), 1);
    assert_eq!(server_quota(1), 1);
    assert_eq!(server_quota(3), 1);
    assert_eq!(server_quota(4), 1);
    assert_eq!(server_quota(7), 1);
    assert_eq!(server_quota(8), 2);
    assert_eq!(server_quota(MAX_SERIES_PER_CLUSTER), 5_000);
}

#[test]
fn a_quota_refusal_is_logged_with_the_server_once_a_minute_per_reason() {
    let log = crate::enrolment_otp_tests::capture_warnings();
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 40); // quota 10
    let c = Uuid::new_v4(); // no other test logs this id
    let lines = |what: &str| -> Vec<String> {
        log.text()
            .lines()
            .filter(|l| l.contains(&c.to_string()) && l.contains(what))
            .map(str::to_owned)
            .collect()
    };
    let (a, b) = (Uuid::from_u128(0xA), Uuid::from_u128(0xB));
    for dim in 0..10 {
        put_dim(&w, c, 0xA, &format!("a{dim}"), 1);
        put_dim(&w, c, 0xB, &format!("b{dim}"), 1);
    }
    assert!(
        lines("series quota").is_empty(),
        "nothing is logged below the quota"
    );
    for n in 0..30 {
        put_dim(&w, c, 0xA, &format!("over{n}"), 1);
    }
    let first = lines("series quota");
    assert_eq!(
        first.len(),
        1,
        "30 refusals in one instant, one line: {first:?}"
    );
    assert!(first[0].contains(&format!("server_id={a}")), "{first:?}");
    assert!(first[0].contains("quota_refused_total=1 "), "{first:?}");
    assert!(first[0].contains("max_series_per_server=10"), "{first:?}");
    // another server at its quota within the same minute: counted, not logged again
    put_dim(&w, c, 0xB, "over", 1);
    assert_eq!(lines("series quota").len(), 1);
    assert_eq!(w.quota_refused(c), 31);
    // a minute later the next refusal is logged, naming ITS server and the running total
    t.fetch_add(60_000, Ordering::SeqCst);
    for dim in 0..10 {
        // keep the established series alive (their idle clock) so that the quota still binds
        put_dim(&w, c, 0xB, &format!("b{dim}"), 2);
    }
    put_dim(&w, c, 0xB, "over-later", 1);
    let second = lines("series quota");
    assert_eq!(second.len(), 2, "{second:?}");
    assert!(second[1].contains(&format!("server_id={b}")), "{second:?}");
    assert!(second[1].contains("quota_refused_total=32 "), "{second:?}");
    // the quota lines and the cap lines are separate (the cap was never reached here)
    assert!(lines("series cap").is_empty());
}

#[test]
fn the_alert_window_module_does_not_import_the_evaluator() {
    // the dependency goes one way: `alert_eval` imports `alert_window`, never the reverse (it did,
    // for `AbortOnDrop`, before the guard moved here). This reads the module's own file only: the
    // test files under `alert_window/` are children and may use the evaluator's helpers.
    let source = include_str!("../alert_window.rs");
    for (n, line) in source.lines().enumerate() {
        let code = line.trim_start();
        if code.starts_with("//") {
            continue; // the documentation may name the evaluator
        }
        assert!(
            !code.contains("crate::alert_eval") && !code.contains("super::alert_eval"),
            "alert_window.rs line {} uses the evaluator: {line}",
            n + 1
        );
    }
}

#[test]
fn the_evaluator_loop_still_sweeps_the_windows_and_keeps_the_presence_watch() {
    // pins the wiring of `alert_eval::run` that no unit test reaches without NATS and two
    // databases: a refactor that drops the tick would leave the windows of silent servers held
    // for ever, and one that drops the watch would silence the second-evaluator error. (The
    // behaviour of the sweeper itself is pinned by the loop-sweep tests below.)
    let source = include_str!("../alert_eval.rs");
    let run = source
        .split("pub async fn run(")
        .nth(1)
        .expect("alert_eval::run exists")
        .split("\n}\n")
        .next()
        .expect("run has a body");
    assert!(
        run.contains("window_sweeper.tick(&windows)"),
        "run() must tick the idle sweeper for every message"
    );
    assert!(
        run.contains("spawn_presence_watch(nats.clone())"),
        "run() must start the presence watch"
    );
}

#[test]
fn a_fleet_beyond_the_cap_degrades_by_refusing_new_series_never_by_resetting_live_ones() {
    let (clk, _) = clock();
    let cap = 100;
    let w = ClusterWindows::with_clock_and_cap(clk, cap);
    let c = Uuid::from_u128(1);
    // 150 servers, one series each, 5 samples each in lockstep (a fleet that outgrew the cap)
    let mut reported = vec![0usize; 150];
    for seq in 1..=5u64 {
        for server in 0..150u128 {
            if put(&w, c, 1000 + server, 7.0, "s", seq).is_some() {
                reported[server as usize] += 1;
            }
        }
    }
    // the first 100 servers got their windows and kept them: reports at samples 3, 4 and 5
    assert!(reported[..cap].iter().all(|&n| n == 3), "{reported:?}");
    // the other 50 never got one: nothing reported, and each of their 5 samples is counted
    assert!(reported[cap..].iter().all(|&n| n == 0));
    assert_eq!(w.cluster_stats(c), (cap, 50 * 5));
    for server in 0..cap as u128 {
        assert_eq!(w.samples_of(c, &series_key(1000 + server)).len(), 5);
    }
}

#[test]
fn the_refusal_counter_counts_every_refused_sample_and_only_those() {
    let (clk, _) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 3);
    let c = Uuid::from_u128(1);
    for series in 1..=3u128 {
        put(&w, c, series, 1.0, "s", 1);
    }
    assert_eq!(
        w.stats().refused,
        0,
        "below and at the cap nothing is refused"
    );
    for n in 1..=7u64 {
        put(&w, c, 99, 1.0, "s", n);
    }
    put(&w, c, 1, 1.0, "s", 2); // an established series is not a refusal
    assert_eq!(w.stats().refused, 7);
    assert_eq!(w.stats().series, 3);
    // another cluster has its own cap and its own counter
    let other = Uuid::from_u128(2);
    put(&w, other, 99, 1.0, "s", 1);
    assert_eq!(w.cluster_stats(other), (1, 0));
    assert_eq!(w.stats().refused, 7);
}

#[test]
fn the_refusals_are_logged_once_a_minute_with_the_counter_as_a_structured_field() {
    let log = crate::enrolment_otp_tests::capture_warnings();
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 2);
    let c = Uuid::new_v4(); // no other test logs this id
    let lines = || -> Vec<String> {
        log.text()
            .lines()
            .filter(|l| l.contains(&c.to_string()) && l.contains("series cap"))
            .map(str::to_owned)
            .collect()
    };
    for series in 1..=2u128 {
        put(&w, c, series, 1.0, "s", 1);
    }
    assert!(lines().is_empty(), "nothing is logged below the cap");
    for n in 1..=50u64 {
        put(&w, c, 99, 1.0, "s", n);
    }
    let first = lines();
    assert_eq!(
        first.len(),
        1,
        "50 refusals in one instant, one line: {first:?}"
    );
    assert!(first[0].contains("refused_total=1 "), "{first:?}");
    assert!(first[0].contains("max_series=2"), "{first:?}");
    assert!(
        first[0].contains(&format!("server_id={}", Uuid::from_u128(99))),
        "the line names the server whose series was refused: {first:?}"
    );
    // a minute later the next refusal is logged again, with the running total
    t.fetch_add(60_000, Ordering::SeqCst);
    put(&w, c, 99, 1.0, "s", 51);
    let second = lines();
    assert_eq!(second.len(), 2, "{second:?}");
    assert!(second[1].contains("refused_total=51 "), "{second:?}");
}

#[test]
fn the_same_series_key_in_two_clusters_is_two_windows() {
    let (clk, _) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
    for n in 1..=3u64 {
        put(&w, a, 1, 10.0, "s", n);
        put(&w, b, 1, 50.0, "s", n);
    }
    assert_eq!(put(&w, a, 1, 10.0, "s", 4), Some(10.0));
    assert_eq!(put(&w, b, 1, 50.0, "s", 4), Some(50.0));
}

#[test]
fn a_window_of_another_size_starts_the_series_over() {
    let (clk, _) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    let c = Uuid::from_u128(1);
    let key = series_key(1);
    let push = |size: usize, seq: u64| {
        w.push(
            c,
            &key,
            &Sample {
                value: 50.0,
                session_id: "s",
                seq,
            },
            size,
        )
    };
    for n in 1..=4 {
        push(10, n);
    }
    assert_eq!(push(5, 5), None, "a ring of another size is discarded");
    assert_eq!(w.samples_of(c, &key).len(), 1);
    // a window of 0 or an absurd one is clamped, never a panic or an unbounded ring
    assert_eq!(push(0, 6), Some(50.0), "a window of 0 is a window of 1");
    for n in 7..=3000u64 {
        push(usize::MAX, n);
    }
    assert_eq!(w.samples_of(c, &key).len(), MAX_WINDOW_SAMPLES);
}

#[tokio::test]
async fn a_non_finite_value_makes_the_next_sample_start_the_window_over() {
    let mut both = Both::new().await;
    let a = both.push(0, 1.0, WINDOW, "s", 1).await;
    both.push(0, 1.0, WINDOW, "s", 2).await;
    assert_eq!(a, None);
    both.push(0, f64::NAN, WINDOW, "s", 3).await;
    // the successor continues by sequence, but the window was lost with the NaN
    assert_eq!(both.push(0, 7.0, WINDOW, "s", 4).await, None);
    assert_eq!(both.count(0), 1);
    both.push(0, 7.0, WINDOW, "s", 5).await;
    assert_eq!(both.push(0, 7.0, WINDOW, "s", 6).await, Some(7.0));
}

#[tokio::test]
async fn a_sum_below_a_tenth_is_more_exact_than_the_redis_text_form() {
    // DECISION (module documentation, "Known differences", 1): the Redis sum was stored as
    // `{:.17}`, so below about 0.1 digits past the 17th decimal were lost on every sample
    let both = Both::new().await;
    let mut legacy = None;
    for n in 1..=3u64 {
        let key = both.legacy_key(0);
        legacy = super::legacy::update_window_and_get_avg(
            &mut both.redis_for_tests(),
            &key,
            3e-19,
            WINDOW,
            "s",
            n,
        )
        .await
        .unwrap();
    }
    let (clk, _) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 10);
    let c = Uuid::from_u128(1);
    let mut fresh = None;
    for n in 1..=3u64 {
        fresh = put(&w, c, 1, 3e-19, "s", n);
    }
    // the stored sum was 0.000.. after each sample, so the third answer saw only the new 3e-19
    assert!((legacy.unwrap() - 1e-19).abs() < 1e-30, "{legacy:?}");
    assert!((fresh.unwrap() - 3e-19).abs() < 1e-30, "{fresh:?}");
}

#[tokio::test]
async fn the_redis_window_issued_three_commands_per_metric_per_sample_the_memory_window_none() {
    // MEASURED here: the ops this change removes from the evaluator hot path, per metric of
    // every telemetry message (the three are awaited one after the other: three round trips)
    let both = Both::new().await;
    let mut redis = both.redis_for_tests();
    let before = both.stub().commands().len();
    for n in 1..=20u64 {
        super::legacy::update_window_and_get_avg(&mut redis, "w", 1.0, WINDOW, "s", n)
            .await
            .unwrap();
    }
    let commands = both.stub().commands();
    let issued = &commands[before..];
    assert_eq!(issued.len(), 60, "20 samples, 3 commands each");
    for triple in issued.chunks(3) {
        assert_eq!(triple, ["HMGET", "HSET", "EXPIRE"]);
    }
    // the memory window takes no connection at all: its `push` has no Redis parameter, and
    // the stub saw nothing from it
    let after_legacy = both.stub().commands().len();
    let (clk, _) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 10);
    for n in 1..=20u64 {
        put(&w, Uuid::from_u128(1), 1, 1.0, "s", n);
    }
    assert_eq!(both.stub().commands().len(), after_legacy);
}

#[test]
fn clusters_are_separate_locks_and_a_burst_in_each_gives_the_right_averages() {
    let (clk, _) = clock();
    let w = Arc::new(ClusterWindows::with_clock_and_cap(clk, 10_000));
    let mut handles = Vec::new();
    for cluster in 1..=8u128 {
        let w = w.clone();
        handles.push(std::thread::spawn(move || {
            let c = Uuid::from_u128(cluster);
            let mut last = None;
            // every thread: 50 series, 200 samples each, value = the cluster number
            for n in 1..=200u64 {
                for series in 1..=50u128 {
                    last = put(&w, c, series, cluster as f64, "s", n);
                }
            }
            last
        }));
    }
    for (i, h) in handles.into_iter().enumerate() {
        assert_eq!(h.join().unwrap(), Some((i + 1) as f64));
    }
    let stats = w.stats();
    assert_eq!(stats.clusters, 8);
    assert_eq!(stats.series, 8 * 50);
    assert_eq!(stats.samples, 8 * 50 * WINDOW);
}

#[test]
fn threads_pushing_different_series_of_one_cluster_do_not_lose_samples() {
    let (clk, _) = clock();
    let w = Arc::new(ClusterWindows::with_clock_and_cap(clk, 10_000));
    let c = Uuid::from_u128(1);
    let handles: Vec<_> = (1..=8u128)
        .map(|series| {
            let w = w.clone();
            std::thread::spawn(move || {
                let mut last = None;
                for n in 1..=500u64 {
                    last = put(&w, c, series, series as f64, "s", n);
                }
                last
            })
        })
        .collect();
    for (i, h) in handles.into_iter().enumerate() {
        assert_eq!(h.join().unwrap(), Some((i + 1) as f64));
    }
    assert_eq!(w.cluster_stats(c), (8, 0));
}

// ---------------------------------------------------------------------------------------------
// the idle sweep of the evaluator loop
// ---------------------------------------------------------------------------------------------

#[test]
fn the_loop_sweep_is_due_once_a_minute_and_not_before() {
    assert!(!IdleSweeper::due(0, 0));
    assert!(!IdleSweeper::due(0, RUN_SWEEP_INTERVAL_MS - 1));
    assert!(IdleSweeper::due(0, RUN_SWEEP_INTERVAL_MS));
    assert!(IdleSweeper::due(5_000, 5_000 + RUN_SWEEP_INTERVAL_MS));
    assert!(!IdleSweeper::due(5_000, 5_000 + RUN_SWEEP_INTERVAL_MS - 1));
    assert!(
        !IdleSweeper::due(100, 50),
        "a clock that went backwards sweeps nothing"
    );
}

#[test]
fn the_loop_sweep_drops_the_series_of_servers_that_went_silent() {
    // the evaluator loop calls `IdleSweeper::tick` for every message: windows of servers that
    // sent nothing since the retention are dropped by the messages of the OTHER servers
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    let c = Uuid::from_u128(1);
    for series in 1..=5u128 {
        put(&w, c, series, 1.0, "s", 1);
    }
    let mut sweeper = IdleSweeper::new();
    // not yet due (the first sweep is due a minute after the loop started)
    assert_eq!(sweeper.tick_at(10_000, &w), None);
    // ten minutes and a millisecond later the five are expired, but no push touched the shard,
    // so nothing has swept them: they are still held
    t.fetch_add(RETENTION_MS + 1, Ordering::SeqCst);
    assert_eq!(w.stats().series, 5);
    assert_eq!(sweeper.tick_at(RUN_SWEEP_INTERVAL_MS, &w), Some(5));
    assert_eq!(w.stats().series, 0);
    // quiet again until the next interval
    assert_eq!(sweeper.tick_at(RUN_SWEEP_INTERVAL_MS + 1, &w), None);
    assert_eq!(sweeper.tick_at(2 * RUN_SWEEP_INTERVAL_MS, &w), Some(0));
}

// ---------------------------------------------------------------------------------------------
// the presence beat (one evaluator only)
// ---------------------------------------------------------------------------------------------

#[test]
fn the_beat_of_another_instance_is_reported_at_once_then_once_a_minute() {
    let me = Uuid::from_u128(1);
    let other = Uuid::from_u128(2);
    let mut t = PresenceTracker::new(me);
    assert_eq!(t.heard(me, 0), None, "our own beat echoed back is no peer");
    assert_eq!(t.heard(other, 1_000), Some(1), "the first sighting");
    assert_eq!(t.heard(other, 11_000), None, "not again at the next beat");
    assert_eq!(t.heard(other, 51_000), None);
    assert_eq!(
        t.heard(other, 61_000),
        Some(1),
        "a minute after the first report"
    );
    // a third instance joins
    assert_eq!(t.heard(other, 120_000), None);
    assert_eq!(t.heard(Uuid::from_u128(3), 121_000), Some(2));
}

#[test]
fn a_peer_that_stopped_beating_is_forgotten_and_forged_ids_are_bounded() {
    let mut t = PresenceTracker::new(Uuid::from_u128(1));
    assert_eq!(t.heard(Uuid::from_u128(2), 0), Some(1));
    // 40 s later only the new peer counts: the first missed three beats
    assert_eq!(t.heard(Uuid::from_u128(3), 70_000), Some(1));
    // a flood of ids (the subject is unauthenticated) cannot make the tracker grow
    for n in 10..1_000u128 {
        t.heard(Uuid::from_u128(n), 80_000 + n as i64);
    }
    assert!(t.peer_count() <= 65, "{}", t.peer_count());
}

#[test]
fn a_beat_round_trips_and_garbage_is_no_beat() {
    let id = Uuid::from_u128(0xABCD);
    assert_eq!(parse_presence_beat(&presence_beat(id)), Some(id));
    for bad in [
        &b""[..],
        b"{}",
        b"{\"instance\":5}",
        b"{\"instance\":\"x\"}",
        b"nope",
    ] {
        assert_eq!(parse_presence_beat(bad), None);
    }
}

#[tokio::test]
async fn two_evaluators_on_one_nats_log_the_error_and_a_lone_one_does_not() {
    let log = crate::enrolment_otp_tests::capture_warnings();
    let nats = crate::nats_stub::NatsStub::start().await;
    let a = async_nats::connect(nats.url()).await.unwrap();
    let alone = spawn_presence_watch(crate::nats_stub::bus_of(&a));
    crate::alert_pipeline::wait_until("the first watch to beat", || {
        !nats.published_on(PRESENCE_SUBJECT).is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !log.text().contains("another alert-evaluator is running"),
        "a lone evaluator hears only itself"
    );
    let b = async_nats::connect(nats.url()).await.unwrap();
    let second = spawn_presence_watch(crate::nats_stub::bus_of(&b));
    crate::alert_pipeline::wait_until("the error about a second evaluator", || {
        log.text().contains("another alert-evaluator is running")
    })
    .await;
    // (VEZHA-34 D3b-W) the line is pinned whole: level, target, text and the one field
    d34b::assert_the_second_evaluator_line_is_exactly_this(&log.text());
    drop(alone);
    drop(second);
}

#[tokio::test]
async fn a_dropped_presence_watch_ends_its_task_and_its_subscription() {
    // the handle is an `AbortOnDrop` like the rule watcher's: when the evaluator ends (its
    // `run` returns and drops it) the beat stops and the task lets go of NATS. (A detached
    // `JoinHandle` keeps the task, its client and its subscription alive after a drop.)
    let nats = crate::nats_stub::NatsStub::start().await;
    let subscribed = || nats.subscriptions().iter().any(|s| s == PRESENCE_SUBJECT);
    let client = async_nats::connect(nats.url()).await.unwrap();
    let watch = spawn_presence_watch(crate::nats_stub::bus_of(&client));
    crate::alert_pipeline::wait_until("the watch to subscribe", subscribed).await;
    crate::alert_pipeline::wait_until("the watch to beat", || {
        !nats.published_on(PRESENCE_SUBJECT).is_empty()
    })
    .await;
    drop(watch);
    crate::alert_pipeline::wait_until("the dropped watch to let go of its subscription", || {
        !subscribed()
    })
    .await;
}

#[tokio::test]
async fn the_guard_aborts_its_task_when_dropped_and_not_before() {
    struct Witness(Arc<std::sync::atomic::AtomicBool>);
    impl Drop for Witness {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let ended = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let witness = Witness(ended.clone());
    let guard = AbortOnDrop(tokio::spawn(async move {
        let _witness = witness;
        std::future::pending::<()>().await;
    }));
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !ended.load(Ordering::SeqCst),
        "the task runs while the guard lives"
    );
    drop(guard);
    crate::alert_pipeline::wait_until("the task to be aborted", || ended.load(Ordering::SeqCst))
        .await;
}

#[test]
fn a_same_session_successor_is_the_only_continuation() {
    assert!(window_continues("s", Some(4), "s", 5));
    assert!(!window_continues("s", Some(4), "s", 4));
    assert!(!window_continues("s", Some(4), "t", 5));
    assert!(!window_continues("s", None, "s", 1));
    assert!(!window_continues("s", Some(0), "s", 0));
    assert!(!window_continues("s", Some(u64::MAX), "s", 0));
}

mod qa421;

// VEZHA-34 D3a2 characterization of the part that moves to the domain crate (written against the code before the move)
mod d3a2;

// VEZHA-34 D3b-W (step B): the characterization of the shard and of its two log lines (written against the code before the move)
mod d34b;

// VEZHA-34 D3b-W QA: the refusal log under concurrency, the new runner against the old one
mod qa_stepb;
