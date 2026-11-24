//! VEZHA-21: the in-memory window against the Redis window it replaces (differential tests on
//! generated sample streams), and the behaviour of the structure itself (retention, horizon,
//! memory cap, shards, presence). Every test here is also in every plain `cargo test` (the
//! Redis stub is in process).

use super::harness::{Both, Rng, stream};
use super::*;
use std::sync::atomic::{AtomicI64, Ordering};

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
async fn differential_across_rule_reloads_while_the_cooldown_grows_and_shrinks() {
    // cooldowns of 60, 120 and 300 s all give a retention of 600 s (the floor), so the rule
    // reload (`set_horizon` on every evaluation) must not change one answer
    for seed in 1..=60u64 {
        let mut both = Both::new().await;
        let mut rng = Rng(seed.wrapping_mul(0x8CB9_2BA7_2F3D_8DD7) | 1);
        for step in stream(&mut rng, 100, false) {
            if rng.chance(15) {
                let cooldown = [60, 120, 300][rng.below(3) as usize];
                both.windows
                    .set_horizon(both.cluster, horizon_secs([cooldown]));
                assert_eq!(both.windows.retention_ms_of(both.cluster), 600_000);
            }
            both.advance(step.dt_ms);
            both.push(0, step.value, WINDOW, &step.session, step.seq)
                .await;
        }
    }
}

#[tokio::test]
async fn differential_with_the_memory_cap_trimming_the_least_recently_written_series() {
    // cap 5, eight series: the memory window evicts the least recently written series that is
    // alive when a new one needs room (a batch of 1); the model mirrors that on the Redis side
    // by dropping the key. Everything else must answer alike, and the counter must match.
    const CAP: usize = 5;
    let mut evictions_total = 0u64;
    for seed in 1..=60u64 {
        let mut both = Both::with_cap(CAP).await;
        let mut rng = Rng(seed.wrapping_mul(0xE703_7ED1_A0B4_28DB) | 1);
        let mut streams: Vec<Vec<_>> = (0..8).map(|_| stream(&mut rng, 30, false)).collect();
        let mut live: std::collections::HashMap<usize, i64> = std::collections::HashMap::new();
        let mut evicted = 0u64;
        for round in 0..240 {
            let idx = rng.below(8) as usize;
            let Some(step) = streams[idx].pop() else {
                continue;
            };
            // time moves strictly forward so that "least recently written" has no ties
            both.advance(1 + (step.dt_ms % 3_000));
            let now = both.now();
            live.retain(|_, last| now - *last < both.retention_ms);
            if !live.contains_key(&idx) && live.len() >= CAP {
                let (&victim, _) = live.iter().min_by_key(|(_, last)| **last).unwrap();
                live.remove(&victim);
                both.forget(victim);
                evicted += 1;
            }
            live.insert(idx, now);
            both.push(idx, step.value, WINDOW, &step.session, step.seq)
                .await;
            let (count, trimmed) = both.windows.cluster_stats(both.cluster);
            assert!(count <= CAP, "round {round}: {count} series, cap {CAP}");
            assert_eq!(trimmed, evicted, "round {round}");
        }
        evictions_total += evicted;
    }
    assert!(
        evictions_total > 100,
        "the scenario really trims ({evictions_total})"
    );
}

// ---------------------------------------------------------------------------------------------
// the structure: window arithmetic, retention, horizon, cap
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
fn the_ring_keeps_the_time_each_sample_was_received() {
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    let c = Uuid::from_u128(1);
    for n in 1..=3u64 {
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
        [(1_000_250, 1.0), (1_000_500, 2.0), (1_000_750, 3.0)]
    );
}

#[test]
fn a_series_is_gone_exactly_when_it_has_been_idle_for_the_retention() {
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    let c = Uuid::from_u128(1);
    for n in 1..=3u64 {
        put(&w, c, 1, 100.0, "s", n);
    }
    // 599 999 ms later the series is alive: the successor continues it, a 4th sample reports
    t.fetch_add(599_999, Ordering::SeqCst);
    assert_eq!(put(&w, c, 1, 100.0, "s", 4), Some(100.0));
    // exactly 600 000 ms after that write it has expired: the same successor starts over
    t.fetch_add(600_000, Ordering::SeqCst);
    assert_eq!(put(&w, c, 1, 100.0, "s", 5), None);
    assert_eq!(w.stats().samples, 1);
}

#[test]
fn the_lookup_and_the_sweep_each_drop_a_series_at_the_exact_millisecond() {
    // the lookup alone: a sweep ran 1 ms before, so the push below does not sweep and it is
    // `is_expired` that decides (a push after a long pause is decided by the sweep it triggers)
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    let c = Uuid::from_u128(1);
    for n in 1..=3u64 {
        put(&w, c, 1, 100.0, "s", n);
    }
    t.fetch_add(599_999, Ordering::SeqCst);
    assert_eq!(w.sweep(), 0, "idle 599 999 ms: alive");
    t.fetch_add(1, Ordering::SeqCst);
    assert_eq!(put(&w, c, 1, 100.0, "s", 4), None, "idle 600 000 ms: gone");
    // the sweep alone
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    for n in 1..=3u64 {
        put(&w, c, 1, 100.0, "s", n);
    }
    t.fetch_add(599_999, Ordering::SeqCst);
    assert_eq!(w.sweep(), 0);
    t.fetch_add(1, Ordering::SeqCst);
    assert_eq!(w.sweep(), 1);
}

#[test]
fn the_horizon_is_twice_the_longest_cooldown_at_most_an_hour_and_at_least_the_shortest() {
    assert_eq!(
        horizon_secs([]),
        120,
        "no rules: twice the shortest cooldown"
    );
    assert_eq!(horizon_secs([60, 90]), 180);
    assert_eq!(horizon_secs([300, 60, 120]), 600, "the LONGEST decides");
    assert_eq!(horizon_secs([1800]), 3600);
    assert_eq!(horizon_secs([3600]), 3600, "capped at one hour");
    assert_eq!(horizon_secs([864_000]), 3600);
    assert_eq!(
        horizon_secs([10]),
        120,
        "a cooldown under the 60 s minimum counts as 60 s"
    );
}

#[test]
fn the_retention_is_the_redis_expire_or_the_horizon_when_that_is_longer() {
    assert_eq!(retention_ms(120), 600_000);
    assert_eq!(retention_ms(600), 600_000);
    assert_eq!(retention_ms(601), 601_000);
    assert_eq!(retention_ms(3600), 3_600_000);
}

#[test]
fn a_longer_cooldown_keeps_an_idle_series_beyond_ten_minutes_a_decided_difference() {
    // DECISION (module documentation, "Known differences", 3): with a cooldown of 1200 s the
    // series of a stalled agent survives 20 minutes; the Redis key expired after 10
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    let c = Uuid::from_u128(1);
    w.set_horizon(c, horizon_secs([1200]));
    assert_eq!(w.retention_ms_of(c), 2_400_000);
    for n in 1..=3u64 {
        put(&w, c, 1, 100.0, "s", n);
    }
    t.fetch_add(700_000, Ordering::SeqCst);
    assert_eq!(
        put(&w, c, 1, 100.0, "s", 4),
        Some(100.0),
        "after 700 s the window goes on (Redis: it had expired and the window restarted)"
    );
}

#[test]
fn a_longer_horizon_sweeps_with_the_old_retention_first_so_an_expired_series_stays_gone() {
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    let c = Uuid::from_u128(1);
    for n in 1..=3u64 {
        put(&w, c, 1, 100.0, "s", n);
    }
    // idle for 700 s: past the 600 s retention but nothing has swept it yet
    t.fetch_add(700_000, Ordering::SeqCst);
    assert_eq!(w.stats().series, 1);
    // the rules reload with a longer cooldown: the old retention applies to what is idle NOW
    w.set_horizon(c, horizon_secs([1800]));
    assert_eq!(w.stats().series, 0, "swept with the old retention");
    assert_eq!(put(&w, c, 1, 100.0, "s", 4), None, "it starts over");
}

#[test]
fn a_shorter_horizon_drops_nothing_at_once_and_the_idle_series_age_out_later() {
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    let c = Uuid::from_u128(1);
    w.set_horizon(c, horizon_secs([1800]));
    for series in 1..=2u128 {
        for n in 1..=3u64 {
            put(&w, c, series, 100.0, "s", n);
        }
    }
    t.fetch_add(1_000_000, Ordering::SeqCst); // idle 1000 s: alive under 3600 s
    assert_eq!(w.sweep(), 0);
    w.set_horizon(c, horizon_secs([60]));
    assert_eq!(w.retention_ms_of(c), 600_000);
    assert_eq!(w.stats().series, 2, "no eager drop");
    // the next sample of series 1 finds it expired (idle 1000 s > 600 s): it starts over
    assert_eq!(put(&w, c, 1, 100.0, "s", 4), None);
    // series 2 is swept at the next sweep
    assert_eq!(w.sweep(), 1);
    assert_eq!(w.stats().series, 1);
}

#[test]
fn a_push_sweeps_the_idle_series_of_its_shard_at_most_once_per_interval() {
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    let c = Uuid::from_u128(1);
    for series in 1..=3u128 {
        put(&w, c, series, 1.0, "s", 1);
    }
    t.fetch_add(RETENTION_FLOOR_SECS * 1000 - 1_000, Ordering::SeqCst);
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
fn at_the_memory_cap_the_least_recently_written_series_goes_and_is_counted() {
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    let c = Uuid::from_u128(1);
    for series in 1..=100u128 {
        t.fetch_add(10, Ordering::SeqCst);
        for n in 1..=3u64 {
            put(&w, c, series, 5.0, "s", n);
        }
    }
    assert_eq!(w.cluster_stats(c), (100, 0));
    // series 1 is the oldest: a 101st series evicts it (a batch of 1 % of the cap, 1)
    t.fetch_add(10, Ordering::SeqCst);
    put(&w, c, 101, 5.0, "s", 1);
    assert_eq!(w.cluster_stats(c), (100, 1));
    assert!(w.samples_of(c, &series_key(1)).is_empty());
    assert_eq!(
        w.samples_of(c, &series_key(2)).len(),
        3,
        "the next oldest stays"
    );
    // the evicted one merely starts over: warming up, never a false average
    assert_eq!(put(&w, c, 1, 5.0, "s", 4), None);
    assert_eq!(w.cluster_stats(c).1, 2, "that restart evicted series 2");
}

#[test]
fn the_memory_cap_evicts_in_batches_of_one_percent() {
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 1000);
    let c = Uuid::from_u128(1);
    for series in 1..=1000u128 {
        t.fetch_add(1, Ordering::SeqCst);
        put(&w, c, series, 5.0, "s", 1);
    }
    t.fetch_add(1, Ordering::SeqCst);
    put(&w, c, 5000, 5.0, "s", 1);
    // 10 evicted (1 % of 1000), one added
    assert_eq!(w.cluster_stats(c), (991, 10));
    for gone in 1..=10u128 {
        assert!(w.samples_of(c, &series_key(gone)).is_empty(), "{gone}");
    }
    assert_eq!(w.samples_of(c, &series_key(11)).len(), 1);
}

#[test]
fn at_the_cap_idle_series_are_reclaimed_before_a_live_one_is_evicted() {
    let (clk, t) = clock();
    let w = ClusterWindows::with_clock_and_cap(clk, 10);
    let c = Uuid::from_u128(1);
    for series in 1..=10u128 {
        put(&w, c, series, 5.0, "s", 1);
    }
    // all ten idle for the retention, but the sweep interval is not what frees them: the cap is
    t.fetch_add(RETENTION_FLOOR_SECS * 1000 - 1, Ordering::SeqCst);
    put(&w, c, 3, 5.0, "s", 2); // keeps series 3 alive
    t.fetch_add(2, Ordering::SeqCst);
    put(&w, c, 11, 5.0, "s", 1);
    let (count, trimmed) = w.cluster_stats(c);
    assert_eq!(
        trimmed, 0,
        "expired series made the room, nothing live was trimmed"
    );
    assert_eq!(count, 2, "series 3 and the new one");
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
    let (count, trimmed) = w.cluster_stats(busy);
    assert_eq!(
        count + trimmed as usize,
        5_000,
        "every series is live or counted"
    );
    assert_eq!(w.samples_of(quiet, &series_key(7)).len(), 3);
    assert_eq!(put(&w, quiet, 7, 9.0, "s", 4), Some(9.0));
    assert_eq!(w.stats().clusters, 2);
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
    assert!(t.peers.len() <= 65, "{}", t.peers.len());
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
    let alone = spawn_presence_watch(a);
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
    let second = spawn_presence_watch(b);
    crate::alert_pipeline::wait_until("the error about a second evaluator", || {
        log.text().contains("another alert-evaluator is running")
    })
    .await;
    alone.abort();
    second.abort();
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
