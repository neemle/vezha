//! VEZHA-34 D5 (the F3 note of the D3b-W QA): `Shard::push` is a public API of the domain crate and the runner's clamp
//! (`ClusterWindows::push`: `window_size.clamp(1, MAX_WINDOW_SAMPLES)`) is no longer in front of it for every caller. A ring is
//! allocated up front (`VecDeque::with_capacity(window_size)`), so `usize::MAX` used to abort the process (SIGABRT, "memory
//! allocation of 9223372036854775800 bytes failed"). `Shard::push` now bounds the size at `MAX_WINDOW_SAMPLES`
//! (`window_size.min(MAX_WINDOW_SAMPLES)`): a size inside `0..=MAX_WINDOW_SAMPLES` is passed through unchanged (0 included:
//! it answers as it always did, the ring keeps one sample), so nothing the runner passes, `1..=MAX_WINDOW_SAMPLES`, changes.
//!
//! A child module of `alerting_window` (declared at the end of that file, like the other test modules).

use super::*;

fn key(server: u128, dim: &str) -> SeriesRef<'_> {
    SeriesRef {
        server_id: Uuid::from_u128(server),
        metric_key: "m",
        dim_hash: dim,
    }
}

fn sample(seq: u64, value: f64) -> Sample<'static> {
    Sample {
        value,
        session_id: "s",
        seq,
    }
}

/// A shard that is asked for the bound itself: the reference every oversize request must equal.
fn run(window: usize, pushes: u64) -> (Vec<Option<f64>>, Vec<f64>, usize, Option<String>) {
    let mut shard = Shard::new(10, 10, 0);
    let k = key(1, "a");
    let mut averages = Vec::new();
    for seq in 1..=pushes {
        // a value that is not the same twice, so a different window gives a different average
        let value = (seq * seq % 977) as f64;
        averages.push(
            shard
                .push(seq as i64, &k, &sample(seq, value), window)
                .average,
        );
    }
    (
        averages,
        shard.samples_of(&k),
        shard.series_count(),
        shard.inconsistency(),
    )
}

#[test]
fn an_oversize_window_is_the_bound_and_never_an_allocation_of_that_size() {
    // longer than the bound, so that a ring that was NOT bounded would still be growing at the end
    let pushes = MAX_WINDOW_SAMPLES as u64 + 40;
    let at_the_bound = run(MAX_WINDOW_SAMPLES, pushes);
    assert_eq!(
        at_the_bound.1.len(),
        MAX_WINDOW_SAMPLES,
        "the reference holds exactly the bound"
    );
    for window in [
        MAX_WINDOW_SAMPLES + 1,
        MAX_WINDOW_SAMPLES * 2,
        1 << 20,
        1 << 28,
        usize::MAX / 2,
        usize::MAX - 1,
        usize::MAX,
    ] {
        // `usize::MAX` aborted the process before the bound existed; the others allocated (and kept) a ring of that size
        let got = run(window, pushes);
        assert_eq!(
            got, at_the_bound,
            "window {window}: not the answer of a shard asked for the bound"
        );
    }
}

#[test]
fn a_series_asked_for_an_oversize_window_is_not_restarted_by_the_next_push() {
    // the shard compares the series' own window size with the size of the push to restart a series whose size changed; the
    // bounded size is the one stored, so it must be the one compared (else every push of such a caller would restart the ring)
    let mut shard = Shard::new(10, 10, 0);
    let k = key(1, "a");
    for seq in 1..=5u64 {
        let _ = shard.push(seq as i64, &k, &sample(seq, 1.0), usize::MAX);
        assert_eq!(shard.samples_of(&k).len(), seq as usize, "push {seq}");
    }
    assert_eq!(shard.inconsistency(), None);
}

#[test]
fn a_window_size_inside_the_bound_is_passed_through_unchanged() {
    // the shard is a map around `Series`: for every size in `0..=MAX_WINDOW_SAMPLES` its answers are those of a stand-alone
    // series built for exactly that size, which no bound sits in front of
    let pushes = 60u64;
    for window in [
        0usize,
        1,
        2,
        3,
        4,
        5,
        10,
        11,
        59,
        60,
        61,
        100,
        1023,
        MAX_WINDOW_SAMPLES,
    ] {
        let mut shard = Shard::new(10, 10, 0);
        let mut alone = Series::fresh(window);
        let k = key(1, "a");
        for seq in 1..=pushes {
            let value = (seq * 7 % 31) as f64 - 9.5;
            let pushed = shard.push(seq as i64, &k, &sample(seq, value), window);
            let expected = alone.push(seq as i64, value, "s", seq);
            assert_eq!(pushed.average, expected, "window {window}, push {seq}");
            assert_eq!(pushed.log, None);
        }
        let held: Vec<f64> = alone.ring.iter().copied().collect();
        assert_eq!(shard.samples_of(&k), held, "window {window}");
        assert_eq!(shard.inconsistency(), None);
    }
}

#[test]
fn the_bound_is_the_documented_constant() {
    // the runner (`ClusterWindows::push`) clamps to `1..=MAX_WINDOW_SAMPLES`; the shard's bound is the same constant, so the
    // runner's clamp is now idempotent in front of the shard's (kept there, untouched)
    assert_eq!(MAX_WINDOW_SAMPLES, 1024);
}
