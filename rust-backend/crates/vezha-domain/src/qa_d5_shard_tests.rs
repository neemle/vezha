//! VEZHA-34 D5 QA: the bound of `Shard::push` (`window_size.min(MAX_WINDOW_SAMPLES)`) against the shard as it was before the
//! bound. The stand-alone `Series::fresh(w)` is the OLD per-series behaviour (the shard is a map around it and the old
//! `Shard::push` handed it the caller's size unchanged), so for every size the OLD shard answered like `Series::fresh(w)` and
//! the NEW shard must answer like `Series::fresh(w.min(MAX_WINDOW_SAMPLES))`.
//!
//! * for EVERY size `0..=2048` (the dev's test samples 14 sizes of the in-range part): equal answers, equal held samples,
//!   over more pushes than the bound, so a ring that stopped at the wrong size shows in the last pushes;
//! * for sizes `0..=MAX_WINDOW_SAMPLES` the new shard equals the OLD one (the identity of the in-range path, the runner's
//!   whole domain `1..=MAX`);
//! * for sizes above the bound the answer DIFFERS from the old shard by design: pinned, so that the change is a decision on
//!   record and not an accident (the runner never passes such a size: it clamps to `1..=MAX_WINDOW_SAMPLES` first);
//! * the sizes of a few huge values, and a series that is switched between an oversize and the bound is not restarted.

use super::*;

fn key(dim: &str) -> SeriesRef<'_> {
    SeriesRef {
        server_id: Uuid::from_u128(7),
        metric_key: "qa",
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

fn value_of(seq: u64) -> f64 {
    // not periodic in the window sizes tried, so two different windows give different averages
    ((seq.wrapping_mul(2_654_435_761)) % 10_007) as f64 / 7.0 - 300.0
}

fn same_bits(a: Option<f64>, b: Option<f64>) -> bool {
    a.map(f64::to_bits) == b.map(f64::to_bits)
}

/// Pushes `pushes` samples through a shard asked for `window` and through a stand-alone series built for `reference`; true when
/// every answer and the held samples are equal.
fn shard_equals_series(window: usize, reference: usize, pushes: u64) -> Result<(), String> {
    let mut shard = Shard::new(4, 4, 0);
    let mut alone = Series::fresh(reference);
    let k = key("a");
    for seq in 1..=pushes {
        let v = value_of(seq);
        let got = shard.push(seq as i64, &k, &sample(seq, v), window).average;
        let want = alone.push(seq as i64, v, "s", seq);
        if !same_bits(got, want) {
            return Err(format!(
                "window {window} (reference {reference}) push {seq}: {got:?} against {want:?}"
            ));
        }
    }
    let held: Vec<f64> = alone.ring.iter().copied().collect();
    if shard.samples_of(&k) != held {
        return Err(format!(
            "window {window} (reference {reference}): the held samples differ ({} against {})",
            shard.samples_of(&k).len(),
            held.len()
        ));
    }
    if let Some(problem) = shard.inconsistency() {
        return Err(format!("window {window}: {problem}"));
    }
    Ok(())
}

#[test]
fn qa_every_size_up_to_twice_the_bound_equals_a_series_of_the_bounded_size() {
    let pushes = MAX_WINDOW_SAMPLES as u64 + 70;
    for window in 0..=(2 * MAX_WINDOW_SAMPLES) {
        let reference = window.min(MAX_WINDOW_SAMPLES);
        if let Err(e) = shard_equals_series(window, reference, pushes) {
            panic!("{e}");
        }
    }
}

#[test]
fn qa_inside_the_bound_the_new_shard_is_the_old_shard() {
    // the old shard handed `Series::fresh(w)` the caller's size: for 0..=MAX the reference is w itself
    let pushes = MAX_WINDOW_SAMPLES as u64 + 70;
    for window in 0..=MAX_WINDOW_SAMPLES {
        if let Err(e) = shard_equals_series(window, window, pushes) {
            panic!("{e}");
        }
    }
}

#[test]
fn qa_above_the_bound_the_answer_differs_from_the_old_shard_by_design() {
    // 1025 and 2048: the old shard kept 1025 / 2048 samples; the new one keeps MAX. After MAX + 1 pushes the averages differ
    // (the old one still includes the first sample), which is the documented change for a caller that does not clamp. The
    // runner always clamps, so nothing it does changes (qa_inside_the_bound_..., above).
    for window in [MAX_WINDOW_SAMPLES + 1, 2 * MAX_WINDOW_SAMPLES] {
        let pushes = MAX_WINDOW_SAMPLES as u64 + 5;
        let differs = shard_equals_series(window, window, pushes).is_err();
        assert!(
            differs,
            "window {window}: the new shard still answers like an unbounded ring"
        );
        shard_equals_series(window, MAX_WINDOW_SAMPLES, pushes)
            .expect("the bound is the reference");
    }
}

#[test]
fn qa_huge_sizes_allocate_nothing_and_answer_like_the_bound() {
    let pushes = MAX_WINDOW_SAMPLES as u64 + 9;
    for window in [
        MAX_WINDOW_SAMPLES + 1,
        usize::MAX / 8 + 1,
        isize::MAX as usize,
        isize::MAX as usize + 1,
        usize::MAX - 1,
        usize::MAX,
    ] {
        shard_equals_series(window, MAX_WINDOW_SAMPLES, pushes).expect("a huge size is the bound");
    }
}

#[test]
fn qa_a_series_pushed_with_a_huge_size_and_then_with_the_bound_keeps_its_samples() {
    // both sizes are the bound inside the shard, so the series is the same series: no restart in either direction
    let mut shard = Shard::new(4, 4, 0);
    let k = key("a");
    for seq in 1..=6u64 {
        let size = if seq % 2 == 0 {
            usize::MAX
        } else {
            MAX_WINDOW_SAMPLES
        };
        let _ = shard.push(seq as i64, &k, &sample(seq, seq as f64), size);
        assert_eq!(shard.samples_of(&k).len(), seq as usize);
    }
    // while a change inside the range still restarts the series (the old rule, untouched)
    let _ = shard.push(7, &k, &sample(7, 7.0), 3);
    assert_eq!(
        shard.samples_of(&k).len(),
        1,
        "a size change inside the range restarts the series"
    );
}

#[test]
fn qa_the_bound_does_not_touch_the_admission_counters() {
    // an oversize size must not change which series the shard admits or refuses (the bound is on the ring only)
    let mut a = Shard::new(2, 2, 0);
    let mut b = Shard::new(2, 2, 0);
    for i in 0..6u64 {
        let dim = format!("d{i}");
        let k = SeriesRef {
            server_id: Uuid::from_u128(1 + (i % 3) as u128),
            metric_key: "m",
            dim_hash: &dim,
        };
        let pa = a.push(10 + i as i64, &k, &sample(i, 1.0), usize::MAX);
        let pb = b.push(10 + i as i64, &k, &sample(i, 1.0), MAX_WINDOW_SAMPLES);
        assert_eq!(pa.average.map(f64::to_bits), pb.average.map(f64::to_bits));
        assert_eq!(pa.log, pb.log);
        assert_eq!(a.series_count(), b.series_count());
    }
}
