//! VEZHA-208 S11a, F-1 of the S1c QA: the cadence-aware window. Four groups:
//!
//! 1. the `Cadence` on its own (learning, the set, the median, the gap, the session);
//! 2. the slow keys at the level of a `Series` and a `Shard`: the behaviour the QA measured as "0 averages in 30 and 40
//!    pushes" and what it is now, with literal numbers;
//! 3. the DIFFERENTIAL for one-second keys: the old `Series::push` (copied verbatim from `6be09e6d`, the code before
//!    this slice) against `Series::push` (the policy `Fixed`) over thousands of seeded streams, every average
//!    compared bit for bit (no stream differs), and against a LEARNING series up to the push where its cadence
//!    leaves 1;
//! 4. the FUZZ: hostile and broken seq, session, value and clock patterns through a shard with a small cap, under every
//!    policy, with the invariants of the memory bounds checked after every push.

use crate::alerting_cadence::*;
use crate::alerting_window::*;
use std::collections::VecDeque;
use uuid::Uuid;

// ---------------------------------------------------------------------------------------------------------------
// the old series: `Series::push` of 6be09e6d, verbatim
// ---------------------------------------------------------------------------------------------------------------

struct OldSeries {
    window_size: usize,
    ring: VecDeque<f64>,
    sum: f64,
    last_session: String,
    last_seq: u64,
    last_was_finite: bool,
}

impl OldSeries {
    fn fresh(window_size: usize) -> Self {
        OldSeries {
            window_size,
            ring: VecDeque::with_capacity(window_size),
            sum: 0.0,
            last_session: String::new(),
            last_seq: 0,
            last_was_finite: true,
        }
    }

    fn push(&mut self, value: f64, session_id: &str, seq: u64) -> Option<f64> {
        let continues = !self.ring.is_empty()
            && self.last_was_finite
            && window_continues(&self.last_session, Some(self.last_seq), session_id, seq);
        if !continues {
            self.ring.clear();
            self.sum = 0.0;
        }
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
        let count = self.ring.len();
        let warmup = self.window_size.min(3);
        if count < warmup {
            return None;
        }
        Some(self.sum / count as f64)
    }
}

/// xorshift64*, so that a failing seed is reproducible (the crate has no random source).
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        Rng((z ^ (z >> 31)) | 1)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn same_average(a: Option<f64>, b: Option<f64>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => x.to_bits() == y.to_bits(),
        _ => false,
    }
}

/// The policy of a series that learns from scratch (a key nobody told the rhythm of).
const LEARN: CadencePolicy = CadencePolicy::Learn { start: 1 };

/// `Series::push_with` under `policy`, at time 0.
fn push_under(
    series: &mut Series,
    policy: CadencePolicy,
    value: f64,
    session_id: &str,
    seq: u64,
) -> Option<f64> {
    let sample = Sample {
        value,
        session_id,
        seq,
    };
    series.push_with(0, &sample, policy)
}

/// A push of a series that learns from scratch.
fn lp(series: &mut Series, value: f64, session_id: &str, seq: u64) -> Option<f64> {
    push_under(series, LEARN, value, session_id, seq)
}

fn spec(size: usize, cadence: CadencePolicy) -> WindowSpec {
    WindowSpec { size, cadence }
}

fn averages(series: &mut Series, values: &[f64], first_seq: u64, step: u64) -> Vec<Option<f64>> {
    values
        .iter()
        .enumerate()
        .map(|(i, v)| lp(series, *v, "s", first_seq + i as u64 * step))
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------
// 1. the Cadence on its own
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn a_new_cadence_is_one_and_knows_nothing() {
    let c = Cadence::new();
    assert_eq!(c.current(), 1);
    assert_eq!(c.known_steps(), 0);
    assert_eq!(Cadence::default(), c);
}

#[test]
fn steps_of_one_never_change_the_cadence_and_always_continue() {
    let mut c = Cadence::new();
    for _ in 0..1000 {
        assert!(c.observe(1));
        assert_eq!(c.current(), 1);
    }
    assert_eq!(c.known_steps(), STEP_HISTORY);
}

#[test]
fn a_rhythm_of_ten_is_learned_on_the_third_step_and_that_step_continues() {
    let mut c = Cadence::new();
    assert!(
        !c.observe(10),
        "one step is no evidence: the window restarts"
    );
    assert!(!c.observe(10), "two steps are no evidence either");
    assert_eq!(c.current(), 1);
    assert!(
        c.observe(10),
        "the third step makes the median 10 and is the cadence"
    );
    assert_eq!(c.current(), 10);
    for _ in 0..100 {
        assert!(c.observe(10));
    }
}

#[test]
fn every_member_of_the_set_is_learned_from_three_equal_steps() {
    for cadence in CADENCES {
        let mut c = Cadence::new();
        let results: Vec<bool> = (0..4).map(|_| c.observe(u64::from(cadence))).collect();
        assert_eq!(results[0], cadence == 1, "cadence {cadence}");
        assert!(results[2] && results[3], "cadence {cadence}");
        assert_eq!(c.current(), u64::from(cadence), "cadence {cadence}");
    }
}

#[test]
fn a_step_that_is_not_in_the_set_is_never_a_cadence() {
    // from a learned cadence of 60 every step up to three cadences (180) is evidence and none of these is a member
    for step in [
        3u64, 4, 6, 7, 8, 9, 11, 12, 13, 14, 16, 20, 25, 45, 59, 61, 100, 179, 180,
    ] {
        let mut c = Cadence::new();
        for _ in 0..3 {
            c.observe(60);
        }
        assert_eq!(c.current(), 60);
        for _ in 0..10 {
            assert!(!c.observe(step), "step {step}");
        }
        assert_eq!(
            c.current(),
            60,
            "step {step}: ten steps of a non-member change nothing"
        );
        assert_eq!(
            c.known_steps(),
            STEP_HISTORY,
            "step {step}: they are kept as evidence"
        );
    }
    // beyond three cadences a non-member is a gap
    let mut c = Cadence::new();
    for _ in 0..3 {
        c.observe(60);
    }
    assert!(!c.observe(181));
    assert_eq!(c.known_steps(), 0);
    assert_eq!(c.current(), 60);
}

#[test]
fn three_steps_of_a_value_outside_the_set_change_nothing() {
    let mut c = Cadence::new();
    for _ in 0..3 {
        assert!(!c.observe(3));
    }
    assert_eq!(
        c.current(),
        1,
        "3 is not in the set (and 3 cadences of 1 is the longest step that is no gap)"
    );
}

#[test]
fn the_cadence_is_the_median_not_the_mean_or_the_last() {
    // 10, 10, 2: median 10 (the mean would be 7.3, the last 2)
    let mut c = Cadence::new();
    c.observe(10);
    c.observe(10);
    c.observe(10);
    c.observe(2);
    assert_eq!(
        c.current(),
        10,
        "a single odd step does not move the cadence"
    );
    // after 10 10 10 2 2: sorted 2 2 10 10 10 -> median 10; one more 2: 10 10 2 2 2 -> median 2
    c.observe(2);
    assert_eq!(c.current(), 10);
    c.observe(2);
    assert_eq!(c.current(), 2, "three of the last five steps are 2");
}

#[test]
fn a_key_that_changes_its_interval_is_relearned_in_three_steps() {
    let mut c = Cadence::new();
    for _ in 0..5 {
        c.observe(10);
    }
    assert_eq!(c.current(), 10);
    assert!(!c.observe(1));
    assert!(!c.observe(1));
    assert_eq!(c.current(), 10);
    assert!(c.observe(1), "the third step of 1 makes the median 1");
    assert_eq!(c.current(), 1);
}

#[test]
fn the_history_never_holds_more_than_its_bound() {
    let mut c = Cadence::new();
    for step in [1u64, 2, 5, 10, 15, 30, 60, 1, 1, 1, 1, 1, 1, 10, 10, 2] {
        c.observe(step);
        assert!(c.known_steps() <= STEP_HISTORY);
    }
}

#[test]
fn a_gap_drops_the_evidence_keeps_the_cadence_and_is_itself_not_kept() {
    let mut c = Cadence::new();
    for _ in 0..4 {
        c.observe(10);
    }
    assert_eq!(c.known_steps(), 4);
    assert!(!c.observe(31), "31 > 3 x 10: a long absence");
    assert_eq!(
        c.known_steps(),
        0,
        "the evidence is gone and the gap is not in it"
    );
    assert_eq!(
        c.current(),
        10,
        "the learned cadence stays until new steps replace it"
    );
    assert!(
        c.observe(10),
        "a key that comes back at its rhythm continues at once"
    );
}

#[test]
fn the_gap_boundary_is_three_cadences_exactly() {
    let mut c = Cadence::new();
    c.observe(3);
    assert_eq!(c.known_steps(), 1, "3 = 3 x 1 is not a gap");
    c.observe(4);
    assert_eq!(c.known_steps(), 0, "4 > 3 x 1 is");
    let mut c = Cadence::new();
    for _ in 0..3 {
        c.observe(10);
    }
    c.observe(30);
    assert_eq!(c.known_steps(), 4, "30 = 3 x 10 is not a gap");
    c.observe(31);
    assert_eq!(c.known_steps(), 0);
}

#[test]
fn a_step_of_any_size_cannot_overflow_the_gap_arithmetic() {
    let mut c = Cadence::new();
    for step in [u64::MAX, u64::MAX - 1, 1 << 40, 65_536, 65_535] {
        assert!(!c.observe(step));
    }
    assert_eq!(c.current(), 1);
    // a cadence of 60: 3 x 60 does not overflow either
    for _ in 0..3 {
        c.observe(60);
    }
    assert!(!c.observe(u64::MAX));
}

#[test]
fn a_new_session_keeps_the_cadence_and_drops_the_evidence() {
    let mut c = Cadence::new();
    for _ in 0..5 {
        c.observe(10);
    }
    c.new_session();
    assert_eq!(c.current(), 10);
    assert_eq!(c.known_steps(), 0);
    assert!(
        c.observe(10),
        "the first step of the new session is the cadence"
    );
}

#[test]
fn a_cadence_is_fourteen_bytes() {
    assert_eq!(std::mem::size_of::<Cadence>(), 14);
}

#[test]
fn a_cadence_can_start_at_a_member_of_the_set_and_at_nothing_else() {
    for start in CADENCES {
        assert_eq!(Cadence::starting_at(start).current(), u64::from(start));
        assert_eq!(Cadence::starting_at(start).known_steps(), 0);
    }
    for start in [0u16, 3, 4, 7, 11, 61, 100, u16::MAX] {
        assert_eq!(Cadence::starting_at(start).current(), 1, "start {start}");
    }
}

#[test]
fn only_a_forward_step_of_the_same_session_is_a_step() {
    assert_eq!(forward_step("s", 5, "s", 6), Some(1));
    assert_eq!(forward_step("s", 5, "s", 15), Some(10));
    assert_eq!(forward_step("s", 5, "s", 5), None, "a repeat");
    assert_eq!(forward_step("s", 5, "s", 4), None, "a step back");
    assert_eq!(forward_step("s", 5, "s", 0), None, "the restart marker");
    assert_eq!(forward_step("s", 5, "t", 6), None, "another session");
    assert_eq!(forward_step("s", 0, "s", 1), Some(1));
    assert_eq!(forward_step("s", u64::MAX, "s", 7), None);
    assert_eq!(forward_step("s", 0, "s", u64::MAX), Some(u64::MAX));
}

// ---------------------------------------------------------------------------------------------------------------
// 2. slow keys
// ---------------------------------------------------------------------------------------------------------------

fn indexed(n: usize) -> Vec<f64> {
    (0..n).map(|i| i as f64).collect()
}

#[test]
fn the_old_window_never_averaged_a_ten_second_key_the_qa_measurement() {
    for pushes in [30usize, 40, 200] {
        let mut old = OldSeries::fresh(10);
        let got = (0..pushes)
            .filter_map(|i| old.push(i as f64, "s", 10 + i as u64 * 10))
            .count();
        assert_eq!(
            got, 0,
            "{pushes} pushes: the S1c QA scratch test said 0 of 30 and 0 of 40"
        );
    }
}

#[test]
fn the_one_second_control_gives_twenty_eight_of_thirty_on_both() {
    let mut old = OldSeries::fresh(10);
    let mut new = Series::fresh(10);
    let old_count = (0..30)
        .filter_map(|i| old.push(i as f64, "s", 1 + i as u64))
        .count();
    let new_count = (0..30)
        .filter_map(|i| new.push(0, i as f64, "s", 1 + i as u64))
        .count();
    assert_eq!((old_count, new_count), (28, 28));
    let mut learning = Series::fresh(10);
    let learned = (0..30)
        .filter_map(|i| lp(&mut learning, i as f64, "s", 1 + i as u64))
        .count();
    assert_eq!(learned, 28, "a learning series on a one-second stream");
}

#[test]
fn the_fixed_policy_is_the_old_window_and_never_averages_a_ten_second_key() {
    // `Series::push` is the policy `Fixed`: the old successor rule, and the cadence is never looked at
    let mut s = Series::fresh(10);
    let got = (0..200)
        .filter_map(|i| s.push(0, i as f64, "s", 10 + i as u64 * 10))
        .count();
    assert_eq!(got, 0);
    assert_eq!(s.cadence.current(), 1);
    assert_eq!(s.cadence.known_steps(), 0);
    let mut s = Series::fresh(10);
    let got = (0..200)
        .filter_map(|i| {
            push_under(
                &mut s,
                CadencePolicy::Fixed,
                i as f64,
                "s",
                10 + i as u64 * 10,
            )
        })
        .count();
    assert_eq!(got, 0, "push_with Fixed is push");
}

#[test]
fn a_series_that_is_told_the_interval_of_its_key_averages_on_the_third_push() {
    // the catalog says `slow` = 10 ticks: no step has to be learned before the window continues
    let policy = CadencePolicy::Learn { start: 10 };
    let mut s = Series::fresh(10);
    let out: Vec<_> = (0..14)
        .map(|i| push_under(&mut s, policy, i as f64, "s", 10 + i as u64 * 10))
        .collect();
    assert_eq!(&out[..2], &[None, None]);
    assert_eq!(out[2], Some(1.0), "0, 1, 2");
    assert_eq!(out[3], Some(1.5));
    assert_eq!(out[9], Some(4.5));
    assert_eq!(out[10], Some(5.5), "1..10");
    assert_eq!(out[13], Some(8.5));
    assert_eq!(s.cadence.current(), 10);
}

#[test]
fn a_series_told_the_wrong_interval_corrects_itself_from_the_steps() {
    // told 10, the key is really sent every 30 ticks: three steps of 30 and the cadence is 30
    let mut s = Series::fresh(10);
    let policy = CadencePolicy::Learn { start: 10 };
    let out: Vec<_> = (0..12)
        .map(|i| push_under(&mut s, policy, 1.0, "s", 30 + i as u64 * 30))
        .collect();
    assert_eq!(s.cadence.current(), 30);
    assert_eq!(out.iter().position(Option::is_some), Some(4));
}

#[test]
fn a_fresh_series_starts_at_its_policy_whatever_it_was_before() {
    let mut s = Series::fresh(10);
    push_under(&mut s, CadencePolicy::Learn { start: 10 }, 1.0, "s", 10);
    assert_eq!(s.cadence.current(), 10);
    // an unknown start is 1
    let mut s = Series::fresh(10);
    push_under(&mut s, CadencePolicy::Learn { start: 7 }, 1.0, "s", 10);
    assert_eq!(s.cadence.current(), 1);
}

#[test]
fn a_ten_second_key_gets_its_first_average_on_the_fifth_push_and_the_numbers_are_exact() {
    let mut s = Series::fresh(10);
    let out = averages(&mut s, &indexed(14), 10, 10);
    // push 0 starts, 1 and 2 restart (the cadence is not learned yet), 3 learns it and continues from the sample of 2
    assert_eq!(&out[..4], &[None, None, None, None]);
    // the ring holds 2,3,4 -> 3.0; then 2..5 -> 3.5 ...
    assert_eq!(out[4], Some(3.0));
    assert_eq!(out[5], Some(3.5));
    assert_eq!(out[6], Some(4.0));
    // full at ten samples (2..11): 6.5, then the oldest leaves: 3..12 -> 7.5, 4..13 -> 8.5
    assert_eq!(out[11], Some(6.5));
    assert_eq!(out[12], Some(7.5));
    assert_eq!(out[13], Some(8.5));
}

#[test]
fn a_slow_key_is_averaged_whatever_the_offset_of_its_seq() {
    for first in [1u64, 7, 10, 999, 1 << 40] {
        let mut s = Series::fresh(10);
        let out = averages(&mut s, &indexed(12), first, 10);
        assert_eq!(
            out.iter().filter(|a| a.is_some()).count(),
            8,
            "first seq {first}"
        );
        assert_eq!(out[4], Some(3.0), "first seq {first}");
    }
}

#[test]
fn every_cadence_of_the_set_is_averaged_the_same_way() {
    for cadence in CADENCES {
        let mut s = Series::fresh(10);
        let out = averages(&mut s, &indexed(14), 5, u64::from(cadence));
        let first = out.iter().position(Option::is_some);
        let expected = if cadence == 1 { Some(2) } else { Some(4) };
        assert_eq!(first, expected, "cadence {cadence}");
        assert_eq!(out[13], Some(8.5), "cadence {cadence}");
    }
}

#[test]
fn the_window_means_n_samples_of_the_key_whatever_its_cadence() {
    for window in [3usize, 5, 10] {
        let mut slow = Series::fresh(window);
        let mut fast = Series::fresh(window);
        let slow_out = averages(&mut slow, &indexed(40), 10, 10);
        let fast_out = averages(&mut fast, &indexed(40), 10, 1);
        // the same samples in the ring at the end: the values 30..39 or the last `window` of them
        assert_eq!(slow.ring.len(), window.min(40));
        assert_eq!(slow.ring, fast.ring, "window {window}");
        assert!(same_average(slow_out[39], fast_out[39]), "window {window}");
    }
}

#[test]
fn a_lost_message_of_a_slow_key_restarts_the_window_once() {
    let mut s = Series::fresh(10);
    let mut seq = 10u64;
    let mut out = Vec::new();
    for i in 0..30 {
        if i == 15 {
            seq += 10; // the message that carried the key was lost: a step of 20
        }
        out.push(lp(&mut s, i as f64, "s", seq));
        seq += 10;
    }
    assert_eq!(
        s.cadence.current(),
        10,
        "one odd step does not move the cadence"
    );
    assert!(out[14].is_some());
    assert_eq!(out[15], None, "the hole restarts the window");
    assert_eq!(out[16], None);
    assert!(out[17].is_some(), "three samples again: 15, 16, 17");
    assert_eq!(out[17], Some(16.0));
}

#[test]
fn a_long_absence_of_a_slow_key_does_not_cost_the_relearning() {
    let mut s = Series::fresh(10);
    for i in 0..10 {
        lp(&mut s, 1.0, "s", 10 + i * 10);
    }
    assert_eq!(s.cadence.current(), 10);
    // 90 ticks of silence (a step of 90 > 3 x 10), then the key is back at its rhythm
    let back = 100 + 90;
    assert_eq!(lp(&mut s, 5.0, "s", back), None);
    assert_eq!(lp(&mut s, 5.0, "s", back + 10), None);
    assert_eq!(
        lp(&mut s, 5.0, "s", back + 20),
        Some(5.0),
        "three samples after the gap, no relearning"
    );
}

#[test]
fn a_reconnect_keeps_the_cadence_of_a_slow_key() {
    let mut s = Series::fresh(10);
    for i in 0..8 {
        lp(&mut s, 1.0, "old", 10 + i * 10);
    }
    assert_eq!(lp(&mut s, 2.0, "new", 10), None);
    assert_eq!(lp(&mut s, 2.0, "new", 20), None);
    assert_eq!(
        lp(&mut s, 2.0, "new", 30),
        Some(2.0),
        "the new session needs its three samples and no more"
    );
    assert_eq!(s.cadence.current(), 10);
}

#[test]
fn a_reconnect_drops_the_evidence_of_the_old_session_and_keeps_the_cadence() {
    // found by plant 25 (the call that drops the evidence removed): the series itself must do it, not only `Cadence`
    let mut s = Series::fresh(10);
    for i in 0..8 {
        lp(&mut s, 1.0, "old", 10 + i * 10);
    }
    assert_eq!(s.cadence.known_steps(), STEP_HISTORY);
    lp(&mut s, 2.0, "new", 10);
    assert_eq!(
        s.cadence.known_steps(),
        0,
        "the steps of the old session are no evidence of the new one"
    );
    assert_eq!(s.cadence.current(), 10);
    // a repeat or a step back inside one session is not another session: the evidence stays
    let mut t = Series::fresh(10);
    for i in 0..8 {
        lp(&mut t, 1.0, "s", 10 + i * 10);
    }
    lp(&mut t, 1.0, "s", 80);
    lp(&mut t, 1.0, "s", 0);
    assert_eq!(t.cadence.known_steps(), STEP_HISTORY);
}

#[test]
fn a_slow_key_that_becomes_a_one_second_key_is_relearned() {
    let mut s = Series::fresh(10);
    for i in 0..10 {
        lp(&mut s, 1.0, "s", 10 + i * 10);
    }
    let start = 200u64;
    let out: Vec<_> = (0..8).map(|i| lp(&mut s, 7.0, "s", start + i)).collect();
    assert_eq!(s.cadence.current(), 1);
    assert!(out[7].is_some());
    assert_eq!(out[7], Some(7.0));
}

#[test]
fn the_restart_rules_of_the_old_window_hold_for_a_slow_key_too() {
    // seq 0, a repeat, a step back, a non-finite value, another session: each restarts the ring
    let warm = || {
        let mut s = Series::fresh(10);
        for i in 0..8 {
            lp(&mut s, 1.0, "s", 10 + i * 10);
        }
        assert_eq!(lp(&mut s, 1.0, "s", 90), Some(1.0));
        s
    };
    let mut s = warm();
    assert_eq!(lp(&mut s, 1.0, "s", 0), None, "seq 0 is the restart marker");
    assert_eq!(s.ring.len(), 1);
    let mut s = warm();
    assert_eq!(lp(&mut s, 1.0, "s", 90), None, "a repeat");
    assert_eq!(s.ring.len(), 1);
    let mut s = warm();
    assert_eq!(lp(&mut s, 1.0, "s", 40), None, "a step back");
    assert_eq!(s.ring.len(), 1);
    let mut s = warm();
    assert!(
        lp(&mut s, f64::NAN, "s", 100).is_some_and(f64::is_nan),
        "the sample itself joins the window"
    );
    assert_eq!(
        lp(&mut s, 1.0, "s", 110),
        None,
        "the sample after a non-finite one restarts"
    );
    assert_eq!(s.ring.len(), 1);
    let mut s = warm();
    assert_eq!(lp(&mut s, 1.0, "other", 100), None);
    assert_eq!(s.ring.len(), 1);
}

#[test]
fn a_shard_averages_a_slow_key_and_learns_each_series_apart() {
    let mut shard = Shard::new(100, 100, 0);
    let server = Uuid::from_u128(1);
    let slow = SeriesRef {
        server_id: server,
        metric_key: "load.avg_1m",
        dim_hash: "",
    };
    let fast = SeriesRef {
        server_id: server,
        metric_key: "cpu.total_pct",
        dim_hash: "",
    };
    let mut slow_avgs = 0;
    let mut fast_avgs = 0;
    for tick in 1..=60u64 {
        let now = tick as i64 * 1000;
        let sample = |value: f64| Sample {
            value,
            session_id: "s",
            seq: tick,
        };
        fast_avgs += usize::from(shard.push(now, &fast, &sample(1.0), 10).average.is_some());
        if tick % 10 == 0 {
            let pushed = shard.push_with(now, &slow, &sample(2.0), spec(10, LEARN));
            slow_avgs += usize::from(pushed.average.is_some());
        }
    }
    assert_eq!(fast_avgs, 58);
    assert_eq!(
        slow_avgs, 2,
        "six pushes of the slow key in a minute: averages on the fifth and the sixth"
    );
    assert_eq!(shard.cadence_of(&slow), Some(10));
    assert_eq!(shard.cadence_of(&fast), Some(1));
    assert_eq!(shard.series_count(), 2);
    assert_eq!(shard.inconsistency(), None);
}

#[test]
fn a_shard_told_the_interval_averages_the_slow_key_on_the_third_push_and_push_is_fixed() {
    let mut shard = Shard::new(100, 100, 0);
    let server = Uuid::from_u128(1);
    let told = SeriesRef {
        server_id: server,
        metric_key: "told",
        dim_hash: "",
    };
    let untold = SeriesRef {
        server_id: server,
        metric_key: "untold",
        dim_hash: "",
    };
    let (mut told_avgs, mut untold_avgs) = (0, 0);
    for i in 1..=12u64 {
        let sample = Sample {
            value: 1.0,
            session_id: "s",
            seq: i * 10,
        };
        let policy = CadencePolicy::Learn { start: 10 };
        told_avgs += usize::from(
            shard
                .push_with(0, &told, &sample, spec(10, policy))
                .average
                .is_some(),
        );
        untold_avgs += usize::from(shard.push(0, &untold, &sample, 10).average.is_some());
    }
    assert_eq!(
        told_avgs, 10,
        "twelve pushes, the first average on the third"
    );
    assert_eq!(
        untold_avgs, 0,
        "Shard::push is the old rule: a ten-second key is never averaged by it"
    );
    assert_eq!(shard.cadence_of(&told), Some(10));
    assert_eq!(shard.cadence_of(&untold), Some(1));
}

#[test]
fn the_cadence_of_a_series_that_is_not_held_is_none() {
    let shard = Shard::new(10, 10, 0);
    let key = SeriesRef {
        server_id: Uuid::from_u128(1),
        metric_key: "k",
        dim_hash: "",
    };
    assert_eq!(shard.cadence_of(&key), None);
}

#[test]
fn an_expired_slow_series_starts_over_with_the_cadence_of_a_fresh_one() {
    let mut shard = Shard::new(10, 10, 0);
    let key = SeriesRef {
        server_id: Uuid::from_u128(1),
        metric_key: "k",
        dim_hash: "",
    };
    for i in 0..6u64 {
        let sample = Sample {
            value: 1.0,
            session_id: "s",
            seq: 10 + i * 10,
        };
        let _ = shard.push_with(i as i64 * 10_000, &key, &sample, spec(10, LEARN));
    }
    assert_eq!(shard.cadence_of(&key), Some(10));
    let late = Sample {
        value: 1.0,
        session_id: "s",
        seq: 70,
    };
    let _ = shard.push_with(60_000 + RETENTION_MS + 1, &key, &late, spec(10, LEARN));
    assert_eq!(
        shard.cadence_of(&key),
        Some(1),
        "idle past the retention: the series is new"
    );
}

// ---------------------------------------------------------------------------------------------------------------
// 3. the differential for one-second keys
// ---------------------------------------------------------------------------------------------------------------

/// One step of a stream of a key the agent sends every second: usually 1, now and then a lost message (2..=6), a
/// repeat, a step back, the restart marker, a new session, a non-finite value.
struct Stream {
    rng: Rng,
    session: u32,
    seq: u64,
    loss_per_mille: u64,
}

impl Stream {
    fn new(seed: u64, loss_per_mille: u64) -> Self {
        let mut rng = Rng::new(seed);
        let seq = 1 + rng.below(1000);
        Stream {
            rng,
            session: 0,
            seq,
            loss_per_mille,
        }
    }

    fn next(&mut self) -> (f64, String, u64) {
        let roll = self.rng.below(1000);
        let loss = self.loss_per_mille;
        match roll {
            r if r < loss => self.seq += 2 + self.rng.below(5),
            r if r < loss + 10 => {} // a repeat
            r if r < loss + 20 => self.seq = self.seq.saturating_sub(1 + self.rng.below(4)),
            r if r < loss + 25 => self.seq = 0, // the restart marker
            r if r < loss + 30 => {
                self.session += 1;
                self.seq = 1 + self.rng.below(50);
            }
            _ => self.seq += 1,
        }
        let value = match self.rng.below(100) {
            0 => f64::NAN,
            1 => f64::INFINITY,
            2 => f64::NEG_INFINITY,
            _ => (self.rng.below(2000) as f64) / 8.0 - 100.0,
        };
        (value, format!("session-{}", self.session), self.seq)
    }
}

/// `Series::push` (the policy `Fixed`) against the old series over the WHOLE stream: every push, bit for bit.
fn fixed_matches_old(seed: u64, loss: u64, window: usize, len: usize) -> bool {
    let mut old = OldSeries::fresh(window);
    let mut new = Series::fresh(window);
    let mut stream = Stream::new(seed, loss);
    for _ in 0..len {
        let (value, session, seq) = stream.next();
        if !same_average(
            old.push(value, &session, seq),
            new.push(0, value, &session, seq),
        ) {
            return false;
        }
    }
    new.cadence.current() == 1 && new.cadence.known_steps() == 0
}

/// A series that learns, starting at 1, against the old series up to the push at which its cadence leaves 1 (that push
/// is not compared: it is the first one the new series treats differently on purpose). `(identical so far, moved)`.
fn learning_matches_old_until_it_moves(
    seed: u64,
    loss: u64,
    window: usize,
    len: usize,
) -> (bool, bool) {
    let mut old = OldSeries::fresh(window);
    let mut new = Series::fresh(window);
    let mut stream = Stream::new(seed, loss);
    let mut identical = true;
    for _ in 0..len {
        let (value, session, seq) = stream.next();
        let a = old.push(value, &session, seq);
        let b = lp(&mut new, value, &session, seq);
        if new.cadence.current() != 1 {
            return (identical, true);
        }
        identical &= same_average(a, b);
    }
    (identical, false)
}

const DIFF_CONFIGS: [(u64, usize); 6] = [(0, 10), (20, 10), (50, 3), (50, 1), (80, 1024), (30, 0)];

#[test]
fn for_every_stream_series_push_gives_the_old_averages_bit_for_bit() {
    // the one-second guarantee: `Series::push` is the old successor rule, so there is no stream with a difference
    let mut compared = 0usize;
    for seed in 0..2500u64 {
        for (loss, window) in DIFF_CONFIGS {
            assert!(
                fixed_matches_old(seed, loss, window, 400),
                "seed {seed} loss {loss} window {window}"
            );
            compared += 1;
        }
    }
    assert_eq!(compared, 15_000);
}

#[test]
fn a_learning_series_gives_the_old_averages_until_its_cadence_leaves_one() {
    // what a learning series does to a stream of a one-second key with scattered holes: the same averages until three
    // of the last five steps are the same step other than 1, and from there it follows the new rhythm
    let (mut compared, mut moved) = (0usize, 0usize);
    for seed in 0..2500u64 {
        for (loss, window) in DIFF_CONFIGS {
            let (identical, did_move) =
                learning_matches_old_until_it_moves(seed, loss, window, 400);
            assert!(identical, "seed {seed} loss {loss} window {window}");
            compared += 1;
            moved += usize::from(did_move);
        }
    }
    assert_eq!(compared, 15_000);
    eprintln!("learning differential: {moved} of {compared} streams left cadence 1");
    assert!(
        moved * 10 < compared,
        "{moved} of {compared} streams left cadence 1"
    );
}

#[test]
fn a_clean_one_second_stream_matches_the_old_window_under_both_policies() {
    for window in [0usize, 1, 2, 3, 4, 10, 1024] {
        let mut old = OldSeries::fresh(window);
        let mut fixed = Series::fresh(window);
        let mut learning = Series::fresh(window);
        let mut rng = Rng::new(window as u64);
        for i in 0..3000u64 {
            let v = rng.below(10_000) as f64 / 7.0;
            let a = old.push(v, "s", 1 + i);
            assert!(
                same_average(a, fixed.push(0, v, "s", 1 + i)),
                "window {window} push {i}"
            );
            assert!(
                same_average(a, lp(&mut learning, v, "s", 1 + i)),
                "window {window} push {i}"
            );
        }
        assert_eq!(fixed.cadence.current(), 1);
        assert_eq!(learning.cadence.current(), 1);
    }
}

#[test]
fn for_a_stream_that_is_not_one_second_the_difference_is_the_new_averages_only() {
    // a key lost every other message: steps of 2. The old window never averaged it; a learning series does
    let mut old = OldSeries::fresh(10);
    let mut fixed = Series::fresh(10);
    let mut learning = Series::fresh(10);
    let (mut old_n, mut fixed_n, mut learning_n) = (0, 0, 0);
    for i in 0..100u64 {
        old_n += usize::from(old.push(1.0, "s", 2 * i + 2).is_some());
        fixed_n += usize::from(fixed.push(0, 1.0, "s", 2 * i + 2).is_some());
        learning_n += usize::from(lp(&mut learning, 1.0, "s", 2 * i + 2).is_some());
    }
    assert_eq!((old_n, fixed_n, learning_n), (0, 0, 96));
}

// ---------------------------------------------------------------------------------------------------------------
// 4. the fuzz: hostile patterns, bounded memory
// ---------------------------------------------------------------------------------------------------------------

fn hostile_seq(rng: &mut Rng, last: u64) -> u64 {
    match rng.below(14) {
        0 => 0,
        1 => u64::MAX,
        2 => u64::MAX - rng.below(3),
        3 => last,
        4 => last.saturating_sub(rng.below(100)),
        5 => last.saturating_add(1),
        6 => last.saturating_add(10),
        7 => last.saturating_add(rng.below(100_000)),
        8 => rng.next(),
        9 => last.saturating_add(CADENCES[rng.below(7) as usize] as u64),
        10 => last.saturating_add(7),
        11 => (1u64 << 32) + rng.below(4),
        12 => last.saturating_add(65_536),
        _ => last.saturating_add(2),
    }
}

fn hostile_value(rng: &mut Rng) -> f64 {
    match rng.below(12) {
        0 => f64::NAN,
        1 => f64::INFINITY,
        2 => f64::NEG_INFINITY,
        3 => f64::MAX,
        4 => f64::MIN_POSITIVE,
        5 => -0.0,
        _ => rng.below(1_000_000) as f64 / 100.0,
    }
}

#[test]
fn the_fuzz_of_hostile_patterns_keeps_every_bound() {
    const CAP: usize = 40;
    let mut patterns = 0u64;
    for seed in 0..3000u64 {
        let mut rng = Rng::new(0xF022 + seed);
        let mut shard = Shard::new(CAP, CAP / 4, 0);
        let mut now = 0i64;
        let mut last = [1u64; 6];
        let servers: Vec<Uuid> = (0..3u128).map(Uuid::from_u128).collect();
        let sessions = ["", "a", "b", "a long session id with spaces", "\u{1F4A5}"];
        let window = [0usize, 1, 3, 10, 64, 5000][rng.below(6) as usize];
        let policy = match seed % 3 {
            0 => CadencePolicy::Fixed,
            1 => LEARN,
            _ => CadencePolicy::Learn { start: 10 },
        };
        for _ in 0..120 {
            now += match rng.below(20) {
                0 => RETENTION_MS + 1 + rng.below(5000) as i64,
                1 => -(rng.below(5000) as i64),
                2 => SWEEP_INTERVAL_MS,
                _ => 1000,
            };
            let slot = rng.below(6) as usize;
            let key = SeriesRef {
                server_id: servers[slot % 3],
                metric_key: ["a", "b"][slot / 3],
                dim_hash: ["", "x", "y"][rng.below(3) as usize],
            };
            let seq = hostile_seq(&mut rng, last[slot]);
            last[slot] = seq;
            let sample = Sample {
                value: hostile_value(&mut rng),
                session_id: sessions[rng.below(5) as usize],
                seq,
            };
            let pushed = shard.push_with(now, &key, &sample, spec(window, policy));
            let held = shard.cadence_of(&key);
            if let Some(cadence) = held {
                assert!(
                    CADENCES.contains(&(cadence as u16)),
                    "seed {seed}: cadence {cadence}"
                );
                if policy == CadencePolicy::Fixed {
                    assert_eq!(cadence, 1, "seed {seed}: a fixed series never learns");
                }
            }
            if let Some(avg) = pushed.average {
                assert!(
                    held.is_some(),
                    "seed {seed}: an average from a series that is not held"
                );
                let _ = avg;
            }
            assert_eq!(shard.inconsistency(), None, "seed {seed}");
            assert!(shard.series_count() <= CAP, "seed {seed}");
            let per_series = window.clamp(1, MAX_WINDOW_SAMPLES);
            assert!(
                shard.sample_count() <= shard.series_count() * per_series,
                "seed {seed}: {} samples in {} series of window {window}",
                shard.sample_count(),
                shard.series_count()
            );
            patterns += 1;
        }
    }
    assert_eq!(patterns, 360_000);
}

#[test]
fn series_push_gives_the_old_averages_on_hostile_streams_too() {
    // the structural guarantee on streams no real agent sends: any seq, any session, any value
    let sessions = ["", "a", "b", "a long session id", "\u{1F4A5}"];
    let mut compared = 0u64;
    for seed in 0..6000u64 {
        let mut rng = Rng::new(0x0BAD_5EED + seed);
        let window = [0usize, 1, 2, 3, 10, 64][rng.below(6) as usize];
        let mut old = OldSeries::fresh(window);
        let mut new = Series::fresh(window);
        let mut seq = 1u64;
        for _ in 0..150 {
            seq = hostile_seq(&mut rng, seq);
            let session = sessions[rng.below(5) as usize];
            let value = hostile_value(&mut rng);
            let a = old.push(value, session, seq);
            let b = new.push(0, value, session, seq);
            assert!(same_average(a, b), "seed {seed} window {window} seq {seq}");
            compared += 1;
        }
    }
    assert_eq!(compared, 900_000);
}

#[test]
fn a_hostile_agent_cannot_grow_a_series_with_odd_seq_steps() {
    // every step is a value that is not a cadence: the cadence must stay put and the ring must stay at its window
    let mut s = Series::fresh(10);
    let mut seq = 1u64;
    for i in 0..20_000u64 {
        seq += [3u64, 7, 11, 13, 17, 19, 23, 4, 6, 8, 9][(i % 11) as usize];
        lp(&mut s, i as f64, "s", seq);
        assert!(s.ring.len() <= 10);
        assert!(s.cadence.known_steps() <= STEP_HISTORY);
    }
    assert_eq!(s.cadence.current(), 1);
}

#[test]
fn the_cap_of_series_per_cluster_still_binds_with_slow_keys() {
    // 40 distinct slow series into a shard of 20: the 21st and later are refused, none evicted
    let mut shard = Shard::new(20, 20, 0);
    let server = Uuid::from_u128(9);
    let names: Vec<String> = (0..40).map(|i| format!("slow.key.{i}")).collect();
    for tick in 1..=8u64 {
        for name in &names {
            let key = SeriesRef {
                server_id: server,
                metric_key: name,
                dim_hash: "",
            };
            let sample = Sample {
                value: 1.0,
                session_id: "s",
                seq: tick * 10,
            };
            let _ = shard.push_with(tick as i64 * 10_000, &key, &sample, spec(10, LEARN));
        }
    }
    assert_eq!(shard.series_count(), 20);
    assert!(shard.refused_total() > 0);
    assert_eq!(shard.inconsistency(), None);
}
