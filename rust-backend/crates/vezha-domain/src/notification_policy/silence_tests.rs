//! Silencing: the window arithmetic of a recurring silence (fixed offsets, week boundaries, midnight, leap days,
//! extremes), the bounds of one silence and the union of several.
use super::fixtures_tests::*;
use super::*;
use std::collections::BTreeMap;

const MONDAY_EPOCH: i64 = 4 * DAY_SECS;
const LEAP_DAY_2024: i64 = 1_709_164_800;

fn recurring(offset: i32, windows: Vec<WeeklyWindow>) -> Recurrence {
    Recurrence {
        utc_offset_secs: offset,
        windows,
    }
}

fn covered(rec: &Recurrence, now: Secs) -> bool {
    rec.remaining_at(now).is_some()
}

fn interval_model(offset: i32, windows: &[WeeklyWindow], now: i64) -> bool {
    let offset = i64::from(offset.clamp(-MAX_UTC_OFFSET_SECS, MAX_UTC_OFFSET_SECS));
    let first_week = (now - MONDAY_EPOCH + offset).div_euclid(WEEK_SECS) - 2;
    (first_week..first_week + 5).any(|week| {
        windows.iter().any(|w| {
            let valid = w.weekday <= 6 && w.start_minute < 1_440 && w.duration_minutes > 0;
            let monday = MONDAY_EPOCH + week * WEEK_SECS - offset;
            let start = monday + i64::from(w.weekday) * DAY_SECS + i64::from(w.start_minute) * 60;
            let length = (i64::from(w.duration_minutes) * 60).min(WEEK_SECS);
            valid && start <= now && now < start + length
        })
    })
}

#[test]
fn the_epoch_is_a_thursday_and_the_leap_day_is_too() {
    let rec = recurring(0, vec![]);
    assert_eq!(rec.week_position(0), 3 * DAY_SECS);
    assert_eq!(rec.week_position(MONDAY_EPOCH), 0);
    assert_eq!(rec.week_position(LEAP_DAY_2024), 3 * DAY_SECS);
    assert_eq!(
        rec.week_position(LEAP_DAY_2024 + 12 * 3_600),
        3 * DAY_SECS + 12 * 3_600
    );
    assert_eq!(rec.week_position(MONDAY_EPOCH - 1), WEEK_SECS - 1);
    assert_eq!(rec.week_position(-1), 3 * DAY_SECS - 1);
}

#[test]
fn a_leap_day_is_a_day_like_any_other_to_a_weekly_window() {
    let thursday_noon = weekly(3, 12 * 60, 60);
    let rec = recurring(0, vec![thursday_noon]);
    for (day, expect) in [
        (LEAP_DAY_2024, true),
        (LEAP_DAY_2024 + 7 * DAY_SECS, true),
        (LEAP_DAY_2024 - 7 * DAY_SECS, true),
    ] {
        assert_eq!(covered(&rec, day + 12 * 3_600), expect);
        assert!(!covered(&rec, day + 13 * 3_600));
        assert!(!covered(&rec, day + 12 * 3_600 - 1));
    }
    assert!(!covered(&rec, LEAP_DAY_2024 + DAY_SECS + 12 * 3_600));
}

#[test]
fn a_window_covers_its_start_and_not_its_end() {
    let rec = recurring(0, vec![weekly(0, 0, 60)]);
    assert!(!covered(&rec, MONDAY_EPOCH - 1));
    assert!(covered(&rec, MONDAY_EPOCH));
    assert!(covered(&rec, MONDAY_EPOCH + 3_599));
    assert!(!covered(&rec, MONDAY_EPOCH + 3_600));
    assert_eq!(rec.remaining_at(MONDAY_EPOCH), Some(3_600));
    assert_eq!(rec.remaining_at(MONDAY_EPOCH + 3_599), Some(1));
}

#[test]
fn a_window_that_runs_past_midnight_and_past_the_end_of_the_week() {
    let rec = recurring(0, vec![weekly(6, 23 * 60 + 30, 90)]);
    let sunday = MONDAY_EPOCH + 6 * DAY_SECS;
    assert!(!covered(&rec, sunday + 23 * 3_600 + 29 * 60 + 59));
    assert!(covered(&rec, sunday + 23 * 3_600 + 30 * 60));
    assert!(covered(&rec, sunday + DAY_SECS));
    assert!(covered(&rec, sunday + DAY_SECS + 3_599));
    assert!(!covered(&rec, sunday + DAY_SECS + 3_600));
    assert_eq!(rec.remaining_at(sunday + DAY_SECS), Some(3_600));
    let midnight = recurring(0, vec![weekly(2, 22 * 60, 4 * 60)]);
    let wednesday = MONDAY_EPOCH + 2 * DAY_SECS;
    assert!(
        covered(&midnight, wednesday + 23 * 3_600)
            && covered(&midnight, wednesday + DAY_SECS + 3_600)
    );
    assert!(!covered(&midnight, wednesday + DAY_SECS + 2 * 3_600));
}

#[test]
fn a_fixed_offset_moves_the_window_with_the_local_clock() {
    let window = vec![weekly(0, 9 * 60, 60)];
    let plus = recurring(19_800, window.clone());
    let minus = recurring(-8 * 3_600, window);
    let utc_for_plus = MONDAY_EPOCH + 9 * 3_600 - 19_800;
    assert!(covered(&plus, utc_for_plus) && covered(&plus, utc_for_plus + 3_599));
    assert!(!covered(&plus, utc_for_plus - 1) && !covered(&plus, utc_for_plus + 3_600));
    let utc_for_minus = MONDAY_EPOCH + 9 * 3_600 + 8 * 3_600;
    assert!(covered(&minus, utc_for_minus) && !covered(&minus, utc_for_minus - 1));
}

#[test]
fn an_offset_beyond_eighteen_hours_is_clamped() {
    let window = vec![weekly(0, 0, 60)];
    let huge = recurring(i32::MAX, window.clone());
    let edge = recurring(MAX_UTC_OFFSET_SECS, window.clone());
    let low = recurring(i32::MIN, window.clone());
    let low_edge = recurring(-MAX_UTC_OFFSET_SECS, window);
    for now in (0..WEEK_SECS).step_by(900) {
        assert_eq!(huge.remaining_at(now), edge.remaining_at(now));
        assert_eq!(low.remaining_at(now), low_edge.remaining_at(now));
    }
    assert_ne!(edge.week_position(0), low_edge.week_position(0));
}

#[test]
fn a_malformed_window_covers_nothing() {
    let bad = [
        weekly(7, 0, 60),
        weekly(255, 0, 60),
        weekly(0, 1_440, 60),
        weekly(0, u16::MAX, 60),
        weekly(0, 0, 0),
    ];
    for window in bad {
        let rec = recurring(0, vec![window]);
        for now in (0..WEEK_SECS).step_by(600) {
            assert!(!covered(&rec, now), "{window:?} at {now}");
        }
    }
    assert!(!covered(&recurring(0, vec![]), 0));
}

#[test]
fn overlapping_windows_report_the_longest_time_left() {
    let rec = recurring(0, vec![weekly(0, 600, 120), weekly(0, 660, 120)]);
    for (offset, left) in [
        (10 * 3_600 + 1_800, 5_400),
        (11 * 3_600 + 1_800, 5_400),
        (12 * 3_600 + 1_800, 1_800),
    ] {
        assert_eq!(
            rec.remaining_at(MONDAY_EPOCH + offset),
            Some(left),
            "offset {offset}"
        );
    }
    assert_eq!(rec.remaining_at(MONDAY_EPOCH + 13 * 3_600), None);
}

#[test]
fn a_huge_duration_is_a_whole_week_and_never_overflows() {
    let rec = recurring(0, vec![weekly(2, 600, u32::MAX)]);
    for now in (0..2 * WEEK_SECS).step_by(7_919) {
        assert!(covered(&rec, now));
    }
    assert_eq!(
        rec.remaining_at(MONDAY_EPOCH + 2 * DAY_SECS + 600 * 60),
        Some(WEEK_SECS)
    );
}

#[test]
fn the_windows_of_one_recurrence_are_united() {
    let rec = recurring(
        0,
        vec![
            weekly(0, 23 * 60, 120),
            weekly(1, 30, 60),
            weekly(4, 8 * 60, 15),
        ],
    );
    let monday = MONDAY_EPOCH;
    assert!(covered(&rec, monday + 23 * 3_600 + 1_800) && covered(&rec, monday + DAY_SECS + 600));
    assert!(
        covered(&rec, monday + 4 * DAY_SECS + 8 * 3_600)
            && !covered(&rec, monday + 4 * DAY_SECS + 8 * 3_600 + 900)
    );
    assert_eq!(
        rec.remaining_at(monday + 23 * 3_600 + 3_000),
        Some(7_200 - 3_000)
    );
}

#[test]
fn the_window_arithmetic_agrees_with_an_interval_model_over_a_year_of_samples() {
    let windows = vec![
        weekly(0, 0, 30),
        weekly(2, 1_439, 2),
        weekly(5, 6 * 60 + 15, 600),
        weekly(6, 23 * 60 + 59, 1),
    ];
    let mut rng = Lcg(7);
    for offset in [
        0,
        3_600,
        -3_600,
        19_800,
        -34_200,
        45_900,
        MAX_UTC_OFFSET_SECS,
        -MAX_UTC_OFFSET_SECS,
        100_000,
        -100_000,
    ] {
        let rec = recurring(offset, windows.clone());
        for _ in 0..3_000 {
            let now = LEAP_DAY_2024 - 200 * DAY_SECS + rng.below(400 * DAY_SECS as u64) as i64;
            let model = interval_model(offset, &windows, now);
            assert_eq!(covered(&rec, now), model, "offset {offset} now {now}");
        }
        agree_around_the_edges(&rec, offset, &windows);
    }
}

fn agree_around_the_edges(rec: &Recurrence, offset: i32, windows: &[WeeklyWindow]) {
    for edge in [
        0,
        1_800,
        2 * DAY_SECS + 1_439 * 60,
        2 * DAY_SECS + 1_439 * 60 + 120,
    ] {
        let now = MONDAY_EPOCH + 100 * WEEK_SECS - i64::from(offset) + edge;
        for delta in [-1, 0, 1] {
            assert_eq!(
                covered(rec, now + delta),
                interval_model(offset, windows, now + delta)
            );
        }
    }
}

#[test]
fn extreme_times_never_panic() {
    let rec = recurring(i32::MAX, vec![weekly(6, 1_439, u32::MAX)]);
    for now in [i64::MIN, i64::MIN + 1, -1, 0, 1, i64::MAX - 1, i64::MAX] {
        let _ = rec.week_position(now);
        let _ = rec.remaining_at(now);
        let mut s = silence(1, i64::MIN, i64::MAX);
        s.recurrence = Some(rec.clone());
        let _ = s.covers(&key(1, "d"), &BTreeMap::new(), now);
        let _ = s.coverage_ends_at(now);
    }
    assert!(rec.week_position(i64::MAX) < WEEK_SECS && rec.week_position(i64::MIN) >= 0);
}

#[test]
fn a_silence_covers_from_its_start_to_before_its_end() {
    let s = silence(1, 100, 200);
    for (now, expect) in [
        (99, false),
        (100, true),
        (199, true),
        (200, false),
        (201, false),
    ] {
        assert_eq!(s.is_in_force(now), expect, "{now}");
        assert_eq!(s.covers(&key(1, "d"), &BTreeMap::new(), now), expect);
        assert_eq!(s.is_expired(now), now >= 200);
    }
}

#[test]
fn a_silence_that_ends_before_it_starts_or_at_once_covers_nothing() {
    for (start, end) in [(200, 100), (100, 100), (0, 0), (i64::MAX, i64::MIN)] {
        let s = silence(1, start, end);
        for now in [-1, 0, 99, 100, 150, 199, 200, i64::MAX] {
            assert!(!s.is_in_force(now), "{start}..{end} at {now}");
        }
    }
}

#[test]
fn a_recurring_silence_is_in_force_only_inside_its_window_and_its_bounds() {
    let mut s = silence(1, MONDAY_EPOCH, MONDAY_EPOCH + 2 * WEEK_SECS);
    s.recurrence = Some(recurring(0, vec![weekly(2, 0, 60)]));
    let wednesday = MONDAY_EPOCH + 2 * DAY_SECS;
    assert!(s.is_in_force(wednesday) && s.is_in_force(wednesday + 3_599));
    assert!(!s.is_in_force(wednesday + 3_600) && !s.is_in_force(wednesday - 1));
    assert!(s.is_in_force(wednesday + WEEK_SECS));
    assert!(!s.is_in_force(wednesday + 2 * WEEK_SECS));
    assert!(!s.is_in_force(MONDAY_EPOCH - WEEK_SECS + 2 * DAY_SECS));
}

#[test]
fn the_coverage_ends_at_the_window_or_the_silence_whichever_is_first() {
    let mut s = silence(1, MONDAY_EPOCH, MONDAY_EPOCH + 3 * DAY_SECS);
    s.recurrence = Some(recurring(0, vec![weekly(2, 0, 120)]));
    let wednesday = MONDAY_EPOCH + 2 * DAY_SECS;
    assert_eq!(s.coverage_ends_at(wednesday + 1_000), wednesday + 7_200);
    let mut short = silence(2, MONDAY_EPOCH, wednesday + 1_800);
    short.recurrence = s.recurrence.clone();
    assert_eq!(short.coverage_ends_at(wednesday + 1_000), wednesday + 1_800);
    assert_eq!(silence(3, 0, 500).coverage_ends_at(10), 500);
}

#[test]
fn the_scope_of_a_silence_limits_what_it_covers() {
    let mut s = silence(1, 0, 1_000);
    s.scope.rule = Some(id(10));
    s.scope.labels = vec![LabelMatcher {
        name: "env".to_string(),
        op: LabelOp::Eq("prod".to_string()),
    }];
    let prod = labels(&[("env", "prod")]);
    assert!(s.covers(&key(10, "d"), &prod, 5));
    assert!(!s.covers(&key(11, "d"), &prod, 5));
    assert!(!s.covers(&key(10, "d"), &labels(&[("env", "dev")]), 5));
    assert!(!s.covers(&key(10, "d"), &prod, 1_000));
}

#[test]
fn several_silences_are_united_the_oldest_is_reported_and_coverage_ends_with_the_earliest() {
    let mut old = silence(5, 0, 900);
    old.created_at = 10;
    let mut newer = silence(2, 0, 400);
    newer.created_at = 20;
    let mut same_age_small_id = silence(1, 0, 700);
    same_age_small_id.created_at = 10;
    let all = [old, newer, same_age_small_id];
    let at = |now: Secs| coverage(&all, &key(1, "d"), &BTreeMap::new(), now);
    assert_eq!(coverage(&[], &key(1, "d"), &BTreeMap::new(), 5), None);
    let cover = |n: u128, until: Secs| {
        Some(Coverage {
            silence: id(n),
            until,
        })
    };
    assert_eq!(at(5), cover(1, 400));
    assert_eq!(at(500), cover(1, 700));
    assert_eq!(at(800), cover(5, 900));
    assert_eq!(at(900), None);
}

#[test]
fn an_expired_or_future_silence_is_not_a_coverage() {
    let future = silence(1, 100, 200);
    let past = silence(2, 0, 50);
    assert_eq!(
        coverage(
            &[future.clone(), past.clone()],
            &key(1, "d"),
            &BTreeMap::new(),
            75
        ),
        None
    );
    assert!(coverage(&[future, past], &key(1, "d"), &BTreeMap::new(), 100).is_some());
}
