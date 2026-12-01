//! Flapping: the detector, the time it ends, the history it keeps.
use super::flap::{has_recent, record_transition};
use super::*;

fn cfg(window_secs: i64, max_transitions: u32) -> FlapConfig {
    FlapConfig {
        window_secs,
        max_transitions,
    }
}

#[test]
fn flapping_is_a_count_of_recent_transitions_at_the_maximum() {
    let c = cfg(600, 3);
    let table: [(&[i64], i64, bool); 9] = [
        (&[], 100, false),
        (&[0, 100], 200, false),
        (&[0, 100, 200], 300, true),
        (&[0, 100, 200], 599, true),
        (&[0, 100, 200], 600, false),
        (&[0, 100, 200], 601, false),
        (&[0, 100, 200, 300], 650, true),
        (&[-5_000, -4_000, 100, 200], 300, false),
        (&[100, 200, 300], 100, true),
    ];
    for (history, now, expect) in table {
        assert_eq!(
            is_flapping(history, &c, now),
            expect,
            "{history:?} at {now}"
        );
    }
}

#[test]
fn a_transition_exactly_a_window_old_is_no_longer_recent() {
    let c = cfg(100, 1);
    assert!(is_flapping(&[0], &c, 99));
    assert!(!is_flapping(&[0], &c, 100));
}

#[test]
fn detection_is_off_for_a_zero_window_a_negative_window_or_a_zero_maximum() {
    let history = [0, 1, 2, 3, 4, 5];
    for c in [
        cfg(0, 1),
        cfg(-10, 1),
        cfg(600, 0),
        cfg(0, 0),
        cfg(i64::MIN, u32::MAX),
    ] {
        assert!(!is_flapping(&history, &c, 5), "{c:?}");
        assert_eq!(flapping_ends_at(&history, &c, 5), None);
    }
}

#[test]
fn the_end_of_flapping_is_when_the_count_drops_below_the_maximum() {
    let c = cfg(600, 3);
    let history = [0, 100, 200, 300];
    let end = flapping_ends_at(&history, &c, 350).unwrap();
    assert_eq!(end, 700);
    assert!(is_flapping(&history, &c, end - 1));
    assert!(!is_flapping(&history, &c, end));
    assert_eq!(flapping_ends_at(&[0, 100], &c, 150), None);
    assert_eq!(flapping_ends_at(&[0, 100, 200], &c, 250), Some(600));
}

#[test]
fn the_end_of_flapping_holds_for_every_history_of_a_small_grid() {
    let c = cfg(50, 2);
    for a in 0..6i64 {
        for b in a..6 {
            for d in b..6 {
                let history = [a * 20, b * 20, d * 20];
                for now in [d * 20, d * 20 + 10, d * 20 + 49] {
                    let flapping = is_flapping(&history, &c, now);
                    match flapping_ends_at(&history, &c, now) {
                        None => assert!(!flapping),
                        Some(end) => {
                            assert!(flapping && end > now);
                            assert!(
                                is_flapping(&history, &c, end - 1)
                                    && !is_flapping(&history, &c, end)
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn recording_forgets_the_old_and_keeps_the_new() {
    let c = cfg(100, 3);
    let mut history = vec![0, 50, 120];
    record_transition(&mut history, &c, 130);
    assert_eq!(history, vec![50, 120, 130]);
    record_transition(&mut history, &c, 400);
    assert_eq!(history, vec![400]);
}

#[test]
fn the_history_is_capped_and_drops_the_oldest_first() {
    let c = cfg(i64::MAX, 3);
    let mut history = Vec::new();
    for t in 0..(MAX_HISTORY as i64 + 40) {
        record_transition(&mut history, &c, t);
    }
    assert_eq!(history.len(), MAX_HISTORY);
    assert_eq!(history[0], 40);
    assert_eq!(*history.last().unwrap(), MAX_HISTORY as i64 + 39);
}

#[test]
fn a_history_is_worth_keeping_while_one_transition_is_recent() {
    let c = cfg(100, 3);
    assert!(has_recent(&[0, 90], &c, 150));
    assert!(!has_recent(&[0, 40], &c, 150));
    assert!(!has_recent(&[], &c, 0));
}

#[test]
fn extreme_times_do_not_panic() {
    let c = cfg(i64::MAX, 2);
    for now in [i64::MIN, 0, i64::MAX] {
        let _ = is_flapping(&[i64::MIN, 0, i64::MAX], &c, now);
        let _ = flapping_ends_at(&[i64::MIN, 0, i64::MAX], &c, now);
        let mut history = vec![i64::MAX];
        record_transition(&mut history, &c, now);
    }
}
