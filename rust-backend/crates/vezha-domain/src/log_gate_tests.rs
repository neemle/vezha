//! The one "log line per interval, with the number held back" rule ([`crate::log_gate`]), on a
//! clock the test moves. The users of the gates keep their own tests for their wording and
//! their window; these are the rule itself, including the lost claim of the lock-free gate.

use std::time::{Duration, Instant};

use crate::log_gate::{AtomicGate, IntervalGate, KeyedGate, LogGate, Window};

const MINUTE: Duration = Duration::from_secs(60);

#[test]
fn a_gate_lets_one_line_through_per_window_and_the_next_one_carries_the_count() {
    let gate = LogGate::new();
    let t0 = Instant::now();
    let at = |secs: u64| t0 + Duration::from_secs(secs);
    assert_eq!(
        gate.admit(at(0), MINUTE),
        Some(0),
        "the first line goes out"
    );
    assert_eq!(gate.admit(at(1), MINUTE), None);
    assert_eq!(gate.admit(at(59), MINUTE), None);
    assert_eq!(
        gate.admit(at(60), MINUTE),
        Some(2),
        "the window is over exactly at its length; the line says 2 were held back"
    );
    assert_eq!(gate.admit(at(61), MINUTE), None);
    assert_eq!(gate.admit(at(3_600), MINUTE), Some(1));
    assert_eq!(
        gate.admit(at(3_601), MINUTE),
        None,
        "a long quiet time does not bank lines"
    );
    assert_eq!(
        gate.admit(t0, MINUTE),
        None,
        "an instant before the last line is held back, it does not reopen the gate"
    );
}

#[test]
fn a_gate_takes_the_window_of_each_call() {
    let gate = LogGate::new();
    let t0 = Instant::now();
    assert_eq!(gate.admit(t0, MINUTE), Some(0));
    assert_eq!(gate.admit(t0 + Duration::from_secs(5), MINUTE), None);
    assert_eq!(
        gate.admit(t0 + Duration::from_secs(5), Duration::from_secs(2)),
        Some(1),
        "a shorter window opens the gate again"
    );
}

#[test]
fn an_interval_gate_owns_its_window() {
    let gate = IntervalGate::new(Duration::from_secs(10));
    let t0 = Instant::now();
    assert_eq!(gate.due(t0), Some(0));
    assert_eq!(gate.due(t0 + Duration::from_secs(9)), None);
    assert_eq!(gate.due(t0 + Duration::from_secs(10)), Some(1));
}

#[test]
fn a_window_with_a_burst_logs_that_many_lines_then_counts() {
    let mut window = Window::default();
    let t0 = Instant::now();
    let at = |secs: u64| t0 + Duration::from_secs(secs);
    assert_eq!(window.started(), None);
    for secs in 0..3 {
        assert_eq!(window.admit(at(secs), MINUTE, 3), Some(0), "line {secs}");
    }
    assert_eq!(window.started(), Some(at(0)));
    assert_eq!(window.admit(at(3), MINUTE, 3), None);
    assert_eq!(window.admit(at(4), MINUTE, 3), None);
    assert_eq!(
        window.admit(at(60), MINUTE, 3),
        Some(2),
        "the next window opens with the count of the last one"
    );
    assert_eq!(window.started(), Some(at(60)));
}

#[test]
fn a_window_with_no_burst_never_logs() {
    let mut window = Window::default();
    let t0 = Instant::now();
    assert_eq!(window.admit(t0, MINUTE, 0), None);
    assert_eq!(window.admit(t0 + MINUTE, MINUTE, 0), None);
}

#[test]
fn the_lock_free_gate_counts_what_it_held_back_and_resets_on_the_next_line() {
    let gate = AtomicGate::new();
    assert_eq!(gate.last_ms(), 0, "no line yet");
    assert_eq!(gate.admit(1_000, 500), Some(0));
    assert_eq!(gate.last_ms(), 1_000);
    assert_eq!(gate.admit(1_100, 500), None);
    assert_eq!(gate.admit(1_499, 500), None);
    assert_eq!(gate.held_back(), 2);
    assert_eq!(gate.admit(1_500, 500), Some(2));
    assert_eq!(gate.held_back(), 0);
    assert_eq!(
        gate.admit(900, 500),
        None,
        "a clock that went back is held back"
    );
}

/// The lost `compare_exchange`: two threads read the time of the last line, both find the
/// window over, the first claims the slot, the second (holding the STALE value) loses the claim:
/// it counts, it does not log and it does not move the time of the last line.
#[test]
fn a_caller_that_loses_the_claim_only_counts() {
    let gate = AtomicGate::new();
    let stale_last = 0;
    assert_eq!(gate.admit_from(stale_last, 1_000, 500), Some(0));
    assert_eq!(gate.admit_from(stale_last, 1_005, 500), None);
    assert_eq!(gate.held_back(), 1, "the loser is counted");
    assert_eq!(gate.last_ms(), 1_000, "the loser did not move the clock");
    assert_eq!(gate.admit_from(1_000, 1_500, 500), Some(1));
}

/// VEZHA-1 TL review (F1): one line per interval PER KEY, so several servers that go wrong at
/// once are each named, each with the count it held back itself.
#[test]
fn a_keyed_gate_gives_each_key_its_own_window_and_count() {
    let gate: KeyedGate<u32> = KeyedGate::new(Duration::from_secs(10), 8);
    let t0 = Instant::now();
    let at = |secs: u64| t0 + Duration::from_secs(secs);
    assert_eq!(gate.due(1, at(0)), Some(0));
    assert_eq!(
        gate.due(2, at(1)),
        Some(0),
        "another key is not held back by the first"
    );
    assert_eq!(gate.due(1, at(2)), None);
    assert_eq!(gate.due(1, at(3)), None);
    assert_eq!(gate.due(2, at(4)), None);
    assert_eq!(gate.due(1, at(10)), Some(2), "key 1 carries ITS two");
    assert_eq!(gate.due(2, at(11)), Some(1), "key 2 carries ITS one");
    assert_eq!(gate.len(), 2);
}

#[test]
fn a_keyed_gate_is_bounded_and_forgets_the_keys_whose_window_is_over() {
    let gate: KeyedGate<u32> = KeyedGate::new(Duration::from_secs(10), 3);
    let t0 = Instant::now();
    let at = |secs: u64| t0 + Duration::from_secs(secs);
    for key in 0..3 {
        assert_eq!(gate.due(key, at(0)), Some(0), "key {key}");
    }
    // every key is inside its window and the map is full: new keys share ONE overflow window
    assert_eq!(
        gate.due(100, at(1)),
        Some(0),
        "the first key that did not fit"
    );
    assert_eq!(
        gate.due(101, at(2)),
        None,
        "...shares one line with the next"
    );
    assert_eq!(gate.len(), 3, "the map did not grow");
    // the windows are over: the expired keys are dropped to make room, the map stays bounded
    assert_eq!(gate.due(200, at(20)), Some(0));
    assert!(gate.len() <= 3, "{}", gate.len());
    for key in 300..400 {
        let _ = gate.due(key, at(20));
        assert!(gate.len() <= 3, "{}", gate.len());
    }
}
