//! VEZHA-34 D3a2 characterization of the part of `alert_window` that moves to `vezha_domain::alerting_window` (step A of the
//! split proposal of `## VEZHA-34 D3a`): the constants, the expiry and quota arithmetic, `window_continues`, the ring and
//! running sum of a `Series`, the idle-sweep decision, the quota release and the presence tracker. Written against the code
//! BEFORE the move and green there; every expected value is a literal (the floating point ones were computed outside the
//! code, at 17 significant digits, by a separate program that repeats the add-the-new-subtract-the-evicted arithmetic).
//!
//! A child module of the window tests.

use super::*;

#[test]
fn d3a2_the_constants_of_the_window_are_what_the_windows_were_built_with() {
    assert_eq!(DEFAULT_WINDOW_SAMPLES, 10);
    assert_eq!(RETENTION_SECS, 600);
    assert_eq!(RETENTION_MS, 600_000);
    assert_eq!(MAX_SERIES_PER_CLUSTER, 20_000);
    assert_eq!(SERVER_QUOTA_DIVISOR, 4);
    assert_eq!(MAX_WINDOW_SAMPLES, 1024);
    assert_eq!(SWEEP_INTERVAL_MS, 30_000);
    assert_eq!(CAP_SWEEP_INTERVAL_MS, 1_000);
    assert_eq!(RUN_SWEEP_INTERVAL_MS, 60_000);
    assert_eq!(REFUSAL_LOG_INTERVAL_MS, 60_000);
    assert_eq!(PEER_ALIVE_MS, 30_000);
    assert_eq!(PEER_LOG_INTERVAL_MS, 60_000);
    // the quota: a quarter of the cap, at least one series
    for (cap, quota) in [
        (0usize, 1usize),
        (1, 1),
        (3, 1),
        (4, 1),
        (7, 1),
        (8, 2),
        (9, 2),
        (100, 25),
        (20_000, 5_000),
        (usize::MAX, usize::MAX / 4),
    ] {
        assert_eq!(server_quota(cap), quota, "cap {cap}");
    }
}

#[test]
fn d3a2_expiry_is_strict_saturating_and_blind_to_a_clock_that_went_backwards() {
    // (last written, now, gone)
    let table: &[(i64, i64, bool)] = &[
        (0, 0, false),
        (0, 600_000, false),
        (0, 600_001, true),
        (1_000, 601_000, false),
        (1_000, 601_001, true),
        (-5, 599_995, false),
        (-5, 599_996, true),
        (100, 50, false),
        (i64::MAX, 0, false),
        (i64::MAX, i64::MIN, false),
        (0, i64::MAX, true),
        (i64::MIN, 0, true),
        (i64::MIN, i64::MAX, true),
    ];
    for (last, now, gone) in table {
        assert_eq!(is_expired(*last, *now), *gone, "last {last}, now {now}");
    }
}

#[test]
fn d3a2_a_window_continues_only_with_the_direct_successor_of_the_same_session() {
    // (stored session, stored seq, session, seq, continues)
    type Row = (&'static str, Option<u64>, &'static str, u64, bool);
    let table: &[Row] = &[
        ("s", Some(1), "s", 2, true),
        ("s", Some(1), "s", 1, false),
        ("s", Some(1), "s", 3, false),
        ("s", Some(5), "s", 4, false),
        ("s", Some(0), "s", 1, true),
        ("s", Some(0), "s", 0, false),
        ("s", Some(7), "s", 0, false),
        ("s", Some(u64::MAX), "s", 0, false),
        ("s", Some(u64::MAX), "s", u64::MAX, false),
        ("s", Some(u64::MAX - 1), "s", u64::MAX, true),
        ("s", None, "s", 1, false),
        ("s", None, "s", 0, false),
        ("a", Some(1), "b", 2, false),
        ("s", Some(1), "S", 2, false),
        ("", Some(1), "", 2, true),
        ("s", Some(1), "s ", 2, false),
    ];
    for (stored_session, stored_seq, session, seq, expected) in table {
        assert_eq!(
            window_continues(stored_session, *stored_seq, session, *seq),
            *expected,
            "{stored_session:?}/{stored_seq:?} then {session:?}/{seq}"
        );
    }
}

#[test]
fn d3a2_the_ring_and_its_running_sum_report_after_three_samples_and_start_over_on_a_break() {
    let mut s = Series::fresh(10);
    assert_eq!(s.push(100, 1.0, "s", 1), None);
    assert_eq!(s.push(200, 2.0, "s", 2), None);
    assert_eq!(s.push(300, 6.0, "s", 3), Some(3.0));
    assert_eq!(s.push(400, 10.0, "s", 4), Some(4.75));
    assert_eq!(
        s.ring.iter().copied().collect::<Vec<_>>(),
        vec![1.0, 2.0, 6.0, 10.0]
    );
    assert_eq!(
        (s.sum, s.last_seq, s.last_ms, s.last_session.as_str()),
        (19.0, 4, 400, "s")
    );
    assert!(s.last_was_finite);
    // a gap (4 -> 6) starts the window over with the new sample alone
    assert_eq!(s.push(500, 5.0, "s", 6), None);
    assert_eq!(s.ring.iter().copied().collect::<Vec<_>>(), vec![5.0]);
    assert_eq!(s.sum, 5.0);
    assert_eq!(s.push(600, 7.0, "s", 7), None);
    assert_eq!(s.push(700, 9.0, "s", 8), Some(7.0));
    // another session
    assert_eq!(s.push(800, 1.0, "t", 9), None);
    assert_eq!(s.ring.len(), 1);
    assert_eq!(s.last_session, "t");
    // seq 0 begins a window (the counter starting over); 1 continues it; a repeat begins it again
    assert_eq!(s.push(900, 2.0, "t", 0), None);
    assert_eq!(s.ring.iter().copied().collect::<Vec<_>>(), vec![2.0]);
    assert_eq!(s.push(1_000, 4.0, "t", 1), None);
    assert_eq!(s.push(1_100, 6.0, "t", 2), Some(4.0));
    assert_eq!(s.push(1_200, 6.0, "t", 2), None);
    assert_eq!(s.ring.iter().copied().collect::<Vec<_>>(), vec![6.0]);
    assert_eq!(s.last_ms, 1_200);
}

#[test]
fn d3a2_the_ring_evicts_the_oldest_and_the_warm_up_is_the_smaller_of_the_window_and_three() {
    let mut s = Series::fresh(3);
    assert_eq!(s.push(0, 1.0, "s", 1), None);
    assert_eq!(s.push(0, 2.0, "s", 2), None);
    assert_eq!(s.push(0, 3.0, "s", 3), Some(2.0));
    assert_eq!(s.push(0, 10.0, "s", 4), Some(5.0));
    assert_eq!(
        s.ring.iter().copied().collect::<Vec<_>>(),
        vec![2.0, 3.0, 10.0]
    );
    assert_eq!(s.push(0, 20.0, "s", 5), Some(11.0));
    assert_eq!(
        s.ring.iter().copied().collect::<Vec<_>>(),
        vec![3.0, 10.0, 20.0]
    );
    // a window of one reports at once, a window of two after two
    let mut one = Series::fresh(1);
    assert_eq!(one.push(0, 7.5, "s", 1), Some(7.5));
    assert_eq!(one.push(0, 2.5, "s", 2), Some(2.5));
    assert_eq!(one.ring.len(), 1);
    let mut two = Series::fresh(2);
    assert_eq!(two.push(0, 1.0, "s", 1), None);
    assert_eq!(two.push(0, 2.0, "s", 2), Some(1.5));
    assert_eq!(two.push(0, 4.0, "s", 3), Some(3.0));
    // the freshly built series
    let fresh = Series::fresh(4);
    assert_eq!(fresh.window_size, 4);
    assert!(fresh.ring.is_empty() && fresh.sum == 0.0 && fresh.last_session.is_empty());
    assert_eq!((fresh.last_seq, fresh.last_ms), (0, 0));
    assert!(fresh.last_was_finite);
}

#[test]
fn d3a2_the_running_sum_is_add_the_new_subtract_the_evicted_bit_for_bit() {
    // values and results from a separate program doing the same two operations in the same order (sum -= evicted; sum += new)
    let mut s = Series::fresh(3);
    let values = [0.1, 0.2, 0.3, 0.4, 0.5];
    let mut got = Vec::new();
    for (i, v) in values.iter().enumerate() {
        got.push(s.push(0, *v, "s", i as u64 + 1));
    }
    assert_eq!(
        got,
        vec![
            None,
            None,
            Some(0.200_000_000_000_000_04),
            Some(0.300_000_000_000_000_04),
            Some(0.400_000_000_000_000_08),
        ]
    );
    assert_eq!(s.sum, 1.200_000_000_000_000_2);
}

#[test]
fn d3a2_a_value_that_is_not_finite_is_stored_and_makes_the_next_sample_start_the_window_over() {
    let mut s = Series::fresh(10);
    assert_eq!(s.push(0, 1.0, "s", 1), None);
    assert_eq!(s.push(0, 2.0, "s", 2), None);
    assert_eq!(s.push(0, 3.0, "s", 3), Some(2.0));
    assert!(s.push(0, f64::NAN, "s", 4).is_some_and(f64::is_nan));
    assert!(!s.last_was_finite);
    assert_eq!(s.ring.len(), 4);
    assert_eq!(s.push(0, 5.0, "s", 5), None);
    assert_eq!(s.ring.iter().copied().collect::<Vec<_>>(), vec![5.0]);
    assert!(s.last_was_finite);
    let mut t = Series::fresh(3);
    for seq in 1..=3 {
        t.push(0, 1.0, "s", seq);
    }
    assert_eq!(t.push(0, f64::INFINITY, "s", 4), Some(f64::INFINITY));
    assert_eq!(t.push(0, 1.0, "s", 5), None);
    assert_eq!(t.ring.len(), 1);
}

#[test]
fn d3a2_the_loop_sweep_decision_is_a_saturating_minute() {
    // (last sweep, now, due)
    let table: &[(i64, i64, bool)] = &[
        (0, 0, false),
        (0, 59_999, false),
        (0, 60_000, true),
        (0, 60_001, true),
        (-100, 59_899, false),
        (-100, 59_900, true),
        (1_000, 61_000, true),
        (1_000, 60_999, false),
        (100, 50, false),
        (0, i64::MAX, true),
        (i64::MIN, 0, true),
        (i64::MAX, i64::MIN, false),
    ];
    for (last, now, due) in table {
        assert_eq!(
            IdleSweeper::due(*last, *now),
            *due,
            "last {last}, now {now}"
        );
    }
}

#[test]
fn d3a2_the_quota_counter_goes_down_with_released_series_and_a_server_that_holds_none_has_no_entry()
{
    let (s1, s2, s3) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));
    let mut held: HashMap<Uuid, usize> = HashMap::from([(s1, 3), (s2, 1)]);
    release(&mut held, s1, 1);
    assert_eq!(held, HashMap::from([(s1, 2), (s2, 1)]));
    release(&mut held, s1, 0);
    assert_eq!(held, HashMap::from([(s1, 2), (s2, 1)]));
    release(&mut held, s2, 1);
    assert_eq!(
        held,
        HashMap::from([(s1, 2)]),
        "no entry for a server that holds none"
    );
    release(&mut held, s1, 5);
    assert!(held.is_empty(), "saturates at zero, and the entry goes");
    release(&mut held, s3, 4);
    assert!(
        held.is_empty(),
        "a server that was never counted is not created"
    );
}

#[test]
fn d3a2_the_presence_tracker_edges_of_the_alive_window_the_log_interval_and_the_bound() {
    let me = Uuid::from_u128(1);
    let mut t = PresenceTracker::new(me);
    assert_eq!(t.heard(me, 0), None);
    assert!(t.peers.is_empty(), "our own beat is not a peer");
    assert_eq!(t.heard(Uuid::from_u128(2), 0), Some(1));
    // a peer is alive for strictly less than 30 s: 29 999 ms later it still counts, at 30 000 it does not
    assert_eq!(t.heard(Uuid::from_u128(3), 29_999), None);
    assert_eq!(t.peers.len(), 2);
    assert_eq!(t.heard(Uuid::from_u128(4), 30_000), None);
    let mut alive: Vec<_> = t.peers.keys().copied().collect();
    alive.sort();
    assert_eq!(alive, vec![Uuid::from_u128(3), Uuid::from_u128(4)]);
    // the error is repeated once a minute after the LAST report (the first, at 0), exactly
    assert_eq!(t.heard(Uuid::from_u128(4), 59_999), None);
    assert_eq!(
        t.heard(Uuid::from_u128(4), 60_000),
        Some(1),
        "3 went quiet at 29 999 + 30 000"
    );
    assert_eq!(t.heard(Uuid::from_u128(4), 119_999), None);
    assert_eq!(t.heard(Uuid::from_u128(4), 120_000), Some(1));
    // a forged flood of ids at one instant: the tracker holds at most 64 of them, and the count it reports never exceeds that
    let mut flood = PresenceTracker::new(me);
    let mut reported = Vec::new();
    for n in 10..200u128 {
        if let Some(others) = flood.heard(Uuid::from_u128(n), 5_000) {
            reported.push(others);
        }
    }
    assert_eq!(flood.peers.len(), 64);
    assert_eq!(reported, vec![1], "one report for the whole flood");
}

#[test]
fn d3a2_the_beat_text_is_the_hyphenated_id_and_only_a_string_instance_is_a_beat() {
    let id = Uuid::from_u128(0xABCD);
    assert_eq!(
        presence_beat(id),
        br#"{"instance":"00000000-0000-0000-0000-00000000abcd"}"#.to_vec()
    );
    assert_eq!(PRESENCE_SUBJECT, "vezha.alert-evaluator.presence");
    assert_eq!(PRESENCE_INTERVAL, Duration::from_secs(10));
    // (payload, the instance it names)
    let table: &[(&[u8], Option<u128>)] = &[
        (
            br#"{"instance":"00000000-0000-0000-0000-00000000abcd"}"#,
            Some(0xABCD),
        ),
        (
            br#"{"instance":"00000000-0000-0000-0000-00000000ABCD"}"#,
            Some(0xABCD),
        ),
        (
            br#"{"instance":"0000000000000000000000000000abcd"}"#,
            Some(0xABCD),
        ),
        (
            br#"{"other":1,"instance":"00000000-0000-0000-0000-00000000abcd"}"#,
            Some(0xABCD),
        ),
        (
            br#" {"instance" : "00000000-0000-0000-0000-000000000001" } "#,
            Some(1),
        ),
        (b"", None),
        (b"{}", None),
        (br#"{"instance":5}"#, None),
        (br#"{"instance":null}"#, None),
        (br#"{"instance":"x"}"#, None),
        (br#"{"instance":""}"#, None),
        (
            br#"[{"instance":"00000000-0000-0000-0000-000000000001"}]"#,
            None,
        ),
        (b"nope", None),
        (b"\xff\xfe", None),
    ];
    for (payload, want) in table {
        assert_eq!(
            parse_presence_beat(payload),
            want.map(Uuid::from_u128),
            "{:?}",
            String::from_utf8_lossy(payload)
        );
    }
}
