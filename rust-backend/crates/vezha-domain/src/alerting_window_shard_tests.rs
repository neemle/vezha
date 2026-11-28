//! VEZHA-34 D3b-W (step B): the shard of the evaluator's window as a pure state machine. Time is an argument (`now_ms`), nothing
//! logs, and what the shard used to log with `warn!` is the returned decision ([`RefusalLog`]): these tests read it directly.
//! The same behaviour, through the runner and the real log lines, is pinned in the backend (`alert_window/tests/d34b.rs`, green
//! on the code before the move); the table of every edge here is the same table, read from the decision instead of from the log.
//!
//! A child module of `alerting_window` (it reads the private fields to corrupt a shard on purpose).

use super::*;

const MINUTE: i64 = REFUSAL_LOG_INTERVAL_MS;

fn key(server: u128, dim: &str) -> SeriesRef<'_> {
    SeriesRef {
        server_id: Uuid::from_u128(server),
        metric_key: "m",
        dim_hash: dim,
    }
}

fn sample(seq: u64) -> Sample<'static> {
    Sample {
        value: 1.0,
        session_id: "s",
        seq,
    }
}

fn push(shard: &mut Shard, now: i64, server: u128, dim: &str, seq: u64) -> Pushed {
    shard.push(now, &key(server, dim), &sample(seq), 10)
}

fn cap_log(server: u128, refused_total: u64, max_series: usize) -> RefusalLog {
    RefusalLog::ClusterCap {
        server_id: Uuid::from_u128(server),
        refused_total,
        max_series,
    }
}

fn quota_log(
    server: u128,
    refused_total: u64,
    quota_refused_total: u64,
    max_series_per_server: usize,
) -> RefusalLog {
    RefusalLog::ServerQuota {
        server_id: Uuid::from_u128(server),
        refused_total,
        quota_refused_total,
        max_series_per_server,
    }
}

#[test]
fn a_new_shard_clamps_its_limits_to_at_least_one_and_holds_nothing() {
    let shard = Shard::new(0, 0, 5);
    assert_eq!((shard.max_series, shard.max_per_server), (1, 1));
    assert_eq!(shard.last_sweep_ms, 5);
    assert_eq!(
        (
            shard.series_count(),
            shard.refused_total(),
            shard.quota_refused_total(),
            shard.sample_count()
        ),
        (0, 0, 0, 0)
    );
    assert_eq!(shard.inconsistency(), None);
    let huge = Shard::new(usize::MAX, usize::MAX, i64::MIN);
    assert_eq!(
        (huge.max_series, huge.max_per_server),
        (usize::MAX, usize::MAX)
    );
    assert_eq!(huge.last_sweep_ms, i64::MIN);
}

#[test]
fn below_the_cap_and_the_quota_a_series_is_admitted_and_nothing_is_counted() {
    let mut shard = Shard::new(4, 2, 0);
    assert_eq!(shard.admit(0, Uuid::from_u128(1)), Admit::Admitted);
    let first = push(&mut shard, 0, 1, "a", 1);
    assert_eq!(
        first,
        Pushed {
            average: None,
            log: None
        },
        "a new series warms up"
    );
    assert_eq!(shard.series_count(), 1);
    assert_eq!(shard.refused_total(), 0);
}

#[test]
fn the_cap_refusal_is_a_decision_with_the_counters_of_that_moment_and_the_first_server() {
    let mut shard = Shard::new(2, 2, 0);
    let _ = push(&mut shard, 0, 1, "a", 1);
    let _ = push(&mut shard, 0, 2, "a", 1);
    let first = push(&mut shard, 10, 10, "a", 1);
    assert_eq!(
        first,
        Pushed {
            average: None,
            log: Some(cap_log(10, 1, 2))
        }
    );
    // further refusals in the same minute: counted, no line, and the first decision is unchanged (it is a value)
    for (n, server) in (11..=14u128).enumerate() {
        let again = push(&mut shard, 10 + 1 + n as i64, server, "a", 1);
        assert_eq!(
            again,
            Pushed {
                average: None,
                log: None
            }
        );
    }
    assert_eq!(shard.refused_total(), 5);
    assert_eq!(first.log, Some(cap_log(10, 1, 2)));
    assert_eq!(shard.quota_refused_total(), 0);
}

#[test]
fn admit_answers_the_refusal_its_reason_and_the_line_it_owes() {
    let mut shard = Shard::new(2, 2, 0);
    let _ = push(&mut shard, 0, 1, "a", 1);
    let _ = push(&mut shard, 0, 1, "b", 1); // server 1 is at its quota of 2 and the cluster at its cap of 2
    let s = Uuid::from_u128(1);
    assert_eq!(
        shard.admit(5, s),
        Admit::Refused {
            refusal: Refusal::ClusterCap,
            log: Some(cap_log(1, 1, 2))
        },
        "the cap comes before the quota"
    );
    assert_eq!(
        shard.admit(6, s),
        Admit::Refused {
            refusal: Refusal::ClusterCap,
            log: None
        }
    );
    assert_eq!(shard.quota_refused_total(), 0);
    assert_eq!(shard.refused_total(), 2);
}

#[test]
fn the_quota_refusal_is_a_decision_and_counts_in_both_counters() {
    let mut shard = Shard::new(100, 2, 0);
    let _ = push(&mut shard, 0, 5, "a", 1);
    let _ = push(&mut shard, 0, 5, "b", 1);
    let refused = push(&mut shard, 1, 5, "c", 1);
    assert_eq!(
        refused,
        Pushed {
            average: None,
            log: Some(quota_log(5, 1, 1, 2))
        }
    );
    let other = push(&mut shard, 2, 6, "a", 1);
    assert_eq!(other.log, None, "another server is not refused");
    let again = push(&mut shard, 3, 5, "d", 1);
    assert_eq!(again.log, None);
    assert_eq!((shard.refused_total(), shard.quota_refused_total()), (2, 2));
    assert_eq!(shard.series_of_server(Uuid::from_u128(5)), 2);
    assert_eq!(shard.series_of_server(Uuid::from_u128(6)), 1);
}

#[test]
fn a_log_is_due_exactly_one_minute_after_the_last_line_of_the_same_reason() {
    let mut shard = Shard::new(1, 1, 0);
    let _ = push(&mut shard, 0, 1, "a", 1);
    let line = |shard: &mut Shard, now: i64, seq: u64| push(shard, now, 2, "a", seq).log;
    assert_eq!(line(&mut shard, 100, 1), Some(cap_log(2, 1, 1)));
    assert_eq!(line(&mut shard, 100 + MINUTE - 1, 2), None);
    assert_eq!(
        line(&mut shard, 100 + MINUTE, 3),
        Some(cap_log(2, 3, 1)),
        "the comparison is >="
    );
    // the interval restarts from the last LINE, not from the last refusal
    assert_eq!(line(&mut shard, 100 + 2 * MINUTE - 1, 4), None);
    assert_eq!(
        line(&mut shard, 100 + 2 * MINUTE, 5),
        Some(cap_log(2, 5, 1))
    );
}

#[test]
fn the_quota_line_has_its_own_minute() {
    let mut shard = Shard::new(100, 1, 0);
    let _ = push(&mut shard, 0, 1, "a", 1);
    let line = |shard: &mut Shard, now: i64, dim: &str| push(shard, now, 1, dim, 1).log;
    assert_eq!(line(&mut shard, 7, "b"), Some(quota_log(1, 1, 1, 1)));
    assert_eq!(line(&mut shard, 7 + MINUTE - 1, "c"), None);
    assert_eq!(
        line(&mut shard, 7 + MINUTE, "d"),
        Some(quota_log(1, 3, 3, 1))
    );
}

#[test]
fn the_two_reasons_have_independent_clocks_in_both_orders() {
    // cap 3, quota 1: server 1 holds its one, servers 2 and 3 fill the cluster
    let mut shard = Shard::new(3, 1, 0);
    let _ = push(&mut shard, 0, 1, "a", 1);
    // the quota first (the cluster is below its cap): a line
    assert_eq!(
        push(&mut shard, 10, 1, "b", 1).log,
        Some(quota_log(1, 1, 1, 1))
    );
    let _ = push(&mut shard, 10, 2, "a", 1);
    let _ = push(&mut shard, 10, 3, "a", 1);
    // then the cap, in the same minute: its own clock has not fired, so it is a line too
    assert_eq!(push(&mut shard, 20, 4, "a", 1).log, Some(cap_log(4, 2, 3)));
    // inside the minute of each: nothing, for either reason
    assert_eq!(push(&mut shard, 30, 4, "a", 2).log, None);
    assert_eq!(
        push(&mut shard, 30, 1, "b", 2).log,
        None,
        "the cap is the reason now (it comes first), inside ITS minute"
    );
}

#[test]
fn the_first_line_is_due_at_any_time_and_a_minute_is_measured_with_saturation() {
    for now in [i64::MIN, -1, 0, 1, i64::MAX] {
        let mut shard = Shard::new(1, 1, now);
        let _ = push(&mut shard, now, 1, "a", 1);
        assert_eq!(
            push(&mut shard, now, 2, "a", 1).log,
            Some(cap_log(2, 1, 1)),
            "the first refusal logs at now = {now}"
        );
    }
    // the clock goes back: the elapsed time is negative, not a minute
    let mut shard = Shard::new(1, 1, 1_000_000);
    let _ = push(&mut shard, 1_000_000, 1, "a", 1);
    assert!(push(&mut shard, 1_000_000, 2, "a", 1).log.is_some());
    assert_eq!(push(&mut shard, 1_000_000 - 3_600_000, 2, "a", 2).log, None);
    assert_eq!(
        push(&mut shard, 1_000_000 + MINUTE - 1, 2, "a", 3).log,
        None
    );
    assert!(
        push(&mut shard, 1_000_000 + MINUTE, 2, "a", 4)
            .log
            .is_some()
    );
    // the ends of i64: a difference that overflows saturates, in both directions
    let mut shard = Shard::new(1, 1, i64::MIN);
    let _ = push(&mut shard, i64::MIN, 1, "a", 1);
    assert!(push(&mut shard, i64::MIN, 2, "a", 1).log.is_some());
    // (the push at i64::MAX sweeps the series of server 1, idle for the ends of i64, so server 2's series fits)
    assert_eq!(push(&mut shard, i64::MAX, 2, "a", 2).log, None);
    assert_eq!(
        push(&mut shard, i64::MAX, 3, "a", 1).log,
        Some(cap_log(3, 2, 1))
    );
    // and back: i64::MIN - i64::MAX saturates to i64::MIN, not a minute
    assert_eq!(push(&mut shard, i64::MIN, 3, "a", 2).log, None);
}

#[test]
fn the_admission_sweeps_at_most_once_per_second_and_only_what_is_over_the_retention() {
    // two series written at 0; the last sweep at x; a new series at y
    let run = |sweep_at: i64, new_at: i64| -> Pushed {
        let mut shard = Shard::new(2, 2, 0);
        let _ = push(&mut shard, 0, 1, "a", 1);
        let _ = push(&mut shard, 0, 1, "b", 1);
        assert_eq!(shard.sweep(sweep_at), 0, "nothing expires at {sweep_at}");
        push(&mut shard, new_at, 2, "a", 1)
    };
    // idle 600_001 (expired); the last sweep 1_000 ms ago: the admission sweeps, frees both, admits
    assert_eq!(
        run(599_001, 600_001),
        Pushed {
            average: None,
            log: None
        }
    );
    // the last sweep 999 ms ago: no sweep, refused
    assert_eq!(run(599_002, 600_001).log, Some(cap_log(2, 1, 2)));
    // idle exactly the retention is alive: the sweep runs (1_000 ms) and frees nothing
    assert_eq!(run(599_000, 600_000).log, Some(cap_log(2, 1, 2)));
}

#[test]
fn a_sweep_in_the_admission_counts_as_the_last_sweep_even_when_it_freed_nothing() {
    let mut shard = Shard::new(2, 2, 0);
    let _ = push(&mut shard, 0, 1, "a", 1);
    let _ = push(&mut shard, 0, 1, "b", 1);
    assert_eq!(shard.sweep(599_000), 0);
    // 600_000: idle exactly the retention, the sweep (1_000 ms) frees nothing, refused; it was the last sweep
    assert!(push(&mut shard, 600_000, 2, "a", 1).log.is_some());
    assert_eq!(shard.last_sweep_ms, 600_000);
    // 600_999: 999 ms since that sweep, the series are expired by now but it does not run: counted, not logged
    assert_eq!(push(&mut shard, 600_999, 2, "a", 2).average, None);
    assert_eq!(shard.series_count(), 2);
    assert_eq!(shard.refused_total(), 2);
    // 601_000: due, frees both, admits
    let _ = push(&mut shard, 601_000, 2, "a", 3);
    assert_eq!(shard.series_count(), 1);
    assert_eq!(shard.refused_total(), 2);
    assert_eq!(shard.inconsistency(), None);
}

#[test]
fn a_push_sweeps_its_shard_only_when_30_seconds_have_passed_since_the_last_sweep() {
    let mut shard = Shard::new(100, 100, 0);
    let _ = push(&mut shard, 0, 1, "a", 1);
    let _ = push(&mut shard, 0, 2, "a", 1);
    let _ = push(&mut shard, RETENTION_MS, 2, "a", 2);
    assert_eq!(
        shard.series_count(),
        2,
        "idle exactly the retention is alive at a sweep"
    );
    let _ = push(&mut shard, RETENTION_MS + SWEEP_INTERVAL_MS - 1, 3, "a", 1);
    assert_eq!(
        shard.series_count(),
        3,
        "29_999 ms after the last sweep: not due"
    );
    let _ = push(&mut shard, RETENTION_MS + SWEEP_INTERVAL_MS, 3, "a", 2);
    assert_eq!(
        shard.series_count(),
        2,
        "30_000 ms: due, the expired series is gone"
    );
    assert_eq!(shard.series_of_server(Uuid::from_u128(1)), 0);
    assert_eq!(shard.inconsistency(), None);
}

#[test]
fn an_established_series_is_never_refused_and_a_changed_window_size_restarts_it() {
    let mut shard = Shard::new(1, 1, 0);
    for seq in 1..=4 {
        let p = push(&mut shard, 0, 1, "a", seq);
        assert_eq!(p.log, None);
    }
    assert_eq!(shard.samples_of(&key(1, "a")), vec![1.0; 4]);
    // another window size: the ring starts over, with no new admission (the shard is at its cap)
    let p = shard.push(1, &key(1, "a"), &sample(5), 2);
    assert_eq!(
        p,
        Pushed {
            average: None,
            log: None
        }
    );
    assert_eq!(shard.samples_of(&key(1, "a")), vec![1.0]);
    assert_eq!(shard.refused_total(), 0);
    assert_eq!(shard.sample_count(), 1);
    assert_eq!(shard.samples_of(&key(2, "a")), Vec::<f64>::new());
}

#[test]
fn two_shards_are_two_clusters_with_their_own_counters_and_clocks() {
    let (mut sa, mut sb) = (Shard::new(1, 1, 0), Shard::new(1, 1, 0));
    let _ = push(&mut sa, 0, 1, "a", 1);
    let _ = push(&mut sb, 0, 1, "a", 1);
    assert_eq!(push(&mut sa, 5, 2, "a", 1).log, Some(cap_log(2, 1, 1)));
    assert_eq!(push(&mut sa, 5, 3, "a", 1).log, None);
    assert_eq!(push(&mut sb, 5, 4, "a", 1).log, Some(cap_log(4, 1, 1)));
    assert_eq!((sa.refused_total(), sb.refused_total()), (2, 1));
}

#[test]
fn the_sweep_gives_the_quota_back_and_reports_how_many_went() {
    let mut shard = Shard::new(100, 3, 0);
    for dim in ["a", "b", "c"] {
        let _ = push(&mut shard, 0, 1, dim, 1);
    }
    let _ = push(&mut shard, 0, 2, "a", 1);
    assert_eq!(shard.sweep(RETENTION_MS), 0);
    assert_eq!(shard.sweep(RETENTION_MS + 1), 4);
    assert_eq!(shard.series_count(), 0);
    assert_eq!(shard.series_of_server(Uuid::from_u128(1)), 0);
    assert!(
        shard.per_server.is_empty(),
        "no counter of a server that holds nothing"
    );
    assert_eq!(shard.last_sweep_ms, RETENTION_MS + 1);
    assert_eq!(shard.inconsistency(), None);
}

#[test]
fn the_observers_report_what_the_shard_holds() {
    let mut shard = Shard::new(100, 100, 0);
    for seq in 1..=3 {
        let _ = push(&mut shard, 0, 1, "a", seq);
    }
    let _ = push(&mut shard, 0, 1, "b", 1);
    let _ = push(&mut shard, 0, 2, "a", 1);
    assert_eq!(shard.series_count(), 3);
    assert_eq!(shard.sample_count(), 5);
    assert_eq!(shard.series_of_server(Uuid::from_u128(1)), 2);
    assert_eq!(shard.series_of_server(Uuid::from_u128(2)), 1);
    assert_eq!(shard.series_of_server(Uuid::from_u128(3)), 0);
    assert_eq!(shard.samples_of(&key(1, "a")).len(), 3);
}

#[test]
fn the_consistency_check_names_each_way_a_shard_can_disagree_with_itself() {
    let healthy = || {
        let mut shard = Shard::new(4, 2, 0);
        let _ = push(&mut shard, 0, 1, "a", 1);
        let _ = push(&mut shard, 0, 1, "b", 1);
        let _ = push(&mut shard, 0, 2, "a", 1);
        assert_eq!(shard.inconsistency(), None);
        shard
    };
    let s1 = Uuid::from_u128(1);
    let mut shard = healthy();
    shard.series_count += 1;
    assert_eq!(shard.inconsistency().as_deref(), Some("series_count"));
    let mut shard = healthy();
    *shard.per_server.get_mut(&s1).unwrap() = 1;
    assert_eq!(
        shard.inconsistency(),
        Some(format!("the quota counter of server {s1}"))
    );
    let mut shard = healthy();
    shard.per_server.insert(Uuid::from_u128(9), 1);
    assert_eq!(
        shard.inconsistency().as_deref(),
        Some("a quota counter for a server that holds nothing")
    );
    let mut shard = healthy();
    shard.series.get_mut(&s1).unwrap().clear();
    assert_eq!(
        shard.inconsistency(),
        Some(format!("an empty server entry {s1}"))
    );
    let mut shard = healthy();
    shard.max_per_server = 1;
    assert_eq!(
        shard.inconsistency(),
        Some(format!("server {s1} holds 2, over its quota"))
    );
    let mut shard = healthy();
    shard.max_series = 2;
    shard.max_per_server = 2;
    assert_eq!(shard.inconsistency().as_deref(), Some("over the cap"));
}

#[test]
fn the_ends_of_u64_and_of_f64_go_through_the_shard_without_a_panic() {
    // a sequence at the end of u64: the successor of MAX - 1 is MAX (the window goes on), MAX has no successor (the window
    // restarts at the next sample, and nothing overflows)
    let mut shard = Shard::new(10, 10, 0);
    let at = |shard: &mut Shard, seq: u64, value: f64| {
        let sample = Sample {
            value,
            session_id: "s",
            seq,
        };
        shard.push(0, &key(1, "a"), &sample, 10).average
    };
    assert_eq!(at(&mut shard, u64::MAX - 2, 3.0), None);
    assert_eq!(at(&mut shard, u64::MAX - 1, 6.0), None);
    assert_eq!(
        at(&mut shard, u64::MAX, 9.0),
        Some(6.0),
        "three samples of one run: the warm-up is over"
    );
    assert_eq!(
        at(&mut shard, u64::MAX, 100.0),
        None,
        "MAX has no successor: the window starts over"
    );
    assert_eq!(shard.samples_of(&key(1, "a")), vec![100.0]);
    // values at the ends of f64: an infinite sum reports an infinite average, and the next sample restarts the window
    let mut shard = Shard::new(10, 10, 0);
    for seq in 1..=3 {
        at(&mut shard, seq, f64::MAX);
    }
    assert_eq!(at(&mut shard, 4, f64::MAX), Some(f64::INFINITY));
    assert_eq!(at(&mut shard, 5, f64::NAN).map(f64::is_nan), Some(true));
    assert_eq!(
        at(&mut shard, 6, 1.0),
        None,
        "a non-finite value restarts the window at the next sample"
    );
    assert_eq!(shard.inconsistency(), None);
}

/// QA F4 of step B: the three answers of the shard carry `#[must_use]`, so a caller that drops one (and with it the line the
/// runner must log) is a warning, and the workspace builds with warnings denied. The attribute is read from the source: a
/// compile-fail test is not available here, and the attribute sits on the line(s) right above the item.
#[test]
fn the_answers_of_the_shard_are_must_use() {
    let source = include_str!("alerting_window.rs");
    let lines: Vec<&str> = source.lines().collect();
    for item in [
        "pub enum RefusalLog {",
        "pub enum Admit {",
        "pub struct Pushed {",
    ] {
        let at = lines
            .iter()
            .position(|line| *line == item)
            .unwrap_or_else(|| panic!("`{item}` is not in alerting_window.rs"));
        // the attributes of the item: the contiguous `#[...]` lines right above it
        let mut attributes = Vec::new();
        let mut above = at;
        while above > 0 && lines[above - 1].trim_start().starts_with("#[") {
            above -= 1;
            attributes.push(lines[above]);
        }
        assert!(
            attributes.iter().any(|a| a.starts_with("#[must_use")),
            "`{item}` lost its #[must_use]; its attributes: {attributes:?}"
        );
    }
}
