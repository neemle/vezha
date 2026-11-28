//! VEZHA-34 D3b-W (alert_window step B): the characterization of the shard of the window, written BEFORE the shard moved
//! into `vezha-domain` and green on the old code (the shard was then a private type of `alert_window.rs`, logging with `warn!`
//! inside `Shard::admit`). Everything here goes through `ClusterWindows` with an injected clock, so it stays valid when the
//! shard becomes a pure state machine in the crate and the runner turns its log decision into the same line.
//!
//! What is pinned: the two log lines of the refusals (the whole line: level, target, text, field names, order and values, the
//! counters AS THEY WERE at that moment), the two independent rate-limit clocks, the edges of every comparison of the admission
//! (the cap sweep interval, the retention, the log interval), the quota and the cap in their order of precedence, the clock going
//! backwards and the ends of `i64`, and the independence of two clusters.
//!
//! A child module of the window tests.

use super::*;
use std::sync::atomic::{AtomicI64, Ordering};

/// The text of the line of the cluster cap, as the evaluator has always logged it.
const CAP_TEXT: &str = "alert window: the series cap of the cluster is reached, new series are refused (the established ones are kept; a refused series is not windowed, so the rules on it evaluate nothing until idle series expire; server_id is the server whose series was refused first in this minute)";

/// The text of the line of the quota of a server.
const QUOTA_TEXT: &str = "alert window: a server holds its series quota, its new series are refused (its established ones are kept, other servers are not affected; one agent is sending more distinct label sets of the metrics some rule names than its quota)";

/// The target (module path) both lines are logged under.
const TARGET: &str = "vezha_backend::alert_window";

fn clock_at(start: i64) -> (Clock, Arc<AtomicI64>) {
    let t = Arc::new(AtomicI64::new(start));
    let reader = t.clone();
    (Arc::new(move || reader.load(Ordering::SeqCst)), t)
}

fn put(w: &ClusterWindows, cluster: Uuid, server: u128, dim: &str, seq: u64) -> Option<f64> {
    w.push(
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
        10,
    )
}

/// The lines logged at warn or above that name `cluster` (a UUID no other test uses), with the level padding trimmed.
fn lines_of(cluster: Uuid) -> Vec<String> {
    crate::enrolment_otp_tests::capture_warnings()
        .text()
        .lines()
        .filter(|l| l.contains(&cluster.to_string()))
        .map(|l| l.trim_start().to_owned())
        .collect()
}

fn cap_line(cluster: Uuid, server: u128, refused_total: u64, max_series: usize) -> String {
    format!(
        "WARN {TARGET}: {CAP_TEXT} cluster_id={cluster} server_id={} refused_total={refused_total} max_series={max_series}",
        Uuid::from_u128(server)
    )
}

fn quota_line(
    cluster: Uuid,
    server: u128,
    refused_total: u64,
    quota_refused_total: u64,
    max_per_server: usize,
) -> String {
    format!(
        "WARN {TARGET}: {QUOTA_TEXT} cluster_id={cluster} server_id={} refused_total={refused_total} quota_refused_total={quota_refused_total} max_series_per_server={max_per_server}",
        Uuid::from_u128(server)
    )
}

#[test]
fn d34b_the_cap_line_is_exactly_this_text_with_these_fields_in_this_order() {
    capture();
    let (clk, _) = clock_at(1_000_000);
    let w = ClusterWindows::with_clock_and_cap(clk, 2); // quota 1: one series per server
    let c = Uuid::new_v4();
    put(&w, c, 1, "a", 1);
    put(&w, c, 2, "a", 1);
    assert!(lines_of(c).is_empty(), "nothing is logged below the cap");
    assert_eq!(put(&w, c, 3, "a", 1), None);
    assert_eq!(lines_of(c), vec![cap_line(c, 3, 1, 2)]);
}

#[test]
fn d34b_the_quota_line_is_exactly_this_text_with_these_fields_in_this_order() {
    capture();
    let (clk, _) = clock_at(1_000_000);
    let w = ClusterWindows::with_clock_cap_and_quota(clk, 100, 2);
    let c = Uuid::new_v4();
    put(&w, c, 7, "a", 1);
    put(&w, c, 7, "b", 1);
    assert!(lines_of(c).is_empty(), "nothing is logged below the quota");
    assert_eq!(put(&w, c, 7, "c", 1), None);
    assert_eq!(lines_of(c), vec![quota_line(c, 7, 1, 1, 2)]);
}

#[test]
fn d34b_the_counters_in_a_line_are_the_values_at_the_moment_it_is_logged() {
    capture();
    let (clk, t) = clock_at(1_000_000);
    let w = ClusterWindows::with_clock_cap_and_quota(clk, 4, 2);
    let c = Uuid::new_v4();
    // server 1 fills its quota of 2; servers 2 and 3 take the other two series (the cap of 4)
    put(&w, c, 1, "a", 1);
    put(&w, c, 1, "b", 1);
    put(&w, c, 2, "a", 1);
    put(&w, c, 3, "a", 1);
    // three new series of server 1: the cluster is AT its cap, so the cap is the reason (it comes before the quota)
    for n in 0..3 {
        put(&w, c, 1, &format!("x{n}"), 1);
    }
    assert_eq!(
        lines_of(c),
        vec![cap_line(c, 1, 1, 4)],
        "three refusals in one instant: one line, with the counter of the FIRST"
    );
    // a minute later the counter in the line is the running total (3 refused before, this one is the 4th)
    t.fetch_add(60_000, Ordering::SeqCst);
    for dim in ["a", "b"] {
        put(&w, c, 1, dim, 2); // keep server 1's established series alive
    }
    put(&w, c, 2, "a", 2);
    put(&w, c, 3, "a", 2);
    put(&w, c, 3, "late", 1);
    assert_eq!(
        lines_of(c),
        vec![cap_line(c, 1, 1, 4), cap_line(c, 3, 4, 4)],
        "the second line names the server of ITS refusal and the running total"
    );
}

#[test]
fn d34b_the_cap_line_names_the_server_of_the_first_refusal_of_the_minute() {
    capture();
    let (clk, t) = clock_at(1_000_000);
    let w = ClusterWindows::with_clock_and_cap(clk, 2);
    let c = Uuid::new_v4();
    put(&w, c, 1, "a", 1);
    put(&w, c, 2, "a", 1);
    // servers 10, 11, 12 are refused in this order within the minute: the line is the first one's
    put(&w, c, 10, "a", 1);
    t.fetch_add(1, Ordering::SeqCst);
    put(&w, c, 11, "a", 1);
    t.fetch_add(58_000, Ordering::SeqCst);
    put(&w, c, 12, "a", 1);
    assert_eq!(lines_of(c), vec![cap_line(c, 10, 1, 2)]);
    assert_eq!(w.cluster_stats(c), (2, 3));
}

#[test]
fn d34b_a_cap_refusal_and_a_quota_refusal_in_one_minute_log_both_each_on_its_own_clock() {
    capture();
    // cap 5, quota 2. Three OLD series (server 2: a, b; server 3: a) written at t0 expire at t0 + 600_001.
    let t0 = 5_000_000;
    let (clk, t) = clock_at(t0);
    let w = ClusterWindows::with_clock_cap_and_quota(clk, 5, 2);
    let c = Uuid::new_v4();
    put(&w, c, 2, "a", 1);
    put(&w, c, 2, "b", 1);
    put(&w, c, 3, "a", 1);
    // server 1 takes the other two at t0 + 500_000: the cluster is at its cap
    t.store(t0 + 500_000, Ordering::SeqCst);
    put(&w, c, 1, "a", 1);
    put(&w, c, 1, "b", 1);
    assert_eq!(w.cluster_stats(c), (5, 0));
    // t0 + 590_000: a refusal at the cap, logged (the cap clock has never fired)
    t.store(t0 + 590_000, Ordering::SeqCst);
    put(&w, c, 4, "a", 1);
    assert_eq!(lines_of(c), vec![cap_line(c, 4, 1, 5)]);
    // t0 + 601_000: the old series are expired, the admission's sweep frees them, and now server 1 (at its quota of 2)
    // is refused by the QUOTA: 11 s after the cap line, a second line on its own clock
    t.store(t0 + 601_000, Ordering::SeqCst);
    put(&w, c, 1, "c", 1);
    assert_eq!(w.cluster_stats(c), (2, 2));
    assert_eq!(
        lines_of(c),
        vec![cap_line(c, 4, 1, 5), quota_line(c, 1, 2, 1, 2)],
        "both reasons log in the same minute"
    );
    // a second quota refusal 1 s later: counted, not logged (the quota clock fired at t0 + 601_000)
    t.store(t0 + 602_000, Ordering::SeqCst);
    put(&w, c, 1, "d", 1);
    assert_eq!(lines_of(c).len(), 2);
    assert_eq!(w.quota_refused(c), 2);
    // the cluster is full again; a refusal at the cap 12_500 ms after the cap line is inside ITS minute: not logged
    put(&w, c, 5, "a", 1);
    put(&w, c, 5, "b", 1);
    put(&w, c, 6, "a", 1);
    assert_eq!(w.cluster_stats(c), (5, 3));
    t.store(t0 + 602_500, Ordering::SeqCst);
    put(&w, c, 7, "a", 1);
    assert_eq!(
        lines_of(c).len(),
        2,
        "the quota line did not reset the cap clock, nor the other way round"
    );
    // exactly a minute after the cap line (t0 + 590_000): due, with the counters of that moment (refusals so far: 4)
    t.store(t0 + 650_000, Ordering::SeqCst);
    put(&w, c, 7, "a", 2);
    let lines = lines_of(c);
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert_eq!(lines[2], cap_line(c, 7, 5, 5));
}

#[test]
fn d34b_the_log_interval_is_exactly_one_minute_per_reason() {
    capture();
    let (clk, t) = clock_at(2_000_000);
    let w = ClusterWindows::with_clock_and_cap(clk, 1);
    let c = Uuid::new_v4();
    put(&w, c, 1, "a", 1);
    put(&w, c, 2, "a", 1); // logged: the first refusal ever (no previous line)
    assert_eq!(lines_of(c).len(), 1);
    // keep server 1 alive; 59_999 ms after the line: counted, not logged
    t.fetch_add(59_999, Ordering::SeqCst);
    put(&w, c, 1, "a", 2);
    put(&w, c, 2, "a", 2);
    assert_eq!(
        lines_of(c).len(),
        1,
        "59_999 ms after the line is inside the minute"
    );
    // exactly 60_000 ms after the line: logged (the comparison is >=)
    t.fetch_add(1, Ordering::SeqCst);
    put(&w, c, 2, "a", 3);
    let lines = lines_of(c);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[1], cap_line(c, 2, 3, 1));
    // and the interval restarts from that line: 59_999 ms later nothing, 60_000 ms later the next
    t.fetch_add(59_999, Ordering::SeqCst);
    put(&w, c, 1, "a", 3);
    put(&w, c, 2, "a", 4);
    assert_eq!(lines_of(c).len(), 2);
    t.fetch_add(1, Ordering::SeqCst);
    put(&w, c, 2, "a", 5);
    assert_eq!(lines_of(c).len(), 3);
    assert_eq!(lines_of(c)[2], cap_line(c, 2, 5, 1));
}

#[test]
fn d34b_the_quota_log_interval_is_exactly_one_minute_and_counts_every_quota_refusal() {
    capture();
    let (clk, t) = clock_at(2_000_000);
    let w = ClusterWindows::with_clock_cap_and_quota(clk, 100, 1);
    let c = Uuid::new_v4();
    put(&w, c, 1, "a", 1);
    put(&w, c, 1, "b", 1); // line 1: refused_total 1, quota_refused_total 1
    t.fetch_add(59_999, Ordering::SeqCst);
    put(&w, c, 1, "a", 2);
    put(&w, c, 1, "c", 1); // inside the minute: counted (2, 2), not logged
    t.fetch_add(1, Ordering::SeqCst);
    put(&w, c, 1, "a", 3);
    put(&w, c, 1, "d", 1); // exactly a minute after line 1: logged (3, 3)
    assert_eq!(
        lines_of(c),
        vec![quota_line(c, 1, 1, 1, 1), quota_line(c, 1, 3, 3, 1)]
    );
    assert_eq!(w.quota_refused(c), 3);
}

#[test]
fn d34b_the_cap_comes_before_the_quota_when_both_hold() {
    capture();
    let (clk, _) = clock_at(1_000_000);
    let w = ClusterWindows::with_clock_cap_and_quota(clk, 2, 2);
    let c = Uuid::new_v4();
    put(&w, c, 1, "a", 1);
    put(&w, c, 1, "b", 1); // server 1 is at its quota AND the cluster is at its cap
    assert_eq!(put(&w, c, 1, "c", 1), None);
    assert_eq!(
        w.quota_refused(c),
        0,
        "the cap is the reason: no quota refusal"
    );
    assert_eq!(w.cluster_stats(c), (2, 1));
    assert_eq!(lines_of(c), vec![cap_line(c, 1, 1, 2)]);
}

#[test]
fn d34b_an_established_series_is_never_refused_and_a_refusal_changes_nothing_else() {
    capture();
    let (clk, _) = clock_at(1_000_000);
    let w = ClusterWindows::with_clock_cap_and_quota(clk, 2, 1);
    let c = Uuid::new_v4();
    for seq in 1..=3 {
        put(&w, c, 1, "a", seq);
    }
    put(&w, c, 2, "a", 1);
    // refused: server 3 (the cluster cap) and server 1's second label set (cap first)
    assert_eq!(put(&w, c, 3, "a", 1), None);
    assert_eq!(put(&w, c, 1, "b", 1), None);
    // the established series go on, their windows untouched
    assert_eq!(put(&w, c, 1, "a", 4), Some(1.0));
    assert_eq!(
        w.samples_of(
            c,
            &SeriesRef {
                server_id: Uuid::from_u128(1),
                metric_key: "m",
                dim_hash: "a"
            }
        )
        .len(),
        4
    );
    assert_eq!(w.cluster_stats(c), (2, 2));
    assert_eq!(w.series_of_server(c, Uuid::from_u128(3)), 0);
    w.assert_consistent();
}

#[test]
fn d34b_the_quota_refuses_one_server_and_admits_the_others() {
    capture();
    let (clk, _) = clock_at(1_000_000);
    let w = ClusterWindows::with_clock_cap_and_quota(clk, 100, 3);
    let c = Uuid::new_v4();
    for dim in ["a", "b", "c"] {
        assert_eq!(put(&w, c, 1, dim, 1), None); // a new series warms up: no average yet, but admitted
    }
    assert_eq!(w.series_of_server(c, Uuid::from_u128(1)), 3);
    put(&w, c, 1, "d", 1);
    assert_eq!(
        w.series_of_server(c, Uuid::from_u128(1)),
        3,
        "the fourth is refused"
    );
    put(&w, c, 2, "a", 1);
    assert_eq!(
        w.series_of_server(c, Uuid::from_u128(2)),
        1,
        "another server is not affected"
    );
    assert_eq!(w.quota_refused(c), 1);
    assert_eq!(w.cluster_stats(c), (4, 1));
    w.assert_consistent();
}

/// A shard at its cap with series that went idle: when is the admission's own sweep (`CAP_SWEEP_INTERVAL_MS`) run and what
/// does it free. The clock model: the shard is born at the first push (its `last_sweep_ms`), `windows.sweep()` is a sweep of
/// every shard at the clock's now, and a push sweeps by itself only after 30 s.
fn idle_cap_shard(cap: usize) -> (ClusterWindows, Uuid, Arc<AtomicI64>) {
    capture();
    let (clk, t) = clock_at(0);
    let w = ClusterWindows::with_clock_and_cap(clk, cap);
    let c = Uuid::new_v4();
    // quota is cap / 4 at least 1; spread the series over servers so the cap is the only bound
    for server in 0..cap as u128 {
        put(&w, c, 100 + server, "a", 1);
    }
    assert_eq!(w.cluster_stats(c), (cap, 0));
    (w, c, t)
}

#[test]
fn d34b_the_admission_sweeps_at_most_once_per_second_and_only_what_is_over_the_retention() {
    // the series were written at t = 0. A sweep at 599_001 leaves them (idle 599_001 <= 600_000) and sets last_sweep.
    // sweep at 599_001 (diff since the shard's birth is large: this is the sweep that starts the clock)
    let (w, c, t) = idle_cap_shard(2);
    t.store(599_001, Ordering::SeqCst);
    assert_eq!(w.sweep(), 0, "idle 599_001 ms is alive");
    // 600_001: the series are 600_001 ms idle, expired; the last sweep was 1_000 ms ago: the admission sweeps and admits
    t.store(600_001, Ordering::SeqCst);
    assert!(put(&w, c, 7, "n", 1).is_none(), "a new series warms up");
    assert_eq!(
        w.cluster_stats(c),
        (1, 0),
        "swept 2 expired series, admitted 1, refused none"
    );

    // the same with the last sweep 999 ms ago: no sweep, the series are refused
    let (w, c, t) = idle_cap_shard(2);
    t.store(599_002, Ordering::SeqCst);
    assert_eq!(w.sweep(), 0);
    t.store(600_001, Ordering::SeqCst);
    put(&w, c, 7, "n", 1);
    assert_eq!(
        w.cluster_stats(c),
        (2, 1),
        "999 ms since the last sweep: not due, refused"
    );
}

#[test]
fn d34b_the_retention_edge_is_strict_in_the_admission_sweep() {
    // idle exactly 600_000 ms is alive: the admission's sweep (last sweep 1_000 ms ago) frees nothing, refuses, and records
    // that it has swept
    let (w, c, t) = idle_cap_shard(2);
    t.store(599_000, Ordering::SeqCst);
    assert_eq!(w.sweep(), 0);
    t.store(600_000, Ordering::SeqCst);
    put(&w, c, 7, "n", 1);
    assert_eq!(
        w.cluster_stats(c),
        (2, 1),
        "idle exactly the retention is alive"
    );
    // that sweep set last_sweep to 600_000: 999 ms later (601_... 600_999) another push does not sweep, although the
    // series are expired by now
    t.store(600_999, Ordering::SeqCst);
    put(&w, c, 7, "n", 2);
    assert_eq!(
        w.cluster_stats(c),
        (2, 2),
        "the sweep of the previous refusal counts"
    );
    // and 1_000 ms after it the next one does
    t.store(601_000, Ordering::SeqCst);
    put(&w, c, 7, "n", 3);
    assert_eq!(w.cluster_stats(c), (1, 2), "swept and admitted");
}

#[test]
fn d34b_a_push_sweeps_its_shard_only_when_30_seconds_have_passed_since_the_last_sweep() {
    capture();
    let (clk, t) = clock_at(0);
    let w = ClusterWindows::with_clock_and_cap(clk, 100);
    let c = Uuid::new_v4();
    put(&w, c, 1, "a", 1); // the shard is born at 0 (its last sweep)
    put(&w, c, 2, "a", 1);
    // at 600_000 a push sweeps (600_000 >= 30_000): server 1's series is idle exactly the retention, so it is alive
    t.store(600_000, Ordering::SeqCst);
    put(&w, c, 2, "a", 2);
    assert_eq!(
        w.stats().series,
        2,
        "idle exactly the retention is alive at a sweep"
    );
    // from 600_001 it is expired, but no push sweeps before 630_000 (the last sweep was at 600_000)
    t.store(629_999, Ordering::SeqCst);
    put(&w, c, 3, "a", 1);
    assert_eq!(
        w.stats().series,
        3,
        "29_999 ms after the last sweep: not due, the expired series is still held"
    );
    t.store(630_000, Ordering::SeqCst);
    put(&w, c, 3, "a", 2);
    assert_eq!(
        w.stats().series,
        2,
        "exactly 30_000 ms after the last sweep: due, the expired series is gone"
    );
    w.assert_consistent();
}

#[test]
fn d34b_a_clock_that_goes_backwards_never_expires_sweeps_or_logs_again() {
    capture();
    let (clk, t) = clock_at(10_000_000);
    let w = ClusterWindows::with_clock_and_cap(clk, 1);
    let c = Uuid::new_v4();
    put(&w, c, 1, "a", 1);
    put(&w, c, 2, "a", 1); // logged at 10_000_000
    assert_eq!(lines_of(c).len(), 1);
    // the clock jumps back by an hour: the elapsed time is negative, so no line (not due), no sweep and no expiry
    t.store(10_000_000 - 3_600_000, Ordering::SeqCst);
    assert_eq!(w.sweep(), 0);
    put(&w, c, 2, "a", 2);
    assert_eq!(
        lines_of(c).len(),
        1,
        "a negative elapsed time is not a due line"
    );
    assert_eq!(w.cluster_stats(c), (1, 2));
    // it comes back: the old line time still stands
    t.store(10_000_000 + 59_999, Ordering::SeqCst);
    put(&w, c, 1, "a", 2);
    put(&w, c, 2, "a", 3);
    assert_eq!(lines_of(c).len(), 1);
    t.store(10_000_000 + 60_000, Ordering::SeqCst);
    put(&w, c, 2, "a", 4);
    assert_eq!(lines_of(c).len(), 2);
}

#[test]
fn d34b_the_ends_of_i64_do_not_panic_and_decide_by_saturation() {
    capture();
    // the clock at the largest value: nothing overflows (`saturating_sub`), a first refusal is logged, the next one within
    // the same instant is not
    let (clk, t) = clock_at(i64::MAX);
    let w = ClusterWindows::with_clock_and_cap(clk, 1);
    let c = Uuid::new_v4();
    put(&w, c, 1, "a", 1);
    put(&w, c, 2, "a", 1);
    put(&w, c, 2, "a", 2);
    assert_eq!(lines_of(c), vec![cap_line(c, 2, 1, 1)]);
    // and at the smallest value, from the largest one: a negative elapsed time of -(2^64 - 1) saturates to i64::MIN
    t.store(i64::MIN, Ordering::SeqCst);
    put(&w, c, 2, "a", 3);
    assert_eq!(lines_of(c).len(), 1);
    assert_eq!(w.cluster_stats(c), (1, 3));
    // a shard born at the smallest value and logging at the largest: the elapsed time saturates to i64::MAX >= 60_000
    let (clk, t) = clock_at(i64::MIN);
    let w = ClusterWindows::with_clock_and_cap(clk, 1);
    let c = Uuid::new_v4();
    put(&w, c, 1, "a", 1);
    put(&w, c, 2, "a", 1); // logged at i64::MIN
    t.store(i64::MAX, Ordering::SeqCst);
    put(&w, c, 3, "a", 1); // the sweep of this refusal frees server 1's series (idle i64::MAX): admitted, not refused
    assert_eq!(w.cluster_stats(c), (1, 1));
    put(&w, c, 4, "a", 1); // the cluster is at its cap again: refused; the line is due (i64::MAX >= 60_000)
    let lines = lines_of(c);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[1], cap_line(c, 4, 2, 1));
}

#[test]
fn d34b_two_clusters_have_their_own_caps_counters_and_log_clocks() {
    capture();
    let (clk, _) = clock_at(1_000_000);
    let w = ClusterWindows::with_clock_and_cap(clk, 1);
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    put(&w, a, 1, "a", 1);
    put(&w, b, 1, "a", 1);
    // both are refused in the same instant: each logs its own line, with its own counter
    put(&w, a, 2, "a", 1);
    put(&w, a, 3, "a", 1);
    put(&w, b, 4, "a", 1);
    assert_eq!(lines_of(a), vec![cap_line(a, 2, 1, 1)]);
    assert_eq!(lines_of(b), vec![cap_line(b, 4, 1, 1)]);
    assert_eq!(w.cluster_stats(a), (1, 2));
    assert_eq!(w.cluster_stats(b), (1, 1));
    // a quota refusal of one cluster does not touch the other's counters
    assert_eq!(w.quota_refused(a), 0);
    assert_eq!(w.stats().refused, 3);
}

#[test]
fn d34b_a_changed_window_size_restarts_the_series_without_a_new_admission() {
    capture();
    let (clk, _) = clock_at(1_000_000);
    let w = ClusterWindows::with_clock_and_cap(clk, 1);
    let c = Uuid::new_v4();
    let key = SeriesRef {
        server_id: Uuid::from_u128(1),
        metric_key: "m",
        dim_hash: "a",
    };
    let sample = |seq| Sample {
        value: 2.0,
        session_id: "s",
        seq,
    };
    for seq in 1..=4 {
        w.push(c, &key, &sample(seq), 10);
    }
    assert_eq!(w.samples_of(c, &key).len(), 4);
    // the window size changed: the ring starts over (at the cap, an established series is not re-admitted)
    assert_eq!(
        w.push(c, &key, &sample(5), 2),
        None,
        "a fresh ring of 2 is warming up"
    );
    assert_eq!(w.samples_of(c, &key).len(), 1);
    assert_eq!(w.cluster_stats(c), (1, 0));
}

/// The line of the watch for a second evaluator (the third log of the module, not the shard's): level `ERROR`, the target of
/// the module, the text, and the one field `others`.
const ANOTHER_EVALUATOR_TEXT: &str = "alert_eval: another alert-evaluator is running; the sliding windows are per process, so this is only correct while every evaluator receives every sample (no NATS queue group); with a queue group alerts would silently stop firing. Run ONE alert-evaluator";

/// Every line of the process-wide capture that carries the text of the watch is exactly the one line pinned here (the test
/// of `tests.rs` that starts two watches on one NATS calls this once the line is there; a second test that started two
/// watches would break that one's check that a lone evaluator logs nothing).
pub(super) fn assert_the_second_evaluator_line_is_exactly_this(text: &str) {
    let expected = format!("ERROR {TARGET}: {ANOTHER_EVALUATOR_TEXT} others=1");
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("another alert-evaluator is running"))
        .collect();
    assert!(!lines.is_empty());
    for line in lines {
        assert_eq!(line.trim_start(), expected);
    }
}

/// Installs the process-wide capture before the first push of a test (a call site's cached interest is decided against the
/// subscribers that exist at that moment).
fn capture() {
    crate::enrolment_otp_tests::capture_warnings();
}
