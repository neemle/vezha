//! VEZHA-208 E-INC-2, QA attack tests of `alerting_offline` and of the closing words (rulebook 701.4). Pure: every
//! second is an argument, no test waits. The tests named `qa_pin_` pin what the code does TODAY where the QA review
//! judges that behaviour a finding or a note (`## VEZHA-208 E-INC-2 QA and TL review` in rust-backend/TESTING.md): a
//! fix
//! has to change them on purpose.
use super::alerting_incident::{MetricClose, RuleNow, is_agent_offline, metric_close_reason};
use super::alerting_offline::*;
use std::collections::HashMap;
use uuid::Uuid;

const START: i64 = 1_000_000;
/// The pass interval of the evaluator (`OFFLINE_PASS_INTERVAL`, a private constant of the backend).
const PASS: i64 = 15;

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn stale(cluster: Uuid, base: u128, count: u128) -> Vec<StaleServer> {
    (0..count)
        .map(|n| StaleServer {
            server: id(base + n),
            cluster,
        })
        .collect()
}

fn totals(pairs: &[(Uuid, usize)]) -> HashMap<Uuid, usize> {
    pairs.iter().copied().collect()
}

/// The stale servers of ONE cluster among `servers` ids (`base ..`) whose last beat is `seen`, at `now`, the way the
/// evaluator builds them (`is_agent_offline` is the one definition).
fn stale_at(
    cluster: Uuid,
    base: u128,
    count: u128,
    seen: i64,
    now: i64,
    threshold: i32,
) -> Vec<StaleServer> {
    if is_agent_offline(Some(seen), now, threshold, false) {
        stale(cluster, base, count)
    } else {
        Vec::new()
    }
}

/// The detection delay of a killed agent, measured on the real rules: the agent's last beat is `seen`; the passes run
/// every 15 s from `phase`; the evaluator started long before. Returns the offsets (from `seen`) of the pass that
/// opens.
fn open_offset(threshold: i32, phase: i64, count: u128, total: usize) -> i64 {
    let cluster = id(1);
    let seen = START + 1_000;
    let mut watch = OfflineWatch::new(START);
    let t = totals(&[(cluster, total)]);
    let mut now = seen + phase;
    loop {
        let s = stale_at(cluster, 100, count, seen, now, threshold);
        let plan = if s.is_empty() {
            watch.nothing_stale();
            OfflinePlan::default()
        } else {
            // some other agent of the installation beats all the time
            watch.plan(now, Some(now - 1), &t, &s)
        };
        if !plan.open.is_empty() {
            return now - seen;
        }
        now += PASS;
        assert!(now < seen + 10_000, "never opened");
    }
}

#[test]
fn qa_one_killed_agent_opens_after_the_threshold_plus_between_thirty_and_forty_five_seconds() {
    // measured, not assumed: for every phase of the 15 s pass cycle and the thresholds of the stack
    for threshold in [60, 120, 300, 900] {
        let t = i64::from(threshold.max(60));
        let offsets: Vec<i64> = (0..PASS)
            .map(|p| open_offset(threshold, p, 1, 40))
            .collect();
        let (min, max) = (
            *offsets.iter().min().unwrap(),
            *offsets.iter().max().unwrap(),
        );
        println!(
            "QA detection delay after the LAST BEAT, threshold {threshold} s: {min} .. {max} s (threshold + {} .. {})",
            min - t,
            max - t
        );
        assert!(min >= t + 30, "{min}");
        assert!(max <= t + 30 + PASS, "{max}");
    }
}

#[test]
fn qa_a_cluster_of_three_whose_three_agents_die_opens_three_incidents_without_a_hold() {
    // the 25 % rule is moot under 20 servers: the floor of 5 decides, so a small cluster is never held
    for (servers, expect_hold) in [(3u128, false), (5, false), (6, true)] {
        let o = open_offset_hold(servers as usize, servers);
        assert_eq!(o.0, expect_hold, "{servers} servers");
    }
}

/// (held at some pass, first open offset) for a cluster of `total` whose `count` servers all go silent.
fn open_offset_hold(total: usize, count: u128) -> (bool, i64) {
    let cluster = id(1);
    let seen = START + 1_000;
    let mut watch = OfflineWatch::new(START);
    let t = totals(&[(cluster, total)]);
    let mut held = false;
    let mut now = seen + 60;
    loop {
        let s = stale(cluster, 100, count);
        let plan = watch.plan(now, Some(now - 1), &t, &s);
        held |= !plan.newly_held.is_empty();
        if !plan.open.is_empty() {
            return (held, now - seen);
        }
        now += PASS;
        assert!(now < seen + 10_000);
    }
}

#[test]
fn qa_a_whole_cluster_of_six_is_reported_after_the_thirty_seconds_and_the_grace() {
    let (held, offset) = open_offset_hold(6, 6);
    assert!(held);
    // threshold 60 + the first sighting + 30 + the grace of 120: reported two minutes and a half after the threshold
    assert!(
        (60 + 30 + 120..=60 + 30 + 120 + PASS).contains(&offset),
        "{offset}"
    );
}

#[test]
fn qa_pin_the_mass_flip_limit_is_per_cluster_so_eight_small_clusters_flip_together() {
    // FINDING (low/medium): the guard is per cluster. A storm that touches many small clusters (a database blip longer
    // than 30 s, a shed presence refresh of the whole installation) is under every cluster's floor of 5 and opens one
    // incident per server: 8 clusters x 5 servers = 40 incidents (80 notices) at the second sighting, the very storm
    // F-3
    // was written to prevent. A global bound (a share of the installation) would hold them.
    let mut watch = OfflineWatch::new(START);
    let mut t = HashMap::new();
    let mut s = Vec::new();
    for c in 0..8u128 {
        t.insert(id(1000 + c), 5usize);
        s.extend(stale(id(1000 + c), 10_000 * (c + 1), 5));
    }
    let now = START + 500;
    assert!(watch.plan(now, Some(now), &t, &s).open.is_empty());
    let plan = watch.plan(now + 30, Some(now + 30), &t, &s);
    assert_eq!(
        plan.open.len(),
        40,
        "pinned: every small cluster is under its own floor"
    );
    assert!(plan.newly_held.is_empty());
}

#[test]
fn qa_a_restart_during_a_hold_forgets_it_and_the_whole_wait_starts_again() {
    let cluster = id(1);
    let t = totals(&[(cluster, 40)]);
    let s = stale(cluster, 100, 40);
    // the first evaluator holds the storm for 90 s
    let mut first = OfflineWatch::new(START);
    first.plan(START + 100, Some(START + 100), &t, &s);
    let held = first.plan(START + 130, Some(START + 130), &t, &s);
    assert_eq!(held.newly_held.len(), 1);
    assert!(
        first
            .plan(START + 220, Some(START + 220), &t, &s)
            .open
            .is_empty()
    );
    // it restarts at +220: the new one needs presence, 30 s of sightings and then the whole grace of 120 s
    let mut second = OfflineWatch::new(START + 220);
    assert!(
        second
            .plan(START + 230, Some(START + 225), &t, &s)
            .open
            .is_empty()
    );
    let mut opened_at = None;
    let mut now = START + 245;
    while opened_at.is_none() && now < START + 1_000 {
        if !second.plan(now, Some(now), &t, &s).open.is_empty() {
            opened_at = Some(now - (START + 220));
        }
        now += PASS;
    }
    let after_restart = opened_at.expect("opens");
    println!(
        "QA: a real outage of 40 of 40 servers, reported {after_restart} s after an evaluator restart"
    );
    assert!(
        after_restart >= 30 + MASS_FLIP_GRACE_SECS,
        "{after_restart}"
    );
}

#[test]
fn qa_a_flapping_agent_never_opens_and_a_two_beat_flap_does_not_either() {
    // seen stale at one pass, fresh at the next, forever: never a second sighting 30 s after the first
    let cluster = id(1);
    let t = totals(&[(cluster, 40)]);
    let one = stale(cluster, 100, 1);
    let mut watch = OfflineWatch::new(START);
    for step in 0..200 {
        let now = START + 100 + step * PASS;
        let s = if step % 2 == 0 { &one[..] } else { &[] };
        let plan = watch.plan(now, Some(now), &t, s);
        assert!(plan.open.is_empty(), "step {step}");
    }
    // stale for 2 passes, fresh for 1, forever: the first sighting is forgotten at every fresh pass, never 30 s old
    let mut watch = OfflineWatch::new(START);
    let mut opened = false;
    for step in 0..60 {
        let now = START + 100 + step * PASS;
        let s = if step % 3 == 2 { &[] } else { &one[..] };
        opened |= !watch.plan(now, Some(now), &t, s).open.is_empty();
    }
    assert!(
        !opened,
        "a server fresh at every third pass is forgotten at each of them"
    );
    // the boundary of the rule: stale at three consecutive passes (0, 15 and 30 s) it OPENS, even when it is fresh
    // again right after: the agent was silent for the threshold and 30 s more
    let mut watch = OfflineWatch::new(START);
    let mut opened_at = None;
    for step in 0..8 {
        let now = START + 100 + step * PASS;
        let s = if step % 4 == 3 { &[] } else { &one[..] };
        if opened_at.is_none() && !watch.plan(now, Some(now), &t, s).open.is_empty() {
            opened_at = Some(step);
        }
    }
    assert_eq!(
        opened_at,
        Some(2),
        "the third consecutive pass is the first 30 s after the first sighting"
    );
}

#[test]
fn qa_pin_the_warm_up_gate_compares_a_database_stamp_with_the_process_clock() {
    // NOTE (clock skew): the gate is `newest last_seen_at (database clock) >= evaluator start (process clock)`.
    // A process clock AHEAD of the database keeps the gate closed longer (safe); a process clock BEHIND the database by
    // more than the downtime lets a beat from BEFORE the start open it at once. The claim in the dev's record
    // "never open it early" holds only for the first direction.
    let cluster = id(1);
    let t = totals(&[(cluster, 3)]);
    let s = stale(cluster, 100, 3);
    let mut behind = OfflineWatch::new(START);
    // the newest beat is 200 s BEFORE the start by the true time, but the database clock is 300 s ahead of the process
    let newest_by_database_clock = START - 200 + 300;
    assert!(
        !behind
            .plan(START + 5, Some(newest_by_database_clock), &t, &s)
            .warming_up,
        "pinned: a stale beat of the previous run passes the gate when the database is ahead of the process"
    );
    let mut ahead = OfflineWatch::new(START);
    // a beat that happened after the start by the true time but the process clock is 300 s ahead of the database
    assert!(
        ahead
            .plan(START + 5, Some(START + 10 - 300), &t, &s)
            .warming_up
    );
}

fn rule(warn_on: bool, warn: i32, crit_on: bool, crit: i32) -> RuleNow {
    RuleNow {
        warn_enabled: warn_on,
        warn_threshold: warn,
        crit_enabled: crit_on,
        crit_threshold: crit,
    }
}

#[test]
fn qa_a_rule_edited_twice_is_named_when_the_thresholds_differ_from_both_of_todays() {
    // the opening threshold 80; edited to 70, then to 90: it is none of today's (90 / 100)
    assert_eq!(
        metric_close_reason("Warning", Some(80), Some(&rule(true, 90, true, 100))),
        MetricClose::ThresholdEdited { was: 80 }
    );
    // edited and edited back: the rule is as it was
    assert_eq!(
        metric_close_reason("Warning", Some(80), Some(&rule(true, 80, true, 95))),
        MetricClose::Returned
    );
}

#[test]
fn qa_pin_an_edited_threshold_that_lands_on_the_other_levels_value_reads_as_returned() {
    // NOTE (low, wording only): the incident opened Critical at 90 (warn 80 / crit 90). The rule is then edited twice:
    // the Warning threshold is moved to 90 and the Critical one raised to 99. `was` (90) equals today's WARNING
    // threshold, so the words say "returned to normal range" although the Critical threshold of this incident was
    // edited from 90 to 99 and the metric may sit at 95.
    assert_eq!(
        metric_close_reason("Critical", Some(90), Some(&rule(true, 90, true, 99))),
        MetricClose::Returned,
        "pinned: the comparison against BOTH of today's thresholds cannot tell the two levels apart"
    );
    // the same for an incident that opened as a Warning at 80, was raised, and whose Critical threshold was then edited
    // while the Warning one kept its value (the metadata keeps the OPENING threshold, 80)
    assert_eq!(
        metric_close_reason("Critical", Some(80), Some(&rule(true, 80, true, 99))),
        MetricClose::Returned,
        "pinned: an incident raised after it opened never names an edit of the Critical threshold"
    );
}

#[test]
fn qa_a_failed_or_an_empty_scan_in_the_middle_of_a_hold_starts_the_whole_wait_again() {
    // after a database blip in the middle of a hold the same servers, still silent, must not open as soon as their
    // sightings are 30 s old again on the grace of the OLD hold: the hold is forgotten with the sightings. (Plants
    // PL2 /
    // PL3 of the review, a failed or empty scan that keeps the holds, survive this test and are EQUIVALENT: the next
    // `plan` finds no ready server, because the sightings are gone, and `held.retain` drops the hold.)
    for failed in [true, false] {
        let cluster = id(1);
        let t = totals(&[(cluster, 40)]);
        let s = stale(cluster, 100, 40);
        let mut watch = OfflineWatch::new(START);
        assert!(
            watch
                .plan(START + 100, Some(START + 100), &t, &s)
                .open
                .is_empty()
        );
        let held = watch.plan(START + 130, Some(START + 130), &t, &s);
        assert_eq!(held.newly_held.len(), 1, "held since 130");
        if failed {
            watch.scan_failed();
        } else {
            watch.nothing_stale();
        }
        // silent all along: first sighting at 160, ready at 190, a NEW hold since 190 (the old one would end at 250)
        let mut opened_at = None;
        for step in 0..14 {
            let now = START + 160 + step * PASS;
            if opened_at.is_none() && !watch.plan(now, Some(now), &t, &s).open.is_empty() {
                opened_at = Some(now - START);
            }
        }
        assert_eq!(
            opened_at,
            Some(310),
            "failed scan: {failed}: 190 + the grace of 120"
        );
    }
}

#[test]
fn qa_a_disabled_alert_of_the_other_level_is_not_the_reason_a_critical_closes() {
    // Critical stored; only the Warning alert was switched off: the Critical incident closes on the metric, not on a
    // disabled alert
    assert_eq!(
        metric_close_reason("Critical", Some(80), Some(&rule(false, 80, true, 95))),
        MetricClose::Returned
    );
    // the Critical alert switched off: named
    assert_eq!(
        metric_close_reason("Critical", Some(80), Some(&rule(true, 80, false, 95))),
        MetricClose::Disabled {
            severity: "Critical".into()
        }
    );
}
