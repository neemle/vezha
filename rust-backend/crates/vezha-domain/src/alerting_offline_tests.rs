//! Tests of `alerting_offline` (VEZHA-208 E-INC-2, F-3 and F-7): the hysteresis of the offline condition and the words
//! of its closing. No clock: every second is an argument, so no test waits.
use super::alerting_offline::*;
use std::collections::HashMap;
use uuid::Uuid;

const START: i64 = 1_000_000;

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

/// `count` stale servers of `cluster` (server ids `base ..`).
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

/// A watch that has seen presence (the newest column is after the start).
fn fresh(
    watch: &mut OfflineWatch,
    at: i64,
    totals: &HashMap<Uuid, usize>,
    s: &[StaleServer],
) -> OfflinePlan {
    watch.plan(at, Some(START + 5), totals, s)
}

#[test]
fn the_mass_flip_limit_is_the_larger_of_five_and_a_quarter() {
    for (total, limit) in [
        (0, 5),
        (1, 5),
        (20, 5),
        (23, 5),
        (24, 6),
        (40, 10),
        (42, 10),
        (100, 25),
    ] {
        assert_eq!(mass_flip_limit(total), limit, "cluster of {total}");
    }
    // an absurd size saturates instead of overflowing
    assert_eq!(mass_flip_limit(usize::MAX), usize::MAX / 100);
}

#[test]
fn nothing_opens_until_some_presence_is_fresh_since_the_evaluator_started() {
    let cluster = id(1);
    let all = totals(&[(cluster, 3)]);
    let mut watch = OfflineWatch::new(START);
    let s = stale(cluster, 100, 3);
    // no server was ever seen, and the newest beat is older than the start: both are "no agent has spoken yet"
    for newest in [None, Some(START - 1)] {
        for step in 0..10 {
            let plan = watch.plan(START + 60 + step * 15, newest, &all, &s);
            assert!(plan.warming_up);
            assert!(plan.open.is_empty(), "pass {step}, newest {newest:?}");
        }
    }
    // the warm-up is announced once
    let mut again = OfflineWatch::new(START);
    assert!(again.plan(START, None, &all, &s).warming_up_first);
    assert!(!again.plan(START + 15, None, &all, &s).warming_up_first);
    // a beat AT the start counts; the sightings of the warm-up do not count (the clock of the confirmation starts now)
    let plan = watch.plan(START + 400, Some(START), &all, &s);
    assert!(
        !plan.warming_up && plan.open.is_empty(),
        "the first sighting only"
    );
    let plan = watch.plan(START + 400 + OFFLINE_CONFIRM_SECS, Some(START), &all, &s);
    assert_eq!(plan.open.len(), 3);
}

#[test]
fn a_server_opens_only_at_the_second_sighting_at_least_thirty_seconds_after_the_first() {
    let cluster = id(1);
    let all = totals(&[(cluster, 40)]);
    let mut watch = OfflineWatch::new(START);
    let one = stale(cluster, 7, 1);
    assert!(fresh(&mut watch, START + 100, &all, &one).open.is_empty());
    for later in [1, 15, 29] {
        let plan = fresh(&mut watch, START + 100 + later, &all, &one);
        assert!(plan.open.is_empty(), "{later} s after the first sighting");
    }
    let plan = fresh(&mut watch, START + 100 + OFFLINE_CONFIRM_SECS, &all, &one);
    assert_eq!(plan.open, [id(7)].into_iter().collect());
    // and it keeps being allowed while it stays stale (the evaluator itself opens once, under the key)
    let plan = fresh(&mut watch, START + 200, &all, &one);
    assert_eq!(plan.open.len(), 1);
}

#[test]
fn a_server_that_is_fresh_between_two_sightings_starts_again() {
    let cluster = id(1);
    let all = totals(&[(cluster, 40)]);
    let mut watch = OfflineWatch::new(START);
    let one = stale(cluster, 7, 1);
    fresh(&mut watch, START + 100, &all, &one);
    // a beat lands: the server is not stale at the next pass
    assert!(fresh(&mut watch, START + 115, &all, &[]).open.is_empty());
    // stale again: the first sighting is NEW, so thirty seconds after the OLD one is not enough
    assert!(fresh(&mut watch, START + 130, &all, &one).open.is_empty());
    assert!(
        fresh(&mut watch, START + 130 + 29, &all, &one)
            .open
            .is_empty()
    );
    assert_eq!(
        fresh(&mut watch, START + 130 + 30, &all, &one).open.len(),
        1
    );
}

#[test]
fn a_failed_scan_forgets_the_first_sighting() {
    let cluster = id(1);
    let all = totals(&[(cluster, 40)]);
    let mut watch = OfflineWatch::new(START);
    let one = stale(cluster, 7, 1);
    fresh(&mut watch, START + 100, &all, &one);
    watch.scan_failed();
    // the pass 30 s later is a FIRST sighting again
    assert!(fresh(&mut watch, START + 130, &all, &one).open.is_empty());
    assert_eq!(fresh(&mut watch, START + 160, &all, &one).open.len(), 1);
}

#[test]
fn a_storm_of_forty_stale_columns_opens_nothing_and_says_so_once() {
    let cluster = id(1);
    let all = totals(&[(cluster, 40)]);
    let mut watch = OfflineWatch::new(START);
    let storm = stale(cluster, 100, 40);
    assert!(fresh(&mut watch, START + 100, &all, &storm).open.is_empty());
    let held = fresh(&mut watch, START + 100 + OFFLINE_CONFIRM_SECS, &all, &storm);
    assert!(held.open.is_empty());
    assert_eq!(held.newly_held, vec![(cluster, 40, 40)]);
    // every later pass inside the grace: still nothing, and no second line
    for step in 1..8 {
        let at = START + 130 + step * 15;
        assert!(at - (START + 130) < MASS_FLIP_GRACE_SECS);
        let plan = fresh(&mut watch, at, &all, &storm);
        assert!(
            plan.open.is_empty() && plan.newly_held.is_empty(),
            "pass {step}"
        );
    }
    // the database comes back: every beat lands before the grace is over, so nothing ever opens
    let healed = fresh(&mut watch, START + 130 + 120 - 1, &all, &[]);
    assert!(healed.open.is_empty());
    assert!(
        fresh(&mut watch, START + 130 + 300, &all, &[])
            .open
            .is_empty()
    );
    // a LATER storm is a new hold of its own: told again, and not let through at once because an old hold was long over
    let later = START + 130 + 600;
    assert!(fresh(&mut watch, later, &all, &storm).open.is_empty());
    let again = fresh(&mut watch, later + OFFLINE_CONFIRM_SECS, &all, &storm);
    assert!(again.open.is_empty(), "held for its own grace");
    assert_eq!(again.newly_held, vec![(cluster, 40, 40)]);
}

#[test]
fn a_whole_fleet_that_is_really_gone_is_reported_after_the_grace() {
    let cluster = id(1);
    let all = totals(&[(cluster, 40)]);
    let mut watch = OfflineWatch::new(START);
    let storm = stale(cluster, 100, 40);
    fresh(&mut watch, START + 100, &all, &storm);
    let held = fresh(&mut watch, START + 130, &all, &storm);
    assert!(held.open.is_empty());
    assert!(
        fresh(
            &mut watch,
            START + 130 + MASS_FLIP_GRACE_SECS - 1,
            &all,
            &storm
        )
        .open
        .is_empty()
    );
    let flipped = fresh(&mut watch, START + 130 + MASS_FLIP_GRACE_SECS, &all, &storm);
    assert_eq!(
        flipped.open.len(),
        40,
        "still stale after the grace: all of them"
    );
    // the servers that come back in the meantime are not among them
    let mut watch = OfflineWatch::new(START);
    fresh(&mut watch, START + 100, &all, &storm);
    fresh(&mut watch, START + 130, &all, &storm);
    let some_back = stale(cluster, 100, 12);
    let plan = fresh(
        &mut watch,
        START + 130 + MASS_FLIP_GRACE_SECS,
        &all,
        &some_back,
    );
    assert_eq!(
        plan.open.len(),
        12,
        "twelve of forty is still more than ten: held until the grace, then open"
    );
}

#[test]
fn the_hold_ends_when_the_number_falls_back_under_the_limit() {
    let cluster = id(1);
    let all = totals(&[(cluster, 40)]);
    let mut watch = OfflineWatch::new(START);
    let storm = stale(cluster, 100, 40);
    fresh(&mut watch, START + 100, &all, &storm);
    assert!(fresh(&mut watch, START + 130, &all, &storm).open.is_empty());
    // thirty-seven agents reconnect; three are really gone and were confirmed stale all along
    let three = stale(cluster, 100, 3);
    let plan = fresh(&mut watch, START + 145, &all, &three);
    assert_eq!(plan.open.len(), 3);
    // and a later storm is a NEW hold, announced again
    let again = stale(cluster, 200, 40);
    fresh(&mut watch, START + 300, &all, &again);
    let held = fresh(&mut watch, START + 330, &all, &again);
    assert_eq!(held.newly_held.len(), 1);
}

#[test]
fn the_limit_is_exact_and_each_cluster_is_judged_by_its_own_size() {
    let (small, big) = (id(1), id(2));
    let all = totals(&[(small, 6), (big, 40)]);
    // ten of forty (the limit) open; eleven are held
    for (count, opens) in [(10u128, true), (11, false)] {
        let mut watch = OfflineWatch::new(START);
        let s = stale(big, 100, count);
        fresh(&mut watch, START + 100, &all, &s);
        let plan = fresh(&mut watch, START + 130, &all, &s);
        assert_eq!(!plan.open.is_empty(), opens, "{count} of 40");
    }
    // five of six open (the floor of five), six of six are held
    for (count, opens) in [(5u128, true), (6, false)] {
        let mut watch = OfflineWatch::new(START);
        let s = stale(small, 300, count);
        fresh(&mut watch, START + 100, &all, &s);
        let plan = fresh(&mut watch, START + 130, &all, &s);
        assert_eq!(!plan.open.is_empty(), opens, "{count} of 6");
    }
    // a held cluster never holds another: one dead server of the small cluster opens beside a storm of the big one
    let mut watch = OfflineWatch::new(START);
    let mut both = stale(big, 100, 40);
    both.extend(stale(small, 900, 1));
    fresh(&mut watch, START + 100, &all, &both);
    let plan = fresh(&mut watch, START + 130, &all, &both);
    assert_eq!(plan.open, [id(900)].into_iter().collect());
}

#[test]
fn one_agent_that_is_really_killed_among_forty_opens_exactly_one_incident() {
    let cluster = id(1);
    let all = totals(&[(cluster, 40)]);
    let mut watch = OfflineWatch::new(START);
    let dead = stale(cluster, 17, 1);
    let mut opened = Vec::new();
    for step in 0..12 {
        let plan = fresh(&mut watch, START + 100 + step * 15, &all, &dead);
        opened.extend(plan.open.iter().copied());
        assert!(plan.newly_held.is_empty());
    }
    assert!(opened.iter().all(|s| *s == id(17)));
    assert!(!opened.is_empty());
}

#[test]
fn the_closing_words_follow_the_reason() {
    // a heartbeat after the incident opened: the agent is back
    assert_eq!(
        offline_close_reason(false, 2_000, 1_900),
        OfflineClose::Returned
    );
    // paused wins, whatever the heartbeat says
    assert_eq!(
        offline_close_reason(true, 2_000, 1_900),
        OfflineClose::Paused
    );
    assert_eq!(
        offline_close_reason(true, 1_000, 1_900),
        OfflineClose::Paused
    );
    // as silent as at the opening (or silent since before it): the threshold moved, nobody came back
    assert_eq!(
        offline_close_reason(false, 1_900, 1_900),
        OfflineClose::ThresholdRaised
    );
    assert_eq!(
        offline_close_reason(false, 1_000, 1_900),
        OfflineClose::ThresholdRaised
    );
    let words: Vec<&str> = [
        OfflineClose::Returned,
        OfflineClose::Paused,
        OfflineClose::ThresholdRaised,
    ]
    .iter()
    .map(|r| r.event_message())
    .collect();
    assert_eq!(words[0], "The agent is back online");
    assert!(words[1].contains("paused") && !words[1].contains("back online"));
    assert!(words[2].contains("threshold") && !words[2].contains("back online"));
    assert!(OfflineClose::Returned.notice_text().contains("back online"));
    assert!(!OfflineClose::Paused.notice_text().contains("back online"));
    assert!(
        !OfflineClose::ThresholdRaised
            .notice_text()
            .contains("back online")
    );
}
