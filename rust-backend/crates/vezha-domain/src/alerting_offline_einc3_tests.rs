//! VEZHA-208 E-INC-3 (the follow-ups of the E-INC-2 QA review): the installation-wide cap of the mass-flip guard
//! (QF-2), the start of the watch on the database's clock (QF-6, the skew test is in `alerting_offline_qa_tests`), and
//! the closing words of a deleted rule and of a group incident (QF-5). Pure: every second is an argument, no test
//! waits.
use super::alerting_incident::{MetricClose, RuleNow, group_close_reason, metric_close_reason};
use super::alerting_offline::*;
use std::collections::HashMap;
use uuid::Uuid;

const START: i64 = 1_000_000;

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

/// `clusters` clusters of `size` servers each, `per_cluster` of them stale: the totals and the stale list.
fn installation(
    clusters: u128,
    size: usize,
    per_cluster: u128,
) -> (HashMap<Uuid, usize>, Vec<StaleServer>) {
    let mut totals = HashMap::new();
    let mut stale_servers = Vec::new();
    for c in 0..clusters {
        totals.insert(id(1_000 + c), size);
        stale_servers.extend(stale(id(1_000 + c), 100_000 * (c + 1), per_cluster));
    }
    (totals, stale_servers)
}

/// The number of servers opened at the second sighting (30 s after the first), and whether the hold was announced.
fn second_sighting(
    totals: &HashMap<Uuid, usize>,
    installation: usize,
    s: &[StaleServer],
) -> (usize, Option<(usize, usize)>) {
    let mut watch = OfflineWatch::new(START);
    let now = START + 500;
    watch.plan_for(now, Some(now), (totals, installation), s);
    let plan = watch.plan_for(now + 30, Some(now + 30), (totals, installation), s);
    (plan.open.len(), plan.newly_held_all)
}

#[test]
fn the_installation_wide_limit_is_exact_and_follows_the_size_of_the_installation() {
    // 20 clusters of 5 servers = 100 servers: the limit is max(5, 25 % of 100) = 25. Five clusters whose five servers
    // are all stale are 25 servers: they open. A sixth cluster makes 30: all of them are held.
    for (clusters, opens) in [(5u128, true), (6, false)] {
        let (totals, s) = installation(20, 5, 0);
        let mut all = s;
        let (_, stale_servers) = installation(clusters, 5, 5);
        all.extend(stale_servers);
        let (opened, held) = second_sighting(&totals, 100, &all);
        assert_eq!(opened > 0, opens, "{clusters} clusters of five stale");
        if opens {
            assert_eq!(opened, 25);
            assert_eq!(held, None);
        } else {
            assert_eq!(held, Some((30, 100)));
        }
    }
    // the floor of five holds for a small installation: five stale servers of eight clusters open, six are held
    let (totals, five) = installation(8, 2, 0);
    let mut s = five;
    s.extend(stale(id(1_000), 7, 2));
    s.extend(stale(id(1_001), 9, 2));
    s.push(StaleServer {
        server: id(1_002),
        cluster: id(1_002),
    });
    assert_eq!(second_sighting(&totals, 16, &s).0, 5, "five of sixteen");
    s.push(StaleServer {
        server: id(1_003),
        cluster: id(1_003),
    });
    assert_eq!(second_sighting(&totals, 16, &s).0, 0, "six of sixteen");
}

#[test]
fn the_size_of_the_installation_comes_from_the_caller_not_from_the_clusters_that_have_a_stale_server()
 {
    // three small clusters with two stale servers each (six) inside an installation of 1 006 servers (one big cluster
    // has no stale server): 6 is far under 25 % of 1 006, so they open. The same six with the installation counted
    // as the clusters of the pass alone (`plan`: 3 x 2 = 6 servers, limit 5) would be held: the size must be the
    // caller's.
    let mut totals = HashMap::new();
    let mut s = Vec::new();
    for c in 0..3u128 {
        totals.insert(id(1_000 + c), 2usize);
        s.extend(stale(id(1_000 + c), 100 * (c + 1), 2));
    }
    totals.insert(id(2_000), 1_000);
    assert_eq!(second_sighting(&totals, 1_006, &s), (6, None));
    let mut watch = OfflineWatch::new(START);
    let now = START + 500;
    watch.plan(now, Some(now), &totals, &s);
    let by_default = watch.plan(now + 30, Some(now + 30), &totals, &s);
    assert_eq!(
        by_default.open.len(),
        6,
        "the default counts every cluster of `totals`"
    );
    let mut small = totals.clone();
    small.remove(&id(2_000));
    let mut watch = OfflineWatch::new(START);
    watch.plan(now, Some(now), &small, &s);
    let held = watch.plan(now + 30, Some(now + 30), &small, &s);
    assert!(held.open.is_empty());
    assert_eq!(held.newly_held_all, Some((6, 6)));
}

#[test]
fn a_cluster_whose_own_grace_is_over_is_not_held_a_second_time_by_the_installation() {
    // one cluster of 40 servers, all stale: its own hold begins at the second sighting and ends 120 s later, and the
    // forty open then. The installation's limit (10 of 40) must not start a SECOND grace for them.
    let (totals, s) = installation(1, 40, 40);
    let mut watch = OfflineWatch::new(START);
    let first = START + 500;
    assert!(watch.plan(first, Some(first), &totals, &s).open.is_empty());
    let held = watch.plan(first + 30, Some(first + 30), &totals, &s);
    assert_eq!(held.newly_held.len(), 1);
    assert_eq!(
        held.newly_held_all, None,
        "no server was let through by the cluster"
    );
    let opened = watch.plan(
        first + 30 + MASS_FLIP_GRACE_SECS,
        Some(first + 150),
        &totals,
        &s,
    );
    assert_eq!(
        opened.open.len(),
        40,
        "opens at the end of the cluster's grace, not 120 s later again"
    );
    assert_eq!(opened.newly_held_all, None);
}

#[test]
fn the_installation_hold_ends_when_the_number_falls_back_under_the_limit_and_a_later_storm_is_a_new_hold()
 {
    let (totals, s) = installation(8, 5, 5);
    let mut watch = OfflineWatch::new(START);
    let first = START + 500;
    watch.plan(first, Some(first), &totals, &s);
    assert_eq!(
        watch
            .plan(first + 30, Some(first + 30), &totals, &s)
            .newly_held_all,
        Some((40, 40))
    );
    // thirty-five reconnect: five are really gone and were confirmed stale all along: they open at once (5 <= 10)
    let five = stale(id(1_000), 100_000, 5);
    let plan = watch.plan(first + 45, Some(first + 45), &totals, &five);
    assert_eq!(plan.open.len(), 5);
    // a later storm is a NEW hold, announced again
    let (_, again) = installation(8, 5, 5);
    watch.plan(first + 300, Some(first + 300), &totals, &again);
    let held = watch.plan(first + 330, Some(first + 330), &totals, &again);
    assert_eq!(held.newly_held_all, Some((40, 40)));
}

#[test]
fn a_failed_scan_and_an_empty_one_forget_the_installation_hold() {
    for failed in [true, false] {
        let (totals, s) = installation(8, 5, 5);
        let mut watch = OfflineWatch::new(START);
        let first = START + 500;
        watch.plan(first, Some(first), &totals, &s);
        assert!(
            watch
                .plan(first + 30, Some(first + 30), &totals, &s)
                .newly_held_all
                .is_some()
        );
        if failed {
            watch.scan_failed();
        } else {
            watch.nothing_stale();
        }
        // silent all along: first sighting again, then a NEW hold (the old one would end at first + 150)
        watch.plan(first + 60, Some(first + 60), &totals, &s);
        let held = watch.plan(first + 90, Some(first + 90), &totals, &s);
        assert_eq!(held.newly_held_all, Some((40, 40)), "failed scan: {failed}");
        assert!(held.open.is_empty());
        let opened = watch.plan(
            first + 90 + MASS_FLIP_GRACE_SECS,
            Some(first + 200),
            &totals,
            &s,
        );
        assert_eq!(opened.open.len(), 40);
    }
}

#[test]
fn one_dead_agent_among_many_small_clusters_is_not_held() {
    // the cap is a cap on a MASS: one killed agent in an installation of eight clusters opens after the second sighting
    let (totals, s) = installation(8, 5, 1);
    let one = vec![s[0]];
    assert_eq!(second_sighting(&totals, 40, &one), (1, None));
}

#[test]
fn the_closing_words_of_a_deleted_rule_and_of_a_group_incident_never_say_a_metric_returned() {
    let rule = RuleNow {
        warn_enabled: true,
        warn_threshold: 80,
        crit_enabled: true,
        crit_threshold: 95,
    };
    // no rule to ask: the metric was never judged
    assert_eq!(
        metric_close_reason("Warning", Some(80), None),
        MetricClose::RuleDeleted
    );
    assert_eq!(
        metric_close_reason("Critical", None, None),
        MetricClose::RuleDeleted
    );
    // a rule that exists and a threshold nobody wrote down: still the metric that returned
    assert_eq!(
        metric_close_reason("Warning", None, Some(&rule)),
        MetricClose::Returned
    );
    assert_eq!(group_close_reason(true), MetricClose::GroupCleared);
    assert_eq!(group_close_reason(false), MetricClose::GroupRulesGone);
    for reason in [
        MetricClose::RuleDeleted,
        MetricClose::GroupCleared,
        MetricClose::GroupRulesGone,
    ] {
        for text in [reason.event_message(), reason.notice_text()] {
            assert!(!text.contains("returned to normal"), "{reason:?}: {text}");
            assert!(!text.is_empty());
        }
    }
    assert!(
        MetricClose::RuleDeleted
            .event_message()
            .contains("no longer exists")
    );
    assert!(
        MetricClose::GroupCleared
            .event_message()
            .contains("alert group")
    );
    assert!(
        MetricClose::GroupRulesGone
            .event_message()
            .contains("rules of the alert group")
    );
}
