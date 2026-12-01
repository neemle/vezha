//! The engine, scenario by scenario: routing, escalation, repeat, acknowledgement, severity, the clear modes, silences,
//! grouping, flapping and the changes of the policy between evaluations. Every expected value is written out by hand.
use super::fixtures_tests::*;
use super::*;
use std::collections::BTreeMap;

type Stage = (NoticeKind, u32, Target);

fn stages(outcome: &Outcome) -> Vec<Stage> {
    outcome
        .sends()
        .iter()
        .map(|n| (n.kind, n.step, n.target.clone()))
        .collect()
}

fn escalating() -> PolicySet {
    let mut r = route(1, vec![ch(1)]);
    r.steps = vec![step(300, vec![ch(2)]), step(600, vec![ch(3)])];
    r.repeat = Some(Repeat {
        every_secs: 900,
        max_repeats: 2,
    });
    PolicySet::routed(vec![r])
}

fn recorded(outcome: &Outcome) -> Vec<Recorded> {
    outcome
        .decisions
        .iter()
        .filter_map(|d| match d {
            Decision::Record { what, .. } => Some(*what),
            _ => None,
        })
        .collect()
}

fn scheduled(outcome: &Outcome) -> Vec<(ScheduledKind, Secs)> {
    outcome
        .decisions
        .iter()
        .filter_map(|d| match d {
            Decision::Schedule(s) => Some((s.what, s.at)),
            _ => None,
        })
        .collect()
}

fn reasons(outcome: &Outcome) -> Vec<(NoticeKind, SuppressReason)> {
    outcome
        .suppressions()
        .iter()
        .map(|s| (s.kind, s.reason))
        .collect()
}

#[test]
fn a_breach_notifies_the_recipients_once_and_records_the_opening() {
    let mut sim = Sim::new(PolicySet::routed(vec![route(1, vec![ch(1), ch(2)])]));
    let k = key(10, "d");
    let first = sim.breach(100, &k, Severity::Warning);
    assert_eq!(
        stages(&first),
        vec![(NoticeKind::Alert, 0, ch(1)), (NoticeKind::Alert, 0, ch(2))]
    );
    assert_eq!(recorded(&first), vec![Recorded::Opened(Severity::Warning)]);
    let n = first.sends()[0].clone();
    assert_eq!(
        (n.keys.clone(), n.severity, n.route, n.opened_at),
        (vec![k.clone()], Severity::Warning, Some(id(1)), 100)
    );
    assert_eq!(first.next_wakeup, None);
    assert!(matches!(first.decisions[0], Decision::Record { .. }));
}

#[test]
fn a_breach_that_is_already_known_changes_nothing_and_says_nothing() {
    let mut sim = Sim::new(escalating());
    let k = key(10, "d");
    sim.breach(100, &k, Severity::Warning);
    let before = sim.state.clone();
    for t in [100, 101, 150, 399] {
        let again = sim.breach(t, &k, Severity::Warning);
        assert!(again.decisions.is_empty(), "t {t}");
        assert_eq!(again.next_wakeup, Some(400));
    }
    assert_eq!(sim.state, before);
}

#[test]
fn a_lower_severity_than_the_peak_changes_nothing() {
    let mut sim = Sim::new(PolicySet::routed(vec![route(1, vec![ch(1)])]));
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Critical);
    let again = sim.breach(10, &k, Severity::Warning);
    assert!(again.decisions.is_empty());
    assert_eq!(
        sim.state.alerts[&k.dedupe_key()].severity,
        Severity::Critical
    );
}

#[test]
fn the_full_escalation_timeline_with_repeats_up_to_the_cap() {
    let mut sim = Sim::new(escalating());
    let k = key(10, "d");
    let t0 = sim.breach(1_000, &k, Severity::Warning);
    assert_eq!(stages(&t0), vec![(NoticeKind::Alert, 0, ch(1))]);
    assert_eq!(scheduled(&t0), vec![(ScheduledKind::Escalation(1), 1_300)]);
    assert_eq!(t0.next_wakeup, Some(1_300));
    let t1 = sim.tick(1_300);
    assert_eq!(stages(&t1), vec![(NoticeKind::Escalation, 1, ch(2))]);
    assert_eq!(scheduled(&t1), vec![(ScheduledKind::Escalation(2), 1_900)]);
    let t2 = sim.tick(1_900);
    assert_eq!(stages(&t2), vec![(NoticeKind::Escalation, 2, ch(3))]);
    assert_eq!(scheduled(&t2), vec![(ScheduledKind::Repeat(1), 2_800)]);
    let r1 = sim.tick(2_800);
    assert_eq!(stages(&r1), vec![(NoticeKind::Repeat, 1, ch(3))]);
    assert_eq!(scheduled(&r1), vec![(ScheduledKind::Repeat(2), 3_700)]);
    let r2 = sim.tick(3_700);
    assert_eq!(stages(&r2), vec![(NoticeKind::Repeat, 2, ch(3))]);
    assert!(scheduled(&r2).is_empty());
    assert_eq!(r2.next_wakeup, None);
    assert!(sim.tick(1_000_000).decisions.is_empty());
}

#[test]
fn a_tick_before_the_due_time_sends_nothing() {
    let mut sim = Sim::new(escalating());
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    for t in [1, 150, 299] {
        let outcome = sim.tick(t);
        assert!(outcome.decisions.is_empty());
        assert_eq!(outcome.next_wakeup, Some(300));
    }
}

#[test]
fn a_late_tick_sends_one_step_and_the_next_is_due_its_delay_after_it_was_sent() {
    let mut sim = Sim::new(escalating());
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    let late = sim.tick(2_000);
    assert_eq!(stages(&late), vec![(NoticeKind::Escalation, 1, ch(2))]);
    assert_eq!(
        scheduled(&late),
        vec![(ScheduledKind::Escalation(2), 2_600)]
    );
    assert!(sim.tick(2_599).decisions.is_empty());
    assert_eq!(
        stages(&sim.tick(2_600)),
        vec![(NoticeKind::Escalation, 2, ch(3))]
    );
}

#[test]
fn zero_and_negative_delays_go_out_in_order_in_one_evaluation() {
    let mut r = route(1, vec![ch(1)]);
    r.steps = vec![
        step(0, vec![ch(2)]),
        step(-50, vec![ch(3)]),
        step(10, vec![ch(4)]),
    ];
    let mut sim = Sim::new(PolicySet::routed(vec![r]));
    let outcome = sim.breach(500, &key(10, "d"), Severity::Warning);
    let want = vec![
        (NoticeKind::Alert, 0, ch(1)),
        (NoticeKind::Escalation, 1, ch(2)),
        (NoticeKind::Escalation, 2, ch(3)),
    ];
    assert_eq!(stages(&outcome), want);
    assert_eq!(
        scheduled(&outcome),
        vec![(ScheduledKind::Escalation(3), 510)]
    );
}

#[test]
fn a_huge_delay_never_fires_and_asks_for_no_wakeup() {
    let mut r = route(1, vec![ch(1)]);
    r.steps = vec![step(i64::MAX, vec![ch(2)])];
    let mut sim = Sim::new(PolicySet::routed(vec![r]));
    let first = sim.breach(0, &key(10, "d"), Severity::Warning);
    assert_eq!(first.next_wakeup, None);
    assert!(scheduled(&first).is_empty());
    assert!(sim.tick(i64::MAX).decisions.is_empty());
    let mut late = Sim::new(sim.policy.clone());
    late.breach(i64::MAX - 5, &key(10, "d"), Severity::Warning);
    assert!(late.tick(i64::MAX).decisions.is_empty());
}

#[test]
fn the_repeat_interval_is_at_least_a_minute() {
    for (configured, effective) in [
        (i64::MIN, 60),
        (-5, 60),
        (0, 60),
        (1, 60),
        (59, 60),
        (60, 60),
        (61, 61),
        (3_600, 3_600),
    ] {
        let mut r = route(1, vec![ch(1)]);
        r.repeat = Some(Repeat {
            every_secs: configured,
            max_repeats: 1,
        });
        let mut sim = Sim::new(PolicySet::routed(vec![r]));
        let first = sim.breach(1_000, &key(10, "d"), Severity::Warning);
        assert_eq!(
            first.next_wakeup,
            Some(1_000 + effective),
            "every {configured}"
        );
        assert_eq!(sim.tick(1_000 + effective - 1).decisions.len(), 0);
        assert_eq!(
            stages(&sim.tick(1_000 + effective)),
            vec![(NoticeKind::Repeat, 1, ch(1))]
        );
    }
}

#[test]
fn a_repeat_cap_of_zero_means_no_repeat_and_a_huge_cap_does_not_overflow() {
    let mut r = route(1, vec![ch(1)]);
    r.repeat = Some(Repeat {
        every_secs: 60,
        max_repeats: 0,
    });
    let mut sim = Sim::new(PolicySet::routed(vec![r.clone()]));
    assert_eq!(
        sim.breach(0, &key(10, "d"), Severity::Warning).next_wakeup,
        None
    );
    r.repeat = Some(Repeat {
        every_secs: 60,
        max_repeats: u32::MAX,
    });
    let mut sim = Sim::new(PolicySet::routed(vec![r]));
    sim.breach(0, &key(10, "d"), Severity::Warning);
    for i in 1..=50 {
        assert_eq!(
            stages(&sim.tick(i * 60)),
            vec![(NoticeKind::Repeat, i as u32, ch(1))]
        );
    }
}

#[test]
fn a_repeat_notifies_the_last_group_and_a_missed_tick_sends_one_repeat() {
    let mut r = route(1, vec![ch(1)]);
    r.steps = vec![step(60, vec![ch(2), ch(3)])];
    r.repeat = Some(Repeat {
        every_secs: 100,
        max_repeats: 5,
    });
    let mut sim = Sim::new(PolicySet::routed(vec![r]));
    sim.breach(0, &key(10, "d"), Severity::Warning);
    sim.tick(60);
    let late = sim.tick(5_000);
    assert_eq!(
        stages(&late),
        vec![
            (NoticeKind::Repeat, 1, ch(2)),
            (NoticeKind::Repeat, 1, ch(3))
        ]
    );
    assert_eq!(late.next_wakeup, Some(5_100));
}

#[test]
fn a_clear_after_the_whole_escalation_tells_everyone_who_was_notified() {
    let mut sim = Sim::new(escalating());
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Critical);
    sim.tick(300);
    sim.tick(900);
    let outcome = sim.clear(1_000, &k);
    let want = vec![
        (NoticeKind::Clear, 0, ch(1)),
        (NoticeKind::Clear, 0, ch(2)),
        (NoticeKind::Clear, 0, ch(3)),
    ];
    assert_eq!(stages(&outcome), want);
    assert_eq!(recorded(&outcome), vec![Recorded::Resolved]);
    assert_eq!(outcome.next_wakeup, None);
    assert!(sim.state.alerts.is_empty());
    assert_eq!(outcome.sends()[0].opened_at, 0);
    assert_eq!(outcome.sends()[0].severity, Severity::Critical);
}

#[test]
fn a_clear_before_the_first_escalation_tells_only_the_first_group() {
    let mut sim = Sim::new(escalating());
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    let outcome = sim.clear(100, &k);
    assert_eq!(stages(&outcome), vec![(NoticeKind::Clear, 0, ch(1))]);
    assert!(sim.tick(10_000).decisions.is_empty());
}

#[test]
fn a_clear_of_an_unknown_alert_is_not_active_and_a_second_clear_too() {
    let mut sim = Sim::new(escalating());
    let k = key(10, "d");
    assert_eq!(
        reasons(&sim.clear(0, &k)),
        vec![(NoticeKind::Clear, SuppressReason::NotActive)]
    );
    sim.breach(1, &k, Severity::Warning);
    sim.clear(2, &k);
    assert_eq!(
        reasons(&sim.clear(3, &k)),
        vec![(NoticeKind::Clear, SuppressReason::NotActive)]
    );
}

#[test]
fn an_alert_that_clears_and_returns_is_a_new_alert_with_a_fresh_escalation() {
    let mut sim = Sim::new(escalating());
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    sim.tick(300);
    sim.clear(400, &k);
    let again = sim.breach(500, &k, Severity::Warning);
    assert_eq!(stages(&again), vec![(NoticeKind::Alert, 0, ch(1))]);
    assert_eq!(again.next_wakeup, Some(800));
    assert_eq!(sim.state.alerts[&k.dedupe_key()].opened_at, 500);
}

#[test]
fn an_acknowledgement_ends_the_escalation_and_the_repeat() {
    let mut sim = Sim::new(escalating());
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    let ack = sim.ack(100, &k);
    assert_eq!(
        recorded(&ack),
        vec![Recorded::Acknowledged(AckSource::User(id(77)))]
    );
    assert_eq!(ack.next_wakeup, None);
    for t in [300, 1_000, 100_000] {
        assert!(sim.tick(t).decisions.is_empty());
    }
    assert!(
        sim.breach(200_000, &k, Severity::Warning)
            .decisions
            .is_empty()
    );
    let acked = sim.state.alerts[&k.dedupe_key()].acked.unwrap();
    assert_eq!((acked.by, acked.at), (AckSource::User(id(77)), 100));
}

#[test]
fn an_acknowledgement_from_a_channel_is_recorded_as_such() {
    let mut sim = Sim::new(escalating());
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    let by = AckSource::Channel(id(5));
    let outcome = sim.at(50, Event::Ack { key: k.clone(), by });
    assert_eq!(recorded(&outcome), vec![Recorded::Acknowledged(by)]);
}

#[test]
fn a_second_acknowledgement_and_an_acknowledgement_of_nothing_are_refused_with_a_reason() {
    let mut sim = Sim::new(escalating());
    let k = key(10, "d");
    assert_eq!(
        reasons(&sim.ack(0, &k)),
        vec![(NoticeKind::Alert, SuppressReason::NotActive)]
    );
    sim.breach(1, &k, Severity::Warning);
    sim.ack(2, &k);
    let before = sim.state.clone();
    assert_eq!(
        reasons(&sim.ack(3, &k)),
        vec![(NoticeKind::Alert, SuppressReason::AlreadyAcknowledged)]
    );
    assert_eq!(sim.state, before);
}

#[test]
fn an_acknowledged_alert_still_clears_to_those_notified() {
    let mut sim = Sim::new(escalating());
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    sim.tick(300);
    sim.ack(310, &k);
    let outcome = sim.clear(500, &k);
    assert_eq!(
        stages(&outcome),
        vec![(NoticeKind::Clear, 0, ch(1)), (NoticeKind::Clear, 0, ch(2))]
    );
}

#[test]
fn a_worse_severity_restarts_the_escalation_and_cancels_the_acknowledgement() {
    let mut sim = Sim::new(escalating());
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    sim.ack(10, &k);
    let worse = sim.breach(100, &k, Severity::Critical);
    assert_eq!(
        recorded(&worse),
        vec![Recorded::Escalated(Severity::Critical)]
    );
    assert_eq!(stages(&worse), vec![(NoticeKind::Alert, 0, ch(1))]);
    assert_eq!(worse.sends()[0].severity, Severity::Critical);
    assert_eq!(worse.next_wakeup, Some(400));
    assert!(sim.state.alerts[&k.dedupe_key()].acked.is_none());
    assert_eq!(sim.state.alerts[&k.dedupe_key()].opened_at, 0);
}

#[test]
fn the_route_of_a_worse_severity_takes_over_and_the_clear_still_reaches_the_first_one() {
    let mut warn = route(1, vec![ch(1)]);
    warn.levels = LevelSet {
        warning: true,
        critical: false,
    };
    let mut crit = route(2, vec![ch(2)]);
    crit.levels = LevelSet::CRITICAL_ONLY;
    let mut sim = Sim::new(PolicySet::routed(vec![warn, crit]));
    let k = key(10, "d");
    assert_eq!(
        stages(&sim.breach(0, &k, Severity::Warning)),
        vec![(NoticeKind::Alert, 0, ch(1))]
    );
    assert_eq!(
        stages(&sim.breach(10, &k, Severity::Critical)),
        vec![(NoticeKind::Alert, 0, ch(2))]
    );
    let cleared = sim.clear(20, &k);
    assert_eq!(
        stages(&cleared),
        vec![(NoticeKind::Clear, 0, ch(1)), (NoticeKind::Clear, 0, ch(2))]
    );
}

#[test]
fn an_alert_no_route_takes_is_recorded_once_and_its_clear_is_never_notified() {
    let mut only_critical = route(1, vec![ch(1)]);
    only_critical.levels = LevelSet::CRITICAL_ONLY;
    let mut sim = Sim::new(PolicySet::routed(vec![only_critical]));
    let k = key(10, "d");
    let first = sim.breach(0, &k, Severity::Warning);
    assert_eq!(recorded(&first), vec![Recorded::Opened(Severity::Warning)]);
    assert_eq!(
        reasons(&first),
        vec![(NoticeKind::Alert, SuppressReason::NoRoute)]
    );
    assert!(sim.breach(1, &k, Severity::Warning).decisions.is_empty());
    let cleared = sim.clear(2, &k);
    assert_eq!(
        reasons(&cleared),
        vec![(NoticeKind::Clear, SuppressReason::NeverNotified)]
    );
    assert_eq!(recorded(&cleared), vec![Recorded::Resolved]);
    let upgraded = sim.breach(3, &k, Severity::Warning);
    assert_eq!(
        reasons(&upgraded),
        vec![(NoticeKind::Alert, SuppressReason::NoRoute)]
    );
    let worse = sim.breach(4, &k, Severity::Critical);
    assert_eq!(stages(&worse), vec![(NoticeKind::Alert, 0, ch(1))]);
}

#[test]
fn an_empty_policy_routes_nothing() {
    let mut sim = Sim::new(PolicySet::routed(Vec::new()));
    let out = sim.breach(0, &key(10, "d"), Severity::Critical);
    assert_eq!(
        reasons(&out),
        vec![(NoticeKind::Alert, SuppressReason::NoRoute)]
    );
    assert!(out.sends().is_empty() && out.next_wakeup.is_none());
}

#[test]
fn the_clear_modes_decide_who_hears_the_end() {
    let table = [
        (
            ClearMode::Matching,
            vec![(NoticeKind::Clear, 0, ch(1))],
            None,
        ),
        (ClearMode::Never, vec![], Some(SuppressReason::NoClear)),
        (ClearMode::Always, vec![(NoticeKind::Clear, 0, ch(1))], None),
    ];
    for (mode, want, reason) in table {
        let mut r = route(1, vec![ch(1)]);
        r.steps = vec![step(1_000, vec![ch(9)])];
        r.clear = mode;
        let mut sim = Sim::new(PolicySet::routed(vec![r]));
        let k = key(10, "d");
        sim.breach(0, &k, Severity::Warning);
        let cleared = sim.clear(10, &k);
        assert_eq!(stages(&cleared), want, "{mode:?}");
        assert_eq!(
            cleared.suppressions().first().map(|s| s.reason),
            reason,
            "{mode:?}"
        );
    }
}

#[test]
fn clear_always_tells_the_recipients_even_when_the_alert_was_never_sent() {
    let mut r = route(1, vec![ch(1), ch(2)]);
    r.clear = ClearMode::Always;
    let mut policy = PolicySet::routed(vec![r]);
    policy.silences.push(silence(1, 0, 1_000));
    let mut sim = Sim::new(policy);
    let k = key(10, "d");
    sim.breach(100, &k, Severity::Warning);
    let cleared = sim.clear(2_000, &k);
    assert_eq!(
        stages(&cleared),
        vec![(NoticeKind::Clear, 0, ch(1)), (NoticeKind::Clear, 0, ch(2))]
    );
}

#[test]
fn a_continuing_route_adds_its_chain_and_a_target_is_notified_once() {
    let mut first = route(1, vec![ch(1), ch(2)]);
    first.priority = 1;
    first.continue_matching = true;
    let mut second = route(2, vec![ch(2), ch(3)]);
    second.priority = 2;
    let mut sim = Sim::new(PolicySet::routed(vec![second, first]));
    let k = key(10, "d");
    let out = sim.breach(0, &k, Severity::Warning);
    let alert = |n: u128| (NoticeKind::Alert, 0, ch(n));
    assert_eq!(stages(&out), vec![alert(1), alert(2), alert(3)]);
    let routes: Vec<_> = out.sends().iter().map(|n| n.route).collect();
    assert_eq!(routes, vec![Some(id(1)), Some(id(1)), Some(id(2))]);
    let cleared = sim.clear(10, &k);
    assert_eq!(send_targets(&cleared), vec![ch(1), ch(2), ch(3)]);
}

#[test]
fn roles_and_selections_are_passed_through_as_targets() {
    let r = route(
        1,
        vec![
            Target::Role(Role::Owner),
            Target::Role(Role::Viewer),
            Target::Selection(id(8)),
            ch(4),
        ],
    );
    let mut sim = Sim::new(PolicySet::routed(vec![r]));
    let out = sim.breach(0, &key(10, "d"), Severity::Warning);
    let want = vec![
        Target::Role(Role::Owner),
        Target::Role(Role::Viewer),
        Target::Selection(id(8)),
        ch(4),
    ];
    assert_eq!(send_targets(&out), want);
}

#[test]
fn a_silenced_alert_is_suppressed_recorded_once_and_sent_when_the_silence_ends() {
    let mut policy = escalating();
    policy.silences.push(silence(7, 0, 2_000));
    let mut sim = Sim::new(policy);
    let k = key(10, "d");
    let first = sim.breach(100, &k, Severity::Warning);
    assert!(first.sends().is_empty());
    assert_eq!(
        reasons(&first),
        vec![(NoticeKind::Alert, SuppressReason::Silenced(id(7)))]
    );
    assert_eq!(first.next_wakeup, Some(2_000));
    for t in [101, 500, 1_999] {
        let again = sim.breach(t, &k, Severity::Warning);
        assert!(again.decisions.is_empty(), "t {t}");
        assert_eq!(again.next_wakeup, Some(2_000));
    }
    let released = sim.tick(2_000);
    assert_eq!(stages(&released), vec![(NoticeKind::Alert, 0, ch(1))]);
    assert_eq!(
        scheduled(&released),
        vec![(ScheduledKind::Escalation(1), 2_300)]
    );
}

#[test]
fn a_step_that_falls_due_inside_a_silence_is_held_not_skipped() {
    let mut policy = escalating();
    policy.silences.push(silence(7, 100, 500));
    let mut sim = Sim::new(policy);
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    let held = sim.tick(300);
    assert!(held.sends().is_empty());
    assert_eq!(
        reasons(&held),
        vec![(NoticeKind::Escalation, SuppressReason::Silenced(id(7)))]
    );
    assert_eq!(held.next_wakeup, Some(500));
    assert!(sim.tick(400).decisions.is_empty());
    let released = sim.tick(500);
    assert_eq!(stages(&released), vec![(NoticeKind::Escalation, 1, ch(2))]);
    assert_eq!(
        scheduled(&released),
        vec![(ScheduledKind::Escalation(2), 1_100)]
    );
}

#[test]
fn a_silence_scoped_by_label_leaves_other_alerts_alone() {
    let mut policy = PolicySet::routed(vec![route(1, vec![ch(1)])]);
    let mut s = silence(7, 0, 1_000);
    s.scope.labels = vec![LabelMatcher {
        name: "env".to_string(),
        op: LabelOp::Eq("prod".to_string()),
    }];
    policy.silences.push(s);
    let mut sim = Sim::new(policy);
    let prod = sim.at(
        10,
        Event::Breach(alert_with(
            &key(10, "a"),
            Severity::Warning,
            &[("env", "prod")],
        )),
    );
    let dev = sim.at(
        10,
        Event::Breach(alert_with(
            &key(10, "b"),
            Severity::Warning,
            &[("env", "dev")],
        )),
    );
    assert!(prod.sends().is_empty() && dev.sends().len() == 1);
}

#[test]
fn a_silence_scoped_to_a_server_a_rule_or_a_cluster_covers_only_that() {
    type ScopeRow = (Option<u128>, Option<u128>, Option<u128>, bool);
    let table: [ScopeRow; 6] = [
        (None, Some(2), None, true),
        (None, Some(3), None, false),
        (None, None, Some(10), true),
        (None, None, Some(11), false),
        (Some(1), None, None, true),
        (Some(9), None, None, false),
    ];
    for (cluster, server, rule, covered) in table {
        let scope = Scope {
            cluster: cluster.map(id),
            server: server.map(id),
            rule: rule.map(id),
            labels: Vec::new(),
        };
        let mut policy = PolicySet::routed(vec![route(1, vec![ch(1)])]);
        let mut s = silence(7, 0, 1_000);
        s.scope = scope.clone();
        policy.silences.push(s);
        let out = Sim::new(policy).breach(10, &key(10, "d"), Severity::Warning);
        assert_eq!(out.sends().is_empty(), covered, "{scope:?}");
    }
}

#[test]
fn a_clear_inside_a_silence_is_suppressed_and_recorded() {
    let mut policy = PolicySet::routed(vec![route(1, vec![ch(1)])]);
    policy.silences.push(silence(7, 50, 1_000));
    let mut sim = Sim::new(policy);
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    let cleared = sim.clear(100, &k);
    assert!(cleared.sends().is_empty());
    assert_eq!(
        reasons(&cleared),
        vec![(NoticeKind::Clear, SuppressReason::Silenced(id(7)))]
    );
    assert_eq!(recorded(&cleared), vec![Recorded::Resolved]);
    assert!(sim.state.alerts.is_empty());
}

#[test]
fn a_recurring_window_holds_an_alert_that_opens_inside_it_until_the_window_ends() {
    let monday = 4 * DAY_SECS;
    let mut s = silence(7, 0, i64::MAX);
    s.recurrence = Some(Recurrence {
        utc_offset_secs: 0,
        windows: vec![weekly(0, 0, 60)],
    });
    let mut policy = PolicySet::routed(vec![route(1, vec![ch(1)])]);
    policy.silences.push(s);
    let mut sim = Sim::new(policy);
    let k = key(10, "d");
    let inside = sim.breach(monday + 60, &k, Severity::Warning);
    assert_eq!(
        reasons(&inside),
        vec![(NoticeKind::Alert, SuppressReason::Silenced(id(7)))]
    );
    assert_eq!(inside.next_wakeup, Some(monday + 3_600));
    assert!(sim.tick(monday + 3_599).sends().is_empty());
    assert_eq!(
        stages(&sim.tick(monday + 3_600)),
        vec![(NoticeKind::Alert, 0, ch(1))]
    );
    let outside = sim.breach(monday + 7_200, &key(11, "d"), Severity::Warning);
    assert_eq!(outside.sends().len(), 1);
}

#[test]
fn overlapping_silences_report_the_oldest_and_release_after_the_last_one_ends() {
    let mut a = silence(5, 0, 300);
    a.created_at = 20;
    let mut b = silence(6, 0, 600);
    b.created_at = 10;
    let mut policy = PolicySet::routed(vec![route(1, vec![ch(1)])]);
    policy.silences = vec![a, b];
    let mut sim = Sim::new(policy);
    let first = sim.breach(0, &key(10, "d"), Severity::Warning);
    assert_eq!(
        reasons(&first),
        vec![(NoticeKind::Alert, SuppressReason::Silenced(id(6)))]
    );
    assert_eq!(first.next_wakeup, Some(300));
    let mid = sim.tick(300);
    assert!(mid.sends().is_empty());
    assert_eq!(mid.next_wakeup, Some(600));
    assert_eq!(sim.tick(600).sends().len(), 1);
}

#[test]
fn an_acknowledgement_of_an_alert_that_was_held_by_a_silence_means_it_is_never_sent() {
    let mut policy = PolicySet::routed(vec![route(1, vec![ch(1)])]);
    policy.silences.push(silence(7, 0, 1_000));
    let mut sim = Sim::new(policy);
    let k = key(10, "d");
    sim.breach(10, &k, Severity::Warning);
    sim.ack(20, &k);
    assert!(sim.tick(5_000).decisions.is_empty());
    assert_eq!(
        reasons(&sim.clear(6_000, &k)),
        vec![(NoticeKind::Clear, SuppressReason::NeverNotified)]
    );
}

fn grouped(wait: i64) -> PolicySet {
    let mut r = route(1, vec![ch(1)]);
    r.grouping = Some(Grouping {
        group_by: vec!["env".to_string()],
        wait_secs: wait,
    });
    PolicySet::routed(vec![r])
}

fn open_in(sim: &mut Sim, now: Secs, rule: u128, env: &str) -> Outcome {
    sim.at(
        now,
        Event::Breach(alert_with(
            &key(rule, "d"),
            Severity::Warning,
            &[("env", env)],
        )),
    )
}

#[test]
fn alerts_of_one_group_within_the_wait_go_out_as_one_digest() {
    let mut sim = Sim::new(grouped(60));
    let a = open_in(&mut sim, 0, 10, "prod");
    assert!(a.sends().is_empty());
    assert_eq!(scheduled(&a), vec![(ScheduledKind::Digest, 60)]);
    assert_eq!(a.next_wakeup, Some(60));
    let b = open_in(&mut sim, 10, 11, "prod");
    assert!(b.sends().is_empty() && scheduled(&b).is_empty());
    let c = open_in(&mut sim, 20, 12, "dev");
    assert_eq!(scheduled(&c), vec![(ScheduledKind::Digest, 80)]);
    assert_eq!(c.next_wakeup, Some(60));
    let flush = sim.tick(60);
    let digest = flush.sends()[0].clone();
    assert_eq!(flush.sends().len(), 1);
    assert_eq!(
        (digest.kind, digest.step, digest.target.clone()),
        (NoticeKind::Digest, 0, ch(1))
    );
    assert_eq!(digest.keys, vec![key(10, "d"), key(11, "d")]);
    assert_eq!(
        (digest.severity, digest.opened_at, digest.route),
        (Severity::Warning, 0, Some(id(1)))
    );
    assert_eq!(flush.next_wakeup, Some(80));
    let single = sim.tick(80);
    assert_eq!(single.sends()[0].kind, NoticeKind::Alert);
    assert_eq!(single.sends()[0].keys, vec![key(12, "d")]);
    assert!(sim.state.groups.is_empty());
}

#[test]
fn a_digest_takes_the_worst_severity_and_the_oldest_opening() {
    let mut sim = Sim::new(grouped(100));
    sim.at(
        5,
        Event::Breach(alert_with(
            &key(10, "d"),
            Severity::Warning,
            &[("env", "p")],
        )),
    );
    sim.at(
        9,
        Event::Breach(alert_with(
            &key(11, "d"),
            Severity::Critical,
            &[("env", "p")],
        )),
    );
    let flush = sim.tick(105);
    let digest = &flush.sends()[0];
    assert_eq!((digest.severity, digest.opened_at), (Severity::Critical, 5));
}

#[test]
fn each_target_gets_its_own_digest() {
    let mut r = route(1, vec![ch(1), ch(2)]);
    r.grouping = Some(Grouping {
        group_by: vec![],
        wait_secs: 30,
    });
    let mut sim = Sim::new(PolicySet::routed(vec![r]));
    open_in(&mut sim, 0, 10, "x");
    open_in(&mut sim, 1, 11, "y");
    let flush = sim.tick(30);
    assert_eq!(
        stages(&flush),
        vec![
            (NoticeKind::Digest, 0, ch(1)),
            (NoticeKind::Digest, 0, ch(2))
        ]
    );
}

#[test]
fn an_alert_that_clears_before_the_digest_leaves_the_group() {
    let mut sim = Sim::new(grouped(60));
    open_in(&mut sim, 0, 10, "prod");
    open_in(&mut sim, 10, 11, "prod");
    let cleared = sim.clear(30, &key(11, "d"));
    assert_eq!(
        reasons(&cleared),
        vec![(NoticeKind::Clear, SuppressReason::NeverNotified)]
    );
    let flush = sim.tick(60);
    assert_eq!(flush.sends().len(), 1);
    assert_eq!(flush.sends()[0].kind, NoticeKind::Alert);
    assert_eq!(flush.sends()[0].keys, vec![key(10, "d")]);
}

#[test]
fn a_group_that_loses_every_member_is_forgotten() {
    let mut sim = Sim::new(grouped(60));
    open_in(&mut sim, 0, 10, "prod");
    sim.clear(5, &key(10, "d"));
    assert!(sim.state.groups.is_empty());
    let outcome = sim.tick(60);
    assert!(outcome.decisions.is_empty() && outcome.next_wakeup.is_none());
}

#[test]
fn a_group_whose_only_member_is_acknowledged_is_forgotten_at_once() {
    let mut sim = Sim::new(grouped(60));
    open_in(&mut sim, 0, 10, "prod");
    let acked = sim.ack(5, &key(10, "d"));
    assert!(sim.state.groups.is_empty());
    assert_eq!(acked.next_wakeup, None);
}

#[test]
fn a_group_whose_only_member_gets_worse_is_rebuilt_not_left_with_a_stale_member() {
    let mut sim = Sim::new(grouped(60));
    open_in(&mut sim, 0, 10, "prod");
    let worse = sim.at(
        5,
        Event::Breach(alert_with(
            &key(10, "d"),
            Severity::Critical,
            &[("env", "prod")],
        )),
    );
    assert_eq!(sim.state.groups.len(), 1);
    assert_eq!(sim.state.groups.values().next().unwrap().members.len(), 1);
    assert_eq!(scheduled(&worse), vec![(ScheduledKind::Digest, 65)]);
}

#[test]
fn an_acknowledged_alert_leaves_the_group_and_is_not_in_the_digest() {
    let mut sim = Sim::new(grouped(60));
    open_in(&mut sim, 0, 10, "prod");
    open_in(&mut sim, 10, 11, "prod");
    sim.ack(20, &key(10, "d"));
    let flush = sim.tick(60);
    assert_eq!(flush.sends()[0].keys, vec![key(11, "d")]);
}

#[test]
fn a_member_silenced_at_the_flush_goes_out_alone_when_the_silence_ends() {
    let mut policy = grouped(60);
    let mut s = silence(7, 30, 100);
    s.scope.rule = Some(id(11));
    policy.silences.push(s);
    let mut sim = Sim::new(policy);
    open_in(&mut sim, 0, 10, "prod");
    open_in(&mut sim, 1, 11, "prod");
    let flush = sim.tick(60);
    assert_eq!(flush.sends().len(), 1);
    assert_eq!(flush.sends()[0].keys, vec![key(10, "d")]);
    assert_eq!(
        reasons(&flush),
        vec![(NoticeKind::Alert, SuppressReason::Silenced(id(7)))]
    );
    assert_eq!(flush.next_wakeup, Some(100));
    let later = sim.tick(100);
    assert_eq!(later.sends().len(), 1);
    assert_eq!(
        (later.sends()[0].kind, later.sends()[0].keys.clone()),
        (NoticeKind::Alert, vec![key(11, "d")])
    );
    assert!(sim.state.groups.is_empty());
}

#[test]
fn an_alert_silenced_when_it_opens_joins_a_group_when_the_silence_ends() {
    let mut policy = grouped(60);
    policy.silences.push(silence(7, 0, 100));
    let mut sim = Sim::new(policy);
    open_in(&mut sim, 0, 10, "prod");
    let out = sim.tick(100);
    assert_eq!(scheduled(&out), vec![(ScheduledKind::Digest, 160)]);
    assert!(out.sends().is_empty());
    assert_eq!(sim.tick(160).sends().len(), 1);
}

#[test]
fn a_wait_of_zero_or_less_is_no_grouping() {
    for wait in [0, -5, i64::MIN] {
        let mut sim = Sim::new(grouped(wait));
        assert_eq!(
            open_in(&mut sim, 0, 10, "prod").sends().len(),
            1,
            "wait {wait}"
        );
    }
}

#[test]
fn a_huge_wait_never_flushes_and_asks_for_no_wakeup() {
    let mut sim = Sim::new(grouped(i64::MAX));
    let out = open_in(&mut sim, 0, 10, "prod");
    assert_eq!(out.next_wakeup, None);
    assert!(sim.tick(i64::MAX).decisions.is_empty());
}

#[test]
fn alerts_without_the_group_label_share_a_group_apart_from_those_with_it() {
    let mut sim = Sim::new(grouped(60));
    sim.at(0, Event::Breach(alert(&key(10, "d"), Severity::Warning)));
    sim.at(1, Event::Breach(alert(&key(11, "d"), Severity::Warning)));
    open_in(&mut sim, 2, 12, "prod");
    assert_eq!(sim.state.groups.len(), 2);
    let flush = sim.tick(100);
    assert_eq!(flush.sends().len(), 2);
}

#[test]
fn the_first_notice_of_a_grouped_chain_is_followed_by_its_escalation_from_the_flush() {
    let mut r = route(1, vec![ch(1)]);
    r.grouping = Some(Grouping {
        group_by: vec![],
        wait_secs: 60,
    });
    r.steps = vec![step(300, vec![ch(2)])];
    let mut sim = Sim::new(PolicySet::routed(vec![r]));
    open_in(&mut sim, 0, 10, "x");
    let flush = sim.tick(60);
    assert_eq!(scheduled(&flush), vec![(ScheduledKind::Escalation(1), 360)]);
    assert_eq!(
        stages(&sim.tick(360)),
        vec![(NoticeKind::Escalation, 1, ch(2))]
    );
}

fn flapping(window: i64, max: u32) -> PolicySet {
    let mut policy = PolicySet::routed(vec![route(1, vec![ch(1)])]);
    policy.flap = Some(FlapConfig {
        window_secs: window,
        max_transitions: max,
    });
    policy
}

#[test]
fn an_alert_that_flaps_is_held_and_sent_when_it_has_calmed_down() {
    let mut sim = Sim::new(flapping(600, 3));
    let k = key(10, "d");
    assert_eq!(sim.breach(0, &k, Severity::Warning).sends().len(), 1);
    assert_eq!(
        stages(&sim.clear(100, &k)),
        vec![(NoticeKind::Clear, 0, ch(1))]
    );
    let held = sim.breach(200, &k, Severity::Warning);
    assert!(held.sends().is_empty());
    assert_eq!(
        reasons(&held),
        vec![(NoticeKind::Alert, SuppressReason::Flapping)]
    );
    assert_eq!(held.next_wakeup, Some(600));
    let cleared = sim.clear(300, &k);
    assert_eq!(
        reasons(&cleared),
        vec![(NoticeKind::Clear, SuppressReason::NeverNotified)]
    );
    let again = sim.breach(350, &k, Severity::Warning);
    assert_eq!(
        reasons(&again),
        vec![(NoticeKind::Alert, SuppressReason::Flapping)]
    );
    assert_eq!(again.next_wakeup, Some(800));
    assert!(sim.tick(799).sends().is_empty());
    assert_eq!(stages(&sim.tick(800)), vec![(NoticeKind::Alert, 0, ch(1))]);
}

#[test]
fn flapping_holds_only_the_new_notices_a_clear_to_those_notified_still_goes_out() {
    let mut sim = Sim::new(flapping(600, 2));
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    let cleared = sim.clear(10, &k);
    assert_eq!(stages(&cleared), vec![(NoticeKind::Clear, 0, ch(1))]);
}

#[test]
fn flap_detection_off_holds_nothing() {
    let mut sim = Sim::new(PolicySet::routed(vec![route(1, vec![ch(1)])]));
    let k = key(10, "d");
    for i in 0..10 {
        assert_eq!(sim.breach(i * 10, &k, Severity::Warning).sends().len(), 1);
        sim.clear(i * 10 + 5, &k);
    }
    assert!(sim.state.flaps.is_empty());
}

#[test]
fn the_flap_history_is_forgotten_when_it_ages_out() {
    let mut sim = Sim::new(flapping(100, 5));
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    sim.clear(10, &k);
    assert_eq!(sim.state.flaps[&k.dedupe_key()], vec![0, 10]);
    sim.tick(500);
    assert!(sim.state.flaps.is_empty());
}

#[test]
fn the_flap_history_is_dropped_when_the_detector_is_switched_off() {
    let mut sim = Sim::new(flapping(100_000, 5));
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    sim.clear(10, &k);
    assert_eq!(sim.state.flaps.len(), 1);
    sim.policy.flap = None;
    sim.tick(20);
    assert!(sim.state.flaps.is_empty());
}

#[test]
fn the_flapping_hook_of_the_evaluator_holds_the_notice_until_it_lets_go() {
    let mut sim = Sim::new(PolicySet::routed(vec![route(1, vec![ch(1)])]));
    let k = key(10, "d");
    let mut hook = alert(&k, Severity::Warning);
    hook.flapping = true;
    let held = sim.at(0, Event::Breach(hook.clone()));
    assert_eq!(
        reasons(&held),
        vec![(NoticeKind::Alert, SuppressReason::Flapping)]
    );
    assert_eq!(held.next_wakeup, None);
    assert!(sim.at(10, Event::Breach(hook)).decisions.is_empty());
    assert!(sim.tick(1_000).decisions.is_empty());
    let released = sim.breach(2_000, &k, Severity::Warning);
    assert_eq!(stages(&released), vec![(NoticeKind::Alert, 0, ch(1))]);
}

#[test]
fn a_silence_is_looked_at_before_flapping() {
    let mut policy = flapping(600, 1);
    policy.silences.push(silence(7, 0, 100));
    let mut sim = Sim::new(policy);
    let out = sim.breach(0, &key(10, "d"), Severity::Warning);
    assert_eq!(
        reasons(&out),
        vec![(NoticeKind::Alert, SuppressReason::Silenced(id(7)))]
    );
}

#[test]
fn a_route_removed_between_evaluations_is_reported_and_the_clear_still_goes_to_those_told() {
    let mut sim = Sim::new(escalating());
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    sim.policy = PolicySet::routed(Vec::new());
    let out = sim.tick(300);
    assert_eq!(
        reasons(&out),
        vec![(NoticeKind::Alert, SuppressReason::RouteRemoved)]
    );
    assert!(sim.tick(10_000).decisions.is_empty());
    let cleared = sim.clear(10_001, &k);
    assert_eq!(stages(&cleared), vec![(NoticeKind::Clear, 0, ch(1))]);
}

#[test]
fn a_route_added_later_takes_effect_only_for_new_alerts() {
    let mut sim = Sim::new(PolicySet::routed(Vec::new()));
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    sim.policy.routes.push(route(1, vec![ch(1)]));
    assert!(sim.breach(1, &k, Severity::Warning).decisions.is_empty());
    assert_eq!(
        sim.breach(2, &key(11, "d"), Severity::Warning)
            .sends()
            .len(),
        1
    );
}

#[test]
fn the_state_after_every_step_of_a_busy_scenario_survives_json() {
    let mut policy = escalating();
    policy.flap = Some(FlapConfig {
        window_secs: 600,
        max_transitions: 3,
    });
    policy.silences.push(silence(7, 100, 200));
    let mut sim = Sim::new(policy);
    let k = key(10, "d");
    let by = AckSource::Channel(id(3));
    let steps: Vec<(i64, Event)> = vec![
        (0, breach(&k, Severity::Warning)),
        (150, Event::Tick),
        (300, Event::Tick),
        (310, Event::Ack { key: k.clone(), by }),
        (320, breach(&key(11, "x"), Severity::Critical)),
        (900, Event::Clear(k.clone())),
    ];
    for (t, event) in steps {
        let outcome = sim.at(t, event);
        survives_json(&sim.state);
        survives_json(&outcome);
    }
}

fn survives_json<T>(value: &T)
where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let text = serde_json::to_string(value).unwrap();
    assert_eq!(&serde_json::from_str::<T>(&text).unwrap(), value);
}

#[test]
fn a_state_restored_from_json_continues_exactly_like_the_original() {
    let mut original = Sim::new(escalating());
    let k = key(10, "d");
    original.breach(0, &k, Severity::Warning);
    original.tick(300);
    let text = serde_json::to_string(&original.state).unwrap();
    let mut restored = Sim::new(escalating());
    restored.state = serde_json::from_str(&text).unwrap();
    for t in [899, 900, 2_000, 2_800] {
        assert_eq!(original.tick(t), restored.tick(t));
    }
    assert_eq!(original.state, restored.state);
}

#[test]
fn next_wakeup_is_the_earliest_of_several_alerts() {
    let mut sim = Sim::new(escalating());
    sim.breach(0, &key(10, "a"), Severity::Warning);
    sim.breach(100, &key(11, "b"), Severity::Warning);
    let outcome = sim.tick(150);
    assert_eq!(outcome.next_wakeup, Some(300));
    let by_hand = next_wakeup(&sim.policy, &sim.state, 150);
    assert_eq!(by_hand, Some(300));
    assert_eq!(next_wakeup(&sim.policy, &sim.state, 300), Some(400));
}

#[test]
fn a_tick_runs_every_alert_that_is_due_in_key_order() {
    let mut sim = Sim::new(escalating());
    sim.breach(0, &key(12, "a"), Severity::Warning);
    sim.breach(0, &key(10, "a"), Severity::Warning);
    sim.breach(0, &key(11, "a"), Severity::Warning);
    let out = sim.tick(300);
    let order: Vec<AlertKey> = out.sends().iter().map(|n| n.keys[0].clone()).collect();
    assert_eq!(order, vec![key(10, "a"), key(11, "a"), key(12, "a")]);
}

#[test]
fn the_alert_keys_of_different_dimensions_are_different_alerts() {
    let mut sim = Sim::new(PolicySet::routed(vec![route(1, vec![ch(1)])]));
    assert_eq!(
        sim.breach(0, &key(10, "a"), Severity::Warning)
            .sends()
            .len(),
        1
    );
    assert_eq!(
        sim.breach(0, &key(10, "b"), Severity::Warning)
            .sends()
            .len(),
        1
    );
    assert_eq!(sim.state.alerts.len(), 2);
    assert_eq!(sim.clear(1, &key(10, "a")).sends().len(), 1);
    assert_eq!(sim.state.alerts.len(), 1);
}

#[test]
fn the_dedupe_key_names_cluster_server_rule_and_dimension() {
    let k = AlertKey {
        cluster: id(1),
        server: id(2),
        rule: id(3),
        dim: "abc".to_string(),
    };
    assert_eq!(k.dedupe_key(), format!("{}/{}/{}/abc", id(1), id(2), id(3)));
    let other = AlertKey {
        dim: "abd".to_string(),
        ..k.clone()
    };
    assert_ne!(k.dedupe_key(), other.dedupe_key());
    let swapped = AlertKey {
        cluster: id(2),
        server: id(1),
        ..k.clone()
    };
    assert_ne!(k.dedupe_key(), swapped.dedupe_key());
}

#[test]
fn the_label_map_of_an_alert_is_kept_as_it_was_when_it_opened() {
    let mut sim = Sim::new(PolicySet::routed(vec![route(1, vec![ch(1)])]));
    let k = key(10, "d");
    sim.at(
        0,
        Event::Breach(alert_with(&k, Severity::Warning, &[("env", "prod")])),
    );
    sim.at(
        1,
        Event::Breach(alert_with(&k, Severity::Warning, &[("env", "dev")])),
    );
    let expected: BTreeMap<String, String> = labels(&[("env", "prod")]);
    assert_eq!(sim.state.alerts[&k.dedupe_key()].labels, expected);
}
