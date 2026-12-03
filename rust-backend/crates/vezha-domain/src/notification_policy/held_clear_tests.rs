//! A clear inside a silence is held, not dropped (VEZHA-208 S9b, the S9a QA finding F-6): the targets that were told
//! about the alert hear that it ended when the silence lets go, late and once. Hand-written expectations.
use super::fixtures_tests::*;
use super::*;

fn policy_with_silence(start: Secs, end: Secs) -> PolicySet {
    let mut policy = PolicySet::routed(vec![route(1, vec![ch(1), ch(2)])]);
    policy.silences.push(silence(7, start, end));
    policy
}

fn held_reasons(outcome: &Outcome) -> Vec<(NoticeKind, SuppressReason)> {
    outcome
        .suppressions()
        .iter()
        .map(|held| (held.kind, held.reason))
        .collect()
}

fn clear_targets(outcome: &Outcome) -> Vec<Target> {
    outcome
        .sends()
        .iter()
        .filter(|notice| notice.kind == NoticeKind::Clear)
        .map(|notice| notice.target.clone())
        .collect()
}

#[test]
fn a_clear_inside_a_silence_is_held_and_says_why_once() {
    let mut sim = Sim::new(policy_with_silence(50, 1_000));
    let k = key(10, "d");
    sim.breach(7, &k, Severity::Warning);
    let cleared = sim.clear(100, &k);
    assert!(cleared.sends().is_empty());
    assert_eq!(
        held_reasons(&cleared),
        vec![(NoticeKind::Clear, SuppressReason::Silenced(id(7)))]
    );
    assert_eq!(cleared.next_wakeup, Some(1_000));
    let held = sim.state.held_clears.get(&k.dedupe_key()).expect("held");
    assert_eq!(held.held_at, 100);
    assert_eq!(held.opened_at, 7);
    assert_eq!(held.severity, Severity::Warning);
    assert_eq!(held.targets.len(), 2);
}

#[test]
fn the_held_clear_goes_out_when_the_silence_ends_to_the_targets_that_were_told() {
    let mut sim = Sim::new(policy_with_silence(50, 1_000));
    let k = key(10, "d");
    sim.breach(7, &k, Severity::Critical);
    sim.clear(100, &k);
    assert!(sim.tick(999).sends().is_empty());
    let at_end = sim.tick(1_000);
    assert_eq!(clear_targets(&at_end), vec![ch(1), ch(2)]);
    let notice = at_end.sends()[0].clone();
    assert_eq!(notice.keys, vec![k.clone()]);
    assert_eq!(notice.severity, Severity::Critical);
    assert_eq!(notice.opened_at, 7);
    assert_eq!(notice.route, Some(id(1)));
    assert!(sim.state.held_clears.is_empty());
    assert_eq!(at_end.next_wakeup, None);
}

#[test]
fn a_held_clear_goes_out_exactly_once_whatever_the_ticks_after_it() {
    let mut sim = Sim::new(policy_with_silence(50, 1_000));
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    sim.clear(100, &k);
    let mut sent = 0;
    for now in [1_000, 1_000, 1_001, 5_000] {
        sent += clear_targets(&sim.tick(now)).len();
    }
    assert_eq!(sent, 2);
}

#[test]
fn an_event_of_another_alert_after_the_silence_flushes_the_held_clear() {
    let mut sim = Sim::new(policy_with_silence(50, 1_000));
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    sim.clear(100, &k);
    let other = sim.breach(1_200, &key(11, "d"), Severity::Warning);
    assert_eq!(clear_targets(&other), vec![ch(1), ch(2)]);
}

#[test]
fn an_alert_that_opens_again_before_the_silence_ends_supersedes_the_held_clear() {
    let mut sim = Sim::new(policy_with_silence(50, 1_000));
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    sim.clear(100, &k);
    let reopened = sim.breach(200, &k, Severity::Warning);
    assert_eq!(
        held_reasons(&reopened),
        vec![
            (NoticeKind::Clear, SuppressReason::Superseded),
            (NoticeKind::Alert, SuppressReason::Silenced(id(7)))
        ]
    );
    assert!(sim.state.held_clears.is_empty());
    let end = sim.tick(1_000);
    assert!(clear_targets(&end).is_empty());
    assert_eq!(
        end.sends().len(),
        2,
        "only the alert that was held goes out"
    );
}

#[test]
fn a_clear_held_by_a_label_scoped_silence_stays_held_while_the_labels_match() {
    let mut policy = PolicySet::routed(vec![route(1, vec![ch(1)])]);
    let mut scoped = silence(7, 50, 1_000);
    scoped.scope.labels = vec![LabelMatcher {
        name: "team".to_string(),
        op: LabelOp::Eq("db".to_string()),
    }];
    policy.silences.push(scoped);
    let mut sim = Sim::new(policy);
    let k = key(10, "d");
    sim.at(
        0,
        Event::Breach(alert_with(&k, Severity::Warning, &[("team", "db")])),
    );
    sim.clear(100, &k);
    assert!(
        sim.tick(200).sends().is_empty(),
        "the held clear still carries the labels the silence tests"
    );
    assert_eq!(clear_targets(&sim.tick(1_000)), vec![ch(1)]);
}

#[test]
fn a_clear_nobody_hears_is_not_held() {
    let mut route = route(1, vec![ch(1)]);
    route.clear = ClearMode::Never;
    let mut policy = PolicySet::routed(vec![route]);
    policy.silences.push(silence(7, 50, 1_000));
    let mut sim = Sim::new(policy);
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    let cleared = sim.clear(100, &k);
    assert_eq!(
        held_reasons(&cleared),
        vec![(NoticeKind::Clear, SuppressReason::NoClear)]
    );
    assert!(sim.state.held_clears.is_empty());
}

#[test]
fn a_clear_outside_a_silence_is_sent_at_once_as_before() {
    let mut sim = Sim::new(policy_with_silence(500, 1_000));
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    let cleared = sim.clear(100, &k);
    assert_eq!(clear_targets(&cleared), vec![ch(1), ch(2)]);
    assert!(sim.state.held_clears.is_empty());
}

#[test]
fn a_silence_removed_from_the_policy_releases_the_held_clear_at_the_next_evaluation() {
    let mut sim = Sim::new(policy_with_silence(50, 1_000_000));
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    sim.clear(100, &k);
    sim.policy.silences.clear();
    let released = sim.tick(200);
    assert_eq!(clear_targets(&released), vec![ch(1), ch(2)]);
}

#[test]
fn a_recurring_window_holds_the_clear_until_the_window_ends() {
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
    sim.breach(monday - 100, &k, Severity::Warning);
    let cleared = sim.clear(monday + 60, &k);
    assert_eq!(cleared.next_wakeup, Some(monday + 3_600));
    assert!(sim.tick(monday + 3_599).sends().is_empty());
    assert_eq!(clear_targets(&sim.tick(monday + 3_600)), vec![ch(1)]);
}

#[test]
fn two_silences_hold_the_clear_until_the_last_one_lets_go() {
    let mut policy = policy_with_silence(50, 500);
    policy.silences.push(silence(8, 80, 900));
    let mut sim = Sim::new(policy);
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    let cleared = sim.clear(100, &k);
    assert_eq!(cleared.next_wakeup, Some(500));
    assert!(
        sim.tick(500).sends().is_empty(),
        "the second silence still holds"
    );
    assert_eq!(sim.tick(500).next_wakeup, Some(900));
    assert_eq!(clear_targets(&sim.tick(900)), vec![ch(1), ch(2)]);
}

#[test]
fn a_held_clear_is_state_that_survives_json_and_is_absent_while_empty() {
    let mut sim = Sim::new(policy_with_silence(50, 1_000));
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    let before = serde_json::to_value(&sim.state).expect("json");
    assert!(before.get("held_clears").is_none());
    sim.clear(100, &k);
    let stored = serde_json::to_string(&sim.state).expect("json");
    let loaded: PolicyState = serde_json::from_str(&stored).expect("loads");
    assert_eq!(loaded, sim.state);
    assert!(stored.contains("held_clears"));
    let old_form: PolicyState = serde_json::from_value(before).expect("an old form loads");
    assert!(old_form.held_clears.is_empty());
}

#[test]
fn the_wake_up_of_a_held_clear_is_the_end_of_its_silence_and_never_a_never() {
    let mut sim = Sim::new(policy_with_silence(50, i64::MAX));
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    let cleared = sim.clear(100, &k);
    assert_eq!(cleared.next_wakeup, None);
    let held = sim.state.held_clears.get(&k.dedupe_key()).expect("held");
    assert_eq!(held_clear_wakeup(&sim.policy, held, 100), None);
}

/// The earliest wake-up of the rows of the simulation, each asked on its own.
fn earliest_of_the_rows(sim: &Sim, now: Secs) -> Option<Secs> {
    let (policy, state) = (&sim.policy, &sim.state);
    let alerts = state
        .alerts
        .values()
        .filter_map(|alert| alert_wakeup(policy, state, alert, now));
    let groups = state.groups.values().filter_map(group_wakeup);
    let clears = state
        .held_clears
        .values()
        .filter_map(|held| held_clear_wakeup(policy, held, now));
    alerts
        .chain(groups)
        .chain(clears)
        .filter(|at| *at > now)
        .min()
}

#[test]
fn the_row_wake_ups_agree_with_the_wake_up_of_the_whole_state() {
    let mut route = route(1, vec![ch(1)]);
    route.steps = vec![step(120, vec![ch(2)])];
    let mut policy = PolicySet::routed(vec![route]);
    policy.silences.push(silence(7, 500, 900));
    let mut sim = Sim::new(policy);
    sim.breach(0, &key(10, "a"), Severity::Warning);
    sim.breach(10, &key(11, "b"), Severity::Warning);
    sim.breach(20, &key(12, "c"), Severity::Warning);
    sim.clear(600, &key(12, "c"));
    for now in [30, 130, 499, 600] {
        let whole = next_wakeup(&sim.policy, &sim.state, now);
        assert_eq!(earliest_of_the_rows(&sim, now), whole, "at {now}");
    }
}
