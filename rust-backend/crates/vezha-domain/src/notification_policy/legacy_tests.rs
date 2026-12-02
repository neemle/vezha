//! Characterization of today's cooldown behaviour (`legacy_cooldown`). The expected values are literals taken from the
//! evaluator's rules (`alert_eval.rs`: `in_cooldown`, `fire_incident`, `resolve_stale_incidents`, VEZHA-110, 113, 133),
//! and the differential runs the policy against a model written the way the evaluator's queries read: a list of
//! incident rows, a check "some row started after now minus the window", a closing of the rows older than the window.
use super::fixtures_tests::*;
use super::*;

fn legacy(cooldown: i32) -> Sim {
    Sim::new(PolicySet::legacy_cooldown(
        cooldown,
        Target::Selection(id(50)),
    ))
}

fn sent(outcome: &Outcome) -> Vec<NoticeKind> {
    kinds(outcome)
}

#[test]
fn a_breach_with_no_incident_in_the_window_notifies_once() {
    let mut sim = legacy(300);
    let k = key(10, "d");
    let outcome = sim.breach(1_000, &k, Severity::Critical);
    assert_eq!(sent(&outcome), vec![NoticeKind::Alert]);
    let notice = outcome.sends()[0].clone();
    assert_eq!(notice.target, Target::Selection(id(50)));
    assert_eq!(notice.keys, vec![k]);
    assert_eq!(
        (notice.severity, notice.route, notice.step, notice.opened_at),
        (Severity::Critical, None, 0, 1_000)
    );
    assert_eq!(outcome.next_wakeup, None);
}

#[test]
fn the_cooldown_boundary_is_open_at_exactly_the_window() {
    let table: [(i32, i64, bool); 12] = [
        (300, 299, false),
        (300, 300, true),
        (300, 301, true),
        (300, 1, false),
        (300, 0, false),
        (60, 59, false),
        (60, 60, true),
        (10, 59, false),
        (10, 60, true),
        (0, 59, false),
        (-7, 60, true),
        (1, 61, true),
    ];
    for (cooldown, gap, fires) in table {
        let mut sim = legacy(cooldown);
        let k = key(10, "d");
        sim.breach(5_000, &k, Severity::Warning);
        let outcome = sim.breach(5_000 + gap, &k, Severity::Warning);
        assert_eq!(
            !outcome.sends().is_empty(),
            fires,
            "cooldown {cooldown} gap {gap}"
        );
    }
}

#[test]
fn a_huge_cooldown_holds_and_does_not_overflow() {
    let mut sim = legacy(i32::MAX);
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    assert!(
        sim.breach(i64::from(i32::MAX) - 1, &k, Severity::Warning)
            .sends()
            .is_empty()
    );
    assert_eq!(
        sim.breach(i64::from(i32::MAX), &k, Severity::Warning)
            .sends()
            .len(),
        1
    );
    assert!(
        sim.breach(i64::MAX, &key(10, "other"), Severity::Warning)
            .sends()
            .len()
            == 1
    );
}

#[test]
fn a_change_of_severity_inside_the_window_changes_nothing() {
    let mut sim = legacy(300);
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    let outcome = sim.breach(10, &k, Severity::Critical);
    assert!(outcome.decisions.is_empty());
    let after = sim.breach(300, &k, Severity::Critical);
    assert_eq!(after.sends()[0].severity, Severity::Critical);
}

#[test]
fn the_cooldown_is_kept_per_rule_and_per_dimension() {
    let mut sim = legacy(300);
    sim.breach(0, &key(10, "a"), Severity::Warning);
    assert_eq!(
        sim.breach(1, &key(10, "b"), Severity::Warning)
            .sends()
            .len(),
        1
    );
    assert_eq!(
        sim.breach(2, &key(11, "a"), Severity::Warning)
            .sends()
            .len(),
        1
    );
    assert!(
        sim.breach(3, &key(10, "a"), Severity::Warning)
            .sends()
            .is_empty()
    );
}

#[test]
fn a_clear_resolves_only_an_incident_strictly_older_than_the_window() {
    let table: [(i64, usize); 6] = [(0, 0), (299, 0), (300, 0), (301, 1), (302, 1), (10_000, 1)];
    for (gap, resolved) in table {
        let mut sim = legacy(300);
        let k = key(10, "d");
        sim.breach(1_000, &k, Severity::Warning);
        let outcome = sim.clear(1_000 + gap, &k);
        assert_eq!(outcome.sends().len(), resolved, "gap {gap}");
        assert!(outcome.sends().iter().all(|n| n.kind == NoticeKind::Clear));
    }
}

#[test]
fn a_clear_notifies_once_and_a_second_clear_nothing() {
    let mut sim = legacy(300);
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Critical);
    let first = sim.clear(400, &k);
    assert_eq!(first.sends()[0].opened_at, 0);
    assert_eq!(first.sends()[0].severity, Severity::Critical);
    assert!(sim.clear(401, &k).decisions.is_empty());
}

#[test]
fn a_clear_of_an_alert_never_seen_is_no_decision() {
    let mut sim = legacy(300);
    assert!(sim.clear(10, &key(10, "d")).decisions.is_empty());
}

#[test]
fn a_breach_that_goes_on_opens_a_new_incident_each_window_and_each_resolves_alone() {
    let mut sim = legacy(300);
    let k = key(10, "d");
    for (t, fires) in [
        (0, true),
        (150, false),
        (300, true),
        (450, false),
        (600, true),
        (899, false),
    ] {
        assert_eq!(
            !sim.breach(t, &k, Severity::Warning).sends().is_empty(),
            fires,
            "t {t}"
        );
    }
    let first = sim.clear(901, &k);
    let opened: Vec<i64> = first.sends().iter().map(|n| n.opened_at).collect();
    assert_eq!(opened, vec![0, 300, 600]);
    assert!(sim.clear(902, &k).decisions.is_empty());
}

#[test]
fn a_younger_incident_stays_open_for_a_later_clear() {
    let mut sim = legacy(300);
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    sim.breach(300, &k, Severity::Warning);
    let early = sim.clear(450, &k);
    assert_eq!(
        early
            .sends()
            .iter()
            .map(|n| n.opened_at)
            .collect::<Vec<_>>(),
        vec![0]
    );
    let late = sim.clear(601, &k);
    assert_eq!(
        late.sends().iter().map(|n| n.opened_at).collect::<Vec<_>>(),
        vec![300]
    );
}

#[test]
fn an_incident_that_ended_still_holds_the_cooldown_of_a_longer_window() {
    let mut sim = legacy(60);
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    assert_eq!(sim.clear(61, &k).sends().len(), 1);
    sim.policy = PolicySet::legacy_cooldown(3_600, Target::Selection(id(50)));
    assert!(sim.breach(100, &k, Severity::Warning).sends().is_empty());
    assert_eq!(sim.breach(3_600, &k, Severity::Warning).sends().len(), 1);
}

#[test]
fn a_breach_after_a_resolved_incident_fires_at_once() {
    let mut sim = legacy(300);
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    sim.clear(301, &k);
    assert_eq!(sim.breach(302, &k, Severity::Warning).sends().len(), 1);
}

#[test]
fn a_group_incident_closes_without_a_notice_and_still_holds_its_cooldown() {
    let mut sim = Sim::new(PolicySet::legacy_group_cooldown(
        300,
        Target::Selection(id(51)),
    ));
    let group = key(77, "");
    assert_eq!(sim.breach(0, &group, Severity::Critical).sends().len(), 1);
    assert!(
        sim.breach(100, &group, Severity::Critical)
            .decisions
            .is_empty()
    );
    let closed = sim.clear(301, &group);
    assert!(closed.decisions.is_empty());
    assert!(sim.clear(302, &group).decisions.is_empty());
    assert!(
        sim.state
            .legacy
            .values()
            .all(|list| list.iter().all(|i| i.ended))
    );
    assert_eq!(sim.breach(303, &group, Severity::Critical).sends().len(), 1);
    assert!(
        sim.breach(400, &group, Severity::Critical)
            .sends()
            .is_empty()
    );
}

#[test]
fn a_rule_policy_and_a_group_policy_differ_only_in_the_notice_at_the_close() {
    let rule = PolicySet::legacy_cooldown(300, ch(1));
    let group = PolicySet::legacy_group_cooldown(300, ch(1));
    let (Mode::LegacyCooldown(r), Mode::LegacyCooldown(g)) = (&rule.mode, &group.mode) else {
        panic!("legacy policies");
    };
    assert_eq!((r.notify_resolved, g.notify_resolved), (true, false));
    assert_eq!(
        (r.cooldown_secs, r.target.clone()),
        (g.cooldown_secs, g.target.clone())
    );
    assert_eq!(
        (rule.routes.len(), rule.silences.len(), rule.flap),
        (0, 0, None)
    );
}

#[test]
fn an_acknowledgement_is_unsupported_and_a_tick_is_nothing() {
    let mut sim = legacy(300);
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    let outcome = sim.ack(5, &k);
    assert_eq!(
        outcome.suppressions()[0].reason,
        SuppressReason::Unsupported
    );
    assert!(sim.tick(10).decisions.is_empty());
}

#[test]
fn legacy_silences_and_routes_are_ignored() {
    let mut policy = PolicySet::legacy_cooldown(300, ch(1));
    policy.silences.push(silence(1, 0, 1_000_000));
    policy.routes.push(route(1, vec![ch(9)]));
    let mut sim = Sim::new(policy);
    let outcome = sim.breach(10, &key(10, "d"), Severity::Warning);
    assert_eq!(send_targets(&outcome), vec![ch(1)]);
}

#[test]
fn ended_incidents_are_forgotten_after_a_day_and_the_state_stays_small() {
    let mut sim = legacy(300);
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    sim.clear(400, &k);
    sim.tick(86_400);
    assert_eq!(sim.state.legacy.len(), 1);
    sim.tick(86_401);
    assert!(sim.state.legacy.is_empty());
    assert_eq!(sim.breach(86_402, &k, Severity::Warning).sends().len(), 1);
}

#[test]
fn a_breach_forgets_the_old_ended_incidents_without_waiting_for_a_tick() {
    let mut sim = legacy(60);
    let k = key(10, "d");
    for cycle in 0..3_000 {
        sim.breach(cycle * 100, &k, Severity::Warning);
        sim.clear(cycle * 100 + 61, &k);
    }
    let kept: usize = sim.state.legacy.values().map(Vec::len).sum();
    assert!((860..=880).contains(&kept), "kept {kept}");
}

#[test]
fn an_open_incident_is_never_forgotten() {
    let mut sim = legacy(300);
    let k = key(10, "d");
    sim.breach(0, &k, Severity::Warning);
    sim.tick(10_000_000);
    assert_eq!(sim.state.legacy.values().map(Vec::len).sum::<usize>(), 1);
    assert_eq!(sim.clear(10_000_001, &k).sends().len(), 1);
}

#[test]
fn the_window_is_the_effective_cooldown_of_the_evaluator() {
    for configured in [i32::MIN, -1, 0, 1, 59, 60, 61, 300, i32::MAX] {
        let cfg = LegacyCooldown {
            cooldown_secs: configured,
            target: ch(1),
            notify_resolved: true,
        };
        assert_eq!(
            cfg.window_secs(),
            i64::from(crate::alerting::effective_cooldown_secs(configured))
        );
        assert!(cfg.window_secs() >= 60);
    }
}

#[test]
fn time_going_backwards_never_panics_and_holds_the_cooldown() {
    let mut sim = legacy(300);
    let k = key(10, "d");
    sim.breach(1_000, &k, Severity::Warning);
    assert!(sim.breach(500, &k, Severity::Warning).sends().is_empty());
    assert!(sim.clear(100, &k).sends().is_empty());
    assert!(
        sim.breach(i64::MIN, &k, Severity::Warning)
            .sends()
            .is_empty()
    );
    assert!(sim.breach(i64::MAX, &k, Severity::Warning).sends().len() == 1);
}

struct Row {
    started: i64,
    ended: bool,
}

struct Rows {
    rows: Vec<Row>,
    window: i64,
}

impl Rows {
    fn breach(&mut self, now: i64) -> bool {
        if self.rows.iter().any(|row| row.started > now - self.window) {
            return false;
        }
        self.rows.push(Row {
            started: now,
            ended: false,
        });
        true
    }

    fn clear(&mut self, now: i64) -> Vec<i64> {
        let window = self.window;
        let mut closed = Vec::new();
        for row in self
            .rows
            .iter_mut()
            .filter(|row| !row.ended && now - row.started > window)
        {
            row.ended = true;
            closed.push(row.started);
        }
        closed.sort_unstable();
        closed
    }
}

fn compare_with_the_rows(seed: u64) -> usize {
    let mut rng = Lcg(seed);
    let cooldown = [1, 60, 100, 300, 1_000, 5_000][rng.below(6) as usize];
    let mut sim = legacy(cooldown);
    let window = i64::from(crate::alerting::effective_cooldown_secs(cooldown));
    let mut model = Rows {
        rows: Vec::new(),
        window,
    };
    let k = key(10, "d");
    let mut now = 0i64;
    for _ in 0..80 {
        now += rng.below(700) as i64;
        if rng.below(3) == 0 {
            let closed: Vec<i64> = sim
                .clear(now, &k)
                .sends()
                .iter()
                .map(|n| n.opened_at)
                .collect();
            assert_eq!(closed, model.clear(now), "seed {seed} clear at {now}");
        } else {
            let severity = random_severity(&mut rng);
            let fired = !sim.breach(now, &k, severity).sends().is_empty();
            assert_eq!(fired, model.breach(now), "seed {seed} breach at {now}");
        }
    }
    80
}

#[test]
fn the_policy_agrees_with_the_row_model_on_seeded_streams() {
    let compared: usize = (0..300u64).map(compare_with_the_rows).sum();
    assert_eq!(compared, 300 * 80);
}

#[test]
fn replaying_a_stream_gives_the_same_decisions() {
    let events: Vec<(i64, Event)> = (0..40)
        .map(|i| {
            (
                i * 130,
                if i % 5 == 4 {
                    Event::Clear(key(10, "d"))
                } else {
                    breach(&key(10, "d"), Severity::Warning)
                },
            )
        })
        .collect();
    let run = || {
        let mut sim = legacy(300);
        events
            .iter()
            .map(|(t, e)| sim.at(*t, e.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(run(), run());
}

#[test]
fn the_legacy_state_round_trips_through_json() {
    let mut sim = legacy(300);
    sim.breach(0, &key(10, "d"), Severity::Critical);
    sim.breach(300, &key(10, "d"), Severity::Warning);
    let text = serde_json::to_string(&sim.state).unwrap();
    let back: PolicyState = serde_json::from_str(&text).unwrap();
    assert_eq!(back, sim.state);
    let policy_text = serde_json::to_string(&sim.policy).unwrap();
    assert_eq!(
        serde_json::from_str::<PolicySet>(&policy_text).unwrap(),
        sim.policy
    );
}
