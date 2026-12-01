//! Robustness: extreme and backwards times, saturating arithmetic, malformed policies, big inputs, and the shape of the
//! stored form (golden JSON), which a persistence adapter depends on.
use super::fixtures_tests::*;
use super::props_tests::{consistent, label_pairs, random_event, random_key, rich_policy};
use super::*;
use std::collections::BTreeSet;

const EXTREMES: [Secs; 8] = [
    i64::MIN,
    i64::MIN + 1,
    -86_400,
    -1,
    0,
    1,
    i64::MAX - 1,
    i64::MAX,
];

fn open_set(state: &PolicyState) -> BTreeSet<String> {
    state.alerts.keys().cloned().collect()
}

fn walk_between(first: Secs, second: Secs) {
    let policy = rich_policy();
    let k = key(11, "a");
    let breach_at = |severity| Event::Breach(alert_with(&k, severity, &label_pairs(&k)));
    let ack = Event::Ack {
        key: k.clone(),
        by: AckSource::Channel(id(1)),
    };
    let events: [(Event, Secs); 6] = [
        (breach_at(Severity::Warning), first),
        (Event::Tick, second),
        (breach_at(Severity::Critical), second),
        (ack, first),
        (Event::Tick, first),
        (Event::Clear(k.clone()), second),
    ];
    let mut state = PolicyState::default();
    for (event, now) in events {
        let (outcome, next) = evaluate(&policy, &state, &event, now);
        assert!(
            outcome.next_wakeup.is_none_or(|w| w > now),
            "{first} {second}"
        );
        consistent(&next, &open_set(&next));
        state = next;
    }
}

#[test]
fn every_event_at_every_pair_of_extreme_times_neither_panics_nor_breaks_the_state() {
    for first in EXTREMES {
        for second in EXTREMES {
            walk_between(first, second);
        }
    }
}

#[test]
fn random_events_at_random_non_monotonic_times_never_panic_and_stay_deterministic() {
    let policy = rich_policy();
    for seed in 0..120u64 {
        let mut rng = Lcg(seed + 900);
        let mut state = PolicyState::default();
        for _ in 0..80 {
            let event = random_event(&mut rng);
            let now = rng.below(2_000_000) as i64 - 1_000_000;
            let (outcome, next) = evaluate(&policy, &state, &event, now);
            assert_eq!(
                evaluate(&policy, &state, &event, now),
                (outcome.clone(), next.clone())
            );
            assert!(outcome.next_wakeup.is_none_or(|w| w > now));
            consistent(&next, &open_set(&next));
            state = next;
        }
    }
}

#[test]
fn a_route_without_targets_progresses_through_its_stages_and_sends_nothing() {
    let mut r = route(1, Vec::new());
    r.steps = vec![step(60, Vec::new()), step(60, Vec::new())];
    r.repeat = Some(Repeat {
        every_secs: 60,
        max_repeats: 2,
    });
    let mut sim = Sim::new(PolicySet::routed(vec![r]));
    let k = key(10, "d");
    let first = sim.breach(0, &k, Severity::Warning);
    assert!(first.sends().is_empty());
    assert_eq!(first.next_wakeup, Some(60));
    for t in [60, 120, 180, 240] {
        assert!(sim.tick(t).sends().is_empty());
    }
    assert_eq!(sim.tick(300).next_wakeup, None);
    let cleared = sim.clear(400, &k);
    assert_eq!(
        cleared.suppressions()[0].reason,
        SuppressReason::NeverNotified
    );
}

#[test]
fn routes_with_the_same_id_do_not_break_the_engine() {
    let mut a = route(1, vec![ch(1)]);
    a.continue_matching = true;
    a.steps = vec![step(10, vec![ch(5)])];
    let b = route(1, vec![ch(2)]);
    let mut sim = Sim::new(PolicySet::routed(vec![a, b]));
    let k = key(10, "d");
    let first = sim.breach(0, &k, Severity::Warning);
    assert_eq!(
        first.sends().len(),
        1,
        "the first route of an id is the route, the second is ignored"
    );
    for t in [10, 20, 30] {
        sim.tick(t);
    }
    assert!(!sim.clear(40, &k).sends().is_empty());
    assert!(sim.state.alerts.is_empty());
}

#[test]
fn a_busy_group_of_a_thousand_alerts_flushes_as_one_digest_per_target() {
    let mut r = route(1, vec![ch(1), ch(2)]);
    r.grouping = Some(Grouping {
        group_by: vec!["env".to_string()],
        wait_secs: 30,
    });
    let mut sim = Sim::new(PolicySet::routed(vec![r]));
    for rule in 0..1_000u128 {
        let k = key(1_000 + rule, "d");
        sim.at(
            rule as i64 / 100,
            Event::Breach(alert_with(&k, Severity::Warning, &[("env", "prod")])),
        );
    }
    let flush = sim.tick(60);
    let sends = flush.sends();
    assert_eq!(sends.len(), 2);
    assert!(
        sends
            .iter()
            .all(|n| n.kind == NoticeKind::Digest && n.keys.len() == 1_000)
    );
    assert!(sim.state.groups.is_empty());
}

#[test]
fn the_state_does_not_grow_with_repeated_events_for_one_alert() {
    let mut sim = Sim::new(PolicySet::routed(vec![route(1, vec![ch(1)])]));
    let k = key(10, "d");
    for t in 0..3_000 {
        sim.breach(t, &k, Severity::Warning);
    }
    assert_eq!(sim.state.alerts.len(), 1);
    assert_eq!(sim.state.alerts[&k.dedupe_key()].notified.len(), 1);
    assert_eq!(
        sim.history
            .iter()
            .map(|(_, _, o)| o.sends().len())
            .sum::<usize>(),
        1
    );
}

#[test]
fn the_flap_history_of_a_key_is_capped_under_endless_open_clear_cycles() {
    let mut policy = PolicySet::routed(vec![route(1, vec![ch(1)])]);
    policy.flap = Some(FlapConfig {
        window_secs: i64::MAX,
        max_transitions: 5,
    });
    let mut sim = Sim::new(policy);
    let k = key(10, "d");
    for t in 0..1_000 {
        sim.breach(t, &k, Severity::Warning);
        sim.clear(t, &k);
    }
    assert!(sim.state.flaps[&k.dedupe_key()].len() <= MAX_HISTORY);
}

#[test]
fn many_distinct_alerts_clear_independently() {
    let mut sim = Sim::new(PolicySet::routed(vec![route(1, vec![ch(1)])]));
    let mut rng = Lcg(3);
    let mut open = BTreeSet::new();
    for step in 0..3_000 {
        let k = random_key(&mut rng);
        if rng.below(2) == 0 {
            sim.breach(step, &k, Severity::Warning);
            open.insert(k.dedupe_key());
        } else {
            sim.clear(step, &k);
            open.remove(&k.dedupe_key());
        }
        assert_eq!(open_set(&sim.state), open);
    }
}

#[test]
fn unusual_label_text_is_matched_byte_for_byte() {
    let mut r = route(1, vec![ch(1)]);
    r.scope.labels = vec![LabelMatcher {
        name: "zone".to_string(),
        op: LabelOp::Eq("ä\u{0}\n é".to_string()),
    }];
    let mut sim = Sim::new(PolicySet::routed(vec![r]));
    let hit = sim.at(
        0,
        Event::Breach(alert_with(
            &key(10, "a"),
            Severity::Warning,
            &[("zone", "ä\u{0}\n é")],
        )),
    );
    let miss = sim.at(
        0,
        Event::Breach(alert_with(
            &key(10, "b"),
            Severity::Warning,
            &[("zone", "ä\u{0}\n e")],
        )),
    );
    assert_eq!((hit.sends().len(), miss.sends().len()), (1, 0));
}

#[test]
fn the_wire_names_of_the_small_enums_are_pinned() {
    let text = |value: &dyn erased::Json| value.json();
    assert_eq!(text(&Severity::Warning), "\"Warning\"");
    assert_eq!(text(&Severity::Critical), "\"Critical\"");
    assert_eq!(text(&Role::Manager), "\"Manager\"");
    assert_eq!(text(&NoticeKind::Digest), "\"Digest\"");
    assert_eq!(text(&ClearMode::Always), "\"Always\"");
    assert_eq!(text(&Target::Role(Role::Admin)), "{\"Role\":\"Admin\"}");
    assert_eq!(
        text(&Target::Channel(id(5))),
        format!("{{\"Channel\":\"{}\"}}", id(5))
    );
    assert_eq!(text(&SuppressReason::Flapping), "\"Flapping\"");
    assert_eq!(
        text(&SuppressReason::Silenced(id(2))),
        format!("{{\"Silenced\":\"{}\"}}", id(2))
    );
    assert_eq!(text(&Mode::Routed), "\"Routed\"");
    assert!(Severity::Warning < Severity::Critical && Role::Owner < Role::Viewer);
}

mod erased {
    use serde::Serialize;

    pub trait Json {
        fn json(&self) -> String;
    }

    impl<T: Serialize> Json for T {
        fn json(&self) -> String {
            serde_json::to_string(self).unwrap()
        }
    }
}

const GOLDEN_STATE: &str = concat!(
    "{\"alerts\":{\"00000000-0000-0000-0000-000000000001/00000000-0000-0000-0000-000000000002/",
    "00000000-0000-0000-0000-00000000000a/d\":{\"key\":{\"cluster\":\"00000000-0000-0000-0000-000000000001\",",
    "\"server\":\"00000000-0000-0000-0000-000000000002\",\"rule\":\"00000000-0000-0000-0000-00000000000a\",",
    "\"dim\":\"d\"},\"labels\":{\"env\":\"prod\"},\"severity\":\"Critical\",\"opened_at\":100,",
    "\"external_flapping\":false,\"acked\":null,\"chains\":[{\"route\":\"00000000-0000-0000-0000-000000000001\",",
    "\"initial\":[{\"Channel\":\"00000000-0000-0000-0000-000000000001\"}],\"sent\":1,\"repeats\":0,",
    "\"last_sent_at\":100,\"due\":400,\"waiting\":null,\"waited\":false,\"block_logged\":false}],",
    "\"notified\":[{\"route\":\"00000000-0000-0000-0000-000000000001\",",
    "\"target\":{\"Channel\":\"00000000-0000-0000-0000-000000000001\"}}]}},",
    "\"groups\":{},\"flaps\":{},\"legacy\":{}}"
);

const GOLDEN_LEGACY: &str = concat!(
    "{\"mode\":{\"LegacyCooldown\":{\"cooldown_secs\":300,\"target\":{\"Selection\":\"ID\"},",
    "\"notify_resolved\":true}},\"routes\":[],\"silences\":[],\"flap\":null}"
);

#[test]
fn the_stored_form_of_the_legacy_policy_is_pinned() {
    let text =
        serde_json::to_string(&PolicySet::legacy_cooldown(300, Target::Selection(id(9)))).unwrap();
    let expected = GOLDEN_LEGACY.replace("ID", &id(9).to_string());
    assert_eq!(text, expected);
}

#[test]
fn the_stored_form_of_a_state_after_one_breach_is_pinned() {
    let mut r = route(1, vec![ch(1)]);
    r.steps = vec![step(300, vec![ch(2)])];
    let mut sim = Sim::new(PolicySet::routed(vec![r]));
    let critical = alert_with(&key(10, "d"), Severity::Critical, &[("env", "prod")]);
    sim.at(100, Event::Breach(critical));
    assert_eq!(serde_json::to_string(&sim.state).unwrap(), GOLDEN_STATE);
}
