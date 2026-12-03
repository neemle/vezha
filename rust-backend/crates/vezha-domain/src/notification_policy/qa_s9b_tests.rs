//! QA of S9b: the held clear at its edges, the identity of a notice, the bounded group key. Hand-written scenarios and
//! two properties; the defect the identity test reproduces is asserted only with `QA_S9B_DEFECTS=1` (it prints what it
//! finds either way).
use super::fixtures_tests::*;
use super::*;
use std::collections::BTreeSet;

fn defects_wanted() -> bool {
    std::env::var("QA_S9B_DEFECTS").as_deref() == Ok("1")
}

fn silenced(start: Secs, end: Secs, n: u128) -> Silence {
    silence(n, start, end)
}

fn clears(outcome: &Outcome) -> Vec<Notice> {
    let sent = outcome.sends();
    let ended = sent.into_iter().filter(|n| n.kind == NoticeKind::Clear);
    ended.cloned().collect()
}

fn has_reason(outcome: &Outcome, reason: SuppressReason) -> bool {
    outcome
        .suppressions()
        .iter()
        .any(|held| held.reason == reason)
}

type Row = (Secs, NoticeKind, Severity, u32, String);

fn identity_rows(sim: &Sim) -> Vec<Row> {
    let row = |(at, n): &(Secs, Notice)| (*at, n.kind, n.severity, n.step, notice_identity(n));
    sim.sends_so_far().iter().map(row).collect()
}

/// The notices whose identity an earlier notice already had.
fn sharing_an_identity(rows: &[Row]) -> Vec<(Secs, NoticeKind, Severity, u32)> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut shared = Vec::new();
    for (at, kind, severity, step, identity) in rows {
        if !seen.insert(identity.as_str()) {
            shared.push((*at, *kind, *severity, *step));
        }
    }
    shared
}

#[test]
fn the_identity_of_a_notice_tells_the_first_alert_notice_from_the_one_after_an_upgrade() {
    let mut route = route(1, vec![ch(1)]);
    route.repeat = Some(Repeat {
        every_secs: 60,
        max_repeats: 2,
    });
    let mut sim = Sim::new(PolicySet::routed(vec![route]));
    let k = key(10, "d");
    sim.breach(100, &k, Severity::Warning);
    sim.tick(161);
    sim.breach(170, &k, Severity::Critical);
    sim.tick(231);
    let rows = identity_rows(&sim);
    let shared = sharing_an_identity(&rows);
    eprintln!(
        "IDENTITY: {} notices of one alert episode, {} share an identity with an earlier one: {shared:?}",
        rows.len(),
        shared.len()
    );
    if defects_wanted() {
        assert!(
            shared.is_empty(),
            "two different notices of one alert share an identity: {shared:?}"
        );
    }
}

fn two_silences_policy() -> PolicySet {
    let mut policy = PolicySet::routed(vec![route(1, vec![ch(1), ch(2)])]);
    policy.silences = vec![silenced(50, 300, 7), silenced(250, 500, 8)];
    policy
}

#[test]
fn two_silences_hold_a_clear_until_the_later_one_ends_and_it_goes_out_once() {
    let mut sim = Sim::new(two_silences_policy());
    let k = key(10, "d");
    sim.breach(10, &k, Severity::Warning);
    let held = sim.clear(260, &k);
    assert!(clears(&held).is_empty());
    assert_eq!(
        held.next_wakeup,
        Some(300),
        "the earliest end among the covering silences"
    );
    let middle = sim.tick(300);
    assert!(
        clears(&middle).is_empty(),
        "the second silence still covers"
    );
    assert_eq!(middle.next_wakeup, Some(500));
    assert_eq!(clears(&sim.tick(500)).len(), 2);
    assert!(clears(&sim.tick(501)).is_empty());
    assert!(clears(&sim.tick(100_000)).is_empty());
    assert!(sim.state.held_clears.is_empty());
}

#[test]
fn a_held_clear_is_sent_by_the_next_evaluation_when_the_policy_lost_the_silence() {
    let mut policy = PolicySet::routed(vec![route(1, vec![ch(1)])]);
    policy.silences = vec![silenced(50, 5_000, 7)];
    let mut sim = Sim::new(policy);
    let k = key(10, "d");
    sim.breach(10, &k, Severity::Warning);
    sim.clear(100, &k);
    assert_eq!(sim.state.held_clears.len(), 1);
    sim.policy.silences.clear();
    let after = sim.tick(101);
    assert_eq!(
        clears(&after).len(),
        1,
        "the silence is gone: the clear goes out at the next evaluation"
    );
    assert!(sim.state.held_clears.is_empty());
    assert_eq!(after.next_wakeup, None);
}

#[test]
fn a_silence_that_has_not_started_holds_nothing_and_one_that_ends_at_now_holds_nothing() {
    let mut policy = PolicySet::routed(vec![route(1, vec![ch(1)])]);
    policy.silences = vec![silenced(200, 400, 7)];
    let mut sim = Sim::new(policy);
    let k = key(10, "d");
    sim.breach(10, &k, Severity::Warning);
    assert_eq!(
        clears(&sim.clear(100, &k)).len(),
        1,
        "the silence starts later"
    );
    let k2 = key(11, "d");
    sim.breach(150, &k2, Severity::Warning);
    assert!(clears(&sim.clear(350, &k2)).is_empty());
    let exact = sim.tick(400);
    assert_eq!(
        clears(&exact).len(),
        1,
        "start <= now < end: at the end it no longer covers"
    );
}

fn silenced_from_the_start() -> Sim {
    let mut policy = PolicySet::routed(vec![route(1, vec![ch(1)])]);
    policy.silences = vec![silenced(50, 9_000, 7)];
    Sim::new(policy)
}

#[test]
fn a_cleared_alert_that_opens_again_drops_its_held_clear() {
    let mut sim = silenced_from_the_start();
    let k = key(10, "d");
    sim.breach(10, &k, Severity::Warning);
    sim.clear(100, &k);
    assert_eq!(sim.state.held_clears.len(), 1);
    let again = sim.breach(120, &k, Severity::Warning);
    assert!(has_reason(&again, SuppressReason::Superseded));
    assert!(sim.state.held_clears.is_empty());
}

#[test]
fn the_episode_that_opened_inside_the_silence_was_never_heard_so_it_holds_no_clear() {
    let mut sim = silenced_from_the_start();
    let k = key(10, "d");
    sim.breach(10, &k, Severity::Warning);
    sim.clear(100, &k);
    sim.breach(120, &k, Severity::Warning);
    let nobody_told = sim.clear(130, &k);
    assert!(has_reason(&nobody_told, SuppressReason::NeverNotified));
    assert!(sim.state.held_clears.is_empty());
}

#[test]
fn the_wake_up_of_a_held_clear_follows_a_silence_that_is_scoped_by_labels() {
    let mut policy = PolicySet::routed(vec![route(1, vec![ch(1)])]);
    let mut scoped = silenced(50, 800, 7);
    scoped.scope = Scope {
        labels: vec![LabelMatcher {
            name: "env".to_string(),
            op: LabelOp::Eq("prod".to_string()),
        }],
        ..Scope::default()
    };
    policy.silences = vec![scoped];
    let mut sim = Sim::new(policy);
    let k = key(10, "d");
    sim.at(
        10,
        Event::Breach(alert_with(&k, Severity::Warning, &[("env", "prod")])),
    );
    let held = sim.clear(100, &k);
    assert!(clears(&held).is_empty());
    assert_eq!(
        held.next_wakeup,
        Some(800),
        "the scheduler is asked to come back when the silence ends"
    );
    assert_eq!(clears(&sim.tick(800)).len(), 1);
}

#[test]
fn an_acknowledged_alert_that_clears_inside_a_silence_still_tells_who_was_told() {
    let mut policy = PolicySet::routed(vec![route(1, vec![ch(1), ch(2)])]);
    policy.silences = vec![silenced(100, 200, 7)];
    let mut sim = Sim::new(policy);
    let k = key(10, "d");
    sim.breach(10, &k, Severity::Critical);
    sim.ack(20, &k);
    sim.clear(120, &k);
    assert_eq!(clears(&sim.tick(200)).len(), 2);
}

#[test]
fn a_flap_does_not_hold_the_clear_of_someone_who_was_told() {
    let mut policy = PolicySet::routed(vec![route(1, vec![ch(1)])]);
    policy.flap = Some(FlapConfig {
        window_secs: 1_000,
        max_transitions: 2,
    });
    let mut sim = Sim::new(policy);
    let k = key(10, "d");
    sim.breach(10, &k, Severity::Warning);
    assert_eq!(clears(&sim.clear(20, &k)).len(), 1);
}

fn long_value(tail: &str) -> String {
    format!("{}{}", "x".repeat(700), tail)
}

/// Values that spell alike: short and long, with quotes and escapes, absent and empty.
fn label_pool() -> Vec<Option<String>> {
    let some = |text: &str| Some(text.to_string());
    vec![
        None,
        some(""),
        some("a"),
        some("a\""),
        some("a\\\""),
        some("b"),
        Some(long_value("1")),
        Some(long_value("2")),
        Some(long_value("1\"")),
        Some(format!("{}\"", "x".repeat(701))),
    ]
}

fn labels_of(a: &Option<String>, b: &Option<String>) -> Vec<(&'static str, String)> {
    let named = [("a", a), ("b", b)];
    named
        .into_iter()
        .filter_map(|(name, value)| value.clone().map(|text| (name, text)))
        .collect()
}

fn grouped_by_a_and_b() -> Sim {
    let mut route = route(1, vec![ch(1)]);
    route.grouping = Some(Grouping {
        group_by: vec!["a".to_string(), "b".to_string()],
        wait_secs: 100,
    });
    Sim::new(PolicySet::routed(vec![route]))
}

/// The group key is an injective function of the grouping labels, short or hashed.
#[test]
fn the_group_key_tells_two_label_tuples_apart_in_the_short_and_in_the_hashed_regime() {
    let mut rng = Lcg(0xBEEF);
    let pool = label_pool();
    for _ in 0..300 {
        let mut sim = grouped_by_a_and_b();
        let mut tuples: BTreeSet<(Option<String>, Option<String>)> = BTreeSet::new();
        for n in 0..(2 + rng.below(8)) {
            let a = pool[rng.below(pool.len() as u64) as usize].clone();
            let b = pool[rng.below(pool.len() as u64) as usize].clone();
            let owned = labels_of(&a, &b);
            let pairs: Vec<(&str, &str)> = owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let k = key(10 + n as u128, "d");
            sim.at(5, Event::Breach(alert_with(&k, Severity::Warning, &pairs)));
            tuples.insert((a, b));
        }
        assert_eq!(
            sim.state.groups.len(),
            tuples.len(),
            "one group per distinct tuple of the grouping labels"
        );
        let limit = 36 + 1 + MAX_GROUP_KEY_VALUES_BYTES.max(71);
        assert!(sim.state.groups.keys().all(|key| key.len() <= limit));
    }
}
