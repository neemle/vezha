//! The pure half of the policy evaluator (VEZHA-208 S9b): tick first, a feed that writes nothing, what the log
//! keeps, the rows a change writes and deletes, and the maintenance pass. Hand-written expectations over the real
//! engine.

use std::collections::BTreeMap;

use uuid::Uuid;
use vezha_domain::notification_policy::{
    Alert, AlertKey, AlertState, Decision, EscalationStep, Event, FlapConfig, LegacyIncident,
    NoticeKind, PolicySet, PolicyState, Recorded, Role, Route, Secs, Severity, Silence,
    SuppressReason, Target, alert_wakeup, evaluate_owned, group_wakeup, held_clear_wakeup,
};

use crate::policy_plan::{plan_event, plan_full_tick};
use crate::policy_repo::{LEGACY_RETENTION_SECS, Row, StateSlice};

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn key(rule: u128, dim: &str) -> AlertKey {
    AlertKey {
        cluster: id(1),
        server: id(2),
        rule: id(rule),
        dim: dim.to_string(),
    }
}

fn breach(key: &AlertKey, severity: Severity) -> Event {
    Event::Breach(Alert {
        key: key.clone(),
        severity,
        labels: BTreeMap::new(),
        flapping: false,
    })
}

fn escalating() -> PolicySet {
    let mut route = Route::new(id(1), vec![Target::Channel(id(11))]);
    route.steps = vec![EscalationStep {
        delay_secs: 120,
        targets: vec![Target::Role(Role::Admin)],
    }];
    PolicySet::routed(vec![route])
}

fn rows<T: Clone>(
    from: &BTreeMap<String, T>,
    wake: impl Fn(&T) -> Option<Secs>,
) -> BTreeMap<String, Row<T>> {
    from.iter()
        .map(|(key, value)| {
            let row = Row {
                value: value.clone(),
                wake_at: wake(value),
            };
            (key.clone(), row)
        })
        .collect()
}

/// The rows of `state` as a store would hold them after a commit at `now`, at `version`.
fn slice_of(policy: &PolicySet, state: &PolicyState, version: i64, now: Secs) -> StateSlice {
    let mut slice = StateSlice {
        version,
        alerts: rows(&state.alerts, |a: &AlertState| {
            alert_wakeup(policy, state, a, now)
        }),
        groups: rows(&state.groups, group_wakeup),
        flaps: rows(&state.flaps, |_| None),
        legacy: rows(&state.legacy, |_| None),
        held_clears: rows(&state.held_clears, |h| held_clear_wakeup(policy, h, now)),
        ..StateSlice::default()
    };
    let wakes = slice
        .alerts
        .values()
        .filter_map(|row| row.wake_at)
        .chain(slice.groups.values().filter_map(|row| row.wake_at))
        .chain(slice.held_clears.values().filter_map(|row| row.wake_at));
    slice.wakeup = wakes.min();
    slice
}

fn after_breach(policy: &PolicySet, k: &AlertKey, now: Secs) -> StateSlice {
    let (_, state) = evaluate_owned(
        policy,
        PolicyState::default(),
        &breach(k, Severity::Critical),
        now,
    );
    slice_of(policy, &state, 1, now)
}

fn sent_kinds(decisions: &[Decision]) -> Vec<NoticeKind> {
    decisions
        .iter()
        .filter_map(|decision| match decision {
            Decision::Send(notice) => Some(notice.kind),
            _ => None,
        })
        .collect()
}

fn ack(k: &AlertKey) -> Event {
    Event::Ack {
        key: k.clone(),
        by: vezha_domain::notification_policy::AckSource::User(id(77)),
    }
}

#[test]
fn a_step_that_fell_due_goes_out_before_an_acknowledgement_that_arrives_after_it() {
    let policy = escalating();
    let k = key(10, "d");
    let slice = after_breach(&policy, &k, 0);
    assert_eq!(slice.wakeup, Some(120));
    let plan = plan_event(&policy, &slice, &ack(&k), 150);
    assert_eq!(
        sent_kinds(&plan.decisions),
        vec![NoticeKind::Escalation],
        "the page that was due at 120 is sent, then the acknowledgement stops the rest"
    );
    assert!(plan.decisions.iter().any(|d| matches!(
        d,
        Decision::Record {
            what: Recorded::Acknowledged(_),
            ..
        }
    )));
    assert_eq!(plan.change.outbox.len(), 1);
    let acked = &plan.change.alerts.upsert[0];
    assert!(acked.value.acked.is_some());
    assert_eq!(
        acked.wake_at, None,
        "an acknowledged alert waits for nothing"
    );
}

#[test]
fn a_step_due_at_the_very_second_of_the_acknowledgement_goes_out_first() {
    let policy = escalating();
    let k = key(10, "d");
    let slice = after_breach(&policy, &k, 0);
    let plan = plan_event(&policy, &slice, &ack(&k), 120);
    assert_eq!(sent_kinds(&plan.decisions), vec![NoticeKind::Escalation]);
    let early = plan_event(&policy, &slice, &ack(&k), 119);
    assert!(sent_kinds(&early.decisions).is_empty());
}

#[test]
fn without_a_stored_wake_up_the_engine_would_cancel_the_due_step_which_is_why_the_tick_is_first() {
    let policy = escalating();
    let k = key(10, "d");
    let mut slice = after_breach(&policy, &k, 0);
    slice.wakeup = None;
    let plan = plan_event(&policy, &slice, &ack(&k), 150);
    assert!(
        sent_kinds(&plan.decisions).is_empty(),
        "the S9a finding F-5, pinned"
    );
}

#[test]
fn a_tick_first_is_not_made_when_nothing_is_due_yet_or_for_a_tick_itself() {
    let policy = escalating();
    let k = key(10, "d");
    let slice = after_breach(&policy, &k, 0);
    let early = plan_event(&policy, &slice, &ack(&k), 119);
    assert!(sent_kinds(&early.decisions).is_empty());
    let tick = plan_event(&policy, &slice, &Event::Tick, 150);
    assert_eq!(
        sent_kinds(&tick.decisions),
        vec![NoticeKind::Escalation],
        "one send, not two"
    );
}

#[test]
fn a_breach_that_is_already_known_writes_nothing() {
    let policy = escalating();
    let k = key(10, "d");
    let slice = after_breach(&policy, &k, 0);
    for now in [1, 50, 119] {
        let plan = plan_event(&policy, &slice, &breach(&k, Severity::Critical), now);
        assert!(plan.decisions.is_empty());
        assert!(
            plan.change.is_empty(),
            "a level-triggered feed costs reads only, at {now}"
        );
    }
}

#[test]
fn a_clear_that_finds_nothing_and_an_ack_of_nothing_are_not_logged() {
    let policy = escalating();
    let k = key(10, "d");
    let empty = StateSlice::default();
    for event in [Event::Clear(k.clone()), ack(&k)] {
        let plan = plan_event(&policy, &empty, &event, 5);
        assert!(matches!(
            plan.decisions.as_slice(),
            [Decision::Suppress(held)] if held.reason == SuppressReason::NotActive
        ));
        assert!(plan.change.is_empty(), "{event:?}");
    }
    let slice = after_breach(&policy, &k, 0);
    let first = plan_event(&policy, &slice, &ack(&k), 10);
    let (_, acked) = evaluate_owned(&policy, slice.state(), &ack(&k), 10);
    let again = plan_event(&policy, &slice_of(&policy, &acked, 2, 10), &ack(&k), 11);
    assert!(
        again.change.log.is_empty(),
        "already acknowledged is not logged"
    );
    assert_eq!(first.change.log.len(), 1);
    assert_eq!(first.change.log[0].word, "acknowledged");
}

fn silence_between(start: Secs, end: Secs) -> Silence {
    Silence {
        id: id(7),
        creator: id(9),
        created_at: 0,
        comment: String::new(),
        scope: Default::default(),
        start,
        end,
        recurrence: None,
    }
}

#[test]
fn the_log_keeps_what_happened_and_why_a_notice_was_held() {
    let mut policy = escalating();
    policy.silences.push(silence_between(0, 1_000));
    let k = key(10, "d");
    let event = breach(&k, Severity::Warning);
    let plan = plan_event(&policy, &StateSlice::default(), &event, 5);
    let log = &plan.change.log;
    let words: Vec<(&str, &str)> = log
        .iter()
        .map(|entry| (entry.word.as_str(), entry.alert.as_str()))
        .collect();
    let name = k.dedupe_key();
    let expected = vec![("opened", name.as_str()), ("suppressed", name.as_str())];
    assert_eq!(words, expected);
    assert!(log.iter().all(|entry| entry.at == 5));
    assert!(
        plan.change.outbox.is_empty(),
        "nothing is sent inside a silence"
    );
    assert_eq!(
        plan.change.alerts.upsert[0].wake_at,
        Some(1_000),
        "the row wakes when the silence ends"
    );
}

#[test]
fn the_outbox_holds_every_send_in_order_with_the_identity_of_its_notice() {
    let policy = escalating();
    let k = key(10, "d");
    let slice = after_breach(&policy, &k, 0);
    let plan = plan_event(&policy, &slice, &Event::Tick, 120);
    assert_eq!(plan.change.outbox.len(), 1);
    let new = &plan.change.outbox[0];
    assert_eq!(
        new.identity,
        vezha_domain::notification_policy::notice_identity(&new.notice)
    );
    assert_eq!(new.notice.kind, NoticeKind::Escalation);
    assert_eq!(new.notice.target, Target::Role(Role::Admin));
}

#[test]
fn a_cleared_alert_is_deleted_and_an_unchanged_row_is_not_written() {
    let policy = escalating();
    let (a, b) = (key(10, "a"), key(11, "b"));
    let (_, one) = evaluate_owned(
        &policy,
        PolicyState::default(),
        &breach(&a, Severity::Warning),
        0,
    );
    let (_, both) = evaluate_owned(&policy, one, &breach(&b, Severity::Warning), 1);
    let slice = slice_of(&policy, &both, 3, 1);
    let plan = plan_event(&policy, &slice, &Event::Clear(a.clone()), 10);
    assert_eq!(plan.change.alerts.delete, vec![a.dedupe_key()]);
    assert!(
        plan.change.alerts.upsert.is_empty(),
        "the other alert is untouched"
    );
    assert_eq!(plan.change.expected_version, 3);
    assert_eq!(plan.change.now, 10);
    assert!(!plan.change.full_tick_done);
}

#[test]
fn a_stored_wake_up_that_no_longer_matches_is_corrected_though_the_value_is_the_same() {
    let policy = escalating();
    let k = key(10, "d");
    let mut slice = after_breach(&policy, &k, 0);
    for row in slice.alerts.values_mut() {
        row.wake_at = Some(5);
    }
    let plan = plan_event(&policy, &slice, &breach(&k, Severity::Critical), 50);
    assert!(plan.decisions.is_empty());
    assert_eq!(plan.change.alerts.upsert.len(), 1);
    assert_eq!(plan.change.alerts.upsert[0].wake_at, Some(120));
    assert_eq!(
        plan.change.alerts.upsert[0].value,
        slice.alerts[&k.dedupe_key()].value
    );
}

#[test]
fn a_policy_change_moves_the_wake_up_of_a_row_the_full_tick_recomputes() {
    let mut policy = escalating();
    let k = key(10, "d");
    let slice = after_breach(&policy, &k, 0);
    policy.silences.push(silence_between(100, 5_000));
    let plan = plan_full_tick(&policy, &slice_with_full(slice), 130);
    let row = &plan.change.alerts.upsert[0];
    assert_eq!(
        row.wake_at,
        Some(5_000),
        "the step due at 120 is held until the silence ends"
    );
    assert!(plan.change.full_tick_done);
    assert!(plan.change.alerts.upsert.len() == 1 && plan.change.outbox.is_empty());
}

fn slice_with_full(mut slice: StateSlice) -> StateSlice {
    slice.full = true;
    slice
}

fn incident(started_at: Secs, ended: bool) -> LegacyIncident {
    LegacyIncident {
        started_at,
        severity: Severity::Warning,
        ended,
    }
}

/// Three legacy incident lists (one ended over a week before `now`, one a little less, one open) and two flap
/// histories.
fn old_state(now: Secs) -> PolicyState {
    let week = i64::from(LEGACY_RETENTION_SECS);
    let mut state = PolicyState::default();
    let old = vec![incident(now - week - 1, true)];
    state.legacy.insert("old".into(), old);
    let recent = vec![incident(now - week + 100, true)];
    state.legacy.insert("recent".into(), recent);
    state.legacy.insert("open".into(), vec![incident(0, false)]);
    state.flaps.insert("stale".into(), vec![now - 601]);
    state.flaps.insert("live".into(), vec![now - 10]);
    state
}

#[test]
fn the_full_tick_forgets_what_only_a_tick_forgets() {
    let policy = PolicySet {
        flap: Some(FlapConfig {
            window_secs: 600,
            max_transitions: 3,
        }),
        ..PolicySet::routed(Vec::new())
    };
    let now = 10 * 86_400;
    let slice = slice_with_full(slice_of(&policy, &old_state(now), 4, now));
    let plan = plan_full_tick(&policy, &slice, now);
    assert_eq!(
        plan.change.legacy.delete,
        vec!["old".to_string()],
        "an incident that ended over a week ago"
    );
    assert!(plan.change.legacy.upsert.is_empty());
    assert_eq!(plan.change.flaps.delete, vec!["stale".to_string()]);
    assert!(plan.change.full_tick_done);
    assert_eq!(plan.change.expected_version, 4);
    assert!(plan.decisions.is_empty());
}

#[test]
fn a_legacy_event_touches_only_the_legacy_rows_of_its_key() {
    let legacy = PolicySet::legacy_cooldown(300, Target::Selection(id(50)));
    let k = key(10, "d");
    let plan = plan_event(
        &legacy,
        &StateSlice::default(),
        &breach(&k, Severity::Warning),
        100,
    );
    assert_eq!(sent_kinds(&plan.decisions), vec![NoticeKind::Alert]);
    assert_eq!(plan.change.legacy.upsert.len(), 1);
    assert!(plan.change.alerts.is_empty() && plan.change.groups.is_empty());
    assert!(plan.change.held_clears.is_empty() && plan.change.flaps.is_empty());
    assert_eq!(plan.change.legacy.upsert[0].wake_at, None);
    assert_eq!(plan.change.outbox.len(), 1);
    assert!(
        plan.change.log.is_empty(),
        "the legacy policy records nothing"
    );
}
