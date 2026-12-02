//! QA of S9a: hand-written scenarios for what the random streams reach only by luck (a held notice at the edges of a
//! silence, a silence made after the event, overlapping silences, the cost of a severity upgrade, a late event, a
//! stored state that gains a field) and the weekly windows against the interval model.
use super::qa_props_tests::{Rng, T0, model_covers, uuid};
use super::*;
use std::collections::BTreeMap;

fn chan(n: u128) -> Target {
    Target::Channel(uuid(n))
}

fn key(rule: u128) -> AlertKey {
    AlertKey {
        cluster: uuid(1),
        server: uuid(2),
        rule: uuid(rule),
        dim: String::new(),
    }
}

fn breach(rule: u128, severity: Severity) -> Event {
    Event::Breach(Alert {
        key: key(rule),
        severity,
        labels: BTreeMap::new(),
        flapping: false,
    })
}

fn ack(rule: u128) -> Event {
    Event::Ack {
        key: key(rule),
        by: AckSource::User(uuid(7)),
    }
}

fn silence(id: u128, created_at: Secs, start: Secs, end: Secs) -> Silence {
    Silence {
        id: uuid(5000 + id),
        creator: uuid(9),
        created_at,
        comment: String::new(),
        scope: Scope::default(),
        start,
        end,
        recurrence: None,
    }
}

fn escalating(delay: i64) -> Route {
    let mut route = Route::new(uuid(1000), vec![chan(1)]);
    route.steps = vec![EscalationStep {
        delay_secs: delay,
        targets: vec![chan(2)],
    }];
    route
}

struct Run {
    policy: PolicySet,
    state: PolicyState,
    sends: Vec<(Secs, NoticeKind, Target)>,
    suppressed: Vec<(Secs, SuppressReason)>,
    wake: Option<Secs>,
}

impl Run {
    fn new(policy: PolicySet) -> Self {
        Run {
            policy,
            state: PolicyState::default(),
            sends: Vec::new(),
            suppressed: Vec::new(),
            wake: None,
        }
    }

    fn at(&mut self, now: Secs, event: Event) {
        let held = std::mem::take(&mut self.state);
        let (outcome, state) = evaluate_owned(&self.policy, held, &event, now);
        self.state = state;
        self.wake = outcome.next_wakeup;
        for notice in outcome.sends() {
            self.sends.push((now, notice.kind, notice.target.clone()));
        }
        for held in outcome.suppressions() {
            self.suppressed.push((now, held.reason));
        }
    }

    fn times_of(&self, kind: NoticeKind, target: &Target) -> Vec<Secs> {
        let same = |(_, k, t): &&(Secs, NoticeKind, Target)| *k == kind && t == target;
        self.sends.iter().filter(same).map(|s| s.0).collect()
    }
}

fn silenced_policy(start: Secs, end: Secs) -> PolicySet {
    let mut policy = PolicySet::routed(vec![escalating(100)]);
    policy.silences = vec![silence(0, 0, start, end)];
    policy
}

fn tick_schedule(rng: &mut Rng, from: Secs, to: Secs) -> Vec<Secs> {
    let mut times: Vec<Secs> = (0..rng.below(12))
        .map(|_| from + rng.below((to - from) as u64) as i64)
        .collect();
    times.extend([to, to + 1, to + 5_000]);
    times.sort_unstable();
    times
}

fn held_sweep_case(breach_at: Secs, seed: u64) {
    let (start, end) = (1_000, 2_000);
    let mut run = Run::new(silenced_policy(start, end));
    let mut rng = Rng(seed * 7 + breach_at as u64 + 1);
    run.at(breach_at, breach(1, Severity::Critical));
    for at in tick_schedule(&mut rng, breach_at, end + 300) {
        run.at(at, Event::Tick);
    }
    held_sweep_verdict(&run, breach_at, seed);
}

fn held_sweep_verdict(run: &Run, breach_at: Secs, seed: u64) {
    let (start, end) = (1_000, 2_000);
    let alert = run.times_of(NoticeKind::Alert, &chan(1));
    let escalation = run.times_of(NoticeKind::Escalation, &chan(2));
    assert_eq!(
        (alert.len(), escalation.len()),
        (1, 1),
        "breach {breach_at} seed {seed}: {:?}",
        run.sends
    );
    assert!(
        run.sends.iter().all(|(at, ..)| !(start..end).contains(at)),
        "{:?}",
        run.sends
    );
    let inside = (start..end).contains(&breach_at);
    assert!(
        inside || alert[0] == breach_at,
        "breach {breach_at} sent at {}",
        alert[0]
    );
    assert!(
        !inside || alert[0] >= end,
        "breach {breach_at} sent at {}",
        alert[0]
    );
    assert!(escalation[0] >= alert[0] + 100, "{:?}", run.sends);
}

#[test]
fn a_notice_held_by_a_silence_goes_out_exactly_once_whatever_the_ticks_and_the_breach_time() {
    for breach_at in [990, 999, 1_000, 1_001, 1_500, 1_999, 2_000, 2_001] {
        (0..60).for_each(|seed| held_sweep_case(breach_at, seed));
    }
}

#[test]
fn ticks_at_the_announced_wake_ups_deliver_the_held_notice_exactly_at_the_end_of_the_silence() {
    let mut run = Run::new(silenced_policy(1_000, 2_000));
    run.at(1_500, breach(1, Severity::Warning));
    assert_eq!(run.wake, Some(2_000));
    run.at(2_000, Event::Tick);
    assert_eq!(run.times_of(NoticeKind::Alert, &chan(1)), vec![2_000]);
    assert_eq!(run.wake, Some(2_100));
    run.at(2_100, Event::Tick);
    assert_eq!(run.times_of(NoticeKind::Escalation, &chan(2)), vec![2_100]);
    assert_eq!(run.wake, None);
}

#[test]
fn a_silence_made_after_the_event_holds_a_step_that_is_not_yet_sent_and_not_one_that_is() {
    let mut run = Run::new(PolicySet::routed(vec![escalating(100)]));
    run.at(0, breach(1, Severity::Warning));
    run.policy.silences = vec![silence(0, 50, 60, 300)];
    run.at(100, Event::Tick);
    assert_eq!(
        run.times_of(NoticeKind::Escalation, &chan(2)),
        Vec::<Secs>::new()
    );
    assert_eq!(run.wake, Some(300));
    run.at(300, Event::Tick);
    run.at(400, Event::Tick);
    assert_eq!(run.times_of(NoticeKind::Alert, &chan(1)), vec![0]);
    assert_eq!(run.times_of(NoticeKind::Escalation, &chan(2)), vec![300]);
}

#[test]
fn overlapping_silences_hold_one_step_once_and_release_it_after_the_last_one() {
    let mut policy = PolicySet::routed(vec![escalating(100)]);
    policy.silences = vec![silence(1, 2, 150, 400), silence(0, 1, 100, 200)];
    let mut run = Run::new(policy);
    run.at(20, breach(1, Severity::Warning));
    run.at(120, Event::Tick);
    assert_eq!(
        run.suppressed,
        vec![(120, SuppressReason::Silenced(uuid(5000)))]
    );
    assert_eq!(run.wake, Some(200));
    run.at(200, Event::Tick);
    assert_eq!(run.suppressed.len(), 1);
    assert_eq!(run.wake, Some(400));
    run.at(400, Event::Tick);
    assert_eq!(run.times_of(NoticeKind::Escalation, &chan(2)), vec![400]);
}

fn alerts_of(run: &Run) -> usize {
    run.times_of(NoticeKind::Alert, &chan(1)).len()
}

#[test]
fn a_worse_severity_notifies_again_once_per_episode_and_cancels_an_acknowledgement() {
    let mut run = Run::new(PolicySet::routed(vec![escalating(60)]));
    run.at(0, breach(1, Severity::Warning));
    run.at(10, ack(1));
    run.at(20, breach(1, Severity::Critical));
    assert_eq!(alerts_of(&run), 2);
    for (index, severity) in [Severity::Warning, Severity::Critical]
        .iter()
        .cycle()
        .take(40)
        .enumerate()
    {
        run.at(30 + index as i64, breach(1, *severity));
    }
    assert_eq!(alerts_of(&run), 2);
}

fn cycles(policy: PolicySet) -> usize {
    let mut run = Run::new(policy);
    for cycle in 0..20 {
        let at = cycle * 10;
        run.at(at, breach(1, Severity::Warning));
        run.at(at + 1, breach(1, Severity::Critical));
        run.at(at + 2, Event::Clear(key(1)));
    }
    alerts_of(&run)
}

#[test]
fn an_open_worsen_clear_cycle_notifies_twice_per_cycle_and_the_flap_detector_bounds_it() {
    let plain = PolicySet::routed(vec![escalating(60)]);
    assert_eq!(cycles(plain), 40);
    let mut flapping = PolicySet::routed(vec![escalating(60)]);
    flapping.flap = Some(FlapConfig {
        window_secs: 600,
        max_transitions: 3,
    });
    assert!(cycles(flapping) <= 6);
}

#[test]
fn a_step_that_fell_due_before_an_acknowledgement_that_arrives_late_is_sent_first_when_the_caller_ticks_first()
 {
    let mut run = Run::new(PolicySet::routed(vec![escalating(100)]));
    run.at(0, breach(1, Severity::Warning));
    run.at(5_000, Event::Tick);
    run.at(5_000, ack(1));
    assert_eq!(run.times_of(NoticeKind::Escalation, &chan(2)), vec![5_000]);
}

#[test]
fn an_acknowledgement_that_arrives_after_a_step_fell_due_cancels_it_when_the_caller_does_not_tick_first()
 {
    let mut run = Run::new(PolicySet::routed(vec![escalating(100)]));
    run.at(0, breach(1, Severity::Warning));
    run.at(5_000, ack(1));
    assert!(run.times_of(NoticeKind::Escalation, &chan(2)).is_empty());
    assert_eq!(run.wake, None);
}

#[test]
fn an_acknowledged_alert_found_in_a_group_at_the_flush_is_not_sent_even_from_a_stored_state() {
    let mut route = escalating(100);
    route.grouping = Some(Grouping {
        group_by: Vec::new(),
        wait_secs: 30,
    });
    let mut run = Run::new(PolicySet::routed(vec![route]));
    run.at(0, breach(1, Severity::Warning));
    let held = run.state.alerts.values_mut().next().unwrap();
    held.acked = Some(Ack {
        by: AckSource::User(uuid(7)),
        at: 5,
    });
    run.at(30, Event::Tick);
    run.at(10_000, Event::Tick);
    assert!(run.sends.is_empty(), "{:?}", run.sends);
}

#[test]
fn the_notified_list_of_an_alert_holds_each_target_once_however_many_repeats_go_out() {
    let mut route = escalating(60);
    route.repeat = Some(Repeat {
        every_secs: 60,
        max_repeats: 50,
    });
    let mut run = Run::new(PolicySet::routed(vec![route]));
    run.at(0, breach(1, Severity::Warning));
    (1..=60).for_each(|minute| run.at(minute * 60, Event::Tick));
    assert_eq!(run.times_of(NoticeKind::Repeat, &chan(2)).len(), 50);
    assert_eq!(run.state.alerts.values().next().unwrap().notified.len(), 2);
}

#[test]
fn the_flap_history_keeps_exactly_256_transitions_the_newest_ones() {
    let config = FlapConfig {
        window_secs: 1_000_000,
        max_transitions: 3,
    };
    let mut history = Vec::new();
    for at in 0..300 {
        super::flap::record_transition(&mut history, &config, at);
    }
    assert_eq!(history.len(), 256);
    assert_eq!((history[0], history[255]), (44, 299));
}

fn duplicated_routes() -> PolicySet {
    let mut first = escalating(50);
    first.grouping = Some(Grouping {
        group_by: Vec::new(),
        wait_secs: 30,
    });
    first.continue_matching = true;
    let mut second = Route::new(uuid(1000), vec![chan(3)]);
    second.steps = vec![EscalationStep {
        delay_secs: 50,
        targets: vec![chan(4)],
    }];
    PolicySet::routed(vec![first, second])
}

#[test]
fn two_routes_with_one_id_run_as_one_route_and_leave_no_chain_waiting_for_good() {
    let mut run = Run::new(duplicated_routes());
    run.at(0, breach(1, Severity::Warning));
    for at in [30, 100, 200, 10_000] {
        run.at(at, Event::Tick);
    }
    let waiting = run
        .state
        .alerts
        .values()
        .flat_map(|a| a.chains.iter())
        .filter(|c| c.waiting.is_some());
    assert_eq!(waiting.count(), 0, "{:?}", run.state);
    assert_eq!(run.state.alerts.values().next().unwrap().chains.len(), 1);
    assert!(run.times_of(NoticeKind::Alert, &chan(3)).is_empty());
    assert_eq!(run.times_of(NoticeKind::Alert, &chan(1)), vec![30]);
}

#[test]
fn a_stored_state_ignores_a_field_it_does_not_know_and_an_empty_document_is_an_empty_state() {
    let text = r#"{"alerts":{},"groups":{},"flaps":{},"legacy":{},"added_later":[1,2,3]}"#;
    let state: PolicyState = serde_json::from_str(text).unwrap();
    assert_eq!(state, PolicyState::default());
    let old: PolicyState = serde_json::from_str("{}").unwrap();
    assert_eq!(old, PolicyState::default());
    let only_alerts: PolicyState = serde_json::from_str(r#"{"alerts":{}}"#).unwrap();
    assert_eq!(only_alerts, PolicyState::default());
}

const OFFSETS: [i32; 9] = [
    0,
    14 * 3_600,
    -12 * 3_600,
    18 * 3_600,
    -18 * 3_600,
    20_700,
    19_800,
    -34_200,
    3_601,
];

fn windows() -> Vec<WeeklyWindow> {
    let window = |weekday, start_minute, duration_minutes| WeeklyWindow {
        weekday,
        start_minute,
        duration_minutes,
    };
    vec![
        window(6, 1_410, 90),
        window(0, 0, 1),
        window(6, 1_439, 2),
        window(3, 0, 0),
        window(2, 600, 10_080),
        window(4, 720, 1_440),
    ]
}

fn weekly(offset: i32, window: WeeklyWindow) -> Silence {
    let mut silence = silence(1, 0, T0 - 400 * DAY_SECS, T0 + 400 * DAY_SECS);
    silence.recurrence = Some(Recurrence {
        utc_offset_secs: offset,
        windows: vec![window],
    });
    silence
}

fn sample_times() -> Vec<Secs> {
    let leap_day = T0 + 59 * DAY_SECS;
    let mut times: Vec<Secs> = (0..4_000).map(|i| T0 - 60 * DAY_SECS + i * 2_287).collect();
    times.extend((-3..=3).map(|d| leap_day + d * DAY_SECS));
    times.extend((-2..=2).map(|d| T0 + d));
    times
}

#[test]
fn weekly_windows_agree_with_the_interval_model_at_every_offset_and_around_the_leap_day() {
    let probe = key(1);
    for offset in OFFSETS {
        for window in windows() {
            let silence = weekly(offset, window);
            for at in sample_times().into_iter().flat_map(|t| [t - 1, t, t + 1]) {
                assert_eq!(
                    silence.is_in_force(at),
                    model_covers(&silence, &probe, at),
                    "{offset} {window:?} {at}"
                );
            }
        }
    }
}

#[test]
fn the_end_of_a_coverage_is_always_in_the_future_and_the_second_before_it_is_still_covered() {
    let probe = key(1);
    for offset in OFFSETS {
        for window in windows()
            .into_iter()
            .filter(|w| w.duration_minutes != 10_080)
        {
            let silence = weekly(offset, window);
            for at in sample_times()
                .into_iter()
                .filter(|t| silence.is_in_force(*t))
            {
                let until = silence.coverage_ends_at(at);
                assert!(
                    until > at && silence.is_in_force(until - 1),
                    "{offset} {window:?} {at} {until}"
                );
                assert!(
                    !model_covers(&silence, &probe, until),
                    "{offset} {window:?} {at} {until}"
                );
            }
        }
    }
}
