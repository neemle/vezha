//! Properties of the engine over seeded random streams: determinism, idempotent replays, no step skipped, no
//! notice of a silenced alert, nothing after an acknowledgement, a wake-up that is always in the future, a state that
//! stays consistent and survives JSON, and the difference from `legacy_cooldown` stated as a test.
use super::fixtures_tests::*;
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

const STEPS_OF_R1: u32 = 2;
const REPEAT_CAP_OF_R1: u32 = 3;

fn label_is(name: &str, op: LabelOp) -> Vec<LabelMatcher> {
    vec![LabelMatcher {
        name: name.to_string(),
        op,
    }]
}

fn escalating_route() -> Route {
    let mut r1 = route(1, vec![ch(1), Target::Role(Role::Admin)]);
    r1.priority = 1;
    r1.continue_matching = true;
    r1.steps = vec![
        step(120, vec![ch(2)]),
        step(120, vec![ch(3), Target::Role(Role::Owner)]),
    ];
    r1.repeat = Some(Repeat {
        every_secs: 200,
        max_repeats: REPEAT_CAP_OF_R1,
    });
    r1.grouping = Some(Grouping {
        group_by: vec!["env".to_string()],
        wait_secs: 30,
    });
    r1.scope.labels = label_is("team", LabelOp::Present);
    r1
}

fn rich_routes() -> Vec<Route> {
    let mut r2 = route(2, vec![ch(4)]);
    r2.priority = 2;
    r2.levels = LevelSet::CRITICAL_ONLY;
    r2.clear = ClearMode::Always;
    r2.scope.labels = label_is("env", LabelOp::Eq("prod".to_string()));
    r2.continue_matching = true;
    let mut r3 = route(3, vec![Target::Selection(id(9))]);
    r3.priority = 3;
    r3.scope.rule = Some(id(12));
    r3.clear = ClearMode::Never;
    vec![r3, r2, escalating_route()]
}

fn rich_silences() -> Vec<Silence> {
    let mut s1 = silence(20, 2_000, 3_000);
    s1.scope.rule = Some(id(11));
    let mut s2 = silence(21, 5_000, 6_500);
    s2.scope.labels = label_is("env", LabelOp::Eq("dev".to_string()));
    let mut s3 = silence(22, 0, i64::MAX);
    s3.scope.rule = Some(id(13));
    s3.recurrence = Some(Recurrence {
        utc_offset_secs: 3_600,
        windows: vec![weekly(3, 60, 45)],
    });
    vec![s1, s2, s3]
}

pub(super) fn rich_policy() -> PolicySet {
    let mut policy = PolicySet::routed(rich_routes());
    policy.silences = rich_silences();
    policy.flap = Some(FlapConfig {
        window_secs: 600,
        max_transitions: 3,
    });
    policy
}

fn env_of(dim: &str) -> &'static str {
    if dim == "a" { "prod" } else { "dev" }
}

pub(super) fn label_pairs(key: &AlertKey) -> Vec<(&'static str, &'static str)> {
    let mut pairs = vec![("env", env_of(&key.dim))];
    if key.rule != id(13) {
        pairs.push(("team", "core"));
    }
    pairs
}

fn labels_for(key: &AlertKey) -> BTreeMap<String, String> {
    labels(&label_pairs(key))
}

pub(super) fn random_key(rng: &mut Lcg) -> AlertKey {
    key(
        10 + rng.below(4) as u128,
        if rng.below(2) == 0 { "a" } else { "b" },
    )
}

pub(super) fn random_event(rng: &mut Lcg) -> Event {
    let k = random_key(rng);
    match rng.below(12) {
        0..=4 => {
            let severity = if rng.below(3) == 0 {
                Severity::Critical
            } else {
                Severity::Warning
            };
            Event::Breach(alert_with(&k, severity, &label_pairs(&k)))
        }
        5 | 6 => Event::Clear(k),
        7 => Event::Ack {
            key: k,
            by: AckSource::User(id(77)),
        },
        _ => Event::Tick,
    }
}

struct Checker {
    open: BTreeSet<String>,
    acked: BTreeSet<String>,
    held_clears: BTreeSet<String>,
    last_stage: BTreeMap<(String, Uuid), (NoticeKind, u32)>,
}

impl Checker {
    fn new() -> Self {
        Checker {
            open: BTreeSet::new(),
            acked: BTreeSet::new(),
            held_clears: BTreeSet::new(),
            last_stage: BTreeMap::new(),
        }
    }

    fn suppressed(&mut self, held: &Suppressed) {
        let is_clear = held.kind == NoticeKind::Clear;
        for key in &held.keys {
            match held.reason {
                SuppressReason::Silenced(_) if is_clear => {
                    self.held_clears.insert(key.dedupe_key());
                }
                SuppressReason::Superseded => {
                    assert!(
                        self.held_clears.remove(&key.dedupe_key()),
                        "a superseded clear that was never held"
                    );
                }
                _ => {}
            }
        }
    }

    fn reset(&mut self, key: &str) {
        self.last_stage.retain(|(k, _), _| k != key);
    }

    fn record(&mut self, key: &AlertKey, what: &Recorded) {
        let name = key.dedupe_key();
        match what {
            Recorded::Opened(_) => {
                self.held_clears.remove(&name);
                assert!(self.open.insert(name), "opened twice");
            }
            Recorded::Escalated(_) => {
                assert!(self.open.contains(&name), "escalated while not open");
                self.acked.remove(&name);
                self.reset(&name);
            }
            Recorded::Acknowledged(_) => {
                assert!(self.open.contains(&name), "acknowledged while not open");
                assert!(self.acked.insert(name), "acknowledged twice");
            }
            Recorded::Resolved => {
                assert!(self.open.remove(&name), "resolved while not open");
                self.acked.remove(&name);
                self.reset(&name);
            }
        }
    }

    fn observe(&mut self, policy: &PolicySet, now: Secs, outcome: &Outcome) {
        for decision in &outcome.decisions {
            match decision {
                Decision::Record { key, what } => self.record(key, what),
                Decision::Send(notice) => self.send(policy, now, notice),
                Decision::Suppress(held) => self.suppressed(held),
                Decision::Schedule(_) => {}
            }
        }
        let mut clears = BTreeSet::new();
        for notice in outcome
            .sends()
            .into_iter()
            .filter(|n| n.kind == NoticeKind::Clear)
        {
            assert!(
                clears.insert((notice.keys.clone(), notice.target.clone())),
                "a clear twice to one target"
            );
        }
    }

    fn stage(&mut self, notice: &Notice) {
        let route = notice.route.expect("a routed notice names its route");
        let steps = if route == id(1) { STEPS_OF_R1 } else { 0 };
        let this = match notice.kind {
            NoticeKind::Digest | NoticeKind::Alert => (NoticeKind::Alert, 0),
            kind => (kind, notice.step),
        };
        for key in &notice.keys {
            let name = key.dedupe_key();
            let held = self.last_stage.insert((name, route), this);
            if held == Some(this) {
                continue;
            }
            assert!(
                may_follow(held, this, steps),
                "stage {held:?} -> {this:?} on route {route}"
            );
        }
    }

    fn send(&mut self, policy: &PolicySet, now: Secs, notice: &Notice) {
        for key in &notice.keys {
            let silenced = coverage(&policy.silences, key, &labels_for(key), now);
            assert_eq!(
                silenced, None,
                "a silenced alert leaked: {notice:?} at {now}"
            );
            let name = key.dedupe_key();
            let held_clear = notice.kind == NoticeKind::Clear && self.held_clears.contains(&name);
            assert!(
                self.open.contains(&name) || held_clear,
                "a notice for an alert that is not open: {notice:?}"
            );
            if notice.kind != NoticeKind::Clear {
                assert!(
                    !self.acked.contains(&name),
                    "a notice after the acknowledgement: {notice:?}"
                );
            }
        }
        if notice.kind == NoticeKind::Digest {
            let distinct: BTreeSet<_> = notice.keys.iter().collect();
            assert!(distinct.len() >= 2 && distinct.len() == notice.keys.len());
        }
        if notice.kind != NoticeKind::Clear {
            self.stage(notice);
        }
    }
}

type Stage = (NoticeKind, u32);

const ALERT_STAGE: Stage = (NoticeKind::Alert, 0);

fn escalation_may_follow(prior: Stage, k: u32, steps: u32) -> bool {
    let before = if k == 1 {
        ALERT_STAGE
    } else {
        (NoticeKind::Escalation, k.wrapping_sub(1))
    };
    (1..=steps).contains(&k) && prior == before
}

fn repeat_may_follow(prior: Stage, n: u32, steps: u32) -> bool {
    let first = if steps == 0 {
        ALERT_STAGE
    } else {
        (NoticeKind::Escalation, steps)
    };
    n <= REPEAT_CAP_OF_R1
        && (n == 1 && prior == first || prior == (NoticeKind::Repeat, n.wrapping_sub(1)))
}

fn may_follow(held: Option<Stage>, this: Stage, steps: u32) -> bool {
    match (held, this) {
        (None, stage) => stage == ALERT_STAGE,
        (Some(prior), (NoticeKind::Escalation, k)) => escalation_may_follow(prior, k, steps),
        (Some(prior), (NoticeKind::Repeat, n)) => repeat_may_follow(prior, n, steps),
        _ => false,
    }
}

fn check_groups(state: &PolicyState) {
    for (group_key, group) in &state.groups {
        assert!(!group.members.is_empty());
        for member in &group.members {
            let waits = |chain: &Chain| chain.waiting.as_deref() == Some(group_key.as_str());
            let alert = state
                .alerts
                .get(member)
                .expect("a member of a group is an open alert");
            assert!(
                alert.chains.iter().any(waits),
                "a member that does not wait for its group"
            );
        }
    }
}

pub(super) fn consistent(state: &PolicyState, open: &BTreeSet<String>) {
    let held: BTreeSet<String> = state.alerts.keys().cloned().collect();
    assert_eq!(&held, open, "the alerts of the state are the open ones");
    for (name, alert) in &state.alerts {
        assert_eq!(&alert.key.dedupe_key(), name);
        for chain in &alert.chains {
            if let Some(group) = &chain.waiting {
                assert!(chain.due.is_none(), "a waiting chain has no due time");
                let g = state
                    .groups
                    .get(group)
                    .expect("the group of a waiting chain exists");
                assert!(g.members.contains(name));
            }
            assert!(alert.acked.is_none() || chain.due.is_none() && chain.waiting.is_none());
        }
    }
    check_groups(state);
    for (name, held) in &state.held_clears {
        assert_eq!(&held.key.dedupe_key(), name);
        assert!(
            !state.alerts.contains_key(name),
            "a held clear of an open alert"
        );
        assert!(!held.targets.is_empty(), "a held clear with nobody to tell");
    }
    for history in state.flaps.values() {
        assert!(history.len() <= MAX_HISTORY);
    }
}

fn check_replay_and_wakeup(
    policy: &PolicySet,
    next: &PolicyState,
    event: &Event,
    now: Secs,
    outcome: &Outcome,
) {
    let (replay, replayed) = evaluate(policy, next, event, now);
    assert!(replay.sends().is_empty(), "a replay sent: {replay:?}");
    assert!(
        replay
            .decisions
            .iter()
            .all(|d| !matches!(d, Decision::Schedule(_) | Decision::Send(_)))
    );
    assert_eq!(&replayed, next, "a replay changed the state");
    if let Some(w) = outcome.next_wakeup {
        assert!(w > now, "a wake-up in the past: {w} <= {now}");
        let (at_wake, _) = evaluate(policy, next, &Event::Tick, w);
        assert!(
            at_wake.next_wakeup.is_none_or(|n| n > w),
            "no progress at the wake-up"
        );
    }
}

fn deterministic(
    policy: &PolicySet,
    state: &PolicyState,
    event: &Event,
    now: Secs,
) -> (Outcome, PolicyState) {
    let first = evaluate(policy, state, event, now);
    assert_eq!(
        evaluate(policy, state, event, now),
        first,
        "determinism at {now}"
    );
    first
}

fn run_stream(seed: u64, steps: usize, modes: (bool, bool), tally: &mut BTreeMap<String, usize>) {
    let (jump_to_wakeups, check_json) = modes;
    let policy = rich_policy();
    let mut rng = Lcg(seed);
    let mut state = PolicyState::default();
    let mut checker = Checker::new();
    let mut now: Secs = rng.below(100) as i64;
    let mut wake: Option<Secs> = None;
    for index in 0..steps {
        let event = random_event(&mut rng);
        now = match wake {
            Some(w) if jump_to_wakeups && rng.below(3) == 0 => w,
            _ => now + rng.below(160) as i64,
        };
        let (outcome, next) = deterministic(&policy, &state, &event, now);
        checker.observe(&policy, now, &outcome);
        count(tally, &outcome);
        consistent(&next, &checker.open);
        check_replay_and_wakeup(&policy, &next, &event, now, &outcome);
        if check_json && index % 7 == 0 {
            let text = serde_json::to_string(&next).unwrap();
            assert_eq!(serde_json::from_str::<PolicyState>(&text).unwrap(), next);
        }
        state = next;
        wake = outcome.next_wakeup;
    }
}

const REACHED: [&str; 17] = [
    "send:Alert",
    "send:Escalation",
    "send:Repeat",
    "send:Clear",
    "send:Digest",
    "suppress:Silenced",
    "suppress:Flapping",
    "suppress:NoRoute",
    "suppress:NoClear",
    "suppress:NeverNotified",
    "suppress:AlreadyAcknowledged",
    "suppress:NotActive",
    "record:Opened",
    "record:Escalated",
    "record:Acknowledged",
    "record:Resolved",
    "schedule",
];

#[test]
fn determinism_replays_stages_silences_acks_wakeups_and_consistency_over_200_streams() {
    let mut tally = BTreeMap::new();
    for seed in 0..200 {
        run_stream(seed, 120, (seed % 2 == 0, seed % 10 == 0), &mut tally);
    }
    for name in REACHED {
        assert!(
            tally.get(name).copied().unwrap_or(0) >= 10,
            "the streams do not reach {name}: {tally:?}"
        );
    }
}

fn count(tally: &mut BTreeMap<String, usize>, outcome: &Outcome) {
    for decision in &outcome.decisions {
        let name = match decision {
            Decision::Send(n) => format!("send:{:?}", n.kind),
            Decision::Schedule(_) => "schedule".to_string(),
            Decision::Suppress(s) => format!("suppress:{}", head_of(&format!("{:?}", s.reason))),
            Decision::Record { what, .. } => format!("record:{}", head_of(&format!("{what:?}"))),
        };
        *tally.entry(name).or_default() += 1;
    }
}

fn head_of(text: &str) -> &str {
    text.split('(').next().unwrap_or_default()
}

fn breach_all_keys(policy: &PolicySet) -> PolicyState {
    let mut state = PolicyState::default();
    for rule in 10..14 {
        for dim in ["a", "b"] {
            let k = key(rule, dim);
            let event = Event::Breach(alert_with(&k, Severity::Warning, &label_pairs(&k)));
            state = evaluate_owned(policy, state, &event, 0).1;
        }
    }
    state
}

#[test]
fn a_long_quiet_stream_driven_only_by_wakeups_ends_with_nothing_pending() {
    let policy = rich_policy();
    let mut state = breach_all_keys(&policy);
    let mut now = 0;
    for _ in 0..5_000 {
        let Some(w) = next_wakeup(&policy, &state, now) else {
            break;
        };
        now = w;
        state = evaluate_owned(&policy, state, &Event::Tick, now).1;
    }
    assert_eq!(next_wakeup(&policy, &state, now), None);
    assert!(state.groups.is_empty());
    let finished = |c: &Chain| c.due.is_none() || c.due == Some(NEVER);
    assert!(state.alerts.values().all(|a| a.chains.iter().all(finished)));
}

struct Timed {
    at: Secs,
    stage: (NoticeKind, u32),
}

fn first_sends(sim: &Sim) -> Vec<Timed> {
    let mut seen: BTreeSet<(NoticeKind, u32)> = BTreeSet::new();
    let mut sent = Vec::new();
    for (at, notice) in sim.sends_so_far() {
        if seen.insert((notice.kind, notice.step)) {
            sent.push(Timed {
                at,
                stage: (notice.kind, notice.step),
            });
        }
    }
    sent
}

fn drive_random_ticks(seed: u64) -> (Sim, [i64; 3], i64) {
    let mut rng = Lcg(seed + 5_000);
    let delays = [
        rng.below(400) as i64,
        rng.below(400) as i64,
        rng.below(400) as i64,
    ];
    let every = 1 + rng.below(500) as i64;
    let mut r = route(1, vec![ch(1)]);
    r.steps = delays.iter().map(|d| step(*d, vec![ch(2)])).collect();
    r.repeat = Some(Repeat {
        every_secs: every,
        max_repeats: 4,
    });
    let mut sim = Sim::new(PolicySet::routed(vec![r]));
    let mut now = 100;
    sim.breach(now, &key(10, "d"), Severity::Warning);
    for _ in 0..40 {
        now += rng.below(700) as i64;
        sim.tick(now);
    }
    (sim, delays, every)
}

#[test]
fn no_stage_is_skipped_or_early_whatever_the_gaps_between_ticks() {
    for seed in 0..300u64 {
        let (sim, delays, every) = drive_random_ticks(seed);
        let sent = first_sends(&sim);
        let stages: Vec<(NoticeKind, u32)> = sent.iter().map(|t| t.stage).collect();
        let mut expected = vec![(NoticeKind::Alert, 0)];
        expected.extend((1..=3).map(|i| (NoticeKind::Escalation, i)));
        assert!(
            stages.starts_with(&expected[..stages.len().min(4)]),
            "seed {seed}: {stages:?}"
        );
        for (i, pair) in sent.windows(2).enumerate() {
            let wanted = if pair[1].stage.0 == NoticeKind::Escalation {
                delays[i].max(0)
            } else {
                every.max(60)
            };
            assert!(
                pair[1].at - pair[0].at >= wanted,
                "seed {seed}: {:?} -> {:?}",
                pair[0].stage,
                pair[1].stage
            );
        }
        assert!(stages.iter().filter(|s| s.0 == NoticeKind::Repeat).count() <= 4);
    }
}

fn both_orders(policy: &PolicySet, one: &Event, two: &Event) -> (Vec<String>, PolicyState) {
    let (o1, s1) = evaluate(policy, &PolicyState::default(), one, 10);
    let (o2, s2) = evaluate(policy, &s1, two, 10);
    let mut decisions: Vec<String> = o1
        .decisions
        .iter()
        .chain(&o2.decisions)
        .map(|d| format!("{d:?}"))
        .collect();
    decisions.sort();
    (decisions, s2)
}

#[test]
fn independent_alerts_commute_when_they_arrive_at_the_same_time() {
    let mut r = route(1, vec![ch(1), ch(2)]);
    r.steps = vec![step(100, vec![ch(3)])];
    let policy = PolicySet::routed(vec![r]);
    for seed in 0..80u64 {
        let mut rng = Lcg(seed);
        let (first, second) = (random_key(&mut rng), random_key(&mut rng));
        if first == second {
            continue;
        }
        let a = breach(&first, random_severity(&mut rng));
        let b = breach(&second, random_severity(&mut rng));
        assert_eq!(
            both_orders(&policy, &a, &b),
            both_orders(&policy, &b, &a),
            "seed {seed}"
        );
    }
}

fn sent_times(sim: &mut Sim, k: &AlertKey) -> Vec<i64> {
    let mut times = Vec::new();
    for t in (0..=900).step_by(50) {
        if !sim.breach(t, k, Severity::Warning).sends().is_empty() {
            times.push(t);
        }
    }
    times
}

#[test]
fn the_routed_policy_repeats_where_legacy_opens_a_new_incident() {
    let window = 300;
    let mut legacy = Sim::new(PolicySet::legacy_cooldown(window, ch(1)));
    let mut r = route(1, vec![ch(1)]);
    r.repeat = Some(Repeat {
        every_secs: i64::from(window),
        max_repeats: u32::MAX,
    });
    let mut routed = Sim::new(PolicySet::routed(vec![r]));
    let k = key(10, "d");
    assert_eq!(sent_times(&mut legacy, &k), vec![0, 300, 600, 900]);
    assert_eq!(sent_times(&mut routed, &k), vec![0, 300, 600, 900]);
    let old_clear = legacy.clear(1_000, &k);
    assert_eq!(routed.clear(1_000, &k).sends().len(), 1);
    assert_eq!(old_clear.sends().len(), 3);
    assert_eq!(
        old_clear
            .sends()
            .iter()
            .map(|n| n.opened_at)
            .collect::<Vec<_>>(),
        vec![0, 300, 600]
    );
}
