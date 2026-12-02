//! QA of S9a: properties of the routed engine over streams of a generator of its own (random policies with escalation,
//! repeat, grouping, clear modes, silences with weekly windows and a flap detector; random events, wake-up jumps and,
//! in some streams, a clock that goes backwards), checked by instruments that do not read the engine's state: the
//! silence arithmetic is a second model that lists absolute intervals from the Monday 2024-01-01, and the order and the
//! timing of the stages are read from the decisions alone.
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

pub(super) struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    pub fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize]
    }
}

pub(super) const T0: Secs = 1_704_067_200;

pub(super) fn uuid(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn chan(n: u128) -> Target {
    Target::Channel(uuid(n))
}

fn targets(rng: &mut Rng, base: u128) -> Vec<Target> {
    (0..=rng.below(2))
        .map(|i| chan(base + u128::from(i)))
        .collect()
}

fn scope(rng: &mut Rng) -> Scope {
    match rng.below(4) {
        0 => Scope {
            rule: Some(uuid(1)),
            ..Scope::default()
        },
        1 => Scope {
            labels: vec![LabelMatcher {
                name: "team".to_string(),
                op: LabelOp::Eq("a".to_string()),
            }],
            ..Scope::default()
        },
        _ => Scope::default(),
    }
}

fn route(rng: &mut Rng, index: u128) -> Route {
    let base = index * 100;
    let mut route = Route::new(uuid(1000 + index), targets(rng, base));
    route.priority = rng.below(3) as i32;
    route.levels = rng.pick(&[LevelSet::BOTH, LevelSet::BOTH, LevelSet::CRITICAL_ONLY]);
    route.clear = rng.pick(&[ClearMode::Matching, ClearMode::Never, ClearMode::Always]);
    route.continue_matching = rng.below(2) == 0;
    route.scope = scope(rng);
    route.steps = (0..rng.below(4))
        .map(|i| EscalationStep {
            delay_secs: rng.pick(&[-5, 0, 30, 100, 600]),
            targets: targets(rng, base + 10 + 10 * u128::from(i)),
        })
        .collect();
    route.repeat = (rng.below(2) == 0).then(|| Repeat {
        every_secs: rng.pick(&[0, 30, 60, 100, 500]),
        max_repeats: rng.below(4) as u32,
    });
    route.grouping = (rng.below(3) == 0).then(|| Grouping {
        group_by: vec!["team".to_string()],
        wait_secs: rng.pick(&[0, 20, 90]),
    });
    route
}

fn window(rng: &mut Rng) -> WeeklyWindow {
    WeeklyWindow {
        weekday: rng.below(7) as u8,
        start_minute: rng.below(1_440) as u16,
        duration_minutes: rng.pick(&[1, 30, 600, 1_500, 10_080]),
    }
}

fn silence(rng: &mut Rng, n: u128) -> Silence {
    let recurring = rng.below(3) == 0;
    let start = T0 + rng.below(200_000) as i64;
    let length = if recurring {
        400_000
    } else {
        100 + rng.below(8_000) as i64
    };
    let scope = if rng.below(2) == 0 {
        scope(rng)
    } else {
        Scope::default()
    };
    Silence {
        id: uuid(5000 + n),
        creator: uuid(9),
        created_at: rng.below(100) as i64,
        comment: String::new(),
        scope,
        start,
        end: start + length,
        recurrence: recurring.then(|| Recurrence {
            utc_offset_secs: rng.pick(&[0, 3_600, -43_200, 50_400, 20_700]),
            windows: (0..=rng.below(2)).map(|_| window(rng)).collect(),
        }),
    }
}

pub(super) fn policy(rng: &mut Rng) -> PolicySet {
    let routes = (1..=1 + rng.below(4)).map(|i| route(rng, u128::from(i)));
    let mut policy = PolicySet::routed(routes.collect());
    policy.silences = (0..rng.below(3))
        .map(|n| silence(rng, u128::from(n)))
        .collect();
    if rng.below(3) == 0 {
        policy.flap = Some(FlapConfig {
            window_secs: rng.pick(&[300, 1_000]),
            max_transitions: rng.pick(&[2, 3]),
        });
    }
    policy
}

const KEYS: [(u128, &str); 4] = [(1, ""), (1, "x"), (2, ""), (3, "")];

fn key_of(index: usize) -> AlertKey {
    AlertKey {
        cluster: uuid(1),
        server: uuid(2),
        rule: uuid(KEYS[index].0),
        dim: KEYS[index].1.to_string(),
    }
}

fn team_of(key: &AlertKey) -> &'static str {
    let index = KEYS
        .iter()
        .position(|(rule, dim)| uuid(*rule) == key.rule && *dim == key.dim);
    if index.unwrap_or(0) % 2 == 0 {
        "a"
    } else {
        "b"
    }
}

fn alert_of(index: usize, severity: Severity) -> Alert {
    Alert {
        key: key_of(index),
        severity,
        labels: BTreeMap::from([("team".to_string(), team_of(&key_of(index)).to_string())]),
        flapping: false,
    }
}

#[derive(Clone, PartialEq, Debug)]
pub(super) struct Step {
    pub now: Secs,
    pub event: Event,
    pub outcome: Outcome,
}

#[derive(Clone, Copy)]
pub(super) struct Mode {
    pub backwards: bool,
    pub roundtrip: bool,
}

fn event(rng: &mut Rng) -> Event {
    let index = rng.below(4) as usize;
    match rng.below(20) {
        0..=7 => Event::Breach(alert_of(index, Severity::Warning)),
        8..=10 => Event::Breach(alert_of(index, Severity::Critical)),
        11..=13 => Event::Clear(key_of(index)),
        14 | 15 => Event::Ack {
            key: key_of(index),
            by: AckSource::User(uuid(7)),
        },
        _ => Event::Tick,
    }
}

fn next_time(rng: &mut Rng, now: Secs, wake: Option<Secs>, mode: Mode) -> Secs {
    if let (Some(at), true) = (wake, rng.below(5) == 0) {
        return at;
    }
    if mode.backwards && rng.below(7) == 0 {
        return now - rng.below(5_000) as i64;
    }
    now + rng.pick(&[0, 1, 5, 30, 61, 200, 1_000, 7_000, 40_000])
}

fn through_json(state: PolicyState) -> PolicyState {
    serde_json::from_str(&serde_json::to_string(&state).unwrap()).unwrap()
}

pub(super) fn run(
    policy: &PolicySet,
    seed: u64,
    steps: usize,
    mode: Mode,
) -> (Vec<Step>, PolicyState) {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let (mut state, mut now, mut wake) = (PolicyState::default(), T0, None);
    let mut log = Vec::new();
    for _ in 0..steps {
        now = next_time(&mut rng, now, wake, mode);
        let event = event(&mut rng);
        let (outcome, next) = evaluate_owned(policy, state, &event, now);
        state = if mode.roundtrip {
            through_json(next)
        } else {
            next
        };
        wake = outcome.next_wakeup;
        log.push(Step {
            now,
            event,
            outcome,
        });
    }
    (log, state)
}

fn in_window(window: &WeeklyWindow, offset: i64, now: Secs) -> bool {
    let valid = window.weekday <= 6 && window.start_minute < 1_440 && window.duration_minutes > 0;
    let length = (i64::from(window.duration_minutes) * 60).min(WEEK_SECS);
    let local = i64::from(window.weekday) * DAY_SECS + i64::from(window.start_minute) * 60;
    let base = T0 + local - offset;
    let start = base + (now - base).div_euclid(WEEK_SECS) * WEEK_SECS;
    valid && start <= now && now < start + length
}

fn in_scope(scope: &Scope, key: &AlertKey) -> bool {
    let labels = scope.labels.iter().all(|matcher| match &matcher.op {
        LabelOp::Eq(want) => matcher.name == "team" && want == team_of(key),
        _ => false,
    });
    scope.rule.is_none_or(|rule| rule == key.rule) && labels
}

pub(super) fn model_covers(silence: &Silence, key: &AlertKey, now: Secs) -> bool {
    let offset = |rec: &Recurrence| i64::from(rec.utc_offset_secs.clamp(-64_800, 64_800));
    let recurring = silence.recurrence.as_ref().is_none_or(|rec| {
        rec.windows
            .iter()
            .any(|window| in_window(window, offset(rec), now))
    });
    silence.start <= now && now < silence.end && in_scope(&silence.scope, key) && recurring
}

pub(super) type Verdict = Result<(), String>;

fn flat(log: &[Step]) -> impl Iterator<Item = (Secs, &Decision)> {
    log.iter()
        .flat_map(|step| step.outcome.decisions.iter().map(|d| (step.now, d)))
}

pub(super) fn not_sent_while_silenced(policy: &PolicySet, log: &[Step]) -> Verdict {
    flat(log).try_for_each(|(now, decision)| match decision {
        Decision::Send(notice) => {
            let hit = policy
                .silences
                .iter()
                .find(|s| notice.keys.iter().any(|k| model_covers(s, k, now)));
            hit.map_or(Ok(()), |s| {
                Err(format!("{notice:?} at {now} inside {:?}", s.id))
            })
        }
        _ => Ok(()),
    })
}

struct Progress {
    last: Option<(NoticeKind, u32)>,
    at: Secs,
}

type Stage = (NoticeKind, u32);

fn next_stage(route: &Route, last: Option<Stage>) -> Option<(Stage, i64)> {
    let repeat = |n: u32| {
        let cap = route.repeat.map_or(0, |r| r.max_repeats);
        let every = route.repeat.map_or(0, |r| r.every_secs.max(60));
        (n <= cap).then_some(((NoticeKind::Repeat, n), every))
    };
    match last {
        None => Some(((NoticeKind::Alert, 0), 0)),
        Some((NoticeKind::Repeat, n)) => repeat(n + 1),
        Some((_, k)) => match route.steps.get(k as usize) {
            Some(step) => Some(((NoticeKind::Escalation, k + 1), step.delay_secs.max(0))),
            None => repeat(1),
        },
    }
}

fn check_stage(route: &Route, progress: &mut Progress, stage: Stage, now: Secs) -> Verdict {
    if progress.last == Some(stage) {
        return Ok(());
    }
    let wanted = next_stage(route, progress.last);
    let on_time = |delay: i64| now >= progress.at + delay;
    if !wanted.is_some_and(|(expected, delay)| expected == stage && on_time(delay)) {
        return Err(format!(
            "{stage:?} at {now} after {:?} at {}, wanted {wanted:?}",
            progress.last, progress.at
        ));
    }
    *progress = Progress {
        last: Some(stage),
        at: now,
    };
    Ok(())
}

fn stage_of(notice: &Notice) -> Stage {
    match notice.kind {
        NoticeKind::Digest => (NoticeKind::Alert, 0),
        kind => (kind, notice.step),
    }
}

struct Stages<'a> {
    policy: &'a PolicySet,
    chains: BTreeMap<(AlertKey, Uuid), Progress>,
}

impl Stages<'_> {
    fn on(&mut self, now: Secs, decision: &Decision) -> Verdict {
        match decision {
            Decision::Record {
                what: Recorded::Acknowledged(_),
                ..
            } => Ok(()),
            Decision::Record { key, .. } => {
                self.chains.retain(|(held, _), _| held != key);
                Ok(())
            }
            Decision::Send(notice) if notice.kind != NoticeKind::Clear => self.send(now, notice),
            _ => Ok(()),
        }
    }

    fn send(&mut self, now: Secs, notice: &Notice) -> Verdict {
        let route = self
            .policy
            .routes
            .iter()
            .find(|r| Some(r.id) == notice.route);
        let route = route.unwrap();
        for key in &notice.keys {
            let slot = (key.clone(), route.id);
            let entry = self
                .chains
                .entry(slot)
                .or_insert(Progress { last: None, at: 0 });
            check_stage(route, entry, stage_of(notice), now)?;
        }
        Ok(())
    }
}

pub(super) fn stages_in_order_and_on_time(policy: &PolicySet, log: &[Step]) -> Verdict {
    let mut stages = Stages {
        policy,
        chains: BTreeMap::new(),
    };
    flat(log).try_for_each(|(now, decision)| stages.on(now, decision))
}

pub(super) fn nothing_after_an_ack_but_a_clear(log: &[Step]) -> Verdict {
    let mut acked: BTreeSet<AlertKey> = BTreeSet::new();
    flat(log).try_for_each(|(now, decision)| match decision {
        Decision::Record {
            key,
            what: Recorded::Acknowledged(_),
        } => {
            acked.insert(key.clone());
            Ok(())
        }
        Decision::Record { key, .. } => {
            acked.remove(key);
            Ok(())
        }
        Decision::Send(n)
            if n.kind != NoticeKind::Clear && n.keys.iter().any(|k| acked.contains(k)) =>
        {
            Err(format!("{n:?} sent at {now} after an acknowledgement"))
        }
        _ => Ok(()),
    })
}

type Sent = (AlertKey, u32, Option<Uuid>, Target, Stage);

pub(super) fn no_notice_is_sent_twice(log: &[Step]) -> Verdict {
    let mut episode: BTreeMap<AlertKey, u32> = BTreeMap::new();
    let mut seen: BTreeSet<Sent> = BTreeSet::new();
    flat(log).try_for_each(|(now, decision)| match decision {
        Decision::Record {
            what: Recorded::Acknowledged(_),
            ..
        } => Ok(()),
        Decision::Record { key, .. } => {
            *episode.entry(key.clone()).or_default() += 1;
            Ok(())
        }
        Decision::Send(n) => n.keys.iter().try_for_each(|key| {
            let count = episode.get(key).copied().unwrap_or(0);
            let id = (key.clone(), count, n.route, n.target.clone(), stage_of(n));
            seen.insert(id)
                .then_some(())
                .ok_or_else(|| format!("{n:?} sent twice, the second time at {now}"))
        }),
        _ => Ok(()),
    })
}

pub(super) fn wake_ups_lie_in_the_future(log: &[Step]) -> Verdict {
    match log
        .iter()
        .find(|s| s.outcome.next_wakeup.is_some_and(|w| w <= s.now))
    {
        Some(step) => Err(format!(
            "wake-up {:?} at {}",
            step.outcome.next_wakeup, step.now
        )),
        None => Ok(()),
    }
}

fn finished(policy: &PolicySet, alert: &AlertState) -> Verdict {
    alert.chains.iter().try_for_each(|chain| {
        let route = policy.routes.iter().find(|r| r.id == chain.route).unwrap();
        let cap = route.repeat.map_or(0, |r| r.max_repeats);
        let complete = chain.sent as usize == 1 + route.steps.len() && chain.repeats == cap;
        let idle = chain.waiting.is_none() && chain.due.is_none();
        (idle && complete)
            .then_some(())
            .ok_or_else(|| format!("{:?} chain {chain:?} is not finished", alert.key))
    })
}

pub(super) fn drain_and_check(
    policy: &PolicySet,
    mut state: PolicyState,
    mut now: Secs,
) -> Verdict {
    for _ in 0..3_000 {
        let (outcome, next) = evaluate_owned(policy, state, &Event::Tick, now);
        state = next;
        match outcome.next_wakeup {
            None => return drained(policy, &state),
            Some(at) if at > now => now = at,
            Some(at) => return Err(format!("wake-up {at} at {now}")),
        }
    }
    Err("the engine never went quiet".to_string())
}

fn drained(policy: &PolicySet, state: &PolicyState) -> Verdict {
    if !state.groups.is_empty() {
        return Err(format!("groups left: {:?}", state.groups));
    }
    state
        .alerts
        .values()
        .filter(|alert| alert.acked.is_none())
        .try_for_each(|alert| finished(policy, alert))
}

fn all_checks(policy: &PolicySet, log: &[Step]) -> Verdict {
    not_sent_while_silenced(policy, log)?;
    stages_in_order_and_on_time(policy, log)?;
    nothing_after_an_ack_but_a_clear(log)?;
    no_notice_is_sent_twice(log)?;
    wake_ups_lie_in_the_future(log)
}

fn tag(decision: &Decision) -> String {
    match decision {
        Decision::Send(notice) => format!("send {:?}", notice.kind),
        Decision::Schedule(_) => "schedule".to_string(),
        Decision::Suppress(held) => match held.reason {
            SuppressReason::Silenced(_) => "suppress Silenced".to_string(),
            reason => format!("suppress {reason:?}"),
        },
        Decision::Record { what, .. } => {
            format!("record {}", format!("{what:?}").split('(').next().unwrap())
        }
    }
}

fn tally(log: &[Step], counts: &mut BTreeMap<String, usize>) {
    for (_, decision) in flat(log) {
        *counts.entry(tag(decision)).or_default() += 1;
    }
}

fn campaign(seeds: std::ops::RangeInclusive<u64>, mode: Mode) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for seed in seeds {
        let policy = policy(&mut Rng(seed ^ 0xABCD));
        let (log, state) = run(&policy, seed, 100, mode);
        if let Err(message) = all_checks(&policy, &log) {
            panic!("seed {seed}: {message}");
        }
        let now = log.last().map_or(T0, |step| step.now);
        if let (false, Err(message)) = (mode.backwards, drain_and_check(&policy, state, now)) {
            panic!("seed {seed} (drain): {message}");
        }
        tally(&log, &mut counts);
    }
    counts
}

fn assert_reached(counts: &BTreeMap<String, usize>, wanted: &[&str]) {
    for name in wanted {
        let seen = counts.get(*name).copied().unwrap_or(0);
        assert!(seen >= 50, "{name} was reached {seen} times: {counts:?}");
    }
}

const FORWARD: Mode = Mode {
    backwards: false,
    roundtrip: false,
};

#[test]
fn random_policies_keep_order_time_silences_and_acknowledgements_over_1000_streams() {
    let counts = campaign(1..=1_000, FORWARD);
    if std::env::var("QA_S9A_MEASURE").is_ok() {
        eprintln!("QA-STAT {counts:?}");
    }
    assert_reached(
        &counts,
        &[
            "send Alert",
            "send Escalation",
            "send Repeat",
            "send Digest",
            "send Clear",
            "suppress Silenced",
            "suppress Flapping",
            "suppress NoRoute",
            "suppress NoClear",
            "suppress NeverNotified",
            "suppress AlreadyAcknowledged",
            "record Acknowledged",
            "record Escalated",
            "record Resolved",
            "schedule",
        ],
    );
}

#[test]
fn the_same_holds_when_the_clock_goes_backwards_and_nothing_is_sent_twice() {
    let mode = Mode {
        backwards: true,
        roundtrip: false,
    };
    let counts = campaign(2_001..=2_600, mode);
    assert_reached(
        &counts,
        &["send Alert", "send Escalation", "send Repeat", "send Clear"],
    );
}

#[test]
fn a_state_stored_as_json_and_loaded_before_every_event_changes_no_decision() {
    for seed in 3_001..=3_300u64 {
        let policy = policy(&mut Rng(seed ^ 0xABCD));
        let back = seed % 2 == 0;
        let kept = run(
            &policy,
            seed,
            100,
            Mode {
                backwards: back,
                roundtrip: false,
            },
        );
        let stored = run(
            &policy,
            seed,
            100,
            Mode {
                backwards: back,
                roundtrip: true,
            },
        );
        assert_eq!(kept, stored, "seed {seed}");
    }
}
