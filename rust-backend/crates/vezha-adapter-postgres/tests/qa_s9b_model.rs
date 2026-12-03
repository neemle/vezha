//! VEZHA-208 S9b QA: models of the policy state machine.
//!
//! 1. `an_independent_model_agrees_with_the_engine`: a small model of the notification rules, written from the S9a
//!    decision tables (one route, escalation steps, repeats, acknowledgement, one-time silences, held clears) and
//!    sharing no code with the engine, against the engine ticked at EVERY second (so the engine's own wake-up
//!    computation plays no part). Plain tier.
//! 2. `the_slice_evaluator_equals_the_whole_state_engine_*`: the persistence is the new thing of S9b, so the model is
//!    "the engine over the WHOLE state, time moving to `now` before every event" (continuous time); the
//!    evaluator over the in-memory double (plain tier) and over the real tables (database tier) must make the same
//!    decisions, write the same notices in the same order, the same log and end in the same rows, with a scheduler
//!    that ticks only when `due_clusters` says so (so a wrong or missing per-row wake-up loses a notice).
mod common;

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use common::NEEDS_DATABASE;
use common::policy_db::world as pg_world;
use uuid::Uuid;
use vezha_application::testing::{InMemoryPolicyStore, ManualClock, POLICY_T0, PolicyFixture};
use vezha_application::{
    NotificationPolicyRepo, OutboxEntry, PolicyEvaluator, RulePolicy, SaveOutcome, SliceRequest,
};
use vezha_domain::datetime;
use vezha_domain::notification_policy::{AckSource, ClearMode, Event, LabelMatcher, LabelOp};
use vezha_domain::notification_policy::{
    Alert, AlertKey, Decision, EscalationStep, FlapConfig, Grouping, LevelSet, Notice, NoticeKind,
    PolicySet, PolicyState, Recorded, Repeat, Role, Route, Scope, Secs, Severity, Silence,
    SuppressReason, Target, evaluate_owned, validate_policy,
};

pub struct Rng(pub u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
    fn pick<T: Clone>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize].clone()
    }
}

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn chan(n: u128) -> Target {
    Target::Channel(id(n))
}

#[derive(Clone, Debug)]
enum Op {
    Breach { alert: usize, severity: Severity },
    Clear(usize),
    Ack(usize),
    Save(PolicySet),
    LegacyBreach { alert: usize, severity: Severity },
    LegacyClear(usize),
}

type Timed = Vec<(Secs, Op)>;

#[derive(Clone, Debug)]
struct Scenario {
    policy: PolicySet,
    ops: Timed,
}

const LEGACY_COOLDOWN: i32 = 300;

fn key(cluster: Uuid, alert: usize) -> AlertKey {
    AlertKey {
        cluster,
        server: id(2),
        rule: id(100 + alert as u128),
        dim: format!("d{alert}"),
    }
}

fn legacy_key(cluster: Uuid, alert: usize) -> AlertKey {
    AlertKey {
        cluster,
        server: id(2),
        rule: id(900 + alert as u128),
        dim: String::new(),
    }
}

fn labels_of(alert: usize) -> BTreeMap<String, String> {
    let env = if alert % 2 == 0 { "prod" } else { "dev" };
    BTreeMap::from([
        ("env".to_string(), env.to_string()),
        ("tier".to_string(), format!("t{}", alert % 3)),
    ])
}

fn alert_of(cluster: Uuid, alert: usize, severity: Severity) -> Alert {
    Alert {
        key: key(cluster, alert),
        severity,
        labels: labels_of(alert),
        flapping: false,
    }
}

fn env_prod() -> Scope {
    Scope {
        labels: vec![LabelMatcher {
            name: "env".to_string(),
            op: LabelOp::Eq("prod".to_string()),
        }],
        ..Scope::default()
    }
}

// ---------------------------------------------------------------------------------------------------------------
// random policies and streams
// ---------------------------------------------------------------------------------------------------------------

fn random_target(rng: &mut Rng) -> Target {
    match rng.below(6) {
        0 => Target::Role(Role::Admin),
        1 => Target::Selection(id(7)),
        n => chan(n as u128),
    }
}

fn random_steps(rng: &mut Rng) -> Vec<EscalationStep> {
    (0..rng.below(3))
        .map(|_| EscalationStep {
            delay_secs: rng.pick(&[0i64, 3, 20, 90]),
            targets: vec![random_target(rng)],
        })
        .collect()
}

fn decorate_route(rng: &mut Rng, route: &mut Route) {
    route.steps = random_steps(rng);
    if rng.chance(30) {
        route.repeat = Some(Repeat {
            every_secs: rng.pick(&[60i64, 90, 200]),
            max_repeats: 1 + rng.below(3) as u32,
        });
    }
    if rng.chance(35) {
        route.grouping = Some(Grouping {
            group_by: vec!["env".to_string()],
            wait_secs: rng.pick(&[10i64, 45, 120]),
        });
    }
}

fn random_route(rng: &mut Rng, n: usize) -> Route {
    let recipients: Vec<Target> = (0..1 + rng.below(2)).map(|_| random_target(rng)).collect();
    let mut route = Route::new(id(1000 + n as u128), recipients);
    route.priority = rng.below(3) as i32 - 1;
    route.continue_matching = rng.chance(40);
    if rng.chance(30) {
        route.levels = LevelSet::CRITICAL_ONLY;
    }
    if rng.chance(30) {
        route.scope = env_prod();
    }
    let modes = [
        ClearMode::Matching,
        ClearMode::Matching,
        ClearMode::Never,
        ClearMode::Always,
    ];
    route.clear = rng.pick(&modes);
    decorate_route(rng, &mut route);
    route
}

fn random_silence(rng: &mut Rng, base: Secs, n: u64) -> Silence {
    let start = base + rng.below(300) as i64;
    let scope = if rng.chance(40) {
        env_prod()
    } else {
        Scope::default()
    };
    Silence {
        id: id(5000 + n as u128),
        creator: id(9),
        created_at: base,
        comment: String::new(),
        scope,
        start,
        end: start + 1 + rng.below(200) as i64,
        recurrence: None,
    }
}

fn random_policy(rng: &mut Rng, base: Secs) -> PolicySet {
    let routes: Vec<Route> = (0..1 + rng.below(3) as usize)
        .map(|n| random_route(rng, n))
        .collect();
    let mut policy = PolicySet::routed(routes);
    policy.silences = (0..rng.below(3))
        .map(|n| random_silence(rng, base, n))
        .collect();
    if rng.chance(25) {
        policy.flap = Some(FlapConfig {
            window_secs: rng.pick(&[60i64, 150]),
            max_transitions: rng.pick(&[2u32, 3]),
        });
    }
    let issues = validate_policy(&policy);
    assert!(issues.is_empty(), "{issues:?}");
    policy
}

fn random_op(rng: &mut Rng, alerts: usize, with_legacy: bool) -> Op {
    let alert = rng.below(alerts as u64) as usize;
    let severity = if rng.chance(35) {
        Severity::Critical
    } else {
        Severity::Warning
    };
    let op = match rng.below(100) {
        0..=49 => Op::Breach { alert, severity },
        50..=74 => Op::Clear(alert),
        _ => Op::Ack(alert),
    };
    if !(with_legacy && rng.chance(25)) {
        return op;
    }
    match op {
        Op::Breach { alert, severity } => Op::LegacyBreach {
            alert: alert % 3,
            severity,
        },
        Op::Clear(alert) => Op::LegacyClear(alert % 3),
        other => other,
    }
}

fn random_scenario(seed: u64, base: Secs, with_legacy: bool, with_save: bool) -> Scenario {
    let mut rng = Rng(seed.wrapping_mul(0x1234_5678_9ABC_DEF1) | 1);
    let policy = random_policy(&mut rng, base);
    let alerts = 2 + rng.below(5) as usize;
    let mut ops: Timed = (0..6 + rng.below(25))
        .map(|_| {
            (
                base + rng.below(300) as i64,
                random_op(&mut rng, alerts, with_legacy),
            )
        })
        .collect();
    if with_save && rng.chance(30) {
        let later = random_policy(&mut rng, base);
        ops.push((base + rng.below(300) as i64, Op::Save(later)));
    }
    ops.sort_by_key(|(at, _)| *at);
    Scenario { policy, ops }
}

fn scenarios_wanted(default: u64) -> u64 {
    std::env::var("QA_S9B_SCENARIOS")
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(default)
}

// ---------------------------------------------------------------------------------------------------------------
// 1. the independent model
// ---------------------------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ModelPolicy {
    recipients: Vec<Target>,
    steps: Vec<(i64, Target)>,
    repeat: Option<(i64, u32)>,
    silences: Vec<(Secs, Secs)>,
}

fn model_route(rng: &mut Rng) -> (Route, Vec<(i64, Target)>, Option<(i64, u32)>) {
    let recipients: Vec<Target> = (1..=1 + rng.below(2)).map(|n| chan(n as u128)).collect();
    let mut route = Route::new(id(1000), recipients);
    let mut steps = Vec::new();
    for n in 0..rng.below(4) {
        let delay = rng.pick(&[0i64, 1, 7, 30, 90, -5]);
        let target = chan(10 + n as u128);
        route.steps.push(EscalationStep {
            delay_secs: delay,
            targets: vec![target.clone()],
        });
        steps.push((delay.max(0), target));
    }
    let mut repeat = None;
    if rng.chance(40) {
        let (every, max) = (rng.pick(&[60i64, 90, 150]), rng.below(4) as u32);
        route.repeat = Some(Repeat {
            every_secs: every,
            max_repeats: max,
        });
        repeat = Some((every.max(60), max));
    }
    (route, steps, repeat)
}

fn model_silences(rng: &mut Rng) -> Vec<Silence> {
    (0..rng.below(3))
        .map(|n| {
            let start = rng.below(300) as i64;
            let mut silence = random_silence(rng, 0, n);
            silence.scope = Scope::default();
            silence.start = start;
            silence.end = start + rng.below(150) as i64;
            silence
        })
        .collect()
}

fn model_ops(rng: &mut Rng) -> Timed {
    let alerts = 1 + rng.below(3) as usize;
    let mut ops: Timed = Vec::new();
    for _ in 0..4 + rng.below(16) {
        let at = rng.below(300) as i64;
        let alert = rng.below(alerts as u64) as usize;
        let op = match rng.below(100) {
            0..=44 => Op::Breach {
                alert,
                severity: Severity::Warning,
            },
            45..=59 => Op::Breach {
                alert,
                severity: Severity::Critical,
            },
            60..=79 => Op::Clear(alert),
            _ => Op::Ack(alert),
        };
        ops.push((at, op));
    }
    ops.sort_by_key(|(at, _)| *at);
    ops
}

fn model_policy(seed: u64) -> (ModelPolicy, PolicySet, Timed) {
    let mut rng = Rng(seed.wrapping_mul(0x2545_F491_4F6C_DD1D) | 1);
    let (route, steps, repeat) = model_route(&mut rng);
    let mut policy = PolicySet::routed(vec![route.clone()]);
    policy.silences = model_silences(&mut rng);
    let silences = policy.silences.iter().map(|s| (s.start, s.end)).collect();
    let model = ModelPolicy {
        recipients: route.recipients,
        steps,
        repeat,
        silences,
    };
    (model, policy, model_ops(&mut rng))
}

type Sent = (Secs, NoticeKind, Target, u32, usize);

#[derive(Default)]
struct ModelAlert {
    open: bool,
    acked: bool,
    severity: Option<Severity>,
    sent: usize,
    repeats: u32,
    due: Option<Secs>,
    told: Vec<Target>,
    held_clear: Option<Vec<Target>>,
}

impl ModelAlert {
    fn restart(&mut self, severity: Severity, t: Secs) {
        self.severity = Some(severity);
        self.acked = false;
        self.sent = 0;
        self.repeats = 0;
        self.due = Some(t);
    }
}

struct Model {
    policy: ModelPolicy,
    alerts: Vec<ModelAlert>,
    sends: Vec<Sent>,
}

impl Model {
    fn silenced(&self, t: Secs) -> bool {
        self.policy.silences.iter().any(|(s, e)| *s <= t && t < *e)
    }

    fn targets_of(&self, stage: usize) -> Vec<Target> {
        let step = stage.checked_sub(1).and_then(|n| self.policy.steps.get(n));
        match (stage, step, self.policy.steps.last()) {
            (0, _, _) | (_, None, None) => self.policy.recipients.clone(),
            (_, Some((_, target)), _) | (_, None, Some((_, target))) => vec![target.clone()],
        }
    }

    fn flush_held_clears(&mut self, t: Secs) {
        if self.silenced(t) {
            return;
        }
        for index in 0..self.alerts.len() {
            for target in self.alerts[index].held_clear.take().unwrap_or_default() {
                self.sends.push((t, NoticeKind::Clear, target, 0, index));
            }
        }
    }

    fn advance(&mut self, t: Secs) {
        self.flush_held_clears(t);
        for index in 0..self.alerts.len() {
            if self.alerts[index].open && !self.alerts[index].acked {
                self.send_due(t, index);
            }
        }
    }

    fn send_due(&mut self, t: Secs, index: usize) {
        while self.alerts[index].due.is_some_and(|due| due <= t) && !self.silenced(t) {
            let (kind, step) = self.stage_kind(index);
            let sent = self.alerts[index].sent;
            for target in self.targets_of(sent) {
                if !self.alerts[index].told.contains(&target) {
                    self.alerts[index].told.push(target.clone());
                }
                self.sends.push((t, kind, target, step, index));
            }
            self.arm_next(t, index, kind);
        }
    }

    fn stage_kind(&self, index: usize) -> (NoticeKind, u32) {
        let sent = self.alerts[index].sent;
        match sent {
            0 => (NoticeKind::Alert, 0),
            n if n <= self.policy.steps.len() => (NoticeKind::Escalation, n as u32),
            _ => (NoticeKind::Repeat, self.alerts[index].repeats + 1),
        }
    }

    fn arm_next(&mut self, t: Secs, index: usize, kind: NoticeKind) {
        let alert = &mut self.alerts[index];
        if kind == NoticeKind::Repeat {
            alert.repeats += 1;
        } else {
            alert.sent += 1;
        }
        let steps = &self.policy.steps;
        alert.due = if (1..=steps.len()).contains(&alert.sent) {
            Some(t + steps[alert.sent - 1].0)
        } else {
            let repeats = alert.repeats;
            let more = self.policy.repeat.filter(|(_, max)| repeats < *max);
            more.map(|(every, _)| t + every)
        };
    }

    fn event(&mut self, t: Secs, op: &Op) {
        match op {
            Op::Breach { alert, severity } => self.breach(t, *alert, *severity),
            Op::Clear(alert) => self.clear(t, *alert),
            Op::Ack(alert) => {
                let state = &mut self.alerts[*alert];
                if state.open && !state.acked {
                    state.acked = true;
                    state.due = None;
                }
            }
            _ => unreachable!("the model has no legacy or save operations"),
        }
    }

    fn breach(&mut self, t: Secs, alert: usize, severity: Severity) {
        let state = &mut self.alerts[alert];
        if !state.open {
            state.held_clear = None;
            state.open = true;
            state.told.clear();
            state.restart(severity, t);
        } else if Some(severity) > state.severity {
            state.restart(severity, t);
        }
    }

    fn clear(&mut self, t: Secs, alert: usize) {
        if !self.alerts[alert].open {
            return;
        }
        let silenced = self.silenced(t);
        let state = &mut self.alerts[alert];
        state.open = false;
        state.due = None;
        let told = std::mem::take(&mut state.told);
        if silenced && !told.is_empty() {
            state.held_clear = Some(told);
            return;
        }
        for target in told {
            self.sends.push((t, NoticeKind::Clear, target, 0, alert));
        }
    }
}

fn model_run(policy: &ModelPolicy, ops: &Timed, alerts: usize, end: Secs) -> Vec<Sent> {
    let mut model = Model {
        policy: policy.clone(),
        alerts: (0..alerts).map(|_| ModelAlert::default()).collect(),
        sends: Vec::new(),
    };
    for t in 0..=end {
        model.advance(t);
        for (_, op) in ops.iter().filter(|(at, _)| *at == t) {
            model.event(t, op);
            model.advance(t);
        }
    }
    model.sends
}

fn plain_event(cluster: Uuid, op: &Op) -> Event {
    match op {
        Op::Breach { alert, severity } => Event::Breach(alert_of(cluster, *alert, *severity)),
        Op::Clear(alert) => Event::Clear(key(cluster, *alert)),
        Op::Ack(alert) => Event::Ack {
            key: key(cluster, *alert),
            by: AckSource::User(id(7)),
        },
        _ => unreachable!("the model scenarios have no legacy or save operations"),
    }
}

fn sent_of(at: Secs, decisions: &[Decision]) -> Vec<Sent> {
    let index = |key: &AlertKey| (key.rule.as_u128() - 100) as usize;
    let notices = decisions.iter().filter_map(|decision| match decision {
        Decision::Send(notice) => Some(notice),
        _ => None,
    });
    notices
        .map(|n| (at, n.kind, n.target.clone(), n.step, index(&n.keys[0])))
        .collect()
}

fn engine_run(policy: &PolicySet, ops: &Timed, cluster: Uuid, end: Secs) -> Vec<Sent> {
    let mut state = PolicyState::default();
    let mut sends: Vec<Sent> = Vec::new();
    for t in 0..=end {
        let events = std::iter::once(Event::Tick).chain(
            ops.iter()
                .filter(|(at, _)| *at == t)
                .map(|(_, op)| plain_event(cluster, op)),
        );
        for event in events {
            let (outcome, next) = evaluate_owned(policy, state, &event, t);
            state = next;
            sends.extend(sent_of(t, &outcome.decisions));
        }
    }
    sends
}

fn one_model_scenario(seed: u64) -> Option<(Vec<Sent>, Vec<Sent>, Timed)> {
    let (mpolicy, policy, ops) = model_policy(seed);
    let mut expected = model_run(&mpolicy, &ops, 3, 1400);
    let mut actual = engine_run(&policy, &ops, id(1), 1400);
    expected.sort();
    actual.sort();
    (expected != actual).then_some((expected, actual, ops))
}

fn model_totals(wanted: u64) -> (usize, usize) {
    let (mut notices, mut clears) = (0, 0);
    for seed in 1..=wanted {
        let (mpolicy, _, ops) = model_policy(seed);
        let sent = model_run(&mpolicy, &ops, 3, 1400);
        notices += sent.len();
        clears += sent.iter().filter(|s| s.1 == NoticeKind::Clear).count();
    }
    (notices, clears)
}

#[test]
fn an_independent_model_agrees_with_the_engine() {
    let wanted = scenarios_wanted(1500);
    let differences: Vec<(u64, Vec<Sent>, Vec<Sent>, Timed)> = (1..=wanted)
        .filter_map(|seed| one_model_scenario(seed).map(|(e, a, o)| (seed, e, a, o)))
        .collect();
    let (notices, clears) = model_totals(wanted);
    eprintln!(
        "MODEL: {wanted} scenarios, {notices} notices, {clears} clears, {} scenarios differ",
        differences.len()
    );
    if let Some((seed, expected, actual, ops)) = differences.first() {
        let missing: Vec<_> = expected.iter().filter(|s| !actual.contains(s)).collect();
        let extra: Vec<_> = actual.iter().filter(|s| !expected.contains(s)).collect();
        panic!("seed {seed}: ops {ops:?}\nmodel only {missing:?}\nengine only {extra:?}");
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 2. the evaluator over slices against the engine over the whole state
// ---------------------------------------------------------------------------------------------------------------

struct World {
    clock: Arc<ManualClock>,
    repo: Arc<dyn NotificationPolicyRepo>,
    eval: PolicyEvaluator,
    cluster: Uuid,
}

impl World {
    fn new(repo: Arc<dyn NotificationPolicyRepo>, cluster: Uuid) -> Self {
        let clock = Arc::new(ManualClock::at_unix(POLICY_T0));
        let eval = PolicyEvaluator::new(repo.clone(), clock.clone());
        World {
            clock,
            repo,
            eval,
            cluster,
        }
    }

    async fn routed(&self, event: Event) -> vezha_application::Evaluated {
        let done = self
            .eval
            .on_event(self.cluster, &RulePolicy::Routed, event)
            .await;
        done.expect("a routed event")
    }

    async fn due(&self, at: Secs) -> Vec<Uuid> {
        self.repo.due_clusters(at, 10).await.expect("due clusters")
    }

    /// One pass of the scheduler; the notices it put in the outbox.
    async fn tick(&self) -> usize {
        self.eval.tick_due(10).await.expect("tick").notices
    }

    /// Saves a first policy and lets the full tick that a saved policy asks for run.
    async fn first_policy(&self, policy: &PolicySet) {
        self.eval
            .save_policy(self.cluster, policy, 0)
            .await
            .expect("save");
        self.tick().await;
    }

    fn set_time(&self, at: Secs) {
        self.clock
            .set(datetime::from_unix(at, 0).expect("an instant"));
    }

    async fn drain_outbox(&self, now: Secs) -> Vec<Notice> {
        let pending: Vec<OutboxEntry> = self
            .repo
            .pending_outbox(self.cluster, 1_000_000)
            .await
            .expect("pending outbox");
        let ids: Vec<i64> = pending.iter().map(|entry| entry.id).collect();
        if !ids.is_empty() {
            let marked = self.repo.mark_outbox_sent(self.cluster, &ids, now).await;
            assert_eq!(marked.expect("mark sent") as usize, ids.len());
        }
        pending.into_iter().map(|entry| entry.notice).collect()
    }
}

fn sends_of(decisions: &[Decision]) -> Vec<Notice> {
    let notices = decisions.iter().filter_map(|decision| match decision {
        Decision::Send(notice) => Some(notice.clone()),
        _ => None,
    });
    notices.collect()
}

fn record_word(what: &Recorded) -> &'static str {
    match what {
        Recorded::Opened(_) => "opened",
        Recorded::Escalated(_) => "escalated",
        Recorded::Acknowledged(_) => "acknowledged",
        Recorded::Resolved => "resolved",
    }
}

fn is_logged(decision: &Decision) -> Option<(&'static str, String)> {
    match decision {
        Decision::Record { key, what } => Some((record_word(what), key.dedupe_key())),
        Decision::Suppress(held) => {
            let quiet = matches!(
                held.reason,
                SuppressReason::NotActive | SuppressReason::AlreadyAcknowledged
            );
            let alert = held.keys.first().map(|key| key.dedupe_key());
            (!quiet).then(|| ("suppressed", alert.unwrap_or_default()))
        }
        _ => None,
    }
}

type Logged = (Secs, &'static str, String);

struct Reference {
    policy: PolicySet,
    state: PolicyState,
    legacy: PolicyState,
    wake: Option<Secs>,
    logged: Vec<Logged>,
}

impl Reference {
    fn new(policy: PolicySet) -> Self {
        Reference {
            policy,
            state: PolicyState::default(),
            legacy: PolicyState::default(),
            wake: None,
            logged: Vec::new(),
        }
    }

    fn log(&mut self, at: Secs, decisions: &[Decision]) {
        for (word, alert) in decisions.iter().filter_map(is_logged) {
            self.logged.push((at, word, alert));
        }
    }

    fn routed(&mut self, event: &Event, now: Secs) -> Vec<Decision> {
        let held = std::mem::take(&mut self.state);
        let (outcome, state) = evaluate_owned(&self.policy, held, event, now);
        self.state = state;
        self.wake = outcome.next_wakeup;
        self.log(now, &outcome.decisions);
        outcome.decisions
    }

    /// What the whole-state engine decides for `plan` at `at` (time moves to `at` before a routed event).
    fn decide(&mut self, plan: &Plan, at: Secs) -> Vec<Decision> {
        match &plan.legacy {
            Some(target) => self.legacy(&plan.event, at, target.clone()),
            None => {
                let mut all = self.routed(&Event::Tick, at);
                all.extend(self.routed(&plan.event, at));
                all
            }
        }
    }

    fn legacy(&mut self, event: &Event, now: Secs, target: Target) -> Vec<Decision> {
        let policy = PolicySet::legacy_cooldown(LEGACY_COOLDOWN, target);
        let held = std::mem::take(&mut self.legacy);
        let (outcome, state) = evaluate_owned(&policy, held, event, now);
        self.legacy = state;
        self.log(now, &outcome.decisions);
        outcome.decisions
    }
}

fn describe(notices: &[Notice]) -> String {
    let one = |n: &Notice| {
        let rules: Vec<u128> = n.keys.iter().map(|k| k.rule.as_u128()).collect();
        format!("{:?}/{:?}/{rules:?}/{}", n.kind, n.target, n.step)
    };
    notices.iter().map(one).collect::<Vec<_>>().join(" ; ")
}

/// What an operation is to the evaluator: the rule, the event, and the legacy target when it is a legacy operation.
struct Plan {
    rule: RulePolicy,
    event: Event,
    legacy: Option<Target>,
}

fn legacy_plan(alert: usize, event: Event) -> Plan {
    let target = Target::Selection(id(900 + alert as u128));
    let rule = RulePolicy::Legacy {
        cooldown_secs: LEGACY_COOLDOWN,
        target: target.clone(),
    };
    Plan {
        rule,
        event,
        legacy: Some(target),
    }
}

fn plan_of(cluster: Uuid, op: &Op) -> Plan {
    match op {
        Op::LegacyBreach { alert, severity } => {
            let mut breach = alert_of(cluster, *alert, *severity);
            breach.key = legacy_key(cluster, *alert);
            legacy_plan(*alert, Event::Breach(breach))
        }
        Op::LegacyClear(alert) => legacy_plan(*alert, Event::Clear(legacy_key(cluster, *alert))),
        other => Plan {
            rule: RulePolicy::Routed,
            event: plain_event(cluster, other),
            legacy: None,
        },
    }
}

/// The evaluator and the reference, run side by side through one scenario.
struct Differential<'a> {
    world: &'a World,
    reference: Reference,
    version: i64,
    base: Secs,
    notices: usize,
}

impl Differential<'_> {
    async fn tick_and_compare(&mut self, at: Secs, what: &str) -> Result<(), String> {
        let world = self.world;
        world
            .eval
            .tick_due(100)
            .await
            .map_err(|e| format!("tick_due: {e:?}"))?;
        let got = world.drain_outbox(at).await;
        let want = sends_of(&self.reference.routed(&Event::Tick, at));
        if got != want {
            let (got, want) = (describe(&got), describe(&want));
            return Err(format!(
                "t={} {what}: stored {got} vs whole-state {want}",
                at - self.base
            ));
        }
        self.notices += want.len();
        Ok(())
    }

    async fn scheduler_step(&mut self, at: Secs) -> Result<(), String> {
        self.tick_and_compare(at, "scheduler tick").await?;
        let still = self.world.repo.due_clusters(at, 10).await;
        if !still.map_err(|e| format!("due: {e:?}"))?.is_empty() {
            return Err(format!(
                "t={} still due after its tick: a stale wake-up",
                at - self.base
            ));
        }
        Ok(())
    }

    async fn save(&mut self, policy: &PolicySet, at: Secs) -> Result<(), String> {
        let saved = self
            .world
            .eval
            .save_policy(self.world.cluster, policy, self.version)
            .await;
        match saved.map_err(|e| format!("save: {e:?}"))? {
            SaveOutcome::Saved { version } => self.version = version,
            other => return Err(format!("save: {other:?}")),
        }
        self.reference.policy = policy.clone();
        self.tick_and_compare(at, "tick after a saved policy").await
    }

    async fn event(&mut self, op: &Op, at: Secs) -> Result<(), String> {
        let world = self.world;
        let plan = plan_of(world.cluster, op);
        let (cluster, event) = (world.cluster, plan.event.clone());
        let done = world.eval.on_event(cluster, &plan.rule, event).await;
        let evaluated = done.map_err(|e| format!("on_event: {e:?}"))?;
        let want = self.reference.decide(&plan, at);
        let t = at - self.base;
        if evaluated.decisions != want {
            let stored = &evaluated.decisions;
            return Err(format!(
                "t={t} {op:?}: decisions differ\nstored {stored:?}\nwhole  {want:?}"
            ));
        }
        let got = world.drain_outbox(at).await;
        if got != sends_of(&want) {
            return Err(format!(
                "t={t} {op:?}: outbox {} vs {}",
                describe(&got),
                describe(&sends_of(&want))
            ));
        }
        self.notices += got.len();
        Ok(())
    }

    async fn apply(&mut self, op: &Op, at: Secs) -> Result<(), String> {
        match op {
            Op::Save(policy) => self.save(policy, at).await,
            other => self.event(other, at).await,
        }
    }
}

fn next_time(next_op: Option<Secs>, wake: Option<Secs>) -> Option<Secs> {
    match (next_op, wake) {
        (Some(op), Some(wake)) => Some(op.min(wake)),
        (one, other) => one.or(other),
    }
}

async fn start<'a>(world: &'a World, scenario: &Scenario) -> Result<Differential<'a>, String> {
    world.set_time(POLICY_T0);
    let saved = world
        .eval
        .save_policy(world.cluster, &scenario.policy, 0)
        .await;
    let version = match saved.map_err(|e| format!("save: {e:?}"))? {
        SaveOutcome::Saved { version } => version,
        other => return Err(format!("save: {other:?}")),
    };
    Ok(Differential {
        world,
        reference: Reference::new(scenario.policy.clone()),
        version,
        base: POLICY_T0,
        notices: 0,
    })
}

/// Runs the scenario through the evaluator and the reference; (notices compared, scheduler steps), or the first
/// difference.
async fn differential(world: &World, scenario: &Scenario) -> Result<(usize, usize), String> {
    let mut run = start(world, scenario).await?;
    let mut ops = scenario.ops.iter().peekable();
    let (mut steps, mut last) = (0, run.base);
    while let Some(next) = next_time(ops.peek().map(|(at, _)| *at), run.reference.wake) {
        let at = next.max(last);
        if at > run.base + 20_000 {
            return Err("a wake-up that never ends".to_string());
        }
        (steps, last) = (steps + 1, at);
        world.set_time(at);
        run.scheduler_step(at).await?;
        while let Some((_, op)) = ops.next_if(|(op_at, _)| *op_at <= at) {
            run.apply(op, at).await?;
        }
    }
    final_state(world, &run.reference, last).await?;
    Ok((run.notices, steps))
}

fn compare<T: PartialEq + std::fmt::Debug>(
    what: &str,
    stored: &T,
    whole: &T,
) -> Result<(), String> {
    if stored == whole {
        return Ok(());
    }
    Err(format!(
        "final {what} differ\nstored {stored:?}\nwhole  {whole:?}"
    ))
}

async fn final_state(world: &World, reference: &Reference, last: Secs) -> Result<(), String> {
    let request = SliceRequest {
        now: last + 100 * 86_400,
        keys: Vec::new(),
        due: true,
        due_limit: 1_000_000,
        allow_full: true,
    };
    let slice = world.repo.load_slice(world.cluster, &request).await;
    let state = slice.map_err(|e| format!("final slice: {e:?}"))?.state();
    compare("alerts", &state.alerts, &reference.state.alerts)?;
    compare("groups", &state.groups, &reference.state.groups)?;
    compare(
        "held clears",
        &state.held_clears,
        &reference.state.held_clears,
    )?;
    compare("legacy incidents", &state.legacy, &reference.legacy.legacy)?;
    compare_logs(world, reference).await
}

async fn compare_logs(world: &World, reference: &Reference) -> Result<(), String> {
    let log = world.repo.decision_log(world.cluster, 1_000_000).await;
    let log = log.map_err(|e| format!("log: {e:?}"))?;
    let stored: Vec<(Secs, String, String)> = log
        .iter()
        .rev()
        .map(|entry| (entry.at, entry.word.clone(), entry.alert.clone()))
        .collect();
    let whole: Vec<(Secs, String, String)> = reference
        .logged
        .iter()
        .map(|(at, word, alert)| (*at, word.to_string(), alert.clone()))
        .collect();
    compare("decision logs", &stored, &whole)
}

type WorldFuture = Pin<Box<dyn Future<Output = World>>>;

async fn run_scenarios(world_for: impl Fn() -> WorldFuture, wanted: u64, label: &str) {
    let mut failures: Vec<String> = Vec::new();
    let (mut notices, mut steps) = (0usize, 0usize);
    for seed in 1..=wanted {
        let world = world_for().await;
        let scenario = random_scenario(seed, POLICY_T0, true, true);
        match differential(&world, &scenario).await {
            Ok((n, s)) => (notices, steps) = (notices + n, steps + s),
            Err(error) => failures.push(format!("seed {seed}: {error}\nscenario {scenario:?}")),
        }
    }
    eprintln!(
        "{label}: {wanted} scenarios, {notices} notices compared, {steps} scheduler steps, {} failures",
        failures.len()
    );
    if let Some(first) = failures.first() {
        panic!(
            "{} of {wanted} scenarios differ; the first:\n{first}",
            failures.len()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_slice_evaluator_equals_the_whole_state_engine_on_the_double() {
    let make = || -> WorldFuture {
        Box::pin(async {
            let store = Arc::new(InMemoryPolicyStore::new());
            let cluster = store.cluster().await;
            World::new(store, cluster)
        })
    };
    run_scenarios(make, scenarios_wanted(400), "double").await;
}

async fn the_world_of_one_escalating_route() -> World {
    let store = Arc::new(InMemoryPolicyStore::new());
    let cluster = store.cluster().await;
    let world = World::new(store, cluster);
    let mut route = Route::new(id(1000), vec![chan(1)]);
    route.steps = vec![EscalationStep {
        delay_secs: 60,
        targets: vec![chan(2)],
    }];
    world.first_policy(&PolicySet::routed(vec![route])).await;
    world
}

fn acknowledged(decision: &Decision) -> bool {
    matches!(
        decision,
        Decision::Record {
            what: Recorded::Acknowledged(_),
            ..
        }
    )
}

/// The acknowledgement names an alert that is NOT due: its row is read because the event names it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_acknowledgement_of_an_alert_that_is_not_due_cancels_its_escalation() {
    let world = the_world_of_one_escalating_route().await;
    let opened = alert_of(world.cluster, 1, Severity::Critical);
    assert_eq!(world.routed(Event::Breach(opened)).await.notices, 1);
    world.set_time(POLICY_T0 + 10);
    let by = AckSource::User(id(7));
    let acked = world
        .routed(Event::Ack {
            key: key(world.cluster, 1),
            by,
        })
        .await;
    assert!(
        acked.decisions.iter().any(acknowledged),
        "{:?}",
        acked.decisions
    );
    world.set_time(POLICY_T0 + 100);
    assert_eq!(world.tick().await, 0, "the escalation is cancelled");
}

fn silence_between(start: Secs, end: Secs) -> Silence {
    Silence {
        id: id(5000),
        creator: id(9),
        created_at: POLICY_T0,
        comment: String::new(),
        scope: Scope::default(),
        start,
        end,
        recurrence: None,
    }
}

/// A held clear that the scheduler flushes leaves the cluster with nothing due (the wake-up of the cluster follows).
async fn a_flushed_held_clear_leaves_nothing_due(world: World) {
    let mut policy = PolicySet::routed(vec![Route::new(id(1000), vec![chan(1)])]);
    policy.silences = vec![silence_between(POLICY_T0 + 50, POLICY_T0 + 500)];
    world.first_policy(&policy).await;
    world
        .routed(Event::Breach(alert_of(
            world.cluster,
            1,
            Severity::Critical,
        )))
        .await;
    world.set_time(POLICY_T0 + 100);
    world.routed(Event::Clear(key(world.cluster, 1))).await;
    assert!(
        world.due(POLICY_T0 + 499).await.is_empty(),
        "the clear is held: nothing is due before the silence ends"
    );
    world.set_time(POLICY_T0 + 500);
    assert_eq!(
        world.tick().await,
        1,
        "the held clear goes out when the silence ends"
    );
    let still = world.due(POLICY_T0 + 501).await;
    assert!(
        still.is_empty(),
        "nothing is due after the flush: the cluster's wake-up was refreshed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flushed_held_clear_leaves_nothing_due_on_the_double() {
    let store = Arc::new(InMemoryPolicyStore::new());
    let cluster = store.cluster().await;
    a_flushed_held_clear_leaves_nothing_due(World::new(store, cluster)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_flushed_held_clear_leaves_nothing_due_on_postgres() {
    let _ = NEEDS_DATABASE;
    let (db, _fixture, cluster) = pg_world().await;
    let repo: Arc<dyn NotificationPolicyRepo> = common::policy_db::policy_store(&db, 4);
    a_flushed_held_clear_leaves_nothing_due(World::new(repo, cluster)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_slice_evaluator_equals_the_whole_state_engine_on_postgres() {
    let _ = NEEDS_DATABASE;
    let (db, fixture, first) = pg_world().await;
    let repo: Arc<dyn NotificationPolicyRepo> = common::policy_db::policy_store(&db, 6);
    let known = std::sync::Mutex::new(Some(first));
    let fixture = Arc::new(fixture);
    let make = || -> WorldFuture {
        let (repo, fixture) = (repo.clone(), fixture.clone());
        let reused = known.lock().unwrap().take();
        Box::pin(async move {
            let cluster = match reused {
                Some(cluster) => cluster,
                None => fixture.cluster().await,
            };
            World::new(repo, cluster)
        })
    };
    run_scenarios(make, scenarios_wanted(150), "postgres").await;
}
