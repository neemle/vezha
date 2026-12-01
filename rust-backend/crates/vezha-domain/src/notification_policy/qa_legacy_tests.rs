//! QA of S9a: the legacy policy against a model of the `incidents` table that was written from `alert_eval.rs`
//! (`in_cooldown`, `fire_incident`, `fire_group_incident`, `resolve_stale_incidents`) and from `alerting.rs`
//! (`effective_cooldown_secs`, `is_past_resolve_window`), not from the author's tests. The streams come from a
//! generator of its own: several keys (two dimensions of one rule, a second rule, an AND-group), a cooldown per key that
//! changes in the middle of a stream, gaps from zero to several days, severities, clears, ticks and acknowledgements.
use super::*;
use std::collections::BTreeMap;
use uuid::Uuid;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

#[derive(Clone, Copy)]
struct Row {
    key: usize,
    started_ms: i64,
    ended: bool,
    severity: Severity,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Note {
    key: usize,
    clear: bool,
    started_s: i64,
    critical: bool,
}

#[derive(Clone, Copy)]
struct KeyConfig {
    cooldown: i32,
    group: bool,
}

fn window_ms(cooldown: i32) -> i64 {
    i64::from(cooldown.max(60)) * 1000
}

/// `fire_incident`: no incident of the key that started inside the window (an ended one counts), else a new row.
fn model_fire(
    rows: &mut Vec<Row>,
    key: usize,
    cooldown: i32,
    now_ms: i64,
    severity: Severity,
) -> Vec<Note> {
    let window = window_ms(cooldown);
    if rows
        .iter()
        .any(|row| row.key == key && row.started_ms > now_ms - window)
    {
        return Vec::new();
    }
    rows.push(Row {
        key,
        started_ms: now_ms,
        ended: false,
        severity,
    });
    vec![note(key, false, now_ms, severity)]
}

fn note(key: usize, clear: bool, started_ms: i64, severity: Severity) -> Note {
    Note {
        key,
        clear,
        started_s: started_ms.div_euclid(1000),
        critical: severity == Severity::Critical,
    }
}

/// `resolve_stale_incidents`: every open incident of the key older than the window closes, a rule's with a notice.
fn model_resolve(rows: &mut [Row], key: usize, config: KeyConfig, now_ms: i64) -> Vec<Note> {
    let window = window_ms(config.cooldown);
    let mut notes = Vec::new();
    for row in rows.iter_mut().filter(|row| row.key == key && !row.ended) {
        if now_ms - row.started_ms > window {
            row.ended = true;
            if !config.group {
                notes.push(note(key, true, row.started_ms, row.severity));
            }
        }
    }
    notes
}

struct World {
    keys: Vec<AlertKey>,
    configs: Vec<KeyConfig>,
    rows: Vec<Row>,
    state: PolicyState,
}

fn uuid(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn new_world(rng: &mut Rng) -> World {
    let key = |rule: u128, dim: &str| AlertKey {
        cluster: uuid(1),
        server: uuid(2),
        rule: uuid(rule),
        dim: dim.to_string(),
    };
    let cooldowns = [
        -5, 0, 1, 59, 60, 61, 120, 300, 1_000, 3_600, 86_400, 200_000,
    ];
    let configs = (0..4)
        .map(|index| KeyConfig {
            cooldown: cooldowns[rng.below(cooldowns.len() as u64) as usize],
            group: index == 3,
        })
        .collect();
    World {
        keys: vec![key(10, ""), key(10, "d2"), key(11, ""), key(12, "")],
        configs,
        rows: Vec::new(),
        state: PolicyState::default(),
    }
}

fn policy_of(world: &World, key: usize) -> PolicySet {
    let config = world.configs[key];
    let target = Target::Selection(world.keys[key].rule);
    if config.group {
        PolicySet::legacy_group_cooldown(config.cooldown, target)
    } else {
        PolicySet::legacy_cooldown(config.cooldown, target)
    }
}

fn engine_notes(world: &World, outcome: &Outcome) -> Vec<Note> {
    outcome
        .sends()
        .iter()
        .map(|notice| Note {
            key: world
                .keys
                .iter()
                .position(|key| *key == notice.keys[0])
                .unwrap(),
            clear: notice.kind == NoticeKind::Clear,
            started_s: notice.opened_at,
            critical: notice.severity == Severity::Critical,
        })
        .collect()
}

#[derive(Clone, Copy)]
enum Op {
    Breach(Severity),
    Clear,
    Tick,
    Ack,
}

fn pick_op(rng: &mut Rng) -> Op {
    match rng.below(20) {
        0..=8 => Op::Breach(Severity::Warning),
        9..=11 => Op::Breach(Severity::Critical),
        12..=17 => Op::Clear,
        18 => Op::Tick,
        _ => Op::Ack,
    }
}

fn pick_gap_ms(rng: &mut Rng, subsecond: bool) -> i64 {
    let secs = match rng.below(20) {
        0..=7 => rng.below(120),
        8..=14 => 30 + rng.below(400),
        15..=17 => rng.below(7_000),
        18 => 80_000 + rng.below(10_000),
        _ => 170_000 + rng.below(120_000),
    } as i64;
    let sub = if subsecond { rng.below(1000) as i64 } else { 0 };
    secs * 1000 + sub
}

fn engine_event(world: &World, key: usize, op: Op) -> Event {
    let alert_key = world.keys[key].clone();
    match op {
        Op::Breach(severity) => Event::Breach(Alert {
            key: alert_key,
            severity,
            labels: BTreeMap::new(),
            flapping: false,
        }),
        Op::Clear => Event::Clear(alert_key),
        Op::Tick => Event::Tick,
        Op::Ack => Event::Ack {
            key: alert_key,
            by: AckSource::User(uuid(7)),
        },
    }
}

fn model_step(world: &mut World, key: usize, op: Op, now_ms: i64) -> Vec<Note> {
    let config = world.configs[key];
    match op {
        Op::Breach(severity) => model_fire(&mut world.rows, key, config.cooldown, now_ms, severity),
        Op::Clear => model_resolve(&mut world.rows, key, config, now_ms),
        Op::Tick | Op::Ack => Vec::new(),
    }
}

/// One step of both sides; the engine gets `to_engine(now_ms)`. Returns the model's and the engine's notes, sorted.
fn step(
    world: &mut World,
    rng: &mut Rng,
    now_ms: i64,
    to_engine: fn(i64) -> i64,
) -> (Vec<Note>, Vec<Note>) {
    let key = rng.below(world.keys.len() as u64) as usize;
    if rng.below(12) == 0 {
        world.configs[key].cooldown = [60, 90, 300, 2_000, 50_000][rng.below(5) as usize];
    }
    let op = pick_op(rng);
    let mut expected = model_step(world, key, op, now_ms);
    let policy = policy_of(world, key);
    let event = engine_event(world, key, op);
    let held = std::mem::take(&mut world.state);
    let (outcome, state) = evaluate_owned(&policy, held, &event, to_engine(now_ms));
    world.state = state;
    let mut actual = engine_notes(world, &outcome);
    expected.sort();
    actual.sort();
    (expected, actual)
}

fn whole_seconds(now_ms: i64) -> i64 {
    now_ms / 1000
}

fn floor_seconds(now_ms: i64) -> i64 {
    now_ms.div_euclid(1000)
}

#[derive(Default)]
struct Report {
    steps: usize,
    alerts: usize,
    clears: usize,
    differences: Vec<String>,
}

/// Runs one stream and asserts nothing: what it saw is in the report.
fn run_stream(seed: u64, subsecond: bool, to_engine: fn(i64) -> i64) -> Report {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut world = new_world(&mut rng);
    let mut now_ms = 1_700_000_000_000i64;
    let mut report = Report::default();
    for index in 0..150 {
        now_ms += pick_gap_ms(&mut rng, subsecond);
        let (expected, actual) = step(&mut world, &mut rng, now_ms, to_engine);
        report.steps += 1;
        report.clears += expected.iter().filter(|note| note.clear).count();
        report.alerts += expected.iter().filter(|note| !note.clear).count();
        if expected != actual {
            report.differences.push(format!(
                "seed {seed} step {index}: model {expected:?} engine {actual:?}"
            ));
        }
    }
    report
}

#[test]
fn the_policy_agrees_with_a_model_of_the_incidents_table_over_1500_streams_of_whole_seconds() {
    let mut total = Report::default();
    for seed in 1..=1_500u64 {
        let report = run_stream(seed, false, whole_seconds);
        assert!(report.differences.is_empty(), "{}", report.differences[0]);
        total.steps += report.steps;
        total.alerts += report.alerts;
        total.clears += report.clears;
    }
    assert_eq!(total.steps, 1_500 * 150);
    assert!(
        total.alerts > 10_000 && total.clears > 5_000,
        "{} {}",
        total.alerts,
        total.clears
    );
}

/// The first difference of a stream cut to whole seconds: an early alert, a late clear, or anything else.
fn classify(expected: &[Note], actual: &[Note]) -> &'static str {
    let early = actual
        .iter()
        .any(|note| !note.clear && !expected.contains(note));
    let late = expected
        .iter()
        .any(|note| note.clear && !actual.contains(note));
    match (early, late) {
        (true, false) if expected.len() < actual.len() => "early",
        (false, true) if expected.len() > actual.len() => "late",
        _ => "other",
    }
}

fn first_difference_of_a_cut_stream(seed: u64) -> Option<&'static str> {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut world = new_world(&mut rng);
    let mut now_ms = 1_700_000_000_000i64;
    for _ in 0..150 {
        now_ms += pick_gap_ms(&mut rng, true);
        let (expected, actual) = step(&mut world, &mut rng, now_ms, floor_seconds);
        if expected != actual {
            return Some(classify(&expected, &actual));
        }
    }
    None
}

#[test]
fn a_clock_cut_to_seconds_makes_the_engine_early_with_an_alert_or_late_with_a_clear_only() {
    let kinds: Vec<&str> = (1..=1_000u64)
        .filter_map(first_difference_of_a_cut_stream)
        .collect();
    let count = |name: &str| kinds.iter().filter(|kind| **kind == name).count();
    assert!(count("early") > 0 && count("late") > 0);
    assert_eq!(
        count("other"),
        0,
        "early {} late {}",
        count("early"),
        count("late")
    );
    assert!(kinds.len() < 600, "{} of 1000 streams differ", kinds.len());
}

#[test]
fn the_legacy_state_has_no_entry_for_a_key_that_holds_nothing_after_a_tick_a_day_later() {
    let mut rng = Rng(99);
    let mut world = new_world(&mut rng);
    let mut now_ms = 1_700_000_000_000i64;
    for _ in 0..200 {
        now_ms += pick_gap_ms(&mut rng, false);
        step(&mut world, &mut rng, now_ms, whole_seconds);
    }
    let policy = PolicySet::legacy_cooldown(300, Target::Selection(uuid(1)));
    let after_two_days = whole_seconds(now_ms) + 2 * 86_400 + 1;
    let (_, state) = evaluate_owned(
        &policy,
        std::mem::take(&mut world.state),
        &Event::Tick,
        after_two_days,
    );
    let open = world.rows.iter().filter(|row| !row.ended).count();
    let kept: usize = state.legacy.values().map(Vec::len).sum();
    assert_eq!(kept, open);
}

fn legacy_policy(cooldown: i32) -> PolicySet {
    PolicySet::legacy_cooldown(cooldown, Target::Selection(uuid(10)))
}

fn feed(
    policy: &PolicySet,
    state: PolicyState,
    event: &Event,
    now: Secs,
) -> (Outcome, PolicyState) {
    evaluate_owned(policy, state, event, now)
}

fn a_key() -> AlertKey {
    AlertKey {
        cluster: uuid(1),
        server: uuid(2),
        rule: uuid(10),
        dim: String::new(),
    }
}

fn breach_of(key: &AlertKey) -> Event {
    Event::Breach(Alert {
        key: key.clone(),
        severity: Severity::Warning,
        labels: BTreeMap::new(),
        flapping: false,
    })
}

#[test]
fn a_clear_that_is_sent_once_at_the_edge_leaves_a_young_incident_open_so_the_feed_must_be_level_triggered()
 {
    let policy = legacy_policy(300);
    let key = a_key();
    let (_, state) = feed(&policy, PolicyState::default(), &breach_of(&key), 0);
    let (outcome, state) = feed(&policy, state, &Event::Clear(key.clone()), 30);
    assert!(outcome.sends().is_empty());
    let (outcome, state) = feed(&policy, state, &breach_of(&key), 400);
    assert_eq!(
        outcome.sends().len(),
        1,
        "the old incident is open, so a new one is opened and notified"
    );
    let (outcome, _) = feed(&policy, state, &Event::Clear(key), 401);
    assert_eq!(
        outcome.sends().len(),
        1,
        "only the older one is past the window"
    );
}

#[test]
fn a_clear_of_an_alert_the_legacy_state_never_saw_is_silent_every_time_so_a_level_triggered_feed_logs_nothing()
 {
    let policy = legacy_policy(300);
    let mut state = PolicyState::default();
    for tick in 0..50 {
        let (outcome, next) = feed(&policy, state, &Event::Clear(a_key()), tick * 10);
        assert!(outcome.decisions.is_empty());
        state = next;
    }
    assert_eq!(state, PolicyState::default());
}

#[test]
fn a_clear_of_an_alert_a_routed_policy_does_not_hold_is_a_suppress_every_time() {
    let policy = PolicySet::routed(Vec::new());
    let mut count = 0;
    let mut state = PolicyState::default();
    for tick in 0..5 {
        let (outcome, next) = feed(&policy, state, &Event::Clear(a_key()), tick * 10);
        count += outcome.suppressions().len();
        state = next;
    }
    assert_eq!(count, 5);
}
