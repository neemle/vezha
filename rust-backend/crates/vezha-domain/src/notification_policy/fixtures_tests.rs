//! Shared fixtures of the policy tests: ids, keys, alerts, a simulation that remembers what it was told, and a seeded
//! generator (no random source: the domain has none).
use super::*;
use std::collections::BTreeMap;
use uuid::Uuid;

pub(super) fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

pub(super) fn ch(n: u128) -> Target {
    Target::Channel(id(n))
}

pub(super) fn key(rule: u128, dim: &str) -> AlertKey {
    AlertKey {
        cluster: id(1),
        server: id(2),
        rule: id(rule),
        dim: dim.to_string(),
    }
}

pub(super) fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

pub(super) fn alert(key: &AlertKey, severity: Severity) -> Alert {
    alert_with(key, severity, &[])
}

pub(super) fn alert_with(key: &AlertKey, severity: Severity, pairs: &[(&str, &str)]) -> Alert {
    Alert {
        key: key.clone(),
        severity,
        labels: labels(pairs),
        flapping: false,
    }
}

pub(super) fn breach(key: &AlertKey, severity: Severity) -> Event {
    Event::Breach(alert(key, severity))
}

pub(super) fn route(n: u128, recipients: Vec<Target>) -> Route {
    Route::new(id(n), recipients)
}

pub(super) fn step(delay_secs: i64, targets: Vec<Target>) -> EscalationStep {
    EscalationStep {
        delay_secs,
        targets,
    }
}

pub(super) fn silence(n: u128, start: Secs, end: Secs) -> Silence {
    Silence {
        id: id(n),
        creator: id(900),
        created_at: 0,
        comment: String::new(),
        scope: Scope::default(),
        start,
        end,
        recurrence: None,
    }
}

pub(super) fn weekly(weekday: u8, start_minute: u16, duration_minutes: u32) -> WeeklyWindow {
    WeeklyWindow {
        weekday,
        start_minute,
        duration_minutes,
    }
}

/// The targets of the sends of an outcome, in order, as channel numbers (`0` for a target that is not a channel).
pub(super) fn send_targets(outcome: &Outcome) -> Vec<Target> {
    outcome
        .sends()
        .iter()
        .map(|notice| notice.target.clone())
        .collect()
}

pub(super) fn kinds(outcome: &Outcome) -> Vec<NoticeKind> {
    outcome.sends().iter().map(|notice| notice.kind).collect()
}

/// A policy under test, its state and what it has been told so far.
pub(super) struct Sim {
    pub policy: PolicySet,
    pub state: PolicyState,
    pub history: Vec<(Secs, Event, Outcome)>,
}

impl Sim {
    pub fn new(policy: PolicySet) -> Self {
        Sim {
            policy,
            state: PolicyState::default(),
            history: Vec::new(),
        }
    }

    pub fn at(&mut self, now: Secs, event: Event) -> Outcome {
        let held = std::mem::take(&mut self.state);
        let (outcome, state) = evaluate_owned(&self.policy, held, &event, now);
        self.state = state;
        self.history.push((now, event, outcome.clone()));
        outcome
    }

    pub fn breach(&mut self, now: Secs, key: &AlertKey, severity: Severity) -> Outcome {
        self.at(now, breach(key, severity))
    }

    pub fn clear(&mut self, now: Secs, key: &AlertKey) -> Outcome {
        self.at(now, Event::Clear(key.clone()))
    }

    pub fn ack(&mut self, now: Secs, key: &AlertKey) -> Outcome {
        self.at(
            now,
            Event::Ack {
                key: key.clone(),
                by: AckSource::User(id(77)),
            },
        )
    }

    pub fn tick(&mut self, now: Secs) -> Outcome {
        self.at(now, Event::Tick)
    }

    pub fn sends_so_far(&self) -> Vec<(Secs, Notice)> {
        self.history
            .iter()
            .flat_map(|(now, _, outcome)| {
                outcome
                    .sends()
                    .into_iter()
                    .map(move |notice| (*now, notice.clone()))
            })
            .collect()
    }
}

/// A small deterministic generator (SplitMix64) for the seeded streams.
pub(super) struct Lcg(pub u64);

impl Lcg {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

pub(super) fn random_severity(rng: &mut Lcg) -> Severity {
    if rng.below(2) == 0 {
        Severity::Warning
    } else {
        Severity::Critical
    }
}
