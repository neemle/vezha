//! The policy set and the state the engine keeps between evaluations. Both are plain data: they derive `serde`, hold
//! only numbers, text, ids and ordered maps, and `evaluate` never keeps anything outside the state it is given.
use super::flap::FlapConfig;
use super::legacy::{LegacyCooldown, LegacyIncident};
use super::routing::Route;
use super::silence::Silence;
use super::types::{AckSource, Alert, AlertKey, Secs, Severity, Target};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

/// How the policy decides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mode {
    /// Routes, escalation, acknowledgement, silences, grouping and flap detection.
    Routed,
    /// Today's behaviour: one cooldown per alert key, no routes, no silences (see [`LegacyCooldown`]).
    LegacyCooldown(LegacyCooldown),
}

/// Everything the engine reads that is configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySet {
    pub mode: Mode,
    pub routes: Vec<Route>,
    pub silences: Vec<Silence>,
    pub flap: Option<FlapConfig>,
}

impl PolicySet {
    /// A routed policy with the given routes, no silence and no flap detection.
    pub fn routed(routes: Vec<Route>) -> Self {
        PolicySet {
            mode: Mode::Routed,
            routes,
            silences: Vec::new(),
            flap: None,
        }
    }

    /// The `legacy_cooldown` policy of a RULE: what the evaluator does today, sending to `target`, with a notice
    /// when an incident closes.
    pub fn legacy_cooldown(cooldown_secs: i32, target: Target) -> Self {
        Self::legacy(cooldown_secs, target, true)
    }

    /// The `legacy_cooldown` policy of an AND-GROUP: the same, and no notice when an incident closes (as today).
    pub fn legacy_group_cooldown(cooldown_secs: i32, target: Target) -> Self {
        Self::legacy(cooldown_secs, target, false)
    }

    fn legacy(cooldown_secs: i32, target: Target, notify_resolved: bool) -> Self {
        PolicySet {
            mode: Mode::LegacyCooldown(LegacyCooldown {
                cooldown_secs,
                target,
                notify_resolved,
            }),
            routes: Vec::new(),
            silences: Vec::new(),
            flap: None,
        }
    }
}

/// An acknowledgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ack {
    pub by: AckSource,
    pub at: Secs,
}

/// One route's progress for one alert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Chain {
    pub route: Uuid,
    pub initial: Vec<Target>,
    pub sent: u32,
    pub repeats: u32,
    pub last_sent_at: Secs,
    pub due: Option<Secs>,
    pub waiting: Option<String>,
    pub waited: bool,
    pub block_logged: bool,
}

/// A target that was notified, and by which route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notified {
    pub route: Uuid,
    pub target: Target,
}

/// One open alert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertState {
    pub key: AlertKey,
    pub labels: BTreeMap<String, String>,
    pub severity: Severity,
    pub opened_at: Secs,
    pub external_flapping: bool,
    pub acked: Option<Ack>,
    pub chains: Vec<Chain>,
    pub notified: Vec<Notified>,
}

impl AlertState {
    pub fn new(alert: &Alert, now: Secs) -> Self {
        AlertState {
            key: alert.key.clone(),
            labels: alert.labels.clone(),
            severity: alert.severity,
            opened_at: now,
            external_flapping: alert.flapping,
            acked: None,
            chains: Vec::new(),
            notified: Vec::new(),
        }
    }
}

/// The first notices of alerts that wait to go out together.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupState {
    pub route: Uuid,
    pub opened_at: Secs,
    pub flush_at: Secs,
    pub members: Vec<String>,
}

/// The end of an alert that a silence held back (VEZHA-208 S9b, the S9a QA finding F-6): the targets that were told
/// about the alert hear that it ended when the silence lets go, late and once, and not never. A new breach of the
/// same key before that drops it (the people were never told the alert ended, and a new one is open).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldClear {
    pub key: AlertKey,
    pub labels: BTreeMap<String, String>,
    pub severity: Severity,
    pub opened_at: Secs,
    pub held_at: Secs,
    pub targets: Vec<Notified>,
}

/// What the engine remembers. Maps are keyed by text (`AlertKey::dedupe_key`, the group key) so the state is a JSON
/// object as it stands. `held_clears` is left out of the stored form while it is empty, so the form of a state
/// without one is what it was before the field existed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyState {
    pub alerts: BTreeMap<String, AlertState>,
    pub groups: BTreeMap<String, GroupState>,
    pub flaps: BTreeMap<String, Vec<Secs>>,
    pub legacy: BTreeMap<String, Vec<LegacyIncident>>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub held_clears: BTreeMap<String, HeldClear>,
}
