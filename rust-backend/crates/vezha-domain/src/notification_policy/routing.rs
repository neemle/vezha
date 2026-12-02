//! Routing: which routes an alert takes, in which order, and who they notify.
//!
//! A route matches by scope (cluster, server, rule, labels) and by severity. The routes that match are ordered by
//! `(priority ascending, specificity descending, id ascending)`; the walk takes the first and goes on only past a route
//! that says `continue_matching`. A route that is disabled never matches. Equal keys keep the order they were given in.
use super::types::{AlertKey, Severity, Target};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

/// How a label is tested. A label that is absent fails `Eq`, `OneOf` and `Present`, and passes `Ne` and `Absent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LabelOp {
    Eq(String),
    Ne(String),
    OneOf(Vec<String>),
    Present,
    Absent,
}

/// One label test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelMatcher {
    pub name: String,
    pub op: LabelOp,
}

impl LabelMatcher {
    pub fn matches(&self, labels: &BTreeMap<String, String>) -> bool {
        let value = labels.get(&self.name);
        match (&self.op, value) {
            (LabelOp::Eq(want), Some(got)) => want == got,
            (LabelOp::Ne(want), Some(got)) => want != got,
            (LabelOp::OneOf(wanted), Some(got)) => wanted.contains(got),
            (LabelOp::Present, found) => found.is_some(),
            (LabelOp::Absent, found) => found.is_none(),
            (LabelOp::Ne(_), None) => true,
            (LabelOp::Eq(_) | LabelOp::OneOf(_), None) => false,
        }
    }
}

/// What a route or a silence is limited to. An empty scope matches everything; every set field must match.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    pub cluster: Option<Uuid>,
    pub server: Option<Uuid>,
    pub rule: Option<Uuid>,
    pub labels: Vec<LabelMatcher>,
}

impl Scope {
    pub fn matches(&self, key: &AlertKey, labels: &BTreeMap<String, String>) -> bool {
        self.cluster.is_none_or(|cluster| cluster == key.cluster)
            && self.server.is_none_or(|server| server == key.server)
            && self.rule.is_none_or(|rule| rule == key.rule)
            && self.labels.iter().all(|matcher| matcher.matches(labels))
    }

    /// How narrow the scope is: a server outweighs a rule, a rule a cluster, a cluster any number of labels.
    pub fn specificity(&self) -> u32 {
        let flag = |set: bool, weight: u32| if set { weight } else { 0 };
        let labels = u32::try_from(self.labels.len())
            .unwrap_or(u32::MAX)
            .min(9_999);
        flag(self.server.is_some(), 1_000_000)
            + flag(self.rule.is_some(), 100_000)
            + flag(self.cluster.is_some(), 10_000)
            + labels
    }
}

/// The severities a route notifies for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LevelSet {
    pub warning: bool,
    pub critical: bool,
}

impl LevelSet {
    pub const BOTH: LevelSet = LevelSet {
        warning: true,
        critical: true,
    };
    pub const CRITICAL_ONLY: LevelSet = LevelSet {
        warning: false,
        critical: true,
    };

    pub fn contains(self, severity: Severity) -> bool {
        match severity {
            Severity::Warning => self.warning,
            Severity::Critical => self.critical,
        }
    }
}

/// Who hears that an alert cleared. `Matching`: the targets the route notified. `Never`: nobody (`no-clear`).
/// `Always`: the targets the route notified and its initial recipients, notified or not (`clear_always`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClearMode {
    Matching,
    Never,
    Always,
}

/// One escalation step: `delay_secs` after the previous stage was sent (a negative delay counts as zero), `targets` are
/// notified if nobody acknowledged meanwhile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalationStep {
    pub delay_secs: i64,
    pub targets: Vec<Target>,
}

/// The reminder after the last stage: every `every_secs` (at least `MIN_REPEAT_SECS`), at most `max_repeats` times, to
/// the targets of the last stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Repeat {
    pub every_secs: i64,
    pub max_repeats: u32,
}

/// Grouping of the first notice: alerts of one route that carry the same values of `group_by` and open within
/// `wait_secs` of the first one go out as one digest per target. A wait of zero or less is no grouping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grouping {
    pub group_by: Vec<String>,
    pub wait_secs: i64,
}

/// One route of a policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    pub id: Uuid,
    pub name: String,
    pub priority: i32,
    pub enabled: bool,
    pub scope: Scope,
    pub levels: LevelSet,
    pub clear: ClearMode,
    pub recipients: Vec<Target>,
    pub steps: Vec<EscalationStep>,
    pub repeat: Option<Repeat>,
    pub grouping: Option<Grouping>,
    pub continue_matching: bool,
}

impl Route {
    /// A route that matches every alert of both severities, notifies `recipients` once and clears to them.
    pub fn new(id: Uuid, recipients: Vec<Target>) -> Self {
        Route {
            id,
            name: String::new(),
            priority: 0,
            enabled: true,
            scope: Scope::default(),
            levels: LevelSet::BOTH,
            clear: ClearMode::Matching,
            recipients,
            steps: Vec::new(),
            repeat: None,
            grouping: None,
            continue_matching: false,
        }
    }

    pub fn matches(
        &self,
        key: &AlertKey,
        labels: &BTreeMap<String, String>,
        severity: Severity,
    ) -> bool {
        self.enabled && self.levels.contains(severity) && self.scope.matches(key, labels)
    }

    /// The targets of the stage `stage` (0: the recipients, k: `steps[k - 1]`); the last stage when past the end.
    pub fn stage_targets(&self, stage: usize) -> &[Target] {
        match stage.checked_sub(1) {
            None => &self.recipients,
            Some(index) => self
                .steps
                .get(index)
                .map_or_else(|| self.last_targets(), |step| &step.targets),
        }
    }

    /// The targets of the last stage: what a repeat notifies.
    pub fn last_targets(&self) -> &[Target] {
        self.steps
            .last()
            .map_or(&self.recipients, |step| &step.targets)
    }
}

/// The routes an alert takes, in order. See the module text for the order and the stop rule. A route id counts once:
/// the first route of the list that has it is the route, a later one with the same id is ignored (the dispatcher
/// finds a route by its id, so two routes of one id would run one chain under the other's rules and could leave a
/// chain waiting in a group for good).
pub fn select_routes<'a>(
    routes: &'a [Route],
    key: &AlertKey,
    labels: &BTreeMap<String, String>,
    severity: Severity,
) -> Vec<&'a Route> {
    let mut ids = BTreeSet::new();
    let mut matching: Vec<&Route> = routes
        .iter()
        .filter(|route| ids.insert(route.id))
        .filter(|route| route.matches(key, labels, severity))
        .collect();
    matching.sort_by_key(|route| (route.priority, Reverse(route.scope.specificity()), route.id));
    let mut taken = Vec::new();
    for route in matching {
        taken.push(route);
        if !route.continue_matching {
            break;
        }
    }
    taken
}
