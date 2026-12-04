//! What a stored policy may hold (VEZHA-208 S9b, the S9a handover 7.4): the engine tolerates every one of these
//! deterministically, a product should refuse them. [`validate_policy`] lists EVERY issue of a policy, in a fixed
//! order, so a caller can show them all at once; an empty list means the policy may be stored.
use super::flap::{FlapConfig, MAX_HISTORY};
use super::routing::{Grouping, LabelMatcher, LabelOp, Repeat, Route, Scope};
use super::silence::{DAY_SECS, MAX_UTC_OFFSET_SECS, Recurrence, Silence, WEEK_SECS, WeeklyWindow};
use super::state::{Mode, PolicySet};
use super::types::MIN_REPEAT_SECS;
use std::collections::BTreeSet;
use uuid::Uuid;

/// The most routes a stored policy holds (the engine takes 3 ms per breach at 5 000).
pub const MAX_ROUTES: usize = 300;
/// The most silences a stored policy holds (expired ones are removed by the retention job).
pub const MAX_SILENCES: usize = 1_000;
/// The most escalation steps of one route.
pub const MAX_STEPS: usize = 20;
/// The most repeats of one route.
pub const MAX_REPEATS: u32 = 500;
/// The longest delay of a step and wait of a group, in seconds.
pub const MAX_DELAY_SECS: i64 = DAY_SECS;
/// The most minutes a weekly window lasts (a week).
pub const MAX_WINDOW_MINUTES: u32 = (WEEK_SECS / 60) as u32;

/// One reason a policy cannot be stored. The route or silence is named by its id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyIssue {
    /// A stored policy is a routed one; the legacy policy is made per rule.
    NotRouted,
    TooManyRoutes,
    TooManySilences,
    DuplicateRouteId(Uuid),
    RouteNotifiesNobody(Uuid),
    TooManySteps(Uuid),
    DelayTooLong(Uuid),
    WaitTooLong(Uuid),
    RepeatTooFast(Uuid),
    RepeatCapTooHigh(Uuid),
    EmptyLabelName(Uuid),
    DuplicateSilenceId(Uuid),
    SilenceEndsBeforeItStarts(Uuid),
    OffsetTooLarge(Uuid),
    BadWindow(Uuid),
    /// A text of the route or silence (a name, a comment, a label name or value, a grouping label) holds a NUL
    /// character, which the stored `jsonb` cannot hold (S9b-3, S9b-2 QA F-13): refused here, with the route or
    /// silence named, instead of a database error when the policy is saved.
    NulInText(Uuid),
    FlapMaxTooHigh,
}

/// Every issue of `policy`: its size, then each route in order, then each silence in order, then the flap settings.
pub fn validate_policy(policy: &PolicySet) -> Vec<PolicyIssue> {
    let mut issues = Vec::new();
    if policy.mode != Mode::Routed {
        issues.push(PolicyIssue::NotRouted);
    }
    if policy.routes.len() > MAX_ROUTES {
        issues.push(PolicyIssue::TooManyRoutes);
    }
    if policy.silences.len() > MAX_SILENCES {
        issues.push(PolicyIssue::TooManySilences);
    }
    let mut seen = BTreeSet::new();
    for route in &policy.routes {
        if !seen.insert(route.id) {
            issues.push(PolicyIssue::DuplicateRouteId(route.id));
        }
        route_issues(route, &mut issues);
    }
    let mut seen = BTreeSet::new();
    for silence in &policy.silences {
        if !seen.insert(silence.id) {
            issues.push(PolicyIssue::DuplicateSilenceId(silence.id));
        }
        silence_issues(silence, &mut issues);
    }
    flap_issues(policy.flap.as_ref(), &mut issues);
    issues
}

fn route_issues(route: &Route, issues: &mut Vec<PolicyIssue>) {
    let id = route.id;
    if route.recipients.is_empty() && route.steps.is_empty() {
        issues.push(PolicyIssue::RouteNotifiesNobody(id));
    }
    if route.steps.len() > MAX_STEPS {
        issues.push(PolicyIssue::TooManySteps(id));
    }
    if route
        .steps
        .iter()
        .any(|step| step.delay_secs > MAX_DELAY_SECS)
    {
        issues.push(PolicyIssue::DelayTooLong(id));
    }
    if let Some(grouping) = &route.grouping {
        grouping_issues(id, grouping, issues);
    }
    if let Some(repeat) = &route.repeat {
        repeat_issues(id, repeat, issues);
    }
    if scope_has_empty_label_name(&route.scope) {
        issues.push(PolicyIssue::EmptyLabelName(id));
    }
    if route_text_has_nul(route) {
        issues.push(PolicyIssue::NulInText(id));
    }
}

fn has_nul(text: &str) -> bool {
    text.contains('\0')
}

fn route_text_has_nul(route: &Route) -> bool {
    let grouped = route
        .grouping
        .as_ref()
        .is_some_and(|grouping| grouping.group_by.iter().any(|name| has_nul(name)));
    has_nul(&route.name) || grouped || scope_text_has_nul(&route.scope)
}

fn scope_text_has_nul(scope: &Scope) -> bool {
    scope
        .labels
        .iter()
        .any(|matcher| has_nul(&matcher.name) || operand_has_nul(&matcher.op))
}

fn operand_has_nul(op: &LabelOp) -> bool {
    match op {
        LabelOp::Eq(value) | LabelOp::Ne(value) => has_nul(value),
        LabelOp::OneOf(values) => values.iter().any(|value| has_nul(value)),
        LabelOp::Present | LabelOp::Absent => false,
    }
}

fn grouping_issues(id: Uuid, grouping: &Grouping, issues: &mut Vec<PolicyIssue>) {
    if grouping.wait_secs > MAX_DELAY_SECS {
        issues.push(PolicyIssue::WaitTooLong(id));
    }
    if grouping.group_by.iter().any(String::is_empty) {
        issues.push(PolicyIssue::EmptyLabelName(id));
    }
}

fn repeat_issues(id: Uuid, repeat: &Repeat, issues: &mut Vec<PolicyIssue>) {
    if repeat.every_secs < MIN_REPEAT_SECS {
        issues.push(PolicyIssue::RepeatTooFast(id));
    }
    if repeat.max_repeats > MAX_REPEATS {
        issues.push(PolicyIssue::RepeatCapTooHigh(id));
    }
}

fn scope_has_empty_label_name(scope: &Scope) -> bool {
    scope
        .labels
        .iter()
        .any(|matcher: &LabelMatcher| matcher.name.is_empty())
}

fn silence_issues(silence: &Silence, issues: &mut Vec<PolicyIssue>) {
    let id = silence.id;
    if silence.end <= silence.start {
        issues.push(PolicyIssue::SilenceEndsBeforeItStarts(id));
    }
    if scope_has_empty_label_name(&silence.scope) {
        issues.push(PolicyIssue::EmptyLabelName(id));
    }
    if has_nul(&silence.comment) || scope_text_has_nul(&silence.scope) {
        issues.push(PolicyIssue::NulInText(id));
    }
    if let Some(recurrence) = &silence.recurrence {
        recurrence_issues(id, recurrence, issues);
    }
}

fn recurrence_issues(id: Uuid, recurrence: &Recurrence, issues: &mut Vec<PolicyIssue>) {
    if i64::from(recurrence.utc_offset_secs).abs() > i64::from(MAX_UTC_OFFSET_SECS) {
        issues.push(PolicyIssue::OffsetTooLarge(id));
    }
    if recurrence
        .windows
        .iter()
        .any(|window| !window_is_sound(window))
    {
        issues.push(PolicyIssue::BadWindow(id));
    }
}

fn window_is_sound(window: &WeeklyWindow) -> bool {
    window.weekday <= 6
        && window.start_minute < 1_440
        && (1..=MAX_WINDOW_MINUTES).contains(&window.duration_minutes)
}

fn flap_issues(flap: Option<&FlapConfig>, issues: &mut Vec<PolicyIssue>) {
    if flap.is_some_and(|config| config.max_transitions as usize > MAX_HISTORY) {
        issues.push(PolicyIssue::FlapMaxTooHigh);
    }
}
