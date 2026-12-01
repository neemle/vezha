//! `evaluate`: the one pure entry point of the policy engine.
//!
//! `evaluate(policy, state, event, now)` applies the event to a copy of the state, lets time move on to `now` (every
//! chain that is due and not held back is sent, every group that is due is flushed) and answers the decisions and the
//! new state. It reads nothing but its arguments: the same four values always give the same answer, and an event that
//! changes nothing (a breach already known, a second tick at the same time) answers no decision and the state it got.
use super::dispatch::{Ctx, advance_all};
use super::flap::record_transition;
use super::legacy;
use super::routing::{ClearMode, select_routes};
use super::silence::coverage;
use super::state::{Ack, AlertState, Chain, Mode, PolicySet, PolicyState};
use super::types::{
    AckSource, Alert, AlertKey, Decision, Event, Notice, NoticeKind, Outcome, Recorded, Secs,
    Severity, SuppressReason, Suppressed, Target,
};
use super::wake::next_wakeup;
use std::collections::BTreeSet;
use uuid::Uuid;

/// Applies `event` at `now` under `policy` to `state`: the decisions, the time of the next tick, and the new state.
pub fn evaluate(
    policy: &PolicySet,
    state: &PolicyState,
    event: &Event,
    now: Secs,
) -> (Outcome, PolicyState) {
    evaluate_owned(policy, state.clone(), event, now)
}

/// [`evaluate`] for a caller that is done with the old state: it is moved, not copied.
pub fn evaluate_owned(
    policy: &PolicySet,
    state: PolicyState,
    event: &Event,
    now: Secs,
) -> (Outcome, PolicyState) {
    let mut ctx = Ctx {
        policy,
        now,
        state,
        out: Vec::new(),
    };
    match &policy.mode {
        Mode::LegacyCooldown(cfg) => {
            ctx.out = legacy::apply(&mut ctx.state.legacy, cfg, event, now)
        }
        Mode::Routed => {
            apply_event(&mut ctx, event);
            advance_all(&mut ctx);
        }
    }
    let next = next_wakeup(policy, &ctx.state, now);
    let outcome = Outcome {
        decisions: ctx.out,
        next_wakeup: next,
    };
    (outcome, ctx.state)
}

fn apply_event(ctx: &mut Ctx<'_>, event: &Event) {
    match event {
        Event::Breach(alert) => on_breach(ctx, alert),
        Event::Clear(key) => on_clear(ctx, key),
        Event::Ack { key, by } => on_ack(ctx, key, *by),
        Event::Tick => {}
    }
}

fn suppress(ctx: &mut Ctx<'_>, key: &AlertKey, kind: NoticeKind, reason: SuppressReason) {
    ctx.out.push(Decision::Suppress(Suppressed {
        keys: vec![key.clone()],
        kind,
        reason,
    }));
}

fn record(ctx: &mut Ctx<'_>, key: &AlertKey, what: Recorded) {
    ctx.out.push(Decision::Record {
        key: key.clone(),
        what,
    });
}

fn note_transition(ctx: &mut Ctx<'_>, key: &AlertKey) {
    if let Some(config) = ctx.policy.flap.as_ref() {
        let history = ctx.state.flaps.entry(key.dedupe_key()).or_default();
        record_transition(history, config, ctx.now);
    }
}

/// The chains of an alert: one per route it takes, each with the recipients no earlier route already has.
fn build_chains(policy: &PolicySet, alert: &AlertState, now: Secs) -> Vec<Chain> {
    let mut seen: BTreeSet<Target> = BTreeSet::new();
    select_routes(&policy.routes, &alert.key, &alert.labels, alert.severity)
        .into_iter()
        .map(|route| Chain {
            route: route.id,
            initial: route
                .recipients
                .iter()
                .filter(|target| seen.insert((*target).clone()))
                .cloned()
                .collect(),
            sent: 0,
            repeats: 0,
            last_sent_at: now,
            due: Some(now),
            waiting: None,
            waited: false,
            block_logged: false,
        })
        .collect()
}

fn on_breach(ctx: &mut Ctx<'_>, alert: &Alert) {
    let key = alert.key.dedupe_key();
    match ctx.state.alerts.remove(&key) {
        None => open_alert(ctx, alert),
        Some(mut held) => {
            held.external_flapping = alert.flapping;
            if alert.severity > held.severity {
                upgrade(ctx, &mut held, alert.severity);
            }
            ctx.state.alerts.insert(key, held);
        }
    }
}

fn open_alert(ctx: &mut Ctx<'_>, alert: &Alert) {
    note_transition(ctx, &alert.key);
    let mut opened = AlertState::new(alert, ctx.now);
    opened.chains = build_chains(ctx.policy, &opened, ctx.now);
    record(ctx, &alert.key, Recorded::Opened(alert.severity));
    if opened.chains.is_empty() {
        suppress(ctx, &alert.key, NoticeKind::Alert, SuppressReason::NoRoute);
    }
    ctx.state.alerts.insert(alert.key.dedupe_key(), opened);
}

fn upgrade(ctx: &mut Ctx<'_>, held: &mut AlertState, severity: Severity) {
    leave_groups(ctx, &held.key.dedupe_key());
    held.severity = severity;
    held.acked = None;
    held.chains = build_chains(ctx.policy, held, ctx.now);
    record(ctx, &held.key, Recorded::Escalated(severity));
    if held.chains.is_empty() {
        suppress(ctx, &held.key, NoticeKind::Alert, SuppressReason::NoRoute);
    }
}

fn leave_groups(ctx: &mut Ctx<'_>, member: &str) {
    for group in ctx.state.groups.values_mut() {
        group.members.retain(|held| held != member);
    }
    ctx.state
        .groups
        .retain(|_, group| !group.members.is_empty());
}

fn on_ack(ctx: &mut Ctx<'_>, key: &AlertKey, by: AckSource) {
    let name = key.dedupe_key();
    let now = ctx.now;
    let Some(held) = ctx.state.alerts.get_mut(&name) else {
        return suppress(ctx, key, NoticeKind::Alert, SuppressReason::NotActive);
    };
    if held.acked.is_some() {
        return suppress(
            ctx,
            key,
            NoticeKind::Alert,
            SuppressReason::AlreadyAcknowledged,
        );
    }
    held.acked = Some(Ack { by, at: now });
    for chain in &mut held.chains {
        chain.due = None;
        chain.waiting = None;
    }
    leave_groups(ctx, &name);
    record(ctx, key, Recorded::Acknowledged(by));
}

/// Who hears that `alert` cleared, each target once, with the route that reaches it first.
fn clear_targets(policy: &PolicySet, alert: &AlertState) -> Vec<(Uuid, Target)> {
    let told_first = alert.notified.iter().map(|entry| entry.route);
    let mut routes: Vec<Uuid> = Vec::new();
    for route in told_first.chain(alert.chains.iter().map(|chain| chain.route)) {
        if !routes.contains(&route) {
            routes.push(route);
        }
    }
    let mut targets: Vec<(Uuid, Target)> = Vec::new();
    for route in routes {
        for target in route_clear_targets(policy, alert, route) {
            if !targets.iter().any(|(_, held)| *held == target) {
                targets.push((route, target));
            }
        }
    }
    targets
}

/// The targets one route tells about a clear: by its mode, those it notified, and for `Always` its recipients too. A
/// route that is gone from the policy counts as `Matching`.
fn route_clear_targets(policy: &PolicySet, alert: &AlertState, route: Uuid) -> Vec<Target> {
    let mode = policy
        .routes
        .iter()
        .find(|candidate| candidate.id == route)
        .map_or(ClearMode::Matching, |candidate| candidate.clear);
    let told = alert
        .notified
        .iter()
        .filter(|entry| entry.route == route)
        .map(|entry| entry.target.clone());
    let initial = alert
        .chains
        .iter()
        .filter(|chain| chain.route == route)
        .flat_map(|chain| chain.initial.iter().cloned());
    match mode {
        ClearMode::Never => Vec::new(),
        ClearMode::Matching => told.collect(),
        ClearMode::Always => initial.chain(told).collect(),
    }
}

fn on_clear(ctx: &mut Ctx<'_>, key: &AlertKey) {
    let name = key.dedupe_key();
    let Some(cleared) = ctx.state.alerts.remove(&name) else {
        return suppress(ctx, key, NoticeKind::Clear, SuppressReason::NotActive);
    };
    leave_groups(ctx, &name);
    note_transition(ctx, key);
    let targets = clear_targets(ctx.policy, &cleared);
    if targets.is_empty() {
        let reason = if cleared.notified.is_empty() {
            SuppressReason::NeverNotified
        } else {
            SuppressReason::NoClear
        };
        suppress(ctx, key, NoticeKind::Clear, reason);
    } else if let Some(held) = coverage(&ctx.policy.silences, key, &cleared.labels, ctx.now) {
        suppress(
            ctx,
            key,
            NoticeKind::Clear,
            SuppressReason::Silenced(held.silence),
        );
    } else {
        send_clear(ctx, &cleared, targets);
    }
    record(ctx, key, Recorded::Resolved);
}

fn send_clear(ctx: &mut Ctx<'_>, cleared: &AlertState, targets: Vec<(Uuid, Target)>) {
    for (route, target) in targets {
        ctx.out.push(Decision::Send(Notice {
            kind: NoticeKind::Clear,
            keys: vec![cleared.key.clone()],
            severity: cleared.severity,
            target,
            route: Some(route),
            step: 0,
            opened_at: cleared.opened_at,
        }));
    }
}
