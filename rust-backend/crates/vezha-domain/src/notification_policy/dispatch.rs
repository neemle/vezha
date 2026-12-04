//! The timed part of the engine: sending the stage of a chain that is due, joining and flushing groups.
//!
//! A chain is one route's progress for one alert. Stage 0 is the route's recipients, stage k the targets of step k,
//! the repeats. A stage is sent at most once per evaluation of a chain except for zero delays, which go out in order in
//! the same evaluation; a stage is never skipped and each later one is due its delay after the previous one was SENT.
use super::identity::sha256_hex;
use super::routing::Route;
use super::silence::coverage;
use super::state::{AlertState, Chain, GroupState, Notified, PolicySet, PolicyState};
use super::types::{
    AlertKey, Decision, MIN_REPEAT_SECS, NEVER, Notice, NoticeKind, Scheduled, ScheduledKind, Secs,
    Severity, SuppressReason, Suppressed, Target,
};
use super::wake::{Block, block_for, is_due};
use std::collections::BTreeMap;
use uuid::Uuid;

/// The state an evaluation works on.
pub(super) struct Ctx<'a> {
    pub policy: &'a PolicySet,
    pub now: Secs,
    pub state: PolicyState,
    pub out: Vec<Decision>,
}

fn find_route(policy: &PolicySet, id: Uuid) -> Option<&Route> {
    policy.routes.iter().find(|route| route.id == id)
}

fn stage_kind(chain: &Chain, route: &Route) -> NoticeKind {
    match chain.sent as usize {
        0 => NoticeKind::Alert,
        sent if sent <= route.steps.len() => NoticeKind::Escalation,
        _ => NoticeKind::Repeat,
    }
}

/// When the stage after the one just sent is due, and what it is; `sent` stages are out, `repeats` of them repeats.
fn next_due(route: &Route, sent: u32, repeats: u32, now: Secs) -> Option<(Secs, ScheduledKind)> {
    let sent_stages = sent as usize;
    if (1..=route.steps.len()).contains(&sent_stages) {
        let delay = route.steps[sent_stages - 1].delay_secs.max(0);
        return Some((now.saturating_add(delay), ScheduledKind::Escalation(sent)));
    }
    let repeat = route.repeat.filter(|repeat| repeats < repeat.max_repeats)?;
    let due = now.saturating_add(repeat.every_secs.max(MIN_REPEAT_SECS));
    Some((due, ScheduledKind::Repeat(repeats.saturating_add(1))))
}

/// Walks every chain of every alert and sends what is due and not held back.
pub(super) fn advance_all(ctx: &mut Ctx<'_>) {
    flush_groups(ctx);
    flush_held_clears(ctx);
    let now = ctx.now;
    let keys: Vec<String> = ctx
        .state
        .alerts
        .iter()
        .filter(|(_, alert)| alert.chains.iter().any(|chain| is_due(chain, now)))
        .map(|(key, _)| key.clone())
        .collect();
    for key in keys {
        let Some(mut alert) = ctx.state.alerts.remove(&key) else {
            continue;
        };
        advance_alert(ctx, &mut alert);
        ctx.state.alerts.insert(key, alert);
    }
    prune_flaps(ctx);
}

/// One `Clear` notice per target, in the order given, for the alert `key` that opened at `opened_at`.
pub(super) fn send_clear_notices(
    ctx: &mut Ctx<'_>,
    key: &AlertKey,
    severity: Severity,
    opened_at: Secs,
    targets: &[(Uuid, Target)],
) {
    for (route, target) in targets {
        ctx.out.push(Decision::Send(Notice {
            kind: NoticeKind::Clear,
            keys: vec![key.clone()],
            severity,
            target: target.clone(),
            route: Some(*route),
            step: 0,
            opened_at,
        }));
    }
}

/// Sends the clears a silence held back, once no silence covers their alert any more.
fn flush_held_clears(ctx: &mut Ctx<'_>) {
    let ready: Vec<String> = ctx
        .state
        .held_clears
        .iter()
        .filter(|(_, held)| {
            coverage(&ctx.policy.silences, &held.key, &held.labels, ctx.now).is_none()
        })
        .map(|(name, _)| name.clone())
        .collect();
    for name in ready {
        let Some(held) = ctx.state.held_clears.remove(&name) else {
            continue;
        };
        let targets: Vec<(Uuid, Target)> = held
            .targets
            .iter()
            .map(|entry| (entry.route, entry.target.clone()))
            .collect();
        send_clear_notices(ctx, &held.key, held.severity, held.opened_at, &targets);
    }
}

fn prune_flaps(ctx: &mut Ctx<'_>) {
    let now = ctx.now;
    match ctx.policy.flap.as_ref() {
        Some(config) => ctx
            .state
            .flaps
            .retain(|_, history| super::flap::has_recent(history, config, now)),
        None => ctx.state.flaps.clear(),
    }
}

fn advance_alert(ctx: &mut Ctx<'_>, alert: &mut AlertState) {
    if alert.acked.is_some() {
        return;
    }
    for index in 0..alert.chains.len() {
        let guard = ctx
            .policy
            .routes
            .iter()
            .map(|route| route.steps.len())
            .max()
            .unwrap_or(0)
            + 3;
        for _ in 0..guard {
            if !step_chain(ctx, alert, index) {
                break;
            }
        }
    }
}

/// Sends the stage of the chain if it is due and free; true when it was sent (the next stage may be due too).
fn step_chain(ctx: &mut Ctx<'_>, alert: &mut AlertState, index: usize) -> bool {
    if !is_due(&alert.chains[index], ctx.now) {
        return false;
    }
    let policy = ctx.policy;
    let Some(route) = find_route(policy, alert.chains[index].route) else {
        drop_chain(ctx, alert, index);
        return false;
    };
    if let Some(block) = block_for(policy, &ctx.state, alert, ctx.now) {
        note_block(ctx, alert, index, route, block);
        return false;
    }
    let chain = &alert.chains[index];
    let first = chain.sent == 0 && !chain.waited;
    if first
        && route
            .grouping
            .as_ref()
            .is_some_and(|grouping| grouping.wait_secs > 0)
    {
        join_group(ctx, alert, index, route);
        return false;
    }
    send_stage(ctx, alert, index, route);
    true
}

fn drop_chain(ctx: &mut Ctx<'_>, alert: &mut AlertState, index: usize) {
    alert.chains[index].due = None;
    ctx.out.push(Decision::Suppress(Suppressed {
        keys: vec![alert.key.clone()],
        kind: NoticeKind::Alert,
        reason: SuppressReason::RouteRemoved,
    }));
}

fn note_block(
    ctx: &mut Ctx<'_>,
    alert: &mut AlertState,
    index: usize,
    route: &Route,
    block: Block,
) {
    let chain = &mut alert.chains[index];
    if chain.block_logged {
        return;
    }
    chain.block_logged = true;
    ctx.out.push(Decision::Suppress(Suppressed {
        keys: vec![alert.key.clone()],
        kind: stage_kind(chain, route),
        reason: block.reason,
    }));
}

fn remember_notified(alert: &mut AlertState, route: uuid::Uuid, target: &Target) {
    let entry = Notified {
        route,
        target: target.clone(),
    };
    if !alert.notified.contains(&entry) {
        alert.notified.push(entry);
    }
}

fn arm_next(ctx: &mut Ctx<'_>, alert: &AlertState, chain: &mut Chain, route: &Route) {
    chain.last_sent_at = ctx.now;
    chain.block_logged = false;
    chain.waiting = None;
    let next = next_due(route, chain.sent, chain.repeats, ctx.now);
    chain.due = next.map(|(due, _)| due);
    if let Some((at, what)) = next.filter(|(due, _)| *due > ctx.now && *due != NEVER) {
        ctx.out.push(Decision::Schedule(Scheduled {
            keys: vec![alert.key.clone()],
            what,
            at,
        }));
    }
}

/// The notice kind, its step number and its targets for the stage the chain is at.
fn stage_plan(chain: &Chain, route: &Route) -> (NoticeKind, u32, Vec<Target>) {
    let kind = stage_kind(chain, route);
    let targets = match kind {
        NoticeKind::Alert => chain.initial.clone(),
        _ => route.stage_targets(chain.sent as usize).to_vec(),
    };
    let step = match kind {
        NoticeKind::Alert => 0,
        NoticeKind::Escalation => chain.sent,
        _ => chain.repeats.saturating_add(1),
    };
    (kind, step, targets)
}

fn send_stage(ctx: &mut Ctx<'_>, alert: &mut AlertState, index: usize, route: &Route) {
    let mut chain = alert.chains[index].clone();
    let (kind, step, targets) = stage_plan(&chain, route);
    for target in targets {
        remember_notified(alert, route.id, &target);
        ctx.out.push(Decision::Send(Notice {
            kind,
            keys: vec![alert.key.clone()],
            severity: alert.severity,
            target,
            route: Some(route.id),
            step,
            opened_at: alert.opened_at,
        }));
    }
    if kind == NoticeKind::Repeat {
        chain.repeats = chain.repeats.saturating_add(1);
    } else {
        chain.sent = chain.sent.saturating_add(1);
    }
    arm_next(ctx, alert, &mut chain, route);
    alert.chains[index] = chain;
}

/// The most bytes of label values a group key spells out; more (a label value may be 4 096 bytes and a route may name
/// several labels) are replaced by their hash, so a key stays short enough for a storage index.
pub const MAX_GROUP_KEY_VALUES_BYTES: usize = 512;

/// The key of the group an alert falls into on a route: the route and the values of the `group_by` labels (spelled out
/// while they are short, `sha256:<hex>` of that spelling beyond [`MAX_GROUP_KEY_VALUES_BYTES`]).
fn group_key(route: &Route, alert: &AlertState) -> String {
    let names = route
        .grouping
        .as_ref()
        .map(|grouping| grouping.group_by.as_slice())
        .unwrap_or(&[]);
    let values: Vec<Option<&String>> = names.iter().map(|name| alert.labels.get(name)).collect();
    let spelled = format!("{values:?}");
    if spelled.len() <= MAX_GROUP_KEY_VALUES_BYTES {
        return format!("{}|{}", route.id, spelled);
    }
    format!("{}|sha256:{}", route.id, sha256_hex(&spelled))
}

fn join_group(ctx: &mut Ctx<'_>, alert: &mut AlertState, index: usize, route: &Route) {
    let key = group_key(route, alert);
    if let Some(at) = add_member(ctx, route, &key, alert.key.dedupe_key()) {
        ctx.out.push(Decision::Schedule(Scheduled {
            keys: vec![alert.key.clone()],
            what: ScheduledKind::Digest,
            at,
        }));
    }
    alert.chains[index].waiting = Some(key);
    alert.chains[index].due = None;
}

/// Adds the member to the group (opening it if need be); the flush time when this member opened it.
fn add_member(ctx: &mut Ctx<'_>, route: &Route, key: &str, member: String) -> Option<Secs> {
    let wait = route
        .grouping
        .as_ref()
        .map_or(0, |grouping| grouping.wait_secs);
    let now = ctx.now;
    let group = ctx
        .state
        .groups
        .entry(key.to_string())
        .or_insert_with(|| GroupState {
            route: route.id,
            opened_at: now,
            flush_at: now.saturating_add(wait),
            members: Vec::new(),
        });
    let opened = group.members.is_empty();
    group.members.push(member);
    opened.then_some(group.flush_at)
}

/// Takes the alerts of a due group out of the state, in member order.
fn take_members(ctx: &mut Ctx<'_>, group: &GroupState) -> Vec<AlertState> {
    group
        .members
        .iter()
        .filter_map(|member| ctx.state.alerts.remove(member))
        .collect()
}

fn flush_groups(ctx: &mut Ctx<'_>) {
    let due: Vec<String> = ctx
        .state
        .groups
        .iter()
        .filter(|(_, group)| group.flush_at != NEVER && group.flush_at <= ctx.now)
        .map(|(key, _)| key.clone())
        .collect();
    for key in due {
        let Some(group) = ctx.state.groups.remove(&key) else {
            continue;
        };
        let mut members = take_members(ctx, &group);
        flush_group(ctx, &key, &group, &mut members);
        for member in members {
            ctx.state.alerts.insert(member.key.dedupe_key(), member);
        }
    }
}

fn waiting_index(alert: &AlertState, group_key: &str) -> Option<usize> {
    alert
        .chains
        .iter()
        .position(|chain| chain.waiting.as_deref() == Some(group_key))
}

fn flush_group(ctx: &mut Ctx<'_>, group_key: &str, group: &GroupState, members: &mut [AlertState]) {
    let route = find_route(ctx.policy, group.route);
    let mut ready: Vec<(usize, usize)> = Vec::new();
    for (position, member) in members.iter_mut().enumerate() {
        let Some(index) = waiting_index(member, group_key) else {
            continue;
        };
        member.chains[index].waiting = None;
        member.chains[index].waited = true;
        if route.is_none() {
            drop_chain(ctx, member, index);
        } else if member.acked.is_some()
            || block_for(ctx.policy, &ctx.state, member, ctx.now).is_some()
        {
            member.chains[index].due = Some(ctx.now);
        } else {
            ready.push((position, index));
        }
    }
    if let Some(route) = route {
        send_digests(ctx, route, members, &ready);
    }
}

fn send_digests(
    ctx: &mut Ctx<'_>,
    route: &Route,
    members: &mut [AlertState],
    ready: &[(usize, usize)],
) {
    let mut by_target: BTreeMap<Target, Vec<usize>> = BTreeMap::new();
    for (position, index) in ready {
        for target in &members[*position].chains[*index].initial {
            by_target.entry(target.clone()).or_default().push(*position);
        }
    }
    for (target, positions) in by_target {
        let picked: Vec<&AlertState> = positions
            .iter()
            .map(|position| &members[*position])
            .collect();
        ctx.out
            .push(Decision::Send(digest_notice(route, &picked, target)));
    }
    mark_digested(ctx, route, members, ready);
}

fn mark_digested(
    ctx: &mut Ctx<'_>,
    route: &Route,
    members: &mut [AlertState],
    ready: &[(usize, usize)],
) {
    for (position, index) in ready {
        let member = &mut members[*position];
        for target in member.chains[*index].initial.clone() {
            remember_notified(member, route.id, &target);
        }
        let mut chain = member.chains[*index].clone();
        chain.sent = 1;
        arm_next(ctx, member, &mut chain, route);
        member.chains[*index] = chain;
    }
}

fn digest_notice(route: &Route, members: &[&AlertState], target: Target) -> Notice {
    let keys: Vec<AlertKey> = members.iter().map(|member| member.key.clone()).collect();
    let severity = members
        .iter()
        .map(|member| member.severity)
        .max()
        .unwrap_or(Severity::Warning);
    let opened_at = members
        .iter()
        .map(|member| member.opened_at)
        .min()
        .unwrap_or_default();
    let kind = if keys.len() > 1 {
        NoticeKind::Digest
    } else {
        NoticeKind::Alert
    };
    Notice {
        kind,
        keys,
        severity,
        target,
        route: Some(route.id),
        step: 0,
        opened_at,
    }
}
