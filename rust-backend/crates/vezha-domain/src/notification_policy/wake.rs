//! What holds a notice back (a silence, flapping) and when the engine wants to be woken.
use super::flap::flapping_ends_at;
use super::silence::coverage;
use super::state::{AlertState, Chain, GroupState, HeldClear, PolicySet, PolicyState};
use super::types::{NEVER, Secs, SuppressReason};

/// A reason a due notice is not sent now, and the time to look again (`None`: the next event decides).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Block {
    pub reason: SuppressReason,
    pub until: Option<Secs>,
}

/// Is a new notice of this alert held back at `now`? A silence is looked at first, then flapping.
pub(super) fn block_for(
    policy: &PolicySet,
    state: &PolicyState,
    alert: &AlertState,
    now: Secs,
) -> Option<Block> {
    if let Some(covered) = coverage(&policy.silences, &alert.key, &alert.labels, now) {
        return Some(Block {
            reason: SuppressReason::Silenced(covered.silence),
            until: Some(covered.until),
        });
    }
    if alert.external_flapping {
        return Some(Block {
            reason: SuppressReason::Flapping,
            until: None,
        });
    }
    let config = policy.flap.as_ref()?;
    let history = state.flaps.get(&alert.key.dedupe_key())?;
    flapping_ends_at(history, config, now).map(|end| Block {
        reason: SuppressReason::Flapping,
        until: Some(end),
    })
}

/// Is the chain due at `now` (not waiting in a group, not finished, not "never")?
pub(super) fn is_due(chain: &Chain, now: Secs) -> bool {
    chain.waiting.is_none() && chain.due.is_some_and(|due| due != NEVER && due <= now)
}

fn chain_wake(
    policy: &PolicySet,
    state: &PolicyState,
    alert: &AlertState,
    chain: &Chain,
    now: Secs,
) -> Option<Secs> {
    if chain.waiting.is_some() {
        return None;
    }
    let due = chain.due.filter(|due| *due != NEVER)?;
    if due > now {
        return Some(due);
    }
    block_for(policy, state, alert, now)?
        .until
        .filter(|until| *until > now)
}

/// The earliest time a tick is wanted for ONE alert: a due step, or the end of what holds a due notice back. `None`
/// when the alert waits for nothing (acknowledged, finished, held by a hook with no end, or waiting in a group, whose
/// flush time is [`group_wakeup`]'s). `state` supplies the flap history of the alert.
pub fn alert_wakeup(
    policy: &PolicySet,
    state: &PolicyState,
    alert: &AlertState,
    now: Secs,
) -> Option<Secs> {
    if alert.acked.is_some() {
        return None;
    }
    alert
        .chains
        .iter()
        .filter_map(|chain| chain_wake(policy, state, alert, chain, now))
        .min()
}

/// When a group wants to be flushed; `None` for a flush that never comes.
pub fn group_wakeup(group: &GroupState) -> Option<Secs> {
    Some(group.flush_at).filter(|flush| *flush != NEVER)
}

/// When a clear that a silence holds back can go out: the end of the silence that covers its alert. `None` when no
/// silence covers it (it is sent by the next evaluation).
pub fn held_clear_wakeup(policy: &PolicySet, held: &HeldClear, now: Secs) -> Option<Secs> {
    coverage(&policy.silences, &held.key, &held.labels, now)
        .map(|covered| covered.until)
        .filter(|until| *until != NEVER)
}

/// The earliest time a tick is wanted: a due step, a flush of a group, the end of what holds a due notice back or the
/// end of the silence that holds a clear. `None` when nothing is pending. Always later than `now`.
pub fn next_wakeup(policy: &PolicySet, state: &PolicyState, now: Secs) -> Option<Secs> {
    let steps = state
        .alerts
        .values()
        .filter_map(|alert| alert_wakeup(policy, state, alert, now));
    let flushes = state.groups.values().filter_map(group_wakeup);
    let clears = state
        .held_clears
        .values()
        .filter_map(|held| held_clear_wakeup(policy, held, now));
    steps
        .chain(flushes)
        .chain(clears)
        .filter(|at| *at > now)
        .min()
}
