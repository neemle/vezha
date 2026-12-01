//! What holds a notice back (a silence, flapping) and when the engine wants to be woken.
use super::flap::flapping_ends_at;
use super::silence::coverage;
use super::state::{AlertState, Chain, PolicySet, PolicyState};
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

/// The earliest time a tick is wanted: a due step, a flush of a group, or the end of what holds a due notice back.
/// `None` when nothing is pending. Always later than `now`.
pub fn next_wakeup(policy: &PolicySet, state: &PolicyState, now: Secs) -> Option<Secs> {
    let alerts = state.alerts.values().filter(|alert| alert.acked.is_none());
    let steps = alerts.flat_map(|alert| {
        alert
            .chains
            .iter()
            .filter_map(move |chain| chain_wake(policy, state, alert, chain, now))
    });
    let flushes = state
        .groups
        .values()
        .map(|group| group.flush_at)
        .filter(|flush| *flush != NEVER);
    steps.chain(flushes).filter(|at| *at > now).min()
}
