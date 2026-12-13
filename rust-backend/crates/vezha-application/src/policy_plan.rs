//! The pure half of the policy evaluator (VEZHA-208 S9b): from a slice of stored rows, a policy, an event and the time,
//! the decisions and the [`StateChange`] that stores them. No I/O, no clock, no randomness: [`crate::PolicyEvaluator`]
//! reads the slice, calls this and commits what it answers.
//!
//! Three rules of the S9a QA are made here:
//!
//! * **tick first** (F-5): when the cluster has a wake-up at or before `now`, a `Tick` at `now` is evaluated BEFORE the
//!   event, so an acknowledgement (or a clear, or a worse severity) that arrives after a step fell due does not cancel
//!   the step that was due before it;
//! * **the log is not a telemetry mirror** (F-7): a feed that repeats a clear every message makes `NotActive` and
//!   `AlreadyAcknowledged` suppressions on every message; they are decisions of the engine and are not logged;
//! * **a row is rewritten only when its value or its wake-up changed**, so a level-triggered feed that repeats a breach
//!   writes nothing.

use std::collections::BTreeMap;

use uuid::Uuid;
use vezha_domain::notification_policy::{
    Decision, Event, Mode, PolicySet, PolicyState, Recorded, Secs, SuppressReason, Target,
    alert_wakeup, evaluate_owned, group_wakeup, held_clear_wakeup, notice_identity,
};

use crate::policy_repo::{
    LEGACY_RETENTION_SECS, NewLogEntry, NewOutbox, Row, RowWrite, StateChange, StateSlice, Writes,
};

/// What one evaluation decided and the change that stores it.
#[derive(Clone, Debug, PartialEq)]
pub struct Plan {
    /// Every decision, in order (the tick's first).
    pub decisions: Vec<Decision>,
    /// The rows, the outbox and the log to commit.
    pub change: StateChange,
}

/// Evaluates `event` at `now` under `policy` over the rows of `slice`.
pub fn plan_event(policy: &PolicySet, slice: &StateSlice, event: &Event, now: Secs) -> Plan {
    let before = slice.state();
    let tick_first = policy.mode == Mode::Routed
        && !matches!(event, Event::Tick)
        && slice.wakeup.is_some_and(|wake| wake <= now);
    let mut decisions = Vec::new();
    let mut state = before;
    if tick_first {
        let (outcome, next) = evaluate_owned(policy, state, &Event::Tick, now);
        decisions.extend(outcome.decisions);
        state = next;
    }
    let (outcome, after) = evaluate_owned(policy, state, event, now);
    decisions.extend(outcome.decisions);
    let run = Run {
        policy,
        slice,
        now,
        full: false,
    };
    run.finish(after, decisions)
}

/// The maintenance pass over a FULL slice: the routed tick, then the legacy one (which forgets the incidents that
/// ended long ago), every wake-up recomputed under `policy`, and the next full tick moved a day away.
pub fn plan_full_tick(policy: &PolicySet, slice: &StateSlice, now: Secs) -> Plan {
    let (outcome, state) = evaluate_owned(policy, slice.state(), &Event::Tick, now);
    let mut decisions = outcome.decisions;
    let retention =
        PolicySet::legacy_cooldown(LEGACY_RETENTION_SECS, Target::Selection(Uuid::nil()));
    let (legacy, after) = evaluate_owned(&retention, state, &Event::Tick, now);
    decisions.extend(legacy.decisions);
    let run = Run {
        policy,
        slice,
        now,
        full: true,
    };
    run.finish(after, decisions)
}

/// What one planning run reads: the policy, the rows it started from, the instant, and whether it is the full tick.
struct Run<'a> {
    policy: &'a PolicySet,
    slice: &'a StateSlice,
    now: Secs,
    full: bool,
}

impl Run<'_> {
    /// The plan that turns the rows of the slice into `after`, with `decisions` made on the way.
    fn finish(&self, after: PolicyState, decisions: Vec<Decision>) -> Plan {
        let (policy, slice, now) = (self.policy, self.slice, self.now);
        let change = StateChange {
            expected_version: slice.version,
            now,
            full_tick_done: self.full,
            retention_unfinished: false,
            retention_failures: 0,
            alerts: diff(&slice.alerts, &after.alerts, |alert| {
                alert_wakeup(policy, &after, alert, now)
            }),
            groups: diff(&slice.groups, &after.groups, group_wakeup),
            flaps: diff(&slice.flaps, &after.flaps, |_| None),
            legacy: diff(&slice.legacy, &after.legacy, |_| None),
            held_clears: diff(&slice.held_clears, &after.held_clears, |held| {
                held_clear_wakeup(policy, held, now)
            }),
            outbox: outbox_of(&decisions),
            log: log_of(&decisions, now),
        };
        Plan { decisions, change }
    }
}

/// The rows to write and to delete to turn `before` into `after`: a row is written when it is new, when its value
/// changed or when the time it wants to be woken changed; a row that is not in `after` is deleted.
fn diff<T: Clone + PartialEq>(
    before: &BTreeMap<String, Row<T>>,
    after: &BTreeMap<String, T>,
    wake: impl Fn(&T) -> Option<Secs>,
) -> Writes<T> {
    let mut writes = Writes::default();
    for (key, value) in after {
        let wake_at = wake(value);
        let unchanged = before
            .get(key)
            .is_some_and(|row| row.value == *value && row.wake_at == wake_at);
        if !unchanged {
            writes.upsert.push(RowWrite {
                key: key.clone(),
                value: value.clone(),
                wake_at,
            });
        }
    }
    writes.delete = before
        .keys()
        .filter(|key| !after.contains_key(*key))
        .cloned()
        .collect();
    writes
}

fn outbox_of(decisions: &[Decision]) -> Vec<NewOutbox> {
    decisions
        .iter()
        .filter_map(|decision| match decision {
            Decision::Send(notice) => Some(NewOutbox {
                identity: notice_identity(notice),
                notice: notice.clone(),
            }),
            _ => None,
        })
        .collect()
}

/// The decisions the log keeps: what happened to an alert and why a notice was held or dropped; not the suppressions
/// that only say the feed repeated itself.
fn log_of(decisions: &[Decision], at: Secs) -> Vec<NewLogEntry> {
    decisions
        .iter()
        .filter_map(|decision| {
            let (word, alert) = log_word(decision)?;
            Some(NewLogEntry {
                at,
                word: word.to_string(),
                alert,
                decision: decision.clone(),
            })
        })
        .collect()
}

fn log_word(decision: &Decision) -> Option<(&'static str, String)> {
    match decision {
        Decision::Record { key, what } => {
            let word = match what {
                Recorded::Opened(_) => "opened",
                Recorded::Escalated(_) => "escalated",
                Recorded::Acknowledged(_) => "acknowledged",
                Recorded::Resolved => "resolved",
            };
            Some((word, key.dedupe_key()))
        }
        Decision::Suppress(held) if is_logged(held.reason) => {
            let alert = held.keys.first().map(|key| key.dedupe_key());
            Some(("suppressed", alert.unwrap_or_default()))
        }
        _ => None,
    }
}

fn is_logged(reason: SuppressReason) -> bool {
    !matches!(
        reason,
        SuppressReason::NotActive | SuppressReason::AlreadyAcknowledged
    )
}
