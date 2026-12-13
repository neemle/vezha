//! The audit retention double: the rules of the port over a plain list of rows. The clock stamps ages (the real one is the database's), a
//! "held" row stands for a row another session has locked (`FOR UPDATE SKIP LOCKED` skips it), and the switches stand for a database
//! that cannot be reached and a planted failing delete. The double also plays the [`RetentionFixture`] of the contract suite for itself.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::{self, Timestamp};

use super::clock::ManualClock;
use super::contract_audit_retention::RetentionFixture;
use crate::audit_retention::{
    AuditRetention, DUE_COUNT_LIMIT, Due, RetentionRun, RowClass, RunBounds,
};
use crate::clock::Clock;

struct Row {
    id: Uuid,
    action: String,
    created_at: Timestamp,
}

#[derive(Default)]
struct State {
    rows: Vec<Row>,
    held: HashSet<Uuid>,
    unreachable: bool,
    deletes_fail: bool,
    issued: u128,
    /// The bounds of every session that was opened, in order.
    opened: Vec<RunBounds>,
}

/// The in-memory retention store.
pub struct InMemoryAuditRetention {
    clock: Arc<ManualClock>,
    state: Arc<Mutex<State>>,
}

impl InMemoryAuditRetention {
    /// An empty store whose rows are aged against `clock`.
    pub fn new(clock: Arc<ManualClock>) -> Self {
        Self {
            clock,
            state: Arc::new(Mutex::new(State::default())),
        }
    }

    /// The bounds each opened session asked for.
    pub fn opened(&self) -> Vec<RunBounds> {
        lock(&self.state).opened.clone()
    }
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

fn is_mcp(action: &str) -> bool {
    action.starts_with("Mcp")
}

struct Run {
    clock: Arc<ManualClock>,
    state: Arc<Mutex<State>>,
    bounds: RunBounds,
}

/// A timeout as the server prints a setting of milliseconds: the largest whole unit (`1min`, `5s`, `300ms`), never zero.
fn setting_text(limit: std::time::Duration) -> String {
    let ms = limit.as_millis().max(1);
    if ms.is_multiple_of(60_000) {
        format!("{}min", ms / 60_000)
    } else if ms.is_multiple_of(1_000) {
        format!("{}s", ms / 1_000)
    } else {
        format!("{ms}ms")
    }
}

fn cutoff(now: Timestamp, class: RowClass, days: i32) -> Timestamp {
    datetime::minus_seconds(now, i64::from(class.keep_days(days)) * 86_400)
}

impl Run {
    fn due(&self, class: RowClass, days: i32) -> Vec<(Uuid, Timestamp)> {
        let cutoff = cutoff(self.clock.now(), class, days);
        let state = lock(&self.state);
        let mut due: Vec<(Uuid, Timestamp)> = state
            .rows
            .iter()
            .filter(|r| (class == RowClass::Mcp) == is_mcp(&r.action))
            .filter(|r| r.created_at < cutoff)
            .map(|r| (r.id, r.created_at))
            .collect();
        due.sort_by_key(|(_, at)| *at);
        due
    }
}

#[async_trait]
impl RetentionRun for Run {
    async fn count_due(&mut self, days: i32) -> Result<Due, String> {
        let limit = usize::try_from(DUE_COUNT_LIMIT + 1).unwrap_or(usize::MAX);
        let mut rows = 0_i64;
        let mut oldest: Option<Timestamp> = None;
        for class in [RowClass::Ordinary, RowClass::Mcp] {
            let due = self.due(class, days);
            rows += i64::try_from(due.len().min(limit)).unwrap_or(i64::MAX);
            if let Some((_, at)) = due.first() {
                oldest = Some(oldest.map_or(*at, |o| o.min(*at)));
            }
        }
        Ok(Due {
            rows,
            oldest: oldest.map(datetime::to_rfc3339),
        })
    }

    async fn delete_batch(
        &mut self,
        class: RowClass,
        days: i32,
        limit: i64,
    ) -> Result<u64, String> {
        if lock(&self.state).deletes_fail {
            return Err("P0001 planted delete failure".to_string());
        }
        let due = self.due(class, days);
        let mut state = lock(&self.state);
        let take = usize::try_from(limit.max(0)).unwrap_or(usize::MAX);
        let doomed: Vec<Uuid> = due
            .into_iter()
            .map(|(id, _)| id)
            .filter(|id| !state.held.contains(id))
            .take(take)
            .collect();
        state.rows.retain(|r| !doomed.contains(&r.id));
        Ok(doomed.len() as u64)
    }

    async fn bounds(&mut self) -> Result<(String, String), String> {
        Ok((
            setting_text(self.bounds.statement_timeout),
            setting_text(self.bounds.lock_timeout),
        ))
    }
}

#[async_trait]
impl AuditRetention for InMemoryAuditRetention {
    async fn open_run(&self, bounds: RunBounds) -> Result<Box<dyn RetentionRun>, String> {
        let mut state = lock(&self.state);
        if state.unreachable {
            return Err("could not connect: connection refused".to_string());
        }
        state.opened.push(bounds);
        drop(state);
        Ok(Box::new(Run {
            clock: self.clock.clone(),
            state: self.state.clone(),
            bounds,
        }))
    }
}

#[async_trait]
impl RetentionFixture for InMemoryAuditRetention {
    async fn clear(&self) {
        lock(&self.state).rows.clear();
    }

    async fn add(&self, action: &str, age_secs: i64) -> Uuid {
        let at = datetime::minus_seconds(self.clock.now(), age_secs);
        let mut state = lock(&self.state);
        state.issued += 1;
        let id = Uuid::from_u128(0x7E7E_0000_0000_0000_0000_0000_0000_0000 + state.issued);
        state.rows.push(Row {
            id,
            action: action.to_string(),
            created_at: at,
        });
        id
    }

    async fn remaining(&self) -> Vec<Uuid> {
        lock(&self.state).rows.iter().map(|r| r.id).collect()
    }

    async fn hold(&self, id: Uuid) {
        lock(&self.state).held.insert(id);
    }

    async fn release(&self) {
        lock(&self.state).held.clear();
    }

    async fn set_unreachable(&self, unreachable: bool) {
        lock(&self.state).unreachable = unreachable;
    }

    async fn set_deletes_fail(&self, fail: bool) {
        lock(&self.state).deletes_fail = fail;
    }
}
