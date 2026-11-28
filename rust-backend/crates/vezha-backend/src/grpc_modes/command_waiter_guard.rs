//! The guard of a command's entry in `AgentHub::command_waiters` (VEZHA-25, TL-V25-03).
//!
//! It removes the entry of one command when it is dropped, so the future of `AgentHub::send_command` cleans up
//! after itself on EVERY exit: an answer, the hub's own 30 s, a send that failed, and the exit the code cannot
//! see, being dropped at an `await` (an outer deadline shorter than the hub's, like the 25 s of an MCP tool; a
//! client that hung up; a handler that was cancelled). Before it, the entry stayed until the agent answered late
//! or its stream ended (VEZHA-248): about 14 000 a day against a hung agent.
//!
//! A `Drop` cannot wait for the lock: it takes it with `try_write` and, when the lock is busy, hands the removal
//! to a task of the runtime (the entry then goes within one scheduling round, not at the instant of the drop).
//! [`CommandWaiterGuard::disarm`] stands the guard down when the entry was already removed.

use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::RwLock;

use super::CommandWaiter;

pub(super) struct CommandWaiterGuard {
    waiters: Arc<RwLock<HashMap<String, CommandWaiter>>>,
    command_id: Option<String>,
}

impl CommandWaiterGuard {
    pub(super) fn new(
        waiters: &Arc<RwLock<HashMap<String, CommandWaiter>>>,
        command_id: String,
    ) -> Self {
        Self {
            waiters: Arc::clone(waiters),
            command_id: Some(command_id),
        }
    }

    pub(super) fn disarm(&mut self) {
        self.command_id = None;
    }
}

impl Drop for CommandWaiterGuard {
    fn drop(&mut self) {
        let Some(command_id) = self.command_id.take() else {
            return;
        };
        if let Ok(mut waiters) = self.waiters.try_write() {
            waiters.remove(&command_id);
            return;
        }
        let waiters = Arc::clone(&self.waiters);
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                waiters.write().await.remove(&command_id);
            });
        }
    }
}
