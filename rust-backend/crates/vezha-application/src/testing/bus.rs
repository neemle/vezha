//! The event bus double: an in-process NATS. Subjects match by the NATS rules, every matching subscription gets a copy,
//! a request with no matching subscription fails at once with `NoResponders` (the server's 503), and the wait for a
//! reply has no timer of its own: a test makes a pending request time out with [`InMemoryBus::expire_requests`] (all of them) or,
//! on a bus made with [`InMemoryBus::with_clock`], moves the clock and calls [`InMemoryBus::expire_due_requests`] (those whose
//! `timeout` has passed: the same rule the real bus applies with its timer).

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use vezha_domain::datetime::{self, Timestamp};

use super::queue::Queue;
use crate::clock::Clock;
use crate::event_bus::{BusError, BusMessage, EventBus, Subscription};
use crate::subjects::{Subject, SubjectPattern};

/// A request timeout beyond a century is a century (the date arithmetic must not panic on `Duration::MAX`).
const MAX_TIMEOUT_SECONDS: i64 = 100 * 365 * 24 * 3600;

struct Sub {
    id: u64,
    pattern: SubjectPattern,
    queue: Arc<Queue<BusMessage>>,
}

struct Pending {
    /// When the request times out, if the bus has a clock.
    deadline: Option<Timestamp>,
    id: u64,
    queue: Arc<Queue<BusMessage>>,
}

#[derive(Default)]
struct State {
    next_id: u64,
    subs: Vec<Sub>,
    published: Vec<BusMessage>,
    pending: Vec<Pending>,
    request_timeouts: Vec<Duration>,
    down: Option<String>,
}

type Shared = Arc<Mutex<State>>;

fn lock(shared: &Shared) -> MutexGuard<'_, State> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

fn deliver(state: &State, message: &BusMessage) -> usize {
    let mut delivered = 0;
    for sub in &state.subs {
        if sub.pattern.matches(&message.subject) && sub.queue.push(message.clone()) {
            delivered += 1;
        }
    }
    delivered
}

/// The in-memory bus. Clone-free: share it as `Arc<InMemoryBus>`.
#[derive(Default)]
pub struct InMemoryBus {
    shared: Shared,
    clock: Option<Arc<dyn Clock>>,
}

impl InMemoryBus {
    /// An empty bus with no clock: a request waits until a reply, [`InMemoryBus::expire_requests`] or the bus going down.
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty bus that stamps every request with its deadline (`clock.now()` plus `timeout`, rounded up to whole seconds) so
    /// that [`InMemoryBus::expire_due_requests`] can time it out by the clock.
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        InMemoryBus {
            shared: Shared::default(),
            clock: Some(clock),
        }
    }

    /// Makes every request whose deadline has passed fail with `Timeout` (a deadline is passed when the clock is AT it or
    /// beyond, like the real bus's timer); returns how many it timed out. Zero on a bus made without a clock.
    pub fn expire_due_requests(&self) -> usize {
        let Some(clock) = &self.clock else {
            return 0;
        };
        let now = clock.now();
        let state = lock(&self.shared);
        let mut expired = 0;
        for pending in &state.pending {
            if pending
                .deadline
                .is_some_and(|deadline| datetime::millis_between(now, deadline) >= 0)
            {
                pending.queue.close();
                expired += 1;
            }
        }
        expired
    }

    /// Every message published so far, in order: plain publishes, replies and requests (a request carries its inbox in
    /// `reply`).
    pub fn published(&self) -> Vec<BusMessage> {
        lock(&self.shared).published.clone()
    }

    /// The published messages whose subject `pattern` matches.
    pub fn published_on(&self, pattern: &SubjectPattern) -> Vec<BusMessage> {
        lock(&self.shared)
            .published
            .iter()
            .filter(|m| pattern.matches(&m.subject))
            .cloned()
            .collect()
    }

    /// How many subscriptions are live.
    pub fn subscriber_count(&self) -> usize {
        lock(&self.shared).subs.len()
    }

    /// How many requests are waiting for a reply.
    pub fn pending_requests(&self) -> usize {
        lock(&self.shared).pending.len()
    }

    /// The `timeout` argument of every request so far (the double never reads it: it has no timer).
    pub fn request_timeouts(&self) -> Vec<Duration> {
        lock(&self.shared).request_timeouts.clone()
    }

    /// Makes every request that is waiting for a reply fail with `Timeout`; returns how many there were.
    pub fn expire_requests(&self) -> usize {
        let state = lock(&self.shared);
        for pending in &state.pending {
            pending.queue.close();
        }
        state.pending.len()
    }

    /// `Some(reason)`: the bus is down. Every live subscription ends and every call fails with `Down(reason)` until it
    /// is called again with `None`.
    pub fn set_down(&self, reason: Option<&str>) {
        let mut state = lock(&self.shared);
        state.down = reason.map(str::to_string);
        if state.down.is_some() {
            for sub in state.subs.drain(..) {
                sub.queue.close();
            }
            for pending in &state.pending {
                pending.queue.close();
            }
        }
    }

    fn check_up(state: &State) -> Result<(), BusError> {
        match &state.down {
            Some(reason) => Err(BusError::Down(reason.clone())),
            None => Ok(()),
        }
    }
}

/// Removes a subscription (and a request's wait) from the bus when it goes out of scope, whichever way the future ended.
struct Registration {
    shared: Shared,
    id: u64,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut state = lock(&self.shared);
        state.subs.retain(|s| s.id != self.id);
        state.pending.retain(|p| p.id != self.id);
    }
}

struct InMemorySubscription {
    queue: Arc<Queue<BusMessage>>,
    registration: Registration,
}

#[async_trait]
impl Subscription for InMemorySubscription {
    async fn next(&mut self) -> Option<BusMessage> {
        self.queue.pop().await
    }

    async fn unsubscribe(&mut self) -> Result<(), BusError> {
        let mut state = lock(&self.registration.shared);
        state.subs.retain(|s| s.id != self.registration.id);
        drop(state);
        self.queue.close();
        Ok(())
    }
}

#[async_trait]
impl EventBus for InMemoryBus {
    async fn publish(&self, subject: &Subject, payload: Bytes) -> Result<(), BusError> {
        let mut state = lock(&self.shared);
        Self::check_up(&state)?;
        let message = BusMessage {
            subject: subject.clone(),
            payload,
            reply: None,
        };
        deliver(&state, &message);
        state.published.push(message);
        Ok(())
    }

    async fn request(
        &self,
        subject: &Subject,
        payload: Bytes,
        timeout: Duration,
    ) -> Result<Bytes, BusError> {
        let (queue, _registration) = {
            let mut state = lock(&self.shared);
            Self::check_up(&state)?;
            state.request_timeouts.push(timeout);
            state.next_id += 1;
            let id = state.next_id;
            let inbox = Subject::new(format!("_INBOX.{id}")).expect("a valid inbox subject");
            let message = BusMessage {
                subject: subject.clone(),
                payload,
                reply: Some(inbox.clone()),
            };
            state.published.push(message.clone());
            if deliver(&state, &message) == 0 {
                return Err(BusError::NoResponders);
            }
            let queue = Arc::new(Queue::default());
            state.subs.push(Sub {
                id,
                pattern: SubjectPattern::exact(&inbox),
                queue: queue.clone(),
            });
            let deadline = self.clock.as_ref().map(|clock| {
                let seconds = timeout
                    .as_secs()
                    .saturating_add(u64::from(timeout.subsec_nanos() > 0));
                let seconds = i64::try_from(seconds)
                    .unwrap_or(i64::MAX / 2)
                    .min(MAX_TIMEOUT_SECONDS);
                datetime::plus_seconds(clock.now(), seconds)
            });
            state.pending.push(Pending {
                deadline,
                id,
                queue: queue.clone(),
            });
            (
                queue,
                Registration {
                    shared: self.shared.clone(),
                    id,
                },
            )
        };
        match queue.pop().await {
            Some(reply) => Ok(reply.payload),
            None => Err(match lock(&self.shared).down {
                Some(_) => BusError::ReplyLost,
                None => BusError::Timeout,
            }),
        }
    }

    async fn subscribe(&self, pattern: &SubjectPattern) -> Result<Box<dyn Subscription>, BusError> {
        let mut state = lock(&self.shared);
        Self::check_up(&state)?;
        state.next_id += 1;
        let id = state.next_id;
        let queue = Arc::new(Queue::default());
        state.subs.push(Sub {
            id,
            pattern: pattern.clone(),
            queue: queue.clone(),
        });
        Ok(Box::new(InMemorySubscription {
            queue,
            registration: Registration {
                shared: self.shared.clone(),
                id,
            },
        }))
    }
}
