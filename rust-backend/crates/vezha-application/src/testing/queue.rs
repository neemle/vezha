//! A closable single-consumer queue with an async `pop`, the one waiting primitive of the doubles (built on `std` only).

use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::{Poll, Waker};

struct State<T> {
    items: VecDeque<T>,
    waker: Option<Waker>,
    closed: bool,
}

/// Messages in, one reader out; closing wakes the reader, which drains what is left and then sees the end.
pub struct Queue<T> {
    state: Mutex<State<T>>,
}

impl<T> Default for Queue<T> {
    fn default() -> Self {
        Queue {
            state: Mutex::new(State {
                items: VecDeque::new(),
                waker: None,
                closed: false,
            }),
        }
    }
}

impl<T> Queue<T> {
    fn lock(&self) -> MutexGuard<'_, State<T>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Appends `item` and wakes the reader; `false` (and the item dropped) when the queue is closed.
    pub fn push(&self, item: T) -> bool {
        let waker = {
            let mut state = self.lock();
            if state.closed {
                return false;
            }
            state.items.push_back(item);
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        true
    }

    /// Closes the queue: no more pushes; the reader gets what is queued, then `None`.
    pub fn close(&self) {
        let waker = {
            let mut state = self.lock();
            state.closed = true;
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// The next item, waiting for one; `None` once the queue is closed and empty.
    pub async fn pop(&self) -> Option<T> {
        std::future::poll_fn(|cx| {
            let mut state = self.lock();
            if let Some(item) = state.items.pop_front() {
                Poll::Ready(Some(item))
            } else if state.closed {
                Poll::Ready(None)
            } else {
                state.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        })
        .await
    }

    /// The next item if one is queued (no waiting).
    pub fn try_pop(&self) -> Option<T> {
        self.lock().items.pop_front()
    }

    /// Whether the queue has been closed.
    pub fn is_closed(&self) -> bool {
        self.lock().closed
    }
}
