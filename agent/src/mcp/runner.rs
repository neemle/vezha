//! Where the file commands run (VEZHA-25 A2, TL requirements R1 and R9): OFF the message loop, on the
//! blocking pool, under three limits.
//!
//! * a per-agent cap of concurrent operations ([`Limits::max_concurrent`], 4) and a smaller one for
//!   directory listings, which can scan a million names ([`Limits::max_lists`], 2). A permit is held by
//!   the BLOCKING closure itself, so an operation that hangs (a dead NFS mount: a blocked system call
//!   cannot be cancelled) keeps counting after its caller gave up; the pool can never fill with hung
//!   work. Over the cap the answer is `mcp_fs_busy`, at once.
//! * a per-agent token bucket on the number of commands ([`Limits::burst`], [`Limits::refill_per_sec`]):
//!   the cloud's own limits are per replica and in process, so the agent defends itself. Empty: `busy`.
//! * a hard deadline ([`Limits::deadline`], 20 s, under the backend's 30 s wait): the caller is
//!   answered `mcp_fs_timeout` when it passes. (The engine has a softer deadline of its own, 18 s, so
//!   a long listing normally stops itself first.)
//!
//! The clock of the bucket is a parameter, and the deadline is the tokio timer, so the tests run with
//! no real waiting.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

/// The limits of one runner.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_concurrent: usize,
    pub max_lists: usize,
    pub burst: u32,
    pub refill_per_sec: u32,
    pub deadline: Duration,
}

impl Limits {
    /// What an agent in the field runs with (unused by the test build, which runs the global runner wide open).
    #[cfg_attr(test, allow(dead_code))]
    pub const PRODUCTION: Limits = Limits {
        max_concurrent: 4,
        max_lists: 2,
        burst: 40,
        refill_per_sec: 20,
        deadline: Duration::from_secs(20),
    };
}

/// A monotonic clock in milliseconds (a parameter so the bucket is testable).
pub trait MonoClock: Send + Sync {
    fn now_ms(&self) -> u64;
}

/// The real clock.
pub struct SystemClock(Instant);

impl SystemClock {
    pub fn new() -> Self {
        Self(Instant::now())
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl MonoClock for SystemClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.0.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

struct Bucket {
    /// thousandths of a token
    tokens: u64,
    last_ms: u64,
}

/// Why a job was not run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The bucket was empty.
    Rate,
    /// Too many operations in flight.
    Concurrency,
    /// Too many listings in flight.
    Lists,
}

/// The result of [`Runner::run`].
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome<T> {
    Done(T),
    Busy(Refused),
    /// The deadline passed; the job may still be running (and still holds its permit).
    Timeout,
    /// The job panicked.
    Failed,
}

pub struct Runner {
    limits: Limits,
    clock: Arc<dyn MonoClock>,
    all: Arc<Semaphore>,
    lists: Arc<Semaphore>,
    bucket: Mutex<Bucket>,
}

impl Runner {
    pub fn new(limits: Limits, clock: Arc<dyn MonoClock>) -> Self {
        let start = clock.now_ms();
        Self {
            limits,
            all: Arc::new(Semaphore::new(limits.max_concurrent)),
            lists: Arc::new(Semaphore::new(limits.max_lists)),
            bucket: Mutex::new(Bucket {
                tokens: u64::from(limits.burst) * 1000,
                last_ms: start,
            }),
            clock,
        }
    }

    /// Operations in flight right now (running or hung).
    #[cfg(test)]
    pub fn in_flight(&self) -> usize {
        self.limits.max_concurrent - self.all.available_permits()
    }

    fn take_token(&self) -> bool {
        let now = self.clock.now_ms();
        let mut bucket = self.bucket.lock().unwrap_or_else(|e| e.into_inner());
        let elapsed = now.saturating_sub(bucket.last_ms);
        bucket.last_ms = now;
        let cap = u64::from(self.limits.burst) * 1000;
        bucket.tokens = bucket
            .tokens
            .saturating_add(elapsed.saturating_mul(u64::from(self.limits.refill_per_sec)))
            .min(cap);
        if bucket.tokens >= 1000 {
            bucket.tokens -= 1000;
            true
        } else {
            false
        }
    }

    /// Runs `job` on the blocking pool, unless a limit says no. `heavy` jobs (listings) also count
    /// against the listing cap.
    pub async fn run<T, F>(&self, heavy: bool, job: F) -> Outcome<T>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        if !self.admit() {
            return Outcome::Busy(Refused::Rate);
        }
        self.run_admitted(heavy, job).await
    }

    /// Takes one token of the bucket: the FIRST thing a command costs, before its request is decoded
    /// and before any file work. `false` = the bucket is empty (the answer is `busy`, `rate`).
    pub fn admit(&self) -> bool {
        self.take_token()
    }

    /// [`Runner::run`] for a command that already paid its token with [`Runner::admit`].
    pub async fn run_admitted<T, F>(&self, heavy: bool, job: F) -> Outcome<T>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let Ok(permit) = self.all.clone().try_acquire_owned() else {
            return Outcome::Busy(Refused::Concurrency);
        };
        let list_permit = if heavy {
            match self.lists.clone().try_acquire_owned() {
                Ok(p) => Some(p),
                Err(_) => return Outcome::Busy(Refused::Lists),
            }
        } else {
            None
        };
        // the permits move INTO the blocking closure: they are released when the work really ends
        let handle = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _list_permit = list_permit;
            job()
        });
        match tokio::time::timeout(self.limits.deadline, handle).await {
            Ok(Ok(value)) => Outcome::Done(value),
            Ok(Err(_)) => Outcome::Failed,
            Err(_) => Outcome::Timeout,
        }
    }
}

#[cfg(test)]
pub(crate) fn test_limits() -> Limits {
    Limits {
        max_concurrent: 1024,
        max_lists: 1024,
        burst: 1_000_000,
        refill_per_sec: 1_000_000,
        deadline: Duration::from_secs(20),
    }
}
