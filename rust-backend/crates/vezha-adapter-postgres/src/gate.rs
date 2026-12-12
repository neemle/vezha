//! The single-flight reconnect of the pool, with its shared failure answer and its hold-off (VEZHA-214, VEZHA-251),
//! as a gate around the CONNECT of a library pool. deadpool has none: 20 callers against a database that refuses put
//! 20 connect attempts on it (the gap test of the SP spike, `gap_no_single_flight_reconnect`); with this gate they put
//! one per hold-off window and the rest share its answer.
//!
//! The rules, as the in-tree `PgPool::get_as` has them:
//!
//! * ONE attempt at a time: a caller that needs a new connection queues on a lock, the first one connects;
//! * a caller that queued while an attempt FAILED gets that failure (counted by `failures`, read before it queued and
//!   after it got the lock) instead of an attempt of its own: against a database that does not answer an attempt lasts
//!   the whole connect bound, and N callers one bound apart would be served minutes late;
//! * after a failed attempt no caller tries for `window` (the hold-off): it is refused at once, without queueing;
//! * a success clears the hold-off;
//! * every caller has ONE deadline (`CallerClass`: the standard bound, the shorter one of a caller that has not
//!   authenticated) for the wait for the lock and its own attempt together; a caller that cannot have the lock by
//!   then gives up instead of queueing;
//! * an attempt that stopped at the SHORT bound of an unauthenticated caller proves nothing about a database that is
//!   merely slow, so it is held against the unauthenticated class only (VEZHA-251 QA): anybody on the network can
//!   make one every few seconds, and the hold-off every class shares would be a way to keep an authenticated request
//!   away from a slow-but-alive database;
//! * the line about a failed attempt is logged once per window with the count of those it stands for.
//!
//! * the session tick's `own_attempt` (the re-check of a revoked user's session does not adopt another caller's failure,
//!   VEZHA-33 S1) is the third class, [`CallerClass::SessionTick`] (VEZHA-35 PG2c-3, when the account read of the tick
//!   moved onto this pool): the backend's tick wraps its reads in [`as_session_tick`], the class is ambient (a task-local),
//!   so the port methods need no argument for it.

use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::time::Instant as TokioInstant;
use vezha_domain::log_gate::LogGate;

/// Who is asking for a connection (VEZHA-251): it decides how long the caller may wait for a reconnect, its own or
/// another caller's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CallerClass {
    /// Everything else (an authenticated request, a background task).
    #[default]
    Standard,
    /// A call that is made before any credential (`JoinWithOtp`, `ReconnectWithOtp`, `MintCert`, the hello admission
    /// of an agent stream): anybody on the network can make one, so it is not worth a long wait.
    Unauthenticated,
    /// The re-check of an open session (VEZHA-35 PG2c-3: the account read and the gate reads of the session watchdog's tick,
    /// the backend wraps them in [`as_session_tick`]): a standard caller's bound, and it does NOT adopt the failure of a
    /// connect another caller made (the in-tree pool's `TickScope::session_tick`, VEZHA-33 S1). One caller's connect into a
    /// database that does not answer holds the single-flight lock for the whole bound of THAT caller; a tick that queued
    /// behind it must not be turned away with its failure when the database is back by the time the lock is free: it is the
    /// one question that ends a revoked session. The hold-off window after a failed attempt still refuses it, like any caller.
    SessionTick,
}

tokio::task_local! {
    /// Set by [`as_session_tick`]: every connection the future takes from a pool of this crate is taken as a
    /// [`CallerClass::SessionTick`].
    static SESSION_TICK: ();
}

/// Runs `work` with every connection it takes from a pool of this crate taken as a [`CallerClass::SessionTick`] (see there).
/// The scope follows the future, not the thread; a task `work` spawns is outside it.
pub async fn as_session_tick<F: Future>(work: F) -> F::Output {
    SESSION_TICK.scope((), work).await
}

/// The class of a caller that did not choose one: a session tick inside [`as_session_tick`], a standard caller otherwise.
pub(crate) fn ambient_class() -> CallerClass {
    if SESSION_TICK.try_with(|()| ()).is_ok() {
        CallerClass::SessionTick
    } else {
        CallerClass::Standard
    }
}

/// The source of time of a hold-off: `Instant::now` in production, a test's own clock in the tests.
pub type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

/// A negative cache for the connect: remembers when the last attempt failed and says, for `window` after that, that
/// no new attempt should be made. A success clears it.
pub struct Backoff {
    window: Duration,
    clock: Clock,
    failed_at: Mutex<Option<Instant>>,
}

impl Backoff {
    pub fn new(window: Duration, clock: Clock) -> Self {
        Self {
            window,
            clock,
            failed_at: Mutex::new(None),
        }
    }

    /// Is the last failure younger than the window?
    pub fn holding_off(&self) -> bool {
        let now = (self.clock)();
        let failed_at = self.failed_at.lock().unwrap_or_else(|e| e.into_inner());
        failed_at.is_some_and(|at| now.saturating_duration_since(at) < self.window)
    }

    fn failed(&self) {
        let now = (self.clock)();
        *self.failed_at.lock().unwrap_or_else(|e| e.into_inner()) = Some(now);
    }

    fn succeeded(&self) {
        *self.failed_at.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// A hold-off of its own with this one's window and clock.
    fn sibling(&self) -> Self {
        Self::new(self.window, self.clock.clone())
    }
}

/// What a caller of [`ConnectGate::run`] gets instead of a connection. `Display` never holds a value of the
/// connection string: the attempt's own error is the driver's text.
#[derive(Debug)]
pub enum GateError<E> {
    /// A connect failed a moment ago: no attempt was made.
    HeldOff,
    /// Another caller's attempt outlasted this caller's deadline: no attempt of its own either.
    WaitedOut,
    /// The attempt this caller waited for failed: that is its answer too.
    Shared,
    /// The attempt ran out of its bound.
    TimedOut(Duration),
    /// The attempt failed (the driver's error).
    Connect(E),
}

impl<E: fmt::Display> fmt::Display for GateError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HeldOff => f.write_str("database reconnect held off after a recent failure"),
            Self::WaitedOut => {
                f.write_str("gave up waiting for another caller's database reconnect")
            }
            Self::Shared => f.write_str("the database reconnect this caller waited for failed"),
            Self::TimedOut(limit) => {
                write!(f, "timed out after {limit:?} connecting to the database")
            }
            Self::Connect(e) => write!(f, "failed to connect to the database: {e}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> std::error::Error for GateError<E> {}

/// The bounds of one gate (the in-tree `PoolHealth` limits).
#[derive(Debug, Clone, Copy)]
pub struct GateLimits {
    /// The bound of ONE attempt, whoever makes it (`POSTGRES_CONNECT_TIMEOUT`).
    pub connect: Duration,
    /// The deadline of a standard caller.
    pub standard: Duration,
    /// The deadline of an unauthenticated caller (never longer than `connect`).
    pub unauthenticated: Duration,
}

impl GateLimits {
    /// The deadline of a caller of `class`.
    pub fn limit_for(&self, class: CallerClass) -> Duration {
        match class {
            CallerClass::Standard | CallerClass::SessionTick => self.standard.min(self.connect),
            CallerClass::Unauthenticated => self.unauthenticated.min(self.connect),
        }
    }
}

/// The single-flight gate. One per pool, shared by every caller.
pub struct ConnectGate {
    limits: GateLimits,
    backoff: Backoff,
    /// The short-bound failures of the unauthenticated class (see the module text).
    unauthenticated_backoff: Backoff,
    /// One attempt at a time.
    reconnecting: tokio::sync::Mutex<()>,
    /// The failed attempts every class shares / the unauthenticated short-bound ones.
    failures: AtomicU64,
    unauthenticated_failures: AtomicU64,
    /// Attempts made (for the pool's readings and the tests).
    attempts: AtomicU64,
    log: LogGate,
    /// The text of the latest failed attempt (the driver's error chain, or the bound it ran out of): what a caller that
    /// is held off, or that waited for another caller's attempt, can be told about WHY (QA F5). It holds no connection
    /// string: it is the same text the failure line logs.
    last_failure: Mutex<Option<String>>,
}

impl ConnectGate {
    pub fn new(limits: GateLimits, window: Duration) -> Self {
        Self::with_clock(limits, window, Arc::new(Instant::now))
    }

    pub fn with_clock(limits: GateLimits, window: Duration, clock: Clock) -> Self {
        let backoff = Backoff::new(window, clock);
        Self {
            limits,
            unauthenticated_backoff: backoff.sibling(),
            backoff,
            reconnecting: tokio::sync::Mutex::new(()),
            failures: AtomicU64::new(0),
            unauthenticated_failures: AtomicU64::new(0),
            attempts: AtomicU64::new(0),
            log: LogGate::new(),
            last_failure: Mutex::new(None),
        }
    }

    pub fn limits(&self) -> GateLimits {
        self.limits
    }

    /// Connect attempts that were really made.
    pub fn attempts(&self) -> u64 {
        self.attempts.load(Ordering::SeqCst)
    }

    /// Is a caller of this class inside the hold-off window of a failed attempt? Every class is held off by a failure
    /// of every class; the unauthenticated class is also held off by its own short-bound failures.
    pub fn holding_off_for(&self, class: CallerClass) -> bool {
        self.backoff.holding_off()
            || (class == CallerClass::Unauthenticated && self.unauthenticated_backoff.holding_off())
    }

    /// Is the pool in its hold-off after a failed connect (any class)?
    pub fn cooling_down(&self) -> bool {
        self.backoff.holding_off()
    }

    fn failures_for(&self, class: CallerClass) -> u64 {
        let shared = self.failures.load(Ordering::SeqCst);
        match class {
            CallerClass::Standard | CallerClass::SessionTick => shared,
            CallerClass::Unauthenticated => {
                shared + self.unauthenticated_failures.load(Ordering::SeqCst)
            }
        }
    }

    /// Runs `connect` for a caller of `class` that must be done by `deadline` (the caller's one deadline for the
    /// whole acquisition; the attempt itself never runs longer than `limits.connect`).
    pub async fn run<T, E, F, Fut>(
        &self,
        class: CallerClass,
        deadline: TokioInstant,
        connect: F,
    ) -> Result<T, GateError<E>>
    where
        E: fmt::Display,
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        // read BEFORE queueing: an attempt that fails while this caller waits is this caller's answer too
        let failures_before = self.failures_for(class);
        if self.holding_off_for(class) {
            return Err(GateError::HeldOff);
        }
        let Ok(_attempt) = tokio::time::timeout_at(deadline, self.reconnecting.lock()).await else {
            return Err(GateError::WaitedOut);
        };
        // an attempt that failed while this caller queued: its failure is this caller's answer. (The in-tree pool checks
        // the hold-off a second time here; every way to arm the hold-off, `attempt_failed`, also counts the failure, so
        // after the first check and this one the second look at the window could never differ.)
        // (a session tick does not adopt it: it makes an attempt of its own below, which the hold-off window still refuses right
        // after a failed one, see `CallerClass::SessionTick`)
        if class != CallerClass::SessionTick && self.failures_for(class) != failures_before {
            return Err(GateError::Shared);
        }
        // the second look at the window, which only a session tick can make differ from the first: it does not adopt the failure above,
        // so an attempt that failed while it queued is seen here (as the in-tree pool's `get_as` does after it has the connect lock)
        if class == CallerClass::SessionTick && self.holding_off_for(class) {
            return Err(GateError::HeldOff);
        }
        let remaining = deadline
            .saturating_duration_since(TokioInstant::now())
            .min(self.limits.connect);
        if remaining.is_zero() {
            return Err(GateError::WaitedOut);
        }
        self.attempts.fetch_add(1, Ordering::SeqCst);
        match tokio::time::timeout(remaining, connect()).await {
            Ok(Ok(connection)) => {
                self.backoff.succeeded();
                self.unauthenticated_backoff.succeeded();
                Ok(connection)
            }
            Ok(Err(e)) => {
                // the cause is written BEFORE the failure is counted: a caller that sees the count change reads it
                self.remember_failure(e.to_string());
                self.attempt_failed(class, false);
                self.log_failure(&e);
                Err(GateError::Connect(e))
            }
            Err(_) => {
                self.remember_failure(format!(
                    "timed out after {remaining:?} connecting to the database"
                ));
                self.attempt_failed(class, true);
                tracing::error!(limit = ?remaining, "database reconnect failed: timed out");
                Err(GateError::TimedOut(remaining))
            }
        }
    }

    /// The text of the latest failed attempt, for the caller that was refused without an attempt of its own (a held-off
    /// one, one that queued behind the attempt, one that waited out its deadline): the leader's cause is theirs too.
    /// `None` until an attempt has failed; a success does not clear it (it is the last FAILURE, read only after a refusal).
    pub fn last_failure(&self) -> Option<String> {
        self.last_failure
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn remember_failure(&self, text: String) {
        *self.last_failure.lock().unwrap_or_else(|e| e.into_inner()) = Some(text);
    }

    /// An attempt made for a caller of `class` failed. It is held against the unauthenticated class alone when it
    /// stopped at that class's bound and the bound is shorter than the standard one; against everybody otherwise.
    fn attempt_failed(&self, class: CallerClass, timed_out: bool) {
        let cut_short = timed_out
            && class == CallerClass::Unauthenticated
            && self.limits.unauthenticated < self.limits.connect;
        if cut_short {
            self.unauthenticated_failures.fetch_add(1, Ordering::SeqCst);
            self.unauthenticated_backoff.failed();
        } else {
            self.failures.fetch_add(1, Ordering::SeqCst);
            self.backoff.failed();
        }
    }

    /// One `ERROR` line per hold-off window, with the count of the failures it stands for. The text is the driver's
    /// error chain, which holds neither the connection string nor the password.
    fn log_failure(&self, e: &dyn fmt::Display) {
        match self.log.admit((self.backoff.clock)(), self.backoff.window) {
            Some(0) => tracing::error!(e = %e, "database reconnect failed"),
            Some(held_back) => tracing::error!(e = %e, held_back, "database reconnect failed"),
            None => tracing::debug!(e = %e, "database reconnect failed (line held back)"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn limits() -> GateLimits {
        GateLimits {
            connect: Duration::from_secs(10),
            standard: Duration::from_secs(5),
            unauthenticated: Duration::from_secs(2),
        }
    }

    /// A clock the test moves by hand.
    fn manual_clock() -> (Clock, Arc<Mutex<Instant>>) {
        let now = Arc::new(Mutex::new(Instant::now()));
        let shared = now.clone();
        (Arc::new(move || *shared.lock().unwrap()), now)
    }

    fn advance(now: &Arc<Mutex<Instant>>, by: Duration) {
        *now.lock().unwrap() += by;
    }

    fn in_secs(n: u64) -> TokioInstant {
        TokioInstant::now() + Duration::from_secs(n)
    }

    /// A connector that counts its attempts, takes a little while and fails (or succeeds) as told.
    struct Fake {
        attempts: AtomicUsize,
        fail: std::sync::atomic::AtomicBool,
        delay: Duration,
    }
    impl Fake {
        fn new(fail: bool, delay: Duration) -> Arc<Self> {
            Arc::new(Self {
                attempts: AtomicUsize::new(0),
                fail: std::sync::atomic::AtomicBool::new(fail),
                delay,
            })
        }
        async fn connect(&self) -> Result<u32, String> {
            let n = self.attempts.fetch_add(1, Ordering::SeqCst) as u32;
            tokio::time::sleep(self.delay).await;
            if self.fail.load(Ordering::SeqCst) {
                Err("connection refused".to_string())
            } else {
                Ok(n)
            }
        }
    }

    #[tokio::test]
    async fn twenty_concurrent_callers_make_one_attempt_and_share_its_failure() {
        let (clock, _now) = manual_clock();
        let gate = Arc::new(ConnectGate::with_clock(
            limits(),
            Duration::from_secs(3),
            clock,
        ));
        let fake = Fake::new(true, Duration::from_millis(100));
        let mut jobs = Vec::new();
        for _ in 0..20 {
            let (gate, fake) = (gate.clone(), fake.clone());
            jobs.push(tokio::spawn(async move {
                gate.run(CallerClass::Standard, in_secs(5), || fake.connect())
                    .await
            }));
        }
        let mut connect = 0;
        let mut shared_or_held = 0;
        for job in jobs {
            match job.await.unwrap() {
                Err(GateError::Connect(_)) => connect += 1,
                Err(GateError::Shared | GateError::HeldOff) => shared_or_held += 1,
                other => panic!("unexpected {:?}", other.err()),
            }
        }
        assert_eq!(
            fake.attempts.load(Ordering::SeqCst),
            1,
            "single flight: one attempt reached the database"
        );
        assert_eq!(gate.attempts(), 1);
        assert_eq!(
            (connect, shared_or_held),
            (1, 19),
            "one real failure, nineteen shared answers"
        );
    }

    #[tokio::test]
    async fn the_callers_that_queued_share_the_failure_even_with_no_hold_off_at_all() {
        // window zero: the hold-off cannot be what keeps twenty callers to one attempt; the shared answer is
        let gate = Arc::new(ConnectGate::new(limits(), Duration::ZERO));
        let fake = Fake::new(true, Duration::from_millis(150));
        let mut jobs = Vec::new();
        for _ in 0..20 {
            let (gate, fake) = (gate.clone(), fake.clone());
            jobs.push(tokio::spawn(async move {
                gate.run(CallerClass::Standard, in_secs(5), || fake.connect())
                    .await
            }));
        }
        let mut shared = 0;
        for job in jobs {
            if matches!(job.await.unwrap(), Err(GateError::Shared)) {
                shared += 1;
            }
        }
        assert_eq!(fake.attempts.load(Ordering::SeqCst), 1);
        assert_eq!(
            shared, 19,
            "every caller that queued behind the attempt got its failure"
        );
    }

    #[tokio::test]
    async fn no_attempt_inside_the_window_and_the_first_caller_after_it_tries_for_everybody() {
        let (clock, now) = manual_clock();
        let gate = ConnectGate::with_clock(limits(), Duration::from_secs(3), clock);
        let fake = Fake::new(true, Duration::ZERO);
        assert!(matches!(
            gate.run(CallerClass::Standard, in_secs(5), || fake.connect())
                .await,
            Err(GateError::Connect(_))
        ));
        // inside the window: refused at once, no second attempt
        advance(&now, Duration::from_secs(2));
        assert!(matches!(
            gate.run(CallerClass::Standard, in_secs(5), || fake.connect())
                .await,
            Err(GateError::HeldOff)
        ));
        assert_eq!(fake.attempts.load(Ordering::SeqCst), 1);
        // past it: the database is back, one attempt, a success clears the hold-off
        advance(&now, Duration::from_secs(2));
        fake.fail.store(false, Ordering::SeqCst);
        assert!(
            gate.run(CallerClass::Standard, in_secs(5), || fake.connect())
                .await
                .is_ok()
        );
        assert_eq!(fake.attempts.load(Ordering::SeqCst), 2);
        assert!(!gate.cooling_down());
        assert!(
            gate.run(CallerClass::Standard, in_secs(5), || fake.connect())
                .await
                .is_ok()
        );
    }

    /// VEZHA-35 PG2c-3, the third class: a session tick that queued behind another caller's attempt, which then FAILED, makes an
    /// attempt of its own (the database may be back by the time the lock is free: it is the one question that ends a revoked
    /// session), where a standard caller in the same place gets the failure. The window is zero so that nothing but the class
    /// decides; the connector fails for the first attempt only.
    #[tokio::test]
    async fn a_session_tick_that_queued_behind_a_failed_attempt_makes_its_own_and_a_standard_caller_adopts_the_failure()
     {
        for (class, adopts) in [
            (CallerClass::Standard, true),
            (CallerClass::SessionTick, false),
        ] {
            let gate = Arc::new(ConnectGate::new(limits(), Duration::ZERO));
            let fake = Fake::new(true, Duration::from_millis(200));
            let leader = {
                let (gate, fake) = (gate.clone(), fake.clone());
                tokio::spawn(async move {
                    gate.run(CallerClass::Standard, in_secs(5), || fake.connect())
                        .await
                })
            };
            tokio::time::sleep(Duration::from_millis(50)).await; // the leader holds the lock
            let waiter = {
                let (gate, fake) = (gate.clone(), fake.clone());
                tokio::spawn(async move { gate.run(class, in_secs(5), || fake.connect()).await })
            };
            tokio::time::sleep(Duration::from_millis(50)).await; // the waiter queued
            // the database comes back while the leader's attempt is still running; the leader's attempt fails all the same (it
            // is the one that was already in flight), the next attempt the connector sees succeeds
            let after = fake.clone();
            tokio::spawn(async move {
                // (100 ms into the test now: the leader's attempt ends at 200 ms, still failing; the waiter's own attempt, begun
                // then, answers at 400 ms, after the switch at 280 ms)
                tokio::time::sleep(Duration::from_millis(180)).await;
                after.fail.store(false, Ordering::SeqCst);
            });
            assert!(matches!(leader.await.unwrap(), Err(GateError::Connect(_))));
            let answer = waiter.await.unwrap();
            if adopts {
                assert!(
                    matches!(answer, Err(GateError::Shared)),
                    "{class:?}: {:?}",
                    answer.err()
                );
                assert_eq!(fake.attempts.load(Ordering::SeqCst), 1, "{class:?}");
            } else {
                assert!(answer.is_ok(), "{class:?}: {:?}", answer.err());
                assert_eq!(
                    fake.attempts.load(Ordering::SeqCst),
                    2,
                    "{class:?}: an attempt of its own"
                );
            }
        }
    }

    /// The third class has the standard bound and is held off like every caller: its own attempt does not make a hold-off
    /// window a thing a tick can step over.
    #[tokio::test]
    async fn a_session_tick_has_the_standard_bound_and_is_held_off_after_a_failed_attempt() {
        let l = limits();
        assert_eq!(
            l.limit_for(CallerClass::SessionTick),
            l.limit_for(CallerClass::Standard)
        );
        let (clock, now) = manual_clock();
        let gate = ConnectGate::with_clock(l, Duration::from_secs(3), clock);
        let fake = Fake::new(true, Duration::ZERO);
        assert!(matches!(
            gate.run(CallerClass::SessionTick, in_secs(5), || fake.connect())
                .await,
            Err(GateError::Connect(_))
        ));
        assert!(gate.holding_off_for(CallerClass::SessionTick));
        advance(&now, Duration::from_secs(1));
        assert!(matches!(
            gate.run(CallerClass::SessionTick, in_secs(5), || fake.connect())
                .await,
            Err(GateError::HeldOff)
        ));
        assert_eq!(fake.attempts.load(Ordering::SeqCst), 1);
        // a failure of a tick's attempt holds off every class (it is a failure against the database, not a short one)
        assert!(gate.holding_off_for(CallerClass::Standard));
    }

    /// QA (VEZHA-35 PG2c-3 review): the text of `CallerClass::SessionTick` says the hold-off window "still refuses it, like any caller", and
    /// the in-tree pool re-checks the window AFTER it has the connect lock (`PgPool::get_as`). A tick that queued behind another caller's
    /// attempt that then failed has passed the first check (before it queued): inside the window it must be refused by the second one,
    /// not make an attempt of its own against a database that has just refused one (with a black hole that attempt lasts the whole bound
    /// and holds the single-flight lock for everybody; with a refused connection a crowd of ticks is a crowd of attempts per window).
    #[tokio::test]
    async fn qa_a_session_tick_that_queued_behind_a_failed_attempt_is_held_off_inside_the_window() {
        let (clock, _now) = manual_clock(); // the clock never moves: the 3 s window is open for the whole test
        let gate = Arc::new(ConnectGate::with_clock(
            limits(),
            Duration::from_secs(3),
            clock,
        ));
        let fake = Fake::new(true, Duration::from_millis(200));
        let leader = {
            let (gate, fake) = (gate.clone(), fake.clone());
            tokio::spawn(async move {
                gate.run(CallerClass::Standard, in_secs(5), || fake.connect())
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(50)).await; // the leader holds the lock
        let ticks: Vec<_> = (0..5)
            .map(|_| {
                let (gate, fake) = (gate.clone(), fake.clone());
                tokio::spawn(async move {
                    gate.run(CallerClass::SessionTick, in_secs(5), || fake.connect())
                        .await
                })
            })
            .collect();
        assert!(matches!(leader.await.unwrap(), Err(GateError::Connect(_))));
        for tick in ticks {
            let answer = tick.await.unwrap();
            assert!(
                matches!(answer, Err(GateError::HeldOff)),
                "a tick inside the window is held off: {:?}",
                answer.err()
            );
        }
        assert_eq!(
            fake.attempts.load(Ordering::SeqCst),
            1,
            "five ticks that queued behind a failed attempt made no attempt of their own inside the window"
        );
    }

    /// `as_session_tick` makes the ambient class a session tick inside the future (across awaits), and only there.
    #[tokio::test]
    async fn the_ambient_class_is_a_session_tick_inside_the_scope_and_standard_outside_it() {
        assert_eq!(ambient_class(), CallerClass::Standard);
        let inside = as_session_tick(async {
            tokio::task::yield_now().await;
            ambient_class()
        })
        .await;
        assert_eq!(inside, CallerClass::SessionTick);
        assert_eq!(ambient_class(), CallerClass::Standard);
        // a task the scope spawns is outside it (documented)
        let spawned =
            as_session_tick(async { tokio::spawn(async { ambient_class() }).await.unwrap() }).await;
        assert_eq!(spawned, CallerClass::Standard);
    }

    #[tokio::test]
    async fn a_caller_that_cannot_have_the_lock_by_its_deadline_gives_up_without_an_attempt() {
        let gate = Arc::new(ConnectGate::new(limits(), Duration::from_secs(3)));
        let slow = Fake::new(false, Duration::from_millis(600));
        let first = {
            let (gate, slow) = (gate.clone(), slow.clone());
            tokio::spawn(async move {
                gate.run(CallerClass::Standard, in_secs(5), || slow.connect())
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(50)).await; // the first one holds the lock
        let impatient = TokioInstant::now() + Duration::from_millis(100);
        let r = gate
            .run(CallerClass::Standard, impatient, || slow.connect())
            .await;
        assert!(matches!(r, Err(GateError::WaitedOut)), "{:?}", r.err());
        assert!(first.await.unwrap().is_ok());
        assert_eq!(slow.attempts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn an_attempt_is_bounded_and_a_timeout_is_a_failure() {
        let l = GateLimits {
            connect: Duration::from_millis(100),
            standard: Duration::from_millis(100),
            unauthenticated: Duration::from_millis(50),
        };
        let (clock, _now) = manual_clock();
        let gate = ConnectGate::with_clock(l, Duration::from_secs(3), clock);
        let hang = Fake::new(false, Duration::from_secs(30));
        let started = Instant::now();
        let r = gate
            .run(CallerClass::Standard, in_secs(5), || hang.connect())
            .await;
        assert!(matches!(r, Err(GateError::TimedOut(_))), "{:?}", r.err());
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(
            gate.cooling_down(),
            "a standard timeout holds every class off"
        );
    }

    #[tokio::test]
    async fn the_short_bound_of_an_unauthenticated_caller_holds_off_its_own_class_only() {
        // VEZHA-251 QA: a database that needs longer than 2 s is slow, not down; a standard caller must still be served
        let l = GateLimits {
            connect: Duration::from_secs(10),
            standard: Duration::from_secs(5),
            unauthenticated: Duration::from_millis(80),
        };
        let (clock, _now) = manual_clock();
        let gate = ConnectGate::with_clock(l, Duration::from_secs(3), clock);
        let slow = Fake::new(false, Duration::from_millis(300));
        let short = TokioInstant::now() + l.limit_for(CallerClass::Unauthenticated);
        let r = gate
            .run(CallerClass::Unauthenticated, short, || slow.connect())
            .await;
        assert!(matches!(r, Err(GateError::TimedOut(_))), "{:?}", r.err());
        assert!(gate.holding_off_for(CallerClass::Unauthenticated));
        assert!(
            !gate.holding_off_for(CallerClass::Standard),
            "the other class is not held off"
        );
        assert!(!gate.cooling_down());
        // the standard caller connects through the same slow database
        assert!(
            gate.run(CallerClass::Standard, in_secs(5), || slow.connect())
                .await
                .is_ok()
        );
        // and that success is evidence for the other class too: the database answers, its hold-off is gone
        assert!(
            !gate.holding_off_for(CallerClass::Unauthenticated),
            "a success clears every hold-off"
        );
        // and a standard-class failure holds everybody off
        slow.fail.store(true, Ordering::SeqCst);
        let (clock2, _) = manual_clock();
        let gate2 = ConnectGate::with_clock(limits(), Duration::from_secs(3), clock2);
        let _ = gate2
            .run(CallerClass::Standard, in_secs(5), || slow.connect())
            .await;
        assert!(
            gate2.holding_off_for(CallerClass::Unauthenticated)
                && gate2.holding_off_for(CallerClass::Standard)
        );
    }

    #[tokio::test]
    async fn a_caller_inside_the_window_is_refused_at_once_and_does_not_queue_behind_an_attempt_in_flight()
     {
        // the unauthenticated class is held off (a short-bound failure); a STANDARD attempt is in flight and holds the
        // lock for 500 ms: the unauthenticated caller must not wait for it just to be refused
        let l = GateLimits {
            connect: Duration::from_secs(10),
            standard: Duration::from_secs(5),
            unauthenticated: Duration::from_millis(50),
        };
        let (clock, _now) = manual_clock();
        let gate = Arc::new(ConnectGate::with_clock(l, Duration::from_secs(30), clock));
        let slow = Fake::new(false, Duration::from_millis(500));
        let short = TokioInstant::now() + l.limit_for(CallerClass::Unauthenticated);
        let r = gate
            .run(CallerClass::Unauthenticated, short, || slow.connect())
            .await;
        assert!(matches!(r, Err(GateError::TimedOut(_))), "{:?}", r.err());
        assert!(gate.holding_off_for(CallerClass::Unauthenticated));
        let in_flight = {
            let (gate, slow) = (gate.clone(), slow.clone());
            tokio::spawn(async move {
                gate.run(CallerClass::Standard, in_secs(5), || slow.connect())
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(100)).await; // the standard attempt holds the lock
        let started = Instant::now();
        let r = gate
            .run(CallerClass::Unauthenticated, in_secs(5), || slow.connect())
            .await;
        assert!(matches!(r, Err(GateError::HeldOff)), "{:?}", r.err());
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "refused at once, not after the attempt in flight: {:?}",
            started.elapsed()
        );
        assert!(in_flight.await.unwrap().is_ok());
    }

    #[test]
    fn the_deadline_of_a_class_is_never_longer_than_the_connect_bound() {
        let l = GateLimits {
            connect: Duration::from_secs(3),
            standard: Duration::from_secs(5),
            unauthenticated: Duration::from_secs(9),
        };
        assert_eq!(l.limit_for(CallerClass::Standard), Duration::from_secs(3));
        assert_eq!(
            l.limit_for(CallerClass::Unauthenticated),
            Duration::from_secs(3)
        );
    }

    #[test]
    fn the_error_text_names_the_cause_and_nothing_else() {
        let e: GateError<String> = GateError::Connect("connection refused (os error 111)".into());
        assert_eq!(
            e.to_string(),
            "failed to connect to the database: connection refused (os error 111)"
        );
        assert!(
            GateError::<String>::HeldOff
                .to_string()
                .contains("held off")
        );
    }
}
