//! The database pool of every backend mode (VEZHA-33 S1): the `PgPool` / `PgConn` / `PoolHealth`
//! contract, the reconnect hold-off and the connect functions. Moved out of `main.rs` unchanged
//! (the next commit replaces the inside); `main.rs` re-exports every name, so
//! `crate::PgPool` and friends keep their paths.

use std::sync::Arc;
use std::time::{Duration as StdDuration, Instant};

use anyhow::{Context, Result};
use tokio_postgres::NoTls;
use tracing::{error, info, warn};

use crate::log_gate::LogGate;
use crate::{ApiError, error_chain, normalize_pg_connection_string};

/// Auto-reconnecting Postgres client wrapper.
/// Checks `is_closed()` before each use and reconnects if needed. A connection that a
/// caller found STALLED (see [`PgPool::mark_stalled`]) is not handed out again either.
///
/// The pool holds ONE connection, shared by every caller. A caller gets a [`PgConn`], an
/// `Arc` of it: no lock is held while a statement runs, so replacing the connection never
/// waits for the statements in flight on the old one (VEZHA-218: on a connection that has
/// stopped answering they may never end, and they must not hold the replacement back).
#[derive(Clone)]
pub(crate) struct PgPool {
    pub(crate) conn_str: String,
    pub(crate) client: Arc<tokio::sync::RwLock<Arc<tokio_postgres::Client>>>,
    /// Which connection the pool holds and whether it is known to be stalled (VEZHA-218).
    pub(crate) health: Arc<PoolHealth>,
}

/// The identity of the connection a [`PgPool`] holds, as a number that changes with every
/// replacement, and the identity of the one that stalled.
pub(crate) struct PoolHealth {
    /// Bumped, under the pool's write lock, each time the client is replaced. Starts at 1.
    pub(crate) generation: std::sync::atomic::AtomicU64,
    /// The generation a caller reported as stalled; 0 = none. A client whose generation is
    /// this one is replaced by the next `get()` (and one whose generation is older is gone).
    pub(crate) stalled: std::sync::atomic::AtomicU64,
    /// One reconnect at a time: callers that find the connection unusable queue here and the
    /// first one replaces it for all (the write lock of the client is held only for the swap).
    pub(crate) reconnecting: tokio::sync::Mutex<()>,
    /// Counts the reconnects of `get()` that FAILED. A caller that queued on `reconnecting`
    /// while one of them ran gets its answer (the same error) instead of making an attempt of
    /// its own: against a database that does not answer an attempt lasts the whole connect
    /// bound (10 s), and callers that each made their own would be served one bound apart,
    /// the last of them minutes late (VEZHA-218: a condemned connection makes every caller
    /// try, and the database it stalled on is likely to be the one that does not answer).
    pub(crate) connect_failures: std::sync::atomic::AtomicU64,
    /// The short hold-off after a reconnect that FAILED (VEZHA-214, see [`ReconnectBackoff`]).
    pub(crate) backoff: ReconnectBackoff,
    /// The bound of one reconnect attempt: `POSTGRES_CONNECT_TIMEOUT`, except in a test that
    /// needs a short one (`PgPool::with_reconnect_settings`).
    pub(crate) connect_limit: StdDuration,
    /// The same bound for a caller that has not authenticated (`CallerClass::Unauthenticated`,
    /// VEZHA-251): `UNAUTHENTICATED_CONNECT_TIMEOUT`, never longer than `connect_limit`.
    pub(crate) unauthenticated_limit: StdDuration,
    /// The failures of attempts that stopped at the SHORT bound of an unauthenticated caller
    /// (VEZHA-251 QA). Such an attempt proves nothing about a database that needs longer than
    /// that bound, which a standard caller would have served, so it must not turn standard
    /// callers away (anybody on the network can make one every few seconds: the hold-off every
    /// class shares would be a way to keep an authenticated request from a slow-but-alive
    /// database). It is held against the unauthenticated class only: `unauthenticated_backoff`
    /// is its window, this counter lets the unauthenticated callers that queued on the attempt
    /// share its failure (`PoolHealth::failures_for`). A failure that does not depend on the
    /// short bound (refused, closed, a standard attempt's own timeout) is every class's:
    /// `backoff` and `connect_failures`.
    pub(crate) unauthenticated_failures: std::sync::atomic::AtomicU64,
    pub(crate) unauthenticated_backoff: ReconnectBackoff,
    /// One `ERROR` line of the pool per hold-off window, with the count of the failures it
    /// stands for (VEZHA-251): the line of a reconnect that failed.
    pub(crate) reconnect_log: LogGate,
    /// The same for the line a CALLER logs when the pool could not hand it a connection
    /// (`PgPool::admit_unavailable_log`): without it every call that is turned away during the
    /// hold-off would add a line of its own.
    pub(crate) unavailable_log: LogGate,
}

impl PoolHealth {
    pub(crate) fn new() -> Arc<PoolHealth> {
        Self::with_backoff(
            ReconnectBackoff::new(RECONNECT_BACKOFF, Arc::new(Instant::now)),
            POSTGRES_CONNECT_TIMEOUT,
        )
    }

    pub(crate) fn with_backoff(
        backoff: ReconnectBackoff,
        connect_limit: StdDuration,
    ) -> Arc<PoolHealth> {
        Self::with_limits(
            backoff,
            connect_limit,
            connect_limit.min(UNAUTHENTICATED_CONNECT_TIMEOUT),
        )
    }

    pub(crate) fn with_limits(
        backoff: ReconnectBackoff,
        connect_limit: StdDuration,
        unauthenticated_limit: StdDuration,
    ) -> Arc<PoolHealth> {
        Arc::new(PoolHealth {
            connect_limit,
            unauthenticated_limit,
            unauthenticated_failures: std::sync::atomic::AtomicU64::new(0),
            unauthenticated_backoff: backoff.sibling(),
            generation: std::sync::atomic::AtomicU64::new(1),
            stalled: std::sync::atomic::AtomicU64::new(0),
            reconnecting: tokio::sync::Mutex::new(()),
            connect_failures: std::sync::atomic::AtomicU64::new(0),
            reconnect_log: LogGate::new(),
            unavailable_log: LogGate::new(),
            backoff,
        })
    }

    /// The bound of one reconnect attempt, and of a wait for the attempt of another caller, for
    /// a caller of this class.
    pub(crate) fn limit_for(&self, class: CallerClass) -> StdDuration {
        match class {
            CallerClass::Standard => self.connect_limit,
            CallerClass::Unauthenticated => self.unauthenticated_limit,
        }
    }

    /// Is a caller of this class inside the hold-off window of a failed reconnect? Every class
    /// is held off by a failure of every class; the unauthenticated class is also held off by
    /// its own short-bound failures, which the other class never sees (VEZHA-251 QA).
    pub(crate) fn holding_off_for(&self, class: CallerClass) -> bool {
        self.backoff.holding_off()
            || (class == CallerClass::Unauthenticated && self.unauthenticated_backoff.holding_off())
    }

    /// The count of failed attempts a caller of this class would share the answer of, read before
    /// it queues for the reconnect lock and again after it got it: a change in between means the
    /// attempt it waited for failed, and that is its answer too.
    pub(crate) fn failures_for(&self, class: CallerClass) -> u64 {
        use std::sync::atomic::Ordering::SeqCst;
        let shared = self.connect_failures.load(SeqCst);
        match class {
            CallerClass::Standard => shared,
            CallerClass::Unauthenticated => shared + self.unauthenticated_failures.load(SeqCst),
        }
    }

    /// An attempt made for a caller of `class` failed with `error`. It is held against the
    /// unauthenticated class alone when the attempt stopped at that class's bound and the bound
    /// is shorter than the standard one (a database that is merely slow); against everybody
    /// otherwise.
    pub(crate) fn attempt_failed(&self, class: CallerClass, error: &anyhow::Error) {
        use std::sync::atomic::Ordering::SeqCst;
        let cut_short = class == CallerClass::Unauthenticated
            && self.unauthenticated_limit < self.connect_limit
            && error.downcast_ref::<ConnectTimedOut>().is_some();
        if cut_short {
            self.unauthenticated_failures.fetch_add(1, SeqCst);
            self.unauthenticated_backoff.failed();
        } else {
            self.connect_failures.fetch_add(1, SeqCst);
            self.backoff.failed();
        }
    }
}

/// Who is asking `PgPool` for a connection (VEZHA-251). It decides how long the caller may wait
/// for a reconnect, its own or another caller's: a caller that has not authenticated is not
/// worth a long wait (anybody on the network can make one, and each holds a request open while
/// it waits), so against a database that does not answer it is let go after
/// `UNAUTHENTICATED_CONNECT_TIMEOUT` and not after `POSTGRES_CONNECT_TIMEOUT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallerClass {
    /// Everything else (an authenticated request, a background task): `PgPool::get`.
    Standard,
    /// A gRPC method an agent calls before it has any credential (`JoinWithOtp`,
    /// `ReconnectWithOtp`, `MintCert`, the hello admission of `AgentStream`).
    Unauthenticated,
}

/// How long `PgPool::get` refuses to try the database again after a reconnect FAILED
/// (VEZHA-214; 1 s then, 3 s since VEZHA-251, which asked for 2-5 s). The callers that queued on
/// the failing attempt already share its failure (`PoolHealth::connect_failures`); this covers
/// the ones that ask just AFTER it: against a database that does not answer each of them would
/// make an attempt of its own, a whole connect bound (10 s) long, one after another under the
/// reconnect lock (N callers: about N x 10 s, the last of them minutes late). Within this window
/// they get the pool's 503 at once instead, and the first caller after it tries for all. It
/// is also the window of the pool's log lines about an outage (`PoolHealth::reconnect_log`,
/// `PgPool::admit_unavailable_log`): one line per window, with a count of those held back.
/// Short on purpose: a database that comes back is never masked for longer than this (the
/// `Retry-After` of the 503, 5 s, is longer, so a client that obeys it finds the pool willing
/// to try). The owner may change it here (one place).
#[cfg(not(test))]
const RECONNECT_BACKOFF: StdDuration = StdDuration::from_secs(3);
/// No hold-off in a test process, unless the test asks for one (`PgPool::with_reconnect_settings`):
/// the suites cut a database and restore it and expect the very next request to reconnect, which
/// the production window would refuse for a second (the same remedy as `POSTGRES_CONNECT_TIMEOUT`).
/// The window itself is tested with its own value and a clock the test moves; a source check pins
/// the production value.
#[cfg(test)]
const RECONNECT_BACKOFF: StdDuration = StdDuration::ZERO;

/// The source of time of [`ReconnectBackoff`]: `Instant::now` in production, a test's own
/// clock in the tests (they move it by hand instead of waiting).
pub(crate) type BackoffClock = Arc<dyn Fn() -> Instant + Send + Sync>;

/// A negative cache for the reconnect of a [`PgPool`]: remembers when the last reconnect failed
/// and says, for `window` after that, that no new attempt should be made. A success clears it
/// (`succeeded`), so a recovered database is used at once.
pub(crate) struct ReconnectBackoff {
    pub(crate) window: StdDuration,
    pub(crate) clock: BackoffClock,
    pub(crate) failed_at: std::sync::Mutex<Option<Instant>>,
}

impl ReconnectBackoff {
    pub(crate) fn new(window: StdDuration, clock: BackoffClock) -> Self {
        Self {
            window,
            clock,
            failed_at: std::sync::Mutex::new(None),
        }
    }

    /// Is the last failure younger than the window?
    pub(crate) fn holding_off(&self) -> bool {
        let now = (self.clock)();
        let failed_at = self.failed_at.lock().unwrap_or_else(|e| e.into_inner());
        failed_at.is_some_and(|at| now.saturating_duration_since(at) < self.window)
    }

    /// A reconnect failed just now.
    pub(crate) fn failed(&self) {
        let now = (self.clock)();
        *self.failed_at.lock().unwrap_or_else(|e| e.into_inner()) = Some(now);
    }

    /// A connection was made: no memory of failures.
    pub(crate) fn succeeded(&self) {
        *self.failed_at.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// A hold-off of its own with this one's window and clock (VEZHA-251 QA).
    pub(crate) fn sibling(&self) -> Self {
        Self::new(self.window, self.clock.clone())
    }

    /// Lets `gate` pass one log line per window of this hold-off, by this hold-off's clock:
    /// `Some(held_back)` = log now, `held_back` lines were swallowed since the last one.
    pub(crate) fn admit_log(&self, gate: &LogGate) -> Option<u64> {
        gate.admit((self.clock)(), self.window)
    }
}

/// The connection a caller of [`PgPool::get`] uses: `Deref`s to the driver's client. Holds no
/// lock of the pool, only a share of the connection, which stays open until the last holder
/// is done with it, even when the pool has replaced it meanwhile.
pub(crate) struct PgConn(pub(crate) Arc<tokio_postgres::Client>);

impl std::ops::Deref for PgConn {
    type Target = tokio_postgres::Client;

    fn deref(&self) -> &tokio_postgres::Client {
        &self.0
    }
}

tokio::task_local! {
    /// Set by the session tick (VEZHA-218): the generation of the last connection `PgPool::get`
    /// handed out inside the tick (0 = none yet). When the tick runs out of time, THAT
    /// connection is the one that did not answer, not whichever one the pool holds by then.
    pub(crate) static TICK_CONNECTION: Arc<std::sync::atomic::AtomicU64>;
}

impl PgPool {
    pub(crate) async fn new(conn_str: &str, label: &str) -> Result<Self> {
        let client = connect_postgres(conn_str, label).await?;
        Ok(Self {
            conn_str: conn_str.to_string(),
            client: Arc::new(tokio::sync::RwLock::new(Arc::new(client))),
            health: PoolHealth::new(),
        })
    }

    /// TEST-ONLY: the same pool with its own reconnect bound, hold-off window and clock (a test
    /// cannot wait 10 s per attempt, nor wait out the window, and moves the clock by hand).
    #[cfg(test)]
    pub(crate) fn with_reconnect_settings(
        mut self,
        connect_limit: StdDuration,
        backoff_window: StdDuration,
        clock: BackoffClock,
    ) -> Self {
        self.health =
            PoolHealth::with_backoff(ReconnectBackoff::new(backoff_window, clock), connect_limit);
        self
    }

    /// TEST-ONLY: [`with_reconnect_settings`](Self::with_reconnect_settings) and a bound of
    /// its own for `CallerClass::Unauthenticated` (VEZHA-251).
    #[cfg(test)]
    pub(crate) fn with_reconnect_limits(
        mut self,
        connect_limit: StdDuration,
        unauthenticated_limit: StdDuration,
        backoff_window: StdDuration,
        clock: BackoffClock,
    ) -> Self {
        self.health = PoolHealth::with_limits(
            ReconnectBackoff::new(backoff_window, clock),
            connect_limit,
            unauthenticated_limit,
        );
        self
    }

    /// Whether the caller of `get_as` that could not get a connection should write its own log
    /// line about it NOW (VEZHA-251): `Some(held_back)` once per hold-off window, with the
    /// number of such failures swallowed since the last line, `None` for the rest. The pool
    /// logs its own cause once per attempt; a caller that is turned away logs through this so
    /// that an outage is one line per window and not one per call.
    pub(crate) fn admit_unavailable_log(&self) -> Option<u64> {
        self.health.backoff.admit_log(&self.health.unavailable_log)
    }

    /// Puts `new_client` in place of the connection of the pool (a brief write lock: no
    /// statement runs under it). A connection was made, so the hold-off after a failed
    /// reconnect is over.
    pub(crate) async fn install(&self, new_client: tokio_postgres::Client) {
        let mut guard = self.client.write().await;
        *guard = Arc::new(new_client);
        self.health
            .generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.health.backoff.succeeded();
        self.health.unauthenticated_backoff.succeeded();
    }

    /// The identity of the connection the pool holds now (it changes with every replacement).
    pub(crate) fn generation(&self) -> u64 {
        self.health
            .generation
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// A caller waited for a statement for as long as it was willing to and got no answer (a
    /// database or a network that drops packets: the socket stays open, so `is_closed()` stays
    /// false), and gave the statement up by dropping its future. That is safe for the protocol
    /// (the driver discards the late answer) but leaves the connection behind a request that
    /// may never be answered: every later statement on it queues there too. So that connection
    /// is not handed out again: the next `get()` replaces it, for all callers.
    ///
    /// `asked` is the generation of the connection the statement was on (`TICK_CONNECTION`);
    /// 0 = unknown, then the connection the pool holds now. A connection that has been replaced
    /// since is gone already, and the one that replaced it is NOT condemned for it: the report
    /// of a tick that began on the old connection (it gives up up to a bound later than the
    /// tick that got the pool to replace it) must not throw a working connection away, nor undo
    /// the condemnation of a newer one (`fetch_max`). Returns whether this is the FIRST report
    /// about that connection, so that an outage is logged once, not once per caller.
    pub(crate) fn mark_stalled(&self, asked: u64) -> bool {
        let generation = if asked == 0 { self.generation() } else { asked };
        self.health
            .stalled
            .fetch_max(generation, std::sync::atomic::Ordering::SeqCst)
            < generation
    }

    /// The connection the pool holds now, as handed to a caller. `generation` is read by the
    /// caller under the pool's lock (a replacement needs the write lock), so it is the one of
    /// `client`. Inside a session tick the generation is remembered (`TICK_CONNECTION`).
    pub(crate) fn handed_out(client: &Arc<tokio_postgres::Client>, generation: u64) -> PgConn {
        let _ = TICK_CONNECTION.try_with(|asked| {
            asked.store(generation, std::sync::atomic::Ordering::SeqCst);
        });
        PgConn(client.clone())
    }

    /// Is the connection the pool holds one that must not be used again? Read under the
    /// pool's lock (a replacement needs the write lock), so it is exact.
    pub(crate) fn is_unusable(&self, client: &tokio_postgres::Client) -> bool {
        use std::sync::atomic::Ordering::SeqCst;
        client.is_closed()
            || self.health.stalled.load(SeqCst) == self.health.generation.load(SeqCst)
    }

    /// Get a working client, reconnecting if the connection was lost or stalled.
    pub(crate) async fn get(&self) -> Result<PgConn, ApiError> {
        self.get_as(CallerClass::Standard).await
    }

    /// [`get`](Self::get) for a caller of the given class (VEZHA-251). With a live connection
    /// the class changes nothing. When a reconnect is needed it sets how long this caller waits:
    ///
    /// * inside the hold-off window of a failed reconnect: not at all (the pool's error at once);
    /// * for the reconnect another caller is making: at most the class's bound (the attempt
    ///   itself has the bound of ITS caller's class, which may be longer), then the same error;
    /// * for an attempt of its own: the class's bound.
    ///
    /// No lock is held for longer than that: the one `reconnecting` lock is the single-attempt
    /// token, and a caller that cannot have it within its bound gives up instead of queueing.
    pub(crate) async fn get_as(&self, class: CallerClass) -> Result<PgConn, ApiError> {
        // Fast path: connection alive
        {
            let current = self.client.read().await;
            if !self.is_unusable(&current) {
                return Ok(Self::handed_out(&current, self.generation()));
            }
        }
        // Slow path: reconnect, one caller at a time
        if self.health.holding_off_for(class) {
            // a reconnect failed a moment ago: this caller does not even queue for the attempt
            // another caller may be making (it fails at once, as it would after waiting for it)
            tracing::debug!("database reconnect held off after a recent failure");
            return Err(ApiError::pool_unavailable());
        }
        let failures_before = self.health.failures_for(class);
        let limit = self.health.limit_for(class);
        let Ok(_reconnecting) = tokio::time::timeout(limit, self.health.reconnecting.lock()).await
        else {
            // another caller's attempt outlasted this caller's bound (a database that does not
            // answer, an attempt made for a longer-lived caller): no attempt of its own either
            tracing::debug!(
                ?class,
                "gave up waiting for another caller's database reconnect"
            );
            return Err(ApiError::pool_unavailable());
        };
        {
            // somebody else may have replaced it while this caller waited its turn
            let current = self.client.read().await;
            if !self.is_unusable(&current) {
                return Ok(Self::handed_out(&current, self.generation()));
            }
        }
        if self.health.failures_for(class) != failures_before {
            // the reconnect this caller waited for failed: that is its answer too (see
            // `PoolHealth::connect_failures`); the next caller after it tries again. (An
            // unauthenticated attempt that stopped at its short bound is not the answer of a
            // standard caller: it counts for its own class only, `failures_for`.)
            return Err(ApiError::pool_unavailable());
        }
        if self.health.holding_off_for(class) {
            // a reconnect failed a moment ago (`RECONNECT_BACKOFF`): no attempt of this caller's
            // own, which against a database that does not answer would last the whole connect
            // bound; the first caller after the window tries for everybody
            tracing::debug!("database reconnect held off after a recent failure");
            return Err(ApiError::pool_unavailable());
        }
        info!("reconnecting to database");
        match connect_postgres_within(&self.conn_str, "reconnect", limit).await {
            Ok(new_client) => {
                self.install(new_client).await;
                info!("database reconnected");
            }
            Err(e) => {
                // The whole chain (`{e:#}`): the context says WHAT failed, the causes say WHY
                // (connection refused, a refused password, a missing database). The chain of a
                // connect error carries the driver's and the server's messages, never the
                // connection string or the password; a test pins it (VEZHA-182 TL review).
                // One line per hold-off window, with the count of the failures it stands for
                // (VEZHA-251; an attempt is made at most once per window, so this only holds
                // back the attempts of `force_reconnect` that come on top).
                match self.health.backoff.admit_log(&self.health.reconnect_log) {
                    Some(0) => {
                        error!(e = %format_args!("{e:#}"), "database reconnect failed");
                    }
                    Some(held_back) => {
                        error!(
                            e = %format_args!("{e:#}"),
                            held_back,
                            "database reconnect failed"
                        );
                    }
                    None => {
                        tracing::debug!(e = %format_args!("{e:#}"), "database reconnect failed (line held back)");
                    }
                }
                self.health.attempt_failed(class, &e);
                return Err(ApiError::pool_unavailable());
            }
        }
        let current = self.client.read().await;
        Ok(Self::handed_out(&current, self.generation()))
    }

    /// Is the pool in its hold-off after a failed reconnect (VEZHA-214)? A caller that does not
    /// need an answer (the `last_seen_at` refresh of an agent stream, VEZHA-173) asks this first
    /// and does not touch the pool while it is true.
    pub(crate) fn cooling_down(&self) -> bool {
        self.health.backoff.holding_off()
    }

    /// The connection the pool holds, only if it is usable now; `None` otherwise. Unlike
    /// [`PgPool::get`] it NEVER reconnects: for the callers that must not make an attempt of
    /// their own (a best-effort statement of an agent stream, VEZHA-173), so that they can never
    /// queue on the reconnect lock or add attempts against a database that is down.
    pub(crate) async fn usable_connection(&self) -> Option<PgConn> {
        let current = self.client.read().await;
        if self.is_unusable(&current) {
            return None;
        }
        Some(Self::handed_out(&current, self.generation()))
    }

    /// Get raw client reference (for code that holds its own lock).
    #[allow(dead_code)]
    pub(crate) fn raw(&self) -> &Arc<tokio::sync::RwLock<Arc<tokio_postgres::Client>>> {
        &self.client
    }

    /// Force-reconnect the pool regardless of current is_closed() state.
    /// Used as recovery after a transient query failure (e.g. "Closed"
    /// error from a connection that died mid-operation).
    ///
    /// Only the tests call it (the standard class); production's one caller, the enrolment
    /// retry, asks for its own class through `force_reconnect_as` (VEZHA-251).
    #[cfg(test)]
    pub async fn force_reconnect(&self) {
        self.force_reconnect_as(CallerClass::Standard).await;
    }

    /// [`force_reconnect`](Self::force_reconnect) for a caller of the given class (VEZHA-251).
    /// Callers that found a connection closed at the same moment (a database that goes away
    /// takes every statement in flight with it) must not make one attempt each, one after the
    /// other, against a database that does not answer (5 callers x the connect bound, the last
    /// of them 50 s late):
    ///
    /// * the wait for the attempt another caller is making, and the attempt itself, have the
    ///   bound of the class (`CallerClass`);
    /// * a caller that waited for an attempt that FAILED does not make one of its own: that
    ///   failure is its answer too (as in `get_as`; the step it retries then meets the
    ///   hold-off and fails at once);
    /// * an `Unauthenticated` caller makes no attempt inside the hold-off window of a failed
    ///   one. A `Standard` caller still does: forcing is the point of this call (the recovery
    ///   after a statement failed on a connection the pool had not noticed was dead), and the
    ///   callers of this class are few and authenticated.
    pub(crate) async fn force_reconnect_as(&self, class: CallerClass) {
        if class == CallerClass::Unauthenticated && self.health.holding_off_for(class) {
            tracing::debug!("database force-reconnect held off after a recent failure");
            return;
        }
        let failures_before = self.health.failures_for(class);
        let generation_before = self.generation();
        let limit = self.health.limit_for(class);
        let Ok(_reconnecting) = tokio::time::timeout(limit, self.health.reconnecting.lock()).await
        else {
            tracing::debug!(
                ?class,
                "gave up waiting for another caller's database reconnect"
            );
            return;
        };
        if self.health.failures_for(class) != failures_before {
            return;
        }
        if self.generation() != generation_before {
            // the caller it waited for replaced the connection, which is what this caller came
            // for: N callers that found the connection closed together make ONE reconnect, not
            // N one after the other (each replacing the connection the one before it just made)
            tracing::debug!("database force-reconnect not needed: another caller reconnected");
            return;
        }
        match connect_postgres_within(&self.conn_str, "force-reconnect", limit).await {
            Ok(new_client) => {
                self.install(new_client).await;
                info!("database force-reconnected");
            }
            Err(e) => {
                self.health.attempt_failed(class, &e);
                match self.health.backoff.admit_log(&self.health.reconnect_log) {
                    Some(0) => {
                        warn!(e = %format_args!("{e:#}"), "database force-reconnect failed");
                    }
                    Some(held_back) => {
                        warn!(
                            e = %format_args!("{e:#}"),
                            held_back,
                            "database force-reconnect failed"
                        );
                    }
                    None => {
                        tracing::debug!(e = %format_args!("{e:#}"), "database force-reconnect failed (line held back)");
                    }
                }
            }
        }
    }
}

/// How long `connect_postgres` waits for the TCP connect, the startup handshake and the
/// authentication together (VEZHA-96 tech lead review). Without a bound, a database that
/// drops packets (a blackhole) or accepts TCP and never answers held every request that
/// needed the pool for the OS connect timeout (about 2 minutes on Linux): `PgPool::get`
/// reconnects under the pool's write lock, so the requests queued behind it wait too. A
/// refused connection or a "starting up" answer still fails at once; this only bounds a
/// silence.
#[cfg(not(test))]
const POSTGRES_CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(10);
/// The same bound in a test process, long enough never to fire by itself (VEZHA-228, the same
/// reason and the same remedy as `OIDC_HTTP_TIMEOUT`): the database tier opens hundreds of
/// connections, the test helpers' own among them, to a disposable server that shares the CPU
/// with the test threads, and under CPU load a connect that waits for the postmaster longer
/// than 10 s failed the case with `timed out after 10s connecting to ... database`
/// (`auth-fixture`, in the `alerts` and `platform_admin` database tiers). The bound itself is
/// tested through `connect_postgres_within` with its own short limit, not through this value.
#[cfg(test)]
const POSTGRES_CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(300);

/// The same bound for a RECONNECT made for, or waited for by, a caller that has not
/// authenticated (`CallerClass::Unauthenticated`: `JoinWithOtp`, `ReconnectWithOtp`, `MintCert`
/// and the hello admission of the agent stream; VEZHA-251). Anybody on the network can make
/// such a call, and each one holds a request open for as long as the pool makes it wait: against
/// a database that accepts TCP and never answers, 10 s per call is a cheap way to tie up the
/// enrolment service. A healthy database answers a connect in milliseconds, so 2 s is generous
/// there. A consequence the QA of VEZHA-251 took out again: an attempt that an unauthenticated
/// caller makes and gives up on at THIS bound (a database that needs 3 s to answer) is held
/// against the unauthenticated class only (`PoolHealth::attempt_failed`). Were it to start the
/// hold-off of every caller, anybody on the network could keep that window open with a call every
/// few seconds and turn every authenticated request away from a slow-but-alive database. The
/// owner may change it here (one place).
#[cfg(not(test))]
const UNAUTHENTICATED_CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(2);
/// No shorter than `POSTGRES_CONNECT_TIMEOUT` in a test process, for the reason that one has
/// (CPU load of the database tier); the bound is tested with its own value
/// (`PgPool::with_reconnect_limits`) and the production value is pinned by a source check.
#[cfg(test)]
const UNAUTHENTICATED_CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(300);

pub(crate) async fn connect_postgres(
    connection: &str,
    label: &str,
) -> Result<tokio_postgres::Client> {
    connect_postgres_within(connection, label, POSTGRES_CONNECT_TIMEOUT).await
}

/// A connect that ran out of its bound (as opposed to one that failed before it: refused,
/// refused password, closed). The pool tells the two apart (`PoolHealth::attempt_failed`); the
/// text is the one the error always had.
#[derive(Debug)]
struct ConnectTimedOut {
    pub(crate) limit: StdDuration,
    pub(crate) label: String,
}

impl std::fmt::Display for ConnectTimedOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "timed out after {:?} connecting to {} database",
            self.limit, self.label
        )
    }
}

impl std::error::Error for ConnectTimedOut {}

/// `connect_postgres` with the bound as a parameter (the tests use a short one).
pub(crate) async fn connect_postgres_within(
    connection: &str,
    label: &str,
    limit: StdDuration,
) -> Result<tokio_postgres::Client> {
    let normalized = normalize_pg_connection_string(connection)?;
    let (client, task) = tokio::time::timeout(limit, tokio_postgres::connect(&normalized, NoTls))
        .await
        .map_err(|_| {
            anyhow::Error::new(ConnectTimedOut {
                limit,
                label: label.to_string(),
            })
        })?
        .with_context(|| format!("failed to connect to {label} database"))?;

    tokio::spawn(async move {
        if let Err(err) = task.await {
            error!(error = %error_chain(&err), "postgres connection task ended with error");
        }
    });

    Ok(client)
}
