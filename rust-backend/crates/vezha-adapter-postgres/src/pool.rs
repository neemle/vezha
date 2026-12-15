//! The pool: diesel-async connections on deadpool, with the semantics the in-tree `PgPool` pinned (VEZHA-33, 214, 218,
//! 251), measured on the SP spike's eleven fault-injection tests and ported to `tests/pool.rs`.
//!
//! | semantics | here |
//! |---|---|
//! | bounded, lazily grown pool, LIFO reuse | deadpool `max_size`; a sequential caller keeps one connection |
//! | one deadline per caller for the place and the connect | `get_as(class)`: the wait for a place is bounded by the class's limit and the attempt takes what is left |
//! | caller-class bounds (VEZHA-251) | [`CallerClass`]: `Standard` / `Unauthenticated`, an argument of `get_as`, not state of the pool; `SessionTick` (the third, VEZHA-35 PG2c-3) is ambient, set by `as_session_tick`, and does not adopt another caller's failed connect |
//! | single-flight reconnect, shared failure, hold-off (VEZHA-214, 251) | [`GatedManager`] puts every CONNECT of the pool through a [`ConnectGate`] |
//! | a dead or stalled idle connection is not handed out (VEZHA-218) | `RecyclingMethod::Verified` (a `SELECT 1`) bounded by `recycle_timeout`; a connection that is dropped after the deadline of an enclosing bound, or condemned, is REMOVED from the pool ([`PooledConn`]) |
//! | the caller's wait is bounded by its rung (VEZHA-35 PG2c-7, F-5) | `get_within`: the whole checkout, the checks of the idle connections included, is cut at the caller's deadline plus [`ACQUIRE_GRACE`] |
//! | maximum lifetime | the manager refuses a connection older than `max_lifetime` when it is handed out again |
//! | per-connection `statement_timeout` | the `options` parameter of the connection string ([`PgConfig::dial_string`]): no SQL |
//! | per-transaction timeouts | [`crate::set_local_timeouts`] inside `conn.transaction(..)` |
//!
//! TLS: none, like the backend today (`tokio_postgres::NoTls` under diesel-async; `sslmode=disable`). A TLS connector
//! would go in through `ManagerConfig::custom_setup` and needs its own dependency intake.
//!
//! A connection is used as `&mut *conn` (`conn` is a [`PooledConn`], which derefs to the `AsyncPgConnection`).

use std::fmt;
use std::ops::{Deref, DerefMut};
use std::time::{Duration, Instant};

use deadpool::Runtime;
use deadpool::managed::{self, Metrics, Object, RecycleError, RecycleResult, Timeouts};
use diesel::IntoSql;
use diesel::sql_types::Integer;
use diesel_async::pooled_connection::{
    AsyncDieselConnectionManager, ManagerConfig, RecyclingMethod,
};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use tokio::time::Instant as TokioInstant;

use crate::activity::PoolActivity;
use crate::call::FirstRow;
use crate::config::PgConfig;
use crate::error::{RepoError, Unavailable};
use crate::gate::{CallerClass, ConnectGate, GateError, GateLimits};

/// The connection type of this adapter.
pub type Conn = AsyncPgConnection;

/// What the gate and the recycle say, with the driver's error inside.
type InnerManager = AsyncDieselConnectionManager<Conn>;
type Manager = GatedManager<InnerManager>;

tokio::task_local! {
    /// Set around the acquisition of a connection (`PgPool::get_as`): the caller's class and its ONE deadline, which the
    /// gate (it runs inside deadpool's `create`, in the caller's own task) reads. A connect made outside a `get_as`
    /// (nothing in this crate) is a standard caller with the standard limit.
    static CALL: Call;
}

#[derive(Clone, Copy)]
struct Call {
    class: CallerClass,
    deadline: TokioInstant,
}

/// A deadpool manager whose CONNECT goes through the single-flight gate and whose recycle also enforces the maximum
/// lifetime. Generic over the manager it wraps so that the unit tests can put a fake connector under it.
pub struct GatedManager<M> {
    inner: M,
    gate: std::sync::Arc<ConnectGate>,
    max_lifetime: Duration,
    /// The cheap recycle (VEZHA-29 S-RAW-2c): a manager that only checks locally (no round trip) and the time since the last checkout
    /// below which it is used instead of `inner`'s verifying recycle. `None`: every checkout is verified, as before.
    fast_recycle: Option<(M, Duration)>,
}

impl<M> GatedManager<M> {
    pub fn new(inner: M, gate: std::sync::Arc<ConnectGate>, max_lifetime: Duration) -> Self {
        Self {
            inner,
            gate,
            max_lifetime,
            fast_recycle: None,
        }
    }

    /// A connection handed out less than `within` ago is recycled by `fast` (a manager whose recycle does no round trip) instead of by
    /// the verifying manager of the pool. The time is the pool library's own `Metrics::last_used`, the time since the connection was
    /// last HANDED OUT: never shorter than the time it has been idle, so a connection quiet for longer than `within` is always verified.
    /// A zero `within` changes nothing (no connection is younger than it).
    #[must_use]
    pub fn with_fast_recycle(mut self, fast: M, within: Duration) -> Self {
        if !within.is_zero() {
            self.fast_recycle = Some((fast, within));
        }
        self
    }
}

impl<M> managed::Manager for GatedManager<M>
where
    M: managed::Manager,
    M::Error: fmt::Display + Send,
{
    type Type = M::Type;
    type Error = GateError<M::Error>;

    async fn create(&self) -> Result<Self::Type, Self::Error> {
        let limits = self.gate.limits();
        let call = CALL.try_with(|c| *c).unwrap_or_else(|_| Call {
            class: CallerClass::Standard,
            deadline: TokioInstant::now() + limits.limit_for(CallerClass::Standard),
        });
        self.gate
            .run(call.class, call.deadline, || self.inner.create())
            .await
    }

    async fn recycle(&self, obj: &mut Self::Type, metrics: &Metrics) -> RecycleResult<Self::Error> {
        if metrics.age() >= self.max_lifetime {
            return Err(RecycleError::message("past its maximum lifetime"));
        }
        // A session tick (the re-check that ends a revoked session) always verifies: it is the one caller that must not be handed a
        // connection that stalled behind a black hole a moment ago (the checks of PG2c-3: a cancelled tick, a tick nobody answers), and
        // it is rare. Everyone else skips the round trip for a connection handed out within the window.
        let tick = CALL
            .try_with(|call| call.class == CallerClass::SessionTick)
            .unwrap_or(false);
        let recycler = match &self.fast_recycle {
            Some((fast, within)) if !tick && metrics.last_used() < *within => fast,
            _ => &self.inner,
        };
        recycler.recycle(obj, metrics).await.map_err(|e| match e {
            RecycleError::Message(text) => RecycleError::Message(text),
            RecycleError::Backend(e) => RecycleError::Backend(GateError::Connect(e)),
        })
    }

    fn detach(&self, obj: &mut Self::Type) {
        self.inner.detach(obj);
    }
}

/// What the pool says about itself (for a log line, a gauge and the tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolStats {
    pub max_size: usize,
    /// Connections open (idle and held).
    pub size: usize,
    /// Connections idle in the pool.
    pub idle: usize,
    /// Callers waiting for a place.
    pub waiters: usize,
}

/// What [`PgPool::health`] answers when the database does.
#[derive(Debug, Clone, Copy)]
pub struct Health {
    /// The `SELECT 1` round trip, the checkout included.
    pub latency: Duration,
    pub pool: PoolStats,
}

/// The pool of one database. Cheap to clone; every clone is the same pool.
#[derive(Clone)]
pub struct PgPool {
    pool: managed::Pool<Manager>,
    gate: std::sync::Arc<ConnectGate>,
    limits: GateLimits,
    recycle: Duration,
    /// How long a call may wait for the ANSWER of a statement it sent (see [`PgPool::statement_bound`]).
    statement_bound: Duration,
    /// What this pool's connections were asked to do (VEZHA-35 PG2c-8): the pool's own counters, `PgConfig::activity` if the caller
    /// brought some.
    activity: std::sync::Arc<PoolActivity>,
}

impl fmt::Debug for PgPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgPool")
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl PgPool {
    /// Builds the pool from the backend's configuration and opens ONE connection to prove the database reachable (the
    /// in-tree `PgPool::with_config` does the same: a start that cannot reach its database fails). The connection
    /// string is used as the config gives it; a failure names the driver's cause, never the string.
    pub async fn connect(config: &PgConfig) -> Result<Self, RepoError> {
        let pool = Self::build(config)?;
        // the first connection has the standard deadline; it is dropped back into the pool (it stays there, idle)
        drop(pool.get().await?);
        Ok(pool)
    }

    /// The pool without a first connection: nothing is dialled until the first caller. Used by `connect` and by the
    /// tests that start against a database that is down.
    pub fn build(config: &PgConfig) -> Result<Self, RepoError> {
        let url = config
            .dial_url()
            .map_err(|e| RepoError::Internal(e.to_string()))?;
        let activity = config.activity.clone().unwrap_or_default();
        // every connection of the pool counts what it is asked to do on the pool's own counters (VEZHA-35 PG2c-8): the default setup, plus
        // the instrumentation
        let manager_of = |method: RecyclingMethod<Conn>| {
            let mut manager_config = ManagerConfig::<Conn>::default();
            manager_config.recycling_method = method;
            let counters = activity.clone();
            let database_zone = config.database_time_zone;
            manager_config.custom_setup = Box::new(move |url| {
                let counters = counters.clone();
                Box::pin(async move {
                    let mut connection = Conn::establish(url).await?;
                    if database_zone {
                        // diesel-async has set the session to UTC: a NULL value is the RESET to what the session started with, the
                        // database's own zone
                        diesel::select(crate::functions::set_config(
                            "TimeZone",
                            None::<String>,
                            false,
                        ))
                        .execute(&mut connection)
                        .await
                        .map_err(|e| diesel::ConnectionError::BadConnection(e.to_string()))?;
                    }
                    connection.set_instrumentation(counters.instrumentation());
                    Ok(connection)
                })
            });
            InnerManager::new_with_config(url.clone(), manager_config)
        };
        let inner = manager_of(RecyclingMethod::Verified);
        let limits = GateLimits {
            connect: config.connect_timeout,
            standard: config.acquire_timeout,
            unauthenticated: config.unauthenticated_timeout,
        };
        let gate = std::sync::Arc::new(ConnectGate::new(limits, config.reconnect_backoff));
        // VEZHA-29 S-RAW-2c: a connection handed out within `verify_idle_after` is recycled by the LOCAL check alone (the driver's task has
        // ended, a failed transaction), which `Fast` is (deadpool-diesel-async always makes it first); one that has been quiet longer is
        // verified by a round trip, as every checkout was
        let manager = GatedManager::new(inner, gate.clone(), config.max_lifetime)
            .with_fast_recycle(manager_of(RecyclingMethod::Fast), config.verify_idle_after);
        let pool = managed::Pool::builder(manager)
            .max_size(config.max_size.max(1))
            .runtime(Runtime::Tokio1)
            // `wait` is set per call (`get_as`); `create` is the gate's own bound, this one only backs it up
            .timeouts(Timeouts {
                wait: Some(config.acquire_timeout),
                create: Some(config.connect_timeout),
                recycle: Some(config.recycle_timeout),
            })
            .build()
            .map_err(|e| RepoError::Internal(format!("pool: {e}")))?;
        Ok(Self {
            pool,
            gate,
            limits,
            recycle: config.recycle_timeout,
            // the pool's own server-side bound (or the default one) and the grace after it: the CLIENT's half of the bound, for the
            // statement whose answer never comes (VEZHA-29 S-RAW-13c). Taken from the configuration, NOT from what the server was told: a
            // connection string that sets `options` itself keeps the operator's bounds and the server then holds no bound of ours, but the
            // client's stays.
            statement_bound: config
                .statement_timeout
                .unwrap_or(crate::config::DEFAULT_STATEMENT_BOUND)
                .saturating_add(crate::config::STATEMENT_GRACE),
            activity,
        })
    }

    /// How long a call on this pool may wait for the ANSWER of a statement it has sent (VEZHA-29 S-RAW-13c, QF-2 of the S-RAW-13b QA): the
    /// pool's server-side `statement_timeout` (or [`DEFAULT_STATEMENT_BOUND`](crate::config::DEFAULT_STATEMENT_BOUND) when it has none)
    /// plus [`STATEMENT_GRACE`](crate::config::STATEMENT_GRACE). It sits between the repositories' statement bound (15 s) and the kernel's
    /// `tcp_user_timeout` (30 s) of the pool ladder: on a healthy network the server cancels a statement at ITS bound, before this one
    /// ever fires, so no statement the server would have let finish is cut; it fires only where the packets never arrive (a black hole), and
    /// there it ends the wait about half a kernel bound earlier, without depending on the kernel's guard at all (a connection string that
    /// disables it leaves the kernel's own 15 minutes). The checkout has its own bound, [`PgPool::acquire_bound`].
    pub fn statement_bound(&self) -> Duration {
        self.statement_bound
    }

    /// How long a standard caller may wait for a connection (the pool's acquire bound; the checkout is cut at this plus a grace).
    pub fn acquire_bound(&self) -> Duration {
        self.limits.standard
    }

    /// The counters of this pool's connections (statements started, top-level transactions begun, committed, rolled back): the pool's
    /// OWN, shared by nothing else (see [`PoolActivity`]). A test reads them before and after a request and compares exact numbers.
    pub fn activity(&self) -> std::sync::Arc<PoolActivity> {
        self.activity.clone()
    }

    /// A connection for a standard caller.
    pub async fn get(&self) -> Result<PooledConn, RepoError> {
        self.get_as(CallerClass::Standard).await
    }

    /// A connection for a caller of `class`. The caller has ONE deadline for everything it may have to wait for: a
    /// free place, another caller's connect, its own; inside the hold-off window of a failed connect it gets the
    /// answer at once. The refusal is a [`RepoError`], never the pool library's error (QA F6: nothing of the drivers'
    /// own error types leaves this crate).
    pub async fn get_as(&self, class: CallerClass) -> Result<PooledConn, RepoError> {
        let object = get_within(&self.pool, &self.gate, &self.limits, self.recycle, class).await?;
        Ok(PooledConn {
            object: Some(object),
            condemned: false,
            deadline: None,
        })
    }

    /// `SELECT 1` on a connection of the pool: the database answers, and how long it took. The failure is the caller's
    /// to report (a readiness probe turns it into a 503).
    pub async fn health(&self) -> Result<Health, RepoError> {
        let started = Instant::now();
        let mut conn = self.get().await?;
        let one = diesel::select(1_i32.into_sql::<Integer>())
            .first_row::<i32>(&mut *conn)
            .await
            .map_err(RepoError::from)?;
        if one != 1 {
            return Err(RepoError::Internal(
                "the liveness probe did not answer 1".into(),
            ));
        }
        drop(conn);
        Ok(Health {
            latency: started.elapsed(),
            pool: self.stats(),
        })
    }

    /// The value of the server setting `name` as a connection of THIS pool sees it (`current_setting(name)`, typed, read-only): what the
    /// pool's startup `options` really produced. The tests use it to hold every pool class to `plan_cache_mode = force_custom_plan`
    /// (VEZHA-29 S-RAW-2c); an unknown name is the server's error, mapped like any other.
    pub async fn setting(&self, name: &str) -> Result<String, RepoError> {
        let mut conn = self.get().await?;
        diesel::select(crate::functions::current_setting(name))
            .first_row::<String>(&mut *conn)
            .await
            .map_err(RepoError::from)
    }

    /// What the pool holds and who waits for it.
    pub fn stats(&self) -> PoolStats {
        let status = self.pool.status();
        PoolStats {
            max_size: status.max_size,
            size: status.size,
            idle: status.available,
            waiters: status.waiting,
        }
    }

    /// Is the pool in its hold-off after a failed connect (VEZHA-214)? A caller that does not need an answer asks
    /// this first and does not touch the pool while it is true.
    pub fn cooling_down(&self) -> bool {
        self.gate.cooling_down()
    }

    /// Connect attempts the gate has let through (the pool's own readings and the tests).
    pub fn connect_attempts(&self) -> u64 {
        self.gate.attempts()
    }

    /// Stops the pool: every waiting and later caller is refused, idle connections are closed.
    pub fn close(&self) {
        self.pool.close();
    }
}

/// How much later than its deadline a caller may be told that no connection can be had (VEZHA-35 PG2c-7, F-5 of the PG2c-6 QA): the
/// wait for a place and the connect have the caller's deadline exactly (the gate and deadpool's `wait` read it), this constant is the
/// margin of the ONE bound that was missing, the checks of the idle connections, which runs on top of them so that the gate's and the
/// pool's own, more precise, refusals come first when they fire at the deadline. A request is refused within
/// `acquire bound + ACQUIRE_GRACE` whatever the number of idle connections that do not answer (it was `bound + 1 s per idle
/// connection`: 4.01 s for 4 and 8.03 s for 8 against a bound of 3 s).
pub(crate) const ACQUIRE_GRACE: Duration = Duration::from_millis(100);

/// The checkout of a connection for a caller of `class`, with the caller's ONE deadline on everything it may wait for, the checks of
/// the idle connections included (deadpool takes a free place within `wait` and hands the connect to the gate, which reads the deadline;
/// the liveness check of each idle connection that it then tries, one after the other, has only its own `recycle` bound, so `n` idle
/// connections that do not answer cost `n x recycle` on top of the deadline). The whole checkout is cut at the deadline plus
/// [`ACQUIRE_GRACE`]: dropping it drops the connection under check, which the pool then discards (its place is free at once), and the
/// caller gets a retryable refusal. A hole that swallowed `k` idle connections costs the callers that meet them `k` checks in all (each
/// refused caller discards the ones it checked), never more than the rung says. Generic over the manager so that a test with a fake
/// one can hold it to the clock.
async fn get_within<M>(
    pool: &managed::Pool<GatedManager<M>>,
    gate: &ConnectGate,
    limits: &GateLimits,
    recycle: Duration,
    class: CallerClass,
) -> Result<Object<GatedManager<M>>, RepoError>
where
    M: managed::Manager,
    M::Error: fmt::Display + Send,
{
    let limit = limits.limit_for(class);
    let deadline = TokioInstant::now() + limit;
    let timeouts = Timeouts {
        wait: Some(limit),
        create: Some(limits.connect),
        recycle: Some(recycle),
    };
    let checkout = CALL.scope(Call { class, deadline }, pool.timeout_get(&timeouts));
    match tokio::time::timeout_at(deadline + ACQUIRE_GRACE, checkout).await {
        Ok(checked_out) => checked_out.map_err(|e| pool_error(e, gate.last_failure())),
        Err(_) => Err(RepoError::Unavailable(Unavailable::Connect(Some(
            "the idle connections did not answer their checks within the acquire bound".to_string(),
        )))),
    }
}

/// What the pool refused with, as a [`RepoError`] (the one place the pool's errors are classified; `last_failure` is the
/// gate's latest failure text, told to the callers that were refused without an attempt of their own). The driver's text of
/// a failed attempt (`GateError::Connect`, `TimedOut`) holds no connection string and no bound value.
fn pool_error<E: fmt::Display>(
    error: managed::PoolError<GateError<E>>,
    last_failure: Option<String>,
) -> RepoError {
    match error {
        managed::PoolError::Timeout(managed::TimeoutType::Wait) | managed::PoolError::Closed => {
            RepoError::Unavailable(Unavailable::Exhausted)
        }
        managed::PoolError::Timeout(_) => {
            RepoError::Unavailable(Unavailable::Connect(last_failure))
        }
        // the failure the window stands for is the cause of every caller that was refused because of it
        managed::PoolError::Backend(GateError::HeldOff | GateError::Shared) => {
            RepoError::Unavailable(Unavailable::HeldOff(last_failure))
        }
        // another caller's attempt outlasted this caller's deadline: there is no failure to point at yet
        managed::PoolError::Backend(GateError::WaitedOut) => {
            RepoError::Unavailable(Unavailable::HeldOff(None))
        }
        // the leader's own failure: the gate recorded its text before it counted the failure, so the leader and every
        // caller that shares the failure name the same cause (the error's own text is the fallback)
        managed::PoolError::Backend(failed @ (GateError::Connect(_) | GateError::TimedOut(_))) => {
            RepoError::Unavailable(Unavailable::Connect(Some(
                last_failure.unwrap_or_else(|| failed.to_string()),
            )))
        }
        managed::PoolError::NoRuntimeSpecified | managed::PoolError::PostCreateHook(_) => {
            RepoError::Internal("pool configuration".into())
        }
    }
}

/// A connection handed out by [`PgPool`]: derefs to the `AsyncPgConnection`. Dropping it gives it back to the pool,
/// unless it must not be used again, in which case it is REMOVED (the pool is smaller by one and the next caller
/// opens a replacement through the gate):
///
/// * [`condemn`](Self::condemn) was called (a statement on it stalled: the caller gave up, the answer may never come,
///   and every later statement would queue behind it: VEZHA-218);
/// * it is dropped at or after the deadline set by [`set_deadline`](Self::set_deadline), the deadline of an enclosing
///   bound whose expiry dropped the statement in flight (the in-tree `TICK_CONNECTION` rule).
///
/// The `Verified` recycle catches a stalled connection too (the check times out and the connection is replaced), but a
/// condemned one is gone at once and holds no place of the pool in the meantime.
pub struct PooledConn {
    object: Option<Object<Manager>>,
    condemned: bool,
    deadline: Option<TokioInstant>,
}

impl PooledConn {
    /// Do not put this connection back: close it when it is released.
    pub fn condemn(&mut self) {
        self.condemned = true;
    }

    /// Takes back a [`condemn`](Self::condemn): the connection may go back to the pool (a call that handed it out condemned until it
    /// had ended cleanly, see `call.rs`). A deadline set by [`set_deadline`](Self::set_deadline) still closes it when it is past.
    pub fn absolve(&mut self) {
        self.condemned = false;
    }

    /// The deadline of the enclosing bound: a connection dropped at or after it is closed, not recycled.
    pub fn set_deadline(&mut self, deadline: TokioInstant) {
        self.deadline = Some(deadline);
    }

    /// Will this connection be closed instead of returned when it is dropped now?
    pub fn is_condemned(&self) -> bool {
        self.condemned || self.deadline.is_some_and(|d| TokioInstant::now() >= d)
    }
}

impl Deref for PooledConn {
    type Target = Conn;

    fn deref(&self) -> &Conn {
        self.object.as_deref().expect("a live connection")
    }
}

impl DerefMut for PooledConn {
    fn deref_mut(&mut self) -> &mut Conn {
        self.object.as_deref_mut().expect("a live connection")
    }
}

impl Drop for PooledConn {
    fn drop(&mut self) {
        // a connection that is not condemned is dropped with the field: back into the pool
        if self.is_condemned()
            && let Some(object) = self.object.take()
        {
            // `take` removes the connection from the pool's books; dropping it closes the socket
            drop(Object::take(object));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// A pool manager with no database: counts what it is asked, fails when told.
    struct FakeManager {
        created: AtomicUsize,
        fail: AtomicBool,
        delay: Duration,
        /// The liveness check of an idle connection never answers (a network black hole: the socket looks open).
        hang_recycle: AtomicBool,
        /// How many times this manager was asked to recycle a connection (VEZHA-29 S-RAW-2c: which of the two recyclers a checkout used).
        recycles: AtomicUsize,
    }

    #[derive(Debug)]
    struct Refused;
    impl fmt::Display for Refused {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("connection refused")
        }
    }

    impl managed::Manager for FakeManager {
        type Type = usize;
        type Error = Refused;
        async fn create(&self) -> Result<usize, Refused> {
            tokio::time::sleep(self.delay).await;
            if self.fail.load(Ordering::SeqCst) {
                return Err(Refused);
            }
            Ok(self.created.fetch_add(1, Ordering::SeqCst))
        }
        async fn recycle(&self, _obj: &mut usize, _m: &Metrics) -> RecycleResult<Refused> {
            self.recycles.fetch_add(1, Ordering::SeqCst);
            if self.hang_recycle.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            Ok(())
        }
    }

    fn fake_pool(
        max: usize,
        fail: bool,
        max_lifetime: Duration,
        window: Duration,
    ) -> (managed::Pool<GatedManager<FakeManager>>, Arc<ConnectGate>) {
        let limits = GateLimits {
            connect: Duration::from_secs(5),
            standard: Duration::from_secs(2),
            unauthenticated: Duration::from_secs(1),
        };
        let gate = Arc::new(ConnectGate::new(limits, window));
        let manager = FakeManager {
            created: AtomicUsize::new(0),
            fail: AtomicBool::new(fail),
            delay: Duration::from_millis(50),
            hang_recycle: AtomicBool::new(false),
            recycles: AtomicUsize::new(0),
        };
        let pool = managed::Pool::builder(GatedManager::new(manager, gate.clone(), max_lifetime))
            .max_size(max)
            .runtime(Runtime::Tokio1)
            .timeouts(Timeouts {
                wait: Some(Duration::from_secs(2)),
                create: Some(Duration::from_secs(5)),
                recycle: Some(Duration::from_secs(1)),
            })
            .build()
            .unwrap();
        (pool, gate)
    }

    #[tokio::test]
    async fn twenty_callers_on_a_pool_against_a_refusing_manager_make_one_attempt() {
        let (pool, gate) = fake_pool(8, true, Duration::from_secs(60), Duration::from_secs(30));
        let mut jobs = Vec::new();
        for _ in 0..20 {
            let pool = pool.clone();
            jobs.push(tokio::spawn(async move { pool.get().await.is_err() }));
        }
        let mut failed = 0;
        for job in jobs {
            failed += usize::from(job.await.unwrap());
        }
        assert_eq!(failed, 20);
        assert_eq!(
            gate.attempts(),
            1,
            "one connect attempt for twenty callers (deadpool alone makes twenty)"
        );
        assert!(gate.cooling_down());
    }

    #[tokio::test]
    async fn the_pool_serves_again_once_the_window_is_over() {
        let (pool, gate) = fake_pool(2, true, Duration::from_secs(60), Duration::from_millis(150));
        assert!(pool.get().await.is_err());
        assert!(
            pool.get().await.is_err(),
            "inside the window: refused, no attempt"
        );
        assert_eq!(gate.attempts(), 1);
        tokio::time::sleep(Duration::from_millis(200)).await;
        // the manager inside the pool still fails: a second attempt IS made after the window
        assert!(pool.get().await.is_err());
        assert_eq!(gate.attempts(), 2);
    }

    #[tokio::test]
    async fn a_connection_past_its_maximum_lifetime_is_replaced() {
        let (pool, gate) = fake_pool(2, false, Duration::from_millis(100), Duration::from_secs(1));
        let first = { *pool.get().await.unwrap() };
        let again = { *pool.get().await.unwrap() };
        assert_eq!(first, again, "younger than the limit: the same connection");
        tokio::time::sleep(Duration::from_millis(150)).await;
        let replaced = { *pool.get().await.unwrap() };
        assert_ne!(first, replaced, "older than the limit: a new one");
        assert_eq!(gate.attempts(), 2);
    }

    #[tokio::test]
    async fn a_removed_connection_frees_its_place_and_the_next_caller_connects_again() {
        let (pool, gate) = fake_pool(1, false, Duration::from_secs(60), Duration::from_secs(1));
        let held = pool.get().await.unwrap();
        assert_eq!(pool.status().size, 1);
        let _ = Object::take(held);
        assert_eq!(pool.status().size, 0, "a taken connection leaves the pool");
        let _next = pool.get().await.unwrap();
        assert_eq!(gate.attempts(), 2);
    }

    /// VEZHA-35 PG2c-7 (F-5 of the PG2c-6 QA), on the PAUSED clock (no wall-clock threshold): eight idle connections whose liveness checks
    /// never answer (the state of a pool in the first 30 s of a black hole, while the kernel still believes the sockets are alive). The
    /// checks run one after the other, 1 s each (`recycle`); the caller's acquire bound is 2 s. The caller is refused at the bound
    /// (plus [`ACQUIRE_GRACE`]), not after eight seconds (the QA measured 4.01 s for 4 idle connections and 8.03 s for 8 against a bound
    /// of 3 s). Killed by the plant that removes the cut in `get_within` (`checkout` with no `timeout_at`: 8 s).
    #[tokio::test(start_paused = true)]
    async fn the_checks_of_idle_connections_that_do_not_answer_are_bounded_by_the_acquire_deadline()
    {
        let (pool, gate) = fake_pool(8, false, Duration::from_secs(60), Duration::from_secs(1));
        let mut warm = Vec::new();
        for _ in 0..8 {
            warm.push(pool.get().await.unwrap());
        }
        drop(warm);
        assert_eq!(pool.status().available, 8, "eight idle connections");
        pool.manager()
            .inner
            .hang_recycle
            .store(true, Ordering::SeqCst);

        let limits = gate.limits();
        assert_eq!(limits.standard, Duration::from_secs(2));
        // the margin is a small constant, documented and pinned: a tenth of a second (the QA saw one second per idle connection)
        assert_eq!(ACQUIRE_GRACE, Duration::from_millis(100));
        let started = TokioInstant::now();
        let refused = get_within(
            &pool,
            &gate,
            &limits,
            Duration::from_secs(1),
            CallerClass::Standard,
        )
        .await;
        let waited = started.elapsed();
        assert!(
            matches!(
                &refused,
                Err(RepoError::Unavailable(Unavailable::Connect(Some(_))))
            ),
            "{:?}",
            refused.as_ref().err()
        );
        assert!(
            waited >= limits.standard && waited <= limits.standard + ACQUIRE_GRACE,
            "refused after {waited:?}, the bound is {:?} (+ {ACQUIRE_GRACE:?})",
            limits.standard
        );
        // the connections that were checked were discarded (their places are free), the rest is for the next callers
        assert!(pool.status().size < 8, "{:?}", pool.status());

        // the class changes the bound the same way: an unauthenticated caller (1 s) is refused at ITS bound
        let started = TokioInstant::now();
        let refused = get_within(
            &pool,
            &gate,
            &limits,
            Duration::from_secs(1),
            CallerClass::Unauthenticated,
        )
        .await;
        assert!(refused.is_err());
        assert!(
            started.elapsed() <= limits.unauthenticated + ACQUIRE_GRACE,
            "{:?}",
            started.elapsed()
        );
    }

    /// The bound does not touch a pool whose idle connections answer: the checkout is the same connection, at once, on the paused clock.
    #[tokio::test(start_paused = true)]
    async fn idle_connections_that_answer_their_checks_are_not_affected_by_the_bound() {
        let (pool, gate) = fake_pool(4, false, Duration::from_secs(60), Duration::from_secs(1));
        let first = { *pool.get().await.unwrap() };
        let limits = gate.limits();
        let started = TokioInstant::now();
        let again = get_within(
            &pool,
            &gate,
            &limits,
            Duration::from_secs(1),
            CallerClass::Standard,
        )
        .await
        .expect("an idle connection that answers");
        assert_eq!(*again, first, "LIFO reuse is unchanged");
        assert_eq!(started.elapsed(), Duration::ZERO, "no time passed");
    }

    /// A pool whose RECYCLE is split in two (VEZHA-29 S-RAW-2c): the verifying manager (`inner`, which counts its calls and can be made to
    /// hang) and the local-check manager (`fast`) used for a connection handed out less than `within` ago.
    fn split_pool(within: Duration) -> managed::Pool<GatedManager<FakeManager>> {
        let limits = GateLimits {
            connect: Duration::from_secs(5),
            standard: Duration::from_secs(2),
            unauthenticated: Duration::from_secs(1),
        };
        let gate = Arc::new(ConnectGate::new(limits, Duration::from_secs(1)));
        let make = || FakeManager {
            created: AtomicUsize::new(0),
            fail: AtomicBool::new(false),
            delay: Duration::ZERO,
            hang_recycle: AtomicBool::new(false),
            recycles: AtomicUsize::new(0),
        };
        let manager = GatedManager::new(make(), gate, Duration::from_secs(3600))
            .with_fast_recycle(make(), within);
        managed::Pool::builder(manager)
            .max_size(2)
            .runtime(Runtime::Tokio1)
            .timeouts(Timeouts {
                wait: Some(Duration::from_secs(2)),
                create: Some(Duration::from_secs(5)),
                recycle: Some(Duration::from_secs(1)),
            })
            .build()
            .unwrap()
    }

    /// A connection handed out again inside the window is recycled by the local check ALONE: the verifying recycler (the round trip) is not
    /// asked. Killed by the plant that sends every checkout to the verifying one.
    #[tokio::test]
    async fn a_connection_handed_out_again_inside_the_window_is_not_verified() {
        let pool = split_pool(Duration::from_secs(3600));
        drop(pool.get().await.unwrap()); // created: no recycle
        for _ in 0..5 {
            drop(pool.get().await.unwrap());
        }
        let manager = pool.manager();
        assert_eq!(manager.inner.recycles.load(Ordering::SeqCst), 0);
        let (fast, _) = manager.fast_recycle.as_ref().expect("a fast recycler");
        assert_eq!(fast.recycles.load(Ordering::SeqCst), 5);
    }

    /// One that has not been handed out for longer than the window is verified (the round trip), and the local check does not stand in for it.
    /// The window is a millisecond and the wait twenty: the order is certain, no threshold is measured.
    #[tokio::test]
    async fn a_connection_quiet_for_longer_than_the_window_is_verified() {
        let pool = split_pool(Duration::from_millis(1));
        drop(pool.get().await.unwrap());
        std::thread::sleep(Duration::from_millis(20));
        drop(pool.get().await.unwrap());
        let manager = pool.manager();
        assert_eq!(manager.inner.recycles.load(Ordering::SeqCst), 1);
        let (fast, _) = manager.fast_recycle.as_ref().expect("a fast recycler");
        assert_eq!(fast.recycles.load(Ordering::SeqCst), 0);
    }

    /// A session tick is never handed a connection unverified, whatever the window: the re-check that ends a revoked session must not meet a
    /// connection that stalled behind a black hole a moment ago (PG2c-3). Killed by the plant that drops the class from the choice (three
    /// database tests of the session ticks go red with it).
    #[tokio::test]
    async fn a_session_tick_always_verifies_and_others_inside_the_window_do_not() {
        let pool = split_pool(Duration::from_secs(3600));
        drop(pool.get().await.unwrap()); // created
        let tick = Call {
            class: CallerClass::SessionTick,
            deadline: TokioInstant::now() + Duration::from_secs(30),
        };
        for _ in 0..3 {
            CALL.scope(tick, async { drop(pool.get().await.unwrap()) })
                .await;
        }
        let manager = pool.manager();
        assert_eq!(manager.inner.recycles.load(Ordering::SeqCst), 3);
        let (fast, _) = manager.fast_recycle.as_ref().expect("a fast recycler");
        assert_eq!(fast.recycles.load(Ordering::SeqCst), 0);
        // the same connection for a standard caller, at once: the local check alone
        drop(pool.get().await.unwrap());
        assert_eq!(manager.inner.recycles.load(Ordering::SeqCst), 3);
        assert_eq!(fast.recycles.load(Ordering::SeqCst), 1);
    }

    /// A zero window is the pool as it always was: every checkout is verified.
    #[tokio::test]
    async fn a_zero_window_verifies_every_checkout() {
        let pool = split_pool(Duration::ZERO);
        for _ in 0..4 {
            drop(pool.get().await.unwrap());
        }
        let manager = pool.manager();
        assert!(manager.fast_recycle.is_none());
        assert_eq!(manager.inner.recycles.load(Ordering::SeqCst), 3);
    }

    /// QA of S-RAW-2c (plant Q8 survived every test of the slice): the window counts from the LAST HAND-OUT, not from the creation. A
    /// connection created long ago and handed out a moment ago is recycled by the local check alone; one that was handed out long ago is
    /// verified however young it is. With the creation age the saving ended five seconds after a connection was made (every older connection
    /// was verified at every checkout) and no test noticed, because the test pools are new. Synthetic `Metrics`: no clock is waited for.
    #[tokio::test]
    async fn the_window_counts_from_the_last_hand_out_and_not_from_the_creation() {
        use std::time::Instant;
        let pool = split_pool(Duration::from_secs(60));
        let manager = pool.manager();
        let now = Instant::now();
        let ago = |secs: u64| now.checked_sub(Duration::from_secs(secs)).expect("a clock");
        let mut obj = 0usize;
        // created half an hour ago, handed out a moment ago: local check only
        let hot = Metrics {
            created: ago(1800),
            recycled: Some(ago(0)),
            recycle_count: 9,
        };
        managed::Manager::recycle(manager, &mut obj, &hot)
            .await
            .unwrap();
        assert_eq!(manager.inner.recycles.load(Ordering::SeqCst), 0);
        let (fast, _) = manager.fast_recycle.as_ref().expect("a fast recycler");
        assert_eq!(fast.recycles.load(Ordering::SeqCst), 1);
        // created five minutes ago, handed out two minutes ago: verified, although both are younger than the pool's maximum lifetime
        let cold = Metrics {
            created: ago(300),
            recycled: Some(ago(120)),
            recycle_count: 1,
        };
        managed::Manager::recycle(manager, &mut obj, &cold)
            .await
            .unwrap();
        assert_eq!(manager.inner.recycles.load(Ordering::SeqCst), 1);
        assert_eq!(fast.recycles.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn pool_errors_map_to_unavailable_with_a_reason() {
        use managed::{PoolError as P, TimeoutType};
        let cause = || Some("Connection refused (os error 111)".to_string());
        let map = |e: managed::PoolError<GateError<String>>| pool_error(e, cause());
        assert_eq!(
            map(P::Timeout(TimeoutType::Wait)),
            RepoError::Unavailable(Unavailable::Exhausted)
        );
        assert_eq!(
            map(P::Closed),
            RepoError::Unavailable(Unavailable::Exhausted)
        );
        // a bound that ran out inside deadpool: the gate's own cause is not known here, the latest failure is
        assert_eq!(
            map(P::Timeout(TimeoutType::Create)),
            RepoError::Unavailable(Unavailable::Connect(cause()))
        );
        // the callers that were refused without an attempt of their own are told WHY (QA F5: the cause of the failure
        // the window stands for), not only that they were held off
        assert_eq!(
            map(P::Backend(GateError::HeldOff)),
            RepoError::Unavailable(Unavailable::HeldOff(cause()))
        );
        assert_eq!(
            map(P::Backend(GateError::Shared)),
            RepoError::Unavailable(Unavailable::HeldOff(cause()))
        );
        // a caller that waited out its deadline behind another caller's attempt has no failure to point at yet
        assert_eq!(
            map(P::Backend(GateError::WaitedOut)),
            RepoError::Unavailable(Unavailable::HeldOff(None))
        );
        // the leader's own failure names the same cause as the callers that share it (the gate's record) ...
        assert_eq!(
            map(P::Backend(GateError::Connect("refused".to_string()))),
            RepoError::Unavailable(Unavailable::Connect(cause()))
        );
        assert_eq!(
            map(P::Backend(GateError::<String>::TimedOut(
                Duration::from_secs(2)
            ))),
            RepoError::Unavailable(Unavailable::Connect(cause()))
        );
        // ... and has its own text when no record exists
        let alone = |e: managed::PoolError<GateError<String>>| pool_error(e, None);
        assert_eq!(
            alone(P::Backend(GateError::Connect(
                "password authentication failed for user \"app\"".to_string()
            ))),
            RepoError::Unavailable(Unavailable::Connect(Some(
                "failed to connect to the database: password authentication failed for user \"app\"".to_string()
            )))
        );
        assert_eq!(
            alone(P::Backend(GateError::<String>::TimedOut(
                Duration::from_secs(2)
            ))),
            RepoError::Unavailable(Unavailable::Connect(Some(
                "timed out after 2s connecting to the database".to_string()
            )))
        );
        assert_eq!(
            alone(P::Backend(GateError::HeldOff)),
            RepoError::Unavailable(Unavailable::HeldOff(None))
        );
        assert!(matches!(map(P::NoRuntimeSpecified), RepoError::Internal(_)));
    }
}
