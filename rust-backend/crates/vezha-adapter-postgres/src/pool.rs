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
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use tokio::time::Instant as TokioInstant;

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
}

impl<M> GatedManager<M> {
    pub fn new(inner: M, gate: std::sync::Arc<ConnectGate>, max_lifetime: Duration) -> Self {
        Self {
            inner,
            gate,
            max_lifetime,
        }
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
        self.inner.recycle(obj, metrics).await.map_err(|e| match e {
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
            .dial_string()
            .map_err(|e| RepoError::Internal(e.to_string()))?;
        let mut manager_config = ManagerConfig::<Conn>::default();
        manager_config.recycling_method = RecyclingMethod::Verified;
        let inner = InnerManager::new_with_config(url, manager_config);
        let limits = GateLimits {
            connect: config.connect_timeout,
            standard: config.acquire_timeout,
            unauthenticated: config.unauthenticated_timeout,
        };
        let gate = std::sync::Arc::new(ConnectGate::new(limits, config.reconnect_backoff));
        let manager = GatedManager::new(inner, gate.clone(), config.max_lifetime);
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
        })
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
        let limit = self.limits.limit_for(class);
        let deadline = TokioInstant::now() + limit;
        let timeouts = Timeouts {
            wait: Some(limit),
            create: Some(self.limits.connect),
            recycle: Some(self.recycle),
        };
        let object = CALL
            .scope(Call { class, deadline }, self.pool.timeout_get(&timeouts))
            .await
            .map_err(|e| pool_error(e, self.gate.last_failure()))?;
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
            .get_result::<i32>(&mut *conn)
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
