//! The database pool of every backend mode (VEZHA-33 S1): a bounded, lazily grown pool of
//! exclusive-checkout `tokio_postgres::Client`s, built in-tree on tokio's semaphore (no new
//! dependency: a library pool would be thrown away with the ORM decision of VEZHA-30).
//!
//! The contract the rest of the backend was built around is unchanged: `PgPool` /
//! `PgConn` / `PoolHealth` / `ReconnectBackoff` / `CallerClass` / `TICK_CONNECTION`, the
//! single-flight reconnect with its shared failure answer and hold-off (VEZHA-214, VEZHA-251),
//! the condemnation of a stalled connection (VEZHA-218). What is new inside:
//!
//! * a caller gets a connection of its own (exclusive checkout): [`PgConn`] owns the client and
//!   the pool's permit, so `&mut Client` exists and a transaction ([`PgConn::begin`]) is possible;
//! * the pool holds at most `max_size` connections (`DB_POOL_MAX_SIZE`, per mode); a caller waits
//!   for a free one, never longer than `DB_POOL_ACQUIRE_TIMEOUT`, which it shares with the connect
//!   it may have to make (one deadline, not two);
//! * idle connections are reused last-in-first-out and the pool grows only on demand, so a
//!   sequential caller (every test) keeps using ONE connection;
//! * a connection dropped after the deadline of an enclosing bound (`TICK_CONNECTION`), one with a
//!   transaction left open, a closed or condemned one, and one past its maximum lifetime are CLOSED
//!   on release, never put back (VEZHA-218: the statement that did not answer may still sit in front
//!   of every later one).
//!
//! The transaction API (`PgConn::begin`, `Tx`, `TxOptions`) and the pool's own readings (`stats`) are
//! used by the transactions of the next slices (D1-D3, T-ALERT, T-START) and by the tests of this
//! one; until then a production build does not call them.
#![cfg_attr(not(test), allow(dead_code))]

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration as StdDuration, Instant};

use anyhow::{Context, Result};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError};
use tokio::time::Instant as TokioInstant;
use tokio_postgres::NoTls;
use tracing::{error, info, warn};

use crate::log_gate::LogGate;
use crate::{ApiError, error_chain, normalize_pg_connection_string};

/// How long a caller of [`PgPool::get`] may wait for a connection: for a free one when the pool is
/// at its maximum size, for the connect it makes when it has to open one, together (VEZHA-33). Strictly
/// below `SESSION_TICK_TIMEOUT` (10 s) and `ENROLMENT_DB_CALL_TIMEOUT` (15 s): the pool's 503 arrives
/// before the caller's own bound runs out, so a tick is "unanswered" through its bound only when a
/// statement stalls, not when the pool is merely busy. A caller that has not authenticated keeps the
/// shorter `UNAUTHENTICATED_CONNECT_TIMEOUT` (2 s). The owner may change it here (one place).
#[cfg(not(test))]
pub(crate) const DB_POOL_ACQUIRE_TIMEOUT: StdDuration = StdDuration::from_secs(5);
/// Long enough never to fire by itself in a test process under the CPU load of the database tier (the reason
/// `POSTGRES_CONNECT_TIMEOUT` has the same value there); the bound is tested with its own value
/// (`PgPool::with_reconnect_settings`) and the production value is pinned by a source check.
#[cfg(test)]
pub(crate) const DB_POOL_ACQUIRE_TIMEOUT: StdDuration = StdDuration::from_secs(60);

/// How long a connection lives: one that is older is closed when it is released (never in the
/// middle of use), so a pool does not hold the sockets of a deployment that has moved on (a failed-over
/// node, a changed address of the service) for ever.
pub(crate) const DB_POOL_MAX_LIFETIME: StdDuration = StdDuration::from_secs(30 * 60);

/// A connection that has been IDLE for longer than this is verified when it is handed out (VEZHA-35 PG2c-4, the F-1 of the PG2c-3 QA):
/// a network that drops packets (a black hole) leaves the pool connections whose socket looks open and whose statements are never
/// answered, and this pool has no bound on a statement, so the first caller to take one waited for ever. A connection used a moment ago
/// is not asked anything (the hot path of a busy pool costs nothing: it is the most recently used idle connection that is handed out,
/// LIFO), one that sat idle longer than this answers an empty query first. The owner may change it here (one place); a source check pins it.
pub(crate) const VERIFY_IDLE_AFTER: StdDuration = StdDuration::from_secs(5);

/// How long the verification of an idle connection may take (or what is left of the caller's deadline, whichever is shorter): a
/// connection that does not answer an empty query in this time is closed, never handed out, and the caller goes on to the next one (or opens
/// a new connection within its own deadline). One second is generous for an empty query on an open socket; it is the bound of the
/// access adapter's recycle (`DEFAULT_RECYCLE_TIMEOUT`).
pub(crate) const VERIFY_TIMEOUT: StdDuration = StdDuration::from_secs(1);

/// The environment variable that overrides the size of every pool of the process.
pub(crate) const DB_POOL_MAX_SIZE_ENV: &str = "DB_POOL_MAX_SIZE";

/// The size of the pool of a test process (and of `PgPool::new` there): small enough to show an
/// exhaustion, large enough for the tests that run a few statements at once.
#[cfg(test)]
pub(crate) const TEST_POOL_MAX_SIZE: usize = 4;

/// VEZHA-29 S-RAW-11b (F-4 of the S-RAW-11 QA): the size of the in-tree pool of a test process for the LABS that measure a whole request.
/// Every test process has a pool of [`TEST_POOL_MAX_SIZE`] (4), and the test harness builds every adapter class from that size
/// (`class.min(in_tree)`), so a lab run through `TestApp` measures a business-api replica whose in-tree pool is four and whose account class
/// is `min(4, size)`: the in-tree pool of the process is ten (`default_max_size`), and a change of the account class's size above four was
/// invisible to the crowd lab of the S-RAW-11 QA (the "size six" arm measured four). `SRAW11B_LAB_BUSINESS_POOL=10` gives the lab the
/// production composition. Read ONLY by the labs, which set it; no test that does not set it can see it, and it is a test-build seam only.
#[cfg(test)]
fn lab_pool_size() -> Option<usize> {
    std::env::var("SRAW11B_LAB_BUSINESS_POOL")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|size| *size >= 1)
}

/// The size and lifetime of one pool.
#[derive(Debug, Clone)]
pub(crate) struct PoolConfig {
    /// At most this many connections are open at the same time.
    pub(crate) max_size: usize,
    /// A connection older than this is closed when it is released.
    pub(crate) max_lifetime: StdDuration,
}

impl PoolConfig {
    pub(crate) fn new(max_size: usize) -> Self {
        Self {
            max_size: max_size.max(1),
            max_lifetime: DB_POOL_MAX_LIFETIME,
        }
    }

    /// The default size of the IN-TREE pool of one mode (VEZHA-33): the architect's estimate from what the mode runs. It is one term of
    /// the connection budget of a container; the budget (this pool, the adapter classes of the business API, the MCP store of the
    /// standalone ingress and enrolment containers) and what it means for the server's `max_connections` are stated, and pinned
    /// against the constants, at `bootstrap::config::REPOSITORY_POOL_MAX_SIZE`. (This doc used to name a rule about the sum over all
    /// replicas that no code reads and no number kept.)
    pub(crate) fn default_max_size(mode: crate::ServiceMode) -> usize {
        use crate::ServiceMode::{
            AlertEvaluator, AuditExport, BusinessApi, DbMigrator, Enrollment, Ingress, LiveView,
            Notifications,
        };
        match mode {
            BusinessApi => 10,
            Ingress => 6,
            Enrollment => 4,
            Notifications => 3,
            AlertEvaluator | LiveView | AuditExport | DbMigrator => 2,
        }
    }

    /// The size from the environment value of `DB_POOL_MAX_SIZE` (`None` or an unusable value: the
    /// mode's default). A pool of zero connections would never hand one out.
    pub(crate) fn resolve_max_size(mode_default: usize, env_value: Option<&str>) -> usize {
        match env_value.map(str::trim).filter(|value| !value.is_empty()) {
            None => mode_default,
            Some(value) => match value.parse::<usize>() {
                Ok(size) if size >= 1 => size,
                _ => {
                    warn!(
                        value,
                        default = mode_default,
                        "{DB_POOL_MAX_SIZE_ENV} is not a number of at least 1; using the default"
                    );
                    mode_default
                }
            },
        }
    }

    /// The configuration of a pool built by `PgPool::new`: in production the mode's default (or
    /// `DB_POOL_MAX_SIZE`); the metrics pool of a mode is the smaller of the mode's default and 4 (it
    /// serves the metrics reads of the dashboards, not the request path). In a test process always
    /// `TEST_POOL_MAX_SIZE`: the environment of a developer's shell must not change a test.
    #[cfg(not(test))]
    pub(crate) fn process_default(label: &str) -> Self {
        let mode = crate::ServiceMode::from_env().unwrap_or(crate::ServiceMode::BusinessApi);
        let mut size = Self::default_max_size(mode);
        if label.contains("metrics") {
            size = size.min(4);
        }
        Self::new(Self::resolve_max_size(
            size,
            std::env::var(DB_POOL_MAX_SIZE_ENV).ok().as_deref(),
        ))
    }

    #[cfg(test)]
    pub(crate) fn process_default(_label: &str) -> Self {
        Self::new(lab_pool_size().unwrap_or(TEST_POOL_MAX_SIZE))
    }
}

/// What the pool says about itself (for a log line, a gauge and the tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PoolStats {
    pub(crate) max_size: usize,
    /// Connections waiting in the pool for a caller.
    pub(crate) idle: usize,
    /// Connections a caller holds now.
    pub(crate) in_use: usize,
    /// Callers waiting for a free connection.
    pub(crate) waiters: usize,
}

/// What `PgPool::pop_idle` found.
enum Idle {
    /// No idle connection that may be used.
    None,
    /// One that is recorded as checked out already.
    Fresh(Slot),
    /// One that has been idle for longer than the verification threshold and is NOT recorded as checked out: the caller verifies it.
    Stale(Slot),
}

/// One open connection and what the pool knows about it.
struct Slot {
    /// Never reused: the generation the pool had when the connection was made (`PgPool::generation`).
    id: u64,
    client: tokio_postgres::Client,
    opened_at: Instant,
    /// When the connection was last put into the idle list (made, or given back by its caller): a connection that has been idle for
    /// longer than `VERIFY_IDLE_AFTER` is verified when it is handed out (VEZHA-35 PG2c-4).
    idle_since: Instant,
}

#[derive(Default)]
struct PoolState {
    /// Waiting for a caller; the last one in is the first one out (LIFO), so that a sequential caller
    /// keeps using one connection and the others age out unused.
    idle: Vec<Slot>,
    /// The ids of the connections callers hold now.
    checked_out: HashSet<u64>,
    /// Checked out and reported stalled: closed, not put back, when its holder lets go of it.
    condemned: HashSet<u64>,
    /// The ids of the connections that were reported stalled (the most recent ones): a report is
    /// a FIRST report only when its id is not in here, whether the connection is still open or not
    /// (a tick reports after its future, and the connection with it, is gone).
    reported: HashSet<u64>,
    reported_order: std::collections::VecDeque<u64>,
}

/// How many reported ids the pool remembers (ids are never reused; the oldest are forgotten first).
const REMEMBERED_REPORTS: usize = 4096;

impl PoolState {
    /// Remembers that `id` was reported stalled; `true` when it was not remembered yet.
    fn record_report(&mut self, id: u64) -> bool {
        if !self.reported.insert(id) {
            return false;
        }
        self.reported_order.push_back(id);
        if self.reported_order.len() > REMEMBERED_REPORTS
            && let Some(oldest) = self.reported_order.pop_front()
        {
            self.reported.remove(&oldest);
        }
        true
    }
}

/// What every clone of a [`PgPool`] shares.
pub(crate) struct PoolShared {
    max_size: usize,
    max_lifetime: StdDuration,
    /// One permit per connection a caller may hold at the same time: `max_size` of them.
    permits: Arc<Semaphore>,
    state: std::sync::Mutex<PoolState>,
    waiters: AtomicUsize,
    /// A connection with a smaller id is never reused (set by a forced reconnect: everything that was
    /// open before it is suspect).
    min_live_id: AtomicU64,
    /// How many connections the pool has HANDED OUT to callers since it was built (VEZHA-35 PG2c-9: the in-tree pool's share of the
    /// "what does a request cost the database" test of the channel list, which counts the statements of the repositories' pools exactly
    /// (`vezha_adapter_postgres::PoolActivity`) and can see this pool no closer than the checkout: a `tokio_postgres::Client` has no hook
    /// to count statements on). One relaxed increment per checkout.
    checkouts: AtomicU64,
    /// TEST-ONLY (PG2c-9 QA, F-5: closes the blind spot `s2b` of the channel list's cost test): how many times a caller reached the
    /// driver's client through a [`PgConn`] (every `conn.query(..)`, `execute`, `transaction`, ... auto-derefs the connection once). A
    /// statement per channel on ONE held connection is invisible to `checkouts` and is `N` of these.
    #[cfg(test)]
    client_calls: AtomicU64,
}

impl PoolShared {
    fn new(config: &PoolConfig) -> Arc<Self> {
        Arc::new(Self {
            max_size: config.max_size,
            max_lifetime: config.max_lifetime,
            permits: Arc::new(Semaphore::new(config.max_size)),
            state: std::sync::Mutex::new(PoolState::default()),
            waiters: AtomicUsize::new(0),
            min_live_id: AtomicU64::new(0),
            checkouts: AtomicU64::new(0),
            #[cfg(test)]
            client_calls: AtomicU64::new(0),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PoolState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// May this connection be handed out (again)?
    fn reusable(&self, slot: &Slot) -> bool {
        !slot.client.is_closed()
            && slot.id >= self.min_live_id.load(Ordering::SeqCst)
            && slot.opened_at.elapsed() < self.max_lifetime
    }
}

/// Counts a waiting caller for as long as it waits.
struct WaiterGuard<'a>(&'a AtomicUsize);

impl<'a> WaiterGuard<'a> {
    fn new(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self(counter)
    }
}

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Postgres connection pool: a bounded set of connections, reconnecting when one is lost or
/// found stalled (see [`PgPool::mark_stalled`]).
///
/// A caller gets a [`PgConn`], a connection of its own for as long as it holds it; there is no
/// lock held while a statement runs, and replacing a connection never waits for the statements in
/// flight on the old one (VEZHA-218: on a connection that has stopped answering they may never end,
/// and they must not hold the replacement back: the stalled connection is condemned, its place in the
/// pool is free at once, and its holder closes it when it lets go).
#[derive(Clone)]
pub(crate) struct PgPool {
    pub(crate) conn_str: String,
    pub(crate) shared: Arc<PoolShared>,
    /// The identity of the newest connection and whether one is known to be stalled (VEZHA-218), the
    /// single-flight reconnect and its hold-off.
    pub(crate) health: Arc<PoolHealth>,
    /// The incident reads of the alert evaluator on a pool of the adapter's own (VEZHA-208 E-INC-8), built by the first
    /// call of [`PgPool::incident_reads`] from `conn_str`; shared by the clones of this pool.
    reads: Arc<std::sync::OnceLock<Option<Arc<dyn vezha_application::IncidentReads>>>>,
    /// The agent runtime on a pool of the adapter's own (VEZHA-29 S-RAW-7), built by the first call of [`PgPool::agent_runtime`] from
    /// `conn_str`: the alert evaluator's licence read of every telemetry message, the one statement of the agent side that a process
    /// without the gRPC runtime makes. Shared by the clones of this pool.
    agent: Arc<std::sync::OnceLock<Option<Arc<dyn vezha_application::AgentRuntime>>>>,
}

/// The identity of the newest connection a [`PgPool`] has opened, as a number that changes with
/// every one it opens, the highest id a caller reported as stalled, and the state of the reconnect.
pub(crate) struct PoolHealth {
    /// The id of the newest connection: bumped each time the pool opens one (each connection has
    /// its own id, which is never reused). Starts at 1, the id of the first connection.
    pub(crate) generation: std::sync::atomic::AtomicU64,
    /// The highest id a caller reported as stalled; 0 = none. Which connections are condemned is the
    /// pool's own state (`PoolState::condemned`); this keeps the report of a connection that is gone
    /// already a no-op (`PgPool::mark_stalled`) and is what a test reads to see that a refusal is not
    /// a stall.
    pub(crate) stalled: std::sync::atomic::AtomicU64,
    /// One connect at a time: callers that need a new connection queue here and the first one
    /// opens it (a caller that waited gets the pool's idle connection, or the failure of the attempt
    /// it waited for, instead of an attempt of its own).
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
    /// needs a short one (`PgPool::with_reconnect_settings`). A caller of the pool never waits
    /// longer than `acquire_limit`, which is never longer than this one (`limit_for`).
    pub(crate) connect_limit: StdDuration,
    /// How long a standard caller waits for everything it may have to wait for: a free place in
    /// the pool and the connect that may follow (one deadline): `DB_POOL_ACQUIRE_TIMEOUT`, never longer
    /// than `connect_limit`.
    pub(crate) acquire_limit: StdDuration,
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
    /// The same for the line of a caller that found the pool used up (every place taken for as long
    /// as its bound).
    pub(crate) exhausted_log: LogGate,
    /// How long a connection must have been idle to be verified when it is handed out, in milliseconds ([`VERIFY_IDLE_AFTER`]; a test sets
    /// its own through `PgPool::with_verification`).
    pub(crate) verify_idle_after_ms: AtomicU64,
    /// The bound of that verification, in milliseconds ([`VERIFY_TIMEOUT`]).
    pub(crate) verify_timeout_ms: AtomicU64,
    /// One `WARN` line of the pool per hold-off window about idle connections that did not answer their verification (an outage is one
    /// line, not one per connection and caller).
    pub(crate) verify_log: LogGate,
    /// The same for the line of a session tick that got no answer within its bound (`PgPool::admit_stalled_tick_log`): one line per
    /// [`STALLED_TICK_LOG_WINDOW`], not one per open session and tick (VEZHA-218; PG2c-4: the tick asks this pool nothing, so the
    /// stalled connection that used to decide "the first report" is gone and the window decides).
    pub(crate) stalled_tick_log: LogGate,
}

/// The window of the warning of a session tick that was not answered: one line per this long per pool, with the count of those held
/// back (the pool's clock decides, so a test moves it by hand).
pub(crate) const STALLED_TICK_LOG_WINDOW: StdDuration = StdDuration::from_secs(30);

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
        Self::with_limits_and_acquire(
            backoff,
            connect_limit,
            unauthenticated_limit,
            DB_POOL_ACQUIRE_TIMEOUT.min(connect_limit),
        )
    }

    pub(crate) fn with_limits_and_acquire(
        backoff: ReconnectBackoff,
        connect_limit: StdDuration,
        unauthenticated_limit: StdDuration,
        acquire_limit: StdDuration,
    ) -> Arc<PoolHealth> {
        Arc::new(PoolHealth {
            connect_limit,
            acquire_limit,
            unauthenticated_limit,
            unauthenticated_failures: std::sync::atomic::AtomicU64::new(0),
            unauthenticated_backoff: backoff.sibling(),
            generation: std::sync::atomic::AtomicU64::new(1),
            stalled: std::sync::atomic::AtomicU64::new(0),
            reconnecting: tokio::sync::Mutex::new(()),
            connect_failures: std::sync::atomic::AtomicU64::new(0),
            reconnect_log: LogGate::new(),
            unavailable_log: LogGate::new(),
            exhausted_log: LogGate::new(),
            verify_idle_after_ms: AtomicU64::new(VERIFY_IDLE_AFTER.as_millis() as u64),
            verify_timeout_ms: AtomicU64::new(VERIFY_TIMEOUT.as_millis() as u64),
            verify_log: LogGate::new(),
            stalled_tick_log: LogGate::new(),
            backoff,
        })
    }

    /// The deadline of a caller of this class for everything it may have to wait for: a free
    /// place in the pool, the attempt of another caller, its own attempt (VEZHA-33: one deadline).
    pub(crate) fn limit_for(&self, class: CallerClass) -> StdDuration {
        match class {
            CallerClass::Standard => self.acquire_limit,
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

/// The connection a caller of [`PgPool::get`] uses: its own for as long as it holds it, `Deref`s to
/// the driver's client (`DerefMut` too: a transaction needs `&mut Client`, see [`PgConn::begin`]). It
/// holds one of the pool's permits. Dropping it hands the connection back to the pool, unless it must
/// not be used again, in which case the connection is CLOSED and the pool opens a new one when it
/// is needed:
///
/// * the driver says it is closed;
/// * it was reported stalled while this caller held it (`PgPool::mark_stalled`);
/// * a transaction on it was left open (dropped without `commit` or `rollback`);
/// * it was dropped at or after the deadline of an enclosing bound (`TICK_CONNECTION`, VEZHA-218):
///   the statement that ran out of time may still sit unanswered in front of every later one;
/// * it is older than the pool's maximum lifetime, or older than a forced reconnect.
pub(crate) struct PgConn {
    slot: Option<Slot>,
    shared: Arc<PoolShared>,
    /// Dropped (so given back to the pool) AFTER the connection is put back, which is why it is a field
    /// and not taken in `drop`.
    permit: Option<OwnedSemaphorePermit>,
    /// A transaction was left open, or a statement of the connection failed in a way that leaves its
    /// state unknown: the connection is closed on release.
    dirty: bool,
}

impl std::ops::Deref for PgConn {
    type Target = tokio_postgres::Client;

    fn deref(&self) -> &tokio_postgres::Client {
        #[cfg(test)]
        self.shared.client_calls.fetch_add(1, Ordering::Relaxed);
        &self.slot.as_ref().expect("a live connection").client
    }
}

impl std::ops::DerefMut for PgConn {
    fn deref_mut(&mut self) -> &mut tokio_postgres::Client {
        #[cfg(test)]
        self.shared.client_calls.fetch_add(1, Ordering::Relaxed);
        &mut self.slot.as_mut().expect("a live connection").client
    }
}

impl PgConn {
    /// The id of this connection (`PgPool::generation` when it was made).
    pub(crate) fn id(&self) -> u64 {
        self.slot.as_ref().expect("a live connection").id
    }

    /// Do not put this connection back: close it when it is released.
    pub(crate) fn discard(&mut self) {
        self.dirty = true;
    }

    /// TEST-ONLY: the connection was last idle `by` earlier than it was (what it carries from its life in the idle list): a connection
    /// that has been in use for long and is given back must be FRESH again, whatever it carried (`idle_since` is renewed on release).
    #[cfg(test)]
    pub(crate) fn pretend_it_was_idle_since_long_ago(&mut self, by: StdDuration) {
        if let Some(slot) = self.slot.as_mut() {
            slot.idle_since = slot.idle_since.checked_sub(by).unwrap_or(slot.idle_since);
        }
    }

    /// Starts a transaction with the server-side timeouts of [`TxOptions::default`].
    pub(crate) async fn begin(&mut self) -> Result<Tx<'_>, tokio_postgres::Error> {
        self.begin_with(TxOptions::default()).await
    }

    /// Starts a transaction (`BEGIN`, READ COMMITTED) and sets the timeouts for it with `SET LOCAL`:
    /// the SERVER enforces them, so they hold even when the client future is dropped (a request that
    /// went away, a bound that ran out). The transaction is rolled back when the [`Tx`] is dropped
    /// without `commit`, and the connection is then closed instead of reused.
    pub(crate) async fn begin_with(
        &mut self,
        options: TxOptions,
    ) -> Result<Tx<'_>, tokio_postgres::Error> {
        let PgConn { slot, dirty, .. } = self;
        let client = &mut slot.as_mut().expect("a live connection").client;
        let tx = match client.transaction().await {
            Ok(tx) => tx,
            Err(e) => {
                *dirty = true;
                return Err(e);
            }
        };
        if let Err(e) = tx.batch_execute(&options.set_local_sql()).await {
            *dirty = true;
            return Err(e);
        }
        Ok(Tx {
            tx: Some(tx),
            dirty,
        })
    }
}

impl Drop for PgConn {
    fn drop(&mut self) {
        let Some(mut slot) = self.slot.take() else {
            return;
        };
        // dropped by a step that ran out of its bound (the future is dropped inside the scope of the
        // bound, see `TickScope`): the connection is not put back, whatever it was doing
        let out_of_time = TICK_CONNECTION
            .try_with(|scope| scope.out_of_time())
            .unwrap_or(false);
        let mut state = self.shared.lock();
        state.checked_out.remove(&slot.id);
        if state.condemned.remove(&slot.id) {
            // its place was given back to the pool when it was condemned (`mark_stalled`)
            if let Some(permit) = self.permit.take() {
                permit.forget();
            }
            drop(state);
            drop(slot);
            return;
        }
        if !self.dirty && !out_of_time && self.shared.reusable(&slot) {
            slot.idle_since = Instant::now();
            state.idle.push(slot);
            return;
        }
        drop(state);
        drop(slot);
    }
}

/// The server-side limits of a transaction (`SET LOCAL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TxOptions {
    /// How long a statement waits for a lock.
    pub(crate) lock_timeout: StdDuration,
    /// How long a statement may run.
    pub(crate) statement_timeout: StdDuration,
    /// How long the transaction may sit between two statements before the server ends the
    /// connection (the guard against a client that began and went away).
    pub(crate) idle_in_transaction_timeout: StdDuration,
}

impl Default for TxOptions {
    fn default() -> Self {
        Self {
            lock_timeout: StdDuration::from_secs(5),
            statement_timeout: StdDuration::from_secs(15),
            idle_in_transaction_timeout: StdDuration::from_secs(30),
        }
    }
}

impl TxOptions {
    pub(crate) fn set_local_sql(&self) -> String {
        format!(
            "SET LOCAL lock_timeout = {}; SET LOCAL statement_timeout = {}; \
             SET LOCAL idle_in_transaction_session_timeout = {}",
            self.lock_timeout.as_millis(),
            self.statement_timeout.as_millis(),
            self.idle_in_transaction_timeout.as_millis(),
        )
    }
}

/// A transaction on a [`PgConn`]. `Deref`s to the driver's transaction, so `query`, `execute` and the
/// rest are there and `&*tx` is a `GenericClient` for the helpers that run inside one. Rolled back
/// when dropped without [`commit`](Tx::commit), and then the connection is closed, not reused. An
/// error of a statement aborts the transaction (Postgres), so a statement whose failure must not end
/// it (a best-effort one) runs in a savepoint: [`Tx::best_effort`].
pub(crate) struct Tx<'a> {
    tx: Option<tokio_postgres::Transaction<'a>>,
    dirty: &'a mut bool,
}

impl<'a> std::ops::Deref for Tx<'a> {
    type Target = tokio_postgres::Transaction<'a>;

    fn deref(&self) -> &Self::Target {
        self.tx.as_ref().expect("an open transaction")
    }
}

impl<'a> std::ops::DerefMut for Tx<'a> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.tx.as_mut().expect("an open transaction")
    }
}

impl Tx<'_> {
    /// Commits. A failed commit leaves the state of the connection unknown: it is closed on release.
    pub(crate) async fn commit(mut self) -> Result<(), tokio_postgres::Error> {
        let tx = self.tx.take().expect("an open transaction");
        let result = tx.commit().await;
        if result.is_err() {
            *self.dirty = true;
        }
        result
    }

    /// Rolls back at once (and waits for the answer); the connection stays usable.
    pub(crate) async fn rollback(mut self) -> Result<(), tokio_postgres::Error> {
        let tx = self.tx.take().expect("an open transaction");
        let result = tx.rollback().await;
        if result.is_err() {
            *self.dirty = true;
        }
        result
    }

    /// Runs one statement the transaction does not depend on (the best-effort cleanup of a
    /// legacy table, a swallowed upsert) inside a SAVEPOINT: when it fails, the savepoint is rolled
    /// back, the error is returned and the transaction goes on as if the statement had not run.
    pub(crate) async fn best_effort(
        &mut self,
        sql: &str,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> Result<u64, tokio_postgres::Error> {
        let savepoint = self.savepoint("vezha_best_effort").await?;
        match savepoint.execute(sql, params).await {
            Ok(rows) => {
                savepoint.commit().await?;
                Ok(rows)
            }
            Err(e) => {
                // the server may have aborted the connection with it: then the rollback fails too
                // and the first error is the one to report
                let _ = savepoint.rollback().await;
                Err(e)
            }
        }
    }
}

impl Drop for Tx<'_> {
    fn drop(&mut self) {
        if self.tx.is_some() {
            // not committed: the driver rolls it back (it queues a ROLLBACK ahead of whatever the
            // connection is asked next), and the connection is closed rather than reused, because the
            // statement the transaction was in the middle of may still be running on the server
            *self.dirty = true;
        }
    }
}

/// What an enclosing bound (the session tick, `within_db_bound_on`) knows about the connections its
/// step took (VEZHA-218): which one it asked last, and when it runs out of time. When the bound runs
/// out the step's future is dropped, and a connection dropped with it is closed (`PgConn::drop`:
/// `out_of_time`) and not put back, so the next caller does not queue behind the statement that did
/// not answer; the connection is then reported (`PgPool::mark_stalled`) by its id.
pub(crate) struct TickScope {
    asked: AtomicU64,
    deadline: TokioInstant,
    /// A session tick: a caller that waited for another caller's connect and saw it fail still makes
    /// an attempt of its own (see `PgPool::get_as`).
    own_attempt: bool,
}

impl TickScope {
    /// The scope of a step that has `limit` from now.
    pub(crate) fn within(limit: StdDuration) -> Arc<Self> {
        Arc::new(Self {
            asked: AtomicU64::new(0),
            deadline: TokioInstant::now() + limit,
            own_attempt: false,
        })
    }

    /// The scope of a session tick (the re-check of a revoked user's session): [`within`](Self::within),
    /// and the tick does not adopt the failure of a connect another caller made (VEZHA-33 S1: one
    /// caller's connect into a database that does not answer holds the single-flight lock for the
    /// caller's whole bound, and a tick that queued behind it must not be turned away when the
    /// database is back by the time the lock is free: it is the one question that ends a revoked
    /// session).
    pub(crate) fn session_tick(limit: StdDuration) -> Arc<Self> {
        Arc::new(Self {
            asked: AtomicU64::new(0),
            deadline: TokioInstant::now() + limit,
            own_attempt: true,
        })
    }

    /// The id of the connection the step asked last (0 = none yet).
    pub(crate) fn asked(&self) -> u64 {
        self.asked.load(Ordering::SeqCst)
    }

    fn record(&self, id: u64) {
        self.asked.store(id, Ordering::SeqCst);
    }

    fn out_of_time(&self) -> bool {
        TokioInstant::now() >= self.deadline
    }
}

tokio::task_local! {
    /// Set by the session tick and by `within_db_bound_on` (VEZHA-218): the connection `PgPool::get`
    /// handed out last inside the step (so that the one that did not answer is the one condemned, not
    /// whichever the pool holds by then) and the step's deadline (a connection dropped at or after it
    /// is closed, not recycled).
    pub(crate) static TICK_CONNECTION: Arc<TickScope>;
}

impl PgPool {
    /// A pool with the default size of this process (`PoolConfig::process_default`) and its first
    /// connection open.
    pub(crate) async fn new(conn_str: &str, label: &str) -> Result<Self> {
        Self::with_config(conn_str, label, PoolConfig::process_default(label)).await
    }

    /// [`new`](Self::new) with a size of its own.
    pub(crate) async fn with_config(
        conn_str: &str,
        label: &str,
        config: PoolConfig,
    ) -> Result<Self> {
        Self::with_config_warning_to(
            conn_str,
            label,
            config,
            &crate::pg_bounds_warning::PROCESS_GATE,
        )
        .await
    }

    /// [`with_config`](Self::with_config) with the gate of the start-up WARN given (the process's own in production, a test's own in the
    /// tests of the WARN). **The one place where an in-tree pool is started** (`new` calls `with_config`, which calls this one): a
    /// connection string that disables the bounds the pool's connections would carry (the server's dead-client detection in `options`, the
    /// kernel keys) is accepted, as it always was, and says so once per hour per pool kind and set of settings, BEFORE the first dial,
    /// with the pool's label in the line (VEZHA-35 PG2c-9, F-2 of the PG2c-8 QA: the line used to be written by `open_business_pool` for
    /// the business API's pool only; the metrics pool, the gRPC runtime's business pool and the pools of the alert-evaluator and the
    /// notification modes stayed silent). Names and causes only, never any part of the string.
    pub(crate) async fn with_config_warning_to(
        conn_str: &str,
        label: &str,
        config: PoolConfig,
        gate: &crate::pg_bounds_warning::BoundsGate,
    ) -> Result<Self> {
        crate::bootstrap::config::warn_in_tree_pool_disabled_bounds(
            conn_str,
            label,
            gate,
            Instant::now(),
        );
        let client = connect_postgres(conn_str, label).await?;
        let health = PoolHealth::new();
        let shared = PoolShared::new(&config);
        shared.lock().idle.push(Slot {
            id: health.generation.load(Ordering::SeqCst),
            client,
            opened_at: Instant::now(),
            idle_since: Instant::now(),
        });
        Ok(Self {
            conn_str: conn_str.to_string(),
            shared,
            health,
            reads: Arc::default(),
            agent: Arc::default(),
        })
    }

    /// The incident reads of the alert evaluator (the lookup of an incident the release before the keys stored without a key, the
    /// database's clock): the typed statements of the adapter (VEZHA-208 E-INC-8) on a lazily built pool of its own over this pool's
    /// connection string, at most `INCIDENT_READS_POOL_MAX_SIZE` connections. `None` (logged once) when the adapter cannot be configured
    /// from the string; the callers treat that as a failed read. The same handle for every clone of the pool.
    pub(crate) fn incident_reads(&self) -> Option<Arc<dyn vezha_application::IncidentReads>> {
        self.reads
            .get_or_init(|| {
                let config = crate::bootstrap::config::incident_reads_pool_config(
                    &self.conn_str,
                    self.shared.max_size,
                )
                .map_err(
                    |e| warn!(error = %e, "the incident reads have no pool: lookups will fail"),
                )
                .ok()?;
                let reads = vezha_adapter_postgres::PgIncidentReads::lazy(&config)
                    .map_err(
                        |e| warn!(error = %e, "the incident reads have no pool: lookups will fail"),
                    )
                    .ok()?;
                Some(Arc::new(reads) as Arc<_>)
            })
            .clone()
    }

    /// The agent runtime of the adapter (VEZHA-29 S-RAW-7) on a lazily built pool of its own over this pool's connection string, at most
    /// `AGENT_POOL_MAX_SIZE` connections: what a process that has no `GrpcRuntimeState` (the alert evaluator, which reads the licence of
    /// a server for every telemetry message it evaluates) reads the agent side's rows through. `None` (logged once) when the adapter cannot
    /// be configured from the string; the callers treat that as a failed read. The same handle for every clone of the pool.
    pub(crate) fn agent_runtime(&self) -> Option<Arc<dyn vezha_application::AgentRuntime>> {
        self.agent
            .get_or_init(|| {
                let config = crate::bootstrap::config::agent_pool_config(
                    &self.conn_str,
                    self.shared.max_size,
                )
                .map_err(
                    |e| warn!(error = %e, "the agent runtime has no pool: its reads will fail"),
                )
                .ok()?;
                let agent = vezha_adapter_postgres::PgAgentRepositories::lazy(&config)
                    .map_err(
                        |e| warn!(error = %e, "the agent runtime has no pool: its reads will fail"),
                    )
                    .ok()?;
                Some(Arc::new(agent.runtime) as Arc<_>)
            })
            .clone()
    }

    /// Pre-opens connections until the pool holds `wanted` (at most `max_size`), so that a process
    /// that has just started meets its first crowd with more than the one connection `with_config`
    /// opened (VEZHA-33 TL review of F2: a cold pool serves a burst through one single-flight
    /// connect at a time, and the callers queued for a permit run out of their acquire bound while
    /// it does). Best effort and never fatal: the start has already proved the database
    /// reachable, so a connection that cannot be opened ends the warm-up with a warning, and the
    /// pool goes on with what it has (the first callers open the rest, as before). The whole
    /// warm-up, not each connect, is bounded by `POSTGRES_CONNECT_TIMEOUT`. A place of the pool
    /// that a caller holds is never taken: the warm-up only adds connections for the idle list.
    /// Returns the number of connections the pool holds afterwards.
    pub(crate) async fn warm(&self, wanted: usize) -> usize {
        let wanted = wanted.min(self.shared.max_size);
        let deadline = TokioInstant::now() + POSTGRES_CONNECT_TIMEOUT;
        while self.open_connections() < wanted {
            // a place of the pool for the connect, as a caller has: the pool never holds more
            // connections than it has places
            let Ok(permit) = self.shared.permits.clone().try_acquire_owned() else {
                break;
            };
            // one connect at a time, like `get_as` (the same single-attempt lock)
            let Ok(_reconnecting) =
                tokio::time::timeout_at(deadline, self.health.reconnecting.lock()).await
            else {
                break;
            };
            let remaining = deadline.saturating_duration_since(TokioInstant::now());
            if remaining.is_zero() {
                break;
            }
            match connect_postgres_within(&self.conn_str, "warm-up", remaining).await {
                Ok(client) => {
                    let mut state = self.shared.lock();
                    if state.idle.len() + state.checked_out.len() >= self.shared.max_size {
                        break;
                    }
                    state.idle.push(Slot {
                        id: self.next_id(),
                        client,
                        opened_at: Instant::now(),
                        idle_since: Instant::now(),
                    });
                }
                Err(e) => {
                    warn!(
                        e = %format_args!("{e:#}"),
                        open = self.open_connections(),
                        wanted,
                        "database pool warm-up stopped: the pool starts with the connections it has"
                    );
                    break;
                }
            }
            drop(permit);
        }
        self.open_connections()
    }

    /// TEST-ONLY (VEZHA-33 F2): a pool with no database behind it and never any: it holds no
    /// connection and its connection string is empty, so every `get()` fails at once, without a
    /// socket, with the pool's 503 `0x00090001` (what a database that is down answers). It lets a
    /// test build the real router and state for everything the router decides before its first
    /// database access (anonymous and invalid-token refusals, the CSRF and rate-limit layers, path
    /// and body refusals) without a Postgres, and for the state a test needs only as a shell around
    /// a pool of its own. It is not a store: nothing can be read from it or written to it.
    #[cfg(test)]
    pub(crate) fn unconnected() -> Self {
        Self {
            conn_str: String::new(),
            shared: PoolShared::new(&PoolConfig::new(1)),
            health: PoolHealth::new(),
            reads: Arc::default(),
            agent: Arc::default(),
        }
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

    /// TEST-ONLY: the same pool (its connections, its health) that dials another address when it
    /// has to open a connection.
    #[cfg(test)]
    pub(crate) fn with_connection_string(&self, conn_str: String) -> Self {
        Self {
            conn_str,
            shared: self.shared.clone(),
            health: self.health.clone(),
            reads: Arc::default(),
            agent: Arc::default(),
        }
    }

    /// TEST-ONLY: the same pool with a bound of its own for the wait for a free connection and
    /// the connect that may follow it (`DB_POOL_ACQUIRE_TIMEOUT` is 300 s in a test process).
    #[cfg(test)]
    pub(crate) fn with_acquire_limit(mut self, acquire_limit: StdDuration) -> Self {
        let health = &self.health;
        self.health = PoolHealth::with_limits_and_acquire(
            health.backoff.sibling(),
            health.connect_limit,
            health.unauthenticated_limit,
            acquire_limit,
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

    /// Whether the session tick that got no answer within its bound should write its warning NOW (VEZHA-35 PG2c-4): `Some(held_back)`
    /// once per [`STALLED_TICK_LOG_WINDOW`] (by the pool's own clock), with the number of such ticks swallowed since the last line,
    /// `None` for the rest. An outage that outlasts a tick is one line per window, not one per open session and tick.
    pub(crate) fn admit_stalled_tick_log(&self) -> Option<u64> {
        self.health
            .stalled_tick_log
            .admit((self.health.backoff.clock)(), STALLED_TICK_LOG_WINDOW)
    }

    /// TEST-ONLY: the idle connections at the positions `which` of the idle list (0 is the oldest, the last is the one handed out next)
    /// were last used `by` earlier than they were: a test does not wait for 5 s of idleness, and a connection that is meant to be fresh
    /// stays fresh whatever the host's scheduler does between two calls.
    #[cfg(test)]
    pub(crate) fn backdate_idle(&self, by: StdDuration, which: std::ops::Range<usize>) {
        let mut state = self.shared.lock();
        let len = state.idle.len();
        for slot in state
            .idle
            .iter_mut()
            .skip(which.start)
            .take(which.end.min(len).saturating_sub(which.start))
        {
            slot.idle_since = slot.idle_since.checked_sub(by).unwrap_or(slot.idle_since);
        }
    }

    /// TEST-ONLY: the same pool with the verification of its idle connections set to `after` and `bound` (a test cannot wait for 5 s of
    /// idleness per case; 0 asks every connection that has been idle at all). The values are the pool's health, shared by its clones.
    #[cfg(test)]
    pub(crate) fn with_verification(self, after: StdDuration, bound: StdDuration) -> Self {
        self.health
            .verify_idle_after_ms
            .store(after.as_millis() as u64, Ordering::SeqCst);
        self.health
            .verify_timeout_ms
            .store(bound.as_millis() as u64, Ordering::SeqCst);
        self
    }

    /// The identity of the newest connection the pool has opened (it changes with every
    /// replacement; with a pool that holds one connection it is the identity of that one).
    pub(crate) fn generation(&self) -> u64 {
        self.health.generation.load(Ordering::SeqCst)
    }

    /// What the pool holds and who waits for it.
    pub(crate) fn stats(&self) -> PoolStats {
        let state = self.shared.lock();
        PoolStats {
            max_size: self.shared.max_size,
            idle: state.idle.len(),
            in_use: state.checked_out.len(),
            waiters: self.shared.waiters.load(Ordering::SeqCst),
        }
    }

    /// The connections the pool has handed out to callers since it was built (PG2c-9; see `PoolShared::checkouts`). It only grows.
    /// TEST-ONLY: the channel list's cost test reads it.
    #[cfg(test)]
    pub(crate) fn checkouts(&self) -> u64 {
        self.shared.checkouts.load(Ordering::Relaxed)
    }

    /// The times a caller has reached the driver's client through a connection of this pool (PG2c-9 QA, F-5; see
    /// `PoolShared::client_calls`): one per `conn.query(..)` / `execute` / `transaction`. It only grows. TEST-ONLY.
    #[cfg(test)]
    pub(crate) fn client_calls(&self) -> u64 {
        self.shared.client_calls.load(Ordering::Relaxed)
    }

    /// The connections that are open now (idle and held), whatever their state.
    pub(crate) fn open_connections(&self) -> usize {
        let state = self.shared.lock();
        state.idle.len() + state.checked_out.len()
    }

    /// TEST-ONLY: is every connection of the pool closed (the database went away and the driver
    /// noticed)? A connection a caller holds counts as open: its state is not the pool's to read.
    #[cfg(test)]
    pub(crate) fn all_connections_closed(&self) -> bool {
        let state = self.shared.lock();
        state.checked_out.is_empty() && state.idle.iter().all(|slot| slot.client.is_closed())
    }

    /// TEST-ONLY: the same pool with room for `size` connections (the connections it holds stay):
    /// a test that needs more callers at once than the 4 places of a test pool.
    #[cfg(test)]
    pub(crate) fn with_max_size(self, size: usize) -> Self {
        let shared = PoolShared::new(&PoolConfig::new(size));
        {
            let mut old = self.shared.lock();
            let mut new = shared.lock();
            new.idle.append(&mut old.idle);
        }
        Self { shared, ..self }
    }

    /// TEST-ONLY: closes idle connections until at most `keep` are open (the pool of a start before
    /// its warm-up): the fault-injection tests (VEZHA-214, VEZHA-218) were written for a pool with
    /// ONE connection, "the old one is condemned, the next tick needs a new connection".
    #[cfg(test)]
    pub(crate) fn cool_to(&self, keep: usize) {
        let mut state = self.shared.lock();
        let held = state.checked_out.len();
        state.idle.truncate(keep.saturating_sub(held));
    }

    /// TEST-ONLY: the most recently used idle connection, WITHOUT looking at whether it may be used
    /// (a test that needs the driver's own error of a connection the database closed).
    #[cfg(test)]
    pub(crate) fn take_idle_unchecked(&self) -> Option<PgConn> {
        let permit = self.shared.permits.clone().try_acquire_owned().ok()?;
        let slot = self.shared.lock().idle.pop()?;
        Some(self.hand_out(slot, permit))
    }

    /// A caller waited for a statement for as long as it was willing to and got no answer (a
    /// database or a network that drops packets: the socket stays open, so `is_closed()` stays
    /// false), and gave the statement up by dropping its future. That is safe for the protocol
    /// (the driver discards the late answer) but leaves the connection behind a request that
    /// may never be answered: every later statement on it queues there too. So that connection
    /// is not handed out again: an idle one is closed now, one a caller still holds is closed when
    /// it lets go of it, and its place in the pool is free at once, so the next `get()` opens a
    /// replacement, for all callers.
    ///
    /// `asked` is the id of the connection the statement was on (`TICK_CONNECTION`); 0 = unknown,
    /// then the newest one. A connection that is gone already (it has been replaced, or closed
    /// with the future that dropped it) is not touched, and nothing that replaced it is condemned
    /// for it: ids are never reused. Returns whether this is the FIRST report about that
    /// connection, so that an outage is logged once, not once per caller.
    pub(crate) fn mark_stalled(&self, asked: u64) -> bool {
        let id = if asked == 0 { self.generation() } else { asked };
        self.health.stalled.fetch_max(id, Ordering::SeqCst);
        let mut state = self.shared.lock();
        let first = state.record_report(id);
        if let Some(position) = state.idle.iter().position(|slot| slot.id == id) {
            let slot = state.idle.remove(position);
            drop(state);
            drop(slot);
            return first;
        }
        if state.checked_out.contains(&id) {
            let newly_condemned = state.condemned.insert(id);
            drop(state);
            if newly_condemned {
                // the holder may never let go (a statement that never ends): its place in the pool
                // is given back now, and its permit is forgotten when it does
                self.shared.permits.add_permits(1);
            }
            return first;
        }
        // gone already (closed with the future that dropped it, or replaced): nothing to close
        first
    }

    /// A connection made by this pool is about to be used: the next id.
    fn next_id(&self) -> u64 {
        self.health.generation.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Hands out `slot` to a caller that holds `permit`. Inside a bounded step the id is remembered
    /// (`TICK_CONNECTION`).
    fn hand_out(&self, slot: Slot, permit: OwnedSemaphorePermit) -> PgConn {
        let id = slot.id;
        self.shared.checkouts.fetch_add(1, Ordering::Relaxed);
        let _ = TICK_CONNECTION.try_with(|scope| scope.record(id));
        // (a slot that `pop_idle` took as `Idle::Fresh` is recorded already: the set takes the id once)
        self.shared.lock().checked_out.insert(id);
        PgConn {
            slot: Some(slot),
            shared: self.shared.clone(),
            permit: Some(permit),
            dirty: false,
        }
    }

    /// The most recently used idle connection that may still be used, handed out under `permit`; the
    /// permit comes back when there is none. Connections that are closed, too old or from before a forced
    /// reconnect are closed here, not handed out.
    /// Nothing is asked of the connection (see [`take_idle_verified`](Self::take_idle_verified) for the callers that wait for an
    /// answer).
    fn take_idle(&self, permit: OwnedSemaphorePermit) -> Result<PgConn, OwnedSemaphorePermit> {
        match self.pop_idle(None) {
            Idle::Fresh(slot) => Ok(self.hand_out(slot, permit)),
            Idle::None | Idle::Stale(_) => Err(permit),
        }
    }

    /// The most recently used idle connection that may still be used. Connections that are closed, too old or from before a forced
    /// reconnect are closed here. With `verify_after` set, a connection that has been idle for longer than it is NOT counted as
    /// checked out: it comes back as [`Idle::Stale`] for its caller to verify; any other is recorded as checked out in the same step
    /// that took it from the list.
    fn pop_idle(&self, verify_after: Option<StdDuration>) -> Idle {
        let mut unusable = Vec::new();
        let found = {
            let mut state = self.shared.lock();
            let mut found = Idle::None;
            while let Some(slot) = state.idle.pop() {
                if !self.shared.reusable(&slot) {
                    unusable.push(slot);
                    continue;
                }
                if verify_after.is_some_and(|after| slot.idle_since.elapsed() > after) {
                    found = Idle::Stale(slot);
                    break;
                }
                state.checked_out.insert(slot.id);
                found = Idle::Fresh(slot);
                break;
            }
            found
        };
        drop(unusable);
        found
    }

    /// [`take_idle`](Self::take_idle) for a caller that waits for an answer (`get_as`), VEZHA-35 PG2c-4 (the F-1 of the PG2c-3 QA).
    /// A connection that has been idle for longer than [`VERIFY_IDLE_AFTER`] answers an empty query (at most [`VERIFY_TIMEOUT`], and never
    /// beyond `deadline`, the caller's own) before it is handed out; one used a moment ago is handed out as it is (no round trip on the
    /// hot path). A connection that does not answer, or answers with an error, is closed and the next idle one is tried; when none is
    /// left the permit comes back and the caller opens a new connection within what is left of its deadline.
    ///
    /// A connection that did not answer AT ALL within the bound is a black hole's: the socket looks open and nothing comes back, and
    /// every connection that sat idle as long is in the same place (the network does not drop the packets of one socket). The other
    /// connections that have been idle for longer than the threshold are closed with it instead of being asked one second each
    /// (a pool of ten would otherwise spend the caller's whole deadline on ten checks); a closed connection is opened again on
    /// demand, so a healthy connection lost to this costs one connect, never a wrong answer. An error that comes back at once
    /// (a backend that was terminated) closes that connection only.
    async fn take_idle_verified(
        &self,
        permit: OwnedSemaphorePermit,
        deadline: TokioInstant,
    ) -> Result<PgConn, OwnedSemaphorePermit> {
        let after =
            StdDuration::from_millis(self.health.verify_idle_after_ms.load(Ordering::SeqCst));
        let bound = StdDuration::from_millis(self.health.verify_timeout_ms.load(Ordering::SeqCst));
        loop {
            let slot = match self.pop_idle(Some(after)) {
                Idle::None => return Err(permit),
                Idle::Fresh(slot) => return Ok(self.hand_out(slot, permit)),
                Idle::Stale(slot) => slot,
            };
            let remaining = deadline.saturating_duration_since(TokioInstant::now());
            if remaining.is_zero() {
                // no time left to ask: the connection is not judged, it goes back to where it was, and the caller's deadline is over
                self.shared.lock().idle.push(slot);
                return Err(permit);
            }
            // VEZHA-35 PG2c-5 (PG2c-4 QA P-1): only the BOUND running out is a black hole's silence; a check cut short by the caller's
            // own deadline (less time left than the bound) says nothing about the other idle connections of a healthy pool
            let silence_is_a_black_hole = bound <= remaining;
            if let Some(alive) = self
                .check_idle(slot, bound.min(remaining), after, silence_is_a_black_hole)
                .await
            {
                return Ok(self.hand_out(alive, permit));
            }
        }
    }

    /// Asks `slot` an empty query (the ping of a connection pool, as r2d2-postgres asks it: the empty statement, no SQL text) for at
    /// most `bound`: the connection back when it answered (and may still be used: a forced reconnect or the lifetime can have made it
    /// unusable meanwhile), `None` when it did not, in which case it is closed here. A check that got no answer at all within its
    /// own bound sweeps the other connections that have been idle for longer than `after` (see [`take_idle_verified`]); one that the
    /// CALLER's deadline cut short (`silence_is_a_black_hole` false) closes its own connection only.
    ///
    /// [`take_idle_verified`]: Self::take_idle_verified
    async fn check_idle(
        &self,
        slot: Slot,
        bound: StdDuration,
        after: StdDuration,
        silence_is_a_black_hole: bool,
    ) -> Option<Slot> {
        match tokio::time::timeout(bound, slot.client.execute("", &[])).await {
            Ok(Ok(_)) if self.shared.reusable(&slot) => Some(slot),
            Ok(Ok(_)) => None,
            Ok(Err(e)) => {
                self.log_unverified(slot.id, &e.to_string(), 0);
                None
            }
            Err(_no_answer) => {
                let id = slot.id;
                drop(slot);
                let swept = if silence_is_a_black_hole {
                    self.sweep_stale_idle(after)
                } else {
                    0
                };
                self.log_unverified(id, "no answer", swept);
                None
            }
        }
    }

    /// Closes every idle connection that has been idle for longer than `after`; returns how many.
    fn sweep_stale_idle(&self, after: StdDuration) -> usize {
        let stale: Vec<Slot> = {
            let mut state = self.shared.lock();
            let (stale, fresh): (Vec<Slot>, Vec<Slot>) = state
                .idle
                .drain(..)
                .partition(|slot| slot.idle_since.elapsed() > after);
            state.idle = fresh;
            stale
        };
        stale.len()
    }

    /// One line per hold-off window about an idle connection that was not handed out because it did not answer its verification.
    fn log_unverified(&self, id: u64, cause: &str, swept: usize) {
        match self.health.backoff.admit_log(&self.health.verify_log) {
            Some(held_back) => warn!(
                connection = id,
                cause,
                also_closed = swept,
                held_back,
                "an idle database connection did not answer its check and was closed; the caller goes on to another or opens a new one"
            ),
            None => tracing::debug!(
                connection = id,
                cause,
                also_closed = swept,
                "an idle database connection did not answer its check (line held back)"
            ),
        }
    }

    /// Waits for one of the pool's places until `deadline`. `None` when it ran out: the pool is
    /// used up.
    async fn acquire_permit(&self, deadline: TokioInstant) -> Option<OwnedSemaphorePermit> {
        match self.shared.permits.clone().try_acquire_owned() {
            Ok(permit) => return Some(permit),
            Err(TryAcquireError::Closed) => return None,
            Err(TryAcquireError::NoPermits) => {}
        }
        let _waiting = WaiterGuard::new(&self.shared.waiters);
        match tokio::time::timeout_at(deadline, self.shared.permits.clone().acquire_owned()).await {
            Ok(Ok(permit)) => Some(permit),
            _ => None,
        }
    }

    /// The pool answers 503 because it is used up: one line per window, not one per caller.
    fn exhausted(&self, class: CallerClass) -> ApiError {
        let stats = self.stats();
        if stats.in_use < stats.max_size {
            // the places are taken by callers that are waiting for a connection to be MADE (a
            // database that does not answer): the pool's own line about that is the reconnect one
            tracing::debug!(?class, "no free place in the pool: a connect is pending");
            return ApiError::pool_unavailable();
        }
        match self.health.backoff.admit_log(&self.health.exhausted_log) {
            Some(held_back) => {
                warn!(
                    ?class,
                    max_size = stats.max_size,
                    in_use = stats.in_use,
                    waiters = stats.waiters,
                    held_back,
                    "database pool exhausted: no connection was free within the bound"
                );
            }
            None => tracing::debug!(?class, "database pool exhausted (line held back)"),
        }
        ApiError::pool_unavailable()
    }

    /// Get a working connection, opening one if the pool has none free and room for one.
    pub(crate) async fn get(&self) -> Result<PgConn, ApiError> {
        self.get_as(CallerClass::Standard).await
    }

    /// [`get`](Self::get) for a caller of the given class (VEZHA-251). With an idle connection the class
    /// changes nothing. The caller has ONE deadline (`PoolHealth::limit_for`: `DB_POOL_ACQUIRE_TIMEOUT`,
    /// or the shorter bound of an unauthenticated caller) for everything it may have to wait for:
    ///
    /// * a free place in the pool, when it is at its maximum size (the pool's 503 when it runs out);
    /// * when no idle connection is left, a new one:
    ///   * inside the hold-off window of a failed connect: not at all (the pool's error at once);
    ///   * for the connect another caller is making: until the deadline, then the same error (the
    ///     attempt itself has the deadline of ITS caller, which may be later);
    ///   * for an attempt of its own: what is left of the deadline.
    ///
    /// No lock is held for longer than that: the one `reconnecting` lock is the single-attempt
    /// token, and a caller that cannot have it by its deadline gives up instead of queueing.
    pub(crate) async fn get_as(&self, class: CallerClass) -> Result<PgConn, ApiError> {
        let limit = self.health.limit_for(class);
        let deadline = TokioInstant::now() + limit;
        // read BEFORE the wait for a place: a caller that waits (for a place, then for the connect
        // lock) while an attempt fails shares that failure instead of making one of its own; with
        // a pool smaller than the crowd the later callers would otherwise each make an attempt
        // (`PoolHealth::connect_failures`)
        let failures_before = self.health.failures_for(class);
        let Some(permit) = self.acquire_permit(deadline).await else {
            return Err(self.exhausted(class));
        };
        // Fast path: a connection that is open and unused (one that has been idle for long is asked an empty query first: PG2c-4)
        let permit = match self.take_idle_verified(permit, deadline).await {
            Ok(conn) => return Ok(conn),
            Err(permit) => permit,
        };
        // Slow path: open one, one caller at a time
        if self.health.holding_off_for(class) {
            // a connect failed a moment ago: this caller does not even queue for the attempt
            // another caller may be making (it fails at once, as it would after waiting for it)
            tracing::debug!("database reconnect held off after a recent failure");
            return Err(ApiError::pool_unavailable());
        }
        let Ok(_reconnecting) =
            tokio::time::timeout_at(deadline, self.health.reconnecting.lock()).await
        else {
            // another caller's attempt outlasted this caller's bound (a database that does not
            // answer, an attempt made for a longer-lived caller): no attempt of its own either
            tracing::debug!(
                ?class,
                "gave up waiting for another caller's database reconnect"
            );
            return Err(ApiError::pool_unavailable());
        };
        // somebody else may have opened one, or given one back, while this caller waited its turn
        let permit = match self.take_idle_verified(permit, deadline).await {
            Ok(conn) => return Ok(conn),
            Err(permit) => permit,
        };
        // a session tick does not adopt the failure (it makes an attempt of its own below, which the
        // hold-off window still refuses right after a failed one): see `TickScope::session_tick`
        let own_attempt = TICK_CONNECTION
            .try_with(|scope| scope.own_attempt)
            .unwrap_or(false);
        if !own_attempt && self.health.failures_for(class) != failures_before {
            // the connect this caller waited for failed: that is its answer too (see
            // `PoolHealth::connect_failures`); the next caller after it tries again. (An
            // unauthenticated attempt that stopped at its short bound is not the answer of a
            // standard caller: it counts for its own class only, `failures_for`.)
            return Err(ApiError::pool_unavailable());
        }
        if self.health.holding_off_for(class) {
            // a connect failed a moment ago (`RECONNECT_BACKOFF`): no attempt of this caller's
            // own, which against a database that does not answer would last the whole connect
            // bound; the first caller after the window tries for everybody
            tracing::debug!("database reconnect held off after a recent failure");
            return Err(ApiError::pool_unavailable());
        }
        let remaining = deadline.saturating_duration_since(TokioInstant::now());
        if remaining.is_zero() {
            return Err(ApiError::pool_unavailable());
        }
        info!("reconnecting to database");
        match connect_postgres_within(&self.conn_str, "reconnect", remaining).await {
            Ok(new_client) => {
                self.health.backoff.succeeded();
                self.health.unauthenticated_backoff.succeeded();
                let slot = Slot {
                    id: self.next_id(),
                    client: new_client,
                    opened_at: Instant::now(),
                    idle_since: Instant::now(),
                };
                info!("database reconnected");
                Ok(self.hand_out(slot, permit))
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
                Err(ApiError::pool_unavailable())
            }
        }
    }

    /// Is the pool in its hold-off after a failed reconnect (VEZHA-214)? A caller that does not
    /// need an answer (the `last_seen_at` refresh of an agent stream, VEZHA-173) asks this first
    /// and does not touch the pool while it is true.
    pub(crate) fn cooling_down(&self) -> bool {
        self.health.backoff.holding_off()
    }

    /// An idle connection, only if the pool has one that may be used now; `None` otherwise. Unlike
    /// [`PgPool::get`] it NEVER waits and never opens a connection: for the callers that must not make
    /// an attempt of their own (a best-effort statement of an agent stream, VEZHA-173), so that they
    /// can never queue on the reconnect lock or add attempts against a database that is down.
    pub(crate) async fn usable_connection(&self) -> Option<PgConn> {
        let permit = self.shared.permits.clone().try_acquire_owned().ok()?;
        self.take_idle(permit).ok()
    }

    /// [`usable_connection`](Self::usable_connection) for a caller that may wait up to `wait` for a
    /// place when every place of the pool is taken by a caller that is USING its connection (VEZHA-33
    /// S1: with one shared connection the best-effort statement of an agent stream always found it;
    /// with exclusive checkout it can meet a statement of another task, which lasts milliseconds on
    /// a healthy database). Like `usable_connection` it never opens a connection and never queues
    /// on the reconnect lock: a pool with no idle connection (a database that is down, a cold
    /// pool) answers `None` as before, and so does one whose places stay taken for `wait`.
    pub(crate) async fn usable_connection_within(&self, wait: StdDuration) -> Option<PgConn> {
        let deadline = TokioInstant::now() + wait;
        loop {
            match self.shared.permits.clone().try_acquire_owned() {
                Ok(permit) => match self.take_idle(permit) {
                    Ok(conn) => return Some(conn),
                    // no idle connection: the pool's places may all be unopened (a cold pool, a
                    // database that is down: nothing will come back, answer at once) or the
                    // connections may all be in use (one comes back in a moment)
                    Err(permit) => drop(permit),
                },
                Err(TryAcquireError::NoPermits) => {}
                Err(TryAcquireError::Closed) => return None,
            }
            if self.stats().in_use == 0 || TokioInstant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(StdDuration::from_millis(5)).await;
        }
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
    ///
    /// When the new connection is made, every connection that was open before it is dropped from the
    /// pool: the idle ones now, the ones callers hold when they let go.
    pub(crate) async fn force_reconnect_as(&self, class: CallerClass) {
        if class == CallerClass::Unauthenticated && self.health.holding_off_for(class) {
            tracing::debug!("database force-reconnect held off after a recent failure");
            return;
        }
        let failures_before = self.health.failures_for(class);
        let generation_before = self.generation();
        let limit = self.health.limit_for(class);
        let deadline = TokioInstant::now() + limit;
        let Ok(_reconnecting) =
            tokio::time::timeout_at(deadline, self.health.reconnecting.lock()).await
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
        // the new connection takes a place of the pool like any other, so the pool never holds more
        // than its size
        let Some(permit) = self.acquire_permit(deadline).await else {
            tracing::debug!(
                ?class,
                "database force-reconnect found no free place in the pool"
            );
            return;
        };
        let remaining = deadline.saturating_duration_since(TokioInstant::now());
        match connect_postgres_within(&self.conn_str, "force-reconnect", remaining).await {
            Ok(new_client) => {
                self.health.backoff.succeeded();
                self.health.unauthenticated_backoff.succeeded();
                let id = self.next_id();
                self.shared.min_live_id.store(id, Ordering::SeqCst);
                let stale = {
                    let mut state = self.shared.lock();
                    let (stale, fresh): (Vec<Slot>, Vec<Slot>) =
                        state.idle.drain(..).partition(|slot| slot.id < id);
                    state.idle = fresh;
                    state.idle.push(Slot {
                        id,
                        client: new_client,
                        opened_at: Instant::now(),
                        idle_since: Instant::now(),
                    });
                    stale
                };
                drop(stale);
                drop(permit);
                info!("database force-reconnected");
            }
            Err(e) => {
                drop(permit);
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
const POSTGRES_CONNECT_TIMEOUT: StdDuration = PRODUCTION_CONNECT_TIMEOUT;
/// The connect bound of a PRODUCTION build, in a constant that exists in a test process too, so that a unit test can read the value a
/// production build uses instead of the 300 s of [`POSTGRES_CONNECT_TIMEOUT`] in a test process (VEZHA-35 PG2c-7, F-9 of the PG2c-6 QA:
/// the 10 s bound could be seen only through the source text). It is the adapter's `DEFAULT_CONNECT_TIMEOUT` as well (one rung of the
/// ladder of pool deadlines, `pg2c6_tests`); `pg2c7_tests` pins both and that the non-test constant IS this one.
pub(crate) const PRODUCTION_CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(10);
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

/// The driver's CONFIG with the kernel-level guard of the production pools ([`vezha_adapter_postgres::SocketGuard::production`],
/// the same numbers the repositories' pools dial with, VEZHA-35 PG2c-5, F-A of the PG2c-4 QA): `tcp_user_timeout` and TCP keepalive
/// on the socket. None of the pool's own timers (acquire, connect, verification) ends a statement whose packets a network swallowed
/// after the connection was handed out; without the guard the kernel does, after about 15 minutes (`tcp_retries2`), and the pool's
/// place is held for that long. A key the connection string sets itself is the operator's and is left as it is.
pub(crate) fn guarded_config(
    connection: &str,
) -> Result<tokio_postgres::Config, tokio_postgres::Error> {
    let mut config: tokio_postgres::Config = connection.parse()?;
    apply_socket_guard(
        &mut config,
        connection,
        &vezha_adapter_postgres::SocketGuard::production(),
    );
    Ok(config)
}

/// Sets the guard's four settings on `config`, except the ones `connection` names itself. "Names itself" is the ADAPTER's rule, the same
/// function ([`vezha_adapter_postgres::names_connection_parameter`]): a key of the query of a URL or of a key/value string, read as
/// the driver reads it, so the TEXT of a key inside a value (an application name, a quoted password) is not a key and the setting is not
/// lost (it was a substring test of the whole string in PG2c-5: VEZHA-35 PG2c-6, F-4 of the PG2c-5 QA). An upper-case key is the
/// operator's by this rule and the driver refuses the string; a URL-encoded key is not recognised, so the guard's value, set after the
/// operator's, wins (stricter, never weaker).
pub(crate) fn apply_socket_guard(
    config: &mut tokio_postgres::Config,
    connection: &str,
    guard: &vezha_adapter_postgres::SocketGuard,
) {
    for (key, seconds) in guard.parameters() {
        if vezha_adapter_postgres::names_connection_parameter(connection, key) {
            continue;
        }
        let value = StdDuration::from_secs(seconds);
        match key {
            "tcp_user_timeout" => config.tcp_user_timeout(value),
            "keepalives_idle" => config.keepalives_idle(value),
            "keepalives_interval" => config.keepalives_interval(value),
            _ => config.keepalives_retries(u32::try_from(seconds).unwrap_or(u32::MAX)),
        };
    }
    // VEZHA-35 PG2c-7 (F-4 of the PG2c-6 QA): the SERVER's half of the same detection, in the startup `options` of every connection
    // (the adapter's pools send it the same way, `PgConfig::dial_string`): a client that a black hole swallowed is noticed by the server
    // after the same four probes and 30 s, not after the operating system's two hours. An `options` the operator wrote (as the DRIVER
    // reads the string) is the operator's whole server-side set: nothing is added to it.
    if let Some(server) = guard.server
        && config.get_options().is_none()
    {
        let options: Vec<String> = server
            .settings()
            .iter()
            .map(|(name, value)| format!("-c {name}={value}"))
            .collect();
        if !options.is_empty() {
            config.options(options.join(" "));
        }
    }
}

/// `connect_postgres` with the bound as a parameter (the tests use a short one).
pub(crate) async fn connect_postgres_within(
    connection: &str,
    label: &str,
    limit: StdDuration,
) -> Result<tokio_postgres::Client> {
    let normalized = normalize_pg_connection_string(connection)?;
    let config = guarded_config(&normalized);
    let (client, task) = tokio::time::timeout(limit, async move { config?.connect(NoTls).await })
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
