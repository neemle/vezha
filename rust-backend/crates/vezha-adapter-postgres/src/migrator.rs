//! The migration facility (VEZHA-29 S-RAW-1): the ONE place a schema change reaches a Vezha database. SQL appears only under
//! `migrations/**` of this crate (owner decision D1 of the raw-SQL removal program); the backend names no SQL and no ORM type, it
//! calls [`migrate_up`] with a connection string, a [`MigrationSet`] and [`MigrationLimits`].
//!
//! * Three embedded sets: [`MigrationSet::Business`] (`migrations/business/`, the business database), [`MigrationSet::MetricsTimescale`]
//!   (`migrations/metrics/`, the metrics database of today: TimescaleDB) and [`MigrationSet::MetricsPartitioned`]
//!   (`migrations/metrics_partitioned/`, the plain-PostgreSQL replacement of the VEZHA-31 cut-over: SHIPPED, NEVER selected by the code
//!   that starts today's services; see the type for how it is selected).
//! * ONE dedicated connection (not the pool), opened and bounded here, carries the whole run: the session limits
//!   (`statement_timeout`, `lock_timeout`, `idle_in_transaction_session_timeout`, the values the start-up phases used with `SET LOCAL`),
//!   the start-up lock and the migrations. The lock is the SESSION advisory lock on `hashtextextended(name, 0)` with the
//!   SAME name the start-up of the releases before the facility took as a transaction lock (`pg_advisory_xact_lock`): the two kinds
//!   conflict on one key, so an old replica and a migrated one exclude each other during a rolling deploy, in both orders. A killed
//!   process loses its connection and with it the lock; the lock is released here the moment the run ends.
//! * **THE WAIT FOR THE LOCK HOLDS NO TRANSACTION AND NO SNAPSHOT (S-RAW-1b, QF-1).** A start that finds the lock taken does not sit inside
//!   a `pg_advisory_lock` statement: it polls `pg_try_advisory_lock` (one autocommit statement every [`LOCK_POLL_INTERVAL`], none open
//!   between two polls) until [`MigrationLimits::lock_timeout`] is over. A statement that WAITS has a snapshot, and a
//!   `CREATE INDEX CONCURRENTLY` waits for every older snapshot of the database: the waiting start would wait for the lock of the build and
//!   the build for the waiting start, the server's deadlock detector would abort the build and leave an INVALID index. What is applied is read
//!   AFTER the lock is held (so a start that waited sees what the one it waited for did).
//!   An OLD replica (before the facility) that WAITS for the lock inside its transaction does hold a snapshot, and no change of ours reaches the
//!   old code: against it the build can still deadlock; the server aborts one of the two, and the facility's own checks (next point)
//!   make the outcome safe for the migration (never recorded over an INVALID index, the leftover dropped).
//! * `up` runs pending migrations in version order. Each one is applied by `diesel_migrations` in its own transaction unless its
//!   `metadata.toml` says `run_in_transaction = false` (the `CREATE INDEX CONCURRENTLY` migrations: ONE statement each, because a
//!   string of several statements is ONE implicit transaction to the server; their `down.sql` is the ONE `DROP INDEX CONCURRENTLY IF
//!   EXISTS` of the same index). Applied versions are recorded in `__diesel_schema_migrations`, a table that exists in a production
//!   database from the first start of a release with the facility on.
//! * **A `CONCURRENTLY` index migration is CHECKED (S-RAW-1b, QF-2).** It is the migration that runs outside a transaction AND whose directory
//!   name ends in `_index` ([`is_index_migration`]: `run_in_transaction = false` alone is also true of a block migration whose down is its own
//!   `BEGIN .. COMMIT` and drops tables, which the check must never run as a clean-up). A failed or cancelled `CREATE INDEX CONCURRENTLY` leaves
//!   an INVALID index under its name, which the same statement with `IF NOT EXISTS` would take for present at the next start and the
//!   facility would record as applied (the planner ignores such an index). So around such a migration the facility reads `pg_index.indisvalid`
//!   (typed, the private `catalog` module below): INVALID indexes that appear in the run are dropped by the migration's own `down.sql` (a `DROP INDEX CONCURRENTLY
//!   IF EXISTS`, which needs no table lock), the migration is NOT recorded and the start fails with the server's words and the drop's
//!   outcome; INVALID indexes that are there BEFORE the run (a leftover of a killed run) make the facility run that same `down.sql` first, so
//!   the build starts clean (the cost, in the rare case of an unrelated INVALID index in the database: the index of this migration is
//!   dropped and built again).
//! * **A killed migrator (QF-2).** `kill -9` closes the socket; a server backend that is inside a long statement (a `CONCURRENTLY` build
//!   waits for older snapshots for as long as they last, `pg_sleep`, a big build) does not look at the socket and keeps the session, and with
//!   it the session lock, until the statement ends: 30 s in the QA's lab, up to `statement_timeout`. The run therefore sets
//!   `client_connection_check_interval` ([`CLIENT_CHECK_INTERVAL`]) on its connection: the server then checks the socket of a running
//!   statement every interval and ends the session when the client is gone (PostgreSQL 14 or later, Linux; where the server refuses the
//!   setting it is skipped and the old bound stays). The bound is measured in the adapter's test `a_killed_migrator_...`.
//! * **A direct connection is required (QF-5).** The run uses a session advisory lock, session settings and named prepared statements; a
//!   transaction-mode pooler (PgBouncer `pool_mode = transaction`) in between breaks all three (the QA measured 6 of 6 rounds failing, session
//!   locks left on idle server connections and `statement_timeout` leaked onto a shared server connection). The run refuses to go on when the
//!   server backend of the connection changes between two of its statements ([`MigrateError::Lock`], a clear text). It cannot see a
//!   pooler that happens to give the same backend every time: the deployment must give the migrator the direct database address (today's
//!   stack does; a pooler needs a separate direct connection string for the schema step, which is a later, deliberate change).
//! * **Server notices are not logged (QF-6).** diesel-async 0.10 drops the `NOTICE`/`WARNING` messages a migration raises; hearing them needs
//!   a direct `tokio-postgres` dependency, which the adapter's dependency guard forbids. They are in the SERVER's log (the baseline's
//!   `RAISE WARNING` about the one-open index is, and the backend's own `WARN` at every start says the same, with the runbook path). A
//!   migration that must be heard raises an exception, or the backend reads the state after the migration.
//! * The baseline migrations (`00000000000001_*`) are the schema constants of the releases before the facility, byte for byte; they are
//!   idempotent, so applying one to a database the old start-up built is the no-op every start used to be, and it is recorded.
//!
//! The harness is diesel-async's connection wrapper driven by `diesel_migrations` on a blocking thread (`spawn_blocking`): unlike
//! diesel-async's own `AsyncMigrationHarness` (`block_in_place`) it works on a current-thread runtime and the future is cancellable at its
//! bound. A run that is cancelled at [`MigrationLimits::phase`] leaves its blocking thread behind until the server answers or the
//! connection is lost: the caller ends the process (a start-up that cannot migrate does not start), and the SERVER bounds hold regardless.

use std::collections::BTreeMap;
use std::fmt;
use std::time::{Duration, Instant};

use diesel::connection::BoxableConnection;
use diesel::migration::{Migration, MigrationMetadata, MigrationName, MigrationSource};
use diesel::pg::Pg;
use diesel::sql_types::{BigInt, Bool, Integer, Text};
use diesel_async::async_connection_wrapper::AsyncConnectionWrapper;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use diesel_migrations::{EmbeddedMigrations, MigrationHarness, embed_migrations};

use crate::config::normalize_connection_string;

/// How often a start that finds the start-up lock taken asks for it again (QF-1: one short autocommit statement per poll, nothing open
/// in between). A start that waits is rare (every service of the stack starts together, so on a deploy there are a few), and 200 ms is
/// below the noise of a deploy.
pub const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(200);
/// `client_connection_check_interval` of the run's connection (QF-2): how soon the server notices, inside a running statement, that the
/// client is gone. A larger value lengthens the time a killed migrator keeps the lock; the check is one `poll(2)` of the socket.
pub const CLIENT_CHECK_INTERVAL: Duration = Duration::from_secs(2);

/// The migrations of the business database.
const BUSINESS: EmbeddedMigrations = embed_migrations!("migrations/business");
/// The migrations of the metrics database as it is today: TimescaleDB.
const METRICS_TIMESCALE: EmbeddedMigrations = embed_migrations!("migrations/metrics");
/// The baseline of the plain-PostgreSQL metrics database of the VEZHA-31 cut-over.
const METRICS_PARTITIONED: EmbeddedMigrations = embed_migrations!("migrations/metrics_partitioned");

/// The advisory lock name of the business database: the one the start-up of the releases before the facility took
/// (`pg_advisory_xact_lock(hashtextextended('vezha:startup:business-database', 0))`), so that the two generations exclude each other.
pub const BUSINESS_LOCK_NAME: &str = "vezha:startup:business-database";
/// The advisory lock name of the metrics database (new: the metrics script was never run under a lock).
pub const METRICS_LOCK_NAME: &str = "vezha:startup:metrics-database";

diesel::define_sql_function! {
    /// `hashtextextended(text, seed)`: the key of the named advisory lock, a hash PostgreSQL computes.
    fn hashtextextended(name: Text, seed: BigInt) -> BigInt;
}
diesel::define_sql_function! {
    /// The session-level advisory lock WITHOUT waiting: true when this session now holds the key (QF-1: the wait is a poll of this).
    fn pg_try_advisory_lock(key: BigInt) -> Bool;
}
diesel::define_sql_function! {
    /// The process id of the server backend this statement runs in (QF-5: the pooler guard).
    fn pg_backend_pid() -> Integer;
}
diesel::define_sql_function! {
    /// Releases a session-level advisory lock; true when this session held it.
    fn pg_advisory_unlock(key: BigInt) -> Bool;
}
diesel::define_sql_function! {
    /// `set_config(name, value, is_local)`; with `is_local = false` the setting lasts for the session.
    fn set_config(name: Text, value: Text, is_local: Bool) -> Text;
}

/// Which database, which set of migrations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationSet {
    /// The business database (`migrations/business/`).
    Business,
    /// The metrics database of today, TimescaleDB (`migrations/metrics/`): what every service that needs metrics applies.
    MetricsTimescale,
    /// The plain-PostgreSQL metrics database of the VEZHA-31 cut-over (`migrations/metrics_partitioned/`).
    ///
    /// HOW IT IS SELECTED. It is a SET of its own, not a later version of [`MigrationSet::MetricsTimescale`]: diesel applies every
    /// pending migration of a set, so a second version in the live set would have been applied to the live TimescaleDB database at the
    /// next start, which is exactly what must not happen before the cut-over. The code that starts a service names
    /// [`MigrationSet::MetricsTimescale`] and nothing else (a plain test pins the backend source: no other variant is named there), so no
    /// configuration, environment variable or database state can select this set today. The cut-over release changes ONE line in the
    /// backend (the set a start passes for the metrics database), after the owner steps of the VEZHA-31 handoff (a new, empty plain
    /// database; the data move) are done; the baseline is applied once to that new database and recorded there.
    MetricsPartitioned,
}

impl MigrationSet {
    /// The embedded migrations of the set (for the tools and the tests that drive the harness themselves: `revert`).
    pub fn embedded(self) -> EmbeddedMigrations {
        match self {
            Self::Business => BUSINESS,
            Self::MetricsTimescale => METRICS_TIMESCALE,
            Self::MetricsPartitioned => METRICS_PARTITIONED,
        }
    }

    /// The name hashed into the advisory lock key.
    pub fn lock_name(self) -> &'static str {
        match self {
            Self::Business => BUSINESS_LOCK_NAME,
            Self::MetricsTimescale | Self::MetricsPartitioned => METRICS_LOCK_NAME,
        }
    }

    /// The names (`<version>_<name>`) of every migration of the set the build embeds, in the order they are applied.
    pub fn names(self) -> Vec<String> {
        names_of(self.embedded())
    }
}

fn names_of<S: MigrationSource<Pg>>(source: S) -> Vec<String> {
    let mut names: Vec<String> = source
        .migrations()
        .map(|all| all.iter().map(|m| m.name().to_string()).collect())
        .unwrap_or_default();
    names.sort();
    names
}

/// The bounds of a run: the client-side ones ([`connect`](Self::connect), [`phase`](Self::phase)) and the ones the SERVER enforces on
/// the run's connection (the start-up phases' `SET LOCAL` values, now session settings of the dedicated connection).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MigrationLimits {
    /// The TCP connect, the handshake and the authentication.
    pub connect: Duration,
    /// The whole run as a client-side backstop (the connect, the wait for the lock and the migrations): longer than the server-side bounds, so the
    /// server answers first and says why; this one is for a server that does not answer at all.
    pub phase: Duration,
    /// How long a statement (the lock included) waits for a lock.
    pub lock_timeout: Duration,
    /// How long one statement may run.
    pub statement_timeout: Duration,
    /// How long the run's transaction may sit between two statements.
    pub idle_in_transaction_timeout: Duration,
}

impl MigrationLimits {
    /// The `(name, value)` pairs set on the connection, in order; milliseconds, never `0` (which the server reads as "no limit").
    pub fn settings(&self) -> [(&'static str, String); 3] {
        let millis = |d: Duration| d.as_millis().max(1).to_string();
        [
            ("lock_timeout", millis(self.lock_timeout)),
            ("statement_timeout", millis(self.statement_timeout)),
            (
                "idle_in_transaction_session_timeout",
                millis(self.idle_in_transaction_timeout),
            ),
        ]
    }
}

/// What a run did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationOutcome {
    /// The migrations this run applied (`<version>_<name>`), in order; empty when the database was up to date.
    pub applied: Vec<String>,
    /// How many migrations the set holds.
    pub total: usize,
}

/// Why a run failed. The text never holds the connection string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigrateError {
    /// The connection string cannot be used.
    Config(String),
    /// The connect failed (refused, authentication, closed).
    Connect(String),
    /// The connect did not finish within its bound.
    ConnectTimeout(Duration),
    /// The limits could not be set on the connection.
    Limits(String),
    /// The start-up lock was not taken (the wait ran out: another start or session holds it).
    Lock(String),
    /// A migration failed: its name, the server's words. Nothing of a migration that ran in a transaction is left behind.
    Migration { name: String, cause: String },
    /// The harness failed outside a migration (the bookkeeping table, the blocking task).
    Harness(String),
    /// The whole run did not finish within its client-side bound.
    PhaseTimeout(Duration),
}

impl fmt::Display for MigrateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(m) => write!(f, "the connection string cannot be used: {m}"),
            Self::Connect(m) => write!(f, "failed to connect: {m}"),
            Self::ConnectTimeout(d) => write!(f, "timed out after {d:?} connecting"),
            Self::Limits(m) => write!(f, "failed to set the migration limits: {m}"),
            Self::Lock(m) => write!(f, "failed to take the start-up lock: {m}"),
            Self::Migration { name, cause } => write!(f, "migration {name} failed: {cause}"),
            Self::Harness(m) => write!(f, "the migration harness failed: {m}"),
            Self::PhaseTimeout(d) => write!(f, "the migration run did not finish within {d:?}"),
        }
    }
}

impl std::error::Error for MigrateError {}

/// Applies every pending migration of `set` to the database `connection` names (any connection string the backend takes), under the
/// start-up lock of the set, bounded by `limits`. Idempotent: a second run applies nothing.
pub async fn migrate_up(
    connection: &str,
    set: MigrationSet,
    limits: &MigrationLimits,
) -> Result<MigrationOutcome, MigrateError> {
    migrate_up_with(connection, set.embedded(), set.lock_name(), limits).await
}

/// [`migrate_up`] over any source and lock name: the tests run sets of their own through the same code.
pub async fn migrate_up_with<S>(
    connection: &str,
    source: S,
    lock_name: &str,
    limits: &MigrationLimits,
) -> Result<MigrationOutcome, MigrateError>
where
    S: MigrationSource<Pg> + Send + 'static,
{
    let dial =
        normalize_connection_string(connection).map_err(|e| MigrateError::Config(e.to_string()))?;
    match tokio::time::timeout(limits.phase, run(&dial, source, lock_name, limits)).await {
        Ok(result) => result,
        Err(_) => Err(MigrateError::PhaseTimeout(limits.phase)),
    }
}

async fn run<S>(
    dial: &str,
    source: S,
    lock_name: &str,
    limits: &MigrationLimits,
) -> Result<MigrationOutcome, MigrateError>
where
    S: MigrationSource<Pg> + Send + 'static,
{
    let mut conn =
        match tokio::time::timeout(limits.connect, AsyncPgConnection::establish(dial)).await {
            Err(_) => return Err(MigrateError::ConnectTimeout(limits.connect)),
            Ok(Err(e)) => return Err(MigrateError::Connect(e.to_string())),
            Ok(Ok(conn)) => conn,
        };

    // the server enforces the bounds from here on, whatever the client does
    let [(n1, v1), (n2, v2), (n3, v3)] = limits.settings();
    diesel::select((
        set_config(n1, v1, false),
        set_config(n2, v2, false),
        set_config(n3, v3, false),
    ))
    .execute(&mut conn)
    .await
    .map_err(|e| MigrateError::Limits(pooler_hint(e.to_string())))?;
    // QF-2: the server looks at the socket of a RUNNING statement too, so a killed migrator does not keep the lock until its statement ends.
    // Best effort: a server that refuses it (an older one, a platform without POLLRDHUP) leaves the old bound.
    if let Err(e) = diesel::select(set_config(
        "client_connection_check_interval",
        CLIENT_CHECK_INTERVAL.as_millis().to_string(),
        false,
    ))
    .execute(&mut conn)
    .await
    {
        tracing::debug!(error = %e, "the server did not take client_connection_check_interval; a killed migrator keeps the lock until its statement ends");
    }
    // QF-5: the session of this connection is ONE server backend for the whole run, or the run is not safe (a transaction-mode pooler)
    let backend = backend_pid(&mut conn)
        .await
        .map_err(|e| MigrateError::Limits(pooler_hint(e.to_string())))?;

    // ONE lock for the whole run: the migrations are applied one at a time by one process of the stack
    take_lock(&mut conn, lock_name, limits.lock_timeout).await?;
    let held_on = backend_pid(&mut conn)
        .await
        .map_err(|e| MigrateError::Lock(pooler_hint(e.to_string())))?;
    check_same_backend(backend, held_on)?;

    let wrapper = AsyncConnectionWrapper::<AsyncPgConnection>::from(conn);
    let blocking = tokio::task::spawn_blocking(move || {
        let mut wrapper = wrapper;
        let result = apply_pending(&mut wrapper, source);
        (wrapper, result)
    })
    .await
    .map_err(|e| MigrateError::Harness(format!("the migration task ended: {e}")))?;
    let (wrapper, result) = blocking;
    let mut conn = wrapper.into_inner();

    // released at once; the end of the connection would release it anyway
    match diesel::select(pg_advisory_unlock(hashtextextended(lock_name, 0i64)))
        .get_result::<bool>(&mut conn)
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            tracing::warn!("the start-up lock was not held by the migration session at its end")
        }
        Err(e) => {
            tracing::warn!(error = %e, "could not release the start-up lock; closing the connection releases it")
        }
    }
    result
}

fn apply_pending<S: MigrationSource<Pg>>(
    wrapper: &mut AsyncConnectionWrapper<AsyncPgConnection>,
    source: S,
) -> Result<MigrationOutcome, MigrateError> {
    let mut all = source
        .migrations()
        .map_err(|e| MigrateError::Harness(e.to_string()))?;
    let total = all.len();
    // `applied_migrations` creates the bookkeeping table when it is not there yet
    let done = wrapper
        .applied_migrations()
        .map_err(|e| MigrateError::Harness(e.to_string()))?;
    all.sort_by_key(|m| m.name().version().as_owned());
    let pending: Vec<_> = all
        .into_iter()
        .filter(|m| !done.contains(&m.name().version().as_owned()))
        .collect();
    let mut applied = Vec::with_capacity(pending.len());
    for migration in pending {
        let name = migration.name().to_string();
        let outcome = if !migration.metadata().run_in_transaction() && is_index_migration(&name) {
            // QF-2: outside a transaction nothing undoes a half-done build; the check does, and keeps it out of the record
            wrapper.run_migration(&Checked(&*migration))
        } else {
            wrapper.run_migration(&*migration)
        };
        outcome.map_err(|e| MigrateError::Migration {
            name: name.clone(),
            cause: e.to_string(),
        })?;
        tracing::info!(migration = %name, "applied migration");
        applied.push(name);
    }
    Ok(MigrationOutcome { applied, total })
}

/// Waits for the start-up lock by POLLING (QF-1): one autocommit `pg_try_advisory_lock` per [`LOCK_POLL_INTERVAL`], so that the waiting session
/// holds no transaction and no snapshot between two polls (and none for longer than one statement during a poll). The wait ends with the
/// lock, or with the words of the server's own lock timeout when `wait` is over.
async fn take_lock(
    conn: &mut AsyncPgConnection,
    lock_name: &str,
    wait: Duration,
) -> Result<(), MigrateError> {
    let started = Instant::now();
    loop {
        let held = diesel::select(pg_try_advisory_lock(hashtextextended(lock_name, 0i64)))
            .get_result::<bool>(conn)
            .await
            .map_err(|e| MigrateError::Lock(pooler_hint(e.to_string())))?;
        if held {
            return Ok(());
        }
        let waited = started.elapsed();
        if waited >= wait {
            return Err(MigrateError::Lock(format!(
                "canceling statement due to lock timeout: the start-up lock is held by another start or session (waited {waited:?} of {wait:?})"
            )));
        }
        tokio::time::sleep(LOCK_POLL_INTERVAL.min(wait - waited)).await;
    }
}

/// QF-5: the session lock, the session settings and the prepared statements of the run are bound to ONE server backend. When the backend of
/// the connection is not the same at two statements of the run, something between the migrator and the database hands the connection to
/// another backend (a pooler in transaction mode), and the run must not go on: its lock would be held by a connection nobody is using.
fn check_same_backend(before: i32, after: i32) -> Result<(), MigrateError> {
    if before == after {
        return Ok(());
    }
    Err(MigrateError::Lock(format!(
        "the connection changed server backend ({before} -> {after}) between two statements: a connection pooler in transaction mode is between the \
         migrator and the database; the schema step holds a session lock and session settings and needs a direct connection"
    )))
}

async fn backend_pid(conn: &mut AsyncPgConnection) -> Result<i32, diesel::result::Error> {
    diesel::select(pg_backend_pid())
        .get_result::<i32>(conn)
        .await
}

/// What a start behind a transaction-mode pooler runs into first: the named prepared statements of the client are not on the server
/// connection the next statement lands on. Say what the cause is.
fn pooler_hint(text: String) -> String {
    if text.contains("prepared statement") {
        format!(
            "{text} (a prepared statement that is not there or is there twice: a connection pooler in transaction mode is between the migrator \
             and the database; the schema step needs a direct connection)"
        )
    } else {
        text
    }
}

/// The convention that names a migration of the kind [`Checked`] guards: ONE `CREATE INDEX CONCURRENTLY IF NOT EXISTS`, whose `down.sql` is
/// the ONE `DROP INDEX CONCURRENTLY IF EXISTS` of the same index: the directory name ends in `_index`. `run_in_transaction = false` alone is
/// NOT enough to tell: a block migration whose down is its own `BEGIN .. COMMIT` (02, 03, 06, 08) is outside the facility's transaction too, and
/// its down DROPS TABLES, which the check must never run as a clean-up. `migration_files::the_names_that_end_in_index_are_exactly_the_concurrently_migrations`
/// pins the convention on disk; `a_migration_outside_a_transaction_that_is_not_an_index_is_never_reverted_by_the_check` pins the behaviour.
fn is_index_migration(name: &str) -> bool {
    name.ends_with("_index")
}

/// A migration that runs outside a transaction (a `CREATE INDEX CONCURRENTLY`), checked (QF-2). See the module documentation.
struct Checked<'a>(&'a dyn Migration<Pg>);

impl Checked<'_> {
    fn indexes(
        wrapper: &mut AsyncConnectionWrapper<AsyncPgConnection>,
    ) -> diesel::migration::Result<BTreeMap<u32, String>> {
        catalog::invalid_indexes(wrapper)
            .map_err(|e| format!("could not read the INVALID indexes of the database: {e}").into())
    }

    fn names(indexes: &BTreeMap<u32, String>) -> String {
        indexes.values().cloned().collect::<Vec<_>>().join(", ")
    }
}

impl Migration<Pg> for Checked<'_> {
    fn run(&self, conn: &mut dyn BoxableConnection<Pg>) -> diesel::migration::Result<()> {
        let wrapper = conn
            .downcast_mut::<AsyncConnectionWrapper<AsyncPgConnection>>()
            .ok_or("the connection of the migration is not the facility's")?;
        let before = Self::indexes(wrapper)?;
        let mut known = before.clone();
        if !before.is_empty() {
            // an INVALID index of an earlier run (a killed one) may be this migration's own: its `down.sql` (a `DROP INDEX CONCURRENTLY IF
            // EXISTS` of its own index) clears it, and the build below starts clean
            tracing::warn!(
                migration = %self.0.name(),
                indexes = %Self::names(&before),
                "INVALID indexes in the database before a CONCURRENTLY migration: running its down script first so a leftover of its own is not taken for the index"
            );
            self.0.revert(&mut *wrapper)?;
            known = Self::indexes(wrapper)?;
        }
        let ran = self.0.run(&mut *wrapper);
        let after = Self::indexes(wrapper);
        let fresh: BTreeMap<u32, String> = match &after {
            Ok(after) => after
                .iter()
                .filter(|(oid, _)| !known.contains_key(oid))
                .map(|(oid, name)| (*oid, name.clone()))
                .collect(),
            Err(_) => BTreeMap::new(),
        };
        if fresh.is_empty() {
            // nothing of this run is INVALID: the statement's own verdict stands (an error is the server's words, untouched)
            after?;
            return ran;
        }
        let dropped = match self.0.revert(&mut *wrapper) {
            Ok(()) => "dropped by the migration's down script".to_string(),
            Err(e) => format!(
                "NOT dropped (the down script failed: {e}); the next start drops it before it builds again"
            ),
        };
        let cause = match ran {
            Ok(()) => "the statement finished but left the index INVALID".to_string(),
            Err(e) => e.to_string(),
        };
        Err(format!(
            "{cause} (the index {} is INVALID after the build: {dropped}; the migration is not recorded and runs again at the next start)",
            Self::names(&fresh)
        )
        .into())
    }

    fn revert(&self, conn: &mut dyn BoxableConnection<Pg>) -> diesel::migration::Result<()> {
        self.0.revert(conn)
    }

    fn metadata(&self) -> &dyn MigrationMetadata {
        self.0.metadata()
    }

    fn name(&self) -> &dyn MigrationName {
        self.0.name()
    }
}

/// The two catalogue tables the check reads, declared by hand (the typed query builder, no SQL text): `pg_index.indisvalid` of every index.
/// (S-RAW-2 declares the catalogue module of the program; this one is private to the facility and can be absorbed by it.)
mod catalog {
    use std::collections::BTreeMap;

    use diesel::prelude::*;
    use diesel_async::AsyncPgConnection;
    use diesel_async::async_connection_wrapper::AsyncConnectionWrapper;

    diesel::table! {
        pg_catalog.pg_class (oid) {
            oid -> Oid,
            relname -> Text,
        }
    }
    diesel::table! {
        pg_catalog.pg_index (indexrelid) {
            indexrelid -> Oid,
            indisvalid -> Bool,
        }
    }
    diesel::allow_tables_to_appear_in_same_query!(pg_class, pg_index);

    /// The INVALID indexes of the database (object id -> name): what a cancelled or failed `CREATE INDEX CONCURRENTLY` leaves.
    pub(super) fn invalid_indexes(
        conn: &mut AsyncConnectionWrapper<AsyncPgConnection>,
    ) -> QueryResult<BTreeMap<u32, String>> {
        let rows: Vec<(u32, String)> = pg_index::table
            .inner_join(pg_class::table.on(pg_class::oid.eq(pg_index::indexrelid)))
            .filter(pg_index::indisvalid.eq(false))
            .select((pg_index::indexrelid, pg_class::relname))
            .load(conn)?;
        Ok(rows.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> MigrationLimits {
        MigrationLimits {
            connect: Duration::from_secs(10),
            phase: Duration::from_secs(600),
            lock_timeout: Duration::from_secs(120),
            statement_timeout: Duration::from_secs(300),
            idle_in_transaction_timeout: Duration::from_secs(60),
        }
    }

    #[test]
    fn the_settings_are_milliseconds_in_a_fixed_order_and_never_zero() {
        let s = limits().settings();
        assert_eq!(s[0], ("lock_timeout", "120000".to_string()));
        assert_eq!(s[1], ("statement_timeout", "300000".to_string()));
        assert_eq!(
            s[2],
            ("idle_in_transaction_session_timeout", "60000".to_string())
        );
        let zero = MigrationLimits {
            lock_timeout: Duration::ZERO,
            statement_timeout: Duration::from_micros(3),
            ..limits()
        };
        assert_eq!(zero.settings()[0].1, "1");
        assert_eq!(zero.settings()[1].1, "1");
    }

    #[test]
    fn a_connection_that_changes_server_backend_is_refused_with_the_pooler_as_the_reason() {
        assert!(check_same_backend(41, 41).is_ok());
        let refused = check_same_backend(41, 57).expect_err("another backend");
        assert!(
            matches!(&refused, MigrateError::Lock(text) if text.contains("41 -> 57") && text.contains("pooler") && text.contains("direct connection")),
            "{refused}"
        );
        // the run asks twice (after the settings, after the lock) and refuses before it migrates anything
        let source = include_str!("migrator.rs");
        let run = &source[source.find("async fn run<S>").expect("run")
            ..source.find("fn apply_pending").expect("apply_pending")];
        assert!(run.contains("check_same_backend(backend, held_on)?;"));
        assert!(
            run.find("check_same_backend").expect("check")
                < run.find("spawn_blocking").expect("blocking"),
            "the check comes before any migration runs"
        );
    }

    /// The PG2c-8 rule (every place that connects from a string is behind the gate of that string: no TLS requirement, no
    /// `sslnegotiation=direct`, which this build would run in clear with the requirement dropped): the migrator's dial string is
    /// `normalize_connection_string`'s, applied before the dial. Port 1 is dead: a string that passed the gate would end in `Connect`.
    #[tokio::test]
    async fn the_migrator_dials_behind_the_gate_of_the_string_and_refuses_tls_and_sslnegotiation_before_any_dial()
     {
        for raw in [
            "postgres://u:p@127.0.0.1:1/d?sslmode=require",
            "postgres://u:p@127.0.0.1:1/d?sslnegotiation=direct",
            "postgres://u:p@127.0.0.1:1/d?sslmode=disable&sslnegotiation=direct",
            "postgres://u:p@127.0.0.1:1/d?sslcert=/c.pem",
            "Host=127.0.0.1;Port=1;Database=d;Username=u;Password=p;SSL Mode=Require",
        ] {
            let err = migrate_up(raw, MigrationSet::Business, &limits())
                .await
                .expect_err(raw);
            assert!(matches!(err, MigrateError::Config(_)), "{raw}: {err}");
        }
        let err = migrate_up(
            "postgres://u:p@127.0.0.1:1/d?sslmode=disable",
            MigrationSet::Business,
            &limits(),
        )
        .await
        .expect_err("nothing listens on port 1");
        assert!(
            matches!(err, MigrateError::Connect(_)),
            "a string that passes the gate is dialled: {err}"
        );
    }

    #[test]
    fn the_error_of_a_named_prepared_statement_gets_the_pooler_hint_and_nothing_else_does() {
        let hinted = pooler_hint("prepared statement \"s0\" already exists".to_string());
        assert!(
            hinted.contains("pooler in transaction mode") && hinted.contains("direct connection")
        );
        assert_eq!(
            pooler_hint("deadlock detected".to_string()),
            "deadlock detected"
        );
    }

    #[test]
    fn the_poll_and_the_connection_check_are_short_and_bounded() {
        assert!(
            LOCK_POLL_INTERVAL >= Duration::from_millis(50)
                && LOCK_POLL_INTERVAL <= Duration::from_secs(1)
        );
        assert!(
            CLIENT_CHECK_INTERVAL >= Duration::from_secs(1)
                && CLIENT_CHECK_INTERVAL <= Duration::from_secs(10)
        );
    }

    #[test]
    fn the_business_lock_is_the_name_the_start_up_before_the_facility_took() {
        assert_eq!(
            MigrationSet::Business.lock_name(),
            "vezha:startup:business-database"
        );
        assert_ne!(
            MigrationSet::MetricsTimescale.lock_name(),
            MigrationSet::Business.lock_name()
        );
    }

    #[test]
    fn the_embedded_sets_are_the_ones_on_disk_in_version_order() {
        let business = MigrationSet::Business.names();
        assert_eq!(
            business.first().map(String::as_str),
            Some("00000000000001_baseline")
        );
        let mut sorted = business.clone();
        sorted.sort();
        assert_eq!(business, sorted);
        assert_eq!(
            MigrationSet::MetricsTimescale.names(),
            ["00000000000001_timescale_baseline"]
        );
        assert_eq!(
            MigrationSet::MetricsPartitioned.names(),
            ["00000000000001_partitioned_baseline"]
        );
    }

    #[test]
    fn the_error_text_never_carries_a_connection_string_and_names_the_step() {
        let e = MigrateError::Migration {
            name: "00000000000004_x".into(),
            cause: "boom".into(),
        };
        assert_eq!(e.to_string(), "migration 00000000000004_x failed: boom");
        assert!(
            MigrateError::Lock("lock timeout".into())
                .to_string()
                .contains("start-up lock")
        );
    }
}
