//! The migration facility (VEZHA-29 S-RAW-1): the ONE place a schema change reaches a Vezha database. SQL appears only under
//! `migrations/**` of this crate (owner decision D1 of the raw-SQL removal program); the backend names no SQL and no ORM type, it
//! calls [`migrate_up`] with a connection string, a [`MigrationSet`] and [`MigrationLimits`].
//!
//! * Three embedded sets: [`MigrationSet::Business`] (`migrations/business/`, the business database), [`MigrationSet::MetricsTimescale`]
//!   (`migrations/metrics/`, the metrics database of today: TimescaleDB) and [`MigrationSet::MetricsPartitioned`]
//!   (`migrations/metrics_partitioned/`, the plain-PostgreSQL replacement of the VEZHA-31 cut-over: SHIPPED, NEVER selected by the code
//!   that starts today's services; see the type for how it is selected).
//! * ONE dedicated connection (not the pool), opened and bounded here, carries the whole run: the session limits
//!   (`statement_timeout`, `lock_timeout`, `idle_in_transaction_session_timeout`, the values the start-up phases used with `SET LOCAL`, and
//!   `client_connection_check_interval`), the start-up lock and the migrations. **The ORDER is fixed (S-RAW-1c, QB-2):** connect; PROVE the
//!   connection direct ([`prove_direct`]: a second connection of the migrator, for a moment); only then set the limits; only then take the
//!   lock; migrate; release the lock; put the four settings back. A refusal of the proof leaves nothing on the server: no setting, no lock.
//!   The settings are SESSION settings because a `CREATE INDEX CONCURRENTLY` cannot run in a transaction (`SET LOCAL` has nothing to hold
//!   on to), and startup `options` would need the pooler's `ignore_startup_parameters`; on a connection proven direct a session setting dies
//!   with the connection. The lock is the SESSION advisory lock on `hashtextextended(name, 0)` with the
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
//! * **A `CONCURRENTLY` index migration is CHECKED (S-RAW-1b, QF-2; S-RAW-1c, QB-1 and QB-8).** It is a migration that runs outside a
//!   transaction AND whose `up` script builds an index with `CREATE INDEX CONCURRENTLY` ([`concurrent_index_names`]: the migrator reads the
//!   script by running the migration against a connection that only records the text; what the DIRECTORY is called decides nothing).
//!   A failed or cancelled `CREATE INDEX CONCURRENTLY` leaves an INVALID index under its name, which the same statement with `IF NOT
//!   EXISTS` would take for present at the next start and the facility would record as applied (the planner ignores such an index). So
//!   around such a migration the facility reads `pg_index.indisvalid` (typed, `crate::catalog`) and looks at the indexes that carry **the
//!   names this migration creates, and at no other**: an INVALID index of its own name that appears in the run is dropped by the
//!   migration's own `down.sql` (a `DROP INDEX CONCURRENTLY IF EXISTS` of that name, which needs no table lock), the migration is NOT
//!   recorded and the start fails with the server's words and the drop's outcome; one of its own name that is there BEFORE the run (a
//!   leftover of a killed run) makes the facility run that same `down.sql` first, so the build starts clean. An INVALID index of any OTHER
//!   name (the owner-run one-open runbook that found duplicates, a CONCURRENTLY build of another session that is still running) is left
//!   alone, and an index of the migration's name that is VALID is never touched: the first start with the facility on a production database
//!   finds 04, 05 and 07 built by the owner-run scripts and records them. A migration that is not a CONCURRENTLY index build (a block
//!   whose down is its own `BEGIN .. COMMIT` and drops tables) is never checked and its down is never run by the check, whatever it is
//!   called. When the build's connection is lost the statement's own words come first in the error and the read that failed comes after.
//!   **What "its own name" means (S-RAW-0f, QC-2 and QC-3).** The name is read as the SERVER reads it ([`concurrent_indexes`]): an unquoted
//!   name folds ASCII letters only, a quoted one keeps its case, both are cut to 63 BYTES at a character boundary; nested comments, dollar
//!   quotes and `E'..'` strings are skipped. And an INVALID index with that name is the migration's own only when it is an index OF the
//!   table the script builds on (`ON [ONLY] [schema.]table`, resolved by the server on the run's connection with `to_regclass`): the same
//!   name on a table of ANOTHER schema is not a leftover of this migration (it used to make the down drop the VALID index and every
//!   start fail). A script whose `ON` clause cannot be read falls back to the name alone.
//!   **A build of the SAME name by another session that is still running (QC-4, documented, not changed):** it is an INVALID index of the
//!   migration's name, so the check cannot tell it from a leftover; the start runs the migration's down (`DROP INDEX CONCURRENTLY IF EXISTS`),
//!   which waits behind that build for `lock_timeout` and then FAILS the start ("canceling statement due to lock timeout"). The other build
//!   is not broken (it ends VALID), nothing is recorded over an INVALID index, and the next start finds the VALID index and records the
//!   migration. "Left alone" above holds for other NAMES only; `pg_stat_progress_create_index` would tell a running build from a leftover.
//!   **What bounds a build:** the waits of a `CONCURRENTLY` build for older transactions and snapshots are LOCK waits, each ended by
//!   `lock_timeout` (120 s in production), and the statement as a whole by `statement_timeout` (300 s): a report or an
//!   idle-in-transaction session older than 120 s anywhere in the database stops the start of every replica (each restart retries) until it
//!   ends. The owner-run script had no such limit.
//! * **A `down.sql` run BY HAND leaves the migration recorded (S-RAW-1c, QB-7).** `psql -v ON_ERROR_STOP=1 -f down.sql` of 04, 05, 07 or 09
//!   drops the index (the function) and nothing else: `__diesel_schema_migrations` still lists the version, so the next start applies
//!   nothing and the index stays missing. THE REMEDY, as the owner role, after the down: `DELETE FROM __diesel_schema_migrations WHERE
//!   version = '<the 14 digits of the directory>'` (for example `'00000000000004'`), then start a replica: the migrator applies that
//!   migration again (the `IF NOT EXISTS` build is the old index again). The downs of 02, 03, 06 and 08 are their own `BEGIN .. COMMIT`,
//!   take a block of the BASELINE away and forget the baseline's record, so the next start applies the baseline again and the schema is
//!   whole (measured by the S-RAW-1b QA); the facility's own revert (the tests, the tools) forgets the version itself.
//! * **A killed migrator (QF-2).** `kill -9` closes the socket; a server backend that is inside a long statement (a `CONCURRENTLY` build
//!   waits for older snapshots for as long as they last, `pg_sleep`, a big build) does not look at the socket and keeps the session, and with
//!   it the session lock, until the statement ends: 30 s in the QA's lab, up to `statement_timeout`. The run therefore sets
//!   `client_connection_check_interval` ([`CLIENT_CHECK_INTERVAL`]) on its connection: the server then checks the socket of a running
//!   statement every interval and ends the session when the client is gone (PostgreSQL 14 or later, Linux; where the server refuses the
//!   setting it is skipped and the old bound stays). The bound is measured in the adapter's test `a_killed_migrator_...`.
//! * **A direct connection is required (QF-5; S-RAW-1c, QB-2).** The run uses a session advisory lock, session settings and named prepared
//!   statements; a transaction- or statement-mode pooler (PgBouncer `pool_mode = transaction` or `statement`) in between breaks all three
//!   (the S-RAW-1b QA measured a pool of one passing unseen with four settings left on the shared server connection, and, with more server
//!   connections, a session lock stranded on an idle one by every refusal). The S-RAW-1b detector watched ONE connection, which sees nothing
//!   when the pooler has one server connection. Now [`prove_direct`] opens a SECOND connection of the migrator before anything is set and asks
//!   both for their backend in an order that two statements of one client follow one another ([`PROBE_ORDER`]): direct means each connection
//!   ran every statement on ONE backend and the two backends differ. It works the same against PgBouncer 1.18 to 1.26 in transaction and in
//!   statement mode (nothing in it reads the pooler: only `pg_backend_pid()`), and a statement that the pooler cannot serve (a named prepared
//!   statement that is not there, on a PgBouncer that does not track them) is a refusal with the pooler named. The refusal is
//!   [`MigrateError::Pooler`] (not [`MigrateError::Lock`]: nothing waited for a lock), returned BEFORE a setting is made or the lock is taken.
//!   Every poll of the lock asks for the lock and the backend in one statement and refuses at once when it is not the proven one.
//!   **What it cannot see:** a pooler that gives each client a server connection of its own for the client's life (session mode, or a pooler
//!   that pins on `SET`: the run is then as safe as on a direct connection, and the four settings are put back at the end); a proxy that
//!   routes the two connections to different servers by something other than load; and a server or pooler that refuses or never answers the
//!   second connection (a connection limit, a session-mode pooler with ONE server connection) is refused too, as a failed connect with the
//!   probe named. The deployment must give the migrator the direct database address (today's stack does; a pooler needs a separate direct
//!   connection string for the schema step, which is a later, deliberate change).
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

use std::any::Any;
use std::collections::BTreeMap;
use std::fmt;
use std::time::{Duration, Instant};

use diesel::QueryResult;
use diesel::connection::BoxableConnection;
use diesel::migration::{Migration, MigrationMetadata, MigrationName, MigrationSource};
use diesel::pg::Pg;
use diesel_async::async_connection_wrapper::AsyncConnectionWrapper;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use diesel_migrations::{EmbeddedMigrations, MigrationHarness, embed_migrations};

use crate::call::FirstRow;
use crate::config::normalize_connection_string;
use crate::functions::{
    hashtextextended, pg_advisory_unlock, pg_backend_pid, pg_try_advisory_lock, set_config,
};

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

// NO SQL function is declared in this file (VEZHA-29 S-RAW-0f): the lock functions (`hashtextextended`, `pg_try_advisory_lock`,
// `pg_advisory_unlock`), the probe's `pg_backend_pid` and `set_config` (a NULL value is the RESET of [`reset_session_limits`], with
// `is_local = false` the setting lasts for the session) are the shared library's (`crate::functions`), and the two catalogue tables of
// the INVALID-index read are `crate::catalog`'s. This module holds no `define_sql_function!`, so it is no binding module.

/// The session settings of the run's connection, by name: the three of [`MigrationLimits::settings`] and the connection check.
const SESSION_SETTINGS: [&str; 4] = [
    "lock_timeout",
    "statement_timeout",
    "idle_in_transaction_session_timeout",
    "client_connection_check_interval",
];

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
    /// The connection is not proven to be a DIRECT one (S-RAW-1c, QB-2): something between the migrator and the database hands the
    /// connection to another server backend, or two connections of the migrator to the same one (a transaction- or statement-mode
    /// pooler). Refused BEFORE any session setting is made and BEFORE the lock is taken: nothing is left behind on the server.
    Pooler(String),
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
            Self::Pooler(m) => write!(f, "the schema step needs a direct connection: {m}"),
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
    let mut conn = establish(dial, limits.connect).await?;

    // S-RAW-1c, QB-2 (a): the connection is proven to be a DIRECT one BEFORE anything is set on it and BEFORE the lock is taken. A
    // refusal here leaves nothing on the server: no session setting on a shared server connection, no session lock on a pooled one.
    let backend = prove_direct(dial, &mut conn, limits.connect).await?;

    // From here on the connection is the run's own (it is the one backend of `backend` until it is closed): the server enforces the
    // bounds whatever the client does. Every path out of the run puts the four settings back (QB-2 (b): defence in depth for a pooler
    // the probe cannot see; on a direct connection the close of the connection does it anyway).
    if let Err(e) = set_session_limits(&mut conn, limits).await {
        reset_session_limits(&mut conn).await;
        return Err(e);
    }

    // ONE lock for the whole run: the migrations are applied one at a time by one process of the stack
    if let Err(e) = take_lock(&mut conn, lock_name, limits.lock_timeout, backend).await {
        reset_session_limits(&mut conn).await;
        return Err(e);
    }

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
    release_lock(&mut conn, lock_name).await;
    reset_session_limits(&mut conn).await;
    result
}

/// The TCP connect, the handshake and the authentication, bounded.
async fn establish(dial: &str, bound: Duration) -> Result<AsyncPgConnection, MigrateError> {
    match tokio::time::timeout(bound, AsyncPgConnection::establish(dial)).await {
        Err(_) => Err(MigrateError::ConnectTimeout(bound)),
        // a pooler that does not track prepared statements (PgBouncer before 1.21) fails the statements diesel-async runs while it
        // connects: that is the pooler's refusal, and says so (the 1.18 lab: `prepared statement "s28" does not exist`)
        Ok(Err(e)) if e.to_string().contains("prepared statement") => {
            Err(MigrateError::Pooler(pooler_hint(e.to_string())))
        }
        Ok(Err(e)) => Err(MigrateError::Connect(e.to_string())),
        Ok(Ok(conn)) => Ok(conn),
    }
}

/// The session settings of the run (QF-2 and the S-RAW-1 bounds): the server enforces them on THIS connection from here on. They are
/// SESSION settings on purpose and they are set only after [`prove_direct`]: a `CREATE INDEX CONCURRENTLY` cannot run in a transaction,
/// so `SET LOCAL` cannot carry its bounds, and a session setting on a connection that a pooler shares with other clients would stay on
/// the shared server connection (S-RAW-1b QA, QB-2: a later client read the run's `1min / 30s / 1min / 2s`).
async fn set_session_limits(
    conn: &mut AsyncPgConnection,
    limits: &MigrationLimits,
) -> Result<(), MigrateError> {
    let [(n1, v1), (n2, v2), (n3, v3)] = limits.settings();
    diesel::select((
        set_config(n1, Some(v1), false),
        set_config(n2, Some(v2), false),
        set_config(n3, Some(v3), false),
    ))
    .execute(conn)
    .await
    .map_err(|e| MigrateError::Limits(pooler_hint(e.to_string())))?;
    // QF-2: the server looks at the socket of a RUNNING statement too, so a killed migrator does not keep the lock until its statement ends.
    // Best effort: a server that refuses it (an older one, a platform without POLLRDHUP) leaves the old bound.
    if let Err(e) = diesel::select(set_config(
        SESSION_SETTINGS[3],
        Some(CLIENT_CHECK_INTERVAL.as_millis().to_string()),
        false,
    ))
    .execute(conn)
    .await
    {
        tracing::debug!(error = %e, "the server did not take client_connection_check_interval; a killed migrator keeps the lock until its statement ends");
    }
    Ok(())
}

/// Puts the four session settings of the run back to their defaults (a NULL `set_config`: `RESET`). Best effort and silent when it fails:
/// the connection is closed next, which ends a session on a direct connection.
async fn reset_session_limits(conn: &mut AsyncPgConnection) {
    if let Err(e) = diesel::select((
        set_config(SESSION_SETTINGS[0], None::<String>, false),
        set_config(SESSION_SETTINGS[1], None::<String>, false),
        set_config(SESSION_SETTINGS[2], None::<String>, false),
    ))
    .execute(conn)
    .await
    {
        tracing::debug!(error = %e, "could not put the migration session limits back; closing the connection ends the session");
    }
    // the connection check is a separate statement: a server that never took it (QF-2) refuses its reset too
    let _ = diesel::select(set_config(SESSION_SETTINGS[3], None::<String>, false))
        .execute(conn)
        .await;
}

/// Releases the start-up lock at the end of the run.
async fn release_lock(conn: &mut AsyncPgConnection, lock_name: &str) {
    match diesel::select(pg_advisory_unlock(hashtextextended(lock_name, 0i64)))
        .first_row::<bool>(conn)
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
        // QB-8: what makes a migration a CONCURRENTLY index migration is what its `up` script DOES (it builds an index with
        // `CREATE INDEX CONCURRENTLY`, outside a transaction), never what its directory is called
        let indexes = if migration.metadata().run_in_transaction() {
            Vec::new()
        } else {
            indexes_of(&*migration)
        };
        let outcome = if indexes.is_empty() {
            wrapper.run_migration(&*migration)
        } else {
            // QF-2: outside a transaction nothing undoes a half-done build; the check does, and keeps it out of the record
            wrapper.run_migration(&Checked {
                migration: &*migration,
                own: indexes,
            })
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

/// Waits for the start-up lock by POLLING (QF-1): one autocommit statement per [`LOCK_POLL_INTERVAL`], so that the waiting session
/// holds no transaction and no snapshot between two polls (and none for longer than one statement during a poll). The wait ends with the
/// lock, or with the words of the server's own lock timeout when `wait` is over.
///
/// Each poll asks for the lock AND for the backend it ran on, in ONE statement (S-RAW-1c, QB-2 (c)): when that backend is not the one
/// [`prove_direct`] saw, the run is refused at once, and a lock the poll took on that other backend is given back (best effort: the
/// connection that would have to do it is the one that moved). The probe makes this unreachable on a connection that is direct; it is
/// what keeps a pooler that looked direct at the probe from being waited on for the whole `lock_timeout`.
async fn take_lock(
    conn: &mut AsyncPgConnection,
    lock_name: &str,
    wait: Duration,
    backend: i32,
) -> Result<(), MigrateError> {
    let started = Instant::now();
    loop {
        let (held, on) = diesel::select((
            pg_try_advisory_lock(hashtextextended(lock_name, 0i64)),
            pg_backend_pid(),
        ))
        .first_row::<(bool, i32)>(conn)
        .await
        .map_err(|e| MigrateError::Lock(pooler_hint(e.to_string())))?;
        if on != backend {
            if held {
                let _ = diesel::select(pg_advisory_unlock(hashtextextended(lock_name, 0i64)))
                    .first_row::<bool>(conn)
                    .await;
            }
            return check_same_backend(backend, on);
        }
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

/// The two connections of the probe are two clients of ONE server each; this is the question the probe asks of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    First,
    Second,
}

/// The order of the probe statements. NOT alternating: `First, Second, First, Second, ..` would look like two stable connections behind a
/// pooler that serves two server connections round-robin (each client always gets the same one); two statements in a row of the same client
/// meet the next server connection of such a pooler, and the pair after them meet it again.
const PROBE_ORDER: [Side; 6] = [
    Side::First,
    Side::First,
    Side::Second,
    Side::Second,
    Side::First,
    Side::Second,
];

/// What the probe asks a connection: the server backend its next statement runs in. A trait so that the decision is tested with the
/// connections of a pooler that is made of code (`tests` below) as well as with the real ones.
trait PidSource {
    async fn backend_pid(&mut self) -> Result<i32, String>;
}

impl PidSource for AsyncPgConnection {
    async fn backend_pid(&mut self) -> Result<i32, String> {
        diesel::select(pg_backend_pid())
            .first_row::<i32>(self)
            .await
            .map_err(|e| e.to_string())
    }
}

/// Why the probe did not prove the connection direct.
#[derive(Debug, PartialEq, Eq)]
enum ProbeFailure {
    /// A probe statement itself failed (the text is the server's, or the client's).
    Statement(String),
    /// The pids say the connections are shared (the text says how).
    Shared(String),
}

/// S-RAW-1c, QB-2 (a): proves, BEFORE any `SET` and BEFORE the lock, that `first` is a connection to ONE server backend that no other
/// client of the migrator shares. A second connection of the migrator is opened for the moment of the probe (and closed after it):
/// a pooler in transaction or statement mode multiplexes the two on the server connections it has, and a pooler with ONE server
/// connection gives both the same backend, which no run of statements on a SINGLE connection can show (the S-RAW-1b detector compared a
/// connection with itself and passed a pool of one).
///
/// What it cannot see, said once: a pooler that gives every client a server connection of its own for the life of the client (it is
/// then as safe as a direct connection for the run: the settings and the lock stay on that connection, and the pooler's own reset at the
/// client's end puts them back, which `reset_session_limits` also does); a session-mode pooler (the same); a proxy that routes the two
/// connections to different servers by something other than load (the run would be against whichever server `first` is on). A role or
/// server that refuses the second connection is refused too (the schema step needs two connections for a moment), as a pooler that
/// refuses it.
async fn prove_direct(
    dial: &str,
    first: &mut AsyncPgConnection,
    bound: Duration,
) -> Result<i32, MigrateError> {
    let mut second = establish(dial, bound).await.map_err(|e| {
        let why = match e {
            MigrateError::Connect(m) => m,
            MigrateError::ConnectTimeout(d) => format!("timed out after {d:?} connecting"),
            other => return other,
        };
        MigrateError::Connect(format!(
            "{why} (the second connection of the probe that proves the connection direct: the schema step opens two connections for a moment; a server at its connection limit, or a pooler with ONE server connection that holds it for the first connection's session, cannot serve it)"
        ))
    })?;
    let verdict = probe_backends(first, &mut second).await;
    drop(second);
    match verdict {
        Ok(backend) => Ok(backend),
        Err(ProbeFailure::Shared(text)) => Err(MigrateError::Pooler(text)),
        Err(ProbeFailure::Statement(text)) if text.contains("prepared statement") => {
            Err(MigrateError::Pooler(pooler_hint(text)))
        }
        Err(ProbeFailure::Statement(text)) => Err(MigrateError::Connect(text)),
    }
}

/// Runs [`PROBE_ORDER`] over the two connections and judges the answers: the pid of `first`.
async fn probe_backends<P: PidSource>(first: &mut P, second: &mut P) -> Result<i32, ProbeFailure> {
    probe_backends_in(&PROBE_ORDER, first, second).await
}

/// [`probe_backends`] over an order of the statements (the tests show why [`PROBE_ORDER`] is the one it is).
async fn probe_backends_in<P: PidSource>(
    order: &[Side],
    first: &mut P,
    second: &mut P,
) -> Result<i32, ProbeFailure> {
    let mut seen: [Vec<i32>; 2] = [Vec::new(), Vec::new()];
    for side in order.iter().copied() {
        let (source, slot) = match side {
            Side::First => (&mut *first, 0),
            Side::Second => (&mut *second, 1),
        };
        seen[slot].push(
            source
                .backend_pid()
                .await
                .map_err(ProbeFailure::Statement)?,
        );
    }
    judge_probe(&seen)
}

/// The verdict of the pids the two connections of the probe saw, in the order of [`PROBE_ORDER`]: direct when each connection ran every
/// statement on ONE backend and the two backends differ.
fn judge_probe(seen: &[Vec<i32>; 2]) -> Result<i32, ProbeFailure> {
    for (which, pids) in ["first", "second"].into_iter().zip(seen) {
        if pids.iter().any(|pid| *pid != pids[0]) {
            return Err(ProbeFailure::Shared(format!(
                "the {which} connection of the migrator ran on server backends {pids:?} in turn: a connection pooler in transaction or statement mode is \
                 between the migrator and the database; the schema step holds a session lock and session settings and needs a direct connection"
            )));
        }
    }
    if seen[0][0] == seen[1][0] {
        return Err(ProbeFailure::Shared(format!(
            "two connections of the migrator ran on ONE server backend ({}): a connection pooler (a pool of one server connection, in \
             transaction or statement mode) is between the migrator and the database; the schema step holds a session lock and session \
             settings and needs a direct connection",
            seen[0][0]
        )));
    }
    Ok(seen[0][0])
}

/// The check of a poll of [`take_lock`] (QF-5, kept): the session lock, the session settings and the prepared statements of the run are
/// bound to ONE server backend. When the backend of a poll is not the one the probe saw, something between the migrator and the database
/// hands the connection to another backend, and the run must not go on: its lock would be held by a connection nobody is using.
fn check_same_backend(before: i32, after: i32) -> Result<(), MigrateError> {
    if before == after {
        return Ok(());
    }
    Err(MigrateError::Pooler(format!(
        "the connection changed server backend ({before} -> {after}) between two statements: a connection pooler in transaction mode is between the \
         migrator and the database; the schema step holds a session lock and session settings and needs a direct connection"
    )))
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

/// The longest identifier the server keeps, in BYTES (`NAMEDATALEN - 1`): a longer name is cut at a character boundary
/// (`truncate_identifier`, `pg_mbcliplen`), quoted or not, and the relation is created under the cut name.
const MAX_IDENTIFIER_BYTES: usize = 63;

/// The server's cut of an identifier: at most [`MAX_IDENTIFIER_BYTES`] bytes, never inside a character.
fn clip_identifier(mut name: String) -> String {
    if name.len() > MAX_IDENTIFIER_BYTES {
        let mut end = MAX_IDENTIFIER_BYTES;
        while !name.is_char_boundary(end) {
            end -= 1;
        }
        name.truncate(end);
    }
    name
}

/// An UNQUOTED identifier as the server reads it (`downcase_identifier`): ASCII letters fold to lower case and every other character, a
/// non-ASCII capital included, stays as written (the server's encoding is UTF-8: a single-byte encoding folds by locale), then the cut.
fn fold_identifier(word: &str) -> String {
    clip_identifier(word.to_ascii_lowercase())
}

/// The characters of an identifier as the server's scanner reads them: ASCII letters and digits, `_`, `$`, and EVERY non-ASCII character
/// (`ident_cont` is `[A-Za-z\200-\377_0-9\$]`).
fn identifier_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '$' || !c.is_ascii()
}

/// The text of a `U&"..."` identifier with its default escapes decoded (`\\`, `\XXXX`, `\+XXXXXX`); `None` for an escape that is not one
/// (the server refuses it too, and the migration fails at its own statement).
fn decode_unicode_escapes(text: &str) -> Option<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != '\\' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        let (digits, skip) = if chars.get(i + 1) == Some(&'\\') {
            out.push('\\');
            i += 2;
            continue;
        } else if chars.get(i + 1) == Some(&'+') {
            (chars.get(i + 2..i + 8)?, 8)
        } else {
            (chars.get(i + 1..i + 5)?, 5)
        };
        let code = u32::from_str_radix(&digits.iter().collect::<String>(), 16).ok()?;
        out.push(char::from_u32(code)?);
        i += skip;
    }
    Some(out)
}

/// An index that a script builds with `CREATE [UNIQUE] INDEX CONCURRENTLY`, as the SERVER names it (see [`concurrent_indexes`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltIndex {
    /// The name the index gets: unquoted names ASCII-folded to lower case, quoted ones as written, both cut to 63 bytes.
    pub name: String,
    /// The schema of the table in `ON [ONLY] [schema.]table`, when the script qualifies it (by the same rules).
    pub table_schema: Option<String>,
    /// The table in `ON [ONLY] [schema.]table` (by the same rules); `None` when the clause cannot be read.
    pub table: Option<String>,
}

/// The names of the indexes a script builds with `CREATE [UNIQUE] INDEX CONCURRENTLY [IF NOT EXISTS] <name>`: [`concurrent_indexes`]
/// without the table. (S-RAW-1c, QB-1.)
pub fn concurrent_index_names(sql: &str) -> Vec<String> {
    concurrent_indexes(sql)
        .into_iter()
        .map(|index| index.name)
        .collect()
}

/// The indexes a script builds with `CREATE [UNIQUE] INDEX CONCURRENTLY [IF NOT EXISTS] <name> ON [ONLY] [schema.]table` (S-RAW-1c,
/// QB-1; S-RAW-0f, QC-2), read the way the SERVER reads the text:
///
/// * comments (`--`, and `/* .. */` NESTED), string literals (`'..'` with `''`, `E'..'` with backslash escapes) and dollar-quoted strings
///   (`$$..$$`, `$tag$..$tag$`) are skipped;
/// * an UNQUOTED identifier folds ASCII letters only (a non-ASCII capital stays: `Ünï` is not `ünï` in a UTF-8 database), a QUOTED one
///   (`".."`, `""` for a quote, `U&".."` with its escapes decoded) keeps its case;
/// * every identifier, quoted or not, is cut to 63 BYTES at a character boundary, which is the name the relation is created under;
/// * a schema qualification of the NAME is dropped (the catalogue is read by name and table), the schema of the TABLE is kept.
///
/// An index without a name of its own (`.. CONCURRENTLY ON t (..)`) is not listed: the server picks its name, the script does not say it.
/// The reading assumes `standard_conforming_strings = on` (the default since 9.1) and a UTF-8 database; a script that rests on anything
/// else is outside it.
pub fn concurrent_indexes(sql: &str) -> Vec<BuiltIndex> {
    #[derive(Debug, PartialEq)]
    enum Token {
        Word(String),
        Quoted(String),
        Dot,
        Other,
    }
    let chars: Vec<char> = sql.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if c == '-' && next == Some('-') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && next == Some('*') {
            // block comments NEST
            let mut depth = 1;
            i += 2;
            while i < chars.len() && depth > 0 {
                if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
        } else if c == '\'' {
            // `E'..'` is the one string form with backslash escapes
            let escapes = i >= 1
                && matches!(chars[i - 1], 'e' | 'E')
                && (i < 2 || !identifier_char(chars[i - 2]));
            i += 1;
            while i < chars.len() {
                if escapes && chars[i] == '\\' {
                    i += 2;
                    continue;
                }
                if chars[i] == '\'' {
                    if chars.get(i + 1) == Some(&'\'') {
                        i += 2;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            i += 1;
            tokens.push(Token::Other);
        } else if c == '"' {
            // `U&"..."`: the `U` and the `&` were read as a word and an operator just before
            let unicode = i >= 2
                && chars[i - 1] == '&'
                && matches!(chars[i - 2], 'u' | 'U')
                && (i < 3 || !identifier_char(chars[i - 3]));
            let mut text = String::new();
            i += 1;
            while i < chars.len() {
                if chars[i] == '"' {
                    if chars.get(i + 1) == Some(&'"') {
                        text.push('"');
                        i += 2;
                        continue;
                    }
                    break;
                }
                text.push(chars[i]);
                i += 1;
            }
            i += 1;
            let text = if unicode {
                tokens.pop();
                tokens.pop();
                decode_unicode_escapes(&text)
            } else {
                Some(text)
            };
            tokens.push(match text {
                Some(text) => Token::Quoted(clip_identifier(text)),
                None => Token::Other,
            });
        } else if c == '$' && !(i > 0 && identifier_char(chars[i - 1])) {
            // a dollar-quoted string `$tag$ .. $tag$` (the tag may be empty); `$1` is a parameter
            let mut j = i + 1;
            while j < chars.len()
                && (chars[j].is_ascii_alphanumeric() || chars[j] == '_' || !chars[j].is_ascii())
                && !(j == i + 1 && chars[j].is_ascii_digit())
            {
                j += 1;
            }
            if chars.get(j) == Some(&'$') {
                let tag: Vec<char> = chars[i..=j].to_vec();
                let mut k = j + 1;
                while k < chars.len() && chars[k..].get(..tag.len()) != Some(&tag[..]) {
                    k += 1;
                }
                i = (k + tag.len()).min(chars.len());
                tokens.push(Token::Other);
            } else {
                tokens.push(Token::Other);
                i += 1;
            }
        } else if identifier_char(c) {
            let start = i;
            while i < chars.len() && identifier_char(chars[i]) {
                i += 1;
            }
            tokens.push(Token::Word(fold_identifier(
                &chars[start..i].iter().collect::<String>(),
            )));
        } else if c.is_ascii_whitespace() || c == '\x0B' {
            i += 1;
        } else {
            tokens.push(if c == '.' { Token::Dot } else { Token::Other });
            i += 1;
        }
    }
    let word = |at: usize, text: &str| matches!(tokens.get(at), Some(Token::Word(w)) if w == text);
    // `a`, `a.b`, `"a"."b"` from `at`: the identifiers of the dotted chain and the index after it. A bare `on` that opens the chain is the
    // keyword of an unnamed build, not a name (`first`).
    let chain = |mut at: usize, first: bool| -> (Vec<String>, usize) {
        let mut parts: Vec<String> = Vec::new();
        loop {
            match tokens.get(at) {
                Some(Token::Word(w)) if !(first && parts.is_empty() && w == "on") => {
                    parts.push(w.clone())
                }
                Some(Token::Quoted(q)) => parts.push(q.clone()),
                _ => break,
            }
            at += 1;
            if matches!(tokens.get(at), Some(Token::Dot)) {
                at += 1;
            } else {
                break;
            }
        }
        (parts, at)
    };
    let mut built = Vec::new();
    let mut at = 0;
    while at < tokens.len() {
        if !word(at, "create") {
            at += 1;
            continue;
        }
        let mut k = at + 1;
        if word(k, "unique") {
            k += 1;
        }
        if !(word(k, "index") && word(k + 1, "concurrently")) {
            at += 1;
            continue;
        }
        k += 2;
        if word(k, "if") && word(k + 1, "not") && word(k + 2, "exists") {
            k += 3;
        }
        // `name`, `schema.name`, `"name"`, `schema."name"`: the last identifier of the dotted chain
        let (name, after_name) = chain(k, true);
        k = after_name;
        let Some(name) = name.last().cloned() else {
            at = k.max(at + 1);
            continue;
        };
        // `ON [ONLY] [schema.]table`: the schema is the identifier before the table's (a catalogue qualification is not read)
        let (mut table_schema, mut table) = (None, None);
        if word(k, "on") {
            k += 1;
            if word(k, "only") {
                k += 1;
            }
            let (parts, after_table) = chain(k, false);
            k = after_table;
            if let Some(last) = parts.last() {
                table = Some(last.clone());
                if parts.len() >= 2 {
                    table_schema = Some(parts[parts.len() - 2].clone());
                }
            }
        }
        built.push(BuiltIndex {
            name,
            table_schema,
            table,
        });
        at = k.max(at + 1);
    }
    built
}

/// What the `up` script of `migration` builds with `CREATE INDEX CONCURRENTLY`, read from the script itself: the migration is RUN against
/// a connection that only records the text it is given (a migration of diesel hands its script to `batch_execute`), and the indexes are
/// those of [`concurrent_indexes`]. Empty when it builds none, or when it will not run against the recorder.
fn indexes_of(migration: &dyn Migration<Pg>) -> Vec<BuiltIndex> {
    let mut recorder = Recorder::default();
    if migration.run(&mut recorder).is_err() {
        return Vec::new();
    }
    recorder
        .scripts
        .iter()
        .flat_map(|script| concurrent_indexes(script))
        .collect()
}

/// A connection that executes NOTHING and keeps the text of every script it is given: the one implementation of diesel's
/// `SimpleConnection` (the trait whose `batch_execute` runs a SQL string) that the adapter's production code holds. `BoxableConnection`, the
/// type `Migration::run` takes, has `SimpleConnection` as a supertrait, so a migration cannot be read without a type that implements it.
///
/// WHY THIS IS NOT RAW SQL (VEZHA-29 S-RAW-0f, TESTING.md): the body below stores the text in a `Vec` and returns; no connection, no
/// socket, no store is behind it, and no function of this crate calls `batch_execute` on a real connection. The impl is the ONE place the
/// arch gate lets the name `SimpleConnection` stand in production code: `ci/arch/architecture.toml` `[[inert_connection_impl]]` pins it by
/// file, type and a hash of its tokens, so a body that does anything else (or a second impl) is a finding again. The path is written in
/// full on purpose: there is no `use` of the trait, so `.batch_execute(..)` cannot be called anywhere in this file.
#[derive(Default)]
struct Recorder {
    scripts: Vec<String>,
}

impl diesel::connection::SimpleConnection for Recorder {
    fn batch_execute(&mut self, query: &str) -> QueryResult<()> {
        self.scripts.push(query.to_string());
        Ok(())
    }
}

impl BoxableConnection<Pg> for Recorder {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

/// A migration that runs outside a transaction and builds an index with `CREATE INDEX CONCURRENTLY`, checked (QF-2). See the module
/// documentation. `own` are the indexes its `up` script creates ([`indexes_of`]): the check looks at those and at no other index.
struct Checked<'a> {
    migration: &'a dyn Migration<Pg>,
    own: Vec<BuiltIndex>,
}

impl Checked<'_> {
    /// The INVALID indexes of the database that are this migration's OWN (object id -> name): one that carries a name the migration creates
    /// AND is an index OF the table its script builds it on (S-RAW-0f, QC-3). The table is what `ON [ONLY] [schema.]table` resolves to on
    /// the run's connection (the schema of the script, else the search path: the schema the index is created in and the one its unqualified
    /// `DROP INDEX` finds). An INVALID index of the same name on a table of ANOTHER schema is not a leftover of this migration: the
    /// down would drop its VALID index (or, with a schema, fail), and the start would fail for as long as the foreign index exists. A
    /// script whose `ON` clause cannot be read falls back to the name alone (the check then errs on the side of looking).
    fn own_invalid(
        &self,
        wrapper: &mut AsyncConnectionWrapper<AsyncPgConnection>,
    ) -> diesel::migration::Result<BTreeMap<u32, String>> {
        let read = |e: diesel::result::Error| {
            format!("could not read the INVALID indexes of the database: {e}")
        };
        let all = invalid::invalid_indexes(wrapper).map_err(read)?;
        let mut own = BTreeMap::new();
        for built in &self.own {
            let named: Vec<_> = all
                .iter()
                .filter(|(_, index)| index.name == built.name)
                .collect();
            if named.is_empty() {
                continue;
            }
            let table = match &built.table {
                Some(table) => Some(
                    invalid::table_oid(wrapper, built.table_schema.as_deref(), table)
                        .map_err(read)?,
                ),
                None => None,
            };
            for (oid, index) in named {
                let of_the_table = match table {
                    None => true,
                    Some(resolved) => resolved == Some(index.table),
                };
                if of_the_table {
                    own.insert(*oid, index.name.clone());
                }
            }
        }
        Ok(own)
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
        // S-RAW-1c, QB-1: ONLY an INVALID index under a name this migration creates is its own leftover (a killed or failed earlier build
        // of it). Its `down.sql` (a `DROP INDEX CONCURRENTLY IF EXISTS` of that very name) clears it, and the build below starts clean.
        // An INVALID index of ANY OTHER name (the owner-run one-open runbook that found duplicates, a CONCURRENTLY build of another
        // session that is still running) is not this migration's business and is left alone; an index of this migration's name that is
        // VALID is never touched (the first start of this facility on a production database finds 04, 05 and 07 built and valid).
        let leftover = self.own_invalid(wrapper)?;
        if !leftover.is_empty() {
            tracing::warn!(
                migration = %self.migration.name(),
                indexes = %Self::names(&leftover),
                "an INVALID index of this CONCURRENTLY migration's own name is there before its build: running its down script first so the leftover is not taken for the index"
            );
            self.migration.revert(&mut *wrapper)?;
        }
        let ran = self.migration.run(&mut *wrapper);
        let after = self.own_invalid(wrapper);
        let fresh = match &after {
            Ok(own) => own.clone(),
            Err(_) => BTreeMap::new(),
        };
        if !fresh.is_empty() {
            let dropped = match self.migration.revert(&mut *wrapper) {
                Ok(()) => "dropped by the migration's down script".to_string(),
                Err(e) => format!(
                    "NOT dropped (the down script failed: {e}); the next start drops it before it builds again"
                ),
            };
            let cause = match ran {
                Ok(()) => "the statement finished but left the index INVALID".to_string(),
                Err(e) => e.to_string(),
            };
            return Err(format!(
                "{cause} (the index {} is INVALID after the build: {dropped}; the migration is not recorded and runs again at the next start)",
                Self::names(&fresh)
            )
            .into());
        }
        // nothing of this migration's is INVALID: the statement's own verdict stands (an error is the server's words, untouched), and when
        // the second read failed too (the connection is gone, QB-6) the statement's words come FIRST and the read's after them
        match (ran, after) {
            (ran, Ok(_)) => ran,
            (Ok(()), Err(read)) => Err(read),
            (Err(statement), Err(read)) => Err(format!(
                "{statement} (and the INVALID indexes could not be read afterwards, so a leftover of this migration is not ruled out: {read}; the next start drops an INVALID index of this migration's own name before it builds again)"
            )
            .into()),
        }
    }

    fn revert(&self, conn: &mut dyn BoxableConnection<Pg>) -> diesel::migration::Result<()> {
        self.migration.revert(conn)
    }

    fn metadata(&self) -> &dyn MigrationMetadata {
        self.migration.metadata()
    }

    fn name(&self) -> &dyn MigrationName {
        self.migration.name()
    }
}

/// The read of the INVALID indexes, on the facility's blocking connection (the typed query builder, no SQL text). The two catalogue
/// tables are `crate::catalog`'s (S-RAW-2): `pg_index.indisvalid` of every index and its name from `pg_class`.
mod invalid {
    use std::collections::BTreeMap;

    use diesel::prelude::*;
    use diesel_async::AsyncPgConnection;
    use diesel_async::async_connection_wrapper::AsyncConnectionWrapper;

    use crate::catalog::{pg_class, pg_index};
    use crate::functions::to_regclass;

    /// An INVALID index: its name and the table it is an index OF (`pg_index.indrelid`).
    pub(super) struct InvalidIndex {
        pub(super) name: String,
        pub(super) table: u32,
    }

    /// The INVALID indexes of the database (object id -> name and table): what a cancelled or failed `CREATE INDEX CONCURRENTLY` leaves.
    pub(super) fn invalid_indexes(
        conn: &mut AsyncConnectionWrapper<AsyncPgConnection>,
    ) -> QueryResult<BTreeMap<u32, InvalidIndex>> {
        let rows: Vec<(u32, String, u32)> = pg_index::table
            .inner_join(pg_class::table.on(pg_class::oid.eq(pg_index::indexrelid)))
            .filter(pg_index::indisvalid.eq(false))
            .select((pg_index::indexrelid, pg_class::relname, pg_index::indrelid))
            .load(conn)?;
        Ok(rows
            .into_iter()
            .map(|(oid, name, table)| (oid, InvalidIndex { name, table }))
            .collect())
    }

    /// The identifier as `to_regclass` reads it: always double-quoted, so that the case and the characters the script gave are the ones
    /// looked up (the argument is a bound parameter; this is identifier SYNTAX inside a value, never SQL text).
    fn quoted(identifier: &str) -> String {
        format!("\"{}\"", identifier.replace('"', "\"\""))
    }

    /// The oid of the table `[schema.]table` names on this connection, or `None` when there is no such relation: `to_regclass`, the
    /// server's own resolution (the schema when the script gives one, the search path of the session when it does not).
    pub(super) fn table_oid(
        conn: &mut AsyncConnectionWrapper<AsyncPgConnection>,
        schema: Option<&str>,
        table: &str,
    ) -> QueryResult<Option<u32>> {
        let name = match schema {
            Some(schema) => format!("{}.{}", quoted(schema), quoted(table)),
            None => quoted(table),
        };
        // the whole answer, then its first row (the sync `get_result` leaves the rest of the cursor unread: S-RAW-12c); `NotFound` for none
        diesel::select(to_regclass(name))
            .load::<Option<u32>>(conn)?
            .into_iter()
            .next()
            .ok_or(diesel::result::Error::NotFound)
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
            matches!(&refused, MigrateError::Pooler(text) if text.contains("41 -> 57") && text.contains("pooler") && text.contains("direct connection")),
            "{refused}"
        );
        // every poll of the lock asks for its backend IN THE SAME STATEMENT and compares it with the one the probe saw
        let source = include_str!("migrator.rs").replace("\r\n", "\n");
        let poll = &source[source.find("async fn take_lock(").expect("take_lock")
            ..source.find("enum Side {").expect("Side")];
        assert!(poll.contains("pg_try_advisory_lock(hashtextextended(lock_name, 0i64)),\n            pg_backend_pid(),"));
        assert!(
            poll.contains("if on != backend {")
                && poll.contains("return check_same_backend(backend, on);")
        );
    }

    /// QB-2 (a), (b), (c) by the ORDER of the run: the connection is proven direct before ANY statement that sets, locks or migrates;
    /// the session settings are made after the proof and before the lock; every way out after them puts them back.
    #[test]
    fn the_run_proves_the_connection_direct_before_it_sets_anything_or_takes_the_lock() {
        let source = include_str!("migrator.rs").replace("\r\n", "\n");
        let run = &source[source.find("async fn run<S>").expect("run")
            ..source.find("async fn establish(").expect("establish")];
        let at = |needle: &str| {
            run.find(needle)
                .unwrap_or_else(|| panic!("`{needle}` in run"))
        };
        assert!(at("prove_direct(") < at("set_session_limits("));
        assert!(at("set_session_limits(") < at("take_lock("));
        assert!(at("take_lock(") < at("spawn_blocking"));
        assert!(at("spawn_blocking") < at("release_lock("));
        assert!(at("release_lock(") < at("reset_session_limits(&mut conn).await;\n    result"));
        // the proof compares TWO connections: the second is a connection of its own, and the verdict is the one of both (the S-RAW-1b
        // detector watched one connection and passed a pool of one)
        let proof = &source[source.find("async fn prove_direct(").expect("prove_direct")
            ..source
                .find("/// Runs [`PROBE_ORDER`] over the two connections")
                .expect("probe_backends")];
        assert!(proof.contains("establish(dial, bound)"));
        assert!(proof.contains("probe_backends(first, &mut second).await"));
        // nothing is asked of the connection before the proof except the proof itself, and a refusal returns through `?`
        let before_proof = &run[..at("prove_direct(")];
        assert!(!before_proof.contains("set_config") && !before_proof.contains("take_lock"));
        assert!(run.contains("prove_direct(dial, &mut conn, limits.connect).await?;"));
        // a failed set and a failed lock both reset before they return
        assert_eq!(
            run.matches("reset_session_limits(&mut conn).await;")
                .count(),
            3,
            "after a failed set, after a failed lock and at the end of the run"
        );
        // the four settings that are put back are the four that are set
        let names: Vec<&str> = limits().settings().iter().map(|(n, _)| *n).collect();
        assert_eq!(names, SESSION_SETTINGS[..3]);
        assert_eq!(SESSION_SETTINGS[3], "client_connection_check_interval");
    }

    /// A pooler made of code: every client has a number, every statement of every client is the `call`-th of the whole probe, and `rule`
    /// says which server backend it lands on.
    struct FakeClient {
        id: usize,
        calls: std::rc::Rc<std::cell::Cell<usize>>,
        rule: fn(usize, usize) -> Result<i32, String>,
    }

    impl PidSource for FakeClient {
        async fn backend_pid(&mut self) -> Result<i32, String> {
            let call = self.calls.get();
            self.calls.set(call + 1);
            (self.rule)(self.id, call)
        }
    }

    fn fakes(rule: fn(usize, usize) -> Result<i32, String>) -> (FakeClient, FakeClient) {
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        (
            FakeClient {
                id: 0,
                calls: calls.clone(),
                rule,
            },
            FakeClient { id: 1, calls, rule },
        )
    }

    fn shared(text: &str) -> bool {
        text.contains("pooler") && text.contains("direct connection")
    }

    #[tokio::test]
    async fn the_probe_proves_two_connections_that_each_stay_on_a_backend_of_their_own() {
        // a direct server: client n is always backend 100 + n
        let (mut a, mut b) = fakes(|client, _| Ok(100 + client as i32));
        assert_eq!(probe_backends(&mut a, &mut b).await, Ok(100));
    }

    #[tokio::test]
    async fn the_probe_refuses_a_pool_of_one_server_connection_which_one_connection_alone_cannot_show()
     {
        // QB-2 (a): ONE server connection under both clients: every statement of either lands on backend 7
        // (the S-RAW-1b detector watched ONE connection: here every statement of it ran on backend 7, a single stable backend, and it passed)
        let (mut a, mut b) = fakes(|_, _| Ok(7));
        let Err(ProbeFailure::Shared(text)) = probe_backends(&mut a, &mut b).await else {
            panic!("a pool of one is refused");
        };
        assert!(
            text.contains("ONE server backend (7)") && shared(&text),
            "{text}"
        );
        // the verdict of ONE connection's pids alone is "stable": the second connection is what shows the sharing
        assert_eq!(
            judge_probe(&[vec![7, 7, 7], vec![7, 7, 7]])
                .err()
                .map(|e| matches!(e, ProbeFailure::Shared(_))),
            Some(true)
        );
    }

    #[tokio::test]
    async fn the_probe_refuses_a_pooler_that_serves_two_server_connections_in_turn() {
        // a round robin of two server connections: statement n of the probe lands on backend 1 + n % 2
        let rule: fn(usize, usize) -> Result<i32, String> = |_, call| Ok(1 + (call % 2) as i32);
        let (mut a, mut b) = fakes(rule);
        let Err(ProbeFailure::Shared(text)) = probe_backends(&mut a, &mut b).await else {
            panic!("a round robin is refused");
        };
        assert!(text.contains("first connection") && shared(&text), "{text}");
        // ... which an ALTERNATING order would not have seen: each client would always meet the same backend, and the two differ
        let (mut a, mut b) = fakes(rule);
        let alternating = [
            Side::First,
            Side::Second,
            Side::First,
            Side::Second,
            Side::First,
            Side::Second,
        ];
        assert_eq!(
            probe_backends_in(&alternating, &mut a, &mut b).await,
            Ok(1),
            "this is why PROBE_ORDER puts two statements of one client in a row"
        );
    }

    #[tokio::test]
    async fn the_probe_refuses_a_client_that_moves_between_backends_and_one_that_does_not_answer() {
        // the first connection stays, the second moves
        let (mut a, mut b) =
            fakes(|client, call| Ok(if client == 0 { 10 } else { 20 + call as i32 }));
        let Err(ProbeFailure::Shared(text)) = probe_backends(&mut a, &mut b).await else {
            panic!("a connection that moves is refused");
        };
        assert!(
            text.contains("second connection") && shared(&text),
            "{text}"
        );
        // a statement that fails is the statement's failure, not a verdict
        let (mut a, mut b) = fakes(|client, _| {
            if client == 1 {
                Err("prepared statement \"s0\" does not exist".into())
            } else {
                Ok(5)
            }
        });
        assert!(matches!(
            probe_backends(&mut a, &mut b).await,
            Err(ProbeFailure::Statement(text)) if text.contains("prepared statement")
        ));
    }

    /// QB-2 (b) on a real server: the four settings are put on the connection and put back by the same code the run uses, and the
    /// server then answers what a fresh session answers.
    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn the_session_limits_are_set_and_then_put_back_to_what_a_fresh_session_has() {
        async fn read(conn: &mut AsyncPgConnection) -> Vec<String> {
            let mut values = Vec::new();
            for name in SESSION_SETTINGS {
                values.push(
                    diesel::select(crate::functions::current_setting(name))
                        .first_row::<String>(conn)
                        .await
                        .expect(name),
                );
            }
            values
        }
        let url = std::env::var("VEZHA_TEST_DATABASE_URL").expect("VEZHA_TEST_DATABASE_URL");
        let dial = normalize_connection_string(&url).expect("a usable string");
        let mut conn = AsyncPgConnection::establish(&dial).await.expect("connect");
        let fresh = read(&mut conn).await;
        set_session_limits(&mut conn, &limits()).await.expect("set");
        let set = read(&mut conn).await;
        assert_eq!(set[0], "2min", "lock_timeout: {set:?}");
        assert_eq!(set[1], "5min", "statement_timeout: {set:?}");
        assert_eq!(
            set[2], "1min",
            "idle_in_transaction_session_timeout: {set:?}"
        );
        assert_eq!(set[3], "2s", "client_connection_check_interval: {set:?}");
        reset_session_limits(&mut conn).await;
        assert_eq!(read(&mut conn).await, fresh, "what a fresh session has");
        // and a second run of the pair on the same connection leaves it the same (the reset is not a one-off)
        set_session_limits(&mut conn, &limits()).await.expect("set");
        reset_session_limits(&mut conn).await;
        assert_eq!(read(&mut conn).await, fresh);
    }

    #[test]
    fn the_probe_orders_two_statements_of_one_client_in_a_row_and_asks_each_side_three_times() {
        assert_eq!(PROBE_ORDER.len(), 6);
        assert_eq!(PROBE_ORDER.iter().filter(|s| **s == Side::First).count(), 3);
        assert_eq!(
            PROBE_ORDER.iter().filter(|s| **s == Side::Second).count(),
            3
        );
        assert!(
            PROBE_ORDER.windows(2).any(|w| w[0] == w[1]),
            "two statements of one client in a row"
        );
    }

    #[test]
    fn the_index_names_of_a_script_are_read_without_the_comments_and_the_strings() {
        for (sql, want) in [
            (
                "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_a ON t (c);",
                vec!["idx_a"],
            ),
            (
                "create unique index concurrently idx_b on t (c)",
                vec!["idx_b"],
            ),
            // a name is folded to lower case, a quoted one is not, a schema is dropped
            (
                "CREATE INDEX CONCURRENTLY IF NOT EXISTS Public.Idx_C ON t (c)",
                vec!["idx_c"],
            ),
            (
                "CREATE INDEX CONCURRENTLY \"MixedCase\" ON t (c)",
                vec!["MixedCase"],
            ),
            (
                "CREATE INDEX CONCURRENTLY IF NOT EXISTS public.\"Q\" ON t (c)",
                vec!["Q"],
            ),
            // the header of a migration says all of this in comments and the script does not
            (
                "-- CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_in_a_comment ON t (c);\n/* DROP INDEX CONCURRENTLY idx_x; CREATE INDEX CONCURRENTLY idx_block ON t (c) */\n-- DROP INDEX CONCURRENTLY idx_z;\nCREATE INDEX CONCURRENTLY IF NOT EXISTS idx_real\n    ON t (c) WHERE c IS NOT NULL;",
                vec!["idx_real"],
            ),
            // a string literal is not a statement
            ("SELECT 'CREATE INDEX CONCURRENTLY idx_s ON t (c)';", vec![]),
            // two statements, two names
            (
                "CREATE INDEX CONCURRENTLY a1 ON t (c); CREATE INDEX CONCURRENTLY IF NOT EXISTS a2 ON t (d);",
                vec!["a1", "a2"],
            ),
            // nothing that is built concurrently with a name
            ("CREATE INDEX idx_plain ON t (c);", vec![]),
            ("CREATE INDEX CONCURRENTLY ON t (c);", vec![]),
            ("DROP INDEX CONCURRENTLY IF EXISTS idx_a;", vec![]),
            ("BEGIN; CREATE TABLE t (c int); COMMIT;", vec![]),
            ("", vec![]),
        ] {
            assert_eq!(concurrent_index_names(sql), want, "{sql}");
        }
    }

    /// S-RAW-0f, QC-2: the name the migrator looks for is the name the SERVER gives (63 bytes, ASCII folding only, quoting respected).
    #[test]
    fn the_index_names_of_a_script_follow_the_servers_identifier_rules() {
        let sixty_three = format!("idx_{}", "a".repeat(59));
        assert_eq!(sixty_three.len(), 63);
        // exactly 63 bytes stays, 64 is cut to 63, a long name is cut whatever it is quoted or not
        let long = format!("{sixty_three}XYZ");
        let script =
            |name: &str| format!("CREATE INDEX CONCURRENTLY IF NOT EXISTS {name} ON t (c)");
        assert_eq!(
            concurrent_index_names(&script(&sixty_three)),
            vec![sixty_three.clone()]
        );
        // an unquoted name is folded (ASCII) first and cut after: the cut name is lower case
        assert_eq!(
            concurrent_index_names(&script(&long)),
            vec![sixty_three.clone()]
        );
        assert_eq!(
            concurrent_index_names(&script(&long.replace("idx_", "IDX_"))),
            vec![sixty_three.clone()]
        );
        // a quoted one keeps its case and is cut too
        let quoted = format!("\"Q{}\"", "b".repeat(70));
        assert_eq!(
            concurrent_index_names(&script(&quoted)),
            [format!("Q{}", "b".repeat(62))]
        );
        // the cut is by BYTES at a character boundary: 61 ASCII bytes and a two-byte letter end at byte 63; a 62-byte head and the same
        // letter would end at 64, so the letter goes and the name is 62 bytes
        let two_byte_fits = format!("{}\u{e9}x", "c".repeat(61));
        assert_eq!(two_byte_fits.len(), 64);
        assert_eq!(
            concurrent_index_names(&script(&two_byte_fits)),
            [format!("{}\u{e9}", "c".repeat(61))]
        );
        let two_byte_straddles = format!("{}\u{e9}x", "c".repeat(62));
        assert_eq!(
            concurrent_index_names(&script(&two_byte_straddles)),
            ["c".repeat(62)],
            "the letter that would end at byte 64 is dropped whole, never cut in half"
        );
        // 4-byte characters: 21 of them are 84 bytes, 15 fit in 60, the 16th would end at 64
        let emoji = format!("\"{}\"", "\u{1f600}".repeat(21));
        assert_eq!(
            concurrent_index_names(&script(&emoji)),
            ["\u{1f600}".repeat(15)]
        );
        // an unquoted NON-ASCII capital is NOT folded (the server folds ASCII only in a multibyte database); the ASCII letters are
        assert_eq!(
            concurrent_index_names(&script("QA_\u{dc}NI")),
            ["qa_\u{dc}ni".to_string()]
        );
        assert_eq!(
            concurrent_index_names(&script("\u{c9}COLE")),
            ["\u{c9}cole".to_string()]
        );
        // and a non-ASCII character is part of an identifier whatever it is (the server's `ident_cont` is every byte above 127)
        assert_eq!(
            concurrent_index_names(&script("idx_\u{20ac}\u{4e2d}")),
            ["idx_\u{20ac}\u{4e2d}".to_string()]
        );
        // a quoted name with a doubled quote, an escaped Unicode name, a keyword quoted
        assert_eq!(
            concurrent_index_names(&script("\"a\"\"B\"")),
            ["a\"B".to_string()]
        );
        assert_eq!(
            concurrent_index_names(&script("U&\"d\\0061t\\+000061a\"")),
            ["dataa".to_string()]
        );
        assert_eq!(
            concurrent_index_names(&script("\"on\"")),
            ["on".to_string()]
        );
    }

    /// S-RAW-0f, QC-2 (the two `info` readings of the S-RAW-1c QA): what the server skips, the reading skips.
    #[test]
    fn the_index_names_skip_nested_comments_dollar_quotes_and_escape_strings() {
        // a nested block comment is ONE comment to the server
        assert_eq!(
            concurrent_index_names(
                "/* a /* b */ CREATE INDEX CONCURRENTLY decoy ON t (a) */ CREATE INDEX CONCURRENTLY real ON t (a)"
            ),
            ["real"]
        );
        // a dollar-quoted string, with and without a tag, is a string
        assert_eq!(
            concurrent_index_names(
                "CREATE INDEX CONCURRENTLY real1 ON t (a) WHERE a::text <> $$ CREATE INDEX CONCURRENTLY decoy ON t $$"
            ),
            ["real1"]
        );
        assert_eq!(
            concurrent_index_names(
                "CREATE INDEX CONCURRENTLY real2 ON t (a) WHERE a::text <> $q$ $$ CREATE INDEX CONCURRENTLY decoy ON t $q$; CREATE INDEX CONCURRENTLY real3 ON t (b)"
            ),
            ["real2", "real3"]
        );
        // `$1` is a parameter and an identifier may hold a `$`
        assert_eq!(
            concurrent_index_names("CREATE INDEX CONCURRENTLY qa$d ON t (a) WHERE a > $1"),
            ["qa$d"]
        );
        // an E'..' string ends at an UNescaped quote: the decoy is inside it
        assert_eq!(
            concurrent_index_names(
                "CREATE INDEX CONCURRENTLY real4 ON t (a) WHERE a::text <> E'it\\'s CREATE INDEX CONCURRENTLY decoy ON t' AND true"
            ),
            ["real4"]
        );
        // a plain string ends at its first quote (a backslash is an ordinary character in it)
        assert_eq!(
            concurrent_index_names(
                "SELECT 'a\\'; CREATE INDEX CONCURRENTLY real5 ON t (a); SELECT 'x'"
            ),
            ["real5"]
        );
    }

    /// S-RAW-0f, QC-3: the table of the script is read with its schema.
    #[test]
    fn the_table_of_an_index_script_is_read_with_its_schema() {
        let read = |sql: &str| concurrent_indexes(sql);
        let one = |schema: Option<&str>, table: Option<&str>| BuiltIndex {
            name: "idx".to_string(),
            table_schema: schema.map(str::to_string),
            table: table.map(str::to_string),
        };
        assert_eq!(
            read("CREATE INDEX CONCURRENTLY idx ON t (a)"),
            [one(None, Some("t"))]
        );
        assert_eq!(
            read("CREATE INDEX CONCURRENTLY idx ON ONLY Other.T (a)"),
            [one(Some("other"), Some("t"))]
        );
        assert_eq!(
            read(
                "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx ON \"Other\".\"T\" USING btree (a)"
            ),
            [one(Some("Other"), Some("T"))]
        );
        // a catalogue qualification: the schema is the identifier just before the table
        assert_eq!(
            read("CREATE INDEX CONCURRENTLY idx ON db.s.t (a)"),
            [one(Some("s"), Some("t"))]
        );
        // no readable ON clause: the table is unknown (the check falls back to the name alone)
        assert_eq!(read("CREATE INDEX CONCURRENTLY idx (a)"), [one(None, None)]);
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
