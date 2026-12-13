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
//!   the start-up lock and the migrations. The lock is the SESSION advisory lock `pg_advisory_lock(hashtextextended(name, 0))` with the
//!   SAME name the start-up of the releases before the facility took as a transaction lock (`pg_advisory_xact_lock`): the two kinds
//!   conflict on one key, so an old replica and a migrated one exclude each other during a rolling deploy, in both orders. A killed
//!   process loses its connection and with it the lock; the lock is released here the moment the run ends.
//! * `up` runs pending migrations in version order. Each one is applied by `diesel_migrations` in its own transaction unless its
//!   `metadata.toml` says `run_in_transaction = false` (the three `CREATE INDEX CONCURRENTLY` migrations: one statement each, because a
//!   string of several statements is ONE implicit transaction to the server). Applied versions are recorded in
//!   `__diesel_schema_migrations`, a table that exists in a production database from the first start of a release with the facility on.
//! * The baseline migrations (`00000000000001_*`) are the schema constants of the releases before the facility, byte for byte; they are
//!   idempotent, so applying one to a database the old start-up built is the no-op every start used to be, and it is recorded.
//!
//! The harness is diesel-async's connection wrapper driven by `diesel_migrations` on a blocking thread (`spawn_blocking`): unlike
//! diesel-async's own `AsyncMigrationHarness` (`block_in_place`) it works on a current-thread runtime and the future is cancellable at its
//! bound. A run that is cancelled at [`MigrationLimits::phase`] leaves its blocking thread behind until the server answers or the
//! connection is lost: the caller ends the process (a start-up that cannot migrate does not start), and the SERVER bounds hold regardless.

use std::fmt;
use std::time::Duration;

use diesel::migration::MigrationSource;
use diesel::pg::Pg;
use diesel::sql_types::{BigInt, Bool, Text};
use diesel_async::async_connection_wrapper::AsyncConnectionWrapper;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use diesel_migrations::{EmbeddedMigrations, MigrationHarness, embed_migrations};

use crate::config::normalize_connection_string;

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
    /// The session-level advisory lock: waits (bounded by `lock_timeout`) until it holds the key.
    fn pg_advisory_lock(key: BigInt) -> Text;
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
    .map_err(|e| MigrateError::Limits(e.to_string()))?;

    // ONE lock for the whole run: the migrations are applied one at a time by one process of the stack
    diesel::select(pg_advisory_lock(hashtextextended(lock_name, 0i64)))
        .execute(&mut conn)
        .await
        .map_err(|e| MigrateError::Lock(e.to_string()))?;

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
        wrapper
            .run_migration(&migration)
            .map_err(|e| MigrateError::Migration {
                name: name.clone(),
                cause: e.to_string(),
            })?;
        tracing::info!(migration = %name, "applied migration");
        applied.push(name);
    }
    Ok(MigrationOutcome { applied, total })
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
