//! Start-up of the business database (VEZHA-33, slice T-START; VEZHA-29 S-RAW-1): the schema step, the sync of the legacy users into
//! `app_users`, and the same for the metrics database, each behind ONE advisory lock and bounded.
//!
//! Since VEZHA-29 S-RAW-1 the SCHEMA step is the migrator of the Postgres adapter (`vezha_adapter_postgres::migrate_up`): the business and
//! the metrics schema are migrations (`vezha-adapter-postgres/migrations/**`), applied once per start, BEFORE any pool of the process opens,
//! on a connection of the migrator's own, under the start-up lock (a typed session advisory lock on the key every earlier release took as a
//! transaction lock: the two kinds exclude each other, so a rolling deploy of old and new replicas is serialised in both orders) and with
//! the bounds below set on that connection. This module names no SQL of the schema and no ORM type.
//!
//! Why each of the three (nothing is loaded into memory at start since VEZHA-33 F1):
//!
//! * Transactions. The legacy-user sync was a loop of autocommits (`remap_app_user_id` deleted a
//!   user's memberships and refresh tokens, moved the row, then re-inserted the memberships one by
//!   one: a crash in between lost the memberships). The whole sync is one transaction now, so it
//!   either happened or it did not. Each migration is a transaction of its own (the three `CREATE INDEX CONCURRENTLY` ones, one
//!   statement each, are the declared exceptions).
//! * The lock. Every process that builds the business state (the API, enrolment, ingress, the
//!   workers, `migrate`) migrates at start, concurrently on a rolling deploy; two applications of one
//!   migration racing would fail on the catalogue's unique index, and two remaps of the same user
//!   interleave. One key serialises the phases of all of them; the second start waits, then finds the work done (the
//!   migrator applies only what is pending, the sync is idempotent).
//! * The bounds. A start-up that waits for ever on a database that accepts the connection and never
//!   answers, or on a lock another session holds, is neither up nor down. Every phase has a bound of
//!   its own on the SERVER (`lock_timeout` / `statement_timeout`, session settings of the migrator's connection, `SET LOCAL` of the
//!   sync's transaction) and one on the client
//!   side (`overall`), and a failure names the database and says that the service does not start
//!   without it.
//!
//! The in-memory persistence (no business database at all) is still there until slice F2; this
//! module is only about a business database that IS configured.
//!
//! Not covered by the bounds: the NATS connect of the auxiliary modes (it logs and leaves the worker unspawned), and the catalogue
//! query of `report_missing_trial_index` after the migrations.
//!
//! What the bounds are, exactly, for a `CREATE INDEX CONCURRENTLY` migration (S-RAW-1c, QB-5): the build waits for every older transaction
//! and snapshot of the database, and those waits are LOCK waits: each is ended by `lock_timeout` (120 s), and the statement as a whole by
//! `statement_timeout` (300 s, `STARTUP_STATEMENT_TIMEOUT_SECONDS`). A report or an idle-in-transaction session older than 120 s ANYWHERE in
//! the database therefore stops the start of every replica until it ends (each restart retries); the owner-run script had no such limit.
//!
//! The schema step now runs in EVERY mode that opens the business database, the business API included (on `main` the API did not run it,
//! only the gRPC modes, the enrolment ingress and the `migrate` / `seed` commands did). So the database role of the business API needs the
//! right to change the schema when a migration is pending, and `CREATE` on the schema at every start: the migrator's bookkeeping table is
//! created with `CREATE TABLE IF NOT EXISTS`, which asks for the right before it looks whether the table is there. A role without it reads
//! `failed to ensure business database schema: the migration harness failed: permission denied for schema public` (adapter test
//! `qb10_a_role_that_may_not_change_the_schema_reads_the_servers_words`); a role that may create in the schema but does not own the tables
//! reads, when a migration is pending, `failed to ensure business database schema: migration 00000000000004_notification_deliveries_s7d1_cluster_id_index
//! failed: Failed to run 00000000000004_notification_deliveries_s7d1_cluster_id_index with: must be owner of table notification_deliveries`
//! (measured); the stack's services are believed to share one owner role
//! (`stack/` is owner-only and was not read: an owner question, `## VEZHA-29 S-RAW-1c` in `TESTING.md`).
use std::time::Duration;

use anyhow::{Context, Result, anyhow};

use vezha_adapter_postgres::{
    MigrateError, MigrationLimits, MigrationOutcome, MigrationSet, migrate_up,
};

use crate::pg_pool::{PgConn, TxOptions};
use crate::{
    StartUpRead, check_start_up_indexes, connect_postgres_within, report_missing_trial_index,
};

/// The advisory lock of the LEGACY-USER SYNC (`sync_legacy_users`): transaction-scoped, one key for the whole database. The key is a name
/// hashed by Postgres, like the other advisory locks of the code base (`pg_advisory_xact_lock(hashtextextended(name, 0))`). Since VEZHA-29
/// S-RAW-1 the SCHEMA step no longer takes it here: the migrator of the Postgres adapter takes the SAME key as a session lock
/// (`pg_try_advisory_lock(hashtextextended('vezha:startup:business-database', 0))`, typed, polled on its own connection so that a waiting start
/// holds no snapshot: S-RAW-1b, QF-1), and a session lock and a
/// transaction lock on one key exclude each other, so a release before the facility and one with it still serialise. This constant is the
/// legacy sync's, and goes with it (S-RAW-15).
pub(crate) const STARTUP_LOCK_SQL: &str =
    "SELECT pg_advisory_xact_lock(hashtextextended('vezha:startup:business-database', 0))";

/// The environment variable that raises (or lowers) the server-side bound of ONE start-up statement
/// (TL review F4): meant for the one-shot `migrate up` of a release with a long statement, not for
/// the long-running services. `10..=3600` seconds; anything else is the default, with a warning.
pub(crate) const STARTUP_STATEMENT_TIMEOUT_ENV: &str = "STARTUP_STATEMENT_TIMEOUT_SECONDS";
const DEFAULT_STATEMENT_TIMEOUT: Duration = Duration::from_secs(300);

/// `None`, empty, not a number, or outside 10..=3600 seconds: the default (with a warning).
pub(crate) fn resolve_statement_timeout(env_value: Option<&str>) -> Duration {
    match env_value.map(str::trim).filter(|v| !v.is_empty()) {
        None => DEFAULT_STATEMENT_TIMEOUT,
        Some(v) => match v.parse::<u64>() {
            Ok(s) if (10..=3600).contains(&s) => Duration::from_secs(s),
            _ => {
                tracing::warn!(
                    value = v,
                    "{STARTUP_STATEMENT_TIMEOUT_ENV} must be 10..=3600; using 300"
                );
                DEFAULT_STATEMENT_TIMEOUT
            }
        },
    }
}

/// The client-side bound of one phase for a statement bound of `statement`: never below `base`, and
/// always above the lock wait plus one statement plus a margin, so the server answers first and says
/// why.
fn phase_bound(base: Duration, statement: Duration) -> Duration {
    base.max(Duration::from_secs(120) + statement + Duration::from_secs(180))
}

/// How long the TCP connect, the handshake and the authentication of a start-up connection may take
/// (the same value as the pool's `POSTGRES_CONNECT_TIMEOUT`; a test process never waits for it).
#[cfg(not(test))]
const STARTUP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(test)]
const STARTUP_CONNECT_TIMEOUT: Duration = Duration::from_secs(300);

/// How long one start-up phase (the schema script, the legacy sync, the load) may take as a whole,
/// the wait for the lock included. Longer than the server-side bounds below, so the server answers
/// first and says why; this one is the backstop for a server that does not answer at all.
#[cfg(not(test))]
const STARTUP_PHASE_TIMEOUT: Duration = Duration::from_secs(600);
#[cfg(test)]
const STARTUP_PHASE_TIMEOUT: Duration = Duration::from_secs(3600);

/// The limits of the start-up phases. The production values are [`StartupLimits::production`]; a test
/// passes its own (it cannot wait out minutes).
#[derive(Debug, Clone, Copy)]
pub(crate) struct StartupLimits {
    /// The connect of a private start-up connection.
    pub(crate) connect: Duration,
    /// One phase as a whole (client side).
    pub(crate) phase: Duration,
    /// What the server enforces inside the phase's transaction: the wait for a lock (the advisory
    /// lock of another start, a table lock of a running statement), one statement, and the time
    /// between two statements.
    pub(crate) tx: TxOptions,
}

impl StartupLimits {
    pub(crate) fn production() -> Self {
        let statement = {
            // a test process ignores the shell, like `process_default` of the pool
            #[cfg(not(test))]
            {
                resolve_statement_timeout(
                    std::env::var(STARTUP_STATEMENT_TIMEOUT_ENV).ok().as_deref(),
                )
            }
            #[cfg(test)]
            {
                DEFAULT_STATEMENT_TIMEOUT
            }
        };
        Self {
            connect: STARTUP_CONNECT_TIMEOUT,
            phase: phase_bound(STARTUP_PHASE_TIMEOUT, statement),
            tx: TxOptions {
                // another start may be building the schema of a large database
                lock_timeout: Duration::from_secs(120),
                statement_timeout: statement,
                idle_in_transaction_timeout: Duration::from_secs(60),
            },
        }
    }
}

/// The error of a database the service cannot reach at start: it names the database and says what
/// happens (the process ends, its supervisor restarts it), with the cause underneath.
pub(crate) fn unreachable_at_start(label: &str, cause: anyhow::Error) -> anyhow::Error {
    cause.context(format!(
        "the {label} database is unreachable at start-up; the service does not start without it \
         (it ends and is restarted by its supervisor)"
    ))
}

/// Runs `phase` with the client-side bound; a silent database ends it with a clear error and the
/// future (and with it the transaction and the connection it holds) is dropped.
async fn bounded<T>(
    limit: Duration,
    label: &str,
    what: &str,
    phase: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    match tokio::time::timeout(limit, phase).await {
        Ok(result) => result,
        Err(_) => Err(anyhow!(
            "the {label} database did not finish {what} within {limit:?} at start-up; the service \
             does not start without it"
        )),
    }
}

/// The failure of the advisory lock (a lock timeout of another start or session that holds the key):
/// it says what happens next (TL review F3). The tests look for "start-up lock" and "lock timeout".
const LOCK_FAILED: &str = "failed to take the start-up lock of the business database (another start or session holds it; the service does not start without it, it ends and is restarted by its supervisor)";

impl StartupLimits {
    /// The same bounds as the migrator of the Postgres adapter takes them: the connect, the whole run, and the three the server enforces
    /// on the migrator's own connection (the values the schema transaction used to set with `SET LOCAL`).
    pub(crate) fn migration(&self) -> MigrationLimits {
        MigrationLimits {
            connect: self.connect,
            phase: self.phase,
            lock_timeout: self.tx.lock_timeout,
            statement_timeout: self.tx.statement_timeout,
            idle_in_transaction_timeout: self.tx.idle_in_transaction_timeout,
        }
    }
}

/// The error of a migration run, as a start-up reports it: it names the database and says what happens next, with the server's words
/// underneath, in the words the start-up used before the facility (the tests and the operators look for them).
pub(crate) fn migration_failure(label: &str, what: &str, error: MigrateError) -> anyhow::Error {
    match error {
        MigrateError::Config(text) => anyhow!(text),
        MigrateError::Connect(text) => unreachable_at_start(
            label,
            anyhow!(text).context(format!("failed to connect to {label} database")),
        ),
        MigrateError::ConnectTimeout(limit) => unreachable_at_start(
            label,
            anyhow!("timed out after {limit:?} connecting to {label} database"),
        ),
        MigrateError::PhaseTimeout(limit) => anyhow!(
            "the {label} database did not finish {what} within {limit:?} at start-up; the service \
             does not start without it"
        ),
        MigrateError::Lock(text) => anyhow!(text).context(LOCK_FAILED),
        other => anyhow!(other).context(format!("failed to ensure {label} database schema")),
    }
}

/// THE schema step of every start: the migrator of the Postgres adapter brings the database named by `connection` to the newest version of
/// `set`, on a connection of its own, under the start-up lock, bounded by `limits`. Runs BEFORE any pool of the process opens, once per start.
pub(crate) async fn migrate_database(
    connection: &str,
    label: &str,
    set: MigrationSet,
    limits: &StartupLimits,
) -> Result<MigrationOutcome> {
    let outcome = migrate_up(connection, set, &limits.migration())
        .await
        .map_err(|e| migration_failure(label, "the schema script", e))?;
    if outcome.applied.is_empty() {
        tracing::info!(
            database = label,
            migrations = outcome.total,
            "the schema is up to date"
        );
    } else {
        tracing::info!(database = label, applied = ?outcome.applied, "applied {} migration(s)", outcome.applied.len());
    }
    Ok(outcome)
}

/// Applies the business migrations on a connection of its own (the `migrate` and `seed` commands, the gRPC modes, the auxiliary modes),
/// then the check of the indexes: ONE bounded read, reported and handed back (E-INC-6, N-1: the alert evaluator takes its adoption flag
/// from it, there is no second read).
pub(crate) async fn apply_business_schema(
    connection: &str,
    label: &str,
    limits: &StartupLimits,
) -> Result<StartUpRead> {
    migrate_database(connection, label, MigrationSet::Business, limits).await?;
    let client = connect_postgres_within(connection, label, limits.connect)
        .await
        .map_err(|e| unreachable_at_start(label, e))?;
    Ok(check_start_up_indexes(&client).await)
}

/// [`apply_business_schema`] with the production limits: what every process of the stack that
/// needs the business database runs before it serves.
pub(crate) async fn apply_business_schema_at_start(connection: &str) -> Result<StartUpRead> {
    apply_business_schema(connection, "business", &StartupLimits::production()).await
}

/// The metrics database (TimescaleDB, the set every service that needs metrics applies): the migrator, the same lock discipline and bounds
/// as the business one (the metrics script was applied with the connect bound only, and under no lock, before the facility).
///
/// It names [`MigrationSet::MetricsTimescale`] and NO OTHER metrics set: the plain-PostgreSQL baseline of the VEZHA-31 cut-over
/// (`MigrationSet::MetricsPartitioned`) ships in the adapter and is selected by changing this one line in the cut-over release (a plain test
/// pins that no other variant is named in this crate's production code).
pub(crate) async fn apply_metrics_schema(
    connection: &str,
    limits: &StartupLimits,
) -> Result<MigrationOutcome> {
    migrate_database(
        connection,
        "metrics",
        MigrationSet::MetricsTimescale,
        limits,
    )
    .await
}

/// [`apply_metrics_schema`] with the production limits.
pub(crate) async fn apply_metrics_schema_at_start(connection: &str) -> Result<MigrationOutcome> {
    apply_metrics_schema(connection, &StartupLimits::production()).await
}

/// What the business API does with its pool before it serves, AFTER the schema step ([`migrate_database`], which `open_business_pool` ran
/// before it opened the pool): the report of the indexes, then the sync of the legacy users (a transaction behind the lock).
pub(crate) async fn prepare_business_database(
    conn: &mut PgConn,
    label: &str,
    limits: &StartupLimits,
) -> Result<()> {
    report_missing_trial_index(conn).await;
    sync_legacy_users(conn, label, limits).await
}

/// The sync of the legacy `users` / `customers` into `app_users` as ONE transaction behind the
/// lock: the colliding rows are remapped and the missing ones imported, or nothing is. Two starts
/// that overlap run it one after the other.
///
/// STILL THE OLD-SHAPED WAITER (S-RAW-1c, QB-4): the wait for the lock is `pg_advisory_xact_lock` INSIDE this transaction, so a statement that
/// waits holds a snapshot. The migrator waits by polling (S-RAW-1b, QF-1) exactly because of that: a `CREATE INDEX CONCURRENTLY` waits for every
/// older snapshot, and a waiting start of THIS shape that begins while a build runs can be the deadlock victim or make the build one (measured
/// by the S-RAW-1b QA, `qb5`: ten offsets, every outcome converged at the next start, nothing was recorded over an INVALID index, nothing was
/// stuck). The first release with a real CONCURRENTLY migration meets it in every replica of THIS release that starts while the build runs.
/// S-RAW-15 moves the sync away from this lock; until then the shape stays and is known.
pub(crate) async fn sync_legacy_users(
    conn: &mut PgConn,
    label: &str,
    limits: &StartupLimits,
) -> Result<()> {
    bounded(limits.phase, label, "the legacy user sync", async {
        let tx = conn
            .begin_with(limits.tx)
            .await
            .map_err(|e| unreachable_at_start(label, e.into()))?;
        tx.batch_execute(STARTUP_LOCK_SQL)
            .await
            .context(LOCK_FAILED)?;
        crate::sync_legacy_users_into_app_users(&tx).await?;
        tx.commit()
            .await
            .context("failed to commit the legacy user sync")?;
        Ok(())
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BUSINESS_SCHEMA_SQL;

    /// The production values are pinned by the source (a test process uses long ones, so nothing in
    /// the suite would notice a change).
    #[test]
    fn the_production_limits_are_the_documented_ones() {
        let source = include_str!("startup.rs").replace("\r\n", "\n");
        for pinned in [
            "#[cfg(not(test))]\nconst STARTUP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);",
            "#[cfg(not(test))]\nconst STARTUP_PHASE_TIMEOUT: Duration = Duration::from_secs(600);",
            "lock_timeout: Duration::from_secs(120),",
            "statement_timeout: statement,",
            "const DEFAULT_STATEMENT_TIMEOUT: Duration = Duration::from_secs(300);",
            "idle_in_transaction_timeout: Duration::from_secs(60),",
        ] {
            assert!(source.contains(pinned), "the source lost `{pinned}`");
        }
        // the server answers before the client gives up on the phase, whatever the values are
        let limits = StartupLimits::production();
        assert!(limits.tx.lock_timeout + limits.tx.statement_timeout < limits.phase);
    }

    #[test]
    fn the_statement_bound_of_the_start_comes_from_the_environment_within_its_range() {
        let default = Duration::from_secs(300);
        for (value, want) in [
            (None, default),
            (Some(""), default),
            (Some("   "), default),
            (Some(" 45 "), Duration::from_secs(45)),
            (Some("10"), Duration::from_secs(10)),
            (Some("9"), default),
            (Some("3601"), default),
            (Some("abc"), default),
            (Some("-1"), default),
            (Some("3600"), Duration::from_secs(3600)),
        ] {
            assert_eq!(resolve_statement_timeout(value), want, "value {value:?}");
        }
    }

    #[test]
    fn the_phase_bound_follows_the_statement_bound_and_the_server_answers_first() {
        let base = Duration::from_secs(600);
        // the default: the 600 s of before
        assert_eq!(phase_bound(base, Duration::from_secs(300)), base);
        // a raised bound lifts the phase above lock + statement + margin
        let statement = Duration::from_secs(3600);
        let phase = phase_bound(base, statement);
        assert_eq!(phase, Duration::from_secs(120 + 3600 + 180));
        assert!(Duration::from_secs(120) + statement < phase);
        // a lowered bound never lowers the phase below the base
        assert_eq!(phase_bound(base, Duration::from_secs(10)), base);
    }

    /// VEZHA-208 E-INC-2 (F-2): the threshold of the schema block and the warning that names the owner-run script.
    #[test]
    fn the_refusal_threshold_of_the_schema_and_the_warning_that_names_the_script_agree() {
        use crate::bootstrap::utility::{
            ONE_OPEN_INLINE_MAX_OPEN, ONE_OPEN_OWNER_SCRIPT, ONE_OPEN_RUNBOOK_PATH,
            one_open_index_warning,
        };
        assert_eq!(ONE_OPEN_INLINE_MAX_OPEN, 2_000);
        assert!(
            BUSINESS_SCHEMA_SQL.contains(&format!("IF open_now > {ONE_OPEN_INLINE_MAX_OPEN} THEN")),
            "the SQL refuses above the number the Rust side prints"
        );
        assert_eq!(
            ONE_OPEN_OWNER_SCRIPT,
            "sql/incident-one-open-up-concurrently.sql"
        );
        assert!(BUSINESS_SCHEMA_SQL.contains(&format!("run {ONE_OPEN_OWNER_SCRIPT}")));
        // VEZHA-29 S-RAW-1: the script moved into the directory of its migration; the baseline keeps the old name in its frozen
        // RAISE WARNING, the warning the start-up logs prints the real path, and the file is there
        let at = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../..")
            .join(ONE_OPEN_RUNBOOK_PATH);
        assert!(at.is_file(), "the runbook is at {at:?}");
        let text = one_open_index_warning(2_001);
        assert!(!text.contains("adapter-postgres/sql/"), "{text}");
        for needed in [
            ONE_OPEN_RUNBOOK_PATH,
            "(2001 open incidents",
            "up to 2000",
            "advisory lock",
            "WITHOUT it",
            "adopts the open incidents",
        ] {
            assert!(text.contains(needed), "`{needed}` is not in: {text}");
        }
        assert!(!text.contains('\n'), "one log line");
    }

    #[test]
    fn the_lock_failure_says_what_happens_next_and_keeps_the_words_the_tests_look_for() {
        assert!(LOCK_FAILED.contains("start-up lock"));
        assert!(LOCK_FAILED.contains("does not start without it"));
        assert!(LOCK_FAILED.contains("restarted by its supervisor"));
    }

    #[test]
    fn the_error_of_a_database_that_is_not_there_names_it_and_the_consequence() {
        let error = unreachable_at_start("business", anyhow!("connection refused"));
        let text = format!("{error:#}");
        assert!(text.contains("the business database is unreachable at start-up"));
        assert!(text.contains("the service does not start without it"));
        assert!(
            text.contains("connection refused"),
            "the cause stays: {text}"
        );
    }
}
