//! Start-up of the business database (VEZHA-33, slice T-START): the schema script, the sync of the
//! legacy users into `app_users`, run on the pool
//! (or, for the auxiliary modes and the `migrate` command, on one private connection) inside
//! transactions, under ONE advisory lock, and bounded.
//!
//! Why each of the three (nothing is loaded into memory at start since VEZHA-33 F1):
//!
//! * Transactions. The legacy-user sync was a loop of autocommits (`remap_app_user_id` deleted a
//!   user's memberships and refresh tokens, moved the row, then re-inserted the memberships one by
//!   one: a crash in between lost the memberships). The whole sync is one transaction now, so it
//!   either happened or it did not.
//! * The lock. Every process that builds the business state (the API, enrolment, ingress, the
//!   workers, `migrate`) runs the schema script at start, concurrently on a rolling deploy;
//!   `CREATE TABLE IF NOT EXISTS` racing itself fails on the catalogue's unique index, and two
//!   remaps of the same user interleave. `pg_advisory_xact_lock` on one key serialises the phases of
//!   all of them (it is released by the commit or the rollback, never by a connection that stays
//!   open); the second start waits, then finds the work done (every statement of both phases is
//!   idempotent).
//! * The bounds. A start-up that waits for ever on a database that accepts the connection and never
//!   answers, or on a lock another session holds, is neither up nor down. Every phase has a bound of
//!   its own on the SERVER (`SET LOCAL lock_timeout` / `statement_timeout`) and one on the client
//!   side (`overall`), and a failure names the database and says that the service does not start
//!   without it.
//!
//! The in-memory persistence (no business database at all) is still there until slice F2; this
//! module is only about a business database that IS configured.
//!
//! Not covered by the bounds: the metrics schema script (`apply_migration`: connect bound only), the
//! NATS connect of the auxiliary modes (it logs and leaves the worker unspawned), and the catalogue
//! query of `report_missing_trial_index` after the commit.

use std::time::Duration;

use anyhow::{Context, Result, anyhow};

use crate::pg_pool::{PgConn, TxOptions};
use crate::{
    BUSINESS_SCHEMA_SQL, StartUpRead, check_start_up_indexes, connect_postgres_within,
    report_missing_trial_index,
};

/// The advisory lock of the start-up phases: transaction-scoped, one key for the whole database.
/// The key is a name hashed by Postgres, like the other advisory locks of the code base
/// (`pg_advisory_xact_lock(hashtextextended(name, 0))`).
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

/// The schema script, behind the advisory lock, on the transaction `tx`.
async fn schema_in(tx: &tokio_postgres::Transaction<'_>) -> Result<()> {
    tx.batch_execute(STARTUP_LOCK_SQL)
        .await
        .context(LOCK_FAILED)?;
    tx.batch_execute(BUSINESS_SCHEMA_SQL)
        .await
        .context("failed to ensure business database schema")?;
    Ok(())
}

/// Applies the business schema on a connection of its own (the `migrate` and `seed` commands, the
/// gRPC modes, the auxiliary modes): connect (bounded), one transaction with the lock and the
/// script, commit, then the check of the indexes: ONE bounded read, reported and handed back (E-INC-6, N-1: the alert
/// evaluator takes its adoption flag from it, there is no second read).
pub(crate) async fn apply_business_schema(
    connection: &str,
    label: &str,
    limits: &StartupLimits,
) -> Result<StartUpRead> {
    let mut client = connect_postgres_within(connection, label, limits.connect)
        .await
        .map_err(|e| unreachable_at_start(label, e))?;
    bounded(limits.phase, label, "the schema script", async {
        let tx = client.transaction().await.context("begin")?;
        tx.batch_execute(&limits.tx.set_local_sql())
            .await
            .context("failed to set the start-up limits")?;
        schema_in(&tx).await?;
        tx.commit().await.context("failed to commit the schema")?;
        Ok(())
    })
    .await?;
    Ok(check_start_up_indexes(&client).await)
}

/// [`apply_business_schema`] with the production limits: what every process of the stack that
/// needs the business database runs before it serves.
pub(crate) async fn apply_business_schema_at_start(connection: &str) -> Result<StartUpRead> {
    apply_business_schema(connection, "business", &StartupLimits::production()).await
}

/// What the business API does with its pool before it serves: the schema script, then the sync of
/// the legacy users (a transaction each, both behind the lock).
pub(crate) async fn prepare_business_database(
    conn: &mut PgConn,
    label: &str,
    limits: &StartupLimits,
) -> Result<()> {
    bounded(limits.phase, label, "the schema script", async {
        let tx = conn
            .begin_with(limits.tx)
            .await
            .map_err(|e| unreachable_at_start(label, e.into()))?;
        schema_in(&tx).await?;
        tx.commit().await.context("failed to commit the schema")?;
        Ok(())
    })
    .await?;
    report_missing_trial_index(conn).await;
    sync_legacy_users(conn, label, limits).await
}

/// The sync of the legacy `users` / `customers` into `app_users` as ONE transaction behind the
/// lock: the colliding rows are remapped and the missing ones imported, or nothing is. Two starts
/// that overlap run it one after the other.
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

    /// The production values are pinned by the source (a test process uses long ones, so nothing in
    /// the suite would notice a change).
    #[test]
    fn the_production_limits_are_the_documented_ones() {
        let source = include_str!("startup.rs");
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
            ONE_OPEN_INLINE_MAX_OPEN, ONE_OPEN_OWNER_SCRIPT, one_open_index_warning,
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
        let text = one_open_index_warning(2_001);
        for needed in [
            ONE_OPEN_OWNER_SCRIPT,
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
