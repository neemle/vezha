// VEZHA-37: the utility commands of main (slice H2).

use crate::*;

pub(crate) fn init_tracing() {
    // VEZHA-207: RUST_LOG on top of a pin that keeps the targets that log payloads (statement
    // parameters, WebSocket frames) at `info`: `log_filter`
    let filter = log_filter::env_filter(env::var("RUST_LOG").ok().as_deref());

    tracing_subscriber::fmt().with_env_filter(filter).init();
}

pub(crate) async fn run_utility_command() -> Result<bool> {
    let mut args = env::args().skip(1);
    let Some(command) = args.next() else {
        return Ok(false);
    };

    match command.as_str() {
        "healthcheck" => {
            run_healthcheck()?;
            Ok(true)
        }
        "migrate" => {
            run_migrate(args.collect()).await?;
            Ok(true)
        }
        "seed" => {
            run_seed().await?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

pub(crate) fn run_healthcheck() -> Result<()> {
    use std::io::{Read, Write};

    let port = resolve_port().context("failed to resolve healthcheck port")?;
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, StdDuration::from_secs(2))
        .with_context(|| format!("healthcheck tcp connect failed for {addr}"))?;
    stream.set_read_timeout(Some(StdDuration::from_secs(3)))?;

    // Try HTTP health endpoint first (business-api mode)
    write!(
        stream,
        "GET /api/health HTTP/1.0\r\nHost: localhost\r\n\r\n"
    )
    .context("healthcheck write failed")?;

    let mut buf = vec![0u8; 256];
    let n = stream.read(&mut buf).unwrap_or(0);
    let response = String::from_utf8_lossy(&buf[..n]);

    // Any HTTP response (even 404) means the server is alive and healthy.
    // TCP connect already succeeded, so the service is running.
    if response.contains("200") || response.contains("404") || response.contains("HTTP/") {
        return Ok(());
    }

    // For gRPC-only modes: TCP connect success is enough
    if n == 0 || !response.contains("HTTP/") {
        return Ok(());
    }

    anyhow::bail!(
        "healthcheck failed: {}",
        response.lines().next().unwrap_or("no response")
    );
}

pub(crate) async fn run_migrate(args: Vec<String>) -> Result<()> {
    validate_migrate_args(&args)?;

    let business_conn = required_business_connection_string()?;
    startup::apply_business_schema_at_start(&business_conn).await?;

    if let Some(metrics_conn) = optional_metrics_connection_string() {
        startup::apply_metrics_schema_at_start(&metrics_conn).await?;
    } else {
        warn!("metrics DB connection string is missing; skipping metrics migration");
    }

    info!("migrate command completed");
    Ok(())
}

pub(crate) async fn run_seed() -> Result<()> {
    let business_conn = required_business_connection_string()?;
    startup::apply_business_schema_at_start(&business_conn).await?;
    info!("seed command completed (admin seeding removed — use Keycloak realm roles)");
    Ok(())
}

pub(crate) async fn run_db_migrator_mode() -> Result<()> {
    run_migrate(vec!["up".to_string()]).await
}

pub(crate) fn validate_migrate_args(args: &[String]) -> Result<()> {
    if args.is_empty() || args[0] == "up" {
        return Ok(());
    }

    bail!(
        "unsupported migrate command {:?}; only `migrate up` is supported",
        args
    );
}

/// Test builds only (VEZHA-29 S-RAW-1): the harness of the database tier applies a schema TEXT to its template databases. No production code
/// runs a script text any more: the schema is a migration of the Postgres adapter (`startup::apply_business_schema`,
/// `startup::apply_metrics_schema`).
#[cfg(test)]
pub(crate) async fn apply_migration(connection: &str, sql: &str, label: &str) -> Result<()> {
    let client = connect_postgres(connection, label).await?;
    client
        .batch_execute(sql)
        .await
        .with_context(|| format!("failed to apply {label} database migration"))?;
    if label == "business" {
        report_missing_trial_index(&client).await;
    }
    Ok(())
}

/// The number of OPEN incidents above which the start-up schema block does not build the one-open unique index itself
/// (VEZHA-208 E-INC-2, F-2; 2000 since E-INC-3, QF-3: the E-INC-2 QA lab measured every read and write of `incidents`
/// blocked for 12.8 s at 2000 open incidents on 500000 rows and 37.6 s at 9999, and the cost has a part that grows with
/// the table). The SQL of the block (`bootstrap/schema.rs`) spells the same number; a test pins the two together.
pub(crate) const ONE_OPEN_INLINE_MAX_OPEN: i64 = 2_000;

/// The owner-run script that builds the index without a table lock, named as the SCHEMA BLOCK of the baseline migration spells it in its own
/// `RAISE WARNING` (frozen text: the baseline is the old start-up script byte for byte; the file moved, see [`ONE_OPEN_RUNBOOK_PATH`]).
#[cfg(test)]
pub(crate) const ONE_OPEN_OWNER_SCRIPT: &str = "sql/incident-one-open-up-concurrently.sql";

/// Where that script is since VEZHA-29 S-RAW-1 (the eight scripts of `sql/` became migrations): in the directory of the migration that carries
/// its down, next to it. The start-up warning prints THIS path.
pub(crate) const ONE_OPEN_RUNBOOK_PATH: &str = "rust-backend/crates/vezha-adapter-postgres/migrations/business/00000000000008_incident_one_open/runbook-up-concurrently.sql";

/// The text of the start-up warning of an absent one-open index with `open` open incidents: names the script, says why
/// it was not run here and what the service does without the index.
pub(crate) fn one_open_index_warning(open: i64) -> String {
    format!(
        "VEZHA-208 E-INC: idx_incidents_one_open_per_alert is ABSENT after the start-up schema script ({open} open \
         incidents; the start-up builds it itself only up to {ONE_OPEN_INLINE_MAX_OPEN}, above that it would hold the \
         incidents table for more than ten seconds). The service runs WITHOUT it: the alert evaluator still keeps one \
         open incident per rule, server and dimension by its advisory lock and the check under it, only a lost lock \
         (a stalled connection) can let a duplicate in, and it adopts the open incidents of the release before the \
         keys at their first evaluation (keyed, not announced again). Build the index without a lock: run \
         {ONE_OPEN_RUNBOOK_PATH} with psql \
         outside a transaction, then restart; the next start finds the index and does nothing"
    )
}

/// What `report_missing_trial_index` reads, in one statement: whether the trial index exists, whether the one-open
/// incident index is absent (or INVALID), and, only then, how many incidents are open.
const START_UP_INDEXES_SQL: &str = "WITH one_open AS (SELECT EXISTS (SELECT 1 FROM pg_index x \
         JOIN pg_class c ON c.oid = x.indexrelid WHERE c.relname = 'idx_incidents_one_open_per_alert' \
         AND x.indrelid = to_regclass('incidents') AND x.indisvalid) AS present) \
     SELECT EXISTS (SELECT 1 FROM pg_indexes WHERE indexname = 'idx_licenses_one_trial_per_customer'), \
         NOT one_open.present, \
         CASE WHEN one_open.present THEN 0 \
              ELSE (SELECT count(*) FROM incidents WHERE ended_at IS NULL) END \
     FROM one_open";

/// The driver's client as the start-up checks take it (E-INC-4: ONE name for it in this file, so that the check that
/// answers the evaluator adds no second mention of the driver's type).
type StartUpClient = tokio_postgres::Client;

/// VEZHA-164 (BERSERK fix batch 1): the start-up schema block that builds
/// `idx_licenses_one_trial_per_customer` downgrades its own failure to a WARNING (it must not
/// stop a start-up), and a warning raised inside the SQL script is only a database notice nobody
/// reads. So after the script this checks that the index really exists and, when it does not,
/// logs an ERROR (never fails the start-up: the join statement's NOT EXISTS still mints at most
/// one trial per customer; only the backstop against two racing joins is missing). Returns
/// `true` when the index is absent. A failing check is logged and counts as "not absent".
///
/// VEZHA-208 E-INC-2 (F-2) rides the same read, for the same reason (the warning the schema block raises when it
/// refuses to build the one-open incident index above 2 000 open incidents is a database notice nobody reads): when
/// `idx_incidents_one_open_per_alert` is absent or INVALID the check logs ONE warning per start that names the
/// owner-run script (`one_open_index_warning`); the return value is still the trial index's.
pub(crate) async fn report_missing_trial_index(client: &StartUpClient) -> bool {
    report_start_up_read(read_start_up_indexes(client).await)
}

/// What the ONE start-up read of the indexes says (E-INC-6, N-1: the report and the evaluator's adoption flag are both
/// made from it, so a database that does not answer costs one bound, not two): (the trial index exists, the one-open
/// index is absent or INVALID, how many incidents are open when it is absent); `None` when it could not be read.
pub(crate) type StartUpRead = Option<(bool, bool, i64)>;

/// The start-up check of the indexes: ONE bounded read, reported (the warning and the error of
/// [`report_missing_trial_index`]) and handed back, for the caller that needs more than the report (the auxiliary
/// modes: [`adoption_of`] the read tells the alert evaluator whether an adoption can still be needed).
pub(crate) async fn check_start_up_indexes(client: &StartUpClient) -> StartUpRead {
    let read = read_start_up_indexes(client).await;
    report_start_up_read(read);
    read
}

/// What a start-up logs for the read: the one-open warning, the trial index error; the trial index is absent.
pub(crate) fn report_start_up_read(read: StartUpRead) -> bool {
    let Some((trial_index_is_there, one_open_absent, open)) = read else {
        return false;
    };
    if one_open_absent {
        warn!("{}", one_open_index_warning(open));
    }
    if !trial_index_is_there {
        log_trial_index_missing();
    }
    !trial_index_is_there
}

/// What [`START_UP_INDEXES_SQL`] says, in one read (the ONE call of that statement): whether the trial index exists,
/// whether the one-open incident index is absent (or INVALID) and how many incidents are open (only when it is absent);
/// `None` when the read failed (logged).
pub(crate) async fn read_start_up_indexes(client: &StartUpClient) -> StartUpRead {
    let row = bounded_read(
        START_UP_READ_LIMIT,
        client.query_one(START_UP_INDEXES_SQL, &[]),
    )
    .await?;
    Some((row.get(0), row.get(1), row.get(2)))
}

/// How long the start-up read of the indexes may take (VEZHA-208 E-INC-5, N-1 of the E-INC-4 QA review): the read is
/// awaited before the process binds its port and counts `incidents` when the one-open index is absent, so a lock held
/// on that table (or a stalled connection) must not hold the start-up for ever. A read that runs out is an UNREADABLE
/// one: `None`, which reads `Possible` for the evaluator (the answer that cannot lose an adoption) and "not absent" for
/// the trial index (as any failed check does). Generous: the count of 500 000 incidents takes milliseconds. E-INC-6
/// (N-1 of the E-INC-5 QA review): the process makes this read ONCE (two reads, the report and the adoption flag, held
/// the port up to twice the limit: 20.36 s measured), so the start-up waits at most this long for it.
pub(crate) const START_UP_READ_LIMIT: StdDuration = StdDuration::from_secs(10);

/// `read`, bounded by `limit`: its value, or `None` (logged) when it failed or did not answer in time. The connection of
/// a read that ran out is the schema step's own (E-INC-6: it is dropped when the step ends), never put back busy.
pub(crate) async fn bounded_read<T, E: std::fmt::Display>(
    limit: StdDuration,
    read: impl std::future::Future<Output = Result<T, E>>,
) -> Option<T> {
    match tokio::time::timeout(limit, read).await {
        Ok(Ok(value)) => Some(value),
        Ok(Err(err)) => {
            warn!(%err, "could not check that the start-up indexes exist");
            None
        }
        Err(_) => {
            warn!(
                limit_secs = limit.as_secs_f64(),
                "the check of the start-up indexes did not answer in time"
            );
            None
        }
    }
}

/// Can an adoption of the open incidents of the release before the keys still be needed (E-INC-4)? Asked of the start-up
/// read the schema step already made (E-INC-6, N-1: there is no second read): the one-open index PRESENT (built by the
/// start-up block or the owner-run script, which key or collapse every incident a key can name before it is built) is
/// `Settled`; ABSENT (the start-up refused above 2 000 open incidents, or failed) or an unreadable check is `Possible`.
pub(crate) fn adoption_of(read: StartUpRead) -> crate::alert_eval::LegacyAdoption {
    match read {
        Some((_, false, _)) => crate::alert_eval::LegacyAdoption::Settled,
        _ => crate::alert_eval::LegacyAdoption::Possible,
    }
}

/// The ERROR line of an absent trial index (VEZHA-164): why it may be absent, what still holds, what to do.
fn log_trial_index_missing() {
    error!(
        "VEZHA-164: idx_licenses_one_trial_per_customer is ABSENT after the start-up schema script: \
         either another start-up was creating it, or a customer holds more than one trial licence \
         (SELECT customer_id FROM licenses WHERE is_trial GROUP BY customer_id HAVING count(*) > 1). \
         The join statement still mints at most one trial per customer through its NOT EXISTS, but two \
         racing joins are no longer stopped by the index; review the rows and restart"
    );
}
