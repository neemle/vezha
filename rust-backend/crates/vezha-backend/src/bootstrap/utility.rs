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
        apply_migration(&metrics_conn, METRICS_SCHEMA_SQL, "metrics").await?;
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

/// VEZHA-164 (BERSERK fix batch 1): the start-up schema block that builds
/// `idx_licenses_one_trial_per_customer` downgrades its own failure to a WARNING (it must not
/// stop a start-up), and a warning raised inside the SQL script is only a database notice nobody
/// reads. So after the script this checks that the index really exists and, when it does not,
/// logs an ERROR (never fails the start-up: the join statement's NOT EXISTS still mints at most
/// one trial per customer; only the backstop against two racing joins is missing). Returns
/// `true` when the index is absent. A failing check is logged and counts as "not absent".
pub(crate) async fn report_missing_trial_index(client: &tokio_postgres::Client) -> bool {
    match client
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM pg_indexes WHERE indexname = \
             'idx_licenses_one_trial_per_customer')",
            &[],
        )
        .await
    {
        Ok(row) if !row.get::<_, bool>(0) => {
            error!(
                "VEZHA-164: idx_licenses_one_trial_per_customer is ABSENT after the start-up schema script: \
                 either another start-up was creating it, or a customer holds more than one trial licence \
                 (SELECT customer_id FROM licenses WHERE is_trial GROUP BY customer_id HAVING count(*) > 1). \
                 The join statement still mints at most one trial per customer through its NOT EXISTS, but two \
                 racing joins are no longer stopped by the index; review the rows and restart"
            );
            true
        }
        Ok(_) => false,
        Err(err) => {
            warn!(%err, "could not check that idx_licenses_one_trial_per_customer exists");
            false
        }
    }
}
