//! VEZHA-29 S-RAW-1c: the S-RAW-1b QA's test sequence for QB-2, against a REAL connection pooler (PgBouncer). A LAB TOOL, opt-in: it does
//! nothing unless `SRAW1C_POOLER_URL` (the database through the pooler) and `SRAW1C_DIRECT_URL` (the same database, direct) are set; the
//! database must exist and be EMPTY. It is `#[ignore]`d like every test that needs a server and is not part of any gate.
//!
//! `SRAW1C_EXPECT=refuse` (the default) is a pooler in transaction or statement mode; `SRAW1C_EXPECT=accept` is a session-mode pooler, which
//! is as safe as a direct connection and must go through. `SRAW1C_LOAD=<n>` runs n other clients of one-statement transactions through the
//! pooler during the refusals (the QA's pool of twenty with ten clients). `SRAW1C_ROUNDS=<n>` is the number of refusals (six by default).
//!
//! For a refusal it asserts what the S-RAW-1b QA measured as broken: (1) the run is refused with `MigrateError::Pooler`, (2) nothing was
//! applied and the bookkeeping table is absent, (3) NO advisory lock is left on the server, (4) a later client through the pooler reads the
//! default of the four settings, (5) a correct DIRECT run afterwards takes the lock at once and migrates. The numbers are printed.
mod common;

use std::time::{Duration, Instant};

use common::migrator_db::{limits, text};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use vezha_adapter_postgres::{MigrateError, MigrationSet, migrate_up};

#[derive(diesel::QueryableByName)]
struct Setting {
    #[diesel(sql_type = diesel::sql_types::Text)]
    line: String,
}

const SETTINGS: [&str; 4] = [
    "lock_timeout",
    "statement_timeout",
    "idle_in_transaction_session_timeout",
    "client_connection_check_interval",
];

/// The four settings as a LATER client of the pooler reads them. `None` when this lab's own client (diesel-async: named prepared
/// statements) cannot use the pooler at all (PgBouncer before 1.21 with more than one server connection): the lab script reads them with
/// `psql` (the simple protocol) in that case.
async fn settings_through(url: &str) -> Option<Vec<String>> {
    let mut conn = match AsyncPgConnection::establish(url).await {
        Ok(conn) => conn,
        Err(e) if e.to_string().contains("prepared statement") => return None,
        Err(e) => panic!("a client of the pooler: {e}"),
    };
    let mut seen = Vec::new();
    for name in SETTINGS {
        let rows = diesel::sql_query(format!("SELECT current_setting('{name}') AS line"))
            .load::<Setting>(&mut conn)
            .await;
        match rows {
            Ok(rows) => seen.push(rows.into_iter().next().map(|r| r.line).unwrap_or_default()),
            Err(e) if e.to_string().contains("prepared statement") => return None,
            Err(e) => panic!("{name}: {e}"),
        }
    }
    Some(seen)
}

async fn advisory_locks(direct: &mut AsyncPgConnection) -> String {
    text(
        direct,
        "SELECT count(*)::text AS line FROM pg_locks WHERE locktype = 'advisory' \
         AND database = (SELECT oid FROM pg_database WHERE datname = current_database())",
    )
    .await
}

#[tokio::test]
#[ignore = "a lab tool: needs SRAW1C_POOLER_URL and SRAW1C_DIRECT_URL (a PgBouncer in front of an empty database)"]
async fn qb2_the_qa_sequence_against_a_real_pooler() {
    let (Ok(pooled), Ok(direct_url)) = (
        std::env::var("SRAW1C_POOLER_URL"),
        std::env::var("SRAW1C_DIRECT_URL"),
    ) else {
        eprintln!("sraw1c lab: SRAW1C_POOLER_URL / SRAW1C_DIRECT_URL are not set; nothing to do");
        return;
    };
    let accept = std::env::var("SRAW1C_EXPECT").as_deref() == Ok("accept");
    let rounds: usize = std::env::var("SRAW1C_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(6);
    let load: usize = std::env::var("SRAW1C_LOAD")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut direct = AsyncPgConnection::establish(&direct_url)
        .await
        .expect("the direct connection");
    let defaults_direct = {
        let mut seen = Vec::new();
        for name in SETTINGS {
            seen.push(
                text(
                    &mut direct,
                    &format!("SELECT current_setting('{name}') AS line"),
                )
                .await,
            );
        }
        seen
    };
    eprintln!("sraw1c lab: defaults on a direct session: {defaults_direct:?}");

    // the other clients of the pooler: one-statement transactions in a loop
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut others = Vec::new();
    for _ in 0..load {
        let (url, stop) = (pooled.clone(), stop.clone());
        others.push(tokio::spawn(async move {
            let Ok(mut conn) = AsyncPgConnection::establish(&url).await else {
                return;
            };
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                if conn.batch_execute("SELECT 1").await.is_err() {
                    return;
                }
            }
        }));
    }

    if accept {
        let started = Instant::now();
        let outcome = migrate_up(&pooled, MigrationSet::Business, &limits())
            .await
            .expect("a session-mode pooler is as good as a direct connection");
        eprintln!(
            "sraw1c lab: a session-mode pooler: applied {} migrations in {:?}",
            outcome.applied.len(),
            started.elapsed()
        );
        assert!(!outcome.applied.is_empty());
        assert_eq!(advisory_locks(&mut direct).await, "0");
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        return;
    }

    let mut refused = 0;
    for round in 1..=rounds {
        let started = Instant::now();
        let error = migrate_up(&pooled, MigrationSet::Business, &limits())
            .await
            .expect_err("through a pooler in transaction or statement mode the run is refused");
        eprintln!(
            "sraw1c lab: round {round}: refused in {:?}: {error}",
            started.elapsed()
        );
        assert!(
            matches!(&error, MigrateError::Pooler(text) if text.contains("pooler")),
            "round {round}: {error}"
        );
        refused += 1;
        // nothing applied, nothing left on the server
        assert_eq!(
            text(
                &mut direct,
                "SELECT (to_regclass('__diesel_schema_migrations') IS NULL)::text AS line"
            )
            .await,
            "true",
            "round {round}: nothing was applied (the bookkeeping table is absent)"
        );
        assert_eq!(
            advisory_locks(&mut direct).await,
            "0",
            "round {round}: no advisory lock is left on any server connection"
        );
    }
    // (4) a later client through the pooler sees the defaults, not the run's `2min / 5min / 1min / 2s`
    for _ in 0..5 {
        let Some(later) = settings_through(&pooled).await else {
            eprintln!(
                "sraw1c lab: this pooler cannot serve the lab's own client (prepared statements): step 4 is read with psql by the lab script"
            );
            break;
        };
        eprintln!("sraw1c lab: a later client through the pooler reads {later:?}");
        assert_eq!(
            later, defaults_direct,
            "the settings of a refused run never reached a shared server connection"
        );
    }
    // (5) a correct direct start is not blocked by anything the refusals left
    let started = Instant::now();
    let outcome = migrate_up(&direct_url, MigrationSet::Business, &limits())
        .await
        .expect("a correct direct start after the refusals");
    eprintln!(
        "sraw1c lab: {refused} refusals, then a direct run applied {} migrations in {:?}",
        outcome.applied.len(),
        started.elapsed()
    );
    assert!(!outcome.applied.is_empty());
    assert_eq!(advisory_locks(&mut direct).await, "0");
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for other in others {
        let _ = tokio::time::timeout(Duration::from_secs(5), other).await;
    }
}
