//! VEZHA-29 S-RAW-1c QA: lab tools against topologies the migrator may meet (opt-in, `#[ignore]`d, in no gate). They do nothing unless
//! `QA_LAB_URL` is set. The point of each is a COUNT over many runs, not one verdict:
//!
//! * `lab_the_probe_over_many_runs`: `QA_LAB_ROUNDS` runs of the real `migrate_up` through `QA_LAB_URL` (a pooler, a TCP proxy that
//!   opens a backend per client, a direct address), `QA_LAB_LOAD` other clients of one-statement transactions on the same URL, and the
//!   expectation `QA_LAB_EXPECT` = `accept` (every run must be accepted), `refuse` (every run must be refused with `Pooler`) or `any`
//!   (only counted). After every run `QA_LAB_DIRECT` (the same database, direct) must show NO advisory lock; at the end three
//!   concurrent clients of `QA_LAB_URL` read the four session settings, which must be the defaults of a direct session.
//! * `lab_the_settings_on_every_path_through_a_session_pooler`: the paths out of a run (done, a failed migration, a lock that is not
//!   given, the phase bound, the caller dropping the future) over a SESSION-mode pooler whose `server_reset_query` does NOT reset
//!   (so a setting left on a server connection stays visible): what a later client of the same server connections reads after each.
//!   Needs `QA_LAB_URL` (the pooler, any database name: the lab creates `qa_lab_*` databases through `QA_LAB_DIRECT`'s server) and
//!   `QA_LAB_DIRECT` (an admin URL of the same server, direct).
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::migrator_db::{TestMigration, TestSource, limits, text};
use diesel_async::{AsyncConnection, AsyncPgConnection, SimpleAsyncConnection};
use vezha_adapter_postgres::{
    MigrateError, MigrationLimits, MigrationSet, migrate_up, migrate_up_with,
};

const SETTINGS: [&str; 4] = [
    "lock_timeout",
    "statement_timeout",
    "idle_in_transaction_session_timeout",
    "client_connection_check_interval",
];

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn with_database(url: &str, database: &str) -> String {
    let (head, tail) = url.rsplit_once('/').expect("a url with a database");
    let rest = tail
        .split_once('?')
        .map(|(_, q)| format!("?{q}"))
        .unwrap_or_default();
    format!("{head}/{database}{rest}")
}

async fn read_settings(url: &str) -> Result<Vec<String>, String> {
    let mut conn = AsyncPgConnection::establish(url)
        .await
        .map_err(|e| e.to_string())?;
    let mut seen = Vec::new();
    for name in SETTINGS {
        seen.push(
            text(
                &mut conn,
                &format!("SELECT current_setting('{name}') AS line"),
            )
            .await,
        );
    }
    Ok(seen)
}

/// Three clients at the same moment (a session pooler gives each its own server connection; the migrator's is one of them when it was
/// the last one released).
async fn read_settings_together(url: &str, clients: usize) -> Vec<Vec<String>> {
    let mut held = Vec::new();
    for _ in 0..clients {
        // (a session pooler with fewer server connections than clients makes the next client wait: bounded here)
        if let Ok(Ok(conn)) =
            tokio::time::timeout(Duration::from_secs(5), AsyncPgConnection::establish(url)).await
        {
            held.push(conn);
        }
    }
    let mut all = Vec::new();
    for conn in held.iter_mut() {
        let mut seen = Vec::new();
        for name in SETTINGS {
            seen.push(text(conn, &format!("SELECT current_setting('{name}') AS line")).await);
        }
        all.push(seen);
    }
    all
}

async fn advisory_locks(direct: &mut AsyncPgConnection) -> String {
    text(
        direct,
        "SELECT count(*)::text AS line FROM pg_locks WHERE locktype = 'advisory'",
    )
    .await
}

#[tokio::test]
#[ignore = "a lab tool: needs QA_LAB_URL (and QA_LAB_DIRECT)"]
async fn lab_the_probe_over_many_runs() {
    let Some(url) = env("QA_LAB_URL") else {
        eprintln!("qa lab: QA_LAB_URL is not set; nothing to do");
        return;
    };
    let direct_url = env("QA_LAB_DIRECT").expect("QA_LAB_DIRECT (the same database, direct)");
    let rounds: usize = env("QA_LAB_ROUNDS")
        .and_then(|v| v.parse().ok())
        .unwrap_or(20);
    let load: usize = env("QA_LAB_LOAD").and_then(|v| v.parse().ok()).unwrap_or(0);
    let expect = env("QA_LAB_EXPECT").unwrap_or_else(|| "any".to_string());
    let mut direct = AsyncPgConnection::establish(&direct_url)
        .await
        .expect("the direct connection");
    let defaults = read_settings(&direct_url).await.expect("defaults");
    let stop = Arc::new(AtomicBool::new(false));
    let mut others = Vec::new();
    for _ in 0..load {
        let (url, stop) = (url.clone(), stop.clone());
        others.push(tokio::spawn(async move {
            let Ok(mut conn) = AsyncPgConnection::establish(&url).await else {
                return;
            };
            while !stop.load(Ordering::Relaxed) {
                if conn.batch_execute("SELECT 1").await.is_err() {
                    return;
                }
            }
        }));
    }
    let (mut accepted, mut refused, mut other, mut lock_left) = (0, 0, 0, 0);
    for round in 1..=rounds {
        let started = Instant::now();
        let outcome = migrate_up(&url, MigrationSet::Business, &limits()).await;
        match &outcome {
            Ok(done) => {
                accepted += 1;
                if round <= 3 || expect != "accept" {
                    eprintln!(
                        "qa lab: round {round}: ACCEPTED in {:?}, applied {}",
                        started.elapsed(),
                        done.applied.len()
                    );
                }
            }
            Err(MigrateError::Pooler(text)) => {
                refused += 1;
                if round <= 3 {
                    eprintln!(
                        "qa lab: round {round}: refused in {:?}: {text}",
                        started.elapsed()
                    );
                }
            }
            Err(e) => {
                other += 1;
                eprintln!(
                    "qa lab: round {round}: ANOTHER outcome in {:?}: {e}",
                    started.elapsed()
                );
            }
        }
        let locks = advisory_locks(&mut direct).await;
        if locks != "0" {
            lock_left += 1;
            eprintln!("qa lab: round {round}: {locks} advisory lock(s) LEFT on the server");
            // the round's own leftover is counted once: the stranded session is ended so the next round starts clean
            let later = read_settings_together(&url, 3).await;
            let leaked = later.iter().filter(|r| **r != defaults).count();
            eprintln!(
                "qa lab: round {round}: later clients that read a leaked setting: {leaked} of {}",
                later.len()
            );
            let _ = text(
                &mut direct,
                "SELECT count(pg_terminate_backend(pid))::text AS line FROM pg_locks WHERE locktype = 'advisory'",
            )
            .await;
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }
    stop.store(true, Ordering::Relaxed);
    for o in others {
        let _ = tokio::time::timeout(Duration::from_secs(5), o).await;
    }
    eprintln!(
        "qa lab: SUMMARY rounds {rounds} load {load}: accepted {accepted}, refused {refused}, other {other}, rounds that left a lock {lock_left}"
    );
    let later = read_settings_together(&url, 3).await;
    eprintln!("qa lab: defaults {defaults:?}; three concurrent later clients read {later:?}");
    if expect != "any" {
        for read in &later {
            assert_eq!(
                read, &defaults,
                "a later client reads a setting the run left"
            );
        }
        assert_eq!(lock_left, 0, "an advisory lock was left on the server");
    }
    match expect.as_str() {
        "accept" => assert_eq!(
            accepted, rounds,
            "every run is accepted ({refused} refused, {other} other)"
        ),
        "refuse" => assert_eq!(
            refused, rounds,
            "every run is refused ({accepted} accepted, {other} other)"
        ),
        _ => {}
    }
}

fn slow_migration(sleep_secs: u32) -> TestSource {
    TestSource(vec![
        TestMigration::new(
            "00000000000001_t",
            "CREATE TABLE qa_lab_t (a int)",
            "DROP TABLE qa_lab_t",
            true,
        ),
        TestMigration::new(
            "00000000000002_slow",
            &format!("SELECT pg_sleep({sleep_secs})"),
            "SELECT 1",
            true,
        ),
    ])
}

fn failing_migration() -> TestSource {
    TestSource(vec![
        TestMigration::new(
            "00000000000001_t",
            "CREATE TABLE qa_lab_t (a int)",
            "DROP TABLE qa_lab_t",
            true,
        ),
        TestMigration::new("00000000000002_bad", "SELECT 1 / 0", "SELECT 1", true),
    ])
}

fn ok_migration() -> TestSource {
    TestSource(vec![TestMigration::new(
        "00000000000001_t",
        "CREATE TABLE qa_lab_t (a int)",
        "DROP TABLE qa_lab_t",
        true,
    )])
}

#[tokio::test]
#[ignore = "a lab tool: needs QA_LAB_URL (a SESSION pooler with a non-resetting server_reset_query) and QA_LAB_DIRECT (an admin URL, direct)"]
async fn lab_the_settings_on_every_path_through_a_session_pooler() {
    let (Some(pooled), Some(admin)) = (env("QA_LAB_URL"), env("QA_LAB_DIRECT")) else {
        eprintln!("qa lab: QA_LAB_URL / QA_LAB_DIRECT are not set; nothing to do");
        return;
    };
    let mut direct = AsyncPgConnection::establish(&admin).await.expect("admin");
    let defaults = read_settings(&admin).await.expect("defaults");
    eprintln!("qa lab: defaults of a direct session: {defaults:?}");
    let short = MigrationLimits {
        lock_timeout: Duration::from_secs(1),
        phase: Duration::from_secs(120),
        ..limits()
    };
    let mut leaks: Vec<String> = Vec::new();
    for path in [
        "done",
        "failed migration",
        "lock refused",
        "phase bound",
        "future dropped in the lock wait",
        "future dropped in a migration",
    ] {
        let name = format!("qa_lab_{}", path.replace(' ', "_"));
        direct
            .batch_execute(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
            .await
            .expect("drop the database of the path");
        direct
            .batch_execute(&format!("CREATE DATABASE {name}"))
            .await
            .expect("a database of the path");
        let url = with_database(&pooled, &name);
        let direct_db = with_database(&admin, &name);
        // a session on the database that holds the start-up lock, when the path wants the lock refused or waited for
        let mut holder = None;
        if path.starts_with("lock refused") || path.contains("lock wait") {
            let mut h = AsyncPgConnection::establish(&direct_db)
                .await
                .expect("holder");
            h.batch_execute(
                "SELECT pg_advisory_lock(hashtextextended('vezha:startup:business-database', 0))",
            )
            .await
            .expect("the lock");
            holder = Some(h);
        }
        let started = Instant::now();
        let result = match path {
            "done" => migrate_up_with(
                &url,
                ok_migration(),
                "vezha:startup:business-database",
                &limits(),
            )
            .await
            .map(|_| ()),
            "failed migration" => migrate_up_with(
                &url,
                failing_migration(),
                "vezha:startup:business-database",
                &limits(),
            )
            .await
            .map(|_| ()),
            "lock refused" => migrate_up_with(
                &url,
                ok_migration(),
                "vezha:startup:business-database",
                &short,
            )
            .await
            .map(|_| ()),
            "phase bound" => {
                let phase = MigrationLimits {
                    phase: Duration::from_secs(2),
                    ..limits()
                };
                migrate_up_with(
                    &url,
                    slow_migration(8),
                    "vezha:startup:business-database",
                    &phase,
                )
                .await
                .map(|_| ())
            }
            "future dropped in the lock wait" => {
                let _ = tokio::time::timeout(
                    Duration::from_millis(1500),
                    migrate_up_with(
                        &url,
                        ok_migration(),
                        "vezha:startup:business-database",
                        &limits(),
                    ),
                )
                .await;
                Ok(())
            }
            _ => {
                let _ = tokio::time::timeout(
                    Duration::from_millis(2500),
                    migrate_up_with(
                        &url,
                        slow_migration(8),
                        "vezha:startup:business-database",
                        &limits(),
                    ),
                )
                .await;
                Ok(())
            }
        };
        eprintln!(
            "qa lab: path `{path}` ended after {:?}: {result:?}",
            started.elapsed()
        );
        drop(holder);
        // (the blocking thread of a cancelled migration is still in its sleep: let the server finish it before reading)
        if path.contains("migration") || path.contains("phase") {
            tokio::time::sleep(Duration::from_secs(9)).await;
        }
        let locks = text(
            &mut direct,
            "SELECT count(*)::text AS line FROM pg_locks WHERE locktype = 'advisory'",
        )
        .await;
        let later = read_settings_together(&url, 3).await;
        let leaked: Vec<_> = later.iter().filter(|r| **r != defaults).cloned().collect();
        eprintln!(
            "qa lab: path `{path}`: advisory locks left {locks}; later clients: {later:?}; leaked: {}",
            !leaked.is_empty()
        );
        if !leaked.is_empty() || locks != "0" {
            leaks.push(format!("{path}: locks {locks}, settings {leaked:?}"));
        }
    }
    eprintln!("qa lab: SUMMARY leaks: {leaks:?}");
}
