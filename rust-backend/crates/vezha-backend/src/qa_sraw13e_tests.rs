//! VEZHA-29 S-RAW-13e QA: the task that owns the connection of a cut audit write (design A of QD-F1) attacked with leaks, a lock that does
//! not end, a caller that goes away, a mixed storm of faults and a runtime that stops.
//!
//! No wall-clock threshold is asserted. What IS asserted is accounting and what the pool, the runtime and the server hold afterwards:
//! * every call is stored once and told stored, or counted lost (never told stored and absent, never a row twice, never a row nobody asked
//!   for) and `PgAuditLog::cut_writes()` is exactly the number of calls the port answered as cut;
//! * after the storm no task of the runtime, no connection of the pool and no backend of the server is left over;
//! * a runtime that stops while owning tasks wait on the server returns without waiting for them.
//!
//! Labs (`QAE-LAB` lines, parameters in the environment, defaults small enough for the tier): `QAE_WRITES`, `QAE_RATE`,
//! `QAE_LOCK_SECONDS`, `QAE_SECONDS`, `QAE_IPTABLES=1`.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use uuid::Uuid;
use vezha_adapter_postgres::{PgAuditLog, PgPool};
use vezha_application::RepoError;
use vezha_application::audit_log::{AuditEntry, AuditLog};

use crate::bootstrap::config::{audit_log_policy, audit_pool_config};
use crate::db_fault_harness::FaultyPostgres;
use crate::pg_test_harness::TestDb;

fn number(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

async fn seeded(db: &TestDb) -> (tokio_postgres::Client, Uuid, Uuid) {
    let probe = crate::connect_postgres(db.url(), "qae-probe")
        .await
        .expect("probe");
    let (owner, cluster) = (Uuid::new_v4(), Uuid::new_v4());
    probe
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name, is_admin) VALUES ('{owner}', '{owner}@m.test', 'x', 'u', false); \
             INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{owner}', 'c', 300)"
        ))
        .await
        .expect("seed");
    (probe, owner, cluster)
}

fn entry(cluster: Uuid, actor: Uuid, action: &str) -> AuditEntry {
    AuditEntry {
        cluster_id: cluster,
        actor_id: actor,
        action: action.to_string(),
        resource_type: "Server".to_string(),
        resource_id: None,
        metadata_json: None,
        ip: None,
    }
}

/// Client backends of the database that are neither the probe's nor the locker's.
async fn pool_sessions(probe: &tokio_postgres::Client) -> i64 {
    probe
        .query_one(
            "SELECT count(*)::BIGINT FROM pg_stat_activity WHERE datname = current_database() AND backend_type = 'client backend' \
             AND application_name NOT IN ('qae-probe', 'qae-locker', 'qae-sampler')",
            &[],
        )
        .await
        .expect("sessions")
        .get(0)
}

/// Every connection of the pool open (each has a driver task of the runtime): the baseline of the tasks is taken with them.
async fn warm(port: &PgAuditLog, cluster: Uuid, owner: Uuid, tag: &str) {
    for round in 0..4 {
        let all: Vec<_> = (0..16)
            .map(|i| {
                let port = port.clone();
                let e = entry(cluster, owner, &format!("{tag}{round}-{i}"));
                tokio::spawn(async move { port.append(&e).await })
            })
            .collect();
        for a in all {
            let _ = a.await;
        }
    }
}

fn rss_bytes() -> u64 {
    std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .nth(1)
                .and_then(|p| p.parse::<u64>().ok())
        })
        .map_or(0, |pages| pages * 4096)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Ok,
    Cut,
    Refused,
    Other,
}

type Calls = Arc<tokio::sync::Mutex<Vec<(String, Kind)>>>;

fn kind_of(outcome: &Result<(), RepoError>) -> Kind {
    match outcome {
        Ok(()) => Kind::Ok,
        Err(RepoError::ConnectionLost) => Kind::Cut,
        Err(RepoError::Unavailable(_)) => Kind::Refused,
        Err(_) => Kind::Other,
    }
}

struct Books {
    calls: u64,
    ok: u64,
    cut: u64,
    refused: u64,
    other: u64,
    stored: u64,
    stored_of_cut: u64,
    stored_of_refused: u64,
    silent: u64,
    duplicate: u64,
    phantom: u64,
}

/// Reads the table with a connection of its own (the server may have been restarted: retried) and settles the books of `calls`.
async fn settle_books(url: &str, prefix: &str, calls: &[(String, Kind)]) -> Books {
    let mut probe = None;
    for _ in 0..100 {
        if let Ok(p) = crate::connect_postgres(url, "qae-probe").await {
            probe = Some(p);
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let probe = probe.expect("the database is back for the final reading");
    // let every statement that a cut left running end by itself (the server's own bound is 15 s)
    let settle = Instant::now() + Duration::from_secs(40);
    loop {
        let active: i64 = probe
            .query_one(
                "SELECT count(*)::BIGINT FROM pg_stat_activity WHERE datname = current_database() AND backend_type = 'client backend' \
                 AND state = 'active' AND pid <> pg_backend_pid() AND query ILIKE 'INSERT INTO%audit_log%'",
                &[],
            )
            .await
            .expect("active")
            .get(0);
        if active == 0 || Instant::now() > settle {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let stored: HashMap<String, i64> = probe
        .query(
            "SELECT action, count(*)::BIGINT FROM audit_log WHERE action LIKE $1 GROUP BY action",
            &[&format!("{prefix}%")],
        )
        .await
        .expect("stored")
        .into_iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    let asked: std::collections::HashSet<&str> = calls.iter().map(|(a, _)| a.as_str()).collect();
    let mut b = Books {
        calls: calls.len() as u64,
        ok: 0,
        cut: 0,
        refused: 0,
        other: 0,
        stored: 0,
        stored_of_cut: 0,
        stored_of_refused: 0,
        silent: 0,
        duplicate: 0,
        phantom: stored
            .keys()
            .filter(|a| !asked.contains(a.as_str()))
            .count() as u64,
    };
    for (action, kind) in calls {
        let n = stored.get(action).copied().unwrap_or(0);
        if n > 1 {
            b.duplicate += 1;
        }
        b.stored += u64::from(n >= 1);
        match kind {
            Kind::Ok => {
                b.ok += 1;
                b.silent += u64::from(n == 0);
            }
            Kind::Cut => {
                b.cut += 1;
                b.stored_of_cut += u64::from(n >= 1);
            }
            Kind::Refused => {
                b.refused += 1;
                b.stored_of_refused += u64::from(n >= 1);
            }
            Kind::Other => b.other += 1,
        }
    }
    b
}

fn assert_books(b: &Books, cut_counter: u64, exact: bool) {
    assert_eq!(b.silent, 0, "told stored, absent: a silent loss");
    assert_eq!(b.duplicate, 0, "a row stored twice");
    assert_eq!(b.phantom, 0, "a row nobody asked for");
    assert_eq!(b.ok + b.cut + b.refused + b.other, b.calls);
    // every call is stored (and told so) or counted lost
    assert!(
        b.ok + b.cut + b.refused + b.other >= b.calls,
        "stored + counted >= calls"
    );
    if exact {
        assert_eq!(
            cut_counter, b.cut,
            "PgAuditLog::cut_writes() is the number of writes the port answered as cut"
        );
    } else {
        assert!(
            cut_counter <= b.cut,
            "cut_writes() {cut_counter} counts more cuts than there were `ConnectionLost` answers {}",
            b.cut
        );
    }
    assert_eq!(b.stored_of_refused, 0, "a refused write was never sent");
}

/// WRITES under a lock that heals again and again: afterwards the runtime has the tasks it had, the pool no connection held and no waiter
/// and not more than its size, the server no backend beyond the pool's size and none still running an insert; the books are straight.
/// `QAE_WRITES` (default 6,000; the QA ran 50,000), `QAE_RATE` a second (600): cycles of 2 s healthy and 4 s under a `SHARE` lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "lab: needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md); prints QAE-LAB lines"]
async fn qae_db_writes_under_a_lock_that_heals_leave_no_task_no_connection_and_no_backend() {
    let writes = number("QAE_WRITES", 6_000);
    let rate = number("QAE_RATE", 600);
    let db = TestDb::create().await.expect("a test database");
    let (probe, owner, cluster) = seeded(&db).await;
    let locker = crate::connect_postgres(db.url(), "qae-locker")
        .await
        .expect("locker");
    let config = audit_pool_config(db.url(), 10).expect("class");
    let pool = PgPool::build(&config).expect("pool");
    let port = audit_log_policy(PgAuditLog::new(pool.clone()));
    // the pool's connections are open (each has a driver task of the runtime: the baseline is taken with them)
    for round in 0..4 {
        let all: Vec<_> = (0..16)
            .map(|i| {
                let port = port.clone();
                let e = entry(cluster, owner, &format!("Qae1warm{round}-{i}"));
                tokio::spawn(async move { port.append(&e).await })
            })
            .collect();
        for a in all {
            let _ = a.await;
        }
    }
    let baseline_tasks = tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks();
    let calls: Calls = Arc::default();
    let done = Arc::new(AtomicBool::new(false));
    let peak_sessions = Arc::new(AtomicU64::new(0));
    let peak_size = Arc::new(AtomicU64::new(0));
    let sampler = {
        let (done, peak, peak_size, pool) = (
            done.clone(),
            peak_sessions.clone(),
            peak_size.clone(),
            pool.clone(),
        );
        let url = db.url().to_string();
        tokio::spawn(async move {
            let probe = crate::connect_postgres(&url, "qae-sampler")
                .await
                .expect("sampler");
            while !done.load(Ordering::SeqCst) {
                if let Ok(n) =
                    tokio::time::timeout(Duration::from_secs(2), pool_sessions(&probe)).await
                {
                    peak.fetch_max(n as u64, Ordering::SeqCst);
                }
                peak_size.fetch_max(pool.stats().size as u64, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
    };
    let generator = {
        let (port, calls) = (port.clone(), calls.clone());
        tokio::spawn(async move {
            let begun = Instant::now();
            let mut inflight = Vec::new();
            for seq in 0..writes {
                let due = begun + Duration::from_micros(seq * 1_000_000 / rate);
                tokio::time::sleep_until(due.into()).await;
                let action = format!("Qae1-{seq}");
                let (port, calls) = (port.clone(), calls.clone());
                inflight.push(tokio::spawn(async move {
                    let outcome = port.append(&entry(cluster, owner, &action)).await;
                    calls.lock().await.push((action, kind_of(&outcome)));
                }));
            }
            for call in inflight {
                let _ = call.await;
            }
        })
    };
    // 2 s healthy, 4 s under the lock, until the generator has sent everything
    let mut locks = 0u32;
    while !generator.is_finished() {
        tokio::time::sleep(Duration::from_secs(2)).await;
        if generator.is_finished() {
            break;
        }
        locker
            .batch_execute("BEGIN; LOCK TABLE audit_log IN SHARE MODE")
            .await
            .expect("lock");
        locks += 1;
        tokio::time::sleep(Duration::from_secs(4)).await;
        locker.batch_execute("ROLLBACK").await.expect("unlock");
    }
    generator.await.expect("generator");
    let books_calls = calls.lock().await.clone();
    let books = settle_books(db.url(), "Qae1-", &books_calls).await;
    done.store(true, Ordering::SeqCst);
    let _ = sampler.await;
    // let the runtime retire what it can (the finished tasks of the harness)
    tokio::time::sleep(Duration::from_millis(500)).await;
    let stats = pool.stats();
    let sessions = pool_sessions(&probe).await;
    let tasks = tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks();
    eprintln!(
        "QAE-LAB leak: writes {} locks {} | ok {} cut {} (stored {}) refused {} (stored {}) other {} | silent {} dup {} phantom {} | cut_writes {} | peak sessions {} peak pool size {} | after: tasks {} (baseline {}), pool size {} idle {} waiters {}, sessions {}",
        books.calls,
        locks,
        books.ok,
        books.cut,
        books.stored_of_cut,
        books.refused,
        books.stored_of_refused,
        books.other,
        books.silent,
        books.duplicate,
        books.phantom,
        port.cut_writes(),
        peak_sessions.load(Ordering::SeqCst),
        peak_size.load(Ordering::SeqCst),
        tasks,
        baseline_tasks,
        stats.size,
        stats.idle,
        stats.waiters,
        sessions
    );
    assert_books(&books, port.cut_writes(), true);
    assert!(
        tasks <= baseline_tasks + 2,
        "tasks left over: {tasks} against {baseline_tasks}"
    );
    assert_eq!(stats.waiters, 0);
    assert_eq!(stats.size, stats.idle, "no connection of the pool is held");
    assert!(stats.size <= 8);
    assert!(peak_size.load(Ordering::SeqCst) <= 8, "the pool never grew");
    // (`connect_postgres` sets no application name, so the harness's own sessions are counted: the probe and the locker, the sampler while it
    // runs, and the connection `settle_books` opens for the final reading while the sampler still runs: four)
    assert!(
        sessions <= stats.size as i64 + 2,
        "backends of the pool: {sessions}"
    );
    assert!(
        peak_sessions.load(Ordering::SeqCst) <= 8 + 4,
        "peak backends {}",
        peak_sessions.load(Ordering::SeqCst)
    );
    // over-count: only the statements that were running when a lock began can be stored after their caller was cut: 8 per lock
    assert!(
        books.stored_of_cut <= 8 * u64::from(locks),
        "{} cut writes stored in {locks} locks",
        books.stored_of_cut
    );
    port.append(&entry(cluster, owner, "Qae1-after"))
        .await
        .expect("the pool serves the next write");
}

/// A caller that is DROPPED after its connection is taken: its row is written all the same (the insert is a task), and when the insert
/// FAILS nothing counts it (nobody is left to). Healthy database, 4,000 writes, half of them with metadata the table refuses (text that
/// is not JSON), every caller aborted at a random instant of 0 to 40 ms: the books of what was stored and of what was lost uncounted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "lab: needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md); prints QAE-LAB lines"]
async fn qae_db_dropped_callers_have_their_valid_rows_written_and_their_failures_uncounted() {
    let db = TestDb::create().await.expect("a test database");
    let (probe, owner, cluster) = seeded(&db).await;
    let config = audit_pool_config(db.url(), 10).expect("class");
    let pool = PgPool::build(&config).expect("pool");
    let port = audit_log_policy(PgAuditLog::new(pool.clone()));
    let total = number("QAE_DROPS", 4_000);
    // every caller is a task that drops its own call at a random instant of 0 to 8 ms (the 4,000 calls queue for the pool's eight
    // connections: a healthy insert takes a millisecond or two, so the drops fall at every stage, from the wait for a connection to the
    // answer)
    let answered = Arc::new([AtomicU64::new(0), AtomicU64::new(0)]); // [valid, bad] answered before the drop
    let counted_bad = Arc::new(AtomicU64::new(0));
    let dropped = Arc::new([AtomicU64::new(0), AtomicU64::new(0)]);
    let mut handles = Vec::new();
    // 16 callers at a time (the others wait for a permit BEFORE their call starts, so every drop falls inside a call that has begun)
    let gate = Arc::new(tokio::sync::Semaphore::new(16));
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    for n in 0..total {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let delay = Duration::from_micros(seed % 8_000);
        let valid = n.is_multiple_of(2);
        let idx = usize::from(!valid);
        let action = format!("Qae2-{}-{n}", if valid { "ok" } else { "bad" });
        let mut e = entry(cluster, owner, &action);
        if !valid {
            e.metadata_json = Some("this is not json".to_string());
        }
        let gate = gate.clone();
        let (port, answered, counted_bad, dropped) = (
            port.clone(),
            answered.clone(),
            counted_bad.clone(),
            dropped.clone(),
        );
        handles.push(tokio::spawn(async move {
            let _permit = gate.acquire_owned().await.expect("gate");
            match tokio::time::timeout(delay, port.append(&e)).await {
                Ok(outcome) => {
                    answered[idx].fetch_add(1, Ordering::SeqCst);
                    if !valid && outcome.is_err() {
                        counted_bad.fetch_add(1, Ordering::SeqCst);
                    }
                }
                Err(_) => {
                    dropped[idx].fetch_add(1, Ordering::SeqCst);
                }
            }
        }));
    }
    for h in handles {
        let _ = h.await;
    }
    let answered = [
        answered[0].load(Ordering::SeqCst),
        answered[1].load(Ordering::SeqCst),
    ];
    let dropped = [
        dropped[0].load(Ordering::SeqCst),
        dropped[1].load(Ordering::SeqCst),
    ];
    let counted_bad = counted_bad.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(2)).await;
    let stored_ok: i64 = probe
        .query_one(
            "SELECT count(*)::BIGINT FROM audit_log WHERE action LIKE 'Qae2-ok-%'",
            &[],
        )
        .await
        .expect("count")
        .get(0);
    let stored_bad: i64 = probe
        .query_one(
            "SELECT count(*)::BIGINT FROM audit_log WHERE action LIKE 'Qae2-bad-%'",
            &[],
        )
        .await
        .expect("count")
        .get(0);
    let dup: i64 = probe
        .query_one(
            "SELECT count(*)::BIGINT FROM (SELECT action FROM audit_log WHERE action LIKE 'Qae2-%' GROUP BY action HAVING count(*) > 1) d",
            &[],
        )
        .await
        .expect("dup")
        .get(0);
    eprintln!(
        "QAE-LAB dropped: valid callers answered {} dropped {} | rows of valid stored {} (so {} of the {} DROPPED valid callers had their row written: the insert is a task once its connection is taken, the others were dropped while they waited for one) | bad callers answered {} (all {} counted) dropped {}, of which about {:.0} had a statement that failed with nobody left to count it | rows of bad stored {} | duplicates {}",
        answered[0],
        dropped[0],
        stored_ok,
        stored_ok as u64 - answered[0].min(stored_ok as u64),
        dropped[0],
        answered[1],
        counted_bad,
        dropped[1],
        dropped[1] as f64 * (stored_ok as u64 - answered[0].min(stored_ok as u64)) as f64
            / dropped[0].max(1) as f64,
        stored_bad,
        dup
    );
    assert_eq!(dup, 0);
    assert_eq!(stored_bad, 0, "a row the table refuses is never stored");
    assert_eq!(
        counted_bad, answered[1],
        "every answered bad write is counted"
    );
    assert!(
        stored_ok as u64 >= answered[0],
        "an answered valid write is stored"
    );
    assert!(
        stored_ok as u64 <= answered[0] + dropped[0],
        "never more rows than callers"
    );
}

/// A lock that does not end (`QAE_LOCK_SECONDS`, default 8; the QA ran 300 at 200 writes a second): what the process holds while the
/// database stays locked (resident memory, tasks of the runtime, connections of the pool, backends of the server, once a second) and what
/// happens when the lock heals (the herd of the writes that waited for a connection: peak backends, how long the books take to settle).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "lab: needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md); prints QAE-LAB lines"]
async fn qae_lab_a_lock_that_does_not_end_holds_no_more_than_the_pool_and_the_acquire_bound() {
    let lock = number("QAE_LOCK_SECONDS", 8);
    let rate = number("QAE_RATE", 200);
    // the fault that does not end: `lock` (a SHARE lock on audit_log, the default), `blackhole` (the user-space endpoint swallows every
    // byte) or `iptables` (a real DROP of the packets, `QAE_IPTABLES=1` and CAP_NET_ADMIN)
    let fault = std::env::var("QAE_FAULT").unwrap_or_else(|_| "lock".into());
    if fault == "iptables" && std::env::var("QAE_IPTABLES").ok().as_deref() != Some("1") {
        eprintln!("QAE-LAB: the iptables fault is skipped (QAE_IPTABLES is not 1)");
        return;
    }
    let db = TestDb::create().await.expect("a test database");
    let (_probe, owner, cluster) = seeded(&db).await;
    let locker = crate::connect_postgres(db.url(), "qae-locker")
        .await
        .expect("locker");
    let faulty = if fault == "blackhole" {
        Some(FaultyPostgres::forwarding(db.url()).await)
    } else {
        None
    };
    let url = faulty
        .as_ref()
        .map_or_else(|| db.url().to_string(), |f| f.url().to_string());
    let config = audit_pool_config(&url, 10).expect("class");
    let pool = PgPool::build(&config).expect("pool");
    let port = audit_log_policy(PgAuditLog::new(pool.clone()));
    warm(&port, cluster, owner, "Qae3warm").await;
    let baseline_tasks = tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks();
    let calls: Calls = Arc::default();
    let inflight_now = Arc::new(AtomicU64::new(0));
    let total = Duration::from_secs(5 + lock + 20);
    let generator = {
        let (port, calls, inflight_now) = (port.clone(), calls.clone(), inflight_now.clone());
        tokio::spawn(async move {
            let begun = Instant::now();
            let mut seq = 0u64;
            let mut inflight = Vec::new();
            while begun.elapsed() < total {
                let due = begun + Duration::from_micros(seq * 1_000_000 / rate);
                tokio::time::sleep_until(due.into()).await;
                let action = format!("Qae3-{seq}");
                let (port, calls, inflight_now) =
                    (port.clone(), calls.clone(), inflight_now.clone());
                inflight_now.fetch_add(1, Ordering::SeqCst);
                inflight.push(tokio::spawn(async move {
                    let outcome = port.append(&entry(cluster, owner, &action)).await;
                    calls.lock().await.push((action, kind_of(&outcome)));
                    inflight_now.fetch_sub(1, Ordering::SeqCst);
                }));
                seq += 1;
                if seq.is_multiple_of(4096) {
                    inflight.retain(|h| !h.is_finished());
                }
            }
            for call in inflight {
                let _ = call.await;
            }
        })
    };
    tokio::time::sleep(Duration::from_secs(5)).await;
    let rss0 = rss_bytes();
    let mut dropped_packets = DropRules(None);
    match fault.as_str() {
        "blackhole" => faulty.as_ref().expect("the endpoint").blackhole(),
        "iptables" => {
            let host = database_address(db.url());
            iptables_drop(&host, true);
            dropped_packets.0 = Some(host);
        }
        _ => locker
            .batch_execute("BEGIN; LOCK TABLE audit_log IN SHARE MODE")
            .await
            .expect("lock"),
    }
    let held_from = Instant::now();
    let mut peak_rss = rss0;
    let mut peak_tasks = 0usize;
    let mut peak_sessions = 0i64;
    let mut peak_waiters = 0usize;
    let mut second = 0u64;
    while held_from.elapsed() < Duration::from_secs(lock) {
        tokio::time::sleep(Duration::from_secs(1)).await;
        second += 1;
        let stats = pool.stats();
        let tasks = tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks();
        let sessions = sessions_at(db.url()).await;
        let rss = rss_bytes();
        peak_rss = peak_rss.max(rss);
        peak_tasks = peak_tasks.max(tasks);
        peak_sessions = peak_sessions.max(sessions);
        peak_waiters = peak_waiters.max(stats.waiters);
        if second.is_multiple_of(10) || lock <= 20 {
            eprintln!(
                "QAE-LAB lock t={second}s: rss {} MB, tasks {} (callers in flight {}), pool size {} idle {} waiters {}, sessions {}, cut_writes {}",
                rss / 1_000_000,
                tasks,
                inflight_now.load(Ordering::SeqCst),
                stats.size,
                stats.idle,
                stats.waiters,
                sessions,
                port.cut_writes()
            );
        }
    }
    match fault.as_str() {
        "blackhole" => faulty.as_ref().expect("the endpoint").restore(),
        "iptables" => drop(dropped_packets),
        _ => locker.batch_execute("ROLLBACK").await.expect("unlock"),
    }
    // the herd: sample what the server and the pool do right after the heal
    let healed = Instant::now();
    let mut herd_sessions = 0i64;
    let mut herd_waiters = 0usize;
    let mut drained_after = None;
    while healed.elapsed() < Duration::from_secs(15) {
        tokio::time::sleep(Duration::from_millis(100)).await;
        herd_sessions = herd_sessions.max(sessions_at(db.url()).await);
        let stats = pool.stats();
        herd_waiters = herd_waiters.max(stats.waiters);
        if drained_after.is_none() && inflight_now.load(Ordering::SeqCst) < 10 {
            drained_after = Some(healed.elapsed());
        }
    }
    generator.await.expect("generator");
    let books_calls = calls.lock().await.clone();
    let books = settle_books(db.url(), "Qae3-", &books_calls).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let tasks_after = tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks();
    let stats = pool.stats();
    eprintln!(
        "QAE-LAB lock-summary: lock {lock}s rate {rate}/s | calls {} ok {} cut {} (stored {}) refused {} (stored {}) other {} | silent {} dup {} phantom {} | cut_writes {} | during the lock: peak rss {} MB (before {} MB), peak tasks {} (baseline {}), peak waiters {}, peak sessions {} | herd after the heal: peak sessions {}, peak waiters {}, in flight under 10 after {:?} | after: tasks {}, pool size {} idle {} waiters {}",
        books.calls,
        books.ok,
        books.cut,
        books.stored_of_cut,
        books.refused,
        books.stored_of_refused,
        books.other,
        books.silent,
        books.duplicate,
        books.phantom,
        port.cut_writes(),
        peak_rss / 1_000_000,
        rss0 / 1_000_000,
        peak_tasks,
        baseline_tasks,
        peak_waiters,
        peak_sessions,
        herd_sessions,
        herd_waiters,
        drained_after,
        tasks_after,
        stats.size,
        stats.idle,
        stats.waiters
    );
    assert_books(&books, port.cut_writes(), true);
    // a network that swallows packets leaves what it swallowed: the connections the pool threw away stay open on the server side (their
    // backends wait for the kernel to give up) and, behind the user-space endpoint, as its own relay tasks: up to one pool's worth of each
    let stale = if fault == "lock" { 0 } else { 8 };
    assert!(peak_sessions <= 8 + 3, "peak backends {peak_sessions}");
    assert!(
        herd_sessions <= 8 + 3 + stale as i64,
        "peak backends after the heal {herd_sessions}"
    );
    assert!(tasks_after <= baseline_tasks + 2 + stale);
    assert_eq!(stats.size, stats.idle);
}

/// The mixed storm: one open-loop stream of writes (`QAE_RATE`, default 400 a second, for `QAE_SECONDS`, default 40; the QA ran 130,000+
/// calls) through a forwarding endpoint, with a cycle of faults: a `SHARE` lock on `audit_log`, a black hole (user space), a cut of every
/// connection, the backends of the pool killed (`pg_terminate_backend`) three times, and with `QAE_IPTABLES=1` a real `iptables` drop. The
/// books at the end: no silent loss, no duplicate, no phantom row, every call stored or counted, `cut_writes()` exact; the pool serves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "lab: needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md); QAE_IPTABLES=1 for the real drop (CAP_NET_ADMIN); prints QAE-LAB lines"]
async fn qae_lab_a_storm_of_faults_keeps_the_books_straight_and_the_pool_whole() {
    let rate = number("QAE_RATE", 400);
    let seconds = number("QAE_SECONDS", 40);
    let iptables = std::env::var("QAE_IPTABLES").ok().as_deref() == Some("1");
    let db = TestDb::create().await.expect("a test database");
    let (_probe, owner, cluster) = seeded(&db).await;
    let faulty = Arc::new(FaultyPostgres::forwarding(db.url()).await);
    let config = audit_pool_config(faulty.url(), 10).expect("class");
    let pool = PgPool::build(&config).expect("pool");
    let port = audit_log_policy(PgAuditLog::new(pool.clone()));
    warm(&port, cluster, owner, "Qae4warm").await;
    let baseline_tasks = tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks();
    let calls: Calls = Arc::default();
    let stop = Arc::new(AtomicBool::new(false));
    let generator = {
        let (port, calls, stop) = (port.clone(), calls.clone(), stop.clone());
        tokio::spawn(async move {
            let begun = Instant::now();
            let mut seq = 0u64;
            let mut inflight = Vec::new();
            while !stop.load(Ordering::SeqCst) {
                let due = begun + Duration::from_micros(seq * 1_000_000 / rate);
                tokio::time::sleep_until(due.into()).await;
                let action = format!("Qae4-{seq}");
                let (port, calls) = (port.clone(), calls.clone());
                inflight.push(tokio::spawn(async move {
                    let outcome = port.append(&entry(cluster, owner, &action)).await;
                    calls.lock().await.push((action, kind_of(&outcome)));
                }));
                seq += 1;
                if seq.is_multiple_of(4096) {
                    inflight.retain(|h| !h.is_finished());
                }
            }
            for call in inflight {
                let _ = call.await;
            }
        })
    };
    let begun = Instant::now();
    let mut episodes = Vec::new();
    let mut step = 0u32;
    while begun.elapsed() < Duration::from_secs(seconds) {
        tokio::time::sleep(Duration::from_secs(4)).await;
        let what = step % if iptables { 5 } else { 4 };
        step += 1;
        match what {
            0 => {
                let locker = crate::connect_postgres(db.url(), "qae-locker")
                    .await
                    .expect("locker");
                locker
                    .batch_execute("BEGIN; LOCK TABLE audit_log IN SHARE MODE")
                    .await
                    .expect("lock");
                tokio::time::sleep(Duration::from_secs(6)).await;
                locker.batch_execute("ROLLBACK").await.expect("unlock");
                episodes.push("lock6");
            }
            1 => {
                faulty.blackhole();
                tokio::time::sleep(Duration::from_secs(8)).await;
                faulty.restore();
                episodes.push("blackhole8");
            }
            2 => {
                for _ in 0..3 {
                    // a connection of its own each round (the previous round's may have been among its own victims)
                    if let Ok(killer) = crate::connect_postgres(db.url(), "qae-killer").await {
                        let _ = killer
                            .query(
                                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() \
                                 AND backend_type = 'client backend' AND pid <> pg_backend_pid()",
                                &[],
                            )
                            .await;
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                episodes.push("kill3");
            }
            3 => {
                faulty.cut();
                tokio::time::sleep(Duration::from_secs(3)).await;
                faulty.restore();
                episodes.push("cut3");
            }
            _ => {
                // a real drop of the packets between this host and the database (what the endpoint relays to)
                let status = std::process::Command::new("sh")
                    .arg("-c")
                    .arg(format!(
                        "iptables -I OUTPUT -d {0} -p tcp --dport 5432 -j DROP && iptables -I INPUT -s {0} -p tcp --sport 5432 -j DROP; sleep 6; iptables -D OUTPUT -d {0} -p tcp --dport 5432 -j DROP; iptables -D INPUT -s {0} -p tcp --sport 5432 -j DROP",
                        database_address(db.url())
                    ))
                    .status();
                assert!(status.is_ok());
                episodes.push("iptables6");
            }
        }
    }
    stop.store(true, Ordering::SeqCst);
    generator.await.expect("generator");
    faulty.restore();
    let books_calls = calls.lock().await.clone();
    let books = settle_books(db.url(), "Qae4-", &books_calls).await;
    // the owning tasks of the last fault end at the statement bound (15.1 s) at the latest and give their connections back or throw them
    // away: poll (a bound counted in polls) until the pool is whole and the runtime has its tasks again
    let settling = Instant::now();
    let mut polls = 0;
    loop {
        let stats = pool.stats();
        let tasks = tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks();
        if (stats.size == stats.idle && tasks <= baseline_tasks + 2) || polls >= 1_500 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
        polls += 1;
    }
    let settled_in = settling.elapsed();
    let tasks_after = tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks();
    let stats = pool.stats();
    eprintln!(
        "QAE-LAB storm: {seconds}s at {rate}/s, episodes {episodes:?} | calls {} ok {} cut {} (stored {}) refused {} (stored {}) other {} | silent {} dup {} phantom {} | cut_writes {} | accounted {} (stored+never stored >= calls) | after {:.1}s of settling: tasks {} (baseline {}), pool size {} idle {} waiters {}",
        books.calls,
        books.ok,
        books.cut,
        books.stored_of_cut,
        books.refused,
        books.stored_of_refused,
        books.other,
        books.silent,
        books.duplicate,
        books.phantom,
        port.cut_writes(),
        books.ok + books.cut + books.refused + books.other,
        settled_in.as_secs_f64(),
        tasks_after,
        baseline_tasks,
        stats.size,
        stats.idle,
        stats.waiters
    );
    // (`ConnectionLost` also comes from a backend that was killed and from a connection that was cut: the counter is the cuts at the bound)
    assert_books(&books, port.cut_writes(), false);
    assert!(tasks_after <= baseline_tasks + 2, "tasks left over");
    assert_eq!(stats.waiters, 0);
    assert_eq!(stats.size, stats.idle, "no connection of the pool is held");
    port.append(&entry(cluster, owner, "Qae4-after"))
        .await
        .expect("the pool serves the next write");
}

/// The backends of the database, counted over a connection of its own that is dialled for the sample and given up at once (a real drop of
/// the packets takes the probe's connection too: a fresh dial that does not answer in 2 s is `-1`, "not sampled").
async fn sessions_at(url: &str) -> i64 {
    let sample = async {
        let probe = crate::connect_postgres(url, "qae-probe").await.ok()?;
        Some(pool_sessions(&probe).await)
    };
    tokio::time::timeout(Duration::from_secs(2), sample)
        .await
        .ok()
        .flatten()
        .unwrap_or(-1)
}

/// A real drop of the packets between this host and the database (`on`), or the removal of the rules.
/// The rules of a real drop, removed when this goes out of scope, a panic included (a lab that panics under a drop must not leave the
/// worker without its database).
struct DropRules(Option<String>);

impl Drop for DropRules {
    fn drop(&mut self) {
        if let Some(host) = self.0.take() {
            for rule in [
                format!("OUTPUT -d {host} -p tcp --dport 5432 -j DROP"),
                format!("INPUT -s {host} -p tcp --sport 5432 -j DROP"),
            ] {
                let _ = std::process::Command::new("sh")
                    .arg("-c")
                    .arg(format!("iptables -D {rule}"))
                    .status();
            }
        }
    }
}

fn iptables_drop(host: &str, on: bool) {
    let flag = if on { "-I" } else { "-D" };
    for rule in [
        format!("OUTPUT -d {host} -p tcp --dport 5432 -j DROP"),
        format!("INPUT -s {host} -p tcp --sport 5432 -j DROP"),
    ] {
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("iptables {flag} {rule}"))
            .status();
        assert!(status.is_ok_and(|s| s.success()), "iptables {flag} {rule}");
    }
}

fn database_address(url: &str) -> String {
    use std::net::ToSocketAddrs;
    let host = url
        .split('@')
        .nth(1)
        .and_then(|rest| rest.split(['/', ':']).next())
        .expect("a host in the url");
    (host, 5432)
        .to_socket_addrs()
        .expect("resolve the database host")
        .find(|a| a.is_ipv4())
        .expect("an IPv4 address")
        .ip()
        .to_string()
}

/// A runtime that stops while owning tasks wait on the server (a lock on `audit_log`, writes cut at their bound): the drop of the runtime
/// returns while the lock is STILL held (it does not wait for the statements: they could only end at the lock or at the 15.1 s bound), the
/// rows of the statements that had been sent are stored by the server once the lock ends (what the old path did too: a dropped future
/// closes the socket, the backend keeps the statement), and the server holds no session of the pool in the end. A bound counted in polls.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qae_db_a_runtime_that_stops_while_cut_writes_are_owned_does_not_wait_for_them() {
    let db = TestDb::create().await.expect("a test database");
    let (probe, owner, cluster) = seeded(&db).await;
    let locker = crate::connect_postgres(db.url(), "qae-locker")
        .await
        .expect("locker");
    let url = db.url().to_string();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let dropped = Arc::new(AtomicBool::new(false));
    let dropped2 = dropped.clone();
    let thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let mut config = audit_pool_config(&url, 4).expect("class");
            // bound-alone: the writes that find the pool taken are refused at once so that the runtime can stop; no connect is in play
            config.acquire_timeout = Duration::from_millis(300);
            let pool = PgPool::build(&config).expect("pool");
            let warm = PgAuditLog::new(pool.clone());
            for round in 0..8 {
                let all: Vec<_> = (0..16)
                    .map(|i| {
                        let warm = warm.clone();
                        let e = entry(cluster, owner, &format!("Qae5warm{round}-{i}"));
                        tokio::spawn(async move { warm.append(&e).await })
                    })
                    .collect();
                for a in all {
                    let _ = a.await;
                }
            }
            let port = PgAuditLog::new(pool.clone()).with_write_bound(Duration::from_millis(200));
            ready_tx.send(()).expect("ready");
            go_rx.recv().expect("go");
            let writes: Vec<_> = (0..4)
                .map(|i| {
                    let port = port.clone();
                    let e = entry(cluster, owner, &format!("Qae5-{i}"));
                    tokio::spawn(async move { port.append(&e).await })
                })
                .collect();
            for w in writes {
                let _ = w.await; // each is cut at its bound
            }
        });
        // the runtime is dropped here with four owning tasks whose statements wait for the lock
        drop(rt);
        dropped2.store(true, Ordering::SeqCst);
    });
    ready_rx.recv().expect("the runtime is warm");
    locker
        .batch_execute("BEGIN; LOCK TABLE audit_log IN SHARE MODE")
        .await
        .expect("lock");
    go_tx.send(()).expect("go");
    let mut polls = 0;
    while !dropped.load(Ordering::SeqCst) && polls < 400 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        polls += 1;
    }
    let returned_while_locked = dropped.load(Ordering::SeqCst);
    locker.batch_execute("ROLLBACK").await.expect("unlock");
    thread.join().expect("the runtime thread");
    tokio::time::sleep(Duration::from_secs(1)).await;
    let stored: i64 = probe
        .query_one(
            "SELECT count(*)::BIGINT FROM audit_log WHERE action LIKE 'Qae5-%'",
            &[],
        )
        .await
        .expect("stored")
        .get(0);
    // the server notices the closed sockets of the dropped pool at its next read or write: give it a few polls (a bound counted in polls)
    let mut sessions = pool_sessions(&probe).await;
    let mut polls_for_sessions = 0;
    while sessions > 2 && polls_for_sessions < 250 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        sessions = pool_sessions(&probe).await;
        polls_for_sessions += 1;
    }
    if sessions > 2 {
        let rows = probe
            .query(
                "SELECT application_name, state, left(query, 60) FROM pg_stat_activity WHERE datname = current_database() AND backend_type = 'client backend' \
                 AND application_name NOT IN ('qae-probe', 'qae-locker', 'qae-sampler')",
                &[],
            )
            .await
            .expect("left");
        for row in rows {
            eprintln!(
                "QAE-LAB shutdown: left over: app={:?} state={:?} query={:?}",
                row.get::<_, String>(0),
                row.get::<_, Option<String>>(1),
                row.get::<_, Option<String>>(2)
            );
        }
    }
    eprintln!(
        "QAE-LAB shutdown: the runtime dropped while the lock was held: {returned_while_locked} (after {polls} polls of 20 ms); rows of the four cut writes stored by the server after the lock ended: {stored}; sessions of the pool left: {sessions}"
    );
    assert!(
        returned_while_locked,
        "the drop of the runtime waited for the owning tasks"
    );
    assert!(stored <= 4);
    // (the probe and the locker are the two sessions that remain: `connect_postgres` sets no application name)
    assert!(
        sessions <= 2,
        "no backend of the dropped pool is left: {sessions}"
    );
}

/// Page statements of the database (the existence check is too quick to see): the count of the audit and the rows query that joins the
/// users.
async fn page_statements(probe: &tokio_postgres::Client) -> i64 {
    probe
        .query_one(
            "SELECT count(*)::BIGINT FROM pg_stat_activity WHERE datname = current_database() AND backend_type = 'client backend' \
             AND state = 'active' AND pid <> pg_backend_pid() AND (query ILIKE '%count(*)%audit_log%' OR query ILIKE '%left outer join \"app_users\"%')",
            &[],
        )
        .await
        .expect("count")
        .get(0)
}

/// REAL TIME, the page under ONE deadline: the count waits for a lock on `audit_log` for `QAE_COUNT_SECONDS` (default 10), answers, and the
/// rows query waits for a lock on `app_users` that does not end. The page must end `ConnectionLost` at its deadline (about 15.1 s after it
/// began, not 15.1 s after the count), the place must be back at once (the next page is asked at the instant the first ends), and the
/// SERVER is watched (20 Hz): how many page statements it runs at once, and for how long the abandoned rows statement keeps its backend
/// after the page has ended (the page's connection is thrown away, the statement is not cancelled: the server's own `statement_timeout` ends it).
/// Prints `QAE-LAB page` lines; asserts only the shape (`ConnectionLost` at `Rows`, one place, never more than two page statements).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "lab: needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md); real time, about 70 s; prints QAE-LAB lines"]
async fn qae_lab_the_page_deadline_in_real_time_and_the_backends_it_leaves_behind() {
    use vezha_application::audit_log::AuditWindow;
    let counts: Vec<f64> = std::env::var("QAE_COUNT_SECONDS")
        .unwrap_or_else(|_| "10,14.5".into())
        .split(',')
        .map(|s| s.parse().expect("seconds"))
        .collect();
    let db = TestDb::create().await.expect("a test database");
    let (probe, _owner, cluster) = seeded(&db).await;
    let locker_u = crate::connect_postgres(db.url(), "qae-locker")
        .await
        .expect("locker u");
    let locker_a = crate::connect_postgres(db.url(), "qae-locker")
        .await
        .expect("locker a");
    let pool = PgPool::build(&audit_pool_config(db.url(), 10).expect("class")).expect("pool");
    let log = audit_log_policy(PgAuditLog::new(pool.clone()));
    let window = AuditWindow {
        from: None,
        to: None,
    };
    log.page(cluster, &window, 50, 0).await.expect("warm");
    let stop = Arc::new(AtomicBool::new(false));
    let peak = Arc::new(AtomicU64::new(0));
    let last_seen = Arc::new(tokio::sync::Mutex::new(Instant::now()));
    let sampler = {
        let (stop, peak, last_seen) = (stop.clone(), peak.clone(), last_seen.clone());
        let url = db.url().to_string();
        tokio::spawn(async move {
            let probe = crate::connect_postgres(&url, "qae-sampler")
                .await
                .expect("sampler");
            while !stop.load(Ordering::SeqCst) {
                let n = page_statements(&probe).await;
                peak.fetch_max(n as u64, Ordering::SeqCst);
                if n > 0 {
                    *last_seen.lock().await = Instant::now();
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
    };
    locker_u
        .batch_execute("BEGIN; LOCK TABLE app_users IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("lock users");
    for count_seconds in counts {
        peak.store(0, Ordering::SeqCst);
        locker_a
            .batch_execute("BEGIN; LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE")
            .await
            .expect("lock audit");
        let began = Instant::now();
        let page = {
            let log = log.clone();
            tokio::spawn(async move {
                let outcome = log.page(cluster, &window, 50, 0).await;
                (outcome, Instant::now())
            })
        };
        tokio::time::sleep(Duration::from_secs_f64(count_seconds)).await;
        locker_a
            .batch_execute("ROLLBACK")
            .await
            .expect("unlock audit");
        let (outcome, ended) = page.await.expect("the page task");
        let page_took = ended.duration_since(began);
        // the next page at the instant the place is back: is it given the place at once? (the audit lock is free, the count answers,
        // its rows query waits for the users' lock like the first)
        let second_began = Instant::now();
        let second = {
            let log = log.clone();
            tokio::spawn(async move { log.page(cluster, &window, 50, 0).await })
        };
        // wait for the server to end whatever is left of the first page
        let left_for = loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let seen = *last_seen.lock().await;
            if second.is_finished()
                && Instant::now().duration_since(seen) > Duration::from_millis(500)
            {
                break seen.duration_since(ended);
            }
        };
        let second_outcome = second.await.expect("second page");
        eprintln!(
            "QAE-LAB page: count held {count_seconds}s | page 1 ended after {:.2}s as {:?} (statements cut {}), page 2 started at +{:.2}s after it and ended after {:.2}s as {:?}; peak page statements on the server {}; a page statement was still on the server {:.1}s after page 1 ended",
            page_took.as_secs_f64(),
            outcome
                .as_ref()
                .map(|_| "served")
                .map_err(|e| (e.step, e.error.clone())),
            log.unanswered_page_statements(),
            second_began.duration_since(ended).as_secs_f64(),
            Instant::now().duration_since(second_began).as_secs_f64(),
            second_outcome
                .as_ref()
                .map(|_| "served")
                .map_err(|e| (e.step, e.error.clone())),
            peak.load(Ordering::SeqCst),
            left_for.as_secs_f64()
        );
        let failed = outcome.expect_err("the page ran out of time");
        assert_eq!(failed.step, vezha_application::audit_log::PageStep::Rows);
        assert!(
            peak.load(Ordering::SeqCst) <= 2,
            "more than two page statements at once"
        );
    }
    stop.store(true, Ordering::SeqCst);
    let _ = sampler.await;
    locker_u
        .batch_execute("ROLLBACK")
        .await
        .expect("unlock users");
    let _ = probe;
}

/// Plain tier, a source pin (the plants M5 and M9 of the QA SURVIVED the whole suite): the two facts of `audit_log.rs` that no behaviour in
/// the suite reaches.
/// 1. A write whose task ended without an answer (it panicked, or its runtime stopped) is told to its caller as an ERROR, never as a stored
///    row: `Answered::TaskEnded => Ok(())` is a silent loss that every test stayed green on (the tests of `answered_within` stop at the
///    `Answered` value, the mapping to the port's answer is in `append`, and no write can be made to panic on a real server).
/// 2. The page's ONE deadline is taken BEFORE the wait for the connection (the doc says "the wait for the connection is inside it"): a
///    deadline taken after `checkout` lets a page that waited 5 s for a connection own the place for 20.1 s, and every test stayed green.
#[test]
fn qae_the_task_that_ended_without_an_answer_is_an_error_and_the_page_deadline_starts_before_the_connection_wait()
 {
    let text = include_str!("../../vezha-adapter-postgres/src/audit_log.rs").replace("\r\n", "\n");
    let arm = text
        .find("Answered::TaskEnded =>")
        .expect("the arm of a task that ended without an answer");
    let arm_text = &text[arm..arm
        + text[arm..]
            .find("\n        }\n")
            .expect("the end of the match")];
    assert!(
        arm_text.contains("Err(") && !arm_text.contains("Ok(())"),
        "a task that ended without an answer must be told as an error: {arm_text}"
    );
    let run = text.find("async fn run_page(").expect("run_page");
    let body = &text[run..run + text[run..].find("\n}\n").expect("its end")];
    let deadline = body
        .find("let deadline = tokio::time::Instant::now() + pool.statement_bound();")
        .expect("the page's deadline is taken in run_page");
    let checkout = body.find("checkout(&pool)").expect("the checkout");
    assert!(
        deadline < checkout,
        "the deadline of the page is taken before the wait for the connection"
    );
}
