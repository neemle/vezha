//! VEZHA-29 S-RAW-13d QA: the task that owns the place of a page (QC-F1), the 3 s bound of the audit write (QC-F3) attacked with the events
//! of a production database, the busy answer and the shape of the knob.
//!
//! No wall-clock threshold is asserted. The labs print `QAD-LAB ...` lines that a human reads and writes into `rust-backend/TESTING.md`.
//! What IS asserted is accounting: every call ends as exactly one of {told stored and stored once, told lost (stored zero or one time)},
//! never {told stored, absent} (a silent loss) and never {stored twice} (a duplicate).
//!
//! Database tier:
//! * 5,000 pages cancelled by their readers at random instants leave no task of the runtime, no connection of the pool and no session of the
//!   server behind, and the server never ran more than one page statement at the instant of any sample (20 Hz);
//! * the maintenance table: an audit write stream through a lock on `audit_log` (a `CREATE INDEX`, a `VACUUM FULL`, an `ACCESS EXCLUSIVE`
//!   queued behind a `pg_dump`), through a real `iptables` stall that heals, and through a database that goes away and comes back, with the
//!   write bound of the composition root (3 s) against the pool's (15.1 s: the tree of S-RAW-13c) and against the pool of the old in-tree
//!   path (10 connections, the same server-side 15 s): calls, told stored, counted losses, rows that are in the table at the end, rows that
//!   were counted lost and are there nevertheless, rows that were never stored, silent losses, duplicates, and the peak of sessions the
//!   server saw (a connection thrown away at the bound leaves its backend running until the server's own statement ends).

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use uuid::Uuid;
use vezha_adapter_postgres::{PgAuditLog, PgPool};
use vezha_application::audit_log::{AuditEntry, AuditLog, AuditWindow};

use crate::bootstrap::config::{audit_log_policy, audit_pool_config};
use crate::db_fault_harness::FaultyPostgres;
use crate::pg_test_harness::TestDb;

fn number(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn all_rows() -> AuditWindow {
    AuditWindow {
        from: None,
        to: None,
    }
}

async fn seeded(db: &TestDb, rows: i64) -> (tokio_postgres::Client, Uuid, Uuid) {
    let probe = crate::connect_postgres(db.url(), "qad-probe")
        .await
        .expect("probe");
    let (owner, cluster) = (Uuid::new_v4(), Uuid::new_v4());
    probe
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name, is_admin) VALUES ('{owner}', '{owner}@m.test', 'x', 'u', false); \
             INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{owner}', 'c', 300); \
             INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, metadata, ip) \
             SELECT gen_random_uuid(), '{cluster}', 'User', '{owner}', 'ServiceRestart', 'Server', '{{}}'::jsonb, NULL FROM generate_series(1, {rows})"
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

/// Sessions of the pools under test (every client backend of this database but the probe's and the locker's).
async fn pool_sessions(probe: &tokio_postgres::Client) -> i64 {
    probe
        .query_one(
            "SELECT count(*)::BIGINT FROM pg_stat_activity WHERE datname = current_database() AND backend_type = 'client backend' \
             AND application_name NOT IN ('qad-probe', 'qad-locker')",
            &[],
        )
        .await
        .expect("sessions")
        .get(0)
}

/// 5,000 readers go away at random instants (0 to 6 ms after they asked, 16 at a time) against the composition root's audit port on a
/// real database: afterwards the runtime has the tasks it had before, the pool has no connection held and no waiter, the server has no
/// session of the pool beyond the pool's size and no page statement running, a page is served, and at NO sample (20 Hz, during the storm)
/// did the server run more than one page statement.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qad_db_five_thousand_cancelled_pages_leave_no_task_no_connection_and_no_second_statement()
{
    let db = TestDb::create().await.expect("a test database");
    let (probe, _owner, cluster) = seeded(&db, 3000).await;
    let pool = PgPool::build(&audit_pool_config(db.url(), 10).expect("class")).expect("pool");
    let log = audit_log_policy(PgAuditLog::new(pool.clone()));
    log.page(cluster, &all_rows(), 50, 0).await.expect("warm");
    let baseline_tasks = tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks();
    let activity = pool.activity();
    let at = activity.counts();
    let storm_done = Arc::new(AtomicBool::new(false));
    let peak_page_statements = Arc::new(AtomicU64::new(0));
    let peak_sessions = Arc::new(AtomicU64::new(0));
    let sampler = {
        let (done, peak_statements, peak_sessions) = (
            storm_done.clone(),
            peak_page_statements.clone(),
            peak_sessions.clone(),
        );
        let url = db.url().to_string();
        tokio::spawn(async move {
            let probe = crate::connect_postgres(&url, "qad-probe")
                .await
                .expect("sampler");
            while !done.load(Ordering::SeqCst) {
                let statements = page_statements(&probe).await as u64;
                peak_statements.fetch_max(statements, Ordering::SeqCst);
                let sessions = pool_sessions(&probe).await as u64;
                peak_sessions.fetch_max(sessions, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
    };
    let asked = Arc::new(AtomicU64::new(0));
    let served = Arc::new(AtomicU64::new(0));
    let workers: Vec<_> = (0..16u64)
        .map(|w| {
            let (log, asked, served) = (log.clone(), asked.clone(), served.clone());
            tokio::spawn(async move {
                let mut state =
                    0x9E37_79B9_7F4A_7C15u64 ^ (w + 1).wrapping_mul(0xD1B5_4A32_D192_ED03);
                for _ in 0..(5000 / 16 + 1) {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    // 0 to 40 ms: some readers go before the place is theirs, some after the first statement, some after the last
                    let micros = state % 40_000;
                    let page = {
                        let log = log.clone();
                        tokio::spawn(async move { log.page(cluster, &all_rows(), 50, 0).await })
                    };
                    asked.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_micros(micros)).await;
                    if page.is_finished() {
                        if page.await.expect("page task").is_ok() {
                            served.fetch_add(1, Ordering::SeqCst);
                        }
                    } else {
                        page.abort();
                        let _ = page.await;
                    }
                }
            })
        })
        .collect();
    for worker in workers {
        worker.await.expect("worker");
    }
    storm_done.store(true, Ordering::SeqCst);
    sampler.await.expect("sampler");
    // the last abandoned statements end by themselves
    let net = Instant::now() + Duration::from_secs(60);
    loop {
        let tasks = tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks();
        let on_server = page_statements(&probe).await;
        if tasks <= baseline_tasks && on_server == 0 {
            break;
        }
        assert!(
            Instant::now() < net,
            "after the storm: {tasks} tasks (baseline {baseline_tasks}), {on_server} page statements on the server"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let stats = pool.stats();
    let sessions = pool_sessions(&probe).await;
    eprintln!(
        "QAD-LAB storm: asked {}, statements started on the pool {} (3 per page that ran whole), served {}, peak page statements on the server {}, peak sessions {}, after: tasks {} (baseline {baseline_tasks}), pool size {} idle {} waiters {}, sessions {sessions}",
        asked.load(Ordering::SeqCst),
        activity.counts().since(at).statements,
        served.load(Ordering::SeqCst),
        peak_page_statements.load(Ordering::SeqCst),
        peak_sessions.load(Ordering::SeqCst),
        tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks(),
        stats.size,
        stats.idle,
        stats.waiters
    );
    assert!(asked.load(Ordering::SeqCst) >= 5000);
    assert!(
        peak_page_statements.load(Ordering::SeqCst) <= 1,
        "the server ran more page statements than the gate has places"
    );
    assert_eq!(stats.waiters, 0);
    assert_eq!(stats.size, stats.idle, "no connection of the pool is held");
    assert!(stats.size <= 8);
    assert!(
        sessions <= 8,
        "sessions of the pool on the server: {sessions}"
    );
    log.page(cluster, &all_rows(), 50, 0)
        .await
        .expect("a page is served after the storm");
}

// ---------------------------------------------------------------------------------------------------------------------------------
// the maintenance table
// ---------------------------------------------------------------------------------------------------------------------------------

struct PacketFilter {
    rules: Vec<Vec<String>>,
}

impl PacketFilter {
    fn drop_all_to(host: &str) -> Self {
        let rules: Vec<Vec<String>> = vec![
            [
                "OUTPUT", "-d", host, "-p", "tcp", "--dport", "5432", "-j", "DROP",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            [
                "INPUT", "-s", host, "-p", "tcp", "--sport", "5432", "-j", "DROP",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        ];
        for rule in &rules {
            let status = std::process::Command::new("iptables")
                .arg("-I")
                .args(rule)
                .status()
                .expect("iptables must be runnable (QAD_IPTABLES=1 says it is)");
            assert!(status.success(), "iptables -I {rule:?}");
        }
        Self { rules }
    }
}

impl Drop for PacketFilter {
    fn drop(&mut self) {
        for rule in &self.rules {
            let _ = std::process::Command::new("iptables")
                .arg("-D")
                .args(rule)
                .status();
        }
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arm {
    /// the composition root's port: the write bound 3 s
    Shipped3s,
    /// the tree of S-RAW-13c: the write waits for the pool's statement bound (15.1 s)
    Pool15s,
    /// the in-tree pool the audit write used before S-RAW-13: 10 connections, the same server-side 15 s, no client bound of its own
    /// (modelled with the client bound off the 15.1 s of the pool: the server's own cancellation is what ends a statement)
    Old10,
    /// S-RAW-13e: the composition root's policy AND a server-side `lock_timeout` of 2.5 s on the audit class (the QA's option B on the tree
    /// before the fix, option C, "both", on the tree with the owning task): the server abandons a lock wait itself
    Lock25,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Stall {
    /// every insert takes `latency` seconds for the duration (a `BEFORE INSERT` trigger that sleeps): what a commit that waits for a
    /// synchronous standby, a checkpoint on a slow disk or a starved host does to a HEALTHY write; the write is neither refused nor lost
    /// by the server, it is slow
    Slow(f64),
    /// `LOCK TABLE audit_log IN SHARE MODE` for the duration: what a `CREATE INDEX`, a `VACUUM FULL` (ACCESS EXCLUSIVE) or an
    /// `ACCESS EXCLUSIVE` request queued behind a long reader does to the inserts
    Lock,
    /// a real `iptables` DROP between the worker and the database that heals after the duration (the TCP connections survive a short one)
    Net,
    /// the database goes away (every connection closed, every new one closed at once) and comes back: a restart, a failover
    Away,
}

struct Outcome {
    calls: u64,
    ok: u64,
    lost: u64,
    stored: u64,
    stored_of_lost: u64,
    never_stored: u64,
    silent: u64,
    duplicate: u64,
    peak_sessions: u64,
    /// counted lost because the write was SENT and not answered within the write bound (`ConnectionLost`), and how many of those are stored
    cut: u64,
    stored_of_cut: u64,
    /// counted lost because no connection could be had within the acquire bound (`Unavailable`): never sent
    refused: u64,
    stored_of_refused: u64,
}

async fn one_run(arm: Arm, stall: Stall, duration: Duration, rate: u64, tag: &str) -> Outcome {
    let db = TestDb::create().await.expect("a test database");
    let (probe, owner, cluster) = seeded(&db, 10).await;
    let faulty = if stall == Stall::Away {
        Some(Arc::new(FaultyPostgres::forwarding(db.url()).await))
    } else {
        None
    };
    let url = faulty
        .as_ref()
        .map_or_else(|| db.url().to_string(), |f| f.url().to_string());
    let mut config = audit_pool_config(&url, 10).expect("class");
    if arm == Arm::Old10 {
        config.max_size = 10;
    }
    if arm == Arm::Lock25 {
        config = config.with_lock_timeout(Duration::from_millis(2500));
    }
    let pool = PgPool::build(&config).expect("pool");
    let port = match arm {
        Arm::Shipped3s | Arm::Lock25 => audit_log_policy(PgAuditLog::new(pool.clone())),
        Arm::Pool15s | Arm::Old10 => PgAuditLog::new(pool.clone()),
    };
    // warm the whole pool (every connection open and verified)
    let warm: Vec<_> = (0..12)
        .map(|i| {
            let port = port.clone();
            tokio::spawn(async move {
                let _ = port
                    .append(&entry(cluster, owner, &format!("QadWarm{i}")))
                    .await;
            })
        })
        .collect();
    for w in warm {
        let _ = w.await;
    }
    let locker = crate::connect_postgres(db.url(), "qad-locker")
        .await
        .expect("locker");
    if matches!(stall, Stall::Slow(_)) {
        locker
            .batch_execute(
                "CREATE FUNCTION qad_slow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0); RETURN NEW; END $$; \
                 CREATE TRIGGER qad_slow BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION qad_slow()",
            )
            .await
            .expect("the trigger of the slow stall");
    }
    let address = database_address(db.url());
    let stop = Arc::new(AtomicBool::new(false));
    let peak_sessions = Arc::new(AtomicU64::new(0));
    let sampler = {
        let (stop, peak) = (stop.clone(), peak_sessions.clone());
        let url = db.url().to_string();
        tokio::spawn(async move {
            let probe = crate::connect_postgres(&url, "qad-probe")
                .await
                .expect("sampler");
            while !stop.load(Ordering::SeqCst) {
                if let Ok(n) =
                    tokio::time::timeout(Duration::from_secs(2), pool_sessions(&probe)).await
                {
                    peak.fetch_max(n as u64, Ordering::SeqCst);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
    };
    // the arrivals: open loop, `rate` a second, for 5 s before the stall, the stall, and 12 s after it
    /// what each call was told: its action, whether it was told stored, and the kind of its answer
    type Calls = Arc<tokio::sync::Mutex<Vec<(String, bool, &'static str)>>>;
    let calls: Calls = Arc::default();
    let before = Duration::from_secs(5);
    let after = Duration::from_secs(12);
    let total = before + duration + after;
    let generator = {
        let (port, calls) = (port.clone(), calls.clone());
        let tag = tag.to_string();
        tokio::spawn(async move {
            let begun = Instant::now();
            let mut seq = 0u64;
            let mut inflight = Vec::new();
            while begun.elapsed() < total {
                let due = begun + Duration::from_micros(seq * 1_000_000 / rate);
                tokio::time::sleep_until(due.into()).await;
                let action = format!("Qad{tag}-{seq}");
                let (port, calls) = (port.clone(), calls.clone());
                inflight.push(tokio::spawn(async move {
                    let outcome = port.append(&entry(cluster, owner, &action)).await;
                    let kind = match &outcome {
                        Ok(()) => "ok",
                        Err(vezha_application::RepoError::ConnectionLost) => "cut",
                        Err(vezha_application::RepoError::Unavailable(_)) => "refused",
                        Err(_) => "other",
                    };
                    calls.lock().await.push((action, outcome.is_ok(), kind));
                }));
                seq += 1;
            }
            for call in inflight {
                let _ = call.await;
            }
        })
    };
    tokio::time::sleep(before).await;
    match stall {
        Stall::Lock => {
            locker
                .batch_execute("BEGIN; LOCK TABLE audit_log IN SHARE MODE")
                .await
                .expect("lock");
            tokio::time::sleep(duration).await;
            locker.batch_execute("ROLLBACK").await.expect("unlock");
        }
        Stall::Net => {
            let filter = PacketFilter::drop_all_to(&address);
            tokio::time::sleep(duration).await;
            drop(filter);
        }
        Stall::Slow(latency) => {
            let set = |seconds: f64| {
                format!(
                    "CREATE OR REPLACE FUNCTION qad_slow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep({seconds}); RETURN NEW; END $$"
                )
            };
            locker.batch_execute(&set(latency)).await.expect("slow on");
            tokio::time::sleep(duration).await;
            locker.batch_execute(&set(0.0)).await.expect("slow off");
        }
        Stall::Away => {
            let faulty = faulty.as_ref().expect("the fault endpoint");
            faulty.cut();
            tokio::time::sleep(duration).await;
            faulty.restore();
        }
    }
    generator.await.expect("generator");
    // let every backend that was left running by a cut call end by itself (the server's own statement bound is 15 s)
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
    stop.store(true, Ordering::SeqCst);
    let _ = sampler.await;
    let calls = calls.lock().await.clone();
    let prefix = format!("Qad{tag}-");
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
    let mut out = Outcome {
        calls: calls.len() as u64,
        ok: 0,
        lost: 0,
        stored: 0,
        stored_of_lost: 0,
        never_stored: 0,
        silent: 0,
        duplicate: 0,
        peak_sessions: peak_sessions.load(Ordering::SeqCst),
        cut: 0,
        stored_of_cut: 0,
        refused: 0,
        stored_of_refused: 0,
    };
    if std::env::var("QAD_TIMELINE").is_ok() {
        // the outcomes of the calls by the second they ARRIVED (the action carries the arrival index; the arrivals are `rate` a second)
        let mut seconds: std::collections::BTreeMap<u64, [u64; 4]> =
            std::collections::BTreeMap::new();
        for (action, _, kind) in &calls {
            let seq: u64 = action
                .rsplit('-')
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let slot = match *kind {
                "ok" => 0,
                "cut" => 1,
                "refused" => 2,
                _ => 3,
            };
            seconds.entry(seq / rate).or_default()[slot] += 1;
        }
        let line: Vec<String> = seconds
            .iter()
            .map(|(s, c)| format!("{s}:{}/{}/{}", c[0], c[1], c[2]))
            .collect();
        eprintln!(
            "QAD-LAB timeline {arm:?} {stall:?} {duration:?} (second:ok/cut/refused by ARRIVAL second; the stall is seconds 5 to {}): {}",
            5 + duration.as_secs(),
            line.join(" ")
        );
    }
    for (action, ok, kind) in &calls {
        let n = stored.get(action).copied().unwrap_or(0);
        match *kind {
            "cut" => {
                out.cut += 1;
                out.stored_of_cut += u64::from(n >= 1);
            }
            "refused" => {
                out.refused += 1;
                out.stored_of_refused += u64::from(n >= 1);
            }
            _ => {}
        }
        if n > 1 {
            out.duplicate += 1;
        }
        if n >= 1 {
            out.stored += 1;
        }
        match (*ok, n >= 1) {
            (true, true) => out.ok += 1,
            (true, false) => {
                out.ok += 1;
                out.silent += 1;
            }
            (false, true) => {
                out.lost += 1;
                out.stored_of_lost += 1;
            }
            (false, false) => {
                out.lost += 1;
                out.never_stored += 1;
            }
        }
    }
    out
}

/// The audit write stream through a stall of the database or the network, per arm: what is counted lost, what is really missing from the
/// table, and the invariants (no silent loss, no duplicate, every call told stored or counted). `QAD_STALLS` (`lock:2,4,8`, `net:2,4,8`,
/// `away:3,8`; default `lock:4`), `QAD_RATE` (writes a second, 40), `QAD_ARMS` (`Shipped3s,Pool15s,Old10`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "lab: needs VEZHA_TEST_DATABASE_URL (disposable Postgres); QAD_IPTABLES=1 for the net stall (CAP_NET_ADMIN); prints QAD-LAB lines"]
async fn qad_db_maintenance_stalls_audit_rows_counted_lost_and_really_missing_per_bound() {
    let rate = number("QAD_RATE", 40);
    let stalls_text = std::env::var("QAD_STALLS").unwrap_or_else(|_| "lock:4".into());
    let arms_text = std::env::var("QAD_ARMS").unwrap_or_else(|_| "Shipped3s,Pool15s,Old10".into());
    let mut n = 0u32;
    for group in stalls_text.split(';') {
        let (kind, list) = group.split_once(':').expect("kind:seconds,seconds");
        let stall = match kind {
            "slow" => Stall::Slow(0.0),
            "lock" => Stall::Lock,
            "net" => {
                if std::env::var("QAD_IPTABLES").ok().as_deref() != Some("1") {
                    eprintln!("QAD-LAB net: skipped (QAD_IPTABLES is not 1)");
                    continue;
                }
                Stall::Net
            }
            "away" => Stall::Away,
            other => panic!("unknown stall {other}"),
        };
        for item in list.split(',') {
            // `slow` items are `duration/latency` (both seconds), the others a duration
            let (seconds, stall) = match (stall, item.split_once('/')) {
                (Stall::Slow(_), Some((d, l))) => (d, Stall::Slow(l.parse().expect("latency"))),
                (other, None) => (item, other),
                (_, Some(_)) => panic!("only the slow stall takes duration/latency"),
            };
            let duration = Duration::from_secs_f64(seconds.parse::<f64>().expect("seconds"));
            // (arm, rows really missing, peak sessions) of this stall, for the invariants of a LOCK stall below
            let mut group: Vec<(Arm, u64, u64)> = Vec::new();
            for arm_name in arms_text.split(',') {
                let arm = match arm_name {
                    "Shipped3s" => Arm::Shipped3s,
                    "Pool15s" => Arm::Pool15s,
                    "Old10" => Arm::Old10,
                    "Lock25" => Arm::Lock25,
                    other => panic!("unknown arm {other}"),
                };
                n += 1;
                let out = one_run(arm, stall, duration, rate, &format!("{n}")).await;
                eprintln!(
                    "QAD-LAB stall={kind} D={item}s arm={arm:?} rate={rate}/s: calls {} told-stored {} counted-lost {} | rows in table {} (of the counted-lost {} are there, {} NEVER stored) | silent {} duplicate {} | peak sessions {} | cut-after-sent {} (stored {}), refused-unsent {} (stored {})",
                    out.calls,
                    out.ok,
                    out.lost,
                    out.stored,
                    out.stored_of_lost,
                    out.never_stored,
                    out.silent,
                    out.duplicate,
                    out.peak_sessions,
                    out.cut,
                    out.stored_of_cut,
                    out.refused,
                    out.stored_of_refused
                );
                assert_eq!(out.silent, 0, "told stored, absent: a silent loss");
                assert_eq!(out.duplicate, 0, "a row stored twice");
                assert!(
                    out.stored + out.never_stored >= out.calls,
                    "every call is stored or counted"
                );
                assert_eq!(out.ok + out.lost, out.calls);
                group.push((
                    arm,
                    out.calls - out.stored.min(out.calls),
                    out.peak_sessions,
                ));
            }
            // S-RAW-13e (QD-F1 of the S-RAW-13d QA): what the fix owes the composition root's port in a LOCK on `audit_log`, whatever its
            // length: the rows really missing are not more than those of the 15.1 s bound (a margin of 16, 0.4 s of arrivals: the arrivals
            // are an open loop on a shared host), and the sessions of the server never exceed those of the 15.1 s bound by more than the
            // two sessions of the harness's sampler
            if stall == Stall::Lock {
                let reference = group.iter().find(|g| g.0 == Arm::Pool15s).copied();
                for &(arm, missing, sessions) in group.iter().filter(|g| g.0 == Arm::Shipped3s) {
                    if let Some((_, reference_missing, reference_sessions)) = reference {
                        assert!(
                            missing <= reference_missing + 16,
                            "D={item}s {arm:?}: {missing} rows missing against {reference_missing} for the 15.1 s bound"
                        );
                        assert!(
                            sessions <= reference_sessions + 2,
                            "D={item}s {arm:?}: {sessions} sessions on the server against {reference_sessions} for the 15.1 s bound"
                        );
                    } else {
                        assert!(sessions <= 8 + 4, "D={item}s {arm:?}: {sessions} sessions");
                    }
                }
            }
        }
    }
}

/// The place a page owns is held for ONE bound, not for the SUM of its statements (FLIPPED by S-RAW-13e, QD-F2: the QA's version of this
/// test, `qad_db_a_page_of_two_slow_statements_owns_the_place_for_their_sum`, recorded the page SERVED after 26.0 s of real time, each of
/// its statements held to 15.1 s on its own). The count waits for a lock on `audit_log` and the rows query for a lock on `app_users` it
/// joins; the clock is MOVED (never read): 13 s into the page the first lock is released, the count answers, the rows query waits for the
/// second lock, and the page must end by itself at the page's ONE deadline (15.1 s after its task began), with `ConnectionLost` at the step
/// that was in flight (`Rows`), that statement counted once, its connection thrown away and its place back. With a bound for each statement
/// the rows query would run to 13 + 15.1 s and the ladder's horizon fails the test.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qad_db_a_page_of_two_slow_statements_is_held_to_one_deadline_not_to_their_sum() {
    async fn jump(by: Duration) {
        tokio::time::pause();
        tokio::time::advance(by).await;
        tokio::time::resume();
    }
    /// The rows query of a page that waits for a lock.
    async fn rows_waiting(probe: &tokio_postgres::Client) -> i64 {
        probe
            .query_one(
                "SELECT count(*)::BIGINT FROM pg_stat_activity WHERE datname = current_database() AND state = 'active' \
                 AND wait_event_type = 'Lock' AND pid <> pg_backend_pid() AND query ILIKE '%left outer join \"app_users\"%'",
                &[],
            )
            .await
            .expect("count")
            .get(0)
    }
    let db = TestDb::create().await.expect("a test database");
    let (probe, _owner, cluster) = seeded(&db, 50).await;
    let locker_a = crate::connect_postgres(db.url(), "qad-locker")
        .await
        .expect("locker a");
    let locker_u = crate::connect_postgres(db.url(), "qad-locker")
        .await
        .expect("locker u");
    let pool = PgPool::build(&audit_pool_config(db.url(), 10).expect("class")).expect("pool");
    let log = audit_log_policy(PgAuditLog::new(pool.clone()));
    log.page(cluster, &all_rows(), 50, 0).await.expect("warm");
    locker_u
        .batch_execute("BEGIN; LOCK TABLE app_users IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("lock users");
    locker_a
        .batch_execute("BEGIN; LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("lock audit");
    let page = {
        let log = log.clone();
        tokio::spawn(async move { log.page(cluster, &all_rows(), 50, 0).await })
    };
    let mut polls = 0;
    while page_statements(&probe).await < 1 {
        polls += 1;
        assert!(polls < 1_500, "the count never reached its lock");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // 13 s into the page: the count has waited that long, and answers when its lock goes
    jump(Duration::from_secs(13)).await;
    locker_a
        .batch_execute("ROLLBACK")
        .await
        .expect("unlock audit");
    let mut polls = 0;
    while rows_waiting(&probe).await < 1 {
        polls += 1;
        assert!(polls < 1_500, "the rows query never reached its lock");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut seen = None;
    for step in 1..=6u64 {
        jump(Duration::from_secs(1)).await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        if page.is_finished() {
            seen = Some(step);
            break;
        }
    }
    let seen = seen
        .expect("the page has no deadline of its own: its rows query waits for a bound of its own");
    let failed = page
        .await
        .expect("the page task")
        .expect_err("the page ran out of time");
    eprintln!(
        "QAD-LAB two slow statements: the page ended {seen} s after the count was answered at virtual +13 s, {failed:?}; statements cut: {}",
        log.unanswered_page_statements()
    );
    assert_eq!(
        failed.step,
        vezha_application::audit_log::PageStep::Rows,
        "the statement that was in flight"
    );
    assert_eq!(failed.error, vezha_application::RepoError::ConnectionLost);
    assert!(
        seen <= 3,
        "the page ends at its deadline (15.1 s into it), not a bound after the count: step {seen}"
    );
    assert_eq!(log.unanswered_page_statements(), 1, "one statement counted");
    assert_eq!(pool.stats().size, 0, "its connection was thrown away");
    // the place is back: a page after the lock goes is served
    locker_u
        .batch_execute("ROLLBACK")
        .await
        .expect("unlock users");
    log.page(cluster, &all_rows(), 50, 0)
        .await
        .expect("the place and the pool are free");
}

/// A page whose reader goes away while the page WAITS FOR A CONNECTION starts nothing (the record's D1g, "not planted: the window is a wait
/// for a connection, which only a saturated pool makes observable"; the QA's plant M24 survived the whole suite: the `select!` of
/// `run_page` that gives up the checkout when the reader goes could be removed and every test stayed green). The audit pool has ONE
/// connection and a writer holds it (its INSERT waits for a lock on `audit_log` that a `SHARE` lock keeps); a page takes the place and
/// waits for the connection; the reader goes; the lock is released. The statements started on the pool are counted: the writer's alone
/// (a control run without the page) and the writer's with the abandoned page must be EQUAL: the abandoned page, which would run its
/// existence check and its count once the connection is free, ran nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qad_db_a_page_whose_reader_goes_while_it_waits_for_a_connection_starts_nothing() {
    async fn statements_started(with_the_page: bool) -> u64 {
        let db = TestDb::create().await.expect("a test database");
        let (_probe, owner, cluster) = seeded(&db, 50).await;
        let locker = crate::connect_postgres(db.url(), "qad-locker")
            .await
            .expect("locker");
        // ONE connection, a short pool class so that the page is the waiter
        let config = audit_pool_config(db.url(), 1)
            .expect("class")
            .with_verify_idle_after(Duration::from_secs(3600));
        let pool = PgPool::build(&config).expect("pool");
        assert_eq!(pool.stats().max_size, 1);
        let log = audit_log_policy(PgAuditLog::new(pool.clone()));
        log.page(cluster, &all_rows(), 50, 0).await.expect("warm");
        let activity = pool.activity();
        locker
            .batch_execute("BEGIN; LOCK TABLE audit_log IN SHARE MODE")
            .await
            .expect("lock");
        let at = activity.counts();
        let writer = {
            let log = log.clone();
            tokio::spawn(async move { log.append(&entry(cluster, owner, "QadWriter")).await })
        };
        // the writer has the only connection and waits for the lock
        tokio::time::sleep(Duration::from_millis(400)).await;
        if with_the_page {
            let page = {
                let log = log.clone();
                tokio::spawn(async move { log.page(cluster, &all_rows(), 50, 0).await })
            };
            // the page has the place and waits for the connection
            tokio::time::sleep(Duration::from_millis(400)).await;
            assert_eq!(pool.stats().waiters, 1, "the page waits for the connection");
            page.abort();
            let _ = page.await;
        }
        locker.batch_execute("ROLLBACK").await.expect("unlock");
        writer
            .await
            .expect("writer task")
            .expect("the writer is served when the lock goes");
        // time for an abandoned page, if it were still alive, to take the connection and run
        tokio::time::sleep(Duration::from_millis(700)).await;
        let started = activity.counts().since(at).statements;
        // and the pool serves the next page whole
        log.page(cluster, &all_rows(), 50, 0)
            .await
            .expect("the place and the connection are free");
        started
    }
    let control = statements_started(false).await;
    let with_page = statements_started(true).await;
    eprintln!(
        "QAD-LAB abandoned while waiting for a connection: statements started {with_page}, control (no page) {control}"
    );
    assert_eq!(
        with_page, control,
        "the page whose reader had gone started statements once the connection was free"
    );
}
