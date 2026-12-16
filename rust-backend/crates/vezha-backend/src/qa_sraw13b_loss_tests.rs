//! VEZHA-29 S-RAW-13b QA: the LOSS of audit rows when connections die under the audit class, against the path the class replaced.
//!
//! Arms: `old` = the in-tree pool of 10 and the old statement (what `write_audit_log` did before S-RAW-13: the connection of the
//! in-tree pool, verified after 5 s of idleness, the statement prepared per call); `new-1s` = the audit port over the pool the composition
//! root builds for the audit log (`audit_pool_config_with`: 8 connections, `force_custom_plan`, the 1 s verify window); `new-5s` and `new-0s`
//! = the same pool with the S-RAW-2c window of the other classes and with a verify on every checkout (what the 1 s window was chosen
//! against). Every call writes a row with a unique `seq`, so each call is classified EXACTLY (stored / counted failure / answer lost after
//! the commit / silent loss / duplicate), as in `qa_sraw13_faults_tests`. Database tier (`#[ignore]`d); asserts about LOSS and DUPLICATION
//! only (a silent loss or a duplicate), never about time; the numbers are printed (`QAB-...` lines) for `TESTING.md`.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use uuid::Uuid;
use vezha_application::audit_log::{AuditEntry, AuditLog};

use crate::connect_postgres;
use crate::pg_test_harness::TestDb;

type Out = Result<(), String>;
type Writer = Arc<dyn Fn(String) -> Pin<Box<dyn Future<Output = Out> + Send>> + Send + Sync>;

const OLD_INSERT: &str = "INSERT INTO audit_log \
     (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
     VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, CASE WHEN $6::TEXT IS NOT NULL THEN $6::TEXT::JSONB ELSE NULL END, $7)";

const ACTION: &str = "QaB13";

fn env_number(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn env_list(name: &str, default: &str) -> Vec<u64> {
    std::env::var(name)
        .unwrap_or_else(|_| default.to_string())
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect()
}

struct World {
    db: TestDb,
    probe: tokio_postgres::Client,
    cluster: Uuid,
    actor: Uuid,
}

async fn world() -> World {
    let db = TestDb::create().await.expect("a test database");
    let probe = connect_postgres(db.url(), "qab-probe")
        .await
        .expect("probe");
    let (owner, cluster) = (Uuid::new_v4(), Uuid::new_v4());
    probe
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name, is_admin) VALUES ('{owner}', '{owner}@qa.test', 'x', 'u', false); \
             INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{owner}', 'c', 300)"
        ))
        .await
        .expect("seed");
    World {
        db,
        probe,
        cluster,
        actor: owner,
    }
}

impl World {
    async fn rows_of(&self, prefix: &str) -> HashMap<String, i64> {
        self.probe
            .query(
                "SELECT metadata->>'seq', count(*)::BIGINT FROM audit_log WHERE action = $1 AND metadata->>'seq' LIKE $2 GROUP BY 1",
                &[&ACTION, &format!("{prefix}%")],
            )
            .await
            .expect("rows")
            .iter()
            .map(|r| (r.get::<_, String>(0), r.get::<_, i64>(1)))
            .collect()
    }

    /// Terminates every other backend of the test database (the pools' sessions). Returns how many were terminated.
    async fn kill_all(&self) -> i64 {
        self.probe
            .query_one(
                "SELECT count(*)::BIGINT FROM (SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
                 WHERE datname = current_database() AND pid <> pg_backend_pid()) k",
                &[],
            )
            .await
            .map(|r| r.get(0))
            .unwrap_or(0)
    }
}

fn entry(w: &World, seq: &str) -> AuditEntry {
    AuditEntry {
        cluster_id: w.cluster,
        actor_id: w.actor,
        action: ACTION.to_string(),
        resource_type: "Server".to_string(),
        resource_id: Some(w.actor),
        metadata_json: Some(format!(r#"{{"seq":"{seq}"}}"#)),
        ip: Some("203.0.113.7".to_string()),
    }
}

/// An arm: `old`, `new-1s` (the audit class as built), `new-5s`, `new-0s`.
async fn arm(name: &str, w: &World) -> Writer {
    arm_on(name, w, w.db.url()).await
}

/// [`arm`] over the connection string `url` (the black-hole proxy's, or the server's own).
async fn arm_on(name: &str, w: &World, url: &str) -> Writer {
    let (cluster, actor) = (w.cluster, w.actor);
    if name == "old" {
        let pool = crate::pg_pool::PgPool::new(url, "qab-old")
            .await
            .expect("the in-tree pool")
            .with_max_size(10)
            // (a test process gives the in-tree pool 60 s to wait for a connection and NO hold-off after a failed connect; production gives
            // 5 s and a hold-off of 3 s (`RECONNECT_BACKOFF`), as the audit class has: the arm is built as production builds it)
            .with_acquire_limit(Duration::from_secs(5))
            .with_reconnect_settings(
                Duration::from_secs(10),
                Duration::from_secs(3),
                Arc::new(Instant::now),
            );
        return Arc::new(move |seq| {
            let pool = pool.clone();
            Box::pin(async move {
                let conn = pool
                    .get()
                    .await
                    .map_err(|e| format!("no database connection (code 0x{:08X})", e.code))?;
                let client: &tokio_postgres::Client = &conn;
                let meta: Option<String> = Some(format!(r#"{{"seq":"{seq}"}}"#));
                let ip: Option<String> = Some("203.0.113.7".to_string());
                let (action, resource) = (ACTION.to_string(), "Server".to_string());
                client
                    .execute(
                        OLD_INSERT,
                        &[
                            &cluster,
                            &actor,
                            &action,
                            &resource,
                            &Some(actor),
                            &meta,
                            &ip,
                        ],
                    )
                    .await
                    .map(|_| ())
                    .map_err(|e| format!("insert failed: {e}"))
            })
        });
    }
    let mut config = crate::bootstrap::config::audit_pool_config_with(
        url,
        10,
        crate::bootstrap::config::REPOSITORY_STATEMENT_TIMEOUT,
    )
    .expect("the audit class");
    match name {
        "new-1s" => {}
        "new-5s" => config.verify_idle_after = Duration::from_secs(5),
        "new-0s" => config.verify_idle_after = Duration::ZERO,
        other => panic!("unknown arm {other}"),
    }
    let pool = vezha_adapter_postgres::PgPool::build(&config).expect("the audit pool");
    let port: Arc<dyn AuditLog> = Arc::new(vezha_adapter_postgres::PgAuditLog::new(pool));
    let probe_entry = AuditEntry {
        cluster_id: cluster,
        actor_id: actor,
        action: ACTION.to_string(),
        resource_type: "Server".to_string(),
        resource_id: Some(actor),
        metadata_json: None,
        ip: Some("203.0.113.7".to_string()),
    };
    Arc::new(move |seq| {
        let port = port.clone();
        let mut e = probe_entry.clone();
        e.metadata_json = Some(format!(r#"{{"seq":"{seq}"}}"#));
        Box::pin(async move { port.append(&e).await.map_err(|e| e.to_string()) })
    })
}

#[derive(Default, Debug)]
struct Tally {
    ok_present: u64,
    err_absent: u64,
    err_present: u64,
    ok_absent: u64,
    duplicate: u64,
}

impl Tally {
    fn add(&mut self, ok: bool, stored: i64) {
        match (ok, stored) {
            (_, c) if c > 1 => self.duplicate += 1,
            (true, 1) => self.ok_present += 1,
            (false, 0) => self.err_absent += 1,
            (false, 1) => self.err_present += 1,
            (true, 0) => self.ok_absent += 1,
            _ => unreachable!(),
        }
    }
    fn calls(&self) -> u64 {
        self.ok_present + self.err_absent + self.err_present + self.ok_absent + self.duplicate
    }
    fn assert_no_silent_loss_no_duplicate(&self, what: &str) {
        assert_eq!(self.ok_absent, 0, "{what}: a SILENT LOSS: {self:?}");
        assert_eq!(self.duplicate, 0, "{what}: a DUPLICATE: {self:?}");
    }
}

/// The first write after a kill, for several idle gaps: does the caller lose its row? (The pool holds one connection here, the writer is
/// sequential: the idle connection is the one that was killed.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "lab: needs VEZHA_TEST_DATABASE_URL (disposable Postgres); prints QAB-GAP lines, asserts no silent loss and no duplicate"]
async fn qab_the_first_write_after_a_kill_and_an_idle_gap() {
    let w = world().await;
    // (the defaults are the database tier's: short; the QA's lab sets QAB_ROUNDS / QAB_GAPS)
    let rounds = env_number("QAB_ROUNDS", 2);
    let gaps = env_list("QAB_GAPS", "50,1300");
    let arms: Vec<String> = std::env::var("QAB_ARMS")
        .unwrap_or_else(|_| "old,new-1s,new-5s,new-0s".to_string())
        .split(',')
        .map(|s| s.trim().to_string())
        .collect();
    for name in &arms {
        let writer = arm(name, &w).await;
        for &gap in &gaps {
            let tag = format!("gap-{name}-{gap}");
            let mut results: Vec<(String, bool)> = Vec::new();
            let mut extra_failures = 0u64;
            for round in 0..rounds {
                let mut warmed = false;
                for attempt in 0..8 {
                    let seq = format!("{tag}-warm-{round}-{attempt}");
                    let ok = writer(seq.clone()).await.is_ok();
                    results.push((seq, ok));
                    if ok {
                        warmed = true;
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                assert!(warmed, "the pool did not recover ({tag})");
                tokio::time::sleep(Duration::from_millis(gap)).await;
                w.kill_all().await;
                // the pool does not know yet. The very next call:
                let seq = format!("{tag}-first-{round}");
                let ok = writer(seq.clone()).await.is_ok();
                results.push((seq, ok));
                // how many MORE calls fail before the pool serves again
                for attempt in 0..8 {
                    let seq = format!("{tag}-more-{round}-{attempt}");
                    let ok = writer(seq.clone()).await.is_ok();
                    results.push((seq, ok));
                    if ok {
                        break;
                    }
                    extra_failures += 1;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
            let rows = w.rows_of(&format!("{tag}-")).await;
            let mut tally = Tally::default();
            let mut first_lost = 0u64;
            for (seq, ok) in &results {
                tally.add(*ok, rows.get(seq).copied().unwrap_or(0));
                if seq.contains("-first-") && !*ok {
                    first_lost += 1;
                }
            }
            eprintln!(
                "QAB-GAP arm={name:<7} gap={gap:>5} ms  first write after the kill lost {first_lost}/{rounds}  (further failures before the pool served again: {extra_failures})  tally {tally:?}"
            );
            tally.assert_no_silent_loss_no_duplicate(&tag);
        }
    }
}

/// Writers run while a killer terminates every session of the pool every `QAB_KILL_MS`: how many rows are lost per kill?
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "lab: needs VEZHA_TEST_DATABASE_URL (disposable Postgres); prints QAB-STORM lines, asserts no silent loss and no duplicate"]
async fn qab_kill_storm_rows_lost_per_kill() {
    let w = Arc::new(world().await);
    let writers = env_number("QAB_WRITERS", 16) as usize;
    let think = env_number("QAB_THINK_MS", 0);
    let seconds = env_number("QAB_SECONDS", 3);
    let kill_ms = env_number("QAB_KILL_MS", 500);
    let arms: Vec<String> = std::env::var("QAB_ARMS")
        .unwrap_or_else(|_| "old,new-1s".to_string())
        .split(',')
        .map(|s| s.trim().to_string())
        .collect();
    for name in &arms {
        let writer = arm(name, &w).await;
        // warm every connection of the pool
        for i in 0..32 {
            let _ = writer(format!("storm-{name}-warm-{i}")).await;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let kills = Arc::new(AtomicU64::new(0));
        let killer = {
            let (w, stop, kills) = (w.clone(), stop.clone(), kills.clone());
            tokio::spawn(async move {
                while !stop.load(Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(kill_ms)).await;
                    if w.kill_all().await > 0 {
                        kills.fetch_add(1, Ordering::SeqCst);
                    }
                }
            })
        };
        let started = Instant::now();
        let mut tasks = Vec::new();
        for t in 0..writers {
            let (writer, stop, name) = (writer.clone(), stop.clone(), name.clone());
            tasks.push(tokio::spawn(async move {
                let mut out: Vec<(String, Out)> = Vec::new();
                let mut i = 0u64;
                while !stop.load(Ordering::SeqCst) {
                    let seq = format!("storm-{name}-{t}-{i}");
                    out.push((seq.clone(), writer(seq).await));
                    i += 1;
                    if think > 0 {
                        tokio::time::sleep(Duration::from_millis(think)).await;
                    }
                }
                out
            }));
        }
        tokio::time::sleep(Duration::from_secs(seconds)).await;
        stop.store(true, Ordering::SeqCst);
        let mut results: Vec<(String, Out)> = Vec::new();
        for t in tasks {
            results.extend(t.await.expect("a writer"));
        }
        killer.await.ok();
        let elapsed = started.elapsed().as_secs_f64();
        tokio::time::sleep(Duration::from_millis(500)).await;
        let rows = w.rows_of(&format!("storm-{name}-")).await;
        let mut tally = Tally::default();
        let mut causes: HashMap<String, u64> = HashMap::new();
        for (seq, res) in &results {
            tally.add(res.is_ok(), rows.get(seq).copied().unwrap_or(0));
            if let Err(e) = res {
                *causes.entry(e.chars().take(90).collect()).or_default() += 1;
            }
        }
        let kills = kills.load(Ordering::SeqCst).max(1);
        let mut causes: Vec<_> = causes.into_iter().collect();
        causes.sort_by_key(|cause| std::cmp::Reverse(cause.1));
        eprintln!(
            "QAB-STORM arm={name:<7} writers={writers} think={think}ms kill every {kill_ms} ms: {} calls in {elapsed:.1}s ({:.0}/s), {} kills, lost {} counted ({:.2} per kill, {:.3} % of calls), err/present {}, silent {}, duplicate {}; causes {:?}",
            tally.calls(),
            tally.calls() as f64 / elapsed,
            kills,
            tally.err_absent,
            tally.err_absent as f64 / kills as f64,
            100.0 * tally.err_absent as f64 / tally.calls().max(1) as f64,
            tally.err_present,
            tally.ok_absent,
            tally.duplicate,
            causes.into_iter().take(3).collect::<Vec<_>>()
        );
        tally.assert_no_silent_loss_no_duplicate(name);
    }
}

/// A restart of the database in the middle of a run (the driver restarts the container when it sees `QAB-RESTART-NOW` on stderr):
/// rows lost and the time to the first stored row afterwards. `QAB_ARM` picks the arm.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "lab: needs VEZHA_TEST_DATABASE_URL (disposable Postgres) and a driver that restarts it; prints QAB-RESTART lines"]
async fn qab_restart_of_the_database_rows_lost() {
    // a lab with a driver (the QA's host script restarts the container): inside the database tier, with no driver, it passes at once
    if std::env::var("QAB_RESTART_DRIVER").as_deref() != Ok("1") {
        return;
    }
    let w = Arc::new(world().await);
    let name = std::env::var("QAB_ARM").unwrap_or_else(|_| "new-1s".to_string());
    let writers = env_number("QAB_WRITERS", 8) as usize;
    let think = env_number("QAB_THINK_MS", 20);
    let seconds = env_number("QAB_SECONDS", 40);
    let restart_at = env_number("QAB_RESTART_AT", 8);
    let writer = arm(&name, &w).await;
    for i in 0..16 {
        let _ = writer(format!("rs-{name}-warm-{i}")).await;
    }
    let stop = Arc::new(AtomicBool::new(false));
    let started = Instant::now();
    let mut tasks = Vec::new();
    for t in 0..writers {
        let (writer, stop, name) = (writer.clone(), stop.clone(), name.clone());
        tasks.push(tokio::spawn(async move {
            let mut out: Vec<(String, bool, f64)> = Vec::new();
            let mut i = 0u64;
            while !stop.load(Ordering::SeqCst) {
                let seq = format!("rs-{name}-{t}-{i}");
                let ok = writer(seq.clone()).await.is_ok();
                out.push((seq, ok, started.elapsed().as_secs_f64()));
                i += 1;
                tokio::time::sleep(Duration::from_millis(think)).await;
            }
            out
        }));
    }
    tokio::time::sleep(Duration::from_secs(restart_at)).await;
    eprintln!("QAB-RESTART-NOW");
    tokio::time::sleep(Duration::from_secs(seconds - restart_at)).await;
    stop.store(true, Ordering::SeqCst);
    let mut results: Vec<(String, bool, f64)> = Vec::new();
    for t in tasks {
        results.extend(t.await.expect("a writer"));
    }
    // the probe's own connection died with the restart: a new one
    let probe = connect_postgres(w.db.url(), "qab-probe2")
        .await
        .expect("probe");
    let rows: HashMap<String, i64> = probe
        .query(
            "SELECT metadata->>'seq', count(*)::BIGINT FROM audit_log WHERE action = $1 AND metadata->>'seq' LIKE $2 GROUP BY 1",
            &[&ACTION, &format!("rs-{name}-%")],
        )
        .await
        .expect("rows")
        .iter()
        .map(|x| (x.get::<_, String>(0), x.get::<_, i64>(1)))
        .collect();
    let mut tally = Tally::default();
    let (mut first_fail, mut last_fail) = (f64::MAX, 0f64);
    for (seq, ok, at) in &results {
        tally.add(*ok, rows.get(seq).copied().unwrap_or(0));
        if !*ok {
            first_fail = first_fail.min(*at);
            last_fail = last_fail.max(*at);
        }
    }
    eprintln!(
        "QAB-RESTART arm={name}: {} calls, lost {} counted, first failure at {first_fail:.1}s, last failure at {last_fail:.1}s (the pool served again {:.1}s after the first failure), err/present {}, silent {}, duplicate {}",
        tally.calls(),
        tally.err_absent,
        last_fail - first_fail,
        tally.err_present,
        tally.ok_absent,
        tally.duplicate
    );
    tally.assert_no_silent_loss_no_duplicate(&name);
}

/// A proxy that can become a BLACK HOLE: while `hole` is set it reads what both sides send and drops it, sockets left open (what a dropped
/// route or a firewall that starts to drop looks like to a connection that was alive a moment ago).
struct Hole {
    on: AtomicBool,
    /// While set the proxy REFUSES: every relay is torn down when it goes down and a new connection is closed at once (a server that is
    /// restarting, for an exact time).
    down: AtomicBool,
    epoch: tokio::sync::watch::Sender<u64>,
}

impl Hole {
    fn go_down(&self) {
        self.down.store(true, Ordering::SeqCst);
        self.epoch.send_modify(|e| *e += 1);
    }
    fn come_up(&self) {
        self.down.store(false, Ordering::SeqCst);
    }
}

async fn start_hole_proxy(real_url: &str) -> (String, Arc<Hole>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let at = real_url.find('@').expect("a user in the url") + 1;
    let slash = at + real_url[at..].find('/').expect("a database in the url");
    let authority = real_url[at..slash].to_string();
    let authority = if authority.contains(':') {
        authority
    } else {
        format!("{authority}:5432")
    };
    let rewritten = format!(
        "{}@127.0.0.1:{{port}}{}",
        &real_url[..at - 1],
        &real_url[slash..]
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().unwrap().port();
    let hole = Arc::new(Hole {
        on: AtomicBool::new(false),
        down: AtomicBool::new(false),
        epoch: tokio::sync::watch::channel(0u64).0,
    });
    let h = hole.clone();
    tokio::spawn(async move {
        loop {
            let Ok((client, _)) = listener.accept().await else {
                break;
            };
            if h.down.load(Ordering::SeqCst) {
                drop(client);
                continue;
            }
            let (h, authority) = (h.clone(), authority.clone());
            tokio::spawn(async move {
                let Ok(up) = tokio::net::TcpStream::connect(&authority).await else {
                    return;
                };
                let _ = client.set_nodelay(true);
                let _ = up.set_nodelay(true);
                let (mut cr, mut cw) = client.into_split();
                let (mut ur, mut uw) = up.into_split();
                let h2 = h.clone();
                let (mut rx1, mut rx2) = (h.epoch.subscribe(), h.epoch.subscribe());
                let a = tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    loop {
                        let n = tokio::select! {
                            r = cr.read(&mut buf) => match r { Ok(n) if n > 0 => n, _ => break },
                            _ = rx1.changed() => break,
                        };
                        if !h.on.load(Ordering::SeqCst) && uw.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
                let b = tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    loop {
                        let n = tokio::select! {
                            r = ur.read(&mut buf) => match r { Ok(n) if n > 0 => n, _ => break },
                            _ = rx2.changed() => break,
                        };
                        if !h2.on.load(Ordering::SeqCst) && cw.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
                let _ = tokio::join!(a, b);
            });
        }
    });
    (rewritten.replace("{port}", &port.to_string()), hole)
}

/// A server that is DOWN for an exact time (the proxy tears every connection down, refuses the new ones, comes back): rows lost and the time the
/// pool takes to serve again after the server is back, per arm, alternating, the same writers (8, one row every 20 ms each) in every run.
/// The restart through the container (`qab_restart_of_the_database_rows_lost`) has a down time that varies from run to run; this does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "lab: needs VEZHA_TEST_DATABASE_URL (disposable Postgres); prints QAB-DOWN lines, asserts no silent loss and no duplicate"]
async fn qab_a_server_that_is_down_for_an_exact_time_rows_lost_and_time_to_serve_again() {
    let w = Arc::new(world().await);
    let (url, hole) = start_hole_proxy(w.db.url()).await;
    let rounds = env_number("QAB_ROUNDS", 1);
    let downs = env_list("QAB_DOWN_MS", "2000");
    let writers = env_number("QAB_WRITERS", 8) as usize;
    let think = env_number("QAB_THINK_MS", 20);
    let arms: Vec<String> = std::env::var("QAB_ARMS")
        .unwrap_or_else(|_| "old,new-1s".to_string())
        .split(',')
        .map(|s| s.trim().to_string())
        .collect();
    for &down_ms in &downs {
        for round in 0..rounds {
            for name in &arms {
                hole.come_up();
                let tag = format!("down-{name}-{down_ms}-{round}");
                let writer = arm_on(name, &w, &url).await;
                for i in 0..16 {
                    let _ = writer(format!("{tag}-warm-{i}")).await;
                }
                let stop = Arc::new(AtomicBool::new(false));
                let started = Instant::now();
                let mut tasks = Vec::new();
                for t in 0..writers {
                    let (writer, stop, tag) = (writer.clone(), stop.clone(), tag.clone());
                    tasks.push(tokio::spawn(async move {
                        let mut out: Vec<(String, bool, f64)> = Vec::new();
                        let mut i = 0u64;
                        while !stop.load(Ordering::SeqCst) {
                            let seq = format!("{tag}-{t}-{i}");
                            let ok = writer(seq.clone()).await.is_ok();
                            out.push((seq, ok, started.elapsed().as_secs_f64()));
                            i += 1;
                            tokio::time::sleep(Duration::from_millis(think)).await;
                        }
                        out
                    }));
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
                let down_at = started.elapsed().as_secs_f64();
                hole.go_down();
                tokio::time::sleep(Duration::from_millis(down_ms)).await;
                hole.come_up();
                let up_at = started.elapsed().as_secs_f64();
                tokio::time::sleep(Duration::from_secs(env_number("QAB_AFTER_S", 5))).await;
                stop.store(true, Ordering::SeqCst);
                let mut results: Vec<(String, bool, f64)> = Vec::new();
                for t in tasks {
                    results.extend(t.await.expect("a writer"));
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
                let rows = w.rows_of(&format!("{tag}-")).await;
                let mut tally = Tally::default();
                let mut first_ok_after = f64::MAX;
                for (seq, ok, at) in &results {
                    tally.add(*ok, rows.get(seq).copied().unwrap_or(0));
                    if *ok && *at > up_at {
                        first_ok_after = first_ok_after.min(*at);
                    }
                }
                eprintln!(
                    "QAB-DOWN arm={name:<7} down {down_ms} ms (round {round}): {} calls, lost {} counted, first stored row {:.1} s after the server was back, err/present {}, silent {}, duplicate {}",
                    tally.calls(),
                    tally.err_absent,
                    first_ok_after - up_at,
                    tally.err_present,
                    tally.ok_absent,
                    tally.duplicate
                );
                let _ = down_at;
                tally.assert_no_silent_loss_no_duplicate(&tag);
            }
        }
    }
}

/// The first write after the network starts to drop every packet, by the idle gap since the connection was last used: does the call end
/// (an error, a stored row), and when? A call that is not answered in `QAB_CAP_MS` is reported as HUNG (in production it waits for the kernel's
/// `tcp_user_timeout`, 30 s: S-RAW-2c QA, QF-2). The audit class with the window of the other classes (5 s), with its own (1 s) and with none (0), and the
/// in-tree pool the audit rows used before S-RAW-13 (it verifies a connection idle for more than 5 s).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "lab: needs VEZHA_TEST_DATABASE_URL (disposable Postgres); prints QAB-HOLE lines"]
async fn qab_the_first_write_into_a_black_hole_by_idle_gap() {
    let w = world().await;
    let (url, hole) = start_hole_proxy(w.db.url()).await;
    let rounds = env_number("QAB_ROUNDS", 2);
    let cap = Duration::from_millis(env_number("QAB_CAP_MS", 9000));
    let gaps = env_list("QAB_GAPS", "300,1300");
    let arms: Vec<String> = std::env::var("QAB_ARMS")
        .unwrap_or_else(|_| "old,new-1s".to_string())
        .split(',')
        .map(|s| s.trim().to_string())
        .collect();
    for name in &arms {
        for &gap in &gaps {
            let mut hung = 0u64;
            let mut taken: Vec<f64> = Vec::new();
            let mut errors = 0u64;
            for round in 0..rounds {
                hole.on.store(false, Ordering::SeqCst);
                // a fresh pool every round: one connection, handed out `gap` ms before the hole opens
                let writer = arm_on(name, &w, &url).await;
                let mut warmed = false;
                for attempt in 0..6 {
                    if writer(format!("hole-{name}-{gap}-{round}-warm-{attempt}"))
                        .await
                        .is_ok()
                    {
                        warmed = true;
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                assert!(warmed, "the pool did not serve before the hole");
                tokio::time::sleep(Duration::from_millis(gap)).await;
                hole.on.store(true, Ordering::SeqCst);
                let at = Instant::now();
                match tokio::time::timeout(cap, writer(format!("hole-{name}-{gap}-{round}-first")))
                    .await
                {
                    Err(_) => hung += 1,
                    Ok(Ok(())) => taken.push(at.elapsed().as_secs_f64()),
                    Ok(Err(_)) => {
                        errors += 1;
                        taken.push(at.elapsed().as_secs_f64());
                    }
                }
                hole.on.store(false, Ordering::SeqCst);
            }
            taken.sort_by(f64::total_cmp);
            eprintln!(
                "QAB-HOLE arm={name:<7} idle gap before the hole {gap:>5} ms: {rounds} rounds, HUNG past {} s: {hung}, answered with an error: {errors} (answer times {:?} s)",
                cap.as_secs(),
                taken.iter().map(|t| format!("{t:.1}")).collect::<Vec<_>>()
            );
        }
    }
}

/// The REAL limit of the connection budget, derived from the constants (S-RAW-13b QA, QF-3: the documented "sum over all replicas stays at
/// 70 or below" is read by no code; the only hard limit is the server's `max_connections`, 100 unless the deployment sets it).
/// One container per mode holds the in-tree pools of every mode plus the business API's adapter pools; every ADDITIONAL business-api replica
/// adds its own in-tree pool and all its adapter pools. With the 3 connections PostgreSQL keeps for superusers, `fixed + extra * k <= 97`
/// gives the number of extra replicas a default server carries. The numbers are the owner's decision (more replicas need a larger
/// `max_connections` or a lower `DB_POOL_MAX_SIZE`): this test says what they are, so a class that is added or grown cannot move them
/// unseen. (Worst case: every pool full, the retention and the vacuum's private connections not counted, as in the PG2c-1b accounting.)
#[test]
fn qab_the_replicas_a_default_postgres_carries_are_pinned() {
    // VEZHA-29 S-RAW-13f (the merge of S-RAW-13d and S-RAW-7b): ONE computed figure. This test used to derive its own (55 on the audit
    // chain, 75 on main: the agent pool of S-RAW-7b and the pools of the standalone containers); it reads the budget the registries and
    // the constants make (`sraw13d_tests::connection_budget`) and the typed pin of the owner's figures that sits next to it
    // (`PINNED_BUDGET`), and states what they mean for a default server.
    // The real LIMIT of the connection budget (S-RAW-13b QA, QF-3: the documented "sum over all replicas stays at 70 or below" is read by no
    // code; the only hard limit is the server's `max_connections`, 100 unless the deployment sets it): one container per mode holds the
    // in-tree pools of every mode, the business API's adapter pools and the pools of the standalone containers; every ADDITIONAL
    // business-api replica adds its own in-tree pool and all its adapter pools. With the 3 connections PostgreSQL keeps for superusers,
    // `fixed + extra * k <= 97` gives the number of extra replicas a default server carries. (Worst case: every pool full, the retention
    // and the vacuum's private connections not counted, as in the PG2c-1b accounting.)
    use crate::sraw13d_tests::{DEFAULT_SERVER_USABLE, PINNED_BUDGET, connection_budget};
    let budget = connection_budget();
    assert_eq!(
        budget, PINNED_BUDGET,
        "the budget moved: the owner's decision, in the doc of REPOSITORY_POOL_MAX_SIZE and TESTING.md"
    );
    // (VEZHA-29 S-RAW-11b, 701.1: these four assertions typed 31, 26, 20, 36 and 77 beside the pin; they read the pin now, so the
    // owner's figures are written in ONE place and cannot be left stale by a class that grows: the account class 2 -> 4 of S-RAW-11)
    assert_eq!(
        budget.in_tree_all_modes, PINNED_BUDGET.in_tree_all_modes,
        "the in-tree pools of the eight modes"
    );
    assert_eq!(
        budget.business_api_adapter_pools, PINNED_BUDGET.business_api_adapter_pools,
        "the business API's adapter pools: directory + account + favourites + notification + audit + agent"
    );
    assert_eq!(
        budget.standalone_pools, PINNED_BUDGET.standalone_pools,
        "ingress 8, enrolment 6, alert evaluator 4 (S-RAW-7b) and the notification worker 2 (S-RAW-12, counted since S-RAW-13f)"
    );
    assert_eq!(
        budget.replica, PINNED_BUDGET.replica,
        "what one more business-api replica adds"
    );
    assert_eq!(
        budget.one_per_mode, PINNED_BUDGET.one_per_mode,
        "one container per mode, every pool full"
    );
    let extra_replicas = (DEFAULT_SERVER_USABLE - budget.one_per_mode) / budget.replica;
    assert_eq!(
        extra_replicas,
        0,
        "a default server (max_connections 100) carries the stack ONCE with every pool full; a second business-api replica needs \
         max_connections of at least {} or a lower DB_POOL_MAX_SIZE (it was one extra replica before the agent pool and the processes' \
         pools were counted)",
        budget.one_per_mode + budget.replica + 3
    );
}

fn percentile_ms(sorted: &[Duration], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let at = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[at.min(sorted.len() - 1)].as_secs_f64() * 1000.0
}

/// The audit class carries the cluster audit READ as well as the write (`PgAuditLog::page`): does a crowd of slow pages (the count of a
/// cluster's rows and a deep OFFSET over a big table) delay or starve the audit WRITES? `QAB_ROWS` rows are seeded for the cluster.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "lab: needs VEZHA_TEST_DATABASE_URL (disposable Postgres); prints QAB-READS lines"]
async fn qab_slow_audit_reads_beside_the_audit_writes() {
    let w = world().await;
    let rows = env_number("QAB_ROWS", 200_000);
    let readers = env_number("QAB_READERS", 8) as usize;
    let writers = env_number("QAB_WRITERS", 4) as usize;
    let think = env_number("QAB_THINK_MS", 10);
    let seconds = env_number("QAB_SECONDS", 3);
    let page_no = env_number("QAB_PAGE", 0) as i64;
    w.probe
        .batch_execute(&format!(
            "INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, metadata, ip, created_at) \
             SELECT gen_random_uuid(), '{c}', 'User', '{a}', 'ServiceRestart', 'Server', '{{}}'::jsonb, NULL, \
                    now() - make_interval(secs => g * 20) FROM generate_series(1, {rows}) g; ANALYZE audit_log",
            c = w.cluster,
            a = w.actor
        ))
        .await
        .expect("seed");
    let config = crate::bootstrap::config::audit_pool_config(w.db.url(), 10).expect("class");
    let size = config.max_size;
    let pool = vezha_adapter_postgres::PgPool::build(&config).expect("pool");
    let port: Arc<dyn AuditLog> = Arc::new(vezha_adapter_postgres::PgAuditLog::new(pool));
    let limit = 50i64;
    let offset = (page_no.max(0) * limit).min(rows as i64);
    for phase in ["writes only", "writes beside readers"] {
        let stop = Arc::new(AtomicBool::new(false));
        let reads = Arc::new(AtomicU64::new(0));
        let read_fail = Arc::new(AtomicU64::new(0));
        let mut readers_tasks = Vec::new();
        if phase != "writes only" {
            for _ in 0..readers {
                let (port, stop, reads, read_fail) =
                    (port.clone(), stop.clone(), reads.clone(), read_fail.clone());
                let cluster = w.cluster;
                readers_tasks.push(tokio::spawn(async move {
                    while !stop.load(Ordering::SeqCst) {
                        let window = vezha_application::audit_log::AuditWindow {
                            from: None,
                            to: None,
                        };
                        match port.page(cluster, &window, limit, offset).await {
                            Ok(_) => reads.fetch_add(1, Ordering::SeqCst),
                            Err(_) => read_fail.fetch_add(1, Ordering::SeqCst),
                        };
                    }
                }));
            }
        }
        let mut writer_tasks = Vec::new();
        for t in 0..writers {
            let (port, stop) = (port.clone(), stop.clone());
            let e0 = entry(&w, "x");
            writer_tasks.push(tokio::spawn(async move {
                let mut taken = Vec::new();
                let mut failed = 0u64;
                let mut i = 0u64;
                while !stop.load(Ordering::SeqCst) {
                    let mut e = e0.clone();
                    e.metadata_json = Some(format!(r#"{{"seq":"reads-{t}-{i}"}}"#));
                    let at = Instant::now();
                    if port.append(&e).await.is_err() {
                        failed += 1;
                    }
                    taken.push(at.elapsed());
                    i += 1;
                    tokio::time::sleep(Duration::from_millis(think)).await;
                }
                (taken, failed)
            }));
        }
        tokio::time::sleep(Duration::from_secs(seconds)).await;
        stop.store(true, Ordering::SeqCst);
        let mut taken = Vec::new();
        let mut failed = 0;
        for t in writer_tasks {
            let (v, f) = t.await.expect("writer");
            taken.extend(v);
            failed += f;
        }
        for t in readers_tasks {
            t.await.ok();
        }
        taken.sort();
        eprintln!(
            "QAB-READS [{phase}] class of {size}: {rows} table rows, {writers} writers (think {think} ms) {} inserts, p50 {:.1} p95 {:.1} p99 {:.1} max {:.1} ms, counted losses {failed}; {readers} readers of the page at offset {offset}: {} pages read, {} failed",
            taken.len(),
            percentile_ms(&taken, 0.5),
            percentile_ms(&taken, 0.95),
            percentile_ms(&taken, 0.99),
            percentile_ms(&taken, 1.0),
            reads.load(Ordering::SeqCst),
            read_fail.load(Ordering::SeqCst)
        );
    }
}

/// The connections of the composition root: none at all until a port is used (the pools are lazy), at most the class's size for a crowd
/// on the audit port. Counted on the server (`pg_stat_activity`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres); prints QAB-CONNS lines"]
async fn qab_connections_of_the_composition_root_at_start_and_under_a_crowd() {
    use crate::bootstrap::config::{AUDIT_POOL_MAX_SIZE, open_mcp_store, open_pg_adapters};
    let w = world().await;
    async fn count(w: &World) -> i64 {
        w.probe
            .query_one(
                "SELECT count(*)::BIGINT FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid()",
                &[],
            )
            .await
            .map(|r| r.get::<_, i64>(0))
            .unwrap()
    }
    let before = count(&w).await;
    let ports = open_pg_adapters(w.db.url(), 10).expect("the adapters");
    let after_open = count(&w).await;
    let store = open_mcp_store(w.db.url(), 10).expect("the mcp store (the ingress mode's)");
    let after_store = count(&w).await;
    drop(store);
    let peak = Arc::new(std::sync::atomic::AtomicI64::new(0));
    let at_peak = Arc::new(std::sync::Mutex::new(String::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let sampler = {
        let (stop, peak) = (stop.clone(), peak.clone());
        let probe = connect_postgres(w.db.url(), "qab-sampler")
            .await
            .expect("sampler");
        let at_peak = at_peak.clone();
        tokio::spawn(async move {
            while !stop.load(Ordering::SeqCst) {
                let rows = probe
                    .query(
                        "SELECT left(query, 48), state, backend_type, count(*)::BIGINT FROM pg_stat_activity WHERE datname = current_database() \
                         AND application_name NOT IN ('qab-sampler', 'qab-probe') GROUP BY 1, 2, 3 ORDER BY 1, 2, 3",
                        &[],
                    )
                    .await
                    .unwrap_or_default();
                // the sessions of the audit pool: the ones whose last statement is the audit insert (the probe, the sampler and the
                // harness's own session are in the table too and are not the pool's)
                let n: i64 = rows
                    .iter()
                    .filter(|r| {
                        r.get::<_, Option<String>>(0)
                            .unwrap_or_default()
                            .starts_with("INSERT INTO \"audit_log\"")
                    })
                    .map(|r| r.get::<_, i64>(3))
                    .sum();
                if n > peak.fetch_max(n, Ordering::SeqCst) {
                    *at_peak.lock().unwrap() = rows
                        .iter()
                        .map(|r| {
                            format!(
                                "{}/{}/{}={}",
                                r.get::<_, String>(0),
                                r.get::<_, Option<String>>(1).unwrap_or_default(),
                                r.get::<_, String>(2),
                                r.get::<_, i64>(3)
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
    };
    w.probe
        .batch_execute("CREATE FUNCTION qab_slow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0.3); RETURN NEW; END $$; CREATE TRIGGER qab_slow BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION qab_slow()")
        .await
        .expect("slow trigger");
    let mut jobs = Vec::new();
    for n in 0..64 {
        let audit = ports.audit_log.clone();
        let e = entry(&w, &format!("crowd-{n}"));
        jobs.push(tokio::spawn(async move { audit.append(&e).await }));
    }
    let mut failed = 0;
    for j in jobs {
        if j.await.expect("job").is_err() {
            failed += 1;
        }
    }
    stop.store(true, Ordering::SeqCst);
    sampler.await.ok();
    let at_rest = count(&w).await;
    eprintln!(
        "QAB-CONNS sessions before any pool {before}; after open_pg_adapters (business API: directory 6, account 2, favourites 2, notification 2, audit {AUDIT_POOL_MAX_SIZE}, retention 0 until a run) {after_open}; after open_mcp_store (ingress mode) {after_store}; peak under a crowd of 64 slow audit inserts {} (the audit class's cap is {AUDIT_POOL_MAX_SIZE}); at rest after the crowd {at_rest}; failed {failed}; at the peak: {}",
        peak.load(Ordering::SeqCst),
        at_peak.lock().unwrap()
    );
    assert_eq!(after_open, before, "the adapters' pools are lazy");
    assert!(
        peak.load(Ordering::SeqCst) <= AUDIT_POOL_MAX_SIZE as i64,
        "a crowd on the audit port opens at most the class's size"
    );
}
