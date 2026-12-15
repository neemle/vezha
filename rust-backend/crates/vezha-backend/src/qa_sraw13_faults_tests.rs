//! VEZHA-29 S-RAW-13 QA: fault injection on the audit INSERT, the SAME file on the tree before the move and on the tree after it (the
//! only lines that differ are the SHIM `build_writer`). Database tier (`#[ignore]`d); asserts about LOSS and DUPLICATION only, never about time.
//!
//! Every call writes one row with a unique `seq` in its metadata, so each call is classified EXACTLY as one of
//!   * `Ok/present`   the call said Ok and the row is stored            (the healthy case)
//!   * `Err/absent`   the call said Err and no row is stored            (a counted failure: fail-open policy)
//!   * `Err/present`  the call said Err and the row IS stored           (the answer was lost after the commit; a retry would duplicate)
//!   * `Ok/absent`    the call said Ok and NO row is stored             (a SILENT LOSS: the one thing that must never happen)
//!   * `cancelled`    the future was dropped: the row is present or absent, never twice
//!
//! A TCP proxy (in this process) sits between the writers and Postgres and cuts the connection at an exact BYTE of the exchange:
//! mode 1 cuts both directions after `at` bytes of CLIENT->SERVER traffic (the server may hold a half message), mode 2 lets the server
//! receive everything and cuts the SERVER->CLIENT direction after `at` bytes (the statement ran, the answer is truncated).

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use crate::connect_postgres;
use crate::pg_test_harness::TestDb;

type Out = Result<(), String>;
type Writer =
    Arc<dyn Fn(Uuid, Uuid, String) -> Pin<Box<dyn Future<Output = Out> + Send>> + Send + Sync>;

// SHIM: the ONLY lines of this file that differ between the trees.
// AFTER: the audit port over an adapter pool built as the favourites pool is built.
async fn build_writer(
    url: &str,
    size: usize,
    acquire: Duration,
    backoff: Duration,
) -> (Writer, String) {
    // VEZHA-29 S-RAW-13b QA: by DEFAULT the pool is built by the class the composition root builds for the audit log
    // (`audit_pool_config_with`: `force_custom_plan`, the 1 s verify window, `min(size, 8)` connections); `QA13_CLASS=plain` is the
    // S-RAW-13 QA's shim (a bare `PgConfig`: the 5 s default window, no plan mode); `QA13_VERIFY_MS=<ms>` sets the class's window;
    // `QA13_RETRY=1` wraps the call in a retry-once (the alternative the S-RAW-13b QA attacks: a retry after an ambiguous failure).
    let plain = std::env::var("QA13_CLASS").as_deref() == Ok("plain");
    let mut config = if plain {
        vezha_adapter_postgres::PgConfig::new(url, size)
            .expect("a usable connection string")
            .with_socket_guard(vezha_adapter_postgres::SocketGuard::production())
            .with_statement_timeout(crate::bootstrap::config::REPOSITORY_STATEMENT_TIMEOUT)
    } else {
        crate::bootstrap::config::audit_pool_config_with(
            url,
            size,
            crate::bootstrap::config::REPOSITORY_STATEMENT_TIMEOUT,
        )
        .expect("a usable connection string")
    };
    if let Some(ms) = std::env::var("QA13_VERIFY_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    {
        config.verify_idle_after = Duration::from_millis(ms);
    }
    let retry = std::env::var("QA13_RETRY").as_deref() == Ok("1");
    // bound-alone: the acquire bound is only LOWERED here (at most the default 5 s, the connect bound stays 10 s)
    config.acquire_timeout = acquire;
    config.reconnect_backoff = backoff;
    let pool = vezha_adapter_postgres::PgPool::build(&config).expect("the pool");
    let port: Arc<dyn vezha_application::AuditLog> =
        Arc::new(vezha_adapter_postgres::PgAuditLog::new(pool));
    let writer: Writer = Arc::new(move |cluster, actor, seq| {
        let port = port.clone();
        Box::pin(async move {
            let entry = vezha_application::audit_log::AuditEntry {
                cluster_id: cluster,
                actor_id: actor,
                action: "QaSraw13".to_string(),
                resource_type: "Server".to_string(),
                resource_id: Some(actor),
                metadata_json: Some(format!(r#"{{"seq":"{seq}"}}"#)),
                ip: Some("203.0.113.7".to_string()),
            };
            let first = port.append(&entry).await.map_err(|e| e.to_string());
            if retry && first.is_err() {
                return port.append(&entry).await.map_err(|e| e.to_string());
            }
            first
        })
    });
    (
        writer,
        format!(
            "audit port, adapter pool of {size} ({}, window {:?}{})",
            if plain { "plain config" } else { "audit class" },
            config.verify_idle_after,
            if retry { ", RETRY ONCE" } else { "" }
        ),
    )
}

fn env_number(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

// ---------------------------------------------------------------------------------------------------------------- the proxy

#[derive(Default)]
struct Rule {
    armed: AtomicBool,
    mode: AtomicU8,
    at: AtomicI64,
    c2s: AtomicI64,
    s2c: AtomicI64,
    fired: AtomicU64,
    /// chaos: every NEW connection is cut after a pseudo-random number of client bytes in [chaos_min, chaos_max]; 0 = off
    chaos_max: AtomicI64,
    chaos_min: AtomicI64,
}

impl Rule {
    fn arm(&self, mode: u8, at: i64) {
        self.c2s.store(0, Ordering::SeqCst);
        self.s2c.store(0, Ordering::SeqCst);
        self.fired.store(0, Ordering::SeqCst);
        self.mode.store(mode, Ordering::SeqCst);
        self.at.store(at, Ordering::SeqCst);
        self.armed.store(true, Ordering::SeqCst);
    }
    fn disarm(&self) {
        self.armed.store(false, Ordering::SeqCst);
    }
}

async fn serve(rule: Arc<Rule>, client: TcpStream, upstream: String) {
    let Ok(up) = TcpStream::connect(&upstream).await else {
        return;
    };
    let _ = client.set_nodelay(true);
    let _ = up.set_nodelay(true);
    let (mut cr, mut cw) = client.into_split();
    let (mut ur, mut uw) = up.into_split();
    let chaos_max = rule.chaos_max.load(Ordering::SeqCst);
    let chaos_min = rule.chaos_min.load(Ordering::SeqCst);
    let chaos_limit = if chaos_max > 0 {
        let span = (chaos_max - chaos_min).max(1) as u128;
        chaos_min + (Uuid::new_v4().as_u128() % span) as i64
    } else {
        i64::MAX
    };
    let r1 = rule.clone();
    let c2s = tokio::spawn(async move {
        let mut buf = vec![0u8; 16384];
        let mut local = 0i64;
        let mut cut = false;
        loop {
            let n = match cr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let mut allow = n;
            // (S-RAW-13b QA: the rule is ONE-SHOT, `fired == 0`: it cuts the exchange it was armed for and no later connection. Until then every
            // connection opened after the cut was cut at once, which made a retry on a new connection impossible to observe)
            if r1.armed.load(Ordering::SeqCst)
                && r1.mode.load(Ordering::SeqCst) == 1
                && r1.fired.load(Ordering::SeqCst) == 0
            {
                let seen = r1.c2s.fetch_add(n as i64, Ordering::SeqCst);
                let at = r1.at.load(Ordering::SeqCst);
                if seen + n as i64 > at {
                    allow = (at - seen).max(0) as usize;
                    cut = true;
                    r1.fired.fetch_add(1, Ordering::SeqCst);
                }
            }
            local += n as i64;
            if local > chaos_limit && !cut {
                allow = n - (local - chaos_limit).min(n as i64) as usize;
                cut = true;
                r1.fired.fetch_add(1, Ordering::SeqCst);
            }
            if allow > 0 && uw.write_all(&buf[..allow]).await.is_err() {
                break;
            }
            if cut {
                break;
            }
        }
        let _ = uw.shutdown().await;
        cut
    });
    let r2 = rule.clone();
    let s2c = tokio::spawn(async move {
        let mut buf = vec![0u8; 16384];
        loop {
            let n = match ur.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let mut allow = n;
            let mut cut = false;
            if r2.armed.load(Ordering::SeqCst)
                && r2.mode.load(Ordering::SeqCst) == 2
                && r2.fired.load(Ordering::SeqCst) == 0
            {
                let seen = r2.s2c.fetch_add(n as i64, Ordering::SeqCst);
                let at = r2.at.load(Ordering::SeqCst);
                if seen + n as i64 > at {
                    allow = (at - seen).max(0) as usize;
                    cut = true;
                    r2.fired.fetch_add(1, Ordering::SeqCst);
                }
            }
            if allow > 0 && cw.write_all(&buf[..allow]).await.is_err() {
                break;
            }
            if cut {
                // the client sees a truncated answer and a closed socket; the server is let to finish what it received
                let _ = cw.shutdown().await;
                let _ = tokio::time::timeout(Duration::from_millis(400), async {
                    loop {
                        match ur.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                })
                .await;
                return;
            }
        }
        let _ = cw.shutdown().await;
    });
    // mode 1 / chaos: when the client side ends because of a cut, kill the other direction at once
    let cut = c2s.await.unwrap_or(false);
    if cut {
        s2c.abort();
    } else {
        let _ = s2c.await;
    }
}

async fn start_proxy(real_url: &str) -> (String, Arc<Rule>) {
    let (authority, rest) = split_authority(real_url);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    let rule = Arc::new(Rule::default());
    let r = rule.clone();
    let upstream = authority.clone();
    tokio::spawn(async move {
        loop {
            let Ok((client, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(serve(r.clone(), client, upstream.clone()));
        }
    });
    (rest.replace("@AUTH@", &format!("@127.0.0.1:{port}")), rule)
}

/// `postgres://user@host:port/db?..` -> (`host:port`, the same string with `@AUTH@` for the authority)
fn split_authority(url: &str) -> (String, String) {
    let at = url.find('@').expect("a user in the url") + 1;
    let slash = at + url[at..].find('/').expect("a database in the url");
    let authority = url[at..slash].to_string();
    let authority = if authority.contains(':') {
        authority
    } else {
        format!("{authority}:5432")
    };
    (
        authority,
        format!("{}@AUTH@{}", &url[..at - 1], &url[slash..]),
    )
}

// ---------------------------------------------------------------------------------------------------------------- the world

struct World {
    db: TestDb,
    probe: tokio_postgres::Client,
    cluster: Uuid,
    actor: Uuid,
}

async fn world() -> World {
    let db = TestDb::create().await.expect("a test database");
    let probe = connect_postgres(db.url(), "qasraw13-probe")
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
        let rows = self
            .probe
            .query(
                "SELECT metadata->>'seq', count(*)::BIGINT FROM audit_log WHERE action = 'QaSraw13' AND metadata->>'seq' LIKE $1 GROUP BY 1",
                &[&format!("{prefix}%")],
            )
            .await
            .expect("rows");
        rows.iter()
            .map(|r| (r.get::<_, String>(0), r.get::<_, i64>(1)))
            .collect()
    }
    async fn count_of(&self, seq: &str) -> i64 {
        self.probe
            .query_one(
                "SELECT count(*)::BIGINT FROM audit_log WHERE action = 'QaSraw13' AND metadata->>'seq' = $1",
                &[&seq],
            )
            .await
            .expect("count")
            .get(0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
enum Class {
    OkPresent,
    ErrAbsent,
    ErrPresent,
    OkAbsent,
    Duplicate,
    CancelledPresent,
    CancelledAbsent,
}

fn classify(result: &Out, count: i64) -> Class {
    match (result.is_ok(), count) {
        (_, c) if c > 1 => Class::Duplicate,
        (true, 1) => Class::OkPresent,
        (false, 0) => Class::ErrAbsent,
        (false, 1) => Class::ErrPresent,
        (true, 0) => Class::OkAbsent,
        _ => unreachable!(),
    }
}

/// run-length text of a sweep: `0-40 Err/absent, 41-60 Err/present ...`
fn runs(points: &[(i64, Class, bool)]) -> String {
    let mut out = Vec::new();
    let mut i = 0;
    while i < points.len() {
        let (start, class, fired) = points[i];
        let mut j = i;
        while j + 1 < points.len() && points[j + 1].1 == class && points[j + 1].2 == fired {
            j += 1;
        }
        out.push(format!(
            "{}-{} {:?}{}",
            start,
            points[j].0,
            class,
            if fired { "" } else { " (no cut)" }
        ));
        i = j + 1;
    }
    out.join("; ")
}

async fn warm(writer: &Writer, w: &World, tag: &str) {
    for attempt in 0..6 {
        if writer(w.cluster, w.actor, format!("warm-{tag}-{attempt}"))
            .await
            .is_ok()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the pool did not recover after a fault ({tag})");
}

// ---------------------------------------------------------------------------------------------------------------- the sweeps

async fn byte_sweep(mode: u8, label: &str) {
    let w = world().await;
    let (via, rule) = start_proxy(w.db.url()).await;
    let (writer, what) = build_writer(&via, 2, Duration::from_secs(5), Duration::ZERO).await;
    warm(&writer, &w, "init").await;
    let mut points: Vec<(i64, Class, bool)> = Vec::new();
    let mut quiet = 0;
    let mut at = 0i64;
    while quiet < 3 && at < 4000 {
        warm(&writer, &w, &format!("{mode}-{at}")).await;
        rule.arm(mode, at);
        let seq = format!("sweep{mode}-{at}");
        let res = tokio::time::timeout(
            Duration::from_secs(30),
            writer(w.cluster, w.actor, seq.clone()),
        )
        .await
        .expect("a call must end");
        let fired = rule.fired.load(Ordering::SeqCst) > 0;
        rule.disarm();
        // the server may still be finishing what it received: give it a moment
        tokio::time::sleep(Duration::from_millis(15)).await;
        let class = classify(&res, w.count_of(&seq).await);
        points.push((at, class, fired));
        quiet = if fired { 0 } else { quiet + 1 };
        at += 1;
    }
    let mut totals: HashMap<(Class, bool), usize> = HashMap::new();
    for (_, c, f) in &points {
        *totals.entry((*c, *f)).or_default() += 1;
    }
    let mut totals: Vec<_> = totals.into_iter().collect();
    totals.sort();
    eprintln!(
        "QA13-SWEEP {label} mode={mode} [{what}] cut offsets 0..{} :: totals {totals:?}",
        at - 1
    );
    eprintln!("QA13-SWEEP {label} mode={mode} runs: {}", runs(&points));
    assert!(
        !points
            .iter()
            .any(|(_, c, _)| matches!(c, Class::OkAbsent | Class::Duplicate)),
        "{label} mode {mode}: a silent loss or a duplicate"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres)"]
async fn qa_sraw13_cut_client_to_server() {
    byte_sweep(1, "c2s").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres)"]
async fn qa_sraw13_cut_server_to_client() {
    byte_sweep(2, "s2c").await;
}

/// Drops the future after its `n`-th poll (an await point reached): the request that went away at that exact point.
async fn cancelled_after<F: Future>(fut: F, n: usize) -> Option<F::Output> {
    let mut fut = Box::pin(fut);
    let mut polls = 0usize;
    std::future::poll_fn(move |cx| {
        polls += 1;
        match fut.as_mut().poll(cx) {
            std::task::Poll::Ready(v) => std::task::Poll::Ready(Some(v)),
            std::task::Poll::Pending if polls >= n => std::task::Poll::Ready(None),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres)"]
async fn qa_sraw13_cancel_sweep() {
    let w = world().await;
    let (writer, what) = build_writer(w.db.url(), 2, Duration::from_secs(5), Duration::ZERO).await;
    warm(&writer, &w, "init").await;
    let mut points: Vec<(i64, Class, bool)> = Vec::new();
    let mut completed_at = None;
    for n in 1..400usize {
        warm(&writer, &w, &format!("c{n}")).await;
        let seq = format!("cancel-{n}");
        let out = cancelled_after(writer(w.cluster, w.actor, seq.clone()), n).await;
        tokio::time::sleep(Duration::from_millis(25)).await;
        let count = w.count_of(&seq).await;
        let class = match &out {
            None if count == 0 => Class::CancelledAbsent,
            None if count == 1 => Class::CancelledPresent,
            None => Class::Duplicate,
            Some(res) => classify(res, count),
        };
        points.push((n as i64, class, false));
        if out.is_some() {
            completed_at = Some(n);
            break;
        }
    }
    eprintln!("QA13-CANCEL [{what}] polls to completion: {completed_at:?}");
    eprintln!("QA13-CANCEL runs: {}", runs(&points));
    assert!(completed_at.is_some(), "the call never completed");
    assert!(
        !points
            .iter()
            .any(|(_, c, _)| matches!(c, Class::OkAbsent | Class::Duplicate)),
        "cancelled: a duplicate or a silent loss"
    );
    // the pool is alive after all the cancellations
    warm(&writer, &w, "end").await;
}

// ---------------------------------------------------------------------------------------------------------------- chaos and load

async fn run_writers(
    w: &Arc<World>,
    writer: &Writer,
    writers: usize,
    per_writer: usize,
    tag: &str,
) -> (HashMap<Class, usize>, Vec<(String, String)>) {
    let mut tasks = Vec::new();
    for t in 0..writers {
        let (writer, w, tag) = (writer.clone(), w.clone(), tag.to_string());
        tasks.push(tokio::spawn(async move {
            let mut out = Vec::new();
            for i in 0..per_writer {
                let seq = format!("{tag}-{t}-{i}");
                let res = writer(w.cluster, w.actor, seq.clone()).await;
                out.push((seq, res));
            }
            out
        }));
    }
    let mut results: Vec<(String, Out)> = Vec::new();
    for t in tasks {
        results.extend(t.await.expect("a writer"));
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let rows = w.rows_of(&format!("{tag}-")).await;
    let mut totals: HashMap<Class, usize> = HashMap::new();
    let mut samples = Vec::new();
    let mut causes: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (seq, res) in &results {
        let class = classify(res, rows.get(seq).copied().unwrap_or(0));
        *totals.entry(class).or_default() += 1;
        if matches!(
            class,
            Class::OkAbsent | Class::ErrPresent | Class::Duplicate
        ) && samples.len() < 5
        {
            samples.push((seq.clone(), format!("{class:?} {res:?}")));
        }
        // the causes of the counted failures, one sample per distinct text
        if class == Class::ErrAbsent {
            let cause: String = res
                .clone()
                .err()
                .unwrap_or_default()
                .chars()
                .take(110)
                .collect();
            if causes.insert(cause.clone()) && samples.len() < 12 {
                samples.push((seq.clone(), format!("ErrAbsent cause: {cause}")));
            }
        }
    }
    (totals, samples)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres)"]
async fn qa_sraw13_chaos_cuts_under_concurrency() {
    let w = Arc::new(world().await);
    let (via, rule) = start_proxy(w.db.url()).await;
    let writers = env_number("QA13_WRITERS", 16);
    let per = env_number("QA13_PER", 150);
    let size = env_number("QA13_POOL", 4);
    // the production hold-off of both pools is 3 s (a test process has none unless it asks: `QA13_BACKOFF_MS`)
    let backoff = Duration::from_millis(env_number("QA13_BACKOFF_MS", 0) as u64);
    let (writer, what) = build_writer(&via, size, Duration::from_secs(3), backoff).await;
    warm(&writer, &w, "init").await;
    // a connection is cut after QA13_CHAOS_MIN .. QA13_CHAOS_MAX bytes of client traffic: below the size of the connect handshake of a pool
    // the cut fails the CONNECT (and the hold-off of the pool then refuses every caller), above it only a statement
    rule.chaos_min
        .store(env_number("QA13_CHAOS_MIN", 300) as i64, Ordering::SeqCst);
    rule.chaos_max
        .store(env_number("QA13_CHAOS_MAX", 6000) as i64, Ordering::SeqCst);
    let (totals, samples) = run_writers(&w, &writer, writers, per, "chaos").await;
    rule.chaos_max.store(0, Ordering::SeqCst);
    let mut t: Vec<_> = totals.iter().map(|(c, n)| (format!("{c:?}"), *n)).collect();
    t.sort();
    eprintln!("QA13-CHAOS [{what}] writers={writers} x {per} :: {t:?} samples={samples:?}");
    assert_eq!(
        totals.get(&Class::OkAbsent).copied().unwrap_or(0),
        0,
        "a SILENT LOSS"
    );
    assert_eq!(
        totals.get(&Class::Duplicate).copied().unwrap_or(0),
        0,
        "a duplicate"
    );
    warm(&writer, &w, "end").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres)"]
async fn qa_sraw13_load_classified() {
    let w = Arc::new(world().await);
    let writers = env_number("QA13_WRITERS", 32);
    let per = env_number("QA13_PER", 300);
    let size = env_number("QA13_POOL", 2);
    let acquire = Duration::from_millis(env_number("QA13_ACQUIRE_MS", 5000) as u64);
    let backoff = Duration::from_millis(env_number("QA13_BACKOFF_MS", 0) as u64);
    let (writer, what) = build_writer(w.db.url(), size, acquire, backoff).await;
    warm(&writer, &w, "init").await;
    let started = std::time::Instant::now();
    let (totals, samples) = run_writers(&w, &writer, writers, per, "load").await;
    let mut t: Vec<_> = totals.iter().map(|(c, n)| (format!("{c:?}"), *n)).collect();
    t.sort();
    eprintln!(
        "QA13-LOAD [{what}] acquire={acquire:?} writers={writers} x {per} in {:.1}s :: {t:?} samples={samples:?}",
        started.elapsed().as_secs_f64()
    );
    assert_eq!(
        totals.get(&Class::OkAbsent).copied().unwrap_or(0),
        0,
        "a SILENT LOSS"
    );
    assert_eq!(
        totals.get(&Class::Duplicate).copied().unwrap_or(0),
        0,
        "a duplicate"
    );
}
