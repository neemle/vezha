//! VEZHA-29 S-RAW-13c (QF-5 of the S-RAW-13b QA): WHERE do the pages of the cluster audit read run? A lab, not a gate: it prints
//! (`SRAW13C-LAB ...` lines) and asserts nothing about a clock. Database tier (`#[ignore]`d).
//!
//! The question: eight slow pages (the count of a cluster's rows and a deep `OFFSET` over a table that grows) shared the audit class's eight
//! connections with the audit WRITES, and took the write p95 of a 1.2 million row cluster from 8.7 ms to 1,824 ms. The arms, each built as
//! the composition root builds its pools (`audit_pool_config`, `repository_pool_config`), alternating inside ONE process:
//!
//! * `shared-8`: the pages on the audit pool, no gate (`with_page_concurrency(64)`): the S-RAW-13b layout, the finding;
//! * `gate-N`: the pages on the audit pool behind a gate of N places (`gate-1` is what S-RAW-13c ships);
//! * `directory-6`: the pages on the DIRECTORY pool of 6 (`with_read_pool`), no gate: the QA's first suggestion;
//! * `directory-gate-N`: the pages on the directory pool behind a gate of N places.
//!
//! In every arm the directory pool also carries its ordinary users, the access reads of every cluster route (owner, member row, grant:
//! `SRAW13C_GATE_READERS` readers, default 16, a 5 ms pause between requests), and 4 audit writers insert a row every 10 ms. Per arm: the
//! p50 / p95 / max of an audit write and the inserts, the p50 / p95 of an access read and the reads a second, the pages read and refused.
//! `SRAW13C_ROWS` rows are seeded for the cluster (default 200,000; the QA's big cell is 1,200,000 with `SRAW13C_PAGE=20000`),
//! `SRAW13C_READERS` pages are asked back to back (default 8), `SRAW13C_SECONDS` seconds a round (default 4), `SRAW13C_ROUNDS` rounds
//! (default 3), `SRAW13C_ARMS` picks arms.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use uuid::Uuid;
use vezha_application::ClusterAccess;
use vezha_application::audit_log::{AuditEntry, AuditLog, AuditWindow};

use crate::connect_postgres;
use crate::pg_test_harness::TestDb;

fn env_number(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn percentile(sorted: &[Duration], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let at = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[at.min(sorted.len() - 1)].as_secs_f64() * 1000.0
}

fn median(mut v: Vec<f64>) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}

/// What one round of one arm measured.
struct RoundResult {
    writes: Vec<Duration>,
    write_failed: u64,
    reads: Vec<Duration>,
    read_failed: u64,
    elapsed: f64,
    pages: u64,
    refused: u64,
}

#[derive(Default)]
struct ArmRow {
    write_p50: Vec<f64>,
    write_p95: Vec<f64>,
    write_max: Vec<f64>,
    inserts: Vec<f64>,
    write_failed: u64,
    read_p50: Vec<f64>,
    read_p95: Vec<f64>,
    reads_per_s: Vec<f64>,
    read_failed: u64,
    pages_read: Vec<f64>,
    pages_refused: u64,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "lab: needs VEZHA_TEST_DATABASE_URL (disposable Postgres); prints SRAW13C-LAB lines, asserts no clock"]
async fn sraw13c_lab_the_audit_pages_by_pool_and_gate() {
    let rows = env_number("SRAW13C_ROWS", 200_000);
    let readers = env_number("SRAW13C_READERS", 8) as usize;
    // the directory pool's ordinary users (16 by default; 0 leaves the server to the writes and the pages: the QA's own shape)
    let gate_readers = env_number("SRAW13C_GATE_READERS", 16) as usize;
    let writers = env_number("SRAW13C_WRITERS", 4) as usize;
    let think = Duration::from_millis(env_number("SRAW13C_THINK_MS", 10));
    let seconds = env_number("SRAW13C_SECONDS", 4);
    let rounds = env_number("SRAW13C_ROUNDS", 3) as usize;
    let page_no = env_number("SRAW13C_PAGE", 0) as i64;
    let arms_wanted = std::env::var("SRAW13C_ARMS")
        .unwrap_or_else(|_| "shared-8,gate-2,directory-6,directory-gate-2".to_string());

    let db = TestDb::create().await.expect("a test database");
    let probe = connect_postgres(db.url(), "sraw13c-lab-probe")
        .await
        .expect("probe");
    let (owner, cluster) = (Uuid::new_v4(), Uuid::new_v4());
    probe
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name, is_admin) VALUES ('{owner}', '{owner}@m.test', 'x', 'u', false); \
             INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{owner}', 'c', 300); \
             INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, metadata, ip, created_at) \
             SELECT gen_random_uuid(), '{cluster}', 'User', '{owner}', 'ServiceRestart', 'Server', '{{}}'::jsonb, NULL, \
                    now() - make_interval(secs => g * 20) FROM generate_series(1, {rows}) g; ANALYZE audit_log"
        ))
        .await
        .expect("seed");

    let directory = vezha_adapter_postgres::PgPool::build(
        &crate::bootstrap::config::repository_pool_config(db.url(), 10).expect("directory"),
    )
    .expect("directory pool");
    let access = Arc::new(vezha_adapter_postgres::PgClusterAccess::new(
        directory.clone(),
    ));
    let audit_pool = || {
        vezha_adapter_postgres::PgPool::build(
            &crate::bootstrap::config::audit_pool_config(db.url(), 10).expect("audit"),
        )
        .expect("audit pool")
    };
    let make = |name: &str| -> Arc<dyn AuditLog> {
        let base = vezha_adapter_postgres::PgAuditLog::new(audit_pool());
        // `gate-N`: the pages on the audit pool behind N places; `directory-gate-N`: on the directory pool behind N places
        let places = |prefix: &str| {
            name.strip_prefix(prefix)
                .and_then(|n| n.parse::<usize>().ok())
        };
        Arc::new(match name {
            "shared-8" => base.with_page_concurrency(64),
            "directory-6" => base
                .with_read_pool(directory.clone())
                .with_page_concurrency(64),
            _ if places("gate-").is_some() => {
                base.with_page_concurrency(places("gate-").unwrap_or(2))
            }
            _ if places("directory-gate-").is_some() => base
                .with_read_pool(directory.clone())
                .with_page_concurrency(places("directory-gate-").unwrap_or(2)),
            other => panic!("unknown arm {other}"),
        })
    };
    let arms: Vec<String> = arms_wanted
        .split(',')
        .map(|s| s.trim().to_string())
        .collect();
    let ports: Vec<Arc<dyn AuditLog>> = arms.iter().map(|a| make(a)).collect();
    // `None` = no pages at all (the writes' and the readers' own baseline)
    let mut baseline = ArmRow::default();
    let mut table: Vec<ArmRow> = arms.iter().map(|_| ArmRow::default()).collect();

    let limit = 50i64;
    let offset = (page_no.max(0) * limit).min(rows as i64);
    let entry0 = AuditEntry {
        cluster_id: cluster,
        actor_id: owner,
        action: "Sraw13cLab".to_string(),
        resource_type: "Server".to_string(),
        resource_id: None,
        metadata_json: None,
        ip: None,
    };

    // one round of one arm (`None`: no pages)
    let round = |port: Arc<dyn AuditLog>, with_pages: bool| {
        let (access, entry0) = (access.clone(), entry0.clone());
        async move {
            let stop = Arc::new(AtomicBool::new(false));
            let pages_read = Arc::new(AtomicU64::new(0));
            let pages_refused = Arc::new(AtomicU64::new(0));
            let mut tasks = Vec::new();
            if with_pages {
                for _ in 0..readers {
                    let (port, stop, ok, refused) = (
                        port.clone(),
                        stop.clone(),
                        pages_read.clone(),
                        pages_refused.clone(),
                    );
                    tasks.push(tokio::spawn(async move {
                        while !stop.load(Ordering::Relaxed) {
                            match port
                                .page(
                                    cluster,
                                    &AuditWindow {
                                        from: None,
                                        to: None,
                                    },
                                    limit,
                                    offset,
                                )
                                .await
                            {
                                Ok(_) => ok.fetch_add(1, Ordering::Relaxed),
                                Err(_) => refused.fetch_add(1, Ordering::Relaxed),
                            };
                        }
                    }));
                }
            }
            // the directory pool's ordinary users
            let reads_task = tokio::spawn({
                let (access, stop) = (access.clone(), stop.clone());
                async move {
                    let mut tasks = Vec::new();
                    for _ in 0..gate_readers {
                        let (access, stop) = (access.clone(), stop.clone());
                        tasks.push(tokio::spawn(async move {
                            let mut taken = Vec::new();
                            let mut failed = 0u64;
                            while !stop.load(Ordering::Relaxed) {
                                for step in 0..3 {
                                    let at = Instant::now();
                                    let ok = match step {
                                        0 => access.owner(cluster).await.is_ok(),
                                        1 => access.member_role(cluster, owner).await.is_ok(),
                                        _ => access.holds_grant(cluster, owner).await.is_ok(),
                                    };
                                    if !ok {
                                        failed += 1;
                                    }
                                    taken.push(at.elapsed());
                                }
                                tokio::time::sleep(Duration::from_millis(5)).await;
                            }
                            (taken, failed)
                        }));
                    }
                    let (mut all, mut failed) = (Vec::new(), 0u64);
                    for t in tasks {
                        let (v, f) = t.await.expect("reader");
                        all.extend(v);
                        failed += f;
                    }
                    (all, failed)
                }
            });
            // the audit writers
            let started = Instant::now();
            let mut writer_tasks = Vec::new();
            for t in 0..writers {
                let (port, stop, e0) = (port.clone(), stop.clone(), entry0.clone());
                writer_tasks.push(tokio::spawn(async move {
                    let mut taken = Vec::new();
                    let mut failed = 0u64;
                    let mut i = 0u64;
                    while !stop.load(Ordering::Relaxed) {
                        let mut e = e0.clone();
                        e.metadata_json = Some(format!(r#"{{"seq":"lab-{t}-{i}"}}"#));
                        let at = Instant::now();
                        if port.append(&e).await.is_err() {
                            failed += 1;
                        }
                        taken.push(at.elapsed());
                        i += 1;
                        tokio::time::sleep(think).await;
                    }
                    (taken, failed)
                }));
            }
            tokio::time::sleep(Duration::from_secs(seconds)).await;
            stop.store(true, Ordering::Relaxed);
            let elapsed = started.elapsed().as_secs_f64();
            let (mut writes, mut write_failed) = (Vec::new(), 0u64);
            for t in writer_tasks {
                let (v, f) = t.await.expect("writer");
                writes.extend(v);
                write_failed += f;
            }
            for t in tasks {
                t.await.ok();
            }
            let (mut reads, read_failed) = reads_task.await.expect("reads");
            writes.sort();
            reads.sort();
            RoundResult {
                writes,
                write_failed,
                reads,
                read_failed,
                elapsed,
                pages: pages_read.load(Ordering::Relaxed),
                refused: pages_refused.load(Ordering::Relaxed),
            }
        }
    };

    let add = |row: &mut ArmRow, result: RoundResult| {
        row.write_p50.push(percentile(&result.writes, 0.5));
        row.write_p95.push(percentile(&result.writes, 0.95));
        row.write_max.push(percentile(&result.writes, 1.0));
        row.inserts
            .push(result.writes.len() as f64 / result.elapsed);
        row.write_failed += result.write_failed;
        row.read_p50.push(percentile(&result.reads, 0.5));
        row.read_p95.push(percentile(&result.reads, 0.95));
        row.reads_per_s
            .push(result.reads.len() as f64 / result.elapsed);
        row.read_failed += result.read_failed;
        row.pages_read.push(result.pages as f64);
        row.pages_refused += result.refused;
    };

    // warm every pool once
    for port in &ports {
        let _ = round(port.clone(), false).await;
    }
    for r in 0..rounds {
        // the baseline: no pages (on the first arm's pools, which every arm shares in this phase)
        add(&mut baseline, round(ports[0].clone(), false).await);
        // (S-RAW-13c QA: the per-round figures, so that the interval and not only the median can be read)
        eprintln!(
            "SRAW13C-ROUND r={r} arm=no-pages write_p95 {:.2}",
            baseline.write_p95.last().copied().unwrap_or(0.0)
        );
        for k in 0..arms.len() {
            let at = (k + r) % arms.len();
            add(&mut table[at], round(ports[at].clone(), true).await);
            eprintln!(
                "SRAW13C-ROUND r={r} arm={} write_p95 {:.2} inserts {:.0}",
                arms[at],
                table[at].write_p95.last().copied().unwrap_or(0.0),
                table[at].inserts.last().copied().unwrap_or(0.0)
            );
        }
    }
    let line = |name: &str, row: &ArmRow| {
        eprintln!(
            "SRAW13C-LAB rows={rows} page={page_no} readers={readers} {name:<17} audit write p50 {:>7.2} p95 {:>8.2} max {:>8.1} ms, {:>6.0} inserts/s, failed {:>3} | access read p50 {:>6.2} p95 {:>7.2} ms, {:>6.0} reads/s, failed {:>3} | pages read/round {:>6.1}, refused {:>4}",
            median(row.write_p50.clone()),
            median(row.write_p95.clone()),
            median(row.write_max.clone()),
            median(row.inserts.clone()),
            row.write_failed,
            median(row.read_p50.clone()),
            median(row.read_p95.clone()),
            median(row.reads_per_s.clone()),
            row.read_failed,
            median(row.pages_read.clone()),
            row.pages_refused,
        );
    };
    line("no-pages", &baseline);
    for (name, row) in arms.iter().zip(&table) {
        line(name, row);
    }
}
