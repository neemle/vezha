//! VEZHA-29 S-RAW-13d lab (database tier, `#[ignore]`d, asserts no clock): the tail of the audit WRITE under the load that decides how short
//! its client bound may be (QC-F3 of the S-RAW-13c QA). The bound is a number of seconds, so the question is how long a HEALTHY audit insert
//! can take: a lock wait, an fsync stall of a loaded disk, a retention run beside it, a page beside it. The lab prints the percentiles of
//! the whole call (the wait for a connection of the audit pool of eight included: an upper bound of the statement's own time, and what a
//! request feels) and how many calls took longer than 1, 2 and 3 s, per arm; the numbers are read by a human and written into
//! `rust-backend/TESTING.md`, never asserted.
//!
//! `S13D_WRITERS` (32, the S-RAW-13b lab's), `S13D_PER_WRITER` (100 here so that the tier runs it in seconds; the record's lab ran 2,000),
//! `S13D_ARMS` (`quiet,retention,pages,checkpoints,all`), `S13D_OLD_ROWS` (the rows the retention has to delete, 10,000; the record's lab
//! 1,200,000), `S13D_PAGE_ROWS` (the rows a page reads, 10,000; the record's lab 1,200,000).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use uuid::Uuid;
use vezha_application::audit_log::{AuditEntry, AuditWindow};

use crate::audit_retention::RunLimits;
use crate::audit_retention_test_support::{connect_for_run, run_once};
use crate::pg_test_harness::TestDb;

fn lab_number(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn percentile(sorted: &[Duration], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let at = (((sorted.len() - 1) as f64) * p).round() as usize;
    sorted[at.min(sorted.len() - 1)].as_secs_f64() * 1000.0
}

fn entry(cluster: Uuid, actor: Uuid) -> AuditEntry {
    AuditEntry {
        cluster_id: cluster,
        actor_id: actor,
        action: "S13dLab".to_string(),
        resource_type: "Server".to_string(),
        resource_id: Some(actor),
        metadata_json: Some(r#"{"service":"nginx.service"}"#.to_string()),
        ip: Some("203.0.113.7".to_string()),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "lab: needs VEZHA_TEST_DATABASE_URL (disposable Postgres); prints S13D-LAB lines, asserts no clock"]
async fn sraw13d_lab_the_audit_write_tail_beside_retention_pages_and_checkpoints() {
    let writers = lab_number("S13D_WRITERS", 32) as usize;
    let per_writer = lab_number("S13D_PER_WRITER", 100) as usize;
    let old_rows = lab_number("S13D_OLD_ROWS", 10_000);
    let page_rows = lab_number("S13D_PAGE_ROWS", 10_000);
    let arms_text = std::env::var("S13D_ARMS")
        .unwrap_or_else(|_| "quiet,retention,pages,checkpoints,all".into());
    let db = TestDb::create().await.expect("a test database");
    let probe = crate::connect_postgres(db.url(), "s13d-lab-probe")
        .await
        .expect("probe");
    let (owner, cluster, other) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    probe
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name, is_admin) VALUES ('{owner}', '{owner}@m.test', 'x', 'u', false); \
             INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{owner}', 'c', 300), ('{other}', '{owner}', 'o', 300); \
             INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, metadata, ip, created_at) \
             SELECT gen_random_uuid(), '{cluster}', 'User', '{owner}', 'ServiceRestart', 'Server', '{{}}'::jsonb, NULL, \
                    now() - make_interval(secs => g * 20) FROM generate_series(1, {page_rows}) g"
        ))
        .await
        .expect("seed the rows a page reads");
    let ports = crate::bootstrap::config::open_pg_adapters(db.url(), 10).expect("the adapters");
    let audit = ports.audit_log.clone();
    eprintln!(
        "S13D-LAB writers={writers} per_writer={per_writer} audit pool {} page rows={page_rows} retention rows={old_rows}",
        crate::bootstrap::config::AUDIT_POOL_MAX_SIZE
    );
    for arm in arms_text.split(',') {
        let (retention, pages, checkpoints) = match arm {
            "quiet" => (false, false, false),
            "retention" => (true, false, false),
            "pages" => (false, true, false),
            "checkpoints" => (false, false, true),
            "all" => (true, true, true),
            other => panic!("unknown arm {other}"),
        };
        if retention {
            // a fresh pile of rows the retention has to delete (older than the retention days used below), in a cluster of their own
            probe
                .batch_execute(&format!(
                    "INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, metadata, ip, created_at) \
                     SELECT gen_random_uuid(), '{other}', 'User', '{owner}', 'ServiceRestart', 'Server', '{{}}'::jsonb, NULL, \
                            now() - interval '400 days' - make_interval(secs => g) FROM generate_series(1, {old_rows}) g"
                ))
                .await
                .expect("seed the old rows");
        }
        // warm every connection of the audit pool
        for _ in 0..16 {
            let _ = audit.append(&entry(cluster, owner)).await;
        }
        let failed_calls = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let mut background = Vec::new();
        let retention_deleted = Arc::new(std::sync::atomic::AtomicU64::new(0));
        if retention {
            let (url, stop, deleted) = (
                db.url().to_string(),
                stop.clone(),
                retention_deleted.clone(),
            );
            background.push(tokio::spawn(async move {
                let limits = RunLimits {
                    batch_rows: 500,
                    max_rows_per_run: i64::MAX,
                    pause: Duration::ZERO,
                    statement_timeout: Duration::from_secs(60),
                };
                while !stop.load(Ordering::SeqCst) {
                    let own = connect_for_run(&url, &limits)
                        .await
                        .expect("a run's session");
                    let outcome = run_once(&own, 30, &limits).await;
                    deleted.fetch_add(outcome.deleted, Ordering::SeqCst);
                    if outcome.deleted == 0 {
                        break;
                    }
                }
            }));
        }
        if pages {
            let (audit, stop) = (audit.clone(), stop.clone());
            background.push(tokio::spawn(async move {
                while !stop.load(Ordering::SeqCst) {
                    let window = AuditWindow {
                        from: None,
                        to: None,
                    };
                    let _ = audit
                        .page(cluster, &window, 50, 1_000_000.min(page_rows as i64 - 50))
                        .await;
                }
            }));
        }
        if checkpoints {
            let (probe_url, stop) = (db.url().to_string(), stop.clone());
            background.push(tokio::spawn(async move {
                let client = crate::connect_postgres(&probe_url, "s13d-lab-checkpointer")
                    .await
                    .expect("checkpointer");
                while !stop.load(Ordering::SeqCst) {
                    let _ = client.batch_execute("CHECKPOINT").await;
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }));
        }
        let started = Instant::now();
        let tasks: Vec<_> = (0..writers)
            .map(|_| {
                let (audit, failed_calls) = (audit.clone(), failed_calls.clone());
                tokio::spawn(async move {
                    let mut taken = Vec::with_capacity(per_writer);
                    for _ in 0..per_writer {
                        let at = Instant::now();
                        if audit.append(&entry(cluster, owner)).await.is_err() {
                            failed_calls.fetch_add(1, Ordering::SeqCst);
                        }
                        taken.push(at.elapsed());
                    }
                    taken
                })
            })
            .collect();
        let mut all = Vec::new();
        for task in tasks {
            all.extend(task.await.expect("a writer"));
        }
        let elapsed = started.elapsed();
        stop.store(true, Ordering::SeqCst);
        for task in background {
            let _ = task.await;
        }
        all.sort();
        let over = |secs: u64| {
            all.iter()
                .filter(|d| **d > Duration::from_secs(secs))
                .count()
        };
        eprintln!(
            "S13D-LAB arm={arm:<11} calls {} in {:.1} s ({:.0}/s): p50 {:.2} p95 {:.2} p99 {:.2} p99.9 {:.2} p99.99 {:.2} max {:.2} ms; over 1 s {}, over 2 s {}, over 3 s {}; counted failures {}; retention deleted {}",
            all.len(),
            elapsed.as_secs_f64(),
            all.len() as f64 / elapsed.as_secs_f64(),
            percentile(&all, 0.5),
            percentile(&all, 0.95),
            percentile(&all, 0.99),
            percentile(&all, 0.999),
            percentile(&all, 0.9999),
            percentile(&all, 1.0),
            over(1),
            over(2),
            over(3),
            failed_calls.load(Ordering::SeqCst),
            retention_deleted.load(Ordering::SeqCst),
        );
    }
}

/// What the place being owned until the statement has ended COSTS a reader that stays (QC-F1, the choice between a task that owns the place
/// and a cancel on drop): the duration of one page at the QA's 1.2 million row cell, alone, and then the latency of a reader that waits
/// for its answer while eight loopers ask for a page and abandon it after `S13D_CANCEL_MS` (100): its p50 / p95 / max, how many of its pages
/// were refused as busy, and how many pages the loopers abandoned. `S13D_PAGE_ROWS` (10,000 here; the record's lab 1,200,000),
/// `S13D_OFFSET` (5,000; the record's 1,000,000), `S13D_SECONDS` (3; the record's 20), `S13D_LOOPERS` (8), `S13D_CANCEL_MS` (100).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "lab: needs VEZHA_TEST_DATABASE_URL (disposable Postgres); prints S13D-LAB lines, asserts no clock"]
async fn sraw13d_lab_what_an_abandoned_page_costs_a_reader_that_stays() {
    let rows = lab_number("S13D_PAGE_ROWS", 10_000);
    let offset = lab_number("S13D_OFFSET", 5_000) as i64;
    let seconds = lab_number("S13D_SECONDS", 3);
    let loopers = lab_number("S13D_LOOPERS", 8) as usize;
    let cancel_after = Duration::from_millis(lab_number("S13D_CANCEL_MS", 100));
    let db = TestDb::create().await.expect("a test database");
    let probe = crate::connect_postgres(db.url(), "s13d-lab-probe")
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
    let ports = crate::bootstrap::config::open_pg_adapters(db.url(), 10).expect("the adapters");
    let audit = ports.audit_log.clone();
    let window = AuditWindow {
        from: None,
        to: None,
    };
    // one page alone
    let mut alone = Vec::new();
    for _ in 0..12 {
        let at = Instant::now();
        audit
            .page(cluster, &window, 50, offset)
            .await
            .expect("a page");
        alone.push(at.elapsed());
    }
    alone.sort();
    eprintln!(
        "S13D-LAB a page alone (rows {rows}, offset {offset}): p50 {:.0} ms, max {:.0} ms",
        percentile(&alone, 0.5),
        percentile(&alone, 1.0)
    );
    // the reader that stays, beside the loopers that go away
    let stop = Arc::new(AtomicBool::new(false));
    let abandoned = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let loops: Vec<_> = (0..loopers)
        .map(|_| {
            let (audit, stop, abandoned) = (audit.clone(), stop.clone(), abandoned.clone());
            tokio::spawn(async move {
                while !stop.load(Ordering::SeqCst) {
                    let window = AuditWindow {
                        from: None,
                        to: None,
                    };
                    let asked = audit.page(cluster, &window, 50, offset);
                    if tokio::time::timeout(cancel_after, asked).await.is_err() {
                        abandoned.fetch_add(1, Ordering::SeqCst);
                    }
                }
            })
        })
        .collect();
    let reader = {
        let (audit, stop) = (audit.clone(), stop.clone());
        tokio::spawn(async move {
            let mut served = Vec::new();
            let mut busy = 0u64;
            let mut other = 0u64;
            while !stop.load(Ordering::SeqCst) {
                let window = AuditWindow {
                    from: None,
                    to: None,
                };
                let at = Instant::now();
                match audit.page(cluster, &window, 50, offset).await {
                    Ok(_) => served.push(at.elapsed()),
                    Err(e) if e.step == vezha_application::audit_log::PageStep::Busy => busy += 1,
                    Err(_) => other += 1,
                }
            }
            (served, busy, other)
        })
    };
    tokio::time::sleep(Duration::from_secs(seconds)).await;
    stop.store(true, Ordering::SeqCst);
    for task in loops {
        let _ = task.await;
    }
    let (mut served, busy, other) = reader.await.expect("the reader");
    served.sort();
    eprintln!(
        "S13D-LAB a reader that stays beside {loopers} loopers that give up after {cancel_after:?} ({seconds} s): served {} p50 {:.0} p95 {:.0} max {:.0} ms; refused busy {busy}; other failures {other}; pages the loopers abandoned {}",
        served.len(),
        percentile(&served, 0.5),
        percentile(&served, 0.95),
        percentile(&served, 1.0),
        abandoned.load(Ordering::SeqCst)
    );
}
