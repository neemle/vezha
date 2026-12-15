//! VEZHA-29 S-RAW-13c QA lab: the gate of one place against a reader that goes away. Prints `QAC-LAB` lines, asserts no clock.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use uuid::Uuid;
use vezha_application::audit_log::{AuditEntry, AuditWindow};

use crate::pg_test_harness::TestDb;

fn lab_number(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn p95_ms(sorted: &[Duration]) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    sorted[(((sorted.len() - 1) as f64) * 0.95).round() as usize].as_secs_f64() * 1000.0
}

fn entry(cluster: Uuid, actor: Uuid) -> AuditEntry {
    AuditEntry {
        cluster_id: cluster,
        actor_id: actor,
        action: "QacLab".to_string(),
        resource_type: "Server".to_string(),
        resource_id: None,
        metadata_json: None,
        ip: None,
    }
}

/// The page statements the server is running: client backends only (a parallel query's workers show the leader's text and are not pages).
const PAGE_STATEMENTS: &str = "backend_type = 'client backend' AND state = 'active' AND query ILIKE '%\"audit_log\"%' \
    AND query NOT ILIKE 'insert%' AND query NOT ILIKE '%pg_stat_activity%'";

/// The audit write p95 and the SERVER's page concurrency in three arms, alternating, on the composition root's own audit port (gate of
/// one place): `none` (the four writers alone), `pages` (readers loop full pages: the gate admits one and refuses the rest at the wait),
/// `cancel` (readers loop pages that they abandon after `QAC_CANCEL_MS`: each gives its place back at once and leaves its statement
/// running on the server). Prints per round the write p95, the inserts a second, the peak number of PAGE statements the server ran at
/// once and the peak of all sessions of the database. `QAC_ROWS` (default 20,000), `QAC_PAGE` (page number, default 0), `QAC_SECONDS`
/// (6), `QAC_ROUNDS` (3), `QAC_CANCEL_MS` (50), `QAC_LOOPERS` (8).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "lab: needs VEZHA_TEST_DATABASE_URL (disposable Postgres); prints QAC-LAB lines, asserts no clock"]
async fn qac_lab_pages_abandoned_by_their_readers_against_the_gate_of_one_place() {
    let rows = lab_number("QAC_ROWS", 20_000);
    let offset = (lab_number("QAC_PAGE", 0) * 50) as i64;
    let seconds = lab_number("QAC_SECONDS", 6);
    let rounds = lab_number("QAC_ROUNDS", 3) as usize;
    let cancel_after = Duration::from_millis(lab_number("QAC_CANCEL_MS", 50));
    let loopers = lab_number("QAC_LOOPERS", 8) as usize;
    let db = TestDb::create().await.expect("a test database");
    let probe = crate::connect_postgres(db.url(), "qac13c-lab-probe")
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
    let sampler_probe = crate::connect_postgres(db.url(), "qac13c-lab-sampler")
        .await
        .expect("sampler");
    let arms = ["none", "pages", "cancel"];
    let mut summary: HashMap<&str, Vec<(f64, f64, i64, i64)>> = HashMap::new();
    for round in 0..=rounds {
        for k in 0..arms.len() {
            let arm = arms[(k + round) % arms.len()];
            let stop = Arc::new(AtomicBool::new(false));
            let mut tasks = Vec::new();
            let writers: Vec<_> = (0..4)
                .map(|_| {
                    let (audit, stop) = (audit.clone(), stop.clone());
                    tokio::spawn(async move {
                        let mut lat = Vec::new();
                        while !stop.load(Ordering::SeqCst) {
                            let t = Instant::now();
                            let _ = audit.append(&entry(cluster, owner)).await;
                            lat.push(t.elapsed());
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                        lat
                    })
                })
                .collect();
            if arm != "none" {
                for _ in 0..loopers {
                    let (audit, stop) = (audit.clone(), stop.clone());
                    tasks.push(tokio::spawn(async move {
                        while !stop.load(Ordering::SeqCst) {
                            let window = AuditWindow {
                                from: None,
                                to: None,
                            };
                            let page = audit.page(cluster, &window, 50, offset);
                            if arm == "cancel" {
                                let _ = tokio::time::timeout(cancel_after, page).await;
                            } else {
                                let _ = page.await;
                            }
                        }
                    }));
                }
            }
            let sample = async {
                let (mut pages, mut all) = (0i64, 0i64);
                while !stop.load(Ordering::SeqCst) {
                    if let Ok(row) = sampler_probe
                        .query_one(
                            format!(
                                "SELECT count(*) FILTER (WHERE {PAGE_STATEMENTS})::BIGINT, count(*)::BIGINT \
                                 FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() \
                                 AND backend_type = 'client backend'"
                            )
                            .as_str(),
                            &[],
                        )
                        .await
                    {
                        let now_pages = row.get::<_, i64>(0);
                        if now_pages > pages && now_pages > 1 {
                            // what ran at the peak (the first time a new peak above one is seen), so that the figure can be audited
                            let seen = sampler_probe
                                .query(
                                    format!(
                                        "SELECT left(query, 70), wait_event_type FROM pg_stat_activity WHERE datname = current_database() AND {PAGE_STATEMENTS}"
                                    )
                                    .as_str(),
                                    &[],
                                )
                                .await
                                .unwrap_or_default();
                            eprintln!(
                                "QAC-LAB peak {now_pages}: {}",
                                seen.iter()
                                    .map(|r| format!(
                                        "[{} / {:?}]",
                                        r.get::<_, String>(0),
                                        r.get::<_, Option<String>>(1)
                                    ))
                                    .collect::<Vec<_>>()
                                    .join(" ")
                            );
                        }
                        pages = pages.max(now_pages);
                        all = all.max(row.get::<_, i64>(1));
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                (pages, all)
            };
            let end = async {
                tokio::time::sleep(Duration::from_secs(seconds)).await;
                stop.store(true, Ordering::SeqCst);
            };
            let ((peak_pages, peak_all), ()) = tokio::join!(sample, end);
            let mut lat = Vec::new();
            for w in writers {
                lat.extend(w.await.expect("writer"));
            }
            for t in tasks {
                let _ = t.await;
            }
            lat.sort();
            let inserts = lat.len() as f64 / seconds as f64;
            // let the server drain what the abandoned pages left running before the next arm
            let net = Instant::now() + Duration::from_secs(120);
            loop {
                let busy: i64 = probe
                    .query_one(
                        format!(
                            "SELECT count(*)::BIGINT FROM pg_stat_activity WHERE datname = current_database() AND {PAGE_STATEMENTS}"
                        )
                        .as_str(),
                        &[],
                    )
                    .await
                    .expect("count")
                    .get(0);
                if busy == 0 || Instant::now() > net {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            // FLIPPED by S-RAW-13d (QC-F1: the `cancel` arm used to peak at 7 to 11 page statements behind a gate of ONE): whatever the readers
            // do, the server never runs more page statements than the gate has places (sampled every 50 ms; no clock is asserted)
            assert!(
                peak_pages <= crate::bootstrap::config::AUDIT_PAGE_CONCURRENCY as i64,
                "arm {arm}, round {round}: the server ran {peak_pages} page statements at once behind a gate of {}",
                crate::bootstrap::config::AUDIT_PAGE_CONCURRENCY
            );
            if round == 0 {
                continue; // warm-up round
            }
            let p95 = p95_ms(&lat);
            eprintln!(
                "QAC-LAB cancel-lab rows={rows} round={round} arm={arm:<6} audit write p95 {p95:>8.2} ms, {inserts:>6.0} inserts/s, peak PAGE statements on the server {peak_pages:>3}, peak sessions {peak_all:>3}"
            );
            summary
                .entry(arm)
                .or_default()
                .push((p95, inserts, peak_pages, peak_all));
        }
    }
    for arm in arms {
        let v = summary.get(arm).cloned().unwrap_or_default();
        let mut p: Vec<f64> = v.iter().map(|x| x.0).collect();
        p.sort_by(f64::total_cmp);
        eprintln!(
            "QAC-LAB cancel-lab SUMMARY arm={arm:<6} write p95 min {:.2} median {:.2} max {:.2} ms over {} rounds; peak page statements {}; peak sessions {}",
            p.first().copied().unwrap_or(0.0),
            p.get(p.len() / 2).copied().unwrap_or(0.0),
            p.last().copied().unwrap_or(0.0),
            p.len(),
            v.iter().map(|x| x.2).max().unwrap_or(0),
            v.iter().map(|x| x.3).max().unwrap_or(0)
        );
    }
}
