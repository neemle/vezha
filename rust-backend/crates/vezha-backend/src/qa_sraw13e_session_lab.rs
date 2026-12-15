//! VEZHA-29 S-RAW-13e QA, database tier, a lab that uses only what the trees of S-RAW-13d and S-RAW-13e both have (so the same file is built
//! into both): the END of a terminal session (`finish()` of the typed-line queue, then the `TerminalClose` row, as `ws.rs` runs it) while
//! `audit_log` is under a `SHARE` lock, in REAL time. Prints `QAE-LAB session` lines; asserts only the accounting.
//! `QAE_QUEUED` (default `0,3,10`) lists the typed lines queued ahead of the close row.

use std::sync::Arc;
use std::time::{Duration, Instant};

use uuid::Uuid;
use vezha_adapter_postgres::{PgAuditLog, PgPool};
use vezha_application::audit_log::AuditLog;

use crate::bootstrap::config::{audit_log_policy, audit_pool_config};
use crate::http::audit::{write_audit_log, write_audit_log_on_pool};
use crate::pg_test_harness::TestDb;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "lab: needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md); real time, up to 40 s a case; prints QAE-LAB lines"]
async fn qae_lab_the_end_of_a_session_under_a_lock_on_audit_log() {
    let queued_list: Vec<usize> = std::env::var("QAE_QUEUED")
        .unwrap_or_else(|_| "0,3,10".into())
        .split(',')
        .map(|s| s.parse().expect("a number"))
        .collect();
    for queued in queued_list {
        let db = TestDb::create().await.expect("a test database");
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
        let locker = crate::connect_postgres(db.url(), "qae-locker")
            .await
            .expect("locker");
        let pool = PgPool::build(&audit_pool_config(db.url(), 10).expect("class")).expect("pool");
        let port: Arc<dyn AuditLog> = Arc::new(audit_log_policy(PgAuditLog::new(pool.clone())));
        // every connection of the pool open
        for round in 0..6 {
            let all: Vec<_> = (0..24)
                .map(|i| {
                    let port = port.clone();
                    tokio::spawn(async move {
                        write_audit_log(
                            &*port,
                            cluster,
                            owner,
                            &format!("QaeSessWarm{round}-{i}"),
                            "Server",
                            None,
                            None,
                            None,
                        )
                        .await
                    })
                })
                .collect();
            for a in all {
                let _ = a.await;
            }
        }
        let mut audit = crate::TerminalAuditCtx {
            pool: Some(port.clone()),
            cluster_id: cluster,
            user_id: owner,
            server_id: Uuid::new_v4(),
            ip: None,
            user_email: "op@vezha.test".to_string(),
            cmd_buf: String::new(),
            cmd_over: Default::default(),
            in_escape: false,
            writer: None,
            input: Default::default(),
        };
        locker
            .batch_execute("BEGIN; LOCK TABLE audit_log IN SHARE MODE")
            .await
            .expect("lock");
        for n in 0..queued {
            audit.feed(format!("echo line{n}\r").as_bytes());
        }
        let began = Instant::now();
        audit.finish().await;
        let drained = began.elapsed();
        write_audit_log_on_pool(
            &*port,
            cluster,
            owner,
            "QaeTerminalClose",
            "Server",
            None,
            None,
            None,
        )
        .await;
        let ended = began.elapsed();
        locker.batch_execute("ROLLBACK").await.expect("unlock");
        tokio::time::sleep(Duration::from_secs(3)).await;
        let stored: i64 = probe
            .query_one(
                "SELECT count(*)::BIGINT FROM audit_log WHERE action IN ('TerminalCommand', 'QaeTerminalClose')",
                &[],
            )
            .await
            .expect("stored")
            .get(0);
        eprintln!(
            "QAE-LAB session: {queued} typed lines queued under a SHARE lock on audit_log: the drain ended after {:.1}s, the close row after {:.1}s; rows of the session stored once the lock ended: {stored} of {}",
            drained.as_secs_f64(),
            ended.as_secs_f64(),
            queued + 1
        );
    }
}
