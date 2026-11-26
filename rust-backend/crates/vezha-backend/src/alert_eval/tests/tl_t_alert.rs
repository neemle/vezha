//! VEZHA-33 T-ALERT TL review: lock order of the evaluator's transaction against the delete of
//! its cluster (the only other writer that waits on the rows the evaluator's INSERT touches).
//!
//! The evaluator's transaction holds an advisory lock (nobody else asks for it with a wait), then
//! the FOR KEY SHARE that the foreign key of `incidents.cluster_id` takes on the cluster row. A
//! cluster delete takes the row exclusively, then cascades to the incidents. The evaluator never
//! waits for anything the delete holds after it has the key share, and the delete never waits for
//! anything the evaluator holds but the key share: no cycle. The test races the two at staggered
//! offsets and requires that both end, that no deadlock is reported to either, and that nothing
//! is left (no incident, no lock, no session, the places back).
//!
//! A child module of the evaluator tests.

use super::*;
use crate::pg_pool::PoolConfig;
use std::time::Duration;

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tl_a_firing_racing_the_delete_of_its_cluster_never_deadlocks_and_leaves_nothing() {
    let mut announced = 0;
    let mut not_announced = 0;
    for delay_ms in [0_u64, 1, 2, 3, 4, 6, 8, 12, 16, 24] {
        let w = world().await;
        w.channels().await;
        let rule = w
            .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
            .await;
        let (web, cluster) = (w.id("server_id"), w.id("cluster_id"));
        let biz = PgPool::with_config(w._db.url(), "tl-t-alert-biz", PoolConfig::new(1))
            .await
            .expect("a pool");
        let met = PgPool::with_config(w._metrics.url(), "tl-t-alert-met", PoolConfig::new(1))
            .await
            .expect("a pool");

        let firing = fire_incident(
            &biz,
            &met,
            &w.client,
            &rule,
            web,
            cluster,
            Severity::Warn,
            90.0,
            "default",
        );
        let delete = async {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            w.biz
                .execute("DELETE FROM clusters WHERE id = $1", &[&cluster])
                .await
        };
        let (_, deleted) = tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(firing, delete)
        })
        .await
        .unwrap_or_else(|_| {
            panic!("delay {delay_ms} ms: the firing and the delete did not both end")
        });
        if let Err(e) = &deleted {
            assert_ne!(
                e.code(),
                Some(&tokio_postgres::error::SqlState::T_R_DEADLOCK_DETECTED),
                "delay {delay_ms} ms: the delete was chosen as the deadlock victim: {e}"
            );
            panic!("delay {delay_ms} ms: the delete failed: {e}");
        }
        assert_eq!(
            deleted.unwrap(),
            1,
            "delay {delay_ms} ms: the cluster is gone"
        );
        // the incident of the cluster is gone with it (cascade), or was never stored (the foreign
        // key refused it), and nothing of the evaluator is left behind
        assert_eq!(
            w.count("SELECT count(*) FROM incidents").await,
            0,
            "delay {delay_ms} ms: an incident of a deleted cluster"
        );
        assert_eq!(w.count("SELECT count(*) FROM incident_events").await, 0);
        assert_eq!((biz.stats().in_use, met.stats().in_use), (0, 0));
        crate::alert_pipeline::wait_for("the evaluator's session to be idle", || async {
            w.count(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
                 AND pid <> pg_backend_pid() AND state <> 'idle' \
                 AND backend_type = 'client backend'",
            )
            .await
                == 0
                && w.count(
                    "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted \
                     AND database = (SELECT oid FROM pg_database \
                                     WHERE datname = current_database())",
                )
                .await
                    == 0
        })
        .await;
        if w.published("vezha.incident.started").await.is_empty() {
            not_announced += 1;
        } else {
            announced += 1;
        }
    }
    eprintln!(
        "TL T-ALERT cluster-delete race: {announced} rounds announced an incident (the firing \
         committed before the delete), {not_announced} did not (the delete won the cluster row)"
    );
}
