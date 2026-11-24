//! VEZHA-21 QA (independent), the real run: telemetry on the NATS stub -> the production worker
//! (`alert_eval::run`, in-memory windows, no Redis) -> incident rows, incident snapshot and the
//! started message; then the worker is stopped and a new one started on the same databases (an
//! evaluator restart: the windows are gone) and the agent's stream goes on.
//!
//! Self-contained: it uses only the pipeline harness and the cluster fixture.

use crate::alert_pipeline::{Pipeline, create_metric_tables, wait_for};
use crate::cluster_fixture;
use crate::connect_postgres;
use crate::pg_test_harness::TestDb;

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa421_a_breach_fires_and_snapshots_then_a_restarted_evaluator_is_blind_for_two_samples() {
    let db = TestDb::create().await.expect("business database");
    let fixture = cluster_fixture::seed(&db).await;
    let metrics = TestDb::create_empty().await.expect("metrics database");
    create_metric_tables(&metrics).await;
    let biz = connect_postgres(db.url(), "qa421-business").await.unwrap();
    biz.batch_execute(
        "DELETE FROM incident_metric_snapshots; DELETE FROM incident_events;
         DELETE FROM incidents; DELETE FROM alert_rules;",
    )
    .await
    .unwrap();
    let metrics_db = connect_postgres(metrics.url(), "qa421-metrics")
        .await
        .unwrap();
    let server = fixture.id("server_id");
    let cluster = fixture.id("cluster_id");
    let owner = fixture.id("owner_user_id");
    for key in ["cpu.total", "mem.used_pct"] {
        biz.execute(
            "INSERT INTO alert_rules (id, user_id, cluster_id, metric_key, comparator, warn_enabled,
                 warn_threshold, crit_enabled, crit_threshold, cooldown_seconds)
             VALUES (gen_random_uuid(), $1, $2, $3, 'Above', true, 80, false, 0, 300)",
            &[&owner, &cluster, &key],
        )
        .await
        .unwrap();
    }
    let incidents = || async {
        biz.query_one(
            "SELECT count(*) FROM incidents WHERE server_id = $1",
            &[&server],
        )
        .await
        .unwrap()
        .get::<_, i64>(0)
    };
    let stored = |n: i64| {
        let metrics_db = &metrics_db;
        wait_for("the evaluator to store the samples", move || async move {
            metrics_db
                .query_one(
                    "SELECT count(*) FROM metric_samples WHERE metric_key = 'mem.used_pct'",
                    &[],
                )
                .await
                .map(|row| row.get::<_, i64>(0) == n)
                .unwrap_or(false)
        })
    };

    // ---- the first evaluator: cpu breaches from the third sample on, memory is fine
    {
        let pipeline = Pipeline::start(db.url(), metrics.url()).await;
        for seq in 1..=3u64 {
            pipeline.send(
                server,
                Some(cluster),
                "agent-session",
                seq,
                &[("cpu.total", &[], 95.0), ("mem.used_pct", &[], 20.0)],
            );
        }
        wait_for("the cpu incident", || async { incidents().await == 1 }).await;
        stored(3).await;
        // the snapshot is copied right after the incident row is written
        wait_for("the incident's metric snapshot", || async {
            biz.query_one("SELECT count(*) FROM incident_metric_snapshots", &[])
                .await
                .map(|row| row.get::<_, i64>(0) > 0)
                .unwrap_or(false)
        })
        .await;
        assert_eq!(
            pipeline.nats.published_on("vezha.incident.started").len(),
            1
        );
    } // dropped: the evaluator task is aborted, its windows are gone

    // ---- a NEW evaluator on the same databases; the agent's session and sequence go on, and
    // memory now breaches (2000). Before VEZHA-21 the Redis window survived the restart (3 x 20
    // + 2000 over four samples = 515 -> fire at the first message); now the window is empty
    let pipeline = Pipeline::start(db.url(), metrics.url()).await;
    for seq in 4..=5u64 {
        pipeline.send(
            server,
            Some(cluster),
            "agent-session",
            seq,
            &[("cpu.total", &[], 95.0), ("mem.used_pct", &[], 2000.0)],
        );
    }
    stored(5).await;
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    assert_eq!(
        incidents().await,
        1,
        "the restart cost two samples: the memory breach is not evaluated yet (cold start)"
    );
    pipeline.send(
        server,
        Some(cluster),
        "agent-session",
        6,
        &[("cpu.total", &[], 95.0), ("mem.used_pct", &[], 2000.0)],
    );
    wait_for(
        "the memory incident on the third sample after the restart",
        || async { incidents().await == 2 },
    )
    .await;
    crate::alert_pipeline::wait_until("the start message of the memory incident", || {
        pipeline.nats.published_on("vezha.incident.started").len() == 1
    })
    .await;
}
