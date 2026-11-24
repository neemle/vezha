//! VEZHA-110 QA, the real run: the production worker (`alert_eval::run`) on the NATS stub
//! and a disposable Postgres (as the `alert_pipeline` lifecycle test), played a server
//! that breaches a CPU rule and a disk rule at the same time.
//!
//! Self-contained on purpose: it uses nothing of the evaluator's own test module, so the same
//! file also compiles against the tree before the change (it asserts the FIXED behaviour: two
//! incidents; the unfixed tip opens one and the assertion message says so).

use crate::alert_pipeline::{Pipeline, create_metric_tables};
use crate::cluster_fixture;
use crate::connect_postgres;
use crate::pg_test_harness::TestDb;

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa110_a_server_breaching_cpu_and_disk_opens_one_incident_per_rule_and_a_repeat_opens_none()
{
    let db = TestDb::create().await.expect("business database");
    let fixture = cluster_fixture::seed(&db).await;
    let metrics = TestDb::create_empty().await.expect("metrics database");
    create_metric_tables(&metrics).await;
    let biz = connect_postgres(db.url(), "qa110-real-business")
        .await
        .unwrap();
    biz.batch_execute(
        "DELETE FROM incident_metric_snapshots; DELETE FROM incident_events;
         DELETE FROM incidents; DELETE FROM alert_rules;",
    )
    .await
    .unwrap();
    let web = fixture.id("server_id");
    let cluster = fixture.id("cluster_id");
    let owner = fixture.id("owner_user_id");
    for (key, cooldown) in [
        ("cpu.total", 300),
        ("disk.used_pct", 300),
        ("mem.used_pct", 300),
    ] {
        biz.execute(
            "INSERT INTO alert_rules (id, user_id, cluster_id, metric_key, comparator, warn_enabled,
                 warn_threshold, crit_enabled, crit_threshold, cooldown_seconds)
             VALUES (gen_random_uuid(), $1, $2, $3, 'Above', true, 80, false, 0, $4)",
            &[&owner, &cluster, &key, &cooldown],
        )
        .await
        .unwrap();
    }
    let pipeline = Pipeline::start(db.url(), metrics.url()).await;
    let count = || async {
        biz.query_one(
            "SELECT count(*) FROM incidents WHERE server_id = $1",
            &[&web],
        )
        .await
        .unwrap()
        .get::<_, i64>(0)
    };
    let play = |from: u64, to: u64| {
        for seq in from..=to {
            pipeline.send(
                web,
                Some(cluster),
                "session-1",
                seq,
                &[
                    ("cpu.total", &[], 95.0),
                    ("disk.used_pct", &[], 91.0),
                    ("mem.used_pct", &[], 20.0),
                ],
            );
        }
    };
    // FLIPPED (VEZHA-21): this waited until the Redis hash of the memory window showed the last
    // sequence number. The window is in memory now and cannot be read from outside the task, so
    // it waits until the evaluator has STORED the last sample (it writes the samples before it
    // evaluates them); the pause after each wait covers the evaluation of that message.
    let metrics_db = connect_postgres(metrics.url(), "qa110-real-metrics")
        .await
        .unwrap();
    let settled = |last: u64| {
        let metrics_db = &metrics_db;
        crate::alert_pipeline::wait_for(
            "the evaluator to store the last sample",
            move || async move {
                metrics_db
                    .query_one(
                        "SELECT count(*) FROM metric_samples WHERE metric_key = 'mem.used_pct'",
                        &[],
                    )
                    .await
                    .map(|row| row.get::<_, i64>(0) == last as i64)
                    .unwrap_or(false)
            },
        )
    };

    // three samples warm the windows up, the 3rd breaches; four more follow (the cooldown)
    play(1, 8);
    settled(8).await;
    // the evaluation of the last message may still be running when its sample is in the window
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    let first = count().await;
    for row in biz
        .query(
            "SELECT title, metadata_json FROM incidents ORDER BY title",
            &[],
        )
        .await
        .unwrap()
    {
        eprintln!(
            "QA110 REAL incident: {} {:?}",
            row.get::<_, String>(0),
            row.get::<_, Option<String>>(1)
        );
    }
    eprintln!("QA110 REAL: incidents after the first breach = {first}");
    assert_eq!(
        first, 2,
        "cpu and disk both breach: one incident each (the memory rule does not breach)"
    );

    // the breach goes on inside the cooldown: nothing new
    play(9, 14);
    settled(14).await;
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    let repeated = count().await;
    eprintln!("QA110 REAL: incidents after the repeated breach = {repeated}");
    assert_eq!(
        repeated, 2,
        "a repeated breach inside the cooldown opens nothing"
    );
    // one started message per incident reached NATS
    assert_eq!(
        pipeline.nats.published_on("vezha.incident.started").len(),
        2
    );
}
