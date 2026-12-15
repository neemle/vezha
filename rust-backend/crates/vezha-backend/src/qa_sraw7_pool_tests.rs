//! VEZHA-29 S-RAW-7 QA: the agent pool AS THE COMPOSITION ROOT BUILDS IT (`agent_pool_config`), on a real server: what a pooled
//! connection reports (`plan_cache_mode`, the zone, the bounds) and how many connections the process may hold. Database tier.

use std::sync::Arc;
use std::time::Duration;

use uuid::Uuid;

use crate::bootstrap::config::{agent_pool_config, repository_pool_config};
use crate::pg_test_harness::TestDb;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7_a_pooled_agent_connection_is_custom_plan_lock_bounded_in_the_databases_zone_and_never_more_than_the_pool_size()
 {
    let pool_size = vezha_adapter_postgres::AGENT_POOL_MAX_SIZE;
    let db = TestDb::create().await.expect("a database");
    let admin = crate::connect_postgres(db.url(), "qa-sraw7-admin")
        .await
        .expect("admin");
    admin
        .batch_execute(&format!(
            "ALTER DATABASE \"{}\" SET timezone TO 'Etc/GMT+12'",
            db.name()
        ))
        .await
        .expect("a zone");
    let named = |name: &str| {
        let url = db.url();
        let sep = if url.contains('?') { '&' } else { '?' };
        format!("{url}{sep}application_name={name}")
    };
    let config = agent_pool_config(&named("qa-agent"), 10).expect("config");
    assert_eq!(config.max_size, pool_size);
    // the sessions of the harness itself (the admin connection above and whatever else is on the database before the pool exists)
    let baseline: i64 = admin
        .query_one(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND backend_type = 'client backend' \
             AND pid <> pg_backend_pid()",
            &[],
        )
        .await
        .expect("baseline")
        .get(0);
    let agent =
        vezha_adapter_postgres::PgAgentRepositories::lazy(&config).expect("the agent runtime");
    let pool = agent.pool().clone();
    // production settings as the pooled connection itself reports them (VEZHA-29 S-RAW-7b, QF-1 of the S-RAW-7 QA: the lock bound is 1 s;
    // it was `0`, no bound, and four hellos that waited for four locked rows held the whole pool)
    for (name, expected) in [
        ("plan_cache_mode", "force_custom_plan"),
        ("TimeZone", "Etc/GMT+12"),
        ("statement_timeout", "15s"),
        ("lock_timeout", "1s"),
    ] {
        assert_eq!(
            pool.setting(name)
                .await
                .unwrap_or_else(|e| panic!("{name}: {e}")),
            expected,
            "the agent pool's {name}"
        );
    }
    // the directory pool: the database's zone too since S-RAW-7b (QF-3 / QF-6 of the S-RAW-7 QA: it was the driver's UTC), and the lock
    // bound that is its own (2 s), not the agent class's
    let directory = vezha_adapter_postgres::PgPool::build(
        &repository_pool_config(&named("qa-directory"), 10).expect("config"),
    )
    .expect("pool");
    assert_eq!(
        directory.setting("TimeZone").await.expect("zone"),
        "Etc/GMT+12"
    );
    assert_eq!(directory.setting("lock_timeout").await.expect("lock"), "2s");
    assert_eq!(
        directory.setting("plan_cache_mode").await.expect("mode"),
        "force_custom_plan"
    );
    directory.close();
    drop(directory);
    // a crowd: never more than four sessions of this pool on the server
    let owner = Uuid::new_v4();
    let cluster = Uuid::new_v4();
    admin
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name) VALUES ('{owner}', 'q@q.test', 'x', 'q');
             INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{owner}', 'q', 120);
             INSERT INTO servers (id, cluster_id, name) SELECT gen_random_uuid(), '{cluster}', 'q' || n FROM generate_series(1, 50) n;"
        ))
        .await
        .expect("seed");
    let ids: Vec<Uuid> = admin
        .query("SELECT id FROM servers", &[])
        .await
        .expect("ids")
        .iter()
        .map(|r| r.get(0))
        .collect();
    let runtime: Arc<dyn vezha_application::AgentRuntime> = Arc::new(agent.runtime.clone());
    let mut tasks = Vec::new();
    for n in 0..400usize {
        let (runtime, id) = (runtime.clone(), ids[n % ids.len()]);
        tasks.push(tokio::spawn(async move {
            let _ = runtime.policy_row(id).await;
            let _ = runtime.touch_last_seen(id).await;
        }));
    }
    let mut peak = 0i64;
    let watcher = {
        let url = db.url().to_string();
        tokio::spawn(async move {
            let probe = crate::connect_postgres(&url, "qa-sraw7-probe")
                .await
                .expect("probe");
            let mut peak = 0i64;
            for _ in 0..200 {
                let n: i64 = probe
                    .query_one(
                        "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
                         AND application_name = 'qa-agent' AND backend_type = 'client backend'",
                        &[],
                    )
                    .await
                    .expect("count")
                    .get(0);
                peak = peak.max(n);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            peak
        })
    };
    for t in tasks {
        t.await.expect("task");
    }
    peak = peak.max(watcher.await.expect("watcher"));
    eprintln!("QA-SRAW7 peak sessions of the agent pool under 400 concurrent calls: {peak}");
    eprintln!("QA-SRAW7 harness sessions before the pool existed: {baseline}");
    assert!(
        peak - baseline <= pool_size as i64,
        "the agent pool held {} sessions (peak {peak}, harness {baseline})",
        peak - baseline
    );
    assert!(pool.stats().size <= pool_size);
}
