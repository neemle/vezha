//! Tech lead review additions of VEZHA-110: the index of the cooldown window query and the lock
//! around the check-then-insert. A child module of the evaluator tests (shares `world()`).

use super::*;

/// The window query reads `incidents` by (cluster, server, type, started_at); the schema carries
/// an additive, idempotent index for it (no `DROP`, no data change).
#[test]
fn the_schema_has_an_additive_idempotent_index_for_the_cooldown_window() {
    let sql = crate::BUSINESS_SCHEMA_SQL;
    let create = "CREATE INDEX IF NOT EXISTS idx_incidents_cooldown_window\n    ON incidents (cluster_id, server_id, type, started_at);";
    assert_eq!(sql.matches(create).count(), 1, "the index statement");
    // after the ALTERs that add its columns, so a table from an older deployment has them
    let index_at = sql.find(create).unwrap();
    for column in [
        "ADD COLUMN IF NOT EXISTS server_id",
        "ADD COLUMN IF NOT EXISTS type",
        "ADD COLUMN IF NOT EXISTS started_at",
    ] {
        let at = sql
            .find(&format!("ALTER TABLE incidents {column}"))
            .unwrap();
        assert!(at < index_at, "{column} must precede the index");
    }
    // (VEZHA-208 E-INC: the one DROP INDEX is the replacement of an INVALID leftover of its own index, inside the block
    // that runs only while that index is missing or invalid; it drops nothing that was ever valid. E-INC-8, F-QA7-4: it
    // drops the INTERRUPTED index found on the table `incidents` by the catalogue, by its own regclass, never one that
    // an unqualified name finds through the search path)
    assert_eq!(
        sql.matches("DROP INDEX").count(),
        1,
        "the migration stays additive (no DROP INDEX but the E-INC leftover one)"
    );
    assert!(sql.contains("EXECUTE 'DROP INDEX ' || interrupted;"));
    assert!(!sql.contains("DROP INDEX IF EXISTS idx_incidents_one_open_per_alert;"));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_cooldown_window_index_survives_a_second_migration_and_serves_the_window_query() {
    let w = world().await;
    // the migration is idempotent: applying the whole schema again changes nothing and fails nowhere
    w.biz
        .batch_execute(crate::BUSINESS_SCHEMA_SQL)
        .await
        .expect("a second migration run");
    let indexes: Vec<String> = w
        .biz
        .query(
            "SELECT indexdef FROM pg_indexes
             WHERE tablename = 'incidents' AND indexname = 'idx_incidents_cooldown_window'",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(indexes.len(), 1, "one index after two runs");
    assert!(
        indexes[0].contains("(cluster_id, server_id, type, started_at)"),
        "{}",
        indexes[0]
    );

    // many incidents of other servers, long past: the planner reads one server's window by index
    w.biz
        .execute(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global,
                                    started_at, metadata_json)
             SELECT gen_random_uuid(), $1, gen_random_uuid(), 't', 'MetricAlert', 'Warning', false,
                    NOW() - interval '2 days', NULL
             FROM generate_series(1, 100000)",
            &[&w.id("cluster_id")],
        )
        .await
        .unwrap();
    w.biz.batch_execute("ANALYZE incidents").await.unwrap();
    let plan: Vec<String> = w
        .biz
        .query(
            "EXPLAIN SELECT metadata_json FROM incidents
             WHERE cluster_id = $1 AND server_id = $2 AND type = 'MetricAlert'
             AND started_at > NOW() - ('300' || ' seconds')::INTERVAL",
            &[&w.id("cluster_id"), &w.id("server_id")],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    let plan = plan.join("\n");
    assert!(
        plan.contains("idx_incidents_cooldown_window") && !plan.contains("Seq Scan"),
        "the window query does not use the index:\n{plan}"
    );
}

fn lock_name_of(w: &World, rule: &EvaluatorRule) -> String {
    cooldown_lock_name(
        w.id("cluster_id"),
        w.id("server_id"),
        &CooldownKey::Rule {
            rule_id: rule.id,
            dim_hash: "default",
        },
    )
}

async fn try_lock(db: &tokio_postgres::Client, name: &str) -> bool {
    db.query_one(
        "SELECT pg_try_advisory_lock(hashtextextended($1, 0))",
        &[&name],
    )
    .await
    .unwrap()
    .get(0)
}

/// The lock is released on every path of `fire_incident`: after an incident was opened and after
/// one was held back by the cooldown, another connection can take it at once.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_cooldown_lock_is_released_after_an_opened_and_after_a_held_back_incident() {
    let w = world().await;
    let other = connect_postgres(w._db.url(), "tl110-other").await.unwrap();
    let rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    let name = lock_name_of(&w, &rule);

    fire(&w, &rule, w.id("server_id"), "default").await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 1);
    assert!(
        try_lock(&other, &name).await,
        "free after the incident was opened"
    );
    other
        .execute("SELECT pg_advisory_unlock_all()", &[])
        .await
        .unwrap();

    fire(&w, &rule, w.id("server_id"), "default").await;
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        1,
        "held back"
    );
    assert!(
        try_lock(&other, &name).await,
        "free after the cooldown held the incident back"
    );
}

/// A holder that never lets go (a stalled replica) delays the evaluator by about five seconds and
/// does not stop the alert: the incident is opened without the lock, as before this fix.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_lock_held_by_another_connection_delays_the_incident_by_five_seconds_and_never_drops_it()
{
    let w = world().await;
    let holder = connect_postgres(w._db.url(), "tl110-holder").await.unwrap();
    let rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    let name = lock_name_of(&w, &rule);
    assert!(try_lock(&holder, &name).await);

    let started = std::time::Instant::now();
    fire(&w, &rule, w.id("server_id"), "default").await;
    let waited = started.elapsed();
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        1,
        "the incident is opened although the lock is held elsewhere"
    );
    assert!(
        waited >= std::time::Duration::from_millis(4900)
            && waited < std::time::Duration::from_secs(40),
        "waited {waited:?}"
    );
    assert!(
        !try_lock(&w.biz, &name).await,
        "the holder's lock is still the holder's (the evaluator did not release what it never took)"
    );
}
