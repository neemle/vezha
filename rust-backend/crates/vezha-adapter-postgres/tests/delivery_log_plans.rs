//! VEZHA-208 S7d-1: the QUERY PLANS of the two new reads of the delivery log (`last_per_channel`, `list_cluster`) on a real database, with a
//! table that looks like production: many clusters, many channels, hundreds of thousands of rows, and the hostile shape (another cluster's
//! rows that name this cluster's channel, the newest rows of the table). `EXPLAIN (ANALYZE, BUFFERS)` runs on EXACTLY the statement the
//! repository sends (the adapter's `last_per_channel_statement` and `cluster_page_statement` render the same builders' text and binds), and
//! the plan must read the index and a number of blocks that does not depend on the size of the table. Database tier (`#[ignore]`d).
//!
//! The test table is 600 thousand rows so it runs in seconds; `rust-backend/TESTING.md` (`## VEZHA-208 S7d-1`) records the measurement on
//! 5 million rows.
mod common;

use common::NEEDS_DATABASE;
use common::channels_db::{RealChannelFixture, channels};
use common::favorites_db::FavoritesDb;
use diesel::QueryableByName;
use diesel::sql_types::Text;
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use serde_json::Value;
use uuid::Uuid;
use vezha_adapter_postgres::{cluster_page_statement, last_per_channel_statement};
use vezha_application::testing::ChannelFixture;
use vezha_application::{DeliveryLog, LogCursor};

#[derive(QueryableByName)]
struct One {
    #[diesel(sql_type = Text)]
    text: String,
}

async fn text(conn: &mut AsyncPgConnection, sql: &str) -> String {
    let rows: Vec<One> = diesel::sql_query(sql).load(conn).await.expect(sql);
    rows.into_iter().next().map(|r| r.text).unwrap_or_default()
}

/// `$n` of a statement filled with the bound values `debug_query` lists (`SELECT .. -- binds: [a, b]`): a uuid or a number.
fn inline(statement: &str) -> String {
    let (sql, binds) = statement
        .split_once(" -- binds: ")
        .expect("a statement with its binds");
    let binds: Vec<String> = binds
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .split(", ")
        .filter(|b| !b.is_empty())
        .map(|b| {
            let b = b.trim();
            let b = b
                .strip_prefix("Some(")
                .and_then(|b| b.strip_suffix(')'))
                .unwrap_or(b);
            if b.len() == 36 && b.matches('-').count() == 4 {
                format!("'{b}'::uuid")
            } else {
                assert!(
                    b.parse::<i64>().is_ok(),
                    "a bound value that is neither a uuid nor a number: {b}"
                );
                b.to_string()
            }
        })
        .collect();
    let mut out = sql.to_string();
    for (at, value) in binds.iter().enumerate().rev() {
        out = out.replace(&format!("${}", at + 1), value);
    }
    assert!(!out.contains('$'), "an unbound placeholder is left: {out}");
    out
}

/// The facts of a plan: the relations and indexes it reads, whether any node is a sequential scan of the log, the blocks it touched.
#[derive(Debug)]
struct Plan {
    sequential_on_log: bool,
    indexes: Vec<String>,
    blocks: u64,
    millis: f64,
    text: String,
}

fn walk(node: &Value, plan: &mut Plan) {
    let kind = node["Node Type"].as_str().unwrap_or_default();
    if kind == "Seq Scan" && node["Relation Name"] == "notification_deliveries" {
        plan.sequential_on_log = true;
    }
    if let Some(index) = node["Index Name"].as_str() {
        plan.indexes.push(index.to_string());
    }
    if let Some(children) = node["Plans"].as_array() {
        for child in children {
            walk(child, plan);
        }
    }
}

async fn explain(conn: &mut AsyncPgConnection, statement: &str) -> Plan {
    let sql = inline(statement);
    let escaped = sql.replace('\'', "''");
    let json = text(conn, &format!("SELECT explain_json('{escaped}') AS text")).await;
    let parsed: Value = serde_json::from_str(&json).expect("a JSON plan");
    let top = &parsed[0];
    let mut plan = Plan {
        sequential_on_log: false,
        indexes: Vec::new(),
        blocks: top["Plan"]["Shared Hit Blocks"].as_u64().unwrap_or(0)
            + top["Plan"]["Shared Read Blocks"].as_u64().unwrap_or(0),
        millis: top["Execution Time"].as_f64().unwrap_or(f64::MAX),
        text: json,
    };
    walk(&top["Plan"], &mut plan);
    plan.indexes.sort();
    plan.indexes.dedup();
    plan
}

const EXPLAIN_FUNCTION: &str = "CREATE FUNCTION explain_json(q text) RETURNS text LANGUAGE plpgsql AS $f$ \
    DECLARE r json; BEGIN EXECUTE 'EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) ' || q INTO r; RETURN r::text; END $f$";

/// A log like production's: 12 other clusters with 360 000 rows over 600 channels, the cluster under test with 50 channels of 2 000 rows,
/// and, NEWER than all of them, 50 000 rows written for another cluster that name the first channel of the cluster under test.
/// `VEZHA_PLAN_SCALE` (default 1) multiplies the number of rows: 10 is the 5.1 million rows of the measurement in `TESTING.md`.
fn scale() -> u64 {
    std::env::var("VEZHA_PLAN_SCALE")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|s| (1..=100).contains(s))
        .unwrap_or(1)
}

async fn seed(conn: &mut AsyncPgConnection, cluster: Uuid, owner: Uuid) {
    let (mine, others, hostile) = (100_000 * scale(), 360_000 * scale(), 50_000 * scale());
    let sql = format!(
        "{EXPLAIN_FUNCTION};
         INSERT INTO notification_channels (id, user_id, type, config_json, cluster_id, kind, secrets_sealed, created_by)
              SELECT md5('mine' || n)::uuid, NULL, 'webhook', '{{}}', '{cluster}', 'webhook', '{{}}', '{owner}' FROM generate_series(0, 49) n;
         INSERT INTO notification_deliveries (channel_id, cluster_id, message_id, dedupe_key, severity, origin, attempt, outcome, retryable, latency_ms, created_at)
              SELECT md5('mine' || (g % 50))::uuid, '{cluster}', gen_random_uuid(), 'k' || g, 'warning', CASE WHEN g % 7 = 0 THEN 'test' ELSE 'alert' END, 1,
                     CASE WHEN g % 5 = 0 THEN 'timeout' ELSE 'delivered' END, false, g % 900, NOW() - (({mine} * 2 - g) || ' seconds')::interval
                FROM generate_series(1, {mine}) g;
         INSERT INTO notification_deliveries (channel_id, cluster_id, message_id, dedupe_key, severity, origin, attempt, outcome, retryable, latency_ms, created_at)
              SELECT md5('ch' || (g % 600))::uuid, md5('other' || (g % 12))::uuid, gen_random_uuid(), 'k' || g, 'critical', 'alert', 1, 'delivered', false, g % 900,
                     NOW() - (({mine} - g) || ' seconds')::interval
                FROM generate_series(1, {others}) g;
         INSERT INTO notification_deliveries (channel_id, cluster_id, message_id, dedupe_key, severity, origin, attempt, outcome, retryable, latency_ms, created_at)
              SELECT md5('mine' || 0)::uuid, md5('other' || 3)::uuid, gen_random_uuid(), 'k' || g, 'critical', 'alert', 1, 'skipped_missing', false, 0, NOW()
                FROM generate_series(1, {hostile}) g;
         ANALYZE notification_deliveries; ANALYZE notification_channels;"
    );
    conn.batch_execute(&sql).await.expect("the seed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_two_reads_of_the_log_use_an_index_and_read_blocks_that_do_not_depend_on_the_size_of_the_table()
 {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fx = RealChannelFixture::new(&db).await;
    let owner = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let mut conn = db.connection().await;
    seed(&mut conn, cluster, owner).await;
    let rows = text(
        &mut conn,
        "SELECT count(*)::text AS text FROM notification_deliveries",
    )
    .await;
    assert_eq!(rows, (510_000 * scale()).to_string());

    // ---- last_per_channel: correct first, then the plan ----
    let store = channels(&db, 4, 11);
    let last = store.last_per_channel(cluster).await.expect("last");
    assert_eq!(last.len(), 50, "one row per channel of the cluster");
    assert!(
        last.iter().all(|r| r.entry.cluster_id == Some(cluster)),
        "never a row of another cluster, though the NEWEST rows of the table name this cluster's first channel"
    );
    let mut channels_seen: Vec<Uuid> = last.iter().map(|r| r.entry.channel_id).collect();
    channels_seen.sort();
    channels_seen.dedup();
    assert_eq!(channels_seen.len(), 50);
    let plan = explain(&mut conn, &last_per_channel_statement(cluster)).await;
    eprintln!(
        "last_per_channel: {} blocks, {} ms, indexes {:?}",
        plan.blocks, plan.millis, plan.indexes
    );
    assert!(
        !plan.sequential_on_log,
        "a sequential scan of the log: {}",
        plan.text
    );
    assert!(
        plan.indexes
            .contains(&"idx_notification_deliveries_channel_cluster".to_string()),
        "each probe is one entry of the (channel, cluster) index: {:?}",
        plan.indexes
    );
    // the cost is 50 probes and 50 primary-key lookups, not a scan: under a thousand blocks whatever the table holds (and whatever another cluster wrote under this cluster's channel ids)
    assert!(
        plan.blocks < 1_000,
        "last_per_channel read {} blocks: {}",
        plan.blocks,
        plan.text
    );

    // ---- the cluster-wide history ----
    for (label, cursor, channel, limit) in [
        ("newest", LogCursor::Newest, None, 50u32),
        ("older", LogCursor::Before(60_000), None, 50),
        ("newer", LogCursor::After(60_000), None, 50),
        ("oldest page", LogCursor::After(0), None, 50),
        ("a page of 200", LogCursor::Newest, None, 200),
    ] {
        let plan = explain(
            &mut conn,
            &cluster_page_statement(cluster, channel, cursor, limit),
        )
        .await;
        eprintln!(
            "history {label}: {} blocks, {} ms, indexes {:?}",
            plan.blocks, plan.millis, plan.indexes
        );
        assert!(
            !plan.sequential_on_log,
            "{label}: a sequential scan of the log: {}",
            plan.text
        );
        assert!(
            plan.indexes
                .contains(&"idx_notification_deliveries_cluster_id".to_string()),
            "{label}: the page is a range of the cluster's own index: {:?}",
            plan.indexes
        );
        assert!(
            plan.blocks < 600 + u64::from(limit) * 4,
            "{label}: {} blocks for a page of {limit}: {}",
            plan.blocks,
            plan.text
        );
    }
    // one channel of the cluster (its first, the one the foreign rows name): an index, no sequential scan
    let first_channel = last
        .iter()
        .map(|r| r.entry.channel_id)
        .min()
        .expect("a channel");
    let plan = explain(
        &mut conn,
        &cluster_page_statement(cluster, Some(first_channel), LogCursor::Newest, 50),
    )
    .await;
    eprintln!(
        "history of one channel: {} blocks, {} ms, indexes {:?}",
        plan.blocks, plan.millis, plan.indexes
    );
    assert!(!plan.sequential_on_log, "{}", plan.text);
    assert!(!plan.indexes.is_empty());

    // and the answers of the repository are right on this table
    let page = store
        .list_cluster(cluster, None, LogCursor::Newest, 50)
        .await
        .expect("page");
    assert_eq!(page.len(), 50);
    assert!(page.iter().all(|r| r.entry.cluster_id == Some(cluster)));
    assert!(page.windows(2).all(|w| w[0].id > w[1].id));
}

/// QA (S7d-1, F-2): a channel id the statistics list as HOT (about 28 % of the table here: other clusters wrote rows under it, S7b-1 QA
/// F-9) and that has NO row in this cluster. With `cluster_id = $1 AND channel_id = $2 ORDER BY id DESC` the planner multiplies the two
/// shares, believes 50 rows are a few thousand rows away and walks the PRIMARY KEY backwards through the whole table (106 641 blocks and
/// 4.3 s at 5.1 million rows, for a page with nothing in it). The page must read an index entry or two instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_hot_channel_id_with_no_row_in_the_cluster_does_not_walk_the_primary_key() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fx = RealChannelFixture::new(&db).await;
    let owner = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let mut conn = db.connection().await;
    seed(&mut conn, cluster, owner).await;
    let hot = Uuid::from_u128(0xa000_0000_0000_0000_0000_0000_0000_0001);
    let foreign = 250_000 * scale();
    conn.batch_execute(&format!(
        "INSERT INTO notification_channels (id, user_id, type, config_json, cluster_id, kind, secrets_sealed, created_by)
              VALUES ('{hot}', NULL, 'webhook', '{{}}', '{cluster}', 'webhook', '{{}}', '{owner}');
         INSERT INTO notification_deliveries (channel_id, cluster_id, message_id, dedupe_key, severity, origin, attempt, outcome, retryable, latency_ms, created_at)
              SELECT '{hot}', md5('other' || (g % 12))::uuid, gen_random_uuid(), 'k' || g, 'critical', 'alert', 1, 'skipped_missing', false, 0, NOW()
                FROM generate_series(1, {foreign}) g;
         ANALYZE notification_deliveries;"
    ))
    .await
    .expect("the hot channel");
    let store = channels(&db, 4, 11);
    assert!(
        store
            .list_cluster(cluster, Some(hot), LogCursor::Newest, 50)
            .await
            .expect("page")
            .is_empty(),
        "no row of this cluster names the hot channel"
    );
    for (label, cursor) in [
        ("newest", LogCursor::Newest),
        ("older", LogCursor::Before(60_000)),
        ("newer", LogCursor::After(60_000)),
        ("oldest", LogCursor::After(0)),
    ] {
        let plan = explain(
            &mut conn,
            &cluster_page_statement(cluster, Some(hot), cursor, 50),
        )
        .await;
        eprintln!(
            "hot channel, no row here, {label}: {} blocks, {} ms, indexes {:?}",
            plan.blocks, plan.millis, plan.indexes
        );
        assert!(!plan.sequential_on_log, "{label}: {}", plan.text);
        assert!(
            plan.indexes
                .contains(&"idx_notification_deliveries_channel_cluster".to_string())
                && !plan
                    .indexes
                    .contains(&"notification_deliveries_pkey".to_string()),
            "{label}: the page is a range of the (channel, cluster) index, never the primary-key walk: {:?} {}",
            plan.indexes,
            plan.text
        );
        assert!(
            plan.blocks < 100,
            "{label}: {} blocks for a page with no row: {}",
            plan.blocks,
            plan.text
        );
    }
    // the per-channel history of the S7b-2 route has the same form: the same answer (nothing), through the same index
    assert!(
        store
            .list(cluster, hot, None, 50)
            .await
            .expect("the per-channel history")
            .is_empty()
    );
}
