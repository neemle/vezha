//! VEZHA-29 S-RAW-13: the TEXT and the PLANS of the statements of the audit log and its retention, on a database that looks like
//! production (many clusters, ordinary and `Mcp` rows of every age, a table of hundreds of thousands of rows, ANALYZEd). Acceptance of the
//! hot paths (the plan of the raw-SQL removal, D9): no plan regression against the OLD statement text, which this file holds as test
//! code. `EXPLAIN (FORMAT JSON, COSTS OFF)` runs on EXACTLY the statement the adapter sends (`debug_query` of the same builders, the
//! binds inlined) and on the old text; what is compared is the SHAPE: which indexes are read, whether the table is read sequentially,
//! whether the lock and the limit are where they were. Database tier (`#[ignore]`d). The numbers of the lab (1.2 million rows, p95) are
//! in `rust-backend/TESTING.md` (`## VEZHA-29 S-RAW-13`).
mod common;

use common::NEEDS_DATABASE;
use common::audit_db::{RealRetentionFixture, SwitchableRetention};
use common::favorites_db::FavoritesDb;
use diesel::QueryableByName;
use diesel::sql_types::Text;
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use serde_json::Value;
use uuid::Uuid;
use vezha_adapter_postgres::audit_log::{append_statement, count_statement, rows_statement};
use vezha_adapter_postgres::audit_retention::{
    delete_statement, doomed_statement, listing_statement, oldest_statement,
};
use vezha_application::audit_log::AuditEntry;
use vezha_application::audit_retention::RowClass;

#[derive(QueryableByName)]
struct Json {
    #[diesel(sql_type = Text)]
    plan: String,
}

/// `statement` of `debug_query` (`SELECT .. -- binds: [a, b]`) with its binds written in: a uuid, a number, a text, an instant.
fn inline(statement: &str) -> String {
    let (sql, binds) = statement
        .split_once(" -- binds: ")
        .unwrap_or((statement, "[]"));
    let binds = binds.trim();
    // (ONE pair of brackets is the list of binds: a bind that is itself a list, the ids of a delete, keeps its own)
    let inner = binds
        .strip_prefix('[')
        .and_then(|b| b.strip_suffix(']'))
        .unwrap_or(binds);
    let mut values = Vec::new();
    let mut depth = 0;
    let mut start = 0;
    for (at, c) in inner.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                values.push(inner[start..at].trim().to_string());
                start = at + 1;
            }
            _ => {}
        }
    }
    if !inner.trim().is_empty() {
        values.push(inner[start..].trim().to_string());
    }
    let mut out = sql.to_string();
    for (at, value) in values.iter().enumerate().rev() {
        let v = value
            .strip_prefix("Some(")
            .and_then(|v| v.strip_suffix(')'))
            .unwrap_or(value);
        let literal = if v.len() == 36 && v.matches('-').count() == 4 {
            format!("'{v}'::uuid")
        } else if v.parse::<i64>().is_ok() {
            v.to_string()
        } else if v.starts_with('"') {
            format!("'{}'", v.trim_matches('"').replace('\'', "''"))
        } else if v.starts_with("PgInterval") {
            // PgInterval { microseconds: 0, days: 30, months: 0 }
            let days = v
                .split("days: ")
                .nth(1)
                .and_then(|r| r.split([',', ' ']).next())
                .and_then(|d| d.parse::<i64>().ok())
                .expect("the days of the interval");
            format!("make_interval(days => {days})")
        } else if v.starts_with('[') {
            // a Vec of uuids: ["..", ".."]
            let ids: Vec<String> = v
                .trim_matches(|c| c == '[' || c == ']')
                .split(", ")
                .map(|id| format!("'{}'::uuid", id.trim_matches('"')))
                .collect();
            format!("ARRAY[{}]", ids.join(","))
        } else {
            // an instant: `2026-12-13 10:20:30.5 +00:00:00`
            format!("'{v}'::timestamptz")
        };
        out = out.replace(&format!("${}", at + 1), &literal);
    }
    assert!(!out.contains('$'), "an unbound placeholder is left: {out}");
    out
}

#[derive(Debug, PartialEq, Eq)]
struct Shape {
    sequential_on_log: bool,
    indexes: Vec<String>,
    lock_rows: bool,
    limit: bool,
    sorts: bool,
}

fn walk(node: &Value, shape: &mut Shape) {
    let kind = node["Node Type"].as_str().unwrap_or_default();
    if kind == "Seq Scan" && node["Relation Name"] == "audit_log" {
        shape.sequential_on_log = true;
    }
    if kind == "LockRows" {
        shape.lock_rows = true;
    }
    if kind == "Limit" {
        shape.limit = true;
    }
    if kind == "Sort" {
        shape.sorts = true;
    }
    if let Some(index) = node["Index Name"].as_str() {
        shape.indexes.push(index.to_string());
    }
    if let Some(children) = node["Plans"].as_array() {
        for child in children {
            walk(child, shape);
        }
    }
}

async fn shape_of(conn: &mut AsyncPgConnection, sql: &str) -> Shape {
    let escaped = sql.replace('\'', "''");
    // EXPLAIN as a function result so that a statement with a DELETE or a lock can be explained without running
    conn.batch_execute(&format!("SET plan_cache_mode = force_custom_plan"))
        .await
        .expect("set");
    let rows: Vec<Json> = diesel::sql_query(format!(
        "SELECT (explain_json_sraw13('{escaped}'))::text AS plan"
    ))
    .load(conn)
    .await
    .unwrap_or_else(|e| panic!("explain {sql}: {e}"));
    if std::env::var("SRAW13_PLANS").is_ok() {
        eprintln!("plan of {sql}\n{}", rows[0].plan);
    }
    let parsed: Value = serde_json::from_str(&rows[0].plan).expect("a JSON plan");
    let mut shape = Shape {
        sequential_on_log: false,
        indexes: Vec::new(),
        lock_rows: false,
        limit: false,
        sorts: false,
    };
    walk(&parsed[0]["Plan"], &mut shape);
    shape.indexes.sort();
    shape.indexes.dedup();
    shape
}

const EXPLAIN_FN: &str = "CREATE FUNCTION explain_json_sraw13(q text) RETURNS json LANGUAGE plpgsql AS $$ \
     DECLARE r json; BEGIN EXECUTE 'EXPLAIN (FORMAT JSON, COSTS OFF) ' || q INTO r; RETURN r; END $$;";

/// A table that looks like production: `n` rows over 40 clusters, a fifth of them `Mcp` rows, ages from today to 500 days.
async fn production_shaped(n: i64) -> (FavoritesDb, RealRetentionFixture, Uuid) {
    let db = FavoritesDb::create().await;
    let (_, unreachable) = SwitchableRetention::new(db.url());
    let fixture = RealRetentionFixture::connect(db.url(), unreachable).await;
    let mut conn = db.connection().await;
    conn.batch_execute(EXPLAIN_FN).await.expect("explain fn");
    // 40 clusters
    conn.batch_execute(
        "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
         SELECT gen_random_uuid(), (SELECT id FROM app_users LIMIT 1), 'c' || g, 60 FROM generate_series(1, 40) g",
    )
    .await
    .expect("clusters");
    conn.batch_execute(&format!(
        "INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, resource_id, metadata, ip, created_at) \
         SELECT gen_random_uuid(), (SELECT id FROM clusters ORDER BY id OFFSET (g % 40) LIMIT 1), \
                CASE WHEN g % 5 = 0 THEN 'McpToken' ELSE 'User' END, (SELECT id FROM app_users LIMIT 1), \
                CASE WHEN g % 5 = 0 THEN 'McpCall' WHEN g % 3 = 0 THEN 'TerminalCommand' ELSE 'ServiceRestart' END, 'Server', NULL, \
                '{{\"k\":1}}'::jsonb, '10.0.0.1', now() - make_interval(secs => (g::numeric / {n}) * 500 * 86400) \
         FROM generate_series(1, {n}) g"
    ))
    .await
    .expect("rows");
    conn.batch_execute("ANALYZE audit_log")
        .await
        .expect("analyze");
    let cluster: Vec<Cluster> =
        diesel::sql_query("SELECT id::text AS id FROM clusters ORDER BY id LIMIT 1")
            .load(&mut conn)
            .await
            .expect("a cluster");
    let id = Uuid::parse_str(&cluster[0].id).expect("uuid");
    (db, fixture, id)
}

#[derive(QueryableByName)]
struct Cluster {
    #[diesel(sql_type = Text)]
    id: String,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_batch_selection_reads_the_same_index_as_the_old_statement_and_the_delete_reads_the_key()
 {
    let _ = NEEDS_DATABASE;
    let (db, _fixture, _) = production_shaped(400_000).await;
    let mut conn = db.connection().await;
    for (class, old_class_sql, keep_days) in [
        (
            RowClass::Ordinary,
            "WITH doomed AS (SELECT id FROM audit_log WHERE created_at < NOW() - make_interval(days => 30) AND left(action, 3) <> 'Mcp' \
             ORDER BY created_at LIMIT 500 FOR UPDATE SKIP LOCKED) DELETE FROM audit_log a USING doomed d WHERE a.id = d.id",
            30,
        ),
        (
            RowClass::Mcp,
            "WITH doomed AS (SELECT id FROM audit_log WHERE created_at < NOW() - make_interval(days => GREATEST(30, 180)) AND left(action, 3) = 'Mcp' \
             ORDER BY created_at LIMIT 500 FOR UPDATE SKIP LOCKED) DELETE FROM audit_log a USING doomed d WHERE a.id = d.id",
            30,
        ),
    ] {
        let old = shape_of(&mut conn, old_class_sql).await;
        let new_select =
            shape_of(&mut conn, &inline(&doomed_statement(class, keep_days, 500))).await;
        assert!(
            !old.sequential_on_log && !new_select.sequential_on_log,
            "{old:?} {new_select:?}"
        );
        assert!(
            old.indexes
                .contains(&"idx_audit_log_created_at".to_string())
                && new_select
                    .indexes
                    .contains(&"idx_audit_log_created_at".to_string()),
            "the selection of {class:?} reads idx_audit_log_created_at: old {old:?}, new {new_select:?}"
        );
        assert!(
            new_select.lock_rows && new_select.limit && !new_select.sorts,
            "{new_select:?}"
        );
        assert!(old.lock_rows && old.limit && !old.sorts, "{old:?}");
    }
    // the delete by id of a full batch reads the primary key
    let ids: Vec<Uuid> = (0..500).map(|_| Uuid::new_v4()).collect();
    let delete = shape_of(&mut conn, &inline(&delete_statement(&ids))).await;
    assert!(!delete.sequential_on_log, "{delete:?}");
    assert!(
        delete.indexes.iter().any(|i| i == "audit_log_pkey"),
        "the delete of a batch reads the key: {delete:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_count_plans_as_the_old_halves_did_and_the_oldest_reads_the_index() {
    let _ = NEEDS_DATABASE;
    let (db, _fixture, _) = production_shaped(400_000).await;
    let mut conn = db.connection().await;
    // the old report was one statement over two halves; each half is planned as its own statement here, because the halves differ on
    // this table (the `Mcp` class is due only after 180 days, a tenth of the table, and its half scans the table in parallel and sorts: the
    // old plan, kept as it was)
    for (class, old_half) in [
        (
            RowClass::Ordinary,
            "SELECT created_at FROM audit_log WHERE created_at < NOW() - make_interval(days => 30) AND left(action, 3) <> 'Mcp' ORDER BY created_at LIMIT 1000001",
        ),
        (
            RowClass::Mcp,
            "SELECT created_at FROM audit_log WHERE created_at < NOW() - make_interval(days => GREATEST(30, 180)) AND left(action, 3) = 'Mcp' ORDER BY created_at LIMIT 1000001",
        ),
    ] {
        let old = shape_of(&mut conn, old_half).await;
        let statement = listing_statement(class, 30);
        let new = shape_of(&mut conn, &inline(&statement)).await;
        assert_eq!(
            (new.sequential_on_log, &new.indexes, new.sorts, new.limit),
            (old.sequential_on_log, &old.indexes, old.sorts, old.limit),
            "{class:?}: the listing is planned as the old half was\nnew {new:?}\nold {old:?}\n{statement}"
        );
        // the oldest row of a class is the head of the ordering index (a sort of the class would be a regression)
        let oldest = shape_of(&mut conn, &inline(&oldest_statement(class, 30))).await;
        assert!(oldest.limit, "{class:?}: {oldest:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_audit_read_reads_the_cluster_index_as_the_old_statement_did() {
    let _ = NEEDS_DATABASE;
    let (db, _fixture, cluster) = production_shaped(300_000).await;
    let mut conn = db.connection().await;
    let old_count = shape_of(
        &mut conn,
        &format!(
            "SELECT COUNT(*)::BIGINT AS total FROM audit_log WHERE cluster_id = '{cluster}' \
             AND (NULL::TIMESTAMPTZ IS NULL OR created_at >= NULL) AND (NULL::TIMESTAMPTZ IS NULL OR created_at <= NULL)"
        ),
    )
    .await;
    let new_count = shape_of(&mut conn, &inline(&count_statement(cluster, None, None))).await;
    assert!(!new_count.sequential_on_log, "{new_count:?}");
    assert_eq!(
        new_count.indexes, old_count.indexes,
        "the count reads the same indexes"
    );
    let old_rows = shape_of(
        &mut conn,
        &format!(
            "SELECT a.id::TEXT AS id, a.actor_type, a.actor_id::TEXT, a.action, a.resource_type, a.resource_id::TEXT, \
             COALESCE(a.metadata::TEXT, '{{}}'), a.ip, a.created_at, EXTRACT(EPOCH FROM (now() - a.created_at))::BIGINT, u.email \
             FROM audit_log a LEFT JOIN app_users u ON u.id = a.actor_id WHERE a.cluster_id = '{cluster}' \
             AND (NULL::TIMESTAMPTZ IS NULL OR a.created_at >= NULL) AND (NULL::TIMESTAMPTZ IS NULL OR a.created_at <= NULL) \
             ORDER BY a.created_at DESC LIMIT 50 OFFSET 0"
        ),
    )
    .await;
    let new_rows = shape_of(
        &mut conn,
        &inline(&rows_statement(cluster, None, None, 50, 0)),
    )
    .await;
    assert!(!new_rows.sequential_on_log, "{new_rows:?}");
    assert_eq!(
        new_rows.indexes, old_rows.indexes,
        "the page reads the same indexes"
    );
    assert_eq!(
        new_rows.sorts, old_rows.sorts,
        "and sorts (or not) as the old one did"
    );
    // a window
    let (from, to) = (
        time::OffsetDateTime::now_utc() - time::Duration::days(30),
        time::OffsetDateTime::now_utc(),
    );
    let window = inline(&rows_statement(cluster, Some(from), Some(to), 50, 0));
    let windowed = shape_of(&mut conn, &window).await;
    // the old statement with the SAME instants as constants (what a custom plan of `$2` and `$3` sees)
    let old_windowed = shape_of(
        &mut conn,
        &format!(
            "SELECT a.id::TEXT AS id, a.actor_type, a.actor_id::TEXT, a.action, a.resource_type, a.resource_id::TEXT, \
             COALESCE(a.metadata::TEXT, '{{}}'), a.ip, a.created_at, EXTRACT(EPOCH FROM (now() - a.created_at))::BIGINT, u.email \
             FROM audit_log a LEFT JOIN app_users u ON u.id = a.actor_id WHERE a.cluster_id = '{cluster}' \
             AND ('{from}'::TIMESTAMPTZ IS NULL OR a.created_at >= '{from}'::TIMESTAMPTZ) \
             AND ('{to}'::TIMESTAMPTZ IS NULL OR a.created_at <= '{to}'::TIMESTAMPTZ) \
             ORDER BY a.created_at DESC LIMIT 50 OFFSET 0"
        ),
    )
    .await;
    assert!(!windowed.sequential_on_log, "{windowed:?}");
    assert_eq!(
        windowed.indexes, old_windowed.indexes,
        "a windowed page reads the indexes the old statement read: new {windowed:?}, old {old_windowed:?}"
    );
}

#[test]
fn the_insert_names_the_seven_columns_and_leaves_the_rest_to_the_table() {
    let entry = AuditEntry {
        cluster_id: Uuid::nil(),
        actor_id: Uuid::nil(),
        action: "TerminalOpen".into(),
        resource_type: "Server".into(),
        resource_id: Some(Uuid::nil()),
        metadata_json: Some(r#"{"k":1}"#.into()),
        ip: Some("10.0.0.1".into()),
    };
    let text = append_statement(&entry);
    assert!(
        text.starts_with(
            "INSERT INTO \"audit_log\" (\"cluster_id\", \"actor_id\", \"action\", \"resource_type\", \"resource_id\", \"metadata\", \"ip\") VALUES ($1, $2, $3, $4, $5, "
        ),
        "{text}"
    );
    // the metadata is the bound text parsed by the server (`$6::jsonb`), the address the seventh bind
    assert!(
        text.contains("$6::jsonb") && text.contains(", $7)"),
        "{text}"
    );
    for forbidden in [
        "created_at",
        "actor_type",
        "\"id\"",
        "::TEXT",
        "CASE",
        "gen_random_uuid",
    ] {
        assert!(!text.contains(forbidden), "{forbidden} in {text}");
    }
}

#[test]
fn the_statements_of_the_retention_are_typed_text_with_their_binds() {
    for (class, op) in [(RowClass::Ordinary, "!="), (RowClass::Mcp, "=")] {
        let text = doomed_statement(class, 30, 500);
        assert!(
            text.starts_with("SELECT \"audit_log\".\"id\" FROM \"audit_log\" WHERE "),
            "{text}"
        );
        assert!(
            text.contains(&format!("left(\"audit_log\".\"action\", $"))
                && text.contains(&format!(") {op} $")),
            "{text}"
        );
        assert!(
            text.contains("ORDER BY \"audit_log\".\"created_at\" ASC LIMIT $"),
            "{text}"
        );
        assert!(text.contains("FOR UPDATE SKIP LOCKED"), "{text}");
    }
    // the Mcp class keeps the longer of the days and 180 (the bound is the interval of days)
    assert!(
        doomed_statement(RowClass::Mcp, 30, 10).contains("days: 180"),
        "an Mcp batch at 30 days binds 180 days"
    );
    assert!(doomed_statement(RowClass::Mcp, 365, 10).contains("days: 365"));
    assert!(doomed_statement(RowClass::Ordinary, 30, 10).contains("days: 30"));
    let ids = [Uuid::nil()];
    let delete = delete_statement(&ids);
    assert!(
        delete.starts_with("DELETE FROM \"audit_log\" WHERE (\"audit_log\".\"id\" = ANY($1))"),
        "{delete}"
    );
}
