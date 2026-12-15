//! VEZHA-29 S-RAW-9: the QUERY PLANS of the heavy reads of the platform administrator's lists, the typed DSL's text against the text the routes
//! sent before the move (`http/platform_admin_lists.rs` of `4ddce98b`, copied here as constants with their parameters inlined), on a database
//! that looks like a platform that has grown: `SRAW9_ACCOUNTS` accounts (default 3,000; the lab of the record runs 150,000) with two clusters,
//! three servers and two licences each, an incident and an alert rule on every fifth cluster. `EXPLAIN (ANALYZE, BUFFERS)` runs on EXACTLY the
//! statement the repository sends (the adapter's `*_statement` functions render the same builders' text and binds).
//!
//! What is asserted is DETERMINISTIC and about the plan, never about a clock: the page of the customers list evaluates its three counts for the
//! accounts it returns and never for the table (so its cost does not grow with the platform), and the typed statements use the indexes the
//! old ones used. The timings (p50 / p95 of `Execution Time` over repeated runs, old text against new) and the blocks are PRINTED, and go to
//! the record (`rust-backend/TESTING.md`, `## VEZHA-29 S-RAW-9`): decision D9 judges them on a 4-CPU lab.
//!
//! Database tier (`#[ignore]`d). `SRAW9_RUNS` sets the repetitions of the measurement (default 5).
mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::QueryableByName;
use diesel::sql_types::Text;
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use serde_json::Value;
use uuid::Uuid;
use vezha_adapter_postgres::{
    PgPlatformAdminRead, clusters_statement, customers_count_statement, customers_page_statement,
    customers_ranked_statement, owner_counts_statements, servers_statement,
};
use vezha_application::platform_admin_read::PlatformAdminRead;
use vezha_application::platform_admin_read::{
    AdminServerFilter, CustomerFilter, CustomerPageQuery, CustomerSortField, ServerSort,
    ServerSortKey, SortDirection,
};

#[derive(QueryableByName)]
struct One {
    #[diesel(sql_type = Text)]
    text: String,
}

async fn text(conn: &mut AsyncPgConnection, sql: &str) -> String {
    let rows: Vec<One> = diesel::sql_query(sql).load(conn).await.expect(sql);
    rows.into_iter().next().map(|r| r.text).unwrap_or_default()
}

/// `$n` of a statement filled with the bound values `debug_query` lists (`SELECT .. -- binds: [a, b]`): a uuid, a text, a number or a bool.
fn inline(statement: &str) -> String {
    let (sql, binds) = statement
        .split_once(" -- binds: ")
        .expect("a statement with its binds");
    let binds = binds
        .trim()
        .strip_prefix('[')
        .and_then(|b| b.strip_suffix(']'))
        .expect("a list of binds");
    let binds: Vec<String> = binds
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
            } else if let Some(text) = b.strip_prefix('"').and_then(|b| b.strip_suffix('"')) {
                format!("'{text}'")
            } else if b == "true" || b == "false" {
                b.to_string()
            } else {
                assert!(
                    b.parse::<i64>().is_ok(),
                    "a bound value that is neither a uuid, a text, a bool nor a number: {b}"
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

#[derive(Debug, Default)]
struct Plan {
    sequential: Vec<String>,
    indexes: Vec<String>,
    blocks: u64,
    millis: f64,
    /// `Actual Loops` of every SubPlan node (the correlated counts of the customers page).
    subplan_loops: u64,
}

fn walk(node: &Value, plan: &mut Plan) {
    if node["Node Type"] == "Seq Scan"
        && let Some(relation) = node["Relation Name"].as_str()
    {
        plan.sequential.push(relation.to_string());
    }
    if let Some(index) = node["Index Name"].as_str() {
        plan.indexes.push(index.to_string());
    }
    if node["Parent Relationship"] == "SubPlan" {
        plan.subplan_loops += node["Actual Loops"].as_u64().unwrap_or(0);
    }
    if let Some(children) = node["Plans"].as_array() {
        for child in children {
            walk(child, plan);
        }
    }
}

const EXPLAIN_FUNCTION: &str = "CREATE FUNCTION explain_json(q text) RETURNS text LANGUAGE plpgsql AS $f$ \
    DECLARE r json; BEGIN EXECUTE 'EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) ' || q INTO r; RETURN r::text; END $f$";

async fn explain(conn: &mut AsyncPgConnection, sql: &str) -> Plan {
    let escaped = sql.replace('\'', "''");
    let json = text(conn, &format!("SELECT explain_json('{escaped}') AS text")).await;
    let parsed: Value = serde_json::from_str(&json).expect("a JSON plan");
    let top = &parsed[0];
    let mut plan = Plan {
        blocks: top["Plan"]["Shared Hit Blocks"].as_u64().unwrap_or(0)
            + top["Plan"]["Shared Read Blocks"].as_u64().unwrap_or(0),
        millis: top["Execution Time"].as_f64().unwrap_or(f64::MAX),
        ..Plan::default()
    };
    walk(&top["Plan"], &mut plan);
    plan.indexes.sort();
    plan.indexes.dedup();
    plan.sequential.sort();
    plan.sequential.dedup();
    plan
}

/// The percentile of a sorted run of timings.
fn percentile(sorted: &[f64], p: f64) -> f64 {
    let at = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[at.min(sorted.len() - 1)]
}

/// Runs `sql` `runs` times (after one warm-up) and answers the last plan with the p50 and p95 of the execution times.
async fn measure(conn: &mut AsyncPgConnection, sql: &str, runs: usize) -> (Plan, f64, f64) {
    let _ = explain(conn, sql).await;
    let mut times = Vec::new();
    let mut last = Plan::default();
    for _ in 0..runs {
        last = explain(conn, sql).await;
        times.push(last.millis);
    }
    times.sort_by(|a, b| a.partial_cmp(b).expect("a number"));
    let (p50, p95) = (percentile(&times, 0.5), percentile(&times, 0.95));
    (last, p50, p95)
}

/// [`measure`] for two statements, alternating their runs (old, new, old, new ..) so that the drift of a shared host reaches both alike.
async fn measure_pair(
    conn: &mut AsyncPgConnection,
    old: &str,
    new: &str,
    runs: usize,
) -> ((Plan, f64, f64), (Plan, f64, f64)) {
    let _ = explain(conn, old).await;
    let _ = explain(conn, new).await;
    let (mut old_times, mut new_times) = (Vec::new(), Vec::new());
    let (mut old_last, mut new_last) = (Plan::default(), Plan::default());
    for _ in 0..runs {
        old_last = explain(conn, old).await;
        old_times.push(old_last.millis);
        new_last = explain(conn, new).await;
        new_times.push(new_last.millis);
    }
    for times in [&mut old_times, &mut new_times] {
        times.sort_by(|a, b| a.partial_cmp(b).expect("a number"));
    }
    (
        (
            old_last,
            percentile(&old_times, 0.5),
            percentile(&old_times, 0.95),
        ),
        (
            new_last,
            percentile(&new_times, 0.5),
            percentile(&new_times, 0.95),
        ),
    )
}

fn accounts() -> usize {
    std::env::var("SRAW9_ACCOUNTS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3_000)
}

fn runs() -> usize {
    std::env::var("SRAW9_RUNS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5)
}

/// The platform: ids are `md5`-derived uuids so that a re-run is the same data.
async fn grow(conn: &mut AsyncPgConnection, n: usize) {
    conn.batch_execute(&format!(
        "INSERT INTO app_users (id, email, password, name, is_admin, created_at, license_level) \
           SELECT md5('u'||i)::uuid, 'u'||i||'@lab.test', 'x', 'User '||i, i % 997 = 0, \
                  '2025-01-01 00:00:00+00'::timestamptz + (i * interval '37 seconds'), \
                  (ARRAY['Total','Free','Level360','Level720'])[1 + i % 4] \
             FROM generate_series(1, {n}) AS i; \
         UPDATE app_users SET deleted_at = created_at + interval '1 day' WHERE (hashtext(email) % 50) = 0; \
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds, created_at) \
           SELECT md5('c'||i||'/'||j)::uuid, md5('u'||i)::uuid, 'cluster '||i||'/'||j, 120, '2025-06-01 00:00:00+00'::timestamptz + (i * interval '11 seconds') \
             FROM generate_series(1, {n}) AS i, generate_series(1, 1 + i % 3) AS j; \
         INSERT INTO servers (id, cluster_id, name, created_at, hostname, os, alias) \
           SELECT md5('s'||i||'/'||k)::uuid, md5('c'||i||'/1')::uuid, 'srv-'||i||'-'||k, '2025-07-01 00:00:00+00'::timestamptz + (i * interval '5 seconds'), 'h'||i, 'linux', \
                  CASE WHEN k = 2 THEN 'alias '||i END \
             FROM generate_series(1, {n}) AS i, generate_series(1, 1 + i % 4) AS k; \
         INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id, created_at) \
           SELECT md5('l'||i||'/'||m)::uuid, md5('u'||i)::uuid, (ARRAY['Level360','360','Level720','Total'])[1 + m % 4], \
                  CURRENT_DATE - 100, 12, CURRENT_DATE + 100, md5('u1')::uuid, '2025-08-01 00:00:00+00'::timestamptz + (i * interval '3 seconds') \
             FROM generate_series(1, {n}) AS i, generate_series(1, 1 + i % 3) AS m; \
         INSERT INTO server_license_assignments (id, server_id, license_id, activates_at, created_at) \
           SELECT md5('a'||i)::uuid, md5('s'||i||'/1')::uuid, md5('l'||i||'/1')::uuid, CURRENT_DATE - 50, '2025-09-01 00:00:00+00'::timestamptz + (i * interval '2 seconds') \
             FROM generate_series(1, {n}) AS i; \
         INSERT INTO incidents (id, cluster_id, title, created_at, started_at) \
           SELECT md5('n'||i)::uuid, md5('c'||i||'/1')::uuid, 'incident '||i, '2025-10-01 00:00:00+00'::timestamptz + (i * interval '4 seconds'), '2025-10-01 00:00:00+00'::timestamptz \
             FROM generate_series(1, {n}, 5) AS i; \
         INSERT INTO alert_rules (id, user_id, cluster_id, metric_key, comparator, warn_enabled, warn_threshold, crit_enabled, crit_threshold) \
           SELECT md5('r'||i)::uuid, md5('u'||i)::uuid, md5('c'||i||'/1')::uuid, 'cpu.total', '>', true, 70, true, 90 \
             FROM generate_series(1, {n}, 5) AS i; \
         ANALYZE"
    ))
    .await
    .expect("grow the platform");
}

// ---- the statements as the routes sent them before the move (`platform_admin_lists.rs` of 4ddce98b), parameters inlined ----

fn old_customers_data(
    col: &str,
    dir: &str,
    search: Option<&str>,
    limit: i64,
    offset: i64,
) -> String {
    let search = search.map_or("NULL::TEXT".to_string(), |s| format!("'{s}'::TEXT"));
    format!(
        "SELECT u.id, u.email, u.name, u.is_admin, u.created_at, u.blocked_at, u.deleted_at, \
                COALESCE(cc.cnt, 0) AS cluster_count, COALESCE(sc.cnt, 0) AS server_count, COALESCE(lc.cnt, 0) AS license_count, \
                0::BIGINT AS active_ssh_sessions, 0::BIGINT AS active_vnc_sessions \
         FROM app_users u \
         LEFT JOIN (SELECT owner_id, COUNT(*)::BIGINT AS cnt FROM clusters GROUP BY owner_id) cc ON cc.owner_id = u.id \
         LEFT JOIN (SELECT cl.owner_id, COUNT(*)::BIGINT AS cnt FROM servers sv JOIN clusters cl ON cl.id = sv.cluster_id GROUP BY cl.owner_id) sc ON sc.owner_id = u.id \
         LEFT JOIN (SELECT customer_id, COUNT(*)::BIGINT AS cnt FROM licenses WHERE deleted_at IS NULL GROUP BY customer_id) lc ON lc.customer_id = u.id \
         WHERE ({search} IS NULL OR u.email ILIKE '%' || {search} || '%' OR u.name ILIKE '%' || {search} || '%') \
           AND (NULL::TIMESTAMPTZ IS NULL OR u.created_at >= NULL) AND (NULL::TIMESTAMPTZ IS NULL OR u.created_at <= NULL) AND u.deleted_at IS NULL \
         ORDER BY {col} {dir} LIMIT {limit} OFFSET {offset}"
    )
}

fn old_customers_count(search: Option<&str>) -> String {
    let search = search.map_or("NULL::TEXT".to_string(), |s| format!("'{s}'::TEXT"));
    format!(
        "SELECT COUNT(*)::BIGINT AS total FROM app_users u \
         WHERE ({search} IS NULL OR u.email ILIKE '%' || {search} || '%' OR u.name ILIKE '%' || {search} || '%') \
           AND (NULL::TIMESTAMPTZ IS NULL OR u.created_at >= NULL) AND (NULL::TIMESTAMPTZ IS NULL OR u.created_at <= NULL) AND u.deleted_at IS NULL"
    )
}

const OLD_CLUSTERS_ALL: &str = "SELECT c.id, c.owner_id, c.name, c.offline_threshold_seconds, c.created_at, c.selected_charts_json, u.email AS owner_email, u.name AS customer_name, \
     (SELECT COUNT(*) FROM servers s WHERE s.cluster_id = c.id) AS server_count, \
     (SELECT COUNT(*) FROM licenses l WHERE l.customer_id = c.owner_id AND l.is_active = true AND l.paused_at IS NULL AND l.cancelled_at IS NULL AND l.deleted_at IS NULL) AS active_license_count, \
     (SELECT COUNT(*) FROM alert_rules ar WHERE ar.cluster_id = c.id) AS alert_count \
     FROM clusters c JOIN app_users u ON u.id = c.owner_id ORDER BY c.name ASC";

fn old_clusters_owner(owner: Uuid) -> String {
    OLD_CLUSTERS_ALL.replace(
        "ORDER BY c.name ASC",
        &format!("WHERE c.owner_id = '{owner}' ORDER BY c.name ASC"),
    )
}

fn old_servers(order_by: &str) -> String {
    format!(
        "SELECT s.id, s.name, s.alias, s.hostname, s.os, s.cluster_id, s.platform_paused, s.ip_stick_mode, s.pinned_ip, s.ingest_mode, s.created_at, \
         c.name AS cluster_name, c.owner_id, u.email AS owner_email \
         FROM servers s JOIN clusters c ON c.id = s.cluster_id JOIN app_users u ON u.id = c.owner_id {order_by}"
    )
}

const OLD_DASHBOARD_GROUP: &str = "SELECT COALESCE(u.license_level, 'Free') AS license_level, COUNT(s.id)::BIGINT AS server_count \
     FROM servers s JOIN clusters c ON c.id = s.cluster_id JOIN app_users u ON u.id = c.owner_id GROUP BY COALESCE(u.license_level, 'Free')";

fn page(
    sort: CustomerSortField,
    direction: SortDirection,
    search: Option<&str>,
) -> CustomerPageQuery {
    CustomerPageQuery {
        filter: CustomerFilter {
            search: search.map(str::to_string),
            from: None,
            to: None,
            include_deleted: false,
        },
        sort,
        direction,
        limit: 50,
        offset: 0,
    }
}

struct Row {
    label: String,
    old: (Plan, f64, f64),
    new: (Plan, f64, f64),
}

fn report(rows: &[Row]) {
    eprintln!(
        "qa sraw9 plans ({} accounts, {} runs): label | old p50 / p95 ms, blocks, seq scans | new p50 / p95 ms, blocks, seq scans, indexes",
        accounts(),
        runs()
    );
    for r in rows {
        eprintln!(
            "qa sraw9 plans | {} | old {:.2} / {:.2} ms, {} blocks, seq {:?} | new {:.2} / {:.2} ms, {} blocks, seq {:?}, idx {:?}",
            r.label,
            r.old.1,
            r.old.2,
            r.old.0.blocks,
            r.old.0.sequential,
            r.new.1,
            r.new.2,
            r.new.0.blocks,
            r.new.0.sequential,
            r.new.0.indexes
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_typed_statements_read_the_indexes_the_old_ones_read_and_the_page_does_not_scan_the_table()
 {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create_migrated().await;
    let mut conn = db.connection().await;
    grow(&mut conn, accounts()).await;
    conn.batch_execute(EXPLAIN_FUNCTION)
        .await
        .expect("the helper");
    let runs = runs();
    let mut rows: Vec<Row> = Vec::new();

    // the customers page, by every sort, descending (the front end's default is `createdAt` descending), END TO END: the old statement as one
    // `batch_execute` (the whole answer is read), the port's call as it is (a page statement, or the grouped counts, and the three counts of
    // the page). The typed twin of the derived tables would be a correlated subselect per row, which reads `clusters`, `servers` and
    // `licenses` once per ROW (the baseline has no index on their owner columns): the page is made from grouped reads instead
    let port = PgPlatformAdminRead::new(db.pool(4));
    let sorts = [
        ("createdAt", CustomerSortField::CreatedAt, "u.created_at"),
        ("email", CustomerSortField::Email, "u.email"),
        ("name", CustomerSortField::Name, "u.name"),
        (
            "clusterCount",
            CustomerSortField::ClusterCount,
            "cluster_count",
        ),
        (
            "serverCount",
            CustomerSortField::ServerCount,
            "server_count",
        ),
        (
            "licenseCount",
            CustomerSortField::LicenseCount,
            "license_count",
        ),
    ];
    let mut cases: Vec<(String, CustomerSortField, String, Option<&str>)> = sorts
        .iter()
        .map(|(l, f, c)| {
            (
                format!("customers page sort={l} desc"),
                *f,
                c.to_string(),
                None,
            )
        })
        .collect();
    cases.push((
        "customers page search".into(),
        CustomerSortField::CreatedAt,
        "u.created_at".into(),
        Some("User 1"),
    ));
    for (label, field, col, search) in cases {
        let old_sql = old_customers_data(&col, "DESC", search, 50, 0);
        let query = page(field, SortDirection::Desc, search);
        let (mut old_ms, mut new_ms) = (Vec::new(), Vec::new());
        // one warm-up of each, then the runs, alternating
        conn.batch_execute(&old_sql).await.expect("the old page");
        port.list_customers(&query).await.expect("the new page");
        for _ in 0..runs {
            let at = std::time::Instant::now();
            conn.batch_execute(&old_sql).await.expect("the old page");
            old_ms.push(at.elapsed().as_secs_f64() * 1000.0);
            let at = std::time::Instant::now();
            let rows = port.list_customers(&query).await.expect("the new page");
            new_ms.push(at.elapsed().as_secs_f64() * 1000.0);
            assert_eq!(rows.len(), 50);
        }
        old_ms.sort_by(|a, b| a.partial_cmp(b).expect("a number"));
        new_ms.sort_by(|a, b| a.partial_cmp(b).expect("a number"));
        eprintln!(
            "qa sraw9 plans | {label} | end to end | old p50 {:.1} / p95 {:.1} ms | new p50 {:.1} / p95 {:.1} ms",
            percentile(&old_ms, 0.5),
            percentile(&old_ms, 0.95),
            percentile(&new_ms, 0.5),
            percentile(&new_ms, 0.95)
        );
    }
    // the default page's own statement reads `app_users` only (no counts inside it: they are the three grouped reads of the page)
    let page_plan = measure(
        &mut conn,
        &inline(
            &customers_page_statement(&page(
                CustomerSortField::CreatedAt,
                SortDirection::Desc,
                None,
            ))
            .expect("a statement"),
        ),
        runs,
    )
    .await;
    assert_eq!(
        page_plan.0.sequential,
        vec!["app_users".to_string()],
        "the page statement reads the account table alone: {:?}",
        page_plan.0
    );
    assert_eq!(page_plan.0.subplan_loops, 0, "{:?}", page_plan.0);
    let (old, new) = measure_pair(
        &mut conn,
        &old_customers_count(None),
        &inline(&customers_count_statement(&CustomerFilter::default()).expect("a statement")),
        runs,
    )
    .await;
    rows.push(Row {
        label: "customers count".into(),
        old,
        new,
    });

    // the clusters list: all, and one owner
    // The list of ALL clusters (no owner filter) is the old statement unchanged: three correlated counts per cluster over tables that have
    // no index on the column they correlate on, so it reads `servers`, `licenses` and `alert_rules` once per CLUSTER: 14 to 20 seconds
    // for 6,000 clusters (measured: TESTING.md), quadratic. That is a finding about the platform, not a change of this slice, and it
    // would run for hours at the lab's scale: it is measured only when `SRAW9_CLUSTERS_ALL` is set.
    if std::env::var("SRAW9_CLUSTERS_ALL").is_ok() {
        let old = measure(&mut conn, OLD_CLUSTERS_ALL, runs).await;
        let new = measure(&mut conn, &inline(&clusters_statement(None)), runs).await;
        rows.push(Row {
            label: "clusters all".into(),
            old,
            new,
        });
    }
    let owner: Uuid = text(&mut conn, "SELECT md5('u7')::uuid::text AS text")
        .await
        .parse()
        .expect("a uuid");
    let (old, new) = measure_pair(
        &mut conn,
        &old_clusters_owner(owner),
        &inline(&clusters_statement(Some(owner))),
        runs,
    )
    .await;
    // (the typed text is the old text: the same three correlated counts; same plan shape, asserted)
    assert_eq!(
        new.0.sequential, old.0.sequential,
        "the clusters statement of one owner reads the tables the old one read"
    );
    rows.push(Row {
        label: "clusters one owner".into(),
        old,
        new,
    });

    // the servers list, the three keys ascending and descending (the old text has the order constants)
    let orders = [
        (
            ServerSortKey::Name,
            SortDirection::Asc,
            "ORDER BY COALESCE(s.alias, s.name) ASC, s.name ASC, s.id ASC",
        ),
        (
            ServerSortKey::Customer,
            SortDirection::Desc,
            "ORDER BY u.email DESC, COALESCE(s.alias, s.name) ASC, s.name ASC, s.id ASC",
        ),
        (
            ServerSortKey::Cluster,
            SortDirection::Asc,
            "ORDER BY c.name ASC, COALESCE(s.alias, s.name) ASC, s.name ASC, s.id ASC",
        ),
    ];
    for (key, direction, order) in orders {
        let (old, new) = measure_pair(
            &mut conn,
            &old_servers(order),
            &inline(&servers_statement(
                AdminServerFilter::default(),
                ServerSort { key, direction },
            )),
            runs,
        )
        .await;
        rows.push(Row {
            label: format!("servers {key:?} {direction:?}"),
            old,
            new,
        });
    }

    // the dashboard's group by
    let group = "SELECT app_users.license_level, count(servers.id) FROM servers INNER JOIN clusters ON (clusters.id = servers.cluster_id) \
                 INNER JOIN app_users ON (app_users.id = clusters.owner_id) GROUP BY app_users.license_level";
    let (old, new) = measure_pair(&mut conn, OLD_DASHBOARD_GROUP, group, runs).await;
    rows.push(Row {
        label: "dashboard servers by licence".into(),
        old,
        new,
    });

    report(&rows);
}

// ---------------------------------------------------------------------------------------------------------------------------------
// VEZHA-29 S-RAW-9b: the count sorts rank through the migration-defined views, the indexes of the migrations are what the reads probe
// ---------------------------------------------------------------------------------------------------------------------------------

fn page_of(sort: CustomerSortField, direction: SortDirection) -> CustomerPageQuery {
    page(sort, direction, None)
}

/// The three count sorts and the own-column sorts, as TEXT (no database): the statement of a count sort ranks through the view of that
/// count and groups nothing itself (the aggregate is inside the view, evaluated BEFORE the join: the shape of the old statement's derived
/// table, which beat every typed twin that groups after the join, measured in `## VEZHA-29 S-RAW-9b`), ends with the account's id, and the
/// page counts of the other two read the views too. The own-column sorts that can tie (`createdAt`, `name`) end with the id; the unique
/// `email` needs none.
#[test]
fn the_count_sorts_rank_through_the_views_and_group_nothing_and_every_sort_ends_with_the_id() {
    for (sort, view) in [
        (CustomerSortField::ClusterCount, "vezha_cluster_counts"),
        (CustomerSortField::ServerCount, "vezha_server_counts"),
        (CustomerSortField::LicenseCount, "vezha_license_counts"),
    ] {
        for direction in [SortDirection::Asc, SortDirection::Desc] {
            let text = customers_ranked_statement(&page_of(sort, direction))
                .expect("a statement")
                .expect("a count sort has a ranked statement");
            assert!(
                text.contains(&format!("LEFT OUTER JOIN \"{view}\"")),
                "{sort:?}: ranks through {view}: {text}"
            );
            assert!(
                !text.contains("GROUP BY") && !text.contains("count("),
                "{sort:?}: the aggregate is the view's, the statement groups nothing: {text}"
            );
            assert!(
                text.contains("\"app_users\".\"id\" ASC"),
                "{sort:?}: the order ends with the account's id: {text}"
            );
            for table in ["\"clusters\"", "\"servers\"", "\"licenses\""] {
                assert!(
                    !text.contains(&format!("FROM {table}"))
                        && !text.contains(&format!("JOIN {table}")),
                    "{sort:?}: no child table is named by the page statement: {text}"
                );
            }
        }
    }
    for sort in [
        CustomerSortField::CreatedAt,
        CustomerSortField::Name,
        CustomerSortField::Email,
    ] {
        assert!(
            customers_ranked_statement(&page_of(sort, SortDirection::Asc))
                .expect("a statement")
                .is_none(),
            "{sort:?} is not a count sort"
        );
        for direction in [SortDirection::Asc, SortDirection::Desc] {
            let text = customers_page_statement(&page_of(sort, direction)).expect("a statement");
            let ends_with_id = text.contains("\"app_users\".\"id\" ASC");
            assert_eq!(
                ends_with_id,
                sort != CustomerSortField::Email,
                "{sort:?} {direction:?}: createdAt and name end with the id (a tie must not move between pages), email is unique: {text}"
            );
        }
    }
    for statement in owner_counts_statements(&[Uuid::nil()]) {
        assert!(
            statement.contains("vezha_") && !statement.contains("GROUP BY"),
            "the counts of a page read the views: {statement}"
        );
    }
}

/// `$1` of a statement whose one bound value is a list of uuids, filled with it (`debug_query` prints `-- binds: [[a, b]]`).
fn inline_uuid_list(statement: &str) -> String {
    let (sql, binds) = statement
        .split_once(" -- binds: ")
        .expect("a statement with its binds");
    let ids: Vec<&str> = binds
        .split(|c: char| !(c.is_ascii_hexdigit() || c == '-'))
        .filter(|t| t.len() == 36)
        .collect();
    assert!(
        !ids.is_empty() && sql.contains("$1") && !sql.contains("$2"),
        "{statement}"
    );
    let list = ids
        .iter()
        .map(|id| format!("'{id}'"))
        .collect::<Vec<_>>()
        .join(", ");
    sql.replace("$1", &format!("ARRAY[{list}]::uuid[]"))
}

/// **F-2 and F-4 of the S-RAW-9 QA, as plans.** With sequential scans made as expensive as the planner can (`enable_seqscan = off`, the typed
/// `set_config` on the session: the plan then uses an index whenever one exists for the predicate, so the test does not depend on how big the
/// tables are), the counts of a page of accounts probe `clusters(owner_id)`, `servers(cluster_id)` and `licenses(customer_id)`, and the
/// clusters list (one owner and all of them) probes the indexes of the migrations 11 to 14 for its three correlated counts. Without
/// the migration of an index its probe is a sequential scan and the test is red: killed by a business set without any of
/// `00000000000011` to `00000000000014`. On the default settings the ranked page statements of the three count sorts have no correlated
/// subplan and read nothing but the account table and the child tables of their count (the aggregate is the view's).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_page_counts_and_the_clusters_lists_probe_the_indexes_of_the_migrations() {
    use diesel::{ExpressionMethods, QueryDsl};
    use vezha_adapter_postgres::functions::set_config;
    use vezha_adapter_postgres::schema::{app_users, clusters};
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create_migrated().await;
    let mut conn = db.connection().await;
    grow(&mut conn, accounts()).await;
    conn.batch_execute(EXPLAIN_FUNCTION)
        .await
        .expect("the helper");

    // the ranked pages, default settings: no per-row subplan, nothing but the account table and the child table of the count is scanned
    for (sort, tables) in [
        (
            CustomerSortField::ClusterCount,
            vec!["app_users", "clusters"],
        ),
        (
            CustomerSortField::ServerCount,
            vec!["app_users", "clusters", "servers"],
        ),
        (
            CustomerSortField::LicenseCount,
            vec!["app_users", "licenses"],
        ),
    ] {
        for direction in [SortDirection::Asc, SortDirection::Desc] {
            let text = customers_ranked_statement(&page_of(sort, direction))
                .expect("a statement")
                .expect("ranked");
            let (plan, _, _) = measure(&mut conn, &inline(&text), 1).await;
            assert_eq!(plan.subplan_loops, 0, "{sort:?} {direction:?}: {plan:?}");
            for seq in &plan.sequential {
                assert!(
                    tables.contains(&seq.as_str()),
                    "{sort:?} {direction:?} scans {seq}: {plan:?}"
                );
            }
        }
    }

    // the probes
    diesel::select(set_config("enable_seqscan", "off", false))
        .execute(&mut conn)
        .await
        .expect("the planner setting of the session");
    let ids: Vec<Uuid> = app_users::table
        .select(app_users::id)
        .order(app_users::id.asc())
        .limit(5)
        .load(&mut conn)
        .await
        .expect("five accounts");
    let owner: Uuid = clusters::table
        .select(clusters::owner_id)
        .order(clusters::id.asc())
        .first(&mut conn)
        .await
        .expect("an owner");
    let [by_clusters, by_servers, by_licences] = owner_counts_statements(&ids);
    for (label, statement, wanted) in [
        ("page clusters", by_clusters, vec!["idx_clusters_owner_id"]),
        (
            "page servers",
            by_servers,
            vec!["idx_clusters_owner_id", "idx_servers_cluster_id"],
        ),
        (
            "page licences",
            by_licences,
            vec!["idx_licenses_customer_id"],
        ),
    ] {
        let (plan, _, _) = measure(&mut conn, &inline_uuid_list(&statement), 1).await;
        for index in &wanted {
            assert!(
                plan.indexes.iter().any(|i| i == index),
                "{label}: the plan probes {index}: {plan:?}"
            );
        }
        assert!(
            plan.sequential.is_empty(),
            "{label}: no sequential scan when the indexes exist: {plan:?}"
        );
    }
    let counts = |plan: &Plan| {
        [
            "idx_servers_cluster_id",
            "idx_licenses_customer_id",
            "idx_alert_rules_cluster_id",
        ]
        .iter()
        .all(|index| plan.indexes.iter().any(|i| i == index))
    };
    let (one, _, _) = measure(&mut conn, &inline(&clusters_statement(Some(owner))), 1).await;
    assert!(
        counts(&one) && one.indexes.iter().any(|i| i == "idx_clusters_owner_id"),
        "the clusters of one owner: the owner's rows and the three correlated counts probe indexes: {one:?}"
    );
    let (all, _, _) = measure(&mut conn, &inline(&clusters_statement(None)), 1).await;
    assert!(
        counts(&all),
        "the list of every cluster: its three correlated counts probe indexes: {all:?}"
    );
}
