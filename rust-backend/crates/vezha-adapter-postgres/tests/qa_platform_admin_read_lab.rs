//! VEZHA-29 S-RAW-9 QA: the LAB of decision D9, on a shape of the platform the QA brief names (`QASRAW9_ACCOUNTS` accounts, default 3,000 for the
//! tier; the lab of the record runs 150,000 with 20,000 clusters, 60,000 servers and 100,000 licences): every list the platform administrator
//! reads, every sort in both directions, the first page and a deep one, unfiltered and filtered, the OLD statement's text (copied from
//! `4ddce98b`, as the developer's plan test copies it) against the typed statement the repository sends, alternated, p50 / p95 of the
//! database's own `Execution Time`; the END-TO-END time of the customers pages; the ANSWERS compared (the key of every row, the ids where the key
//! is unique); a twelve-call steady state on one connection (a generic plan may replace the custom one after the fifth execution of a prepared
//! statement, which the inlined `EXPLAIN` of the plan test never meets). `QASRAW9_INDEXES=1` adds the three indexes of the proposal
//! (`clusters(owner_id)`, `servers(cluster_id)`, `licenses(customer_id)`); `QASRAW9_CLUSTERS_ALL=1` runs the (quadratic) list of all clusters once.
//! Nothing is asserted about a clock. Database tier (`#[ignore]`d).
mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::QueryableByName;
use diesel::sql_types::Text;
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use serde_json::Value;
use uuid::Uuid;
use vezha_adapter_postgres::{
    PgPlatformAdminRead, clusters_statement, customers_count_statement, servers_statement,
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

/// Two statements, alternating their runs (old, new, old, new ..) so that the drift of a shared host reaches both alike.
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

// ---- the QA lab ----------------------------------------------------------------------------------------------------------------------

fn accounts() -> usize {
    std::env::var("QASRAW9_ACCOUNTS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3_000)
}

fn runs() -> usize {
    std::env::var("QASRAW9_RUNS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3)
}

/// The platform of the QA lab: N accounts, N * 2/15 clusters (owned by a twelfth of the accounts, one whale owning a thirteenth of them), N * 2/5
/// servers, N * 2/3 licences (a thirtieth of them the whale's, one in twenty deleted, one in thirty paused), an assignment on two servers in
/// three, an incident and an alert rule on every fifth cluster. At N = 150,000: 20,000 clusters, 60,000 servers, 100,000 licences.
async fn grow(conn: &mut AsyncPgConnection, n: usize) {
    let (c, s, l) = (n * 2 / 15, n * 2 / 5, n * 2 / 3);
    let owners = (n / 12).max(2);
    conn.batch_execute(&format!(
        "INSERT INTO app_users (id, email, password, name, is_admin, created_at, license_level) \
           SELECT md5('u'||i)::uuid, 'u'||i||'@lab.test', 'x', 'User '||i, i % 997 = 0, \
                  '2025-01-01 00:00:00+00'::timestamptz + (i * interval '37 seconds'), \
                  (ARRAY['Total','Free','Level360','Level720'])[1 + i % 4] \
             FROM generate_series(1, {n}) AS i; \
         UPDATE app_users SET deleted_at = created_at + interval '1 day' WHERE (hashtext(email) % 50) = 0; \
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds, created_at) \
           SELECT md5('c'||i)::uuid, md5('u'||(CASE WHEN i <= {c} / 13 THEN 1 ELSE 2 + (i % {owners}) END))::uuid, 'cluster '||i, 120, \
                  '2025-06-01 00:00:00+00'::timestamptz + (i * interval '11 seconds') \
             FROM generate_series(1, {c}) AS i; \
         INSERT INTO servers (id, cluster_id, name, created_at, hostname, os, alias) \
           SELECT md5('s'||i)::uuid, md5('c'||(1 + (i * 7) % {c}))::uuid, 'srv-'||i, '2025-07-01 00:00:00+00'::timestamptz + (i * interval '5 seconds'), 'h'||i, 'linux', \
                  CASE WHEN i % 3 = 0 THEN 'alias '||i END \
             FROM generate_series(1, {s}) AS i; \
         INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id, created_at, deleted_at, paused_at) \
           SELECT md5('l'||i)::uuid, md5('u'||(CASE WHEN i <= {l} / 30 THEN 1 ELSE 1 + (i * 7) % {n} END))::uuid, (ARRAY['Level360','360','Level720','Total'])[1 + i % 4], \
                  CURRENT_DATE - 100, 12, CURRENT_DATE + 100, md5('u1')::uuid, '2025-08-01 00:00:00+00'::timestamptz + (i * interval '3 seconds'), \
                  CASE WHEN i % 20 = 0 THEN now() END, CASE WHEN i % 30 = 0 THEN now() END \
             FROM generate_series(1, {l}) AS i; \
         INSERT INTO server_license_assignments (id, server_id, license_id, activates_at, created_at) \
           SELECT md5('a'||i)::uuid, md5('s'||i)::uuid, md5('l'||(1 + i % {l}))::uuid, CURRENT_DATE - 50, '2025-09-01 00:00:00+00'::timestamptz + (i * interval '2 seconds') \
             FROM generate_series(1, {s}) AS i WHERE i % 3 <> 0; \
         INSERT INTO incidents (id, cluster_id, title, created_at, started_at) \
           SELECT md5('n'||i)::uuid, md5('c'||i)::uuid, 'incident '||i, '2025-10-01 00:00:00+00'::timestamptz + (i * interval '4 seconds'), '2025-10-01 00:00:00+00'::timestamptz \
             FROM generate_series(1, {c}, 5) AS i; \
         INSERT INTO alert_rules (id, user_id, cluster_id, metric_key, comparator, warn_enabled, warn_threshold, crit_enabled, crit_threshold) \
           SELECT md5('r'||i)::uuid, md5('u1')::uuid, md5('c'||i)::uuid, 'cpu.total', '>', true, 70, true, 90 \
             FROM generate_series(1, {c}, 5) AS i; \
         ANALYZE"
    ))
    .await
    .expect("grow the platform");
}

#[derive(QueryableByName)]
struct IdRow {
    #[diesel(sql_type = diesel::sql_types::Uuid)]
    id: Uuid,
}

#[derive(QueryableByName)]
struct CountsRow {
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    cluster_count: i64,
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    server_count: i64,
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    license_count: i64,
}

fn ms(since: std::time::Instant) -> f64 {
    since.elapsed().as_secs_f64() * 1000.0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_lab_every_list_every_sort_old_text_against_new() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create_migrated().await;
    let mut conn = db.connection().await;
    let n = accounts();
    grow(&mut conn, n).await;
    conn.batch_execute(EXPLAIN_FUNCTION)
        .await
        .expect("the helper");
    if std::env::var("QASRAW9_INDEXES").is_ok() {
        // the three indexes of the proposal (a migration of S-RAW-1, owner decision)
        conn.batch_execute(
            "CREATE INDEX qa_clusters_owner ON clusters (owner_id); CREATE INDEX qa_servers_cluster ON servers (cluster_id); \
             CREATE INDEX qa_licenses_customer ON licenses (customer_id); ANALYZE",
        )
        .await
        .expect("the proposed indexes");
        eprintln!("qa sraw9 lab: WITH the three proposed indexes");
    }
    let runs = runs();
    let port = PgPlatformAdminRead::new(db.pool(4));
    eprintln!("qa sraw9 lab: {n} accounts, {runs} runs");

    // 1. the customers page, six sorts, both directions, the first page and a deep one: END TO END, old statement against the port's call,
    //    and the answers compared (the sort key of every row, and the ids where the key is unique)
    let sorts = [
        (
            "createdAt",
            CustomerSortField::CreatedAt,
            "u.created_at",
            true,
        ),
        ("email", CustomerSortField::Email, "u.email", true),
        ("name", CustomerSortField::Name, "u.name", true),
        (
            "clusterCount",
            CustomerSortField::ClusterCount,
            "cluster_count",
            false,
        ),
        (
            "serverCount",
            CustomerSortField::ServerCount,
            "server_count",
            false,
        ),
        (
            "licenseCount",
            CustomerSortField::LicenseCount,
            "license_count",
            false,
        ),
    ];
    let deep = (n as i64 / 2).max(100) / 50 * 50;
    for (label, field, col, unique) in sorts {
        for (dir_label, direction, dir) in [
            ("asc", SortDirection::Asc, "ASC"),
            ("desc", SortDirection::Desc, "DESC"),
        ] {
            for (at_label, offset) in [("page 1", 0_i64), ("deep", deep)] {
                for search in [None, Some("User 14")] {
                    if search.is_some() && offset != 0 {
                        continue;
                    }
                    let old_sql = old_customers_data(col, dir, search, 50, offset);
                    let query = CustomerPageQuery {
                        offset,
                        ..page(field, direction, search)
                    };
                    // the answers
                    let old_ids: Vec<Uuid> =
                        diesel::sql_query(format!("SELECT id FROM ({old_sql}) q"))
                            .load::<IdRow>(&mut conn)
                            .await
                            .expect("old ids")
                            .into_iter()
                            .map(|r| r.id)
                            .collect();
                    let old_counts: Vec<(i64, i64, i64)> = diesel::sql_query(format!(
                        "SELECT cluster_count, server_count, license_count FROM ({old_sql}) q"
                    ))
                    .load::<CountsRow>(&mut conn)
                    .await
                    .expect("old counts")
                    .into_iter()
                    .map(|r| (r.cluster_count, r.server_count, r.license_count))
                    .collect();
                    let new_rows = port.list_customers(&query).await.expect("the new page");
                    let new_ids: Vec<Uuid> = new_rows.iter().map(|r| r.id).collect();
                    let new_counts: Vec<(i64, i64, i64)> = new_rows
                        .iter()
                        .map(|r| (r.cluster_count, r.server_count, r.license_count))
                        .collect();
                    let same_rows = if unique {
                        old_ids == new_ids
                    } else {
                        let key = |c: &(i64, i64, i64)| match field {
                            CustomerSortField::ClusterCount => c.0,
                            CustomerSortField::ServerCount => c.1,
                            _ => c.2,
                        };
                        old_counts.iter().map(key).collect::<Vec<_>>()
                            == new_counts.iter().map(key).collect::<Vec<_>>()
                    };
                    // the timings
                    let (mut old_ms, mut new_ms) = (Vec::new(), Vec::new());
                    for _ in 0..runs {
                        let at = std::time::Instant::now();
                        conn.batch_execute(&old_sql).await.expect("the old page");
                        old_ms.push(ms(at));
                        let at = std::time::Instant::now();
                        port.list_customers(&query).await.expect("the new page");
                        new_ms.push(ms(at));
                    }
                    old_ms.sort_by(|a, b| a.partial_cmp(b).expect("a number"));
                    new_ms.sort_by(|a, b| a.partial_cmp(b).expect("a number"));
                    eprintln!(
                        "qa sraw9 lab | customers {label} {dir_label} {at_label}{} | rows {} | same {same_rows} | old p50 {:.1} p95 {:.1} | new p50 {:.1} p95 {:.1}",
                        search.map_or(String::new(), |s| format!(" search={s:?}")),
                        new_ids.len(),
                        percentile(&old_ms, 0.5),
                        percentile(&old_ms, 0.95),
                        percentile(&new_ms, 0.5),
                        percentile(&new_ms, 0.95),
                    );
                    assert!(
                        same_rows,
                        "customers {label} {dir_label} {at_label}: the pages differ"
                    );
                    assert_eq!(old_ids.len(), new_ids.len());
                }
            }
        }
    }

    // 2. the counts
    for search in [None, Some("User 14"), Some("1")] {
        let (old, new) = measure_pair(
            &mut conn,
            &old_customers_count(search),
            &inline(
                &customers_count_statement(&CustomerFilter {
                    search: search.map(str::to_string),
                    ..CustomerFilter::default()
                })
                .expect("a statement"),
            ),
            runs,
        )
        .await;
        eprintln!(
            "qa sraw9 lab | customers count search={search:?} | old p50 {:.1} p95 {:.1} blocks {} | new p50 {:.1} p95 {:.1} blocks {}",
            old.1, old.2, old.0.blocks, new.1, new.2, new.0.blocks
        );
    }

    // 3. the clusters of one owner (the whale, an ordinary owner)
    for (label, user) in [("whale u1", "u1"), ("ordinary u7", "u7"), ("none u5", "u5")] {
        let owner: Uuid = text(
            &mut conn,
            &format!("SELECT md5('{user}')::uuid::text AS text"),
        )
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
        eprintln!(
            "qa sraw9 lab | clusters of {label} | old p50 {:.1} p95 {:.1} blocks {} seq {:?} | new p50 {:.1} p95 {:.1} blocks {} seq {:?}",
            old.1,
            old.2,
            old.0.blocks,
            old.0.sequential,
            new.1,
            new.2,
            new.0.blocks,
            new.0.sequential
        );
    }

    // 4. the servers list: all six orders, unfiltered and for the whale's owner
    let orders = [
        (
            ServerSortKey::Name,
            SortDirection::Asc,
            "ORDER BY COALESCE(s.alias, s.name) ASC, s.name ASC, s.id ASC",
        ),
        (
            ServerSortKey::Name,
            SortDirection::Desc,
            "ORDER BY COALESCE(s.alias, s.name) DESC, s.name ASC, s.id ASC",
        ),
        (
            ServerSortKey::Customer,
            SortDirection::Asc,
            "ORDER BY u.email ASC, COALESCE(s.alias, s.name) ASC, s.name ASC, s.id ASC",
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
        (
            ServerSortKey::Cluster,
            SortDirection::Desc,
            "ORDER BY c.name DESC, COALESCE(s.alias, s.name) ASC, s.name ASC, s.id ASC",
        ),
    ];
    let whale: Uuid = text(&mut conn, "SELECT md5('u1')::uuid::text AS text")
        .await
        .parse()
        .expect("a uuid");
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
        eprintln!(
            "qa sraw9 lab | servers {key:?} {direction:?} | old p50 {:.1} p95 {:.1} blocks {} | new p50 {:.1} p95 {:.1} blocks {} | seq old {:?} new {:?}",
            old.1,
            old.2,
            old.0.blocks,
            new.1,
            new.2,
            new.0.blocks,
            old.0.sequential,
            new.0.sequential
        );
        let old_filtered = format!(
            "SELECT s.id, s.name, s.alias, s.hostname, s.os, s.cluster_id, s.platform_paused, s.ip_stick_mode, s.pinned_ip, s.ingest_mode, s.created_at, \
             c.name AS cluster_name, c.owner_id, u.email AS owner_email \
             FROM servers s JOIN clusters c ON c.id = s.cluster_id JOIN app_users u ON u.id = c.owner_id WHERE c.owner_id = '{whale}' {order}"
        );
        let (old, new) = measure_pair(
            &mut conn,
            &old_filtered,
            &inline(&servers_statement(
                AdminServerFilter {
                    owner: Some(whale),
                    cluster: None,
                },
                ServerSort { key, direction },
            )),
            runs,
        )
        .await;
        eprintln!(
            "qa sraw9 lab | servers of the whale {key:?} {direction:?} | old p50 {:.1} p95 {:.1} | new p50 {:.1} p95 {:.1}",
            old.1, old.2, new.1, new.2
        );
    }

    // 5. the dashboard's group by
    let group = "SELECT app_users.license_level, count(servers.id) FROM servers INNER JOIN clusters ON (clusters.id = servers.cluster_id) \
                 INNER JOIN app_users ON (app_users.id = clusters.owner_id) GROUP BY app_users.license_level";
    let (old, new) = measure_pair(&mut conn, OLD_DASHBOARD_GROUP, group, runs).await;
    eprintln!(
        "qa sraw9 lab | dashboard servers by licence | old p50 {:.1} p95 {:.1} | new p50 {:.1} p95 {:.1}",
        old.1, old.2, new.1, new.2
    );

    // 6. steady state: the same call twelve times on one connection (diesel-async keeps the prepared statement, so the server may switch to a
    //    GENERIC plan after the fifth execution; the tokio-postgres client of the old routes prepared afresh each time): the times by run
    //    (S-RAW-9b: on a pool carrying the mode the repositories' pools carry, `plan_cache_mode = force_custom_plan` of S-RAW-2c; the same
    //    servers list on a bare pool is the control after the loop)
    let production_mode = vezha_adapter_postgres::PlanCacheMode::ForceCustomPlan;
    let one = PgPlatformAdminRead::new(
        vezha_adapter_postgres::PgPool::build(&db.config(1).with_plan_cache_mode(production_mode))
            .expect("a pool"),
    );
    for (label, query) in [
        (
            "createdAt desc page 1",
            page(CustomerSortField::CreatedAt, SortDirection::Desc, None),
        ),
        (
            "search",
            page(
                CustomerSortField::CreatedAt,
                SortDirection::Desc,
                Some("User 14"),
            ),
        ),
        (
            "email asc deep",
            CustomerPageQuery {
                offset: deep,
                ..page(CustomerSortField::Email, SortDirection::Asc, None)
            },
        ),
        (
            "clusterCount desc page 1",
            page(CustomerSortField::ClusterCount, SortDirection::Desc, None),
        ),
        (
            "serverCount asc deep",
            CustomerPageQuery {
                offset: deep,
                ..page(CustomerSortField::ServerCount, SortDirection::Asc, None)
            },
        ),
        (
            "licenseCount desc search",
            page(
                CustomerSortField::LicenseCount,
                SortDirection::Desc,
                Some("User 14"),
            ),
        ),
    ] {
        let mut series = Vec::new();
        for _ in 0..12 {
            let at = std::time::Instant::now();
            one.list_customers(&query).await.expect("the page");
            series.push(format!("{:.0}", ms(at)));
        }
        eprintln!(
            "qa sraw9 lab | steady state {label} | ms by run: {}",
            series.join(" ")
        );
    }
    let mut series = Vec::new();
    for _ in 0..12 {
        let at = std::time::Instant::now();
        one.list_servers(AdminServerFilter::default(), ServerSort::default())
            .await
            .expect("the servers");
        series.push(format!("{:.0}", ms(at)));
    }
    eprintln!(
        "qa sraw9 lab | steady state servers name asc | ms by run: {}",
        series.join(" ")
    );
    // the control: the same list on a pool that sends no mode (the S-RAW-9 QA's F-1: from the sixth call the assignments read is planned
    // generic and takes 10 times as long)
    let bare = PgPlatformAdminRead::new(db.pool(1));
    let mut series = Vec::new();
    for _ in 0..12 {
        let at = std::time::Instant::now();
        bare.list_servers(AdminServerFilter::default(), ServerSort::default())
            .await
            .expect("the servers");
        series.push(format!("{:.0}", ms(at)));
    }
    eprintln!(
        "qa sraw9 lab | steady state servers name asc, BARE pool (control) | ms by run: {}",
        series.join(" ")
    );

    // 7. the clusters list of ALL owners, once each (quadratic: three correlated counts per cluster on tables with no index on the column)
    if std::env::var("QASRAW9_CLUSTERS_ALL").is_ok() {
        conn.batch_execute("SET statement_timeout = '600s'")
            .await
            .expect("a bound");
        let old = explain(&mut conn, OLD_CLUSTERS_ALL).await;
        let new = explain(&mut conn, &inline(&clusters_statement(None))).await;
        eprintln!(
            "qa sraw9 lab | clusters ALL ({} clusters) | old {:.0} ms blocks {} | new {:.0} ms blocks {}",
            n * 2 / 15,
            old.millis,
            old.blocks,
            new.millis,
            new.blocks
        );
        // and through the port, on a pool with the production statement bound of the repositories (15 s: `REPOSITORY_STATEMENT_TIMEOUT`;
        // the in-tree pool the old route used has none): what the route answers is the port's error when the statement is cut
        let bounded = PgPlatformAdminRead::new(
            vezha_adapter_postgres::PgPool::build(
                &db.config(2)
                    .with_plan_cache_mode(production_mode)
                    .with_statement_timeout(std::time::Duration::from_secs(15)),
            )
            .expect("a pool"),
        );
        let at = std::time::Instant::now();
        let answer = bounded.list_clusters(None).await;
        eprintln!(
            "qa sraw9 lab | clusters ALL through the port with the 15 s bound | {} after {:.0} ms",
            match &answer {
                Ok(rows) => format!("{} rows", rows.len()),
                Err(e) => format!("ERROR {e}"),
            },
            ms(at)
        );
        // the bulkhead: the port reads on the DIRECTORY pool (8 connections in production, 3 s acquire bound) that every tenant's access check
        // and the health probe also use. Eight admin lists of all clusters at once hold all eight for their whole run: what does the probe say?
        let shared = vezha_adapter_postgres::PgPool::build(
            &db.config(8)
                .with_plan_cache_mode(production_mode)
                .with_statement_timeout(std::time::Duration::from_secs(15)),
        )
        .expect("a pool");
        let admin = std::sync::Arc::new(PgPlatformAdminRead::new(shared.clone()));
        let mut slow = Vec::new();
        for _ in 0..8 {
            let admin = admin.clone();
            slow.push(tokio::spawn(async move {
                admin.list_clusters(None).await.is_ok()
            }));
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let at = std::time::Instant::now();
        let probe = admin.ping().await;
        eprintln!(
            "qa sraw9 lab | health probe while 8 lists of all clusters run on the directory pool | {} after {:.0} ms",
            match &probe {
                Ok(()) => "ok".to_string(),
                Err(e) => format!("ERROR {e}"),
            },
            ms(at)
        );
        for task in slow {
            let _ = task.await;
        }
    }
}
