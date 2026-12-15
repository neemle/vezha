//! VEZHA-29 S-RAW-9b QA: the EDGE-DATA differential of the customers list. The OLD statement of the S-RAW-9 parent (`65e46a5b`,
//! `platform_admin_lists.rs`: three derived tables joined to the accounts, `ORDER BY {col} {dir} LIMIT OFFSET`, no tie break) against the
//! repository's call (the three views of migration 10, a ranking over `(id, count)` pairs, the page's rows read by id), on data built to
//! break the views: a whale owner, accounts with no cluster, clusters with no server, servers in several clusters, licences deleted /
//! expired / paused / cancelled / inactive, deleted and blocked accounts, and TIES in every sort key (five names, six creation instants,
//! equal counts). Run twice: with the four indexes of the migrations 11 to 14 and without them. The results must agree with the old
//! statement on the sort key of every row and on the counts of every id, and be a total order (ties in id order) that does not move when
//! the indexes do. Database tier (`#[ignore]`d).
mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::QueryableByName;
use diesel::sql_types::{BigInt, Text, Uuid as SqlUuid};
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use std::collections::HashMap;
use uuid::Uuid;
use vezha_adapter_postgres::PgPlatformAdminRead;
use vezha_application::platform_admin_read::{
    CustomerFilter, CustomerPageQuery, CustomerSortField, PlatformAdminRead, SortDirection,
};

#[derive(QueryableByName, Debug, Clone)]
struct OldRow {
    #[diesel(sql_type = SqlUuid)]
    id: Uuid,
    #[diesel(sql_type = Text)]
    name: String,
    #[diesel(sql_type = Text)]
    email: String,
    #[diesel(sql_type = Text)]
    created: String,
    #[diesel(sql_type = BigInt)]
    cluster_count: i64,
    #[diesel(sql_type = BigInt)]
    server_count: i64,
    #[diesel(sql_type = BigInt)]
    license_count: i64,
}

fn lit(s: Option<&str>) -> String {
    s.map_or("NULL::TEXT".to_string(), |s| {
        format!("'{}'::TEXT", s.replace('\'', "''"))
    })
}

/// The data statement of the parent, word for word (`list_admin_customers_db`, `65e46a5b`), the parameters inlined, wrapped to read the keys.
fn old_page(
    col: &str,
    dir: &str,
    search: Option<&str>,
    include_deleted: bool,
    from: Option<&str>,
    limit: i64,
    offset: i64,
) -> String {
    let s = lit(search);
    let from = from.map_or("NULL::TIMESTAMPTZ".to_string(), |f| {
        format!("'{f}'::TIMESTAMPTZ")
    });
    let deleted = if include_deleted {
        ""
    } else {
        " AND u.deleted_at IS NULL"
    };
    format!(
        "SELECT id, name, email, created_at::text AS created, cluster_count, server_count, license_count FROM (\
         SELECT u.id, u.email, u.name, u.is_admin, u.created_at, u.blocked_at, u.deleted_at, \
                COALESCE(cc.cnt, 0) AS cluster_count, COALESCE(sc.cnt, 0) AS server_count, COALESCE(lc.cnt, 0) AS license_count, \
                0::BIGINT AS active_ssh_sessions, 0::BIGINT AS active_vnc_sessions \
         FROM app_users u \
         LEFT JOIN (SELECT owner_id, COUNT(*)::BIGINT AS cnt FROM clusters GROUP BY owner_id) cc ON cc.owner_id = u.id \
         LEFT JOIN (SELECT cl.owner_id, COUNT(*)::BIGINT AS cnt FROM servers sv JOIN clusters cl ON cl.id = sv.cluster_id GROUP BY cl.owner_id) sc ON sc.owner_id = u.id \
         LEFT JOIN (SELECT customer_id, COUNT(*)::BIGINT AS cnt FROM licenses WHERE deleted_at IS NULL GROUP BY customer_id) lc ON lc.customer_id = u.id \
         WHERE ({s} IS NULL OR u.email ILIKE '%' || {s} || '%' OR u.name ILIKE '%' || {s} || '%') \
           AND ({from} IS NULL OR u.created_at >= {from}) AND (NULL::TIMESTAMPTZ IS NULL OR u.created_at <= NULL){deleted} \
         ORDER BY {col} {dir} LIMIT {limit} OFFSET {offset}) q"
    )
}

const ACCOUNTS: usize = 90;

/// 90 accounts: five names, six creation instants (so every one of the three own-column sorts but email ties), equal counts everywhere.
async fn grow(conn: &mut AsyncPgConnection) {
    conn.batch_execute(&format!(
        "INSERT INTO app_users (id, email, password, name, is_admin, created_at) \
           SELECT md5('u'||i)::uuid, 'user'||i||'@edge.test', 'x', (ARRAY['Ann','Bob','Cy','Dee','Ann'])[1 + i % 5], false, \
                  '2025-01-01 00:00:00+00'::timestamptz + ((i % 6) * interval '1 hour') \
             FROM generate_series(1, {ACCOUNTS}) AS i; \
         UPDATE app_users SET deleted_at = created_at + interval '1 day' WHERE email LIKE 'user%7@edge.test' OR email LIKE 'user1_@edge.test'; \
         UPDATE app_users SET blocked_at = now() WHERE email LIKE 'user%3@edge.test'; \
         -- whale: u1 owns 60 clusters; u2..u10 own 1..3; u11 and above own none (except every 10th: one)
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds, created_at) \
           SELECT md5('c'||i)::uuid, md5('u'||(CASE WHEN i <= 60 THEN 1 WHEN i <= 74 THEN 2 + (i % 9) ELSE 10 * (i - 74) END))::uuid, \
                  'cluster '||(i % 7), 120, '2025-06-01 00:00:00+00'::timestamptz + ((i % 4) * interval '1 minute') \
             FROM generate_series(1, 83) AS i; \
         -- servers: every third cluster has none; the others 1 to 4; the names tie across clusters
         INSERT INTO servers (id, cluster_id, name, created_at) \
           SELECT md5('s'||c||'-'||j)::uuid, md5('c'||c)::uuid, 'web-'||(j % 2), '2025-07-01 00:00:00+00'::timestamptz \
             FROM generate_series(1, 83) AS c, generate_series(1, 1 + c % 4) AS j WHERE c % 3 <> 0; \
         -- licences: u1 many (some deleted), u2 deleted only, u3 expired + inactive + paused + cancelled (all count unless deleted), others 1 or 2 or none
         INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id, created_at, deleted_at, paused_at, cancelled_at, is_active) \
           SELECT md5('l'||i)::uuid, md5('u'||(CASE WHEN i <= 30 THEN 1 WHEN i <= 33 THEN 2 WHEN i <= 41 THEN 3 ELSE 4 + (i % 40) END))::uuid, \
                  'Total', CURRENT_DATE - 400, 12, CASE WHEN i % 4 = 0 THEN CURRENT_DATE - 30 ELSE CURRENT_DATE + 30 END, md5('u1')::uuid, \
                  '2025-08-01 00:00:00+00'::timestamptz + ((i % 3) * interval '1 second'), \
                  CASE WHEN i <= 30 AND i % 3 = 0 THEN now() WHEN i <= 33 THEN now() END, \
                  CASE WHEN i % 5 = 0 THEN now() END, CASE WHEN i % 6 = 0 THEN now() END, (i % 7) <> 0 \
             FROM generate_series(1, 80) AS i; \
         -- alert rules and incidents on the clusters: rows that a join of the wrong table into a count view would multiply
         INSERT INTO alert_rules (id, user_id, cluster_id, metric_key, comparator, warn_enabled, warn_threshold, crit_enabled, crit_threshold) \
           SELECT md5('r'||c||'-'||j)::uuid, md5('u1')::uuid, md5('c'||c)::uuid, 'cpu.total', '>', true, 70, true, 90 \
             FROM generate_series(1, 83) AS c, generate_series(1, 1 + c % 3) AS j; \
         INSERT INTO incidents (id, cluster_id, title, created_at) \
           SELECT md5('n'||c||'-'||j)::uuid, md5('c'||c)::uuid, 'incident', now() FROM generate_series(1, 83) AS c, generate_series(1, 2) AS j WHERE c % 2 = 0; \
         ANALYZE"
    ))
    .await
    .expect("grow the edge platform");
}

fn sorts() -> [(&'static str, CustomerSortField, &'static str, bool); 6] {
    [
        (
            "createdAt",
            CustomerSortField::CreatedAt,
            "u.created_at",
            false,
        ),
        ("email", CustomerSortField::Email, "u.email", true),
        ("name", CustomerSortField::Name, "u.name", false),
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
    ]
}

fn key(field: CustomerSortField, r: &OldRow) -> String {
    match field {
        CustomerSortField::CreatedAt => r.created.clone(),
        CustomerSortField::Email => r.email.clone(),
        CustomerSortField::Name => r.name.clone(),
        CustomerSortField::ClusterCount => format!("{:020}", r.cluster_count),
        CustomerSortField::ServerCount => format!("{:020}", r.server_count),
        CustomerSortField::LicenseCount => format!("{:020}", r.license_count),
    }
}

#[derive(Clone, Debug, PartialEq)]
struct Snapshot(Vec<(String, Vec<Uuid>)>);

/// Every case against the old statement; returns the new answers (by case label) so that the two index states can be compared.
async fn run_matrix(
    conn: &mut AsyncPgConnection,
    port: &PgPlatformAdminRead,
    by_id: &HashMap<Uuid, OldRow>,
) -> Snapshot {
    let mut snapshot = Vec::new();
    let mut cases = 0;
    let searches: [Option<&str>; 5] = [None, Some("a"), Some("Bob"), Some("user1"), Some("zzz")];
    let windows: [(i64, i64); 6] = [(1000, 0), (7, 0), (7, 14), (7, 49), (3, 3), (50, 85)];
    for (label, field, col, unique) in sorts() {
        for (dir_label, direction, dir) in [
            ("asc", SortDirection::Asc, "ASC"),
            ("desc", SortDirection::Desc, "DESC"),
        ] {
            for include_deleted in [false, true] {
                for from in [None, Some("2025-01-01 02:00:00+00")] {
                    for search in searches {
                        let mut paged: Vec<Uuid> = Vec::new();
                        let mut full: Vec<Uuid> = Vec::new();
                        for (limit, offset) in windows {
                            let old: Vec<OldRow> = diesel::sql_query(old_page(
                                col,
                                dir,
                                search,
                                include_deleted,
                                from,
                                limit,
                                offset,
                            ))
                            .load(conn)
                            .await
                            .expect("old page");
                            let q = CustomerPageQuery {
                                filter: CustomerFilter {
                                    search: search.map(str::to_string),
                                    from: from.map(time_from),
                                    to: None,
                                    include_deleted,
                                },
                                sort: field,
                                direction,
                                limit,
                                offset,
                            };
                            let new = port.list_customers(&q).await.expect("new page");
                            cases += 1;
                            let ctx = format!(
                                "{label} {dir_label} del={include_deleted} from={from:?} search={search:?} limit={limit} offset={offset}"
                            );
                            // 1. the sort key of every row equals the old statement's
                            let old_keys: Vec<String> = old.iter().map(|r| key(field, r)).collect();
                            let new_rows: Vec<&OldRow> = new
                                .iter()
                                .map(|r| by_id.get(&r.id).expect("a known account"))
                                .collect();
                            let new_keys: Vec<String> =
                                new_rows.iter().map(|r| key(field, r)).collect();
                            assert_eq!(old_keys, new_keys, "key sequence differs: {ctx}");
                            // 2. the counts of every returned id are the old statement's (looked up in the old full list: `by_id` holds the
                            //    old statement's counts of every account)
                            for r in &new {
                                let o = by_id.get(&r.id).expect("known");
                                assert_eq!(
                                    (r.cluster_count, r.server_count, r.license_count),
                                    (o.cluster_count, o.server_count, o.license_count),
                                    "counts differ for {} in {ctx}",
                                    r.id
                                );
                                assert_eq!(r.name, o.name);
                                assert_eq!(r.email, o.email);
                            }
                            // 3. a total order: equal keys end in id order
                            for pair in new_rows.windows(2) {
                                if key(field, pair[0]) == key(field, pair[1]) && !unique {
                                    assert!(pair[0].id < pair[1].id, "ties not in id order: {ctx}");
                                }
                            }
                            // 4. the unique sort is identical to the old, id for id
                            if unique {
                                assert_eq!(
                                    old.iter().map(|r| r.id).collect::<Vec<_>>(),
                                    new.iter().map(|r| r.id).collect::<Vec<_>>(),
                                    "email order differs: {ctx}"
                                );
                            }
                            let ids: Vec<Uuid> = new.iter().map(|r| r.id).collect();
                            if (limit, offset) == (1000, 0) {
                                // 5. the full page holds exactly the old full page's accounts
                                let mut a: Vec<Uuid> = old.iter().map(|r| r.id).collect();
                                let mut b = ids.clone();
                                a.sort();
                                b.sort();
                                assert_eq!(a, b, "the set of accounts differs: {ctx}");
                                full = ids.clone();
                            } else if (limit, offset) == (7, 0) {
                                paged.extend(&ids);
                            }
                            snapshot.push((ctx, ids));
                        }
                        // 6. consecutive pages of 7 read to the end are the prefix of the full page (no duplicate, no gap)
                        let mut walk: Vec<Uuid> = Vec::new();
                        let mut offset = 0;
                        loop {
                            let q = CustomerPageQuery {
                                filter: CustomerFilter {
                                    search: search.map(str::to_string),
                                    from: from.map(time_from),
                                    to: None,
                                    include_deleted,
                                },
                                sort: field,
                                direction,
                                limit: 7,
                                offset,
                            };
                            let page = port.list_customers(&q).await.expect("walk");
                            if page.is_empty() {
                                break;
                            }
                            walk.extend(page.iter().map(|r| r.id));
                            offset += 7;
                        }
                        assert_eq!(
                            walk, full,
                            "{label} {dir_label} del={include_deleted} from={from:?} search={search:?}: pages of 7 are not the full page"
                        );
                        let _ = &paged;
                    }
                }
            }
        }
    }
    eprintln!("qa sraw9b edge: {cases} cases compared with the old statement");
    Snapshot(snapshot)
}

fn time_from(s: &str) -> vezha_domain::datetime::Timestamp {
    assert_eq!(s, "2025-01-01 02:00:00+00", "an instant the test knows");
    vezha_domain::datetime::parse_rfc3339("2025-01-01T02:00:00Z").expect("an instant")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_customers_list_equals_the_old_statement_on_edge_data_with_and_without_the_indexes()
{
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create_migrated().await;
    let mut conn = db.connection().await;
    grow(&mut conn).await;
    let port = PgPlatformAdminRead::new(db.pool(4));
    // the old statement's counts of every account (the reference)
    let all: Vec<OldRow> = diesel::sql_query(old_page("u.id", "ASC", None, true, None, 10_000, 0))
        .load(&mut conn)
        .await
        .expect("all accounts");
    assert_eq!(all.len(), ACCOUNTS);
    let by_id: HashMap<Uuid, OldRow> = all.into_iter().map(|r| (r.id, r)).collect();
    assert!(
        by_id.values().any(|r| r.cluster_count == 0)
            && by_id
                .values()
                .any(|r| r.server_count == 0 && r.cluster_count > 0)
            && by_id.values().any(|r| r.license_count == 0)
            && by_id.values().any(|r| r.cluster_count >= 60),
        "the edge data holds the shapes it is meant to"
    );
    let with = run_matrix(&mut conn, &port, &by_id).await;
    conn.batch_execute(
        "DROP INDEX idx_clusters_owner_id; DROP INDEX idx_servers_cluster_id; DROP INDEX idx_licenses_customer_id; \
         DROP INDEX idx_alert_rules_cluster_id; ANALYZE",
    )
    .await
    .expect("without the indexes");
    let without = run_matrix(&mut conn, &port, &by_id).await;
    assert_eq!(
        with, without,
        "the answers moved with the indexes: a result order that depends on the plan"
    );
}
