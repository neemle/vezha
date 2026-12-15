//! VEZHA-29 S-RAW-9: the differential of the platform-admin lists, recorded on the tree BEFORE their SQL moved behind the
//! `PlatformAdminRead` port (`4ddce98b`, `http/platform_admin_lists.rs`, `http/health_docs.rs` and `integration/keycloak.rs` still
//! holding their 22 statements) and committed as `platform_admin_sraw9_xdiff_matrix.txt`; the tree that moves the statements runs
//! the SAME file against that transcript, so a line that changes is a line the move owns (TESTING.md `## VEZHA-29 S-RAW-9`
//! lists every one). It uses nothing of the lists' own code: only the HTTP stack, the entry points that exist on both trees
//! (`build_admin_dashboard_snapshot`, `refresh_db_gauges`, `sync_keycloak_users_once`), the stub of the identity provider and the
//! database of a probe connection, so the identical file compiles on both trees.
//!
//! What it covers, routes x callers x situations, one line per row of an answer:
//!
//! * the routes (`GET /api/platform-admin/{users, clusters, servers, customers, customers/{id}/licenses,
//!   servers/{id}/license-assignments, geo-blocks/user/{id}, global-geo-blocks}`) for an anonymous caller, a plain user and a platform
//!   admin; for the admin the whole matrix of the filters and the sorts: the owner and cluster filters of the clusters and servers
//!   lists, the six sorts of the servers list (and the refusals of an unknown sort, order or id), the paging, the six sort fields
//!   (and their snake_case spellings, an unknown one and the three orders and a bad one) of the customers list, its search (the
//!   LIKE characters included), its two bounds (a valid one, an unreadable one, the Unicode minus), `includeDeleted`;
//! * the health probe, the three gauges of `/metrics` (and `vezha_db_up`), the snapshot of the admin dashboard (the counts, the
//!   servers by licence level, the servers seen within 120 s on the metrics database) and the 5-minute reconciliation with the
//!   identity provider (which users it asks about);
//! * the SITUATIONS of the database: the world (55 servers, 11 accounts, licences in every state, incidents, rules, geo blocks),
//!   an empty platform, and each table a statement reads missing in turn (the answer of a statement that fails, and the
//!   `licenses`-less branch of the customers list), and the metrics database missing or without its table.
//!
//! The world is deterministic (fixed ids and instants, every date relative to the database's today and printed as `D+k`), and
//! every sort column of the customers list is distinct for every account, so the order is the order of the statement and not of
//! a plan. `QA_SRAW9_OUT=<file>` names the transcript to write instead of comparing.

use std::collections::HashMap;
use std::fmt::Write as _;

use serde_json::Value;

use crate::connect_postgres;
use crate::http_harness::{TestApp, TestRequest, next_client_ip};
use crate::oidc_stub::{AdminMode, TokenSpec};
use crate::pg_test_harness::TestDb;

const MATRIX_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/platform_admin_sraw9_xdiff_matrix.txt"
);

fn uid(n: u32) -> String {
    format!("a0000000-0000-4000-8000-{n:012}")
}
fn cluster_id(n: u32, j: u32) -> String {
    format!("b0000000-0000-4000-8000-{n:04}{j:08}")
}
fn server_id(n: u32, k: u32) -> String {
    format!("c0000000-0000-4000-8000-{n:04}{k:08}")
}
fn licence_id(n: u32, m: u32) -> String {
    format!("d0000000-0000-4000-8000-{n:04}{m:08}")
}

/// (user, clusters, servers (all in the first cluster), licences): every column distinct over the eleven accounts, and the three
/// orders (by clusters, by servers, by licences) all different.
const PLAN: [(u32, u32, u32, u32); 11] = [
    (0, 10, 10, 10),
    (1, 1, 5, 3),
    (2, 2, 1, 6),
    (3, 3, 7, 1),
    (4, 4, 2, 5),
    (5, 5, 6, 2),
    (6, 6, 3, 7),
    (7, 7, 4, 4),
    (8, 0, 0, 0),
    (9, 8, 9, 8),
    (10, 9, 8, 9),
];

const NAMES: [&str; 11] = [
    "Root", "Alice", "bob", "Carol", "dave", "Erin", "Frank", "Grace", "heidi", "Ivan", "judy",
];
const LEVELS: [&str; 4] = ["Total", "Free", "Level360", "Level720"];

/// The world, as SQL (test code: raw SQL is the exempt tier). Instants are absolute and fixed; dates are relative to
/// `CURRENT_DATE` so that `licenseDaysRemaining` and the labels are the same on every day the suite runs.
fn seed_sql() -> String {
    let mut sql = String::new();
    for (n, clusters, servers, licences) in PLAN {
        let name = NAMES[n as usize];
        let created = if n == 0 {
            "2026-01-01 00:00:00+00".to_string()
        } else {
            format!("2026-02-{:02} 00:00:00+00", 1 + (n * 3) % 11)
        };
        let level = LEVELS[(n % 4) as usize];
        let admin = n == 0 || n == 8;
        let blocked = if n == 10 {
            "'2026-05-01 00:00:00+00'"
        } else {
            "NULL"
        };
        let deleted = if n == 9 {
            "'2026-06-01 00:00:00+00'"
        } else {
            "NULL"
        };
        let expires = if n % 3 == 0 {
            "'2030-01-01 00:00:00+00'"
        } else {
            "NULL"
        };
        let _ = writeln!(
            sql,
            "INSERT INTO app_users (id, email, password, name, is_admin, created_at, license_level, license_expires_at, platform_paused, ip_mismatch_policy, blocked_at, deleted_at) \
             VALUES ('{}', '{}', 'oidc:x', '{}', {}, '{}', '{}', {}, {}, '{}', {}, {});",
            uid(n),
            if n == 0 {
                "root@sraw9.test".to_string()
            } else {
                format!("cust{n}@sraw9.test")
            },
            name,
            admin,
            created,
            level,
            expires,
            n == 5,
            if n % 2 == 0 { "Allow" } else { "Deny" },
            blocked,
            deleted
        );
        for j in 1..=clusters {
            let charts = if j % 2 == 0 {
                "'[\"cpu\",\"mem\"]'"
            } else {
                "NULL"
            };
            let _ = writeln!(
                sql,
                "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds, created_at, selected_charts_json) \
                 VALUES ('{}', '{}', 'cl-{:02}-{:02}', {}, '2026-03-01 00:00:00+00'::timestamptz + interval '{} minutes', {});",
                cluster_id(n, j),
                uid(n),
                n,
                j,
                60 + j * 30,
                n * 10 + j,
                charts
            );
        }
        for k in 1..=servers {
            let alias = if k % 3 == 0 {
                format!("'alias-{n}-{k}'")
            } else {
                "NULL".to_string()
            };
            let os = match k % 3 {
                0 => "NULL",
                1 => "'linux'",
                _ => "'windows'",
            };
            let pinned = if k % 4 == 0 {
                format!("'10.{n}.{k}.1'")
            } else {
                "NULL".to_string()
            };
            let seen = if k % 2 == 1 {
                format!(
                    "'2026-09-01 00:00:00+00'::timestamptz + interval '{} minutes'",
                    n * 100 + k
                )
            } else {
                "NULL".to_string()
            };
            let _ = writeln!(
                sql,
                "INSERT INTO servers (id, cluster_id, name, created_at, hostname, os, pinned_ip, platform_paused, ingest_mode, alias, ip_stick_mode, last_seen_at) \
                 VALUES ('{}', '{}', 'srv-{:02}-{:02}', '2026-03-02 00:00:00+00'::timestamptz + interval '{} minutes', 'h-{n}-{k}', {}, {}, {}, '{}', {}, {}, {});",
                server_id(n, k),
                cluster_id(n, 1),
                n,
                k,
                n * 100 + k,
                os,
                pinned,
                k % 5 == 0,
                if k % 7 == 6 { "Passive" } else { "Active" },
                alias,
                k % 2 == 0,
                seen
            );
        }
        for m in 1..=licences {
            let level = ["Level360", "360", "Level720", "Total", "Free"][(m % 5) as usize];
            let active = m % 7 != 3;
            let paused = if m % 4 == 2 {
                "'2026-04-02 00:00:00+00'"
            } else {
                "NULL"
            };
            let cancelled = if m % 7 == 3 {
                "'2026-04-03 00:00:00+00'"
            } else {
                "NULL"
            };
            let _ = writeln!(
                sql,
                "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, paused_at, pause_reason, created_by_user_id, created_at, is_active, cancelled_at, cancel_reason, cancel_comment) \
                 VALUES ('{}', '{}', '{}', CURRENT_DATE - {}, 12, CURRENT_DATE + {}, {}, {}, '{}', '2026-04-01 00:00:00+00'::timestamptz + interval '{} minutes', {}, {}, {}, {});",
                licence_id(n, m),
                uid(n),
                level,
                100 + m,
                ((m * 17) % 90) as i32 - 20,
                paused,
                if m % 4 == 2 { "'overdue'" } else { "NULL" },
                uid(0),
                n * 100 + m,
                active,
                cancelled,
                if m % 7 == 3 { "'asked'" } else { "NULL" },
                if m % 7 == 3 { "'bye'" } else { "NULL" },
            );
        }
        // the assignments of the first three servers of the account
        for k in 1..=servers.min(3) {
            if licences == 0 {
                break;
            }
            let m = (k - 1) % licences + 1;
            let _ = writeln!(
                sql,
                "INSERT INTO server_license_assignments (id, server_id, license_id, activates_at, deactivated_at, created_at) \
                 VALUES ('e0000000-0000-4000-8000-{n:04}{k:08}', '{}', '{}', CURRENT_DATE - {}, NULL, '2026-05-01 00:00:00+00'::timestamptz + interval '{} minutes');",
                server_id(n, k),
                licence_id(n, m),
                60 - 40 * (k as i32 - 1),
                n * 10 + k
            );
            if licences >= 2 {
                // an older, deactivated one and, for the first server, a newer one in force
                let o = k % licences + 1;
                let _ = writeln!(
                    sql,
                    "INSERT INTO server_license_assignments (id, server_id, license_id, activates_at, deactivated_at, created_at) \
                     VALUES ('e1000000-0000-4000-8000-{n:04}{k:08}', '{}', '{}', CURRENT_DATE - 200, CURRENT_DATE - 100, '2026-05-02 00:00:00+00');",
                    server_id(n, k),
                    licence_id(n, o)
                );
            }
        }
        if licences >= 2 && servers >= 1 {
            let _ = writeln!(
                sql,
                "INSERT INTO server_license_assignments (id, server_id, license_id, activates_at, deactivated_at, created_at) \
                 VALUES ('e2000000-0000-4000-8000-{n:04}{:08}', '{}', '{}', CURRENT_DATE - 10, NULL, '2026-05-03 00:00:00+00');",
                1,
                server_id(n, 1),
                licence_id(n, 2)
            );
        }
        if clusters > 0 && (1..=5).contains(&n) {
            for i in 1..=(n % 3 + 1) {
                let started = if i % 2 == 1 {
                    "'2026-07-01 00:00:00+00'::timestamptz + interval '1 hour'"
                } else {
                    "NULL"
                };
                let ended = if i == 1 {
                    "'2026-07-02 00:00:00+00'".to_string()
                } else {
                    "NULL".to_string()
                };
                let _ = writeln!(
                    sql,
                    "INSERT INTO incidents (id, cluster_id, title, created_at, started_at, ended_at) \
                     VALUES ('f0000000-0000-4000-8000-{n:04}{i:08}', '{}', 'inc-{n}-{i}', '2026-07-01 00:00:00+00'::timestamptz + interval '{} hours', {}, {});",
                    cluster_id(n, 1),
                    i * 3 + n,
                    started,
                    ended
                );
            }
            for r in 1..=n {
                let _ = writeln!(
                    sql,
                    "INSERT INTO alert_rules (id, user_id, cluster_id, metric_key, comparator, warn_enabled, warn_threshold, crit_enabled, crit_threshold, created_at) \
                     VALUES ('f1000000-0000-4000-8000-{n:04}{r:08}', '{}', '{}', 'cpu.total', '>', true, 70, true, 90, '2026-07-03 00:00:00+00');",
                    uid(n),
                    cluster_id(n, 1)
                );
            }
        }
    }
    // a deleted licence of the first customer (never counted, never listed)
    let _ = writeln!(
        sql,
        "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id, created_at, deleted_at) \
         VALUES ('{}', '{}', 'Total', CURRENT_DATE - 5, 1, CURRENT_DATE + 5, '{}', '2026-04-09 00:00:00+00', '2026-04-10 00:00:00+00');",
        licence_id(1, 99),
        uid(1),
        uid(0)
    );
    sql.push_str(
        "INSERT INTO geo_blocks (id, customer_id, level, code, created_at) VALUES \
           ('90000000-0000-4000-8000-000000000001', 'a0000000-0000-4000-8000-000000000001', 'Country', 'FR', '2026-08-01 00:00:00+00'), \
           ('90000000-0000-4000-8000-000000000002', 'a0000000-0000-4000-8000-000000000001', 'Continent', 'EU', '2026-08-02 00:00:00+00'), \
           ('90000000-0000-4000-8000-000000000003', 'a0000000-0000-4000-8000-000000000002', 'Country', 'DE', '2026-08-03 00:00:00+00'); \
         INSERT INTO global_geo_blocks (id, level, code, block_type, created_at) VALUES \
           ('91000000-0000-4000-8000-000000000001', 'Country', 'KP', 'Ingress', '2026-08-04 00:00:00+00'), \
           ('91000000-0000-4000-8000-000000000002', 'Country', 'IR', 'Ingress', '2026-08-05 00:00:00+00'), \
           ('91000000-0000-4000-8000-000000000003', 'Continent', 'AN', 'Registration', '2026-08-06 00:00:00+00');",
    );
    sql
}

const EMPTY_SQL: &str = "DELETE FROM geo_blocks; DELETE FROM global_geo_blocks; DELETE FROM server_license_assignments; \
     DELETE FROM licenses; DELETE FROM incidents; DELETE FROM alert_rules; DELETE FROM servers; DELETE FROM clusters; \
     DELETE FROM app_users WHERE id <> 'a0000000-0000-4000-8000-000000000000'";

const METRICS_SQL: &str = "CREATE TABLE metric_samples (server_id TEXT NOT NULL, metric_key TEXT NOT NULL, metric_value DOUBLE PRECISION NOT NULL, \
       recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), labels_json TEXT NOT NULL DEFAULT ''); \
     INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at) VALUES \
       ('s1', 'cpu', 1, NOW() - interval '5 seconds'), ('s1', 'mem', 1, NOW() - interval '6 seconds'), \
       ('s2', 'cpu', 1, NOW() - interval '30 seconds'), ('s3', 'cpu', 1, NOW() - interval '90 seconds'), \
       ('s4', 'cpu', 1, NOW() - interval '600 seconds'), ('s5', 'cpu', 1, NOW() - interval '3 hours')";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Metrics {
    Absent,
    Present,
    WithoutTheTable,
}

struct Situation {
    label: &'static str,
    /// SQL run on the business database after the world is seeded.
    set: &'static str,
    metrics: Metrics,
    /// Only the short list of routes (the full matrix is the world's).
    essential: bool,
}

const fn sit(
    label: &'static str,
    set: &'static str,
    metrics: Metrics,
    essential: bool,
) -> Situation {
    Situation {
        label,
        set,
        metrics,
        essential,
    }
}

const SITUATIONS: &[Situation] = &[
    sit("world", "", Metrics::Present, false),
    sit("empty", EMPTY_SQL, Metrics::Present, true),
    sit("no-metrics-database", "", Metrics::Absent, true),
    sit(
        "no-metric-samples-table",
        "",
        Metrics::WithoutTheTable,
        true,
    ),
    sit(
        "no-licenses-table",
        // (S-RAW-9b: a table that the three count views read is DROPPED, with the views (CASCADE), not renamed: a view follows a renamed
        // table, so a rename leaves the customers list reading it, which is not "the table is missing")
        "DROP TABLE licenses CASCADE",
        Metrics::Present,
        true,
    ),
    sit(
        "no-assignments-table",
        "ALTER TABLE server_license_assignments RENAME TO assignments_gone",
        Metrics::Present,
        true,
    ),
    sit(
        "no-geo-blocks-table",
        "ALTER TABLE geo_blocks RENAME TO geo_gone",
        Metrics::Present,
        true,
    ),
    sit(
        "no-global-geo-blocks-table",
        "ALTER TABLE global_geo_blocks RENAME TO global_geo_gone",
        Metrics::Present,
        true,
    ),
    sit(
        "no-incidents-table",
        "ALTER TABLE incidents RENAME TO incidents_gone",
        Metrics::Present,
        true,
    ),
    sit(
        "no-alert-rules-table",
        "ALTER TABLE alert_rules RENAME TO alert_rules_gone",
        Metrics::Present,
        true,
    ),
    sit(
        "no-servers-table",
        "DROP TABLE servers CASCADE",
        Metrics::Present,
        true,
    ),
    sit(
        "no-clusters-table",
        "DROP TABLE clusters CASCADE",
        Metrics::Present,
        true,
    ),
];

/// `(label, path)` of every request of the admin matrix of the world.
fn admin_requests() -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = Vec::new();
    let mut add = |label: &str, path: String| v.push((label.to_string(), path));
    let base = "/api/platform-admin";
    add("users", format!("{base}/users"));
    // clusters
    add("clusters", format!("{base}/clusters"));
    for (label, owner) in [
        ("owner-3", uid(3)),
        ("owner-without-clusters", uid(8)),
        (
            "owner-unknown",
            "a0000000-0000-4000-8000-0000000000ff".to_string(),
        ),
        ("owner-bad", "not-a-uuid".to_string()),
        ("owner-empty", String::new()),
    ] {
        add(
            &format!("clusters {label}"),
            format!("{base}/clusters?ownerId={owner}"),
        );
    }
    // servers: the six sorts, unfiltered and for one owner; the filters; the refusals
    add("servers", format!("{base}/servers"));
    for sort in ["name", "customer", "cluster"] {
        for order in ["asc", "desc"] {
            add(
                &format!("servers sort={sort} order={order}"),
                format!("{base}/servers?sort={sort}&order={order}"),
            );
            add(
                &format!("servers owner-5 sort={sort} order={order}"),
                format!(
                    "{base}/servers?ownerId={}&sort={sort}&order={order}",
                    uid(5)
                ),
            );
        }
        add(
            &format!("servers sort={sort}"),
            format!("{base}/servers?sort={sort}"),
        );
    }
    add("servers order=desc", format!("{base}/servers?order=desc"));
    add(
        "servers cluster-3",
        format!("{base}/servers?clusterId={}", cluster_id(3, 1)),
    );
    add(
        "servers owner-3",
        format!("{base}/servers?ownerId={}", uid(3)),
    );
    add(
        "servers owner-3 cluster-3",
        format!(
            "{base}/servers?ownerId={}&clusterId={}",
            uid(3),
            cluster_id(3, 1)
        ),
    );
    add(
        "servers owner-3 cluster-5",
        format!(
            "{base}/servers?ownerId={}&clusterId={}",
            uid(3),
            cluster_id(5, 1)
        ),
    );
    add(
        "servers owner-unknown",
        format!("{base}/servers?ownerId=a0000000-0000-4000-8000-0000000000ff"),
    );
    for (label, query) in [
        ("owner-bad", "ownerId=nope"),
        ("cluster-bad", "clusterId=nope"),
        ("sort-bogus", "sort=email"),
        ("sort-empty", "sort="),
        ("order-bogus", "order=up"),
        ("order-upper", "order=ASC"),
        ("customer-sideways", "sort=customer&order=sideways"),
        ("sort-and-bad-owner", "sort=bogus&ownerId=nope"),
    ] {
        add(
            &format!("servers {label}"),
            format!("{base}/servers?{query}"),
        );
    }
    // customers
    add("customers", format!("{base}/customers"));
    for query in [
        "page=2&pageSize=3",
        "page=4&pageSize=3",
        "page=9&pageSize=3",
        "page=0",
        "page=-1",
        "pageSize=0",
        "pageSize=1000",
        "pageSize=1",
        "pageSize=200&page=1",
    ] {
        add(
            &format!("customers {query}"),
            format!("{base}/customers?{query}"),
        );
    }
    for field in [
        "email",
        "name",
        "createdAt",
        "created_at",
        "clusterCount",
        "cluster_count",
        "serverCount",
        "server_count",
        "licenseCount",
        "license_count",
        "password",
        "",
    ] {
        for order in ["asc", "desc"] {
            add(
                &format!("customers sort={field} order={order}"),
                format!("{base}/customers?sortField={field}&sortOrder={order}"),
            );
        }
        add(
            &format!("customers sort={field}"),
            format!("{base}/customers?sortField={field}"),
        );
    }
    for order in [
        "ASC", "DESC", "ASCEND", "DESCEND", "Ascend", "sideways", "", "desc ",
    ] {
        add(
            &format!("customers email order={order}"),
            format!(
                "{base}/customers?sortField=email&sortOrder={}",
                order.replace(' ', "%20")
            ),
        );
    }
    add(
        "customers order only",
        format!("{base}/customers?sortOrder=asc"),
    );
    for (label, search) in [
        ("alice", "Alice"),
        ("alice-lower", "alice"),
        ("cust1", "CUST1"),
        ("percent", "%25"),
        ("underscore", "_"),
        ("a-underscore-b", "a_b"),
        ("backslash", "%5C"),
        ("e", "e"),
        ("none", "zzz"),
        ("blank", "%20"),
        ("empty", ""),
        ("domain", "sraw9.test"),
        ("quote", "o%27brien"),
        ("unicode", "%C3%A9"),
        ("cust-underscore", "cust_"),
    ] {
        add(
            &format!("customers search={label}"),
            format!("{base}/customers?search={search}"),
        );
    }
    add(
        "customers search sorted by licences",
        format!("{base}/customers?search=e&sortField=licenseCount&sortOrder=asc"),
    );
    for (label, query) in [
        ("from", "from=2026-02-05T00:00:00Z"),
        ("to", "to=2026-02-05T00:00:00Z"),
        (
            "from-to",
            "from=2026-02-03T00:00:00Z&to=2026-02-08T00:00:00Z",
        ),
        (
            "to-before-from",
            "from=2026-02-08T00:00:00Z&to=2026-02-03T00:00:00Z",
        ),
        ("from-offset", "from=2026-02-05T00:00:00%2B02:00"),
        ("from-fraction", "from=2026-02-05T00:00:00.5Z"),
        ("from-invalid", "from=yesterday"),
        ("to-invalid", "to=tomorrow"),
        ("from-date-only", "from=2026-02-05"),
        ("from-no-colon-offset", "from=2026-02-05T00:00:00%2B0200"),
        (
            "from-unicode-minus",
            "from=2026-02-05T00:00:00%E2%88%9205:00",
        ),
        ("to-unicode-minus", "to=2026-02-05T00:00:00%E2%88%9205:00"),
        ("from-empty", "from="),
        ("to-empty", "to="),
        ("from-blank", "from=%20"),
        (
            "from-and-search",
            "from=2026-02-02T00:00:00Z&search=cust&sortField=email&sortOrder=asc",
        ),
    ] {
        add(
            &format!("customers {label}"),
            format!("{base}/customers?{query}"),
        );
    }
    for (label, query) in [
        ("include-deleted", "includeDeleted=true"),
        (
            "include-deleted-email",
            "includeDeleted=true&sortField=email&sortOrder=asc",
        ),
        (
            "include-deleted-clusters",
            "includeDeleted=true&sortField=clusterCount&sortOrder=desc",
        ),
        ("include-deleted-search", "includeDeleted=true&search=ivan"),
        ("include-deleted-false", "includeDeleted=false"),
        (
            "include-deleted-page",
            "includeDeleted=true&page=2&pageSize=4",
        ),
        ("include-deleted-bad", "includeDeleted=maybe"),
    ] {
        add(
            &format!("customers {label}"),
            format!("{base}/customers?{query}"),
        );
    }
    // the licences of a customer
    for n in 0..=10 {
        add(
            &format!("licences of user {n}"),
            format!("{base}/customers/{}/licenses", uid(n)),
        );
    }
    add(
        "licences of unknown",
        format!("{base}/customers/a0000000-0000-4000-8000-0000000000ff/licenses"),
    );
    add(
        "licences of bad id",
        format!("{base}/customers/nope/licenses"),
    );
    // the assignments of a server
    for (n, k) in [
        (1, 1),
        (1, 2),
        (1, 3),
        (1, 4),
        (2, 1),
        (3, 1),
        (3, 2),
        (3, 3),
        (4, 1),
        (5, 1),
        (9, 1),
        (10, 1),
        (6, 1),
        (6, 3),
        (7, 2),
    ] {
        add(
            &format!("assignments of server {n}-{k}"),
            format!("{base}/servers/{}/license-assignments", server_id(n, k)),
        );
    }
    add(
        "assignments of unknown",
        format!("{base}/servers/c0000000-0000-4000-8000-0000000000ff/license-assignments"),
    );
    add(
        "assignments of bad id",
        format!("{base}/servers/nope/license-assignments"),
    );
    // the geo blocks
    for n in [1, 2, 3, 8] {
        add(
            &format!("geo blocks of user {n}"),
            format!("{base}/geo-blocks/user/{}", uid(n)),
        );
    }
    add(
        "geo blocks of bad id",
        format!("{base}/geo-blocks/user/nope"),
    );
    add("global geo blocks", format!("{base}/global-geo-blocks"));
    v
}

/// The short list of the situations that break one table.
fn essential_requests() -> Vec<(String, String)> {
    let all = admin_requests();
    let keep = [
        "users",
        "clusters",
        "clusters owner-3",
        "servers",
        "servers sort=customer order=desc",
        "servers owner-3",
        "customers",
        "customers sort=licenseCount order=desc",
        "customers sort=clusterCount order=asc",
        "customers sort=serverCount order=desc",
        "customers search=alice",
        "customers include-deleted",
        "licences of user 1",
        "licences of user 8",
        "assignments of server 1-1",
        "assignments of server 3-2",
        "geo blocks of user 1",
        "global geo blocks",
    ];
    all.into_iter()
        .filter(|(label, _)| keep.contains(&label.as_str()))
        .collect()
}

/// One line per row of the answer: the status, then the rows of an array (or of the `items` of a page), each compact.
fn render(label: &str, status: u16, body: &str) -> String {
    let mut out = String::new();
    match serde_json::from_str::<Value>(body) {
        Ok(Value::Array(items)) => {
            let _ = writeln!(out, "{label} | {status} | array of {}", items.len());
            for (i, item) in items.iter().enumerate() {
                let _ = writeln!(out, "{label} | {status} | [{i}] {item}");
            }
        }
        Ok(Value::Object(mut map)) if matches!(map.get("items"), Some(Value::Array(_))) => {
            let Some(Value::Array(items)) = map.remove("items") else {
                unreachable!()
            };
            let _ = writeln!(
                out,
                "{label} | {status} | page {} of {}",
                Value::Object(map),
                items.len()
            );
            for (i, item) in items.iter().enumerate() {
                let _ = writeln!(out, "{label} | {status} | [{i}] {item}");
            }
        }
        Ok(other) => {
            let _ = writeln!(out, "{label} | {status} | {other}");
        }
        Err(_) => {
            let shown: String = body.chars().take(300).collect();
            let _ = writeln!(out, "{label} | {status} | text {shown:?}");
        }
    }
    out
}

/// `"YYYY-MM-DD"` (a quoted bare date) that is within a few years of the database's today is written `"D+k"`.
fn scrub_dates(text: &str, days: &HashMap<String, i32>) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"'
            && i + 12 <= bytes.len()
            && bytes[i + 11] == b'"'
            && text.is_char_boundary(i + 1)
            && text.is_char_boundary(i + 11)
            && let Some(k) = days.get(&text[i + 1..i + 11])
        {
            let _ = write!(out, "\"D{k:+}\"");
            i += 12;
            continue;
        }
        let ch = text[i..].chars().next().expect("a char");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

struct World {
    app: TestApp,
    probe: tokio_postgres::Client,
    days: HashMap<String, i32>,
    admin: String,
    user: String,
}

impl World {
    async fn create(situation: &Situation) -> World {
        let db = TestDb::create().await.expect("create the test database");
        let probe = connect_postgres(db.url(), "sraw9-xdiff")
            .await
            .expect("connect to the test database");
        // the dates are relative to the database's today: never run across its midnight
        let left: f64 = probe
            .query_one(
                "SELECT EXTRACT(EPOCH FROM (date_trunc('day', now()) + interval '1 day' - now()))::float8",
                &[],
            )
            .await
            .expect("seconds to midnight")
            .get(0);
        if left < 240.0 {
            tokio::time::sleep(std::time::Duration::from_secs_f64(left + 2.0)).await;
        }
        probe
            .batch_execute(&seed_sql())
            .await
            .expect("seed the world");
        let days: HashMap<String, i32> = probe
            .query(
                "SELECT to_char(CURRENT_DATE + k, 'YYYY-MM-DD'), k FROM generate_series(-1500, 1500) AS k",
                &[],
            )
            .await
            .expect("the calendar")
            .iter()
            .map(|row| (row.get::<_, String>(0), row.get::<_, i32>(1)))
            .collect();
        let mut builder = TestApp::builder().database(db);
        if situation.metrics != Metrics::Absent {
            let metrics_db = TestDb::create_empty()
                .await
                .expect("create the metrics stand-in");
            if situation.metrics == Metrics::Present {
                let metrics_probe = connect_postgres(metrics_db.url(), "sraw9-xdiff-metrics")
                    .await
                    .expect("connect to the metrics stand-in");
                metrics_probe
                    .batch_execute(METRICS_SQL)
                    .await
                    .expect("seed the metrics stand-in");
            }
            builder = builder.metrics_database(metrics_db);
        }
        let app = builder.build().await;
        // AFTER the start: the start-up of the application applies the schema again and would make a renamed table anew
        if !situation.set.is_empty() {
            probe
                .batch_execute(situation.set)
                .await
                .unwrap_or_else(|e| panic!("{}: {e}", situation.label));
        }
        let admin = app.stub.mint(
            &TokenSpec::user("root@sraw9.test")
                .sub(uid_parsed(0))
                .admin(),
        );
        let user = app
            .stub
            .mint(&TokenSpec::user("cust1@sraw9.test").sub(uid_parsed(1)));
        World {
            app,
            probe,
            days,
            admin,
            user,
        }
    }

    async fn get(&self, token: Option<&str>, path: &str) -> (u16, String) {
        let mut request = TestRequest::new("GET", path).client_ip(&next_client_ip());
        if let Some(token) = token {
            request = request.bearer(token);
        }
        let response = self.app.fetch(request).await;
        (response.status.as_u16(), response.text())
    }
}

fn uid_parsed(n: u32) -> uuid::Uuid {
    uuid::Uuid::parse_str(&uid(n)).expect("a uuid")
}

async fn situation_lines(situation: &Situation) -> (String, usize) {
    let world = World::create(situation).await;
    let label = situation.label;
    let mut out = String::new();
    let mut requests = 0usize;

    let admin_list = if situation.essential {
        essential_requests()
    } else {
        admin_requests()
    };
    // the matrix of the admin
    for (name, path) in &admin_list {
        requests += 1;
        let (status, body) = world.get(Some(&world.admin), path).await;
        out.push_str(&render(&format!("{label} | admin | {name}"), status, &body));
    }
    // the other callers: the first request of every route
    if !situation.essential {
        for (name, path) in admin_requests().iter().filter(|(name, _)| {
            matches!(
                name.as_str(),
                "users"
                    | "clusters"
                    | "servers"
                    | "customers"
                    | "licences of user 1"
                    | "assignments of server 1-1"
                    | "geo blocks of user 1"
                    | "global geo blocks"
            )
        }) {
            for (caller, token) in [("anonymous", None), ("user", Some(world.user.as_str()))] {
                requests += 1;
                let (status, body) = world.get(token, path).await;
                out.push_str(&render(
                    &format!("{label} | {caller} | {name}"),
                    status,
                    &body,
                ));
            }
        }
    }

    // the health probe (a route with no credential)
    requests += 1;
    let (status, body) = world.get(None, "/api/health").await;
    let _ = writeln!(out, "{label} | health | {status} | {body}");

    // the gauges of /metrics, twice (the second scrape changes nothing)
    for scrape in 1..=2 {
        crate::refresh_db_gauges(&world.app.state).await;
        let text = world.app.state.metrics.encode();
        let mut lines: Vec<&str> = text
            .lines()
            .filter(|l| l.starts_with("vezha_total_") || l.starts_with("vezha_db_up"))
            .collect();
        lines.sort_unstable();
        let _ = writeln!(
            out,
            "{label} | gauges scrape {scrape} | {}",
            lines.join(" ; ")
        );
    }

    // the snapshot of the admin dashboard
    match crate::build_admin_dashboard_snapshot(&world.app.state).await {
        Ok(snapshot) => {
            let value = serde_json::to_value(&snapshot).expect("the snapshot is JSON");
            let _ = writeln!(out, "{label} | dashboard | ok {value}");
        }
        Err(error) => {
            let response = axum::response::IntoResponse::into_response(error);
            let status = response.status().as_u16();
            let body = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .expect("the error body");
            let _ = writeln!(
                out,
                "{label} | dashboard | error {status} {}",
                String::from_utf8_lossy(&body)
            );
        }
    }

    // the reconciliation with the identity provider: which accounts it asks about
    for (mode_label, mode) in [("404", AdminMode::UsersStatus(404)), ("204", AdminMode::Ok)] {
        world.app.stub.set_admin_mode(mode);
        world.app.stub.clear_admin_calls();
        let result = crate::sync_keycloak_users_once(&world.app.state).await;
        let mut asked: Vec<String> = world
            .app
            .stub
            .admin_calls()
            .into_iter()
            .filter(|call| call.method == "GET" && call.path.contains("/users/"))
            .map(|call| call.path)
            .collect();
        asked.sort();
        let shown = match result {
            Ok(()) => "ok".to_string(),
            Err(_) => "error".to_string(),
        };
        let _ = writeln!(
            out,
            "{label} | keycloak sync {mode_label} | {shown} | asked {} | {}",
            asked.len(),
            asked.join(" ")
        );
    }

    // what the database holds after all of it (the lists write nothing)
    for (name, sql) in [
        ("users", "SELECT count(*) FROM app_users"),
        ("servers", "SELECT count(*) FROM servers"),
        ("clusters", "SELECT count(*) FROM clusters"),
    ] {
        let shown = match world.probe.query_one(sql, &[]).await {
            Ok(row) => row.get::<_, i64>(0).to_string(),
            Err(_) => "n/a".to_string(),
        };
        let _ = writeln!(out, "{label} | rows | {name} {shown}");
    }

    (scrub_dates(&out, &world.days), requests)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw9_the_platform_admin_lists_answer_the_same_before_and_after_their_statements_moved_behind_the_port()
 {
    let mut out = String::new();
    let mut requests = 0usize;
    for situation in SITUATIONS {
        let (lines, n) = situation_lines(situation).await;
        out.push_str(&lines);
        requests += n;
    }
    eprintln!(
        "qa sraw9 xdiff: {requests} requests, {} lines",
        out.lines().count()
    );
    if let Ok(path) = std::env::var("QA_SRAW9_OUT") {
        std::fs::write(&path, &out).expect("write the transcript");
        return;
    }
    // The committed transcript is the one of the code BEFORE S-RAW-9 (`4ddce98b`): a line that differs is a line this slice owns.
    let recorded = std::fs::read_to_string(MATRIX_FILE).expect("the committed transcript");
    let (recorded, now): (Vec<_>, Vec<_>) = (recorded.lines().collect(), out.lines().collect());
    let different: Vec<_> = recorded
        .iter()
        .zip(now.iter())
        .filter(|(a, b)| a != b)
        .take(12)
        .collect();
    assert!(
        different.is_empty() && recorded.len() == now.len(),
        "the transcript differs from the committed one ({} lines recorded, {} now); first differences (recorded, now): {different:#?}",
        recorded.len(),
        now.len()
    );
}
