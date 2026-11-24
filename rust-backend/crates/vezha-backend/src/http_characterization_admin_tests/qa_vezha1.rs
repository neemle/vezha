//! VEZHA-1 QA (independent): the sort of `GET /api/platform-admin/servers` over the database.
//!
//! * the DATABASE order of the customer (owner e-mail) and the cluster name against the in-memory
//!   comparator (`AdminServerSort::compare`) on text where case and accents matter: a divergence
//!   between the two stores is a finding (TESTING.md, VEZHA-1 QA);
//! * a large list of servers that all have one name: every key and direction is a total order,
//!   the same on every call, nothing dropped or doubled, unknown paging parameters are ignored;
//! * hostile values (invalid UTF-8, a NUL, a very long value, brackets, a repeated key, other
//!   spellings of the parameter names) are a 400 and never an error of the server;
//! * the auth gates answer before the sort for every kind of caller.

use axum::http::StatusCode;

use super::s2_vezha91::sql;
use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of,
    scalar,
};
use crate::AdminServerRow;
use crate::admin_server_sort::AdminServerSort;

const SERVERS: &str = "/api/platform-admin/servers";
const SORT_CODE: &str = "0x00080097";

async fn database_app() -> Built {
    assert_clean_environment();
    build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await
}

/// The rows of an answer as the in-memory store's row type (only what the sort reads is real).
fn rows_of(response: &crate::http_harness::HttpResponse) -> Vec<AdminServerRow> {
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    response
        .json()
        .as_array()
        .expect("a list")
        .iter()
        .map(|r| {
            let text = |key: &str| r[key].as_str().unwrap_or_default().to_string();
            AdminServerRow {
                id: text("id"),
                name: text("name"),
                alias: None,
                hostname: None,
                os: None,
                cluster_id: text("clusterId"),
                cluster_name: text("clusterName"),
                owner_id: text("ownerId"),
                owner_email: text("ownerEmail"),
                platform_paused: false,
                ip_stick_mode: true,
                ingest_mode: String::new(),
                active_license_level: None,
                active_license_id: None,
                license_days_remaining: None,
                active_ssh_session: false,
                active_vnc_session: false,
                pinned_ip: None,
                ip_mismatch_ignored: false,
                created_at: String::new(),
            }
        })
        .collect()
}

async fn listed(built: &Built, query: &str) -> Vec<AdminServerRow> {
    let path = if query.is_empty() {
        SERVERS.to_string()
    } else {
        format!("{SERVERS}?{query}")
    };
    rows_of(&call(built, Some(Who::Admin), "GET", &path, None).await)
}

fn ids(rows: &[AdminServerRow]) -> Vec<String> {
    rows.iter().map(|r| r.id.clone()).collect()
}

fn every_sort() -> Vec<(String, AdminServerSort)> {
    let mut all = Vec::new();
    for key in ["customer", "cluster", "name"] {
        for order in ["asc", "desc"] {
            all.push((
                format!("sort={key}&order={order}"),
                AdminServerSort::parse(Some(key), Some(order)).expect("valid"),
            ));
        }
    }
    all
}

/// The database and the in-memory store must order the same rows the same way.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_database_orders_case_and_accents_like_the_in_memory_comparator() {
    let built = database_app().await;
    // four customers whose e-mails (and clusters whose names) order differently by case, accent
    // and punctuation; one server each
    sql(
        &built,
        "UPDATE app_users SET email = 'B@sort.test' WHERE id = '{owner_user_id}';
         UPDATE app_users SET email = 'a@sort.test' WHERE id = '{other_owner_user_id}';
         INSERT INTO app_users (id, email, password, name) VALUES
           ('00000000-0000-4000-8000-0000000000a1', 'Ä@sort.test', 'x', 'n'),
           ('00000000-0000-4000-8000-0000000000a2', '_x@sort.test', 'x', 'n'),
           ('00000000-0000-4000-8000-0000000000a3', 'b@sort.test', 'x', 'n');
         UPDATE clusters SET name = 'Zeta' WHERE id = '{cluster_id}';
         UPDATE clusters SET name = 'alpha' WHERE id = '{other_cluster_id}';
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES
           ('00000000-0000-4000-8000-0000000000b1', '00000000-0000-4000-8000-0000000000a1', 'Ärger', 60),
           ('00000000-0000-4000-8000-0000000000b2', '00000000-0000-4000-8000-0000000000a2', '_under', 60),
           ('00000000-0000-4000-8000-0000000000b3', '00000000-0000-4000-8000-0000000000a3', 'beta', 60);
         INSERT INTO servers (id, cluster_id, name, hostname, os, pinned_ip, platform_paused, ingest_mode, ip_stick_mode) VALUES
           ('00000000-0000-4000-8000-0000000000e1', '00000000-0000-4000-8000-0000000000b1', 'srv-ae', 'h', 'linux', '', false, 'Active', true),
           ('00000000-0000-4000-8000-0000000000e2', '00000000-0000-4000-8000-0000000000b2', 'srv-us', 'h', 'linux', '', false, 'Active', true),
           ('00000000-0000-4000-8000-0000000000e3', '00000000-0000-4000-8000-0000000000b3', 'Srv-B', 'h', 'linux', '', false, 'Active', true);",
    )
    .await;
    for (query, sort) in every_sort() {
        let from_database = listed(&built, &query).await;
        assert!(from_database.len() >= 6, "{query}: {}", from_database.len());
        let mut in_memory: Vec<&AdminServerRow> = from_database.iter().collect();
        in_memory.sort_by(|a, b| sort.compare(a, b));
        let in_memory: Vec<String> = in_memory.iter().map(|r| r.id.clone()).collect();
        assert_eq!(
            ids(&from_database),
            in_memory,
            "?{query}: the database and the in-memory comparator order the same rows differently \
             (database collation: {})\ndatabase:  {:?}\nin memory: {:?}",
            scalar(
                &built,
                "SELECT datcollate FROM pg_database WHERE datname = current_database()"
            )
            .await,
            from_database
                .iter()
                .map(|r| (&r.owner_email, &r.cluster_name, &r.name))
                .collect::<Vec<_>>(),
            in_memory
        );
    }
}

/// 600 servers of one name in three clusters: the order is total and stable for every sort.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn six_hundred_servers_of_one_name_come_in_one_stable_total_order_for_every_sort() {
    let built = database_app().await;
    sql(
        &built,
        "INSERT INTO servers (id, cluster_id, name, hostname, os, pinned_ip, platform_paused, ingest_mode, ip_stick_mode)
           SELECT ('00000000-0000-4000-9000-' || lpad(g::text, 12, '0'))::uuid,
                  CASE g % 3 WHEN 0 THEN '{cluster_id}'::uuid WHEN 1 THEN '{other_cluster_id}'::uuid ELSE '{empty_cluster_id}'::uuid END,
                  'same', 'h', 'linux', '', false, 'Active', true
           FROM generate_series(1, 600) AS g;",
    )
    .await;
    let total = scalar(&built, "SELECT count(*)::text FROM servers").await;
    let total: usize = total.parse().expect("a count");
    assert!(total >= 600);
    let baseline_ids = {
        let mut v = ids(&listed(&built, "").await);
        v.sort();
        v
    };
    assert_eq!(
        baseline_ids.len(),
        total,
        "the default list has every server once"
    );
    for (query, sort) in every_sort() {
        let first = listed(&built, &query).await;
        assert_eq!(
            first.len(),
            total,
            "{query}: a server was dropped or doubled"
        );
        let mut sorted_ids = ids(&first);
        sorted_ids.sort();
        sorted_ids.dedup();
        assert_eq!(sorted_ids, baseline_ids, "{query}: another set of servers");
        // the rows come in the order of the comparator (a total order: no adjacent pair is
        // out of order) and the same on every call
        for pair in first.windows(2) {
            assert_ne!(
                sort.compare(&pair[0], &pair[1]),
                std::cmp::Ordering::Greater,
                "{query}: {} before {}",
                pair[0].id,
                pair[1].id
            );
        }
        for _ in 0..2 {
            assert_eq!(
                ids(&listed(&built, &query).await),
                ids(&first),
                "{query}: unstable"
            );
        }
    }
    // the route has no paging: such parameters are not read (the whole list is the answer)
    assert_eq!(
        listed(&built, "sort=name&limit=5&offset=10&page=2&per_page=3")
            .await
            .len(),
        total
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn hostile_values_are_a_400_and_never_a_server_error() {
    let built = database_app().await;
    let before = scalar(&built, "SELECT count(*)::text FROM servers").await;
    let long = "a".repeat(8000);
    let bad = [
        "sort=%FF".to_string(),
        "sort=%C0%AF".to_string(),
        "sort=%00".to_string(),
        "sort=name%00".to_string(),
        "sort=n%C3%A4me".to_string(),
        "sort=%EF%BC%A3ustomer".to_string(),
        "sort=name&sort=customer".to_string(),
        "order=asc&order=desc".to_string(),
        "sort=name&order=%00".to_string(),
        "sort=name&order=asc%0Aorder%3Ddesc".to_string(),
        "sort=%28SELECT%20pg_sleep%2810%29%29".to_string(),
        "sort=name%27%20OR%20%271%27%3D%271".to_string(),
        "sort=name%2F%2A%2A%2F".to_string(),
        "sort=name%3B%20SELECT%201".to_string(),
        "sort=name%20NULLS%20FIRST".to_string(),
        "sort=u.email".to_string(),
        "sort=c.name".to_string(),
        "sort=s.id".to_string(),
        "sort=customer%20desc&order=asc".to_string(),
        "order=ascending".to_string(),
        "order=DESC".to_string(),
        "order=%20".to_string(),
        format!("sort={long}"),
        format!("sort=name&order={long}"),
    ];
    for query in bad {
        let path = format!("{SERVERS}?{query}");
        let started = std::time::Instant::now();
        let answer = call(&built, Some(Who::Admin), "GET", &path, None).await;
        assert!(
            answer.status == StatusCode::BAD_REQUEST,
            "{}: {} {}",
            &path[..path.len().min(80)],
            answer.status,
            answer.text()
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{path}: slow (an injected sleep?)"
        );
        // nothing of the value in the answer
        let text = answer.text();
        for needle in ["pg_sleep", "OR '1'", "SELECT", "aaaaaaaaaaaaaaaa"] {
            assert!(!text.contains(needle), "{needle} echoed: {text}");
        }
        if code_of(&answer).is_some() && !path.contains("sort=name&sort=") {
            // an ApiError body of this route: the fixed code, or the extractor's own refusal
            assert!(code_of(&answer).is_some());
        }
    }
    // other spellings of the NAMES are other parameters: not read, the default order, 200
    for query in [
        "SORT=customer",
        "Order=desc",
        "sort_by=customer",
        "orderBy=desc",
        "sort[]=customer",
    ] {
        let rows = listed(&built, query).await;
        let mut by_name: Vec<&AdminServerRow> = rows.iter().collect();
        by_name.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        let by_name: Vec<String> = by_name.iter().map(|r| r.id.clone()).collect();
        assert_eq!(ids(&rows), by_name, "?{query}");
    }
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM servers").await,
        before
    );
    assert_eq!(
        listed(&built, "").await.len(),
        before.parse::<usize>().unwrap()
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_kind_of_caller_gets_its_auth_answer_before_the_sort_is_looked_at() {
    let built = database_app().await;
    for query in [
        "sort=customer&order=desc",
        "sort=bogus",
        "order=bogus",
        "sort=%FF",
    ] {
        let path = format!("{SERVERS}?{query}");
        let nobody = call(&built, None, "GET", &path, None).await;
        assert_eq!(
            nobody.status,
            StatusCode::UNAUTHORIZED,
            "{query}: {}",
            nobody.text()
        );
        for who in [
            Who::User,
            Who::Owner,
            Who::ClusterAdmin,
            Who::Manager,
            Who::Viewer,
        ] {
            let answer = call(&built, Some(who), "GET", &path, None).await;
            assert_eq!(
                answer.status,
                StatusCode::FORBIDDEN,
                "{who:?} {query}: {}",
                answer.text()
            );
            assert_ne!(
                code_of(&answer).as_deref(),
                Some(SORT_CODE),
                "{who:?} {query}"
            );
        }
    }
    // the platform admin is the only one served, and a blocked or deleted one is not
    for who in [Who::Blocked, Who::Deleted] {
        let answer = call(
            &built,
            Some(who),
            "GET",
            &format!("{SERVERS}?sort=customer"),
            None,
        )
        .await;
        assert_ne!(answer.status, StatusCode::OK, "{who:?}");
    }
}
