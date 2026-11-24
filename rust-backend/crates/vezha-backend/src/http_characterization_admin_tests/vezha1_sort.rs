//! VEZHA-1 (the sort half): `GET /api/platform-admin/servers?sort=customer|cluster|name&order=asc|desc`.
//!
//! * every key in both directions, over the database store, with the stable tie breakers (the
//!   server name, then the id: two servers of one name come in id order whatever the direction);
//! * the default (no parameter) is the order the route always had, by server name ascending;
//! * the filters `ownerId` / `clusterId` still work next to the sort;
//! * an unknown key or direction (case, padding, an empty value, an injection attempt) is the 400
//!   `0x00080097` with a text that names the parameter and does not echo the value, and nothing
//!   is read or changed; the auth gates answer before the validation;
//! * the in-memory store sorts the same way.
//!
//! The world is the platform-admin suite's. The tests rename the owners, clusters and servers so
//! that the three keys give three different orders.

use axum::http::StatusCode;

use super::s2_vezha91::sql;
use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of,
    scalar,
};
use crate::http_harness::TestApp;

const SERVERS: &str = "/api/platform-admin/servers";
const SORT_CODE: &str = "0x00080097";

async fn database_app() -> Built {
    assert_clean_environment();
    build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await
}

/// customers: `amy-owner` owns cluster B, `zed-owner` owns cluster A. clusters: A is `mid`, B is
/// `zzz`. servers: a-srv, c-srv, e-srv (A; the fixture's own third server is renamed e-srv), b-srv
/// (B), and two servers named `dup` (A) whose ids are the smallest and the next smallest possible.
///
/// No server has an alias here (the fixture's `primary db` is cleared): `sort=name` orders by the
/// DISPLAYED name, `alias ?? name` (VEZHA-1 TL review F9), and the alias test sets its own.
///
/// by name:     a-srv, b-srv, c-srv, dup(1), dup(2), e-srv
/// by customer: amy: b-srv | zed: a-srv, c-srv, dup(1), dup(2), e-srv
/// by cluster:  mid (A): a-srv, c-srv, dup(1), dup(2), e-srv | zzz (B): b-srv
async fn arrange(built: &Built) {
    sql(
        built,
        "UPDATE servers SET alias = NULL;
         UPDATE app_users SET email = 'zed-owner@sort.test' WHERE id = '{owner_user_id}';
         UPDATE app_users SET email = 'amy-owner@sort.test' WHERE id = '{other_owner_user_id}';
         UPDATE clusters SET name = 'mid' WHERE id = '{cluster_id}';
         UPDATE clusters SET name = 'zzz' WHERE id = '{other_cluster_id}';
         UPDATE servers SET name = 'c-srv' WHERE id = '{server_id}';
         UPDATE servers SET name = 'a-srv' WHERE id = '{db_server_id}';
         UPDATE servers SET name = 'b-srv' WHERE id = '{other_server_id}';
         UPDATE servers SET name = 'e-srv', cluster_id = '{cluster_id}' WHERE name = 'app-01';
         INSERT INTO servers (id, cluster_id, name, hostname, os, pinned_ip, platform_paused, ingest_mode, ip_stick_mode)
           VALUES ('00000000-0000-4000-8000-000000000001', '{cluster_id}', 'dup', 'dup1.test', 'linux', '', false, 'Active', true),
                  ('00000000-0000-4000-8000-000000000002', '{cluster_id}', 'dup', 'dup2.test', 'linux', '', false, 'Active', true);",
    )
    .await;
}

/// The server ids of a successful answer, as the short names above.
fn names(response: &crate::http_harness::HttpResponse) -> Vec<String> {
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    response
        .json()
        .as_array()
        .expect("a list")
        .iter()
        .map(|row| {
            let name = row["name"].as_str().expect("a name").to_string();
            match row["id"].as_str().expect("an id") {
                "00000000-0000-4000-8000-000000000001" => "dup(1)".to_string(),
                "00000000-0000-4000-8000-000000000002" => "dup(2)".to_string(),
                _ => name,
            }
        })
        .collect()
}

async fn listed(built: &Built, query: &str) -> Vec<String> {
    let path = if query.is_empty() {
        SERVERS.to_string()
    } else {
        format!("{SERVERS}?{query}")
    };
    names(&call(built, Some(Who::Admin), "GET", &path, None).await)
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_key_and_direction_sorts_with_stable_tie_breakers() {
    let built = database_app().await;
    arrange(&built).await;

    const BY_NAME: [&str; 6] = ["a-srv", "b-srv", "c-srv", "dup(1)", "dup(2)", "e-srv"];
    // two servers of one name come in id order in BOTH directions
    const BY_NAME_DESC: [&str; 6] = ["e-srv", "dup(1)", "dup(2)", "c-srv", "b-srv", "a-srv"];
    const BY_CUSTOMER: [&str; 6] = ["b-srv", "a-srv", "c-srv", "dup(1)", "dup(2)", "e-srv"];
    const BY_CUSTOMER_DESC: [&str; 6] = ["a-srv", "c-srv", "dup(1)", "dup(2)", "e-srv", "b-srv"];
    const BY_CLUSTER: [&str; 6] = ["a-srv", "c-srv", "dup(1)", "dup(2)", "e-srv", "b-srv"];
    const BY_CLUSTER_DESC: [&str; 6] = ["b-srv", "a-srv", "c-srv", "dup(1)", "dup(2)", "e-srv"];
    let cases: [(&str, [&str; 6]); 11] = [
        // the default and its spelled-out forms
        ("", BY_NAME),
        ("sort=name", BY_NAME),
        ("order=asc", BY_NAME),
        ("sort=name&order=asc", BY_NAME),
        ("sort=name&order=desc", BY_NAME_DESC),
        ("order=desc", BY_NAME_DESC),
        ("sort=customer", BY_CUSTOMER),
        ("sort=customer&order=asc", BY_CUSTOMER),
        ("sort=customer&order=desc", BY_CUSTOMER_DESC),
        ("sort=cluster", BY_CLUSTER),
        ("sort=cluster&order=desc", BY_CLUSTER_DESC),
    ];
    for (query, want) in cases {
        assert_eq!(listed(&built, query).await, want, "?{query}");
    }
    // the same request twice gives the same list (stable)
    assert_eq!(
        listed(&built, "sort=cluster&order=desc").await,
        listed(&built, "sort=cluster&order=desc").await
    );
}

/// VEZHA-1 TL review (F9): the first column shows `alias ?? name`, so `sort=name` orders by that,
/// not by `s.name`. Over the database store: a server whose alias sorts before its name sits
/// where the table shows it, in both directions, the server name still breaks ties of the
/// displayed name, and the other two keys list the servers of one customer / cluster in
/// displayed order.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sort_by_name_orders_by_the_displayed_alias_or_name() {
    let built = database_app().await;
    arrange(&built).await;
    // displayed: c-srv -> "aa-first", e-srv -> "zz-last", a-srv -> "dup" (ties with the two dup
    // servers: the server name breaks it: a-srv < dup, then the ids), b-srv has no alias
    sql(
        &built,
        "UPDATE servers SET alias = 'aa-first' WHERE name = 'c-srv';
         UPDATE servers SET alias = 'zz-last' WHERE name = 'e-srv';
         UPDATE servers SET alias = 'dup' WHERE name = 'a-srv';",
    )
    .await;
    // by displayed name: aa-first(c), b-srv, dup(a-srv), dup(1), dup(2), zz-last(e)
    assert_eq!(
        listed(&built, "sort=name").await,
        ["c-srv", "b-srv", "a-srv", "dup(1)", "dup(2)", "e-srv"],
    );
    assert_eq!(
        listed(&built, "").await,
        listed(&built, "sort=name&order=asc").await
    );
    // descending flips the primary key; the tie breakers stay ascending
    assert_eq!(
        listed(&built, "sort=name&order=desc").await,
        ["e-srv", "a-srv", "dup(1)", "dup(2)", "b-srv", "c-srv"],
    );
    // within one customer / cluster the displayed name orders the servers (zed owns cluster A)
    assert_eq!(
        listed(&built, "sort=customer").await,
        ["b-srv", "c-srv", "a-srv", "dup(1)", "dup(2)", "e-srv"],
    );
    assert_eq!(
        listed(&built, "sort=cluster").await,
        ["c-srv", "a-srv", "dup(1)", "dup(2)", "e-srv", "b-srv"],
    );
}

/// VEZHA-1 TL review (F1): every row carries `pinnedIp` (the stored pin, `null` for none or an
/// empty text) and `ipMismatchIgnored` (live; false with no ingress stream).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_row_carries_the_pin_and_the_live_mismatch_flag() {
    let built = database_app().await;
    arrange(&built).await;
    sql(
        &built,
        "UPDATE servers SET pinned_ip = '203.0.113.50' WHERE name = 'a-srv';
         UPDATE servers SET pinned_ip = '2001:db8::1' WHERE name = 'b-srv';
         UPDATE servers SET pinned_ip = NULL WHERE name = 'c-srv';
         UPDATE servers SET pinned_ip = '' WHERE name = 'e-srv';",
    )
    .await;
    let response = call(&built, Some(Who::Admin), "GET", SERVERS, None).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let rows = response.json();
    let by_name = |name: &str| {
        rows.as_array()
            .unwrap()
            .iter()
            .find(|r| {
                r["name"] == name && r["id"].as_str().is_some_and(|id| !id.starts_with("0000"))
            })
            .unwrap_or_else(|| panic!("{name}"))
            .clone()
    };
    assert_eq!(by_name("a-srv")["pinnedIp"], "203.0.113.50");
    assert_eq!(by_name("b-srv")["pinnedIp"], "2001:db8::1");
    assert!(by_name("c-srv")["pinnedIp"].is_null());
    assert!(
        by_name("e-srv")["pinnedIp"].is_null(),
        "an empty text is no pin"
    );
    for row in rows.as_array().unwrap() {
        assert_eq!(
            row["ipMismatchIgnored"], false,
            "no ingress stream here: {row}"
        );
        assert!(
            row.get("pinnedIp").is_some(),
            "the key is always there: {row}"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_filters_still_work_next_to_the_sort() {
    let built = database_app().await;
    arrange(&built).await;
    // cluster A only
    assert_eq!(
        listed(&built, "clusterId={cluster_id}&sort=name&order=desc").await,
        ["e-srv", "dup(1)", "dup(2)", "c-srv", "a-srv"]
    );
    // the owner of cluster B only
    assert_eq!(
        listed(
            &built,
            "ownerId={other_owner_user_id}&sort=customer&order=desc"
        )
        .await,
        ["b-srv"]
    );
    // the owner of A, by cluster, descending (one cluster: the names decide)
    assert_eq!(
        listed(&built, "ownerId={owner_user_id}&sort=cluster&order=desc").await,
        ["a-srv", "c-srv", "dup(1)", "dup(2)", "e-srv"]
    );
    // an owner and a cluster that do not match: empty, not an error
    assert!(
        listed(
            &built,
            "ownerId={other_owner_user_id}&clusterId={cluster_id}&sort=customer"
        )
        .await
        .is_empty()
    );
    // a bad filter is still the 400 of the filter
    let bad = call(
        &built,
        Some(Who::Admin),
        "GET",
        &format!("{SERVERS}?clusterId=nope&sort=customer"),
        None,
    )
    .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    assert_ne!(code_of(&bad).as_deref(), Some(SORT_CODE));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_unknown_key_or_direction_is_a_400_that_names_the_parameter_and_reads_nothing() {
    let built = database_app().await;
    arrange(&built).await;
    let servers_before = scalar(&built, "SELECT count(*)::text FROM servers").await;

    let bad_sorts = [
        "sort=",
        "sort=owner",
        "sort=Customer",
        "sort=CLUSTER",
        "sort=name%20",
        "sort=%20name",
        "sort=customer,name",
        "sort=id",
        "sort=s.name",
        "sort=name;DROP%20TABLE%20servers",
        "sort=name%20DESC",
        "sort=1",
        "sort=%27",
        "sort=name--",
    ];
    for query in bad_sorts {
        for suffix in ["", "&order=desc"] {
            let path = format!("{SERVERS}?{query}{suffix}");
            let answer = call(&built, Some(Who::Admin), "GET", &path, None).await;
            assert_eq!(
                answer.status,
                StatusCode::BAD_REQUEST,
                "{path}: {}",
                answer.text()
            );
            assert_eq!(code_of(&answer).as_deref(), Some(SORT_CODE), "{path}");
            assert_eq!(
                answer.json()["error"].as_str(),
                Some("invalid sort parameter: use customer, cluster or name"),
                "{path}: the text names the parameter and nothing of the value: {}",
                answer.text()
            );
        }
    }
    let bad_orders = [
        "order=",
        "order=ASC",
        "order=Desc",
        "order=up",
        "order=asc%20",
        "order=asc;DROP%20TABLE%20servers",
        "order=asc,desc",
        "order=1",
    ];
    for query in bad_orders {
        for prefix in ["", "sort=customer&"] {
            let path = format!("{SERVERS}?{prefix}{query}");
            let answer = call(&built, Some(Who::Admin), "GET", &path, None).await;
            assert_eq!(
                answer.status,
                StatusCode::BAD_REQUEST,
                "{path}: {}",
                answer.text()
            );
            assert_eq!(code_of(&answer).as_deref(), Some(SORT_CODE), "{path}");
            assert_eq!(
                answer.json()["error"].as_str(),
                Some("invalid order parameter: use asc or desc"),
                "{path}: {}",
                answer.text()
            );
        }
    }
    // both bad: the sort is the one named
    let both = call(
        &built,
        Some(Who::Admin),
        "GET",
        &format!("{SERVERS}?sort=x&order=y"),
        None,
    )
    .await;
    assert_eq!(code_of(&both).as_deref(), Some(SORT_CODE));
    assert!(both.text().contains("sort parameter"), "{}", both.text());
    // a repeated key is refused by the extractor (whatever its code), never sorted
    let twice = call(
        &built,
        Some(Who::Admin),
        "GET",
        &format!("{SERVERS}?sort=name&sort=cluster"),
        None,
    )
    .await;
    assert_eq!(twice.status, StatusCode::BAD_REQUEST, "{}", twice.text());
    // nothing was dropped by the injection attempts, and the list is still served
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM servers").await,
        servers_before
    );
    assert_eq!(listed(&built, "").await.len(), 6);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_auth_gates_answer_before_the_sort_is_validated() {
    let built = database_app().await;
    let path = format!("{SERVERS}?sort=nonsense");
    let nobody = call(&built, None, "GET", &path, None).await;
    assert_eq!(nobody.status, StatusCode::UNAUTHORIZED, "{}", nobody.text());
    let viewer = call(&built, Some(Who::Viewer), "GET", &path, None).await;
    assert_eq!(viewer.status, StatusCode::FORBIDDEN, "{}", viewer.text());
    assert_ne!(code_of(&viewer).as_deref(), Some(SORT_CODE));
}

fn in_memory_server(id: &str, name: &str, cluster: uuid::Uuid) -> (uuid::Uuid, crate::Server) {
    let id = uuid::Uuid::parse_str(id).expect("an id");
    (
        id,
        crate::Server {
            id,
            cluster_id: cluster,
            name: name.into(),
            hostname: None,
            os: None,
            pinned_ip: None,
            platform_paused: false,
            ingest_mode: "Active".into(),
            alias: None,
            ip_stick_mode: true,
            created_at: crate::datetime::now(),
            agent_version: None,
            arch: None,
            last_ip: None,
            last_seen_at: None,
            has_gui: None,
        },
    )
}

#[tokio::test]
async fn the_in_memory_store_sorts_the_same_way() {
    use crate::admin_server_sort::AdminServerSort;

    let app = TestApp::in_memory().await;
    let state = app.state.clone();
    let owner = |email: &str| crate::User {
        id: uuid::Uuid::new_v4(),
        email: email.into(),
        password: String::new(),
        name: email.into(),
        is_admin: false,
        created_at: crate::datetime::now(),
        license_level: "Total".into(),
        license_expires_at: None,
        platform_paused: false,
        ip_mismatch_policy: "Allow".into(),
        blocked_at: None,
        deleted_at: None,
    };
    let (amy, zed) = (owner("amy-owner@sort.test"), owner("zed-owner@sort.test"));
    let cluster = |name: &str, owner: &crate::User| crate::Cluster {
        id: uuid::Uuid::new_v4(),
        owner_id: owner.id,
        name: name.into(),
        offline_threshold_seconds: 60,
        metric_window_config_json: None,
        selected_charts_json: None,
        enabled_collectors_json: None,
        created_at: crate::datetime::now(),
    };
    let (mid, zzz) = (cluster("mid", &zed), cluster("zzz", &amy));
    {
        let mut store = state.store.write().await;
        for (id, name, cluster) in [
            ("00000000-0000-4000-8000-0000000000a1", "c-srv", mid.id),
            ("00000000-0000-4000-8000-0000000000a2", "a-srv", mid.id),
            ("00000000-0000-4000-8000-0000000000a3", "b-srv", zzz.id),
            ("00000000-0000-4000-8000-000000000002", "dup", mid.id),
            ("00000000-0000-4000-8000-000000000001", "dup", mid.id),
        ] {
            let (id, server) = in_memory_server(id, name, cluster);
            store.servers.insert(id, server);
        }
        for user in [&amy, &zed] {
            store.users.insert(user.id, user.clone());
        }
        for c in [&mid, &zzz] {
            store.clusters.insert(c.id, c.clone());
        }
    }
    let listed = |sort: &'static str, order: &'static str| {
        let state = state.clone();
        async move {
            let sort = AdminServerSort::parse(Some(sort), Some(order)).expect("valid");
            let axum::Json(rows) = crate::list_admin_servers_in_memory(state, None, None, sort)
                .await
                .unwrap_or_else(|_| panic!("the list failed"));
            rows.iter()
                .map(|r| match r.id.as_str() {
                    "00000000-0000-4000-8000-000000000001" => "dup(1)".to_string(),
                    "00000000-0000-4000-8000-000000000002" => "dup(2)".to_string(),
                    _ => r.name.clone(),
                })
                .collect::<Vec<_>>()
        }
    };
    assert_eq!(
        listed("name", "asc").await,
        ["a-srv", "b-srv", "c-srv", "dup(1)", "dup(2)"]
    );
    assert_eq!(
        listed("name", "desc").await,
        ["dup(1)", "dup(2)", "c-srv", "b-srv", "a-srv"]
    );
    assert_eq!(
        listed("customer", "asc").await,
        ["b-srv", "a-srv", "c-srv", "dup(1)", "dup(2)"]
    );
    assert_eq!(
        listed("customer", "desc").await,
        ["a-srv", "c-srv", "dup(1)", "dup(2)", "b-srv"]
    );
    assert_eq!(
        listed("cluster", "asc").await,
        ["a-srv", "c-srv", "dup(1)", "dup(2)", "b-srv"]
    );
    assert_eq!(
        listed("cluster", "desc").await,
        ["b-srv", "a-srv", "c-srv", "dup(1)", "dup(2)"]
    );
    // the default of the route (no parameter) is the name, ascending
    let axum::Json(default) =
        crate::list_admin_servers_in_memory(state.clone(), None, None, Default::default())
            .await
            .unwrap_or_else(|_| panic!("the list failed"));
    let default: Vec<String> = default.iter().map(|r| r.name.clone()).collect();
    assert_eq!(default, ["a-srv", "b-srv", "c-srv", "dup", "dup"]);
    // and the filter still narrows it
    let axum::Json(one_cluster) = crate::list_admin_servers_in_memory(
        state,
        None,
        Some(&zzz.id.to_string()),
        AdminServerSort::parse(Some("customer"), Some("desc")).expect("valid"),
    )
    .await
    .unwrap_or_else(|_| panic!("the list failed"));
    assert_eq!(one_cluster.len(), 1);
}
