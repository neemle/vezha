//! Route-level tests of the page window without a database (VEZHA-130 QA).
//!
//! `pagination_tests` proves the helper and the route tests of the three suites prove the database
//! paths. What was left to unit tests alone is the in-memory fallback of each route (the code that
//! runs without a business database): the incident list cuts its page with `skip` / `take`, the
//! audit list echoes the window it would have served, and the customer list had a `u32 * u32`
//! there. These tests drive the REAL router in the in-memory mode through the harness, and pin what
//! the query extractor refuses before the helper is ever reached (a value that is not a number, a
//! repeated parameter, a value that does not fit the field's type, a negative on the `u32` routes).
//!
//! They were checked against the base 0e64e03 on a release build of the real binary (see the
//! ticket): the customer list there answered the FIRST page for `page=536870913&pageSize=200`
//! (the `u32` product wrapped to 0), and the incident list answered 500 or, for a size that wraps
//! to a small offset, the first page again.

use axum::http::StatusCode;

use super::characterization::{
    Env, TestDirs, Who, assert_clean_environment, build_memory_app, token_spec,
};
use super::http_harness::{TestRequest, next_client_ip};
use super::{Incident, datetime};

const CUSTOMERS: &str = "/api/platform-admin/customers";

async fn get(
    built: &super::characterization::Built,
    token: &str,
    path: &str,
) -> super::http_harness::HttpResponse {
    let request = TestRequest::new("GET", path)
        .client_ip(&next_client_ip())
        .bearer(token);
    built.app.fetch(request).await
}

/// An in-memory app with one cluster owned by the plain user and `count` incidents in it.
async fn app_with_incidents(count: usize) -> (super::characterization::Built, String, String) {
    assert_clean_environment();
    let built = build_memory_app(Env::Plain, &TestDirs::create()).await;
    let token = built.app.stub.mint(&token_spec(Who::User, None));
    let request = TestRequest::new("POST", "/api/clusters")
        .client_ip(&next_client_ip())
        .bearer(&token)
        .json_body(r#"{"name":"page-window"}"#);
    let created = built.app.fetch(request).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let cluster = created.json()["id"]
        .as_str()
        .expect("a cluster id")
        .to_string();
    let cluster_id = uuid::Uuid::parse_str(&cluster).unwrap();
    {
        let mut store = built.app.state.store.write().await;
        for n in 0..count {
            let id = uuid::Uuid::new_v4();
            store.incidents.insert(
                id,
                Incident {
                    id,
                    cluster_id,
                    server_id: None,
                    title: format!("incident {n}"),
                    incident_type: "MetricAlert".to_string(),
                    severity: "Warning".to_string(),
                    is_global: true,
                    started_at: Some(datetime::now()),
                    ended_at: None,
                    metadata_json: None,
                    acknowledged_at: None,
                    acknowledged_by: None,
                    created_at: datetime::now(),
                },
            );
        }
    }
    (built, token, cluster)
}

#[tokio::test]
async fn the_incident_list_without_a_database_cuts_pages_and_clamps_the_window() {
    let (built, token, cluster) = app_with_incidents(5).await;
    // (query, page served, page size served, items on the page); five incidents in the cluster
    for (query, page, size, items) in [
        ("", 1i64, 20i64, 5usize),
        ("page=1&pageSize=2", 1, 2, 2),
        ("page=2&pageSize=2", 2, 2, 2),
        ("page=3&pageSize=2", 3, 2, 1),
        ("page=4&pageSize=2", 4, 2, 0),
        ("page=0&pageSize=2", 1, 2, 2),
        ("page=-5&pageSize=-5", 1, 1, 1),
        ("page=-9223372036854775808", 1, 20, 5),
        ("pageSize=0", 1, 1, 1),
        ("pageSize=1000000", 1, 100, 5),
        ("pageSize=9223372036854775807", 1, 100, 5),
        // the ticket: the offset used to overflow (debug panic, release wraparound)
        ("page=9223372036854775807&pageSize=2", i64::MAX, 2, 0),
        ("page=9223372036854775807", i64::MAX, 20, 0),
        (
            "page=4611686018427387905&pageSize=2",
            4611686018427387905,
            2,
            0,
        ),
        // the product that wrapped to a small offset in a release build, served page one again
        (
            "page=4611686018427387905&pageSize=100",
            4611686018427387905,
            100,
            0,
        ),
        ("page=4294967296&pageSize=100", 4294967296, 100, 0),
    ] {
        let path = format!("/api/clusters/{cluster}/incidents?{query}");
        let response = get(&built, &token, &path).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{query}: {}",
            response.text()
        );
        let body = response.json();
        assert_eq!(body["page"].as_i64(), Some(page), "{query}");
        assert_eq!(body["pageSize"].as_i64(), Some(size), "{query}");
        assert_eq!(body["total"].as_i64(), Some(5), "{query}");
        assert_eq!(
            body["items"].as_array().map(Vec::len),
            Some(items),
            "{query}"
        );
    }
}

#[tokio::test]
async fn the_incident_pages_without_a_database_add_up_to_the_list() {
    let (built, token, cluster) = app_with_incidents(7).await;
    for size in [1, 2, 3, 7, 8] {
        let mut seen = Vec::new();
        for page in 1..=9 {
            let path = format!("/api/clusters/{cluster}/incidents?page={page}&pageSize={size}");
            let body = get(&built, &token, &path).await.json();
            let items = body["items"].as_array().expect("items").clone();
            assert!(items.len() <= size, "size {size} page {page}");
            seen.extend(items.iter().map(|i| i["id"].as_str().unwrap().to_string()));
        }
        let mut distinct = seen.clone();
        distinct.sort();
        distinct.dedup();
        assert_eq!(seen.len(), 7, "size {size}: every incident once, none lost");
        assert_eq!(distinct.len(), 7, "size {size}: no incident twice");
    }
}

#[tokio::test]
async fn the_audit_list_without_a_database_echoes_the_clamped_window() {
    let (built, token, cluster) = app_with_incidents(0).await;
    // (query, page served, page size served): the database path answers the same numbers
    for (query, page, size) in [
        ("", 1u64, 50u64),
        ("page=0", 1, 50),
        ("page=3&pageSize=7", 3, 7),
        ("pageSize=0", 1, 1),
        ("pageSize=200", 1, 200),
        ("pageSize=201", 1, 200),
        ("pageSize=4294967295", 1, 200),
        ("page=4294967295&pageSize=4294967295", 4294967295, 200),
    ] {
        let path = format!("/api/clusters/{cluster}/audit?{query}");
        let response = get(&built, &token, &path).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{query}: {}",
            response.text()
        );
        let body = response.json();
        assert_eq!(body["page"].as_u64(), Some(page), "{query}");
        assert_eq!(body["pageSize"].as_u64(), Some(size), "{query}");
        assert_eq!(body["items"], serde_json::json!([]), "{query}");
    }
}

#[tokio::test]
async fn the_page_parameters_the_extractor_refuses_never_reach_the_window() {
    let (built, user_token, cluster) = app_with_incidents(1).await;
    let admin_token = built.app.stub.mint(&token_spec(Who::Admin, None));
    let incidents = format!("/api/clusters/{cluster}/incidents");
    let audit = format!("/api/clusters/{cluster}/audit");
    // refused by every paged route: not a number, empty, a sign or a decimal point, a repeated
    // parameter, and a number that does not fit even an i64 / a u32
    let everywhere = [
        "page=abc",
        "page=",
        "page=%20",
        "page=+1",
        "page=1.5",
        "page=1e3",
        "page=0x10",
        "page=1&page=2",
        "pageSize=abc",
        "pageSize=1.5",
        "pageSize=5&pageSize=6",
        "page=18446744073709551615",
        "page=9223372036854775808",
        "pageSize=18446744073709551616",
    ];
    for (route, token) in [
        (&incidents, &user_token),
        (&audit, &user_token),
        (&CUSTOMERS.to_string(), &admin_token),
    ] {
        for query in everywhere {
            let response = get(&built, token, &format!("{route}?{query}")).await;
            assert_eq!(
                response.status,
                StatusCode::BAD_REQUEST,
                "{route}?{query}: {}",
                response.text()
            );
        }
    }
    // the two u32 routes also refuse a negative number and anything above u32::MAX, which the
    // incident list (an i64) clamps or serves
    for (route, token) in [
        (&audit, &user_token),
        (&CUSTOMERS.to_string(), &admin_token),
    ] {
        for query in [
            "page=-1",
            "pageSize=-1",
            "page=-9223372036854775808",
            "page=4294967296",
            "pageSize=4294967296",
            "page=9223372036854775807&pageSize=2",
        ] {
            let response = get(&built, token, &format!("{route}?{query}")).await;
            assert_eq!(
                response.status,
                StatusCode::BAD_REQUEST,
                "{route}?{query}: {}",
                response.text()
            );
        }
    }
    for query in ["page=-1", "pageSize=-1", "page=4294967296"] {
        let response = get(&built, &user_token, &format!("{incidents}?{query}")).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{query}: {}",
            response.text()
        );
    }
}

#[tokio::test]
async fn the_customer_list_without_a_database_cuts_pages_that_wrapped_before() {
    // In a release build `(page - 1) * page_size` on two u32s wrapped: `page=536870913&pageSize=200`
    // is 2^29 * 200 = 25 * 2^32, which is 0, so the base answered the FIRST page for a page far
    // past the end (observed on the release binary of 0e64e03). The users here are the plain
    // user and the platform admin that signed in.
    let (built, user_token, _cluster) = app_with_incidents(0).await;
    let admin_token = built.app.stub.mint(&token_spec(Who::Admin, None));
    // both users exist in the store once they have made a request
    let signed_in = get(&built, &admin_token, "/api/auth/me").await;
    assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.text());
    let all = get(&built, &admin_token, CUSTOMERS).await.json();
    let total = all["total"].as_u64().expect("a total");
    assert!(total >= 2, "{all}");
    for query in [
        "page=536870913&pageSize=200",
        "page=2147483649&pageSize=2",
        "page=1073741825&pageSize=4",
        "page=4294967295&pageSize=200",
    ] {
        let body = get(&built, &admin_token, &format!("{CUSTOMERS}?{query}"))
            .await
            .json();
        assert_eq!(body["items"], serde_json::json!([]), "{query}");
        assert_eq!(body["total"].as_u64(), Some(total), "{query}");
    }
    let _ = user_token;
}
