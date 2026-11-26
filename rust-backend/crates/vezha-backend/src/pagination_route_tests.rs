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
    // VEZHA-33 D1: the incident list needs the database, so what the extractor accepts is answered
    // by the pool's 503 here (never the extractor's 400)
    for query in ["page=-1", "pageSize=-1", "page=4294967296"] {
        let response = get(&built, &user_token, &format!("{incidents}?{query}")).await;
        assert_eq!(
            response.status,
            StatusCode::SERVICE_UNAVAILABLE,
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
