//! VEZHA-35 PG2a: the golden of what the favourites routes make of the CLUSTER they are asked about, written BEFORE the lookup of
//! the cluster's maker left the favourites port for the clusters port (`ClusterDirectory`) and kept unchanged after it.
//!
//! The three favourites routes begin with one read of `clusters` (the owner, which the access check then compares the caller
//! with): a cluster that is not there is the route's own 404, one that is there gives the access check the maker it stores. The
//! suites around this one pin the roles and the refusals on the fixture's two clusters; what is added here is what a change of
//! WHERE that read lives could alter without any of them noticing: a cluster id nobody has (for every kind of caller, before any
//! access question is asked), a cluster that was deleted (and took its favourites with it), a cluster of ANOTHER maker (the fixture
//! owner is refused and its maker is let in, and the other way round after the maker changes: nothing is remembered), and the
//! shape of the row (a cluster with every optional column empty and one with all of them filled are read alike).
//!
//! Every expectation was observed on the code that still held `cluster_owner` on the favourites port (`d9c7eb10`) and is
//! the same after the move.

use axum::http::StatusCode;
use uuid::Uuid;

use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, run_sql,
    scalar, world_id,
};
use crate::characterization::status_code_text;

const BODY: &str = r#"{"clusterId":"x","cmdlinePattern":"pg2a golden","displayName":"golden"}"#;

fn answer(response: &crate::http_harness::HttpResponse) -> (StatusCode, String, String) {
    status_code_text(response)
}

fn text(status: StatusCode, code: &str, text: &str) -> (StatusCode, String, String) {
    (status, code.to_string(), text.to_string())
}

/// `rows/audit rows` of the favourites: what a refusal must leave as it found it.
async fn footprint(built: &Built) -> String {
    scalar(
        built,
        "SELECT (SELECT count(*) FROM process_favorites)::text || '/' || \
         (SELECT count(*) FROM audit_log WHERE resource_type = 'ProcessFavorite')::text",
    )
    .await
}

/// A cluster of `owner` with ONLY its mandatory columns (every optional one is NULL).
async fn bare_cluster(built: &Built, owner: &str) -> String {
    let id = Uuid::new_v4().to_string();
    run_sql(
        built,
        &format!(
            "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
             VALUES ('{id}', '{owner}', 'pg2a bare', 90)"
        ),
    )
    .await;
    id
}

/// A cluster of `owner` with EVERY optional column filled.
async fn full_cluster(built: &Built, owner: &str) -> String {
    let id = Uuid::new_v4().to_string();
    run_sql(
        built,
        &format!(
            "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds, \
             metric_window_config_json, selected_charts_json, enabled_collectors_json) \
             VALUES ('{id}', '{owner}', 'pg2a full', 600, '{{}}', '[\"cpu\"]', '[\"cpu\",\"mem\"]')"
        ),
    )
    .await;
    id
}

/// A cluster id nobody has: the list is the route's 404 `0x000F0001`, the create is its 404 `0x000F0004`, for EVERY caller,
/// the unprivileged ones too (the lookup comes before any access question), and nothing is written.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_unknown_cluster_is_the_routes_own_404_before_any_access_question() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let before = footprint(&built).await;
    let nobody = Uuid::new_v4();
    let path = format!("/api/clusters/{nobody}/process-favorites");
    for who in [
        Who::Admin,
        Who::Owner,
        Who::ClusterAdmin,
        Who::Manager,
        Who::Viewer,
        Who::Outsider,
    ] {
        let listed = call(&built, Some(who), "GET", &path, None).await;
        assert_eq!(
            answer(&listed),
            text(StatusCode::NOT_FOUND, "0x000F0001", "cluster not found"),
            "list as {who:?}: {}",
            listed.text()
        );
        let created = call(&built, Some(who), "POST", &path, Some(BODY)).await;
        assert_eq!(
            answer(&created),
            text(StatusCode::NOT_FOUND, "0x000F0004", "cluster not found"),
            "create as {who:?}: {}",
            created.text()
        );
    }
    // the nil uuid is a cluster nobody has either
    let nil = call(
        &built,
        Some(Who::Admin),
        "GET",
        &format!("/api/clusters/{}/process-favorites", Uuid::nil()),
        None,
    )
    .await;
    assert_eq!(nil.status, StatusCode::NOT_FOUND, "{}", nil.text());
    // a path that is no uuid is refused before the lookup
    let bad = call(
        &built,
        Some(Who::Admin),
        "GET",
        "/api/clusters/not-a-uuid/process-favorites",
        None,
    )
    .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST, "{}", bad.text());
    assert_eq!(footprint(&built).await, before, "nothing was written");
}

/// A cluster that is deleted is an unknown cluster, and the favourites it had went with it (the foreign key cascades).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_deleted_cluster_is_unknown_and_its_favourites_went_with_it() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let outsider = world_id(&built, "outsider_user_id");
    let cluster = bare_cluster(&built, &outsider).await;
    let path = format!("/api/clusters/{cluster}/process-favorites");

    let made = call(&built, Some(Who::Outsider), "POST", &path, Some(BODY)).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
    let favorite = made.json()["id"].as_str().expect("an id").to_string();
    assert_eq!(
        call(&built, Some(Who::Admin), "GET", &path, None)
            .await
            .json()
            .as_array()
            .map(Vec::len),
        Some(1)
    );

    run_sql(&built, &format!("DELETE FROM clusters WHERE id = '{cluster}'")).await;
    assert_eq!(
        scalar(
            &built,
            &format!("SELECT count(*)::text FROM process_favorites WHERE cluster_id = '{cluster}'")
        )
        .await,
        "0",
        "the favourite went with its cluster"
    );

    for who in [Who::Admin, Who::Outsider, Who::Owner] {
        let listed = call(&built, Some(who), "GET", &path, None).await;
        assert_eq!(
            answer(&listed),
            text(StatusCode::NOT_FOUND, "0x000F0001", "cluster not found"),
            "list as {who:?}"
        );
        let created = call(&built, Some(who), "POST", &path, Some(BODY)).await;
        assert_eq!(
            answer(&created),
            text(StatusCode::NOT_FOUND, "0x000F0004", "cluster not found"),
            "create as {who:?}"
        );
        let deleted = call(
            &built,
            Some(who),
            "DELETE",
            &format!("{path}/{favorite}"),
            None,
        )
        .await;
        assert_eq!(
            answer(&deleted),
            text(StatusCode::NOT_FOUND, "0x000F0008", "favorite not found"),
            "delete as {who:?}"
        );
    }
}

/// A cluster of ANOTHER maker: its maker is let in (list 200, create 201), the fixture's owner is not (403 `0x000F0002` /
/// `0x000F0005`), a platform admin is; the cluster with every optional column empty and the one with all of them filled are read
/// alike.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_maker_of_a_cluster_is_the_stored_one_whatever_the_shape_of_its_row() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let outsider = world_id(&built, "outsider_user_id");
    for (shape, cluster) in [
        ("bare", bare_cluster(&built, &outsider).await),
        ("full", full_cluster(&built, &outsider).await),
    ] {
        let path = format!("/api/clusters/{cluster}/process-favorites");
        // the fixture's owner owns another cluster and nothing of this one
        let denied = call(&built, Some(Who::Owner), "GET", &path, None).await;
        assert_eq!(
            answer(&denied),
            text(StatusCode::FORBIDDEN, "0x000F0002", "cluster access denied"),
            "{shape}: list as the owner of another cluster"
        );
        let denied = call(&built, Some(Who::Owner), "POST", &path, Some(BODY)).await;
        assert_eq!(
            denied.status,
            StatusCode::FORBIDDEN,
            "{shape}: create as the owner of another cluster: {}",
            denied.text()
        );
        assert_eq!(code_of_text(&denied), "0x000F0005", "{shape}");
        // its maker is the one the cluster says
        let listed = call(&built, Some(Who::Outsider), "GET", &path, None).await;
        assert_eq!(listed.status, StatusCode::OK, "{shape}: {}", listed.text());
        assert_eq!(listed.json(), serde_json::json!([]), "{shape}");
        let made = call(&built, Some(Who::Outsider), "POST", &path, Some(BODY)).await;
        assert_eq!(
            made.status,
            StatusCode::CREATED,
            "{shape}: {}",
            made.text()
        );
        assert_eq!(made.json()["clusterId"], cluster.as_str(), "{shape}");
        // a platform admin reads any cluster
        let admin = call(&built, Some(Who::Admin), "GET", &path, None).await;
        assert_eq!(admin.status, StatusCode::OK, "{shape}: {}", admin.text());
        assert_eq!(admin.json().as_array().map(Vec::len), Some(1), "{shape}");
    }
}

fn code_of_text(response: &crate::http_harness::HttpResponse) -> String {
    status_code_text(response).1
}

/// The maker is read from the row on every request: the cluster changes hands and the next request sees it (the former maker is
/// refused, the new one is let in), and back again.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_change_of_maker_is_seen_by_the_next_request_and_nothing_is_remembered() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let owner = world_id(&built, "owner_user_id");
    let outsider = world_id(&built, "outsider_user_id");
    let cluster = world_id(&built, "cluster_id");
    let path = format!("/api/clusters/{cluster}/process-favorites");

    let at_start = call(&built, Some(Who::Owner), "GET", &path, None).await;
    assert_eq!(at_start.status, StatusCode::OK, "{}", at_start.text());
    let outsider_at_start = call(&built, Some(Who::Outsider), "GET", &path, None).await;
    assert_eq!(outsider_at_start.status, StatusCode::FORBIDDEN);

    run_sql(
        &built,
        &format!("UPDATE clusters SET owner_id = '{outsider}' WHERE id = '{cluster}'"),
    )
    .await;
    let former = call(&built, Some(Who::Owner), "GET", &path, None).await;
    assert_eq!(
        answer(&former),
        text(StatusCode::FORBIDDEN, "0x000F0002", "cluster access denied"),
        "the former maker"
    );
    let former_create = call(&built, Some(Who::Owner), "POST", &path, Some(BODY)).await;
    assert_eq!(
        former_create.status,
        StatusCode::FORBIDDEN,
        "the former maker creates: {}",
        former_create.text()
    );
    let new_maker = call(&built, Some(Who::Outsider), "GET", &path, None).await;
    assert_eq!(new_maker.status, StatusCode::OK, "{}", new_maker.text());
    let new_create = call(&built, Some(Who::Outsider), "POST", &path, Some(BODY)).await;
    assert_eq!(
        new_create.status,
        StatusCode::CREATED,
        "{}",
        new_create.text()
    );

    run_sql(
        &built,
        &format!("UPDATE clusters SET owner_id = '{owner}' WHERE id = '{cluster}'"),
    )
    .await;
    let back = call(&built, Some(Who::Owner), "GET", &path, None).await;
    assert_eq!(back.status, StatusCode::OK, "{}", back.text());
    let gone = call(&built, Some(Who::Outsider), "GET", &path, None).await;
    assert_eq!(gone.status, StatusCode::FORBIDDEN, "{}", gone.text());
}
