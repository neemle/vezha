//! VEZHA-35 PG1: characterization of the process favourites routes, written BEFORE their SQL moved into the Postgres
//! adapter and kept unchanged after it. Everything runs on the database tier through the real router and the real
//! database; every expectation was observed on the code that still held the SQL in `http/favorites.rs`.
//!
//! What the older suites of this module already pin (and this file does not repeat): the role gates and the refusals
//! (VEZHA-105, 121, 125, the matrices), the audit row per write and the failed-write footprints (VEZHA-106), the
//! duplicate race, the database without the unique index and the long pattern (VEZHA-135). What is added here is what
//! the move to a repository could change without any of those noticing: the ORDER of the list, the unit of the
//! duplicate rule (cluster and pattern, byte for byte), what a refused duplicate leaves behind, the bounded audit
//! detail (characters, not bytes), the client address of the audit row and the exact shape of the timestamps on the wire.

use axum::http::StatusCode;

use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of,
    run_sql, scalar, world_id,
};

const FAVORITES: &str = "/api/clusters/{cluster_id}/process-favorites";
const OTHER_FAVORITES: &str = "/api/clusters/{other_cluster_id}/process-favorites";

fn body(cluster_key: &str, pattern: &str, name: &str) -> String {
    format!(
        r#"{{"clusterId":"{{{cluster_key}}}","cmdlinePattern":"{pattern}","displayName":"{name}"}}"#
    )
}

async fn create(
    built: &Built,
    who: Who,
    path: &str,
    payload: &str,
) -> crate::http_harness::HttpResponse {
    call(built, Some(who), "POST", path, Some(payload)).await
}

fn id_of(response: &crate::http_harness::HttpResponse) -> String {
    response.json()["id"]
        .as_str()
        .unwrap_or_else(|| panic!("an id in {}", response.text()))
        .to_string()
}

async fn favourites_of(built: &Built, who: Who, path: &str) -> Vec<serde_json::Value> {
    let listed = call(built, Some(who), "GET", path, None).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text());
    listed.json().as_array().expect("an array").clone()
}

/// The rows of the table and the audit rows of the create, as `rows/audit`.
async fn counts(built: &Built) -> String {
    scalar(
        built,
        "SELECT (SELECT count(*) FROM process_favorites)::text || '/' \
         || (SELECT count(*) FROM audit_log WHERE action = 'CreateProcessFavorite')::text",
    )
    .await
}

/// The list is `ORDER BY created_at ASC` and holds the favourites of ONE cluster. Not creation order by accident: the
/// dates are moved by SQL and the list follows them.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_list_follows_created_at_and_holds_only_its_cluster() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let cluster = world_id(&built, "cluster_id");
    let other = world_id(&built, "other_cluster_id");

    let mut ids = Vec::new();
    for pattern in ["pg1-order-a", "pg1-order-b", "pg1-order-c"] {
        let made = create(
            &built,
            Who::Owner,
            FAVORITES,
            &body("cluster_id", pattern, pattern),
        )
        .await;
        assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
        ids.push(id_of(&made));
    }
    let foreign = create(
        &built,
        Who::Admin,
        OTHER_FAVORITES,
        &body("other_cluster_id", "pg1-order-foreign", "foreign"),
    )
    .await;
    assert_eq!(foreign.status, StatusCode::CREATED, "{}", foreign.text());

    // the creation order, and no row of another cluster
    let listed = favourites_of(&built, Who::Owner, FAVORITES).await;
    assert!(
        listed.iter().all(|f| f["clusterId"] == cluster),
        "only this cluster's favourites: {listed:?}"
    );
    let mine = |listed: &[serde_json::Value]| -> Vec<String> {
        listed
            .iter()
            .filter(|f| {
                f["cmdlinePattern"]
                    .as_str()
                    .unwrap()
                    .starts_with("pg1-order-")
            })
            .map(|f| f["id"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(mine(&listed), ids, "created_at ascending is creation order");
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM process_favorites WHERE cluster_id = '{cluster_id}'"
        )
        .await,
        listed.len().to_string(),
        "the list is every favourite of the cluster, nothing more"
    );
    let other_listed = favourites_of(&built, Who::Admin, OTHER_FAVORITES).await;
    assert!(other_listed.iter().all(|f| f["clusterId"] == other));
    assert!(
        other_listed
            .iter()
            .any(|f| f["cmdlinePattern"] == "pg1-order-foreign")
    );

    // the dates decide, not the id and not the insertion order
    run_sql(
        &built,
        &format!(
            "UPDATE process_favorites SET created_at = TIMESTAMPTZ '2030-01-03 00:00:00+00' WHERE id = '{}'; \
             UPDATE process_favorites SET created_at = TIMESTAMPTZ '2030-01-02 00:00:00+00' WHERE id = '{}'; \
             UPDATE process_favorites SET created_at = TIMESTAMPTZ '2030-01-01 00:00:00+00' WHERE id = '{}';",
            ids[0], ids[1], ids[2]
        ),
    )
    .await;
    let listed = favourites_of(&built, Who::Owner, FAVORITES).await;
    let expected: Vec<String> = ids.iter().rev().cloned().collect();
    assert_eq!(mine(&listed), expected, "the list follows created_at");
}

/// One favourite per (cluster, pattern), the pattern compared byte for byte; a refused duplicate changes nothing
/// (no row, no audit row) and answers `0x000F0006`; the same pattern in another cluster is a new favourite.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_duplicate_is_refused_per_cluster_and_pattern_and_leaves_nothing_behind() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let first = create(
        &built,
        Who::Owner,
        FAVORITES,
        &body("cluster_id", "pg1-dup", "first"),
    )
    .await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.text());
    let after_first = counts(&built).await;

    // the same pair, whoever asks, whatever the display name
    for (who, name) in [(Who::Owner, "first"), (Who::Manager, "another name")] {
        let again = create(&built, who, FAVORITES, &body("cluster_id", "pg1-dup", name)).await;
        assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.text());
        assert_eq!(code_of(&again).as_deref(), Some("0x000F0006"));
    }
    assert_eq!(
        counts(&built).await,
        after_first,
        "a refusal writes nothing"
    );

    // what differs in the key is another favourite: the cluster, the case, a trailing blank
    let accepted = [
        (
            Who::Admin,
            OTHER_FAVORITES,
            body("other_cluster_id", "pg1-dup", "other cluster"),
        ),
        (
            Who::Owner,
            FAVORITES,
            body("cluster_id", "PG1-DUP", "upper case"),
        ),
        (
            Who::Owner,
            FAVORITES,
            body("cluster_id", "pg1-dup ", "trailing blank"),
        ),
    ];
    for (who, path, payload) in &accepted {
        let made = create(&built, *who, path, payload).await;
        assert_eq!(
            made.status,
            StatusCode::CREATED,
            "{payload}: {}",
            made.text()
        );
    }
    let after = counts(&built).await;
    let (rows_before, audit_before) = after_first.split_once('/').unwrap();
    let (rows_after, audit_after) = after.split_once('/').unwrap();
    assert_eq!(
        rows_after.parse::<u32>().unwrap(),
        rows_before.parse::<u32>().unwrap() + 3
    );
    assert_eq!(
        audit_after.parse::<u32>().unwrap(),
        audit_before.parse::<u32>().unwrap() + 3,
        "one audit row per favourite that was made"
    );
}

/// The audit row carries the first 64 CHARACTERS of the display name (`left(.., 64)`: characters, not bytes), the
/// actor, the cluster of the favourite, the favourite as the target and the client address; the delete writes the same
/// shape under its own action. The answer to the create carries the full name.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_audit_detail_is_bounded_in_characters_and_carries_the_client_address() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let cluster = world_id(&built, "cluster_id");

    for (pattern, glyph) in [
        ("pg1-two-byte", "é"),
        ("pg1-four-byte", "😀"),
        ("pg1-ascii", "n"),
    ] {
        let name = glyph.repeat(70);
        let made = create(
            &built,
            Who::Owner,
            FAVORITES,
            &body("cluster_id", pattern, &name),
        )
        .await;
        assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
        assert_eq!(
            made.json()["displayName"],
            name,
            "the full name is stored and answered"
        );
        let id = id_of(&made);
        assert_eq!(
            scalar(
                &built,
                &format!(
                    "SELECT ((metadata->>'name') = repeat('{glyph}', 64) \
                            AND (SELECT count(*) FROM jsonb_object_keys(metadata)) = 1)::text \
                     FROM audit_log WHERE action = 'CreateProcessFavorite' AND resource_id = '{id}'"
                )
            )
            .await,
            "true",
            "{pattern}: the detail is the first 64 characters of the name and nothing else"
        );
        assert_eq!(
            scalar(
                &built,
                &format!(
                    "SELECT concat_ws('|', cluster_id, actor_type, resource_type, \
                                          (coalesce(ip, '-') <> '-')::text) \
                     FROM audit_log WHERE action = 'CreateProcessFavorite' AND resource_id = '{id}'"
                )
            )
            .await,
            format!("{cluster}|User|ProcessFavorite|true"),
            "{pattern}: cluster, actor type, resource type, an address"
        );
        let deleted = call(
            &built,
            Some(Who::Owner),
            "DELETE",
            &format!("{FAVORITES}/{id}"),
            None,
        )
        .await;
        assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
        assert_eq!(
            scalar(
                &built,
                &format!(
                    // the harness gives every request an address of its own (`10.a.b.c`, the X-Forwarded-For it sends, counting
                    // across the whole process): each audit row carries the address of ITS request
                    "SELECT (c.ip ~ '^10\\.[0-9]+\\.[0-9]+\\.[0-9]+$')::text || '|' || (d.ip ~ '^10\\.[0-9]+\\.[0-9]+\\.[0-9]+$')::text || '|' || (c.ip <> d.ip)::text || '|' || (c.actor_id = d.actor_id) || '|' \
                            || (c.cluster_id = d.cluster_id) || '|' || (d.metadata->>'name' = c.metadata->>'name') \
                     FROM audit_log c, audit_log d \
                     WHERE c.action = 'CreateProcessFavorite' AND c.resource_id = '{id}' \
                       AND d.action = 'DeleteProcessFavorite' AND d.resource_id = '{id}'"
                )
            )
            .await,
            "true|true|true|true|true|true",
            "{pattern}: the delete row has the shape of the create row (and the address of its own request)"
        );
        assert_eq!(
            scalar(
                &built,
                &format!("SELECT count(*)::text FROM process_favorites WHERE id = '{id}'")
            )
            .await,
            "0"
        );
    }
}

/// The wire shape of a favourite: the six camelCase members and the timestamp as `to_rfc3339` prints it (the same text in
/// the create answer and in the list, whole seconds without a fraction, microseconds with one).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_favourite_has_six_members_and_the_timestamp_is_printed_the_same_in_both_answers() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let owner = world_id(&built, "owner_user_id");
    let cluster = world_id(&built, "cluster_id");

    let made = create(
        &built,
        Who::Owner,
        FAVORITES,
        &body("cluster_id", "pg1-shape", "shape"),
    )
    .await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
    let created = made.json();
    let mut keys: Vec<&str> = created
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "clusterId",
            "cmdlinePattern",
            "createdAt",
            "displayName",
            "id",
            "userId"
        ]
    );
    assert_eq!(created["userId"], owner);
    assert_eq!(created["clusterId"], cluster);
    assert_eq!(created["cmdlinePattern"], "pg1-shape");
    assert_eq!(created["displayName"], "shape");
    let id = id_of(&made);

    let listed = favourites_of(&built, Who::Owner, FAVORITES).await;
    let entry = listed.iter().find(|f| f["id"] == id).expect("it is listed");
    assert_eq!(
        entry["createdAt"], created["createdAt"],
        "the same text in both answers"
    );
    assert_eq!(entry, &created);

    for (stored, printed) in [
        ("2031-02-03 04:05:06+00", "2031-02-03T04:05:06+00:00"),
        (
            "2031-02-03 04:05:06.123456+00",
            "2031-02-03T04:05:06.123456+00:00",
        ),
        ("2031-02-03 04:05:06.5+00", "2031-02-03T04:05:06.500+00:00"),
        ("2031-02-03 06:05:06+02", "2031-02-03T04:05:06+00:00"),
    ] {
        run_sql(
            &built,
            &format!(
                "UPDATE process_favorites SET created_at = TIMESTAMPTZ '{stored}' WHERE id = '{id}'"
            ),
        )
        .await;
        let listed = favourites_of(&built, Who::Owner, FAVORITES).await;
        let entry = listed.iter().find(|f| f["id"] == id).expect("it is listed");
        assert_eq!(entry["createdAt"], printed, "stored {stored}");
    }
}
