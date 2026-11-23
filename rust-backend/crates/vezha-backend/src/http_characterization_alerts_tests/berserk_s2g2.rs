//! BERSERK RUN 1, STAGE 2, group 2, VEZHA-125: the database tests the run owed for the one
//! ownership rule of the update and delete routes of alert rules, rule groups and process
//! favorites (database tier, the real router and SQL, the alerts suite's world).
//!
//! Owed and paid here: the access-grant holder (an Owner-rank caller: any item), the Admin and
//! Owner cells for items a MANAGER created (rule, group, favorite), a Viewer or another Manager
//! refused for an item they did not create (and a Manager for the Viewer's seeded rule and
//! favorite), and a refused call writes no row and no audit row.

use axum::http::StatusCode;

use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of,
    run_sql, scalar,
};

/// One family of items: how to create one, its id route, the table, and the refusal code of the
/// delete route.
struct Family {
    label: &'static str,
    create_path: &'static str,
    create_body: &'static str,
    item_path: &'static str,
    table: &'static str,
    delete_denied_code: &'static str,
}

const FAMILIES: [Family; 3] = [
    Family {
        label: "alert rule",
        create_path: "/api/clusters/{cluster_id}/alert-rules",
        create_body: super::RULE_BODY,
        item_path: "/api/clusters/{cluster_id}/alert-rules/",
        table: "alert_rules",
        delete_denied_code: "0x0005000A",
    },
    Family {
        label: "alert rule group",
        create_path: "/api/clusters/{cluster_id}/alert-rule-groups",
        create_body: super::GROUP_BODY,
        item_path: "/api/clusters/{cluster_id}/alert-rule-groups/",
        table: "alert_rule_groups",
        delete_denied_code: "0x0005001E",
    },
    Family {
        label: "process favorite",
        create_path: "/api/clusters/{cluster_id}/process-favorites",
        create_body: super::FAVORITE_BODY,
        item_path: "/api/clusters/{cluster_id}/process-favorites/",
        table: "process_favorites",
        delete_denied_code: "0x000F0009",
    },
];

/// Creates an item of `family` as `who` and returns its id.
async fn create_as(built: &Built, who: Who, family: &Family) -> String {
    let created = call(
        built,
        Some(who),
        "POST",
        family.create_path,
        Some(family.create_body),
    )
    .await;
    assert!(
        created.status.is_success(),
        "{who:?} creates a {}: {} {}",
        family.label,
        created.status,
        created.text()
    );
    created.json()["id"]
        .as_str()
        .unwrap_or_else(|| panic!("the new {} has an id: {}", family.label, created.text()))
        .to_string()
}

async fn rows_of(built: &Built, family: &Family, id: &str) -> String {
    scalar(
        built,
        &format!(
            "SELECT count(*)::text FROM {} WHERE id = '{id}'",
            family.table
        ),
    )
    .await
}

const AUDIT_ROWS: &str = "SELECT count(*)::text FROM audit_log";

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_cell_of_the_delete_rule_for_an_item_a_manager_created() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for family in &FAMILIES {
        // refused: a Viewer, a non-member; the item stays, nothing is written, the family's code
        for who in [Who::Viewer, Who::Outsider] {
            let id = create_as(&built, Who::Manager, family).await;
            let path = format!("{}{id}", family.item_path);
            let audit = scalar(&built, AUDIT_ROWS).await;
            let refused = call(&built, Some(who), "DELETE", &path, None).await;
            assert_eq!(
                (refused.status, code_of(&refused).as_deref()),
                (StatusCode::FORBIDDEN, Some(family.delete_denied_code)),
                "{who:?} deletes the Manager's {}: {}",
                family.label,
                refused.text()
            );
            assert_eq!(rows_of(&built, family, &id).await, "1", "{who:?}");
            assert_eq!(
                scalar(&built, AUDIT_ROWS).await,
                audit,
                "{who:?}: a refused delete writes no audit row"
            );
            // clean up through the creator
            let own = call(&built, Some(Who::Manager), "DELETE", &path, None).await;
            assert!(own.status.is_success(), "{}", own.text());
        }
        // allowed: the creator, a cluster Admin, the cluster Owner, a platform admin
        for who in [Who::Manager, Who::ClusterAdmin, Who::Owner, Who::Admin] {
            let id = create_as(&built, Who::Manager, family).await;
            let path = format!("{}{id}", family.item_path);
            let deleted = call(&built, Some(who), "DELETE", &path, None).await;
            assert!(
                deleted.status.is_success(),
                "{who:?} deletes the Manager's {}: {} {}",
                family.label,
                deleted.status,
                deleted.text()
            );
            assert_eq!(rows_of(&built, family, &id).await, "0", "{who:?}");
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_access_grant_holder_ranks_as_an_owner_for_the_items_of_others() {
    // `cluster_access_grants` is a table of older deployments (the schema never creates it): its
    // holder is an Owner on every gate, so the holder may delete anyone's item. Before the grant
    // the same person (the outsider) is refused: the control.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let mut made = Vec::new();
    for family in &FAMILIES {
        let id = create_as(&built, Who::Manager, family).await;
        let path = format!("{}{id}", family.item_path);
        let refused = call(&built, Some(Who::Outsider), "DELETE", &path, None).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", family.label);
        assert_eq!(rows_of(&built, family, &id).await, "1");
        made.push((family, id, path));
    }
    run_sql(
        &built,
        "CREATE TABLE IF NOT EXISTS cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL); \
         INSERT INTO cluster_access_grants (cluster_id, user_id) VALUES ('{cluster_id}', '{outsider_user_id}')",
    )
    .await;
    for (family, id, path) in made {
        let deleted = call(&built, Some(Who::Outsider), "DELETE", &path, None).await;
        assert!(
            deleted.status.is_success(),
            "the holder deletes the Manager's {}: {} {}",
            family.label,
            deleted.status,
            deleted.text()
        );
        assert_eq!(rows_of(&built, family, &id).await, "0", "{}", family.label);
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_manager_who_is_not_the_creator_is_refused_for_the_viewers_items_and_nothing_is_written()
{
    // the world's rule and favorite were created by the Viewer: another Manager may not delete
    // them, the Viewer (the creator) and the Admin may
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for (what, path, table, id_name) in [
        (
            "rule",
            "/api/clusters/{cluster_id}/alert-rules/{viewer_rule_id}",
            "alert_rules",
            "viewer_rule_id",
        ),
        (
            "favorite",
            "/api/clusters/{cluster_id}/process-favorites/{viewer_favorite_id}",
            "process_favorites",
            "viewer_favorite_id",
        ),
    ] {
        let count = format!("SELECT count(*)::text FROM {table} WHERE id = '{{{id_name}}}'");
        let audit = scalar(&built, AUDIT_ROWS).await;
        let refused = call(&built, Some(Who::Manager), "DELETE", path, None).await;
        assert_eq!(
            refused.status,
            StatusCode::FORBIDDEN,
            "{what}: {}",
            refused.text()
        );
        assert_eq!(scalar(&built, &count).await, "1", "{what}");
        assert_eq!(scalar(&built, AUDIT_ROWS).await, audit, "{what}");
        let deleted = call(&built, Some(Who::ClusterAdmin), "DELETE", path, None).await;
        assert!(deleted.status.is_success(), "{what}: {}", deleted.text());
        assert_eq!(scalar(&built, &count).await, "0", "{what}");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_update_routes_follow_the_same_rule_for_a_rule_and_a_group_of_a_manager() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for (family, body, denied) in [
        (&FAMILIES[0], super::UPDATE_RULE_BODY, "0x00050006"),
        (&FAMILIES[1], super::UPDATE_GROUP_BODY, "0x0005001B"),
    ] {
        let id = create_as(&built, Who::Manager, family).await;
        let path = format!("{}{id}", family.item_path);
        let snapshot = format!(
            "SELECT md5(t::text) FROM {} t WHERE id = '{id}'",
            family.table
        );
        let before = scalar(&built, &snapshot).await;
        for who in [Who::Viewer, Who::Outsider] {
            let refused = call(&built, Some(who), "PUT", &path, Some(body)).await;
            assert_eq!(
                (refused.status, code_of(&refused).as_deref()),
                (StatusCode::FORBIDDEN, Some(denied)),
                "{who:?} updates the Manager's {}: {}",
                family.label,
                refused.text()
            );
            assert_eq!(scalar(&built, &snapshot).await, before, "{who:?}");
        }
        for who in [Who::Manager, Who::ClusterAdmin, Who::Owner, Who::Admin] {
            let before = scalar(&built, &snapshot).await;
            let updated = call(&built, Some(who), "PUT", &path, Some(body)).await;
            assert!(
                updated.status.is_success(),
                "{who:?} updates the Manager's {}: {} {}",
                family.label,
                updated.status,
                updated.text()
            );
            // the second identical update changes nothing, the first changed the row
            if who == Who::Manager {
                assert_ne!(scalar(&built, &snapshot).await, before, "the update wrote");
            }
        }
    }
}

/// VEZHA-125 round 2, the `map_err` closures of the statements that load a group (PUT and DELETE)
/// or a favorite (DELETE) before the ownership rule is applied: the column the statement reads
/// (`user_id`, the creator) is renamed in the test's own database, and the route answers 500 with
/// the statement's fixed text (no SQL, no column), writes nothing and does not read the failed
/// load as "not found" or as permission. With the column back, the same call works.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_load_of_a_group_or_a_favorite_is_a_500_and_nothing_is_written_or_allowed() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    // (family, method, body, the text of the statement)
    let cases: [(&Family, &str, Option<&str>, &str); 3] = [
        (
            &FAMILIES[1],
            "PUT",
            Some(super::UPDATE_GROUP_BODY),
            "failed to load group",
        ),
        (&FAMILIES[1], "DELETE", None, "failed to load group"),
        (&FAMILIES[2], "DELETE", None, "failed to load favorite"),
    ];
    for (family, method, body, message) in cases {
        let id = create_as(&built, Who::Manager, family).await;
        let path = format!("{}{id}", family.item_path);
        let snapshot = format!(
            "SELECT md5(t::text) FROM {} t WHERE id = '{id}'",
            family.table
        );
        let before = scalar(&built, &snapshot).await;
        let audit = scalar(&built, AUDIT_ROWS).await;
        run_sql(
            &built,
            &format!(
                "ALTER TABLE {} RENAME COLUMN user_id TO user_gone",
                family.table
            ),
        )
        .await;
        // the creator and an Admin alike: a read that failed grants nothing and refuses nothing
        let mut answers = Vec::new();
        for who in [Who::Manager, Who::ClusterAdmin] {
            answers.push((who, call(&built, Some(who), method, &path, body).await));
        }
        run_sql(
            &built,
            &format!(
                "ALTER TABLE {} RENAME COLUMN user_gone TO user_id",
                family.table
            ),
        )
        .await;
        for (who, failed) in answers {
            assert_eq!(
                failed.status,
                StatusCode::INTERNAL_SERVER_ERROR,
                "{who:?} {method} {}: {}",
                family.label,
                failed.text()
            );
            assert!(
                failed.text().contains(message),
                "{who:?} {method} {}: {}",
                family.label,
                failed.text()
            );
            assert!(
                !failed.text().contains("user_gone") && !failed.text().contains("SELECT"),
                "no SQL in the answer: {}",
                failed.text()
            );
        }
        assert_eq!(rows_of(&built, family, &id).await, "1", "{}", family.label);
        assert_eq!(scalar(&built, &snapshot).await, before, "{}", family.label);
        assert_eq!(scalar(&built, AUDIT_ROWS).await, audit, "{}", family.label);
        // the column is back: the same call works for its creator
        let works = call(&built, Some(Who::Manager), method, &path, body).await;
        assert!(
            works.status.is_success(),
            "{method} {}: {} {}",
            family.label,
            works.status,
            works.text()
        );
    }
}

/// VEZHA-125 round 2: the ownership rule reads the caller's rank through the central role read
/// (`require_may_modify_cluster_object_db`), which reads the cluster's owner. When that read fails
/// (the owner's row cannot be read: a generated column that raises for the owner's row only, the
/// callers' own rows stay readable) the routes answer 500 with that statement's fixed text, never
/// "denied" and never "allowed", and the item is untouched.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_read_of_the_owners_standing_is_a_500_for_the_ownership_rule_of_every_family() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for (family, method, body) in [
        (&FAMILIES[0], "PUT", Some(super::UPDATE_RULE_BODY)),
        (&FAMILIES[0], "DELETE", None),
        (&FAMILIES[1], "PUT", Some(super::UPDATE_GROUP_BODY)),
        (&FAMILIES[1], "DELETE", None),
        (&FAMILIES[2], "DELETE", None),
    ] {
        let id = create_as(&built, Who::Manager, family).await;
        let path = format!("{}{id}", family.item_path);
        let snapshot = format!(
            "SELECT md5(t::text) FROM {} t WHERE id = '{id}'",
            family.table
        );
        let before = scalar(&built, &snapshot).await;
        run_sql(
            &built,
            "ALTER TABLE app_users DROP COLUMN platform_paused; \
             ALTER TABLE app_users ADD COLUMN platform_paused BOOLEAN GENERATED ALWAYS AS ( \
               CASE WHEN id = '{owner_user_id}'::uuid THEN (1 / (length(id::text) - 36)) = 0 \
               ELSE FALSE END)",
        )
        .await;
        let failed = call(&built, Some(Who::Manager), method, &path, body).await;
        run_sql(
            &built,
            "ALTER TABLE app_users DROP COLUMN platform_paused; \
             ALTER TABLE app_users ADD COLUMN platform_paused BOOLEAN NOT NULL DEFAULT FALSE",
        )
        .await;
        assert_eq!(
            failed.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{method} {}: {}",
            family.label,
            failed.text()
        );
        assert!(
            failed
                .text()
                .contains("failed to load cluster for role check"),
            "{method} {}: {}",
            family.label,
            failed.text()
        );
        assert_eq!(rows_of(&built, family, &id).await, "1", "{}", family.label);
        assert_eq!(scalar(&built, &snapshot).await, before, "{}", family.label);
        let works = call(&built, Some(Who::Manager), method, &path, body).await;
        assert!(
            works.status.is_success(),
            "{method} {}: {} {}",
            family.label,
            works.status,
            works.text()
        );
    }
}
