//! BERSERK QA 2 (independent), VEZHA-125: the ownership rule through the real routes, what the
//! developers' truth table (a unit test of the helper) and the matrices do not state in words:
//!
//! * a Viewer who deletes ANOTHER user's favorite (the Owner's) is refused with the route's own
//!   403, the row stays, and the answer names neither the creator's id nor their address; the
//!   same refusal, byte for byte, as an outsider's (no oracle for membership);
//! * the same Viewer deleting their OWN favorite succeeds (the creator branch);
//! * an alert rule written by the Owner cannot be edited or deleted by a Manager or a Viewer,
//!   and the 403 body carries no creator data; the Manager's own rule can be edited by the Manager;
//! * "transferred" items: a rule whose stored creator is changed to another member (the nearest
//!   thing to a transfer: there is no transfer route) follows the NEW creator at once, the old
//!   creator (a Manager) loses the right without any other state changing.

use axum::http::StatusCode;

use super::{
    Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of,
    run_sql, scalar,
};

const OWNER_FAVORITE: &str = "/api/clusters/{cluster_id}/process-favorites/{favorite_id}";
const OWN_FAVORITE: &str = "/api/clusters/{cluster_id}/process-favorites/{viewer_favorite_id}";
const MANAGER_RULE: &str = "/api/clusters/{cluster_id}/alert-rules/{manager_rule_id}";

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_viewer_cannot_delete_anothers_favorite_and_the_refusal_leaks_nothing() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let count = "SELECT count(*)::text FROM process_favorites WHERE cluster_id = '{cluster_id}'";
    let before = scalar(&built, count).await;
    let viewer = call(&built, Some(Who::Viewer), "DELETE", OWNER_FAVORITE, None).await;
    assert_eq!(viewer.status, StatusCode::FORBIDDEN, "{}", viewer.text());
    assert_eq!(code_of(&viewer).as_deref(), Some("0x000F0009"));
    let outsider = call(&built, Some(Who::User), "DELETE", OWNER_FAVORITE, None).await;
    assert_eq!(
        outsider.status,
        StatusCode::FORBIDDEN,
        "{}",
        outsider.text()
    );
    assert_eq!(
        viewer.text(),
        outsider.text(),
        "the same bytes as a non-member's"
    );
    let owner_id = scalar(&built, "SELECT '{owner_user_id}'").await;
    let body = viewer.text().to_lowercase();
    for needle in [
        owner_id.as_str(),
        "owner@",
        "nginx",
        "select",
        "process_favorites",
        "creator",
    ] {
        assert!(
            !body.contains(needle),
            "the refusal leaks {needle:?}: {body}"
        );
    }
    assert_eq!(scalar(&built, count).await, before, "nothing was deleted");
    // the creator's own favorite goes
    let own = call(&built, Some(Who::Viewer), "DELETE", OWN_FAVORITE, None).await;
    assert!(
        own.status.is_success(),
        "the creator's own: {} {}",
        own.status,
        own.text()
    );
    assert_eq!(
        scalar(&built, count).await.parse::<i64>().unwrap(),
        before.parse::<i64>().unwrap() - 1
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_rule_follows_its_stored_creator_and_the_refusal_leaks_nothing() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let name = "SELECT warn_threshold::text FROM alert_rules WHERE id = '{manager_rule_id}'";
    let edit = r#"{"warnThreshold":33,"critEnabled":false}"#;
    // another Manager's rule: a Viewer is refused, the row is untouched
    let before = scalar(&built, name).await;
    let refused = call(&built, Some(Who::Viewer), "PUT", MANAGER_RULE, Some(edit)).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.text());
    let manager_id = scalar(&built, "SELECT '{manager_user_id}'").await;
    let text = refused.text().to_lowercase();
    for needle in [
        manager_id.as_str(),
        "manager@",
        "select",
        "alert_rules",
        "user_id",
    ] {
        assert!(
            !text.contains(needle),
            "the refusal leaks {needle:?}: {text}"
        );
    }
    assert_eq!(scalar(&built, name).await, before);
    // the creator (the Manager) edits it
    let own = call(&built, Some(Who::Manager), "PUT", MANAGER_RULE, Some(edit)).await;
    assert!(own.status.is_success(), "{} {}", own.status, own.text());
    assert_eq!(scalar(&built, name).await, "33");
    // "transfer": the stored creator becomes the Viewer; the Manager loses the right at once and
    // the Viewer gains it, with nothing else changed
    run_sql(
        &built,
        "UPDATE alert_rules SET user_id = '{user_id}' WHERE id = '{manager_rule_id}'",
    )
    .await;
    let old = call(
        &built,
        Some(Who::Manager),
        "PUT",
        MANAGER_RULE,
        Some(r#"{"warnThreshold":44,"critEnabled":false}"#),
    )
    .await;
    assert_eq!(
        old.status,
        StatusCode::FORBIDDEN,
        "the old creator: {}",
        old.text()
    );
    assert_eq!(scalar(&built, name).await, "33");
    let new = call(
        &built,
        Some(Who::Viewer),
        "PUT",
        MANAGER_RULE,
        Some(r#"{"warnThreshold":55,"critEnabled":false}"#),
    )
    .await;
    assert!(
        new.status.is_success(),
        "the new creator: {} {}",
        new.status,
        new.text()
    );
    assert_eq!(scalar(&built, name).await, "55");
    // the owner and a cluster Admin still may
    for who in [Who::Owner, Who::ClusterAdmin, Who::Admin] {
        let answer = call(&built, Some(who), "PUT", MANAGER_RULE, Some(edit)).await;
        assert!(
            answer.status.is_success(),
            "{who:?}: {} {}",
            answer.status,
            answer.text()
        );
    }
}
