//! AUDIT-3 (QA finding F5 of AUDIT-2): an alert group's name is at most 200 characters when it is created or renamed (400 `0x00050028`
//! otherwise), and a group whose stored name is longer (made before the bound) stays usable. Database tier, through the real router and
//! the real SQL. The notices cut a long name for display: `alert_eval/tests/audit3.rs`.

use axum::http::StatusCode;

use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of,
    run_sql, scalar,
};

const GROUPS: &str = "/api/clusters/{cluster_id}/alert-rule-groups";
const GROUP: &str = "/api/clusters/{cluster_id}/alert-rule-groups/{group_id}";
const TOO_LONG: &str = "0x00050028";

fn create_body(name: &str) -> String {
    format!(r#"{{"clusterId":"{{cluster_id}}","name":"{name}","cooldownSeconds":120}}"#)
}

async fn groups(built: &Built) -> String {
    scalar(built, "SELECT count(*)::text FROM alert_rule_groups").await
}

async fn audit_rows(built: &Built) -> String {
    scalar(built, "SELECT count(*)::text FROM audit_log").await
}

async fn stored_name(built: &Built) -> String {
    scalar(
        built,
        "SELECT name FROM alert_rule_groups WHERE id = '{group_id}'",
    )
    .await
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_new_group_name_of_200_characters_is_accepted_and_one_of_201_is_refused() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    // the width of the characters changes the octets, never the verdict: the characters are counted
    for unit in ["x", "\u{e9}", "\u{20ac}", "\u{1f600}"] {
        let at_bound = unit.repeat(200);
        let before = groups(&built).await;
        let ok = call(
            &built,
            Some(Who::Owner),
            "POST",
            GROUPS,
            Some(&create_body(&at_bound)),
        )
        .await;
        assert_eq!(ok.status, StatusCode::CREATED, "{unit:?}: {}", ok.text());
        assert_eq!(ok.json()["name"], at_bound, "{unit:?}: stored whole");

        let over = unit.repeat(201);
        let audit = audit_rows(&built).await;
        let refused = call(
            &built,
            Some(Who::Owner),
            "POST",
            GROUPS,
            Some(&create_body(&over)),
        )
        .await;
        assert_eq!(
            (refused.status, code_of(&refused).as_deref()),
            (StatusCode::BAD_REQUEST, Some(TOO_LONG)),
            "{unit:?}: {}",
            refused.text()
        );
        assert!(
            refused.text().contains("at most 200 characters"),
            "a clear message: {}",
            refused.text()
        );
        assert!(
            !refused.text().contains(&over),
            "the answer does not repeat the name"
        );
        assert_eq!(
            groups(&built).await,
            (before.parse::<usize>().unwrap() + 1).to_string(),
            "{unit:?}: only the accepted one was stored"
        );
        assert_eq!(
            audit_rows(&built).await,
            (audit.parse::<usize>().unwrap()).to_string(),
            "{unit:?}: a refused create leaves no audit row"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_huge_name_is_refused_at_once_whatever_it_holds() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    // 100 000 escaped line feeds: a JSON text of 200 000 octets, 100 000 characters of name
    let name = "\\n".repeat(100_000);
    let refused = call(
        &built,
        Some(Who::Owner),
        "POST",
        GROUPS,
        Some(&create_body(&name)),
    )
    .await;
    assert_eq!(
        (refused.status, code_of(&refused).as_deref()),
        (StatusCode::BAD_REQUEST, Some(TOO_LONG))
    );
    assert_eq!(groups(&built).await, "3", "nothing was stored");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_caller_who_may_not_create_is_denied_before_the_name_is_looked_at() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let body = create_body(&"x".repeat(201));
    for who in [Who::Viewer, Who::User] {
        let answer = call(&built, Some(who), "POST", GROUPS, Some(&body)).await;
        assert_eq!(
            (answer.status, code_of(&answer).as_deref()),
            (StatusCode::FORBIDDEN, Some("0x00050018")),
            "{who:?}: {}",
            answer.text()
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_rename_past_the_bound_is_refused_and_a_rename_to_the_bound_is_accepted() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let original = stored_name(&built).await;
    let audit = audit_rows(&built).await;
    let over = format!(r#"{{"name":"{}","cooldownSeconds":45}}"#, "y".repeat(201));
    let refused = call(&built, Some(Who::Owner), "PUT", GROUP, Some(&over)).await;
    assert_eq!(
        (refused.status, code_of(&refused).as_deref()),
        (StatusCode::BAD_REQUEST, Some(TOO_LONG)),
        "{}",
        refused.text()
    );
    assert_eq!(
        stored_name(&built).await,
        original,
        "nothing of a refused update is applied (the cooldown either)"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT cooldown_seconds::text FROM alert_rule_groups WHERE id = '{group_id}'"
        )
        .await,
        "600"
    );
    assert_eq!(audit_rows(&built).await, audit, "no audit row");

    let at_bound = format!(r#"{{"name":"{}"}}"#, "\u{20ac}".repeat(200));
    let ok = call(&built, Some(Who::Owner), "PUT", GROUP, Some(&at_bound)).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    assert_eq!(stored_name(&built).await, "\u{20ac}".repeat(200));
}

/// A group named before the bound (3 000 characters, written by SQL as a row of an older release is) is not locked out: it is read, it is
/// updated without a name, with its own name sent back (what the form of the UI does) and renamed to a short name; only a NEW long name is refused.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_named_before_the_bound_stays_usable() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let long = "n".repeat(3000);
    run_sql(
        &built,
        &format!("UPDATE alert_rule_groups SET name = '{long}' WHERE id = '{{group_id}}'"),
    )
    .await;

    let read = call(&built, Some(Who::Owner), "GET", GROUP, None).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.text());
    assert_eq!(read.json()["name"], long, "readable as stored");

    let no_name = call(
        &built,
        Some(Who::Owner),
        "PUT",
        GROUP,
        Some(r#"{"cooldownSeconds":45}"#),
    )
    .await;
    assert_eq!(no_name.status, StatusCode::OK, "{}", no_name.text());

    let same = call(
        &built,
        Some(Who::Owner),
        "PUT",
        GROUP,
        Some(&format!(r#"{{"name":"{long}","cooldownSeconds":50}}"#)),
    )
    .await;
    assert_eq!(
        same.status,
        StatusCode::OK,
        "its own name back: {}",
        same.text()
    );
    assert_eq!(stored_name(&built).await, long);

    let other_long = format!("{long}z");
    let refused = call(
        &built,
        Some(Who::Owner),
        "PUT",
        GROUP,
        Some(&format!(r#"{{"name":"{other_long}"}}"#)),
    )
    .await;
    assert_eq!(
        (refused.status, code_of(&refused).as_deref()),
        (StatusCode::BAD_REQUEST, Some(TOO_LONG)),
        "a different long name"
    );
    assert_eq!(stored_name(&built).await, long, "unchanged");

    let short = call(
        &built,
        Some(Who::Owner),
        "PUT",
        GROUP,
        Some(r#"{"name":"short again"}"#),
    )
    .await;
    assert_eq!(short.status, StatusCode::OK, "{}", short.text());
    assert_eq!(stored_name(&built).await, "short again");
}
