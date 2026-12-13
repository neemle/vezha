//! AUDIT-4 (QA finding N1 of AUDIT-3), database tier, through the real router and the real SQL: a group name Postgres cannot store (a NUL;
//! `"a\u0000b"` is valid JSON) is judged AFTER the role gate and the existence check, on rename AND on create, for every kind of caller. The
//! flipped pin of AUDIT-3 is `qa_audit3_group_name::a_name_with_a_nul_in_a_rename_is_answered_after_the_gate_and_the_404`.

use axum::http::StatusCode;

use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of,
    scalar,
};

const GROUPS: &str = "/api/clusters/{cluster_id}/alert-rule-groups";
const GROUP: &str = "/api/clusters/{cluster_id}/alert-rule-groups/{group_id}";
const UNKNOWN_GROUP: &str =
    "/api/clusters/{cluster_id}/alert-rule-groups/00000000-0000-4000-8000-0000000000aa";
const NAME_CODE: &str = "0x00050028";

const CALLERS: [Who; 8] = [
    Who::Owner,
    Who::ClusterAdmin,
    Who::Manager,
    Who::Viewer,
    Who::Outsider,
    Who::User,
    Who::Admin,
    Who::Blocked,
];

fn answer(r: &super::HttpResponse) -> (StatusCode, Option<String>) {
    (r.status, code_of(r))
}

async fn stored_name(built: &Built) -> String {
    scalar(
        built,
        "SELECT name FROM alert_rule_groups WHERE id = '{group_id}'",
    )
    .await
}

/// How many groups, the one under test left aside, carry a name this test never writes (a refused request must not add one).
async fn other_groups(built: &Built) -> String {
    scalar(
        built,
        "SELECT count(*)::text FROM alert_rule_groups WHERE id <> '{group_id}' AND name NOT IN ('qa created', 'qa renamed')",
    )
    .await
}

/// The three requests of the finding, with the answers the role gate and the 404 give for a plain name: a Viewer 403 (`0x0005001B`), an unknown
/// group id 404 (`0x0005001A`), the owner 400 (`0x00050028`, text about the NUL, not about the length).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_three_requests_of_the_finding_answer_403_404_and_400() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let nul = r#"{"name":"a\u0000b"}"#;
    let viewer = call(&built, Some(Who::Viewer), "PUT", GROUP, Some(nul)).await;
    assert_eq!(
        answer(&viewer),
        (StatusCode::FORBIDDEN, Some("0x0005001B".to_string())),
        "{}",
        viewer.text()
    );
    let unknown = call(&built, Some(Who::Owner), "PUT", UNKNOWN_GROUP, Some(nul)).await;
    assert_eq!(
        answer(&unknown),
        (StatusCode::NOT_FOUND, Some("0x0005001A".to_string())),
        "{}",
        unknown.text()
    );
    let before = stored_name(&built).await;
    let admin = call(&built, Some(Who::Owner), "PUT", GROUP, Some(nul)).await;
    assert_eq!(
        answer(&admin),
        (StatusCode::BAD_REQUEST, Some(NAME_CODE.to_string())),
        "{}",
        admin.text()
    );
    assert!(admin.text().contains("NUL"), "{}", admin.text());
    assert!(
        !admin.text().contains("200"),
        "the text is about the NUL, not the length: {}",
        admin.text()
    );
    assert_eq!(stored_name(&built).await, before, "nothing was written");
}

/// Every kind of caller, on rename and on create: the answer to a NUL name is the answer to a plain name, unless the caller may write; then
/// it is the 400. Nothing is written.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_nul_name_gets_the_role_answer_first_on_create_and_on_rename_for_every_kind_of_caller() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let nul_put = r#"{"name":"a\u0000b"}"#;
    let plain_put = r#"{"name":"qa renamed"}"#;
    let nul_post = r#"{"clusterId":"{cluster_id}","name":"a\u0000b","cooldownSeconds":120}"#;
    let plain_post = r#"{"clusterId":"{cluster_id}","name":"qa created","cooldownSeconds":120}"#;
    let others_before = other_groups(&built).await;
    let (mut writers, mut denied) = (0, 0);
    for who in CALLERS {
        // rename
        let plain = call(&built, Some(who), "PUT", GROUP, Some(plain_put)).await;
        let nul = call(&built, Some(who), "PUT", GROUP, Some(nul_put)).await;
        if plain.status == StatusCode::OK {
            assert_eq!(
                answer(&nul),
                (StatusCode::BAD_REQUEST, Some(NAME_CODE.to_string())),
                "{who:?}: may rename, NUL name"
            );
            writers += 1;
        } else {
            assert_eq!(answer(&nul), answer(&plain), "{who:?}: rename, denied");
            denied += 1;
        }
        // an unknown group is 404 for everybody, whatever the name
        let plain = call(&built, Some(who), "PUT", UNKNOWN_GROUP, Some(plain_put)).await;
        let nul = call(&built, Some(who), "PUT", UNKNOWN_GROUP, Some(nul_put)).await;
        assert_eq!(answer(&nul), answer(&plain), "{who:?}: unknown group");
        // create
        let plain = call(&built, Some(who), "POST", GROUPS, Some(plain_post)).await;
        let nul = call(&built, Some(who), "POST", GROUPS, Some(nul_post)).await;
        if plain.status == StatusCode::CREATED {
            assert_eq!(
                answer(&nul),
                (StatusCode::BAD_REQUEST, Some(NAME_CODE.to_string())),
                "{who:?}: may create, NUL name: {}",
                nul.text()
            );
            writers += 1;
        } else {
            assert_eq!(answer(&nul), answer(&plain), "{who:?}: create, denied");
            denied += 1;
        }
    }
    assert!(writers >= 4, "some callers may write ({writers})");
    assert!(denied >= 4, "some callers may not ({denied})");
    assert_eq!(
        other_groups(&built).await,
        others_before,
        "a refused request wrote nothing"
    );
}

/// The check is for what Postgres cannot store, not for what looks odd: other control characters, a lone high plane character, white space
/// and an empty-looking name are the old answers (stored).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn names_that_postgres_can_store_are_still_stored_on_rename() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for (what, body) in [
        ("SOH", r#"{"name":"a\u0001b"}"#),
        ("tab and newline", r#"{"name":"a\tb\nc"}"#),
        ("emoji", "{\"name\":\"\\ud83d\\ude00\"}"),
        (
            "two hundred",
            &format!(r#"{{"name":"{}"}}"#, "x".repeat(200)),
        ),
        ("backslash and quote", r#"{"name":"a\\b\"c"}"#),
    ] {
        let r = call(&built, Some(Who::Owner), "PUT", GROUP, Some(body)).await;
        assert_eq!(r.status, StatusCode::OK, "{what}: {}", r.text());
    }
}
