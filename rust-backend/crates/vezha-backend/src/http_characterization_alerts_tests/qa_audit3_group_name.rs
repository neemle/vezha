//! AUDIT-3 QA (VEZHA-208), finding F5, database tier, through the real router and the real SQL: the name bound is judged AFTER the role gate on
//! create AND on rename, for every kind of caller; and the order of the answers on a rename is the one it was before the bound (a caller
//! who may not update, an unknown group) also when the name is one Postgres cannot store.

use axum::http::StatusCode;

use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of,
    scalar,
};

const GROUPS: &str = "/api/clusters/{cluster_id}/alert-rule-groups";
const GROUP: &str = "/api/clusters/{cluster_id}/alert-rule-groups/{group_id}";
const UNKNOWN_GROUP: &str =
    "/api/clusters/{cluster_id}/alert-rule-groups/00000000-0000-4000-8000-0000000000aa";
const TOO_LONG: &str = "0x00050028";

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

/// A caller is judged by the role gate before the name is looked at, on EVERY route and for EVERY kind of caller: the answer to a name of 201
/// characters is the answer to a name of 5, unless the caller may write, and then it is the 400 of the bound.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_kind_of_caller_gets_the_role_answer_before_the_bound_on_create_and_on_rename() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let long = "L".repeat(201);
    let mut seen_400 = 0;
    let mut seen_denied = 0;
    for who in CALLERS {
        // create
        let short_body = r#"{"clusterId":"{cluster_id}","name":"qa short","cooldownSeconds":120}"#;
        let long_body =
            format!(r#"{{"clusterId":"{{cluster_id}}","name":"{long}","cooldownSeconds":120}}"#);
        let short = call(&built, Some(who), "POST", GROUPS, Some(short_body)).await;
        let over = call(&built, Some(who), "POST", GROUPS, Some(&long_body)).await;
        if short.status == StatusCode::CREATED {
            assert_eq!(
                answer(&over),
                (StatusCode::BAD_REQUEST, Some(TOO_LONG.to_string())),
                "{who:?}: may create, long name"
            );
            seen_400 += 1;
        } else {
            assert_eq!(
                answer(&over),
                answer(&short),
                "{who:?}: create, the denial is the same for a long name"
            );
            seen_denied += 1;
        }
        // rename
        let short_put = r#"{"name":"qa renamed"}"#;
        let long_put = format!(r#"{{"name":"{long}"}}"#);
        let short = call(&built, Some(who), "PUT", GROUP, Some(short_put)).await;
        let over = call(&built, Some(who), "PUT", GROUP, Some(&long_put)).await;
        if short.status == StatusCode::OK {
            assert_eq!(
                answer(&over),
                (StatusCode::BAD_REQUEST, Some(TOO_LONG.to_string())),
                "{who:?}: may rename, long name"
            );
            seen_400 += 1;
        } else {
            assert_eq!(
                answer(&over),
                answer(&short),
                "{who:?}: rename, the denial is the same for a long name"
            );
            seen_denied += 1;
        }
        // an unknown group: 404 whatever the name
        let short = call(&built, Some(who), "PUT", UNKNOWN_GROUP, Some(short_put)).await;
        let over = call(&built, Some(who), "PUT", UNKNOWN_GROUP, Some(&long_put)).await;
        assert_eq!(answer(&over), answer(&short), "{who:?}: unknown group");
    }
    assert!(seen_400 >= 4, "some callers may write ({seen_400})");
    assert!(seen_denied >= 4, "some callers may not ({seen_denied})");
    assert!(
        stored_name(&built).await.len() <= 200,
        "nothing long was stored"
    );
}

/// N1 (QA of AUDIT-3, fixed in AUDIT-4): the rename used to compare the sent name in SQL (`g.name = $2`) in the statement that loads the
/// group, BEFORE the ownership gate. A name Postgres cannot store (a NUL: `"\u0000"` is valid JSON) failed that first statement, so a caller who
/// may not update, and a group that does not exist, got the 500 of a failed load where they got 403 / 404 before the bound. The pin of AUDIT-3
/// is flipped: the answers are the role answer, the 404, and (for the caller who may write) the 400 of the name rules.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_name_with_a_nul_in_a_rename_is_answered_after_the_gate_and_the_404() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let nul = r#"{"name":"a\u0000b"}"#;
    let plain = r#"{"name":"qa plain"}"#;
    // a caller who may not update: 403 for a plain name
    let viewer_plain = call(&built, Some(Who::Viewer), "PUT", GROUP, Some(plain)).await;
    assert_eq!(
        viewer_plain.status,
        StatusCode::FORBIDDEN,
        "{}",
        viewer_plain.text()
    );
    let viewer_nul = call(&built, Some(Who::Viewer), "PUT", GROUP, Some(nul)).await;
    eprintln!(
        "viewer, NUL name: {} {}",
        viewer_nul.status,
        viewer_nul.text()
    );
    // an unknown group: 404 for a plain name
    let unknown_plain = call(&built, Some(Who::Owner), "PUT", UNKNOWN_GROUP, Some(plain)).await;
    assert_eq!(
        unknown_plain.status,
        StatusCode::NOT_FOUND,
        "{}",
        unknown_plain.text()
    );
    let unknown_nul = call(&built, Some(Who::Owner), "PUT", UNKNOWN_GROUP, Some(nul)).await;
    eprintln!(
        "owner, unknown group, NUL name: {} {}",
        unknown_nul.status,
        unknown_nul.text()
    );
    // the owner, a NUL name, a group that exists: nothing is written
    let before = stored_name(&built).await;
    let owner_nul = call(&built, Some(Who::Owner), "PUT", GROUP, Some(nul)).await;
    eprintln!("owner, NUL name: {} {}", owner_nul.status, owner_nul.text());
    assert!(!before.contains('\0'));
    assert_eq!(
        (viewer_nul.status, unknown_nul.status, owner_nul.status),
        (
            StatusCode::FORBIDDEN,
            StatusCode::NOT_FOUND,
            StatusCode::BAD_REQUEST
        ),
        "a plain name gets 403 and 404, and so does a NUL name; the owner gets the 400"
    );
    assert_eq!(answer(&viewer_nul), answer(&viewer_plain));
    assert_eq!(answer(&unknown_nul), answer(&unknown_plain));
    assert_eq!(code_of(&owner_nul).as_deref(), Some(TOO_LONG));
    assert_eq!(
        stored_name(&built).await,
        before,
        "the refused rename wrote nothing"
    );
}
