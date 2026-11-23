//! BERSERK QA 2 (independent), VEZHA-76: the previous assignment is released only when the new
//! licence is in force today (`licence_in_force_today!` in `ASSIGN_LICENSE_SQL`). Database tier,
//! the real assign route. The developers' paused / cancelled / deleted case sets several columns
//! at once (`is_active = FALSE, cancelled_at = NOW()`), so a fragment that forgot the `is_active`
//! term, or the `cancelled_at` term, was never told apart from the others; the date edges were
//! each tested on their own route. Here every term of the fragment is flipped ALONE, and every
//! date edge (starts today, ends today, a one-day licence, starts tomorrow, ended yesterday) is
//! asserted by the number of rows of the previous licence that stay open.

use axum::http::StatusCode;

use super::{ASSIGNMENTS, SUITE, exec_sql};
use crate::characterization::{
    Env, TestDirs, Who, assert_clean_environment, build_database_app, call, scalar,
};

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_term_of_the_in_force_test_decides_alone_whether_the_previous_assignment_is_released()
{
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let (total, spare) = (
        fixture.id("license_id").to_string(),
        fixture.id("spare_license_id").to_string(),
    );
    // (label, the change to the spare licence, the previous (Total) assignment is released)
    let cases: [(&str, &str, bool); 11] = [
        ("is_active alone", "is_active = FALSE", false),
        ("cancelled_at alone", "cancelled_at = NOW()", false),
        ("paused_at alone", "paused_at = NOW()", false),
        ("deleted_at alone", "deleted_at = NOW()", false),
        (
            "ended yesterday",
            "start_date = CURRENT_DATE - 10, end_date = CURRENT_DATE - 1",
            false,
        ),
        (
            "starts tomorrow",
            "start_date = CURRENT_DATE + 1, end_date = CURRENT_DATE + 30",
            false,
        ),
        (
            "starts today",
            "start_date = CURRENT_DATE, end_date = CURRENT_DATE + 30",
            true,
        ),
        (
            "ends today",
            "start_date = CURRENT_DATE - 30, end_date = CURRENT_DATE",
            true,
        ),
        (
            "a one-day licence of today",
            "start_date = CURRENT_DATE, end_date = CURRENT_DATE",
            true,
        ),
        ("in force and nothing else set", "is_active = TRUE", true),
        (
            "all well but paused_at in the past is still paused",
            "paused_at = NOW() - interval '30 days'",
            false,
        ),
    ];
    for (label, change, released) in cases {
        // reset: the spare licence is in force, the Total licence is the server's only assignment
        exec_sql(
            &built,
            &format!(
                "UPDATE licenses SET is_active = TRUE, paused_at = NULL, pause_reason = NULL, \
                 cancelled_at = NULL, deleted_at = NULL, start_date = '2020-01-01', \
                 end_date = '2099-12-31' WHERE id = '{spare}'"
            ),
        )
        .await;
        let body = format!(r#"{{"licenseId":"{total}"}}"#);
        let back = call(&built, Some(Who::Owner), "POST", ASSIGNMENTS, Some(&body)).await;
        assert_eq!(
            back.status,
            StatusCode::CREATED,
            "{label}: reset: {}",
            back.text()
        );
        let open_total = format!(
            "SELECT count(*)::text FROM server_license_assignments \
             WHERE server_id = '{{server_id}}' AND license_id = '{total}' AND deactivated_at IS NULL"
        );
        assert_eq!(
            scalar(&built, &open_total).await,
            "1",
            "{label}: the premise"
        );

        exec_sql(
            &built,
            &format!("UPDATE licenses SET {change} WHERE id = '{spare}'"),
        )
        .await;
        let body = format!(r#"{{"licenseId":"{spare}"}}"#);
        let assigned = call(&built, Some(Who::Owner), "POST", ASSIGNMENTS, Some(&body)).await;
        assert_eq!(
            assigned.status,
            StatusCode::CREATED,
            "{label}: {}",
            assigned.text()
        );
        assert_eq!(
            scalar(&built, &open_total).await,
            if released { "0" } else { "1" },
            "{label}: the previous assignment is {}",
            if released { "released" } else { "kept" }
        );
        // the new row is always stored, open, whatever the licence's state
        assert_eq!(
            scalar(
                &built,
                &format!(
                    "SELECT count(*)::text FROM server_license_assignments \
                     WHERE server_id = '{{server_id}}' AND license_id = '{spare}' \
                     AND deactivated_at IS NULL"
                )
            )
            .await,
            "1",
            "{label}: the new assignment is stored open"
        );
        // and the server is never left with NO open assignment
        assert!(
            scalar(
                &built,
                "SELECT count(*)::text FROM server_license_assignments \
                 WHERE server_id = '{server_id}' AND deactivated_at IS NULL"
            )
            .await
            .parse::<i64>()
            .unwrap()
                >= 1,
            "{label}: an open assignment is left"
        );
    }
}

const DB_ASSIGNMENTS: &str =
    "/api/clusters/{cluster_id}/servers/{db_server_id}/license-assignments";

/// The release of the previous assignment waits for the NEW assignment to exist: an attach that is
/// refused (a free trial that another server holds; a licence that does not exist) leaves the
/// server's current assignment open. Mutation found by this QA: with the `EXISTS (SELECT 1 FROM
/// new_assignment)` term of the `released` step removed, every test of the ticket stayed green,
/// because no test refused an attach for a server that already had an assignment (the fixture's
/// db-01 has none): the refused attach of a held, in-force trial closed the old assignment and
/// left the server with no licence at all (the original VEZHA-76 bug, through the refusal).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_refused_attach_leaves_the_previous_assignment_open() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let (total, spare) = (
        fixture.id("license_id").to_string(),
        fixture.id("spare_license_id").to_string(),
    );
    // db-01 holds the spare licence (in force)
    let body = format!(r#"{{"licenseId":"{spare}"}}"#);
    let first = call(
        &built,
        Some(Who::Owner),
        "POST",
        DB_ASSIGNMENTS,
        Some(&body),
    )
    .await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.text());
    let open = format!(
        "SELECT count(*)::text FROM server_license_assignments \
         WHERE server_id = '{{db_server_id}}' AND license_id = '{spare}' AND deactivated_at IS NULL"
    );
    assert_eq!(scalar(&built, &open).await, "1", "the premise");
    // the Total licence is the customer's trial and web holds it: db-01 is refused it
    exec_sql(
        &built,
        &format!("UPDATE licenses SET is_trial = TRUE WHERE id = '{total}'"),
    )
    .await;
    let body = format!(r#"{{"licenseId":"{total}"}}"#);
    let refused = call(
        &built,
        Some(Who::Owner),
        "POST",
        DB_ASSIGNMENTS,
        Some(&body),
    )
    .await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND, "{}", refused.text());
    assert_eq!(
        scalar(&built, &open).await,
        "1",
        "the refused attach of a held trial closed nothing"
    );
    // a licence that does not exist: refused, nothing closed
    let body = format!(r#"{{"licenseId":"{}"}}"#, uuid::Uuid::new_v4());
    let unknown = call(
        &built,
        Some(Who::Owner),
        "POST",
        DB_ASSIGNMENTS,
        Some(&body),
    )
    .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND, "{}", unknown.text());
    assert_eq!(
        scalar(&built, &open).await,
        "1",
        "an unknown licence closed nothing"
    );
}
