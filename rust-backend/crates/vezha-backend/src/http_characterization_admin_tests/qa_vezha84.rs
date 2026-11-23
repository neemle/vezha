//! BERSERK QA 1 (VEZHA-84 / VEZHA-80 / VEZHA-88, independent): what an identity-provider failure
//! of the role and customer routes shows to the caller, end to end through the router.
//!
//! The developers pin the codes and texts of the Keycloak helpers one by one (`s2_vezha84`); this
//! reads the whole HTTP answer under every kind of stub failure and looks for what must never
//! leave the server: the identity provider's address, its admin token, its paths, the client
//! library's wording, or the database. It also pins that a failure stores nothing.

use axum::http::StatusCode;

use super::s2_vezha88::kc;
use super::{
    Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of, scalar,
};
use crate::oidc_stub::{ADMIN_ACCESS_TOKEN, AdminMode};

const BLOCK: &str = "/api/platform-admin/customers/{outsider_user_id}/block";
const DELETE: &str = "/api/platform-admin/customers/{outsider_user_id}";
const ROLE: &str = "/api/platform-admin/users/{outsider_user_id}/role";

fn assert_no_internal_detail(what: &str, text: &str, stub_url: &str) {
    let host = stub_url
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/');
    for leak in [
        stub_url,
        host,
        "127.0.0.1",
        "localhost",
        ADMIN_ACCESS_TOKEN,
        "stub-admin",
        "admin-cli",
        "/admin/realms",
        "role-mappings",
        "reqwest",
        "hyper",
        "error sending request",
        "tokio_postgres",
        "SQLSTATE",
        "app_users",
        "SELECT",
        "UPDATE ",
    ] {
        assert!(
            !text.contains(leak),
            "{what}: the answer leaks `{leak}`: {text}"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_identity_provider_failure_of_the_role_and_customer_routes_leaks_nothing_and_stores_nothing()
 {
    assert_clean_environment();
    crate::enrolment_otp_tests::capture_warnings();
    let modes = [
        ("token 500", AdminMode::TokenStatus(500)),
        ("token 401", AdminMode::TokenStatus(401)),
        ("users 500", AdminMode::UsersStatus(500)),
        ("role mapping 500", AdminMode::RoleMappingStatus(500)),
        ("role mapping 403", AdminMode::RoleMappingStatus(403)),
        ("unreachable", AdminMode::Unreachable),
    ];
    let (mut failed, mut succeeded) = (0, 0);
    for (what, mode) in modes {
        for (route_what, method, path, body) in [
            ("role", "PUT", ROLE, Some(r#"{"isPlatformAdmin":true}"#)),
            ("block", "POST", BLOCK, None),
            ("delete", "DELETE", DELETE, None),
        ] {
            // a fresh app per case: `Unreachable` assumes an empty JWKS cache
            let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
            built.app.stub.set_admin_mode(mode);
            let answer = call(&built, Some(Who::Admin), method, path, body).await;
            let label = format!("{route_what} under {what}");
            let url = built.app.stub.issuer().to_string();
            if answer.status == StatusCode::NO_CONTENT || answer.status == StatusCode::OK {
                // a mode that does not touch what this route calls (a role mapping failure for a
                // block, say): the route legitimately succeeds
                succeeded += 1;
                continue;
            }
            failed += 1;
            assert!(
                answer.status.is_server_error() || answer.status == StatusCode::UNAUTHORIZED,
                "{label}: {} {}",
                answer.status,
                answer.text()
            );
            assert!(
                code_of(&answer).is_some(),
                "{label}: the answer carries a code: {}",
                answer.text()
            );
            assert_no_internal_detail(&label, &answer.text(), &url);
            // nothing stored, nothing half-done
            assert_eq!(
                scalar(
                    &built,
                    "SELECT (is_admin = FALSE AND blocked_at IS NULL AND deleted_at IS NULL)::text \
                     FROM app_users WHERE id = '{outsider_user_id}'"
                )
                .await,
                "true",
                "{label}: the row changed although the identity provider failed (calls {:?})",
                kc(&built)
            );
        }
    }
    // 6 modes x 3 routes: the token and unreachable modes fail all three, users 500 the block and
    // the delete, role mapping the role change at least
    assert!(
        failed >= 10,
        "only {failed} failing cases ({succeeded} absorbed): the matrix lost its meaning"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_role_change_task_that_panics_answers_the_fixed_500_and_releases_the_role_lock() {
    // VEZHA-84: the change runs in a spawned task and the handler maps a task that ended
    // abnormally to 500 `0x00080043`. Nothing tested that mapping (no test could make the task
    // panic). Here the task meets a column whose type the row mapper cannot read: while the
    // request is parked in Keycloak's token call, `app_users.license_level` becomes BYTEA, so the
    // `RETURNING` of the role UPDATE yields a value `user_from_row` panics on. The caller gets the
    // fixed text (no panic message, no column name), and the role lock is free afterwards: a
    // block of another customer is not stuck behind it.
    assert_clean_environment();
    crate::enrolment_otp_tests::capture_warnings();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let hold = built
        .app
        .stub
        .hold_admin_call(crate::oidc_stub::AdminHoldPoint::Token);
    let role = call(
        &built,
        Some(Who::Admin),
        "PUT",
        ROLE,
        Some(r#"{"isPlatformAdmin":true}"#),
    );
    let corrupt = async {
        hold.reached().await;
        super::s2_vezha91::sql(
            &built,
            "ALTER TABLE app_users ALTER COLUMN license_level DROP DEFAULT, \
             ALTER COLUMN license_level TYPE BYTEA USING convert_to(license_level, 'UTF8')",
        )
        .await;
        hold.release();
    };
    let (answer, ()) = tokio::join!(role, corrupt);
    super::s2_vezha91::sql(
        &built,
        "ALTER TABLE app_users ALTER COLUMN license_level TYPE TEXT \
         USING convert_from(license_level, 'UTF8'), ALTER COLUMN license_level SET DEFAULT 'Total'",
    )
    .await;
    assert_eq!(
        (answer.status, code_of(&answer).as_deref()),
        (StatusCode::INTERNAL_SERVER_ERROR, Some("0x00080043")),
        "{}",
        answer.text()
    );
    let text = answer.text();
    assert!(text.contains("failed to update user role"), "{text}");
    for leak in [
        "panicked",
        "license_level",
        "wrong type",
        "BYTEA",
        "bytea",
        "main.rs",
    ] {
        assert!(!text.contains(leak), "the 500 leaks `{leak}`: {text}");
    }
    // the role lock is not stuck: another customer can be blocked at once
    let next = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        call(
            &built,
            Some(Who::Admin),
            "POST",
            "/api/platform-admin/customers/{manager_user_id}/block",
            None,
        ),
    )
    .await
    .expect("the role lock was left held by the task that panicked");
    assert_eq!(next.status, StatusCode::NO_CONTENT, "{}", next.text());
}
