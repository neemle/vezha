//! BERSERK QA (VEZHA-70): edge cases of the acceptance that the dev suite (`vezha70.rs`) did not
//! walk: one sign-in with invitations in three clusters next to look-alike addresses (plus
//! addressing, padding, case), and a blocked person whose invitation waits for the unblock.
//!
//! Database tier, through the real router and SQL, like `vezha70.rs`.

use axum::http::StatusCode;

use crate::characterization::{
    Built, Env, TestDirs, assert_clean_environment, build_database_app, scalar,
};
use crate::http_characterization_clusters_tests::{SUITE, exec_sql};
use crate::http_harness::{HttpResponse, TestRequest, next_client_ip};
use crate::oidc_stub::{TokenMode, TokenSpec};

const PERSON: &str = "qa.person@vezha.test";

async fn provision(built: &Built, spec: &TokenSpec) {
    let request = TestRequest::new("GET", "/api/clusters")
        .bearer(&built.app.stub.mint(spec))
        .client_ip(&next_client_ip());
    let response = built.app.fetch(request).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
}

async fn refresh_cookie(built: &Built, spec: &TokenSpec) -> HttpResponse {
    built
        .app
        .stub
        .set_token_mode(TokenMode::Issue(spec.clone()));
    let request = TestRequest::new("POST", "/api/auth/refresh-cookie")
        .cookie("auth_refresh_token", "the-old-refresh-token")
        .client_ip(&next_client_ip());
    built.app.fetch(request).await
}

async fn plant(built: &Built, cluster: &str, email: &str, role: &str) {
    exec_sql(
        built,
        &format!(
            "INSERT INTO cluster_invitations (id, cluster_id, email, role, invited_by_user_id) \
             VALUES (gen_random_uuid(), '{{{cluster}}}', '{email}', '{role}', '{{owner_user_id}}')"
        ),
    )
    .await;
}

async fn role_in(built: &Built, email: &str, cluster: &str) -> String {
    scalar(
        built,
        &format!(
            "SELECT coalesce((SELECT m.role FROM cluster_members m \
             JOIN app_users u ON u.id = m.user_id \
             WHERE u.email = '{email}' AND m.cluster_id = '{{{cluster}}}'), 'none')"
        ),
    )
    .await
}

async fn pending_rows(built: &Built) -> String {
    scalar(
        built,
        "SELECT coalesce(string_agg(cluster_id::text || ':' || email, ',' ORDER BY email, cluster_id), '') \
         FROM cluster_invitations WHERE email ILIKE '%qa.person%'",
    )
    .await
}

/// ONE sign-in of an existing person takes the invitations of THREE clusters addressed to the
/// token's e-mail in any case (the roles as invited), and leaves every look-alike address
/// alone: a plus-tagged address, an address with padding. The reverse holds too: the person
/// who signs in as the plus-tagged address takes only that one.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn one_sign_in_takes_three_clusters_and_leaves_look_alike_addresses_pending() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let verified = TokenSpec::verified(PERSON);
    // an EXISTING user: provisioned before any invitation exists
    provision(&built, &verified).await;
    plant(&built, "cluster_id", PERSON, "Admin").await;
    plant(&built, "other_cluster_id", "QA.Person@Vezha.Test", "Viewer").await;
    plant(&built, "empty_cluster_id", PERSON, "Manager").await;
    // look-alikes that are NOT the signed-in address
    plant(&built, "cluster_id", "qa.person+tag@vezha.test", "Viewer").await;
    plant(
        &built,
        "other_cluster_id",
        " qa.person@vezha.test ",
        "Admin",
    )
    .await;
    plant(
        &built,
        "empty_cluster_id",
        "qa.person@vezha.test.evil",
        "Admin",
    )
    .await;
    plant(&built, "empty_cluster_id", "xqa.person@vezha.test", "Admin").await;

    let response = refresh_cookie(&built, &verified).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    assert_eq!(role_in(&built, PERSON, "cluster_id").await, "Admin");
    assert_eq!(role_in(&built, PERSON, "other_cluster_id").await, "Viewer");
    assert_eq!(role_in(&built, PERSON, "empty_cluster_id").await, "Manager");
    let left = pending_rows(&built).await;
    assert!(
        !left
            .split(',')
            .any(|row| row.to_lowercase().ends_with(&format!(":{PERSON}"))),
        "the exact address is consumed: {left}"
    );
    for kept in [
        ":qa.person+tag@vezha.test",
        ": qa.person@vezha.test ",
        ":qa.person@vezha.test.evil",
        ":xqa.person@vezha.test",
    ] {
        assert!(left.contains(kept), "{kept} stays pending: {left}");
    }
    assert_eq!(
        left.matches(',').count(),
        3,
        "exactly the four look-alikes: {left}"
    );

    // the plus-tagged person (a different account) takes only the plus-tagged invitation
    let plus = TokenSpec::verified("qa.person+tag@vezha.test");
    provision(&built, &plus).await;
    let response = refresh_cookie(&built, &plus).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    assert_eq!(
        role_in(&built, "qa.person+tag@vezha.test", "cluster_id").await,
        "Viewer"
    );
    assert_eq!(
        role_in(&built, "qa.person+tag@vezha.test", "other_cluster_id").await,
        "none"
    );
    // a second sign-in of the first person changes nothing
    let again = refresh_cookie(&built, &verified).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text());
    assert_eq!(role_in(&built, PERSON, "cluster_id").await, "Admin");
}

/// A blocked person is refused at sign-in and the invitation is NOT consumed; after the unblock
/// the next sign-in takes it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_blocked_persons_invitation_waits_for_the_unblock() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let verified = TokenSpec::verified(PERSON);
    provision(&built, &verified).await;
    plant(&built, "cluster_id", PERSON, "Manager").await;
    exec_sql(
        &built,
        &format!("UPDATE app_users SET blocked_at = now() WHERE email = '{PERSON}'"),
    )
    .await;
    for route_try in 0..2 {
        let response = refresh_cookie(&built, &verified).await;
        assert_eq!(
            response.status,
            StatusCode::FORBIDDEN,
            "try {route_try}: {}",
            response.text()
        );
        assert_eq!(role_in(&built, PERSON, "cluster_id").await, "none");
        assert_eq!(pending_rows(&built).await.matches(PERSON).count(), 1);
    }
    exec_sql(
        &built,
        &format!("UPDATE app_users SET blocked_at = NULL WHERE email = '{PERSON}'"),
    )
    .await;
    let response = refresh_cookie(&built, &verified).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    assert_eq!(role_in(&built, PERSON, "cluster_id").await, "Manager");
    assert_eq!(pending_rows(&built).await, "");
}
