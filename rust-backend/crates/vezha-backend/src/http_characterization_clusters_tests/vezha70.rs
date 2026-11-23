//! VEZHA-70: cluster invitations are accepted at sign-in, and a duplicate pending invitation is
//! refused.
//!
//! The decision (an orchestrator default of the BERSERK run, pending the owner's veto; see
//! `rust-backend/TESTING.md`, "Cluster invitations (VEZHA-70)"): a PENDING invitation whose
//! e-mail (case-insensitive) is the VERIFIED e-mail of the signed-in user becomes a membership
//! with the invited role in ONE statement, and is consumed. "Verified" is the identity provider's
//! `email_verified = true` for the token; an absent or false claim does nothing.
//!
//! The world is the cluster fixture's, on the database tier through the real router and SQL.

use axum::http::StatusCode;

use crate::characterization::{
    Built, Env, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of, scalar,
    token_spec,
};
use crate::http_characterization_clusters_tests::{SUITE, exec_sql};
use crate::http_harness::{HttpResponse, TestRequest, next_client_ip};
use crate::oidc_stub::{TokenMode, TokenSpec};

const NEW_PERSON: &str = "new.person@vezha.test";

/// `GET /api/clusters` with the token of `spec`: an ordinary authenticated request. The first one
/// of a new person PROVISIONS the user (and takes the invitations); for an existing user it runs
/// the sync WITHOUT the acceptance (the acceptance happens at sign-in, not on every request).
async fn request_with(built: &Built, spec: &TokenSpec) -> HttpResponse {
    let request = TestRequest::new("GET", "/api/clusters")
        .bearer(&built.app.stub.mint(spec))
        .client_ip(&next_client_ip());
    built.app.fetch(request).await
}

/// The routes that hand out tokens: each is a sign-in (the sync that takes invitations).
const SIGN_IN_ROUTES: [&str; 4] = ["login", "oidc-exchange", "refresh", "refresh-cookie"];

/// A SIGN-IN of the person `spec` describes: the identity provider issues the token at its token
/// endpoint and the backend's `route` hands it out. The answer is the route's own, not a cluster
/// list.
async fn sign_in_by(built: &Built, spec: &TokenSpec, route: &str) -> HttpResponse {
    built
        .app
        .stub
        .set_token_mode(TokenMode::Issue(spec.clone()));
    let request = match route {
        // VEZHA-64 (3): the login e-mail must be the identity the IdP answers for (the spec's)
        "login" => TestRequest::new("POST", "/api/auth/login").json_body(&format!(
            r#"{{"email":"{}","password":"correct horse"}}"#,
            spec.email
        )),
        "oidc-exchange" => TestRequest::new("POST", "/api/auth/oidc-exchange")
            .json_body(r#"{"code":"c","code_verifier":"v","redirect_uri":"http://vezha.test/cb"}"#),
        "refresh" => TestRequest::new("POST", "/api/auth/refresh")
            .json_body(r#"{"refreshToken":"the-old-refresh-token"}"#),
        "refresh-cookie" => TestRequest::new("POST", "/api/auth/refresh-cookie")
            .cookie("auth_refresh_token", "the-old-refresh-token"),
        other => panic!("no such sign-in route {other}"),
    };
    built.app.fetch(request.client_ip(&next_client_ip())).await
}

/// The default sign-in of the tests: the refresh route.
async fn sign_in(built: &Built, spec: &TokenSpec) -> HttpResponse {
    sign_in_by(built, spec, "refresh").await
}

async fn invite(built: &Built, email: &str, role: &str) -> HttpResponse {
    let body = format!(r#"{{"email":"{email}","role":"{role}"}}"#);
    call(
        built,
        Some(Who::Owner),
        "POST",
        "/api/clusters/{cluster_id}/members",
        Some(&body),
    )
    .await
}

async fn pending(built: &Built, email: &str) -> String {
    scalar(
        built,
        &format!(
            "SELECT count(*)::text FROM cluster_invitations WHERE lower(email) = lower('{email}')"
        ),
    )
    .await
}

async fn member_role(built: &Built, email: &str, cluster: &str) -> String {
    scalar(
        built,
        &format!(
            "SELECT coalesce((SELECT m.role FROM cluster_members m \
             JOIN app_users u ON u.id = m.user_id \
             WHERE lower(u.email) = lower('{email}') AND m.cluster_id = '{{{cluster}}}'), 'none')"
        ),
    )
    .await
}

fn clusters_of(response: &HttpResponse) -> Vec<String> {
    response
        .json()
        .as_array()
        .expect("a cluster list")
        .iter()
        .map(|c| c["id"].as_str().expect("an id").to_string())
        .collect()
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_pending_invitation_becomes_a_membership_at_the_first_verified_sign_in() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let invited = invite(&built, NEW_PERSON, "Admin").await;
    assert_eq!(invited.json()["invited"], true, "{}", invited.text());
    assert_eq!(pending(&built, NEW_PERSON).await, "1");

    let spec = TokenSpec::verified(NEW_PERSON);
    let clusters = request_with(&built, &spec).await;
    assert_eq!(clusters.status, StatusCode::OK, "{}", clusters.text());
    let cluster_a = built.fixture.as_ref().unwrap().resolve("{cluster_id}");
    assert_eq!(
        clusters_of(&clusters),
        vec![cluster_a],
        "the cluster is listed"
    );
    assert_eq!(member_role(&built, NEW_PERSON, "cluster_id").await, "Admin");
    assert_eq!(
        pending(&built, NEW_PERSON).await,
        "0",
        "the invitation is consumed"
    );
    let listed = call(
        &built,
        Some(Who::Owner),
        "GET",
        "/api/clusters/{cluster_id}/invitations",
        None,
    )
    .await;
    assert!(
        listed
            .json()
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["email"] != NEW_PERSON),
        "gone from the pending list: {}",
        listed.text()
    );

    // the next sign-in changes nothing (idempotent)
    let again = sign_in(&built, &spec).await;
    assert_eq!(again.status, StatusCode::OK);
    assert_eq!(member_role(&built, NEW_PERSON, "cluster_id").await, "Admin");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_email_the_provider_does_not_assert_as_verified_accepts_nothing() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    assert_eq!(
        invite(&built, NEW_PERSON, "Manager").await.status,
        StatusCode::OK
    );

    let claims: Vec<(&str, TokenSpec)> = vec![
        ("absent", TokenSpec::user(NEW_PERSON)),
        ("false", TokenSpec::user(NEW_PERSON).email_verified(false)),
        (
            "null",
            TokenSpec::user(NEW_PERSON).email_verified_raw(serde_json::Value::Null),
        ),
        (
            "string false",
            TokenSpec::user(NEW_PERSON).email_verified_raw(serde_json::json!("false")),
        ),
        (
            "number 1",
            TokenSpec::user(NEW_PERSON).email_verified_raw(serde_json::json!(1)),
        ),
        (
            "array",
            TokenSpec::user(NEW_PERSON).email_verified_raw(serde_json::json!([true])),
        ),
    ];
    for (index, (what, spec)) in claims.iter().enumerate() {
        // the first one provisions the person (a request), the others are sign-ins of the person
        let response = if index == 0 {
            request_with(&built, spec).await
        } else {
            sign_in(&built, spec).await
        };
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{what}: {}",
            response.text()
        );
        assert_eq!(
            pending(&built, NEW_PERSON).await,
            "1",
            "{what}: still pending"
        );
        assert_eq!(
            member_role(&built, NEW_PERSON, "cluster_id").await,
            "none",
            "{what}"
        );
    }

    // the same person, once the provider asserts it (even as the string some providers send)
    let verified = TokenSpec::user(NEW_PERSON).email_verified_raw(serde_json::json!("true"));
    assert_eq!(sign_in(&built, &verified).await.status, StatusCode::OK);
    assert_eq!(
        member_role(&built, NEW_PERSON, "cluster_id").await,
        "Manager"
    );
    assert_eq!(pending(&built, NEW_PERSON).await, "0");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_existing_membership_keeps_the_higher_role_and_the_email_matches_in_any_case() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    // the fixture: manager is a Manager of C, viewer a Viewer of A and C, the outsider no member.
    // Pending rows are inserted with an UPPER-CASE address, as an older row could be.
    exec_sql(
        &built,
        "INSERT INTO cluster_invitations (id, cluster_id, email, role, invited_by_user_id) \
         SELECT gen_random_uuid(), '{empty_cluster_id}', upper(email), 'Viewer', '{owner_user_id}' \
           FROM app_users WHERE id = '{manager_user_id}'; \
         INSERT INTO cluster_invitations (id, cluster_id, email, role, invited_by_user_id) \
         SELECT gen_random_uuid(), '{cluster_id}', upper(email), 'Admin', '{owner_user_id}' \
           FROM app_users WHERE id = '{user_id}'; \
         INSERT INTO cluster_invitations (id, cluster_id, email, role, invited_by_user_id) \
         SELECT gen_random_uuid(), '{other_cluster_id}', email, 'Owner', '{owner_user_id}' \
           FROM app_users WHERE id = '{outsider_user_id}'",
    )
    .await;
    let manager_email = scalar(
        &built,
        "SELECT email FROM app_users WHERE id = '{manager_user_id}'",
    )
    .await;
    let viewer_email = scalar(&built, "SELECT email FROM app_users WHERE id = '{user_id}'").await;
    let outsider_email = scalar(
        &built,
        "SELECT email FROM app_users WHERE id = '{outsider_user_id}'",
    )
    .await;

    // never a downgrade: the Manager of C stays Manager, the invitation is consumed
    let manager = token_spec(Who::Manager, built.fixture.as_ref()).email_verified(true);
    assert_eq!(sign_in(&built, &manager).await.status, StatusCode::OK);
    assert_eq!(
        member_role(&built, &manager_email, "empty_cluster_id").await,
        "Manager"
    );
    assert_eq!(pending(&built, &manager_email).await, "0");

    // an upgrade: the Viewer of A becomes Admin there, stays Viewer of C
    let viewer = token_spec(Who::Viewer, built.fixture.as_ref()).email_verified(true);
    assert_eq!(sign_in(&built, &viewer).await.status, StatusCode::OK);
    assert_eq!(
        member_role(&built, &viewer_email, "cluster_id").await,
        "Admin"
    );
    assert_eq!(
        member_role(&built, &viewer_email, "empty_cluster_id").await,
        "Viewer"
    );
    assert_eq!(pending(&built, &viewer_email).await, "0");

    // an invitation that records a role no one may grant (Owner) is never turned into anything
    let outsider = token_spec(Who::Outsider, built.fixture.as_ref()).email_verified(true);
    assert_eq!(sign_in(&built, &outsider).await.status, StatusCode::OK);
    assert_eq!(
        member_role(&built, &outsider_email, "other_cluster_id").await,
        "none"
    );
    assert_eq!(pending(&built, &outsider_email).await, "1", "left pending");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_blocked_or_deleted_user_never_accepts() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for (who, id) in [
        (Who::Blocked, "blocked_user_id"),
        (Who::Deleted, "deleted_user_id"),
    ] {
        exec_sql(
            &built,
            &format!(
                "INSERT INTO cluster_invitations (id, cluster_id, email, role, invited_by_user_id) \
                 SELECT gen_random_uuid(), '{{other_cluster_id}}', upper(email), 'Viewer', '{{owner_user_id}}' \
                   FROM app_users WHERE id = '{{{id}}}'"
            ),
        )
        .await;
        let email = scalar(
            &built,
            &format!("SELECT email FROM app_users WHERE id = '{{{id}}}'"),
        )
        .await;
        let spec = token_spec(who, built.fixture.as_ref()).email_verified(true);
        let response = sign_in(&built, &spec).await;
        assert_eq!(
            response.status,
            StatusCode::FORBIDDEN,
            "{who:?}: {}",
            response.text()
        );
        assert_eq!(pending(&built, &email).await, "1", "{who:?}: still pending");
        assert_eq!(
            member_role(&built, &email, "other_cluster_id").await,
            "none",
            "{who:?}"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn parallel_first_sign_ins_accept_once() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    exec_sql(
        &built,
        "INSERT INTO cluster_invitations (id, cluster_id, email, role, invited_by_user_id) VALUES \
         (gen_random_uuid(), '{cluster_id}', 'Racer@Vezha.Test', 'Manager', '{owner_user_id}'), \
         (gen_random_uuid(), '{empty_cluster_id}', 'racer@vezha.test', 'Viewer', '{owner_user_id}'), \
         (gen_random_uuid(), '{other_cluster_id}', 'racer@vezha.test', 'Admin', '{other_owner_user_id}')",
    )
    .await;
    let spec = TokenSpec::verified("racer@vezha.test");
    // batch 4: the acceptance must not FAIL under the race (an unique violation of the second
    // statement would be swallowed as a warn and leave the sign-in "fine"): no warn is logged
    let (log, _guard) = crate::auth_db_outage_tests::capture_warnings();
    let answers = futures_util::future::join_all((0..8).map(|_| request_with(&built, &spec))).await;
    for answer in &answers {
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.text());
    }
    let logged = log.text();
    assert!(
        !logged.contains("accepting pending cluster invitations failed"),
        "the parallel acceptance failed (ON CONFLICT missing?): {logged}"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM cluster_members m JOIN app_users u ON u.id = m.user_id \
             WHERE u.email = 'racer@vezha.test'"
        )
        .await,
        "3",
        "one row per cluster, never two"
    );
    assert_eq!(pending(&built, "racer@vezha.test").await, "0");
    assert_eq!(
        member_role(&built, "racer@vezha.test", "cluster_id").await,
        "Manager"
    );
    assert_eq!(
        member_role(&built, "racer@vezha.test", "other_cluster_id").await,
        "Admin"
    );

    // the REAL race of the acceptance statement: the user exists now, so only SIGN-INS accept (an
    // ordinary request does not). Eight sign-ins at once all read the same pending rows and insert
    // the same memberships; without the ON CONFLICT of the statement one of them fails with a
    // unique violation (swallowed as the warn the assertion below looks for).
    exec_sql(
        &built,
        "DELETE FROM cluster_members WHERE user_id = (SELECT id FROM app_users WHERE email = 'racer@vezha.test') AND cluster_id <> '{cluster_id}'",
    )
    .await;
    exec_sql(
        &built,
        "INSERT INTO cluster_invitations (id, cluster_id, email, role, invited_by_user_id) VALUES \
         (gen_random_uuid(), '{empty_cluster_id}', 'racer@vezha.test', 'Viewer', '{owner_user_id}'), \
         (gen_random_uuid(), '{other_cluster_id}', 'racer@vezha.test', 'Admin', '{other_owner_user_id}')",
    )
    .await;
    let answers = futures_util::future::join_all((0..8).map(|_| sign_in(&built, &spec))).await;
    for answer in &answers {
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.text());
    }
    let logged = log.text();
    assert!(
        !logged.contains("accepting pending cluster invitations failed"),
        "parallel sign-ins failed the acceptance (ON CONFLICT missing?): {logged}"
    );
    assert_eq!(pending(&built, "racer@vezha.test").await, "0");
    assert_eq!(
        member_role(&built, "racer@vezha.test", "other_cluster_id").await,
        "Admin"
    );

    // the same race made DETERMINISTIC (the parallel sign-ins above rarely overlap inside the
    // statement): another acceptance has inserted the membership but not committed yet when this
    // sign-in's statement reaches the same row. The statement waits for the other transaction and,
    // once it commits, meets the existing row: ON CONFLICT merges, without it the statement fails
    // with a unique violation and the invitation stays pending.
    exec_sql(
        &built,
        "DELETE FROM cluster_members WHERE user_id = (SELECT id FROM app_users WHERE email = 'racer@vezha.test') AND cluster_id = '{empty_cluster_id}'",
    )
    .await;
    exec_sql(
        &built,
        "INSERT INTO cluster_invitations (id, cluster_id, email, role, invited_by_user_id) VALUES \
         (gen_random_uuid(), '{empty_cluster_id}', 'racer@vezha.test', 'Viewer', '{owner_user_id}')",
    )
    .await;
    let probe = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "vezha70-race",
    )
    .await
    .expect("connect the probe");
    probe.batch_execute("BEGIN").await.expect("begin");
    probe
        .batch_execute(
            built
                .fixture
                .as_ref()
                .expect("a fixture")
                .resolve(
                    "INSERT INTO cluster_members (cluster_id, user_id, role) \
                     SELECT '{empty_cluster_id}', id, 'Viewer' FROM app_users WHERE email = 'racer@vezha.test'",
                )
                .as_str(),
        )
        .await
        .expect("the other acceptance's uncommitted membership");
    let commit = async {
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        probe.batch_execute("COMMIT").await.expect("commit");
    };
    let (answer, ()) = tokio::join!(sign_in(&built, &spec), commit);
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text());
    let logged = log.text();
    assert!(
        !logged.contains("accepting pending cluster invitations failed"),
        "the acceptance collided with a concurrent one and failed (ON CONFLICT missing?): {logged}"
    );
    assert_eq!(pending(&built, "racer@vezha.test").await, "0", "consumed");
    assert_eq!(
        member_role(&built, "racer@vezha.test", "empty_cluster_id").await,
        "Viewer"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_acceptance_never_fails_the_sign_in() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    assert_eq!(
        invite(&built, NEW_PERSON, "Viewer").await.status,
        StatusCode::OK
    );
    // the planted failure: a table that refuses the membership the statement inserts (the
    // existing rows are not checked: NOT VALID)
    exec_sql(
        &built,
        "ALTER TABLE cluster_members ADD CONSTRAINT planted_vezha70 CHECK (role <> 'Viewer') NOT VALID",
    )
    .await;
    let spec = TokenSpec::verified(NEW_PERSON);
    let (log, _guard) = crate::auth_db_outage_tests::capture_warnings();
    let response = request_with(&built, &spec).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    assert_eq!(response.json(), serde_json::json!([]));
    // the warn names the user id and the SQLSTATE (the check constraint, 23514), never the
    // e-mail address and never the server's message
    let logged = log.text();
    assert!(
        logged.contains("accepting pending cluster invitations failed"),
        "{logged}"
    );
    assert!(logged.contains("23514"), "the SQLSTATE: {logged}");
    assert!(logged.contains("user_id="), "the user id: {logged}");
    assert!(
        !logged.to_lowercase().contains(NEW_PERSON) && !logged.contains("planted_vezha70"),
        "no address and no server message in the log: {logged}"
    );
    assert_eq!(
        pending(&built, NEW_PERSON).await,
        "1",
        "all or nothing: still pending"
    );
    // batch 4: the warn is bounded: a second failing sign-in (the user exists now) inside the
    // window is held back, the first line stays the only one
    let again = sign_in(&built, &spec).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text());
    let logged = log.text();
    assert_eq!(
        logged
            .matches("accepting pending cluster invitations failed")
            .count(),
        1,
        "one warn per window, the rest is counted: {logged}"
    );
    assert_eq!(pending(&built, NEW_PERSON).await, "1", "still pending");
    // the failure goes away: the next request accepts
    exec_sql(
        &built,
        "ALTER TABLE cluster_members DROP CONSTRAINT planted_vezha70",
    )
    .await;
    assert_eq!(sign_in(&built, &spec).await.status, StatusCode::OK);
    assert_eq!(
        member_role(&built, NEW_PERSON, "cluster_id").await,
        "Viewer"
    );
    assert_eq!(pending(&built, NEW_PERSON).await, "0");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_duplicate_pending_invitation_is_refused_in_any_case() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    assert_eq!(
        invite(&built, NEW_PERSON, "Viewer").await.status,
        StatusCode::OK
    );
    for (what, email, role) in [
        ("same", NEW_PERSON, "Viewer"),
        ("other case", "New.Person@Vezha.Test", "Viewer"),
        ("other role", NEW_PERSON, "Manager"),
        ("padded", "  NEW.person@vezha.test ", "Admin"),
    ] {
        let response = invite(&built, email, role).await;
        assert_eq!(
            response.status,
            StatusCode::CONFLICT,
            "{what}: {}",
            response.text()
        );
        assert_eq!(code_of(&response).as_deref(), Some("0x00020016"), "{what}");
    }
    assert_eq!(pending(&built, NEW_PERSON).await, "1", "stored once");
    assert_eq!(
        scalar(
            &built,
            "SELECT role FROM cluster_invitations WHERE lower(email) = 'new.person@vezha.test'"
        )
        .await,
        "Viewer",
        "the first one stays as it was"
    );
    // the same address may be invited into another cluster
    let other = call(
        &built,
        Some(Who::Owner),
        "POST",
        "/api/clusters/{empty_cluster_id}/members",
        Some(r#"{"email":"new.person@vezha.test","role":"Viewer"}"#),
    )
    .await;
    assert_eq!(other.status, StatusCode::OK, "{}", other.text());
}

/// The start-up SQL on a database that holds duplicates: keeps the OLDEST of each
/// `(cluster, lower(email))`, creates the unique index, never fails, and a second run is a no-op.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_startup_schema_dedupes_keeping_the_oldest_and_is_idempotent() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let client = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "vezha70-schema",
    )
    .await
    .expect("connect the probe");
    client
        .batch_execute("DROP INDEX idx_cluster_invitations_cluster_email")
        .await
        .expect("drop the unique index (the 'old database')");
    client
        .batch_execute(
            fixture
                .resolve(
                    "INSERT INTO cluster_invitations (id, cluster_id, email, role, invited_by_user_id, created_at) VALUES \
                     ('00000000-0000-4000-8000-0000000000a1', '{cluster_id}', 'dup@vezha.test', 'Viewer', '{owner_user_id}', NOW() - interval '3 days'), \
                     ('00000000-0000-4000-8000-0000000000a2', '{cluster_id}', 'Dup@Vezha.Test', 'Admin', '{owner_user_id}', NOW() - interval '2 days'), \
                     ('00000000-0000-4000-8000-0000000000a3', '{cluster_id}', 'dup@vezha.test', 'Manager', '{owner_user_id}', NOW() - interval '1 day'), \
                     ('00000000-0000-4000-8000-0000000000a4', '{empty_cluster_id}', 'dup@vezha.test', 'Viewer', '{owner_user_id}', NOW())",
                )
                .as_str(),
        )
        .await
        .expect("duplicates");
    for run in 1..=2 {
        client
            .batch_execute(crate::BUSINESS_SCHEMA_SQL)
            .await
            .unwrap_or_else(|err| panic!("run {run}: the schema SQL must not fail: {err}"));
        let kept: String = client
            .query_one(
                "SELECT coalesce(string_agg(id::text, ',' ORDER BY id::text), '') FROM cluster_invitations WHERE lower(email) = 'dup@vezha.test'",
                &[],
            )
            .await
            .expect("kept")
            .get(0);
        assert_eq!(
            kept, "00000000-0000-4000-8000-0000000000a1,00000000-0000-4000-8000-0000000000a4",
            "run {run}: the oldest of the cluster's duplicates and the other cluster's row"
        );
        let index: String = client
            .query_one(
                "SELECT count(*)::text FROM pg_indexes WHERE indexname = 'idx_cluster_invitations_cluster_email'",
                &[],
            )
            .await
            .expect("index")
            .get(0);
        assert_eq!(index, "1", "run {run}: the unique index exists");
    }
    // the fixture's own pending rows were not touched
    assert_eq!(pending(&built, "pending@vezha.test").await, "1");
}

/// BERSERK stage 2, round 2: the WARNING arm of the start-up block. When the block cannot do its
/// job (here a trigger makes the delete of a duplicate fail; in production it is a concurrent
/// start-up creating the same index) the whole block rolls back, ONE warning names the SQLSTATE,
/// the start-up SQL does NOT fail, no invitation is removed and no index is made; the next start-up
/// (the trigger gone) dedupes, creates the index and says nothing. The notices are read from the
/// wire, so the test sees the warning the operator would see in the server log.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_startup_that_cannot_make_the_unique_index_warns_and_never_fails() {
    use futures_util::StreamExt;
    use tokio_postgres::AsyncMessage;

    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let url =
        crate::normalize_pg_connection_string(built.app.db.as_ref().expect("a database").url())
            .expect("the database url");
    let (client, mut connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .expect("connect the probe");
    let (notices, mut seen) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut messages = futures_util::stream::poll_fn(move |cx| connection.poll_message(cx));
        while let Some(Ok(message)) = messages.next().await {
            if let AsyncMessage::Notice(notice) = message {
                let _ = notices.send((notice.severity().to_string(), notice.message().to_string()));
            }
        }
    });
    let warnings = |seen: &mut tokio::sync::mpsc::UnboundedReceiver<(String, String)>| {
        let mut found = Vec::new();
        while let Ok((severity, message)) = seen.try_recv() {
            if message.contains("VEZHA-70") {
                found.push((severity, message));
            }
        }
        found
    };
    exec_sql(&built, "DROP INDEX idx_cluster_invitations_cluster_email").await;
    exec_sql(
        &built,
        "INSERT INTO cluster_invitations (id, cluster_id, email, role, invited_by_user_id, created_at) VALUES \
         ('00000000-0000-4000-8000-0000000000b1', '{cluster_id}', 'twice@vezha.test', 'Viewer', '{owner_user_id}', NOW() - interval '2 days'), \
         ('00000000-0000-4000-8000-0000000000b2', '{cluster_id}', 'Twice@Vezha.Test', 'Admin', '{owner_user_id}', NOW() - interval '1 day'); \
         CREATE FUNCTION vezha70_refuse_delete() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION 'the test refuses this delete'; END $f$; \
         CREATE TRIGGER vezha70_refuse BEFORE DELETE ON cluster_invitations FOR EACH ROW EXECUTE FUNCTION vezha70_refuse_delete()",
    )
    .await;
    let index = || {
        scalar(
            &built,
            "SELECT count(*)::text FROM pg_indexes WHERE indexname = 'idx_cluster_invitations_cluster_email'",
        )
    };
    let twice = || {
        scalar(
            &built,
            "SELECT count(*)::text FROM cluster_invitations WHERE lower(email) = 'twice@vezha.test'",
        )
    };

    client
        .batch_execute(crate::BUSINESS_SCHEMA_SQL)
        .await
        .expect("the start-up SQL must not fail when the block cannot do its job");
    // let the connection task deliver the notices
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let first = warnings(&mut seen);
    assert_eq!(first.len(), 1, "exactly one VEZHA-70 warning: {first:?}");
    assert_eq!(first[0].0, "WARNING");
    assert!(
        first[0]
            .1
            .contains("idx_cluster_invitations_cluster_email was NOT created and no invitation was removed (SQLSTATE P0001)"),
        "{}",
        first[0].1
    );
    assert_eq!(
        twice().await,
        "2",
        "the block rolled back: nothing was removed"
    );
    assert_eq!(index().await, "0", "the block rolled back: no index");

    // the next start-up, the cause gone: it dedupes, creates the index and says nothing
    exec_sql(&built, "DROP TRIGGER vezha70_refuse ON cluster_invitations").await;
    client
        .batch_execute(crate::BUSINESS_SCHEMA_SQL)
        .await
        .expect("the next start-up");
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(warnings(&mut seen).is_empty(), "no warning when it works");
    assert_eq!(twice().await, "1", "the duplicate is gone");
    assert_eq!(index().await, "1", "the index exists");
}

/// BERSERK stage 2 (the debt "the acceptance runs on every request"): the acceptance is at
/// SIGN-IN and at PROVISIONING, not on every request. An ordinary authenticated request of an
/// existing user takes nothing (and so costs the statement nothing); each of the four routes that
/// hand out tokens takes the invitation.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_ordinary_request_accepts_nothing_and_every_token_route_accepts() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let spec = TokenSpec::verified(NEW_PERSON);
    // the person exists (provisioned by a first request, with nothing to accept yet)
    assert_eq!(request_with(&built, &spec).await.status, StatusCode::OK);
    for route in SIGN_IN_ROUTES {
        exec_sql(
            &built,
            "INSERT INTO cluster_invitations (id, cluster_id, email, role, invited_by_user_id) \
             VALUES (gen_random_uuid(), '{cluster_id}', 'new.person@vezha.test', 'Viewer', '{owner_user_id}')",
        )
        .await;
        for _ in 0..3 {
            let clusters = request_with(&built, &spec).await;
            assert_eq!(clusters.status, StatusCode::OK, "{route}");
            assert_eq!(
                clusters.json(),
                serde_json::json!([]),
                "{route}: no cluster"
            );
        }
        assert_eq!(
            pending(&built, NEW_PERSON).await,
            "1",
            "{route}: an ordinary request of an existing user takes nothing"
        );
        assert_eq!(
            member_role(&built, NEW_PERSON, "cluster_id").await,
            "none",
            "{route}"
        );

        let signed_in = sign_in_by(&built, &spec, route).await;
        assert_eq!(
            signed_in.status,
            StatusCode::OK,
            "{route}: {}",
            signed_in.text()
        );
        assert_eq!(
            member_role(&built, NEW_PERSON, "cluster_id").await,
            "Viewer",
            "{route}: the sign-in takes the invitation"
        );
        assert_eq!(pending(&built, NEW_PERSON).await, "0", "{route}");
        // and the membership is live for the next ordinary request
        let clusters = request_with(&built, &spec).await;
        assert_eq!(clusters_of(&clusters).len(), 1, "{route}");
        // reset for the next route
        exec_sql(
            &built,
            "DELETE FROM cluster_members WHERE user_id = (SELECT id FROM app_users \
             WHERE email = 'new.person@vezha.test')",
        )
        .await;
    }
}

/// An unverified sign-in of an existing user accepts nothing on any route, a verified one that
/// follows does (the invitation waits for a verified sign-in).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_sign_in_without_a_verified_email_leaves_the_invitation_for_a_verified_one() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let unverified = TokenSpec::user(NEW_PERSON);
    assert_eq!(
        request_with(&built, &unverified).await.status,
        StatusCode::OK
    );
    invite_row(&built, "Manager").await;
    for route in SIGN_IN_ROUTES {
        assert_eq!(
            sign_in_by(&built, &unverified, route).await.status,
            StatusCode::OK
        );
        assert_eq!(pending(&built, NEW_PERSON).await, "1", "{route}");
    }
    let verified = TokenSpec::verified(NEW_PERSON);
    assert_eq!(sign_in(&built, &verified).await.status, StatusCode::OK);
    assert_eq!(
        member_role(&built, NEW_PERSON, "cluster_id").await,
        "Manager"
    );
}

async fn invite_row(built: &Built, role: &str) {
    exec_sql(
        built,
        &format!(
            "INSERT INTO cluster_invitations (id, cluster_id, email, role, invited_by_user_id) \
             VALUES (gen_random_uuid(), '{{cluster_id}}', 'new.person@vezha.test', '{role}', '{{owner_user_id}}')"
        ),
    )
    .await;
}

/// The legacy path of the provisioning (`load_legacy_user_by_email`: a user known only to the
/// retired `users` and `customers` tables, which the schema does not create: the test makes them
/// in its own database) takes the invitation of the verified e-mail like a brand-new user.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_legacy_user_provisioned_at_a_request_takes_the_invitation() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    exec_sql(
        &built,
        "CREATE TABLE customers (id uuid PRIMARY KEY, license_level text NOT NULL, \
             license_expires_at timestamptz, platform_paused boolean NOT NULL DEFAULT false); \
         CREATE TABLE users (id uuid PRIMARY KEY, customer_id uuid NOT NULL, email text NOT NULL, \
             password_hash text NOT NULL, name text NOT NULL, \
             is_platform_admin boolean NOT NULL DEFAULT false, \
             created_at timestamptz NOT NULL DEFAULT now()); \
         INSERT INTO customers (id, license_level) VALUES ('00000000-0000-4000-8000-0000000000c1', 'Total'); \
         INSERT INTO users (id, customer_id, email, password_hash, name) VALUES \
             ('00000000-0000-4000-8000-0000000000b1', '00000000-0000-4000-8000-0000000000c1', \
              'New.Person@vezha.test', 'x', 'Legacy Person')",
    )
    .await;
    invite_row(&built, "Admin").await;
    let spec = TokenSpec::verified(NEW_PERSON);
    let response = request_with(&built, &spec).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    assert_eq!(
        scalar(
            &built,
            "SELECT id::text FROM app_users WHERE email = 'new.person@vezha.test'"
        )
        .await,
        "00000000-0000-4000-8000-0000000000b1",
        "provisioned from the legacy row"
    );
    assert_eq!(member_role(&built, NEW_PERSON, "cluster_id").await, "Admin");
    assert_eq!(pending(&built, NEW_PERSON).await, "0");
}

/// The userinfo claim is read fail closed: only a true assertion is `true`.
#[test]
fn the_email_verified_claim_is_true_only_for_a_true_assertion() {
    let read = |json: &str| -> bool {
        serde_json::from_str::<crate::OidcUserInfoResponse>(json)
            .expect("a userinfo body")
            .email_verified
    };
    let with =
        |claim: &str| format!(r#"{{"sub":"s","email":"a@b.test","email_verified":{claim}}}"#);
    assert!(read(&with("true")));
    assert!(read(&with(r#""true""#)));
    assert!(read(&with(r#"" TRUE ""#)));
    for rejected in [
        "false",
        r#""false""#,
        r#""yes""#,
        "1",
        "0",
        "null",
        "[true]",
        "{}",
        r#""""#,
    ] {
        assert!(!read(&with(rejected)), "{rejected}");
    }
    assert!(!read(r#"{"sub":"s","email":"a@b.test"}"#), "absent");
}

/// VEZHA-70 batch 4: a silent refresh syncs the user ONCE. `refresh-cookie` used to run the sync
/// twice for the same access token (once inside `refresh_oidc`, once for the response body): two
/// userinfo calls, two verifications, two acceptance statements per refresh. The invitation is
/// still accepted at the refresh (the user the answer is built from is the one `refresh_oidc`
/// synced).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_silent_refresh_syncs_the_user_once_and_still_accepts_the_invitation() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let spec = TokenSpec::verified(NEW_PERSON);
    // the person exists (provisioned by a first request), then is invited
    assert_eq!(request_with(&built, &spec).await.status, StatusCode::OK);
    assert_eq!(
        invite(&built, NEW_PERSON, "Viewer").await.status,
        StatusCode::OK
    );
    for route in ["refresh-cookie", "refresh"] {
        let before = built.app.stub.userinfo_hits();
        let answer = sign_in_by(&built, &spec, route).await;
        assert_eq!(answer.status, StatusCode::OK, "{route}: {}", answer.text());
        assert_eq!(
            built.app.stub.userinfo_hits() - before,
            1,
            "{route}: one userinfo call per refresh"
        );
        if route == "refresh-cookie" {
            assert_eq!(answer.json()["user"]["email"], NEW_PERSON);
            assert_eq!(
                member_role(&built, NEW_PERSON, "cluster_id").await,
                "Viewer",
                "the invitation is accepted at the refresh"
            );
        }
    }
}

/// VEZHA-70 batch 4 (review: "an Owner invitation is accepted and skipped forever"): the invite
/// route refuses the role Owner (400, `invalid cluster role`) for an unknown address as it does for
/// a known one, stores nothing, and does not block a later invitation of the same address.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_owner_invitation_is_refused_and_does_not_block_a_later_invitation() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let refused = invite(&built, NEW_PERSON, "Owner").await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{}",
        refused.text()
    );
    assert_eq!(pending(&built, NEW_PERSON).await, "0", "nothing was stored");
    assert_eq!(
        invite(&built, NEW_PERSON, "Viewer").await.status,
        StatusCode::OK,
        "the address is not blocked (no 409)"
    );
    assert_eq!(pending(&built, NEW_PERSON).await, "1");
}

/// VEZHA-70 batch 4: in steady state (the unique index exists) the start-up block does NOTHING:
/// it neither deletes nor creates, so it takes no lock on the table (two replicas starting
/// together could deadlock on the DELETE against the other's CREATE INDEX, and the handler logged
/// a misleading "was NOT created" line). Pinned with a statement-level trigger that raises on any
/// DELETE of the table (it fires even when no row matches): the old block ran its DELETE every
/// start, hit the trigger and warned; the guarded block never reaches the DELETE.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_startup_block_is_silent_and_touches_nothing_once_the_index_exists() {
    use futures_util::StreamExt;
    use tokio_postgres::AsyncMessage;

    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let url =
        crate::normalize_pg_connection_string(built.app.db.as_ref().expect("a database").url())
            .expect("the database url");
    let (client, mut connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .expect("connect the probe");
    let (notices, mut seen) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut messages = futures_util::stream::poll_fn(move |cx| connection.poll_message(cx));
        while let Some(Ok(message)) = messages.next().await {
            if let AsyncMessage::Notice(notice) = message {
                let _ = notices.send(notice.message().to_string());
            }
        }
    });
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM pg_indexes WHERE indexname = 'idx_cluster_invitations_cluster_email'"
        )
        .await,
        "1",
        "the index exists after the first start-up"
    );
    exec_sql(
        &built,
        "CREATE FUNCTION vezha70_refuse_delete() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION 'the test refuses this delete'; END $f$; \
         CREATE TRIGGER vezha70_refuse BEFORE DELETE ON cluster_invitations FOR EACH STATEMENT EXECUTE FUNCTION vezha70_refuse_delete()",
    )
    .await;
    for run in 1..=2 {
        client
            .batch_execute(crate::BUSINESS_SCHEMA_SQL)
            .await
            .unwrap_or_else(|err| panic!("run {run}: the schema SQL must not fail: {err}"));
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let mut warnings = Vec::new();
    while let Ok(message) = seen.try_recv() {
        if message.contains("VEZHA-70") {
            warnings.push(message);
        }
    }
    assert!(
        warnings.is_empty(),
        "a start-up with the index in place must say nothing: {warnings:?}"
    );
}
