//! Independent QA of D3 (VEZHA-33 S1): the licence issue and attach run their ONE statement inside a
//! transaction that first takes transaction-scoped advisory locks. The dev's deterministic tests hold the
//! lock from outside and see the route wait for it (the lock is taken BEFORE the statement). What they
//! cannot see is a transaction that ends before the statement runs (the lock is gone when the statement
//! starts, the mutant M13, visible only to the timing tests): these two tests make the STATEMENT wait, on a
//! row another session holds, and probe the advisory lock from a third session while it waits: it must
//! still be held. No sleeping and no race: every step waits for an observed state.

use axum::http::StatusCode;

use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call,
    connect_postgres, scalar,
};

const ISSUE_B: &str = "/api/platform-admin/servers/{other_server_id}/issue-license";
const ASSIGN_A: &str = "/api/clusters/{cluster_id}/servers/{server_id}/license-assignments";
const ISSUE_BODY: &str = r#"{"level":"Level720","startDate":"2020-01-01","endDate":"2120-01-01"}"#;

async fn database_app() -> Built {
    assert_clean_environment();
    build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await
}

fn fixture_id(built: &Built, name: &str) -> String {
    built
        .fixture
        .as_ref()
        .expect("a database app")
        .id(name)
        .to_string()
}

/// Runs `route` while another session holds a ROW lock that the route's statement needs (`row_sql` is
/// the `SELECT .. FOR UPDATE` that takes it, `statement_prefix` the start of the route's statement), and
/// returns the route's answer and, for each name of `lock_names`, whether a third session could take the
/// advisory lock of that name while the statement was waiting (`false` = the route still holds it).
async fn probe_the_locks_while_the_statement_waits<F: std::future::Future>(
    built: &Built,
    row_sql: &str,
    statement_prefix: &str,
    lock_names: &[String],
    route: F,
) -> (F::Output, Vec<bool>) {
    let url = built.app.db.as_ref().unwrap().url().to_string();
    let holder = connect_postgres(&url, "qa33-row-holder").await.unwrap();
    holder.batch_execute("BEGIN").await.unwrap();
    holder.batch_execute(row_sql).await.unwrap();
    let probe = connect_postgres(&url, "qa33-lock-probe").await.unwrap();
    let release = async {
        let waited =
            crate::pg_test_harness::wait_for_a_queued_statement(&probe, statement_prefix).await;
        let mut free = Vec::new();
        if waited.is_ok() {
            for name in lock_names {
                let got: bool = probe
                    .query_one(
                        "SELECT pg_try_advisory_lock(hashtextextended($1, 0))",
                        &[name],
                    )
                    .await
                    .unwrap()
                    .get(0);
                if got {
                    probe
                        .execute(
                            "SELECT pg_advisory_unlock(hashtextextended($1, 0))",
                            &[name],
                        )
                        .await
                        .unwrap();
                }
                free.push(got);
            }
        }
        holder.batch_execute("COMMIT").await.unwrap();
        (waited, free)
    };
    let (out, (waited, free)) = futures_util::future::join(route, release).await;
    assert!(
        waited.is_ok(),
        "the statement `{statement_prefix}` never waited for the row lock: {}",
        waited.unwrap_err()
    );
    (out, free)
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_issue_still_holds_its_servers_advisory_lock_while_its_statement_waits() {
    let built = database_app().await;
    let server = fixture_id(&built, "other_server_id");
    let (answer, free) = probe_the_locks_while_the_statement_waits(
        &built,
        &format!("SELECT 1 FROM servers WHERE id = '{server}' FOR UPDATE"),
        // VEZHA-29 S-RAW-11 (701.1): the issue is the licence port's unit now; the statement that waits for the server's row is the activation of ingestion, the
        // unit's first write (it was the `locked` CTE of the old single statement)
        "UPDATE \"servers\" SET \"ingest_mode\"",
        &[format!("vezha:license-server:{server}")],
        call(&built, Some(Who::Admin), "POST", ISSUE_B, Some(ISSUE_BODY)),
    )
    .await;
    assert_eq!(
        free,
        vec![false],
        "while the issue's statement waits, the server's advisory lock is still held (the \
         transaction spans the lock and the statement)"
    );
    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text());
    // and the lock went with the commit: a session can take it now
    let url = built.app.db.as_ref().unwrap().url().to_string();
    let probe = connect_postgres(&url, "qa33-after").await.unwrap();
    let got: bool = probe
        .query_one(
            "SELECT pg_try_advisory_lock(hashtextextended($1, 0))",
            &[&format!("vezha:license-server:{server}")],
        )
        .await
        .unwrap()
        .get(0);
    assert!(got, "the lock is released by the commit");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_attach_still_holds_both_advisory_locks_while_its_statement_waits() {
    let built = database_app().await;
    let server = fixture_id(&built, "server_id");
    let spare = fixture_id(&built, "spare_license_id");
    let (answer, free) = probe_the_locks_while_the_statement_waits(
        &built,
        // the statement closes the server's active assignment: it waits for this row
        &format!(
            "SELECT 1 FROM server_license_assignments WHERE server_id = '{server}' \
             AND deactivated_at IS NULL FOR UPDATE"
        ),
        // VEZHA-29 S-RAW-11 (701.1): the attach is the licence port's unit now; the statement that waits for the active assignment's row is the unit's release of
        // the server's assignments (it was the `released` CTE of the old single statement)
        "UPDATE \"server_license_assignments\" SET \"deactivated_at\"",
        &[
            format!("vezha:license-server:{server}"),
            format!("vezha:license:{spare}"),
        ],
        call(
            &built,
            Some(Who::Admin),
            "POST",
            ASSIGN_A,
            Some(&format!(r#"{{"licenseId":"{spare}"}}"#)),
        ),
    )
    .await;
    assert_eq!(
        free,
        vec![false, false],
        "while the attach's statement waits, the server's AND the licence's advisory locks are held"
    );
    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text());
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT count(*)::text FROM server_license_assignments \
                 WHERE server_id = '{server}' AND deactivated_at IS NULL"
            )
        )
        .await,
        "1",
        "one active assignment"
    );
}

/// Step (f): the 5-minute sweep of the legacy users reads the rows in a scope and gives the connection
/// back before the first Keycloak call (it held one for the whole sweep, one admin call per user). The
/// sweep is run here with its first admin call (the token) parked in the identity provider's stub: the
/// pool must be idle while it waits.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_keycloak_sweep_holds_no_pooled_connection_while_keycloak_is_asked() {
    let built = database_app().await;
    let hold = built.app.stub.hold_admin_call(super::AdminHoldPoint::Token);
    let state = built.app.state.clone();
    let sweep = async { crate::sync_keycloak_users_once(&state).await };
    let parked = async {
        tokio::time::timeout(std::time::Duration::from_secs(30), hold.reached())
            .await
            .expect("the sweep reached the identity provider");
        let pool = &state.business_db;
        let mut idle = false;
        for _ in 0..150 {
            if pool.stats().in_use == 0 {
                idle = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let stats = pool.stats();
        hold.release();
        assert!(
            idle,
            "a connection is held while the sweep waits for Keycloak: {stats:?}"
        );
    };
    let (_result, ()) = tokio::join!(sweep, parked);
}
