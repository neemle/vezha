//! VEZHA-33 wave A, slice D2: independent QA tests (database tier). They attack what the dev's
//! tests of `vezha33_d2.rs` leave open: the savepoint of the legacy cleanup inside the server
//! delete, the delete racing a reconnect mint, the advisory lock of `add_cluster_member` (leaks,
//! deadlocks with the other lock families), parallel member changes, the cluster delete leaving a
//! row in ANY table, the mint contract (a new code invalidates the old one, attempts reset, the raw
//! form only, parallel mints), and a seeded 2000-request storm over the converted routes on the
//! four-place pool of the test app.
//!
//! No assertion reads a process-global counter: every count is taken from the test's own database.

use axum::http::StatusCode;

use super::{
    CLUSTER, GENERATE_OTP, MEMBERS, PAUSE, RECONNECT_OTP, SERVER, SERVERS, SUITE, probe_client,
};
use crate::characterization::{
    Env, TestDirs, Who, assert_clean_environment, build_database_app, call, code_of, scalar,
};
use crate::tx_fault_harness::plant_failure;

/// Rows of the test's own database that hold an advisory lock, and sessions idle in a transaction.
const ADVISORY_LOCKS: &str = "SELECT count(*)::text FROM pg_locks \
     WHERE locktype = 'advisory' \
       AND database = (SELECT oid FROM pg_database WHERE datname = current_database())";
const IDLE_IN_TX: &str = "SELECT count(*)::text FROM pg_stat_activity \
     WHERE datname = current_database() AND state LIKE 'idle in transaction%' \
       AND pid <> pg_backend_pid()";

/// A legacy `enrollment_otps` table WITHOUT the foreign keys of the .NET schema, so that a
/// failing cleanup (a planted trigger) does not also block the server's row: the only thing left
/// that can fail the delete is the transaction itself.
const LEGACY_TABLE_WITHOUT_KEYS: &str = "CREATE TABLE enrollment_otps ( \
        id uuid PRIMARY KEY, cluster_id uuid NOT NULL, server_id uuid NULL, \
        otp_hash text NOT NULL, type text NOT NULL, expires_at timestamptz NOT NULL)";

/// The best-effort cleanup of the legacy table runs in a SAVEPOINT: when its statement fails the
/// transaction goes on, the server is deleted and the legacy row stays (it could not be removed).
/// A plain `execute` in place of `Tx::best_effort` would leave the transaction aborted and the
/// route would answer 500 with the server still there.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_legacy_cleanup_is_a_savepoint_and_the_server_delete_goes_on() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let client = probe_client(&built, "vezha33-d2-qa-savepoint").await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let (web, cluster_a) = (fixture.id("server_id"), fixture.id("cluster_id"));
    client
        .batch_execute(LEGACY_TABLE_WITHOUT_KEYS)
        .await
        .expect("create the legacy table");
    client
        .batch_execute(&format!(
            "INSERT INTO enrollment_otps (id, cluster_id, server_id, otp_hash, type, expires_at) \
             VALUES (gen_random_uuid(), '{cluster_a}', '{web}', 'h1', 'reconnect', NOW() + interval '1 hour')"
        ))
        .await
        .expect("plant the legacy row");
    let planted = plant_failure(&client, "enrollment_otps", "DELETE").await;
    let deleted = call(&built, Some(Who::Owner), "DELETE", SERVER, None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM servers WHERE id = '{server_id}'"
        )
        .await,
        "0",
        "the server is gone although the cleanup of the legacy row failed"
    );
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM enrollment_otps").await,
        "1",
        "the legacy row the failing statement could not remove is still there"
    );
    assert_eq!(scalar(&built, IDLE_IN_TX).await, "0");
    planted.remove(&client).await;
}

/// A failure of the statement that follows the cleanup (here a trigger on the `incidents`
/// delete, the second CTE of `DELETE_SERVER_SQL`) leaves the server, its incident, its
/// reconnect code of the unified table and the legacy rows: nothing of the first half persists.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failure_inside_the_delete_statement_leaves_every_row_of_the_server() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let client = probe_client(&built, "vezha33-d2-qa-inner").await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let (web, cluster_a) = (fixture.id("server_id"), fixture.id("cluster_id"));
    client
        .batch_execute(&format!(
            "CREATE TABLE enrollment_otps ( \
               id uuid PRIMARY KEY, cluster_id uuid NOT NULL REFERENCES clusters(id) ON DELETE CASCADE, \
               server_id uuid NULL REFERENCES servers(id), otp_hash text NOT NULL, type text NOT NULL, \
               expires_at timestamptz NOT NULL); \
             INSERT INTO enrollment_otps (id, cluster_id, server_id, otp_hash, type, expires_at) \
               VALUES (gen_random_uuid(), '{cluster_a}', '{web}', 'h1', 'reconnect', NOW() + interval '1 hour')"
        ))
        .await
        .expect("legacy table and row");
    let before = scalar(
        &built,
        "SELECT (SELECT count(*) FROM incidents WHERE server_id = '{server_id}')::text || '/' || \
                (SELECT count(*) FROM otps WHERE otp_type = 'server_reconnect' AND subject_id = '{server_id}')::text || '/' || \
                (SELECT count(*) FROM server_reconnect_otps WHERE server_id = '{server_id}')::text || '/' || \
                (SELECT count(*) FROM enrollment_otps)::text",
    )
    .await;
    assert!(before.starts_with(|c: char| c.is_ascii_digit()), "{before}");
    let planted = plant_failure(&client, "incidents", "DELETE").await;
    let failed = call(&built, Some(Who::Owner), "DELETE", SERVER, None).await;
    assert_eq!(
        failed.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        failed.text()
    );
    let after = scalar(
        &built,
        "SELECT (SELECT count(*) FROM incidents WHERE server_id = '{server_id}')::text || '/' || \
                (SELECT count(*) FROM otps WHERE otp_type = 'server_reconnect' AND subject_id = '{server_id}')::text || '/' || \
                (SELECT count(*) FROM server_reconnect_otps WHERE server_id = '{server_id}')::text || '/' || \
                (SELECT count(*) FROM enrollment_otps)::text",
    )
    .await;
    assert_eq!(after, before, "nothing changed");
    assert_eq!(scalar(&built, IDLE_IN_TX).await, "0", "no transaction left open");
    planted.remove(&client).await;
    let deleted = call(&built, Some(Who::Owner), "DELETE", SERVER, None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
}

/// PINNED (QA finding, not introduced by D2: the same three steps ran before it): a reconnect mint
/// that has written its legacy row and is about to write the unified `otps` row, overtaken by the
/// delete of the server, still writes the unified row afterwards. `otps` is polymorphic (no foreign
/// key), the delete's CTE has already run, and the row stays for a server that no longer exists.
/// The legacy row cannot (its foreign key cascades). The mint answers 200 with a code nobody can
/// redeem. Nothing reads the unified row of this type after D2 (the Store that was hydrated from it
/// is no longer consulted), so the cost is one orphan row per such race. A fix flips the last assert.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn pinned_a_reconnect_mint_overtaken_by_the_server_delete_leaves_an_orphan_unified_row() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let client = probe_client(&built, "vezha33-d2-qa-orphan").await;
    // widen the gap between the legacy upsert and the unified upsert: the unified INSERT waits 1.5 s
    client
        .batch_execute(
            "CREATE FUNCTION qa_slow_otp() RETURNS trigger LANGUAGE plpgsql AS \
             $b$ BEGIN PERFORM pg_sleep(1.5); RETURN NEW; END $b$; \
             CREATE TRIGGER qa_slow_otp BEFORE INSERT ON otps \
             FOR EACH ROW WHEN (NEW.otp_type = 'server_reconnect') EXECUTE FUNCTION qa_slow_otp()",
        )
        .await
        .expect("plant the delay");
    let mint = call(&built, Some(Who::Owner), "POST", RECONNECT_OTP, None);
    let delete = async {
        // the legacy row is in after a few ms; the delete lands inside the 1.5 s gap
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        call(&built, Some(Who::Owner), "DELETE", SERVER, None).await
    };
    let (minted, deleted) = tokio::join!(mint, delete);
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
    assert_eq!(minted.status, StatusCode::OK, "{}", minted.text());
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM server_reconnect_otps WHERE server_id = '{server_id}'"
        )
        .await,
        "0",
        "the legacy row went with the server (foreign key)"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM otps WHERE otp_type = 'server_reconnect' AND subject_id = '{server_id}'"
        )
        .await,
        "1",
        "PINNED: the unified row of a deleted server is orphaned (flip to 0 when fixed)"
    );
}

/// A delete of a server while its row is being updated by other connections (the agent's
/// `last_seen_at` / `last_ip` writes, the pause route) neither deadlocks nor fails: the delete answers 204
/// once, every writer answers or finds no row, and no lock or open transaction is left.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_delete_racing_writes_of_its_row_ends_clean() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let fixture = built.fixture.as_ref().expect("a database app");
    let web = fixture.id("server_id");
    let writers = async {
        let client = crate::connect_postgres(&url, "vezha33-d2-qa-writer")
            .await
            .expect("writer");
        let mut done = 0u32;
        for i in 0..60 {
            let r = client
                .execute(
                    "UPDATE servers SET last_seen_at = NOW(), last_ip = $2 WHERE id = $1",
                    &[&web, &format!("10.0.0.{}", i % 200)],
                )
                .await;
            assert!(r.is_ok(), "an update of the row never fails: {r:?}");
            done += 1;
            tokio::task::yield_now().await;
        }
        done
    };
    let pauses = futures_util::future::join_all((0..6).map(|i| {
        let built = &built;
        async move {
            tokio::time::sleep(std::time::Duration::from_millis(i * 3)).await;
            call(
                built,
                Some(Who::Owner),
                "PUT",
                PAUSE,
                Some(if i % 2 == 0 {
                    r#"{"platformPaused":true}"#
                } else {
                    r#"{"platformPaused":false}"#
                }),
            )
            .await
        }
    }));
    let delete = async {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        call(&built, Some(Who::Owner), "DELETE", SERVER, None).await
    };
    let (_, pauses, deleted) = tokio::join!(writers, pauses, delete);
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
    for p in &pauses {
        // QA finding (not introduced by D2: `pause_server` / `update_server` take the row with
        // `query_one` on `UPDATE .. RETURNING`): a pause that passed the role check and then lost the
        // row to the delete gets "no rows" and answers 500 `failed to pause server` where the sibling
        // routes answer 404. Seen in 1 of 3 runs of this test; tolerated here, listed in TESTING.md.
        let lost_the_row = p.status == StatusCode::INTERNAL_SERVER_ERROR
            && code_of(p).as_deref() == Some("0x00FF0002")
            && p.text().contains("failed to pause server");
        assert!(
            matches!(p.status, StatusCode::OK | StatusCode::NOT_FOUND) || lost_the_row,
            "a pause answers 200 or 404 (or the known 500 of a lost row): {} {}",
            p.status,
            p.text()
        );
    }
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM servers WHERE id = '{server_id}'"
        )
        .await,
        "0"
    );
    assert_eq!(scalar(&built, ADVISORY_LOCKS).await, "0");
    assert_eq!(scalar(&built, IDLE_IN_TX).await, "0");
}

/// Adds of distinct and repeated addresses, member removals, role changes and a licence attach
/// (the other family of advisory locks) all at once on the four places of the test pool: every
/// request is answered (no 5xx, no timeout of a lock), no advisory lock and no open transaction
/// outlives the storm, and each address ends as one member or one invitation.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_member_lock_does_not_leak_or_deadlock_with_the_other_writes() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let mut calls = Vec::new();
    for i in 0..12 {
        for _ in 0..2 {
            let body = format!(r#"{{"email":"storm-{i}@vezha.test","role":"Viewer"}}"#);
            calls.push(("add", body));
        }
    }
    let results = futures_util::future::join_all(calls.iter().map(|(_, body)| {
        let built = &built;
        async move { call(built, Some(Who::Owner), "POST", MEMBERS, Some(body)).await }
    }));
    let attaches = futures_util::future::join_all((0..4).map(|_| {
        let built = &built;
        async move {
            call(
                built,
                Some(Who::Owner),
                "POST",
                "/api/clusters/{cluster_id}/servers/{server_id}/license-assignments",
                Some(r#"{"licenseId":"{spare_license_id}"}"#),
            )
            .await
        }
    }));
    let (answers, attached) = tokio::join!(results, attaches);
    for a in answers.iter().chain(attached.iter()) {
        assert!(
            a.status.as_u16() < 500,
            "no request of the storm fails: {} {}",
            a.status,
            a.text()
        );
    }
    let accepted = answers.iter().filter(|a| a.status == StatusCode::OK).count();
    let conflicts = answers
        .iter()
        .filter(|a| a.status == StatusCode::CONFLICT)
        .count();
    assert_eq!((accepted, conflicts), (12, 12), "one winner per address");
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM cluster_invitations \
             WHERE cluster_id = '{cluster_id}' AND email LIKE 'storm-%@vezha.test'"
        )
        .await,
        "12"
    );
    assert_eq!(scalar(&built, ADVISORY_LOCKS).await, "0", "no lock outlives its transaction");
    assert_eq!(scalar(&built, IDLE_IN_TX).await, "0");
}

/// The Owner and the cluster Admin change roles, remove and re-add the members all at once. Whatever
/// the order, the owner is never a row of `cluster_members`, no request fails with a 5xx, and the
/// roles that are left are roles of the vocabulary.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn parallel_member_changes_keep_the_owner_out_of_the_member_table_and_answer_every_call() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let (owner, viewer) = (fixture.id("owner_user_id"), fixture.id("user_id"));
    let member = format!("/api/clusters/{{cluster_id}}/members/{viewer}");
    let owner_member = format!("/api/clusters/{{cluster_id}}/members/{owner}");
    let mut futures = Vec::new();
    for i in 0..30 {
        let (who, method, path, body): (Who, &str, &str, Option<&str>) = match i % 6 {
            0 => (Who::Owner, "PUT", &member, Some(r#"{"role":"Manager"}"#)),
            1 => (Who::ClusterAdmin, "PUT", &member, Some(r#"{"role":"Viewer"}"#)),
            2 => (Who::Owner, "DELETE", &member, None),
            3 => (
                Who::ClusterAdmin,
                "POST",
                "/api/clusters/{cluster_id}/members",
                Some(r#"{"email":"viewer@vezha.test","role":"Viewer"}"#),
            ),
            4 => (Who::ClusterAdmin, "PUT", &owner_member, Some(r#"{"role":"Viewer"}"#)),
            _ => (Who::ClusterAdmin, "DELETE", &owner_member, None),
        };
        let built = &built;
        futures.push(async move { call(built, Some(who), method, path, body).await });
    }
    for a in futures_util::future::join_all(futures).await {
        assert!(
            a.status.as_u16() < 500,
            "no member call fails: {} {}",
            a.status,
            a.text()
        );
    }
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM cluster_members WHERE cluster_id = '{cluster_id}' AND user_id = '{owner_user_id}'"
        )
        .await,
        "0",
        "the owner is not a member row"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM cluster_members WHERE cluster_id = '{cluster_id}' \
             AND role NOT IN ('Admin','Manager','Viewer')"
        )
        .await,
        "0"
    );
    assert_eq!(scalar(&built, IDLE_IN_TX).await, "0");
}

/// After the cluster is deleted (its servers first, as the route demands) NO table of the database
/// holds a row of it: not one with a `cluster_id` column (foreign key or not), not the join code in
/// the polymorphic `otps`. The Store used to be pruned of the cluster's alert rules and incidents by
/// this route; the database was always the one place that mattered, and this proves it is clean.
/// Rows that are kept ON PURPOSE are named (`audit_log`: the trail of what happened to the cluster).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_deleted_cluster_leaves_no_row_in_any_table_but_its_audit_trail() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let minted = call(&built, Some(Who::Owner), "POST", GENERATE_OTP, None).await;
    assert_eq!(minted.status, StatusCode::OK, "{}", minted.text());
    for server in ["{server_id}", "{db_server_id}"] {
        let path = format!("/api/clusters/{{cluster_id}}/servers/{server}");
        let r = call(&built, Some(Who::Owner), "DELETE", &path, None).await;
        assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    }
    let r = call(&built, Some(Who::Owner), "DELETE", CLUSTER, None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    let client = probe_client(&built, "vezha33-d2-qa-sweep").await;
    let tables = client
        .query(
            "SELECT table_name FROM information_schema.columns \
             WHERE table_schema = current_schema() AND column_name = 'cluster_id' \
             ORDER BY table_name",
            &[],
        )
        .await
        .expect("tables with a cluster_id");
    assert!(tables.len() >= 8, "the sweep sees the schema: {}", tables.len());
    let fixture = built.fixture.as_ref().expect("a database app");
    let cluster = fixture.id("cluster_id");
    let mut left = Vec::new();
    for row in &tables {
        let table: String = row.get(0);
        let n: i64 = client
            .query_one(
                &format!("SELECT count(*) FROM \"{table}\" WHERE cluster_id = $1"),
                &[&cluster],
            )
            .await
            .expect("count")
            .get(0);
        if n > 0 && table != "audit_log" {
            left.push(format!("{table}={n}"));
        }
    }
    let otps: i64 = client
        .query_one(
            "SELECT count(*) FROM otps WHERE otp_type = 'cluster_join' AND subject_id = $1",
            &[&cluster],
        )
        .await
        .expect("otps")
        .get(0);
    assert!(left.is_empty(), "rows of the deleted cluster remain: {left:?}");
    assert_eq!(otps, 0, "the join code of the unified table went with the cluster");
}

/// The mint contract on the database alone (no Store exists any more to repeat it): a new code
/// replaces the old one in the legacy row AND the unified row, resets the guess counter of both (a
/// locked code is not inherited), is stored as the raw 12-character form that is answered and that
/// the redeem compares, and the second mint's response is the only code that matches. The same for the
/// reconnect route.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_mint_replaces_the_old_code_resets_the_attempts_and_stores_only_the_raw_form() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for (route, legacy, key, kind) in [
        (
            GENERATE_OTP,
            "cluster_join_otps",
            "cluster_id",
            "cluster_join",
        ),
        (
            RECONNECT_OTP,
            "server_reconnect_otps",
            "server_id",
            "server_reconnect",
        ),
    ] {
        let subject = if key == "cluster_id" {
            "{cluster_id}"
        } else {
            "{server_id}"
        };
        let first = call(&built, Some(Who::Owner), "POST", route, None).await;
        assert_eq!(first.status, StatusCode::OK, "{}", first.text());
        let first_code = first.json()["otp"].as_str().unwrap().to_string();
        // a locked code: the guess counter at its cap
        super::exec_sql(
            &built,
            &format!(
                "UPDATE {legacy} SET attempts = 5, last_attempt_at = NOW() WHERE {key} = '{subject}'; \
                 UPDATE otps SET attempts = 5 WHERE otp_type = '{kind}' AND subject_id = '{subject}'"
            ),
        )
        .await;
        let second = call(&built, Some(Who::Owner), "POST", route, None).await;
        assert_eq!(second.status, StatusCode::OK, "{}", second.text());
        let code = second.json()["otp"].as_str().unwrap().to_string();
        assert_ne!(code, first_code, "{kind}: a new code");
        assert_eq!(code.len(), 12, "{kind}: the raw 12-character form: {code}");
        assert!(
            code.chars().all(|c| c.is_ascii_alphanumeric()),
            "{kind}: no separator in the stored form: {code}"
        );
        let row = scalar(
            &built,
            &format!(
                "SELECT otp || '|' || attempts::text || '|' || (last_attempt_at IS NULL)::text \
                 FROM {legacy} WHERE {key} = '{subject}'"
            ),
        )
        .await;
        assert_eq!(row, format!("{code}|0|true"), "{kind}: legacy row");
        let unified = scalar(
            &built,
            &format!(
                "SELECT otp || '|' || attempts::text FROM otps \
                 WHERE otp_type = '{kind}' AND subject_id = '{subject}'"
            ),
        )
        .await;
        assert_eq!(unified, format!("{code}|0"), "{kind}: unified row");
        assert_eq!(
            scalar(
                &built,
                &format!("SELECT count(*)::text FROM {legacy} WHERE otp = '{first_code}'")
            )
            .await,
            "0",
            "{kind}: the first code is nowhere"
        );
    }
}

/// Eight mints at once for one cluster and for one server: every one answers 200 with its own code,
/// there is ONE legacy row per subject (the row enrolment reads) holding one of the answered codes
/// with a reset counter. (The answers of the others are overwritten at once: last write wins. The
/// unified row, which nothing reads after D2, may hold another of the codes: not asserted.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn parallel_mints_leave_one_legacy_row_holding_one_of_the_answered_codes() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for (route, legacy, key, subject) in [
        (GENERATE_OTP, "cluster_join_otps", "cluster_id", "{cluster_id}"),
        (RECONNECT_OTP, "server_reconnect_otps", "server_id", "{server_id}"),
    ] {
        let answers = futures_util::future::join_all(
            (0..8).map(|_| call(&built, Some(Who::Owner), "POST", route, None)),
        )
        .await;
        let mut codes = Vec::new();
        for a in &answers {
            assert_eq!(a.status, StatusCode::OK, "{}", a.text());
            codes.push(a.json()["otp"].as_str().unwrap().to_string());
        }
        let stored = scalar(
            &built,
            &format!("SELECT otp FROM {legacy} WHERE {key} = '{subject}'"),
        )
        .await;
        assert!(codes.contains(&stored), "{legacy}: the stored code was answered");
        assert_eq!(
            scalar(
                &built,
                &format!("SELECT count(*)::text FROM {legacy} WHERE {key} = '{subject}'")
            )
            .await,
            "1"
        );
        assert_eq!(
            scalar(
                &built,
                &format!("SELECT attempts::text FROM {legacy} WHERE {key} = '{subject}'")
            )
            .await,
            "0"
        );
    }
}

/// Seeded storm over the converted routes on the four-place pool of the test app (the pool is the
/// scarce resource: 2000 requests wait for 4 connections): reads of the cluster, the lists, the
/// members, my-role, the server, the paths of the writes (rename, pause, the two mints, a member
/// add that is a conflict after its first answer). Every request is answered with a status the
/// route may give (no 500, no 503), nothing is left holding a connection (a follow-up request is
/// answered at once and no session of the database is idle in a transaction), and the one member
/// add that can win won once.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_thousand_requests_on_the_converted_routes_are_all_answered_on_a_small_pool() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let mut seed: u64 = 0x5EED_D2_u64.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut plan = Vec::new();
    for _ in 0..2000 {
        plan.push((next() % 13) as u8);
    }
    // warm the identity provider's key cache one caller at a time (2000 cold callers at once are a
    // stampede on the stub IdP, a 401 of the test set-up and not of the routes under test)
    for who in [Who::Owner, Who::Viewer, Who::ClusterAdmin, Who::Outsider] {
        let warm = call(&built, Some(who), "GET", "/api/auth/me", None).await;
        assert_eq!(warm.status, StatusCode::OK, "{who:?}: {}", warm.text());
    }
    let built_ref = &built;
    // 2000 requests, 200 of them in flight at any time on the four places of the pool (the stub
    // identity provider answers 401 to callers it cannot serve in time when all 2000 start at once)
    let in_flight = tokio::sync::Semaphore::new(200);
    let in_flight = &in_flight;
    let answers = futures_util::future::join_all(plan.iter().copied().map(|k| async move {
        let _slot = in_flight.acquire().await.expect("the semaphore is open");
        let (who, method, path, body): (Who, &str, &str, Option<&str>) = match k {
            0 => (Who::Owner, "GET", CLUSTER, None),
            1 => (Who::Owner, "GET", "/api/clusters", None),
            2 => (Who::Viewer, "GET", MEMBERS, None),
            3 => (Who::Viewer, "GET", "/api/clusters/{cluster_id}/my-role", None),
            4 => (Who::Owner, "GET", SERVER, None),
            5 => (Who::Owner, "GET", SERVERS, None),
            6 => (Who::Owner, "PUT", SERVER, Some(r#"{"name":"storm-name"}"#)),
            7 => (Who::Owner, "PUT", PAUSE, Some(r#"{"platformPaused":true}"#)),
            8 => (Who::Owner, "PUT", PAUSE, Some(r#"{"platformPaused":false}"#)),
            9 => (Who::Owner, "POST", GENERATE_OTP, None),
            10 => (Who::Owner, "POST", RECONNECT_OTP, None),
            11 => (
                Who::ClusterAdmin,
                "POST",
                MEMBERS,
                Some(r#"{"email":"storm-one@vezha.test","role":"Viewer"}"#),
            ),
            _ => (Who::Outsider, "GET", CLUSTER, None),
        };
        (k, call(built_ref, Some(who), method, path, body).await)
    }))
    .await;
    let mut bad = Vec::new();
    let mut adds = 0;
    for (k, a) in &answers {
        let ok = match k {
            11 => {
                if a.status == StatusCode::OK {
                    adds += 1;
                }
                matches!(a.status, StatusCode::OK | StatusCode::CONFLICT)
            }
            12 => a.status == StatusCode::FORBIDDEN,
            _ => a.status == StatusCode::OK,
        };
        if !ok {
            bad.push(format!("{k}: {} {} {:?}", a.status, a.text(), code_of(a)));
        }
    }
    bad.truncate(8);
    assert!(bad.is_empty(), "unexpected answers: {bad:?}");
    assert_eq!(adds, 1, "the one address was added once");
    let follow = call(&built, Some(Who::Owner), "GET", SERVER, None).await;
    assert_eq!(follow.status, StatusCode::OK, "{}", follow.text());
    assert_eq!(scalar(&built, IDLE_IN_TX).await, "0");
    assert_eq!(scalar(&built, ADVISORY_LOCKS).await, "0");
}

/// PINNED (QA finding, not introduced by D2: the same code ran at 5b8a415a; the S1 step (f) audit of
/// "no pooled connection held across external I/O" missed it, and D2 re-touched these handlers):
/// `get_server`, `update_server` and `pause_server` build their answer with `server_response_db`
/// while still holding the business connection, and that reads the telemetry sample from Redis
/// (`enrich_web_discovery`) when the agent hub has none. A Redis that accepts and never answers
/// (redis 0.27.6: `ConnectionManager` has NO response timeout by default) therefore pins one pool
/// place per request: with the four places of the test pool, four such reads exhaust it and an
/// unrelated route (the cluster read) is not answered. A fix (give the connection back before the
/// Redis call, or bound the call) flips the last assertion.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn pinned_a_redis_that_never_answers_pins_the_business_pool_through_the_server_reads() {
    use crate::characterization::token_spec;
    use crate::http_harness::{TestApp, TestRequest, next_client_ip};
    use crate::pg_test_harness::TestDb;
    assert_clean_environment();
    let db = TestDb::create().await.expect("create the test database");
    let fixture = (SUITE.seed)(&db).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the silent Redis");
    let port = listener.local_addr().unwrap().port();
    // answers the connection check (PING) once and then nothing: the client is connected and every
    // later command (the telemetry GET) waits for ever
    let silent = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = socket.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    // the two CLIENT SETINFO commands of the connection set-up are answered; a GET never is
                    let text = String::from_utf8_lossy(&buf[..n]);
                    if text.contains("SETINFO") {
                        let _ = socket.write_all(b"+OK\r\n+OK\r\n").await;
                    } else if text.contains("PING") {
                        let _ = socket.write_all(b"+PONG\r\n").await;
                    }
                }
            });
        }
    });
    let app = TestApp::builder()
        .database(db)
        .config_value("STATE_CHANGE_RATE_PER_MIN", "1000000")
        .config_value("REDIS_CONNECTION", &format!("127.0.0.1:{port}"))
        .build()
        .await;
    assert!(
        app.state.redis_conn.is_some(),
        "the app connected to the silent Redis"
    );
    let token = app.stub.mint(&token_spec(Who::Owner, Some(&fixture)));
    let server = fixture.resolve("/api/clusters/{cluster_id}/servers/{server_id}");
    let cluster = fixture.resolve("/api/clusters/{cluster_id}");
    let app = std::sync::Arc::new(app);
    let get = |app: std::sync::Arc<TestApp>, path: String| {
        let token = token.clone();
        async move {
            app.fetch(
                TestRequest::new("GET", &path)
                    .client_ip(&next_client_ip())
                    .bearer(&token),
            )
            .await
        }
    };
    // six reads of the server run as tasks: four take the four places and wait on Redis for ever
    let stuck: Vec<_> = (0..6)
        .map(|_| tokio::spawn(get(app.clone(), server.clone())))
        .collect();
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    assert!(
        stuck.iter().all(|t| !t.is_finished()),
        "PINNED: no read of the server is answered while Redis is silent"
    );
    // ... and the cluster read (no Redis in it) waits behind them
    let other = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        get(app.clone(), cluster),
    )
    .await;
    assert!(
        other.is_err(),
        "PINNED: the pool is exhausted by the stuck reads (flip this when the connection is released before Redis)"
    );
    for task in &stuck {
        task.abort();
    }
    silent.abort();
}
