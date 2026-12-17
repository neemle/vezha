//! VEZHA-33 wave A, slice D2: independent QA tests (database tier). They attack what the dev's
//! tests of `vezha33_d2.rs` leave open: the savepoint of the legacy cleanup inside the server
//! delete, the delete racing a reconnect mint, parallel member adds beside the licence locks (no
//! leak, no deadlock; the advisory lock of `add_cluster_member` itself is gone, QA-fix finding 4),
//! parallel member changes, the cluster delete leaving a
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
    assert_eq!(
        scalar(&built, IDLE_IN_TX).await,
        "0",
        "no transaction left open"
    );
    planted.remove(&client).await;
    let deleted = call(&built, Some(Who::Owner), "DELETE", SERVER, None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
}

/// QA finding 3, FIXED (it was pinned: a reconnect mint that had written its legacy row and was
/// about to write the unified `otps` row, overtaken by the delete of the server, wrote the unified
/// row afterwards; `otps` is polymorphic, has no foreign key, and the mint answered 200 with a code
/// nobody can redeem). Now the unified upsert is conditional on the server row (`FOR KEY SHARE`)
/// and the delete locks the server row first: the planted 1.5 s delay on the unified insert makes
/// the delete wait for the mint's statement and then sweep its row. The mint answers 200, the
/// delete 204, and no `otps` row of the dead server is left.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_reconnect_mint_overtaken_by_the_server_delete_leaves_no_orphan_unified_row() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let client = probe_client(&built, "vezha33-d2-qa-orphan").await;
    // the server has no unified row yet, so the mint INSERTS a new one (an existing row would be
    // UPDATED, and the delete's statement follows an update chain and deletes the new version too,
    // which hides what the lock-first order of the delete is for)
    client
        .execute(
            "DELETE FROM otps WHERE otp_type = 'server_reconnect' AND subject_id = $1",
            &[&built
                .fixture
                .as_ref()
                .expect("a database app")
                .id("server_id")],
        )
        .await
        .expect("remove the unified row of the server");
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
        // The delete is sent once the unified INSERT sleeps in the planted trigger (the legacy row
        // is in by then, the delete lands inside the 1.5 s gap): the order is forced, not a sleep
        // that a slow runner can overrun (the INSERT parks only after the mint's earlier
        // statements, however long they take).
        let mut parked = false;
        for _ in 0..600 {
            let n = scalar(
                &built,
                "SELECT count(*)::text FROM pg_stat_activity \
                 WHERE datname = current_database() AND wait_event = 'PgSleep' \
                   AND query LIKE '%INSERT INTO otps%'",
            )
            .await;
            if n.parse::<u32>().unwrap_or(0) >= 1 {
                parked = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            parked,
            "the unified INSERT never reached the planted trigger"
        );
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
        "0",
        "no unified row of a deleted server is left (VEZHA-33 D2 QA-fix, finding 3)"
    );
}

/// The two arms of the conditional unified upsert of the mints, on the statements the handlers
/// run (finding 3): a subject that exists gets its row (and a second mint replaces it, attempts
/// reset); a subject that does not exist (the delete finished first) gets NOTHING, no error.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_unified_upsert_of_a_mint_writes_only_for_a_subject_that_exists() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let client = probe_client(&built, "vezha33-d2-qa-upsert").await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let ghost = uuid::Uuid::new_v4();
    for (sql, kind, existing) in [
        (
            crate::RECONNECT_OTP_UNIFIED_UPSERT_SQL,
            "server_reconnect",
            fixture.id("server_id"),
        ),
        (
            crate::JOIN_OTP_UNIFIED_UPSERT_SQL,
            "cluster_join",
            fixture.id("cluster_id"),
        ),
    ] {
        let expires = crate::datetime::plus_minutes(crate::datetime::now(), 10);
        for code in ["QAFIX0000001", "QAFIX0000002"] {
            let n = client
                .execute(sql, &[&existing, &code.to_string(), &expires])
                .await
                .expect("the upsert of an existing subject");
            assert_eq!(n, 1, "{kind}: an existing subject gets its row");
        }
        let held = client
            .query_one(
                "SELECT otp, attempts FROM otps WHERE otp_type = $1 AND subject_id = $2",
                &[&kind, &existing],
            )
            .await
            .expect("the row");
        assert_eq!(
            held.get::<_, String>(0),
            "QAFIX0000002",
            "{kind}: the second mint replaced it"
        );
        assert_eq!(held.get::<_, i32>(1), 0);
        let n = client
            .execute(sql, &[&ghost, &"QAFIX0000003".to_string(), &expires])
            .await
            .expect("a subject that does not exist is no error");
        assert_eq!(n, 0, "{kind}: a deleted subject gets no row");
        let rows = client
            .query_one(
                "SELECT count(*) FROM otps WHERE otp_type = $1 AND subject_id = $2",
                &[&kind, &ghost],
            )
            .await
            .expect("count");
        assert_eq!(rows.get::<_, i64>(0), 0, "{kind}");
    }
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
        // QA finding 5, FIXED: a pause that passed the role check and then lost the row to the
        // delete used to get "no rows" and answer 500 `failed to pause server`; it now answers the
        // uniform 404 `0x00FF0003` of the role gate (`update_server` is the same, see below).
        assert!(
            matches!(p.status, StatusCode::OK | StatusCode::NOT_FOUND),
            "a pause answers exactly 200 or 404, never a 500: {} {}",
            p.status,
            p.text()
        );
        if p.status == StatusCode::NOT_FOUND {
            assert_eq!(code_of(p).as_deref(), Some("0x00FF0003"), "{}", p.text());
        }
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

/// QA finding 5, FIXED, deterministic: a pause or an update whose row is deleted AFTER the role
/// check and BEFORE its `UPDATE .. RETURNING` answers the uniform 404 `0x00FF0003` (it answered a
/// 500 `0x00FF0002` "no rows"). The interleaving is forced: a session holds the server's row lock,
/// the request passes the role check (a plain read) and parks on its UPDATE (the test waits until
/// `pg_stat_activity` shows it parked), then the session deletes the server with the very
/// statement of the delete route and commits.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_pause_or_an_update_that_loses_its_row_to_the_delete_answers_the_uniform_404() {
    assert_clean_environment();
    for (method, route, body) in [
        ("PUT", PAUSE, r#"{"platformPaused":true}"#),
        ("PUT", SERVER, r#"{"name":"renamed"}"#),
    ] {
        let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
        let holder = probe_client(&built, "vezha33-d2-qa-lost-row").await;
        let server_id = built
            .fixture
            .as_ref()
            .expect("a database app")
            .id("server_id");
        holder
            .batch_execute(&format!(
                "BEGIN; SELECT 1 FROM servers WHERE id = '{server_id}' FOR UPDATE"
            ))
            .await
            .expect("hold the row");
        let request = call(&built, Some(Who::Owner), method, route, Some(body));
        let release = async {
            let mut parked = false;
            for _ in 0..400 {
                let n = scalar(
                    &built,
                    "SELECT count(*)::text FROM pg_stat_activity \
                     WHERE datname = current_database() AND wait_event_type = 'Lock' \
                       AND query ILIKE 'UPDATE \"servers\" SET%'",
                )
                .await;
                if n.parse::<u32>().unwrap_or(0) >= 1 {
                    parked = true;
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            holder
                .execute(crate::DELETE_SERVER_SQL, &[&server_id])
                .await
                .expect("delete the row under the lock");
            holder.batch_execute("COMMIT").await.expect("commit");
            parked
        };
        let (answer, parked) = tokio::join!(request, release);
        assert!(parked, "{route}: the request parked on its UPDATE");
        assert_eq!(
            answer.status,
            StatusCode::NOT_FOUND,
            "{route}: {}",
            answer.text()
        );
        assert_eq!(
            code_of(&answer).as_deref(),
            Some("0x00FF0003"),
            "{route}: {}",
            answer.text()
        );
    }
}

/// Adds of distinct and repeated addresses and a licence attach (which takes advisory locks of its
/// own) all at once on the four places of the test pool: every request is answered (no 5xx, no
/// timeout of a lock), no advisory lock and no open transaction outlives the storm, and each
/// address ends as one member or one invitation. (The member add itself takes no lock since the QA
/// fix, finding 4: the unique constraints decide, and this test is what shows they do.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn parallel_member_adds_and_licence_attaches_leave_no_lock_or_open_transaction() {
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
    let accepted = answers
        .iter()
        .filter(|a| a.status == StatusCode::OK)
        .count();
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
    assert_eq!(
        scalar(&built, ADVISORY_LOCKS).await,
        "0",
        "no lock outlives its transaction"
    );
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
            1 => (
                Who::ClusterAdmin,
                "PUT",
                &member,
                Some(r#"{"role":"Viewer"}"#),
            ),
            2 => (Who::Owner, "DELETE", &member, None),
            3 => (
                Who::ClusterAdmin,
                "POST",
                "/api/clusters/{cluster_id}/members",
                Some(r#"{"email":"viewer@vezha.test","role":"Viewer"}"#),
            ),
            4 => (
                Who::ClusterAdmin,
                "PUT",
                &owner_member,
                Some(r#"{"role":"Viewer"}"#),
            ),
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
    assert!(
        tables.len() >= 8,
        "the sweep sees the schema: {}",
        tables.len()
    );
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
    assert!(
        left.is_empty(),
        "rows of the deleted cluster remain: {left:?}"
    );
    assert_eq!(
        otps, 0,
        "the join code of the unified table went with the cluster"
    );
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
        (
            GENERATE_OTP,
            "cluster_join_otps",
            "cluster_id",
            "{cluster_id}",
        ),
        (
            RECONNECT_OTP,
            "server_reconnect_otps",
            "server_id",
            "{server_id}",
        ),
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
        assert!(
            codes.contains(&stored),
            "{legacy}: the stored code was answered"
        );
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

/// The app's repositories on pools built by the composition root's own configuration functions for an in-tree pool of
/// `business_pool_size` (production sizes, lock bound and statement bound) with the DIRECTORY pool's acquire bound set to `acquire`;
/// the router is rebuilt over them (VEZHA-35 PG2c-2, the storm below).
fn rewire_directory_acquire(
    built: &mut crate::characterization::Built,
    business_pool_size: usize,
    acquire: std::time::Duration,
) -> vezha_adapter_postgres::PgRepositories {
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let mut directory = crate::bootstrap::config::repository_pool_config_with(
        &url,
        business_pool_size,
        crate::bootstrap::config::REPOSITORY_STATEMENT_TIMEOUT,
    )
    .expect("the directory pool's configuration");
    directory.acquire_timeout = acquire;
    // A caller's deadline is `min(acquire_timeout, connect_timeout)` (`GateLimits::limit_for`): with the production 10 s connect bound a
    // 300 s acquire bound is 10 s, and on a host whose CPU is taken (a hosted runner running the tier's 8 threads) ONE connect that
    // takes longer than that ends with a failure the whole queue shares (`GateError::Shared`), which was 1275 of the storm's 2000
    // answers with the 503 `0x00090001` at one CPU (VEZHA-35 PG2c-3, hosted run 47100278180). The storm is about the routes' answers
    // under a crowd, not about the connect bound (pinned in the adapter's gate tests), so the bound covers the crowd here too.
    directory.connect_timeout = acquire;
    let favorites = crate::bootstrap::config::favorites_pool_config(&url, business_pool_size)
        .expect("the favourites pool's configuration");
    // (PG2c-4: the account standing's pool of its own; the storm is about the answers of a crowd, so its bounds cover the crowd too)
    let mut account = crate::bootstrap::config::account_pool_config_with(
        &url,
        business_pool_size,
        crate::bootstrap::config::REPOSITORY_STATEMENT_TIMEOUT,
    )
    .expect("the account pool's configuration");
    account.acquire_timeout = acquire;
    account.connect_timeout = acquire;
    let repositories =
        vezha_adapter_postgres::PgRepositories::lazy(&directory, &favorites, &account)
            .expect("the repositories");
    let mut state = (*built.app.state).clone();
    state.ports = std::sync::Arc::new(vezha_application::Ports {
        favorites: std::sync::Arc::new(repositories.favorites.clone()),
        clusters: std::sync::Arc::new(repositories.clusters.clone()),
        cluster_access: std::sync::Arc::new(repositories.access.clone()),
        // VEZHA-29 S-RAW-11 (701.1; the property and the crowd are unchanged): the user lookup of every request is the accounts port's now, on
        // the ACCOUNT pool, so it is a queue of this crowd like the standing read and the gates, and its acquire bound covers the crowd
        // here too (it ran on the in-tree pool, whose bound this test sets to the crowd's already); left on the composition root's own
        // 3 s bound, 200 requests in flight on a host whose CPU is taken were refused at the lookup with the pool's 503
        accounts: std::sync::Arc::new(repositories.accounts.clone()),
        licences: std::sync::Arc::new(repositories.licences.clone()),
        ..(*state.ports).clone()
    });
    let state = std::sync::Arc::new(state);
    built.app.router = crate::build_router(state.clone(), false);
    built.app.state = state;
    repositories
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
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    // VEZHA-35 PG2c-2: the gate is asked BEFORE a handler takes its in-tree connection (PG2c-1b QA F-1), so the directory pool is the
    // first queue a gated request meets; before, the four in-tree connections were held across the gate and at most four requests
    // waited at the directory. The storm is a test about the ANSWERS of the routes under a crowd on a small pool, so the directory
    // pool's acquire bound covers the crowd here (the production bound of 2 s sheds what it cannot serve with the pool's 503, which
    // is pinned where the bound is the subject: `db_a_crowd_at_the_production_bounds_...`). Nothing else of this test changed.
    let _repositories =
        rewire_directory_acquire(&mut built, 4, std::time::Duration::from_secs(300));
    let mut seed: u64 = 0x005E_EDD2_u64.wrapping_mul(0x9E37_79B9_7F4A_7C15);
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
            3 => (
                Who::Viewer,
                "GET",
                "/api/clusters/{cluster_id}/my-role",
                None,
            ),
            4 => (Who::Owner, "GET", SERVER, None),
            5 => (Who::Owner, "GET", SERVERS, None),
            6 => (Who::Owner, "PUT", SERVER, Some(r#"{"name":"storm-name"}"#)),
            7 => (Who::Owner, "PUT", PAUSE, Some(r#"{"platformPaused":true}"#)),
            8 => (
                Who::Owner,
                "PUT",
                PAUSE,
                Some(r#"{"platformPaused":false}"#),
            ),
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

/// QA finding 1, FIXED (it was pinned: `get_server`, `update_server` and `pause_server` built their
/// answer while still holding the business connection, and that reads the telemetry sample from
/// Redis when the agent hub has none; redis 0.27.6 `ConnectionManager` has NO response timeout, so
/// a Redis that accepts and never answers pinned one pool place per request and four reads
/// exhausted the four places of the test pool). Now the connection goes back BEFORE the Redis read
/// and the read is bounded (2 s, answering as an error of the command: no sample). With a Redis
/// that never answers a `GET`: an unrelated route (the cluster read) is answered while the server
/// reads are parked on Redis, and every server read (get, put, pause) answers 200 without the
/// web-discovery flags once the bound is over.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_redis_that_never_answers_no_longer_pins_the_business_pool_through_the_server_reads() {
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
    // (it counts the GET commands it receives: the test's own counter, not a process-global one)
    let gets = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = gets.clone();
    let silent = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        while let Ok((mut socket, _)) = listener.accept().await {
            let seen = seen.clone();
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
                    } else {
                        seen.fetch_add(
                            text.matches("GET").count(),
                            std::sync::atomic::Ordering::SeqCst,
                        );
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
    // VEZHA-36 O2b: the cache of the process is a RedisCache over the silent Redis, not the disabled one (it was `redis_conn.is_some()`):
    // a read ends at the adapter's bound as `unavailable`, where a disabled cache would answer `not configured` at once
    assert!(
        matches!(
            app.state
                .ports
                .cache
                .latest_telemetry(uuid::Uuid::nil())
                .await,
            Err(vezha_application::CacheError::Unavailable(_))
        ),
        "the app connected to the silent Redis"
    );
    let token = app.stub.mint(&token_spec(Who::Owner, Some(&fixture)));
    let server = fixture.resolve("/api/clusters/{cluster_id}/servers/{server_id}");
    let cluster = fixture.resolve("/api/clusters/{cluster_id}");
    let app = std::sync::Arc::new(app);
    let send =
        |app: std::sync::Arc<TestApp>, method: &'static str, path: String, body: &'static str| {
            let token = token.clone();
            async move {
                let request = TestRequest::new(method, &path)
                    .client_ip(&next_client_ip())
                    .bearer(&token);
                let request = if body.is_empty() {
                    request
                } else {
                    request.json_body(body)
                };
                app.fetch(request).await
            }
        };
    // twelve requests on the server (get, put, pause, four each): each of them reaches the Redis
    // read; before the fix four of them held the four places of the pool for ever
    let started = std::time::Instant::now();
    let parked: Vec<_> = (0..12)
        .map(|i| {
            let (method, path, body) = match i % 3 {
                0 => ("GET", server.clone(), ""),
                1 => ("PUT", server.clone(), r#"{"name":"qa-redis"}"#),
                _ => (
                    "PUT",
                    format!("{server}/pause"),
                    r#"{"platformPaused":false}"#,
                ),
            };
            tokio::spawn(send(app.clone(), method, path, body))
        })
        .collect();
    // MORE requests than the pool has places reach Redis within the Redis bound of the first one:
    // a handler that holds its connection across the read lets only four of them (the places of
    // the test pool) get there, and the fifth only after the 2 s bound has freed a place. The
    // window is 1.8 s from the first GET the stub sees, under the 2 s of the bound.
    let mut first_get: Option<std::time::Instant> = None;
    loop {
        let n = gets.load(std::sync::atomic::Ordering::SeqCst);
        if n >= 1 && first_get.is_none() {
            first_get = Some(std::time::Instant::now());
        }
        if n >= 5 {
            break;
        }
        if let Some(t) = first_get {
            assert!(
                t.elapsed() < std::time::Duration::from_millis(1800),
                "only {n} of the server requests reached Redis within 1.8 s of the first: the others wait for a pool place that the parked ones hold"
            );
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(30),
            "no GET reached the stub Redis"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    // the cluster read (no Redis in it) is answered although the server requests are parked on
    // Redis (the old code did not answer it until a place was freed by the bound)
    let other = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        send(app.clone(), "GET", cluster, ""),
    )
    .await
    .expect("the cluster read is answered while the server requests wait on Redis");
    assert_eq!(other.status, axum::http::StatusCode::OK, "{}", other.text());
    // every server request answers 200 once the bound of the Redis read is over, and carries no
    // web-discovery flag (no sample is the answer of a Redis that does not answer)
    for task in parked {
        let answer = tokio::time::timeout(std::time::Duration::from_secs(30), task)
            .await
            .expect("a server request is answered within the Redis bound")
            .expect("the task");
        assert_eq!(
            answer.status,
            axum::http::StatusCode::OK,
            "{}",
            answer.text()
        );
        let json = answer.json();
        assert!(
            json.get("webNativeDetected").is_none_or(|v| v.is_null()),
            "no web-discovery flag without a sample: {json}"
        );
    }
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(1500),
        "the requests did wait for the bound of the Redis read (the stub never answers a GET): {:?}",
        started.elapsed()
    );
    silent.abort();
}
