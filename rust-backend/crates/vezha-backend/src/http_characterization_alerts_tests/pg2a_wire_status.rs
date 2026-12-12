//! VEZHA-35 PG2a (F-4 and F-5 of the PG1 QA): the status a favourites route answers when the DATABASE, not a stub, fails it.
//!
//! The rule (`repo_api_error`): a call that could not run NOW and may be repeated is the pool's 503 `0x00090001` with a `Retry-After`
//! (no connection, or the server out of connections, memory or disk: 5 s; a lock that could not be taken in `lock_timeout`: 5 s; a unit
//! the database asks to run again, a serialization failure or a deadlock victim: 1 s); every other failure is the route's fixed 500
//! `0x00FF0002` with no `Retry-After`. The suites around this one pin the mapping with a stub port (`pg1_favorites_port`); here
//! the failures are the real ones, on a real server, through the real router:
//!
//! * a lock held by a second session (a table lock for the writes, a row lock for the delete) makes the write wait the five seconds of
//!   its `lock_timeout` and answer the 503: the user-visible difference of PG1 (before the move the create waited for the lock and
//!   answered 201 after 7.3 s, PG1 answered a 500 after 5.0 s, now the 503 after 5.0 s with `Retry-After: 5`); nothing is written, and the
//!   same requests succeed once the lock is gone (that is what the `Retry-After` is for);
//! * the table of SQLSTATEs: each one raised by a trigger on the audit insert of a create and of a delete, so the write is the real
//!   transaction that fails and rolls back, and the answer is read for each (40001, 40P01, 55P03 and the class 53 are 503, the rest 500);
//! * a role with a connection limit (53300 at CONNECT time: the pool's hold-off, a 503, and the route works again when a place is free);
//! * a connection killed while it is idle (the verified recycle replaces it: the request succeeds) and one killed under a statement
//!   (`ConnectionLost`, the outcome of a write is unknown: the fixed 500, nothing is written).

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use uuid::Uuid;

use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, run_sql,
    scalar, world_id,
};
use crate::characterization::status_code_text;
use crate::http_harness::HttpResponse;

const FAVORITES: &str = "/api/clusters/{cluster_id}/process-favorites";

/// The longest a write under a lock may honestly take, as a ceiling: the two bounds ONE request waits through (a place in the pool and
/// then the lock: the acquire bound and the `lock_timeout`) with three times their sum as slack. It fails a request that waits for ever
/// (a hang, a bound that stopped working), not a slower runner (the sixteen creates of `qa_pg2a` measured 13.0 s against a ceiling of
/// 12 s on a hosted runner). The lower bounds of the tests ("not before the lock_timeout") are the server's own clock and stay tight.
fn write_ceiling() -> Duration {
    (vezha_adapter_postgres::config::DEFAULT_ACQUIRE_TIMEOUT
        + vezha_adapter_postgres::TxOptions::default().lock_timeout)
        * 3
}

fn create_body(pattern: &str) -> String {
    format!(r#"{{"clusterId":"{{cluster_id}}","cmdlinePattern":"{pattern}","displayName":"pg2a"}}"#)
}

/// `rows/audit rows` of the favourites: what a refused write must leave as it found it.
async fn footprint(built: &Built) -> String {
    scalar(
        built,
        "SELECT (SELECT count(*) FROM process_favorites)::text || '/' || \
         (SELECT count(*) FROM audit_log WHERE resource_type = 'ProcessFavorite')::text",
    )
    .await
}

async fn probe(built: &Built, label: &str) -> tokio_postgres::Client {
    crate::connect_postgres(built.app.db.as_ref().expect("a database").url(), label)
        .await
        .expect("a probe connection")
}

fn retry_after(response: &HttpResponse) -> Option<&str> {
    response.header("retry-after")
}

/// The pool's 503: status, code, text and the `Retry-After` it carries.
fn assert_busy(response: &HttpResponse, seconds: &str, context: &str) {
    assert_eq!(
        status_code_text(response),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "0x00090001".to_string(),
            "database temporarily unavailable".to_string()
        ),
        "{context}: {}",
        response.text()
    );
    assert_eq!(retry_after(response), Some(seconds), "{context}");
}

/// The 503 of the ACCOUNT read (VEZHA-35 PG2c-3): the first read of every authenticated request is on the directory pool now, so a role
/// with no connection left answers the family's own 503 `0x00010028` (`Retry-After: 5`, the fixed text) where the route's first read
/// used to be the pool's `0x00090001`: still a 503 to retry, never a 500, and nothing of the role in the answer.
fn assert_account_busy(response: &HttpResponse, seconds: &str, context: &str) {
    assert_eq!(
        status_code_text(response),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "0x00010028".to_string(),
            "account status temporarily unavailable".to_string()
        ),
        "{context}: {}",
        response.text()
    );
    assert_eq!(retry_after(response), Some(seconds), "{context}");
}

/// A lock that is held for the whole five seconds of the `lock_timeout`: the create and the delete wait and answer the 503 at 5.0 s
/// with `Retry-After: 5`, nothing is written, and the same two requests succeed when the lock is released. (Takes the real five
/// seconds once: both writes wait at the same time.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_table_lock_that_is_not_released_is_a_503_with_retry_after_at_five_seconds_for_the_create_and_the_delete()
 {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let (log, _guard) = crate::auth_db_outage_tests::capture_warnings();
    let favorite = world_id(&built, "favorite_id");
    let before = footprint(&built).await;

    // a second session holds a lock that conflicts with every write of the table (not with a read)
    let holder = probe(&built, "pg2a-holder").await;
    holder
        .batch_execute("BEGIN; LOCK TABLE process_favorites IN SHARE ROW EXCLUSIVE MODE")
        .await
        .expect("take the lock");

    // a read is no write: it is not stopped by this lock and answers at once. (PG2c-1: asked BEFORE the writers. The favourites have a
    // pool of TWO, and the create and the delete take both connections for the lock bound: a third favourites call started at the
    // same time would wait behind them for a place, which is the bulkhead's design, and which of the three got a place first would
    // decide what this test saw: the log line of the create or the 503 of the pool.)
    let listed = {
        let at = Instant::now();
        let listed = call(&built, Some(Who::Owner), "GET", FAVORITES, None).await;
        (listed, at.elapsed())
    };
    let started = Instant::now();
    let body = create_body("pg2a lock");
    let delete_path = format!("{FAVORITES}/{favorite}");
    let (created, deleted) = tokio::join!(
        call(&built, Some(Who::Owner), "POST", FAVORITES, Some(&body)),
        call(&built, Some(Who::Owner), "DELETE", &delete_path, None),
    );
    let waited = started.elapsed();
    assert_busy(&created, "5", "the create");
    assert_busy(&deleted, "5", "the delete");
    assert!(
        waited >= Duration::from_millis(4_800) && waited < write_ceiling(),
        "the writes gave up at the lock_timeout of 5 s, not before and not much after: {waited:?}"
    );
    eprintln!(
        "pg2a: the create and the delete under a table lock answered the 503 after {waited:?}"
    );
    let (listed, listed_in) = listed;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text());
    assert!(
        listed_in < Duration::from_secs(10),
        "a read waits for no write lock: {listed_in:?}"
    );
    assert_eq!(
        footprint(&built).await,
        before,
        "nothing was written by a refused write"
    );
    let logged = log.text();
    assert!(
        logged.contains("failed to create favorite")
            && logged.contains("a lock could not be taken")
            && !logged.contains("pg2a lock"),
        "the log says which route and why, and holds no bound value: {logged}"
    );

    // the lock is released: a retry, which is what Retry-After asks for, succeeds
    holder.batch_execute("ROLLBACK").await.expect("release");
    let created = call(&built, Some(Who::Owner), "POST", FAVORITES, Some(&body)).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    assert_eq!(retry_after(&created), None);
    let deleted = call(&built, Some(Who::Owner), "DELETE", &delete_path, None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
}

/// A row lock held by a second session (a transaction that read the favourite `FOR UPDATE` and is slow to finish): the delete of THAT
/// row waits and answers the 503 with `Retry-After: 5` at 5.0 s; a create and a read are not in its way.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_row_lock_on_the_favourite_is_a_503_with_retry_after_for_its_delete_and_stops_nothing_else()
 {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let favorite = world_id(&built, "favorite_id");
    let before = footprint(&built).await;

    let holder = probe(&built, "pg2a-row-holder").await;
    holder
        .batch_execute(&format!(
            "BEGIN; SELECT id FROM process_favorites WHERE id = '{favorite}' FOR UPDATE"
        ))
        .await
        .expect("lock the row");

    let delete_path = format!("{FAVORITES}/{favorite}");
    let started = Instant::now();
    let body = create_body("pg2a row lock");
    let (deleted, created) = tokio::join!(
        call(&built, Some(Who::Owner), "DELETE", &delete_path, None),
        call(&built, Some(Who::Owner), "POST", FAVORITES, Some(&body)),
    );
    assert_busy(&deleted, "5", "the delete of the locked row");
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(4_800) && waited < write_ceiling(),
        "{waited:?}"
    );
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    assert_eq!(
        footprint(&built).await,
        {
            // only the create wrote: one favourite and its audit row more
            let (rows, audit) = before.split_once('/').unwrap();
            format!(
                "{}/{}",
                rows.parse::<u32>().unwrap() + 1,
                audit.parse::<u32>().unwrap() + 1
            )
        },
        "the refused delete wrote nothing, the create beside it did"
    );

    holder.batch_execute("ROLLBACK").await.expect("release");
    let deleted = call(&built, Some(Who::Owner), "DELETE", &delete_path, None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
}

/// `(SQLSTATE, the Retry-After of its 503 or None for the fixed 500)`, as the adapter's table maps them (error.rs).
const SQLSTATES: &[(&str, Option<&str>)] = &[
    // the unit may be run again
    ("40001", Some("1")),
    ("40P01", Some("1")),
    // a lock that could not be taken
    ("55P03", Some("5")),
    // out of resources (class 53)
    ("53000", Some("5")),
    ("53100", Some("5")),
    ("53200", Some("5")),
    ("53300", Some("5")),
    ("53400", Some("5")),
    // everything else is the fixed 500
    ("57014", None),
    ("57P01", None),
    ("08006", None),
    ("25P02", None),
    ("23505", None),
    ("23503", None),
    ("23502", None),
    ("23514", None),
    ("22P02", None),
    ("22021", None),
    ("42703", None),
    ("P0001", None),
    ("XX000", None),
];

/// Each SQLSTATE of the table, raised by a trigger on the audit insert (so the failure is the real failure of the real transaction of
/// the create and of the delete: both roll back), answered as the table says, and each leaves nothing behind. The 500 carries the
/// route's fixed text and no `Retry-After`; the 503 the pool's code and text.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_status_of_every_class_of_database_failure_is_one_table_for_the_create_and_the_delete()
{
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let favorite = world_id(&built, "favorite_id");
    let before = footprint(&built).await;
    let delete_path = format!("{FAVORITES}/{favorite}");
    let mut seen = Vec::new();

    for (n, (sqlstate, expected)) in SQLSTATES.iter().enumerate() {
        run_sql(
            &built,
            &format!(
                "CREATE OR REPLACE FUNCTION pg2a_raise() RETURNS trigger LANGUAGE plpgsql AS $$ \
                 BEGIN RAISE EXCEPTION 'pg2a planted' USING ERRCODE = '{sqlstate}'; END $$; \
                 DROP TRIGGER IF EXISTS pg2a_raise_audit ON audit_log; \
                 CREATE TRIGGER pg2a_raise_audit BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION pg2a_raise();"
            ),
        )
        .await;
        let pattern = format!("pg2a status {n}");
        let created = call(
            &built,
            Some(Who::Owner),
            "POST",
            FAVORITES,
            Some(&create_body(&pattern)),
        )
        .await;
        let deleted = call(&built, Some(Who::Owner), "DELETE", &delete_path, None).await;
        for (route, response, text) in [
            ("create", &created, "failed to create favorite"),
            ("delete", &deleted, "failed to delete favorite"),
        ] {
            let context = format!("{route} under {sqlstate}");
            match expected {
                Some(seconds) => assert_busy(response, seconds, &context),
                None => {
                    assert_eq!(
                        status_code_text(response),
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "0x00FF0002".to_string(),
                            text.to_string()
                        ),
                        "{context}: {}",
                        response.text()
                    );
                    assert_eq!(retry_after(response), None, "{context}");
                }
            }
            assert!(
                !response.text().contains("pg2a planted") && !response.text().contains(&pattern),
                "{context}: the answer holds the server's text or the bound value: {}",
                response.text()
            );
        }
        seen.push((*sqlstate, created.status.as_u16(), deleted.status.as_u16()));
        assert_eq!(
            footprint(&built).await,
            before,
            "{sqlstate}: a failed write leaves nothing (the favourite stays, no audit row)"
        );
    }
    eprintln!("pg2a wire status by SQLSTATE (create, delete): {seen:?}");

    // the trigger is gone: the same requests work, with no Retry-After
    run_sql(
        &built,
        "DROP TRIGGER pg2a_raise_audit ON audit_log; DROP FUNCTION pg2a_raise()",
    )
    .await;
    let created = call(
        &built,
        Some(Who::Owner),
        "POST",
        FAVORITES,
        Some(&create_body("pg2a after")),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
}

/// A role of the disposable server (roles belong to the CLUSTER, not to the test database: the name is unique to the run and the
/// guard drops the role and what it may do in the test database).
struct Role {
    name: String,
    admin_url: String,
}

impl Role {
    async fn create(built: &Built, limit: &str) -> Role {
        let name = format!("pg2a_{}", Uuid::new_v4().simple());
        let admin_url = built.app.db.as_ref().expect("a database").url().to_string();
        let admin = probe(built, "pg2a-role-admin").await;
        admin
            .batch_execute(&format!(
                "CREATE ROLE {name} LOGIN {limit}; GRANT ALL ON ALL TABLES IN SCHEMA public TO {name}; \
                 GRANT USAGE ON SCHEMA public TO {name}"
            ))
            .await
            .expect("create the role");
        Role { name, admin_url }
    }

    /// The URL of the test database for this role (the server trusts the connection: no password).
    fn url(&self) -> String {
        self.admin_url
            .replacen("//postgres@", &format!("//{}@", self.name), 1)
    }
}

impl Drop for Role {
    fn drop(&mut self) {
        let (url, name) = (self.admin_url.clone(), self.name.clone());
        let _ = std::thread::spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            runtime.block_on(async {
                if let Ok(admin) = crate::connect_postgres(&url, "pg2a-role-drop").await {
                    let _ = admin
                        .batch_execute(&format!("DROP OWNED BY {name}; DROP ROLE IF EXISTS {name}"))
                        .await;
                }
            });
        })
        .join();
    }
}

/// 53300 at CONNECT time: the repositories' pool belongs to a role that may hold THREE connections (PG2c-4: the account standing has a pool of its own, so one connection of each of three pools; it was TWO, PG2c-1: the favourites route asks the directory pool for its access check and the favourites' pool for the list, one connection each) and other sessions hold them. The
/// route cannot get a connection: the pool's 503 with `Retry-After: 5` (what the routes answered before the move as well), the
/// request is not a 500; when the place is free (and the pool's hold-off is over) the same request is a 200.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_role_with_no_connection_left_is_the_503_with_retry_after_and_the_route_works_when_a_place_is_free()
 {
    assert_clean_environment();
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let role = Role::create(&built, "CONNECTION LIMIT 3").await;

    // the repositories of the state, on the role's connection string (the composition root's own constructor: two pools, lazy)
    let ports = crate::bootstrap::config::open_pg_adapters(&role.url(), 4).expect("the adapters");
    let mut state = (*built.app.state).clone();
    state.ports = std::sync::Arc::new(vezha_application::Ports {
        favorites: ports.favorites,
        clusters: ports.clusters,
        cluster_access: ports.cluster_access,
        ..(*state.ports).clone()
    });
    let state = std::sync::Arc::new(state);
    built.app.router = crate::build_router(state.clone(), false);
    built.app.state = state;

    // other sessions take the three connections the role may have (PG2c-4: the account standing, the cluster directory and the favourites
    // each have a pool of their own, so the route needs one connection of each: the role of PG2c-3 held two)
    let holder = crate::connect_postgres(&role.url(), "pg2a-limit-holder")
        .await
        .expect("the first connection of the role");
    let second_holder = crate::connect_postgres(&role.url(), "pg2a-limit-holder-2")
        .await
        .expect("the second connection of the role");
    let third_holder = crate::connect_postgres(&role.url(), "pg2a-limit-holder-3")
        .await
        .expect("the third connection of the role");
    for (method, body) in [("GET", None), ("POST", Some(create_body("pg2a limit")))] {
        let response = call(&built, Some(Who::Owner), method, FAVORITES, body.as_deref()).await;
        // (PG2c-3: the account read is the first read of the request and is on the role's directory pool too: the family's 503)
        assert_account_busy(&response, "5", method);
        assert!(
            !response.text().contains(&role.name),
            "the role is not in the answer: {}",
            response.text()
        );
    }
    drop(holder);
    drop(second_holder);
    drop(third_holder);

    // the places are free: after the pools' hold-off (3 s) the same request is served
    let mut served = None;
    for _ in 0..20 {
        let response = call(&built, Some(Who::Owner), "GET", FAVORITES, None).await;
        if response.status == StatusCode::OK {
            served = Some(response);
            break;
        }
        // (PG2c-4: the account pool holds off for 1 s and the repositories' pools for 3 s, so inside the window the request is refused at
        // the account read with the family's 503 or, once the account pool has recovered, at the gate read with the pool's own: both
        // are the 503 with `Retry-After: 5` this test is about; before PG2c-3 only the pool's `assert_busy` held)
        if status_code_text(&response).1 == "0x00090001" {
            assert_busy(&response, "5", "while the pool is held off");
        } else {
            assert_account_busy(&response, "5", "while the pool is held off");
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(
        served.is_some(),
        "the route works again once a place is free"
    );
}

/// Connections killed. Idle ones (the repositories' pool holds them between two requests): the next request finds its connection dead
/// at the checkout, the verified recycle replaces it, the request is served and nobody sees it. One killed UNDER a statement (the
/// create waits for a lock and its backend is terminated): the outcome of a write is unknown, so it is the fixed 500, not a
/// 503, and nothing is written.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_killed_idle_connection_is_replaced_unseen_and_one_killed_under_a_write_is_the_fixed_500()
{
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let before = footprint(&built).await;
    let killer = probe(&built, "pg2a-killer").await;

    // warm the pool, kill every other session of the database, then ask again
    let warm = call(&built, Some(Who::Owner), "GET", FAVORITES, None).await;
    assert_eq!(warm.status, StatusCode::OK);
    killer
        .batch_execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
             WHERE datname = current_database() AND pid <> pg_backend_pid()",
        )
        .await
        .expect("kill the idle connections");
    for (method, body) in [
        ("GET", None),
        ("POST", Some(create_body("pg2a after the kill"))),
    ] {
        let response = call(&built, Some(Who::Owner), method, FAVORITES, body.as_deref()).await;
        assert!(
            response.status == StatusCode::OK || response.status == StatusCode::CREATED,
            "{method} after the kill of every idle connection: {} {}",
            response.status,
            response.text()
        );
    }

    // killed under a statement
    let holder = probe(&built, "pg2a-kill-holder").await;
    holder
        .batch_execute("BEGIN; LOCK TABLE process_favorites IN SHARE ROW EXCLUSIVE MODE")
        .await
        .expect("take the lock");
    let after_kill_footprint = footprint(&built).await;
    let body = create_body("pg2a killed under the write");
    let create = call(&built, Some(Who::Owner), "POST", FAVORITES, Some(&body));
    let kill = async {
        // the create's backend is the one waiting for the lock on its INSERT
        for _ in 0..60 {
            let killed = killer
                .query(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
                     WHERE datname = current_database() AND wait_event_type = 'Lock' \
                       AND query ILIKE 'INSERT INTO \"process_favorites\"%'",
                    &[],
                )
                .await
                .expect("look for the waiting insert");
            if !killed.is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the create never waited for the lock");
    };
    let started = Instant::now();
    let (created, ()) = tokio::join!(create, kill);
    assert_eq!(
        status_code_text(&created),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "0x00FF0002".to_string(),
            "failed to create favorite".to_string()
        ),
        "{}",
        created.text()
    );
    assert_eq!(retry_after(&created), None);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "it ended with the kill, not with the lock_timeout: {:?}",
        started.elapsed()
    );
    holder.batch_execute("ROLLBACK").await.expect("release");
    assert_eq!(
        footprint(&built).await,
        after_kill_footprint,
        "the killed write left nothing"
    );
    assert_ne!(
        before, after_kill_footprint,
        "(the creates before the kill wrote)"
    );
    // and the route is fine afterwards
    let created = call(&built, Some(Who::Owner), "POST", FAVORITES, Some(&body)).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
}
