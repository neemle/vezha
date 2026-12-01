//! VEZHA-35 PG2a QA: the old-against-new differential of what the favourites routes make of a FAILING database (the companion of
//! `qa_pg2a_diff`, which has no failure in it). Like that file it uses only the router and the database, so it compiles and runs on the
//! tree of `d9c7eb10` and on the tree under review; the two transcripts are compared with `diff`. The only differences the slice names:
//! a lock that could not be taken (55P03) and a unit the database asks to run again (40001, 40P01) answer 503 with a `Retry-After` instead of
//! the fixed 500, and are logged at `warn` (with their own text) instead of `error`. Everything else (the 57014, the lost connection, the
//! constraint failures, the state left behind, the other routes) must be the same line.
//!
//! `QA_DIFF_FAILURES_OUT` names the file the transcript is written to.

use std::time::Duration;

use super::qa_pg2a_diff::{Transcript, capture};
use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, run_sql,
    world_id,
};

const FAVORITES: &str = "/api/clusters/{cluster_id}/process-favorites";

fn body(pattern: &str) -> String {
    format!(
        r#"{{"clusterId":"{{cluster_id}}","cmdlinePattern":"{pattern}","displayName":"qa failures"}}"#
    )
}

async fn probe(built: &Built, label: &str) -> tokio_postgres::Client {
    crate::connect_postgres(built.app.db.as_ref().expect("a database").url(), label)
        .await
        .expect("a probe connection")
}

async fn wait_for_lock_waiter(watcher: &tokio_postgres::Client, statement: &str) {
    for _ in 0..100 {
        let rows = watcher
            .query(
                "SELECT 1 FROM pg_stat_activity WHERE datname = current_database() \
                 AND wait_event_type = 'Lock' AND query ILIKE $1",
                &[&statement],
            )
            .await
            .expect("look for the waiter");
        if !rows.is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("nobody waited for a lock in `{statement}`");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_favourites_routes_fail_the_same_before_and_after_except_where_the_slice_says() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let favorite = world_id(&built, "favorite_id");
    let viewer_favorite = world_id(&built, "viewer_favorite_id");
    let delete = |id: &str| format!("{FAVORITES}/{id}");
    let mut t = Transcript {
        text: String::new(),
    };

    // a table lock held past the lock_timeout: create, then delete (each waits 5 s)
    let holder = probe(&built, "qa-holder").await;
    holder
        .batch_execute("BEGIN; LOCK TABLE process_favorites IN SHARE ROW EXCLUSIVE MODE")
        .await
        .unwrap();
    let (r, l) = capture(call(
        &built,
        Some(Who::Owner),
        "POST",
        FAVORITES,
        Some(&body("qa table lock")),
    ))
    .await;
    t.record(&built, "create under a table lock held 5 s or more", &r, l)
        .await;
    let (r, l) = capture(call(
        &built,
        Some(Who::Owner),
        "DELETE",
        &delete(&favorite),
        None,
    ))
    .await;
    t.record(&built, "delete under a table lock held 5 s or more", &r, l)
        .await;
    let (r, l) = capture(call(&built, Some(Who::Owner), "GET", FAVORITES, None)).await;
    t.record(&built, "list under a table lock", &r, l).await;
    holder.batch_execute("ROLLBACK").await.unwrap();

    // a row lock on the favourite: its delete waits, a create beside it does not
    holder
        .batch_execute(&format!(
            "BEGIN; SELECT id FROM process_favorites WHERE id = '{viewer_favorite}' FOR UPDATE"
        ))
        .await
        .unwrap();
    let (r, l) = capture(call(
        &built,
        Some(Who::Owner),
        "DELETE",
        &delete(&viewer_favorite),
        None,
    ))
    .await;
    t.record(&built, "delete of a row locked by another session", &r, l)
        .await;
    let (r, l) = capture(call(
        &built,
        Some(Who::Owner),
        "POST",
        FAVORITES,
        Some(&body("qa beside the row lock")),
    ))
    .await;
    t.record(&built, "create beside a row lock", &r, l).await;
    holder.batch_execute("ROLLBACK").await.unwrap();

    // the SQLSTATEs a trigger on the audit insert raises (the unit rolls back)
    for (n, sqlstate) in [
        "40001", "40P01", "55P03", "53300", "53400", "08006", "25P02", "23505", "22P02", "42703",
        "XX000", "P0001",
    ]
    .iter()
    .enumerate()
    {
        run_sql(
            &built,
            &format!(
                "CREATE OR REPLACE FUNCTION qa_raise() RETURNS trigger LANGUAGE plpgsql AS $$ \
                 BEGIN RAISE EXCEPTION 'qa planted' USING ERRCODE = '{sqlstate}'; END $$; \
                 DROP TRIGGER IF EXISTS qa_raise_audit ON audit_log; \
                 CREATE TRIGGER qa_raise_audit BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION qa_raise();"
            ),
        )
        .await;
        let (r, l) = capture(call(
            &built,
            Some(Who::Owner),
            "POST",
            FAVORITES,
            Some(&body(&format!("qa raise {n}"))),
        ))
        .await;
        t.record(
            &built,
            &format!("create when the audit insert raises {sqlstate}"),
            &r,
            l,
        )
        .await;
        let (r, l) = capture(call(
            &built,
            Some(Who::Owner),
            "DELETE",
            &delete(&favorite),
            None,
        ))
        .await;
        t.record(
            &built,
            &format!("delete when the audit insert raises {sqlstate}"),
            &r,
            l,
        )
        .await;
    }
    run_sql(
        &built,
        "DROP TRIGGER qa_raise_audit ON audit_log; DROP FUNCTION qa_raise()",
    )
    .await;

    // a real deadlock: the delete holds the favourite and wants a row the rival holds; the rival wants the favourite
    run_sql(
        &built,
        "CREATE TABLE qa_lock_row (id int PRIMARY KEY); INSERT INTO qa_lock_row VALUES (1); \
         CREATE FUNCTION qa_lock() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN PERFORM 1 FROM qa_lock_row WHERE id = 1 FOR UPDATE; RETURN NEW; END $$; \
         CREATE TRIGGER qa_lock_audit BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION qa_lock()",
    )
    .await;
    let watcher = probe(&built, "qa-watcher").await;
    holder
        .batch_execute("SET deadlock_timeout = '30s'; BEGIN; SELECT 1 FROM qa_lock_row WHERE id = 1 FOR UPDATE")
        .await
        .unwrap();
    let deleting = delete(&favorite);
    let deleted = capture(call(&built, Some(Who::Owner), "DELETE", &deleting, None));
    let rival = async {
        wait_for_lock_waiter(&watcher, "INSERT INTO \"audit_log\"%").await;
        let _ = holder
            .batch_execute(&format!(
                "SELECT 1 FROM process_favorites WHERE id = '{favorite}' FOR UPDATE; ROLLBACK"
            ))
            .await;
    };
    let ((r, l), ()) = tokio::join!(deleted, rival);
    t.record(
        &built,
        "delete that is the victim of a real deadlock",
        &r,
        l,
    )
    .await;
    run_sql(&built, "DROP TRIGGER qa_lock_audit ON audit_log").await;

    // a statement that runs longer than the 15 s statement_timeout
    run_sql(
        &built,
        "CREATE FUNCTION qa_sleep() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(20); RETURN NEW; END $$; \
         CREATE TRIGGER qa_sleep_audit BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION qa_sleep()",
    )
    .await;
    let (r, l) = capture(call(
        &built,
        Some(Who::Owner),
        "POST",
        FAVORITES,
        Some(&body("qa sleeps")),
    ))
    .await;
    t.record(
        &built,
        "create whose audit insert runs 20 s (statement_timeout)",
        &r,
        l,
    )
    .await;
    run_sql(&built, "DROP TRIGGER qa_sleep_audit ON audit_log").await;

    // after it all
    let (r, l) = capture(call(
        &built,
        Some(Who::Owner),
        "POST",
        FAVORITES,
        Some(&body("qa after everything")),
    ))
    .await;
    t.record(&built, "create when the database is healthy again", &r, l)
        .await;
    let (r, l) = capture(call(
        &built,
        Some(Who::Owner),
        "DELETE",
        &delete(&favorite),
        None,
    ))
    .await;
    t.record(&built, "delete when the database is healthy again", &r, l)
        .await;
    let (r, l) = capture(call(
        &built,
        Some(Who::Owner),
        "DELETE",
        &delete(&favorite),
        None,
    ))
    .await;
    t.record(&built, "delete once more (retry after success)", &r, l)
        .await;

    if let Ok(file) = std::env::var("QA_DIFF_FAILURES_OUT") {
        std::fs::write(&file, &t.text).expect("write the transcript");
    }
    println!("{}", t.text);
}
