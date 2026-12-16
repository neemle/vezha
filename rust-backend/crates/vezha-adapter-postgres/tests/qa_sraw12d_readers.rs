//! VEZHA-29 S-RAW-12d QA: the readers that the ban LEAVES ALLOWED answer an error, and store nothing, for an AUTOCOMMIT `INSERT .. RETURNING` whose
//! COMMIT the server refuses (a deferred constraint trigger that raises). `qa_sraw12c_ban_hole.rs` proves the banned reader (`internal_load` and
//! the first row of its stream) answers `Ok(Some(10))` and stores 0 rows; this file is the other half of the argument: every reader that
//! `ci/sql-lint/clippy.toml` does NOT ban (`execute`, `load`, `get_results`, `AsyncConnectionCore::execute_returning_count`, the crate's
//! `call::FirstRow::first_row`) is an `Err` for the same statement, so "the ban lists the stream-handing readers and nothing else" is
//! measured on the database and not read from the diesel-async source. Database tier.
mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::prelude::*;
use diesel_async::{AsyncConnectionCore, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use vezha_adapter_postgres::call::FirstRow;

diesel::table! {
    qa_s12d_c (id) {
        id -> Int4,
        n -> Int4,
    }
}

use qa_s12d_c::dsl as t;

async fn count(conn: &mut AsyncPgConnection) -> i64 {
    t::qa_s12d_c
        .count()
        .get_results::<i64>(conn)
        .await
        .expect("a count")[0]
}

macro_rules! insert {
    ($id:expr) => {
        diesel::insert_into(t::qa_s12d_c)
            .values((t::id.eq($id), t::n.eq($id * 10)))
            .returning(t::n)
    };
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_reader_the_ban_leaves_allowed_answers_an_error_for_a_commit_the_server_refuses() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    conn.batch_execute(
        "CREATE TABLE qa_s12d_c (id INT PRIMARY KEY, n INT NOT NULL DEFAULT 0); \
         CREATE FUNCTION qa_s12d_c_raise() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'qa: refused at the commit' USING ERRCODE = 'P0001'; END $$; \
         CREATE CONSTRAINT TRIGGER qa_s12d_c_def AFTER INSERT ON qa_s12d_c DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION qa_s12d_c_raise();",
    )
    .await
    .expect("the table and the deferred trigger");

    let by_execute = insert!(1).execute(&mut conn).await;
    assert!(by_execute.is_err(), "execute answered {by_execute:?}");
    let by_load = insert!(2).load::<i32>(&mut conn).await;
    assert!(by_load.is_err(), "load answered {by_load:?}");
    let by_get_results = insert!(3).get_results::<i32>(&mut conn).await;
    assert!(
        by_get_results.is_err(),
        "get_results answered {by_get_results:?}"
    );
    let by_count = conn.execute_returning_count(insert!(4)).await;
    assert!(
        by_count.is_err(),
        "execute_returning_count answered {by_count:?}"
    );
    let by_first_row = insert!(5).first_row::<i32>(&mut conn).await;
    assert!(by_first_row.is_err(), "first_row answered {by_first_row:?}");
    assert_eq!(
        count(&mut conn).await,
        0,
        "none of the allowed readers stored a row for a refused COMMIT"
    );
}
