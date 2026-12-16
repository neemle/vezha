//! VEZHA-29 S-RAW-12c QA, finding QF-1: `diesel_async::methods::LoadQuery::internal_load` is a PUBLIC, documented method of diesel-async 0.10
//! that hands out the row stream; it is on none of the ten `disallowed-methods` of the S-RAW-12c ban, and a caller who takes the first row of
//! that stream and drops it has exactly the hazard of `get_result` (which is `internal_load` + `LoadNext`): the COMMIT error of an AUTOCOMMIT
//! write is never read, and the call answers Ok for a row the server rolled back.
//!
//! This is the same experiment as `first_row_contract::an_autocommit_write_the_server_refuses_at_its_commit_is_an_error_and_stores_nothing`
//! with the hand-rolled reader in place of `get_result`; the test pins the FACT (the hole exists on this tree). When the ban is extended to
//! `internal_load` this test stays green (it is test code, informational for the guard) and the compiler guard reports the call.
//! Database tier.
//!
//! S-RAW-12d: the ban is extended (`diesel_async::methods::LoadQuery::internal_load` and the blocking `diesel::query_dsl::LoadQuery::internal_load`
//! are `disallowed-methods`, canaried, and `internal_load` is a reader of the text scan). This file keeps the DATABASE proof that the hole was
//! real (`Ok(Some(10))`, 0 rows stored, while `get_results` of the same statement errors); the COMPILER-level proof that this exact shape no longer
//! passes the guard is the corpus block `s22c` of `ci/sql-lint/corpus-adapter.rs.in` (a let-bound INSERT .. RETURNING, the trait path with its lifetime,
//! the first row of the stream taken, the stream dropped), which `scripts/ci/check-sql-lint.sh` holds against `ci/sql-lint/corpus.txt` (the row says
//! `diesel_async::methods::LoadQuery::internal_load`). The call below is test code: the guard counts it as informational, as it does every test.
mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::prelude::*;
use diesel_async::futures_util::TryStreamExt;
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};

diesel::table! {
    qa_s12c_h (id) {
        id -> Int4,
        n -> Int4,
    }
}

use qa_s12c_h::dsl as t;

async fn count(conn: &mut AsyncPgConnection) -> i64 {
    t::qa_s12c_h
        .count()
        .get_results::<i64>(conn)
        .await
        .expect("a count")[0]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn internal_load_first_row_then_drop_hides_the_commit_error_exactly_like_get_result() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    conn.batch_execute(
        "CREATE TABLE qa_s12c_h (id INT PRIMARY KEY, n INT NOT NULL DEFAULT 0); \
         CREATE FUNCTION qa_s12c_h_raise() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'qa: refused at the commit' USING ERRCODE = 'P0001'; END $$; \
         CREATE CONSTRAINT TRIGGER qa_s12c_h_def AFTER INSERT ON qa_s12c_h DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION qa_s12c_h_raise();",
    )
    .await
    .expect("the table and the deferred trigger");

    // the reader the compiler ban does NOT list: the public `LoadQuery::internal_load`, the first row of its stream, the stream dropped
    let statement = diesel::insert_into(t::qa_s12c_h)
        .values((t::id.eq(1), t::n.eq(10)))
        .returning(t::n);
    let first = {
        let mut stream =
            diesel_async::methods::LoadQuery::<'_, AsyncPgConnection, i32>::internal_load(
                statement, &mut conn,
            )
            .await
            .expect("the statement starts");
        stream.try_next().await
        // the stream is dropped here, with the COMMIT (and its error) unread
    };
    assert_eq!(
        first.expect("the first row"),
        Some(10),
        "the hand-rolled reader answered the row"
    );
    assert_eq!(
        count(&mut conn).await,
        0,
        "the row was answered Ok and NOT stored: the COMMIT was refused and nobody read the error"
    );

    // the control: the allowed reader of the same statement is an error
    let by_get_results = diesel::insert_into(t::qa_s12c_h)
        .values((t::id.eq(2), t::n.eq(20)))
        .returning(t::n)
        .get_results::<i32>(&mut conn)
        .await;
    assert!(
        by_get_results.is_err(),
        "get_results answered {by_get_results:?}"
    );
}
