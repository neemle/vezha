//! VEZHA-29 S-RAW-12c, database tier: `FirstRow::first_row`, the ONE reader of "the row" of a statement now that
//! `diesel_async::RunQueryDsl::get_result` is a `disallowed-method` of the compiler guard (`ci/sql-lint/clippy.toml`).
//!
//! `get_result` took the first row and dropped the stream; `first_row` reads the whole answer (`get_results`) and takes its first row. Three
//! things must hold for the 39 sites that were converted, and they are pinned here on a table of the test's own, so that they hold for every
//! site of the crate and turn red first if the helper changes:
//!
//! * **the contract of `get_result` is kept exactly**: `Err(NotFound)` for an answer of no row (a SELECT, an UPDATE or a DELETE that
//!   touched nothing, an `ON CONFLICT DO NOTHING` insert that inserted nothing), `.optional()` of it `Ok(None)`, the first row of an answer
//!   of many (a multi-row write still writes ALL its rows), and the very same answers as `get_result` on every statement both can read;
//! * **the trap is gone**: an AUTOCOMMIT write whose COMMIT the server refuses (a DEFERRED constraint trigger that raises) is an `Err`
//!   for `first_row` and `first_row(..).optional()`, with nothing stored, where `get_result` answers `Ok` (the control, so the test
//!   proves it can fail), and a write inside a transaction is an `Err` too;
//! * **the helper is no more than that**: with the trigger removed the same statements answer their row and store it.

mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::prelude::*;
use diesel::result::Error as DieselError;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use vezha_adapter_postgres::call::FirstRow;

diesel::table! {
    qa_s12c_t (id) {
        id -> Int4,
        n -> Int4,
    }
}

use qa_s12c_t::dsl as t;

const RAISE: &str = "CREATE FUNCTION qa_s12c_raise() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'qa: refused at the commit' USING ERRCODE = 'P0001'; END $$;";

async fn fixture() -> (FavoritesDb, AsyncPgConnection) {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    conn.batch_execute(&format!(
        "CREATE TABLE qa_s12c_t (id INT PRIMARY KEY, n INT NOT NULL DEFAULT 0); {RAISE}"
    ))
    .await
    .expect("the table of the test");
    (db, conn)
}

async fn plant(conn: &mut AsyncPgConnection) {
    conn.batch_execute(
        "CREATE CONSTRAINT TRIGGER qa_s12c_def AFTER INSERT OR UPDATE OR DELETE ON qa_s12c_t DEFERRABLE INITIALLY DEFERRED \
         FOR EACH ROW EXECUTE FUNCTION qa_s12c_raise();",
    )
    .await
    .expect("the deferred constraint trigger");
}

async fn unplant(conn: &mut AsyncPgConnection) {
    conn.batch_execute("DROP TRIGGER qa_s12c_def ON qa_s12c_t")
        .await
        .expect("the trigger dropped");
}

async fn stored(conn: &mut AsyncPgConnection) -> i64 {
    t::qa_s12c_t
        .count()
        .get_results::<i64>(conn)
        .await
        .expect("a count")[0]
}

async fn seed(conn: &mut AsyncPgConnection, rows: i32) {
    for id in 1..=rows {
        diesel::insert_into(t::qa_s12c_t)
            .values((t::id.eq(id), t::n.eq(id * 10)))
            .execute(conn)
            .await
            .expect("a seed row");
    }
}

/// `first_row` and `get_result` side by side on one statement (a closure builds the statement afresh: a builder is consumed by its reader).
macro_rules! both {
    ($conn:expr, $ty:ty, $build:expr) => {{
        let by_first_row = $build.first_row::<$ty>($conn).await;
        let by_get_result = $build.get_result::<$ty>($conn).await;
        (by_first_row, by_get_result)
    }};
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_empty_answer_is_not_found_for_every_kind_of_statement_exactly_as_get_result_answers() {
    let (_db, mut conn) = fixture().await;
    seed(&mut conn, 3).await;
    let none = -1;

    // a SELECT of no row
    let (first, got) = both!(
        &mut conn,
        i32,
        t::qa_s12c_t.filter(t::id.eq(none)).select(t::n)
    );
    assert_eq!(first, Err(DieselError::NotFound));
    assert_eq!(first, got, "the same answer as get_result");
    let optional = t::qa_s12c_t
        .filter(t::id.eq(none))
        .select(t::n)
        .first_row::<i32>(&mut conn)
        .await
        .optional();
    assert_eq!(optional, Ok(None), ".optional() of an empty answer is None");

    // an UPDATE that touches nothing (what the compare-and-set of a policy save, a channel update of a missing id answer)
    let (first, got) = both!(
        &mut conn,
        i32,
        diesel::update(t::qa_s12c_t.filter(t::id.eq(none)))
            .set(t::n.eq(1))
            .returning(t::n)
    );
    assert_eq!(first, Err(DieselError::NotFound));
    assert_eq!(first, got);

    // a DELETE that finds nothing (the second of a pair, an id that was never there)
    let (first, got) = both!(
        &mut conn,
        i32,
        diesel::delete(t::qa_s12c_t.filter(t::id.eq(none))).returning(t::n)
    );
    assert_eq!(first, Err(DieselError::NotFound));
    assert_eq!(first, got);
    let optional = diesel::delete(t::qa_s12c_t.filter(t::id.eq(none)))
        .returning(t::n)
        .first_row::<i32>(&mut conn)
        .await
        .optional();
    assert_eq!(optional, Ok(None));

    // an INSERT .. ON CONFLICT DO NOTHING that inserts nothing (the favourite that lost the race)
    let (first, got) = both!(
        &mut conn,
        i32,
        diesel::insert_into(t::qa_s12c_t)
            .values((t::id.eq(1), t::n.eq(99)))
            .on_conflict_do_nothing()
            .returning(t::n)
    );
    assert_eq!(first, Err(DieselError::NotFound));
    assert_eq!(first, got);
    assert_eq!(
        stored(&mut conn).await,
        3,
        "nothing was written by any of them"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_many_row_answer_yields_its_first_row_and_a_multi_row_write_is_complete() {
    let (_db, mut conn) = fixture().await;
    seed(&mut conn, 5).await;

    // an ordered SELECT of five rows: the first, the same as get_result
    let (first, got) = both!(
        &mut conn,
        i32,
        t::qa_s12c_t.order(t::id.desc()).select(t::n)
    );
    assert_eq!(
        first,
        Ok(50),
        "the first row of the answer, not the last and not an error"
    );
    assert_eq!(first, got);

    // an UPDATE of five rows read by `first_row`: one row comes back, and ALL five are written
    let row = diesel::update(t::qa_s12c_t)
        .set(t::n.eq(t::n + 1))
        .returning(t::id)
        .first_row::<i32>(&mut conn)
        .await
        .expect("a row of the update");
    assert!((1..=5).contains(&row), "an id of the table: {row}");
    let incremented = t::qa_s12c_t
        .filter(t::n.eq(t::id * 10 + 1))
        .count()
        .get_results::<i64>(&mut conn)
        .await
        .expect("a count")[0];
    assert_eq!(
        incremented, 5,
        "every row of the statement was written, not only the first"
    );

    // the same through a DELETE: one row back, all gone
    let row = diesel::delete(t::qa_s12c_t)
        .returning(t::id)
        .first_row::<i32>(&mut conn)
        .await
        .expect("a row of the delete");
    assert!((1..=5).contains(&row));
    assert_eq!(stored(&mut conn).await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_autocommit_write_the_server_refuses_at_its_commit_is_an_error_and_stores_nothing() {
    let (_db, mut conn) = fixture().await;
    seed(&mut conn, 2).await;
    plant(&mut conn).await;
    let before = stored(&mut conn).await;
    assert_eq!(before, 2, "the seed was written before the trigger existed");

    // the CONTROL: the premise of the whole slice. get_result takes the first row and drops the stream, so the COMMIT's error is unread
    // and the call answers Ok for a row that is not there (this test is what proves the others can fail)
    let trap = diesel::insert_into(t::qa_s12c_t)
        .values((t::id.eq(100), t::n.eq(1)))
        .returning(t::n)
        .get_result::<i32>(&mut conn)
        .await;
    assert_eq!(
        trap,
        Ok(1),
        "the control: get_result answers Ok for a rolled-back row"
    );

    // first_row: an Err, for an insert, an update (.optional() included: an Err is not a None) and a delete
    let insert = diesel::insert_into(t::qa_s12c_t)
        .values((t::id.eq(101), t::n.eq(1)))
        .returning(t::n)
        .first_row::<i32>(&mut conn)
        .await;
    assert!(
        insert.is_err(),
        "insert answered {insert:?} for a row the server rolled back"
    );
    let update = diesel::update(t::qa_s12c_t.filter(t::id.eq(1)))
        .set(t::n.eq(7))
        .returning(t::n)
        .first_row::<i32>(&mut conn)
        .await
        .optional();
    assert!(update.is_err(), "update.optional() answered {update:?}");
    let delete = diesel::delete(t::qa_s12c_t.filter(t::id.eq(2)))
        .returning(t::n)
        .first_row::<i32>(&mut conn)
        .await
        .optional();
    assert!(delete.is_err(), "delete.optional() answered {delete:?}");
    assert_eq!(
        stored(&mut conn).await,
        before,
        "nothing of the four writes stands"
    );
    let untouched = t::qa_s12c_t
        .filter(t::id.eq(1))
        .select(t::n)
        .first_row::<i32>(&mut conn)
        .await;
    assert_eq!(untouched, Ok(10), "the refused update changed nothing");

    // inside an explicit transaction the COMMIT is a statement of its own: an error too, whichever way the statement is read
    let in_tx = conn
        .transaction::<i32, DieselError, _>(async |tx| {
            diesel::insert_into(t::qa_s12c_t)
                .values((t::id.eq(102), t::n.eq(1)))
                .returning(t::n)
                .first_row::<i32>(tx)
                .await
        })
        .await;
    assert!(in_tx.is_err(), "a transaction answered {in_tx:?}");
    assert_eq!(stored(&mut conn).await, before);

    // the helper is no more than that: with the trigger gone the same statements answer their rows and store them
    unplant(&mut conn).await;
    let insert = diesel::insert_into(t::qa_s12c_t)
        .values((t::id.eq(103), t::n.eq(3)))
        .returning(t::n)
        .first_row::<i32>(&mut conn)
        .await;
    assert_eq!(insert, Ok(3));
    let update = diesel::update(t::qa_s12c_t.filter(t::id.eq(1)))
        .set(t::n.eq(7))
        .returning(t::n)
        .first_row::<i32>(&mut conn)
        .await
        .optional();
    assert_eq!(update, Ok(Some(7)));
    let delete = diesel::delete(t::qa_s12c_t.filter(t::id.eq(103)))
        .returning(t::n)
        .first_row::<i32>(&mut conn)
        .await
        .optional();
    assert_eq!(delete, Ok(Some(3)));
    assert_eq!(
        stored(&mut conn).await,
        before,
        "the insert and its delete cancel out; the update stands"
    );
}
