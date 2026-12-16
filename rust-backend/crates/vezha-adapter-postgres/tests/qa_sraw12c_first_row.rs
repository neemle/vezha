//! VEZHA-29 S-RAW-12c QA: `FirstRow::first_row` against `get_result`, the same statement on the same state, for 0, 1 and 5 rows of the
//! answer, for a SELECT, an UPDATE .. RETURNING, a DELETE .. RETURNING, a multi-row INSERT .. RETURNING and an INSERT .. ON CONFLICT DO
//! NOTHING .. RETURNING, each in AUTOCOMMIT and inside `conn.transaction`: the two answers AND the stored state after them must be equal
//! (the table is TRUNCATEd and re-seeded before each call, so the physical order of the rows, and with it the "first" row of an unordered
//! `RETURNING`, is the same for both readers). Database tier.
mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::prelude::*;
use diesel::result::Error as DieselError;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use vezha_adapter_postgres::call::FirstRow;

diesel::table! {
    qa_s12c_x (id) {
        id -> Int4,
        n -> Int4,
    }
}

use qa_s12c_x::dsl as t;

async fn reseed(conn: &mut AsyncPgConnection, rows: i32) {
    conn.batch_execute("TRUNCATE qa_s12c_x")
        .await
        .expect("truncate");
    for id in 1..=rows {
        diesel::insert_into(t::qa_s12c_x)
            .values((t::id.eq(id), t::n.eq(id * 10)))
            .execute(conn)
            .await
            .expect("a seed row");
    }
}

async fn state(conn: &mut AsyncPgConnection) -> Vec<(i32, i32)> {
    t::qa_s12c_x
        .order(t::id)
        .select((t::id, t::n))
        .get_results::<(i32, i32)>(conn)
        .await
        .expect("the state")
}

type Answer = (Result<i32, DieselError>, Vec<(i32, i32)>);

/// One statement, one reader, one mode: (the answer, the stored state afterwards)
macro_rules! cell {
    ($conn:expr, $rows:expr, $reader:ident, $in_tx:expr, $build:expr) => {{
        reseed($conn, $rows).await;
        let answer: Result<i32, DieselError> = if $in_tx {
            $conn
                .transaction::<_, DieselError, _>(async |tx| Ok($build.$reader::<i32>(tx).await))
                .await
                .expect("the transaction itself commits")
        } else {
            $build.$reader::<i32>($conn).await
        };
        let after = state($conn).await;
        let cell: Answer = (answer, after);
        cell
    }};
}

macro_rules! same {
    ($conn:expr, $rows:expr, $label:expr, $build:expr) => {{
        for in_tx in [false, true] {
            let by_first_row = cell!($conn, $rows, first_row, in_tx, $build);
            let by_get_result = cell!($conn, $rows, get_result, in_tx, $build);
            assert_eq!(
                by_first_row, by_get_result,
                "{} rows={} in_tx={}: first_row and get_result disagree",
                $label, $rows, in_tx
            );
            println!(
                "{} rows={} in_tx={}: {:?}",
                $label, $rows, in_tx, by_first_row.0
            );
        }
    }};
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn first_row_and_get_result_answer_alike_for_0_1_and_5_rows_in_autocommit_and_in_a_transaction()
 {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    conn.batch_execute("CREATE TABLE qa_s12c_x (id INT PRIMARY KEY, n INT NOT NULL DEFAULT 0)")
        .await
        .expect("the table");
    for rows in [0, 1, 5] {
        same!(
            &mut conn,
            rows,
            "select",
            t::qa_s12c_x.order(t::id.desc()).select(t::n)
        );
        same!(
            &mut conn,
            rows,
            "update",
            diesel::update(t::qa_s12c_x)
                .set(t::n.eq(t::n + 1))
                .returning(t::n)
        );
        same!(
            &mut conn,
            rows,
            "delete",
            diesel::delete(t::qa_s12c_x).returning(t::n)
        );
        // a multi-row insert of three NEW rows (ids 101..=103)
        same!(
            &mut conn,
            rows,
            "insert3",
            diesel::insert_into(t::qa_s12c_x)
                .values(&vec![
                    (t::id.eq(101), t::n.eq(1)),
                    (t::id.eq(102), t::n.eq(2)),
                    (t::id.eq(103), t::n.eq(3)),
                ])
                .returning(t::n)
        );
        // an insert of the ids 1..=3, which exist when `rows` >= them: 0, 1 or 3 rows inserted
        same!(
            &mut conn,
            rows,
            "upsert_do_nothing",
            diesel::insert_into(t::qa_s12c_x)
                .values(&vec![
                    (t::id.eq(1), t::n.eq(7)),
                    (t::id.eq(2), t::n.eq(8)),
                    (t::id.eq(3), t::n.eq(9)),
                ])
                .on_conflict_do_nothing()
                .returning(t::n)
        );
    }
}
