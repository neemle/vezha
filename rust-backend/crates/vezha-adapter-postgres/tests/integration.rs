//! VEZHA-35 PG0b: ONE integration test against the disposable Postgres (`VEZHA_TEST_DATABASE_URL`): the pool connects,
//! `SELECT 1`, a `time` / `uuid` / `serde_json` round trip through the column types the schema uses, a transaction
//! rollback and the error mapping on real server errors. Everything runs on temporary tables of one connection
//! (pool size 1): the server and the other tests are untouched.
mod common;

use std::time::Duration;

use common::{NEEDS_DATABASE, config, database_url, pid};
use diesel::prelude::*;
use diesel_async::{AsyncConnection, RunQueryDsl, SimpleAsyncConnection};
use time::OffsetDateTime;
use uuid::Uuid;
use vezha_adapter_postgres::{PgPool, RepoError, TxOptions, Unavailable, set_local_timeouts};

diesel::table! {
    probe (id) {
        id -> Uuid,
        at -> Timestamptz,
        day -> Date,
        doc -> Jsonb,
        note -> Nullable<Text>,
        score -> Double,
        tags -> Array<Text>,
    }
}

diesel::table! {
    probe_child (id) {
        id -> Int4,
        probe_id -> Uuid,
    }
}

#[derive(Debug, PartialEq, Queryable, Selectable, Insertable)]
#[diesel(table_name = probe)]
struct Probe {
    id: Uuid,
    at: OffsetDateTime,
    day: time::Date,
    doc: serde_json::Value,
    note: Option<String>,
    score: f64,
    tags: Vec<String>,
}

const TEMP_SCHEMA: &str = "CREATE TEMP TABLE probe (
        id uuid PRIMARY KEY, at timestamptz NOT NULL, day date NOT NULL, doc jsonb NOT NULL,
        note text, score double precision NOT NULL, tags text[] NOT NULL,
        CONSTRAINT probe_note_key UNIQUE (note));
    CREATE TEMP TABLE probe_child (
        id serial PRIMARY KEY,
        probe_id uuid NOT NULL CONSTRAINT probe_child_probe_fkey REFERENCES probe (id));";

fn sample(note: Option<&str>) -> Probe {
    Probe {
        id: Uuid::new_v4(),
        // microsecond precision is what timestamptz keeps
        at: OffsetDateTime::from_unix_timestamp_nanos(1_780_000_000_123_456_000).unwrap(),
        day: time::Date::from_calendar_date(2026, time::Month::November, 29).unwrap(),
        doc: serde_json::json!({"a": [1, 2.5, null], "b": {"c": "d"}, "e": true}),
        note: note.map(str::to_owned),
        score: 0.1 + 0.2,
        tags: vec!["x".into(), "y z".into()],
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn connect_select_round_trip_rollback_and_error_mapping() {
    let _ = NEEDS_DATABASE;
    // pool size 1: every checkout is the same session, so the temporary tables stay visible
    let mut cfg = config(&database_url(), 1);
    cfg.statement_timeout = Some(Duration::from_secs(20));
    let pool = PgPool::connect(&cfg)
        .await
        .expect("the disposable Postgres is reachable");

    // SELECT 1 through the pool's health check, and the pool holds the connection `connect` opened
    let health = pool.health().await.expect("SELECT 1");
    assert_eq!(health.pool.max_size, 1);
    assert_eq!(health.pool.size, 1);
    assert_eq!(
        pool.connect_attempts(),
        1,
        "connect opened exactly one connection"
    );

    let mut conn = pool.get().await.unwrap();
    conn.batch_execute(TEMP_SCHEMA).await.unwrap();

    // time / uuid / serde_json round trip (and the other column types of the schema: date, text, double, text[])
    let row = sample(Some("first"));
    diesel::insert_into(probe::table)
        .values(&row)
        .execute(&mut *conn)
        .await
        .unwrap();
    let back: Probe = probe::table
        .find(row.id)
        .select(Probe::as_select())
        .first(&mut *conn)
        .await
        .unwrap();
    assert_eq!(back, row);

    // a transaction that is rolled back leaves nothing, one that commits leaves its rows
    let doomed = sample(Some("doomed"));
    let r: Result<(), diesel::result::Error> = conn
        .transaction(async |tx| {
            diesel::insert_into(probe::table)
                .values(&doomed)
                .execute(tx)
                .await?;
            assert_eq!(
                probe::table.count().get_result::<i64>(tx).await?,
                2,
                "visible inside the transaction"
            );
            Err(diesel::result::Error::RollbackTransaction)
        })
        .await;
    assert!(matches!(r, Err(diesel::result::Error::RollbackTransaction)));
    assert_eq!(
        probe::table
            .count()
            .get_result::<i64>(&mut *conn)
            .await
            .unwrap(),
        1,
        "rolled back"
    );
    let kept = sample(Some("kept"));
    conn.transaction(async |tx| {
        set_local_timeouts(tx, TxOptions::default()).await?;
        diesel::insert_into(probe::table)
            .values(&kept)
            .execute(tx)
            .await?;
        Ok::<_, diesel::result::Error>(())
    })
    .await
    .unwrap();
    assert_eq!(
        probe::table
            .count()
            .get_result::<i64>(&mut *conn)
            .await
            .unwrap(),
        2,
        "committed"
    );

    // the error mapping on real server errors
    let dup = sample(Some("first"));
    let e = diesel::insert_into(probe::table)
        .values(&dup)
        .execute(&mut *conn)
        .await
        .unwrap_err();
    assert_eq!(
        RepoError::from(e),
        RepoError::UniqueViolation {
            constraint: Some("probe_note_key".into())
        }
    );
    let e = diesel::insert_into(probe_child::table)
        .values(probe_child::probe_id.eq(Uuid::new_v4()))
        .execute(&mut *conn)
        .await
        .unwrap_err();
    assert_eq!(
        RepoError::from(e),
        RepoError::ForeignKeyViolation {
            constraint: Some("probe_child_probe_fkey".into())
        }
    );
    // the DSL will not build a NULL into a NOT NULL column, so the 23502 comes from a typed raw statement (test code)
    let e = diesel::sql_query("UPDATE probe SET day = NULL WHERE id = $1")
        .bind::<diesel::sql_types::Uuid, _>(row.id)
        .execute(&mut *conn)
        .await
        .unwrap_err();
    assert_eq!(
        RepoError::from(e),
        RepoError::NotNullViolation {
            column: Some("day".into())
        }
    );
    let e = probe::table
        .find(Uuid::new_v4())
        .select(Probe::as_select())
        .first(&mut *conn)
        .await
        .unwrap_err();
    assert_eq!(RepoError::from(e), RepoError::NotFound);

    // a statement that the server cancels (57014)
    let e = conn
        .transaction(async |tx| {
            set_local_timeouts(
                tx,
                TxOptions {
                    statement_timeout: Duration::from_millis(100),
                    ..TxOptions::default()
                },
            )
            .await?;
            diesel::select(common::pg_sleep(2.0)).execute(tx).await?;
            Ok::<_, diesel::result::Error>(())
        })
        .await
        .unwrap_err();
    assert_eq!(RepoError::from(e), RepoError::Timeout);

    // a connection that the server terminates under the next statement: Unavailable(Closed), and the pool replaces it
    let victim = pid(&mut conn).await;
    drop(conn);
    let admin = PgPool::build(&config(&database_url(), 1)).unwrap();
    {
        let mut admin = admin.get().await.unwrap();
        diesel::select(pg_terminate_backend(victim))
            .get_result::<bool>(&mut *admin)
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    // the recycle check finds the terminated connection and the caller gets a fresh one: the pool heals itself
    let mut again = pool.get().await.unwrap();
    assert_ne!(pid(&mut again).await, victim);
    // the same termination seen from the statement that runs on it
    let victim = pid(&mut again).await;
    {
        let mut admin = admin.get().await.unwrap();
        diesel::select(pg_terminate_backend(victim))
            .get_result::<bool>(&mut *admin)
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let e = diesel::select(common::pg_sleep(0.0))
        .execute(&mut *again)
        .await
        .unwrap_err();
    assert_eq!(
        RepoError::from(e),
        RepoError::Unavailable(Unavailable::Closed)
    );
    again.condemn();
    drop(again);
    assert_eq!(pool.stats().size, 0);
}

diesel::define_sql_function! { fn pg_terminate_backend(pid: diesel::sql_types::Integer) -> diesel::sql_types::Bool; }
