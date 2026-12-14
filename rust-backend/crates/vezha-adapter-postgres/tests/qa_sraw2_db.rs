//! VEZHA-29 S-RAW-2 QA, database tier: what the declarations do on a REAL server where the developer's tests were silent. Every
//! test is written with the DSL and the declared functions; the only statement text is ONE `batch_execute` (the partition of
//! the key-less metrics table).
//!
//! * the three hand-patched array columns against rows that carry a NULL ELEMENT (`Array<Text>` versus
//!   `Array<Nullable<Text>>`);
//! * what the diesel-only key of `metric_samples` does to the statements diesel generates (`find`, `on_conflict`,
//!   `Identifiable`, `AsChangeset`), and the generated 9th column of `metric_samples_1m`;
//! * every declared function with its NULL and boundary behaviour, read back as the declared Rust type;
//! * the S-RAW-5 shapes (`CASE WHEN pg_input_is_valid(..) THEN ..::jsonb END`) over real rows, valid, invalid and NULL;
//! * the nested `FOR UPDATE` without `SKIP LOCKED`, under contention, with two connections (decided by the server's
//!   `lock_timeout` error, not by a wall-clock threshold of the test).
mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::dsl::case_when;
use diesel::prelude::*;
use diesel::sql_types::{
    BigInt, Bool, Double, Integer, Interval, Jsonb, Nullable, Text, Timestamptz,
};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use serde_json::{Value, json};
use time::{Date, Month, OffsetDateTime};
use uuid::Uuid;
use vezha_adapter_postgres::functions::{
    RegexExpressionMethods, Returned, TextToJsonbMethods, char_length, current_setting,
    current_setting_missing_ok, date_bin, date_trunc, gen_random_uuid, greatest, hashtext,
    hashtextextended, jsonb_typeof, least, left, nullif, pg_advisory_lock, pg_advisory_unlock,
    pg_advisory_xact_lock, pg_database_size, pg_input_is_valid, pg_total_relation_size,
    pg_try_advisory_lock, pg_try_advisory_xact_lock, set_config, to_regclass,
};
use vezha_adapter_postgres::schema::{
    app_users, clusters, email_verification_sends, incidents, metric_samples, metric_samples_1m,
    servers,
};

type Failure = diesel::result::Error;
/// The eight columns `metric_samples_1m` has in every form, in the order of the declaration.
type Row1mShared = (OffsetDateTime, String, String, String, f64, f64, f64, i64);
/// All nine: the eight and `labels_key` (the partitioned form only).
type Row1m = (
    OffsetDateTime,
    String,
    String,
    String,
    f64,
    f64,
    f64,
    i64,
    String,
);

fn instant(day: u8, hour: u8, minute: u8) -> OffsetDateTime {
    Date::from_calendar_date(2026, Month::March, day)
        .unwrap()
        .with_hms(hour, minute, 0)
        .unwrap()
        .assume_utc()
}

async fn seed_cluster(conn: &mut AsyncPgConnection, tag: &str) -> (Uuid, Uuid) {
    let (user, cluster) = (Uuid::new_v4(), Uuid::new_v4());
    diesel::insert_into(app_users::table)
        .values((
            app_users::id.eq(user),
            app_users::email.eq(format!("{tag}-{user}@example.test")),
            app_users::password.eq("x"),
            app_users::name.eq(tag),
        ))
        .execute(conn)
        .await
        .unwrap();
    diesel::insert_into(clusters::table)
        .values((
            clusters::id.eq(cluster),
            clusters::owner_id.eq(user),
            clusters::name.eq(tag),
            clusters::offline_threshold_seconds.eq(120),
        ))
        .execute(conn)
        .await
        .unwrap();
    (user, cluster)
}

async fn seed_server(conn: &mut AsyncPgConnection, cluster: Uuid, name: &str) -> Uuid {
    let id = Uuid::new_v4();
    diesel::insert_into(servers::table)
        .values((
            servers::id.eq(id),
            servers::cluster_id.eq(cluster),
            servers::name.eq(name),
            servers::created_at.eq(instant(1, 0, 0)),
        ))
        .execute(conn)
        .await
        .unwrap();
    id
}

// ---------------------------------------------------------------------------------------------------------------
// 1. the array columns: Array<Text> against a NULL element
// ---------------------------------------------------------------------------------------------------------------

// The same two tables as `schema.rs` declares them, with the element type the GENERATOR would write (`Array<Nullable<..>>`):
// the way to put a NULL element into the column, and the reading that tolerates one.
diesel::table! {
    #[sql_name = "servers"]
    servers_n (id) {
        id -> Uuid,
        agent_capabilities -> Array<Nullable<Text>>,
    }
}
diesel::table! {
    #[sql_name = "servers"]
    servers_nn (id) {
        id -> Uuid,
        agent_capabilities -> Nullable<Array<Text>>,
    }
}
diesel::table! {
    #[sql_name = "email_verification_sends"]
    sends_n (address_hash) {
        address_hash -> Text,
        sent_at -> Array<Nullable<Timestamptz>>,
        last_sent_at -> Timestamptz,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_array_column_with_a_null_element_is_an_error_for_the_declared_array_text_and_readable_as_nullable()
 {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let (_, cluster) = seed_cluster(&mut conn, "arr").await;
    let server = seed_server(&mut conn, cluster, "s1").await;

    // the declared form writes and reads the rows the application makes: empty, and with elements
    diesel::update(servers::table.find(server))
        .set(servers::agent_capabilities.eq(vec!["mcp_fs_v1".to_string(), "gui".to_string()]))
        .execute(&mut conn)
        .await
        .unwrap();
    let plain: Vec<String> = servers::table
        .find(server)
        .select(servers::agent_capabilities)
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(plain, ["mcp_fs_v1", "gui"]);

    // a row with a NULL element: the server accepts it (the column has no CHECK against it)
    diesel::update(servers_n::table.find(server))
        .set(servers_n::agent_capabilities.eq(vec![
            Some("a".to_string()),
            None,
            Some("b".to_string()),
        ]))
        .execute(&mut conn)
        .await
        .expect("the baseline has no constraint against a NULL element of text[]");

    // ... which the DECLARED Array<Text> cannot read: a decode error naming the NULL, not a wrong value
    let declared = servers::table
        .find(server)
        .select(servers::agent_capabilities)
        .get_result::<Vec<String>>(&mut conn)
        .await;
    let message = declared
        .expect_err("Array<Text> cannot hold a NULL element")
        .to_string();
    assert!(message.to_lowercase().contains("null"), "{message}");

    // ... and the Array<Nullable<Text>> reading is total
    let nullable: Vec<Option<String>> = servers_n::table
        .find(server)
        .select(servers_n::agent_capabilities)
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(
        nullable,
        [Some("a".to_string()), None, Some("b".to_string())]
    );

    // the whole column cannot be NULL (the declared type is not Nullable<Array<..>> and the column is NOT NULL)
    let cleared = diesel::update(servers_nn::table.find(server))
        .set(servers_nn::agent_capabilities.eq(None::<Vec<String>>))
        .execute(&mut conn)
        .await;
    assert!(
        cleared.is_err(),
        "agent_capabilities is NOT NULL, so Array<Text> (not Nullable) is the right outer nullability"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_timestamp_array_of_the_mail_guard_reads_empty_and_filled_and_fails_on_a_null_element()
{
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;

    // declared form: an empty array and a filled one
    for (hash, times) in [
        ("h-empty", vec![]),
        ("h-two", vec![instant(2, 1, 0), instant(2, 2, 0)]),
    ] {
        diesel::insert_into(email_verification_sends::table)
            .values((
                email_verification_sends::address_hash.eq(hash),
                email_verification_sends::sent_at.eq(times),
                email_verification_sends::last_sent_at.eq(instant(2, 2, 0)),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    let read: Vec<(String, Vec<OffsetDateTime>)> = email_verification_sends::table
        .order(email_verification_sends::address_hash)
        .select((
            email_verification_sends::address_hash,
            email_verification_sends::sent_at,
        ))
        .load(&mut conn)
        .await
        .unwrap();
    assert_eq!(read[0], ("h-empty".to_string(), vec![]));
    assert_eq!(read[1].1.len(), 2);

    // a NULL element: written through the nullable twin, unreadable through the declared type, readable through the twin
    diesel::insert_into(sends_n::table)
        .values((
            sends_n::address_hash.eq("h-null"),
            sends_n::sent_at.eq(vec![Some(instant(2, 3, 0)), None]),
            sends_n::last_sent_at.eq(instant(2, 3, 0)),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    let declared = email_verification_sends::table
        .find("h-null")
        .select(email_verification_sends::sent_at)
        .get_result::<Vec<OffsetDateTime>>(&mut conn)
        .await;
    assert!(
        declared.is_err(),
        "Array<Timestamptz> cannot hold a NULL element"
    );
    let twin: Vec<Option<OffsetDateTime>> = sends_n::table
        .find("h-null")
        .select(sends_n::sent_at)
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(twin, [Some(instant(2, 3, 0)), None]);
}

// ---------------------------------------------------------------------------------------------------------------
// 2. metric_samples (no key in the database) and metric_samples_1m (a generated key column)
// ---------------------------------------------------------------------------------------------------------------

diesel::table! {
    // the table of the baseline form (`PARTITIONED_METRICS_SCHEMA_SQL`) without any declared key but the whole row: used to
    // count rows without going through the declared (fake) key
    #[sql_name = "metric_samples"]
    samples_all (server_id, metric_key, recorded_at, labels_json) {
        server_id -> Text,
        metric_key -> Text,
        metric_value -> Double,
        recorded_at -> Timestamptz,
        labels_json -> Text,
    }
}

/// The key `metric_samples` declares, as an identifiable value (what `diesel::update(&row)` and `delete(&row)` read).
#[derive(Identifiable, Clone)]
#[diesel(table_name = metric_samples)]
#[diesel(primary_key(server_id, metric_key, recorded_at, labels_json))]
struct SampleKey {
    server_id: String,
    metric_key: String,
    recorded_at: OffsetDateTime,
    labels_json: String,
}

#[derive(AsChangeset)]
#[diesel(table_name = metric_samples)]
struct Rehome {
    server_id: String,
    metric_value: f64,
}

/// A metrics database in the partitioned form of VEZHA-31 (the application's own constant) with one partition for every
/// instant, so the table is writable: the only statement text of this file.
async fn metrics_database() -> (FavoritesDb, AsyncPgConnection) {
    let db = FavoritesDb::create_with_metrics().await;
    let mut conn = db.connection().await;
    conn.batch_execute(
        "CREATE TABLE qa_all_time PARTITION OF metric_samples FOR VALUES FROM ('2000-01-01') TO ('2100-01-01'); \
         CREATE TABLE qa_all_buckets PARTITION OF metric_samples_1m FOR VALUES FROM ('2000-01-01') TO ('2100-01-01')",
    )
    .await
    .expect("a partition for every instant");
    (db, conn)
}

fn key() -> SampleKey {
    SampleKey {
        server_id: "s1".into(),
        metric_key: "cpu".into(),
        recorded_at: instant(3, 10, 0),
        labels_json: String::new(),
    }
}

async fn put_sample(conn: &mut AsyncPgConnection, key: &SampleKey, value: f64) {
    diesel::insert_into(metric_samples::table)
        .values((
            metric_samples::server_id.eq(&key.server_id),
            metric_samples::metric_key.eq(&key.metric_key),
            metric_samples::metric_value.eq(value),
            metric_samples::recorded_at.eq(key.recorded_at),
            metric_samples::labels_json.eq(&key.labels_json),
        ))
        .execute(conn)
        .await
        .unwrap();
}

async fn rows(conn: &mut AsyncPgConnection) -> Vec<(String, f64)> {
    samples_all::table
        .order(samples_all::metric_value)
        .select((samples_all::server_id, samples_all::metric_value))
        .load(conn)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_diesel_only_key_of_metric_samples_is_a_filter_not_a_guarantee() {
    let _ = NEEDS_DATABASE;
    let (_db, mut conn) = metrics_database().await;
    let k = key();
    put_sample(&mut conn, &k, 1.0).await;
    put_sample(&mut conn, &k, 2.0).await;
    put_sample(&mut conn, &k, 3.0).await;
    assert_eq!(
        rows(&mut conn).await.len(),
        3,
        "the database holds three rows of one key"
    );

    // `find(key)` is `WHERE all four columns equal`: it returns the three rows, it is not a unique lookup
    let found: Vec<f64> = metric_samples::table
        .find((&k.server_id, &k.metric_key, k.recorded_at, &k.labels_json))
        .select(metric_samples::metric_value)
        .order(metric_samples::metric_value)
        .load(&mut conn)
        .await
        .unwrap();
    assert_eq!(found, [1.0, 2.0, 3.0]);
    // `get_result` of the same does not complain about the duplicates either: it reads the first row
    let first: f64 = metric_samples::table
        .find((&k.server_id, &k.metric_key, k.recorded_at, &k.labels_json))
        .select(metric_samples::metric_value)
        .get_result(&mut conn)
        .await
        .unwrap();
    assert!([1.0, 2.0, 3.0].contains(&first));

    // `update(&identifiable)` and `delete(&identifiable)` act on EVERY row of the key
    let changed = diesel::update(&k)
        .set(metric_samples::metric_value.eq(9.0))
        .execute(&mut conn)
        .await
        .unwrap();
    assert_eq!(
        changed, 3,
        "an identifiable update of a key-less table is a multi-row update"
    );

    // an AsChangeset derive does NOT skip a field because the table!'s declared key names it (only a field called `id`, or
    // the `primary_key(..)` attribute, is skipped): the SET names the declared key column
    let sql = diesel::debug_query::<diesel::pg::Pg, _>(&diesel::update(metric_samples::table).set(
        &Rehome {
            server_id: "s2".into(),
            metric_value: 5.0,
        },
    ))
    .to_string();
    assert!(
        sql.contains("\"server_id\" = $1") && sql.contains("\"metric_value\" = $2"),
        "{sql}"
    );
    let moved = diesel::update(metric_samples::table.filter(metric_samples::server_id.eq("s1")))
        .set(&Rehome {
            server_id: "s2".into(),
            metric_value: 5.0,
        })
        .execute(&mut conn)
        .await
        .unwrap();
    assert_eq!(moved, 3);
    assert_eq!(
        rows(&mut conn).await,
        [
            ("s2".to_string(), 5.0),
            ("s2".to_string(), 5.0),
            ("s2".to_string(), 5.0)
        ]
    );

    let gone = diesel::delete(&SampleKey {
        server_id: "s2".into(),
        ..k.clone()
    })
    .execute(&mut conn)
    .await
    .unwrap();
    assert_eq!(gone, 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_upsert_on_the_fake_key_of_metric_samples_is_a_server_error_and_do_nothing_does_not_dedupe()
 {
    let _ = NEEDS_DATABASE;
    let (_db, mut conn) = metrics_database().await;
    let k = key();
    put_sample(&mut conn, &k, 1.0).await;

    macro_rules! row {
        () => {
            (
                metric_samples::server_id.eq(&k.server_id),
                metric_samples::metric_key.eq(&k.metric_key),
                metric_samples::metric_value.eq(2.0),
                metric_samples::recorded_at.eq(k.recorded_at),
                metric_samples::labels_json.eq(&k.labels_json),
            )
        };
    }
    // it COMPILES (the declared key is a valid conflict target for diesel) and the server refuses it: there is no such
    // constraint. A loud runtime error, never a silent wrong write.
    let refused = diesel::insert_into(metric_samples::table)
        .values(row!())
        .on_conflict((
            metric_samples::server_id,
            metric_samples::metric_key,
            metric_samples::recorded_at,
            metric_samples::labels_json,
        ))
        .do_update()
        .set(metric_samples::metric_value.eq(2.0))
        .execute(&mut conn)
        .await
        .expect_err("no unique constraint matches the conflict target of a key-less table");
    assert!(
        refused
            .to_string()
            .contains("no unique or exclusion constraint"),
        "{refused}"
    );

    // `ON CONFLICT DO NOTHING` with no target compiles AND runs, and dedupes nothing (nothing can conflict)
    let inserted = diesel::insert_into(metric_samples::table)
        .values(row!())
        .on_conflict_do_nothing()
        .execute(&mut conn)
        .await
        .unwrap();
    assert_eq!(inserted, 1);
    assert_eq!(
        rows(&mut conn).await.len(),
        2,
        "two rows of one key: DO NOTHING is not idempotence here"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_ninth_column_of_metric_samples_1m_is_generated_and_is_the_conflict_key_of_the_partitioned_form()
 {
    // (S-RAW-2b: the nine-column declaration is `schema_partitioned`'s; the one imported above is the eight-column read table)
    use vezha_adapter_postgres::schema_partitioned::metric_samples_1m;
    let _ = NEEDS_DATABASE;
    let (_db, mut conn) = metrics_database().await;

    // the eight columns every form has: an insert and an upsert on the real primary key (the partitioned form has one)
    let bucket = instant(3, 10, 0);
    macro_rules! eight {
        ($($extra:expr),*) => {
            (
                metric_samples_1m::bucket.eq(bucket),
                metric_samples_1m::server_id.eq("s1"),
                metric_samples_1m::metric_key.eq("cpu"),
                metric_samples_1m::labels_json.eq(""),
                metric_samples_1m::avg_val.eq(1.0),
                metric_samples_1m::min_val.eq(0.5),
                metric_samples_1m::max_val.eq(2.0),
                metric_samples_1m::sample_count.eq(3_i64)
                $(, $extra)*
            )
        };
    }
    diesel::insert_into(metric_samples_1m::table)
        .values(eight!())
        .execute(&mut conn)
        .await
        .expect("an insert that names the eight shared columns works (labels_key is generated)");
    let upsert = diesel::insert_into(metric_samples_1m::table)
        .values(eight!())
        .on_conflict((
            metric_samples_1m::server_id,
            metric_samples_1m::bucket,
            metric_samples_1m::metric_key,
            metric_samples_1m::labels_key,
        ))
        .do_update()
        .set(metric_samples_1m::sample_count.eq(metric_samples_1m::sample_count + 1_i64))
        .execute(&mut conn)
        .await
        .unwrap();
    assert_eq!(upsert, 1);

    // reading all nine, the default `table.load()`: the ninth is a 64-character hex text
    let all: Vec<Row1m> = metric_samples_1m::table.load(&mut conn).await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].7, 4, "the upsert added one to the sample count");
    assert_eq!(
        all[0].8.len(),
        64,
        "labels_key is the SHA-256 of labels_json as lower-case hex"
    );

    // writing the ninth column is refused: a struct that mirrors the declaration (an `Insertable` of all nine) cannot insert
    let refused = diesel::insert_into(metric_samples_1m::table)
        .values(eight!(metric_samples_1m::labels_key.eq("k")))
        .execute(&mut conn)
        .await;
    assert!(
        refused.is_err(),
        "labels_key is GENERATED ALWAYS: an INSERT that names it fails"
    );
}

/// The text of `METRICS_SCHEMA_SQL` (the TimescaleDB form the production metrics database carries), read from the backend's
/// source the way `favorites_db` reads the other two constants.
fn timescale_metrics_schema_sql() -> &'static str {
    const SOURCE: &str = include_str!("../../vezha-backend/src/bootstrap/schema.rs");
    let at = SOURCE
        .find("const METRICS_SCHEMA_SQL")
        .expect("the metrics constant");
    let rest = &SOURCE[at..];
    let start = rest.find("r#\"").expect("a raw string") + 3;
    let end = rest[start..]
        .find("\"#;")
        .expect("the end of the raw string");
    &rest[start..start + end]
}

/// The admin URL of a TimescaleDB server, when the test is run against one: `QASRAW2_TIMESCALE_URL` (a disposable server with
/// the `timescaledb` extension, same rule as `VEZHA_TEST_DATABASE_URL`). Without it the two tests below say so and return: the
/// disposable server of the tier has no extension, and the live form of `metric_samples_1m` is a continuous aggregate.
fn timescale_url() -> Option<String> {
    let url = std::env::var("QASRAW2_TIMESCALE_URL").ok();
    if url.is_none() {
        eprintln!(
            "QASRAW2_TIMESCALE_URL is not set: the TimescaleDB form of the metrics tables was NOT exercised"
        );
    }
    url
}

async fn timescale_database(admin_url: &str) -> (AsyncPgConnection, String) {
    let name = format!("qa_sraw2_ts_{}", Uuid::new_v4().simple());
    let mut admin = AsyncPgConnection::establish(admin_url)
        .await
        .expect("the timescale admin connection");
    admin
        .batch_execute(&format!("CREATE DATABASE {name}"))
        .await
        .unwrap();
    let url = common::favorites_db::url_for_database(admin_url, &name);
    let mut conn = AsyncPgConnection::establish(&url).await.unwrap();
    conn.batch_execute("CREATE EXTENSION IF NOT EXISTS timescaledb")
        .await
        .unwrap();
    conn.batch_execute(timescale_metrics_schema_sql())
        .await
        .expect("the production metrics schema applies");
    (conn, name)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn on_a_timescaledb_server_the_declared_ninth_column_of_metric_samples_1m_does_not_exist() {
    let _ = NEEDS_DATABASE;
    let Some(admin_url) = timescale_url() else {
        return;
    };
    let (mut conn, _name) = timescale_database(&admin_url).await;

    // the eight shared columns, selected by name, read fine from the continuous aggregate
    let eight: Vec<Row1mShared> = metric_samples_1m::table
        .select((
            metric_samples_1m::bucket,
            metric_samples_1m::server_id,
            metric_samples_1m::metric_key,
            metric_samples_1m::labels_json,
            metric_samples_1m::avg_val,
            metric_samples_1m::min_val,
            metric_samples_1m::max_val,
            metric_samples_1m::sample_count,
        ))
        .load(&mut conn)
        .await
        .expect("the eight shared columns exist in the aggregate");
    assert!(eight.is_empty());

    // S-RAW-2b: the READ table has no ninth column, so its DEFAULT select (`table.load()`) is a read of the aggregate as it is
    let all: Vec<Row1mShared> = metric_samples_1m::table
        .load(&mut conn)
        .await
        .expect("the read table's default select names only the eight columns of the aggregate");
    assert!(all.is_empty());

    // the DEFAULT select of the nine-column declaration (`table.load()`, `table.select(all_columns)`) names `labels_key`: an error on the
    // live aggregate, at run time, with a perfectly compiling statement: that is why it is a table of its own, for S-RAW-16 only
    use vezha_adapter_postgres::schema_partitioned::metric_samples_1m as nine;
    let all = nine::table
        .load::<Row1m>(&mut conn)
        .await
        .expect_err("labels_key does not exist in the TimescaleDB aggregate");
    assert!(all.to_string().contains("labels_key"), "{all}");
    let find = nine::table
        .find(("s1", instant(3, 10, 0), "cpu", "k"))
        .select(nine::sample_count)
        .get_result::<i64>(&mut conn)
        .await
        .expect_err("`find` on the nine-column key names labels_key");
    assert!(find.to_string().contains("labels_key"), "{find}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn on_a_timescaledb_server_metric_samples_is_a_key_less_hypertable_like_the_partitioned_table()
 {
    let _ = NEEDS_DATABASE;
    let Some(admin_url) = timescale_url() else {
        return;
    };
    let (mut conn, _name) = timescale_database(&admin_url).await;
    let k = key();
    put_sample(&mut conn, &k, 1.0).await;
    put_sample(&mut conn, &k, 2.0).await;
    assert_eq!(rows(&mut conn).await.len(), 2);
    let refused = diesel::insert_into(metric_samples::table)
        .values((
            metric_samples::server_id.eq("s1"),
            metric_samples::metric_key.eq("cpu"),
            metric_samples::metric_value.eq(3.0),
            metric_samples::recorded_at.eq(k.recorded_at),
            metric_samples::labels_json.eq(""),
        ))
        .on_conflict((
            metric_samples::server_id,
            metric_samples::metric_key,
            metric_samples::recorded_at,
            metric_samples::labels_json,
        ))
        .do_update()
        .set(metric_samples::metric_value.eq(3.0))
        .execute(&mut conn)
        .await;
    assert!(
        refused.is_err(),
        "the hypertable has no unique constraint either"
    );
}

// ---------------------------------------------------------------------------------------------------------------
// 3. every declared function: NULL behaviour and boundaries, read back as the declared Rust type
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_hash_functions_are_stable_and_hashtext_widens_with_its_sign() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    // the values the server answered for these inputs (PostgreSQL pins them: hash partitioning depends on them)
    let (wide, narrow, other_seed): (i64, i32, i64) = diesel::select((
        hashtextextended("abc", 0_i64),
        hashtext("abc"),
        hashtextextended("abc", 1_i64),
    ))
    .get_result(&mut conn)
    .await
    .unwrap();
    assert_eq!(wide, -6_747_756_470_228_489_321);
    assert_eq!(narrow, -785_388_649);
    assert_eq!(other_seed, 2_125_675_926_272_891_485);
    // the cast the lock key needs keeps the sign (a negative key is a legal advisory-lock key)
    let widened: i64 = diesel::select(hashtext("abc").cast::<BigInt>())
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(widened, i64::from(narrow));
    // the empty text and a multi-byte text hash without error
    let _: (i64, i64) =
        diesel::select((hashtextextended("", 0_i64), hashtextextended("żółw", 0_i64)))
            .get_result(&mut conn)
            .await
            .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn session_locks_stack_and_share_a_key_space_with_the_transaction_locks() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (mut a, mut b) = (db.connection().await, db.connection().await);
    let key = hashtext_key(&mut a, "qa-sraw2-session").await;

    diesel::select(pg_advisory_lock(key))
        .get_result::<Returned>(&mut a)
        .await
        .unwrap();
    diesel::select(pg_advisory_lock(key))
        .get_result::<Returned>(&mut a)
        .await
        .unwrap();
    assert!(!try_lock(&mut b, key).await, "held by a");
    assert!(
        unlock(&mut a, key).await,
        "the first unlock releases one of the two holds"
    );
    assert!(!try_lock(&mut b, key).await, "one hold is left");
    // a transaction lock on the same key is refused to b as well (one key space)
    let xact = b
        .transaction::<bool, Failure, _>(async |tx: &mut AsyncPgConnection| {
            diesel::select(pg_try_advisory_xact_lock(key))
                .get_result::<bool>(tx)
                .await
        })
        .await
        .unwrap();
    assert!(
        !xact,
        "a session lock excludes a transaction lock of the same key"
    );
    assert!(unlock(&mut a, key).await);
    assert!(
        !unlock(&mut a, key).await,
        "a third unlock: nothing held, false (and a server warning, not an error)"
    );
    assert!(try_lock(&mut b, key).await);
    assert!(unlock(&mut b, key).await);
}

async fn hashtext_key(conn: &mut AsyncPgConnection, name: &str) -> i64 {
    diesel::select(hashtextextended(name, 0_i64))
        .get_result(conn)
        .await
        .unwrap()
}

async fn try_lock(conn: &mut AsyncPgConnection, key: i64) -> bool {
    diesel::select(pg_try_advisory_lock(key))
        .get_result(conn)
        .await
        .unwrap()
}

async fn unlock(conn: &mut AsyncPgConnection, key: i64) -> bool {
    diesel::select(pg_advisory_unlock(key))
        .get_result(conn)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_blocking_transaction_lock_waits_for_the_holder_and_both_void_functions_decode() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (mut a, mut b) = (db.connection().await, db.connection().await);
    let key = hashtext_key(&mut a, "qa-sraw2-blocking").await;
    // `a` holds the transaction lock; `b` asks for the blocking form under a lock_timeout of 300 ms: the server cancels it
    // with 55P03 (the wait is real), then `a` commits and the same call is granted at once
    let outcome = a
        .transaction::<Result<(), String>, Failure, _>(async |tx: &mut AsyncPgConnection| {
            diesel::select(pg_advisory_xact_lock(key))
                .get_result::<Returned>(tx)
                .await?;
            let denied = b
                .transaction::<(), Failure, _>(async |btx: &mut AsyncPgConnection| {
                    diesel::select(set_config("lock_timeout", "300ms", true))
                        .get_result::<String>(btx)
                        .await?;
                    diesel::select(pg_advisory_xact_lock(key))
                        .get_result::<Returned>(btx)
                        .await?;
                    Ok(())
                })
                .await;
            Ok(denied.map_err(|e| e.to_string()))
        })
        .await
        .unwrap();
    let outcome =
        outcome.expect_err("the second blocking lock waits and is cancelled by the lock timeout");
    assert!(outcome.contains("lock timeout"), "{outcome}");
    b.transaction::<(), Failure, _>(async |btx: &mut AsyncPgConnection| {
        diesel::select(pg_advisory_xact_lock(key))
            .get_result::<Returned>(btx)
            .await?;
        Ok(())
    })
    .await
    .expect("the lock was released by the commit");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn settings_functions_missing_names_and_the_empty_string_a_finished_local_setting_leaves() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;

    let version: String = diesel::select(current_setting("server_version_num"))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert!(
        version.parse::<u32>().unwrap() >= 160_000,
        "pg_input_is_valid needs 16: {version}"
    );
    let unknown = diesel::select(current_setting("vezha.qa_never_set"))
        .get_result::<String>(&mut conn)
        .await;
    assert!(
        unknown.is_err(),
        "an unknown name is an ERROR without missing_ok"
    );
    let missing: Option<String> =
        diesel::select(current_setting_missing_ok("vezha.qa_never_set", true))
            .get_result(&mut conn)
            .await
            .unwrap();
    assert_eq!(missing, None);
    // missing_ok = false is the strict form again
    let strict = diesel::select(current_setting_missing_ok("vezha.qa_never_set", false))
        .get_result::<Option<String>>(&mut conn)
        .await;
    assert!(strict.is_err());

    // a transaction-local custom setting: seen inside, and AFTER the commit `missing_ok` answers the EMPTY STRING, not NULL
    // (the placeholder stays in the session): a reader of a custom setting must treat '' as unset
    let inside = conn
        .transaction::<(String, Option<String>), Failure, _>(async |tx: &mut AsyncPgConnection| {
            let set = diesel::select(set_config("vezha.qa_local", "x", true))
                .get_result::<String>(tx)
                .await?;
            let seen = diesel::select(current_setting_missing_ok("vezha.qa_local", true))
                .get_result::<Option<String>>(tx)
                .await?;
            Ok((set, seen))
        })
        .await
        .unwrap();
    assert_eq!(inside, ("x".to_string(), Some("x".to_string())));
    let after: Option<String> = diesel::select(current_setting_missing_ok("vezha.qa_local", true))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(
        after,
        Some(String::new()),
        "the finished local setting is '' (not NULL) in this session"
    );

    // a built-in setting set locally goes back to its value at the end
    let timeout_inside = conn
        .transaction::<String, Failure, _>(async |tx: &mut AsyncPgConnection| {
            diesel::select(set_config("statement_timeout", "5s", true))
                .get_result::<String>(tx)
                .await?;
            diesel::select(current_setting("statement_timeout"))
                .get_result::<String>(tx)
                .await
        })
        .await
        .unwrap();
    assert_eq!(timeout_inside, "5s");
    let timeout_after: String = diesel::select(current_setting("statement_timeout"))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(timeout_after, "0");
    // an invalid value is an error
    assert!(
        diesel::select(set_config("statement_timeout", "soon", true))
            .get_result::<String>(&mut conn)
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn to_regclass_folds_case_returns_null_for_a_missing_or_malformed_name_and_has_no_error_path()
{
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let mut look = async |name: &str| -> Option<u32> {
        diesel::select(to_regclass(name))
            .get_result(&mut conn)
            .await
            .unwrap()
    };
    assert!(look("servers").await.is_some());
    assert!(look("public.servers").await.is_some());
    assert_eq!(
        look("SERVERS").await,
        look("servers").await,
        "an unquoted name is folded to lower case"
    );
    assert_eq!(look("\"SERVERS\"").await, None, "a quoted name is exact");
    assert_eq!(look("nope").await, None);
    assert_eq!(
        look("nope.servers").await,
        None,
        "an unknown schema is NULL, not an error"
    );
    assert_eq!(
        look("bad name").await,
        None,
        "a malformed name is NULL, not an error"
    );
    assert_eq!(look("").await, None);
    // the oid is the one pg_class has: the join the catalogue slices need
    use vezha_adapter_postgres::catalog::pg_class;
    let named: String = pg_class::table
        .filter(pg_class::oid.nullable().eq(to_regclass("public.servers")))
        .select(pg_class::relname)
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(named, "servers");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn gen_random_uuid_is_usable_as_an_insert_value_and_pg_input_is_valid_tells_valid_from_invalid_json()
 {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    // the server-side id of an inserted row (no Rust uuid)
    let id: Uuid = diesel::insert_into(app_users::table)
        .values((
            app_users::id.eq(gen_random_uuid()),
            app_users::email.eq("gen@example.test"),
            app_users::password.eq("x"),
            app_users::name.eq("gen"),
        ))
        .returning(app_users::id)
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(id.get_version_num(), 4);

    for (text, valid) in [
        ("{}", true),
        ("[]", true),
        ("null", true),
        ("\"s\"", true),
        ("1", true),
        ("{", false),
        ("", false),
        ("not json", false),
        ("{'a':1}", false),
        ("{\"a\":1,}", false),
    ] {
        let got: Option<bool> = diesel::select(pg_input_is_valid(
            text.into_sql::<Nullable<Text>>(),
            "jsonb",
        ))
        .get_result(&mut conn)
        .await
        .unwrap();
        assert_eq!(got, Some(valid), "{text:?}");
    }
    // an unknown TYPE NAME is an error of the statement, not false: the second argument is a constant of the code
    let bad = diesel::select(pg_input_is_valid(
        Some("{}").into_sql::<Nullable<Text>>(),
        "no_such_type",
    ))
    .get_result::<Option<bool>>(&mut conn)
    .await;
    assert!(bad.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn nullif_greatest_and_least_follow_the_nulls_of_the_server() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;

    // nullif over the types the statements use
    let (t, i, b, ts): (
        Option<String>,
        Option<i32>,
        Option<i64>,
        Option<OffsetDateTime>,
    ) = diesel::select((
        nullif(Some("").into_sql::<Nullable<Text>>(), ""),
        nullif(Some(0_i32).into_sql::<Nullable<Integer>>(), 0_i32),
        nullif(Some(5_i64).into_sql::<Nullable<BigInt>>(), 0_i64),
        nullif(
            Some(instant(1, 0, 0)).into_sql::<Nullable<Timestamptz>>(),
            instant(1, 0, 0),
        ),
    ))
    .get_result(&mut conn)
    .await
    .unwrap();
    assert_eq!((t, i, b, ts), (None, None, Some(5), None));

    // greatest / least: the server IGNORES NULL arguments; the result is NULL only when all are (declared Nullable then)
    let n = || None::<i32>.into_sql::<Nullable<Integer>>();
    let some = |v: i32| Some(v).into_sql::<Nullable<Integer>>();
    let got: (Option<i32>, Option<i32>, Option<i32>, Option<i32>) = diesel::select((
        greatest(n(), some(3)),
        least(some(3), n()),
        greatest(n(), n()),
        least(some(2), some(3)),
    ))
    .get_result(&mut conn)
    .await
    .unwrap();
    assert_eq!(got, (Some(3), Some(3), None, Some(2)));
    // a plain column against a plain literal, and timestamps and text
    let (g, l): (OffsetDateTime, String) = diesel::select((
        greatest(instant(1, 0, 0).into_sql::<Timestamptz>(), instant(2, 0, 0)),
        least("b".into_sql::<Text>(), "a"),
    ))
    .get_result(&mut conn)
    .await
    .unwrap();
    assert_eq!((g, l.as_str()), (instant(2, 0, 0), "a"));
    let d: f64 = diesel::select(greatest(1.5_f64.into_sql::<Double>(), 0.5))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(d, 1.5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn left_char_length_and_jsonb_typeof_count_characters_and_distinguish_json_null_from_sql_null()
 {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let got: (String, String, String, String, i32, i32) = diesel::select((
        left("żółw", 2),
        left("abcdef", -2),
        left("abc", 0),
        left("abc", 10),
        char_length("żółw"),
        char_length(""),
    ))
    .get_result(&mut conn)
    .await
    .unwrap();
    assert_eq!(
        got,
        ("żó".into(), "abcd".into(), "".into(), "abc".into(), 4, 0),
        "left counts characters, a negative n drops from the end"
    );

    for (value, expected) in [
        (Some(json!({"a": 1})), Some("object")),
        (Some(json!([1])), Some("array")),
        (Some(json!("s")), Some("string")),
        (Some(json!(1.5)), Some("number")),
        (Some(json!(true)), Some("boolean")),
        (Some(Value::Null), Some("null")), // the JSON null is the TEXT 'null', not SQL NULL
        (None, None),                      // SQL NULL stays NULL
    ] {
        let got: Option<String> =
            diesel::select(jsonb_typeof(value.clone().into_sql::<Nullable<Jsonb>>()))
                .get_result(&mut conn)
                .await
                .unwrap();
        assert_eq!(got.as_deref(), expected, "{value:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn date_trunc_and_date_bin_cross_a_daylight_saving_change_and_refuse_what_the_server_refuses()
{
    let _ = NEEDS_DATABASE;
    use diesel::pg::data_types::PgInterval;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    // New York changes to summer time on 2026-03-08 at 02:00: that local day starts at 05:00 UTC, the next at 04:00 UTC
    let (change, next, tokyo, utc): (
        OffsetDateTime,
        OffsetDateTime,
        OffsetDateTime,
        OffsetDateTime,
    ) = diesel::select((
        date_trunc(
            "day",
            instant(8, 12, 0).into_sql::<Timestamptz>(),
            "America/New_York",
        ),
        date_trunc(
            "day",
            instant(9, 12, 0).into_sql::<Timestamptz>(),
            "America/New_York",
        ),
        date_trunc(
            "day",
            instant(9, 12, 0).into_sql::<Timestamptz>(),
            "Asia/Tokyo",
        ),
        date_trunc("hour", instant(9, 12, 45).into_sql::<Timestamptz>(), "UTC"),
    ))
    .get_result(&mut conn)
    .await
    .unwrap();
    assert_eq!(change, instant(8, 5, 0));
    assert_eq!(next, instant(9, 4, 0));
    assert_eq!(
        tokyo,
        instant(9, 0, 0) - time::Duration::hours(9) + time::Duration::days(0),
        "Tokyo midnight of the 9th is 15:00 UTC of the 8th"
    );
    assert_eq!(utc, instant(9, 12, 0));
    assert!(
        diesel::select(date_trunc(
            "day",
            instant(9, 12, 0).into_sql::<Timestamptz>(),
            "Nowhere/Land"
        ))
        .get_result::<OffsetDateTime>(&mut conn)
        .await
        .is_err(),
        "an unknown zone is an error"
    );
    assert!(
        diesel::select(date_trunc(
            "bogus",
            instant(9, 12, 0).into_sql::<Timestamptz>(),
            "UTC"
        ))
        .get_result::<OffsetDateTime>(&mut conn)
        .await
        .is_err(),
        "an unknown field is an error"
    );

    let origin = instant(1, 0, 0);
    let fifteen = PgInterval::from_microseconds(15 * 60 * 1_000_000);
    let bin: OffsetDateTime = diesel::select(date_bin(
        fifteen.into_sql::<Interval>(),
        instant(9, 12, 7).into_sql::<Timestamptz>(),
        origin,
    ))
    .get_result(&mut conn)
    .await
    .unwrap();
    assert_eq!(bin, instant(9, 12, 0));
    let day = PgInterval::from_days(1);
    let by_day: OffsetDateTime = diesel::select(date_bin(
        day.into_sql::<Interval>(),
        instant(9, 12, 7).into_sql::<Timestamptz>(),
        origin,
    ))
    .get_result(&mut conn)
    .await
    .unwrap();
    assert_eq!(by_day, instant(9, 0, 0));
    let month = PgInterval::from_months(1);
    assert!(
        diesel::select(date_bin(
            month.into_sql::<Interval>(),
            instant(9, 12, 7).into_sql::<Timestamptz>(),
            origin
        ))
        .get_result::<OffsetDateTime>(&mut conn)
        .await
        .is_err(),
        "a stride with months is refused by the server"
    );
    let zero = PgInterval::from_microseconds(0);
    assert!(
        diesel::select(date_bin(
            zero.into_sql::<Interval>(),
            instant(9, 12, 7).into_sql::<Timestamptz>(),
            origin
        ))
        .get_result::<OffsetDateTime>(&mut conn)
        .await
        .is_err(),
        "a zero stride is refused"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_size_functions_take_a_name_or_an_oid_and_a_missing_database_is_an_error_not_null() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let missing = diesel::select(pg_database_size("qa_sraw2_no_such_database"))
        .get_result::<i64>(&mut conn)
        .await;
    assert!(missing.is_err());
    let (nul, zero): (Option<i64>, Option<i64>) = diesel::select((
        pg_total_relation_size(None::<u32>.into_sql::<Nullable<diesel::sql_types::Oid>>()),
        pg_total_relation_size(Some(0_u32).into_sql::<Nullable<diesel::sql_types::Oid>>()),
    ))
    .get_result(&mut conn)
    .await
    .unwrap();
    assert_eq!(
        (nul, zero),
        (None, None),
        "NULL and a non-existent oid are both NULL"
    );
}

// A prototype of the function the library does NOT have and its own doc comment names (`coalesce`): diesel 2.4 has none either,
// 70 statements of the production code use COALESCE. This is what a declaration looks like and that it reads right; it is a
// proposal for the slice that needs it, not a part of the crate.
diesel::define_sql_function! {
    #[sql_name = "coalesce"]
    fn qa_coalesce<ST: diesel::sql_types::SqlType + diesel::sql_types::SingleValue>(
        value: Nullable<ST>,
        fallback: ST,
    ) -> ST;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_declared_coalesce_over_a_nullable_column_reads_as_the_plain_type() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let (_, cluster) = seed_cluster(&mut conn, "coal").await;
    let id = Uuid::new_v4();
    diesel::insert_into(incidents::table)
        .values((
            incidents::id.eq(id),
            incidents::cluster_id.eq(cluster),
            incidents::title.eq("t"),
            incidents::type_.eq("MetricAlert"),
            incidents::severity.eq("Warning"),
            incidents::is_global.eq(false),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    let alert_key: String = incidents::table
        .find(id)
        .select(qa_coalesce(incidents::alert_key, "none"))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(alert_key, "none");
}

// ---------------------------------------------------------------------------------------------------------------
// 4. the S-RAW-5 shapes over real rows
// ---------------------------------------------------------------------------------------------------------------

async fn seed_incident(
    conn: &mut AsyncPgConnection,
    cluster: Uuid,
    metadata: Option<&str>,
) -> Uuid {
    let id = Uuid::new_v4();
    diesel::insert_into(incidents::table)
        .values((
            incidents::id.eq(id),
            incidents::cluster_id.eq(cluster),
            incidents::title.eq("t"),
            incidents::type_.eq("MetricAlert"),
            incidents::severity.eq("Warning"),
            incidents::is_global.eq(false),
            incidents::metadata_json.eq(metadata),
        ))
        .execute(conn)
        .await
        .unwrap();
    id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_guarded_jsonb_read_of_the_incident_metadata_survives_an_invalid_row() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let (_, cluster) = seed_cluster(&mut conn, "meta").await;
    let good = seed_incident(
        &mut conn,
        cluster,
        Some(r#"{"rule_id":"r1","dim_hash":"abc"}"#),
    )
    .await;
    let bad = seed_incident(&mut conn, cluster, Some("not json {")).await;
    let none = seed_incident(&mut conn, cluster, None).await;
    let number = seed_incident(&mut conn, cluster, Some("42")).await;

    // `CASE WHEN pg_input_is_valid(metadata_json, 'jsonb') THEN metadata_json::JSONB END` (incident_visibility.rs, alert_eval.rs)
    let guarded = || {
        case_when(
            pg_input_is_valid(incidents::metadata_json, "jsonb"),
            incidents::metadata_json.parse_as_jsonb(),
        )
    };
    let rows: Vec<(Uuid, Option<String>, Option<String>)> = incidents::table
        .filter(incidents::cluster_id.eq(cluster))
        .select((
            incidents::id,
            jsonb_typeof(guarded()),
            guarded().retrieve_as_text("rule_id"),
        ))
        .load(&mut conn)
        .await
        .expect("the guarded read does not fail on the invalid row");
    let by_id = |id: Uuid| rows.iter().find(|r| r.0 == id).cloned().unwrap();
    assert_eq!(by_id(good).1.as_deref(), Some("object"));
    assert_eq!(by_id(good).2.as_deref(), Some("r1"));
    assert_eq!(
        by_id(bad).1,
        None,
        "an invalid text is NULL behind the guard"
    );
    assert_eq!(by_id(none).1, None);
    assert_eq!(by_id(number).1.as_deref(), Some("number"));
    assert_eq!(by_id(number).2, None, "`->>` of a non-object is NULL");

    // the UNGUARDED cast is an error of the whole statement as soon as one invalid row is read
    let unguarded = incidents::table
        .filter(incidents::cluster_id.eq(cluster))
        .select(incidents::metadata_json.parse_as_jsonb())
        .load::<Option<Value>>(&mut conn)
        .await;
    assert!(
        unguarded.is_err(),
        "text -> jsonb of an invalid row aborts the statement"
    );

    // `jsonb_typeof(m.meta -> 'dim_hash') = 'string'` and the regex on `COALESCE(meta ->> 'group_id', '')`
    let ids: Vec<Uuid> = incidents::table
        .filter(incidents::cluster_id.eq(cluster))
        .filter(jsonb_typeof(guarded().retrieve_as_object("dim_hash")).eq("string"))
        .select(incidents::id)
        .load(&mut conn)
        .await
        .unwrap();
    assert_eq!(ids, [good]);
    let hex_group = "^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$";
    let not_uuid_group: Vec<Uuid> = incidents::table
        .filter(incidents::cluster_id.eq(cluster))
        .filter(
            guarded()
                .retrieve_as_text("rule_id")
                .regex_not_match_insensitive(hex_group),
        )
        .select(incidents::id)
        .load(&mut conn)
        .await
        .unwrap();
    assert_eq!(
        not_uuid_group,
        [good],
        "a NULL left operand matches neither ~ nor !~ (the row is not returned)"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_touch_incident_metadata_update_is_expressible_and_leaves_an_invalid_text_alone() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let (_, cluster) = seed_cluster(&mut conn, "touch").await;
    let object = seed_incident(
        &mut conn,
        cluster,
        Some(r#"{"rule_id":"r1","threshold":1}"#),
    )
    .await;
    let invalid = seed_incident(&mut conn, cluster, Some("[oops")).await;
    let array = seed_incident(&mut conn, cluster, Some("[1,2]")).await;

    // TOUCH_INCIDENT_SQL: metadata_json = CASE WHEN $raised AND $threshold IS NOT NULL
    //   AND jsonb_typeof(CASE WHEN pg_input_is_valid(metadata_json,'jsonb') THEN metadata_json::JSONB END) = 'object'
    //   THEN (metadata_json::JSONB || {"threshold": $threshold})::TEXT ELSE metadata_json END
    let raised = true.into_sql::<Bool>();
    let guarded = case_when(
        pg_input_is_valid(incidents::metadata_json, "jsonb"),
        incidents::metadata_json.parse_as_jsonb(),
    );
    let merged = incidents::metadata_json
        .parse_as_jsonb()
        .concat(json!({"threshold": 7}))
        .cast::<Nullable<Text>>();
    let new_metadata = case_when(raised.and(jsonb_typeof(guarded).eq("object")), merged)
        .otherwise(incidents::metadata_json);
    let touched = diesel::update(incidents::table.filter(incidents::cluster_id.eq(cluster)))
        .set(incidents::metadata_json.eq(new_metadata))
        .execute(&mut conn)
        .await
        .expect("the statement does not fail on the invalid text");
    assert_eq!(touched, 3);
    let read = |id: Uuid| incidents::table.find(id).select(incidents::metadata_json);
    let merged_text: Option<String> = read(object).get_result(&mut conn).await.unwrap();
    let merged_json: Value = serde_json::from_str(&merged_text.unwrap()).unwrap();
    assert_eq!(merged_json, json!({"rule_id": "r1", "threshold": 7}));
    let kept: Option<String> = read(invalid).get_result(&mut conn).await.unwrap();
    assert_eq!(kept.as_deref(), Some("[oops"));
    let kept: Option<String> = read(array).get_result(&mut conn).await.unwrap();
    assert_eq!(
        kept.as_deref(),
        Some("[1,2]"),
        "a JSON array is not an object: untouched"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_regex_operators_answer_null_for_a_null_text_and_an_error_for_a_bad_pattern() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let got: (Option<bool>, Option<bool>, Option<bool>, Option<bool>) = diesel::select((
        None::<String>.into_sql::<Nullable<Text>>().regex_match("a"),
        Some("ABC")
            .into_sql::<Nullable<Text>>()
            .regex_match_insensitive("^abc$"),
        Some("ABC")
            .into_sql::<Nullable<Text>>()
            .regex_not_match("^abc$"),
        Some("abc")
            .into_sql::<Nullable<Text>>()
            .regex_not_match_insensitive("^abd"),
    ))
    .get_result(&mut conn)
    .await
    .unwrap();
    assert_eq!(got, (None, Some(true), Some(true), Some(true)));
    let plain: bool = diesel::select("abc".into_sql::<Text>().regex_match("b"))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert!(plain, "an unanchored pattern matches inside");
    let bad = diesel::select("abc".into_sql::<Text>().regex_match("("))
        .get_result::<bool>(&mut conn)
        .await;
    assert!(
        bad.is_err(),
        "an invalid regular expression is an error of the statement"
    );
    // a pattern that is an EXPRESSION: the concatenation is parenthesised, so `~` does not bind to its first operand only
    let concat: bool = diesel::select(
        "abcd"
            .into_sql::<Text>()
            .regex_match("^ab".into_sql::<Text>().concat("cd$")),
    )
    .get_result(&mut conn)
    .await
    .unwrap();
    assert!(concat);
}

// ---------------------------------------------------------------------------------------------------------------
// 5. a nested FOR UPDATE under contention
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_nested_for_update_waits_for_a_held_row_unless_it_is_skip_locked() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (mut holder, mut worker) = (db.connection().await, db.connection().await);
    let (_, cluster) = seed_cluster(&mut holder, "nest").await;
    let server = seed_server(&mut holder, cluster, "s1").await;

    // the sweeper's shape (S-RAW-8): FOR UPDATE SKIP LOCKED over servers, the cluster row read in a scalar sub-select
    macro_rules! sweep {
        ($nested:expr) => {{
            servers::table
                .filter($nested.is_not_null())
                .select(servers::id)
                .for_update()
                .skip_locked()
        }};
    }
    macro_rules! nested_plain {
        () => {
            clusters::table
                .filter(clusters::id.eq(servers::cluster_id))
                .select(clusters::owner_id)
                .for_update()
                .single_value()
        };
    }
    macro_rules! nested_skip {
        () => {
            clusters::table
                .filter(clusters::id.eq(servers::cluster_id))
                .select(clusters::owner_id)
                .for_update()
                .skip_locked()
                .single_value()
        };
    }

    holder
        .transaction::<(), Failure, _>(async |h: &mut AsyncPgConnection| {
            // the holder locks the cluster row and keeps its transaction open
            let _: Uuid = clusters::table
                .find(cluster)
                .select(clusters::owner_id)
                .for_update()
                .get_result(h)
                .await?;

            // WITHOUT skip locked in the nested select the worker WAITS: the server cancels it at the lock timeout
            let plain = worker
                .transaction::<Vec<Uuid>, Failure, _>(async |w: &mut AsyncPgConnection| {
                    diesel::select(set_config("lock_timeout", "300ms", true))
                        .get_result::<String>(w)
                        .await?;
                    sweep!(nested_plain!()).load::<Uuid>(w).await
                })
                .await;
            let message = plain
                .expect_err("the nested FOR UPDATE without SKIP LOCKED waits for the held row")
                .to_string();
            assert!(message.contains("lock timeout"), "{message}");

            // WITH skip locked the nested select gives NULL for the held row, the outer filter drops the server: no wait
            let skipped = worker
                .transaction::<Vec<Uuid>, Failure, _>(async |w: &mut AsyncPgConnection| {
                    diesel::select(set_config("lock_timeout", "300ms", true))
                        .get_result::<String>(w)
                        .await?;
                    sweep!(nested_skip!()).load::<Uuid>(w).await
                })
                .await
                .expect("the skip-locked nested form does not wait");
            assert!(
                skipped.is_empty(),
                "the held cluster makes the nested select NULL and the server is not offered"
            );
            Ok(())
        })
        .await
        .unwrap();

    // once the holder is done the same statement returns the server
    let free: Vec<Uuid> = worker
        .transaction::<Vec<Uuid>, Failure, _>(async |w: &mut AsyncPgConnection| {
            sweep!(nested_plain!()).load::<Uuid>(w).await
        })
        .await
        .unwrap();
    assert_eq!(free, [server]);
}
