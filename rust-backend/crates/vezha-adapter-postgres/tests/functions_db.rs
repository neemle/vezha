//! VEZHA-29 S-RAW-2, database tier: every declared SQL function of `src/functions.rs`, the catalogue tables of `src/catalog.rs`
//! and the five query shapes of `tests/common/shapes.rs` run against a REAL server (a database of the test's own with the
//! baseline schema), so a wrong SQL name, a changed argument type or a result type the server does not answer is red.
//!
//! No test here writes a SQL string: the statements are the DSL and the declared functions. (`functions_types.rs` is the plain
//! counterpart: types and statement text, no server.)
mod common;
#[macro_use]
#[path = "common/shapes.rs"]
mod shapes;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::dsl::exists;
use diesel::prelude::*;
use diesel::sql_types::{BigInt, Integer, Jsonb, Nullable, Text, Timestamptz};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use serde_json::{Value, json};
use time::{Date, Month, OffsetDateTime};
use uuid::Uuid;
use vezha_adapter_postgres::catalog::{
    columns, pg_class, pg_extension, pg_index, pg_indexes, pg_inherits,
};
use vezha_adapter_postgres::functions::{
    RegexExpressionMethods, Returned, TextToJsonbMethods, char_length, current_setting,
    current_setting_missing_ok, date_bin, date_trunc, gen_random_uuid, greatest, hashtext,
    hashtextextended, jsonb_typeof, least, left, nullif, pg_advisory_lock, pg_advisory_unlock,
    pg_advisory_xact_lock, pg_database_size, pg_input_is_valid, pg_total_relation_size,
    pg_try_advisory_lock, pg_try_advisory_xact_lock, set_config, to_regclass,
};
use vezha_adapter_postgres::schema::{app_users, audit_log, clusters, incidents, servers};

type Failure = diesel::result::Error;

fn instant(day: u8, hour: u8, minute: u8, second: u8) -> OffsetDateTime {
    Date::from_calendar_date(2026, Month::March, day)
        .unwrap()
        .with_hms(hour, minute, second)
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

async fn seed_server(
    conn: &mut AsyncPgConnection,
    cluster: Uuid,
    name: &str,
    at: OffsetDateTime,
) -> Uuid {
    let id = Uuid::new_v4();
    diesel::insert_into(servers::table)
        .values((
            servers::id.eq(id),
            servers::cluster_id.eq(cluster),
            servers::name.eq(name),
            servers::created_at.eq(at),
        ))
        .execute(conn)
        .await
        .unwrap();
    id
}

// ---------------------------------------------------------------------------------------------------------------
// advisory locks
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_transaction_lock_functions_exclude_a_second_session_until_the_commit() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (mut a, mut b) = (db.connection().await, db.connection().await);
    let key = hashtextextended_key(&mut a, "sraw2:xact").await;

    let (held_by_a, offered_to_b) = a
        .transaction::<(bool, bool), Failure, _>(async |tx: &mut AsyncPgConnection| {
            let held = diesel::select(pg_try_advisory_xact_lock(key))
                .get_result::<bool>(tx)
                .await?;
            let offered = diesel::select(pg_try_advisory_xact_lock(key))
                .get_result::<bool>(&mut b)
                .await?;
            Ok((held, offered))
        })
        .await
        .unwrap();
    assert!(held_by_a, "the first session takes the free lock");
    assert!(
        !offered_to_b,
        "a second session is refused while the first transaction is open"
    );
    let after = diesel::select(pg_try_advisory_xact_lock(key))
        .get_result::<bool>(&mut b)
        .await
        .unwrap();
    assert!(after, "the commit released it");

    // the blocking form answers `void`, read as `()`, and the lock is the transaction's
    let blocking = a
        .transaction::<(), Failure, _>(async |tx: &mut AsyncPgConnection| {
            diesel::select(pg_advisory_xact_lock(key))
                .get_result::<Returned>(tx)
                .await?;
            let refused = diesel::select(pg_try_advisory_xact_lock(key))
                .get_result::<bool>(&mut b)
                .await?;
            assert!(!refused);
            Ok(())
        })
        .await;
    blocking.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_session_lock_functions_hold_on_one_connection_until_unlocked() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (mut a, mut b) = (db.connection().await, db.connection().await);
    let key = 7_410_001_i64;

    assert!(
        diesel::select(pg_try_advisory_lock(key))
            .get_result::<bool>(&mut a)
            .await
            .unwrap()
    );
    assert!(
        !diesel::select(pg_try_advisory_lock(key))
            .get_result::<bool>(&mut b)
            .await
            .unwrap(),
        "held by the other connection"
    );
    assert!(
        diesel::select(pg_advisory_unlock(key))
            .get_result::<bool>(&mut a)
            .await
            .unwrap()
    );
    assert!(
        !diesel::select(pg_advisory_unlock(key))
            .get_result::<bool>(&mut a)
            .await
            .unwrap(),
        "a second unlock finds nothing held"
    );
    assert!(
        diesel::select(pg_try_advisory_lock(key))
            .get_result::<bool>(&mut b)
            .await
            .unwrap()
    );
    assert!(
        diesel::select(pg_advisory_unlock(key))
            .get_result::<bool>(&mut b)
            .await
            .unwrap()
    );

    // the blocking session form on a free key answers `void`
    diesel::select(pg_advisory_lock(key + 1))
        .get_result::<Returned>(&mut a)
        .await
        .unwrap();
    assert!(
        !diesel::select(pg_try_advisory_lock(key + 1))
            .get_result::<bool>(&mut b)
            .await
            .unwrap()
    );
    assert!(
        diesel::select(pg_advisory_unlock(key + 1))
            .get_result::<bool>(&mut a)
            .await
            .unwrap()
    );
}

async fn hashtextextended_key(conn: &mut AsyncPgConnection, name: &str) -> i64 {
    diesel::select(hashtextextended(name, 0_i64))
        .get_result::<i64>(conn)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_hash_functions_give_stable_distinct_lock_keys_that_the_lock_functions_accept() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let (x, again, other_seed, other_name) = (
        hashtextextended_key(&mut conn, "vezha:license:1").await,
        hashtextextended_key(&mut conn, "vezha:license:1").await,
        diesel::select(hashtextextended("vezha:license:1", 1_i64))
            .get_result::<i64>(&mut conn)
            .await
            .unwrap(),
        hashtextextended_key(&mut conn, "vezha:license:2").await,
    );
    assert_eq!(x, again, "a hash is a function of its input");
    assert_ne!(x, other_seed, "the seed changes it");
    assert_ne!(x, other_name, "the text changes it");

    let small: i32 = diesel::select(hashtext("vezha:partition"))
        .get_result(&mut conn)
        .await
        .unwrap();
    let again: i32 = diesel::select(hashtext("vezha:partition"))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(small, again);
    // the 32-bit hash as a session lock key, the form of the dead partition stack
    assert!(
        diesel::select(pg_try_advisory_lock(
            hashtext("vezha:partition").cast::<BigInt>()
        ))
        .get_result::<bool>(&mut conn)
        .await
        .unwrap()
    );
    assert!(
        diesel::select(pg_advisory_unlock(
            hashtext("vezha:partition").cast::<BigInt>()
        ))
        .get_result::<bool>(&mut conn)
        .await
        .unwrap(),
        "the cast key is the key that was taken"
    );
    assert!(
        diesel::select(pg_try_advisory_xact_lock(hashtextextended(
            "vezha:x", 0_i64
        )))
        .get_result::<bool>(&mut conn)
        .await
        .unwrap()
    );
}

// ---------------------------------------------------------------------------------------------------------------
// settings
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn set_config_and_current_setting_round_trip_and_the_local_form_ends_with_the_transaction() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;

    let set: String = diesel::select(set_config("application_name", "sraw2", false))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(set, "sraw2");
    let read: String = diesel::select(current_setting("application_name"))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(read, "sraw2");

    let inside = conn
        .transaction::<String, Failure, _>(async |tx: &mut AsyncPgConnection| {
            diesel::select(set_config("statement_timeout", "4321", true))
                .get_result::<String>(tx)
                .await?;
            diesel::select(current_setting("statement_timeout"))
                .get_result::<String>(tx)
                .await
        })
        .await
        .unwrap();
    assert_eq!(inside, "4321ms");
    let after: String = diesel::select(current_setting("statement_timeout"))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_ne!(after, "4321ms", "a local setting ends with the transaction");

    let unknown: Option<String> =
        diesel::select(current_setting_missing_ok("vezha.sraw2_unknown", true))
            .get_result(&mut conn)
            .await
            .unwrap();
    assert_eq!(unknown, None, "an unknown setting is NULL with missing_ok");
    let known: Option<String> =
        diesel::select(current_setting_missing_ok("application_name", true))
            .get_result(&mut conn)
            .await
            .unwrap();
    assert_eq!(known.as_deref(), Some("sraw2"));
    let refused = diesel::select(current_setting_missing_ok("vezha.sraw2_unknown", false))
        .get_result::<Option<String>>(&mut conn)
        .await;
    assert!(
        refused.is_err(),
        "an unknown setting is an error without it"
    );
}

/// S-RAW-0f: `set_config` is ONE declaration with a nullable value. A NULL value RESETs the session setting and the server still answers a
/// text, never NULL (so the plain `Text` result of the declaration is the truth), for a built-in and for a custom name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn set_config_with_a_null_value_resets_the_session_setting_and_answers_a_text() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let default: String = diesel::select(current_setting("lock_timeout"))
        .get_result(&mut conn)
        .await
        .unwrap();
    let set: String = diesel::select(set_config("lock_timeout", Some("1234".to_string()), false))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(set, "1234ms");
    let reset: String = diesel::select(set_config("lock_timeout", None::<String>, false))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(reset, default, "NULL puts the setting back to its default");
    for name in ["client_connection_check_interval", "vezha.sraw0f_custom"] {
        let answer: String = diesel::select(set_config(name, None::<String>, false))
            .get_result(&mut conn)
            .await
            .unwrap_or_else(|e| panic!("a NULL set_config of {name}: {e}"));
        eprintln!("set_config({name}, NULL) answered {answer:?}");
    }
    let custom: String = diesel::select(set_config("vezha.sraw0f_custom", "x", false))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(custom, "x");
    let back: String = diesel::select(set_config("vezha.sraw0f_custom", None::<String>, false))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(
        back, "",
        "a custom name that was reset answers the empty string (never NULL)"
    );
}

/// S-RAW-0f: the functions moved into the library from the incident reads and the migrator answer what their callers read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_functions_moved_into_the_library_by_s_raw_0f_run_against_a_server() {
    let _ = NEEDS_DATABASE;
    use vezha_adapter_postgres::functions::{chr, lower_text, now, pg_backend_pid, split_part, translate};
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let pid_a: i32 = diesel::select(pg_backend_pid())
        .get_result(&mut conn)
        .await
        .unwrap();
    let pid_b: i32 = diesel::select(pg_backend_pid())
        .get_result(&mut conn)
        .await
        .unwrap();
    assert!(pid_a > 0 && pid_a == pid_b, "one connection, one backend");
    let at: OffsetDateTime = diesel::select(now()).get_result(&mut conn).await.unwrap();
    let wall = OffsetDateTime::now_utc();
    assert!((wall - at).whole_seconds().abs() < 600, "{at} vs {wall}");
    let field: String = diesel::select(split_part("group:abc:dim", ":", 3))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(field, "dim");
    let past: String = diesel::select(split_part("group:abc", ":", 3))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(past, "");
    let cleaned: String = diesel::select(translate("a\\b\"c", "\\\"", ""))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(cleaned, "abc");
    let backslash: String = diesel::select(chr(92))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(backslash, "\\");
    let lowered: Option<String> = diesel::select(lower_text(Some("AbC".to_string())))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(lowered.as_deref(), Some("abc"));
    let none: Option<String> = diesel::select(lower_text(None::<String>))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(none, None);
}

// ---------------------------------------------------------------------------------------------------------------
// catalogue and sizes
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn to_regclass_and_the_catalogue_tables_find_a_relation_the_typed_way() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;

    let by_name: Option<u32> = diesel::select(to_regclass("public.servers"))
        .get_result(&mut conn)
        .await
        .unwrap();
    let unqualified: Option<u32> = diesel::select(to_regclass("servers"))
        .get_result(&mut conn)
        .await
        .unwrap();
    let missing: Option<u32> = diesel::select(to_regclass("public.sraw2_not_there"))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert!(by_name.is_some());
    assert_eq!(by_name, unqualified);
    assert_eq!(missing, None, "no such relation is NULL, not an error");

    // pg_class: the same oid by name and by `oid = to_regclass(..)`, and what kind of relation it is
    let by_catalogue: (u32, String, u8, bool) = pg_class::table
        .filter(pg_class::oid.nullable().eq(to_regclass("public.servers")))
        .select((
            pg_class::oid,
            pg_class::relname,
            pg_class::relkind,
            pg_class::relispartition,
        ))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(Some(by_catalogue.0), by_name);
    assert_eq!(by_catalogue.1, "servers");
    assert_eq!(by_catalogue.2, b'r', "an ordinary table");
    assert!(!by_catalogue.3);
    // an existence probe on a declared name, as the start-up report asks it
    let exists_probe: bool = diesel::select(to_regclass("public.servers").is_not_null())
        .get_result(&mut conn)
        .await
        .unwrap();
    assert!(exists_probe);

    // pg_indexes and pg_index: the primary-key index of `servers`, its columns and its flags
    let names: Vec<String> = pg_indexes::table
        .filter(pg_indexes::tablename.eq("servers"))
        .filter(pg_indexes::schemaname.eq("public"))
        .select(pg_indexes::indexname)
        .order(pg_indexes::indexname)
        .load(&mut conn)
        .await
        .unwrap();
    assert!(names.contains(&"servers_pkey".to_string()), "{names:?}");
    let pk: (bool, bool, bool, i16, Vec<i16>) = pg_index::table
        .filter(
            pg_index::indrelid
                .nullable()
                .eq(to_regclass("public.servers")),
        )
        .filter(pg_index::indisprimary)
        .select((
            pg_index::indisunique,
            pg_index::indisvalid,
            pg_index::indisready,
            pg_index::indnkeyatts,
            pg_index::indkey,
        ))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!((pk.0, pk.1, pk.2, pk.3), (true, true, true, 1));
    assert_eq!(
        pk.4,
        vec![1_i16],
        "the first column of `servers` is its key"
    );

    // pg_extension: plpgsql is installed in every database; timescaledb is not in this one
    let installed: bool = diesel::select(exists(
        pg_extension::table.filter(pg_extension::extname.eq("plpgsql")),
    ))
    .get_result(&mut conn)
    .await
    .unwrap();
    assert!(installed);
    let timescale: bool = diesel::select(exists(
        pg_extension::table.filter(pg_extension::extname.eq("timescaledb")),
    ))
    .get_result(&mut conn)
    .await
    .unwrap();
    assert!(!timescale);

    // information_schema.columns: a column by name, its type and nullability as the server says them
    let column: (i32, String, String, String) = columns::table
        .filter(columns::table_schema.eq("public"))
        .filter(columns::table_name.eq("servers"))
        .filter(columns::column_name.eq("agent_capabilities"))
        .select((
            columns::ordinal_position,
            columns::data_type,
            columns::udt_name,
            columns::is_nullable,
        ))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(column.1, "ARRAY");
    assert_eq!(column.2, "_text");
    assert_eq!(column.3, "NO");

    // pg_inherits has no row in a database without partitions, and still answers the declared select list
    let edges: Vec<(u32, u32, i32, bool)> = pg_inherits::table
        .select((
            pg_inherits::inhrelid,
            pg_inherits::inhparent,
            pg_inherits::inhseqno,
            pg_inherits::inhdetachpending,
        ))
        .limit(5)
        .load(&mut conn)
        .await
        .unwrap();
    assert!(edges.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_size_functions_answer_a_positive_number_or_null() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let database: i64 = diesel::select(pg_database_size("postgres"))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert!(database > 0);
    let table: Option<i64> = diesel::select(pg_total_relation_size(to_regclass("public.servers")))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert!(
        table.is_some_and(|n| n > 0),
        "the table has at least its key index: {table:?}"
    );
    let missing: Option<i64> = diesel::select(pg_total_relation_size(to_regclass(
        "public.sraw2_not_there",
    )))
    .get_result(&mut conn)
    .await
    .unwrap();
    assert_eq!(missing, None);
}

// ---------------------------------------------------------------------------------------------------------------
// scalar functions
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_scalar_functions_answer_what_their_declarations_promise() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;

    // gen_random_uuid: a fresh version-4 uuid each time
    let (u1, u2): (Uuid, Uuid) = (
        diesel::select(gen_random_uuid())
            .get_result(&mut conn)
            .await
            .unwrap(),
        diesel::select(gen_random_uuid())
            .get_result(&mut conn)
            .await
            .unwrap(),
    );
    assert_ne!(u1, u2);
    assert_eq!(u1.get_version_num(), 4);

    // pg_input_is_valid: true, false, and NULL for NULL (a nullable column goes in as it is)
    let valid = |text: Option<&'static str>| text.map(str::to_string);
    for (input, expected) in [
        (Some("{}"), Some(true)),
        (Some("{"), Some(false)),
        (Some("[1, 2]"), Some(true)),
        (None, None),
    ] {
        let got: Option<bool> = diesel::select(pg_input_is_valid(
            valid(input).into_sql::<Nullable<Text>>(),
            "jsonb",
        ))
        .get_result(&mut conn)
        .await
        .unwrap();
        assert_eq!(got, expected, "{input:?}");
    }

    // nullif: NULL when equal, the value otherwise, NULL stays NULL
    let (equal, differs, null): (Option<String>, Option<String>, Option<String>) = (
        diesel::select(nullif("x".into_sql::<Nullable<Text>>(), "x"))
            .get_result(&mut conn)
            .await
            .unwrap(),
        diesel::select(nullif("y".into_sql::<Nullable<Text>>(), "x"))
            .get_result(&mut conn)
            .await
            .unwrap(),
        diesel::select(nullif(None::<String>.into_sql::<Nullable<Text>>(), "x"))
            .get_result(&mut conn)
            .await
            .unwrap(),
    );
    assert_eq!((equal, differs.as_deref(), null), (None, Some("y"), None));

    // greatest / least over the three types the statements use
    let ints: (i32, i32) = (
        diesel::select(greatest(120_i32.into_sql::<Integer>(), 180))
            .get_result(&mut conn)
            .await
            .unwrap(),
        diesel::select(least(5_i32.into_sql::<Integer>(), 2_147_483_647))
            .get_result(&mut conn)
            .await
            .unwrap(),
    );
    assert_eq!(ints, (180, 5));
    let bigs: (i64, i64) = (
        diesel::select(greatest(1_i64.into_sql::<BigInt>(), 1 << 40))
            .get_result(&mut conn)
            .await
            .unwrap(),
        diesel::select(least(1_i64.into_sql::<BigInt>(), 1 << 40))
            .get_result(&mut conn)
            .await
            .unwrap(),
    );
    assert_eq!(bigs, (1 << 40, 1));
    let (early, late) = (instant(1, 0, 0, 0), instant(2, 0, 0, 0));
    let times: (OffsetDateTime, OffsetDateTime) = (
        diesel::select(greatest(early.into_sql::<Timestamptz>(), late))
            .get_result(&mut conn)
            .await
            .unwrap(),
        diesel::select(least(early.into_sql::<Timestamptz>(), late))
            .get_result(&mut conn)
            .await
            .unwrap(),
    );
    assert_eq!(times, (late, early));

    // left / char_length count characters, not bytes
    let text = "h\u{e9}llo w\u{f6}rld";
    let (head, length): (String, i32) = (
        diesel::select(left(text, 2))
            .get_result(&mut conn)
            .await
            .unwrap(),
        diesel::select(char_length(text))
            .get_result(&mut conn)
            .await
            .unwrap(),
    );
    assert_eq!((head.as_str(), length), ("h\u{e9}", 11));

    // jsonb_typeof of each kind, NULL for NULL
    for (value, expected) in [
        (Some(json!({"a": 1})), Some("object")),
        (Some(json!([1])), Some("array")),
        (Some(json!("s")), Some("string")),
        (Some(json!(1.5)), Some("number")),
        (Some(json!(true)), Some("boolean")),
        (Some(Value::Null), Some("null")),
        (None, None),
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
async fn date_trunc_and_date_bin_cut_instants_as_their_declarations_say() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let evening = instant(15, 23, 30, 0);

    let utc: OffsetDateTime = diesel::select(date_trunc("day", evening, "UTC"))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(utc, instant(15, 0, 0, 0));
    // 23:30 UTC is already the 16th in Tokyo: that day started at 15:00 UTC on the 15th
    let tokyo: OffsetDateTime = diesel::select(date_trunc("day", evening, "Asia/Tokyo"))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(tokyo, instant(15, 15, 0, 0));
    let hour: OffsetDateTime = diesel::select(date_trunc("hour", evening, "UTC"))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(hour, instant(15, 23, 0, 0));

    let quarter = diesel::pg::data_types::PgInterval::from_microseconds(15 * 60 * 1_000_000);
    let bin: OffsetDateTime = diesel::select(date_bin(
        quarter,
        instant(15, 10, 7, 30),
        instant(15, 0, 0, 0),
    ))
    .get_result(&mut conn)
    .await
    .unwrap();
    assert_eq!(bin, instant(15, 10, 0, 0));
    // the origin decides where the bins start
    let hourly = diesel::pg::data_types::PgInterval::from_microseconds(3_600 * 1_000_000);
    let shifted: OffsetDateTime = diesel::select(date_bin(
        hourly,
        instant(15, 10, 7, 0),
        instant(15, 0, 30, 0),
    ))
    .get_result(&mut conn)
    .await
    .unwrap();
    assert_eq!(shifted, instant(15, 9, 30, 0));
    // and a column goes in as it is
    let (_, cluster) = seed_cluster(&mut conn, "bins").await;
    seed_server(&mut conn, cluster, "s", evening).await;
    let from_column: OffsetDateTime = servers::table
        .filter(servers::cluster_id.eq(cluster))
        .select(date_trunc("hour", servers::created_at, "UTC"))
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(from_column, instant(15, 23, 0, 0));
}

// ---------------------------------------------------------------------------------------------------------------
// the shapes
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_filtered_aggregate_counts_and_minimises_only_the_rows_the_filter_keeps() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let (_, cluster) = seed_cluster(&mut conn, "agg").await;
    let (t1, t2, t3) = (
        instant(1, 8, 0, 0),
        instant(1, 9, 0, 0),
        instant(1, 7, 0, 0),
    );
    for (started, ended) in [(t1, None), (t2, None), (t3, Some(instant(1, 7, 30, 0)))] {
        diesel::insert_into(incidents::table)
            .values((
                incidents::id.eq(Uuid::new_v4()),
                incidents::cluster_id.eq(cluster),
                incidents::title.eq("t"),
                incidents::started_at.eq(Some(started)),
                incidents::ended_at.eq(ended),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    let rows: Vec<(Uuid, i64, Option<OffsetDateTime>)> =
        filtered_aggregate!().load(&mut conn).await.unwrap();
    assert_eq!(
        rows,
        vec![(cluster, 2, Some(t1))],
        "the closed incident (t3, the earliest) is outside both filters"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn distinct_on_keeps_the_first_row_of_each_group_in_the_order_given() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let (_, a) = seed_cluster(&mut conn, "da").await;
    let (_, b) = seed_cluster(&mut conn, "db").await;
    let _old = seed_server(&mut conn, a, "a-old", instant(1, 0, 0, 0)).await;
    let newest = seed_server(&mut conn, a, "a-new", instant(3, 0, 0, 0)).await;
    let only = seed_server(&mut conn, b, "b-only", instant(2, 0, 0, 0)).await;
    let mut rows: Vec<(Uuid, Uuid)> = distinct_on_query!().load(&mut conn).await.unwrap();
    rows.sort();
    let mut expected = vec![(a, newest), (b, only)];
    expected.sort();
    assert_eq!(
        rows, expected,
        "one row per cluster, the newest server of it"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_skip_locked_batch_on_an_aliased_subselect_deletes_only_the_rows_nobody_holds() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (mut a, mut b) = (db.connection().await, db.connection().await);
    let (user, cluster) = seed_cluster(&mut a, "skip").await;
    let mut ids = Vec::new();
    for n in 0..8_u8 {
        let id = Uuid::new_v4();
        ids.push(id);
        diesel::insert_into(audit_log::table)
            .values((
                audit_log::id.eq(id),
                audit_log::cluster_id.eq(cluster),
                audit_log::actor_type.eq("User"),
                audit_log::actor_id.eq(user),
                audit_log::action.eq("Create"),
                audit_log::resource_type.eq("Server"),
                audit_log::created_at.eq(instant(1, n, 0, 0)),
            ))
            .execute(&mut a)
            .await
            .unwrap();
    }
    for n in 0..2_u8 {
        diesel::insert_into(audit_log::table)
            .values((
                audit_log::id.eq(Uuid::new_v4()),
                audit_log::cluster_id.eq(cluster),
                audit_log::actor_type.eq("McpToken"),
                audit_log::actor_id.eq(user),
                audit_log::action.eq("McpCall"),
                audit_log::resource_type.eq("Server"),
                audit_log::created_at.eq(instant(1, n, 30, 0)),
            ))
            .execute(&mut a)
            .await
            .unwrap();
    }

    // another transaction holds the five oldest ordinary rows
    let held = ids[..5].to_vec();
    let deleted = b
        .transaction::<usize, Failure, _>(async |tx: &mut AsyncPgConnection| {
            let locked: Vec<Uuid> = audit_log::table
                .filter(audit_log::id.eq_any(&held))
                .select(audit_log::id)
                .for_update()
                .load(tx)
                .await?;
            assert_eq!(locked.len(), 5);
            skip_locked_delete!(100).execute(&mut a).await
        })
        .await
        .unwrap();
    assert_eq!(
        deleted, 3,
        "the 8 ordinary rows minus the 5 another transaction holds; the MCP rows are not doomed"
    );
    let left_over: i64 = audit_log::table.count().get_result(&mut a).await.unwrap();
    assert_eq!(left_over, 7, "5 held + 2 MCP rows remain");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_set_returning_function_is_read_as_a_record_of_its_columns() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let rows: Vec<(String, Value)> = record_read!(json!({"a": 1, "bb": [2, 3]}))
        .load(&mut conn)
        .await
        .unwrap();
    assert_eq!(
        rows,
        vec![
            ("a".to_string(), json!(1)),
            ("bb".to_string(), json!([2, 3]))
        ]
    );
    let none: Vec<(String, Value)> = record_read!(json!({})).load(&mut conn).await.unwrap();
    assert!(none.is_empty(), "an empty set is no row");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn nested_locking_scalar_subselects_run_and_a_skipped_nested_row_removes_the_outer_row() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let (mut a, mut b) = (db.connection().await, db.connection().await);
    let (_, held) = seed_cluster(&mut a, "n1").await;
    let (_, free) = seed_cluster(&mut a, "n2").await;
    let on_held = seed_server(&mut a, held, "s1", instant(1, 0, 0, 0)).await;
    let on_free = seed_server(&mut a, free, "s2", instant(1, 1, 0, 0)).await;

    // no contention: both nested locks (key share with skip locked, and a plain for update without OF) are taken
    let all: Vec<Uuid> = nested_lock_query!().load(&mut a).await.unwrap();
    assert_eq!(all, vec![on_held, on_free]);

    // another transaction holds one cluster row FOR UPDATE: the nested `FOR KEY SHARE SKIP LOCKED` yields NULL for it
    // (the shape of the sweeper that must not wait), so the server of that cluster is not returned
    let seen = b
        .transaction::<Vec<Uuid>, Failure, _>(async |tx: &mut AsyncPgConnection| {
            let _: Uuid = clusters::table
                .filter(clusters::id.eq(held))
                .select(clusters::id)
                .for_update()
                .get_result(tx)
                .await?;
            let cluster_of = clusters::table
                .filter(clusters::id.eq(servers::cluster_id))
                .select(clusters::id)
                .for_key_share()
                .skip_locked()
                .single_value();
            servers::table
                .filter(cluster_of.is_not_null())
                .select(servers::id)
                .order(servers::created_at)
                .for_update()
                .skip_locked()
                .load::<Uuid>(&mut a)
                .await
        })
        .await
        .unwrap();
    assert_eq!(seen, vec![on_free]);
}

// ---------------------------------------------------------------------------------------------------------------
// the operators
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_regex_operators_match_and_refuse_as_posix_expressions() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let (_, cluster) = seed_cluster(&mut conn, "re").await;
    for (n, name) in ["web-1", "db-1", "WEB-2"].iter().enumerate() {
        seed_server(&mut conn, cluster, name, instant(1, n as u8, 0, 0)).await;
    }
    let names = |rows: Vec<String>| {
        let mut rows = rows;
        rows.sort();
        rows
    };
    let base = || {
        servers::table
            .filter(servers::cluster_id.eq(cluster))
            .select(servers::name)
    };
    let matched = names(
        base()
            .filter(servers::name.regex_match("^web-"))
            .load(&mut conn)
            .await
            .unwrap(),
    );
    assert_eq!(matched, ["web-1"], "`~` is case-sensitive");
    let refused = names(
        base()
            .filter(servers::name.regex_not_match("^web-"))
            .load(&mut conn)
            .await
            .unwrap(),
    );
    assert_eq!(refused, ["WEB-2", "db-1"]);
    let insensitive = names(
        base()
            .filter(servers::name.regex_match_insensitive("^web-"))
            .load(&mut conn)
            .await
            .unwrap(),
    );
    assert_eq!(insensitive, ["WEB-2", "web-1"]);
    let not_insensitive = names(
        base()
            .filter(servers::name.regex_not_match_insensitive("^web-"))
            .load(&mut conn)
            .await
            .unwrap(),
    );
    assert_eq!(not_insensitive, ["db-1"]);
    // an unanchored pattern matches inside, and a nullable operand answers NULL
    let inside: Vec<String> = base()
        .filter(servers::name.regex_match("b-[0-9]$"))
        .load(&mut conn)
        .await
        .unwrap();
    assert_eq!(inside.len(), 2);
    let on_null: Vec<Option<bool>> = servers::table
        .filter(servers::cluster_id.eq(cluster))
        .select(servers::alias.regex_match("x"))
        .load(&mut conn)
        .await
        .unwrap();
    assert_eq!(
        on_null,
        vec![None, None, None],
        "no server has an alias: NULL, as in SQL"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_text_column_is_read_as_jsonb_after_the_validity_guard() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let (_, cluster) = seed_cluster(&mut conn, "js").await;
    let (good, bad) = (Uuid::new_v4(), Uuid::new_v4());
    for (id, metadata) in [
        (good, Some(r#"{"dim_hash": "abc", "n": 1}"#)),
        (bad, Some("{not json")),
        (Uuid::new_v4(), None),
    ] {
        diesel::insert_into(incidents::table)
            .values((
                incidents::id.eq(id),
                incidents::cluster_id.eq(cluster),
                incidents::title.eq("t"),
                incidents::metadata_json.eq(metadata),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    // the guard keeps the text that parses; only then is it read as jsonb
    let rows: Vec<(Uuid, Option<String>, Option<String>)> = incidents::table
        .filter(pg_input_is_valid(incidents::metadata_json, "jsonb").eq(true))
        .select((
            incidents::id,
            incidents::metadata_json
                .parse_as_jsonb()
                .retrieve_as_text("dim_hash"),
            jsonb_typeof(incidents::metadata_json.parse_as_jsonb()),
        ))
        .load(&mut conn)
        .await
        .unwrap();
    assert_eq!(
        rows,
        vec![(good, Some("abc".to_string()), Some("object".to_string()))]
    );
    // without the guard the invalid text is an error of the statement, which is why the guard exists
    let unguarded = incidents::table
        .select(
            incidents::metadata_json
                .parse_as_jsonb()
                .retrieve_as_text("dim_hash"),
        )
        .load::<Option<String>>(&mut conn)
        .await;
    assert!(unguarded.is_err());
    // jsonb back to text, diesel's own typed cast, and a merge on the way (`(metadata::jsonb || patch)::text`)
    let merged: Option<String> = incidents::table
        .filter(incidents::id.eq(good))
        .select(
            incidents::metadata_json
                .parse_as_jsonb()
                .concat(json!({"threshold": 90}))
                .assume_not_null()
                .cast::<Text>()
                .nullable(),
        )
        .get_result(&mut conn)
        .await
        .unwrap();
    let merged: Value = serde_json::from_str(&merged.unwrap()).unwrap();
    assert_eq!(merged, json!({"dim_hash": "abc", "n": 1, "threshold": 90}));
}
