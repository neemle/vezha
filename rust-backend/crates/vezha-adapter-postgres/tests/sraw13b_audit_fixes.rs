//! VEZHA-29 S-RAW-13b: the fixes of the S-RAW-13 QA findings that need a real server. Database tier (`#[ignore]`d).
//!
//! * QF-1: the text of the oldest due instant is made in Rust (`timestamptz_text`) and is the server's own text, over a corpus that
//!   reaches both ends of the type, an `infinity` row included (the old `min(created_at)::TEXT` printed it, and so does the run);
//! * QF-4: a run pins `plan_cache_mode = force_custom_plan` on its session whatever the database's default and the connection string's
//!   own `options` say, and the text of the oldest instant is UTC whatever the zone of the session is;
//! * QF-6: the audit read with a row stamped `infinity` / `-infinity`: a page that SKIPS the row answers, a page that RETURNS it fails
//!   at the step that reads the rows (the pinned decision: see `## VEZHA-29 S-RAW-13b` in `rust-backend/TESTING.md`).
mod common;

use std::time::Duration;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::QueryableByName;
use diesel::sql_query;
use diesel::sql_types::{BigInt, Text};
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::audit_retention::{PINNED_PLAN_CACHE_MODE, timestamptz_text};
use vezha_adapter_postgres::{PgAuditLog, PgAuditRetention, PgConfig};
use vezha_application::audit_log::{AuditLog, AuditWindow, PageStep};
use vezha_application::audit_retention::{AuditRetention, RunBounds};

fn bounds() -> RunBounds {
    RunBounds {
        statement_timeout: Duration::from_secs(30),
        lock_timeout: Duration::from_secs(5),
        connect_limit: Duration::from_secs(10),
    }
}

async fn seed_cluster(conn: &mut AsyncPgConnection) -> (Uuid, Uuid) {
    let (owner, cluster) = (Uuid::new_v4(), Uuid::new_v4());
    conn.batch_execute(&format!(
        "INSERT INTO app_users (id, email, password, name, is_admin) VALUES ('{owner}', '{owner}@b.test', 'x', 'u', false); \
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{owner}', 'c', 300)"
    ))
    .await
    .expect("seed");
    (owner, cluster)
}

#[derive(QueryableByName)]
struct Text1 {
    #[diesel(sql_type = Text)]
    t: String,
}

/// The server's text of the instant `micros` microseconds after 2000-01-01 00:00:00 UTC, in a UTC session: the day part and the
/// microsecond part are added separately so that neither loses precision in the interval arithmetic.
async fn server_text(conn: &mut AsyncPgConnection, micros: i64) -> String {
    let days = micros.div_euclid(86_400_000_000);
    let rest = micros.rem_euclid(86_400_000_000);
    sql_query(
        "SELECT ('2000-01-01 00:00:00+00'::timestamptz + $1::bigint * interval '1 day' + $2::bigint * interval '1 microsecond')::text AS t",
    )
    .bind::<BigInt, _>(days)
    .bind::<BigInt, _>(rest)
    .get_result::<Text1>(conn)
    .await
    .expect("the server's text")
    .t
}

/// A deterministic spread (a linear congruential generator): instants of every size, the two ends of the type's range included.
fn corpus() -> Vec<i64> {
    let mut values = vec![
        0,
        1,
        -1,
        999_999,
        1_000_000,
        86_399_999_999,
        86_400_000_000,
        -86_400_000_000,
        // 2000-02-29, 2100-03-01, 1900-03-01, the year 1 and 1 BC, 4713 BC (the type's lower end is 4714-11-24 BC), 294000 AD
        59 * 86_400_000_000,
        36_584 * 86_400_000_000,
        -(36_524 - 59) * 86_400_000_000,
        -730_119 * 86_400_000_000,
        -730_120 * 86_400_000_000,
        -2_100_000_000_000_000_00,
        9_000_000_000_000_000_000,
    ];
    let mut x: u64 = 0x2545_F491_4F6C_DD1D;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    // every day of a leap century boundary, microsecond by microsecond edges, then the wide spread
    for _ in 0..1500 {
        // within 1900..2200
        let span = 300i64 * 366 * 86_400_000_000;
        values.push((next() % span as u64) as i64 - span / 3);
    }
    for _ in 0..1500 {
        // the whole range of the type, both signs
        let value = (next() % 9_000_000_000_000_000_000u64) as i64;
        values.push(if next() % 3 == 0 {
            -(value % 2_100_000_000_000_000_00)
        } else {
            value
        });
    }
    values
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_oldest_instant_is_printed_as_the_server_prints_it_over_a_corpus() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    conn.batch_execute("SET TimeZone = 'UTC'; SET DateStyle = 'ISO, MDY'")
        .await
        .expect("a UTC session");
    for micros in corpus() {
        let expected = server_text(&mut conn, micros).await;
        assert_eq!(
            timestamptz_text(micros),
            expected,
            "{micros} microseconds after 2000-01-01"
        );
    }
    // the two infinities are what the type prints for its two special values
    for (micros, text) in [(i64::MAX, "infinity"), (i64::MIN, "-infinity")] {
        let on_server: Text1 = sql_query(format!("SELECT '{text}'::timestamptz::text AS t"))
            .get_result(&mut conn)
            .await
            .expect("infinity");
        assert_eq!(timestamptz_text(micros), on_server.t);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_infinite_row_is_reported_as_the_oldest_and_never_an_error() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let (owner, cluster) = seed_cluster(&mut conn).await;
    conn.batch_execute(&format!(
        "INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type, created_at) VALUES \
         ('{cluster}', 'User', '{owner}', 'ServiceRestart', 'Server', '-infinity'), \
         ('{cluster}', 'User', '{owner}', 'ServiceRestart', 'Server', now() - interval '40 days'), \
         ('{cluster}', 'User', '{owner}', 'ServiceRestart', 'Server', 'infinity')"
    ))
    .await
    .expect("rows");
    let store = PgAuditRetention::new(&db.config(1)).expect("the store");
    let mut run = store.open_run(bounds()).await.expect("open");
    let due = run
        .count_due(30)
        .await
        .expect("the count of a table with an infinite row");
    assert_eq!(
        due.rows, 2,
        "-infinity and the 40-day row are due, +infinity never is"
    );
    assert_eq!(due.oldest.as_deref(), Some("-infinity"));
    let old: Text1 = sql_query("SELECT min(created_at)::TEXT AS t FROM audit_log WHERE created_at < now() - interval '30 days'")
        .get_result(&mut conn)
        .await
        .expect("the old text");
    assert_eq!(
        Some(old.t.as_str()),
        due.oldest.as_deref(),
        "the old report's `min(created_at)::TEXT` named the same instant"
    );
    // and the batches delete the infinite row like any other due row
    assert_eq!(
        run.delete_batch(
            vezha_application::audit_retention::RowClass::Ordinary,
            30,
            10
        )
        .await,
        Ok(2)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_run_pins_its_plan_cache_mode_and_names_instants_in_utc_whatever_the_database_and_the_string_say()
 {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let (owner, cluster) = seed_cluster(&mut conn).await;
    #[derive(QueryableByName)]
    struct Name {
        #[diesel(sql_type = Text)]
        n: String,
    }
    let name = sql_query("SELECT current_database()::text AS n")
        .get_result::<Name>(&mut conn)
        .await
        .expect("name")
        .n;
    conn.batch_execute(&format!(
        "ALTER DATABASE \"{name}\" SET plan_cache_mode = force_generic_plan; ALTER DATABASE \"{name}\" SET TimeZone = 'Asia/Tokyo'; \
         INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type, created_at) \
         VALUES ('{cluster}', 'User', '{owner}', 'ServiceRestart', 'Server', timestamptz '2026-12-13 10:00:00.250+00' - interval '60 days')"
    ))
    .await
    .expect("the database's defaults");
    let separator = if db.url().contains('?') { '&' } else { '?' };
    // (1) a plain string, (2) a string whose own `options` set the mode to `auto` and the zone to somewhere else
    for url in [
        db.url().to_string(),
        format!(
            "{}{separator}options=-c%20plan_cache_mode%3Dauto%20-c%20TimeZone%3DEurope%2FBerlin",
            db.url()
        ),
    ] {
        let config = PgConfig::new(&url, 1).expect("config");
        let store = PgAuditRetention::new(&config).expect("the store");
        let mut run = store.open_run(bounds()).await.expect("open");
        assert_eq!(
            run.plan_cache_mode().await.as_deref(),
            Ok(PINNED_PLAN_CACHE_MODE),
            "the run plans with its values: {url}"
        );
        assert_eq!(PINNED_PLAN_CACHE_MODE, "force_custom_plan");
        let due = run.count_due(30).await.expect("count");
        assert_eq!(
            due.oldest.as_deref(),
            Some("2026-10-14 10:00:00.25+00"),
            "the text of the instant is UTC whatever the database's zone is"
        );
    }
}

/// QF-6, the decision pinned: the typed page computes the age of the rows it RETURNS in Rust, so a row stamped `infinity` that the offset
/// skips no longer breaks the page (the old statement computed `now() - created_at` for every row it walked and answered the fixed 500),
/// and a page that RETURNS an infinite row fails at the step that reads the rows, on both trees (nothing can show an age of "since ever").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_page_that_skips_an_infinite_row_answers_and_one_that_returns_it_fails_at_the_rows() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let (owner, cluster) = seed_cluster(&mut conn).await;
    conn.batch_execute(&format!(
        "INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type, created_at) VALUES \
         ('{cluster}', 'User', '{owner}', 'Newest', 'Server', 'infinity'), \
         ('{cluster}', 'User', '{owner}', 'Second', 'Server', now() - interval '1 hour'), \
         ('{cluster}', 'User', '{owner}', 'Third', 'Server', now() - interval '2 hours')"
    ))
    .await
    .expect("rows");
    let log = PgAuditLog::new(db.pool(2));
    let window = AuditWindow::default();
    // newest first: the infinite row is first. A page that starts after it answers.
    let skipped = log
        .page(cluster, &window, 1, 1)
        .await
        .expect("a page that skips the infinite row");
    assert_eq!(skipped.total, 3);
    assert_eq!(skipped.items.len(), 1);
    assert_eq!(skipped.items[0].action, "Second");
    // a page that returns it fails at the rows (the count before it was fine)
    let returned = log
        .page(cluster, &window, 2, 0)
        .await
        .expect_err("a page that returns an infinite row");
    assert_eq!(returned.step, PageStep::Rows, "{returned:?}");
}
