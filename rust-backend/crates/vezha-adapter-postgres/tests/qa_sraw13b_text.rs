//! VEZHA-29 S-RAW-13b QA: the text of the oldest due instant (`timestamptz_text`, S-RAW-13b QF-1) against the server's own text, on a corpus the
//! dev did not use: instants written to the server as TEXT in many time zones (BC dates, the two ends of the type, microsecond edges, month
//! ends, leap days of 1600 / 1900 / 2000 / 2100 / 2400), read back as the WIRE value (`PgTimestamp`) and printed twice, by the server and by
//! `timestamptz_text`; and END TO END through the port: one due row at a time, `count_due` of the run against `min(created_at)::text` of a UTC
//! session. Database tier (`#[ignore]`d). Asserts equality only.
mod common;

use std::time::Duration;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::pg::data_types::PgTimestamp;
use diesel::sql_types::{Text, Timestamptz};
use diesel::{QueryableByName, sql_query};
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::PgAuditRetention;
use vezha_adapter_postgres::audit_retention::timestamptz_text;
use vezha_application::audit_retention::{AuditRetention, RunBounds};

#[derive(QueryableByName)]
struct Both {
    #[diesel(sql_type = Timestamptz)]
    t: PgTimestamp,
    #[diesel(sql_type = Text)]
    txt: String,
}

#[derive(QueryableByName)]
struct One {
    #[diesel(sql_type = Text)]
    txt: String,
}

/// A corpus of literals: (year, month, day, hour, minute, second, microsecond, bc, zone).
fn literals() -> Vec<String> {
    let zones = [
        "+00", "+09", "-05:30", "+14", "-12", "+05:45", "+01", "-08", "+00:30",
    ];
    let mut out: Vec<String> = Vec::new();
    // month ends and starts, leap days, the calendar's turns, in AD
    for year in [
        1, 4, 100, 400, 1582, 1600, 1700, 1800, 1900, 1999, 2000, 2001, 2004, 2024, 2100, 2400,
        9999, 10000, 99999, 294276,
    ] {
        for (month, day) in [(1, 1), (2, 28), (2, 29), (3, 1), (4, 30), (12, 31), (7, 15)] {
            // 29 February of a non-leap year is refused by the server: the corpus keeps only what the server takes (checked at insert)
            out.push(format!("{year:04}-{month:02}-{day:02} 00:00:00+00"));
            out.push(format!("{year:04}-{month:02}-{day:02} 23:59:59.999999+00"));
        }
    }
    // BC: the server counts no year 0 (1 BC is the year before 1 AD); the lower end of the type is 4714-11-24 BC
    for year in [1, 2, 4, 5, 44, 100, 101, 400, 1000, 4000, 4713] {
        for (month, day) in [(1, 1), (2, 28), (2, 29), (3, 1), (12, 31), (11, 24)] {
            out.push(format!("{year:04}-{month:02}-{day:02} 12:00:00+00 BC"));
            out.push(format!(
                "{year:04}-{month:02}-{day:02} 00:00:00.000001+00 BC"
            ));
        }
    }
    out.push("4714-11-24 00:00:00+00 BC".to_string());
    out.push("4714-11-24 00:00:01+00 BC".to_string());
    // microsecond edges: trailing zeros, single digits, the full width
    for fraction in [
        "", ".1", ".10", ".100000", ".12", ".120000", ".123", ".1234", ".12345", ".123456",
        ".000001", ".000010", ".999999", ".5", ".500000", ".000100", ".001000", ".010000",
    ] {
        out.push(format!("2026-12-14 10:20:30{fraction}+00"));
        out.push(format!("1999-12-31 23:59:59{fraction}+00"));
        out.push(format!("0044-03-15 12:00:00{fraction}+00 BC"));
    }
    // zones: the same wall clock read at many offsets crosses the day, the month, the year and the era
    for zone in zones {
        for wall in [
            "2000-01-01 00:00:00",
            "1999-12-31 23:59:59.5",
            "2026-03-01 00:00:00.000001",
            "2024-02-29 23:00:00",
            "0001-01-01 00:30:00",
            "0001-12-31 23:30:00 BC",
            "1900-02-28 23:59:59.999999",
            "2100-03-01 00:00:00.1",
        ] {
            // the era marker comes last in the literal
            if let Some(rest) = wall.strip_suffix(" BC") {
                out.push(format!("{rest}{zone} BC"));
            } else {
                out.push(format!("{wall}{zone}"));
            }
        }
    }
    // a deterministic spread of calendar instants (xorshift of its own seed)
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = move || {
        x ^= x << 7;
        x ^= x >> 9;
        x ^= x << 8;
        x
    };
    for i in 0..1700u64 {
        let bc = i % 5 == 0;
        let year = if bc {
            1 + next() % 4712
        } else {
            1 + next() % 3000
        };
        let (month, day) = (1 + next() % 12, 1 + next() % 28);
        let (h, m, s) = (next() % 24, next() % 60, next() % 60);
        let micro = if i % 3 == 0 { 0 } else { next() % 1_000_000 };
        let zone = zones[(next() % zones.len() as u64) as usize];
        out.push(format!(
            "{year:04}-{month:02}-{day:02} {h:02}:{m:02}:{s:02}.{micro:06}{zone}{}",
            if bc { " BC" } else { "" }
        ));
    }
    out
}

async fn utc_session(conn: &mut AsyncPgConnection) {
    conn.batch_execute("SET TimeZone = 'UTC'; SET DateStyle = 'ISO, MDY'")
        .await
        .expect("a UTC session");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qab_the_wire_value_is_printed_as_the_server_prints_it_over_a_literal_corpus() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    utc_session(&mut conn).await;
    let (mut taken, mut refused) = (0usize, 0usize);
    for literal in literals() {
        let got = sql_query("SELECT $1::timestamptz AS t, ($1::timestamptz)::text AS txt")
            .bind::<Text, _>(literal.clone())
            .get_result::<Both>(&mut conn)
            .await;
        let Ok(both) = got else {
            // a literal the server refuses (29 February of a common year, a year out of range): not part of the corpus
            refused += 1;
            utc_session(&mut conn).await;
            continue;
        };
        assert_eq!(
            timestamptz_text(both.t.0),
            both.txt,
            "the literal {literal:?} is {} microseconds after 2000-01-01",
            both.t.0
        );
        taken += 1;
    }
    for special in ["infinity", "-infinity"] {
        let both = sql_query("SELECT $1::timestamptz AS t, ($1::timestamptz)::text AS txt")
            .bind::<Text, _>(special)
            .get_result::<Both>(&mut conn)
            .await
            .expect("the special value");
        assert_eq!(timestamptz_text(both.t.0), both.txt, "{special}");
        taken += 1;
    }
    eprintln!(
        "QAB-TEXT wire corpus: {taken} instants compared, {refused} literals refused by the server"
    );
    assert!(taken >= 2000, "the corpus is large: {taken}");
}

/// End to end through the port: the report's `oldest` for ONE due row at a time against what a UTC session prints for `min(created_at)`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qab_the_report_of_the_oldest_row_is_the_servers_text_in_utc_for_every_zone_the_session_may_have()
 {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let (owner, cluster) = (Uuid::new_v4(), Uuid::new_v4());
    conn.batch_execute(&format!(
        "INSERT INTO app_users (id, email, password, name, is_admin) VALUES ('{owner}', '{owner}@qa.test', 'x', 'u', false); \
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{owner}', 'c', 300)"
    ))
    .await
    .expect("seed");
    let store = PgAuditRetention::new(&db.config(1)).expect("the store");
    let mut run = store
        .open_run(RunBounds {
            statement_timeout: Duration::from_secs(30),
            lock_timeout: Duration::from_secs(5),
            connect_limit: Duration::from_secs(10),
        })
        .await
        .expect("a run");
    let mut compared = 0usize;
    // (the database's own zone is set by `ALTER DATABASE`: the run's text must not follow it)
    for (n, literal) in literals().into_iter().enumerate().step_by(3) {
        // only instants that are DUE (before now minus 30 days) are in a report
        let inserted = conn
            .batch_execute(&format!(
                "DELETE FROM audit_log; INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, metadata, ip, created_at) \
                 SELECT gen_random_uuid(), '{cluster}', 'User', '{owner}', 'ServiceRestart', 'Server', '{{}}'::jsonb, NULL, ts \
                 FROM (SELECT '{literal}'::timestamptz AS ts) q WHERE ts < now() - interval '31 days'"
            ))
            .await;
        if inserted.is_err() {
            continue;
        }
        utc_session(&mut conn).await;
        let expected =
            sql_query("SELECT coalesce(min(created_at)::text, '') AS txt FROM audit_log")
                .get_result::<One>(&mut conn)
                .await
                .expect("the server's text")
                .txt;
        let due = run.count_due(30).await.expect("count_due");
        assert_eq!(
            due.oldest.clone().unwrap_or_default(),
            expected,
            "case {n}: {literal:?}"
        );
        compared += 1;
        if n % 30 == 0 {
            // a session in another zone and style on the SAME server must not change what the run prints
            conn.batch_execute("SET TimeZone = 'Asia/Tokyo'; SET DateStyle = 'German, DMY'")
                .await
                .expect("another zone");
            let due_again = run.count_due(30).await.expect("count_due");
            assert_eq!(
                due_again.oldest.unwrap_or_default(),
                expected,
                "case {n}: the run's text does not follow another session's zone"
            );
            utc_session(&mut conn).await;
        }
    }
    eprintln!(
        "QAB-TEXT end to end: {compared} reports compared with min(created_at)::text of a UTC session"
    );
    assert!(compared >= 300, "{compared}");
    // the database default zone and datestyle of a Tokyo server: the old text followed them, the new one is UTC
    let name: String = sql_query("SELECT current_database() AS txt")
        .get_result::<One>(&mut conn)
        .await
        .expect("name")
        .txt;
    conn.batch_execute(&format!(
        "ALTER DATABASE \"{name}\" SET TimeZone = 'Asia/Tokyo'; ALTER DATABASE \"{name}\" SET DateStyle = 'German, DMY'"
    ))
    .await
    .expect("alter");
    let mut tokyo = store
        .open_run(RunBounds {
            statement_timeout: Duration::from_secs(30),
            lock_timeout: Duration::from_secs(5),
            connect_limit: Duration::from_secs(10),
        })
        .await
        .expect("a run on a Tokyo database");
    conn.batch_execute(&format!(
        "DELETE FROM audit_log; INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, metadata, ip, created_at) \
         VALUES (gen_random_uuid(), '{cluster}', 'User', '{owner}', 'ServiceRestart', 'Server', '{{}}', NULL, '2020-01-02 03:04:05.5+00')"
    ))
    .await
    .expect("one row");
    let text = tokyo.count_due(30).await.expect("count").oldest;
    eprintln!("QAB-TEXT on a Tokyo / German-style database the run prints {text:?}");
    assert_eq!(text.as_deref(), Some("2020-01-02 03:04:05.5+00"));
}
