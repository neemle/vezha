//! VEZHA-29 S-RAW-2b (the QA finding QF-2 of S-RAW-2): `metric_samples_1m` has TWO declarations because it has two forms. The live metrics
//! database is a TimescaleDB continuous aggregate with eight columns; the plain partitioned form of VEZHA-31 has a ninth, the generated
//! `labels_key`. A default read of a nine-column declaration fails on the live aggregate at run time (42703), so:
//!
//! * the READ table (`schema::metric_samples_1m`) has the eight columns of the aggregate, and its default select, `find` and `load` name
//!   no ninth (plain: the statement text; database tier: a read on the partitioned form, the one form the disposable server has);
//! * the nine-column form is `schema_partitioned::metric_samples_1m`, imported by NOTHING in the production sources of the workspace
//!   until S-RAW-16 (the rollup of the partitioned stack) does: a plain source scan pins it.
mod common;

use std::path::{Path, PathBuf};

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::prelude::*;
use diesel::query_builder::AsQuery;
use diesel_async::RunQueryDsl;
use time::{Date, Month, OffsetDateTime};
use vezha_adapter_postgres::schema::metric_samples_1m;
use vezha_adapter_postgres::schema_partitioned::metric_samples_1m as nine;

type Row = (OffsetDateTime, String, String, String, f64, f64, f64, i64);
/// The nine columns of the partitioned form: the eight of [`Row`] and the generated `labels_key`.
type NineRow = (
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

fn text(query: &impl diesel::query_builder::QueryFragment<diesel::pg::Pg>) -> String {
    diesel::debug_query::<diesel::pg::Pg, _>(query).to_string()
}

#[test]
fn the_read_table_names_the_eight_columns_of_the_aggregate_and_never_the_ninth() {
    let all = text(&metric_samples_1m::table.as_query());
    assert!(!all.contains("labels_key"), "{all}");
    assert_eq!(all.matches("\"metric_samples_1m\".\"").count(), 8, "{all}");
    let found = text(&metric_samples_1m::table.find(("s", OffsetDateTime::UNIX_EPOCH, "k", "l")));
    assert!(!found.contains("labels_key"), "{found}");
    let nine = text(&nine::table.as_query());
    assert!(nine.contains("labels_key"), "{nine}");
    assert_eq!(
        nine.matches("\"metric_samples_1m\".\"").count(),
        9,
        "{nine}"
    );
}

/// The files of the production sources of the workspace (`crates/*/src`), outside the files that declare or document the nine-column form.
fn sources() -> Vec<(PathBuf, String)> {
    fn walk(dir: &Path, out: &mut Vec<(PathBuf, String)>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .expect("read a source directory")
            .map(|e| e.expect("a directory entry").path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).expect("read a source file");
                out.push((path, text));
            }
        }
    }
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut out = Vec::new();
    for entry in std::fs::read_dir(&crates).expect("the crates directory") {
        let src = entry.expect("a crate").path().join("src");
        if src.is_dir() {
            walk(&src, &mut out);
        }
    }
    out
}

/// Does a code line (not a comment) name the module `schema_partitioned` as a whole word? (The backend's own
/// `metrics_schema_partitioned`, the start-up SQL of the partitioned stack, is another word and is not it.)
fn names_the_module(text: &str) -> bool {
    text.lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .any(|line| {
            line.match_indices("schema_partitioned").any(|(at, _)| {
                !line[..at]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_')
            })
        })
}

#[test]
fn the_scan_tells_the_module_from_a_word_that_contains_its_name() {
    assert!(names_the_module(
        "use vezha_adapter_postgres::schema_partitioned::metric_samples_1m;"
    ));
    assert!(names_the_module(
        "    crate::schema_partitioned::metric_samples_1m::table"
    ));
    assert!(!names_the_module("mod metrics_schema_partitioned;"));
    assert!(!names_the_module("//! see [`crate::schema_partitioned`]"));
}

#[test]
fn nothing_in_the_production_sources_names_the_nine_column_form() {
    let mut users = Vec::new();
    for (path, text) in sources() {
        let name = path.to_string_lossy().replace('\\', "/");
        // the declaration itself, and the line of `lib.rs` that makes it a module
        if name.ends_with("vezha-adapter-postgres/src/schema_partitioned.rs")
            || name.ends_with("vezha-adapter-postgres/src/lib.rs")
        {
            continue;
        }
        if names_the_module(&text) {
            users.push(name);
        }
    }
    assert!(
        users.is_empty(),
        "the nine-column form of metric_samples_1m is for the rollup of S-RAW-16 only (the live TimescaleDB aggregate has eight columns): {users:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn on_the_partitioned_form_the_read_table_and_the_nine_column_table_both_read() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create_with_metrics().await;
    let mut conn = db.connection().await;
    let bucket = Date::from_calendar_date(2026, Month::March, 3)
        .unwrap()
        .with_hms(10, 0, 0)
        .unwrap()
        .assume_utc();
    // a partition for the bucket (the partitioned form has none by itself)
    diesel_async::SimpleAsyncConnection::batch_execute(
        &mut conn,
        "CREATE TABLE sraw2b_all PARTITION OF metric_samples_1m FOR VALUES FROM ('2000-01-01') TO ('2100-01-01')",
    )
    .await
    .unwrap();
    // the insert names the eight columns (the ninth is generated), through the READ table
    diesel::insert_into(metric_samples_1m::table)
        .values((
            metric_samples_1m::bucket.eq(bucket),
            metric_samples_1m::server_id.eq("s1"),
            metric_samples_1m::metric_key.eq("cpu"),
            metric_samples_1m::labels_json.eq(""),
            metric_samples_1m::avg_val.eq(1.0),
            metric_samples_1m::min_val.eq(0.5),
            metric_samples_1m::max_val.eq(2.0),
            metric_samples_1m::sample_count.eq(3_i64),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    // the read table's default select is the eight columns, and reads the row
    let rows: Vec<Row> = metric_samples_1m::table.load(&mut conn).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].7, 3);
    // `find` on the natural key (a filter) reads it too
    let found: i64 = metric_samples_1m::table
        .find(("s1", bucket, "cpu", ""))
        .select(metric_samples_1m::sample_count)
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(found, 3);
    // and the nine-column declaration reads the same row with its generated key
    let nine_rows: Vec<NineRow> = nine::table.load(&mut conn).await.unwrap();
    assert_eq!(nine_rows.len(), 1);
    assert_eq!(nine_rows[0].8.len(), 64);
}
