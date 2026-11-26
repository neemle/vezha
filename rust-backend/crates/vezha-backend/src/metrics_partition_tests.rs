//! VEZHA-31, first slices: the partition manager (`metrics_partition`) and the partitioned schema
//! (`metrics_schema_partitioned`).
//!
//! * plain tier: the boundary math, the names and their round trip, the DDL text, the storage
//!   verdict, the identifier checks;
//! * database tier (each test has its own database from the harness, so names never collide): the
//!   schema applies twice, `ensure_between` is idempotent and race free, a row lands in the right
//!   partition (a boundary row in the later one), the session time zone moves nothing, the writer's
//!   ensure-and-retry saves a row once and only once, the storage kinds are told apart.

use super::connect_postgres;
use super::datetime;
use super::datetime::test_support::{from_micros, utc};
use super::metrics_partition::{
    Bounds, MAX_PARTITIONS_PER_CALL, PartitionSpec, Storage, civil, classify, detect_storage,
    ensure_at, ensure_between, execute_with_partition_retry, is_no_partition_error,
    list_partitions, valid_identifier,
};
use super::metrics_schema_partitioned::PARTITIONED_METRICS_SCHEMA_SQL;
use super::pg_test_harness::TestDb;

// ---------------------------------------------------------------------------
// shared helpers (the other metrics test files use them)
// ---------------------------------------------------------------------------

/// A fresh database with the partitioned schema applied, and a connection to it.
pub(super) async fn fresh() -> (TestDb, tokio_postgres::Client) {
    let db = TestDb::create_empty().await.expect("a test database");
    let client = connect_postgres(db.url(), "metrics-test")
        .await
        .expect("connect to the test database");
    client
        .batch_execute(PARTITIONED_METRICS_SCHEMA_SQL)
        .await
        .expect("the partitioned schema applies");
    (db, client)
}

/// A second connection to the same database.
pub(super) async fn connect_to(db: &TestDb) -> tokio_postgres::Client {
    connect_postgres(db.url(), "metrics-test-2")
        .await
        .expect("a second connection")
}

/// The splitmix64 generator: a fixed seed gives the same data on every run.
pub(super) struct Rng(pub u64);

impl Rng {
    pub(super) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub(super) fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn names(plan: &[Bounds], spec: &PartitionSpec) -> Vec<String> {
    plan.iter().map(|b| spec.name_of(b.from)).collect()
}

// ---------------------------------------------------------------------------
// plain tier
// ---------------------------------------------------------------------------

#[test]
fn a_boundary_instant_belongs_to_the_later_six_hour_partition() {
    let spec = PartitionSpec::raw();
    // the instant 18:00:00.000000 starts the 18:00 partition; one microsecond earlier is in 12:00
    let boundary = utc(2026, 11, 25, 18, 0, 0);
    assert_eq!(spec.bounds_of(boundary).from, boundary);
    assert_eq!(spec.bounds_of(boundary).to, utc(2026, 11, 26, 0, 0, 0));
    let before = from_micros(datetime::unix_secs(boundary) * 1_000_000 - 1);
    assert_eq!(spec.bounds_of(before).from, utc(2026, 11, 25, 12, 0, 0));
    assert_eq!(spec.bounds_of(before).to, boundary);
    // the last second of a day and the first of the next
    assert_eq!(
        spec.bounds_of(utc(2026, 11, 25, 23, 59, 59)).from,
        utc(2026, 11, 25, 18, 0, 0)
    );
    assert_eq!(
        spec.bounds_of(utc(2026, 11, 26, 0, 0, 0)).from,
        utc(2026, 11, 26, 0, 0, 0)
    );
    // an instant inside the partition
    assert_eq!(
        spec.bounds_of(utc(2026, 11, 25, 5, 59, 59)).from,
        utc(2026, 11, 25, 0, 0, 0)
    );
}

#[test]
fn a_daily_partition_starts_at_midnight_utc() {
    let spec = PartitionSpec::rollup();
    let b = spec.bounds_of(utc(2026, 11, 25, 23, 59, 59));
    assert_eq!(b.from, utc(2026, 11, 25, 0, 0, 0));
    assert_eq!(b.to, utc(2026, 11, 26, 0, 0, 0));
    assert_eq!(
        spec.bounds_of(utc(2026, 11, 26, 0, 0, 0)).from,
        utc(2026, 11, 26, 0, 0, 0)
    );
}

#[test]
fn names_are_utc_and_round_trip_and_foreign_names_are_not_ours() {
    let raw = PartitionSpec::raw();
    let rollup = PartitionSpec::rollup();
    assert_eq!(
        raw.name_of(utc(2026, 11, 25, 18, 0, 0)),
        "metric_samples_2026112518"
    );
    assert_eq!(
        raw.name_of(utc(2027, 1, 1, 0, 0, 0)),
        "metric_samples_2027010100"
    );
    assert_eq!(
        rollup.name_of(utc(2026, 11, 25, 0, 0, 0)),
        "metric_samples_1m_20261125"
    );
    for t in [
        utc(2026, 11, 25, 18, 0, 0),
        utc(2028, 2, 29, 6, 0, 0),
        utc(2026, 12, 31, 18, 0, 0),
        utc(1969, 12, 31, 18, 0, 0),
    ] {
        assert_eq!(raw.parse_name(&raw.name_of(t)), Some(t), "{t:?}");
    }
    assert_eq!(
        rollup.parse_name("metric_samples_1m_20260301"),
        Some(utc(2026, 3, 1, 0, 0, 0))
    );
    for foreign in [
        "metric_samples",
        "metric_samples_archive",
        "metric_samples_20261125",       // a daily name is not a raw name
        "metric_samples_1m_2026112518",  // an hourly name is not a rollup name
        "metric_samples_1m_20261125",    // the rollup's is not the raw one's
        "metric_samples_2026112524",     // hour 24
        "metric_samples_2026112507",     // hour 7 is not a boundary of 6 hour partitions
        "metric_samples_2026113118",     // 31 November does not exist
        "metric_samples_2026022918",     // 29 February 2026 does not exist
        "metric_samples_2026112518_old", // a suffix
        "metric_samples_+026112518",
        "other_2026112518",
    ] {
        assert_eq!(raw.parse_name(foreign), None, "{foreign}");
    }
    assert_eq!(rollup.parse_name("metric_samples_1m_20261325"), None);
    assert_eq!(rollup.parse_name("metric_samples_1m_20260230"), None);
}

#[test]
fn year_month_leap_day_and_pre_epoch_boundaries() {
    let raw = PartitionSpec::raw();
    // 31 December into 1 January
    let last = raw.bounds_of(utc(2026, 12, 31, 23, 59, 59));
    assert_eq!(raw.name_of(last.from), "metric_samples_2026123118");
    assert_eq!(raw.name_of(last.to), "metric_samples_2027010100");
    // the leap day exists in 2028 and not in 2100
    assert_eq!(
        raw.bounds_of(utc(2028, 2, 28, 23, 0, 0)).to,
        utc(2028, 2, 29, 0, 0, 0)
    );
    assert_eq!(
        raw.bounds_of(utc(2100, 2, 28, 23, 0, 0)).to,
        utc(2100, 3, 1, 0, 0, 0)
    );
    // before the epoch the floor still goes down, not toward zero
    let b = raw.bounds_of(utc(1969, 12, 31, 23, 0, 0));
    assert_eq!(b.from, utc(1969, 12, 31, 18, 0, 0));
    assert_eq!(raw.name_of(b.from), "metric_samples_1969123118");
    assert_eq!(civil(utc(2026, 12, 31, 18, 0, 0)), (2026, 12, 31, 18));
    // the days a US / EU clock changes (2026-03-08, 2026-03-29, 2026-10-25, 2026-11-01) have
    // exactly four 6 hour partitions of 21600 seconds each: boundaries are UTC
    for (m, d) in [(3, 8), (3, 29), (10, 25), (11, 1)] {
        let day = utc(2026, m, d, 0, 0, 0);
        let end = utc(2026, m, d, 23, 59, 59);
        let plan = raw.plan(day, end);
        assert_eq!(plan.len(), 4, "2026-{m}-{d}");
        for b in &plan {
            assert_eq!(
                datetime::unix_secs(b.to) - datetime::unix_secs(b.from),
                21_600
            );
        }
        assert_eq!(plan[0].from, day);
    }
}

#[test]
fn the_plan_covers_a_range_without_a_gap_or_an_overlap() {
    let raw = PartitionSpec::raw();
    let now = utc(2026, 11, 25, 20, 17, 3);
    let (from, to) = raw.ensure_window(now);
    let plan = raw.plan(from, to);
    assert_eq!(plan.first().unwrap().from, utc(2026, 11, 25, 12, 0, 0));
    assert!(
        plan.last().unwrap().to > to,
        "the last partition holds the end of the window"
    );
    assert!(plan.last().unwrap().from <= to);
    for pair in plan.windows(2) {
        assert_eq!(pair[0].to, pair[1].from, "no gap and no overlap");
    }
    // every instant of the window is in exactly one partition of the plan
    for probe in [
        from,
        now,
        to,
        utc(2026, 11, 26, 0, 0, 0),
        utc(2026, 11, 27, 5, 59, 59),
    ] {
        let holders = plan
            .iter()
            .filter(|b| b.from <= probe && probe < b.to)
            .count();
        assert_eq!(holders, 1, "{probe:?}");
    }
    // 6 hours behind and 48 ahead: 12:00 on the 25th .. the partition holding 20:17 on the 27th (2 + 4 + 4)
    assert_eq!(plan.len(), 2 + 4 + 4);
    // an empty range makes no partition; a huge one is bounded
    assert!(raw.plan(to, from).is_empty());
    let huge = raw.plan(utc(2000, 1, 1, 0, 0, 0), utc(2026, 1, 1, 0, 0, 0));
    assert_eq!(huge.len(), MAX_PARTITIONS_PER_CALL);
    // the daily rollup: a day behind, two days ahead
    let daily = PartitionSpec::rollup();
    let (f, t) = daily.ensure_window(now);
    let plan = daily.plan(f, t);
    assert_eq!(plan.first().unwrap().from, utc(2026, 11, 24, 0, 0, 0));
    assert_eq!(plan.last().unwrap().from, utc(2026, 11, 27, 0, 0, 0));
    assert_eq!(plan.len(), 4);
}

#[test]
fn the_ddl_is_idempotent_and_the_bounds_carry_their_own_utc_offset() {
    let raw = PartitionSpec::raw();
    let b = raw.bounds_of(utc(2026, 11, 25, 18, 0, 0));
    let sql = raw.create_sql(b);
    assert_eq!(
        sql,
        "CREATE TABLE IF NOT EXISTS metric_samples_2026112518 PARTITION OF metric_samples \
         FOR VALUES FROM ('2026-11-25T18:00:00+00:00') TO ('2026-11-26T00:00:00+00:00')"
    );
    assert!(
        !sql.to_uppercase().contains("DEFAULT"),
        "no default partition"
    );
}

#[test]
fn the_advisory_lock_comes_first_in_one_batch_with_every_statement() {
    let raw = PartitionSpec::raw();
    // one implicit transaction: the lock, then the DDL of every partition
    let batch = raw.ensure_sql(&raw.plan(utc(2026, 11, 25, 0, 0, 0), utc(2026, 11, 25, 23, 0, 0)));
    // the lock timeout first (it bounds the wait for the advisory lock too), then the lock
    assert!(
        batch.starts_with(
            "SET LOCAL lock_timeout = 2000; \
             SELECT pg_advisory_xact_lock(hashtext('vezha.metrics.partitions'));"
        ),
        "{batch}"
    );
    assert_eq!(batch.matches("CREATE TABLE ").count(), 4);
    assert!(!batch.contains("BEGIN") && !batch.contains("COMMIT"));
    let lock_at = batch.find("pg_advisory_xact_lock").unwrap();
    let first_create = batch.find("CREATE TABLE").unwrap();
    assert!(lock_at < first_create);
}

#[test]
fn table_names_and_widths_are_checked_because_ddl_cannot_take_parameters() {
    for ok in ["metric_samples", "metric_samples_1m", "_x", "a"] {
        assert!(valid_identifier(ok), "{ok}");
        assert!(PartitionSpec::new(ok, 6).is_ok(), "{ok}");
    }
    for bad in [
        "",
        "Metric",
        "metric samples",
        "metric_samples; DROP TABLE users",
        "1abc",
        "a-b",
        "public.metric_samples",
        "\"quoted\"",
        &"a".repeat(41),
    ] {
        assert!(!valid_identifier(bad), "{bad:?}");
        assert!(PartitionSpec::new(bad, 6).is_err(), "{bad:?}");
    }
    for hours in [0, -6, 5, 7, 9, 10, 25, 48] {
        assert!(PartitionSpec::new("t", hours).is_err(), "{hours}");
    }
    for hours in [1, 2, 3, 4, 6, 8, 12, 24] {
        assert!(PartitionSpec::new("t", hours).is_ok(), "{hours}");
    }
}

#[test]
fn the_storage_verdict_prefers_timescale_then_the_relation_kind() {
    assert_eq!(classify(true, Some('r')), Storage::Legacy);
    assert_eq!(classify(true, None), Storage::Legacy);
    assert_eq!(classify(true, Some('p')), Storage::Legacy);
    assert_eq!(classify(false, Some('p')), Storage::Partitioned);
    assert_eq!(classify(false, Some('r')), Storage::Unpartitioned);
    assert_eq!(classify(false, Some('v')), Storage::Unpartitioned);
    assert_eq!(classify(false, None), Storage::Absent);
}

#[test]
fn the_new_schema_is_a_separate_constant_with_the_same_columns_and_no_timescale() {
    let sql = PARTITIONED_METRICS_SCHEMA_SQL;
    for forbidden in [
        "create_hypertable",
        "timescaledb",
        "add_compression_policy",
        "add_retention_policy",
        "add_continuous_aggregate_policy",
        "time_bucket",
        "MATERIALIZED VIEW",
        "DEFAULT PARTITION",
    ] {
        assert!(!sql.contains(forbidden), "{forbidden}");
    }
    assert!(sql.contains("PARTITION BY RANGE (recorded_at)"));
    assert!(sql.contains("PARTITION BY RANGE (bucket)"));
    assert!(sql.contains("USING BRIN (recorded_at)"));
    // the btree key is a fixed-size digest, never the raw labels text (VEZHA-31 F2)
    assert!(sql.contains("PRIMARY KEY (server_id, bucket, metric_key, labels_key)"));
    assert!(!sql.contains("PRIMARY KEY (server_id, bucket, metric_key, labels_json)"));
    assert!(sql.contains("labels_key TEXT GENERATED ALWAYS AS ("));
    assert!(sql.contains("sha256("));
    // every statement is idempotent
    for statement in sql.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        assert!(statement.contains("IF NOT EXISTS"), "{statement}");
    }
    // the five columns of the hypertable, unchanged
    for column in [
        "server_id TEXT NOT NULL",
        "metric_key TEXT NOT NULL",
        "metric_value DOUBLE PRECISION NOT NULL",
        "recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()",
        "labels_json TEXT NOT NULL DEFAULT ''",
    ] {
        assert!(sql.contains(column), "{column}");
    }
}

// ---------------------------------------------------------------------------
// database tier
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_partitioned_schema_applies_twice_and_has_the_expected_shape() {
    let (_db, client) = fresh().await;
    client
        .batch_execute(PARTITIONED_METRICS_SCHEMA_SQL)
        .await
        .expect("the second application changes nothing and does not fail");
    let kinds = client
        .query(
            "SELECT relname::TEXT, relkind::TEXT FROM pg_class \
             WHERE relname IN ('metric_samples', 'metric_samples_1m', 'metric_maintenance_state') \
             ORDER BY 1",
            &[],
        )
        .await
        .unwrap();
    let kinds: Vec<(String, String)> = kinds.iter().map(|r| (r.get(0), r.get(1))).collect();
    assert_eq!(
        kinds,
        vec![
            ("metric_maintenance_state".to_string(), "r".to_string()),
            ("metric_samples".to_string(), "p".to_string()),
            ("metric_samples_1m".to_string(), "p".to_string()),
        ]
    );
    // the raw table has the BRIN index and no btree; the rollup has its primary key
    let raw_indexes: Vec<String> = client
        .query(
            "SELECT pg_get_indexdef(indexrelid) FROM pg_index WHERE indrelid = 'metric_samples'::regclass",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(raw_indexes.len(), 1, "{raw_indexes:?}");
    assert!(
        raw_indexes[0].contains("USING brin (recorded_at)"),
        "{raw_indexes:?}"
    );
    let pk: String = client
        .query_one(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint \
             WHERE conrelid = 'metric_samples_1m'::regclass AND contype = 'p'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        pk,
        "PRIMARY KEY (server_id, bucket, metric_key, labels_key)"
    );
    // no partition yet, and no default one
    assert!(
        list_partitions(&client, "metric_samples")
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn ensure_creates_the_window_and_is_idempotent() {
    let (_db, client) = fresh().await;
    let raw = PartitionSpec::raw();
    let now = utc(2026, 11, 25, 20, 17, 3);
    let first = ensure_at(&client, &raw, now).await.unwrap();
    assert_eq!(first.wanted, 10);
    assert_eq!(first.created, 10);
    let listed = list_partitions(&client, "metric_samples").await.unwrap();
    let (from, to) = raw.ensure_window(now);
    let plan = raw.plan(from, to);
    assert_eq!(
        listed.iter().map(|p| p.name.clone()).collect::<Vec<_>>(),
        names(&plan, &raw)
    );
    for (p, b) in listed.iter().zip(&plan) {
        assert_eq!(p.bounds, *b, "{}", p.name);
        assert!(!p.detach_pending);
    }
    // again and again: nothing is created, nothing fails, the set is the same
    for _ in 0..3 {
        let again = ensure_at(&client, &raw, now).await.unwrap();
        assert_eq!(again.wanted, 10);
        assert_eq!(again.created, 0);
    }
    assert_eq!(
        list_partitions(&client, "metric_samples").await.unwrap(),
        listed
    );
    // a later now creates only the new tail
    let later = ensure_at(&client, &raw, utc(2026, 11, 26, 2, 0, 0))
        .await
        .unwrap();
    assert_eq!(later.created, 1);
    // the rollup table: daily partitions
    let rollup = PartitionSpec::rollup();
    let done = ensure_at(&client, &rollup, now).await.unwrap();
    assert_eq!((done.wanted, done.created), (4, 4));
    let days = list_partitions(&client, "metric_samples_1m").await.unwrap();
    assert_eq!(days[0].name, "metric_samples_1m_20261124");
    assert_eq!(days[0].bounds.to, utc(2026, 11, 25, 0, 0, 0));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn each_row_lands_in_its_partition_and_a_boundary_row_in_the_later_one() {
    let (_db, client) = fresh().await;
    let raw = PartitionSpec::raw();
    ensure_between(
        &client,
        &raw,
        utc(2026, 11, 25, 6, 0, 0),
        utc(2026, 11, 26, 6, 0, 0),
    )
    .await
    .unwrap();
    let cases = [
        // (recorded_at literal, the partition it must land in)
        ("2026-11-25 18:00:00+00", "metric_samples_2026112518"), // on the boundary: the later one
        ("2026-11-25 17:59:59.999999+00", "metric_samples_2026112512"),
        ("2026-11-26 00:00:00+00", "metric_samples_2026112600"),
        ("2026-11-25 06:00:00+00", "metric_samples_2026112506"),
        ("2026-11-26 05:59:59.999999+00", "metric_samples_2026112600"),
        ("2026-11-26 06:00:00+00", "metric_samples_2026112606"),
        // 23:30 at +05:30 is 18:00 UTC: the boundary again, so the later partition
        ("2026-11-25 23:30:00+05:30", "metric_samples_2026112518"),
    ];
    for (n, (at, _)) in cases.iter().enumerate() {
        client
            .execute(
                "INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at) \
                 VALUES ($1, 'k', 1, $2::TEXT::TIMESTAMPTZ)",
                &[&format!("s{n}"), at],
            )
            .await
            .unwrap();
    }
    for (n, (at, partition)) in cases.iter().enumerate() {
        let landed: String = client
            .query_one(
                "SELECT tableoid::regclass::TEXT FROM metric_samples WHERE server_id = $1",
                &[&format!("s{n}")],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(landed, *partition, "{at}");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_session_time_zone_moves_no_boundary_and_no_name() {
    let (db, base) = fresh().await;
    let raw = PartitionSpec::raw();
    let now = utc(2026, 11, 25, 20, 17, 3);
    // the reference: created from a UTC session
    base.batch_execute("SET TimeZone = 'UTC'").await.unwrap();
    ensure_at(&base, &raw, now).await.unwrap();
    let reference = list_partitions(&base, "metric_samples").await.unwrap();
    assert_eq!(reference.len(), 10);
    // the same range created from a session in each zone, in its own parent (same DDL text)
    for (n, zone) in [
        "America/New_York",
        "Asia/Kolkata",
        "Pacific/Auckland",
        "Asia/Kathmandu",
    ]
    .iter()
    .enumerate()
    {
        let parent = format!("tz_check_{n}");
        let spec = PartitionSpec::new(&parent, 6).unwrap();
        let client = connect_to(&db).await;
        client
            .batch_execute(&format!(
                "SET TimeZone = '{zone}'; \
                 CREATE TABLE {parent} (recorded_at TIMESTAMPTZ NOT NULL) PARTITION BY RANGE (recorded_at)"
            ))
            .await
            .unwrap();
        ensure_at(&client, &spec, now).await.unwrap();
        // listed from a session with a different zone and a different DateStyle
        client
            .batch_execute("SET TimeZone = 'Europe/Kyiv'; SET DateStyle = 'German, DMY'")
            .await
            .unwrap();
        let listed = list_partitions(&client, &parent).await.unwrap();
        assert_eq!(listed.len(), reference.len(), "{zone}");
        for (got, want) in listed.iter().zip(&reference) {
            assert_eq!(got.bounds, want.bounds, "{zone} {}", got.name);
            assert_eq!(
                got.name.strip_prefix(&parent),
                want.name.strip_prefix("metric_samples"),
                "{zone}"
            );
        }
        // a row written with the zone's own offset lands by its UTC instant
        client
            .batch_execute(&format!(
                "SET TimeZone = '{zone}'; INSERT INTO {parent} VALUES ('2026-11-25 12:00:00+00')"
            ))
            .await
            .unwrap();
        let landed: String = client
            .query_one(
                &format!("SELECT tableoid::regclass::TEXT FROM {parent}"),
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(landed, format!("{parent}_2026112512"), "{zone}");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_year_end_partitions_exist_and_take_rows_in_the_new_year() {
    let (_db, client) = fresh().await;
    let raw = PartitionSpec::raw();
    ensure_at(&client, &raw, utc(2026, 12, 31, 20, 0, 0))
        .await
        .unwrap();
    let listed = list_partitions(&client, "metric_samples").await.unwrap();
    let names: Vec<&str> = listed.iter().map(|p| p.name.as_str()).collect();
    assert!(names.contains(&"metric_samples_2026123118"), "{names:?}");
    assert!(names.contains(&"metric_samples_2027010100"), "{names:?}");
    assert!(names.contains(&"metric_samples_2027010218"), "{names:?}");
    client
        .execute(
            "INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at) \
             VALUES ('s', 'k', 1, '2027-01-01 00:00:00+00')",
            &[],
        )
        .await
        .unwrap();
    let landed: String = client
        .query_one("SELECT tableoid::regclass::TEXT FROM metric_samples", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(landed, "metric_samples_2027010100");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_connections_creating_the_same_partitions_at_once_never_fail() {
    let (db, a) = fresh().await;
    let b = connect_to(&db).await;
    let raw = PartitionSpec::raw();
    // 25 rounds, each a range nobody has created yet, asked by both connections at the same moment
    for round in 0..25_i64 {
        let from = utc(2026, 1, 1, 0, 0, 0);
        let from = datetime::plus_seconds(from, round * 8 * 6 * 3_600);
        let to = datetime::plus_seconds(from, 8 * 6 * 3_600 - 1);
        let (ra, rb) = tokio::join!(
            ensure_between(&a, &raw, from, to),
            ensure_between(&b, &raw, from, to)
        );
        let (ra, rb) = (ra.expect("connection a"), rb.expect("connection b"));
        assert_eq!(ra.wanted, 8);
        assert_eq!(rb.wanted, 8);
    }
    let listed = list_partitions(&a, "metric_samples").await.unwrap();
    assert_eq!(listed.len(), 25 * 8, "every partition exists exactly once");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_default_partition_is_not_listed_and_a_foreign_one_is_listed_by_its_bound() {
    let (_db, client) = fresh().await;
    client
        .batch_execute(
            "CREATE TABLE metric_samples_default PARTITION OF metric_samples DEFAULT; \
             CREATE TABLE metric_samples_archive PARTITION OF metric_samples \
               FOR VALUES FROM ('2026-01-01 00:00:00+00') TO ('2026-01-02 00:00:00+00')",
        )
        .await
        .unwrap();
    let listed = list_partitions(&client, "metric_samples").await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "metric_samples_archive");
    assert_eq!(listed[0].bounds.from, utc(2026, 1, 1, 0, 0, 0));
    // a table that is not partitioned, or does not exist, lists nothing
    assert!(
        list_partitions(&client, "metric_maintenance_state")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        list_partitions(&client, "no_such_table")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(list_partitions(&client, "x; DROP TABLE y").await.is_err());
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_write_with_no_partition_ensures_and_retries_once() {
    let (_db, client) = fresh().await;
    let raw = PartitionSpec::raw();
    let insert =
        "INSERT INTO metric_samples (server_id, metric_key, metric_value) VALUES ($1, 'k', $2)";
    // no partition at all: the first attempt is SQLSTATE 23514, the retry stores the row
    let direct = client
        .execute(insert, &[&"s1", &1.0_f64])
        .await
        .unwrap_err();
    assert!(is_no_partition_error(&direct), "{direct:?}");
    let outcome = execute_with_partition_retry(&client, &raw, insert, &[&"s1", &1.0_f64])
        .await
        .expect("the retry stores the row");
    assert_eq!((outcome.rows, outcome.retried), (1, true));
    let stored: i64 = client
        .query_one(
            "SELECT count(*) FROM metric_samples WHERE server_id = 's1'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(stored, 1);
    // the partition exists now: no retry
    let outcome = execute_with_partition_retry(&client, &raw, insert, &[&"s2", &2.0_f64])
        .await
        .unwrap();
    assert_eq!((outcome.rows, outcome.retried), (1, false));
    // a row that no ensured partition can take (a timestamp in 2100) fails after the ONE retry
    let far = "INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at) \
               VALUES ($1, 'k', 3, '2100-01-01 00:00:00+00')";
    let err = execute_with_partition_retry(&client, &raw, far, &[&"s3"])
        .await
        .unwrap_err();
    assert!(is_no_partition_error(&err), "{err:?}");
    // any other error is returned as it is, with no retry and no partition work
    let before = list_partitions(&client, "metric_samples")
        .await
        .unwrap()
        .len();
    let bad =
        "INSERT INTO metric_samples (server_id, metric_key, metric_value) VALUES (NULL, 'k', 1)";
    let err = execute_with_partition_retry(&client, &raw, bad, &[])
        .await
        .unwrap_err();
    assert!(!is_no_partition_error(&err), "{err:?}");
    assert_eq!(
        list_partitions(&client, "metric_samples")
            .await
            .unwrap()
            .len(),
        before
    );
    // the table holds exactly the two good rows
    let total: i64 = client
        .query_one("SELECT count(*) FROM metric_samples", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(total, 2);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_storage_kinds_are_told_apart() {
    // an empty database: nothing
    let db = TestDb::create_empty().await.unwrap();
    let client = connect_postgres(db.url(), "metrics-test").await.unwrap();
    assert_eq!(
        detect_storage(&client, "metric_samples").await.unwrap(),
        Storage::Absent
    );
    // an ordinary table (what the test stand-ins are)
    client
        .batch_execute(
            "CREATE TABLE metric_samples (server_id TEXT NOT NULL, metric_key TEXT NOT NULL, \
             metric_value DOUBLE PRECISION NOT NULL, recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), \
             labels_json TEXT NOT NULL DEFAULT '')",
        )
        .await
        .unwrap();
    assert_eq!(
        detect_storage(&client, "metric_samples").await.unwrap(),
        Storage::Unpartitioned
    );
    // the partitioned one
    let (_db2, partitioned) = fresh().await;
    assert_eq!(
        detect_storage(&partitioned, "metric_samples")
            .await
            .unwrap(),
        Storage::Partitioned
    );
    // this server has no TimescaleDB, so `Legacy` is decided by the pure `classify` above
    assert!(
        detect_storage(&client, "metric_samples; DROP TABLE x")
            .await
            .is_err()
    );
}
