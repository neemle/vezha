//! VEZHA-31, first slices: independent QA tests (run8-t31-qa). The fuzz of the rollup against a direct
//! SQL aggregate, and tests that PIN the defects the review found (each `pinned_defect_*` asserts
//! today's behaviour: flip it with the fix).
//!
//! * `the_rollup_equals_a_direct_sql_aggregate_...`: a fixed-seed fuzz across the US / EU clock-change
//!   days, month ends, year end, the leap day of 2028 and 2100, under eight session time zones
//!   (half hour and 45 minute offsets, a 30 minute DST), with duplicate timestamps, exact minute
//!   edges, negative values and NaN / +-Infinity; the oracle is the database's own `date_trunc` +
//!   `avg/min/max/count` over the raw table, compared with `EXCEPT` both ways.
//! * pinned defects: a rollup after a downtime longer than the ensure window has no rollup partition
//!   (`no partition of relation` forever), one oversized `labels_json` (reachable: 4096 bytes per
//!   label value, 32 labels) blocks the rollup through the btree primary key, a finite but huge value
//!   overflows `avg()`, the ensure that creates a partition waits behind a reader of the parent.

use std::time::Duration;

use super::datetime::test_support::{from_micros, utc};
use super::datetime::{self, Timestamp};
use super::metrics_maintenance::{Context, Steps, maintenance_cycle};
use super::metrics_partition::{PartitionSpec, db_now, ensure_between};
use super::metrics_partition_tests::{Rng, connect_to, fresh};
use super::metrics_retention::{Retention, RunLimits, Settings, apply_bounds};
use super::metrics_rollup::{
    CycleLimits, LEADER_LOCK_NAME, WATERMARK_NAME, Window, read_watermark, rollup_cycle,
    rollup_step,
};

fn micros_of(t: Timestamp) -> i64 {
    datetime::unix_secs(t) * 1_000_000 + i64::from(datetime::subsec_nanos(t) / 1000)
}

fn settings() -> Settings {
    Settings {
        raw: Retention::Days(3),
        rollup: Retention::Days(90),
        dry_run: false,
    }
}

fn limits() -> RunLimits {
    RunLimits {
        max_partitions: 8,
        statement_timeout: Duration::from_secs(30),
    }
}

fn no_pause() -> CycleLimits {
    CycleLimits {
        max_windows: 24,
        pause: Duration::ZERO,
    }
}

struct Row {
    server: String,
    key: String,
    labels: String,
    value: f64,
    at: i64,
}

async fn insert_rows(client: &tokio_postgres::Client, rows: &[Row]) {
    let servers: Vec<&str> = rows.iter().map(|r| r.server.as_str()).collect();
    let keys: Vec<&str> = rows.iter().map(|r| r.key.as_str()).collect();
    let values: Vec<f64> = rows.iter().map(|r| r.value).collect();
    let at: Vec<Timestamp> = rows.iter().map(|r| from_micros(r.at)).collect();
    let labels: Vec<&str> = rows.iter().map(|r| r.labels.as_str()).collect();
    client
        .execute(
            "INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at, labels_json) \
             SELECT * FROM unnest($1::TEXT[], $2::TEXT[], $3::FLOAT8[], $4::TIMESTAMPTZ[], $5::TEXT[])",
            &[&servers, &keys, &values, &at, &labels],
        )
        .await
        .expect("insert the rows");
}

fn row(server: &str, key: &str, value: f64, at: Timestamp) -> Row {
    Row {
        server: server.to_string(),
        key: key.to_string(),
        labels: String::new(),
        value,
        at: micros_of(at),
    }
}

/// Rows in the oracle and not in the rollup, plus rows in the rollup and not in the oracle.
const DIFF_SQL: &str = "SELECT count(*)::BIGINT FROM ( \
  (SELECT date_trunc('minute', recorded_at) AS b, server_id, metric_key, labels_json, \
          avg(metric_value) AS a, min(metric_value) AS mn, max(metric_value) AS mx, count(*) AS n \
     FROM metric_samples GROUP BY 1, 2, 3, 4 \
   EXCEPT \
   SELECT bucket, server_id, metric_key, labels_json, avg_val, min_val, max_val, sample_count \
     FROM metric_samples_1m) \
  UNION ALL \
  (SELECT bucket, server_id, metric_key, labels_json, avg_val, min_val, max_val, sample_count \
     FROM metric_samples_1m \
   EXCEPT \
   SELECT date_trunc('minute', recorded_at), server_id, metric_key, labels_json, \
          avg(metric_value), min(metric_value), max(metric_value), count(*) \
     FROM metric_samples GROUP BY 1, 2, 3, 4)) d";

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_rollup_equals_a_direct_sql_aggregate_across_clock_changes_month_ends_and_session_zones()
 {
    let (_db, client) = fresh().await;
    let anchors = [
        utc(2026, 3, 8, 6, 30, 0),    // US spring forward (07:00 UTC)
        utc(2026, 3, 29, 0, 30, 0),   // EU spring forward (01:00 UTC)
        utc(2026, 10, 25, 0, 30, 0),  // EU fall back (01:00 UTC)
        utc(2026, 11, 1, 5, 30, 0),   // US fall back (06:00 UTC)
        utc(2026, 1, 31, 23, 0, 0),   // month end
        utc(2026, 2, 28, 23, 0, 0),   // February end (not a leap year)
        utc(2026, 12, 31, 23, 0, 0),  // year end
        utc(2028, 2, 29, 23, 0, 0),   // leap day
        utc(2100, 2, 28, 23, 0, 0),   // 2100 is not a leap year
        utc(1999, 12, 31, 23, 30, 0), // before the date_bin origin year
    ];
    let mut rng = Rng(0x5EED_0031_0A11);
    let mut rows = Vec::new();
    for anchor in anchors {
        ensure_between(
            &client,
            &PartitionSpec::raw(),
            anchor,
            datetime::plus_seconds(anchor, 7_200),
        )
        .await
        .unwrap();
        ensure_between(
            &client,
            &PartitionSpec::rollup(),
            anchor,
            datetime::plus_seconds(anchor, 7_200),
        )
        .await
        .unwrap();
        let base = micros_of(anchor);
        // a pool of awkward instants: minute edges, the last microsecond of a minute, the window end
        let pool: Vec<i64> = (0..12)
            .map(|k| match k % 3 {
                0 => base + (k as i64) * 60_000_000,
                1 => base + (k as i64) * 60_000_000 + 59_999_999,
                _ => base + 7_199_999_999 - (k as i64) * 1_000,
            })
            .collect();
        for _ in 0..400 {
            let at = if rng.below(4) == 0 {
                pool[rng.below(pool.len() as u64) as usize]
            } else {
                base + rng.below(7_200_000_000) as i64
            };
            let value = match rng.below(100) {
                0..=4 => f64::INFINITY,
                5..=9 => f64::NEG_INFINITY,
                10..=14 => f64::NAN,
                _ => (rng.below(8_001) as i64 - 4_000) as f64 * 0.25,
            };
            rows.push(Row {
                server: format!("srv-{}", rng.below(3)),
                key: format!("key-{}", rng.below(3)),
                labels: if rng.below(2) == 0 {
                    String::new()
                } else {
                    r#"{"mount":"/"}"#.to_string()
                },
                value,
                at,
            });
        }
    }
    insert_rows(&client, &rows).await;
    let total: i64 = client
        .query_one("SELECT count(*) FROM metric_samples", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(total as usize, rows.len());

    for tz in [
        "UTC",
        "America/New_York",
        "Europe/Kyiv",
        "Asia/Kolkata",
        "Asia/Kathmandu",
        "Australia/Lord_Howe",
        "Pacific/Chatham",
        "America/St_Johns",
    ] {
        client
            .batch_execute(&format!(
                "SET TimeZone = '{tz}'; TRUNCATE metric_samples_1m; DELETE FROM metric_maintenance_state"
            ))
            .await
            .unwrap();
        for anchor in anchors {
            let mid = datetime::plus_seconds(anchor, 3_600);
            let end = datetime::plus_seconds(anchor, 7_200);
            rollup_step(
                &client,
                Window {
                    from: anchor,
                    to: mid,
                },
            )
            .await
            .unwrap();
            rollup_step(&client, Window { from: mid, to: end })
                .await
                .unwrap();
            // a repeat over an overlap changes nothing
            rollup_step(
                &client,
                Window {
                    from: anchor,
                    to: end,
                },
            )
            .await
            .unwrap();
        }
        let diff: i64 = client.query_one(DIFF_SQL, &[]).await.unwrap().get(0);
        assert_eq!(
            diff, 0,
            "the rollup differs from the direct aggregate under {tz}"
        );
        let counted: i64 = client
            .query_one(
                "SELECT COALESCE(sum(sample_count), 0)::BIGINT FROM metric_samples_1m",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(
            counted as usize,
            rows.len(),
            "every raw row is in exactly one bucket ({tz})"
        );
    }

    // the advisory lock names hash to different keys (one namespace per database)
    let keys: Vec<i32> = client
        .query(
            "SELECT hashtext(n) FROM unnest($1::TEXT[]) n",
            &[&vec![
                "vezha.metrics.partitions".to_string(),
                LEADER_LOCK_NAME.to_string(),
                "vezha.metrics.retention.metric_samples".to_string(),
                "vezha.metrics.retention.metric_samples_1m".to_string(),
            ]],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    let mut distinct = keys.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(
        distinct.len(),
        keys.len(),
        "advisory keys collide: {keys:?}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn pinned_defect_a_rollup_after_a_downtime_longer_than_the_ensure_window_has_no_partition_and_never_recovers()
 {
    let (db, client) = fresh().await;
    let worker = connect_to(&db).await;
    apply_bounds(&worker, &limits()).await.unwrap();
    let now = db_now(&worker).await.unwrap();
    // the raw partitions of the last days exist (the worker ran then); the ROLLUP ones were never
    // created for those days (nothing ran), the way a worker that was OFF for three days looks
    ensure_between(
        &client,
        &PartitionSpec::raw(),
        datetime::plus_seconds(now, -4 * 86_400),
        datetime::plus_seconds(now, 86_400),
    )
    .await
    .unwrap();
    let old = datetime::plus_seconds(now, -3 * 86_400);
    insert_rows(
        &client,
        &[row("s", "cpu", 1.0, old), row("s", "cpu", 3.0, old)],
    )
    .await;
    let stale = datetime::plus_seconds(old, -3_600);
    client
        .execute(
            "INSERT INTO metric_maintenance_state (name, watermark) VALUES ($1, $2)",
            &[&WATERMARK_NAME, &stale],
        )
        .await
        .unwrap();
    let mut ctx = Context::default();
    let mut stuck_at = None;
    for _ in 0..2 {
        let report =
            maintenance_cycle(&worker, &mut ctx, &settings(), &limits(), Steps::ALL, now).await;
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.starts_with("rollup:") && e.contains("no partition of relation")),
            "today the rollup fails for lack of a rollup partition: {:?}",
            report.errors
        );
        // the empty windows before the data advance the watermark; the window with the data never does
        let wm = read_watermark(&client).await.unwrap().expect("a watermark");
        assert!(
            wm < old,
            "the watermark stops before the rows of the old day: {wm:?}"
        );
        assert!(stuck_at.is_none_or(|s| s == wm), "the watermark is stuck");
        stuck_at = Some(wm);
    }
    let rolled: i64 = client
        .query_one("SELECT count(*) FROM metric_samples_1m", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(rolled, 0);
    // the cause: with the rollup partitions of the gap in place the same cycle succeeds
    ensure_between(
        &client,
        &PartitionSpec::rollup(),
        datetime::plus_seconds(now, -4 * 86_400),
        now,
    )
    .await
    .unwrap();
    let report =
        maintenance_cycle(&worker, &mut ctx, &settings(), &limits(), Steps::ALL, now).await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let rolled: (i64, f64) = {
        let r = client
            .query_one(
                "SELECT sum(sample_count)::BIGINT, avg(avg_val) FROM metric_samples_1m",
                &[],
            )
            .await
            .unwrap();
        (r.get(0), r.get(1))
    };
    assert_eq!(rolled, (2, 2.0));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn pinned_defect_one_oversized_label_set_blocks_the_whole_rollup_through_the_btree_key() {
    let (db, client) = fresh().await;
    let worker = connect_to(&db).await;
    let now = db_now(&worker).await.unwrap();
    let minute = datetime::plus_seconds(now, -120);
    super::metrics_partition::ensure_at(&client, &PartitionSpec::raw(), now)
        .await
        .unwrap();
    super::metrics_partition::ensure_at(&client, &PartitionSpec::rollup(), now)
        .await
        .unwrap();
    // 4096 bytes is what ingest allows for ONE label value (32 labels are allowed): random hex does not
    // compress below the btree row limit of 2704 bytes
    client
        .execute(
            "INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at, labels_json) \
             SELECT 'evil', 'k', 1, $1, (SELECT string_agg(md5(random()::text || g::text), '') \
                                          FROM generate_series(1, 200) g)",
            &[&minute],
        )
        .await
        .expect("the raw table has no btree on labels_json: the row is accepted");
    insert_rows(&client, &[row("honest", "cpu", 5.0, minute)]).await;
    let err = rollup_cycle(&worker, now, &no_pause())
        .await
        .expect_err("today the cycle fails");
    assert!(
        err.contains("54000") || err.contains("index row size"),
        "{err}"
    );
    // the honest series of every server is held back with it: nothing rolled, the watermark stops
    // before the poisoned minute and a second cycle fails the same way
    let rolled: i64 = client
        .query_one("SELECT count(*) FROM metric_samples_1m", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(rolled, 0);
    stays_stuck_before(&worker, &client, now, minute).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn pinned_defect_two_huge_finite_values_overflow_the_average_and_block_the_rollup() {
    let (db, client) = fresh().await;
    let worker = connect_to(&db).await;
    let now = db_now(&worker).await.unwrap();
    let minute = datetime::plus_seconds(now, -120);
    super::metrics_partition::ensure_at(&client, &PartitionSpec::raw(), now)
        .await
        .unwrap();
    super::metrics_partition::ensure_at(&client, &PartitionSpec::rollup(), now)
        .await
        .unwrap();
    // finite values pass the ingest filter (`is_finite`)
    insert_rows(
        &client,
        &[
            row("s", "k", 1.0e308, minute),
            row("s", "k", 1.0e308, minute),
            row("s", "ok", 1.0, minute),
        ],
    )
    .await;
    let err = rollup_cycle(&worker, now, &no_pause())
        .await
        .expect_err("today the cycle fails");
    assert!(err.contains("22003") || err.contains("overflow"), "{err}");
    stays_stuck_before(&worker, &client, now, minute).await;
}

/// The cycles that follow fail the same way: the watermark creeps up to the start of the window that
/// holds the poisoned minute and then never moves again.
async fn stays_stuck_before(
    worker: &tokio_postgres::Client,
    client: &tokio_postgres::Client,
    now: Timestamp,
    poisoned: Timestamp,
) {
    for _ in 0..3 {
        rollup_cycle(worker, now, &no_pause())
            .await
            .expect_err("and it fails again");
    }
    let wm = read_watermark(client).await.unwrap();
    assert!(wm.is_none_or(|w| w < poisoned), "{wm:?}");
    rollup_cycle(worker, now, &no_pause())
        .await
        .expect_err("and again");
    assert_eq!(read_watermark(client).await.unwrap(), wm, "stuck");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn ensure_over_existing_partitions_never_waits_for_a_reader_and_a_create_does_wait_without_a_lock_timeout()
 {
    let (db, client) = fresh().await;
    let other = connect_to(&db).await;
    let now = db_now(&client).await.unwrap();
    let spec = PartitionSpec::raw();
    super::metrics_partition::ensure_at(&client, &spec, now)
        .await
        .unwrap();
    // a long reader of the parent (an incident snapshot, a chart)
    other
        .batch_execute("BEGIN; SELECT count(*) FROM metric_samples")
        .await
        .unwrap();
    let (from, to) = spec.ensure_window(now);
    let quick = tokio::time::timeout(
        Duration::from_secs(5),
        ensure_between(&client, &spec, from, to),
    )
    .await
    .expect("ensure over existing partitions does not take a lock on the parent")
    .unwrap();
    assert_eq!(quick.created, 0);
    // one partition more: CREATE TABLE .. PARTITION OF takes ACCESS EXCLUSIVE on the parent
    let later = datetime::plus_seconds(to, 6 * 3_600);
    let slow = tokio::time::timeout(
        Duration::from_secs(3),
        ensure_between(&client, &spec, from, later),
    )
    .await;
    assert!(
        slow.is_err(),
        "today a creating ensure waits behind the reader (no lock_timeout of its own)"
    );
    other.batch_execute("ROLLBACK").await.unwrap();
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_session_locks_of_the_workers_never_block_a_partition_ensure_and_the_two_retention_locks_are_independent()
 {
    use super::metrics_partition::ensure_at;
    use super::metrics_retention::try_lock;
    use super::metrics_rollup::try_become_leader;
    let (db, a) = fresh().await;
    let b = connect_to(&db).await;
    let (raw, rollup) = (PartitionSpec::raw(), PartitionSpec::rollup());
    // connection A is the rollup leader and holds the retention lock of BOTH tables, for its life
    assert!(try_become_leader(&a).await.unwrap());
    assert!(try_lock(&a, &raw).await.unwrap());
    assert!(try_lock(&a, &rollup).await.unwrap());
    // B is none of them
    assert!(!try_become_leader(&b).await.unwrap());
    assert!(!try_lock(&b, &raw).await.unwrap());
    assert!(!try_lock(&b, &rollup).await.unwrap());
    // and B's partition DDL (the writer's retry, a second replica's ensure) is not blocked by any of
    // the three session locks: a shared key would make it wait for A's life
    let now = db_now(&b).await.unwrap();
    for spec in [&raw, &rollup] {
        tokio::time::timeout(Duration::from_secs(10), ensure_at(&b, spec, now))
            .await
            .expect("the ensure must not wait for a worker's session lock")
            .unwrap();
    }
    // the two retention locks are two keys: C takes one of them while A's connection is gone
    drop(a);
    let c = connect_to(&db).await;
    let mut taken = (false, false);
    for _ in 0..100 {
        // the server releases the session locks of a closed connection a moment after the close
        taken.0 = taken.0 || try_lock(&c, &raw).await.unwrap();
        taken.1 = taken.1 || try_lock(&b, &rollup).await.unwrap();
        if taken == (true, true) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        taken,
        (true, true),
        "A's connection is gone: each lock is free for exactly one taker"
    );
    assert!(
        !try_lock(&b, &raw).await.unwrap(),
        "C holds the raw lock only"
    );
    assert!(!LEADER_LOCK_NAME.is_empty());
}
