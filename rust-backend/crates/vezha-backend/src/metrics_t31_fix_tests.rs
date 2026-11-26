//! VEZHA-31, QA-fix batch (run8-t31fix): the tests of the fixes F1 to F7 of the QA findings
//! (`rust-backend/TESTING.md`, "VEZHA-31 QA-fix batch"). The QA's `pinned_defect_*` tests of F1 to
//! F4 were flipped in place (`metrics_t31_qa_tests.rs`); this file adds what the fixes need beyond
//! them.
//!
//! * F1: a catch-up after 30 days of downtime across a month end and the US clock change, equal to
//!   the direct aggregate, with the rollup partitions created by the worker itself;
//! * F2: the key is a digest (labels that share a long prefix stay two series, one label set is one
//!   series, the key is the SHA-256 of the UTF-8 text, backslashes and non-ASCII included);
//! * F3: huge, opposite, infinite and NaN values average without overflow, the clamp holds;
//! * F4: a reader of the parent makes the ensure give up at its lock timeout (counted, retryable, a
//!   short reader is waited out), the timeout is local to the batch, the lock keys are distinct;
//! * F5: a failing rollup cycle is counted, a stuck window is isolated, skipped only after N
//!   failing cycles and only for its failing minute, a failure that says nothing about the data
//!   never counts;
//! * F6: the default raw retention, the rollup's floor and the guard on the rows;
//! * F7: the no-partition error by SQLSTATE and constraint, the vacuum's own timeout, no open
//!   transaction after `list_partitions` on any path.

use std::time::Duration;

use super::datetime::test_support::utc;
use super::datetime::{self, Timestamp};
use super::metrics_maintenance::{Context, Steps, maintenance_cycle};
use super::metrics_partition::{
    ENSURE_ATTEMPTS, ENSURE_BACKOFF, ENSURE_LOCK_TIMEOUT, EnsurePolicy, PARTITION_LOCK_NAME,
    PartitionInfo, PartitionSpec, db_now, ensure_between, ensure_between_with,
    ensure_lock_timeouts, ensure_retrying, execute_with_partition_retry,
    execute_with_partition_retry_policy, is_no_partition_error, list_partitions, lost_samples,
};
use super::metrics_partition_tests::{Rng, connect_to, fresh};
use super::metrics_retention::{
    Cycle, DEFAULT_RAW_DAYS, Retention, RollupGuard, RunLimits, apply_bounds, due_partitions,
    lock_name, retention_cycle, rollup_covered_up_to, vacuum_closed, vacuum_with_own_timeout,
};
use super::metrics_rollup::{
    CycleLimits, ENV_SKIP_AFTER, LEADER_LOCK_NAME, MAX_SKIP_AFTER, ROLLUP_STEP_SQL, RollupState,
    read_floor, read_watermark, rollup_cycle, rollup_failures, rollup_skipped_minutes,
    skip_after_from_value,
};
use super::metrics_schema_partitioned::PARTITIONED_METRICS_SCHEMA_SQL;
use super::metrics_t31_qa_tests::{DIFF_SQL, Row, insert_rows, limits, micros_of, no_pause, row};

fn part(from: Timestamp) -> PartitionInfo {
    let spec = PartitionSpec::raw();
    let b = spec.bounds_of(from);
    PartitionInfo {
        name: spec.name_of(b.from),
        bounds: b,
        detach_pending: false,
        bytes: 1,
        est_rows: 1,
    }
}

// ---------------------------------------------------------------------------
// plain tier
// ---------------------------------------------------------------------------

#[test]
fn the_ensure_batch_sets_its_own_lock_timeout_locally_and_before_the_advisory_lock() {
    let raw = PartitionSpec::raw();
    let plan = raw.plan(utc(2026, 11, 25, 0, 0, 0), utc(2026, 11, 25, 7, 0, 0));
    let sql = raw.ensure_sql_with(&plan, Duration::from_millis(1500));
    assert!(sql.starts_with("SET LOCAL lock_timeout = 1500; SELECT pg_advisory_xact_lock("));
    assert!(!sql.contains("SET lock_timeout"), "LOCAL only: {sql}");
    // a timeout of 0 would mean "no timeout" to the server: never sent
    let zero = raw.ensure_sql_with(&plan, Duration::ZERO);
    assert!(zero.starts_with("SET LOCAL lock_timeout = 1;"), "{zero}");
    // the default batch is the 2 second one
    assert_eq!(ENSURE_LOCK_TIMEOUT, Duration::from_secs(2));
    assert_eq!(
        raw.ensure_sql(&plan),
        raw.ensure_sql_with(&plan, ENSURE_LOCK_TIMEOUT)
    );
    let policy = EnsurePolicy::default();
    assert_eq!(
        (policy.lock_timeout, policy.attempts, policy.backoff),
        (ENSURE_LOCK_TIMEOUT, ENSURE_ATTEMPTS, ENSURE_BACKOFF)
    );
    assert!(ENSURE_ATTEMPTS >= 2, "a lock timeout is retried");
}

#[test]
fn the_advisory_lock_names_of_the_leader_the_ensure_and_the_two_retentions_are_four_different_strings()
 {
    let names = [
        PARTITION_LOCK_NAME.to_string(),
        LEADER_LOCK_NAME.to_string(),
        lock_name(&PartitionSpec::raw()),
        lock_name(&PartitionSpec::rollup()),
    ];
    for (i, a) in names.iter().enumerate() {
        for b in &names[i + 1..] {
            assert_ne!(a, b);
        }
    }
    // the leader's session lock must never be the ensure's key: with one key the writer's ensure
    // would wait for the leader's whole life
    assert_ne!(LEADER_LOCK_NAME, PARTITION_LOCK_NAME);
}

#[test]
fn the_skip_after_setting_is_off_unless_a_whole_number_says_otherwise() {
    for off in [None, Some(""), Some("  "), Some("0"), Some("00")] {
        assert_eq!(skip_after_from_value(off), Ok(None), "{off:?}");
    }
    assert_eq!(skip_after_from_value(Some("3")), Ok(Some(3)));
    assert_eq!(skip_after_from_value(Some(" 10 ")), Ok(Some(10)));
    assert_eq!(
        skip_after_from_value(Some(&MAX_SKIP_AFTER.to_string())),
        Ok(Some(MAX_SKIP_AFTER))
    );
    for bad in ["-1", "+3", "1.5", "3x", "three", "100001", "99999999999"] {
        let verdict = skip_after_from_value(Some(bad));
        assert!(
            verdict.as_ref().is_err_and(|m| m.contains(ENV_SKIP_AFTER)),
            "{bad:?} {verdict:?}"
        );
    }
    assert_eq!(
        RollupState::default().skip_after,
        None,
        "the default keeps retrying"
    );
}

#[test]
fn the_rollup_statement_keys_on_the_digest_averages_in_scaled_sums_and_clamps() {
    let sql = ROLLUP_STEP_SQL;
    assert!(sql.contains("ON CONFLICT (server_id, bucket, metric_key, labels_key)"));
    assert!(
        !sql.contains("labels_json) DO UPDATE"),
        "the raw text is not a key"
    );
    // no plain avg(): its transition function raises 22003 on a sum out of range
    assert!(!sql.contains("avg("), "{sql}");
    assert!(sql.contains("1e290::float8"));
    assert!(sql.contains("5.421010862427522e-20"), "2^-64");
    assert!(sql.contains("18446744073709551616"), "2^64");
    assert!(
        sql.contains("LEAST(GREATEST(scaled_mean"),
        "the clamp to [min, max]"
    );
    // grouping is by the text, exactly as before
    assert!(sql.contains("GROUP BY 1, 2, 3, 4"));
}

#[test]
fn a_partition_is_dropped_only_when_it_ends_inside_the_covered_range_and_starts_at_or_after_the_floor()
 {
    let now = utc(2026, 11, 25, 14, 30, 0);
    let parts: Vec<PartitionInfo> = (0..24)
        .map(|k| {
            part(datetime::plus_seconds(
                utc(2026, 11, 18, 0, 0, 0),
                k * 6 * 3_600,
            ))
        })
        .collect();
    // retention 2 days: due = ends at or before Nov 23 14:30
    let floor = utc(2026, 11, 20, 3, 0, 0);
    let up_to = utc(2026, 11, 25, 14, 27, 0); // watermark - lookback
    let names = |v: Vec<&PartitionInfo>| v.iter().map(|p| p.name.clone()).collect::<Vec<_>>();
    let (batch, total, held) = due_partitions(
        &parts,
        now,
        2,
        RollupGuard::CoveredRange {
            floor,
            up_to: Some(up_to),
        },
        100,
    );
    // Nov 18 .. Nov 20 00:00 start before the floor: held; Nov 20 06:00 .. Nov 23 06:00 go
    assert_eq!(held, 9, "Nov 18 x4, Nov 19 x4 and Nov 20 00:00");
    assert_eq!(
        names(batch.clone()).first().unwrap(),
        "metric_samples_2026112006"
    );
    assert_eq!(names(batch).last().unwrap(), "metric_samples_2026112306");
    assert_eq!(total, 13);
    // the same partitions with no floor (a watermark that predates the floor)
    let (batch, total, held) =
        due_partitions(&parts, now, 2, RollupGuard::CoveredUpTo(Some(up_to)), 100);
    assert_eq!((held, total), (0, 22));
    assert_eq!(batch.len(), 22);
}

#[test]
fn a_partition_inside_the_lookback_or_holding_rows_newer_than_the_watermark_is_never_due() {
    let now = utc(2026, 11, 25, 14, 30, 0);
    // the watermark is Nov 23 12:02 and the lookback 3 minutes: up_to = 11:59
    let up_to = utc(2026, 11, 23, 11, 59, 0);
    let parts = [
        part(utc(2026, 11, 23, 0, 0, 0)),  // ends 06:00, covered
        part(utc(2026, 11, 23, 6, 0, 0)), // ends 12:00: ends AFTER up_to (11:59), inside the lookback
        part(utc(2026, 11, 23, 12, 0, 0)), // holds the watermark: rows newer than it
    ];
    let guard = RollupGuard::CoveredUpTo(Some(up_to));
    let (batch, total, held) = due_partitions(&parts, now, 1, guard, 10);
    assert_eq!(batch.len(), 1);
    assert_eq!(batch[0].name, "metric_samples_2026112300");
    assert_eq!((total, held), (1, 2));
    // no watermark at all: nothing
    let (batch, _, held) = due_partitions(&parts, now, 1, RollupGuard::CoveredUpTo(None), 10);
    assert!(batch.is_empty());
    assert_eq!(held, 3);
}

#[test]
fn the_default_raw_retention_is_what_timescale_keeps_today() {
    assert_eq!(
        DEFAULT_RAW_DAYS, 7,
        "keep equal to RAW_RETENTION_DAYS (disk_usage.rs)"
    );
}

// ---------------------------------------------------------------------------
// F1: the catch-up
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_catch_up_after_thirty_days_of_downtime_creates_its_rollup_partitions_across_a_month_end_and_the_us_clock_change()
 {
    let (db, client) = fresh().await;
    let worker = connect_to(&db).await;
    let now = utc(2026, 3, 12, 12, 0, 30);
    let start = utc(2026, 2, 10, 0, 0, 0); // 30 days of downtime
    // the raw partitions exist (the writer's retry or an earlier run made them); the ROLLUP ones
    // do not: the worker was off for the whole gap
    ensure_between(
        &client,
        &PartitionSpec::raw(),
        datetime::plus_seconds(start, -86_400),
        datetime::plus_seconds(now, 86_400),
    )
    .await
    .unwrap();
    client
        .execute(
            "INSERT INTO metric_maintenance_state (name, watermark) VALUES ('rollup', $1)",
            &[&start],
        )
        .await
        .unwrap();
    let mut rows = vec![
        row("a", "k", 1.0, utc(2026, 2, 10, 0, 0, 0)), // the first minute of the gap
        row("a", "k", 2.0, utc(2026, 2, 28, 23, 59, 30)), // before the month end
        row("a", "k", 3.0, utc(2026, 3, 1, 0, 0, 10)), // after it (and a partition boundary)
        row("a", "k", 4.0, utc(2026, 3, 8, 6, 59, 59)), // the last second before 02:00 EST jumps
        row("a", "k", 5.0, utc(2026, 3, 8, 7, 0, 1)),  // US spring forward: 07:00 UTC
        row("b", "k", 6.0, utc(2026, 3, 12, 11, 59, 59)), // the minute before now
    ];
    let mut rng = Rng(0x5EED_0031_F1F1);
    let (lo, hi) = (micros_of(start), micros_of(now));
    for _ in 0..300 {
        rows.push(Row {
            server: format!("srv-{}", rng.below(3)),
            key: format!("key-{}", rng.below(2)),
            labels: if rng.below(2) == 0 {
                String::new()
            } else {
                r#"{"mount":"/"}"#.to_string()
            },
            value: (rng.below(4_001) as i64 - 2_000) as f64 * 0.25,
            at: lo + rng.below((hi - lo) as u64) as i64,
        });
    }
    insert_rows(&client, &rows).await;
    // the worker's session zone is a US one: the buckets must not follow it
    worker
        .batch_execute("SET TimeZone = 'America/New_York'")
        .await
        .unwrap();
    let mut cycles = 0;
    loop {
        let outcome = rollup_cycle(&worker, now, &no_pause())
            .await
            .expect("the catch-up never fails for want of a partition");
        cycles += 1;
        if !outcome.capped {
            break;
        }
        assert!(cycles < 60, "30 days are 30 cycles of 24 windows");
    }
    assert!(cycles >= 30, "720 hourly windows at 24 a cycle: {cycles}");
    let diff: i64 = client.query_one(DIFF_SQL, &[]).await.unwrap().get(0);
    assert_eq!(diff, 0, "the rollup equals the direct aggregate");
    let counted: i64 = client
        .query_one(
            "SELECT sum(sample_count)::BIGINT FROM metric_samples_1m",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(counted as usize, rows.len());
    let wm = read_watermark(&client).await.unwrap().unwrap();
    assert_eq!(
        wm,
        utc(2026, 3, 12, 12, 0, 0),
        "the open minute is the last one"
    );
    let days = list_partitions(&client, "metric_samples_1m").await.unwrap();
    for must in [
        "metric_samples_1m_20260228",
        "metric_samples_1m_20260301",
        "metric_samples_1m_20260308",
        "metric_samples_1m_20260312",
    ] {
        assert!(
            days.iter().any(|p| p.name == must),
            "{must} in {:?}",
            days.iter().map(|p| &p.name).collect::<Vec<_>>()
        );
    }
    assert!(days.len() >= 31, "{}", days.len());
}

// ---------------------------------------------------------------------------
// F2: the key
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn labels_that_share_a_long_prefix_stay_two_series_and_equal_labels_are_one_and_the_key_is_the_sha256_of_the_text()
 {
    let (db, client) = fresh().await;
    let worker = connect_to(&db).await;
    let now = db_now(&worker).await.unwrap();
    let minute = datetime::plus_seconds(now, -120);
    super::metrics_partition::ensure_at(&client, &PartitionSpec::raw(), now)
        .await
        .unwrap();
    let prefix = "x".repeat(5_000);
    let mut rows = Vec::new();
    for (labels, value) in [
        (format!("{prefix}1"), 1.0),
        (format!("{prefix}1"), 3.0),
        (format!("{prefix}2"), 10.0),
        (r#"{"path":"C:\\x41","name":"é€𝄞"}"#.to_string(), 7.0),
        (r"\x41".to_string(), 8.0),
        ("A".to_string(), 9.0),
    ] {
        rows.push(Row {
            server: "s".to_string(),
            key: "k".to_string(),
            labels,
            value,
            at: micros_of(minute),
        });
    }
    insert_rows(&client, &rows).await;
    rollup_cycle(&worker, now, &no_pause()).await.unwrap();
    let got = client
        .query(
            "SELECT length(labels_json), sample_count, avg_val, \
                    labels_key = encode(sha256(convert_to(labels_json, 'UTF8')), 'hex'), \
                    length(labels_key) \
             FROM metric_samples_1m ORDER BY avg_val",
            &[],
        )
        .await
        .unwrap();
    let got: Vec<(i32, i64, f64, bool, i32)> = got
        .iter()
        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4)))
        .collect();
    // [prefix 1] twice -> one series of 2 (avg 2), [prefix 2], the backslash set, `\x41` and `A`
    // are three more: five series, six rows
    assert_eq!(got.len(), 5, "{got:?}");
    assert!(got.iter().all(|g| g.3 && g.4 == 64), "{got:?}");
    assert_eq!(got.iter().map(|g| g.1).sum::<i64>(), 6);
    assert_eq!(got.iter().filter(|g| g.1 == 2).count(), 1);
    assert_eq!(got[0], (5_001, 2, 2.0, true, 64));
    // `\x41` and `A` are different texts: the escape format of bytea must not merge them
    let keys: i64 = client
        .query_one(
            "SELECT count(DISTINCT labels_key) FROM metric_samples_1m",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(keys, 5);
    // the generated key cannot be written
    let err = client
        .execute(
            "INSERT INTO metric_samples_1m (bucket, server_id, metric_key, labels_json, avg_val, min_val, max_val, sample_count, labels_key) \
             VALUES (now(), 's', 'k', '', 1, 1, 1, 1, 'forged')",
            &[],
        )
        .await
        .expect_err("a generated column takes no value");
    assert!(
        err.to_string().contains("labels_key") || format!("{err:?}").contains("labels_key"),
        "{err:?}"
    );
}

// ---------------------------------------------------------------------------
// F3: the average
// ---------------------------------------------------------------------------

fn same(a: f64, b: f64) -> bool {
    (a.is_nan() && b.is_nan()) || a == b
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn huge_opposite_infinite_and_nan_values_average_without_overflow_and_the_clamp_holds() {
    let (db, client) = fresh().await;
    let worker = connect_to(&db).await;
    let now = db_now(&worker).await.unwrap();
    let minute = datetime::plus_seconds(now, -120);
    super::metrics_partition::ensure_at(&client, &PartitionSpec::raw(), now)
        .await
        .unwrap();
    let m = f64::MAX;
    let mut cases: Vec<(String, Vec<f64>, f64)> = vec![
        ("pair".into(), vec![1.0e308, 1.0e308], 1.0e308),
        ("opposite".into(), vec![m, -m], 0.0),
        ("neg".into(), vec![-m, -m, -m], -m),
        (
            "inf".into(),
            vec![1.0e308, 1.0e308, f64::INFINITY],
            f64::INFINITY,
        ),
        (
            "neginf".into(),
            vec![-1.0e308, f64::NEG_INFINITY],
            f64::NEG_INFINITY,
        ),
        ("nan".into(), vec![1.0e308, f64::NAN], f64::NAN),
        (
            "bothinf".into(),
            vec![f64::INFINITY, f64::NEG_INFINITY, 1.0e308],
            f64::NAN,
        ),
        ("plain".into(), vec![1.0, 2.0, 4.0], 7.0 / 3.0),
    ];
    // n copies of the largest double: the mean of the scaled sum is above the scaled maximum for
    // some n (rounding), which only the clamp keeps from overflowing when scaled back
    // (for the largest double itself the rounding always goes down; doubles a few ulps below it
    // do go up, and they are found here with the same IEEE arithmetic the database uses)
    for n in 2..=4usize {
        cases.push((format!("max{n}"), vec![m; n], m));
    }
    let mut rounds_up = Vec::new();
    for ulps in 0..48u64 {
        let v = f64::from_bits(m.to_bits() - ulps);
        let x = v * 2f64.powi(-64);
        for n in 2..=12usize {
            let mut sum = 0.0;
            for _ in 0..n {
                sum += x;
            }
            if sum / n as f64 > x && rounds_up.len() < 12 {
                rounds_up.push((ulps, n));
                cases.push((format!("up{ulps}x{n}"), vec![v; n], v));
            }
        }
    }
    assert!(
        !rounds_up.is_empty(),
        "no group makes the scaled mean exceed the scaled maximum"
    );
    let mut rows = Vec::new();
    for (key, values, _) in &cases {
        for v in values {
            rows.push(row("s", key, *v, minute));
        }
    }
    insert_rows(&client, &rows).await;
    let outcome = rollup_cycle(&worker, now, &no_pause())
        .await
        .expect("no group overflows");
    assert!(outcome.watermark.is_some_and(|w| w >= minute));
    for (key, values, want) in &cases {
        let r = client
            .query_one(
                "SELECT avg_val, min_val, max_val, sample_count FROM metric_samples_1m WHERE metric_key = $1",
                &[key],
            )
            .await
            .unwrap();
        let (avg, min, max, n): (f64, f64, f64, i64) = (r.get(0), r.get(1), r.get(2), r.get(3));
        assert!(
            same(avg, *want) || (avg - want).abs() <= want.abs() * 1e-15,
            "{key}: {avg} vs {want}"
        );
        assert_eq!(n as usize, values.len(), "{key}");
        let (lo, hi) = values
            .iter()
            .fold((f64::INFINITY, f64::NEG_INFINITY), |(lo, hi), v| {
                (lo.min(*v), hi.max(*v))
            });
        if !values.iter().any(|v| v.is_nan()) {
            assert!(same(min, lo) && same(max, hi), "{key}: {min} {max}");
            assert!(
                avg.is_nan() || (avg >= lo && avg <= hi),
                "{key}: the mean is inside [min, max]"
            );
        }
    }
    // an ordinary group is bit for bit what avg(float8) gives
    client
        .execute(
            "INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at) \
             SELECT 'o', 'ord', v, $1 FROM unnest(ARRAY[0.1, 0.2, 0.3, 1e-7, 123456.789]::FLOAT8[]) v",
            &[&minute],
        )
        .await
        .unwrap();
    rollup_cycle(&worker, now, &no_pause()).await.unwrap();
    let r = client
        .query_one(
            "SELECT (SELECT avg_val FROM metric_samples_1m WHERE metric_key = 'ord'), \
                    (SELECT avg(metric_value) FROM metric_samples WHERE metric_key = 'ord')",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(r.get::<_, f64>(0).to_bits(), r.get::<_, f64>(1).to_bits());
}

// ---------------------------------------------------------------------------
// F4: lock timeout
// ---------------------------------------------------------------------------

fn short_policy(attempts: u32) -> EnsurePolicy {
    EnsurePolicy {
        lock_timeout: Duration::from_millis(300),
        attempts,
        backoff: Duration::from_millis(100),
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_held_reader_makes_the_ensure_give_up_with_a_counted_lock_timeout_and_the_next_try_succeeds()
 {
    let (db, client) = fresh().await;
    let reader = connect_to(&db).await;
    let spec = PartitionSpec::raw();
    let now = db_now(&client).await.unwrap();
    reader
        .batch_execute("BEGIN; SELECT count(*) FROM metric_samples")
        .await
        .unwrap();
    let (from, to) = spec.ensure_window(now);
    let before = ensure_lock_timeouts().get();
    let started = std::time::Instant::now();
    let err = ensure_retrying(&client, &spec, from, to, &short_policy(3))
        .await
        .expect_err("the reader holds the parent");
    assert!(err.is_lock_timeout(), "{err:?}");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "3 tries of 300 ms and two pauses, not a hang: {:?}",
        started.elapsed()
    );
    assert!(
        ensure_lock_timeouts().get() >= before + 3,
        "every timeout is counted"
    );
    // the batch was rolled back whole: no partition was created
    assert!(
        list_partitions(&client, "metric_samples")
            .await
            .unwrap()
            .is_empty()
    );
    // a lock timeout is retryable, never permanent: once the reader is gone the same call works
    reader.batch_execute("ROLLBACK").await.unwrap();
    let done = ensure_retrying(&client, &spec, from, to, &short_policy(3))
        .await
        .unwrap();
    assert!(done.created > 0);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_writer_retry_waits_out_a_short_reader_and_stores_the_row() {
    let (db, client) = fresh().await;
    let reader = connect_to(&db).await;
    reader
        .batch_execute("BEGIN; SELECT count(*) FROM metric_samples")
        .await
        .unwrap();
    let release = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(900)).await;
        reader.batch_execute("ROLLBACK").await.unwrap();
    });
    let insert =
        "INSERT INTO metric_samples (server_id, metric_key, metric_value) VALUES ($1, 'k', 1)";
    let before = ensure_lock_timeouts().get();
    let outcome = execute_with_partition_retry_policy(
        &client,
        &PartitionSpec::raw(),
        insert,
        &[&"s1"],
        &short_policy(8),
    )
    .await
    .expect("a short reader delays the write, it does not stop it");
    assert_eq!((outcome.rows, outcome.retried), (1, true));
    assert!(
        ensure_lock_timeouts().get() > before,
        "the waits were counted"
    );
    release.await.unwrap();
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_writer_that_never_gets_the_lock_returns_the_original_error_after_its_bounded_tries() {
    let (db, client) = fresh().await;
    let reader = connect_to(&db).await;
    reader
        .batch_execute("BEGIN; SELECT count(*) FROM metric_samples")
        .await
        .unwrap();
    let insert =
        "INSERT INTO metric_samples (server_id, metric_key, metric_value) VALUES ($1, 'k', 1)";
    let lost = lost_samples().get();
    let started = std::time::Instant::now();
    let err = execute_with_partition_retry_policy(
        &client,
        &PartitionSpec::raw(),
        insert,
        &[&"s1"],
        &short_policy(2),
    )
    .await
    .expect_err("the sample is lost, as on any other write error");
    assert!(is_no_partition_error(&err), "the ORIGINAL error: {err:?}");
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(lost_samples().get() > lost);
    reader.batch_execute("ROLLBACK").await.unwrap();
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_ensures_lock_timeout_ends_with_its_batch_and_the_connections_own_setting_stays() {
    let (_db, client) = fresh().await;
    client
        .batch_execute("SET lock_timeout = 7000")
        .await
        .unwrap();
    let now = db_now(&client).await.unwrap();
    let (from, to) = PartitionSpec::raw().ensure_window(now);
    let done = ensure_between_with(
        &client,
        &PartitionSpec::raw(),
        from,
        to,
        Duration::from_millis(1234),
    )
    .await
    .unwrap();
    assert!(done.created > 0, "the batch really ran");
    let shown: String = client
        .query_one("SHOW lock_timeout", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(shown, "7s");
    // and a range that exists sends no DDL at all
    let again = ensure_between(&client, &PartitionSpec::raw(), from, to)
        .await
        .unwrap();
    assert_eq!(again.created, 0);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_advisory_lock_names_hash_to_four_different_keys_in_the_database() {
    let (_db, client) = fresh().await;
    let names = vec![
        PARTITION_LOCK_NAME.to_string(),
        LEADER_LOCK_NAME.to_string(),
        lock_name(&PartitionSpec::raw()),
        lock_name(&PartitionSpec::rollup()),
    ];
    let keys: Vec<i32> = client
        .query("SELECT hashtext(n) FROM unnest($1::TEXT[]) n", &[&names])
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    let mut distinct = keys.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(distinct.len(), 4, "{keys:?}");
}

// ---------------------------------------------------------------------------
// F5: the failure policy
// ---------------------------------------------------------------------------

const ROLLUP_ONLY: Steps = Steps {
    ensure: false,
    rollup: true,
    retention: false,
    vacuum: false,
};

/// A rollup table that refuses the series `poison` with a division by zero (SQLSTATE 22012, a
/// reason of the data), a raw minute with that series, an honest series in the same minute and an
/// honest series ten minutes earlier.
async fn poisoned() -> (
    super::pg_test_harness::TestDb,
    tokio_postgres::Client,
    tokio_postgres::Client,
    Timestamp,
    Timestamp,
) {
    let (db, client) = fresh().await;
    let worker = connect_to(&db).await;
    apply_bounds(&worker, &limits()).await.unwrap();
    let now = db_now(&worker).await.unwrap();
    super::metrics_partition::ensure_at(&client, &PartitionSpec::raw(), now)
        .await
        .unwrap();
    super::metrics_partition::ensure_at(&client, &PartitionSpec::rollup(), now)
        .await
        .unwrap();
    client
        .batch_execute(
            "ALTER TABLE metric_samples_1m ADD CONSTRAINT poison \
             CHECK (1 / (CASE WHEN server_id = 'poison' THEN 0 ELSE 1 END) = 1)",
        )
        .await
        .unwrap();
    // the poisoned series sits in the OPEN minute: the first cycle (a day back, 24 windows of an
    // hour and one of a single minute) fails in that last window, and so does every later cycle
    // (the lookback makes it [now - 4 min, now + 1 min)): the failing window never changes
    let minute = now;
    let earlier = datetime::plus_seconds(now, -180);
    insert_rows(
        &client,
        &[
            row("poison", "k", 1.0, minute),
            row("honest", "k", 2.0, minute),
            row("honest", "k", 4.0, earlier),
        ],
    )
    .await;
    (db, client, worker, now, minute)
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_rollup_cycle_is_counted_each_time_and_a_stuck_window_is_never_skipped_by_default()
 {
    let (_db, client, worker, now, minute) = poisoned().await;
    let mut ctx = Context::default();
    assert_eq!(ctx.rollup.skip_after, None);
    warm_up(&worker, &mut ctx, now).await;
    let mut stuck_at: Option<Option<Timestamp>> = None;
    for k in 1..=6u32 {
        let before = rollup_failures().get();
        let report = maintenance_cycle(
            &worker,
            &mut ctx,
            &settings_of(),
            &limits(),
            ROLLUP_ONLY,
            now,
        )
        .await;
        assert!(
            report.errors.iter().any(|e| e.starts_with("rollup:")
                && (e.contains("22012") || e.contains("division by zero"))),
            "{:?}",
            report.errors
        );
        assert!(
            rollup_failures().get() > before,
            "cycle {k} is counted (it was dead code)"
        );
        assert_eq!(ctx.rollup.streak, k, "the same window, {k} cycles in a row");
        let wm = read_watermark(&client).await.unwrap();
        assert!(
            wm.is_none_or(|w| w < minute),
            "the watermark stays before the failing window"
        );
        if k >= 2 {
            assert_eq!(Some(wm), stuck_at, "stuck, not creeping");
        }
        stuck_at = Some(wm);
    }
    // nothing was skipped: the failing minute is NOT in the rollup, not even the honest series of it
    let rolled: i64 = client
        .query_one(
            "SELECT count(*) FROM metric_samples_1m WHERE server_id = 'poison' OR avg_val = 2",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(rolled, 0);
}

/// The first cycle of a database rolls the 24 hourly windows of the day behind it (the cap of a
/// cycle) and ends before the one-minute window of the open minute, where the poisoned series is:
/// it is clean. The cycles after it fail.
async fn warm_up(worker: &tokio_postgres::Client, ctx: &mut Context, now: Timestamp) {
    let report = maintenance_cycle(worker, ctx, &settings_of(), &limits(), ROLLUP_ONLY, now).await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert!(
        report
            .rollup
            .as_ref()
            .is_some_and(|r| r.as_ref().is_ok_and(|o| o.capped))
    );
}

fn settings_of() -> super::metrics_retention::Settings {
    super::metrics_t31_qa_tests::settings()
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn after_n_failing_cycles_only_the_failing_minute_is_skipped_with_an_error_and_a_counter() {
    let (_db, client, worker, now, minute) = poisoned().await;
    let mut ctx = Context::with_skip_after(Some(3));
    warm_up(&worker, &mut ctx, now).await;
    for k in 1..=2u32 {
        let report = maintenance_cycle(
            &worker,
            &mut ctx,
            &settings_of(),
            &limits(),
            ROLLUP_ONLY,
            now,
        )
        .await;
        assert!(
            report.errors.iter().any(|e| e.starts_with("rollup:")),
            "{k}"
        );
        assert_eq!(ctx.rollup.streak, k);
    }
    let skipped = rollup_skipped_minutes().get();
    let report = maintenance_cycle(
        &worker,
        &mut ctx,
        &settings_of(),
        &limits(),
        ROLLUP_ONLY,
        now,
    )
    .await;
    assert!(
        report.errors.is_empty(),
        "the third cycle isolates the window: {:?}",
        report.errors
    );
    assert!(
        rollup_skipped_minutes().get() > skipped,
        "the skipped minute is counted"
    );
    assert_eq!(ctx.rollup.streak, 0);
    assert_eq!(ctx.rollup.stuck, None);
    let wm = read_watermark(&client).await.unwrap().unwrap();
    assert!(
        wm >= super::metrics_rollup::floor_minute(minute),
        "the watermark moved past the failing minute: {wm:?}"
    );
    // the honest series ten minutes earlier in the same window IS rolled up; the failing minute
    // is not (neither its poisoned series nor the honest one in it)
    let rows = client
        .query(
            "SELECT server_id, avg_val FROM metric_samples_1m ORDER BY server_id",
            &[],
        )
        .await
        .unwrap();
    let got: Vec<(String, f64)> = rows.iter().map(|r| (r.get(0), r.get(1))).collect();
    assert_eq!(got, vec![("honest".to_string(), 4.0)]);
    // the lookback of the next cycles does not reach back to the skipped minute (it would fail,
    // count and hold the watermark again): two minutes later the cycle is clean
    assert_eq!(
        ctx.rollup.no_lookback_before,
        Some(datetime::plus_seconds(
            super::metrics_rollup::floor_minute(minute),
            60
        ))
    );
    let later = datetime::plus_seconds(now, 120);
    let report = maintenance_cycle(
        &worker,
        &mut ctx,
        &settings_of(),
        &limits(),
        ROLLUP_ONLY,
        later,
    )
    .await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let wm = read_watermark(&client).await.unwrap().unwrap();
    assert!(wm >= datetime::plus_seconds(super::metrics_rollup::floor_minute(minute), 120));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failure_that_says_nothing_about_the_data_never_counts_toward_a_skip() {
    let (db, client) = fresh().await;
    let worker = connect_to(&db).await;
    let blocker = connect_to(&db).await;
    let now = db_now(&worker).await.unwrap();
    super::metrics_partition::ensure_at(&client, &PartitionSpec::raw(), now)
        .await
        .unwrap();
    super::metrics_partition::ensure_at(&client, &PartitionSpec::rollup(), now)
        .await
        .unwrap();
    let minute = datetime::plus_seconds(now, -300);
    insert_rows(&client, &[row("honest", "k", 2.0, minute)]).await;
    // every rollup partition is locked: the insert waits and the statement is cancelled (57014)
    blocker
        .batch_execute("BEGIN; LOCK TABLE metric_samples_1m IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    worker
        .batch_execute("SET statement_timeout = 400")
        .await
        .unwrap();
    let mut ctx = Context::with_skip_after(Some(1));
    for _ in 0..3 {
        let report = maintenance_cycle(
            &worker,
            &mut ctx,
            &settings_of(),
            &limits(),
            ROLLUP_ONLY,
            now,
        )
        .await;
        assert!(
            report.errors.iter().any(|e| e.starts_with("rollup:")),
            "{:?}",
            report.errors
        );
        assert_eq!(
            ctx.rollup.streak, 0,
            "a cancelled statement is not about the window's data"
        );
    }
    blocker.batch_execute("ROLLBACK").await.unwrap();
    worker
        .batch_execute("SET statement_timeout = 30000")
        .await
        .unwrap();
    let report = maintenance_cycle(
        &worker,
        &mut ctx,
        &settings_of(),
        &limits(),
        ROLLUP_ONLY,
        now,
    )
    .await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let rolled: i64 = client
        .query_one("SELECT count(*) FROM metric_samples_1m", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(rolled, 1, "nothing was skipped: the series is there");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_first_rollup_cycle_records_its_floor_and_a_later_one_keeps_it() {
    let (db, client) = fresh().await;
    let worker = connect_to(&db).await;
    let now = utc(2026, 11, 25, 14, 30, 20);
    assert_eq!(read_floor(&client).await.unwrap(), None);
    let limits = CycleLimits {
        max_windows: 100,
        pause: Duration::ZERO,
    };
    rollup_cycle(&worker, now, &limits).await.unwrap();
    // a day back, floored to the minute
    let floor = utc(2026, 11, 24, 14, 30, 0);
    assert_eq!(read_floor(&client).await.unwrap(), Some(floor));
    rollup_cycle(&worker, datetime::plus_seconds(now, 600), &limits)
        .await
        .unwrap();
    assert_eq!(
        read_floor(&client).await.unwrap(),
        Some(floor),
        "a watermark exists: the floor stays"
    );
}

// ---------------------------------------------------------------------------
// F6: the retention guard
// ---------------------------------------------------------------------------

fn run_limits() -> RunLimits {
    RunLimits {
        max_partitions: 100,
        statement_timeout: Duration::from_secs(30),
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn raw_partitions_older_than_the_rollups_floor_are_kept_and_the_covered_ones_are_dropped() {
    let (db, client) = fresh().await;
    let worker = connect_to(&db).await;
    apply_bounds(&worker, &run_limits()).await.unwrap();
    let now = utc(2026, 11, 25, 14, 30, 0);
    let spec = PartitionSpec::raw();
    ensure_between(
        &client,
        &spec,
        datetime::plus_seconds(now, -6 * 86_400),
        now,
    )
    .await
    .unwrap();
    // the rollup has run since Nov 20 03:00 (inside a partition) and is up to date
    let floor = utc(2026, 11, 20, 3, 0, 0);
    client
        .execute(
            "INSERT INTO metric_maintenance_state (name, watermark) VALUES ('rollup_floor', $1), ('rollup', $2)",
            &[&floor, &datetime::plus_seconds(now, -60)],
        )
        .await
        .unwrap();
    let guard = rollup_covered_up_to(&worker).await.unwrap();
    assert!(
        matches!(guard, RollupGuard::CoveredRange { .. }),
        "{guard:?}"
    );
    let parts = list_partitions(&client, "metric_samples").await.unwrap();
    let cut = datetime::plus_seconds(now, -2 * 86_400);
    let due: Vec<&PartitionInfo> = parts.iter().filter(|p| p.bounds.to <= cut).collect();
    let (covered, held): (Vec<&PartitionInfo>, Vec<&PartitionInfo>) =
        due.iter().copied().partition(|p| p.bounds.from >= floor);
    assert!(
        !covered.is_empty() && !held.is_empty(),
        "the data has both kinds"
    );
    let out = retention_cycle(
        &worker,
        &spec,
        &Cycle {
            retention: Retention::Days(2),
            guard,
            now,
            dry_run: false,
            report_first: false,
        },
        &run_limits(),
    )
    .await
    .unwrap();
    assert!(out.failed.is_none(), "{out:?}");
    assert_eq!(out.held_back_by_rollup, held.len());
    let mut dropped = out.dropped.clone();
    dropped.sort();
    let mut want: Vec<String> = covered.iter().map(|p| p.name.clone()).collect();
    want.sort();
    assert_eq!(dropped, want);
    let left: Vec<String> = list_partitions(&client, "metric_samples")
        .await
        .unwrap()
        .into_iter()
        .map(|p| p.name)
        .collect();
    for p in &held {
        assert!(
            left.contains(&p.name),
            "{} was never rolled up: kept",
            p.name
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_raw_table_that_still_has_a_row_newer_than_the_covered_instant_is_not_dropped_whatever_its_name_says()
 {
    let (db, client) = fresh().await;
    let worker = connect_to(&db).await;
    apply_bounds(&worker, &run_limits()).await.unwrap();
    let now = utc(2026, 11, 25, 14, 30, 0);
    let spec = PartitionSpec::raw();
    // two detached leftovers named by the scheme (the shape of a drop that failed half way)
    for (name, at) in [
        ("metric_samples_2026111900", "2026-11-25 14:29:00+00"), // a row at the watermark
        ("metric_samples_2026111906", "2026-11-19 07:00:00+00"), // only old rows
    ] {
        client
            .batch_execute(&format!(
                "CREATE TABLE {name} (server_id TEXT NOT NULL, metric_key TEXT NOT NULL, \
                 metric_value DOUBLE PRECISION NOT NULL, recorded_at TIMESTAMPTZ NOT NULL, \
                 labels_json TEXT NOT NULL DEFAULT ''); \
                 INSERT INTO {name} VALUES ('s', 'k', 1, '{at}', '')"
            ))
            .await
            .unwrap();
    }
    let up_to = datetime::plus_seconds(now, -180);
    let out = retention_cycle(
        &worker,
        &spec,
        &Cycle {
            retention: Retention::Days(2),
            guard: RollupGuard::CoveredUpTo(Some(up_to)),
            now,
            dry_run: false,
            report_first: false,
        },
        &run_limits(),
    )
    .await
    .unwrap();
    assert!(out.failed.is_none(), "{out:?}");
    assert_eq!(
        out.held_back_by_rows,
        vec!["metric_samples_2026111900".to_string()]
    );
    assert_eq!(out.dropped, vec!["metric_samples_2026111906".to_string()]);
    assert!(
        table_exists(&client, "metric_samples_2026111900").await,
        "its rows are kept"
    );
    assert!(!table_exists(&client, "metric_samples_2026111906").await);
}

async fn table_exists(client: &tokio_postgres::Client, name: &str) -> bool {
    client
        .query_one("SELECT to_regclass($1) IS NOT NULL", &[&name])
        .await
        .unwrap()
        .get(0)
}

// ---------------------------------------------------------------------------
// F7
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_check_violation_is_not_a_missing_partition_whatever_its_message_says() {
    let (_db, client) = fresh().await;
    let spec = PartitionSpec::raw();
    let now = db_now(&client).await.unwrap();
    super::metrics_partition::ensure_at(&client, &spec, now)
        .await
        .unwrap();
    // a constraint whose NAME contains the English text of the no-partition message: a matcher on
    // the text takes this for a missing partition
    client
        .batch_execute(
            "ALTER TABLE metric_samples ADD CONSTRAINT \"no partition of relation\" CHECK (server_id <> 'bad')",
        )
        .await
        .unwrap();
    let before = list_partitions(&client, "metric_samples")
        .await
        .unwrap()
        .len();
    let lost = lost_samples().get();
    let err = execute_with_partition_retry(
        &client,
        &spec,
        "INSERT INTO metric_samples (server_id, metric_key, metric_value) VALUES ('bad', 'k', 1)",
        &[],
    )
    .await
    .expect_err("a real constraint violation");
    let db_err = err.as_db_error().expect("a database error");
    assert_eq!(db_err.code().code(), "23514");
    assert!(
        db_err.message().contains("no partition of relation"),
        "{}",
        db_err.message()
    );
    assert!(db_err.constraint().is_some());
    assert!(
        !is_no_partition_error(&err),
        "SQLSTATE and no constraint name decide, not the text"
    );
    assert_eq!(
        list_partitions(&client, "metric_samples")
            .await
            .unwrap()
            .len(),
        before,
        "no ensure, no retry"
    );
    assert_eq!(lost_samples().get(), lost);
    // and the real missing partition is still recognised (a row in 2100)
    let far = client
        .execute(
            "INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at) VALUES ('s', 'k', 1, '2100-01-01 00:00:00+00')",
            &[],
        )
        .await
        .unwrap_err();
    assert!(is_no_partition_error(&far), "{far:?}");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_vacuum_has_its_own_timeout_and_the_connections_timeout_is_put_back_on_every_path() {
    let (_db, client) = fresh().await;
    let raw = PartitionSpec::raw();
    let part_start = utc(2026, 11, 20, 0, 0, 0);
    ensure_between(&client, &raw, part_start, part_start)
        .await
        .unwrap();
    // an expression index whose function sleeps: ANALYZE evaluates it once per row, so the
    // vacuum of this partition takes about 2 seconds
    client
        .batch_execute(
            "CREATE FUNCTION slow_one(FLOAT8) RETURNS FLOAT8 LANGUAGE sql IMMUTABLE \
               AS 'SELECT $1 + CASE WHEN pg_sleep(0.5) IS NULL THEN 0 ELSE 0 END'; \
             INSERT INTO metric_samples_2026112000 (server_id, metric_key, metric_value, recorded_at) \
               SELECT 's', 'k', g, '2026-11-20 01:00:00+00' FROM generate_series(1, 4) g; \
             CREATE INDEX ON metric_samples_2026112000 ((slow_one(metric_value)))",
        )
        .await
        .unwrap();
    client
        .batch_execute("SET statement_timeout = 800")
        .await
        .unwrap();
    let now = utc(2026, 11, 25, 0, 0, 0);
    let done = vacuum_closed(&client, &raw, now)
        .await
        .expect("the vacuum is not cut by the connection's 800 ms");
    assert_eq!(done, vec!["metric_samples_2026112000".to_string()]);
    let shown: String = client
        .query_one("SHOW statement_timeout", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(shown, "800ms", "put back");
    // its own bound is enforced, and the old setting comes back after the failure as well
    let err = vacuum_with_own_timeout(
        &client,
        "metric_samples_2026112000",
        Duration::from_millis(300),
    )
    .await
    .expect_err("300 ms is not enough for 4 sleeping rows");
    assert!(
        err.contains("57014") || err.contains("timeout") || err.contains("cancel"),
        "{err}"
    );
    let shown: String = client
        .query_one("SHOW statement_timeout", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(shown, "800ms");
    assert_eq!(
        super::metrics_retention::VACUUM_TIMEOUT,
        Duration::from_secs(15 * 60)
    );
}

async fn in_a_transaction(client: &tokio_postgres::Client) -> bool {
    // inside a transaction block the transaction started before this statement (a simple query:
    // the extended protocol starts the transaction at the Parse, before the statement's own clock)
    let answer = client
        .simple_query("SELECT transaction_timestamp() <> statement_timestamp()")
        .await
        .unwrap();
    answer
        .iter()
        .find_map(|m| match m {
            tokio_postgres::SimpleQueryMessage::Row(row) => row.get(0).map(|v| v == "t"),
            _ => None,
        })
        .expect("one row")
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn list_partitions_leaves_no_transaction_open_on_the_success_the_error_and_the_cancelled_path()
 {
    let (db, client) = fresh().await;
    let locker = connect_to(&db).await;
    let spec = PartitionSpec::raw();
    let now = db_now(&client).await.unwrap();
    super::metrics_partition::ensure_at(&client, &spec, now)
        .await
        .unwrap();
    // 1: success
    assert!(
        !list_partitions(&client, "metric_samples")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(!in_a_transaction(&client).await);
    // 2: a refused name
    assert!(list_partitions(&client, "x; DROP TABLE y").await.is_err());
    assert!(!in_a_transaction(&client).await);
    // 3: an error in the middle: a partition locked ACCESS EXCLUSIVE blocks pg_total_relation_size
    let victim = spec.name_of(spec.bounds_of(now).from);
    locker
        .batch_execute(&format!(
            "BEGIN; LOCK TABLE {victim} IN ACCESS EXCLUSIVE MODE"
        ))
        .await
        .unwrap();
    client
        .batch_execute("SET statement_timeout = 300")
        .await
        .unwrap();
    let err = list_partitions(&client, "metric_samples")
        .await
        .expect_err("cancelled by the timeout");
    assert!(
        err.contains("57014") || err.contains("timeout") || err.contains("cancel"),
        "{err}"
    );
    client
        .batch_execute("SET statement_timeout = 0")
        .await
        .unwrap();
    assert!(
        !in_a_transaction(&client).await,
        "an error ends the batch's transaction"
    );
    // 4: the caller gives up (the future is dropped) while the batch waits for the lock
    let dropped = tokio::time::timeout(
        Duration::from_millis(400),
        list_partitions(&client, "metric_samples"),
    )
    .await;
    assert!(dropped.is_err(), "still waiting for the lock");
    locker.batch_execute("ROLLBACK").await.unwrap();
    assert!(
        !in_a_transaction(&client).await,
        "the dropped call left no transaction on the connection"
    );
    assert!(
        !list_partitions(&client, "metric_samples")
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_partitioned_schema_applies_over_a_database_twice_and_the_rollup_key_is_the_digest() {
    let (_db, client) = fresh().await;
    client
        .batch_execute(PARTITIONED_METRICS_SCHEMA_SQL)
        .await
        .unwrap();
    let cols: Vec<(String, String)> = client
        .query(
            "SELECT column_name::TEXT, COALESCE(generation_expression, '')::TEXT FROM information_schema.columns \
             WHERE table_name = 'metric_samples_1m' ORDER BY ordinal_position",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    let names: Vec<&str> = cols.iter().map(|c| c.0.as_str()).collect();
    assert_eq!(
        names,
        [
            "bucket",
            "server_id",
            "metric_key",
            "labels_json",
            "avg_val",
            "min_val",
            "max_val",
            "sample_count",
            "labels_key"
        ],
        "the eight columns of the continuous aggregate first"
    );
    assert!(cols[8].1.contains("sha256"), "{:?}", cols[8]);
    // the raw table has no btree at all
    let btrees: i64 = client
        .query_one(
            "SELECT count(*) FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid \
             JOIN pg_am a ON a.oid = c.relam WHERE i.indrelid = 'metric_samples'::regclass AND a.amname = 'btree'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(btrees, 0);
}
