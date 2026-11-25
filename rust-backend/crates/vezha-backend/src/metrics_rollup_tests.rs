//! VEZHA-31, first slices: the rollup worker (`metrics_rollup`).
//!
//! * plain tier: the window arithmetic (lookback, the open minute, a clock that went back, the
//!   catch-up cut into windows, whole minutes only) and the shape of the statement;
//! * database tier: the rollup equals a direct aggregate of the raw rows (random data, a fixed seed,
//!   an oracle computed in Rust), it is idempotent over the same and over overlapping windows, an
//!   unchanged bucket is not rewritten, the open minute and a late row are picked up, the lookback
//!   boundary is exact, a watermark that is not minute aligned never cuts a bucket, the catch-up is
//!   bounded and monotonic, the leader lock admits one connection at a time.

use std::collections::BTreeMap;
use std::time::Duration;

use super::datetime::test_support::utc;
use super::datetime::{self, Timestamp};
use super::metrics_partition::{PartitionSpec, ensure_between};
use super::metrics_partition_tests::{Rng, connect_to, fresh};
use super::metrics_rollup::{
    BUCKET_SECS, CYCLE_INTERVAL, CYCLE_INTERVAL_AFTER_CAP, CYCLE_INTERVAL_AFTER_FAILURE,
    CycleLimits, CycleOutcome, MAX_WINDOWS_PER_CYCLE, ROLLUP_STEP_SQL, Window, floor_minute,
    read_watermark, rollup_cycle, rollup_step, split_windows, try_become_leader, wait_after,
    watermark_after, window_for_cycle, window_is_whole_minutes,
};

fn limits() -> CycleLimits {
    CycleLimits {
        max_windows: MAX_WINDOWS_PER_CYCLE,
        pause: Duration::ZERO,
    }
}

fn micros_of(t: Timestamp) -> i64 {
    datetime::unix_secs(t) * 1_000_000 + i64::from(datetime::subsec_nanos(t) / 1000)
}

// ---------------------------------------------------------------------------
// plain tier
// ---------------------------------------------------------------------------

#[test]
fn a_minute_floors_to_its_start_and_a_pre_epoch_instant_floors_down() {
    assert_eq!(
        floor_minute(utc(2026, 11, 25, 12, 0, 59)),
        utc(2026, 11, 25, 12, 0, 0)
    );
    assert_eq!(
        floor_minute(utc(2026, 11, 25, 12, 1, 0)),
        utc(2026, 11, 25, 12, 1, 0)
    );
    assert_eq!(
        floor_minute(utc(1969, 12, 31, 23, 59, 59)),
        utc(1969, 12, 31, 23, 59, 0)
    );
    let almost =
        super::datetime::test_support::from_micros(micros_of(utc(2026, 11, 25, 12, 1, 0)) - 1);
    assert_eq!(floor_minute(almost), utc(2026, 11, 25, 12, 0, 0));
}

#[test]
fn a_cycle_window_has_the_lookback_the_open_minute_and_whole_minutes() {
    let wm = Some(utc(2026, 11, 25, 12, 0, 0));
    // 12:00:30: from 3 minutes before the watermark, to the END of the open minute
    let w = window_for_cycle(wm, utc(2026, 11, 25, 12, 0, 30));
    assert_eq!(w.from, utc(2026, 11, 25, 11, 57, 0));
    assert_eq!(w.to, utc(2026, 11, 25, 12, 1, 0));
    // one microsecond before the next minute is still the open minute; the minute itself opens the next
    let w = window_for_cycle(wm, utc(2026, 11, 25, 12, 0, 59));
    assert_eq!(w.to, utc(2026, 11, 25, 12, 1, 0));
    let w = window_for_cycle(wm, utc(2026, 11, 25, 12, 1, 0));
    assert_eq!(w.to, utc(2026, 11, 25, 12, 2, 0));
    // a watermark that is not on a minute never cuts a bucket: the window starts on one
    let w = window_for_cycle(
        Some(utc(2026, 11, 25, 12, 0, 30)),
        utc(2026, 11, 25, 12, 1, 10),
    );
    assert_eq!(w.from, utc(2026, 11, 25, 11, 57, 0));
    assert!(window_is_whole_minutes(w));
    // a database clock BEHIND the watermark: the window follows the clock, not the future
    let w = window_for_cycle(
        Some(utc(2026, 11, 25, 13, 0, 0)),
        utc(2026, 11, 25, 12, 0, 30),
    );
    assert_eq!(w.from, utc(2026, 11, 25, 11, 57, 0));
    assert_eq!(w.to, utc(2026, 11, 25, 12, 1, 0));
    // a database that never rolled up starts a day back
    let w = window_for_cycle(None, utc(2026, 11, 25, 12, 0, 30));
    assert_eq!(w.from, utc(2026, 11, 24, 12, 0, 0));
    assert_eq!(w.to, utc(2026, 11, 25, 12, 1, 0));
}

#[test]
fn the_catch_up_is_cut_into_windows_of_an_hour_and_capped() {
    let t0 = utc(2026, 11, 25, 0, 0, 0);
    // 3 hours 30 minutes: 60 + 60 + 60 + 30, contiguous
    let span = Window {
        from: t0,
        to: datetime::plus_seconds(t0, (3 * 60 + 30) * 60),
    };
    let (windows, capped) = split_windows(span, 24);
    assert!(!capped);
    let lengths: Vec<i64> = windows
        .iter()
        .map(|w| (datetime::unix_secs(w.to) - datetime::unix_secs(w.from)) / 60)
        .collect();
    assert_eq!(lengths, vec![60, 60, 60, 30]);
    assert_eq!(windows[0].from, span.from);
    assert_eq!(windows[3].to, span.to);
    for pair in windows.windows(2) {
        assert_eq!(pair[0].to, pair[1].from);
    }
    // exactly 24 hours fits; one minute more is capped and the 24 windows are the first 24
    let day = Window {
        from: t0,
        to: datetime::plus_seconds(t0, 24 * 3600),
    };
    let (windows, capped) = split_windows(day, 24);
    assert_eq!((windows.len(), capped), (24, false));
    let more = Window {
        from: t0,
        to: datetime::plus_seconds(t0, 24 * 3600 + 60),
    };
    let (windows, capped) = split_windows(more, 24);
    assert_eq!((windows.len(), capped), (24, true));
    assert_eq!(windows[23].to, datetime::plus_seconds(t0, 24 * 3600));
    // an empty span has no window
    let (windows, capped) = split_windows(Window { from: t0, to: t0 }, 24);
    assert!(windows.is_empty() && !capped);
}

#[test]
fn only_a_window_of_whole_minutes_is_accepted_and_it_leaves_its_last_minute_as_the_watermark() {
    let t = utc(2026, 11, 25, 12, 0, 0);
    let ok = Window {
        from: t,
        to: datetime::plus_seconds(t, 600),
    };
    assert!(window_is_whole_minutes(ok));
    assert_eq!(watermark_after(ok), utc(2026, 11, 25, 12, 9, 0));
    let cut_from = Window {
        from: datetime::plus_seconds(t, 30),
        to: ok.to,
    };
    let cut_to = Window {
        from: t,
        to: datetime::plus_seconds(t, 90),
    };
    let empty = Window { from: t, to: t };
    let backwards = Window { from: ok.to, to: t };
    for bad in [cut_from, cut_to, empty, backwards] {
        assert!(!window_is_whole_minutes(bad), "{bad:?}");
    }
    let fraction = Window {
        from: super::datetime::test_support::from_micros(micros_of(t) + 1),
        to: ok.to,
    };
    assert!(!window_is_whole_minutes(fraction));
}

#[test]
fn the_statement_recomputes_and_never_increments_and_moves_the_watermark_only_forward() {
    let sql = ROLLUP_STEP_SQL;
    assert!(sql.contains("sample_count = EXCLUDED.sample_count"));
    assert!(
        !sql.contains("sample_count + EXCLUDED"),
        "an increment counts a window twice"
    );
    assert!(!sql.contains("+ EXCLUDED") && !sql.contains("EXCLUDED.sample_count +"));
    assert!(sql.contains("ON CONFLICT (server_id, bucket, metric_key, labels_json) DO UPDATE"));
    assert!(
        sql.contains("IS DISTINCT FROM"),
        "an unchanged bucket is not rewritten"
    );
    assert!(
        sql.contains(
            "watermark = GREATEST(metric_maintenance_state.watermark, EXCLUDED.watermark)"
        ),
        "the watermark never goes back"
    );
    assert!(
        sql.contains("recorded_at >= $1 AND recorded_at < $2"),
        "from inclusive, to exclusive"
    );
    assert!(
        sql.contains("date_bin('1 minute', recorded_at, TIMESTAMPTZ '2000-01-01 00:00:00+00')")
    );
    assert_eq!(BUCKET_SECS, 60);
}

#[test]
fn the_wait_after_a_cycle_is_15_seconds_a_second_after_a_cap_a_minute_after_a_failure() {
    let ok = |capped| {
        Ok(CycleOutcome {
            windows: 1,
            buckets_written: 0,
            capped,
            watermark: None,
        })
    };
    assert_eq!(wait_after(&ok(false)), CYCLE_INTERVAL);
    assert_eq!(wait_after(&ok(true)), CYCLE_INTERVAL_AFTER_CAP);
    assert_eq!(
        wait_after(&Err("x".to_string())),
        CYCLE_INTERVAL_AFTER_FAILURE
    );
    assert_eq!(CYCLE_INTERVAL, Duration::from_secs(15));
}

// ---------------------------------------------------------------------------
// database tier
// ---------------------------------------------------------------------------

/// One raw sample.
#[derive(Clone)]
struct Sample {
    server: String,
    key: String,
    labels: String,
    value: f64,
    at: i64, // microseconds since the epoch
}

async fn insert_samples(client: &tokio_postgres::Client, samples: &[Sample]) {
    let servers: Vec<&str> = samples.iter().map(|s| s.server.as_str()).collect();
    let keys: Vec<&str> = samples.iter().map(|s| s.key.as_str()).collect();
    let values: Vec<f64> = samples.iter().map(|s| s.value).collect();
    let at: Vec<Timestamp> = samples
        .iter()
        .map(|s| super::datetime::test_support::from_micros(s.at))
        .collect();
    let labels: Vec<&str> = samples.iter().map(|s| s.labels.as_str()).collect();
    client
        .execute(
            "INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at, labels_json) \
             SELECT * FROM unnest($1::TEXT[], $2::TEXT[], $3::FLOAT8[], $4::TIMESTAMPTZ[], $5::TEXT[])",
            &[&servers, &keys, &values, &at, &labels],
        )
        .await
        .expect("insert the samples");
}

/// The rows of the rollup table as `(server, key, labels, bucket seconds) -> (avg, min, max, count)`.
async fn rollup_rows(
    client: &tokio_postgres::Client,
) -> BTreeMap<(String, String, String, i64), (f64, f64, f64, i64)> {
    client
        .query(
            "SELECT server_id, metric_key, labels_json, bucket, avg_val, min_val, max_val, sample_count \
             FROM metric_samples_1m",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| {
            let bucket: Timestamp = r.get(3);
            (
                (r.get(0), r.get(1), r.get(2), datetime::unix_secs(bucket)),
                (r.get(4), r.get(5), r.get(6), r.get(7)),
            )
        })
        .collect()
}

/// The oracle: the same grouping done by hand in Rust.
fn oracle(samples: &[Sample]) -> BTreeMap<(String, String, String, i64), (f64, f64, f64, i64)> {
    let mut groups: BTreeMap<(String, String, String, i64), (f64, f64, f64, i64)> = BTreeMap::new();
    for s in samples {
        let bucket = s.at.div_euclid(60_000_000) * 60;
        let e = groups
            .entry((s.server.clone(), s.key.clone(), s.labels.clone(), bucket))
            .or_insert((0.0, f64::MAX, f64::MIN, 0));
        e.0 += s.value;
        e.1 = e.1.min(s.value);
        e.2 = e.2.max(s.value);
        e.3 += 1;
    }
    groups
        .into_iter()
        .map(|(k, (sum, min, max, n))| (k, (sum / n as f64, min, max, n)))
        .collect()
}

fn same(
    got: &BTreeMap<(String, String, String, i64), (f64, f64, f64, i64)>,
    want: &BTreeMap<(String, String, String, i64), (f64, f64, f64, i64)>,
) {
    assert_eq!(got.len(), want.len(), "number of buckets");
    for (key, w) in want {
        let g = got
            .get(key)
            .unwrap_or_else(|| panic!("missing bucket {key:?}"));
        assert!((g.0 - w.0).abs() < 1e-9, "avg {key:?}: {g:?} vs {w:?}");
        assert!(
            (g.1 - w.1).abs() < 1e-12 && (g.2 - w.2).abs() < 1e-12,
            "min/max {key:?}"
        );
        assert_eq!(g.3, w.3, "count {key:?}");
    }
}

/// Creates the raw and the rollup partitions for `[from, to]`.
async fn partitions(client: &tokio_postgres::Client, from: Timestamp, to: Timestamp) {
    ensure_between(client, &PartitionSpec::raw(), from, to)
        .await
        .unwrap();
    ensure_between(client, &PartitionSpec::rollup(), from, to)
        .await
        .unwrap();
}

/// Cycles until one is not capped; returns the number of cycles.
async fn roll_all(client: &tokio_postgres::Client, now: Timestamp) -> usize {
    for n in 1..=10 {
        let out = rollup_cycle(client, now, &limits())
            .await
            .expect("a rollup cycle");
        if !out.capped {
            return n;
        }
    }
    panic!("the rollup never caught up");
}

fn sample(server: &str, key: &str, value: f64, at: Timestamp) -> Sample {
    Sample {
        server: server.to_string(),
        key: key.to_string(),
        labels: String::new(),
        value,
        at: micros_of(at),
    }
}

async fn set_watermark(client: &tokio_postgres::Client, at: Timestamp) {
    client
        .execute(
            "INSERT INTO metric_maintenance_state (name, watermark) VALUES ('rollup', $1) \
             ON CONFLICT (name) DO UPDATE SET watermark = EXCLUDED.watermark",
            &[&at],
        )
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_rollup_equals_a_direct_aggregate_of_random_raw_rows() {
    let (_db, client) = fresh().await;
    let start = utc(2026, 11, 25, 8, 0, 0);
    let now = utc(2026, 11, 25, 12, 0, 30);
    partitions(
        &client,
        utc(2026, 11, 24, 0, 0, 0),
        utc(2026, 11, 25, 13, 0, 0),
    )
    .await;
    let mut rng = Rng(0x5EED_0031);
    let labels = ["", r#"{"mount":"/"}"#, r#"{"mount":"/data"}"#];
    let mut samples = Vec::new();
    for _ in 0..3_000 {
        let at = micros_of(start) + i64::try_from(rng.below(4 * 3_600 * 1_000_000 - 1)).unwrap();
        samples.push(Sample {
            server: format!("server-{}", rng.below(6)),
            key: format!("metric.{}", rng.below(5)),
            labels: labels[usize::try_from(rng.below(3)).unwrap()].to_string(),
            value: rng.below(4_000) as f64 * 0.25 - 100.0,
            at,
        });
    }
    // the minute edges, exactly: a row on :00.000000 and one on :59.999999 of a few minutes
    for m in [0_i64, 1, 59, 60, 61, 119, 120, 239] {
        let minute = micros_of(start) + m * 60_000_000;
        samples.push(Sample {
            at: minute,
            ..sample("edge", "m", 1.5, start)
        });
        samples.push(Sample {
            at: minute + 59_999_999,
            ..sample("edge", "m", 2.5, start)
        });
    }
    insert_samples(&client, &samples).await;
    roll_all(&client, now).await;
    let got = rollup_rows(&client).await;
    let want = oracle(&samples);
    same(&got, &want);
    // the totals agree: every raw row is in exactly one bucket
    let total: i64 = got.values().map(|v| v.3).sum();
    assert_eq!(total, i64::try_from(samples.len()).unwrap());
    let raw_total: i64 = client
        .query_one("SELECT count(*) FROM metric_samples", &[])
        .await
        .unwrap()
        .get(0);
    let rolled_total: i64 = client
        .query_one(
            "SELECT sum(sample_count)::BIGINT FROM metric_samples_1m",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(raw_total, rolled_total);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn running_again_and_over_overlapping_windows_gives_the_same_rows() {
    let (_db, client) = fresh().await;
    let start = utc(2026, 11, 25, 10, 0, 0);
    let now = utc(2026, 11, 25, 11, 30, 30);
    partitions(
        &client,
        utc(2026, 11, 24, 0, 0, 0),
        utc(2026, 11, 25, 13, 0, 0),
    )
    .await;
    let mut rng = Rng(7);
    let samples: Vec<Sample> = (0..800)
        .map(|_| Sample {
            server: format!("s{}", rng.below(3)),
            key: format!("k{}", rng.below(4)),
            labels: String::new(),
            value: rng.below(100) as f64,
            at: micros_of(start) + i64::try_from(rng.below(90 * 60 * 1_000_000)).unwrap(),
        })
        .collect();
    insert_samples(&client, &samples).await;
    roll_all(&client, now).await;
    let first = rollup_rows(&client).await;
    assert!(!first.is_empty());
    // the same cycle again, five times
    for _ in 0..5 {
        roll_all(&client, now).await;
    }
    assert_eq!(rollup_rows(&client).await, first);
    // overlapping windows by hand: [10:00, 10:40), [10:20, 11:00), [10:00, 11:31) in a row
    for (a, b) in [(0, 40), (20, 60), (0, 91)] {
        let window = Window {
            from: datetime::plus_seconds(start, a * 60),
            to: datetime::plus_seconds(start, b * 60),
        };
        rollup_step(&client, window).await.unwrap();
    }
    assert_eq!(rollup_rows(&client).await, first);
    same(&rollup_rows(&client).await, &oracle(&samples));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_bucket_that_did_not_change_is_not_rewritten_and_one_that_did_is() {
    let (_db, client) = fresh().await;
    partitions(
        &client,
        utc(2026, 11, 24, 0, 0, 0),
        utc(2026, 11, 25, 13, 0, 0),
    )
    .await;
    let t = |h, m, s| utc(2026, 11, 25, h, m, s);
    let samples = vec![
        sample("a", "k", 1.0, t(11, 50, 5)),
        sample("a", "k", 3.0, t(11, 50, 40)),
        sample("b", "k", 2.0, t(11, 55, 1)),
        // 11:58 is inside the lookback of the second cycle, so it is recomputed but does not change
        sample("b", "k", 9.0, t(11, 58, 15)),
        sample("a", "k", 4.0, t(11, 59, 30)),
    ];
    insert_samples(&client, &samples).await;
    roll_all(&client, t(12, 0, 10)).await;
    async fn xmins(client: &tokio_postgres::Client) -> BTreeMap<String, String> {
        client
            .query(
                "SELECT server_id || '@' || bucket::TEXT, xmin::TEXT FROM metric_samples_1m",
                &[],
            )
            .await
            .unwrap()
            .iter()
            .map(|r| (r.get::<_, String>(0), r.get::<_, String>(1)))
            .collect()
    }
    let before = xmins(&client).await;
    assert_eq!(before.len(), 4);
    // a new row in the 11:59 bucket only, inside the lookback
    insert_samples(&client, &[sample("a", "k", 6.0, t(11, 59, 50))]).await;
    roll_all(&client, t(12, 0, 40)).await;
    let after = xmins(&client).await;
    assert_eq!(after.len(), 4);
    let changed: Vec<&String> = before
        .iter()
        .filter(|(k, v)| after.get(*k) != Some(v))
        .map(|(k, _)| k)
        .collect();
    assert_eq!(
        changed.len(),
        1,
        "only the bucket that got a row is rewritten: {changed:?}"
    );
    assert!(changed[0].starts_with("a@2026-11-25 11:59"), "{changed:?}");
    let rows = rollup_rows(&client).await;
    let bucket_1159 = datetime::unix_secs(t(11, 59, 0));
    assert_eq!(
        rows[&("a".to_string(), "k".to_string(), String::new(), bucket_1159)],
        (5.0, 4.0, 6.0, 2)
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_open_minute_is_rolled_and_recomputed_and_the_lookback_boundary_is_exact() {
    let (_db, client) = fresh().await;
    partitions(
        &client,
        utc(2026, 11, 24, 0, 0, 0),
        utc(2026, 11, 25, 13, 0, 0),
    )
    .await;
    let t = |h, m, s| utc(2026, 11, 25, h, m, s);
    let bucket = |h, m| datetime::unix_secs(t(h, m, 0));
    let key =
        |server: &str, bucket: i64| (server.to_string(), "k".to_string(), String::new(), bucket);
    // 12:00:30: the open minute (12:00) is already in the rollup, the freshest minute
    insert_samples(&client, &[sample("open", "k", 10.0, t(12, 0, 10))]).await;
    roll_all(&client, t(12, 0, 30)).await;
    let rows = rollup_rows(&client).await;
    assert_eq!(rows[&key("open", bucket(12, 0))].3, 1);
    assert_eq!(read_watermark(&client).await.unwrap(), Some(t(12, 0, 0)));
    // late rows: exactly at the start of the lookback (11:57:00), one microsecond before it, and
    // another row in the open minute
    let before_lookback = super::datetime::test_support::from_micros(micros_of(t(11, 57, 0)) - 1);
    insert_samples(
        &client,
        &[
            sample("edge", "k", 1.0, t(11, 57, 0)),
            sample("edge", "k", 1.0, before_lookback),
            sample("open", "k", 20.0, t(12, 0, 45)),
        ],
    )
    .await;
    roll_all(&client, t(12, 1, 10)).await;
    let rows = rollup_rows(&client).await;
    assert_eq!(
        rows[&key("open", bucket(12, 0))].3,
        2,
        "the open minute was recomputed"
    );
    assert_eq!(rows[&key("open", bucket(12, 0))].0, 15.0);
    assert_eq!(
        rows.get(&key("edge", bucket(11, 57))).map(|v| v.3),
        Some(1),
        "a row at the very start of the lookback is picked up"
    );
    assert!(
        !rows.contains_key(&key("edge", bucket(11, 56))),
        "a row one microsecond before the lookback is not"
    );
    // and it stays out: the window only moves forward
    roll_all(&client, t(12, 1, 20)).await;
    assert!(
        !rollup_rows(&client)
            .await
            .contains_key(&key("edge", bucket(11, 56)))
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn samples_on_a_minute_edge_go_to_their_own_bucket_in_any_session_time_zone() {
    let (db, base) = fresh().await;
    partitions(
        &base,
        utc(2026, 11, 24, 0, 0, 0),
        utc(2026, 11, 25, 13, 0, 0),
    )
    .await;
    let at = utc(2026, 11, 25, 12, 0, 0);
    let edge = micros_of(at);
    insert_samples(
        &base,
        &[
            Sample {
                at: edge + 59_999_999,
                ..sample("e", "k", 1.0, at)
            }, // 12:00:59.999999
            Sample {
                at: edge + 60_000_000,
                ..sample("e", "k", 2.0, at)
            }, // 12:01:00.000000
        ],
    )
    .await;
    let now = utc(2026, 11, 25, 12, 5, 0);
    roll_all(&base, now).await;
    let utc_rows = rollup_rows(&base).await;
    let b = datetime::unix_secs(at);
    assert_eq!(utc_rows[&("e".into(), "k".into(), String::new(), b)].3, 1);
    assert_eq!(
        utc_rows[&("e".into(), "k".into(), String::new(), b + 60)].3,
        1
    );
    // the same data rolled from sessions in other zones (one with a half hour offset)
    for zone in [
        "America/New_York",
        "Asia/Kolkata",
        "Asia/Kathmandu",
        "Pacific/Chatham",
    ] {
        let other = connect_to(&db).await;
        other
            .batch_execute(&format!(
                "SET TimeZone = '{zone}'; TRUNCATE metric_samples_1m; \
                 DELETE FROM metric_maintenance_state"
            ))
            .await
            .unwrap();
        roll_all(&other, now).await;
        assert_eq!(rollup_rows(&other).await, utc_rows, "{zone}");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn distinct_labels_keep_separate_rows_and_the_rollup_of_a_dropped_raw_day_is_left_alone() {
    let (_db, client) = fresh().await;
    partitions(
        &client,
        utc(2026, 11, 20, 0, 0, 0),
        utc(2026, 11, 25, 13, 0, 0),
    )
    .await;
    let at = utc(2026, 11, 25, 11, 0, 5);
    let mut a = sample("s", "disk", 10.0, at);
    a.labels = r#"{"mount":"/"}"#.to_string();
    let mut b = sample("s", "disk", 20.0, at);
    b.labels = r#"{"mount":"/var"}"#.to_string();
    insert_samples(&client, &[a, b, sample("s", "disk", 30.0, at)]).await;
    // an old rollup row whose raw rows are gone (their partition was dropped long ago)
    client
        .execute(
            "INSERT INTO metric_samples_1m VALUES ('2026-11-21 10:00:00+00', 'old', 'k', '', 7, 7, 7, 7)",
            &[],
        )
        .await
        .unwrap();
    set_watermark(&client, utc(2026, 11, 21, 9, 0, 0)).await;
    roll_all(&client, utc(2026, 11, 25, 11, 5, 0)).await;
    let rows = rollup_rows(&client).await;
    let bucket = datetime::unix_secs(utc(2026, 11, 25, 11, 0, 0));
    for (labels, avg) in [
        ("", 30.0),
        (r#"{"mount":"/"}"#, 10.0),
        (r#"{"mount":"/var"}"#, 20.0),
    ] {
        assert_eq!(
            rows[&(
                "s".to_string(),
                "disk".to_string(),
                labels.to_string(),
                bucket
            )]
                .0,
            avg,
            "{labels}"
        );
    }
    // the catch-up passed over 2026-11-21 with no raw rows: its rollup row is as it was
    let old = rows[&(
        "old".to_string(),
        "k".to_string(),
        String::new(),
        datetime::unix_secs(utc(2026, 11, 21, 10, 0, 0)),
    )];
    assert_eq!(old, (7.0, 7.0, 7.0, 7));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_watermark_that_is_not_on_a_minute_never_cuts_a_bucket() {
    let (_db, client) = fresh().await;
    partitions(
        &client,
        utc(2026, 11, 24, 0, 0, 0),
        utc(2026, 11, 25, 13, 0, 0),
    )
    .await;
    let t = |h, m, s| utc(2026, 11, 25, h, m, s);
    // two samples of the minute 11:57; the watermark sits in the middle of that minute's neighbour
    insert_samples(
        &client,
        &[
            sample("w", "k", 1.0, t(11, 57, 10)),
            sample("w", "k", 3.0, t(11, 57, 40)),
        ],
    )
    .await;
    set_watermark(&client, t(12, 0, 30)).await;
    let out = rollup_cycle(&client, t(12, 1, 10), &limits())
        .await
        .expect("no error");
    assert!(out.windows >= 1);
    let rows = rollup_rows(&client).await;
    assert_eq!(
        rows[&(
            "w".to_string(),
            "k".to_string(),
            String::new(),
            datetime::unix_secs(t(11, 57, 0))
        )],
        (2.0, 1.0, 3.0, 2),
        "the bucket has both samples, not the part after the watermark's seconds"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_catch_up_after_downtime_is_bounded_and_the_watermark_only_moves_forward() {
    let (_db, client) = fresh().await;
    let start = utc(2026, 11, 25, 0, 0, 0);
    partitions(
        &client,
        utc(2026, 11, 24, 0, 0, 0),
        utc(2026, 11, 25, 13, 0, 0),
    )
    .await;
    let mut rng = Rng(99);
    let samples: Vec<Sample> = (0..600)
        .map(|_| Sample {
            server: format!("s{}", rng.below(2)),
            key: "k".to_string(),
            labels: String::new(),
            value: rng.below(50) as f64,
            at: micros_of(start)
                + 60_000_000
                + i64::try_from(rng.below(5 * 3_600 * 1_000_000 - 1)).unwrap(),
        })
        .collect();
    insert_samples(&client, &samples).await;
    // the worker was down: the watermark is at the start, now is five hours later
    set_watermark(&client, start).await;
    let now = utc(2026, 11, 25, 5, 0, 30);
    let small = CycleLimits {
        max_windows: 2,
        pause: Duration::ZERO,
    };
    let mut last = read_watermark(&client).await.unwrap().unwrap();
    let mut cycles = 0;
    loop {
        let out = rollup_cycle(&client, now, &small).await.unwrap();
        cycles += 1;
        assert!(out.windows <= 2, "a cycle is bounded");
        let wm = out.watermark.unwrap();
        assert!(
            wm >= last,
            "the watermark never moves back: {last:?} -> {wm:?}"
        );
        last = wm;
        if !out.capped {
            break;
        }
        assert!(cycles < 10);
    }
    assert!(
        cycles >= 2,
        "five hours do not fit one cycle of two windows"
    );
    assert_eq!(last, utc(2026, 11, 25, 5, 0, 0));
    same(&rollup_rows(&client).await, &oracle(&samples));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_empty_window_writes_nothing_and_a_clock_behind_the_watermark_does_not_move_it_back() {
    let (_db, client) = fresh().await;
    partitions(
        &client,
        utc(2026, 11, 24, 0, 0, 0),
        utc(2026, 11, 25, 13, 0, 0),
    )
    .await;
    let now = utc(2026, 11, 25, 12, 0, 30);
    let out = rollup_cycle(&client, now, &limits()).await.unwrap();
    assert_eq!(out.buckets_written, 0);
    assert!(rollup_rows(&client).await.is_empty());
    assert!(
        out.watermark.is_some(),
        "an empty window still advances the watermark"
    );
    // the watermark is an hour AHEAD of the database clock (the clock was set back)
    set_watermark(&client, utc(2026, 11, 25, 13, 30, 0)).await;
    insert_samples(
        &client,
        &[sample("c", "k", 5.0, utc(2026, 11, 25, 11, 59, 0))],
    )
    .await;
    let out = rollup_cycle(&client, now, &limits())
        .await
        .expect("no error, no panic");
    assert_eq!(
        out.watermark,
        Some(utc(2026, 11, 25, 13, 30, 0)),
        "no regress"
    );
    assert_eq!(
        rollup_rows(&client).await.len(),
        1,
        "the recent rows were still rolled"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_window_that_cuts_a_minute_is_refused_before_any_statement() {
    let (_db, client) = fresh().await;
    let t = utc(2026, 11, 25, 12, 0, 30);
    let bad = Window {
        from: t,
        to: datetime::plus_seconds(t, 600),
    };
    assert!(rollup_step(&client, bad).await.is_err());
    assert!(
        read_watermark(&client).await.unwrap().is_none(),
        "nothing was written"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn only_one_connection_is_the_leader_and_a_dead_one_gives_the_lock_up() {
    let (db, first) = fresh().await;
    let second = connect_to(&db).await;
    assert!(
        try_become_leader(&first).await.unwrap(),
        "the first connection wins"
    );
    assert!(
        !try_become_leader(&second).await.unwrap(),
        "the second does not"
    );
    // the holder's connection ends: the session lock goes with it
    drop(first);
    let mut won = false;
    for _ in 0..50 {
        if try_become_leader(&second).await.unwrap() {
            won = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(won, "the lock of a dead connection is released");
}
