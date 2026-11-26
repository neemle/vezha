//! VEZHA-31, first slices: the skeleton that runs the steps (`metrics_maintenance`).
//!
//! * plain tier: the switch `METRICS_MAINTENANCE` (default OFF = today's behaviour), nothing is
//!   spawned unless it is on, the supervisor restarts a worker that panics;
//! * database tier: a cycle on an ordinary table (the test stand-ins), on an empty database or on
//!   the partitioned schema (the verdict decides: the workers idle unless it is partitioned), one
//!   cycle does every step, two connections at once have ONE rollup leader.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::connect_postgres;
use super::datetime;
use super::metrics_maintenance::{
    Context, ENV_MODE, Mode, Steps, maintenance_cycle, mode_from_value, spawn_from_lookup,
    supervise,
};
use super::metrics_partition::{Storage, db_now, list_partitions};
use super::metrics_partition_tests::{connect_to, fresh};
use super::metrics_retention::{Retention, RunLimits, Settings, apply_bounds};
use super::pg_test_harness::TestDb;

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

// ---------------------------------------------------------------------------
// plain tier
// ---------------------------------------------------------------------------

#[test]
fn the_switch_is_off_unless_it_says_on_and_an_unclear_value_is_off() {
    assert_eq!(ENV_MODE, "METRICS_MAINTENANCE");
    for raw in [
        None,
        Some(""),
        Some("  "),
        Some("off"),
        Some("false"),
        Some("0"),
        Some("no"),
        Some("OFF"),
    ] {
        assert_eq!(mode_from_value(raw), Ok(Mode::Off), "{raw:?}");
    }
    for raw in ["on", "ON", " true ", "1", "yes"] {
        assert_eq!(mode_from_value(Some(raw)), Ok(Mode::On), "{raw:?}");
    }
    for raw in ["2", "enable", "onn", "tru", "-1"] {
        let verdict = mode_from_value(Some(raw));
        assert!(verdict.is_err(), "{raw:?}");
        assert!(verdict.unwrap_err().contains(ENV_MODE));
    }
}

#[test]
fn nothing_is_spawned_unless_the_switch_is_on_so_the_default_is_todays_behaviour() {
    // none of these starts a task (a task needs a runtime: this test has none, and would panic)
    let conn = || Some("postgres://nobody@127.0.0.1:1/none".to_string());
    assert!(spawn_from_lookup(conn(), &|_| None).is_none());
    assert!(spawn_from_lookup(conn(), &|k| (k == ENV_MODE).then(|| "off".to_string())).is_none());
    assert!(spawn_from_lookup(conn(), &|k| (k == ENV_MODE).then(String::new)).is_none());
    // unclear: stays off
    assert!(spawn_from_lookup(conn(), &|k| (k == ENV_MODE).then(|| "maybe".to_string())).is_none());
    // on, but this process has no metrics database: nothing to run against
    assert!(spawn_from_lookup(None, &|k| (k == ENV_MODE).then(|| "on".to_string())).is_none());
}

#[tokio::test]
async fn on_with_a_metrics_database_starts_one_supervised_worker() {
    let handle = spawn_from_lookup(
        Some("postgres://nobody@127.0.0.1:1/none".to_string()),
        &|k| (k == ENV_MODE).then(|| "on".to_string()),
    )
    .expect("a worker");
    assert!(!handle.is_finished());
    handle.abort();
}

#[tokio::test]
async fn a_worker_that_panics_is_started_again_and_one_that_ends_too() {
    let starts = Arc::new(AtomicUsize::new(0));
    let seen = starts.clone();
    let supervisor = tokio::spawn(supervise(
        move || {
            let seen = seen.clone();
            async move {
                let n = seen.fetch_add(1, Ordering::SeqCst);
                match n {
                    0 => panic!("a planted panic"),
                    1 => {} // ends by itself
                    _ => std::future::pending::<()>().await,
                }
            }
        },
        Duration::from_millis(20),
    ));
    for _ in 0..100 {
        if starts.load(Ordering::SeqCst) >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        starts.load(Ordering::SeqCst),
        3,
        "panic, end, then it stays up"
    );
    assert!(!supervisor.is_finished());
    supervisor.abort();
}

// ---------------------------------------------------------------------------
// database tier
// ---------------------------------------------------------------------------

async fn table_count(client: &tokio_postgres::Client) -> i64 {
    client
        .query_one(
            "SELECT count(*) FROM pg_class WHERE relnamespace = 'public'::regnamespace",
            &[],
        )
        .await
        .unwrap()
        .get(0)
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_ordinary_table_or_an_empty_database_is_detected_and_the_workers_idle() {
    // the stand-in: an ordinary metric_samples (what the other test files create)
    let db = TestDb::create_empty().await.unwrap();
    let client = connect_postgres(db.url(), "metrics-test").await.unwrap();
    client
        .batch_execute(
            "CREATE TABLE metric_samples (server_id TEXT NOT NULL, metric_key TEXT NOT NULL, \
             metric_value DOUBLE PRECISION NOT NULL, recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), \
             labels_json TEXT NOT NULL DEFAULT ''); \
             INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at) \
             VALUES ('s', 'k', 1, NOW() - INTERVAL '30 days')",
        )
        .await
        .unwrap();
    let before = table_count(&client).await;
    let mut ctx = Context::default();
    let now = db_now(&client).await.unwrap();
    let report =
        maintenance_cycle(&client, &mut ctx, &settings(), &limits(), Steps::ALL, now).await;
    assert_eq!(report.storage, Some(Storage::Unpartitioned));
    assert!(report.idle && report.errors.is_empty());
    assert!(report.ensured.is_empty() && report.rollup.is_none() && report.raw_retention.is_none());
    assert!(report.vacuumed.is_empty());
    // nothing was created and the old row is still there
    assert_eq!(table_count(&client).await, before);
    let rows: i64 = client
        .query_one("SELECT count(*) FROM metric_samples", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(rows, 1);
    assert!(ctx.idle_logged);
    // an empty database: nothing either
    let empty = TestDb::create_empty().await.unwrap();
    let client = connect_postgres(empty.url(), "metrics-test").await.unwrap();
    let mut ctx = Context::default();
    let now = db_now(&client).await.unwrap();
    let report =
        maintenance_cycle(&client, &mut ctx, &settings(), &limits(), Steps::ALL, now).await;
    assert_eq!(report.storage, Some(Storage::Absent));
    assert!(report.idle);
    assert_eq!(table_count(&client).await, 0);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn one_cycle_on_the_partitioned_schema_ensures_rolls_up_applies_retention_and_vacuums() {
    let (db, client) = fresh().await;
    let worker = connect_to(&db).await;
    apply_bounds(&worker, &limits()).await.unwrap();
    let now = db_now(&worker).await.unwrap();
    let mut ctx = Context::default();
    // first cycle: partitions, nothing to roll up, nothing to drop
    let report =
        maintenance_cycle(&worker, &mut ctx, &settings(), &limits(), Steps::ALL, now).await;
    assert_eq!(report.storage, Some(Storage::Partitioned));
    assert!(
        !report.idle && report.errors.is_empty(),
        "{:?}",
        report.errors
    );
    assert_eq!(report.ensured.len(), 2);
    assert!(
        report
            .ensured
            .iter()
            .all(|(_, e)| e.created == e.wanted && e.wanted > 0)
    );
    assert!(ctx.leader && report.rollup.is_some());
    assert!(ctx.first_retention_done);
    assert_eq!(report.raw_retention.as_ref().unwrap().dropped.len(), 0);
    // rows are written (the writer's own insert, with the DEFAULT clock), the next cycle rolls them
    client
        .execute(
            "INSERT INTO metric_samples (server_id, metric_key, metric_value) VALUES ('s', 'cpu', 40), ('s', 'cpu', 60)",
            &[],
        )
        .await
        .unwrap();
    let now = db_now(&worker).await.unwrap();
    let report =
        maintenance_cycle(&worker, &mut ctx, &settings(), &limits(), Steps::ALL, now).await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let rolled: (f64, i64) = {
        let row = client
            .query_one(
                "SELECT avg(avg_val)::FLOAT8, sum(sample_count)::BIGINT FROM metric_samples_1m",
                &[],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1))
    };
    assert_eq!(rolled, (50.0, 2));
    // a second ensure changes nothing
    let report =
        maintenance_cycle(&worker, &mut ctx, &settings(), &limits(), Steps::ALL, now).await;
    assert!(report.ensured.iter().all(|(_, e)| e.created == 0));
    let raw_count = list_partitions(&client, "metric_samples")
        .await
        .unwrap()
        .len();
    assert!((10..=11).contains(&raw_count), "{raw_count}");
    // a dry run never vacuums or drops
    let mut dry = settings();
    dry.dry_run = true;
    let report = maintenance_cycle(&worker, &mut ctx, &dry, &limits(), Steps::ALL, now).await;
    assert!(report.vacuumed.is_empty());
    assert!(report.raw_retention.as_ref().unwrap().dry_run);
    // a later clock (a week on) makes the old partitions due and the rollup catch up: they go
    let later = datetime::plus_seconds(now, 8 * 86_400);
    let report =
        maintenance_cycle(&worker, &mut ctx, &settings(), &limits(), Steps::ALL, later).await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let raw_out = report.raw_retention.unwrap();
    assert!(
        raw_out.dropped.len() + raw_out.held_back_by_rollup > 0,
        "{raw_out:?}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_connections_at_once_have_one_rollup_leader() {
    let (db, _base) = fresh().await;
    let (a, b) = (connect_to(&db).await, connect_to(&db).await);
    let now = db_now(&a).await.unwrap();
    let (mut ca, mut cb) = (Context::default(), Context::default());
    let steps = Steps {
        ensure: true,
        rollup: true,
        retention: false,
        vacuum: false,
    };
    let (st, lim) = (settings(), limits());
    let (ra, rb) = tokio::join!(
        maintenance_cycle(&a, &mut ca, &st, &lim, steps, now),
        maintenance_cycle(&b, &mut cb, &st, &lim, steps, now)
    );
    assert!(
        ra.errors.is_empty() && rb.errors.is_empty(),
        "{:?} {:?}",
        ra.errors,
        rb.errors
    );
    assert_eq!(
        [ca.leader, cb.leader].iter().filter(|l| **l).count(),
        1,
        "exactly one leader"
    );
    assert_eq!(
        [ra.rollup.is_some(), rb.rollup.is_some()]
            .iter()
            .filter(|r| **r)
            .count(),
        1,
        "only the leader rolls up"
    );
    // later cycles: the same one keeps it, the other still does not run the rollup
    let again_a = maintenance_cycle(&a, &mut ca, &settings(), &limits(), steps, now).await;
    let again_b = maintenance_cycle(&b, &mut cb, &settings(), &limits(), steps, now).await;
    assert_eq!(again_a.rollup.is_some(), ca.leader);
    assert_eq!(again_b.rollup.is_some(), cb.leader);
    assert_eq!([ca.leader, cb.leader].iter().filter(|l| **l).count(), 1);
}
