//! VEZHA-31, first slices: the retention and vacuum steps (`metrics_retention`).
//!
//! * plain tier: the settings (unset, 0, invalid, blank, the legacy names, the dry-run switch), the
//!   cutoff and its one day floor, the selection of the due partitions (boundary, the partition
//!   that holds now, the cap, the rollup guard), the wait after a cycle, and a guard that the
//!   module drops partitions and never deletes rows;
//! * database tier: only expired partitions are dropped (and really dropped, not just detached), a
//!   re-run is safe, retention off and a dry run drop nothing, the cap of 8 per cycle, a raw
//!   partition the rollup has not covered is held back, foreign tables are never touched, the rollup
//!   table keeps 90 days while the raw one keeps its own setting, two workers at once drop each
//!   partition once, a held lock means nothing is done, a reader that blocks a detach only delays
//!   it, a detached leftover is found and dropped, closed partitions are vacuumed once.

use std::collections::BTreeSet;
use std::time::Duration;

use super::datetime;
use super::datetime::test_support::utc;
use super::metrics_partition::{PartitionInfo, PartitionSpec, ensure_between, list_partitions};
use super::metrics_partition_tests::{connect_to, fresh};
use super::metrics_retention::{
    Cycle, DEFAULT_RAW_DAYS, DEFAULT_ROLLUP_DAYS, DropOutcome, ENV_DRY_RUN, ENV_RAW_DAYS,
    ENV_RAW_DAYS_LEGACY, ENV_ROLLUP_DAYS, MAX_RETENTION_DAYS, Retention, RollupGuard, RunLimits,
    Settings, apply_bounds, cutoff, dry_run_from_value, due_partitions, due_report,
    retention_cycle, retention_from_value, settings_from_lookup, try_lock, vacuum_closed,
    wait_after,
};

const RETENTION_SOURCE: &str = include_str!("metrics_retention.rs");

fn now() -> datetime::Timestamp {
    utc(2026, 11, 25, 14, 30, 0)
}

fn lookup<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |name| {
        pairs
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| (*v).to_string())
    }
}

fn info(from: datetime::Timestamp, hours: i64) -> PartitionInfo {
    let spec = PartitionSpec::new("metric_samples", hours).unwrap();
    let b = spec.bounds_of(from);
    PartitionInfo {
        name: spec.name_of(b.from),
        bounds: b,
        detach_pending: false,
        bytes: 1000,
        est_rows: 10,
    }
}

// ---------------------------------------------------------------------------
// plain tier
// ---------------------------------------------------------------------------

#[test]
fn unset_settings_are_the_defaults_7_days_raw_90_days_rollup_and_no_dry_run() {
    // 7 days raw is what the TimescaleDB schema keeps today (`RAW_RETENTION_DAYS`, disk_usage.rs on
    // another branch): the default must not shorten the history of a database that switches storage
    assert_eq!((DEFAULT_RAW_DAYS, DEFAULT_ROLLUP_DAYS), (7, 90));
    let (settings, problems) = settings_from_lookup(&|_| None);
    assert!(problems.is_empty());
    assert_eq!(
        settings,
        Settings {
            raw: Retention::Days(7),
            rollup: Retention::Days(90),
            dry_run: false
        }
    );
}

#[test]
fn zero_is_off_a_number_of_days_is_taken_and_anything_else_is_off_with_a_problem() {
    for raw in ["0", " 0 ", "00"] {
        assert_eq!(
            retention_from_value(ENV_RAW_DAYS, 3, Some(raw)),
            Ok(Retention::Disabled),
            "{raw:?}"
        );
    }
    for (raw, days) in [
        ("1", 1),
        ("7", 7),
        (" 90 ", 90),
        ("036", 36),
        ("36500", MAX_RETENTION_DAYS),
    ] {
        assert_eq!(
            retention_from_value(ENV_RAW_DAYS, 3, Some(raw)),
            Ok(Retention::Days(days)),
            "{raw:?}"
        );
    }
    for raw in [
        "",
        "   ",
        "\t",
        "-1",
        "+5",
        "1.5",
        "30d",
        "1e2",
        "abc",
        "36501",
        "99999999999",
        "١٢",
    ] {
        let verdict = retention_from_value(ENV_RAW_DAYS, 3, Some(raw));
        assert!(verdict.is_err(), "{raw:?} -> {verdict:?}");
        assert!(verdict.unwrap_err().contains(ENV_RAW_DAYS));
        // as a setting: retention OFF for that table, a problem for the log, the other table untouched
        let pairs = [(ENV_RAW_DAYS, raw)];
        let (settings, problems) = settings_from_lookup(&lookup(&pairs));
        assert_eq!(settings.raw, Retention::Disabled, "{raw:?}");
        assert_eq!(settings.rollup, Retention::Days(90));
        assert_eq!(problems.len(), 1);
    }
    let pairs = [(ENV_ROLLUP_DAYS, "oops")];
    let (settings, problems) = settings_from_lookup(&lookup(&pairs));
    assert_eq!(
        (settings.raw, settings.rollup),
        (Retention::Days(7), Retention::Disabled)
    );
    assert_eq!(problems.len(), 1);
}

#[test]
fn the_legacy_names_are_read_only_when_the_new_one_is_not_set() {
    assert_eq!(
        ENV_RAW_DAYS_LEGACY,
        ["VEZHA_TIMESCALE_RETENTION_DAYS", "TIMESCALE_RETENTION_DAYS"]
    );
    let pairs = [("VEZHA_TIMESCALE_RETENTION_DAYS", "7")];
    assert_eq!(
        settings_from_lookup(&lookup(&pairs)).0.raw,
        Retention::Days(7)
    );
    let pairs = [("TIMESCALE_RETENTION_DAYS", "5")];
    assert_eq!(
        settings_from_lookup(&lookup(&pairs)).0.raw,
        Retention::Days(5)
    );
    // the new name wins over both
    let pairs = [
        (ENV_RAW_DAYS, "2"),
        ("VEZHA_TIMESCALE_RETENTION_DAYS", "7"),
        ("TIMESCALE_RETENTION_DAYS", "5"),
    ];
    assert_eq!(
        settings_from_lookup(&lookup(&pairs)).0.raw,
        Retention::Days(2)
    );
    // the first legacy name wins over the second
    let pairs = [
        ("VEZHA_TIMESCALE_RETENTION_DAYS", "7"),
        ("TIMESCALE_RETENTION_DAYS", "5"),
    ];
    assert_eq!(
        settings_from_lookup(&lookup(&pairs)).0.raw,
        Retention::Days(7)
    );
    // a blank legacy value is as invalid as a blank new one, and the message names the variable
    let pairs = [("VEZHA_TIMESCALE_RETENTION_DAYS", " ")];
    let (settings, problems) = settings_from_lookup(&lookup(&pairs));
    assert_eq!(settings.raw, Retention::Disabled);
    assert!(
        problems[0].contains("VEZHA_TIMESCALE_RETENTION_DAYS"),
        "{problems:?}"
    );
    // a legacy 0 turns the raw retention off
    let pairs = [("TIMESCALE_RETENTION_DAYS", "0")];
    assert_eq!(
        settings_from_lookup(&lookup(&pairs)).0.raw,
        Retention::Disabled
    );
}

#[test]
fn the_dry_run_switch_is_true_or_one_and_anything_unclear_drops_nothing() {
    for raw in [
        None,
        Some(""),
        Some("  "),
        Some("false"),
        Some("0"),
        Some("no"),
        Some("off"),
    ] {
        assert_eq!(dry_run_from_value(raw), Ok(false), "{raw:?}");
    }
    for raw in ["true", "TRUE", " 1 ", "yes", "on"] {
        assert_eq!(dry_run_from_value(Some(raw)), Ok(true), "{raw:?}");
    }
    for raw in ["2", "tru", "enable", "-1"] {
        let verdict = dry_run_from_value(Some(raw));
        assert!(verdict.is_err(), "{raw:?}");
        assert!(verdict.unwrap_err().contains(ENV_DRY_RUN));
        let pairs = [(ENV_DRY_RUN, raw)];
        let (settings, problems) = settings_from_lookup(&lookup(&pairs));
        assert!(settings.dry_run, "an unclear value is a dry run: {raw:?}");
        assert_eq!(problems.len(), 1);
    }
}

#[test]
fn no_setting_makes_the_cutoff_later_than_now_minus_one_day() {
    let n = now();
    let day = 86_400;
    // 0 is not a retention (it is OFF before it gets here), but the function is safe whoever calls
    assert_eq!(
        datetime::unix_secs(n) - datetime::unix_secs(cutoff(n, 0)),
        day
    );
    assert_eq!(
        datetime::unix_secs(n) - datetime::unix_secs(cutoff(n, 1)),
        day
    );
    assert_eq!(
        datetime::unix_secs(n) - datetime::unix_secs(cutoff(n, 3)),
        3 * day
    );
    assert_eq!(
        datetime::unix_secs(n) - datetime::unix_secs(cutoff(n, 90)),
        90 * day
    );
    // a huge value is bounded, not wrapped
    assert_eq!(
        datetime::unix_secs(n) - datetime::unix_secs(cutoff(n, u32::MAX)),
        i64::from(MAX_RETENTION_DAYS) * day
    );
}

#[test]
fn a_partition_is_due_when_it_ends_at_or_before_the_cutoff_and_never_the_one_that_holds_now() {
    let n = now(); // 2026-11-25 14:30
    // 3 days: the cutoff is 2026-11-22 14:30; the partition 06:00-12:00 ends before it, 12:00-18:00 does not
    let ends_before = info(utc(2026, 11, 22, 6, 0, 0), 6);
    let holds_cutoff = info(utc(2026, 11, 22, 12, 0, 0), 6);
    let both = [ends_before.clone(), holds_cutoff.clone()];
    let (due, total, held) = due_partitions(&both, n, 3, RollupGuard::NotRequired, 8);
    assert_eq!((due.len(), total, held), (1, 1, 0));
    assert_eq!(due[0].name, ends_before.name);
    // a partition that ends EXACTLY at the cutoff is due (<=): now 12:00, 3 days, 06:00-12:00 ends at 12:00 on the 22nd
    let exact_now = utc(2026, 11, 25, 12, 0, 0);
    let ends_exactly = info(utc(2026, 11, 22, 6, 0, 0), 6);
    assert_eq!(
        datetime::unix_secs(ends_exactly.bounds.to),
        datetime::unix_secs(cutoff(exact_now, 3))
    );
    assert_eq!(
        due_partitions(
            std::slice::from_ref(&ends_exactly),
            exact_now,
            3,
            RollupGuard::NotRequired,
            8
        )
        .1,
        1
    );
    // one second earlier it is not
    let one_second_early = datetime::plus_seconds(exact_now, -1);
    assert_eq!(
        due_partitions(
            std::slice::from_ref(&ends_exactly),
            one_second_early,
            3,
            RollupGuard::NotRequired,
            8
        )
        .1,
        0
    );
    // the partition that holds now is never due, whatever the numbers (even if a caller passes days = 1
    // and a partition that is a week wide)
    let current = info(utc(2026, 11, 25, 12, 0, 0), 6);
    assert!(current.bounds.from <= n && n < current.bounds.to);
    assert_eq!(
        due_partitions(&[current], n, 1, RollupGuard::NotRequired, 8).1,
        0
    );
    let wide = PartitionInfo {
        name: "w".to_string(),
        bounds: super::metrics_partition::Bounds {
            from: utc(2026, 11, 10, 0, 0, 0),
            to: utc(2026, 12, 10, 0, 0, 0),
        },
        detach_pending: false,
        bytes: 0,
        est_rows: 0,
    };
    assert_eq!(
        due_partitions(&[wide], n, 1, RollupGuard::NotRequired, 8).1,
        0
    );
}

#[test]
fn the_cap_takes_the_oldest_first_and_reports_how_many_were_due() {
    let n = now();
    let parts: Vec<PartitionInfo> = (0..20)
        .rev() // shuffled input: the answer is oldest first anyway
        .map(|i| {
            info(
                datetime::plus_seconds(utc(2026, 11, 1, 0, 0, 0), i * 6 * 3600),
                6,
            )
        })
        .collect();
    let (due, total, _) = due_partitions(&parts, n, 3, RollupGuard::NotRequired, 8);
    assert_eq!((due.len(), total), (8, 20));
    for pair in due.windows(2) {
        assert!(pair[0].bounds.from < pair[1].bounds.from);
    }
    assert_eq!(due[0].bounds.from, utc(2026, 11, 1, 0, 0, 0));
}

#[test]
fn raw_partitions_the_rollup_has_not_covered_are_held_back() {
    let n = now();
    let parts: Vec<PartitionInfo> = (0..8)
        .map(|i| {
            info(
                datetime::plus_seconds(utc(2026, 11, 10, 0, 0, 0), i * 6 * 3600),
                6,
            )
        })
        .collect();
    // the rollup never ran: nothing is due, all 8 are held back
    let (due, total, held) = due_partitions(&parts, n, 3, RollupGuard::CoveredUpTo(None), 8);
    assert_eq!((due.len(), total, held), (0, 0, 8));
    // the rollup is covered up to 2026-11-10 12:00: the first two partitions only
    let guard = RollupGuard::CoveredUpTo(Some(utc(2026, 11, 10, 12, 0, 0)));
    let (due, total, held) = due_partitions(&parts, n, 3, guard, 8);
    assert_eq!((due.len(), total, held), (2, 2, 6));
    // the rollup table itself has no such condition
    assert_eq!(
        due_partitions(&parts, n, 3, RollupGuard::NotRequired, 8).1,
        8
    );
}

#[test]
fn a_report_sums_what_is_due_and_says_unknown_when_a_partition_was_never_analyzed() {
    let a = info(utc(2026, 11, 10, 0, 0, 0), 6);
    let mut b = info(utc(2026, 11, 10, 6, 0, 0), 6);
    let report = due_report(&[&a, &b]);
    assert_eq!(
        (report.partitions, report.bytes, report.est_rows),
        (2, 2000, 20)
    );
    assert_eq!(report.oldest_from, Some(utc(2026, 11, 10, 0, 0, 0)));
    b.est_rows = -1;
    assert_eq!(due_report(&[&a, &b]).est_rows, -1);
    assert_eq!(due_report(&[]).oldest_from, None);
}

#[test]
fn the_wait_after_a_cycle_is_an_hour_a_minute_after_a_cap_and_five_minutes_after_a_failure() {
    let ok = |capped, failed: bool| {
        Ok(DropOutcome {
            capped,
            failed: failed.then(|| "x".to_string()),
            ..DropOutcome::default()
        })
    };
    assert_eq!(wait_after(&ok(false, false)), Duration::from_secs(3600));
    assert_eq!(wait_after(&ok(true, false)), Duration::from_secs(60));
    assert_eq!(wait_after(&ok(true, true)), Duration::from_secs(300));
    assert_eq!(wait_after(&Err("x".to_string())), Duration::from_secs(300));
}

#[test]
fn the_module_drops_whole_partitions_and_never_deletes_rows() {
    // the production half of the file (before its first #[cfg(test)], there is none: the whole file)
    assert!(RETENTION_SOURCE.contains("DETACH PARTITION {} CONCURRENTLY"));
    assert!(RETENTION_SOURCE.contains("DETACH PARTITION {} FINALIZE"));
    assert!(RETENTION_SOURCE.contains("DROP TABLE IF EXISTS"));
    for forbidden in ["DELETE FROM metric_samples", "TRUNCATE", "VACUUM FULL"] {
        assert!(!RETENTION_SOURCE.contains(forbidden), "{forbidden}");
    }
    // each table has its own advisory lock, taken with try (a second worker does not wait)
    assert!(RETENTION_SOURCE.contains("pg_try_advisory_lock"));
}

// ---------------------------------------------------------------------------
// database tier
// ---------------------------------------------------------------------------

fn limits() -> RunLimits {
    RunLimits {
        max_partitions: 8,
        statement_timeout: Duration::from_secs(30),
    }
}

fn cycle(retention: Retention, guard: RollupGuard, dry_run: bool) -> Cycle {
    Cycle {
        retention,
        guard,
        now: now(),
        dry_run,
        report_first: false,
    }
}

async fn worker(db: &super::pg_test_harness::TestDb, limits: &RunLimits) -> tokio_postgres::Client {
    let client = connect_to(db).await;
    apply_bounds(&client, limits).await.unwrap();
    client
}

/// One row in the middle of every partition of `parent`.
async fn one_row_per_partition(client: &tokio_postgres::Client) -> usize {
    let parts = list_partitions(client, "metric_samples").await.unwrap();
    for (n, p) in parts.iter().enumerate() {
        let at = datetime::plus_seconds(p.bounds.from, 3_600);
        client
            .execute(
                "INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at) \
                 VALUES ($1, 'k', 1, $2)",
                &[&format!("row-{n}"), &at],
            )
            .await
            .unwrap();
    }
    parts.len()
}

async fn names_now(client: &tokio_postgres::Client, parent: &str) -> BTreeSet<String> {
    list_partitions(client, parent)
        .await
        .unwrap()
        .into_iter()
        .map(|p| p.name)
        .collect()
}

/// The partitions a retention of `days` makes due at `now()`, worked out by hand.
fn expected_due(parts: &[PartitionInfo], days: i64) -> BTreeSet<String> {
    let cut = datetime::unix_secs(now()) - days * 86_400;
    parts
        .iter()
        .filter(|p| datetime::unix_secs(p.bounds.to) <= cut)
        .map(|p| p.name.clone())
        .collect()
}

async fn exists(client: &tokio_postgres::Client, table: &str) -> bool {
    client
        .query_one("SELECT to_regclass($1) IS NOT NULL", &[&table])
        .await
        .unwrap()
        .get(0)
}

/// A database with raw partitions from 9 days back to 2 days ahead and one row in each.
async fn aged() -> (
    super::pg_test_harness::TestDb,
    tokio_postgres::Client,
    Vec<PartitionInfo>,
) {
    let (db, client) = fresh().await;
    let raw = PartitionSpec::raw();
    ensure_between(
        &client,
        &raw,
        datetime::plus_seconds(now(), -9 * 86_400),
        datetime::plus_seconds(now(), 2 * 86_400),
    )
    .await
    .unwrap();
    one_row_per_partition(&client).await;
    let parts = list_partitions(&client, "metric_samples").await.unwrap();
    (db, client, parts)
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn only_the_expired_partitions_are_dropped_and_they_are_really_gone() {
    let (db, client, parts) = aged().await;
    let raw = PartitionSpec::raw();
    let worker = worker(&db, &limits()).await;
    let want = expected_due(&parts, 3);
    assert!(
        want.len() > 8 && want.len() < parts.len(),
        "the data has expired and live partitions"
    );
    let big = RunLimits {
        max_partitions: 1000,
        ..limits()
    };
    let out = retention_cycle(
        &worker,
        &raw,
        &cycle(Retention::Days(3), RollupGuard::NotRequired, false),
        &big,
    )
    .await
    .unwrap();
    assert_eq!(out.dropped.iter().cloned().collect::<BTreeSet<_>>(), want);
    assert_eq!(out.dropped.len(), want.len(), "each once");
    assert!(out.failed.is_none() && out.skipped.is_empty() && !out.capped && !out.locked_out);
    // gone: not attached, and not left as a table either
    for name in &want {
        assert!(!exists(&client, name).await, "{name} was only detached");
    }
    // everything else is there with its row
    let left = names_now(&client, "metric_samples").await;
    let keep: BTreeSet<String> = parts
        .iter()
        .map(|p| p.name.clone())
        .filter(|n| !want.contains(n))
        .collect();
    assert_eq!(left, keep);
    let rows: i64 = client
        .query_one("SELECT count(*) FROM metric_samples", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(usize::try_from(rows).unwrap(), keep.len());
    // the partition that holds now, and the newest expired-looking neighbour, are both still there
    let current = raw.name_of(raw.lower_of(now()));
    assert!(
        left.contains(&current),
        "the partition that holds now is never dropped"
    );
    // a partition that ends just after the cutoff is kept
    let kept_edge = raw.name_of(raw.lower_of(datetime::plus_seconds(now(), -3 * 86_400)));
    assert!(left.contains(&kept_edge), "{kept_edge}");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_second_run_finds_nothing_a_long_retention_drops_nothing_and_off_drops_nothing() {
    let (db, client, parts) = aged().await;
    let raw = PartitionSpec::raw();
    let worker = worker(&db, &limits()).await;
    let big = RunLimits {
        max_partitions: 1000,
        ..limits()
    };
    // retention of 30 days: nothing is due
    let out = retention_cycle(
        &worker,
        &raw,
        &cycle(Retention::Days(30), RollupGuard::NotRequired, false),
        &big,
    )
    .await
    .unwrap();
    assert_eq!((out.due, out.dropped.len()), (0, 0));
    // retention off: nothing is even looked at
    let out = retention_cycle(
        &worker,
        &raw,
        &cycle(Retention::Disabled, RollupGuard::NotRequired, false),
        &big,
    )
    .await
    .unwrap();
    assert_eq!((out.due, out.dropped.len(), out.chosen.len()), (0, 0, 0));
    assert_eq!(
        names_now(&client, "metric_samples").await.len(),
        parts.len()
    );
    // a real run, then the same run again
    let c = cycle(Retention::Days(3), RollupGuard::NotRequired, false);
    let first = retention_cycle(&worker, &raw, &c, &big).await.unwrap();
    assert!(!first.dropped.is_empty());
    let again = retention_cycle(&worker, &raw, &c, &big).await.unwrap();
    assert_eq!((again.due, again.dropped.len(), again.failed), (0, 0, None));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_dry_run_names_what_is_due_with_a_report_and_drops_nothing() {
    let (db, client, parts) = aged().await;
    let raw = PartitionSpec::raw();
    let worker = worker(&db, &limits()).await;
    let out = retention_cycle(
        &worker,
        &raw,
        &cycle(Retention::Days(3), RollupGuard::NotRequired, true),
        &limits(),
    )
    .await
    .unwrap();
    assert!(out.dry_run && out.dropped.is_empty());
    assert_eq!(out.chosen.len(), 8, "the first batch it would drop");
    assert!(out.due > 8 && out.capped);
    let report = out.report.expect("a dry run always reports");
    assert_eq!(report.partitions, 8);
    assert!(report.bytes > 0);
    assert!(report.oldest_from.is_some());
    assert_eq!(
        names_now(&client, "metric_samples").await.len(),
        parts.len()
    );
    // the first real cycle of a start reports too
    let mut first = cycle(Retention::Days(3), RollupGuard::NotRequired, false);
    first.report_first = true;
    let out = retention_cycle(&worker, &raw, &first, &limits())
        .await
        .unwrap();
    assert!(out.report.is_some());
    assert_eq!(out.dropped.len(), 8);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn at_most_eight_partitions_go_per_cycle_and_the_rest_in_the_cycles_that_follow() {
    let (db, client, parts) = aged().await;
    let raw = PartitionSpec::raw();
    let worker = worker(&db, &limits()).await;
    let want = expected_due(&parts, 3);
    let c = cycle(Retention::Days(3), RollupGuard::NotRequired, false);
    let mut all = Vec::new();
    let mut cycles = 0;
    loop {
        let out = retention_cycle(&worker, &raw, &c, &limits()).await.unwrap();
        cycles += 1;
        assert!(out.dropped.len() <= 8);
        assert!(out.failed.is_none());
        all.extend(out.dropped.clone());
        if !out.capped {
            break;
        }
        assert_eq!(
            out.dropped.len(),
            8,
            "a capped cycle used its whole allowance"
        );
        assert!(cycles < 20);
    }
    assert!(cycles >= 2);
    assert_eq!(all.iter().cloned().collect::<BTreeSet<_>>(), want);
    assert_eq!(all.len(), want.len());
    assert_eq!(
        names_now(&client, "metric_samples").await.len(),
        parts.len() - want.len()
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_raw_partition_the_rollup_has_not_covered_is_held_back_in_a_real_run() {
    let (db, client, parts) = aged().await;
    let raw = PartitionSpec::raw();
    let worker = worker(&db, &limits()).await;
    let big = RunLimits {
        max_partitions: 1000,
        ..limits()
    };
    // the rollup has never run: nothing is dropped although everything old is expired
    let out = retention_cycle(
        &worker,
        &raw,
        &cycle(Retention::Days(3), RollupGuard::CoveredUpTo(None), false),
        &big,
    )
    .await
    .unwrap();
    assert_eq!(out.dropped.len(), 0);
    assert_eq!(out.held_back_by_rollup, expected_due(&parts, 3).len());
    // the rollup covered the first five days of the data only
    let covered = utc(2026, 11, 21, 0, 0, 0);
    let out = retention_cycle(
        &worker,
        &raw,
        &cycle(
            Retention::Days(3),
            RollupGuard::CoveredUpTo(Some(covered)),
            false,
        ),
        &big,
    )
    .await
    .unwrap();
    assert!(!out.dropped.is_empty());
    assert!(out.held_back_by_rollup > 0);
    for p in parts.iter().filter(|p| out.dropped.contains(&p.name)) {
        assert!(
            p.bounds.to <= covered,
            "{} ends after the covered instant",
            p.name
        );
    }
    let left = names_now(&client, "metric_samples").await;
    assert!(
        parts
            .iter()
            .any(|p| p.bounds.to > covered && left.contains(&p.name)),
        "the uncovered ones are still there"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn foreign_tables_and_a_name_that_disagrees_with_its_bound_are_never_dropped() {
    let (db, client, _parts) = aged().await;
    let raw = PartitionSpec::raw();
    // an archive partition far in the past, and a table named like ours for a day it does not cover
    client
        .batch_execute(
            "CREATE TABLE metric_samples_archive PARTITION OF metric_samples \
               FOR VALUES FROM ('2026-01-01 00:00:00+00') TO ('2026-01-02 00:00:00+00'); \
             CREATE TABLE metric_samples_2026110106 PARTITION OF metric_samples \
               FOR VALUES FROM ('2026-11-01 00:00:00+00') TO ('2026-11-01 06:00:00+00'); \
             CREATE TABLE metric_samples_unrelated (x INT)",
        )
        .await
        .unwrap();
    let worker = worker(&db, &limits()).await;
    let big = RunLimits {
        max_partitions: 1000,
        ..limits()
    };
    let out = retention_cycle(
        &worker,
        &raw,
        &cycle(Retention::Days(3), RollupGuard::NotRequired, false),
        &big,
    )
    .await
    .unwrap();
    assert!(!out.dropped.is_empty());
    assert!(
        !out.dropped
            .iter()
            .any(|n| n == "metric_samples_archive" || n == "metric_samples_2026110106")
    );
    for table in [
        "metric_samples_archive",
        "metric_samples_2026110106",
        "metric_samples_unrelated",
    ] {
        assert!(exists(&client, table).await, "{table}");
    }
    // the stand-in case: a plain table lists no partition and loses nothing
    let (_db2, plain) = fresh().await;
    plain
        .batch_execute("CREATE TABLE plain_metrics (recorded_at TIMESTAMPTZ NOT NULL)")
        .await
        .unwrap();
    assert!(
        list_partitions(&plain, "plain_metrics")
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_rollup_table_keeps_90_days_while_the_raw_table_keeps_its_own_setting() {
    let (db, client) = fresh().await;
    let (raw, rollup) = (PartitionSpec::raw(), PartitionSpec::rollup());
    ensure_between(
        &client,
        &raw,
        datetime::plus_seconds(now(), -6 * 86_400),
        now(),
    )
    .await
    .unwrap();
    ensure_between(
        &client,
        &rollup,
        datetime::plus_seconds(now(), -100 * 86_400),
        now(),
    )
    .await
    .unwrap();
    let worker = worker(&db, &limits()).await;
    let big = RunLimits {
        max_partitions: 1000,
        ..limits()
    };
    let raw_parts = list_partitions(&client, "metric_samples").await.unwrap();
    let day_parts = list_partitions(&client, "metric_samples_1m").await.unwrap();
    let raw_out = retention_cycle(
        &worker,
        &raw,
        &cycle(Retention::Days(3), RollupGuard::NotRequired, false),
        &big,
    )
    .await
    .unwrap();
    let day_out = retention_cycle(
        &worker,
        &rollup,
        &cycle(Retention::Days(90), RollupGuard::NotRequired, false),
        &big,
    )
    .await
    .unwrap();
    assert_eq!(
        raw_out.dropped.iter().cloned().collect::<BTreeSet<_>>(),
        expected_due(&raw_parts, 3)
    );
    assert_eq!(
        day_out.dropped.iter().cloned().collect::<BTreeSet<_>>(),
        expected_due(&day_parts, 90)
    );
    assert!(!day_out.dropped.is_empty());
    // the rollup keeps everything between 90 days and now, the raw table keeps only 3 days
    let day_left = names_now(&client, "metric_samples_1m").await;
    assert_eq!(day_left.len(), day_parts.len() - day_out.dropped.len());
    assert!(
        day_left.contains("metric_samples_1m_20260901")
            || day_left.contains("metric_samples_1m_20260902")
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_workers_at_once_drop_each_partition_once_and_a_held_lock_means_nothing_is_done() {
    let (db, client, parts) = aged().await;
    let raw = PartitionSpec::raw();
    let big = RunLimits {
        max_partitions: 1000,
        ..limits()
    };
    let (a, b) = (worker(&db, &big).await, worker(&db, &big).await);
    let c = cycle(Retention::Days(3), RollupGuard::NotRequired, false);
    // the lock of the table is held by a third connection: both are locked out, nothing is dropped
    let holder = worker(&db, &big).await;
    assert!(try_lock(&holder, &raw).await.unwrap());
    let out = retention_cycle(&a, &raw, &c, &big).await.unwrap();
    assert!(out.locked_out && out.dropped.is_empty() && out.chosen.is_empty());
    assert_eq!(
        names_now(&client, "metric_samples").await.len(),
        parts.len()
    );
    drop(holder); // its session ends and the lock goes with it
    let mut ready = false;
    for _ in 0..50 {
        let probe = worker(&db, &big).await;
        if try_lock(&probe, &raw).await.unwrap() {
            // release the probe's lock at once: dropping the client ends its session on the server
            // only some time later, and on a slow host the two workers below would still see the
            // lock held and both be locked out
            probe
                .query_one(
                    "SELECT pg_advisory_unlock(hashtext($1))",
                    &[&super::metrics_retention::lock_name(&raw)],
                )
                .await
                .unwrap();
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready);
    // now two workers at the same time
    let (ra, rb) = tokio::join!(
        retention_cycle(&a, &raw, &c, &big),
        retention_cycle(&b, &raw, &c, &big)
    );
    let (ra, rb) = (ra.unwrap(), rb.unwrap());
    assert!(
        ra.failed.is_none() && rb.failed.is_none(),
        "{:?} {:?}",
        ra.failed,
        rb.failed
    );
    let (da, db_set): (BTreeSet<_>, BTreeSet<_>) = (
        ra.dropped.iter().cloned().collect(),
        rb.dropped.iter().cloned().collect(),
    );
    assert!(da.is_disjoint(&db_set), "no partition is dropped twice");
    assert_eq!(
        da.union(&db_set).cloned().collect::<BTreeSet<_>>(),
        expected_due(&parts, 3)
    );
    assert!(ra.locked_out || rb.locked_out || da.is_empty() || db_set.is_empty());
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_reader_that_blocks_a_detach_only_delays_it_and_the_next_cycle_finishes_it() {
    let (db, client, parts) = aged().await;
    let raw = PartitionSpec::raw();
    let quick = RunLimits {
        max_partitions: 8,
        // the blocked detach must time out, but the catalog reads and the lock probe before it share
        // this bound: 1 s was too short on a loaded host (SQLSTATE 57014 on the first call)
        statement_timeout: Duration::from_secs(5),
    };
    let worker = worker(&db, &quick).await;
    let oldest = parts[0].name.clone();
    // a long reader of the oldest partition, in a transaction that stays open
    let reader = connect_to(&db).await;
    reader
        .batch_execute(&format!(
            "BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT count(*) FROM {oldest}"
        ))
        .await
        .unwrap();
    let c = cycle(Retention::Days(3), RollupGuard::NotRequired, false);
    let out = retention_cycle(&worker, &raw, &c, &quick).await.unwrap();
    assert!(
        out.failed.is_none(),
        "a lock or a timeout is a skip, not a failure: {:?}",
        out.failed
    );
    assert_eq!(out.skipped.len(), 1, "{out:?}");
    assert!(
        out.dropped.is_empty(),
        "the blocked one stops the cycle: one detach at a time"
    );
    assert!(
        exists(&client, &oldest).await,
        "the reader still sees its partition"
    );
    // the reader finishes; the next cycle detaches (or finalizes a pending detach) and drops it
    reader.batch_execute("COMMIT").await.unwrap();
    let out = retention_cycle(&worker, &raw, &c, &quick).await.unwrap();
    assert!(out.failed.is_none(), "{:?}", out.failed);
    assert!(out.dropped.contains(&oldest), "{out:?}");
    assert!(!exists(&client, &oldest).await);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_table_that_was_detached_but_not_dropped_is_found_and_dropped() {
    let (db, client, parts) = aged().await;
    let raw = PartitionSpec::raw();
    let leftover = parts[1].name.clone();
    client
        .batch_execute(&format!(
            "ALTER TABLE metric_samples DETACH PARTITION {leftover}"
        ))
        .await
        .unwrap();
    assert!(exists(&client, &leftover).await);
    let worker = worker(&db, &limits()).await;
    let out = retention_cycle(
        &worker,
        &raw,
        &cycle(Retention::Days(3), RollupGuard::NotRequired, false),
        &limits(),
    )
    .await
    .unwrap();
    assert!(out.failed.is_none(), "{:?}", out.failed);
    assert!(out.dropped.contains(&leftover), "{out:?}");
    assert!(!exists(&client, &leftover).await);
    // a leftover that is NOT expired is left alone
    let fresh_leftover = parts[parts.len() - 3].name.clone();
    client
        .batch_execute(&format!(
            "ALTER TABLE metric_samples DETACH PARTITION {fresh_leftover}"
        ))
        .await
        .unwrap();
    let big = RunLimits {
        max_partitions: 1000,
        ..limits()
    };
    retention_cycle(
        &worker,
        &raw,
        &cycle(Retention::Days(3), RollupGuard::NotRequired, false),
        &big,
    )
    .await
    .unwrap();
    assert!(exists(&client, &fresh_leftover).await);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn closed_partitions_are_vacuumed_once_each_and_the_open_one_is_left_to_autovacuum() {
    let (_db, client, parts) = aged().await;
    let raw = PartitionSpec::raw();
    let current = raw.name_of(raw.lower_of(now()));
    let closed: Vec<&PartitionInfo> = parts
        .iter()
        .filter(|p| datetime::unix_secs(p.bounds.to) <= datetime::unix_secs(now()) - 600)
        .collect();
    assert!(closed.len() > 4);
    let mut seen = Vec::new();
    for _ in 0..(closed.len() / 2 + 2) {
        let done = vacuum_closed(&client, &raw, now()).await.unwrap();
        assert!(done.len() <= 2, "at most two per cycle");
        seen.extend(done);
    }
    assert_eq!(seen.len(), closed.len(), "every closed partition once");
    assert_eq!(
        seen.iter().collect::<BTreeSet<_>>().len(),
        seen.len(),
        "none twice"
    );
    assert!(
        !seen.contains(&current),
        "the partition that holds now is not vacuumed"
    );
    assert!(
        vacuum_closed(&client, &raw, now())
            .await
            .unwrap()
            .is_empty()
    );
    // the facts are recorded, and the record of a dropped partition is removed
    let recorded: i64 = client
        .query_one(
            "SELECT count(*) FROM metric_maintenance_state WHERE name LIKE 'vacuumed:%'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(usize::try_from(recorded).unwrap(), closed.len());
    client
        .batch_execute(&format!("DROP TABLE {}", closed[0].name))
        .await
        .unwrap();
    vacuum_closed(&client, &raw, now()).await.unwrap();
    let recorded: i64 = client
        .query_one(
            "SELECT count(*) FROM metric_maintenance_state WHERE name LIKE 'vacuumed:%'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(usize::try_from(recorded).unwrap(), closed.len() - 1);
}
