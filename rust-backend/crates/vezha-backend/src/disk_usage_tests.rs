//! VEZHA-2 slices S2, S3 and S4 (see `disk_usage.rs`).
//!
//! * S2: the comment above the continuous aggregate in `METRICS_SCHEMA_SQL` was wrong (it claimed
//!   real-time aggregation); the fix must change no SQL. Pinned by a fingerprint of the schema text
//!   without its comments, computed on the commit before the fix.
//! * S3: the retention that `disk-usage` shows is the retention the schema applies.
//! * S4: the per-server counts of `disk-usage` come from the 1-minute aggregate plus the raw tail. The
//!   database tier proves on plain-table stand-ins (no TimescaleDB: the aggregate is filled by a plain
//!   `INSERT ... SELECT date_trunc('minute', ...)`, which is what materialisation computes) that the new
//!   statement answers what the old one answered, in steady state and in the edge cases, and that every
//!   part of it is needed (a statement with a part removed differs). The two documented differences are
//!   pinned as differences.

use sha2::{Digest, Sha256};

use super::disk_usage::{PER_SERVER_USAGE_SQL, RAW_RETENTION_DAYS};
use super::pg_test_harness::TestDb;
use super::*;

// ---------------------------------------------------------------------------
// S2: the schema text
// ---------------------------------------------------------------------------

/// The schema without its `--` comments, whitespace collapsed: what the database is told to do.
fn executable_text(sql: &str) -> String {
    sql.lines()
        .map(|line| line.split("--").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn fingerprint(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Computed from `METRICS_SCHEMA_SQL` of commit ebfd9738 (before the comment fix) with the same
/// function: the fix changed comments only.
const SCHEMA_FINGERPRINT: &str = "4aad6d487f570ae9fddb16be33d19f1520de5585578feeb90529327a790a40a0";

#[test]
fn the_comment_fix_changed_no_sql_of_the_metrics_schema() {
    assert_eq!(
        fingerprint(&executable_text(crate::METRICS_SCHEMA_SQL)),
        SCHEMA_FINGERPRINT,
        "the executable text of METRICS_SCHEMA_SQL changed: a change of the schema is not a comment fix"
    );
}

#[test]
fn the_fingerprint_sees_a_changed_statement_but_not_a_changed_comment() {
    let real = executable_text(crate::METRICS_SCHEMA_SQL);
    let comment_only =
        crate::METRICS_SCHEMA_SQL.replace("-- Continuous aggregate:", "-- Another comment:");
    assert_ne!(comment_only, crate::METRICS_SCHEMA_SQL);
    assert_eq!(
        fingerprint(&executable_text(&comment_only)),
        fingerprint(&real)
    );
    // the planted changes: a real-time aggregate, another interval
    let realtime = crate::METRICS_SCHEMA_SQL.replace(
        "WITH (timescaledb.continuous)",
        "WITH (timescaledb.continuous, timescaledb.materialized_only = false)",
    );
    assert_ne!(realtime, crate::METRICS_SCHEMA_SQL);
    assert_ne!(fingerprint(&executable_text(&realtime)), fingerprint(&real));
    let interval = crate::METRICS_SCHEMA_SQL.replace("INTERVAL '7 days'", "INTERVAL '8 days'");
    assert_ne!(fingerprint(&executable_text(&interval)), fingerprint(&real));
}

#[test]
fn the_comment_above_the_aggregate_says_what_the_aggregate_is() {
    let sql = crate::METRICS_SCHEMA_SQL;
    let comment: String = sql
        .split("CREATE MATERIALIZED VIEW IF NOT EXISTS metric_samples_1m")
        .next()
        .expect("text before the statement")
        .lines()
        .rev()
        .take_while(|line| line.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(comment.contains("MATERIALIZED-ONLY"), "{comment}");
    assert!(
        comment.contains("real-time aggregation) is OFF") || comment.contains("is OFF"),
        "{comment}"
    );
    // the false claim is gone, and nothing of the SQL sets the option
    assert!(!comment.contains("materialized_only = false"), "{comment}");
    assert!(
        !comment.contains("include\n-- the freshest minute"),
        "{comment}"
    );
    assert!(!executable_text(sql).contains("materialized_only"));
}

// ---------------------------------------------------------------------------
// S3: the retention shown
// ---------------------------------------------------------------------------

/// The days of `add_retention_policy('metric_samples', INTERVAL 'N days')` in a schema text.
fn schema_retention_days(sql: &str) -> Option<i64> {
    let (_, rest) = sql.split_once("add_retention_policy('metric_samples', INTERVAL '")?;
    rest.split_once(" days'")?.0.parse().ok()
}

#[test]
fn the_retention_shown_is_the_retention_the_schema_applies() {
    assert_eq!(
        schema_retention_days(crate::METRICS_SCHEMA_SQL),
        Some(RAW_RETENTION_DAYS),
        "disk_usage::RAW_RETENTION_DAYS and the retention policy of METRICS_SCHEMA_SQL must change together"
    );
    assert_eq!(RAW_RETENTION_DAYS, 7);
    // the planted failures: a schema of another retention, or one without the policy
    let thirty = crate::METRICS_SCHEMA_SQL.replace("INTERVAL '7 days'", "INTERVAL '30 days'");
    assert_eq!(schema_retention_days(&thirty), Some(30));
    assert_ne!(schema_retention_days(&thirty), Some(RAW_RETENTION_DAYS));
    assert_eq!(schema_retention_days("SELECT 1"), None);
}

/// Lines of `text` (not a comment line) that mention the variable.
fn code_mentions(text: &str, name: &str) -> Vec<String> {
    text.lines()
        .filter(|line| line.contains(name) && !line.trim_start().starts_with("//"))
        .map(str::to_string)
        .collect()
}

#[test]
fn no_production_code_reads_the_retention_variable() {
    let variable = ["VEZHA_TIMESCALE", "RETENTION_DAYS"].join("_");
    let short = ["TIMESCALE", "RETENTION_DAYS"].join("_");
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut checked = 0;
    for entry in std::fs::read_dir(&src).expect("the source directory") {
        let path = entry.expect("an entry").path();
        let file = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        // the test files and the environment guard of the snapshot suites name the variable on purpose
        if path.extension().is_none_or(|e| e != "rs")
            || file.ends_with("_tests.rs")
            || file == "characterization.rs"
        {
            continue;
        }
        checked += 1;
        let text = std::fs::read_to_string(&path).expect("read a source file");
        for name in [&variable, &short] {
            let lines = code_mentions(&text, name);
            assert!(lines.is_empty(), "{file} reads {name}: {lines:?}");
        }
    }
    assert!(checked > 50, "only {checked} files were checked");
    // the planted failure: the old read is found
    let old = format!("    let retention_days: i64 = env::var(\"{variable}\")\n        .ok()");
    assert_eq!(code_mentions(&old, &variable).len(), 1);
    assert!(code_mentions(&format!("// a comment about {variable}"), &variable).is_empty());
}

// ---------------------------------------------------------------------------
// S4: the statement against plain-table stand-ins
// ---------------------------------------------------------------------------

/// What `disk-usage` ran before VEZHA-2 S4: the oracle.
const OLD_SQL: &str = "SELECT server_id, COUNT(*) AS row_count, MIN(recorded_at) AS oldest, MAX(recorded_at) AS newest \
                       FROM metric_samples GROUP BY server_id";

const STAND_IN: &str = "CREATE TABLE metric_samples (
        server_id TEXT NOT NULL, metric_key TEXT NOT NULL,
        metric_value DOUBLE PRECISION NOT NULL,
        recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        labels_json TEXT NOT NULL DEFAULT '');
    CREATE TABLE metric_samples_1m (
        bucket TIMESTAMPTZ NOT NULL, server_id TEXT NOT NULL, metric_key TEXT NOT NULL,
        labels_json TEXT NOT NULL DEFAULT '', avg_val DOUBLE PRECISION,
        min_val DOUBLE PRECISION, max_val DOUBLE PRECISION, sample_count BIGINT NOT NULL);";

/// Server, rows, oldest and newest in whole seconds of epoch (exact) and of the minute (truncated).
#[derive(Debug, PartialEq, Clone)]
struct Usage {
    server: String,
    rows: i64,
    oldest: i64,
    newest: i64,
}

struct Rig {
    _db: TestDb,
    client: tokio_postgres::Client,
}

impl Rig {
    async fn new() -> Rig {
        let db = TestDb::create_empty().await.expect("a disposable database");
        let client = connect_postgres(db.url(), "disk-usage-stand-in")
            .await
            .expect("connect");
        client
            .batch_execute(STAND_IN)
            .await
            .expect("the stand-in tables");
        Rig { _db: db, client }
    }

    async fn sql(&self, sql: &str) {
        self.client
            .batch_execute(sql)
            .await
            .expect("a statement of the test");
    }

    /// Samples of `server` every `step` seconds from `from` to `to` (SQL timestamp expressions), two
    /// metric keys, the first sample `offset` seconds past a minute (so raw rows are not minute-aligned).
    async fn samples(&self, server: &str, from: &str, to: &str, step: u32, offset: u32) {
        self.sql(&format!(
            "INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at, labels_json)
             SELECT '{server}', k, 1.5, t, CASE WHEN k = 'cpu' THEN '' ELSE '{{\"d\":\"x\"}}' END
               FROM generate_series(date_trunc('minute', {from}) + interval '{offset} seconds',
                                    {to}, interval '{step} seconds') t,
                    unnest(ARRAY['cpu', 'mem']) k"
        ))
        .await;
    }

    /// What materialisation computes for every raw row before `until` (a minute boundary).
    async fn materialise(&self, until: &str) {
        self.sql(&format!(
            "INSERT INTO metric_samples_1m (bucket, server_id, metric_key, labels_json, avg_val, min_val, max_val, sample_count)
             SELECT date_trunc('minute', recorded_at), server_id, metric_key, labels_json,
                    AVG(metric_value), MIN(metric_value), MAX(metric_value), COUNT(*)
               FROM metric_samples WHERE recorded_at < {until}
              GROUP BY 1, 2, 3, 4"
        ))
        .await;
    }

    /// The rows of a statement, ordered by server, as exact seconds and as minutes.
    async fn run(&self, sql: &str, minutes: bool) -> Vec<Usage> {
        let cut = if minutes {
            "date_trunc('minute', {c})"
        } else {
            "{c}"
        };
        let (o, n) = (cut.replace("{c}", "oldest"), cut.replace("{c}", "newest"));
        let wrapped = format!(
            "SELECT server_id, row_count, EXTRACT(EPOCH FROM {o})::bigint AS o, EXTRACT(EPOCH FROM {n})::bigint AS n \
             FROM ({sql}) q ORDER BY server_id"
        );
        self.client
            .query(&wrapped, &[])
            .await
            .expect("the statement runs")
            .iter()
            .map(|r| Usage {
                server: r.get(0),
                rows: r.get(1),
                oldest: r.get(2),
                newest: r.get(3),
            })
            .collect()
    }

    async fn old(&self) -> Vec<Usage> {
        self.run(OLD_SQL, true).await
    }
    async fn current(&self) -> Vec<Usage> {
        self.run(PER_SERVER_USAGE_SQL, true).await
    }
    async fn with(&self, sql: &str) -> Vec<Usage> {
        self.run(sql, true).await
    }
}

/// The steady state of a deployment: three servers over two days, materialised up to four minutes ago.
/// `web-a` and `web-b` report all the time (a raw tail), `old-c` stopped yesterday (only in the
/// aggregate), `new-d` started three minutes ago (only in the tail).
async fn steady(rig: &Rig) {
    rig.samples("web-a", "now() - interval '2 days'", "now()", 30, 7)
        .await;
    rig.samples("web-b", "now() - interval '40 hours'", "now()", 45, 13)
        .await;
    rig.samples(
        "old-c",
        "now() - interval '2 days'",
        "now() - interval '1 day'",
        60,
        3,
    )
    .await;
    rig.samples("new-d", "now() - interval '3 minutes'", "now()", 10, 1)
        .await;
    rig.materialise("date_trunc('minute', now()) - interval '4 minutes'")
        .await;
}

const NEEDS_DB: &str =
    "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)";

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_new_statement_answers_what_the_old_one_answered_in_steady_state() {
    let _ = NEEDS_DB;
    let rig = Rig::new().await;
    steady(&rig).await;
    let old = rig.old().await;
    assert_eq!(
        old.iter().map(|u| u.server.as_str()).collect::<Vec<_>>(),
        ["new-d", "old-c", "web-a", "web-b"]
    );
    assert!(old.iter().all(|u| u.rows > 20), "{old:?}");
    assert_eq!(
        rig.current().await,
        old,
        "counts and the minute of oldest and newest are the old answer"
    );
    // the aggregate really holds most of the rows (so the new statement is not just the old one)
    let in_aggregate: i64 = rig
        .client
        .query_one(
            "SELECT COALESCE(SUM(sample_count), 0)::bigint FROM metric_samples_1m",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let total: i64 = old.iter().map(|u| u.rows).sum();
    assert!(in_aggregate * 100 > total * 95, "{in_aggregate} of {total}");
    // and the freshest rows (the tail) are counted: `new-d` exists only there
    assert!(old.iter().any(|u| u.server == "new-d"));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn newest_is_exact_for_a_server_with_a_raw_tail_and_a_bucket_start_for_one_without() {
    let rig = Rig::new().await;
    steady(&rig).await;
    let old = rig.run(OLD_SQL, false).await;
    let new = rig.run(PER_SERVER_USAGE_SQL, false).await;
    let by = |all: &[Usage], s: &str| all.iter().find(|u| u.server == s).cloned().unwrap();
    // web-a and new-d have rows in the tail: newest is the raw MAX
    for server in ["web-a", "new-d", "web-b"] {
        assert_eq!(by(&new, server).newest, by(&old, server).newest, "{server}");
    }
    assert_eq!(
        by(&new, "new-d").oldest,
        by(&old, "new-d").oldest,
        "a tail-only server is exact"
    );
    // old-c is only in the aggregate: its bucket starts, within the minute of the raw values
    let (o, n) = (by(&old, "old-c"), by(&new, "old-c"));
    assert!(
        n.newest <= o.newest && o.newest - n.newest < 60,
        "{o:?} {n:?}"
    );
    assert!(
        n.oldest <= o.oldest && o.oldest - n.oldest < 60,
        "{o:?} {n:?}"
    );
    assert_ne!(
        (o.oldest, o.newest),
        (n.oldest, n.newest),
        "the documented sub-minute difference exists"
    );
    assert_eq!(o.rows, n.rows);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn with_no_aggregate_yet_the_new_statement_is_exactly_the_old_one() {
    let rig = Rig::new().await;
    rig.samples("web-a", "now() - interval '3 hours'", "now()", 30, 7)
        .await;
    rig.samples("web-b", "now() - interval '1 hour'", "now()", 30, 9)
        .await;
    assert_eq!(
        rig.run(PER_SERVER_USAGE_SQL, false).await,
        rig.run(OLD_SQL, false).await
    );
    assert_eq!(rig.current().await.len(), 2);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn empty_tables_give_no_rows() {
    let rig = Rig::new().await;
    assert!(rig.old().await.is_empty());
    assert!(rig.current().await.is_empty());
    // aggregate rows without any raw row: nothing is "on disk"
    rig.sql("INSERT INTO metric_samples_1m VALUES (now() - interval '1 day', 'ghost', 'cpu', '', 1, 1, 1, 5)").await;
    assert!(rig.current().await.is_empty());
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_stalled_refresh_makes_the_raw_tail_long_and_the_answer_still_right() {
    // BUG-004: the aggregate stopped two days ago, the raw table kept filling
    let rig = Rig::new().await;
    rig.samples("web-a", "now() - interval '4 days'", "now()", 60, 7)
        .await;
    rig.samples("web-b", "now() - interval '1 day'", "now()", 60, 9)
        .await;
    rig.materialise("date_trunc('minute', now()) - interval '2 days'")
        .await;
    assert_eq!(rig.current().await, rig.old().await);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn aggregate_buckets_older_than_the_raw_table_are_not_counted() {
    // the aggregate keeps 90 days, the raw table 7: the dropped chunks' buckets must not count
    let rig = Rig::new().await;
    steady(&rig).await;
    rig.sql(
        "INSERT INTO metric_samples_1m
         SELECT t, s, 'cpu', '', 1, 1, 1, 30
           FROM generate_series(now() - interval '60 days', now() - interval '9 days', interval '1 hour') t,
                unnest(ARRAY['web-a', 'old-c', 'dropped-e']) s",
    )
    .await;
    let old = rig.old().await;
    assert_eq!(rig.current().await, old);
    assert!(rig.current().await.iter().all(|u| u.server != "dropped-e"));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_whose_raw_rows_were_cleared_is_left_out_as_before() {
    // clear-metrics deletes raw rows only; the aggregate keeps its buckets
    let rig = Rig::new().await;
    steady(&rig).await;
    rig.sql("DELETE FROM metric_samples WHERE server_id = 'web-b'")
        .await;
    let old = rig.old().await;
    assert!(old.iter().all(|u| u.server != "web-b"));
    assert_eq!(rig.current().await, old);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_cleared_and_reporting_again_still_counts_its_older_buckets_the_documented_difference()
 {
    let rig = Rig::new().await;
    steady(&rig).await;
    let before = rig.old().await;
    rig.sql("DELETE FROM metric_samples WHERE server_id = 'old-c'")
        .await;
    // old-c reports again, one minute of data in the tail
    rig.samples("old-c", "now() - interval '1 minute'", "now()", 10, 2)
        .await;
    let old = rig.old().await;
    let new = rig.current().await;
    let (o, n) = (
        old.iter().find(|u| u.server == "old-c").unwrap(),
        new.iter().find(|u| u.server == "old-c").unwrap(),
    );
    let pre_clear = before.iter().find(|u| u.server == "old-c").unwrap().rows;
    assert!(o.rows < 40, "{o:?}");
    assert!(
        n.rows >= o.rows + pre_clear,
        "the cleared history is still counted: {n:?} {o:?} {pre_clear}"
    );
    // every other server is still exactly the old answer
    let others = |all: &[Usage]| {
        all.iter()
            .filter(|u| u.server != "old-c")
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(others(&new), others(&old));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_part_of_the_statement_is_needed_a_statement_without_it_differs() {
    // the planted failures: the comparison with the old statement catches each of these
    let rig = Rig::new().await;
    steady(&rig).await;
    rig.sql(
        "INSERT INTO metric_samples_1m
         SELECT t, s, 'cpu', '', 1, 1, 1, 30
           FROM generate_series(now() - interval '60 days', now() - interval '9 days', interval '1 hour') t,
                unnest(ARRAY['web-a']) s",
    )
    .await;
    rig.sql("DELETE FROM metric_samples WHERE server_id = 'web-b'")
        .await;
    let old = rig.old().await;
    assert_eq!(
        rig.current().await,
        old,
        "the baseline of the mutations is equal"
    );

    let mutations: [(&str, &str); 6] = [
        // no raw tail: the freshest minutes and `new-d` are missing
        (
            "r.recorded_at >= edge.at",
            "r.recorded_at >= 'infinity'::timestamptz",
        ),
        // the edge one minute early: the last bucket is counted in both
        ("MAX(bucket) + INTERVAL '1 minute'", "MAX(bucket)"),
        // the edge a minute late: the bucket after the last one is missing
        (
            "MAX(bucket) + INTERVAL '1 minute'",
            "MAX(bucket) + INTERVAL '2 minutes'",
        ),
        // no lower bound: the 83 days the raw table no longer has
        ("a.bucket >= since.at", "true"),
        // no guard: the cleared server is back
        (
            "CROSS JOIN LATERAL (SELECT 1 FROM metric_samples c WHERE c.server_id = s.server_id LIMIT 1) probe",
            "",
        ),
        // counting buckets instead of the rows in them
        ("SUM(a.sample_count)::BIGINT", "COUNT(*)::BIGINT"),
    ];
    for (from, to) in mutations {
        assert!(
            PER_SERVER_USAGE_SQL.contains(from),
            "`{from}` is not in the statement"
        );
        let mutant = PER_SERVER_USAGE_SQL.replace(from, to);
        assert_ne!(
            rig.with(&mutant).await,
            old,
            "the mutation `{from}` -> `{to}` was not noticed"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_new_statement_reads_the_aggregate_not_the_whole_raw_table() {
    // 40k raw rows, almost all of them materialised: the plan must not scan the raw table for the
    // counts. With the indexes the real hypertable has (the time index) the raw side is index scans.
    let rig = Rig::new().await;
    rig.sql("CREATE INDEX ON metric_samples (recorded_at DESC); CREATE INDEX ON metric_samples_1m (bucket DESC)").await;
    rig.samples("web-a", "now() - interval '5 days'", "now()", 20, 7)
        .await;
    rig.materialise("date_trunc('minute', now()) - interval '4 minutes'")
        .await;
    rig.sql("ANALYZE metric_samples; ANALYZE metric_samples_1m")
        .await;
    let plan: String = rig
        .client
        .query(
            &format!("EXPLAIN (ANALYZE, FORMAT TEXT) {PER_SERVER_USAGE_SQL}"),
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>()
        .join("\n");
    // rows the raw table hands to the statement: the tail and the probes, a few hundred of 86k
    let raw_scanned: Vec<f64> = plan
        .lines()
        .filter(|l| l.contains("on metric_samples ") && !l.contains("metric_samples_1m"))
        .filter_map(|l| l.split("rows=").nth(2))
        .filter_map(|rest| rest.split(' ').next()?.parse().ok())
        .collect();
    assert!(
        !raw_scanned.is_empty(),
        "no raw scan found in the plan:\n{plan}"
    );
    assert!(
        raw_scanned.iter().all(|rows| *rows < 2_000.0),
        "{raw_scanned:?}\n{plan}"
    );
}

// QA of VEZHA-2 (run8-v2-qa): the reviewer's tests, a child module that uses the helpers above
#[path = "disk_usage_qa_tests.rs"]
mod qa;
