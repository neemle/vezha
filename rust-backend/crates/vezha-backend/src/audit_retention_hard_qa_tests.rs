//! VEZHA-25 wave A hardening QA (TL-V25-01): the audit retention split in two statements, attacked.
//!
//! * the DIFFERENTIAL: the statement of the base tree (the `OR`, kept below VERBATIM from `c4d299b5`) and the
//!   two new statements run over the same generated table of rows (every action name that has a boundary
//!   against the prefix `Mcp`, every age around the two cutoffs, several retention settings, with and without
//!   the optional partial index) and an ORACLE written from the decision text (a row is deleted when it is
//!   older than the global days, and an `Mcp` row when it is older than the longer of the global days and 180);
//!   the surviving sets must be equal three ways;
//! * the report (`DUE_SQL`) against its old text and against the oracle;
//! * the refusal of 0 days, the days that are huge, 1, 36500; the run's loop when a class is empty, when a class
//!   starves the other at the cap, with rows locked by another session and with two runs at once;
//! * the optional index of the owner notes: its DDL runs, is valid, and the planner uses it for the ordinary
//!   statement and for the ordinary half of the report (and not for the old statement).
//!
//! Every database test makes its own database (`TestDb`), so none asserts on another's rows. They are
//! `#[ignore]` (a disposable Postgres, see TESTING.md).

use std::time::{Duration, Instant};

use uuid::Uuid;

// VEZHA-29 S-RAW-13: the statements are the typed ones of the store port now (no `DELETE_BATCH_SQL`, `DELETE_MCP_BATCH_SQL`, `DUE_SQL`
// constant exists); `run_once` and `count_due` are the support module's spelling of the worker's, over a session through the port
use super::audit_retention::{
    MAX_RETENTION_DAYS, MCP_RETENTION_DAYS, Retention, RunLimits, retention_from_value,
};
use super::audit_retention_test_support::{count_due, run_once};
use super::connect_postgres;
use super::pg_test_harness::TestDb;

/// The statement of the base tree (`c4d299b5`), verbatim: one `DELETE` with the exception as an `OR`.
const OLD_DELETE_BATCH_SQL: &str = "\
WITH doomed AS ( \
  SELECT id FROM audit_log \
  WHERE created_at < NOW() - make_interval(days => $1::INT) \
    AND (left(action, 3) <> 'Mcp' OR created_at < NOW() - interval '180 days') \
  ORDER BY created_at \
  LIMIT $2 \
  FOR UPDATE SKIP LOCKED \
) \
DELETE FROM audit_log a USING doomed d WHERE a.id = d.id";

/// The report of the base tree, verbatim.
const OLD_DUE_SQL: &str = "\
SELECT count(*)::BIGINT, min(created_at)::TEXT FROM ( \
  SELECT created_at FROM audit_log \
  WHERE created_at < NOW() - make_interval(days => $1::INT) \
    AND (left(action, 3) <> 'Mcp' OR created_at < NOW() - interval '180 days') \
  ORDER BY created_at \
  LIMIT 1000001 \
) due";

/// The optional index of the owner notes, exactly as written there.
const OPTIONAL_INDEX_DDL: &str = "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_audit_log_created_at_not_mcp \
ON audit_log (created_at) WHERE left(action, 3) <> 'Mcp'";

/// Names with a boundary against the prefix `Mcp` (the retention takes the first three CHARACTERS, case
/// sensitively), each with whether the spec says it is of the `Mcp` class.
const ACTIONS: &[(&str, bool)] = &[
    ("Mcp", true),
    ("McpCall", true),
    ("McpTokenCreated", true),
    ("McpServerModeSet", true),
    ("McpX", true),
    ("Mcp ", true),
    ("McpÄ", true),
    ("McpCall\u{200b}", true),
    // not of the class: other case, shorter, a prefix that is not at the start, look-alikes of `M`
    ("mcp", false),
    ("MCP", false),
    ("mCp", false),
    ("McP", false),
    ("Mc", false),
    ("M", false),
    ("", false),
    ("Mcq", false),
    ("xMcp", false),
    (" Mcp", false),
    ("M\u{200b}cp", false),
    ("\u{39c}cp", false),  // Greek capital MU
    ("\u{41c}cp", false),  // Cyrillic capital EM
    ("\u{ff2d}cp", false), // fullwidth M
    ("\u{2133}cp", false), // script capital M
    ("Terminal", false),
    ("ServerDeleted", false),
    ("UserLogin", false),
    ("McpCall", true), // (a duplicate on purpose: two rows of one name)
];

/// Seconds on each side of a cutoff: ten minutes (a test that lasts longer than the margin is not a test of the boundary).
const BOUNDARY: i64 = 600;

const DAYS: &[u32] = &[1, 2, 7, 30, 90, 179, 180, 181, 365, 36_500];

fn limits(batch_rows: i64, max_rows_per_run: i64) -> RunLimits {
    RunLimits {
        batch_rows,
        max_rows_per_run,
        pause: Duration::ZERO,
        statement_timeout: Duration::from_secs(60),
    }
}

struct World {
    db: TestDb,
    client: tokio_postgres::Client,
    cluster: Uuid,
    actor: Uuid,
}

async fn world() -> World {
    let db = TestDb::create().await.expect("a test database");
    let client = connect_postgres(db.url(), "audit-retention-hard-qa")
        .await
        .expect("connect to the test database");
    let (owner, cluster) = (Uuid::new_v4(), Uuid::new_v4());
    client
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name, is_admin) \
             VALUES ('{owner}', '{owner}@retention.test', 'x', 'u', false); \
             INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
             VALUES ('{cluster}', '{owner}', 'c', 300)"
        ))
        .await
        .unwrap();
    World {
        db,
        client,
        cluster,
        actor: owner,
    }
}

impl World {
    /// Rows of `action` aged `age_secs` seconds (the age is also written into the row's metadata, so the oracle
    /// reads it from there).
    async fn insert(&self, action: &str, age_secs: i64, n: i32) {
        self.client
            .execute(
                "INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type, metadata, created_at) \
                 SELECT $1, 'User', $2, $3, 'Server', jsonb_build_object('age', $4::BIGINT, 'g', g), \
                        NOW() - make_interval(secs => $4::DOUBLE PRECISION) - make_interval(secs => g::DOUBLE PRECISION / 1000.0) \
                 FROM generate_series(1, $5) g",
                &[&self.cluster, &self.actor, &action, &age_secs, &n],
            )
            .await
            .unwrap();
    }

    async fn count(&self, filter: &str) -> i64 {
        self.client
            .query_one(
                &format!("SELECT count(*) FROM audit_log WHERE {filter}"),
                &[],
            )
            .await
            .unwrap()
            .get(0)
    }

    async fn survivors(&self) -> Vec<Uuid> {
        let mut ids: Vec<Uuid> = self
            .client
            .query("SELECT id FROM audit_log ORDER BY id", &[])
            .await
            .unwrap()
            .iter()
            .map(|row| row.get(0))
            .collect();
        ids.sort();
        ids
    }

    /// The generated table of the differential: every action, every age around the two cutoffs of every
    /// setting (BOUNDARY seconds on each side: ten minutes, more than the whole test lasts even on a loaded
    /// host; the first version used 30 s and failed under load because the rows are inserted over time and
    /// grow older while the table is being built), and the extremes. ONE statement, so the table is built
    /// in a few milliseconds.
    async fn generate(&self) {
        let mut ages: Vec<i64> = vec![0, 60, 3_600, 86_400 / 2];
        for days in DAYS.iter().copied().chain([MCP_RETENTION_DAYS]) {
            let day = i64::from(days) * 86_400;
            ages.extend([day - BOUNDARY, day + BOUNDARY]);
        }
        ages.extend([400 * 86_400, 3_650 * 86_400]);
        ages.sort_unstable();
        ages.dedup();
        let (mut names, mut rows_ages, mut copies) = (Vec::new(), Vec::new(), Vec::new());
        for (action, _) in ACTIONS {
            for age in &ages {
                for copy in 1..=2i32 {
                    names.push((*action).to_string());
                    rows_ages.push(*age);
                    copies.push(copy);
                }
            }
        }
        self.client
            .execute(
                "INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type, metadata, created_at) \
                 SELECT $1, 'User', $2, u.action, 'Server', jsonb_build_object('age', u.age, 'g', u.g), \
                        NOW() - make_interval(secs => u.age::DOUBLE PRECISION) - make_interval(secs => u.g::DOUBLE PRECISION / 1000.0) \
                 FROM unnest($3::text[], $4::bigint[], $5::int[]) AS u(action, age, g)",
                &[&self.cluster, &self.actor, &names, &rows_ages, &copies],
            )
            .await
            .unwrap();
    }

    /// Whether the oracle says a row (action, age) is deleted by a retention of `days`.
    fn oracle_deletes(action_is_mcp: bool, age_secs: i64, days: u32) -> bool {
        let cutoff_days = if action_is_mcp {
            days.max(MCP_RETENTION_DAYS)
        } else {
            days
        };
        age_secs > i64::from(cutoff_days) * 86_400
    }

    /// The ids the oracle says survive a retention of `days`.
    async fn oracle_survivors(&self, days: u32) -> Vec<Uuid> {
        let mut ids = Vec::new();
        for row in self
            .client
            .query(
                "SELECT id, action, (metadata->>'age')::BIGINT FROM audit_log",
                &[],
            )
            .await
            .unwrap()
        {
            let action: String = row.get(1);
            let age: i64 = row.get(2);
            // the table says whether the action is of the class: by the SPEC's definition, written here, not by
            // the statements
            let mcp = action.chars().take(3).collect::<String>() == "Mcp";
            if !Self::oracle_deletes(mcp, age, days) {
                ids.push(row.get(0));
            }
        }
        ids.sort();
        ids
    }

    /// Runs the OLD statement to its short batch inside a transaction, reads the survivors and rolls back, so
    /// the same rows are there for the new statements.
    async fn old_statement_survivors(&self, days: u32, batch: i64) -> (Vec<Uuid>, u64) {
        self.client.batch_execute("BEGIN").await.unwrap();
        let days_param = i32::try_from(days.min(MAX_RETENTION_DAYS)).unwrap();
        let mut deleted = 0u64;
        loop {
            let rows = self
                .client
                .execute(OLD_DELETE_BATCH_SQL, &[&days_param, &batch])
                .await
                .unwrap();
            deleted += rows;
            if i64::try_from(rows).unwrap() < batch {
                break;
            }
        }
        let survivors = self.survivors().await;
        self.client.batch_execute("ROLLBACK").await.unwrap();
        (survivors, deleted)
    }

    /// `(count, oldest)` of a report statement.
    async fn report(&self, sql: &str, days: u32) -> (i64, Option<String>) {
        let days_param = i32::try_from(days.min(MAX_RETENTION_DAYS)).unwrap();
        let row = self.client.query_one(sql, &[&days_param]).await.unwrap();
        (row.get(0), row.get(1))
    }

    /// `(count, oldest)` of the report of the store port (the typed counterpart of the old `DUE_SQL`).
    async fn new_report(&self, days: u32) -> (i64, Option<String>) {
        let due = count_due(&self.client, days.min(MAX_RETENTION_DAYS))
            .await
            .unwrap();
        (due.rows, due.oldest)
    }
}

/// The differential over the generated table, for one state of the schema.
async fn differential(w: &World) -> usize {
    w.generate().await;
    w.client.batch_execute("ANALYZE audit_log").await.unwrap();
    let total = usize::try_from(w.count("TRUE").await).unwrap();
    assert!(
        total > 1_000,
        "the table is too small to mean anything: {total}"
    );
    eprintln!(
        "retention differential: {total} rows, {} settings",
        DAYS.len()
    );
    let mut nontrivial = 0;
    for days in DAYS.iter().copied() {
        let oracle = w.oracle_survivors(days).await;
        // the report before anything is deleted: old text, new text and the oracle agree
        let (old_count, old_oldest) = w.report(OLD_DUE_SQL, days).await;
        let (new_count, new_oldest) = w.new_report(days).await;
        let due = i64::try_from(total - oracle.len()).unwrap();
        assert_eq!(old_count, due, "old report, days {days}");
        assert_eq!(new_count, due, "new report, days {days}");
        assert_eq!(new_oldest, old_oldest, "the oldest due row, days {days}");

        // the old statement, in a transaction that is rolled back (batches of 7: many statements)
        let (old_survivors, old_deleted) = w.old_statement_survivors(days, 7).await;
        assert_eq!(
            old_survivors, oracle,
            "the OLD statement disagrees with the oracle, days {days}"
        );
        assert_eq!(old_deleted, due as u64);

        // the new statements through the real run
        let outcome = run_once(&w.client, days, &limits(7, i64::MAX / 4)).await;
        assert!(
            !outcome.failed && !outcome.capped,
            "days {days}: {outcome:?}"
        );
        assert_eq!(outcome.deleted, due as u64, "days {days}");
        let new_survivors = w.survivors().await;
        assert_eq!(
            new_survivors, oracle,
            "the NEW statements disagree with the oracle, days {days}"
        );
        assert_eq!(
            new_survivors, old_survivors,
            "old and new survivors differ, days {days}"
        );
        if due > 0 {
            nontrivial += 1;
        }
        // idempotent: a second run deletes nothing and the report says nothing is due
        let again = run_once(&w.client, days, &limits(7, i64::MAX / 4)).await;
        assert_eq!(again.deleted, 0, "days {days}");
        assert_eq!(w.new_report(days).await, (0, None), "days {days}");

        // refill: the rows the run deleted are generated again for the next setting
        w.client
            .batch_execute("DELETE FROM audit_log")
            .await
            .unwrap();
        w.generate().await;
    }
    eprintln!(
        "retention differential: {nontrivial} of {} settings deleted something",
        DAYS.len()
    );
    nontrivial
}

/// THE differential, without the optional index: old statement, new statements and the oracle leave the same
/// rows for every action boundary, every age boundary and ten settings of the retention, and the reports agree.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_split_statements_delete_exactly_what_the_old_statement_did_and_what_the_spec_says()
{
    let w = world().await;
    let nontrivial = differential(&w).await;
    assert!(
        nontrivial >= 8,
        "most settings must delete something, or the test proves nothing"
    );
}

/// The same, with the optional partial index in place (built `CONCURRENTLY`, as the owner does): the plan
/// changes, the surviving rows must not.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_same_differential_with_the_optional_partial_index_in_place() {
    let w = world().await;
    w.client.batch_execute(OPTIONAL_INDEX_DDL).await.unwrap();
    let nontrivial = differential(&w).await;
    assert!(nontrivial >= 8);
}

/// The class of every action is the one the oracle says, one name at a time: the ordinary statement takes
/// exactly the names that do not start with `Mcp`, the `Mcp` statement exactly the ones that do, and no name is
/// taken by both or by neither (the two predicates partition the rows).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_two_predicates_partition_every_action_name() {
    let w = world().await;
    for (action, is_mcp) in ACTIONS {
        // very old: due under both statements whatever their cutoff
        w.insert(action, 4_000 * 86_400, 1).await;
        let before = w.count("TRUE").await;
        // (VEZHA-29 S-RAW-13: the two statements can no longer be run alone inside a rolled-back transaction, they are the store's. The
        // report counts each class with ITS predicate and adds them, so a name that BOTH predicates take is counted twice and a name
        // that NEITHER takes is not counted: the sum must be one. Then each class's batch is asked alone, the `Mcp` one first: it takes
        // the row exactly when the oracle says the name is an `Mcp` name.)
        let due = count_due(&w.client, 30).await.unwrap().rows;
        assert_eq!(due, 1, "{action:?} was taken by {due} statements");
        let mut taken = [0u64; 2];
        let url = w.db.url().to_string();
        let mut session = super::audit_retention_test_support::retention_over(&url)
            .open_run(vezha_application::audit_retention::RunBounds {
                statement_timeout: Duration::from_secs(30),
                lock_timeout: Duration::from_secs(5),
                connect_limit: Duration::from_secs(10),
            })
            .await
            .unwrap();
        taken[1] = session
            .delete_batch(vezha_application::audit_retention::RowClass::Mcp, 30, 1000)
            .await
            .unwrap();
        if taken[1] == 0 {
            taken[0] = session
                .delete_batch(
                    vezha_application::audit_retention::RowClass::Ordinary,
                    30,
                    1000,
                )
                .await
                .unwrap();
        }
        let [ordinary, mcp] = taken;
        assert_eq!(
            ordinary + mcp,
            1,
            "{action:?} was taken by {} statements",
            ordinary + mcp
        );
        assert_eq!(mcp == 1, *is_mcp, "{action:?}: the class is wrong");
        assert_eq!(
            w.count("TRUE").await,
            before - 1,
            "the statement took the row"
        );
        w.insert(action, 4_000 * 86_400, 1).await;
        // and the real run takes it exactly once
        let outcome = run_once(&w.client, 30, &limits(10, 100)).await;
        assert_eq!(outcome.deleted, 1, "{action:?}");
        assert_eq!(w.count("TRUE").await, before - 1);
    }
    // the action column is NOT NULL: there is no row for a NULL to fall between the two predicates
    let null = w
        .client
        .execute(
            "INSERT INTO audit_log (cluster_id, actor_id, action, resource_type) VALUES ($1, $2, NULL, 'x')",
            &[&w.cluster, &w.actor],
        )
        .await;
    assert!(
        null.is_err(),
        "a row with a NULL action could be inserted: the predicates would skip it"
    );
}

/// The age boundary, row by row: ten minutes on each side of the cutoff of each class, for the default of 30
/// days and for a global setting above 180.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_age_boundaries_of_both_classes_at_30_and_180_days_and_with_a_longer_global_setting()
{
    let w = world().await;
    let day = 86_400i64;
    for (action, age) in [
        ("Ord", 30 * day - BOUNDARY),      // kept
        ("Ord", 30 * day + BOUNDARY),      // gone
        ("McpCall", 30 * day + BOUNDARY),  // kept: the class waits for 180
        ("McpCall", 180 * day - BOUNDARY), // kept
        ("McpCall", 180 * day + BOUNDARY), // gone
    ] {
        w.insert(action, age, 1).await;
    }
    let outcome = run_once(&w.client, 30, &limits(10, 100)).await;
    assert_eq!(outcome.deleted, 2);
    assert_eq!(w.count("action = 'Ord'").await, 1);
    assert_eq!(w.count("action = 'McpCall'").await, 2);
    assert_eq!(
        w.count("action = 'Ord' AND (metadata->>'age')::BIGINT < 30*86400")
            .await,
        1
    );
    // a global setting longer than 180: the `Mcp` rows follow it (GREATEST), the same as everything else
    let w = world().await;
    for (action, age) in [
        ("McpCall", 200 * day),
        ("McpCall", 400 * day),
        ("Ord", 200 * day),
        ("Ord", 400 * day),
    ] {
        w.insert(action, age, 1).await;
    }
    let outcome = run_once(&w.client, 365, &limits(10, 100)).await;
    assert_eq!(
        outcome.deleted, 2,
        "only the rows older than 365 days go, of both classes"
    );
    assert_eq!(w.count("(metadata->>'age')::BIGINT = 200*86400").await, 2);
}

/// 0 days (retention OFF) is refused by the run and by the report, whoever calls: nothing is sent, nothing is
/// deleted, for BOTH classes; a huge setting is capped at 36 500 days (nothing is that old); 1 day deletes the
/// ordinary rows older than a day and no `Mcp` row younger than 180; the setting reader refuses what the
/// worker must never turn into a delete.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_zero_days_keeps_everything_for_both_classes_and_the_extremes_behave() {
    let w = world().await;
    w.insert("Ord", 5_000 * 86_400, 3).await;
    w.insert("McpCall", 5_000 * 86_400, 3).await;
    let zero = run_once(&w.client, 0, &limits(10, 100)).await;
    assert!(
        zero.failed && zero.deleted == 0 && zero.batches == 0,
        "{zero:?}"
    );
    assert!(count_due(&w.client, 0).await.is_err());
    assert_eq!(w.count("TRUE").await, 6);

    // u32::MAX and the maximum: the cutoff is capped at 100 years, the rows of 5 000 days are far younger
    for days in [u32::MAX, MAX_RETENTION_DAYS, 36_501] {
        let outcome = run_once(&w.client, days, &limits(10, 100)).await;
        assert_eq!(outcome.deleted, 0, "days {days}");
        assert!(!outcome.failed);
    }
    assert_eq!(w.count("TRUE").await, 6);
    assert_eq!(count_due(&w.client, u32::MAX).await.unwrap().rows, 0);

    // 1 day: both classes are old enough here (5 000 days), so both go
    let one = run_once(&w.client, 1, &limits(10, 100)).await;
    assert_eq!(one.deleted, 6);

    // the settings that must never reach a statement
    for raw in [
        "-1",
        "0x1",
        "",
        " ",
        "1.5",
        "36501",
        "٣٠",
        "30; DELETE FROM audit_log",
        "+0",
    ] {
        assert!(retention_from_value(Some(raw)).is_err(), "{raw:?}");
    }
    assert_eq!(retention_from_value(Some("0")), Ok(Retention::Disabled));
}

/// The loop of a run: an empty class costs ONE statement and ends, a class that is full goes to its short
/// batch, the cap is shared, and a class that is first in the order can starve the second at the cap (bounded:
/// the next run, 60 seconds later, goes on). Counted: statements, rows, `capped`.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_run_terminates_when_a_class_is_empty_and_a_class_can_starve_the_other_only_at_the_cap()
 {
    let old = 400 * 86_400;
    // only `Mcp` due: the empty ordinary class is one statement, then 9 full batches and a short one
    let w = world().await;
    w.insert("McpCall", old, 95).await;
    let run = run_once(&w.client, 30, &limits(10, 1_000)).await;
    assert_eq!(
        (run.deleted, run.batches, run.capped, run.failed),
        (95, 1 + 10, false, false)
    );

    // only ordinary due: the full batches and the short one, then the one statement of the empty `Mcp` class
    let w = world().await;
    w.insert("Ord", old, 95).await;
    let run = run_once(&w.client, 30, &limits(10, 1_000)).await;
    assert_eq!((run.deleted, run.batches, run.capped), (95, 10 + 1, false));

    // both empty: two statements, nothing capped
    let w = world().await;
    let run = run_once(&w.client, 30, &limits(10, 1_000)).await;
    assert_eq!(
        (run.deleted, run.batches, run.capped, run.failed),
        (0, 2, false, false)
    );

    // the ordinary backlog is larger than the cap: the run ends capped and the `Mcp` rows are not touched
    let w = world().await;
    w.insert("Ord", old, 100).await;
    w.insert("McpCall", old, 50).await;
    let first = run_once(&w.client, 30, &limits(10, 100)).await;
    assert_eq!(
        (first.deleted, first.capped, first.failed),
        (100, true, false)
    );
    assert_eq!(
        w.count("action = 'McpCall'").await,
        50,
        "the Mcp class went while the ordinary one starved the run"
    );
    // the next run reaches them: the ordinary class is one statement, the `Mcp` class five full batches and a short one
    let second = run_once(&w.client, 30, &limits(10, 100)).await;
    assert_eq!(
        (second.deleted, second.batches, second.capped),
        (50, 1 + 6, false)
    );
    assert_eq!(w.count("TRUE").await, 0);

    // the `Mcp` class alone over the cap: capped, and the rest in the following runs, none lost
    let w = world().await;
    w.insert("McpCall", old, 250).await;
    let mut deleted = 0;
    let mut runs = 0;
    loop {
        let run = run_once(&w.client, 30, &limits(10, 100)).await;
        deleted += run.deleted;
        runs += 1;
        assert!(runs < 10, "the runs never end");
        if !run.capped {
            break;
        }
    }
    assert_eq!((deleted, runs), (250, 3));

    // a backlog that is EXACTLY the cap: the run says capped although nothing more is due (the base tree did
    // the same); the next run finds nothing
    let w = world().await;
    w.insert("Ord", old, 100).await;
    let run = run_once(&w.client, 30, &limits(50, 100)).await;
    assert_eq!((run.deleted, run.capped), (100, true));
    let run = run_once(&w.client, 30, &limits(50, 100)).await;
    assert_eq!((run.deleted, run.capped, run.batches), (0, false, 2));
}

/// Rows that another session holds locked are skipped by BOTH statements (no wait, no failure, no deletion),
/// and are taken by the next run once the lock is gone; an uncommitted delete of a row by another session is
/// the same.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_locked_rows_of_either_class_are_skipped_without_waiting_and_taken_later() {
    let w = world().await;
    let old = 400 * 86_400;
    w.insert("Ord", old, 20).await;
    w.insert("McpCall", old, 20).await;
    let other = connect_postgres(w.db.url(), "audit-retention-hard-qa-locker")
        .await
        .unwrap();
    other.batch_execute("BEGIN").await.unwrap();
    other
        .batch_execute(
            "SELECT id FROM audit_log WHERE action = 'Ord' ORDER BY id LIMIT 5 FOR UPDATE; \
             SELECT id FROM audit_log WHERE action = 'McpCall' ORDER BY id LIMIT 5 FOR UPDATE; \
             DELETE FROM audit_log WHERE id IN (SELECT id FROM audit_log WHERE action = 'McpCall' ORDER BY id DESC LIMIT 2)",
        )
        .await
        .unwrap();
    let started = Instant::now();
    let run = run_once(&w.client, 30, &limits(7, 1_000)).await;
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "the run waited for a lock"
    );
    assert!(!run.failed);
    // 20 ordinary - 5 locked = 15 gone; 20 Mcp - 5 locked - 2 (being deleted by the other session) = 13 gone
    assert_eq!(run.deleted, 15 + 13);
    assert_eq!(w.count("action = 'Ord'").await, 5);
    assert_eq!(w.count("action = 'McpCall'").await, 7);
    other.batch_execute("ROLLBACK").await.unwrap();
    let later = run_once(&w.client, 30, &limits(7, 1_000)).await;
    assert_eq!(later.deleted, 12);
    assert_eq!(w.count("TRUE").await, 0);
}

/// Two runs at once (two replicas) over the same backlog of both classes: every row is deleted exactly once, the
/// deleted counts add up to the backlog, neither fails.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_two_runs_at_once_delete_each_row_once_in_both_classes() {
    let w = world().await;
    let old = 400 * 86_400;
    w.insert("Ord", old, 1_500).await;
    w.insert("McpCall", old, 1_500).await;
    w.insert("McpCall", 100 * 86_400, 10).await; // kept
    w.insert("Ord", 86_400, 10).await; // kept
    let second = connect_postgres(w.db.url(), "audit-retention-hard-qa-second")
        .await
        .unwrap();
    let first_limits = limits(25, 100_000);
    let second_limits = limits(25, 100_000);
    let (a, b) = tokio::join!(
        run_once(&w.client, 30, &first_limits),
        run_once(&second, 30, &second_limits),
    );
    assert!(!a.failed && !b.failed, "{a:?} {b:?}");
    assert_eq!(a.deleted + b.deleted, 3_000);
    assert_eq!(w.count("TRUE").await, 20);
}

/// The summary of the report: both halves counted, the oldest of both named, nothing due after the run.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_report_counts_both_classes_and_names_the_oldest_of_them() {
    let w = world().await;
    w.insert("Ord", 40 * 86_400, 3).await;
    w.insert("Ord", 90 * 86_400, 2).await; // the oldest ordinary
    w.insert("McpCall", 190 * 86_400, 4).await;
    w.insert("McpCall", 500 * 86_400, 1).await; // the oldest of all
    w.insert("McpCall", 100 * 86_400, 6).await; // not due under 30 days (180 for the class)
    let due = count_due(&w.client, 30).await.unwrap();
    assert_eq!(due.rows, 3 + 2 + 4 + 1);
    let oldest = w
        .client
        .query_one(
            "SELECT min(created_at)::TEXT FROM audit_log WHERE action = 'McpCall'",
            &[],
        )
        .await
        .unwrap()
        .get::<_, String>(0);
    assert_eq!(due.oldest.as_deref(), Some(oldest.as_str()));
    // a retention of 365 days: the class cutoff is 365 too, only the 500-day row is due
    assert_eq!(count_due(&w.client, 365).await.unwrap().rows, 1);
    let run = run_once(&w.client, 30, &limits(100, 1_000)).await;
    assert_eq!(run.deleted, 10);
    let none = count_due(&w.client, 30).await.unwrap();
    assert_eq!((none.rows, none.oldest), (0, None));
    assert_eq!(w.count("TRUE").await, 6);
}

/// The optional index of the owner notes: the DDL runs outside a transaction, is idempotent
/// (`IF NOT EXISTS`), is VALID afterwards, and the planner uses it for the ordinary statement (custom and
/// generic plans) and for the ordinary half of the report, and NOT for the statement of the base tree (the
/// finding of the TL review); the `Mcp` statement never needs it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_optional_partial_index_builds_is_valid_and_serves_the_ordinary_statement_only() {
    let w = world().await;
    // 60 000 rows in the production shape: a body of `Mcp` rows that are retained (31 to 179 days) and a few
    // ordinary rows, in chronological insert order
    w.client
        .batch_execute(&format!(
            "INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type, created_at) \
             SELECT '{c}', 'McpToken', '{a}', 'McpCall', 'Server', NOW() - make_interval(secs => (179*86400 - g*(148*86400/50000))::DOUBLE PRECISION) \
             FROM generate_series(1, 50000) g; \
             INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type, created_at) \
             SELECT '{c}', 'User', '{a}', 'Ord' || (g % 5), 'Server', NOW() - make_interval(secs => (60*86400 - g*(60*86400/10000))::DOUBLE PRECISION) \
             FROM generate_series(1, 10000) g;",
            c = w.cluster,
            a = w.actor
        ))
        .await
        .unwrap();
    w.client.batch_execute(OPTIONAL_INDEX_DDL).await.unwrap();
    w.client.batch_execute(OPTIONAL_INDEX_DDL).await.unwrap(); // idempotent
    let valid: bool = w
        .client
        .query_one(
            "SELECT indisvalid FROM pg_index WHERE indexrelid = 'idx_audit_log_created_at_not_mcp'::regclass",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(valid, "the index was built INVALID");
    // the index holds ordinary rows only (the point of its predicate): its size is far under the full one
    let ratio: f64 = w
        .client
        .query_one(
            "SELECT pg_relation_size('idx_audit_log_created_at_not_mcp')::float8 / pg_relation_size('idx_audit_log_created_at')::float8",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(ratio < 0.5, "the partial index is not partial: {ratio}");
    w.client.batch_execute("ANALYZE audit_log").await.unwrap();

    let plan_of = |mode: &'static str, sql: &'static str, args: &'static str| {
        let client = &w.client;
        async move {
            client
                .batch_execute(&format!("SET plan_cache_mode = {mode}; DEALLOCATE ALL"))
                .await
                .unwrap();
            client
                .batch_execute(&format!("PREPARE p(int, bigint) AS {sql}"))
                .await
                .unwrap();
            let rows = client
                .query(&format!("EXPLAIN EXECUTE p({args})"), &[])
                .await
                .unwrap();
            let text: Vec<String> = rows.iter().map(|r| r.get::<_, String>(0)).collect();
            client.batch_execute("DEALLOCATE p").await.unwrap();
            text.join("\n")
        }
    };
    // (VEZHA-29 S-RAW-13: the ordinary batch is the typed selection of the store. Its `left(action, $n) <> $m` carries the three and the
    // `Mcp` as BOUND values, where the old text had them as literals: a partial index can be proved for a statement only when the planner
    // sees the constants, which a CUSTOM plan has (a bound value is a constant there) and a GENERIC plan has not. The typed statement is
    // held to the partial index in the custom plan and, in the generic one, to the ordinary index and no scan of the table: TESTING.md
    // `## VEZHA-29 S-RAW-13`, finding, with the owner's options.)
    let typed = vezha_adapter_postgres::audit_retention::doomed_statement(
        vezha_application::audit_retention::RowClass::Ordinary,
        30,
        500,
    );
    let typed_sql = typed
        .split_once(" -- binds: ")
        .map(|(sql, _)| sql.to_string())
        .unwrap_or(typed);
    let plan_typed = |mode: &'static str| {
        let (client, typed_sql) = (&w.client, typed_sql.clone());
        async move {
            client
                .batch_execute(&format!("SET plan_cache_mode = {mode}; DEALLOCATE ALL"))
                .await
                .unwrap();
            client
                .batch_execute(&format!(
                    "PREPARE pt(interval, int, text, bigint) AS {typed_sql}"
                ))
                .await
                .unwrap();
            let rows = client
                .query(
                    "EXPLAIN EXECUTE pt(make_interval(days => 30), 3, 'Mcp', 500)",
                    &[],
                )
                .await
                .unwrap();
            let text: Vec<String> = rows.iter().map(|r| r.get::<_, String>(0)).collect();
            client.batch_execute("DEALLOCATE pt").await.unwrap();
            text.join("\n")
        }
    };
    for mode in ["force_custom_plan", "force_generic_plan"] {
        let new_plan = plan_typed(mode).await;
        if mode == "force_custom_plan" {
            // VEZHA-29 S-RAW-13b (QF-4 of the S-RAW-13 QA): the strong assertion of the original test, restored for the mode the retention
            // run PINS on its session (`PINNED_PLAN_CACHE_MODE`, read back by `RetentionRun::plan_cache_mode`): a custom plan sees the
            // bound `3` and `'Mcp'` as constants and uses the owner's partial index exactly as the old text did.
            assert!(
                new_plan.contains("idx_audit_log_created_at_not_mcp"),
                "{mode}: the ordinary selection does not use the partial index:\n{new_plan}"
            );
        } else {
            // the CONTROL that the pin is needed: a generic plan cannot prove the partial predicate from parameters and falls back to the
            // ordinary index (never a scan of the table). No run is ever on this plan any more: the run pins `force_custom_plan`
            // (`qa13_the_ordinary_batch_with_many_retained_mcp_rows_under_each_plan_mode` reads the partial index's scans over a run).
            assert!(
                new_plan.contains("idx_audit_log_created_at")
                    && !new_plan.contains("idx_audit_log_created_at_not_mcp")
                    && !new_plan.contains("Seq Scan on audit_log"),
                "{mode}: the control (a generic plan) reads the ordinary index of created_at only:\n{new_plan}"
            );
        }
        let old_plan = plan_of(mode, OLD_DELETE_BATCH_SQL, "30, 500").await;
        assert!(
            !old_plan.contains("idx_audit_log_created_at_not_mcp"),
            "{mode}: the OLD statement uses the partial index (the finding of the TL review no longer holds):\n{old_plan}"
        );
    }
    // the report's ordinary half uses it too (a custom plan). (VEZHA-29 S-RAW-13: the half is the typed LISTING of the due rows, the old half
    // without its outer aggregate: the statement that reads the index and stops at the limit)
    let listing = vezha_adapter_postgres::audit_retention::listing_statement(
        vezha_application::audit_retention::RowClass::Ordinary,
        30,
    );
    let listing_sql = listing
        .split_once(" -- binds: ")
        .map(|(sql, _)| sql.to_string())
        .unwrap_or(listing);
    w.client
        .batch_execute(&format!(
            "SET plan_cache_mode = force_custom_plan; DEALLOCATE ALL; PREPARE due(interval, int, text, bigint) AS {listing_sql}"
        ))
        .await
        .unwrap();
    let rows = w
        .client
        .query(
            "EXPLAIN EXECUTE due(make_interval(days => 30), 3, 'Mcp', 1000001)",
            &[],
        )
        .await
        .unwrap();
    let plan: Vec<String> = rows.iter().map(|r| r.get::<_, String>(0)).collect();
    assert!(
        plan.join("\n").contains("idx_audit_log_created_at_not_mcp"),
        "the report's ordinary half does not use the partial index:\n{}",
        plan.join("\n")
    );
    // and the answers are unchanged by the index: the ordinary rows older than 30 days go, no Mcp row does
    let due = count_due(&w.client, 30).await.unwrap().rows;
    assert!(
        (4_000..6_000).contains(&due),
        "the ordinary rows older than 30 days: {due}"
    );
    let run = run_once(&w.client, 30, &limits(500, 100_000)).await;
    assert!(!run.failed);
    assert_eq!(
        run.deleted, due as u64,
        "the ordinary rows older than 30 days"
    );
    assert_eq!(w.count("action = 'McpCall'").await, 50_000);
}

/// The scrape cost of the gauge of the unfinished calls (TL-V25-04): its statement is a range of
/// `idx_audit_log_created_at` over the last 24 hours, so on a table with 400 000 retained rows and 300 000 rows
/// of the last day it reads the day, not the table: the plan uses the index (no sequential scan), and the time is
/// measured and printed (it is read at most once a minute, `mcp::refresh_unfinished_gauge`).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_unfinished_gauge_statement_is_a_bounded_index_range_on_a_large_table() {
    let w = world().await;
    w.client
        .batch_execute(&format!(
            "INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type, metadata, created_at) \
             SELECT '{c}', 'McpToken', '{a}', 'McpCall', 'Server', '{{\"status\":\"ok\"}}'::jsonb, \
                    NOW() - make_interval(secs => (100*86400 - g*(70*86400/400000.0))::DOUBLE PRECISION) \
             FROM generate_series(1, 400000) g; \
             INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type, metadata, created_at) \
             SELECT '{c}', CASE WHEN g % 100 = 0 THEN 'McpToken' ELSE 'User' END, '{a}', \
                    CASE WHEN g % 100 = 0 THEN 'McpCall' ELSE 'Ord' END, 'Server', \
                    CASE WHEN g % 100 = 0 THEN '{{\"status\":\"started\"}}'::jsonb ELSE NULL END, \
                    NOW() - make_interval(secs => (86000 - g*(85000/300000.0))::DOUBLE PRECISION) \
             FROM generate_series(1, 300000) g;",
            c = w.cluster,
            a = w.actor
        ))
        .await
        .unwrap();
    w.client.batch_execute("ANALYZE audit_log").await.unwrap();
    // (the gauge's statement through the MCP store of a process, over this test database: the first call dials, so it is made once
    // before the clock starts)
    let store = crate::bootstrap::config::open_mcp_store(w.db.url(), 4).expect("the MCP store");
    store
        .count_unfinished_calls_within(300, 86_400, std::time::Duration::from_secs(30))
        .await
        .unwrap();
    let started = Instant::now();
    let unfinished = store
        .count_unfinished_calls_within(300, 86_400, std::time::Duration::from_secs(30))
        .await
        .unwrap();
    let took = started.elapsed();
    assert_eq!(
        unfinished, 3_000,
        "one row in a hundred of the last day is a started McpCall"
    );
    let rows = w
        .client
        .query(
            "EXPLAIN (ANALYZE, BUFFERS) SELECT count(*)::BIGINT FROM audit_log \
              WHERE created_at >= NOW() - make_interval(secs => 86400::DOUBLE PRECISION) \
                AND created_at < NOW() - make_interval(secs => 300::DOUBLE PRECISION) \
                AND action = 'McpCall' AND actor_type = 'McpToken' \
                AND metadata->>'status' = 'started'",
            &[],
        )
        .await
        .unwrap();
    let plan: Vec<String> = rows.iter().map(|r| r.get::<_, String>(0)).collect();
    let plan = plan.join("\n");
    eprintln!("unfinished gauge: {took:?}\n{plan}");
    assert!(
        !plan.contains("Seq Scan"),
        "the gauge's statement scans the table:\n{plan}"
    );
    assert!(plan.contains("idx_audit_log_created_at"), "{plan}");
    assert!(
        took < Duration::from_secs(2),
        "a scrape-time statement took {took:?}"
    );
}
