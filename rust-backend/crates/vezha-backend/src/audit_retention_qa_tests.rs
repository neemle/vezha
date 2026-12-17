//! VEZHA-206 QA (independent): exploratory and mutation-driven tests for `audit_retention`, in
//! their own file so the developer's `audit_retention_tests.rs` is untouched.
//!
//! * plain tier: the setting at its edges (whitespace, leading zeros, huge digit strings), the
//!   other audit write sites (the one place typed text enters an audit row), the SQL;
//! * database tier: rows within seconds of the cutoff, created_at in the future, 20k to 140k
//!   rows (batching, the per-run cap, concurrent inserts during a run), a run racing a cluster
//!   delete cascade, the delete plan on a populated table with the DEFAULT planner settings,
//!   the idempotent schema apply on a database that has no index yet, and one characterisation
//!   (`qa_note_...`) of the client-side statement bound.

use std::time::{Duration, Instant};

use uuid::Uuid;

// VEZHA-29 S-RAW-13: `connect_for_run` and `run_once` are the support module's spelling of the worker's (a URL or a client in, a session
// through the store port inside); the statement is the typed one of the adapter, whose text `doomed_statement` / `delete_statement` give
use super::audit_retention::{MAX_RETENTION_DAYS, Retention, RunLimits, retention_from_value};
use super::audit_retention_test_support::{connect_for_run, inline_binds, run_once};
use super::pg_test_harness::TestDb;
use super::{BUSINESS_SCHEMA_SQL, connect_postgres};

const MAIN_SOURCE: &str = crate::source_corpus::MAIN;
const GRPC_SOURCE: &str = crate::source_corpus::GRPC_MODES;

// ---------------------------------------------------------------------------
// plain tier
// ---------------------------------------------------------------------------

#[test]
fn qa_the_setting_is_trimmed_and_digits_only_and_a_huge_digit_string_is_invalid_not_a_panic() {
    assert_eq!(
        retention_from_value(Some("  7 \t")),
        Ok(Retention::Days(7)),
        "surrounding whitespace is trimmed"
    );
    assert_eq!(retention_from_value(Some("007")), Ok(Retention::Days(7)));
    assert_eq!(
        retention_from_value(Some("36500")),
        Ok(Retention::Days(MAX_RETENTION_DAYS))
    );
    assert_eq!(retention_from_value(Some("00")), Ok(Retention::Disabled));
    for bad in [
        "36501",
        "4294967296",                          // u32::MAX + 1
        "99999999999999999999999999999999999", // overflow of any integer
        "1 0",
        "0x10",
        "\u{0661}", // an Arabic-Indic digit is not an ASCII digit
        "+5",
        "-0",
        "NaN",
        "٣٠",
    ] {
        assert!(
            retention_from_value(Some(bad)).is_err(),
            "{bad:?} must be invalid (retention off), never a number of days"
        );
    }
}

#[test]
fn qa_an_invalid_value_never_becomes_a_deleting_value() {
    // the safety property of the ticket, over a sweep: every Ok value is either Disabled or a
    // number of days in 1..=36500 (never 0 days), and the sweep covers neighbours of the edges
    for n in 0u32..=40_000 {
        let text = n.to_string();
        match retention_from_value(Some(&text)) {
            Ok(Retention::Disabled) => assert_eq!(n, 0),
            Ok(Retention::Days(d)) => {
                assert_eq!(d, n);
                assert!((1..=MAX_RETENTION_DAYS).contains(&d), "{n}");
            }
            Err(_) => assert!(n > MAX_RETENTION_DAYS, "{n} rejected"),
        }
    }
}

#[test]
fn qa_the_delete_statement_touches_no_table_but_audit_log() {
    // (VEZHA-29 S-RAW-13: the batch is the typed selection and the typed delete by the ids it took; what the test pinned of the old text
    // it pins of both: only `audit_log`, the database's clock, no client-side timestamp)
    use vezha_adapter_postgres::audit_retention::{delete_statement, doomed_statement};
    use vezha_application::audit_retention::RowClass;
    let selection = doomed_statement(RowClass::Ordinary, 30, 500);
    let delete = delete_statement(&[Uuid::nil()]);
    for sql in [&selection, &delete] {
        for other in ["clusters", "servers", "app_users", "incidents", "metrics"] {
            assert!(!sql.contains(other), "{other}: {sql}");
        }
        assert!(sql.contains("FROM \"audit_log\""), "{sql}");
        assert!(!sql.contains("JOIN") && !sql.contains("USING"), "{sql}");
    }
    // the cutoff reads the database clock, never a client-side timestamp parameter: `now()` in the text and an interval, a number and a
    // text among the binds, no instant
    assert!(selection.contains("CURRENT_TIMESTAMP"), "{selection}");
    assert!(
        !selection.contains("OffsetDateTime") && !selection.contains("Timestamp"),
        "{selection}"
    );
}

/// The developer's claim: the only audit row that carries typed text is `TerminalCommand`. The
/// QA read every `INSERT INTO audit_log` and every `write_audit_log*` / `audit_server_write` call:
/// the metadata of the others is ids, fixed words, a number, `left(metric_key, 64)`, a service
/// name capped at 256, a container id capped at 128, a watch path (`validate_watch_path`: at most
/// 4096 bytes) and a report id. This test pins the inventory so a NEW writer of free text (a key
/// `"command"`, a `"text"`, a `"message"`) is noticed.
#[test]
fn qa_the_only_free_text_key_in_an_audit_row_is_the_terminal_command() {
    // (VEZHA-205: the metadata of the row is built by `AuditRow::metadata`, in its own module:
    // the one writer of the key, and main.rs has none)
    assert_eq!(MAIN_SOURCE.matches("\"command\": cmd").count(), 0);
    assert_eq!(
        include_str!("terminal_audit_mode.rs")
            .matches("\"command\": command_text")
            .count(),
        1
    );
    assert_eq!(
        MAIN_SOURCE.matches(".metadata(&cmd.command_text()").count(),
        1
    );
    assert_eq!(GRPC_SOURCE.matches("\"command\"").count(), 0);
    for key in [
        "\"text\":",
        "\"message\":",
        "\"output\":",
        "\"stdout\":",
        "\"stderr\":",
        "\"line\":",
        "\"input\":",
    ] {
        // the keys that carry a user's text: none is put into an audit metadata object
        for (at, _) in MAIN_SOURCE.match_indices(key) {
            let before = &MAIN_SOURCE[at.saturating_sub(400)..at];
            assert!(
                !before.contains("audit_server_write(")
                    && !before.contains("write_audit_log_on_pool(")
                    && !before.contains("AuditedWrite {"),
                "{key} near an audit write: {}",
                &MAIN_SOURCE[at.saturating_sub(120)..at + 60]
            );
        }
    }
    // the audit INSERT statements of the two modules, counted: a new one is a new thing to read
    let inserts = MAIN_SOURCE.matches("INSERT INTO audit_log").count();
    let inserts_grpc = GRPC_SOURCE.matches("INSERT INTO audit_log").count();
    assert_eq!(
        (inserts, inserts_grpc),
        // 12 (was 14, 16 before VEZHA-35 PG1): VEZHA-35 PG1 moved the process favourite create and delete rows into the Postgres adapter
        // (`PgProcessFavorites`, two DSL inserts into `audit_log`, counted below): their detail is
        // `{"name": the first 64 characters of the display name}`, the same bound the two statements had (`left(.., 64)`);
        // VEZHA-29 S-RAW-3 moved the two MCP rows into the adapter too (`PgMcpStore`, two DSL inserts into `audit_log`, counted below):
        // the MCP call row of VEZHA-25 A3, read for unbounded text: its metadata is built from the typed `mcp::audit::CallRecord`,
        // which has no field for content (the path is bounded to 1024 characters and cleaned, `reason` is a `&'static str`); and the
        // row of the MCP administration of A4, read for unbounded text: its metadata is built by `mcp/admin.rs` from ids, counts, the
        // token name (validated, at most 64 characters), the server name (cleaned, at most 128) and the listed roots (cleaned, at most
        // 16 of at most 1024 characters, validated paths): no field for content and no token. The store parses the text it is given as
        // JSON and writes it as it is (`metadata_value`), nothing of its own is added
        // 7 in the gRPC module tree (VEZHA-37 G1a: the corpus holds the child modules too): the 3 of
        // `grpc_modes.rs` this count was 3 for, and the 4 of `grpc_modes/identity_rotation.rs` (the sweep and the
        // rotation's audit rows, built from ids and counts) that no scan counted before. A cut moves statements
        // between the files of the tree and leaves the sum.
        // 11 (was 12 on the batch's base, 14 before S-RAW-3): VEZHA-29 S-RAW-13 moved the one audit INSERT of `http/audit.rs` (every OTP
        // mint, remote action and terminal row; metadata of the callers as before: the callers are what this inventory reads) into
        // `PgAuditLog` of the Postgres adapter (a DSL insert into `audit_log`, `vezha-adapter-postgres/src/audit_log.rs`, one writer)
        // 9 (was 11): VEZHA-29 S-RAW-11 moved the two licence audit INSERTs (`LicenseIssue` of the issue and `LicenseAssign` of the attach,
        // `http/licences.rs`) into `PgLicences` of the Postgres adapter (one typed insert into `audit_log`,
        // `vezha-adapter-postgres/src/licences.rs`, counted below and in `sraw13c_tests`): the metadata is built from ids and the licence
        // level (validated against the closed list before the unit runs), the actor, the server's cluster and the caller's address: no
        // field for content and no key of free text
        (9, 7),
        "the set of audit writers changed: read the new one for unbounded text"
    );
    // the two audit rows of the MCP store (VEZHA-29 S-RAW-3): two inserts, the metadata only what `metadata_value` parsed from the text
    // the backend built, no key and no free text of the adapter's own
    let mcp_store = include_str!("../../vezha-adapter-postgres/src/mcp_store.rs");
    assert_eq!(
        mcp_store.matches("insert_into(audit_log::table)").count(),
        2
    );
    assert_eq!(mcp_store.matches("serde_json::json!").count(), 1);
    assert_eq!(mcp_store.matches("metadata: Some(").count(), 2);
    // the two audit rows the favourites repository writes (VEZHA-35 PG1): two inserts, one detail key, the name cut to
    // `AUDIT_NAME_CHARACTERS` characters; no other key and no other free text
    let repository = include_str!("../../vezha-adapter-postgres/src/favorites.rs");
    assert_eq!(
        repository.matches("insert_into(audit_log::table)").count(),
        2
    );
    assert_eq!(repository.matches("\"name\": display_name").count(), 1);
    assert_eq!(repository.matches("serde_json::json!").count(), 1);
    assert!(repository.contains(".take(AUDIT_NAME_CHARACTERS)"));
    // the one audit row the licence port writes (VEZHA-29 S-RAW-11), for the issue and the attach: one typed insert, two `json!` metadata
    // bodies whose keys are ids and the validated level, and the caller's address as the one other value (the same `ip` the other
    // audit rows carry)
    let licences = include_str!("../../vezha-adapter-postgres/src/licences.rs");
    assert_eq!(licences.matches("insert_into(audit_log::table)").count(), 1);
    assert_eq!(licences.matches("serde_json::json!").count(), 2);
    for key in ["\"license_id\"", "\"level\"", "\"assignment_id\""] {
        assert!(licences.contains(key), "{key}");
    }
}

// ---------------------------------------------------------------------------
// database tier
// ---------------------------------------------------------------------------

struct World {
    db: TestDb,
    client: tokio_postgres::Client,
    actor: Uuid,
}

async fn world() -> World {
    let db = TestDb::create().await.expect("a test database");
    let client = connect_postgres(db.url(), "audit-retention-qa")
        .await
        .expect("connect");
    let actor = Uuid::new_v4();
    client
        .execute(
            "INSERT INTO app_users (id, email, password, name, is_admin) \
             VALUES ($1, $2, 'x', 'u', false)",
            &[&actor, &format!("{actor}@qa206.test")],
        )
        .await
        .unwrap();
    World { db, client, actor }
}

impl World {
    async fn cluster(&self) -> Uuid {
        let id = Uuid::new_v4();
        self.client
            .execute(
                "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
                 VALUES ($1, $2, 'c', 300)",
                &[&id, &self.actor],
            )
            .await
            .unwrap();
        id
    }

    /// `n` rows of `cluster` whose created_at is `NOW() + offset_secs` (negative: the past),
    /// spread one millisecond apart so the order is known.
    async fn seed_secs(&self, cluster: Uuid, offset_secs: i64, n: i32, action: &str) {
        self.client
            .execute(
                "INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type, created_at) \
                 SELECT $1, 'User', $2, $3, 'Server', \
                        NOW() + make_interval(secs => $4::float8) - make_interval(secs => g / 1000.0) \
                 FROM generate_series(1, $5) g",
                &[&cluster, &self.actor, &action, &(offset_secs as f64), &n],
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
}

fn limits(batch_rows: i64, max_rows_per_run: i64, pause_ms: u64) -> RunLimits {
    RunLimits {
        batch_rows,
        max_rows_per_run,
        pause: Duration::from_millis(pause_ms),
        statement_timeout: Duration::from_secs(120),
    }
}

const DAY: i64 = 86_400;

/// A row three seconds on either side of the cutoff, for one and for 30 days; rows in the
/// future (clock skew of an agent-fed or a replica-written `created_at`) are never "older".
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_rows_within_seconds_of_the_cutoff_and_rows_from_the_future() {
    let w = world().await;
    let c = w.cluster().await;
    for days in [1u32, 30] {
        let age = i64::from(days) * DAY;
        w.seed_secs(c, -(age + 3), 2, "JustOver").await;
        w.seed_secs(c, -(age - 3), 2, "JustUnder").await;
        w.seed_secs(c, 0, 1, "Now").await;
        w.seed_secs(c, DAY, 1, "Tomorrow").await;
        w.seed_secs(c, 3650 * DAY, 1, "TenYearsAhead").await;
        w.seed_secs(c, -(age * 2), 1, "Double").await;
        let outcome = run_once(&w.client, days, &limits(1000, 100_000, 0)).await;
        assert!(!outcome.failed);
        let left: Vec<String> = w
            .client
            .query(
                "SELECT action || ':' || count(*) || ':' || min(EXTRACT(EPOCH FROM NOW() - created_at))::int \
                 FROM audit_log GROUP BY action ORDER BY action",
                &[],
            )
            .await
            .unwrap()
            .iter()
            .map(|r| r.get::<_, String>(0))
            .collect();
        assert_eq!(
            outcome.deleted, 3,
            "{days} days: JustOver x2 and Double; left {left:?}"
        );
        assert_eq!(w.count("action = 'JustOver' OR action = 'Double'").await, 0);
        assert_eq!(w.count("action = 'JustUnder'").await, 2);
        assert_eq!(
            w.count("action IN ('Now','Tomorrow','TenYearsAhead')")
                .await,
            3
        );
        w.client
            .batch_execute("DELETE FROM audit_log")
            .await
            .unwrap();
    }
}

/// 120k old rows and 20k recent ones. A run stops at the per-run cap (the DEFAULT of the worker: 100,000 rows in statements of 500, so 200 of them),
/// the next one takes the rest, and a third changes nothing. A second connection inserts
/// new rows the whole time: none of them is lost, and an insert is never held up behind the run (the bound is in the assertion).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_140k_rows_batching_the_cap_and_concurrent_inserts_during_a_run() {
    let w = world().await;
    let c = w.cluster().await;
    w.seed_secs(c, -(40 * DAY), 120_000, "Old").await;
    w.seed_secs(c, -(2 * DAY), 20_000, "Recent").await;
    assert_eq!(w.count("TRUE").await, 140_000);

    let inserter = connect_postgres(w.db.url(), "audit-retention-qa-inserter")
        .await
        .unwrap();
    let (cluster, actor) = (c, w.actor);
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop2 = stop.clone();
    let writer = tokio::spawn(async move {
        let (mut inserted, mut worst) = (0i64, Duration::ZERO);
        while !stop2.load(std::sync::atomic::Ordering::Relaxed) {
            let t = Instant::now();
            inserter
                .execute(
                    "INSERT INTO audit_log (cluster_id, actor_id, action, resource_type) \
                     VALUES ($1, $2, 'Concurrent', 'Server')",
                    &[&cluster, &actor],
                )
                .await
                .unwrap();
            worst = worst.max(t.elapsed());
            inserted += 1;
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        (inserted, worst)
    });

    // the DEFAULT limits of the worker, except the pause (2 ms, so the test is short): the expectations come from the constants, not from numbers written here
    let lim = RunLimits {
        pause: Duration::from_millis(2),
        ..RunLimits::default()
    };
    let per_run = lim.max_rows_per_run;
    let batch = lim.batch_rows;
    assert_eq!((per_run, batch), (100_000, 500));
    let first = run_once(&w.client, 30, &lim).await;
    assert!(!first.failed);
    assert_eq!(first.deleted, u64::try_from(per_run).unwrap());
    assert_eq!(
        first.batches,
        u32::try_from(per_run / batch).unwrap(),
        "200 statements of 500 rows"
    );
    assert!(first.capped, "the cap stopped the run with rows still due");
    assert_eq!(w.count("action = 'Old'").await, 20_000);

    let second = run_once(&w.client, 30, &lim).await;
    assert_eq!(second.deleted, 20_000);
    assert_eq!(
        second.batches,
        u32::try_from(20_000 / batch).unwrap() + 2,
        "40 full batches, the empty one that ends the ordinary rows, and the statement of the Mcp rows (TL-V25-01)"
    );
    assert!(!second.capped && !second.failed);

    let third = run_once(&w.client, 30, &lim).await;
    assert_eq!(
        (third.deleted, third.batches),
        (0, 2),
        "one statement for each class"
    );

    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let (inserted, worst) = writer.await.unwrap();
    assert!(
        inserted > 50,
        "the concurrent writer made only {inserted} inserts"
    );
    assert_eq!(
        w.count("action = 'Concurrent'").await,
        inserted,
        "an insert made during a run was lost"
    );
    assert_eq!(w.count("action = 'Recent'").await, 20_000);
    eprintln!("qa_140k: {inserted} inserts, the slowest waited {worst:?}");
    assert!(
        worst < Duration::from_secs(5),
        "an insert waited {worst:?} behind a retention batch"
    );
}

/// A run races the delete of a cluster (the foreign key cascades into audit_log): neither fails,
/// neither deadlocks, and every old row of both clusters is gone afterwards.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_run_racing_a_cluster_delete_cascade_fails_nowhere() {
    let w = world().await;
    for round in 0..4 {
        let (doomed, other) = (w.cluster().await, w.cluster().await);
        w.seed_secs(doomed, -(40 * DAY), 25_000, "Doomed").await;
        w.seed_secs(other, -(40 * DAY), 25_000, "Other").await;
        w.seed_secs(other, -DAY, 100, "OtherRecent").await;
        let deleter = connect_postgres(w.db.url(), "audit-retention-qa-deleter")
            .await
            .unwrap();
        let cascade = tokio::spawn(async move {
            // start a little after the run does, so the two overlap
            tokio::time::sleep(Duration::from_millis(15 * round)).await;
            deleter
                .execute("DELETE FROM clusters WHERE id = $1", &[&doomed])
                .await
        });
        let outcome = run_once(&w.client, 30, &limits(1_000, 100_000, 0)).await;
        let cascaded = cascade.await.unwrap().expect("the cascade must not fail");
        assert_eq!(cascaded, 1);
        assert!(!outcome.failed, "round {round}: {outcome:?}");
        // the run may or may not have got to the doomed rows first; a second run finishes
        let again = run_once(&w.client, 30, &limits(1_000, 100_000, 0)).await;
        assert!(!again.failed);
        assert_eq!(w.count(&format!("cluster_id = '{doomed}'")).await, 0);
        assert_eq!(
            w.count(&format!("cluster_id = '{other}' AND action = 'Other'"))
                .await,
            0
        );
        assert_eq!(w.count(&format!("cluster_id = '{other}'")).await, 100);
        w.client
            .execute("DELETE FROM clusters WHERE id = $1", &[&other])
            .await
            .unwrap();
    }
}

/// The plan of the delete's batch on a populated table, with the planner's DEFAULT settings (the
/// developer's test forbids a sequential scan): when nothing is due and when a tenth is due.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_delete_plan_on_a_populated_table_uses_the_created_at_index() {
    let w = world().await;
    let c = w.cluster().await;
    w.seed_secs(c, -(2 * DAY), 180_000, "Recent").await;
    w.client.batch_execute("ANALYZE audit_log").await.unwrap();
    // (the batch is the typed selection of the oldest due ids and the delete of those ids; the plan of the first is the one that read
    // `idx_audit_log_created_at`, the plan of the second is the one that must go by the primary key)
    let statement = inline_binds(&vezha_adapter_postgres::audit_retention::doomed_statement(
        vezha_application::audit_retention::RowClass::Ordinary,
        30,
        1000,
    ));
    let client = &w.client;
    let plan_of = move |sql: String| async move {
        client
            .query(
                &format!("EXPLAIN (ANALYZE, BUFFERS OFF, COSTS OFF, TIMING OFF) {sql}"),
                &[],
            )
            .await
            .unwrap()
            .iter()
            .map(|r| r.get::<_, String>(0))
            .collect::<Vec<_>>()
            .join("\n")
    };
    // nothing due: the hourly steady state
    let plan = plan_of(statement.clone()).await;
    assert!(plan.contains("idx_audit_log_created_at"), "{plan}");
    assert!(!plan.contains("Seq Scan on audit_log"), "{plan}");
    // a tenth due
    w.seed_secs(c, -(40 * DAY), 20_000, "Old").await;
    w.client.batch_execute("ANALYZE audit_log").await.unwrap();
    let plan = plan_of(statement.clone()).await;
    // the SELECT inside (which rows) is an index scan on created_at. The OUTER delete of those
    // ids is, at 200k rows, a hash join with a sequential scan of the table (FINDING, info: cheap
    // here, and the planner prefers the primary key once the table is large; see the next step)
    assert!(
        plan.contains("Index Scan using idx_audit_log_created_at"),
        "{plan}"
    );
    // the plan was EXPLAIN ANALYZE of a SELECT .. FOR UPDATE: it read and locked, it deleted nothing; one real batch of 1000 takes 1000
    assert_eq!(w.count("action = 'Old'").await, 20_000);
    let batch = run_once(
        &w.client,
        30,
        &RunLimits {
            batch_rows: 1000,
            max_rows_per_run: 1000,
            pause: Duration::ZERO,
            statement_timeout: Duration::from_secs(60),
        },
    )
    .await;
    assert_eq!(batch.deleted, 1000, "{batch:?}");
    assert_eq!(w.count("action = 'Old'").await, 19_000);
    // a table of 1.2 million rows: the selection reads the index and the delete of one batch goes by primary key, not by a scan of the
    // table
    w.seed_secs(c, -(2 * DAY), 1_000_000, "Recent2").await;
    w.client.batch_execute("ANALYZE audit_log").await.unwrap();
    let explain = |sql: String| {
        let client = &w.client;
        async move {
            client
                .query(&format!("EXPLAIN (COSTS OFF) {sql}"), &[])
                .await
                .unwrap()
                .iter()
                .map(|r| r.get::<_, String>(0))
                .collect::<Vec<_>>()
                .join("\n")
        }
    };
    let plan = explain(statement.clone()).await;
    assert!(
        plan.contains("Index Scan using idx_audit_log_created_at"),
        "{plan}"
    );
    assert!(
        !plan.contains("Seq Scan on audit_log"),
        "at 1.2M rows the selection of one batch scans the whole table: {plan}"
    );
    let ids: Vec<Uuid> = (0..1000).map(|_| Uuid::new_v4()).collect();
    let plan = explain(inline_binds(
        &vezha_adapter_postgres::audit_retention::delete_statement(&ids),
    ))
    .await;
    assert!(plan.contains("audit_log_pkey"), "{plan}");
    assert!(
        !plan.contains("Seq Scan on audit_log"),
        "at 1.2M rows the delete of one batch scans the whole table: {plan}"
    );
}

/// The schema script on a database that was created before the index existed, and twice.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_schema_script_adds_the_index_to_an_existing_database_and_is_idempotent() {
    let w = world().await;
    let c = w.cluster().await;
    w.seed_secs(c, -DAY, 5, "Keep").await;
    w.client
        .batch_execute("DROP INDEX idx_audit_log_created_at")
        .await
        .unwrap();
    let present = |name: &'static str| {
        let client = &w.client;
        async move {
            client
                .query_one(
                    "SELECT count(*) FROM pg_indexes WHERE indexname = $1",
                    &[&name],
                )
                .await
                .unwrap()
                .get::<_, i64>(0)
        }
    };
    assert_eq!(present("idx_audit_log_created_at").await, 0);
    w.client.batch_execute(BUSINESS_SCHEMA_SQL).await.unwrap();
    assert_eq!(present("idx_audit_log_created_at").await, 1);
    assert_eq!(present("idx_audit_log_cluster_created").await, 1);
    w.client.batch_execute(BUSINESS_SCHEMA_SQL).await.unwrap();
    assert_eq!(present("idx_audit_log_created_at").await, 1);
    assert_eq!(
        w.count("action = 'Keep'").await,
        5,
        "the script keeps the rows"
    );
}

/// QA F2, FIXED by the TL review (F1: the run has a connection of its own and the database
/// enforces the bound). It was the characterisation `qa_note_the_statement_bound_is_client_side_
/// and_the_server_finishes_the_delete`: the 60 s bound was the client's `tokio::time::timeout`, a
/// timed-out statement went on and deleted its rows, and the run reported 0 deleted. Now the
/// connection of a run (`connect_for_run`) carries `statement_timeout`: the SERVER cancels a
/// statement that takes too long, nothing it had begun is deleted (the statement is one
/// transaction), the run reports a failure with 0 deleted, and the connection is usable at once.
/// This is the flip the test itself asked for.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_statement_bound_is_enforced_by_the_server_and_a_timed_out_delete_deletes_nothing() {
    let w = world().await;
    let c = w.cluster().await;
    w.seed_secs(c, -(40 * DAY), 400_000, "Old").await;
    let limits = RunLimits {
        batch_rows: 400_000,
        max_rows_per_run: 400_000,
        pause: Duration::ZERO,
        statement_timeout: Duration::from_millis(60),
    };
    let own = connect_for_run(w.db.url(), &limits)
        .await
        .expect("the connection of a run");
    let started = Instant::now();
    let outcome = run_once(&own, 30, &limits).await;
    assert!(outcome.failed, "the bound fired: {outcome:?}");
    assert_eq!(outcome.deleted, 0);
    // The run's OWN result says no batch completed. (This used to assert that the process-wide
    // `audit_retention_deleted` counter was unchanged: every retention run of every other DB test
    // in this binary moves it, and those run in parallel, so the equality was a race. The counter
    // only grows by `outcome.deleted` of a run, so for THIS run `deleted == 0` is the same
    // property without the other tests in it.)
    assert_eq!(outcome.batches, 0, "no batch completed: {outcome:?}");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the server cancelled the statement: it did not run for {:?}",
        started.elapsed()
    );
    // the statement was cancelled by the server, not finished: every row is still there, at once
    assert_eq!(w.count("action = 'Old'").await, 400_000);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        w.count("action = 'Old'").await,
        400_000,
        "a cancelled statement went on deleting"
    );
    // and the same rows go with a bound that is long enough
    let ok = RunLimits {
        statement_timeout: Duration::from_secs(120),
        ..limits
    };
    let own = connect_for_run(w.db.url(), &ok).await.unwrap();
    let done = run_once(&own, 30, &ok).await;
    assert!(!done.failed && done.deleted == 400_000, "{done:?}");
}
