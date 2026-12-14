//! VEZHA-29 S-RAW-1c QA: attacks on the two fixes of the migrator, against a real server (database tier, `#[ignore]`d).
//!
//! * QB-1, the names. The check of a `CREATE INDEX CONCURRENTLY` migration cleans up an INVALID index of the migration's OWN name, and
//!   the names are READ from the `up` script ([`concurrent_index_names`]). Here the reading is compared with what a real server creates
//!   (a differential test), and the three places where the two differed (QC-2, QC-3 of the S-RAW-1c QA) were pinned as MEASURED and are
//!   FIXED and flipped by S-RAW-0f (`qc2_*`, `qc3_*`): a name longer than 63 bytes (the server cuts it, the script's text did not),
//!   an index of the same name in ANOTHER schema (the check read `relname` only), the decoys (a dollar-quoted string, a nested comment)
//!   and a non-ASCII capital.
//! * QB-1, the dangerous case. A CONCURRENTLY build of another session that carries the migration's OWN name and is still running is an
//!   INVALID index of that name (a build in progress is INVALID until it is done). The advisory lock serialises the replicas of this
//!   release; an owner-run runbook (and a replica of a release before the facility) does not take it.
//!
//! No test here reads a clock for a verdict: the waits are for a state of the server.
mod common;

use std::time::{Duration, Instant};

use common::NEEDS_DATABASE;
use common::migrator_db::{EmptyDb, TestMigration, TestSource, exec, limits, text};
use diesel::QueryableByName;
use diesel::sql_types::Text;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use vezha_adapter_postgres::{
    MigrateError, MigrationLimits, concurrent_index_names, migrate_up_with,
};

const LOCK_NAME: &str = "vezha:startup:business-database";

#[derive(QueryableByName)]
struct Name {
    #[diesel(sql_type = Text)]
    line: String,
}

fn table() -> TestMigration {
    TestMigration::new(
        "00000000000001_table",
        "CREATE TABLE qa_t (a int, b int); INSERT INTO qa_t SELECT g, g % 7 FROM generate_series(1, 20000) g;",
        "DROP TABLE qa_t;",
        true,
    )
}

fn source(migrations: Vec<TestMigration>) -> TestSource {
    let mut all = vec![table()];
    all.extend(migrations);
    TestSource(all)
}

/// A migration that runs outside a transaction with `up` as its one script and a down that drops `index`.
fn raw(version: &str, label: &str, up: &str, index: &str) -> TestMigration {
    TestMigration::new(
        &format!("{version}_{label}"),
        up,
        &format!("DROP INDEX CONCURRENTLY IF EXISTS \"{index}\""),
        false,
    )
}

async fn names_of_indexes_on_qa_t(conn: &mut AsyncPgConnection) -> Vec<String> {
    let rows: Vec<Name> = diesel::sql_query(
        "SELECT indexname::text AS line FROM pg_indexes WHERE tablename = 'qa_t' ORDER BY 1",
    )
    .load(conn)
    .await
    .expect("indexes");
    rows.into_iter().map(|r| r.line).collect()
}

async fn state(conn: &mut AsyncPgConnection, relname: &str) -> String {
    text(
        conn,
        &format!(
            "SELECT coalesce((SELECT indisvalid::text FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid \
             WHERE c.relname = '{relname}' LIMIT 1), 'absent') AS line"
        ),
    )
    .await
}

async fn wait_for(conn: &mut AsyncPgConnection, sql: &str, within: Duration) -> Option<String> {
    let until = Instant::now() + within;
    loop {
        let answer = text(conn, sql).await;
        if !answer.is_empty() {
            return Some(answer);
        }
        if Instant::now() >= until {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

async fn fresh_table() -> (EmptyDb, AsyncPgConnection) {
    let db = EmptyDb::create().await;
    migrate_up_with(db.url(), source(vec![]), LOCK_NAME, &limits())
        .await
        .expect("the table");
    let conn = db.connect().await;
    (db, conn)
}

/// The script as the server runs it, and the name the server gave the index: what the migrator reads must be that name.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb1_the_names_read_from_a_script_are_the_names_the_server_creates() {
    let _ = NEEDS_DATABASE;
    let (db, mut conn) = fresh_table().await;
    let scripts: Vec<(&str, &str)> = vec![
        ("plain", "CREATE INDEX CONCURRENTLY qa_plain ON qa_t (a)"),
        ("upper", "CREATE INDEX CONCURRENTLY QA_UPPER ON qa_t (a)"),
        (
            "quoted case",
            "CREATE INDEX CONCURRENTLY \"Qa_Quoted\" ON qa_t (a)",
        ),
        (
            "quote escape",
            "create unique index concurrently if not exists \"Qa\"\"Esc\" on qa_t (a)",
        ),
        (
            "comments between the keywords",
            "CREATE /* x */ INDEX -- y\n CONCURRENTLY /* z */ IF /**/ NOT EXISTS qa_comments ON qa_t (a)",
        ),
        (
            "a dollar sign in the name",
            "CREATE INDEX CONCURRENTLY qa$dollar ON qa_t (a)",
        ),
        (
            "partial, included, schema-qualified table",
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS qa_full ON public.qa_t USING btree (a) INCLUDE (b) WHERE a > 0",
        ),
        (
            "a string with the words in it",
            "CREATE INDEX CONCURRENTLY qa_str ON qa_t (a) WHERE a::text <> 'CREATE INDEX CONCURRENTLY decoy_one ON t'",
        ),
        (
            "a comment with the words in it",
            "CREATE INDEX CONCURRENTLY qa_cmt ON qa_t (a) -- CREATE INDEX CONCURRENTLY decoy_two ON t",
        ),
        (
            "an underscore-led name",
            "CREATE INDEX CONCURRENTLY _qa_lead ON qa_t (a)",
        ),
        (
            "a quoted name that looks like a keyword",
            "CREATE INDEX CONCURRENTLY \"on\" ON qa_t (a)",
        ),
        (
            "a quoted name with a dot",
            "CREATE INDEX CONCURRENTLY \"qa.dotted\" ON qa_t (a)",
        ),
        (
            "an unnamed build (the server picks the name)",
            "CREATE INDEX CONCURRENTLY ON qa_t (b)",
        ),
    ];
    let mut scripts: Vec<(String, String)> = scripts
        .into_iter()
        .map(|(label, script)| (label.to_string(), script.to_string()))
        .collect();
    // S-RAW-0f (QC-2): the names the server CUTS (63 bytes, at a character boundary), quoted or not, with ASCII-only folding
    let long = "x".repeat(70);
    scripts.push((
        "an unquoted name of 80 bytes".to_string(),
        format!("CREATE INDEX CONCURRENTLY QA_LONG_{long} ON qa_t (a)"),
    ));
    scripts.push((
        "a quoted name of 80 bytes".to_string(),
        format!("CREATE INDEX CONCURRENTLY \"Qa_Quoted_{long}\" ON qa_t (b)"),
    ));
    scripts.push((
        "a two-byte letter that straddles byte 63".to_string(),
        format!(
            "CREATE INDEX CONCURRENTLY \"{}\u{e9}z\" ON qa_t (a, b)",
            "m".repeat(62)
        ),
    ));
    scripts.push((
        "four-byte characters at the cut".to_string(),
        format!(
            "CREATE INDEX CONCURRENTLY \"{}\" ON qa_t (b, a)",
            "\u{1f600}".repeat(18)
        ),
    ));
    for (label, script) in &scripts {
        let before = names_of_indexes_on_qa_t(&mut conn).await;
        exec(&mut conn, script).await;
        let after = names_of_indexes_on_qa_t(&mut conn).await;
        let created: Vec<String> = after.into_iter().filter(|n| !before.contains(n)).collect();
        assert_eq!(created.len(), 1, "{label}: one index was created");
        let read = concurrent_index_names(script);
        if label.starts_with("an unnamed build") {
            assert!(
                read.is_empty(),
                "{label}: the script names nothing: {read:?}"
            );
        } else {
            assert_eq!(read, created, "{label}: `{script}`");
        }
    }
    drop(db);
}

/// QC-2 (fixed by S-RAW-0f; it was the QA's FINDING). An identifier of more than 63 bytes is cut by the server, and the migrator used to
/// compare the cut name with the script's full one: a failed build of such a migration left an INVALID index the check could not see, the
/// next start took it for the index (`IF NOT EXISTS` skips a relation that exists, valid or not) and RECORDED the migration over an INVALID
/// index (the QF-2 hazard, back for a long name). Now the name read is the cut one, the leftover is seen and dropped, the build runs again.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qc2_a_name_longer_than_63_bytes_is_read_as_the_server_cut_it_and_the_leftover_is_not_recorded_over()
 {
    let _ = NEEDS_DATABASE;
    let long = format!("qa_{}", "x".repeat(70));
    let cut: String = long.chars().take(63).collect();
    let script = format!("CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS {long} ON qa_t (b)");
    // what the script says, as the server reads it, is the name the server creates
    assert_eq!(concurrent_index_names(&script), vec![cut.clone()]);
    let (db, mut conn) = fresh_table().await;
    let migration = || raw("00000000000002", "long_name", &script, &long);
    // a unique build over duplicates fails and leaves an INVALID index under the CUT name; the facility drops it before it answers
    let first = migrate_up_with(db.url(), source(vec![migration()]), LOCK_NAME, &limits())
        .await
        .expect_err("the unique build over duplicates fails");
    assert!(matches!(first, MigrateError::Migration { .. }), "{first}");
    assert_eq!(
        state(&mut conn, &cut).await,
        "absent",
        "the INVALID index under the cut name was seen (the read name is the cut one) and dropped by the migration's own down"
    );
    // the plant of the finding by hand: the leftover a KILLED run would have left (an INVALID index under the cut name)
    assert!(
        conn.batch_execute(&format!(
            "CREATE UNIQUE INDEX CONCURRENTLY {long} ON qa_t (b)"
        ))
        .await
        .is_err()
    );
    assert_eq!(
        state(&mut conn, &cut).await,
        "false",
        "the leftover is INVALID under the cut name"
    );
    // the next start sees it, drops it, builds again (and fails again on the duplicates): never recorded over the INVALID index
    let second = migrate_up_with(db.url(), source(vec![migration()]), LOCK_NAME, &limits()).await;
    let recorded = text(
        &mut conn,
        "SELECT count(*)::text AS line FROM __diesel_schema_migrations WHERE version = '00000000000002'",
    )
    .await;
    let after = state(&mut conn, &cut).await;
    assert!(
        matches!(second, Err(MigrateError::Migration { .. }))
            && recorded == "0"
            && after == "absent",
        "the leftover must not be taken for the index: second {second:?}, recorded {recorded}, state {after}"
    );
    drop(db);
}

/// QC-3 (fixed by S-RAW-0f; it was the QA's FINDING). The check used to read `relname` of every INVALID index of the database, whatever its
/// schema: an INVALID index of the migration's name in ANOTHER schema was taken for the migration's own leftover, the migration's down (which
/// names the index without a schema, so it means the one in the search path) dropped the VALID index the migration has, the up built it
/// again, the read after the build found the other schema's INVALID index and called the build failed: the start failed, and so did every
/// later start. Now an INVALID index is the migration's own only when it is an index OF the table the script builds on.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qc3_an_invalid_index_of_the_same_name_in_another_schema_is_not_the_migrations_leftover() {
    let _ = NEEDS_DATABASE;
    let (db, mut conn) = fresh_table().await;
    exec(
        &mut conn,
        "CREATE INDEX CONCURRENTLY qa_t_a_idx ON qa_t (a)",
    )
    .await;
    let own = text(
        &mut conn,
        "SELECT to_regclass('public.qa_t_a_idx')::oid::text AS line",
    )
    .await;
    exec(
        &mut conn,
        "CREATE SCHEMA other; CREATE TABLE other.qa_t (a int, b int); INSERT INTO other.qa_t SELECT g, g % 7 FROM generate_series(1, 2000) g;",
    )
    .await;
    // a failed unique build in the other schema leaves an INVALID index with the same relname
    assert!(
        conn.batch_execute("CREATE UNIQUE INDEX CONCURRENTLY qa_t_a_idx ON other.qa_t (b)")
            .await
            .is_err()
    );
    assert_eq!(
        text(
            &mut conn,
            "SELECT i.indisvalid::text AS line FROM pg_index i WHERE i.indexrelid = to_regclass('other.qa_t_a_idx')"
        )
        .await,
        "false"
    );
    let migration = || {
        raw(
            "00000000000002",
            "add_a",
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS qa_t_a_idx ON qa_t (a)",
            "qa_t_a_idx",
        )
    };
    let outcome = migrate_up_with(db.url(), source(vec![migration()]), LOCK_NAME, &limits()).await;
    assert!(
        outcome.is_ok(),
        "the foreign INVALID index is not this migration's: the start goes through: {outcome:?}"
    );
    assert_eq!(
        text(
            &mut conn,
            "SELECT coalesce(to_regclass('public.qa_t_a_idx')::oid::text, 'absent') AS line"
        )
        .await,
        own,
        "the migration's own VALID index is the same object: nothing dropped it"
    );
    assert_eq!(
        text(
            &mut conn,
            "SELECT i.indisvalid::text AS line FROM pg_index i WHERE i.indexrelid = to_regclass('other.qa_t_a_idx')"
        )
        .await,
        "false",
        "the foreign INVALID index is left alone"
    );
    assert_eq!(
        text(
            &mut conn,
            "SELECT count(*)::text AS line FROM __diesel_schema_migrations WHERE version = '00000000000002'"
        )
        .await,
        "1",
        "recorded"
    );
    // and every later start is as good (no crash loop)
    let again = migrate_up_with(db.url(), source(vec![migration()]), LOCK_NAME, &limits()).await;
    assert!(again.is_ok(), "{again:?}");
    drop(db);
}

/// QC-3 with the schema in the script: the migration builds on `other.qa_t` (the table is qualified), and the INVALID index of its name is on
/// `public.qa_t`: not the migration's own (the table differs); the one on `other.qa_t` IS (a leftover of this very build) and is dropped, the
/// build runs again.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qc3_the_schema_of_the_scripts_table_picks_the_invalid_index_that_is_the_migrations_own() {
    let _ = NEEDS_DATABASE;
    let (db, mut conn) = fresh_table().await;
    exec(
        &mut conn,
        "CREATE SCHEMA other; CREATE TABLE other.qa_t (a int, b int); INSERT INTO other.qa_t SELECT g, g % 7 FROM generate_series(1, 2000) g;",
    )
    .await;
    // an INVALID `qa_t_u_idx` on public.qa_t (foreign to the migration) and one on other.qa_t (its own leftover): each from a failed unique
    // build over duplicates
    assert!(
        conn.batch_execute("CREATE UNIQUE INDEX CONCURRENTLY qa_t_u_idx ON public.qa_t (b)")
            .await
            .is_err()
    );
    assert!(
        conn.batch_execute("CREATE UNIQUE INDEX CONCURRENTLY qa_t_u_idx ON other.qa_t (b)")
            .await
            .is_err()
    );
    let both = "SELECT count(*)::text AS line FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = 'qa_t_u_idx' AND NOT i.indisvalid";
    assert_eq!(text(&mut conn, both).await, "2");
    let migration = TestMigration::new(
        "00000000000002_other_u",
        "CREATE INDEX CONCURRENTLY IF NOT EXISTS qa_t_u_idx ON other.qa_t (a)",
        "DROP INDEX CONCURRENTLY IF EXISTS other.qa_t_u_idx",
        false,
    );
    let outcome = migrate_up_with(db.url(), source(vec![migration]), LOCK_NAME, &limits()).await;
    assert!(outcome.is_ok(), "{outcome:?}");
    // the one on other.qa_t was the migration's leftover: dropped, then built VALID; the one on public.qa_t was left
    assert_eq!(
        text(
            &mut conn,
            "SELECT i.indisvalid::text AS line FROM pg_index i WHERE i.indexrelid = to_regclass('other.qa_t_u_idx')"
        )
        .await,
        "true",
        "the migration's own index is valid now"
    );
    assert_eq!(
        text(
            &mut conn,
            "SELECT i.indisvalid::text AS line FROM pg_index i WHERE i.indexrelid = to_regclass('public.qa_t_u_idx')"
        )
        .await,
        "false",
        "the INVALID index on the other table is left alone"
    );
    drop(db);
}

/// QB-1, the dangerous case. Another session (an owner-run runbook, an old replica: neither takes the advisory lock) is BUILDING an
/// index of the migration's own name and waits for an old snapshot: the index is INVALID, it is there, and it is not a leftover.
/// The migrator (its `lock_timeout` is short here) is started now. What is measured: does it drop the other session's build?
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb1_a_build_in_progress_of_the_migrations_own_name_makes_the_start_wait_or_fail_and_never_loses_the_index()
 {
    let _ = NEEDS_DATABASE;
    let (db, mut conn) = fresh_table().await;
    // an old snapshot, and the other session's build of OUR name waiting behind it
    let mut holder = AsyncPgConnection::establish(db.url())
        .await
        .expect("holder");
    holder
        .batch_execute("BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT count(*) FROM qa_t;")
        .await
        .expect("the snapshot");
    let url = db.url().to_string();
    let foreign = tokio::spawn(async move {
        let mut build = AsyncPgConnection::establish(&url).await.expect("build");
        build
            .batch_execute("CREATE INDEX CONCURRENTLY qa_t_a_idx ON qa_t (a)")
            .await
    });
    wait_for(
        &mut conn,
        "SELECT coalesce((SELECT 'x' FROM pg_stat_activity a WHERE a.datname = current_database() AND a.query LIKE 'CREATE INDEX CONCURRENTLY qa_t_a_idx%' AND a.state = 'active' AND EXISTS (SELECT 1 FROM pg_class WHERE relname = 'qa_t_a_idx') LIMIT 1), '') AS line",
        Duration::from_secs(20),
    )
    .await
    .expect("the other session's build is running and its INVALID index is there");
    assert_eq!(state(&mut conn, "qa_t_a_idx").await, "false");
    let short = MigrationLimits {
        lock_timeout: Duration::from_secs(3),
        ..limits()
    };
    let migration = raw(
        "00000000000002",
        "add_a",
        "CREATE INDEX CONCURRENTLY IF NOT EXISTS qa_t_a_idx ON qa_t (a)",
        "qa_t_a_idx",
    );
    let started = Instant::now();
    let outcome = migrate_up_with(db.url(), source(vec![migration]), LOCK_NAME, &short).await;
    eprintln!(
        "qa same-name build in progress: the start ended after {:?} with {outcome:?}",
        started.elapsed()
    );
    // The build in progress is still running: nothing the start did ended it (a DROP INDEX CONCURRENTLY of the same name waits for the
    // build's table lock; it does not cancel the build).
    assert_eq!(
        state(&mut conn, "qa_t_a_idx").await,
        "false",
        "the other session's build is still in progress"
    );
    let recorded_while_building = text(
        &mut conn,
        "SELECT count(*)::text AS line FROM __diesel_schema_migrations WHERE version = '00000000000002'",
    )
    .await;
    // the migration is never recorded while its index is INVALID
    assert_eq!(recorded_while_building, "0");
    assert!(
        outcome.is_err(),
        "the start cannot finish while the other build holds the name: {outcome:?}"
    );
    drop(holder);
    foreign.await.expect("joined").expect(
        "the other session's build ends once the snapshot is gone: the start did not break it",
    );
    assert_eq!(state(&mut conn, "qa_t_a_idx").await, "true");
    // and the next start (nothing is building now) finds a VALID index of its name and records the migration without touching it
    let own = text(
        &mut conn,
        "SELECT to_regclass('public.qa_t_a_idx')::oid::text AS line",
    )
    .await;
    let migration = raw(
        "00000000000002",
        "add_a",
        "CREATE INDEX CONCURRENTLY IF NOT EXISTS qa_t_a_idx ON qa_t (a)",
        "qa_t_a_idx",
    );
    migrate_up_with(db.url(), source(vec![migration]), LOCK_NAME, &limits())
        .await
        .expect("the next start");
    assert_eq!(
        text(
            &mut conn,
            "SELECT to_regclass('public.qa_t_a_idx')::oid::text AS line"
        )
        .await,
        own
    );
    drop(db);
}

/// The same, when the other session's build is released BEFORE the start's `lock_timeout` is over: what happens to the index that the
/// other session has just finished? (Measured: the start's down waits for the build's table lock and then collides with the build's
/// last catalogue update: `tuple concurrently updated`; the start fails and the index stays VALID.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb1_a_build_in_progress_that_ends_during_the_start_races_the_starts_down_and_is_never_recorded_invalid()
 {
    let _ = NEEDS_DATABASE;
    let (db, mut conn) = fresh_table().await;
    let mut holder = AsyncPgConnection::establish(db.url())
        .await
        .expect("holder");
    holder
        .batch_execute("BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT count(*) FROM qa_t;")
        .await
        .expect("the snapshot");
    let url = db.url().to_string();
    let foreign = tokio::spawn(async move {
        let mut build = AsyncPgConnection::establish(&url).await.expect("build");
        build
            .batch_execute("CREATE INDEX CONCURRENTLY qa_t_a_idx ON qa_t (a)")
            .await
    });
    wait_for(
        &mut conn,
        "SELECT coalesce((SELECT 'x' FROM pg_stat_activity a WHERE a.datname = current_database() AND a.query LIKE 'CREATE INDEX CONCURRENTLY qa_t_a_idx%' AND a.state = 'active' AND EXISTS (SELECT 1 FROM pg_class WHERE relname = 'qa_t_a_idx') LIMIT 1), '') AS line",
        Duration::from_secs(20),
    )
    .await
    .expect("the other session's build is running");
    let migration = raw(
        "00000000000002",
        "add_a",
        "CREATE INDEX CONCURRENTLY IF NOT EXISTS qa_t_a_idx ON qa_t (a)",
        "qa_t_a_idx",
    );
    let url = db.url().to_string();
    let start = tokio::spawn(async move {
        migrate_up_with(&url, source(vec![migration]), LOCK_NAME, &limits()).await
    });
    // the start has reached its check: its down (a DROP INDEX CONCURRENTLY of the name) waits behind the other build
    wait_for(
        &mut conn,
        "SELECT coalesce((SELECT 'x' FROM pg_stat_activity a WHERE a.datname = current_database() AND a.query LIKE 'DROP INDEX CONCURRENTLY%' AND a.wait_event_type IS NOT NULL LIMIT 1), '') AS line",
        Duration::from_secs(20),
    )
    .await
    .expect("the start's down waits behind the other session's build");
    let before_oid = text(
        &mut conn,
        "SELECT to_regclass('public.qa_t_a_idx')::oid::text AS line",
    )
    .await;
    drop(holder);
    foreign
        .await
        .expect("joined")
        .expect("the other session's build finishes");
    let outcome = start.await.expect("joined");
    let after_oid = text(
        &mut conn,
        "SELECT to_regclass('public.qa_t_a_idx')::oid::text AS line",
    )
    .await;
    eprintln!("qa released build: start {outcome:?}; index oid {before_oid} -> {after_oid}");
    // The other session's build ends fine whatever the start did. The start itself races the finished build for the same catalogue row
    // (its down drops the index the other session has just made VALID): MEASURED TODAY it fails with the server's `tuple concurrently
    // updated` (and may also succeed, by timing); it is never recorded over an INVALID index, and a later start finds the VALID one.
    let recorded = text(
        &mut conn,
        "SELECT count(*)::text AS line FROM __diesel_schema_migrations WHERE version = '00000000000002'",
    )
    .await;
    match &outcome {
        Ok(_) => {
            assert_eq!(state(&mut conn, "qa_t_a_idx").await, "true");
            assert_eq!(recorded, "1");
        }
        Err(e) => {
            assert_eq!(recorded, "0", "not recorded: {e}");
        }
    }
    let migration = raw(
        "00000000000002",
        "add_a",
        "CREATE INDEX CONCURRENTLY IF NOT EXISTS qa_t_a_idx ON qa_t (a)",
        "qa_t_a_idx",
    );
    migrate_up_with(db.url(), source(vec![migration]), LOCK_NAME, &limits())
        .await
        .expect("the next start");
    assert_eq!(state(&mut conn, "qa_t_a_idx").await, "true");
    drop(db);
}

/// QC-2, the info readings (fixed by S-RAW-0f; they were the QA's `info` finding): a decoy in a dollar-quoted string and in a nested block
/// comment was listed as a name (the reading knew `'..'`, `".."`, `--` and flat `/* */`), so the check would have treated an INVALID index
/// of the decoy's name as its own; an unquoted name with a non-ASCII upper-case letter was folded by Rust (`Ü` to `ü`) and not by the
/// server (it folds ASCII only in a multibyte database). Each is now read as the server reads it: the name the server made is the one read.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qc2_the_decoys_and_the_non_ascii_capital_are_read_as_the_server_reads_them() {
    let _ = NEEDS_DATABASE;
    let (db, mut conn) = fresh_table().await;
    let cases: Vec<(&str, &str, &str)> = vec![
        (
            "dollar-quoted decoy",
            "CREATE INDEX CONCURRENTLY qa_real1 ON qa_t (a) WHERE a::text <> $$ CREATE INDEX CONCURRENTLY qa_decoy1 ON t $$",
            "qa_real1",
        ),
        (
            "tagged dollar-quoted decoy",
            "CREATE INDEX CONCURRENTLY qa_real1b ON qa_t (a) WHERE a::text <> $qa$ $$ CREATE INDEX CONCURRENTLY qa_decoy1b ON t $qa$",
            "qa_real1b",
        ),
        (
            "nested block comment",
            "/* a /* b */ CREATE INDEX CONCURRENTLY qa_decoy2 ON t (a) */ CREATE INDEX CONCURRENTLY qa_real2 ON qa_t (a)",
            "qa_real2",
        ),
        (
            "an E'' string with an escaped quote",
            "CREATE INDEX CONCURRENTLY qa_real2b ON qa_t (a) WHERE a::text <> E'it\\'s CREATE INDEX CONCURRENTLY qa_decoy2b ON t'",
            "qa_real2b",
        ),
        (
            "non-ASCII upper case",
            "CREATE INDEX CONCURRENTLY qa_\u{dc}ni ON qa_t (a)",
            "qa_\u{dc}ni",
        ),
        (
            "a non-ASCII quoted name",
            "CREATE INDEX CONCURRENTLY \"qa_\u{c9}t\u{e9}\" ON qa_t (a)",
            "qa_\u{c9}t\u{e9}",
        ),
        (
            "a Unicode-escaped name",
            "CREATE INDEX CONCURRENTLY U&\"qa_esc\\0041\" ON qa_t (a)",
            "qa_escA",
        ),
    ];
    for (label, script, made) in cases {
        let before = names_of_indexes_on_qa_t(&mut conn).await;
        exec(&mut conn, script).await;
        let after = names_of_indexes_on_qa_t(&mut conn).await;
        let created: Vec<String> = after.into_iter().filter(|n| !before.contains(n)).collect();
        assert_eq!(created, [made], "{label}: the server made this name");
        assert_eq!(
            concurrent_index_names(script),
            [made],
            "{label}: the name read is the name the server made"
        );
    }
    drop(db);
}

/// A foreign INVALID index whose name differs from the migration's own only by CASE (a quoted upper-case name is another relation) is not the
/// migration's leftover: the VALID index of the migration is not touched and the start succeeds. (Plant Q3, an own-name match that ignores
/// the case, survived the S-RAW-1c tests.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qb1_a_foreign_invalid_index_that_differs_only_by_case_is_left_alone_and_the_own_valid_one_is_not_dropped()
 {
    let _ = NEEDS_DATABASE;
    let (db, mut conn) = fresh_table().await;
    exec(
        &mut conn,
        "CREATE INDEX CONCURRENTLY qa_t_a_idx ON qa_t (a)",
    )
    .await;
    let own = text(
        &mut conn,
        "SELECT to_regclass('public.qa_t_a_idx')::oid::text AS line",
    )
    .await;
    assert!(
        conn.batch_execute("CREATE UNIQUE INDEX CONCURRENTLY \"QA_T_A_IDX\" ON qa_t (b)")
            .await
            .is_err()
    );
    assert_eq!(state(&mut conn, "QA_T_A_IDX").await, "false");
    let migration = raw(
        "00000000000002",
        "add_a",
        "CREATE INDEX CONCURRENTLY IF NOT EXISTS qa_t_a_idx ON qa_t (a)",
        "qa_t_a_idx",
    );
    migrate_up_with(db.url(), source(vec![migration]), LOCK_NAME, &limits())
        .await
        .expect("the start");
    assert_eq!(
        text(
            &mut conn,
            "SELECT to_regclass('public.qa_t_a_idx')::oid::text AS line"
        )
        .await,
        own,
        "the migration's own VALID index is the same object"
    );
    assert_eq!(
        state(&mut conn, "QA_T_A_IDX").await,
        "false",
        "the foreign one is left"
    );
    drop(db);
}
