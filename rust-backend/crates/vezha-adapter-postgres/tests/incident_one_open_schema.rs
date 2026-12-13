//! VEZHA-208 E-INC: the MIGRATION of "one open incident per alert", on a real database. Additive for every writer that
//! exists before it (the new columns are nullable or defaulted, the unique partial index covers only rows that carry a
//! key, and only this release writes one), idempotent (it runs at every start of every service, inside
//! `BUSINESS_SCHEMA_SQL`) and REVERSIBLE (`migrations/business/00000000000008_incident_one_open/down.sql`, rulebook 202.7). The data change is the
//! collapse of the duplicate open incidents the old evaluator left (no row is deleted: the later ones are closed with a
//! `Superseded` event). The test builds the database the way a deployment has it BEFORE this release (the baseline text
//! with the E-INC block cut out), fills it with a table of hostile and ordinary incidents, then:
//!
//! * applies the start-up script and checks every row against an ORACLE written here in Rust (the key
//!   `legacy_alert_key` reads from the metadata, the survivor of a key, the closed duplicates and their events, the
//!   survivor's counters), the unique index, the second start that changes nothing, and that no other table changed;
//! * runs the OWNER-RUN script statement by statement outside a transaction (`CREATE UNIQUE INDEX CONCURRENTLY`) on a
//!   second copy of the same data and compares both ends row by row and index by index;
//! * takes the migration down and checks the old shape and the old data came back, twice, and up again.
//!
//! Database tier (`#[ignore]`d).
mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::{baseline_schema_sql, url_for_database};
use diesel::QueryableByName;
use diesel::sql_types::Text;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_domain::alerting_incident::legacy_alert_key;

const DOWN_SQL: &str =
    include_str!("../migrations/business/00000000000008_incident_one_open/down.sql");
const UP_SCRIPT: &str = include_str!(
    "../migrations/business/00000000000008_incident_one_open/runbook-up-concurrently.sql"
);

const BLOCK_START: &str = "-- VEZHA-208 E-INC (placed after";
const BLOCK_END: &str = "$einc$;\n";

/// The baseline of the release BEFORE E-INC: the baseline text with the E-INC block cut out.
fn baseline_before() -> String {
    let sql = baseline_schema_sql();
    let start = sql.find(BLOCK_START).expect("the E-INC block starts");
    let end = sql[start..].find(BLOCK_END).expect("the E-INC block ends") + start + BLOCK_END.len();
    format!("{}{}", &sql[..start], &sql[end..])
}

fn the_block() -> String {
    let sql = baseline_schema_sql();
    let start = sql.find(BLOCK_START).unwrap();
    let end = sql[start..].find(BLOCK_END).unwrap() + start + BLOCK_END.len();
    sql[start..end].to_string()
}

/// The statements of a script: the comment lines gone, split at `;`, each on one line with its whitespace collapsed.
/// The owner-run script's retry passes are skipped and its `\gset` line ends its statement (`common::psql_script_code`):
/// these are the statements it runs when no open key is held twice.
fn statements(script: &str) -> Vec<String> {
    common::psql_script_code(script)
        .split(';')
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|s| !s.is_empty())
        .collect()
}

#[test]
fn every_statement_of_the_owner_run_script_is_in_the_start_up_block_word_for_word() {
    let block = the_block().split_whitespace().collect::<Vec<_>>().join(" ");
    let all = statements(UP_SCRIPT);
    // E-INC-6 (701.1, N-2): a statement ends the script, the check that the index is valid; it is the owner-run
    // form's own (the start-up block builds the index inside its transaction, a failure there rolls everything back).
    // E-INC-7 (F-QA6-2): one more, after the keying: the check that no open key is held twice, which decides whether
    // the passes of the collapse and the keying are repeated (the statements of the passes are the same ones again)
    // E-INC-8 (F-QA7-2, 701.1): one more, the FIRST: the check of the columns (a catalogue read, no lock), so that the three
    // `ALTER TABLE`s, which need an ACCESS EXCLUSIVE lock even when the column exists, run only when one is missing; every
    // index of the statements below moved by one
    assert_eq!(all.len(), 10, "{all:#?}");
    assert!(
        all[0].starts_with("SELECT count(*) < 3 AS the_columns_are_missing FROM pg_attribute WHERE attrelid = 'incidents'::regclass")
            && all[0].contains("AND attname IN ('alert_key', 'last_notified_at', 'repeat_count')"),
        "the first statement asks the catalogue which of the three columns are there: {}",
        all[0]
    );
    assert!(
        all[9].starts_with("SELECT CASE WHEN EXISTS (SELECT 1 FROM pg_index x JOIN pg_class c")
            && all[9].contains("x.indisvalid")
            && all[9].contains("INVALID"),
        "the last statement of the script checks the index: {}",
        all[9]
    );
    assert!(
        all[6].starts_with("SELECT EXISTS (SELECT 1 FROM incidents WHERE ended_at IS NULL AND alert_key IS NOT NULL")
            && all[6].contains("AND cluster_id IS NOT NULL AND server_id IS NOT NULL GROUP BY")
            && all[6].contains("GROUP BY cluster_id, server_id, alert_key HAVING count(*) > 1)")
            && all[6].ends_with("AS the_keys_collide"),
        "the statement after the keying asks whether a key is held twice, grouped as the index is: {}",
        all[6]
    );
    // the check of the columns, the check of the keys and the check of the index are the script's own; the other seven
    // are the block's
    let script: Vec<String> = [1, 2, 3, 4, 5, 7, 8]
        .iter()
        .map(|&i| all[i].clone())
        .collect();
    for statement in &script {
        // the one word the owner-run form adds
        let in_block = statement.replace(" CONCURRENTLY", "");
        assert!(
            block.contains(&in_block),
            "not in the start-up block: {in_block}"
        );
    }
    assert!(script[6].starts_with(
        "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_incidents_one_open_per_alert"
    ));
    assert_eq!(
        script[5],
        "UPDATE incidents SET last_notified_at = NOW() WHERE ended_at IS NULL AND alert_key IS NOT NULL \
         AND last_notified_at IS NULL",
        "a migrated incident is not told again at the first breach after the upgrade (F-6)"
    );
    assert_eq!(
        script[6].replace(" CONCURRENTLY", ""),
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_incidents_one_open_per_alert ON incidents (cluster_id, server_id, alert_key) \
         WHERE ended_at IS NULL AND alert_key IS NOT NULL"
    );
}

#[test]
fn the_owner_run_script_repeats_the_collapse_and_the_keying_in_three_identical_passes_and_never_builds_over_a_collision()
 {
    // E-INC-7 (F-QA6-2): the retry is unrolled (psql has no loop): the collapse and the keying appear three times, the
    // same text each time (the script's own `\if` lines are the only difference); the build and the notice are in the
    // branch that runs only when no key is held twice, and the failure that names the order of operations in the other
    let squeeze = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let all = statements(UP_SCRIPT);
    let (collapse, keying) = (&all[4], &all[5]);
    assert!(
        collapse.starts_with("WITH parsed AS")
            && keying.starts_with("UPDATE incidents i SET alert_key")
    );
    let text = squeeze(
        &UP_SCRIPT
            .lines()
            .filter(|l| !l.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n"),
    );
    assert_eq!(
        text.matches(collapse.as_str()).count(),
        3,
        "the collapse, three passes"
    );
    assert_eq!(
        text.matches(keying.as_str()).count(),
        3,
        "the keying, three passes"
    );
    assert_eq!(
        text.matches(r"AS the_keys_collide \gset").count(),
        3,
        "a check after each pass"
    );
    assert_eq!(
        text.matches(r"\if :the_keys_collide").count(),
        3,
        "two retry passes and the final branch"
    );
    assert_eq!(text.matches(r"\else").count(), 1);
    // (E-INC-8, 701.1: five, the two the three retry blocks had and the first lines' two: the gate `\if true` and the guard of
    // the ALTERs `\if :the_columns_are_missing`)
    assert_eq!(text.matches(r"\endif").count(), 5);
    // the build, the notice and the check of the index are after the `\else`: never sent while a key is held twice
    let (failure, after_else) = text.split_once(r"\else").expect("the final branch");
    assert!(
        !failure.contains("CREATE UNIQUE INDEX") && !failure.contains("last_notified_at = NOW()")
    );
    assert!(
        after_else.contains("CREATE UNIQUE INDEX CONCURRENTLY")
            && after_else.contains("last_notified_at = NOW()")
    );
    // the failure names the order of operations, says nothing was dropped and is a cast error (psql rc 3)
    let failure = failure.rsplit(r"\if :the_keys_collide").next().unwrap();
    for word in [
        "was NOT built",
        "after 3 passes",
        "ORDER OF OPERATIONS: stop the evaluator of the previous release first, run this script again, then start the new release",
        "')::int",
    ] {
        assert!(
            failure.contains(word),
            "the failure names `{word}`: {failure}"
        );
    }
}

/// The code lines of the owner-run script (the `--` comment lines gone).
fn script_code_lines() -> Vec<&'static str> {
    UP_SCRIPT
        .lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .collect()
}

#[test]
fn e_inc_8_the_first_lines_gate_an_old_psql_set_the_stop_and_guard_the_three_alters() {
    // F-QA7-3: nothing precedes the gate; an old psql stops at `\if true` (psql 9.6: `invalid command \if`, rc 3) having
    // changed nothing, whether or not it was started with the flag, because the script sets ON_ERROR_STOP itself.
    // F-QA7-2: the three `ALTER TABLE .. ADD COLUMN IF NOT EXISTS` (an ACCESS EXCLUSIVE lock even when the column exists)
    // are inside `\if :the_columns_are_missing` and nowhere else
    let code = script_code_lines();
    assert!(
        code[0]
            .starts_with(r"\echo E-INC-8: this script needs psql 10 or later; an older psql stops"),
        "the first line says why an old psql stops: {}",
        code[0]
    );
    assert!(
        !code[0][1..].contains('\\'),
        "(no backslash inside the echo: psql would take it for a command)"
    );
    assert_eq!(
        &code[1..4],
        [r"\set ON_ERROR_STOP on", r"\if true", r"\endif"]
    );
    let text = code.join("\n");
    let guard = text
        .find(r"\if :the_columns_are_missing")
        .expect("the guard");
    let end = guard + text[guard..].find(r"\endif").expect("the end of the guard");
    let alters: Vec<usize> = text
        .match_indices("ALTER TABLE incidents ADD COLUMN IF NOT EXISTS")
        .map(|(i, _)| i)
        .collect();
    assert_eq!(alters.len(), 3, "the three columns");
    assert!(
        alters.iter().all(|&at| guard < at && at < end),
        "every ALTER is inside the guard: {guard} {alters:?} {end}"
    );
    let check = &text[text.find("SELECT count(*) < 3").expect("the check")..guard];
    let check = check.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        check.contains("FROM pg_attribute WHERE attrelid = 'incidents'::regclass")
            && check.contains("AND attname IN ('alert_key', 'last_notified_at', 'repeat_count')")
            && check.ends_with(r"\gset"),
        "the guard reads the catalogue (no lock on the table) for the three columns: {check}"
    );
}

#[test]
fn e_inc_8_the_header_says_what_the_qa_of_e_inc_7_found() {
    // F-QA7-1, F-QA7-2, F-QA7-3 (documentation): the sentences are in the file, in the words the owner reads
    let header: String = UP_SCRIPT
        .lines()
        .filter(|line| line.trim_start().starts_with("--"))
        .map(|line| line.trim_start().trim_start_matches('-').trim())
        .collect::<Vec<_>>()
        .join(" ");
    let header = header.split_whitespace().collect::<Vec<_>>().join(" ");
    for needed in [
        // F-QA7-1: "never leaves an INVALID index" holds against the previous release only
        "THIS HOLDS AGAINST THE PREVIOUS RELEASE ONLY",
        "the new release's evaluator, started before this script has ended",
        "the build then fails with `could not create unique index` (exit code 3) and leaves an INVALID index",
        "do not start the new release's evaluator until this script has ended with exit code 0",
        // F-QA7-2: the ALTERs, the idle sessions, lock_timeout in PGOPTIONS
        "needs an ACCESS EXCLUSIVE lock even when the column exists",
        "Look at `pg_stat_activity` for such sessions before the run",
        "DO NOT put `lock_timeout` in `PGOPTIONS`",
        "it applies to the build as well",
        // F-QA7-3: the old psql
        "a psql older than 10 stops there with `invalid command \\if`",
        "set ON_ERROR_STOP themselves",
    ] {
        assert!(header.contains(needed), "the header says `{needed}`");
    }
}

#[test]
fn the_owner_run_script_runs_outside_a_transaction_and_says_how_to_find_a_broken_build() {
    let code = UP_SCRIPT
        .lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n");
    for forbidden in ["BEGIN", "COMMIT", "DROP", "DELETE"] {
        assert!(
            !code.contains(forbidden),
            "{forbidden}: CONCURRENTLY cannot run in a transaction, and nothing is deleted"
        );
    }
    assert!(UP_SCRIPT.contains("indisvalid"), "the INVALID index recipe");
    assert!(UP_SCRIPT.contains("DROP INDEX CONCURRENTLY idx_incidents_one_open_per_alert"));
}

#[test]
fn the_down_script_is_one_transaction_that_deletes_only_the_events_the_migration_wrote() {
    // VEZHA-29 S-RAW-1b (QF-3): ONE transaction of the file's own again (BEGIN .. COMMIT; the migration says `run_in_transaction = false`)
    assert!(DOWN_SQL.contains("\nBEGIN;\n") && DOWN_SQL.contains("\nCOMMIT;\n"));
    // ... and the first statement after the BEGIN forgets the baseline's record (guarded: a database the old start-up built has no bookkeeping table), so the
    // next `up` applies the baseline again
    let bookkeeping: Vec<String> = statements(DOWN_SQL)
        .into_iter()
        .filter(|s| s.contains("__diesel_schema_migrations"))
        .collect();
    assert_eq!(
        bookkeeping.len(),
        1,
        "ONE guarded DO block (split at its inner semicolons it is one piece naming the table): {bookkeeping:?}"
    );
    assert!(bookkeeping[0].contains("to_regclass('__diesel_schema_migrations') IS NOT NULL"));
    assert!(bookkeeping[0].contains("WHERE version = '00000000000001'"));
    let deletes: Vec<String> = statements(DOWN_SQL)
        .into_iter()
        .filter(|s| s.contains("DELETE") && !s.contains("__diesel_schema_migrations"))
        .collect();
    assert_eq!(
        deletes,
        ["DELETE FROM incident_events WHERE event_type = 'Superseded'"]
    );
    assert!(!DOWN_SQL.contains("CASCADE") && !DOWN_SQL.contains("DROP TABLE"));
}

#[derive(QueryableByName)]
struct One {
    #[diesel(sql_type = Text)]
    text: String,
}

async fn text(conn: &mut AsyncPgConnection, sql: &str) -> String {
    let rows: Vec<One> = diesel::sql_query(sql).load(conn).await.expect(sql);
    rows.into_iter().next().map(|r| r.text).unwrap_or_default()
}

async fn exec(conn: &mut AsyncPgConnection, sql: &str) {
    conn.batch_execute(sql)
        .await
        .unwrap_or_else(|e| panic!("`{}`: {e}", &sql[..sql.len().min(100)]));
}

async fn empty_database() -> (String, String, String) {
    let admin_url = common::database_url();
    let name = format!("vezha_einc_{}", Uuid::new_v4().simple());
    let mut admin = AsyncPgConnection::establish(&admin_url).await.unwrap();
    exec(&mut admin, &format!("CREATE DATABASE {name}")).await;
    (url_for_database(&admin_url, &name), name, admin_url)
}

async fn drop_database(name: &str, admin_url: &str) {
    let mut admin = AsyncPgConnection::establish(admin_url).await.unwrap();
    exec(
        &mut admin,
        &format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"),
    )
    .await;
}

const CLUSTER: &str = "00000000-0000-0000-0000-0000000000c1";
const OWNER: &str = "00000000-0000-0000-0000-0000000000a1";
const R1: &str = "11111111-1111-4111-8111-111111111111";
const R2: &str = "22222222-2222-4222-8222-222222222222";
const R3_UPPER: &str = "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA";
const G1: &str = "33333333-3333-4333-8333-333333333333";

fn id(n: u32) -> String {
    format!("00000000-0000-0000-0000-{n:012}")
}

fn server(n: u32) -> String {
    format!("00000000-0000-0000-0000-5e00{n:08}")
}

fn rule_meta(rule: &str, dim: Option<&str>) -> String {
    match dim {
        Some(dim) => format!(
            r#"{{"rule_id":"{rule}","metric_key":"cpu.total","avg_value":91.5,"threshold":80,"dim_hash":"{dim}"}}"#
        ),
        None => format!(
            r#"{{"rule_id":"{rule}","metric_key":"cpu.total","avg_value":91.5,"threshold":80}}"#
        ),
    }
}

fn group_meta(group: &str) -> String {
    format!(r#"{{"group_id":"{group}","rule_ids":["{R1}"],"metric_keys":["cpu.total"]}}"#)
}

/// One incident of the dataset.
struct Row {
    n: u32,
    server: Option<u32>,
    kind: &'static str,
    metadata: Option<String>,
    /// seconds ago the incident started (`None`: a legacy row with no `started_at`)
    started_ago: Option<i64>,
    created_ago: i64,
    closed: bool,
    severity: &'static str,
    /// seconds ago a human acknowledged it; the acknowledging user is `id(1000 + n)`, so a survivor says whose
    /// acknowledgement it carries
    acked_ago: Option<i64>,
}

fn row(
    n: u32,
    server: Option<u32>,
    kind: &'static str,
    metadata: Option<String>,
    started_ago: i64,
) -> Row {
    Row {
        n,
        server,
        kind,
        metadata,
        started_ago: Some(started_ago),
        created_ago: started_ago + 5,
        closed: false,
        severity: "Warning",
        acked_ago: None,
    }
}

/// The severity and the acknowledgement of one row of the dataset.
fn set(rows: &mut [Row], n: u32, severity: &'static str, acked_ago: Option<i64>) {
    let r = rows
        .iter_mut()
        .find(|r| r.n == n)
        .expect("a row of the dataset");
    r.severity = severity;
    r.acked_ago = acked_ago;
}

/// The table of incidents a deployment can hold: the duplicates the old evaluator made (one per cooldown for as long as
/// a breach lasted), rows it could not make a key of, other types, closed rows, rows with no server, legacy rows with
/// no `started_at`, ties.
fn dataset() -> Vec<Row> {
    let m = Some;
    let mut rows = vec![
        row(
            1,
            Some(1),
            "MetricAlert",
            m(rule_meta(R1, Some("aaaa"))),
            300,
        ),
        row(
            2,
            Some(1),
            "MetricAlert",
            m(rule_meta(R1, Some("aaaa"))),
            200,
        ),
        row(
            3,
            Some(1),
            "MetricAlert",
            m(rule_meta(R1, Some("aaaa"))),
            100,
        ),
        row(
            4,
            Some(1),
            "MetricAlert",
            m(rule_meta(R1, Some("bbbb"))),
            90,
        ),
        row(5, Some(1), "MetricAlert", m(rule_meta(R2, None)), 250),
        row(
            6,
            Some(1),
            "MetricAlert",
            m(rule_meta(R2, Some("default"))),
            150,
        ),
        row(
            7,
            Some(2),
            "MetricAlert",
            m(rule_meta(R1, Some("aaaa"))),
            120,
        ),
        row(
            8,
            Some(2),
            "MetricAlert",
            m(rule_meta(R1, Some("aaaa"))),
            60,
        ),
        row(9, Some(1), "MetricAlert", m(group_meta(G1)), 80),
        row(10, Some(1), "MetricAlert", m(group_meta(G1)), 70),
        row(
            11,
            Some(3),
            "MetricAlert",
            m(rule_meta(R3_UPPER, Some("eeee"))),
            50,
        ),
        row(12, Some(1), "MetricAlert", m("not json".into()), 40),
        row(13, Some(1), "MetricAlert", m("[]".into()), 40),
        row(14, Some(1), "MetricAlert", m("{}".into()), 40),
        row(
            15,
            Some(1),
            "MetricAlert",
            m(r#"{"rule_id":"zzz"}"#.into()),
            40,
        ),
        row(16, Some(1), "MetricAlert", m(r#"{"rule_id":5}"#.into()), 40),
        row(
            17,
            Some(1),
            "Maintenance",
            m(rule_meta(R1, Some("aaaa"))),
            30,
        ),
        row(
            18,
            Some(1),
            "Maintenance",
            m(rule_meta(R1, Some("aaaa"))),
            31,
        ),
        row(19, Some(1), "Connectivity", None, 20),
        row(20, Some(1), "Connectivity", None, 21),
        row(23, None, "MetricAlert", m(rule_meta(R1, Some("aaaa"))), 45),
        row(24, None, "MetricAlert", m(rule_meta(R1, Some("aaaa"))), 46),
        row(
            28,
            Some(5),
            "MetricAlert",
            m(rule_meta(R1, Some("dddd"))),
            100,
        ),
        row(
            29,
            Some(5),
            "MetricAlert",
            m(rule_meta(R1, Some("dddd"))),
            100,
        ),
    ];
    for (n, ago) in [(21, 500), (22, 400)] {
        let mut closed = row(
            n,
            Some(1),
            "MetricAlert",
            m(rule_meta(R1, Some("aaaa"))),
            ago,
        );
        closed.closed = true;
        rows.push(closed);
    }
    // legacy rows with no started_at: the order falls to created_at, then to the id
    let legacy = |n, created_ago| Row {
        n,
        server: Some(4),
        kind: "MetricAlert",
        metadata: Some(rule_meta(R1, Some("cccc"))),
        started_ago: None,
        created_ago,
        closed: false,
        severity: "Warning",
        acked_ago: None,
    };
    rows.push(legacy(25, 300));
    rows.push(legacy(26, 200));
    rows.push(row(
        27,
        Some(4),
        "MetricAlert",
        m(rule_meta(R1, Some("cccc"))),
        250,
    ));
    // an unknown dim and a long one
    rows.push(row(
        30,
        Some(6),
        "MetricAlert",
        m(rule_meta(R1, Some(&"x".repeat(300)))),
        10,
    ));
    // F-9: what the survivor of a group carries. Group (server 1, R1, aaaa) = rows 1, 2, 3 (oldest first): the survivor
    // (a Warning) takes the Critical of row 2 and ITS acknowledgement (the latest on a Critical), not the later one
    // given to the Warning row 3; its title is the newest Critical's.
    set(&mut rows, 1, "Warning", Some(250));
    set(&mut rows, 2, "Critical", Some(150));
    set(&mut rows, 3, "Warning", Some(50));
    // group (server 2, R1, aaaa) = rows 7, 8: all Warnings: the latest acknowledgement wins
    set(&mut rows, 7, "Warning", Some(100));
    set(&mut rows, 8, "Warning", Some(40));
    // group (server 1, R2, default) = rows 5, 6: the survivor is already Critical and unacknowledged, the Warning
    // that is acknowledged does not acknowledge it
    set(&mut rows, 5, "Critical", None);
    set(&mut rows, 6, "Warning", Some(60));
    // group (server 5, R1, dddd) = rows 28, 29: the survivor is Critical and keeps its own acknowledgement
    set(&mut rows, 28, "Critical", Some(70));
    set(&mut rows, 29, "Warning", Some(20));
    // F-8: a dimension of 65 characters is too long to key (the 300-character row 30 above is one too)
    rows.push(row(
        31,
        Some(7),
        "MetricAlert",
        m(rule_meta(R1, Some(&"y".repeat(65)))),
        10,
    ));
    rows.push(row(
        32,
        Some(7),
        "MetricAlert",
        m(rule_meta(R1, Some(&"z".repeat(64)))),
        10,
    ));
    rows
}

fn insert_sql(rows: &[Row]) -> String {
    let mut sql = format!(
        "INSERT INTO app_users (id, email, password, name) VALUES ('{OWNER}', 'a@einc.test', 'x', 'a'); \
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{CLUSTER}', '{OWNER}', 'c', 120);"
    );
    for r in rows {
        let server = r
            .server
            .map_or("NULL".to_string(), |s| format!("'{}'", server(s)));
        let meta = r.metadata.as_ref().map_or("NULL".to_string(), |m| {
            format!("'{}'", m.replace('\'', "''"))
        });
        let started = r.started_ago.map_or("NULL".to_string(), |s| {
            format!("NOW() - interval '{s} seconds'")
        });
        let ended = if r.closed {
            "NOW() - interval '1 second'"
        } else {
            "NULL"
        };
        let (acked_at, acked_by) =
            r.acked_ago
                .map_or(("NULL".to_string(), "NULL".to_string()), |s| {
                    (
                        format!("NOW() - interval '{s} seconds'"),
                        format!("'{}'", id(1000 + r.n)),
                    )
                });
        sql.push_str(&format!(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, ended_at, \
             metadata_json, created_at, acknowledged_at, acknowledged_by) VALUES ('{}', '{CLUSTER}', {server}, 't{}', '{}', \
             '{}', false, {started}, {ended}, {meta}, NOW() - interval '{} seconds', {acked_at}, {acked_by}); ",
            id(r.n),
            r.n,
            r.kind,
            r.severity,
            r.created_ago
        ));
        sql.push_str(&format!(
            "INSERT INTO incident_events (id, incident_id, event_type, message) VALUES (gen_random_uuid(), '{}', 'AlertTriggered', 'opened'); ",
            id(r.n)
        ));
    }
    sql
}

/// A fingerprint of every table that is not `incidents`: columns, indexes, constraints.
async fn shape_of_the_rest(conn: &mut AsyncPgConnection) -> String {
    let columns = "SELECT 'col ' || table_name || '.' || column_name || ' ' || data_type || ' ' || is_nullable \
         || ' ' || coalesce(column_default, '-') AS x FROM information_schema.columns \
         WHERE table_schema = 'public' AND table_name <> 'incidents'";
    let indexes = "SELECT 'idx ' || indexdef FROM pg_indexes WHERE schemaname = 'public' AND tablename <> 'incidents'";
    let constraints = "SELECT 'con ' || conrelid::regclass::text || ' ' || conname || ' ' || pg_get_constraintdef(oid) \
         FROM pg_constraint WHERE connamespace = 'public'::regnamespace AND conrelid::regclass::text <> 'incidents'";
    text(
        conn,
        &format!(
            "SELECT coalesce(string_agg(x, E'\\n' ORDER BY x), '') AS text FROM ({columns} UNION ALL {indexes} UNION ALL {constraints}) s"
        ),
    )
    .await
}

async fn columns_of_incidents(conn: &mut AsyncPgConnection) -> String {
    text(
        conn,
        "SELECT string_agg(column_name || ' ' || data_type || ' ' || is_nullable || ' ' || coalesce(column_default, '-'), \
         ', ' ORDER BY column_name) AS text FROM information_schema.columns WHERE table_name = 'incidents'",
    )
    .await
}

/// The part of the data of the OLD shape: per incident its open flag, its type, its metadata, its times. (Not the
/// severity, the title and the acknowledgement of a SURVIVOR: it carries those of its group, `carried`.)
async fn old_data(conn: &mut AsyncPgConnection) -> String {
    text(
        conn,
        "SELECT coalesce(string_agg(id || ' ' || (ended_at IS NULL)::text || ' ' || type || ' ' || coalesce(metadata_json, '-') \
         || ' ' || coalesce(started_at::text, '-') || ' ' || created_at::text, E'\\n' ORDER BY id), '') AS text \
         FROM (SELECT id::text AS id, ended_at, type, metadata_json, started_at, created_at FROM incidents) i",
    )
    .await
}

/// The severity, title and acknowledgement of the rows that are NOT survivors of a group (a duplicate never changes its
/// own values, whatever the migration does to the survivor), in the form of `old_data`.
async fn own_values_of_the_duplicates(conn: &mut AsyncPgConnection, rows: &[Row]) -> String {
    let ids: Vec<String> = oracle(rows)
        .iter()
        .filter(|(_, e)| e.survivor_of.is_some())
        .map(|(n, _)| format!("'{}'", id(*n)))
        .collect();
    text(
        conn,
        &format!(
            "SELECT coalesce(string_agg(id::text || ' ' || severity || ' ' || title || ' ' \
             || coalesce(acknowledged_by::text, '-') || ' ' || (acknowledged_at IS NULL)::text, E'\\n' ORDER BY id), '') AS text \
             FROM incidents WHERE id IN ({})",
            ids.join(",")
        ),
    )
    .await
}

async fn events_count(conn: &mut AsyncPgConnection) -> String {
    text(conn, "SELECT count(*)::text AS text FROM incident_events").await
}

/// What the migration decided, per incident of the dataset, in a form that two databases with the same data compare
/// equal (the times are read as seconds relative to the row's own start).
async fn outcome(conn: &mut AsyncPgConnection) -> String {
    text(
        conn,
        "SELECT string_agg(i.id::text || ' key=' || coalesce(i.alert_key, '-') || ' open=' || (i.ended_at IS NULL)::text \
             || ' repeats=' || i.repeat_count || ' notified=' || (i.last_notified_at IS NOT NULL)::text \
             || ' ended=' || coalesce(round(EXTRACT(EPOCH FROM (i.ended_at - COALESCE(i.started_at, i.created_at))))::text, '-') \
             || ' sev=' || i.severity || ' title=' || i.title || ' ack=' || coalesce(i.acknowledged_by::text, '-') \
             || ' events=' || (SELECT count(*) FROM incident_events e WHERE e.incident_id = i.id AND e.event_type = 'Superseded')::text \
             || '/' || (SELECT count(*) FROM incident_events e WHERE e.incident_id = i.id AND e.event_type = 'SeverityRaised')::text, \
             E'\\n' ORDER BY i.id) AS text FROM incidents i",
    )
    .await
}

fn old_rows(sql_rows: &[Row]) -> Vec<&Row> {
    sql_rows.iter().filter(|r| !r.closed).collect()
}

/// The oracle: what the migration must do to the dataset. Returns, per row number, the expected key, whether it stays
/// open and, for a survivor, the numbers of the rows it superseded.
struct Expected {
    key: Option<String>,
    open: bool,
    superseded: Vec<u32>,
    survivor_of: Option<u32>,
    /// the severity the row has after the migration (a survivor takes the highest of its group)
    severity: &'static str,
    /// whose acknowledgement it carries after the migration (the row number of the acknowledging user), if any
    acked_by: Option<u32>,
    /// the number of the row whose title it carries
    title_of: u32,
    /// a survivor that was raised by a duplicate (it has a `SeverityRaised` event)
    raised: bool,
}

fn oracle(rows: &[Row]) -> std::collections::BTreeMap<u32, Expected> {
    use std::collections::BTreeMap;
    let mut out: BTreeMap<u32, Expected> = BTreeMap::new();
    for r in rows {
        let key = if r.closed {
            None
        } else {
            legacy_alert_key(r.kind, r.metadata.as_deref())
        };
        out.insert(
            r.n,
            Expected {
                key,
                open: !r.closed,
                superseded: vec![],
                survivor_of: None,
                severity: r.severity,
                acked_by: r.acked_ago.map(|_| r.n),
                title_of: r.n,
                raised: false,
            },
        );
    }
    // group the open keyed rows that have a server
    let mut groups: BTreeMap<(u32, String), Vec<&Row>> = BTreeMap::new();
    for r in old_rows(rows) {
        if let (Some(s), Some(k)) = (r.server, out[&r.n].key.clone()) {
            groups.entry((s, k)).or_default().push(r);
        }
    }
    for (_, mut members) in groups {
        if members.len() < 2 {
            continue;
        }
        // oldest first: the time the incident started (or was created), then the id
        members.sort_by_key(|r| (-r.started_ago.unwrap_or(r.created_ago), id(r.n)));
        let survivor = members[0].n;
        for dup in &members[1..] {
            out.get_mut(&dup.n).unwrap().open = false;
            out.get_mut(&dup.n).unwrap().survivor_of = Some(survivor);
            out.get_mut(&survivor).unwrap().superseded.push(dup.n);
        }
        // F-9: the survivor carries the highest severity of the group (and the title of the NEWEST row that held it),
        // and the latest acknowledgement given to a row of that severity
        let crit = members.iter().any(|r| r.severity == "Critical");
        let carried = out.get_mut(&survivor).unwrap();
        carried.raised = crit && members[0].severity != "Critical";
        if crit {
            carried.severity = "Critical";
            if carried.raised {
                let newest = members
                    .iter()
                    .filter(|r| r.severity == "Critical")
                    .min_by_key(|r| r.started_ago.unwrap_or(r.created_ago));
                carried.title_of = newest.unwrap().n;
            }
        }
        let latest = members
            .iter()
            .filter(|r| r.acked_ago.is_some() && (r.severity == "Critical") == crit)
            .min_by_key(|r| (r.acked_ago.unwrap(), id(r.n)));
        carried.acked_by = latest.map(|r| r.n);
    }
    out
}

async fn check_against_the_oracle(conn: &mut AsyncPgConnection, rows: &[Row]) {
    let expected = oracle(rows);
    // the keys, the open flags, the counters
    for (n, want) in &expected {
        let got = text(
            conn,
            &format!(
                "SELECT coalesce(alert_key, '-') || ' ' || (ended_at IS NULL)::text || ' ' || repeat_count AS text \
                 FROM incidents WHERE id = '{}'",
                id(*n)
            ),
        )
        .await;
        let want_text = format!(
            "{} {} {}",
            want.key.clone().unwrap_or_else(|| "-".into()),
            want.open,
            want.superseded.len()
        );
        assert_eq!(got, want_text, "incident {n}");
    }
    // each superseded row has exactly one event naming its survivor; nothing else has one
    for (n, want) in &expected {
        let events = text(
            conn,
            &format!(
                "SELECT coalesce(string_agg(message, '|'), '') AS text FROM incident_events \
                 WHERE incident_id = '{}' AND event_type = 'Superseded'",
                id(*n)
            ),
        )
        .await;
        match want.survivor_of {
            Some(survivor) => assert_eq!(
                events,
                format!(
                    "Closed as a duplicate of the open incident {} (one open incident per alert, VEZHA-208 E-INC)",
                    id(survivor)
                ),
                "incident {n}"
            ),
            None => assert_eq!(events, "", "incident {n} was not superseded"),
        }
    }
    // F-6: every row that is still open and keyed has a last notice, and it is the migration's (recent: NOW), never
    // the start of the incident; a closed duplicate and a keyless row have none
    for (n, want) in &expected {
        let notified = text(
            conn,
            &format!(
                "SELECT coalesce((now() - last_notified_at < interval '10 minutes')::text, 'null') AS text \
                 FROM incidents WHERE id = '{}'",
                id(*n)
            ),
        )
        .await;
        let should = if want.open && want.key.is_some() {
            "true"
        } else {
            "null"
        };
        assert_eq!(
            notified, should,
            "incident {n}: its last notice after the migration"
        );
    }
    // F-10: a duplicate closed as superseded ends where it started, so it adds no duration to anything
    for (n, want) in &expected {
        if want.survivor_of.is_none() {
            continue;
        }
        let zero = text(
            conn,
            &format!(
                "SELECT (ended_at = COALESCE(started_at, created_at))::text AS text FROM incidents WHERE id = '{}'",
                id(*n)
            ),
        )
        .await;
        assert_eq!(zero, "true", "duplicate {n} ends at its own start");
    }
    // F-9: what the survivor of a group carries: the highest severity (with the title of the newest incident that held
    // it, and a `SeverityRaised` event), the latest acknowledgement given to an incident of that severity
    for (n, want) in &expected {
        if !want.open || want.key.is_none() {
            continue;
        }
        let got = text(
            conn,
            &format!(
                "SELECT severity || ' ' || title || ' ' || coalesce(acknowledged_by::text, '-') || ' ' \
                 || (acknowledged_at IS NULL)::text || ' ' \
                 || (SELECT count(*) FROM incident_events e WHERE e.incident_id = incidents.id \
                     AND e.event_type = 'SeverityRaised')::text AS text FROM incidents WHERE id = '{}'",
                id(*n)
            ),
        )
        .await;
        let (by, unacked) = want
            .acked_by
            .map_or(("-".to_string(), "true"), |r| (id(1000 + r), "false"));
        let raised = u8::from(want.raised);
        assert_eq!(
            got,
            format!(
                "{} t{} {by} {unacked} {raised}",
                want.severity, want.title_of
            ),
            "incident {n}: severity, title, acknowledgement and raise event of the survivor"
        );
    }
    // the index: valid, unique, partial, on exactly these columns
    let index = text(
        conn,
        "SELECT pg_get_indexdef(c.oid) || ' valid=' || x.indisvalid::text || ' unique=' || x.indisunique::text AS text \
         FROM pg_index x JOIN pg_class c ON c.oid = x.indexrelid WHERE c.relname = 'idx_incidents_one_open_per_alert'",
    )
    .await;
    assert_eq!(
        index,
        "CREATE UNIQUE INDEX idx_incidents_one_open_per_alert ON public.incidents USING btree (cluster_id, server_id, alert_key) \
         WHERE ((ended_at IS NULL) AND (alert_key IS NOT NULL)) valid=true unique=true"
    );
    // and what is left open really holds one incident per key
    let dup = text(
        conn,
        "SELECT count(*)::text AS text FROM (SELECT 1 FROM incidents WHERE ended_at IS NULL AND alert_key IS NOT NULL \
         AND server_id IS NOT NULL GROUP BY cluster_id, server_id, alert_key HAVING count(*) > 1) d",
    )
    .await;
    assert_eq!(dup, "0");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_start_up_migration_collapses_the_duplicates_by_the_oracle_and_is_idempotent() {
    let _ = NEEDS_DATABASE;
    let rows = dataset();
    let (url, name, admin_url) = empty_database().await;
    let mut conn = AsyncPgConnection::establish(&url).await.unwrap();
    exec(&mut conn, &baseline_before()).await;
    exec(&mut conn, &insert_sql(&rows)).await;
    let rest_before = shape_of_the_rest(&mut conn).await;
    assert!(rest_before.contains("col clusters.id"));

    exec(&mut conn, baseline_schema_sql()).await;
    check_against_the_oracle(&mut conn, &rows).await;
    assert_eq!(
        shape_of_the_rest(&mut conn).await,
        rest_before,
        "no other table changed"
    );
    let once = (outcome(&mut conn).await, events_count(&mut conn).await);
    assert!(
        once.0.contains("repeats=2"),
        "the oracle's survivors are in the outcome: {}",
        once.0
    );

    // a second start (and a third, whole) changes nothing at all
    exec(&mut conn, baseline_schema_sql()).await;
    exec(&mut conn, baseline_schema_sql()).await;
    assert_eq!(
        (outcome(&mut conn).await, events_count(&mut conn).await),
        once,
        "a second start changes nothing"
    );
    drop_database(&name, &admin_url).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_owner_run_script_ends_where_the_start_up_script_does() {
    let _ = NEEDS_DATABASE;
    let rows = dataset();
    let (url_a, name_a, admin_url) = empty_database().await;
    let (url_b, name_b, _) = empty_database().await;
    let mut a = AsyncPgConnection::establish(&url_a).await.unwrap();
    let mut b = AsyncPgConnection::establish(&url_b).await.unwrap();
    for conn in [&mut a, &mut b] {
        exec(conn, &baseline_before()).await;
        exec(conn, &insert_sql(&rows)).await;
    }
    // A: the start-up script
    exec(&mut a, baseline_schema_sql()).await;
    // B: the owner-run script, a statement at a time (each is its own transaction: CONCURRENTLY needs that), and then
    // the start-up script of the release, which must find the index and build nothing
    for statement in statements(UP_SCRIPT) {
        exec(&mut b, &statement).await;
    }
    check_against_the_oracle(&mut b, &rows).await;
    let owner_run = (outcome(&mut b).await, events_count(&mut b).await);
    exec(&mut b, baseline_schema_sql()).await;
    assert_eq!(
        (outcome(&mut b).await, events_count(&mut b).await),
        owner_run,
        "the release after the script changes nothing"
    );
    assert_eq!(
        (outcome(&mut a).await, events_count(&mut a).await),
        owner_run,
        "the two forms end with the same rows and events"
    );
    assert_eq!(
        columns_of_incidents(&mut a).await,
        columns_of_incidents(&mut b).await
    );
    let index = "SELECT pg_get_indexdef(c.oid) AS text FROM pg_class c WHERE c.relname = 'idx_incidents_one_open_per_alert'";
    assert_eq!(
        text(&mut a, index).await,
        text(&mut b, index).await,
        "the same index, however it was built"
    );
    // the script is idempotent too
    for statement in statements(UP_SCRIPT) {
        exec(&mut b, &statement).await;
    }
    assert_eq!(
        (outcome(&mut b).await, events_count(&mut b).await),
        owner_run
    );
    drop_database(&name_a, &admin_url).await;
    drop_database(&name_b, &admin_url).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_down_script_gives_back_the_old_shape_and_the_old_open_incidents_and_up_works_again() {
    let _ = NEEDS_DATABASE;
    let rows = dataset();
    let (url, name, admin_url) = empty_database().await;
    let mut conn = AsyncPgConnection::establish(&url).await.unwrap();
    exec(&mut conn, &baseline_before()).await;
    exec(&mut conn, &insert_sql(&rows)).await;
    let rest_before = shape_of_the_rest(&mut conn).await;
    let columns_before = columns_of_incidents(&mut conn).await;
    let data_before = old_data(&mut conn).await;
    let duplicates_before = own_values_of_the_duplicates(&mut conn, &rows).await;
    let events_before = events_count(&mut conn).await;

    exec(&mut conn, baseline_schema_sql()).await;
    assert_ne!(
        columns_of_incidents(&mut conn).await,
        columns_before,
        "the migration added columns"
    );
    // this release wrote an offline incident, and an open one that must not survive a rollback
    exec(
        &mut conn,
        &format!(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, alert_key) \
             VALUES ('{}', '{CLUSTER}', '{}', 'Agent offline', 'Connectivity', 'Critical', true, NOW(), 'agent-offline')",
            id(900),
            server(77)
        ),
    )
    .await;

    exec(&mut conn, DOWN_SQL).await;
    assert_eq!(
        columns_of_incidents(&mut conn).await,
        columns_before,
        "the old columns, exactly"
    );
    assert_eq!(
        shape_of_the_rest(&mut conn).await,
        rest_before,
        "no other table changed"
    );
    let index_left = text(&mut conn, "SELECT count(*)::text AS text FROM pg_indexes WHERE indexname = 'idx_incidents_one_open_per_alert'").await;
    assert_eq!(index_left, "0");
    // the data of the old shape: every row as it was, open as it was (the duplicates are open again), plus the one this
    // release added, now closed
    let after = old_data(&mut conn).await;
    let without_the_new_one: Vec<&str> =
        after.lines().filter(|l| !l.starts_with(&id(900))).collect();
    assert_eq!(
        without_the_new_one.join("\n"),
        data_before,
        "the old rows are as they were, the duplicates open again"
    );
    assert_eq!(
        own_values_of_the_duplicates(&mut conn, &rows).await,
        duplicates_before,
        "a duplicate keeps its own severity, title and acknowledgement (the survivor keeps what it carried)"
    );
    let offline = text(
        &mut conn,
        &format!("SELECT (ended_at IS NOT NULL)::text || ' ' || (SELECT message FROM incident_events WHERE incident_id = '{}' AND event_type = 'AutoResolved') AS text FROM incidents WHERE id = '{}'", id(900), id(900)),
    )
    .await;
    assert_eq!(
        offline,
        "true Closed by the rollback of VEZHA-208 E-INC (offline-agent incidents)"
    );
    assert_eq!(
        text(
            &mut conn,
            "SELECT count(*)::text AS text FROM incident_events WHERE event_type = 'Superseded'"
        )
        .await,
        "0"
    );
    assert_eq!(
        events_count(&mut conn).await.parse::<i64>().unwrap(),
        events_before.parse::<i64>().unwrap() + 2,
        "the offline closing event and the one `SeverityRaised` the collapse wrote (history, it stays) were added"
    );

    // a second down changes nothing; up again does the whole migration again, to the same outcome
    exec(&mut conn, DOWN_SQL).await;
    assert_eq!(columns_of_incidents(&mut conn).await, columns_before);
    exec(&mut conn, baseline_schema_sql()).await;
    check_against_the_oracle(&mut conn, &rows).await;
    drop_database(&name, &admin_url).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_interrupted_concurrent_build_leaves_an_invalid_index_that_the_start_up_script_replaces()
{
    let _ = NEEDS_DATABASE;
    let rows = dataset();
    let (url, name, admin_url) = empty_database().await;
    let mut conn = AsyncPgConnection::establish(&url).await.unwrap();
    exec(&mut conn, &baseline_before()).await;
    exec(&mut conn, &insert_sql(&rows)).await;
    exec(&mut conn, baseline_schema_sql()).await;
    // what an interrupted CONCURRENTLY build leaves: the same name, marked INVALID, enforcing nothing
    exec(
        &mut conn,
        "UPDATE pg_index SET indisvalid = false WHERE indexrelid = 'idx_incidents_one_open_per_alert'::regclass",
    )
    .await;
    exec(&mut conn, baseline_schema_sql()).await;
    let valid = text(
        &mut conn,
        "SELECT x.indisvalid::text AS text FROM pg_index x WHERE x.indexrelid = 'idx_incidents_one_open_per_alert'::regclass",
    )
    .await;
    assert_eq!(
        valid, "true",
        "the start-up script drops the invalid index and builds it again"
    );
    check_against_the_oracle(&mut conn, &rows).await;
    drop_database(&name, &admin_url).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_previous_release_keeps_writing_the_table_after_the_migration() {
    // the previous release inserts incidents with no key and no knowledge of the new columns: the index does not cover
    // them, so it never refuses them (the expand step of 202.7: the new constraint only binds the new writer)
    let _ = NEEDS_DATABASE;
    let rows = dataset();
    let (url, name, admin_url) = empty_database().await;
    let mut conn = AsyncPgConnection::establish(&url).await.unwrap();
    exec(&mut conn, &baseline_before()).await;
    exec(&mut conn, &insert_sql(&rows)).await;
    exec(&mut conn, baseline_schema_sql()).await;
    for n in 0..3 {
        exec(
            &mut conn,
            &format!(
                "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, metadata_json) \
                 VALUES (gen_random_uuid(), '{CLUSTER}', '{}', 'old release {n}', 'MetricAlert', 'Warning', false, NOW(), '{}')",
                server(1),
                rule_meta(R1, Some("aaaa")).replace('\'', "''")
            ),
        )
        .await;
    }
    let open_keyless = text(&mut conn, "SELECT count(*)::text AS text FROM incidents WHERE alert_key IS NULL AND title LIKE 'old release %'").await;
    assert_eq!(open_keyless, "3");
    drop_database(&name, &admin_url).await;
}

/// A database in the shape BEFORE E-INC with `total` MetricAlert incidents of the previous release, the first `open`
/// of them open (ten keys: ten servers, the dimension following the server), the rest closed.
async fn database_with_incidents(open: u32, total: u32) -> (AsyncPgConnection, String, String) {
    let (url, name, admin_url) = empty_database().await;
    let mut conn = AsyncPgConnection::establish(&url).await.unwrap();
    exec(&mut conn, &baseline_before()).await;
    exec(
        &mut conn,
        &format!(
            "INSERT INTO app_users (id, email, password, name) VALUES ('{OWNER}', 'a@einc.test', 'x', 'a'); \
             INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{CLUSTER}', '{OWNER}', 'c', 120); \
             INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, ended_at, \
                                    metadata_json) \
             SELECT gen_random_uuid(), '{CLUSTER}', ('00000000-0000-0000-0000-5e00' || lpad((g % 10)::text, 8, '0'))::uuid, \
                    't', 'MetricAlert', 'Warning', false, NOW() - make_interval(secs => g), \
                    CASE WHEN g > {open} THEN NOW() ELSE NULL END, \
                    json_build_object('rule_id', '{R1}', 'metric_key', 'cpu.total', 'avg_value', 91.5, 'threshold', 80, \
                                      'dim_hash', 'd' || (g % 5))::text \
             FROM generate_series(1, {total}) g"
        ),
    )
    .await;
    (conn, name, admin_url)
}

/// (the one-open index exists, keyed rows, open rows) of the table.
async fn index_keys_open(conn: &mut AsyncPgConnection) -> String {
    text(
        conn,
        "SELECT (SELECT count(*) FROM pg_indexes WHERE indexname = 'idx_incidents_one_open_per_alert')::text || ' ' \
         || count(alert_key)::text || ' ' || count(*) FILTER (WHERE ended_at IS NULL)::text AS text FROM incidents",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_start_up_builds_the_index_itself_up_to_two_thousand_open_incidents_and_refuses_above()
{
    // F-2 of the E-INC QA review (the threshold was 10 000 until E-INC-3, QF-3): the plain start-up form holds
    // `incidents` for a time that grows with the OPEN incidents and the size of the table (the E-INC-2 QA lab: 12.8 s
    // at 2 000 open on 500 000 rows, 37.6 s at 9 999), so above 2 000 of them it does nothing but warn (and name the
    // owner-run script) and the service starts without the index. The edges: exactly 2 000 open is built inline,
    // 2 001 is refused; CLOSED incidents do not count (2 001 rows of which one is closed are 2 000 open).
    let _ = NEEDS_DATABASE;
    for (open, total, inline) in [
        (2_000, 2_000, true),
        (2_001, 2_001, false),
        (2_000, 2_001, true),
    ] {
        let (mut conn, name, admin_url) = database_with_incidents(open, total).await;
        exec(&mut conn, baseline_schema_sql()).await;
        let got = index_keys_open(&mut conn).await;
        if inline {
            assert_eq!(
                got, "1 2000 10",
                "{open} open of {total}: the index is built, ten keys remain open"
            );
        } else {
            assert_eq!(
                got, "0 0 2001",
                "{open} open of {total}: no index, nothing keyed, nothing closed: the block did nothing"
            );
            // the columns are there (the evaluator writes them), and a second start refuses again, changing nothing
            let columns = text(&mut conn, "SELECT count(*)::text AS text FROM information_schema.columns WHERE table_name = 'incidents' AND column_name IN ('alert_key', 'last_notified_at', 'repeat_count')").await;
            assert_eq!(columns, "3");
            exec(&mut conn, baseline_schema_sql()).await;
            assert_eq!(index_keys_open(&mut conn).await, "0 0 2001");
            // the owner-run script is the way out: statement by statement, outside a transaction
            for statement in statements(UP_SCRIPT) {
                exec(&mut conn, &statement).await;
            }
            assert_eq!(index_keys_open(&mut conn).await, "1 2001 10");
            // and the start-up that follows finds the index and changes nothing
            let before = outcome(&mut conn).await;
            exec(&mut conn, baseline_schema_sql()).await;
            assert_eq!(outcome(&mut conn).await, before);
        }
        drop_database(&name, &admin_url).await;
    }
}

#[test]
fn the_threshold_of_the_block_and_the_script_name_of_the_warning_are_the_ones_documented() {
    let block = the_block();
    assert!(
        block.contains("IF open_now > 2000 THEN"),
        "the block refuses above 2 000 open incidents"
    );
    assert!(
        block.contains("run sql/incident-one-open-up-concurrently.sql"),
        "the warning names the owner-run script (by the name it had when the baseline was the start-up script: frozen text)"
    );
    // VEZHA-29 S-RAW-1: the file moved into the directory of its migration; the backend's warning prints the real path
    assert!(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(
                "migrations/business/00000000000008_incident_one_open/runbook-up-concurrently.sql"
            )
            .exists()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn one_incident_with_a_dimension_too_long_to_index_no_longer_stops_the_index_for_good() {
    // F-8 of the E-INC QA review: an open incident whose `dim_hash` is an incompressible 2.7 kB failed the unique index
    // (54000), the block's handler turned it into a WARNING and rolled the WHOLE block back at every start for the life
    // of the table. Now it is not keyed (like a row with damaged metadata): the index builds, and the row stays open
    // and keyless for the resolve path to close.
    let _ = NEEDS_DATABASE;
    let (mut conn, name, admin_url) = database_with_incidents(20, 20).await;
    exec(
        &mut conn,
        &format!(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, metadata_json) \
             SELECT gen_random_uuid(), '{CLUSTER}', '{}', 'poison', 'MetricAlert', 'Warning', false, NOW(), \
                    json_build_object('rule_id', '{R2}', 'dim_hash', (SELECT string_agg(md5(i::text), '') FROM generate_series(1, 600) i))::text",
            server(9)
        ),
    )
    .await;
    for _ in 0..3 {
        exec(&mut conn, baseline_schema_sql()).await;
    }
    let state = text(
        &mut conn,
        "SELECT (SELECT count(*) FROM pg_indexes WHERE indexname = 'idx_incidents_one_open_per_alert')::text || ' ' \
         || (SELECT alert_key IS NULL FROM incidents WHERE title = 'poison')::text || ' ' \
         || (SELECT ended_at IS NULL FROM incidents WHERE title = 'poison')::text AS text",
    )
    .await;
    assert_eq!(
        state, "1 true true",
        "indexed; the poisonous row is open and keyless"
    );
    drop_database(&name, &admin_url).await;
}

/// The seven incidents of the QF-4 test: (n, server, severity, hours ago, repeat_count, threshold, keyed).
const QF4_ROWS: [(u32, u32, &str, i64, i32, i32, bool); 7] = [
    // one key: the older keyed incident has 5 repeats, the newer keyed duplicate 2 and is Critical (threshold 95)
    (1, 1, "Warning", 3, 5, 80, true),
    (2, 1, "Critical", 2, 2, 95, true),
    // a key whose duplicate never repeated: it still counts for the one notice that opened it
    (3, 2, "Warning", 3, 0, 80, true),
    (4, 2, "Warning", 2, 0, 80, true),
    // a survivor with 5 repeats and two legacy (keyless) duplicates: one each, as before
    (5, 3, "Warning", 5, 5, 80, true),
    (6, 3, "Warning", 2, 0, 80, false),
    (7, 3, "Warning", 1, 0, 80, false),
];

fn qf4_insert() -> String {
    let mut sql = format!(
        "INSERT INTO app_users (id, email, password, name) VALUES ('{OWNER}', 'a@einc.test', 'x', 'a'); \
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
         VALUES ('{CLUSTER}', '{OWNER}', 'c', 120);"
    );
    for (n, srv, severity, hours, repeats, threshold, keyed) in QF4_ROWS {
        let at = format!("\"threshold\":{threshold}");
        let metadata = rule_meta(R1, Some("default")).replace("\"threshold\":80", &at);
        let key = if keyed {
            format!("'rule:{R1}:default'")
        } else {
            "NULL".to_string()
        };
        sql.push_str(&format!(
            " INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, \
             metadata_json, alert_key, repeat_count) VALUES ('{}', '{CLUSTER}', '{}', 't{n}', 'MetricAlert', \
             '{severity}', false, NOW() - interval '{hours} hours', '{metadata}', {key}, {repeats});",
            id(n),
            server(srv)
        ));
    }
    sql
}

/// Per incident: its repeat counter, whether it is open, its severity and the threshold its metadata carries.
async fn qf4_state(conn: &mut AsyncPgConnection) -> String {
    text(
        conn,
        "SELECT string_agg(right(id::text, 2) || ' rep=' || repeat_count || ' open=' || (ended_at IS NULL)::text \
         || ' sev=' || severity || ' thr=' || coalesce(metadata_json::jsonb ->> 'threshold', '-'), \
         E'\\n' ORDER BY id) AS text FROM incidents",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_collapse_adds_the_repeats_of_the_duplicates_to_the_survivors_own_and_carries_the_critical_threshold()
 {
    // E-INC-3 (QF-4): the survivor of a key used to END with `repeat_count = (number of duplicates)`, whatever it and
    // they had counted before (an older keyed incident with 5 repeats and a keyed duplicate with 2 ended with 1). The
    // survivor now ADDS the repeats of the closed ones to its own, each duplicate counting for its own `repeat_count`
    // and for at least one (the notice that opened it: a legacy duplicate has none counted, and counts one, as before).
    // When a Critical duplicate raises the survivor, the survivor also carries that duplicate's metadata, so the
    // threshold the closing words compare is the Critical one (QF-5). Both forms (the start-up block and the owner-run
    // script) end alike, and a second run changes nothing.
    let _ = NEEDS_DATABASE;
    let expected = [
        "01 rep=7 open=true sev=Critical thr=95",
        "02 rep=2 open=false sev=Critical thr=95",
        "03 rep=1 open=true sev=Warning thr=80",
        "04 rep=0 open=false sev=Warning thr=80",
        "05 rep=7 open=true sev=Warning thr=80",
        "06 rep=0 open=false sev=Warning thr=80",
        "07 rep=0 open=false sev=Warning thr=80",
    ]
    .join("\n");
    for owner_run in [false, true] {
        let (url, name, admin_url) = empty_database().await;
        let mut conn = AsyncPgConnection::establish(&url).await.unwrap();
        exec(&mut conn, baseline_schema_sql()).await;
        exec(&mut conn, "DROP INDEX idx_incidents_one_open_per_alert").await;
        exec(&mut conn, &qf4_insert()).await;
        for _ in 0..2 {
            if owner_run {
                for statement in statements(UP_SCRIPT) {
                    exec(&mut conn, &statement).await;
                }
            } else {
                exec(&mut conn, baseline_schema_sql()).await;
            }
            assert_eq!(
                qf4_state(&mut conn).await,
                expected,
                "owner-run script: {owner_run}"
            );
        }
        drop_database(&name, &admin_url).await;
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// E-INC-5 (F-2 of the E-INC-4 QA review): keyless STRAGGLERS an older release writes after the index is built
// ---------------------------------------------------------------------------------------------------------------------

/// One incident of the straggler tests: (n, server, severity, hours ago, repeat_count, threshold, keyed, note, acked).
type F2Row = (
    u32,
    u32,
    &'static str,
    i64,
    i32,
    i32,
    bool,
    &'static str,
    bool,
);

/// The incidents of the straggler tests.
/// Server 1: the KEYED incident (n=1: 3 repeats, a note only its metadata carries, acknowledged) and two keyless
/// stragglers of the same condition, one OLDER than it (n=2) and one newer and Critical (n=3, 2 repeats, threshold 95).
/// Server 2: a straggler of a condition that has no keyed incident (n=4). Server 3: two stragglers of another new
/// condition, the older Warning (n=5) and a newer Critical one (n=6). Server 4: an incident that is no metric alert
/// (n=8).
const F2_ROWS: [F2Row; 7] = [
    (1, 1, "Warning", 3, 3, 80, true, "keyed", true),
    (2, 1, "Warning", 5, 0, 80, false, "", false),
    (3, 1, "Critical", 2, 2, 95, false, "", false),
    (4, 2, "Warning", 1, 0, 80, false, "", false),
    (5, 3, "Warning", 4, 0, 80, false, "", false),
    (6, 3, "Critical", 1, 0, 95, false, "", false),
    (8, 4, "Warning", 1, 0, 80, false, "", false),
];

fn f2_insert() -> String {
    let mut sql = format!(
        "INSERT INTO app_users (id, email, password, name) VALUES ('{OWNER}', 'a@einc.test', 'x', 'a'); \
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
         VALUES ('{CLUSTER}', '{OWNER}', 'c', 120);"
    );
    for (n, srv, severity, hours, repeats, threshold, keyed, note, acked) in F2_ROWS {
        let metadata = if n == 8 {
            "NULL".to_string()
        } else {
            let at = format!("\"threshold\":{threshold}");
            let mut meta = rule_meta(R1, Some("default")).replace("\"threshold\":80", &at);
            if !note.is_empty() {
                meta = meta.replace('}', &format!(",\"note\":\"{note}\"}}"));
            }
            format!("'{meta}'")
        };
        let kind = if n == 8 { "Maintenance" } else { "MetricAlert" };
        let key = if keyed {
            format!("'rule:{R1}:default'")
        } else {
            "NULL".to_string()
        };
        let (ack_at, ack_by) = if acked {
            (
                "NOW() - interval '1 hour'".to_string(),
                format!("'{}'", id(1001)),
            )
        } else {
            ("NULL".to_string(), "NULL".to_string())
        };
        sql.push_str(&format!(
            " INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, \
             metadata_json, alert_key, repeat_count, acknowledged_at, acknowledged_by) \
             VALUES ('{}', '{CLUSTER}', '{}', 't{n}', '{kind}', '{severity}', false, \
             NOW() - interval '{hours} hours', {metadata}, {key}, {repeats}, {ack_at}, {ack_by});",
            id(n),
            server(srv)
        ));
    }
    sql
}

/// Per incident: its key, counter, open flag, severity, title, the threshold and the note its metadata carries, who
/// acknowledged it, its `Superseded` / `SeverityRaised` events; and whether it has a last notice.
async fn f2_state(conn: &mut AsyncPgConnection) -> String {
    text(
        conn,
        "SELECT string_agg(right(i.id::text, 2) || ' key=' || coalesce(i.alert_key, '-') || ' rep=' || i.repeat_count \
         || ' open=' || (i.ended_at IS NULL)::text || ' sev=' || i.severity || ' title=' || i.title \
         || ' thr=' || coalesce(i.metadata_json::jsonb ->> 'threshold', '-') \
         || ' note=' || coalesce(i.metadata_json::jsonb ->> 'note', '-') \
         || ' ack=' || coalesce(right(i.acknowledged_by::text, 4), '-') \
         || ' ev=' || (SELECT count(*) FILTER (WHERE e.event_type = 'Superseded')::text || '/' \
                       || count(*) FILTER (WHERE e.event_type = 'SeverityRaised')::text \
                       FROM incident_events e WHERE e.incident_id = i.id) \
         || ' notified=' || (i.last_notified_at IS NOT NULL)::text, E'\\n' ORDER BY i.id) AS text FROM incidents i",
    )
    .await
}

/// What the straggler rows end as, whichever form ran.
fn f2_expected() -> String {
    let k = format!("rule:{R1}:default");
    [
        // the KEYED incident survives although a straggler is older than it: it adds the repeats of the two (1 + 2) to
        // its 3, keeps its own metadata (the note) and takes only the threshold of the Critical one; the Critical
        // straggler's acknowledgement rules (none) clear the Warning's
        format!("01 key={k} rep=6 open=true sev=Critical title=t3 thr=95 note=keyed ack=- ev=0/1 notified=true"),
        // the closed duplicates carry the key they were closed under, as every collapse of this migration left them
        format!("02 key={k} rep=0 open=false sev=Warning title=t2 thr=80 note=- ack=- ev=1/0 notified=false"),
        format!("03 key={k} rep=2 open=false sev=Critical title=t3 thr=95 note=- ack=- ev=1/0 notified=false"),
        // a condition with no keyed incident is keyed
        format!("04 key={k} rep=0 open=true sev=Warning title=t4 thr=80 note=- ack=- ev=0/0 notified=true"),
        // two stragglers of one new condition: the OLDEST survives (as it always did), carrying the Critical one
        format!("05 key={k} rep=1 open=true sev=Critical title=t6 thr=95 note=- ack=- ev=0/1 notified=true"),
        format!("06 key={k} rep=0 open=false sev=Critical title=t6 thr=95 note=- ack=- ev=1/0 notified=false"),
        // not a metric alert: untouched
        "08 key=- rep=0 open=true sev=Warning title=t8 thr=- note=- ack=- ev=0/0 notified=false".to_string(),
    ]
    .join("\n")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_stragglers_of_an_older_release_collapse_into_the_keyed_survivor_in_both_forms() {
    // F-2 of the E-INC-4 QA review. After the index is built an older release can still write KEYLESS incidents. The
    // owner-run script, run again, stopped at its keying UPDATE (`duplicate key value violates unique constraint
    // "idx_incidents_one_open_per_alert"`, rc 3, nothing keyed). Now the collapse comes BEFORE the keying and its
    // survivor is the incident that already has the key. (A) the owner-run script on a database whose index is built
    // (the case of the finding); (B) the start-up form on the same data with the index absent. Both end in the SAME
    // state, whose rows are written out above, and a second run changes nothing.
    let _ = NEEDS_DATABASE;
    let expected = f2_expected();
    for owner_run in [true, false] {
        let (url, name, admin_url) = empty_database().await;
        let mut conn = AsyncPgConnection::establish(&url).await.unwrap();
        exec(&mut conn, baseline_schema_sql()).await;
        if !owner_run {
            exec(&mut conn, "DROP INDEX idx_incidents_one_open_per_alert").await;
        }
        exec(&mut conn, &f2_insert()).await;
        for _ in 0..2 {
            if owner_run {
                for statement in statements(UP_SCRIPT) {
                    exec(&mut conn, &statement).await;
                }
            } else {
                exec(&mut conn, baseline_schema_sql()).await;
            }
            assert_eq!(
                f2_state(&mut conn).await,
                expected,
                "owner-run script: {owner_run}"
            );
        }
        let valid = "SELECT count(*)::text AS text FROM pg_index x JOIN pg_class c ON c.oid = x.indexrelid \
                     WHERE c.relname = 'idx_incidents_one_open_per_alert' AND x.indisvalid";
        assert_eq!(
            text(&mut conn, valid).await,
            "1",
            "the unique index is built and valid, owner-run script: {owner_run}"
        );
        drop_database(&name, &admin_url).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_keyless_straggler_alone_is_keyed_and_a_keyed_incident_with_no_duplicate_is_left_as_it_was()
 {
    // the other edges of the re-run: a straggler of a condition with nothing keyed is keyed, not closed; a keyed
    // incident with no straggler is not touched at all (its counter, severity and metadata are the ones it had)
    let _ = NEEDS_DATABASE;
    let (url, name, admin_url) = empty_database().await;
    let mut conn = AsyncPgConnection::establish(&url).await.unwrap();
    exec(&mut conn, baseline_schema_sql()).await;
    let mut sql = f2_insert();
    // keep only server 1's keyed incident (n=1) and the straggler of server 2 (n=4)
    sql.push_str(&format!(
        " DELETE FROM incidents WHERE id NOT IN ('{}', '{}');",
        id(1),
        id(4)
    ));
    exec(&mut conn, &sql).await;
    for statement in statements(UP_SCRIPT) {
        exec(&mut conn, &statement).await;
    }
    let k = format!("rule:{R1}:default");
    assert_eq!(
        f2_state(&mut conn).await,
        [
            format!("01 key={k} rep=3 open=true sev=Warning title=t1 thr=80 note=keyed ack=1001 ev=0/0 notified=true"),
            format!("04 key={k} rep=0 open=true sev=Warning title=t4 thr=80 note=- ack=- ev=0/0 notified=true"),
        ]
        .join("\n")
    );
    drop_database(&name, &admin_url).await;
}

// ---------------------------------------------------------------------------------------------------------------------
// VEZHA-208 E-INC-7 (F-QA6-2, F-QA6-5): the previous release keeps writing keyless duplicates while the owner-run script
// runs, and the check of the index looks for it where the table is
// ---------------------------------------------------------------------------------------------------------------------

const E7_RULE: &str = "e7000000-0000-4000-8000-0000000000a1";
const E7_KEY: &str = "rule:e7000000-0000-4000-8000-0000000000a1:default";

/// A database with the schema of this release, the one-open index removed (the state before the script), and two OPEN
/// KEYLESS duplicates of one condition (`a0` older than `a1`): the first collapse closes `a1`.
async fn e7_database() -> (AsyncPgConnection, String, String, String) {
    let (url, name, admin_url) = empty_database().await;
    let mut conn = AsyncPgConnection::establish(&url).await.unwrap();
    exec(&mut conn, baseline_schema_sql()).await;
    exec(&mut conn, "DROP INDEX idx_incidents_one_open_per_alert").await;
    let mut sql = format!(
        "INSERT INTO app_users (id, email, password, name) VALUES ('{OWNER}', 'a@e7.test', 'x', 'a'); \
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{CLUSTER}', '{OWNER}', 'c', 120);"
    );
    for (n, hours) in [(1, 3), (2, 2)] {
        sql.push_str(&format!(
            " INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, \
             metadata_json) VALUES ('{}', '{CLUSTER}', '{}', 'a{}', 'MetricAlert', 'Warning', false, \
             NOW() - interval '{hours} hours', '{}');",
            id(n),
            server(1),
            n - 1,
            rule_meta(E7_RULE, Some("default"))
        ));
    }
    exec(&mut conn, &sql).await;
    (conn, url, name, admin_url)
}

/// The previous release as a writer that is always one step behind the script: every time a statement CLOSES an open
/// incident (the collapse does), `budget` times in all, a fresh KEYLESS open duplicate of the same condition is
/// inserted. The statement that closed the row does not see it (it is written after that statement's snapshot), the
/// next one does: exactly the incident the previous release opens after the snapshot of the collapse, but
/// deterministic, with no timing. (A trigger of the test's own database; nothing else in it is touched.)
async fn e7_install_writer(conn: &mut AsyncPgConnection, budget: i32) {
    exec(
        conn,
        &format!(
            "CREATE TABLE e7_budget (n INT NOT NULL); INSERT INTO e7_budget VALUES ({budget}); \
             CREATE FUNCTION e7_straggler() RETURNS trigger LANGUAGE plpgsql AS $f$ \
             BEGIN \
               IF (SELECT n FROM e7_budget) > 0 THEN \
                 UPDATE e7_budget SET n = n - 1; \
                 INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, \
                                        metadata_json) \
                 VALUES (gen_random_uuid(), NEW.cluster_id, NEW.server_id, 'straggler', 'MetricAlert', 'Warning', \
                         false, NOW(), NEW.metadata_json); \
               END IF; \
               RETURN NULL; \
             END $f$; \
             CREATE TRIGGER e7_straggler AFTER UPDATE ON incidents FOR EACH ROW \
             WHEN (OLD.ended_at IS NULL AND NEW.ended_at IS NOT NULL) EXECUTE FUNCTION e7_straggler();"
        ),
    )
    .await;
}

/// What `psql -v ON_ERROR_STOP=1 -f` does with the owner-run script, for the few meta-commands the script uses (`\if`,
/// `\else`, `\endif`, `\gset` of `the_keys_collide`, `\echo`): the statements run one at a time, the first error ends
/// the run. Returns the `\echo` lines, or the error text. It is the way the passes are exercised where no `psql` is
/// installed; the test that needs the real client runs the same scenarios through it.
async fn e7_run_like_psql(
    conn: &mut AsyncPgConnection,
    script: &str,
) -> Result<Vec<String>, String> {
    let mut echoes = Vec::new();
    // per open `\if`: (the branch is taken, the enclosing code is taken, the condition the `\if` read)
    let mut open: Vec<(bool, bool, bool)> = Vec::new();
    let (mut collide, mut columns_missing) = (false, false);
    let mut buffer = String::new();
    for line in script.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("--") {
            continue;
        }
        let active = open.last().is_none_or(|&(taken, _, _)| taken);
        if let Some(condition) = trimmed.strip_prefix("\\if ") {
            // E-INC-8: `\if true` is the gate of the first lines (an older psql stops there), `:the_columns_are_missing` guards
            // the three `ALTER TABLE`s, `:the_keys_collide` the retry passes
            let read = match condition.trim() {
                "true" => true,
                ":the_columns_are_missing" => columns_missing,
                ":the_keys_collide" => collide,
                other => panic!("an `\\if` this emulation does not know: {other}"),
            };
            open.push((active && read, active, read));
        } else if trimmed == "\\else" {
            let (_, enclosing, condition) = open.pop().expect("an `\\else` with no `\\if`");
            open.push((enclosing && !condition, enclosing, condition));
        } else if trimmed == "\\endif" {
            open.pop().expect("an `\\endif` with no `\\if`");
        } else if !active {
            continue;
        } else if let Some(message) = trimmed.strip_prefix("\\echo ") {
            // (the note of the first lines about psql 10 is not a repeated pass: the tests count the passes)
            if !message.starts_with("E-INC-8:") {
                echoes.push(message.to_string());
            }
        } else if trimmed == "\\set ON_ERROR_STOP on" {
            // the emulation stops at the first error, always
        } else if trimmed == "\\gset" {
            let query = std::mem::take(&mut buffer);
            let variable = if query.contains("the_columns_are_missing") {
                "the_columns_are_missing"
            } else {
                "the_keys_collide"
            };
            let answer = text(
                conn,
                &format!("SELECT {variable}::text AS text FROM ({query}) q"),
            )
            .await;
            match variable {
                "the_columns_are_missing" => columns_missing = answer == "true",
                _ => collide = answer == "true",
            }
        } else if trimmed.starts_with('\\') {
            panic!("a meta-command this emulation does not know: {trimmed}");
        } else {
            buffer.push_str(line);
            buffer.push('\n');
            if trimmed.ends_with(';') {
                let sql = std::mem::take(&mut buffer);
                conn.batch_execute(&sql).await.map_err(|e| e.to_string())?;
            }
        }
    }
    assert!(open.is_empty() && buffer.trim().is_empty());
    Ok(echoes)
}

/// The real client, when there is one: `psql -X -q -v ON_ERROR_STOP=1 -f -` with the script on its standard input and
/// the URL as the database; (exit code, standard output, standard error). `PGOPTIONS` is set when given. `None` when no
/// `psql` is installed (`VEZHA_TEST_PSQL` names another one): the scenario then says so and ends.
fn e7_psql(url: &str, script: &str, pgoptions: Option<&str>) -> Option<(i32, String, String)> {
    e7_psql_with(url, script, pgoptions, true)
}

/// As `e7_psql`; `stop_on_error` false is a run WITHOUT `-v ON_ERROR_STOP=1` (psql goes on after an error: the owner's
/// mistake the script is written to survive: nothing is built behind a failure).
fn e7_psql_with(
    url: &str,
    script: &str,
    pgoptions: Option<&str>,
    stop_on_error: bool,
) -> Option<(i32, String, String)> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let program = std::env::var("VEZHA_TEST_PSQL").unwrap_or_else(|_| "psql".to_string());
    let mut command = Command::new(&program);
    command.args(["-X", "-q"]);
    if stop_on_error {
        command.args(["-v", "ON_ERROR_STOP=1"]);
    }
    command
        .args(["-f", "-", url])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(options) = pgoptions {
        command.env("PGOPTIONS", options);
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!(
                "E-INC-7: no `{program}` in the PATH: the real-client scenario is SKIPPED (VEZHA_TEST_PSQL names one)"
            );
            return None;
        }
        Err(e) => panic!("`{program}`: {e}"),
    };
    let mut stdin = child.stdin.take().expect("a piped stdin");
    let body = script.to_string();
    let writer = std::thread::spawn(move || stdin.write_all(body.as_bytes()));
    let output = child.wait_with_output().expect("psql ends");
    writer.join().unwrap().expect("the script reaches psql");
    Some((
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}

const E7_INDEX: &str = "SELECT count(*)::text AS text FROM pg_class WHERE relname = 'idx_incidents_one_open_per_alert'";
const E7_VALID: &str = "SELECT count(*)::text AS text FROM pg_index x JOIN pg_class c ON c.oid = x.indexrelid \
                        WHERE c.relname = 'idx_incidents_one_open_per_alert' AND x.indisvalid";

/// The end state of the key under test: open rows of the key, the survivor's repeats, the closed rows and their
/// `Superseded` events.
async fn e7_state(conn: &mut AsyncPgConnection) -> String {
    text(
        conn,
        &format!(
            "SELECT (SELECT count(*) FROM incidents WHERE ended_at IS NULL AND alert_key = '{E7_KEY}')::text \
             || ' open, survivor ' || (SELECT title || ' rep=' || repeat_count FROM incidents \
                                       WHERE ended_at IS NULL AND alert_key = '{E7_KEY}') \
             || ', closed ' || (SELECT count(*) FROM incidents WHERE ended_at IS NOT NULL)::text \
             || ', events ' || (SELECT count(*) FROM incident_events WHERE event_type = 'Superseded')::text AS text"
        ),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn e_inc_7_a_duplicate_the_previous_release_opens_after_each_collapse_is_folded_by_the_next_pass()
 {
    // F-QA6-2. The previous release writes a keyless duplicate after the snapshot of the collapse, once (budget 1) or
    // after each of the first two passes (2): the keying keys it as a second open row of the key, the script SEES it
    // (the check after the keying), prints one line per repeated pass, collapses and keys again, and builds only when
    // no key is held twice: the run ends 0, the index is valid, one incident is open for the key and every straggler is
    // closed as a duplicate of it, the survivor counting each (repeats 1 + budget: a1 and each straggler count one).
    let _ = NEEDS_DATABASE;
    for budget in [0, 1, 2] {
        let (mut conn, _url, name, admin_url) = e7_database().await;
        e7_install_writer(&mut conn, budget).await;
        let echoes = e7_run_like_psql(&mut conn, UP_SCRIPT)
            .await
            .unwrap_or_else(|e| panic!("budget {budget}: the script ends with an error: {e}"));
        assert_eq!(
            echoes.len(),
            budget as usize,
            "one line per repeated pass: {echoes:?}"
        );
        // E-INC-8 (F-QA7-5, QA plant M3: the second line said `pass 1 of 3`): the NUMBERS of the lines, in order
        for (i, line) in echoes.iter().enumerate() {
            assert!(
                line.starts_with(&format!("E-INC-7 pass {} of 3:", i + 1)),
                "the line of the repeated pass {} says so: {line}",
                i + 1
            );
        }
        assert_eq!(
            text(&mut conn, E7_VALID).await,
            "1",
            "budget {budget}: valid index"
        );
        assert_eq!(
            e7_state(&mut conn).await,
            format!(
                "1 open, survivor a0 rep={}, closed {}, events {}",
                1 + budget,
                1 + budget,
                1 + budget
            ),
            "budget {budget}"
        );
        drop_database(&name, &admin_url).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn e_inc_7_a_previous_release_that_wins_every_pass_ends_the_script_with_the_order_of_operations_and_no_index()
 {
    // F-QA6-2. A writer that is one step behind on EVERY pass (budget 3 and more): after the third pass a key is still
    // held twice. The script must not send the build (no INVALID index is left behind, which was the first run of the
    // QA's 9 of 9), must end with an error that names the order of operations, and a re-run with the previous release
    // stopped (the budget spent) ends clean on the same database.
    let _ = NEEDS_DATABASE;
    for budget in [3, 4] {
        let (mut conn, _url, name, admin_url) = e7_database().await;
        e7_install_writer(&mut conn, budget).await;
        let failure = e7_run_like_psql(&mut conn, UP_SCRIPT)
            .await
            .expect_err("a key is still held twice after three passes: the script fails");
        assert!(
            failure.contains(
                "ORDER OF OPERATIONS: stop the evaluator of the previous release first, run this script again, then start the new release"
            ) && failure.contains("was NOT built"),
            "budget {budget}: the message names the order of operations: {failure}"
        );
        assert_eq!(
            text(&mut conn, E7_INDEX).await,
            "0",
            "budget {budget}: nothing was built, so no INVALID index is left behind"
        );
        // the previous release is stopped now (what is left of its budget is spent); the script again
        exec(&mut conn, "UPDATE e7_budget SET n = 0").await;
        let echoes = e7_run_like_psql(&mut conn, UP_SCRIPT)
            .await
            .unwrap_or_else(|e| panic!("budget {budget}: the re-run ends with an error: {e}"));
        assert!(
            echoes.len() <= 1,
            "the re-run folds the last straggler in at most one repeated pass: {echoes:?}"
        );
        assert_eq!(
            text(&mut conn, E7_VALID).await,
            "1",
            "budget {budget}: valid index after the re-run"
        );
        assert_eq!(
            text(
                &mut conn,
                &format!("SELECT count(*)::text AS text FROM incidents WHERE ended_at IS NULL AND alert_key = '{E7_KEY}'")
            )
            .await,
            "1",
            "budget {budget}: one open incident of the key"
        );
        drop_database(&name, &admin_url).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn e_inc_7_the_same_scenarios_in_the_real_psql_exit_0_and_3_and_say_so() {
    // The scenarios above through the real client with `-v ON_ERROR_STOP=1`: the exit codes the owner sees (0 and 3),
    // the `\echo` lines on the standard output, the message on the standard error, and no INVALID index after rc 3.
    let _ = NEEDS_DATABASE;
    for (budget, expected_code) in [(0, 0), (1, 0), (2, 0), (3, 3)] {
        let (mut conn, url, name, admin_url) = e7_database().await;
        e7_install_writer(&mut conn, budget).await;
        let Some((code, stdout, stderr)) = e7_psql(&url, UP_SCRIPT, None) else {
            drop_database(&name, &admin_url).await;
            return;
        };
        assert_eq!(code, expected_code, "budget {budget}: {stdout} {stderr}");
        assert_eq!(
            stdout.matches("E-INC-7 pass").count(),
            budget.min(2) as usize,
            "budget {budget}: one line per repeated pass: {stdout}"
        );
        if expected_code == 0 {
            assert_eq!(text(&mut conn, E7_VALID).await, "1", "budget {budget}");
            assert!(
                !stderr.contains("ERROR"),
                "budget {budget}: no error on the standard error (notices of IF NOT EXISTS are not): {stderr}"
            );
        } else {
            assert!(
                stderr.contains(
                    "ORDER OF OPERATIONS: stop the evaluator of the previous release first"
                ),
                "{stderr}"
            );
            assert_eq!(
                text(&mut conn, E7_INDEX).await,
                "0",
                "no INVALID index after rc 3"
            );
        }
        drop_database(&name, &admin_url).await;
    }
    // WITHOUT `-v ON_ERROR_STOP=1` (E-INC-8, 701.1, flipped from rc 0: the script sets ON_ERROR_STOP itself in its first
    // lines now, F-QA7-3, so a run without the flag stops at the failure and ends 3 as well). Whatever psql does after an
    // error, the build is not sent behind it (the `\else` branch), so no index of any kind exists afterwards; the message is
    // on the standard error all the same
    let (mut conn, url, name, admin_url) = e7_database().await;
    e7_install_writer(&mut conn, 3).await;
    if let Some((code, _, stderr)) = e7_psql_with(&url, UP_SCRIPT, None, false) {
        assert_eq!(code, 3, "psql without the flag ends 3 as well: {stderr}");
        assert!(stderr.contains("ORDER OF OPERATIONS"), "{stderr}");
        assert_eq!(
            text(&mut conn, E7_INDEX).await,
            "0",
            "no build behind a failure, with or without ON_ERROR_STOP"
        );
    }
    drop_database(&name, &admin_url).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn e_inc_7_an_invalid_index_that_was_there_before_the_run_is_not_dropped_by_the_script_and_ends_it_with_rc_3()
 {
    // The script drops nothing, not even an INVALID index it did not create: the N-2 check keeps rc 3 and the owner's
    // remedy (the statement of the header, by name) is the owner's. The same index object (its oid) is there after.
    let _ = NEEDS_DATABASE;
    let (mut conn, url, name, admin_url) = e7_database().await;
    exec(
        &mut conn,
        "CREATE UNIQUE INDEX CONCURRENTLY idx_incidents_one_open_per_alert ON incidents (cluster_id, server_id, alert_key) \
         WHERE ended_at IS NULL AND alert_key IS NOT NULL",
    )
    .await;
    exec(
        &mut conn,
        "UPDATE pg_index SET indisvalid = false WHERE indexrelid = 'idx_incidents_one_open_per_alert'::regclass",
    )
    .await;
    let oid = "SELECT 'idx_incidents_one_open_per_alert'::regclass::oid::text AS text";
    let before = text(&mut conn, oid).await;
    let failure = e7_run_like_psql(&mut conn, UP_SCRIPT)
        .await
        .expect_err("an INVALID index ends the script with an error");
    assert!(
        failure.contains("INVALID") && failure.contains("the owner must drop it"),
        "{failure}"
    );
    assert_eq!(
        text(&mut conn, oid).await,
        before,
        "the index is the one that was there"
    );
    assert_eq!(text(&mut conn, E7_VALID).await, "0");
    if let Some((code, _, stderr)) = e7_psql(&url, UP_SCRIPT, None) {
        assert_eq!(code, 3, "{stderr}");
        assert!(stderr.contains("INVALID"), "{stderr}");
        assert_eq!(
            text(&mut conn, oid).await,
            before,
            "and psql left it alone too"
        );
    }
    drop_database(&name, &admin_url).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn e_inc_7_the_index_check_finds_the_table_through_the_search_path_not_in_the_current_schema()
{
    // F-QA6-5. The tables are in `public`; the connection's search_path is `other, public` (`other` exists and is empty),
    // so `current_schema()` is `other`. The check used to ask for the index in `current_schema()` and failed a VALID one
    // with the INVALID message. It asks for the index on the table `incidents` as the other statements resolve it:
    // rc 0 on a valid index, rc 3 on an INVALID one and rc 3 with its OWN message on a missing one.
    let _ = NEEDS_DATABASE;
    let (mut conn, url, name, admin_url) = e7_database().await;
    exec(&mut conn, "CREATE SCHEMA other").await;
    exec(&mut conn, "SET search_path = other, public").await;
    assert_eq!(
        text(&mut conn, "SELECT current_schema() AS text").await,
        "other"
    );
    let all = statements(UP_SCRIPT);
    let check = all.last().expect("the check ends the script");
    e7_run_like_psql(&mut conn, UP_SCRIPT)
        .await
        .unwrap_or_else(|e| panic!("a valid index with `other, public` in the path: {e}"));
    assert_eq!(text(&mut conn, E7_VALID).await, "1");
    assert_eq!(
        text(
            &mut conn,
            &check.replace(" AS the_one_open_index_is_valid", "::text AS text")
        )
        .await,
        "1"
    );
    // INVALID: an error with the INVALID message
    exec(
        &mut conn,
        "UPDATE pg_index SET indisvalid = false WHERE indexrelid = 'idx_incidents_one_open_per_alert'::regclass",
    )
    .await;
    let invalid = conn
        .batch_execute(check)
        .await
        .expect_err("INVALID")
        .to_string();
    assert!(
        invalid.contains("is INVALID") && invalid.contains("the owner must drop it"),
        "{invalid}"
    );
    exec(
        &mut conn,
        "UPDATE pg_index SET indisvalid = true WHERE indexrelid = 'idx_incidents_one_open_per_alert'::regclass",
    )
    .await;
    if let Some((code, _, stderr)) = e7_psql(&url, UP_SCRIPT, Some("-c search_path=other,public")) {
        assert_eq!(
            code, 0,
            "the real client, path other,public, valid index: {stderr}"
        );
    }
    // missing: an error with its OWN message (not the INVALID one)
    exec(&mut conn, "DROP INDEX idx_incidents_one_open_per_alert").await;
    let missing = conn
        .batch_execute(check)
        .await
        .expect_err("missing")
        .to_string();
    assert!(
        missing.contains("does not exist on the table incidents")
            && !missing.contains("is INVALID"),
        "{missing}"
    );
    drop_database(&name, &admin_url).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn e_inc_7_the_check_of_the_keys_counts_what_the_index_counts_and_nothing_else() {
    // F-QA6-2, soundness of the retry: the check after the keying asks about EXACTLY the rows the unique index
    // constrains. The same key on two SERVERS is two conditions, and open keyed rows with NO server are never equal to one
    // another for a unique index (NULLs are distinct): neither is a collision, so the script runs ONE pass (no repeat
    // line) and builds the index. (A check that groups by the key alone, or counts the rows with no server, sends every
    // such installation round three passes and then into the failure.)
    let _ = NEEDS_DATABASE;
    let (mut conn, url, name, admin_url) = e7_database().await;
    let mut sql = String::new();
    for (n, srv) in [(11, Some(2)), (12, Some(3)), (13, None), (14, None)] {
        let server = srv.map_or("NULL".to_string(), |s| format!("'{}'", server(s)));
        sql.push_str(&format!(
            " INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, \
             metadata_json, alert_key) VALUES ('{}', '{CLUSTER}', {server}, 'k{n}', 'MetricAlert', 'Warning', false, \
             NOW() - interval '1 hour', '{}', '{E7_KEY}');",
            id(n),
            rule_meta(E7_RULE, Some("default"))
        ));
    }
    exec(&mut conn, &sql).await;
    let echoes = e7_run_like_psql(&mut conn, UP_SCRIPT)
        .await
        .unwrap_or_else(|e| panic!("the script ends with an error: {e}"));
    assert!(echoes.is_empty(), "no repeated pass: {echoes:?}");
    assert_eq!(text(&mut conn, E7_VALID).await, "1");
    // and the real client agrees, on a second copy
    let (mut other, url2, name2, admin2) = e7_database().await;
    exec(&mut other, &sql).await;
    if let Some((code, stdout, stderr)) = e7_psql(&url2, UP_SCRIPT, None) {
        assert_eq!(code, 0, "{stderr}");
        assert!(!stdout.contains("E-INC-7 pass"), "{stdout}");
    }
    let _ = url;
    drop_database(&name2, &admin2).await;
    drop_database(&name, &admin_url).await;
}

// ---------------------------------------------------------------------------
// E-INC-8 (F-QA7-2, F-QA7-3, F-QA7-4)
// ---------------------------------------------------------------------------

/// The first part of the owner-run script, up to its first collapse: the note, the stop, the gate, the check of the columns
/// and the three `ALTER TABLE`s that it guards.
fn script_prefix() -> String {
    let at = UP_SCRIPT
        .find("WITH parsed AS (")
        .expect("the first collapse");
    UP_SCRIPT[..at].to_string()
}

const E8_COLUMNS: &str = "SELECT count(*)::text AS text FROM information_schema.columns \
    WHERE table_name = 'incidents' AND column_name IN ('alert_key', 'last_notified_at', 'repeat_count')";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn e_inc_8_the_script_sends_the_alters_only_when_a_column_is_missing() {
    // F-QA7-2: `ALTER TABLE .. ADD COLUMN IF NOT EXISTS` needs an ACCESS EXCLUSIVE lock even when the column exists, so
    // the script asks the catalogue and sends the three ALTERs only when one is missing
    let _ = NEEDS_DATABASE;
    // (a) a database before E-INC: the columns are missing, and the first lines of the script add them
    let (url, name, admin_url) = empty_database().await;
    let mut conn = AsyncPgConnection::establish(&url).await.unwrap();
    exec(&mut conn, &baseline_before()).await;
    assert_eq!(text(&mut conn, E8_COLUMNS).await, "0");
    e7_run_like_psql(&mut conn, &script_prefix())
        .await
        .expect("the first lines run");
    assert_eq!(
        text(&mut conn, E8_COLUMNS).await,
        "3",
        "the three columns are added"
    );
    // (b) ONE column missing is enough to send them (the other two are no-ops)
    exec(&mut conn, "ALTER TABLE incidents DROP COLUMN repeat_count").await;
    assert_eq!(text(&mut conn, E8_COLUMNS).await, "2");
    e7_run_like_psql(&mut conn, &script_prefix())
        .await
        .expect("the first lines run");
    assert_eq!(
        text(&mut conn, E8_COLUMNS).await,
        "3",
        "the missing one is added"
    );
    // (c) with the three there, a session that has read the table and sits in its transaction (an ACCESS SHARE lock to
    // its end) does not stop the first lines: no ALTER is sent, so nothing waits. The lock timeout is only the way to see
    // that a request would not get the lock; nothing depends on its length
    let mut reader = AsyncPgConnection::establish(&url).await.unwrap();
    exec(&mut reader, "BEGIN").await;
    exec(&mut reader, "SELECT count(*) FROM incidents").await;
    exec(&mut conn, "SET lock_timeout = '300ms'").await;
    e7_run_like_psql(&mut conn, &script_prefix())
        .await
        .expect("no ALTER is sent, so nothing waits for the open reader");
    let refused = conn
        .batch_execute("ALTER TABLE incidents ADD COLUMN IF NOT EXISTS alert_key TEXT NULL")
        .await
        .expect_err("the ALTER itself would wait for the reader (why the script guards it)")
        .to_string();
    assert!(refused.contains("lock timeout"), "{refused}");
    exec(&mut reader, "ROLLBACK").await;
    drop(reader);
    drop(conn);
    drop_database(&name, &admin_url).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn e_inc_8_the_start_up_block_leaves_a_valid_index_alone_when_the_path_names_another_schema_first()
 {
    // F-QA7-4: the guard of the block asked for the index in `current_schema()`. With the tables and a VALID index in
    // `public` and `search_path = other, public` (an existing empty schema first) it said "no valid index", and at or below
    // 2 000 open incidents its unqualified `DROP INDEX IF EXISTS` resolved through the path to the VALID index of `public`
    // and dropped it before it built the same index again. The table decides now, and what the block drops is only an
    // INTERRUPTED index of that table, by its own name
    let _ = NEEDS_DATABASE;
    let (url, name, admin_url) = empty_database().await;
    let mut conn = AsyncPgConnection::establish(&url).await.unwrap();
    exec(&mut conn, baseline_schema_sql()).await;
    exec(&mut conn, "CREATE SCHEMA other").await;
    let oid = "SELECT 'public.idx_incidents_one_open_per_alert'::regclass::oid::text AS text";
    let before = text(&mut conn, oid).await;
    exec(&mut conn, "SET search_path = other, public").await;
    assert_eq!(
        text(&mut conn, "SELECT current_schema() AS text").await,
        "other"
    );
    // (the block alone: the whole script under that path would create its tables in `other`, where `CREATE TABLE IF NOT
    // EXISTS` finds none; the block names `incidents` and finds the table where the path says it is)
    exec(&mut conn, &the_block()).await; // the start-up block, on a table that has its index
    assert_eq!(
        text(&mut conn, oid).await,
        before,
        "the valid index is the same object after the block: it was not dropped and built again"
    );
    // an INTERRUPTED index of the table is replaced, whatever the path says, and an index of that NAME on another table of
    // another schema, which the path finds first, is nobody's business: the unqualified `DROP INDEX IF EXISTS` of the
    // block used to resolve to it
    exec(
        &mut conn,
        "CREATE TABLE other.t_other (a int); CREATE INDEX idx_incidents_one_open_per_alert ON other.t_other (a)",
    )
    .await;
    let foreign = "SELECT 'other.idx_incidents_one_open_per_alert'::regclass::oid::text AS text";
    let foreign_before = text(&mut conn, foreign).await;
    exec(
        &mut conn,
        "UPDATE pg_index SET indisvalid = false WHERE indexrelid = 'public.idx_incidents_one_open_per_alert'::regclass",
    )
    .await;
    exec(&mut conn, &the_block()).await;
    assert_ne!(
        text(&mut conn, oid).await,
        before,
        "an invalid index is dropped and built again"
    );
    assert_eq!(
        text(&mut conn, foreign).await,
        foreign_before,
        "the index of the same name on another table of another schema is still there, the same object"
    );
    assert_eq!(
        text(
            &mut conn,
            "SELECT x.indisvalid::text AS text FROM pg_index x \
             WHERE x.indexrelid = 'public.idx_incidents_one_open_per_alert'::regclass"
        )
        .await,
        "true"
    );
    drop(conn);
    drop_database(&name, &admin_url).await;
}
