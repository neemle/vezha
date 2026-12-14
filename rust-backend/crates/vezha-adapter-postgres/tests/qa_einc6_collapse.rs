//! VEZHA-208 E-INC-6, QA attack test (rulebook 701.4) on the single-pass collapse (F-QA5-2), in the owner-run script and
//! in the start-up block, on a real database. Database tier (`#[ignore]`d). The seeded table of the E-INC-5 QA
//! (`qa_einc5_collapse.rs`) gives every member of a condition its own instant, so no tie ever reaches a tie-break: the
//! three joins that replaced the LATERALs (`newest`, `acks`, the survivor's own metadata) are pinned here on rows that
//! TIE on the start time and on the acknowledgement time, against values written by hand (never by the statement).
//!
//! Nothing here waits or reads a duration; every instant is an absolute timestamp written by the test.
mod common;

use common::NEEDS_DATABASE;
use common::favorites_db::{baseline_schema_sql, url_for_database};
use diesel::QueryableByName;
use diesel::sql_types::Text;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;

const UP_SCRIPT: &str = include_str!(
    "../migrations/business/00000000000008_incident_one_open/runbook-up-concurrently.sql"
);
const CLUSTER: &str = "00000000-0000-0000-0000-0000000000c1";
const OWNER: &str = "00000000-0000-0000-0000-0000000000a1";
const RULE_X: &str = "e6000000-0000-4000-8000-0000000000a1";
const RULE_Y: &str = "e6000000-0000-4000-8000-0000000000b1";
const SERVER: &str = "00000000-0000-0000-0000-e6e600000001";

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

/// The statements of the owner-run script when no open key is held twice (`common::psql_script_code`): the comment
/// lines gone, the retry passes skipped, split at `;`.
fn statements(script: &str) -> Vec<String> {
    common::psql_script_code(script)
        .split(';')
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|s| !s.is_empty())
        .collect()
}

/// One open keyless incident of condition `rule` (default dimension): id suffix, severity, title, the minute offset of
/// its start from 2026-03-01 (a TIE is the same offset), the threshold and note of its metadata, repeats, and an
/// acknowledgement (the minute offset from 2026-01-01 and the person's last digit).
struct Member {
    rule: &'static str,
    id: &'static str,
    severity: &'static str,
    title: &'static str,
    start: i32,
    threshold: i32,
    repeats: i32,
    ack: Option<(i32, u8)>,
}

fn uuid_of(id: &str) -> String {
    format!("e6e6e6e6-0000-4000-8000-{id:0>12}")
}

fn person(digit: u8) -> String {
    format!("00000000-0000-0000-0000-00000000000{digit}")
}

fn members() -> Vec<Member> {
    let m = |rule, id, severity, title, start, threshold, repeats, ack| Member {
        rule,
        id,
        severity,
        title,
        start,
        threshold,
        repeats,
        ack,
    };
    vec![
        // condition X: two Warning rows that TIE as the oldest (the survivor is the lower id, a0), a Critical one that is
        // older than the newest Critical, and two Critical rows that TIE as the newest and as the latest acknowledged
        m(RULE_X, "a0", "Warning", "w-a0", 0, 70, 0, None),
        m(RULE_X, "a1", "Warning", "w-a1", 0, 71, 0, None),
        m(RULE_X, "c4", "Critical", "c-c4", 5, 94, 3, Some((60, 3))),
        m(RULE_X, "c2", "Critical", "c-c2", 10, 92, 0, Some((120, 1))),
        m(RULE_X, "c3", "Critical", "c-c3", 10, 93, 0, Some((120, 2))),
        // condition Y: no Critical; the oldest is not acknowledged, two Warning rows are acknowledged at the SAME instant
        m(RULE_Y, "d0", "Warning", "w-d0", 0, 60, 0, None),
        m(RULE_Y, "d2", "Warning", "w-d2", 3, 62, 0, Some((200, 5))),
        m(RULE_Y, "d1", "Warning", "w-d1", 4, 61, 0, Some((200, 4))),
    ]
}

fn insert(members: &[Member]) -> String {
    let mut sql = format!(
        "INSERT INTO app_users (id, email, password, name) VALUES ('{OWNER}', 'a@qa6.test', 'x', 'a'); \
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{CLUSTER}', '{OWNER}', 'c', 120);"
    );
    for m in members {
        let ack = m.ack.map_or("NULL, NULL".to_string(), |(minutes, who)| {
            format!(
                "TIMESTAMPTZ '2026-01-01 00:00:00+00' + interval '{minutes} minutes', '{}'",
                person(who)
            )
        });
        sql.push_str(&format!(
            " INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, \
             metadata_json, repeat_count, acknowledged_at, acknowledged_by) \
             VALUES ('{}', '{CLUSTER}', '{SERVER}', '{}', 'MetricAlert', '{}', false, \
             TIMESTAMPTZ '2026-03-01 00:00:00+00' + interval '{} minutes', \
             '{{\"rule_id\":\"{}\",\"dim_hash\":\"default\",\"threshold\":{},\"note\":\"{}\"}}', {}, {ack});",
            uuid_of(m.id),
            m.title,
            m.severity,
            m.start,
            m.rule,
            m.threshold,
            m.id,
            m.repeats,
        ));
    }
    sql
}

/// What one survivor looks like: severity, title, note and threshold of its metadata, repeats, the person who
/// acknowledged it (last digit) and when (minute offset from 2026-01-01), the `Superseded` and `SeverityRaised` events.
async fn survivor(conn: &mut AsyncPgConnection, id: &str) -> String {
    text(
        conn,
        &format!(
            "SELECT i.severity || ' title=' || i.title || ' note=' || coalesce(i.metadata_json::jsonb ->> 'note', '-') \
             || ' thr=' || coalesce(i.metadata_json::jsonb ->> 'threshold', '-') || ' rep=' || i.repeat_count \
             || ' ackby=' || coalesce(right(i.acknowledged_by::text, 1), '-') \
             || ' ackat=' || coalesce((extract(epoch FROM i.acknowledged_at \
                                         - TIMESTAMPTZ '2026-01-01 00:00:00+00') / 60)::bigint::text, '-') \
             || ' open=' || (i.ended_at IS NULL)::text \
             || ' ev=' || (SELECT count(*) FILTER (WHERE e.event_type = 'Superseded')::text || '/' \
                           || count(*) FILTER (WHERE e.event_type = 'SeverityRaised')::text \
                           FROM incident_events e WHERE e.incident_id = i.id) AS text \
             FROM incidents i WHERE i.id = '{}'",
            uuid_of(id)
        ),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa6_ties_on_the_start_and_on_the_acknowledgement_are_broken_by_the_lower_id_in_both_forms()
{
    let _ = NEEDS_DATABASE;
    let admin_url = common::database_url();
    for owner_script in [true, false] {
        let name = format!("vezha_qa6_{}", Uuid::new_v4().simple());
        let mut admin = AsyncPgConnection::establish(&admin_url).await.unwrap();
        exec(&mut admin, &format!("CREATE DATABASE {name}")).await;
        let mut conn = AsyncPgConnection::establish(&url_for_database(&admin_url, &name))
            .await
            .unwrap();
        exec(&mut conn, baseline_schema_sql()).await;
        exec(&mut conn, "DROP INDEX idx_incidents_one_open_per_alert").await;
        exec(&mut conn, &insert(&members())).await;
        for run in 1..=2 {
            if owner_script {
                for statement in statements(UP_SCRIPT) {
                    exec(&mut conn, &statement).await;
                }
            } else {
                exec(&mut conn, baseline_schema_sql()).await;
            }
            let form = if owner_script {
                "owner-run script"
            } else {
                "start-up block"
            };
            // X: the survivor is a0 (the lower id of the two oldest, tied), promoted to Critical by the NEWEST Critical
            // row, c2 (c2 and c3 tie on the start: the lower id), whose title and whole metadata it takes (it was
            // keyless); the latest acknowledgement of the Critical class is c2's and c3's (the same instant: the lower
            // id, c2: person 1); repeats = the repeats of the closed ones, each at least one: a1 1 + c4 3 + c2 1 + c3 1
            assert_eq!(
                survivor(&mut conn, "a0").await,
                "Critical title=c-c2 note=c2 thr=92 rep=6 ackby=1 ackat=120 open=true ev=0/1",
                "{form}, run {run}: the survivor of X"
            );
            for loser in ["a1", "c4", "c2", "c3"] {
                let line = survivor(&mut conn, loser).await;
                assert!(
                    line.contains("open=false"),
                    "{form}, run {run}: {loser} is closed: {line}"
                );
            }
            // Y: no Critical, so no promotion; the survivor d0 (the oldest) takes the latest acknowledgement of its class:
            // d1 and d2 tie, the lower id d1 (person 4); repeats d2 1 + d1 1
            assert_eq!(
                survivor(&mut conn, "d0").await,
                "Warning title=w-d0 note=d0 thr=60 rep=2 ackby=4 ackat=200 open=true ev=0/0",
                "{form}, run {run}: the survivor of Y"
            );
        }
        exec(
            &mut admin,
            &format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"),
        )
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa6_a_duplicate_the_previous_release_opens_after_the_collapse_fails_the_build_and_the_remedy_ends_clean()
 {
    // The previous release keeps running while the owner-run script does (its incidents carry no key). A keyless duplicate of
    // a condition that it opens AFTER the collapse is keyed by the keying statement as a second open row of the key, so the
    // unique index cannot be built: the build statement fails and leaves an INVALID index (this is where the first run ends,
    // not at the keying, as the header of the script says), the check that ends the script names it, and the owner's
    // `DROP INDEX CONCURRENTLY` followed by the script again folds the straggler and ends with a valid index.
    // (E-INC-7, F-QA6-2: this test runs the statements ONE BY ONE and so goes round the script's own check of the keys
    // and its retry passes; what the script itself does with such a straggler is in the `e_inc_7_*` tests of
    // `incident_one_open_schema.rs`. What stays true here, and is what the INVALID-index check and the owner's remedy
    // are for, is the failure of the bare build.)
    let _ = NEEDS_DATABASE;
    let admin_url = common::database_url();
    let name = format!("vezha_qa6_{}", Uuid::new_v4().simple());
    let mut admin = AsyncPgConnection::establish(&admin_url).await.unwrap();
    exec(&mut admin, &format!("CREATE DATABASE {name}")).await;
    let mut conn = AsyncPgConnection::establish(&url_for_database(&admin_url, &name))
        .await
        .unwrap();
    exec(&mut conn, baseline_schema_sql()).await;
    exec(&mut conn, "DROP INDEX idx_incidents_one_open_per_alert").await;
    exec(&mut conn, &insert(&members())).await;
    let all = statements(UP_SCRIPT);
    assert_eq!(
        all.len(),
        10,
        "the check of the columns, three columns, collapse, keying, the check of the keys, notice, build, check"
    );
    for statement in &all[..5] {
        exec(&mut conn, statement).await; // through the collapse
    }
    // the straggler: a keyless open duplicate of condition X, opened now by the previous release
    exec(
        &mut conn,
        &format!(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, \
             metadata_json) VALUES ('{}', '{CLUSTER}', '{SERVER}', 'w-straggler', 'MetricAlert', 'Warning', false, \
             TIMESTAMPTZ '2026-03-02 00:00:00+00', \
             '{{\"rule_id\":\"{RULE_X}\",\"dim_hash\":\"default\",\"threshold\":70,\"note\":\"straggler\"}}')",
            uuid_of("f1")
        ),
    )
    .await;
    exec(&mut conn, &all[5]).await; // the keying
    // the notice (the statement all[6], the check of the keys, is the script's retry; here the passes are bypassed)
    exec(&mut conn, &all[7]).await;
    let build = conn
        .batch_execute(&all[8])
        .await
        .expect_err("two open incidents of one key: the unique index cannot be built")
        .to_string();
    assert!(
        build.contains("could not create unique index"),
        "the build says why: {build}"
    );
    let valid = "SELECT count(*)::text AS text FROM pg_index x JOIN pg_class c ON c.oid = x.indexrelid \
                 WHERE c.relname = 'idx_incidents_one_open_per_alert' AND x.indisvalid";
    let present = "SELECT count(*)::text AS text FROM pg_class WHERE relname = 'idx_incidents_one_open_per_alert'";
    assert_eq!(
        text(&mut conn, present).await,
        "1",
        "the failed build left an index"
    );
    assert_eq!(text(&mut conn, valid).await, "0", "and it is INVALID");
    let check = conn
        .batch_execute(&all[9])
        .await
        .expect_err("the check at the end of the script fails")
        .to_string();
    assert!(
        check.contains("INVALID") && check.contains("the owner must drop it"),
        "the check names the index and the remedy: {check}"
    );
    // the owner's remedy, then the script again
    exec(
        &mut conn,
        "DROP INDEX CONCURRENTLY idx_incidents_one_open_per_alert",
    )
    .await;
    for statement in &all {
        exec(&mut conn, statement).await;
    }
    assert_eq!(text(&mut conn, valid).await, "1", "rebuilt and valid");
    assert_eq!(
        text(
            &mut conn,
            "SELECT count(*)::text AS text FROM incidents WHERE ended_at IS NULL AND alert_key IS NOT NULL \
             AND alert_key = 'rule:e6000000-0000-4000-8000-0000000000a1:default'"
        )
        .await,
        "1",
        "one open incident of the key"
    );
    let line = survivor(&mut conn, "f1").await;
    assert!(
        line.contains("open=false"),
        "the straggler is folded into the survivor: {line}"
    );
    exec(
        &mut admin,
        &format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"),
    )
    .await;
}

/// Four conditions, each a KEYED Warning survivor (threshold 70, note `kN`) and a keyless Critical duplicate, younger, whose
/// threshold is a JSON string, a JSON null, absent, and a number.
fn threshold_cases() -> String {
    let rules = [
        "e6000000-0000-4000-8000-0000000000c1",
        "e6000000-0000-4000-8000-0000000000c2",
        "e6000000-0000-4000-8000-0000000000c3",
        "e6000000-0000-4000-8000-0000000000c4",
    ];
    let thresholds = [
        r#","threshold":"85""#,
        r#","threshold":null"#,
        "",
        r#","threshold":91"#,
    ];
    let mut sql = format!(
        "INSERT INTO app_users (id, email, password, name) VALUES ('{OWNER}', 'a@qa6.test', 'x', 'a'); \
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{CLUSTER}', '{OWNER}', 'c', 120);"
    );
    for (n, (rule, threshold)) in rules.iter().zip(thresholds).enumerate() {
        let n = n + 1;
        sql.push_str(&format!(
            " INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, \
             metadata_json, alert_key) VALUES ('{}', '{CLUSTER}', '{SERVER}', 'w-k{n}', 'MetricAlert', 'Warning', false, \
             TIMESTAMPTZ '2026-03-01 00:00:00+00', \
             '{{\"rule_id\":\"{rule}\",\"dim_hash\":\"default\",\"threshold\":70,\"note\":\"k{n}\"}}', \
             'rule:{rule}:default'); \
             INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, \
             metadata_json) VALUES ('{}', '{CLUSTER}', '{SERVER}', 'c-l{n}', 'MetricAlert', 'Critical', false, \
             TIMESTAMPTZ '2026-03-01 00:05:00+00', \
             '{{\"rule_id\":\"{rule}\",\"dim_hash\":\"default\"{threshold},\"note\":\"l{n}\"}}');",
            uuid_of(&format!("b{n}")),
            uuid_of(&format!("d{n}")),
        ));
    }
    sql
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa6_only_a_numeric_threshold_is_carried_onto_a_keyed_survivor_in_both_forms() {
    // A keyed survivor keeps its own metadata and takes only the NUMBER threshold of the newest Critical duplicate: a JSON
    // string, a JSON null or no threshold at all leaves the survivor's own (70) in place. (A mutation that carries any
    // present value overwrote the 70 with "85" or with null and no test of the E-INC-5 or E-INC-6 developers saw it.)
    let _ = NEEDS_DATABASE;
    let admin_url = common::database_url();
    for owner_script in [true, false] {
        let name = format!("vezha_qa6_{}", Uuid::new_v4().simple());
        let mut admin = AsyncPgConnection::establish(&admin_url).await.unwrap();
        exec(&mut admin, &format!("CREATE DATABASE {name}")).await;
        let mut conn = AsyncPgConnection::establish(&url_for_database(&admin_url, &name))
            .await
            .unwrap();
        exec(&mut conn, baseline_schema_sql()).await;
        exec(&mut conn, "DROP INDEX idx_incidents_one_open_per_alert").await;
        exec(&mut conn, &threshold_cases()).await;
        if owner_script {
            for statement in statements(UP_SCRIPT) {
                exec(&mut conn, &statement).await;
            }
        } else {
            exec(&mut conn, baseline_schema_sql()).await;
        }
        let form = if owner_script {
            "owner-run script"
        } else {
            "start-up block"
        };
        for (n, thr) in [(1, "70"), (2, "70"), (3, "70"), (4, "91")] {
            assert_eq!(
                survivor(&mut conn, &format!("b{n}")).await,
                format!(
                    "Critical title=c-l{n} note=k{n} thr={thr} rep=1 ackby=- ackat=- open=true ev=0/1"
                ),
                "{form}: the keyed survivor of case {n}"
            );
            let dup = survivor(&mut conn, &format!("d{n}")).await;
            assert!(
                dup.contains("open=false"),
                "{form}: the duplicate {n} is closed: {dup}"
            );
        }
        exec(
            &mut admin,
            &format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"),
        )
        .await;
    }
}
